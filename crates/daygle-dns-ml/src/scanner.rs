//! The background scanner: harvests unseen domains from the query log,
//! classifies them off the DNS hot path, persists verdicts with TTLs, and
//! publishes the block snapshot the policy plugin consults.
//!
//! Every domain is classified **twice, independently**: once by the content
//! categorizer and once by the threat detector ([`Channel`]). Each channel has
//! its own backend, confidence floor and verdict TTL, and only the threat
//! channel can auto-block - a categorization is information, not a decision.
//!
//! Everything here runs at scan-cycle cadence (default every 5 min) on
//! `workers` blocking threads; DNS latency is never touched. Expiry follows
//! the "verdicts age out" design: every `expire_check_secs`, expired
//! classified/skipped rows re-enter `pending` and are re-classified by the
//! next cycle (which classifies every pending row, new or re-queued);
//! expired verdicts drop out of the block snapshot until a fresh one exists.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use chrono::Utc;
use daygle_dns_core::config::{AiMode, AiSettings, FusionMode};
use daygle_dns_core::error::Result;
use daygle_dns_core::LogStore;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::assessment;
use crate::backend::{Channel, ClassificationInput, DomainClassifier, Verdict};
use crate::calibration::CalibrationMap;
use crate::fusion::{self, SignalWeights};
use crate::store::{AiStore, AuditCohort, NewVerdict};

/// A domain currently auto-blocked in `enforce` mode.
#[derive(Debug, Clone)]
pub struct ActiveBlock {
    pub category: String,
    pub expires_at: i64,
    /// Page findings apply only to the inspected hostname.
    pub exact_host: bool,
    /// Independent source for automatic candidates, or None for operator labels.
    pub source: Option<crate::authority::Source>,
}

/// Longest the language-model stage may run in one scan cycle.
const LLM_STAGE_BUDGET: std::time::Duration = std::time::Duration::from_secs(180);
/// A question is only started with at least this long (or the answer limit,
/// if shorter) left in the stage: a page takes 30-60 s on a slow CPU.
const LLM_MIN_START: std::time::Duration = std::time::Duration::from_secs(60);

/// What the language-model stage's note begins with, for every reading.
pub(crate) const LLM_NOTE: &str = "language model ";
/// What it adds when the reading raised the verdict's confidence. A note
/// without it is a reading that did not raise: benign, or not sure enough.
pub(crate) const LLM_RAISED_NOTE: &str = " - confidence now ";
/// What a replay appends when the stored reading would have raised it.
pub(crate) const LLM_REPLAY_NOTE: &str = ", language model corroborated";

/// Whether something other than the language model points at `family` for
/// a verdict: the verifier agreed on that family, a threat feed lists the
/// domain, or the page's own text carries that family's phrases (the page
/// cue table). The language model reads text the site wrote, so a page can
/// try to talk it into a threat reading; none of these follows an
/// instruction in the page.
///
/// The verifier and feed notes are read from the classifier's own line only:
/// the first line of the evidence, written when the verdict was made. Later
/// lines are notes appended after it, and some carry text the site
/// controls (a page title, the language model's reason), which could spell
/// `, corroborated by phishing` itself. A first line that is such a note
/// (on a verdict that had no evidence of its own) counts for nothing.
pub(crate) fn harm_corroborated(family: &str, evidence: &str, page: Option<(&str, &str)>) -> bool {
    let family = family.to_ascii_lowercase();
    let own = evidence.lines().next().unwrap_or("");
    let own = if own.starts_with(LLM_NOTE) || own.starts_with("page ") {
        ""
    } else {
        own
    };
    let verifier_agreed = own
        .match_indices(crate::verify::CORROBORATED_NOTE)
        .any(|(at, note)| {
            own[at + note.len()..]
                .to_ascii_lowercase()
                .starts_with(&family)
        });
    verifier_agreed
        || own.contains(crate::evidence::LISTED_NOTE)
        || page
            .and_then(|(title, text)| crate::page::classify_text(title, text))
            .is_some_and(|reading| reading.category.eq_ignore_ascii_case(&family))
}

/// The start of a page title, for a note in a verdict's evidence.
fn short_title(title: &str) -> String {
    let short: String = title.chars().take(80).collect();
    crate::evidence::quote_site_text(&short)
}

/// Unloads the language model at the end of a scan's language-model stage
/// (`ai.llm_release_after_scan`). Scans run every few minutes and each
/// question keeps the model loaded for ten, so without this it never
/// unloads and holds its memory (several GiB) all the time. Only a stage
/// that asked a question releases: one that read nothing never loaded it.
struct LlmRelease<'a> {
    scanner: &'a Scanner,
    url: &'a str,
    model: &'a str,
    armed: bool,
    enabled: bool,
}

impl Drop for LlmRelease<'_> {
    fn drop(&mut self) {
        if !(self.enabled && self.armed) {
            return;
        }
        // A failure is only logged: the model still unloads on its own once
        // the ten minutes the last question asked for are up.
        if let Err(e) = crate::llm::release(self.url, self.model) {
            self.scanner.log_warn(format!(
                "AI language model ({}) could not be released after the scan: {e}",
                self.model
            ));
        }
    }
}

/// The confidence a threat verdict takes when the language model reads its
/// page as a threat too, or `None` to leave it: two independent readings
/// (the name and the page) agreeing strongly reach blocking confidence; a
/// weaker agreement adds a little, never to blocking. Never lowers, and
/// `ai.page_rule = "evidence"` only records. Without `corroborated` (see
/// [`harm_corroborated`]) the reading raises nothing: a prompt injection
/// that steers the model alone cannot move a verdict.
pub(crate) fn llm_raise(
    cfg: &AiSettings,
    base: f32,
    reading: &crate::llm::LlmReading,
    corroborated: bool,
) -> Option<f32> {
    if cfg.page_rule == daygle_dns_core::config::PageRule::Evidence
        || !corroborated
        || !reading.threat
        || reading.confidence < 0.7
    {
        return None;
    }
    let raised = if base >= 0.5 && reading.confidence >= 0.85 {
        base.max(crate::evidence::LISTED_CONFIDENCE)
    } else {
        base.max((base + 0.1).min(0.95))
    };
    (raised > base + 0.001).then_some(raised)
}

/// A content verdict below this confidence has its page read (with
/// `ai.fetch_pages`): the name alone left the categorizer unsure.
pub const CATEGORY_PAGE_BELOW: f32 = 0.5;

/// How many *new* blocks one snapshot refresh may publish. A model that
/// suddenly flags a large share of the network is far more likely to be
/// broken than to have found a mass infection, so the surplus waits for the
/// next refresh while the alert says how much was held back. Domains already
/// blocked are never released by this rail.
pub const MAX_NEW_BLOCKS_PER_REFRESH: usize = 500;
/// Longest the page stages may run in one scan cycle, together.
const PAGE_STAGE_BUDGET: std::time::Duration = std::time::Duration::from_secs(90);

/// Domain → active block; swapped atomically after each scan cycle and on
/// every override change, so the policy plugin's hot path is one map lookup.
pub type BlockSnapshot = HashMap<String, ActiveBlock>;

/// A domain's current content category, with the expiry of the verdict it
/// came from (or `i64::MAX` for an operator relabel, which has no TTL).
#[derive(Debug, Clone)]
pub struct ActiveCategory {
    pub category: String,
    pub expires_at: i64,
    /// Keep even a withheld label in the snapshot so its parent cannot take over.
    pub can_block: bool,
}

/// Domain → content category. This is what "block category X" matches
/// against: the scanner only labels, the operator's policy decides.
pub type CategorySnapshot = HashMap<String, ActiveCategory>;

/// Domains with an operator `allow` override, published with the snapshots.
/// An exemption covers the domain and its subdomains, so the policy plugin
/// checks the *queried* name against it too: an exemption on
/// `www.bad.example` must hold even though the verdict that matches the
/// query is on the parent `bad.example`.
pub type ExemptionSnapshot = HashSet<String>;

/// Reads, from the live configuration, the names clients reach this server
/// by and the URLs it fetches from or posts to:
/// `(served_names, outbound_urls)`.
pub type ConfiguredHosts = Arc<dyn Fn() -> (Vec<String>, Vec<String>) + Send + Sync>;

/// A name clients reach this server by, and the operator's own domain it
/// sits under (`dns.lan.example.net` → `example.net`): the operator's own
/// hosts (`vpn.`, `nas.`, the DDR `_dns.` records) are theirs to decide,
/// never the AI's. Under a shared suffix (`home.duckdns.org`) the
/// registrable name is the operator's own, as the Public Suffix List
/// draws it.
fn own_domain_names(name: &str) -> Vec<String> {
    let name = name.trim().trim_start_matches("*.").trim_end_matches('.');
    let name = name.to_ascii_lowercase();
    let mut names = vec![name.clone()];
    if let Some(registered) = psl::domain_str(&name) {
        if registered != name {
            names.push(registered.to_string());
        }
    }
    names
}

/// Shared scanner handles (also handed to the policy plugin and API).
pub struct Scanner {
    store: Arc<AiStore>,
    /// Content categorization: labels sites, never blocks.
    content: Box<dyn DomainClassifier + Send + Sync>,
    /// Threat detection: the only channel that feeds the block snapshot.
    threat: Box<dyn DomainClassifier + Send + Sync>,
    settings: Arc<ArcSwap<AiSettings>>,
    /// Blocks reported for the global mode.
    snapshot: Arc<ArcSwap<BlockSnapshot>>,
    /// Capped threat entries for clients whose effective mode is Enforce.
    policy_blocks: Arc<ArcSwap<BlockSnapshot>>,
    category_validation: arc_swap::ArcSwapOption<crate::category_validation::CategoryValidation>,
    pub(crate) shadow_policy: Arc<arc_swap::ArcSwapOption<crate::shadow::ShadowPolicy>>,
    /// Domain → content category, for per-group category blocking.
    categories: Arc<ArcSwap<CategorySnapshot>>,
    /// The operator's AI exemptions, for the plugin's query-time check.
    exemptions: Arc<ArcSwap<ExemptionSnapshot>>,
    /// Hosts this server contacts itself (see [`Self::refresh_own_hosts`]):
    /// never judged, and exempt like an operator exemption.
    own_hosts: ArcSwap<HashSet<String>>,
    logs: Arc<LogStore>,
    pub(crate) standby: std::sync::atomic::AtomicBool,
    /// Wakes the scan loop for an immediate cycle (rescan API, settings
    /// changes).
    pub rescan_notify: Arc<Notify>,
    /// When expired verdicts were last re-queued (UNIX seconds; 0 = never).
    last_expiry: AtomicI64,
    /// Held while a block snapshot is computed and published, so a scan
    /// cycle cannot publish one computed before an override landed.
    publishing: std::sync::Mutex<()>,
    scoring_staged: std::sync::atomic::AtomicBool,
    /// When scoring was staged (Unix seconds), so a change left staged by a
    /// failed undo can be told from one still being applied.
    staged_since: std::sync::atomic::AtomicI64,
    /// Whether this held spell was alerted already: an `AiModel` alert is
    /// sent every time it is raised, and a held scanner is checked each cycle.
    held_alerted: std::sync::atomic::AtomicBool,
    /// Set after the first snapshot is published: the blocks already in
    /// force at startup are not news.
    primed: std::sync::atomic::AtomicBool,
    /// Model maintenance, set once by the engine: the scan loop runs it
    /// after each successful cycle.
    maintenance: std::sync::OnceLock<std::sync::Weak<crate::maintain::Maintenance>>,
    /// Page reader override, set once: tests supply readings without a
    /// network. `None` fetches the live page with the settings' limits.
    page_reader: std::sync::OnceLock<Box<dyn crate::page::PageReader>>,
    /// The page-text model, set once by the engine.
    page_model: std::sync::OnceLock<Arc<crate::page_model::PageModel>>,
    /// Registration-date lookups, set once by the engine.
    domain_age: std::sync::OnceLock<Arc<crate::age::DomainAge>>,
    /// Google Safe Browsing, set once by the server: the same lists the DNS
    /// side blocks with, used here only to confirm findings.
    safe_browsing: std::sync::OnceLock<Arc<daygle_dns_policy::safe_browsing::SafeBrowsing>>,
    /// The server's configuration as it bears on its own hosts (see
    /// [`Self::set_configured_hosts`]), read live at each refresh.
    configured_hosts: std::sync::OnceLock<ConfiguredHosts>,
    /// The filtering groups, for which categories any group blocks: only
    /// those labels have their page checked (see `category_check_stage`).
    client_groups: std::sync::OnceLock<Arc<ArcSwap<daygle_dns_policy::AdvancedBlocking>>>,
    /// The calibration map in force. `None` (the default, and what a
    /// rollback to no calibration restores) leaves the confidence as the
    /// score the gate compares.
    calibration: Arc<ArcSwap<Option<CalibrationMap>>>,
    /// Set while the binary threat detector scores threats: the calibration
    /// map was fitted on the category model's threat scores, so it is not
    /// applied to the detector's.
    calibration_suspended: std::sync::atomic::AtomicBool,
    /// The signal weights in force: the active candidate's, or the defaults.
    weights: Arc<ArcSwap<SignalWeights>>,
    classifier_digest: std::sync::OnceLock<Arc<ArcSwap<String>>>,
    content_digest: std::sync::OnceLock<Arc<ArcSwap<String>>>,
    /// Threat feeds and popularity, for the structured observations.
    intel: std::sync::OnceLock<Arc<crate::intel::Intel>>,
}

impl Scanner {
    /// Build a scanner over the two channel backends (see
    /// [`crate::channel::ChannelBackend`]).
    pub fn new(
        store: Arc<AiStore>,
        content: Box<dyn DomainClassifier + Send + Sync>,
        threat: Box<dyn DomainClassifier + Send + Sync>,
        settings: Arc<ArcSwap<AiSettings>>,
        snapshot: Arc<ArcSwap<BlockSnapshot>>,
        categories: Arc<ArcSwap<CategorySnapshot>>,
        logs: Arc<LogStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            content,
            threat,
            settings,
            snapshot,
            policy_blocks: Arc::default(),
            category_validation: arc_swap::ArcSwapOption::empty(),
            shadow_policy: Arc::default(),
            categories,
            exemptions: Arc::new(ArcSwap::from_pointee(ExemptionSnapshot::new())),
            own_hosts: ArcSwap::from_pointee(HashSet::new()),
            logs,
            standby: Default::default(),
            rescan_notify: Arc::new(Notify::new()),
            last_expiry: AtomicI64::new(0),
            publishing: std::sync::Mutex::new(()),
            scoring_staged: std::sync::atomic::AtomicBool::new(false),
            staged_since: std::sync::atomic::AtomicI64::new(0),
            held_alerted: std::sync::atomic::AtomicBool::new(false),
            primed: std::sync::atomic::AtomicBool::new(false),
            maintenance: std::sync::OnceLock::new(),
            page_reader: std::sync::OnceLock::new(),
            page_model: std::sync::OnceLock::new(),
            domain_age: std::sync::OnceLock::new(),
            safe_browsing: std::sync::OnceLock::new(),
            configured_hosts: std::sync::OnceLock::new(),
            client_groups: std::sync::OnceLock::new(),
            calibration: Arc::new(ArcSwap::from_pointee(None)),
            calibration_suspended: std::sync::atomic::AtomicBool::new(false),
            weights: Arc::new(ArcSwap::from_pointee(SignalWeights::default())),
            classifier_digest: std::sync::OnceLock::new(),
            content_digest: std::sync::OnceLock::new(),
            intel: std::sync::OnceLock::new(),
        })
    }

    /// Hand the scanner the threat-feed index the observations read.
    pub fn set_intel(&self, intel: Arc<crate::intel::Intel>) {
        let _ = self.intel.set(intel);
    }

    /// Publish the calibration map the gate's score is mapped through.
    /// `None` restores the uncalibrated score (identity), which is the
    /// default and what every rollback to "no map" does.
    pub fn set_calibration(&self, calibration: Option<CalibrationMap>) {
        self.calibration.store(Arc::new(calibration));
    }

    /// Publish the signal weights the fusion uses.
    pub fn set_signal_weights(&self, weights: SignalWeights) {
        self.weights.store(Arc::new(weights));
    }

    /// Stop (or resume) applying the calibration map, for the binary threat
    /// detector (see `calibration_suspended`). The map itself is kept.
    pub(crate) fn suspend_calibration(&self, suspended: bool) {
        self.calibration_suspended
            .store(suspended, std::sync::atomic::Ordering::Relaxed);
    }

    fn calibration_in_force(&self) -> Arc<Option<CalibrationMap>> {
        if self
            .calibration_suspended
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Arc::new(None);
        }
        self.calibration.load_full()
    }

    /// The calibration map the scanner is applying.
    pub fn calibration_map(&self) -> Option<CalibrationMap> {
        self.calibration_in_force().as_ref().clone()
    }

    /// The signal weights the scanner is applying.
    pub fn signal_weights(&self) -> SignalWeights {
        self.weights.load_full().as_ref().clone()
    }

    /// The scoring identity a page finding was produced under: the page
    /// reader, the calibration map and the fusion mode. A review of a page
    /// finding counts for advancement only against the identity that made it.
    pub fn scoring_version(&self) -> String {
        let settings = self.settings.load_full();
        self.page_scoring_version(&settings)
    }

    fn page_scoring_version(&self, settings: &AiSettings) -> String {
        let reader = self
            .page_model
            .get()
            .map_or_else(|| "phrases".to_string(), |model| model.version());
        format!("page:{reader}|{}", self.verdict_scoring_version(settings))
    }

    /// Up to `limit` verdicts made before the classifier in use went live,
    /// to classify again this cycle. A new model (a retrain, a rollback or a
    /// models update) only changed new and expiring verdicts before: stored
    /// ones kept the old model's label until their TTL, months for a
    /// category. When the classifier's digest differs from the one recorded,
    /// every verdict made before that moment is re-checked, a batch per cycle
    /// from the room new names leave, most-seen first. Each keeps its stored
    /// label, and keeps blocking or categorizing, until the new one replaces
    /// it. The first run on an install records the digest and re-checks
    /// everything once, since nothing says which model made the stored rows.
    fn model_recheck_batch(&self, limit: u32, now: i64) -> (Vec<(String, Channel)>, i64) {
        let Some(digest) = self
            .classifier_digest
            .get()
            .map(|digest| digest.load_full())
            .filter(|digest| !digest.is_empty())
        else {
            return (Vec::new(), 0);
        };
        // Version the stored value so installs recheck old rows once,
        // while consumers can still read the existing metadata key.
        let digest = format!("v2:{digest}");
        let recorded = self.store.meta(RECHECK_MODEL_KEY).ok().flatten();
        if recorded.as_deref() != Some(digest.as_str()) {
            let started = self
                .store
                .set_meta(RECHECK_BEFORE_KEY, &now.to_string())
                .and_then(|()| self.store.set_meta(RECHECK_MODEL_KEY, &digest));
            if let Err(e) = started {
                self.log_warn(format!(
                    "AI could not start re-checking verdicts for the new model: {e}"
                ));
                return (Vec::new(), 0);
            }
            self.log_info(
                "AI model changed: verdicts made before it are re-checked a batch per scan"
                    .to_string(),
            );
        }
        let before = self
            .store
            .meta(RECHECK_BEFORE_KEY)
            .ok()
            .flatten()
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(0);
        if before <= 0 {
            return (Vec::new(), 0);
        }
        match self.store.recheck_candidates(before, limit) {
            Ok(batch) if batch.is_empty() => {
                if self.store.set_meta(RECHECK_BEFORE_KEY, "0").is_ok() {
                    self.log_info(
                        "AI finished re-checking verdicts for the current model".to_string(),
                    );
                }
                (Vec::new(), 0)
            }
            Ok(batch) => (batch, before),
            Err(e) => {
                self.log_warn(format!("AI could not list verdicts to re-check: {e}"));
                (Vec::new(), 0)
            }
        }
    }

    pub(crate) fn set_classifier_digest(&self, digest: Arc<ArcSwap<String>>) {
        let _ = self.classifier_digest.set(digest);
    }

    pub(crate) fn set_content_digest(&self, digest: Arc<ArcSwap<String>>) {
        let _ = self.content_digest.set(digest);
    }

    pub(crate) fn verdict_scoring_version(&self, settings: &AiSettings) -> String {
        use sha2::{Digest, Sha256};
        let model = self
            .classifier_digest
            .get()
            .map(|digest| digest.load_full());
        let calibration = self.calibration_in_force();
        let payload = serde_json::json!({
            "model": model.as_deref().map(String::as_str).unwrap_or("builtin"),
            "fusion": settings.fusion,
            "weights": self.signal_weights(),
            "calibration": calibration.as_ref().as_ref().map(|map| &map.version),
            "threshold": settings.block_threshold,
            "confidence_floor": settings.confidence_floor,
            "backend": self.threat.name(),
            "verifier_threshold": settings.verifier_threshold,
            "threat_feeds": settings.threat_feeds,
            "network_evidence": settings.network_evidence,
            "domain_age": settings.domain_age,
            "llm_model": settings.llm_enabled.then_some(&settings.llm_model),
            "llm_url": settings.llm_enabled.then_some(&settings.llm_url),
            "page_confidence_floor": settings.page_confidence_floor,
            "threat_labels": settings.threat_labels(),
            "page_rule": settings.page_rule,
        });
        crate::candidate::hex(&Sha256::digest(payload.to_string()))
    }

    /// Evaluate the effective authority stages for the supplied settings and live scoring version.
    pub fn authority_decisions(
        &self,
        settings: &AiSettings,
    ) -> Result<Vec<crate::authority::AuthorityDecision>> {
        let calibration = self.calibration_in_force();
        let identity = self.verdict_scoring_version(settings);
        let page = (settings.authority.advancement && settings.monitor_page_discovery)
            .then(|| self.page_scoring_version(settings));
        crate::authority::evaluate_for_identity(
            &self.store,
            &settings.authority,
            calibration
                .as_ref()
                .as_ref()
                .map(|map| map.version.as_str())
                .unwrap_or(""),
            settings.fusion.as_str(),
            Some(&identity),
            page.as_deref(),
        )
    }

    /// Replace the reader the page stage uses, e.g. with readings a test
    /// already knows. Returns false if one was already installed.
    pub fn set_page_reader(&self, reader: Box<dyn crate::page::PageReader>) -> bool {
        self.page_reader.set(reader).is_ok()
    }

    /// Hand the scanner the model-maintenance step it runs after each cycle
    /// (see [`crate::maintain`]).
    pub fn set_maintenance(&self, maintenance: &Arc<crate::maintain::Maintenance>) {
        let _ = self.maintenance.set(Arc::downgrade(maintenance));
    }

    /// Hand the scanner the page-text model the page stage refines readings
    /// with (see [`crate::page_model`]).
    pub fn set_page_model(&self, model: Arc<crate::page_model::PageModel>) {
        let _ = self.page_model.set(model);
    }

    /// Hand the scanner the registration-date lookups for new threats (see
    /// [`crate::age`]).
    pub fn set_domain_age(&self, age: Arc<crate::age::DomainAge>) {
        let _ = self.domain_age.set(age);
    }

    /// Hand the scanner Google Safe Browsing, to confirm its findings with
    /// (see [`Self::apply_safe_browsing`]).
    pub fn set_safe_browsing(
        &self,
        safe_browsing: Arc<daygle_dns_policy::safe_browsing::SafeBrowsing>,
    ) {
        let _ = self.safe_browsing.set(safe_browsing);
    }

    /// The hosts the AI never judges because this server contacts them or
    /// answers for them (see [`Self::refresh_own_hosts`]), sorted: what the
    /// console lists under Outside Evidence.
    pub fn own_hosts_sorted(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self.own_hosts.load().iter().cloned().collect();
        hosts.sort();
        hosts
    }

    /// The filtering groups, read for the categories they block. Set once,
    /// at startup.
    pub fn set_client_groups(&self, groups: Arc<ArcSwap<daygle_dns_policy::AdvancedBlocking>>) {
        let _ = self.client_groups.set(groups);
    }

    /// Read the server's own names and the URLs it fetches from the live
    /// configuration (see [`ConfiguredHosts`]). Set once, at startup.
    pub fn set_configured_hosts(&self, hosts: ConfiguredHosts) {
        let _ = self.configured_hosts.set(hosts);
    }

    fn log_info(&self, msg: String) {
        self.logs.push(daygle_dns_core::LogLevel::Info, "ai", msg);
    }

    fn log_warn(&self, msg: String) {
        self.logs.push(daygle_dns_core::LogLevel::Warn, "ai", msg);
    }

    /// One scan cycle: re-queue expired verdicts (every
    /// `expire_check_secs`), record the domains queried since `since_epoch`,
    /// classify every pending `(domain, channel)` pair (new, re-queued or left
    /// over), and refresh the block snapshot. Returns the number of verdicts
    /// recorded above the confidence floor - one per channel per domain, so
    /// up to twice the number of domains. Public so tests drive cycles
    /// directly.
    pub fn run_cycle(
        &self,
        since_epoch: i64,
        source: &daygle_dns_authoritative::ZoneStore,
    ) -> Result<usize> {
        if self.standby.load(Ordering::Acquire) {
            return Ok(0);
        }
        if self.scoring_staged.load(Ordering::Acquire) {
            self.alert_if_held(Utc::now().timestamp());
            return Ok(0);
        }
        if self.held_alerted.swap(false, Ordering::AcqRel) {
            daygle_dns_core::alerts::resolve(SCORING_HELD_ALERT);
        }
        let cfg = self.settings.load().clone();
        let now = Utc::now().timestamp();
        let own_hosts = self.refresh_own_hosts(&cfg);
        self.recategorize_harm_subdomains_once();
        self.forget_probe_names_once();
        self.collapse_random_label_verdicts_once();

        // 1. Expiry: stale verdicts re-enter pending.
        let last_expiry = self.last_expiry.load(Ordering::Relaxed);
        if now - last_expiry >= cfg.expire_check_secs as i64 {
            let expired = self.store.expire_old(now, cfg.max_domains_per_scan)?;
            // Sighting histories and page texts past their retention go on
            // the same schedule.
            if let Err(e) = self.store.prune_evidence() {
                self.log_warn(format!("AI could not prune its evidence tables: {e}"));
            }
            if let Err(e) = self.store.prune_candidates() {
                self.log_warn(format!("AI could not forget old model versions: {e}"));
            }
            if expired > 0 {
                self.log_info(format!("AI re-queued {expired} expired verdict(s)"));
            }
            // A threat on a domain the network has since come to rely on is
            // re-checked now, not at expiry: the evidence disputes it.
            if cfg.network_evidence {
                match self.store.requeue_newly_established() {
                    Ok(0) => {}
                    Ok(n) => self.log_info(format!(
                        "AI re-checks {n} threat verdict(s) on domains now established on this network"
                    )),
                    Err(e) => self.log_warn(format!(
                        "AI could not re-check threats on established domains: {e}"
                    )),
                }
            }
            // A backlog larger than one batch carries on next cycle rather
            // than an `expire_check_secs` later: an expired verdict blocks
            // nothing until it is re-checked.
            if !self.store.has_expired(now)? {
                self.last_expiry.store(now, Ordering::Relaxed);
            }
        }

        // Autonomy off: the AI does no work of its own. Expiry above still
        // ran (a stale block must not outlive its verdict) and the snapshot
        // is refreshed so blocks already in force stay correct, but nothing
        // new is harvested, classified, read or retrained. Enforcement stays
        // as the operator set it: `mode` is a separate setting.
        if !cfg.autonomy {
            self.refresh_snapshot(now);
            return Ok(0);
        }

        // 2. Harvest: record every domain queried since the last cycle
        //    (new ones become pending; known ones count another sighting).
        // Recording a sighting is cheap, so the harvest cap is generous;
        // `max_domains_per_scan` bounds the expensive part, classification.
        // Names inside the zones this server hosts are its own: never
        // candidates for blocking. Nor are the hosts it contacts itself.
        let hosted: HashSet<String> = source
            .list_zones()?
            .into_iter()
            .map(|z| z.name.trim_end_matches('.').to_ascii_lowercase())
            .chain(own_hosts.iter().cloned())
            .collect();
        // Each name comes with the clients that looked it up: how widely and
        // for how long the network uses a domain is evidence the name alone
        // does not carry (see `crate::evidence`).
        // A name under random one-off labels is recorded as the name under
        // them (see `collapse_random_labels`), so a thousand preview or
        // tracking hosts are one verdict, with their clients merged.
        let mut merged: HashMap<String, Vec<String>> = HashMap::new();
        for (name, clients) in source.recent_query_name_clients(since_epoch, HARVEST_LIMIT)? {
            let name = collapse_random_labels(&name.trim_end_matches('.').to_ascii_lowercase());
            if !is_candidate(&name, &hosted) {
                continue;
            }
            let seen = merged.entry(name).or_default();
            for client in clients {
                if !seen.contains(&client) {
                    seen.push(client);
                }
            }
        }
        let mut sightings: Vec<(String, Vec<String>)> = merged.into_iter().collect();
        sightings.sort_by(|a, b| a.0.cmp(&b.0));
        let names: Vec<String> = sightings.iter().map(|(name, _)| name.clone()).collect();
        self.store.observe_all(&names)?;
        if let Err(e) = self.store.record_sightings(&sightings) {
            self.log_warn(format!("AI could not record domain sightings: {e}"));
        }

        // 3. Classify everything pending, `workers` at a time. Room left over
        //    re-checks verdicts an earlier model made (see
        //    `model_recheck_batch`): new names always go first.
        let mut pending = self.store.pending_domains(cfg.max_domains_per_scan)?;
        let room = (cfg.max_domains_per_scan as usize).saturating_sub(pending.len());
        let mut rechecked: HashSet<(String, Channel)> = HashSet::new();
        let mut recheck_before = 0;
        if room > 0 {
            let queued: HashSet<(String, Channel)> = pending.iter().cloned().collect();
            let (batch, before) = self.model_recheck_batch(room as u32, now);
            recheck_before = before;
            rechecked = batch
                .into_iter()
                .filter(|entry| !queued.contains(entry))
                .collect();
            pending.extend(rechecked.iter().cloned());
        }
        let category_version = self.category_version();
        let threat_version = self.verdict_scoring_version(&cfg);
        let verdicts = self.classify_all(&pending, cfg.workers);
        let mut classified = 0usize;
        let mut skipped = 0usize;
        let rows: Vec<NewVerdict> = pending
            .iter()
            .zip(verdicts)
            .map(|((name, channel), verdict)| {
                // Each channel carries its own floor and TTL: a floor
                // tightened for threat precision must not blank out ordinary
                // categorizations, and a threat is re-checked on a shorter
                // schedule than a content label.
                let (floor, ttl, backend) = match channel {
                    Channel::Content => (
                        cfg.category_confidence_floor,
                        cfg.category_ttl_secs,
                        self.content.name(),
                    ),
                    Channel::Threat => (
                        cfg.confidence_floor,
                        cfg.threat_ttl_secs,
                        self.threat.name(),
                    ),
                };
                let (verdict, status) = match verdict {
                    None => (None, "skipped"),
                    Some(v) if v.is_below_confidence_floor(floor) => (Some(v), "skipped"),
                    Some(v) => (Some(v), "classified"),
                };
                if status == "classified" {
                    classified += 1;
                } else {
                    skipped += 1;
                }
                NewVerdict {
                    domain: name.clone(),
                    channel: *channel,
                    category: verdict
                        .as_ref()
                        .map(|v| v.category.clone())
                        .unwrap_or_default(),
                    severity: verdict
                        .as_ref()
                        .map(|v| v.severity.as_str().to_string())
                        .unwrap_or_default(),
                    status: status.to_string(),
                    confidence: verdict.as_ref().map_or(0.0, |v| v.confidence),
                    backend: backend.to_string(),
                    threat_score: verdict.as_ref().and_then(|v| v.threat_score).unwrap_or(0.0),
                    evidence: verdict
                        .map(|v| v.evidence)
                        .unwrap_or_else(|| "no signal".to_string()),
                    expires_after_secs: ttl as i64,
                }
            })
            .collect();
        // Queued names save over their pending rows; re-checked ones over
        // the rows still as the round found them.
        let (again, queued): (Vec<NewVerdict>, Vec<NewVerdict>) = rows
            .iter()
            .cloned()
            .partition(|row| rechecked.contains(&(row.domain.clone(), row.channel)));
        let version = if category_version == self.category_version() {
            category_version.as_str()
        } else {
            ""
        };
        self.store.save_versioned_verdicts(&queued, version)?;
        if !again.is_empty() {
            self.store
                .save_versioned_rechecks(&again, recheck_before, version)?;
        }
        // The evidence behind every threat verdict, recorded as structured
        // observations, with the fused view and the calibrated score beside
        // them. This never fails the cycle: a verdict keeps its confidence
        // if the assessment cannot be stored.
        let assessed = self.assess_verdicts(&cfg, &rows, now);
        // What the threat channel produced this scan: the watch on a newly
        // promoted model compares it with the week before (see
        // `crate::maintain`). "Blocking" is the score of record the gate
        // compares, not the model's confidence.
        let threat_classified = rows.iter().filter(|r| r.channel == Channel::Threat).count();
        let threat_blocking = Self::blocking_count(&rows, &assessed, cfg.block_threshold);
        if let Err(e) = self
            .store
            .record_threat_rate(threat_classified, threat_blocking)
        {
            self.log_warn(format!("AI could not record its threat rate: {e}"));
        }
        if !pending.is_empty() {
            let domains: HashSet<&str> = pending.iter().map(|(d, _)| d.as_str()).collect();
            self.log_info(format!(
                "AI scanned {} domain(s) on both channels: {classified} classified, {skipped} skipped",
                domains.len()
            ));
        }

        // 3b. Domain age: when the new threats' domains were registered,
        //     before the snapshot so a freshly registered threat blocks in
        //     this cycle. A failure never fails the cycle.
        if let Some(age) = self.domain_age.get() {
            match age.stage(&cfg, Utc::now().timestamp()) {
                Ok(0) => {}
                Ok(n) => self.log_info(format!(
                    "AI adjusted {n} threat verdict(s) by when their domain was registered"
                )),
                Err(e) => self.log_warn(format!("AI domain-age stage failed: {e}")),
            }
        }

        // 3c. Outcomes: open the model's new predictions and settle the ones
        //     independent evidence now decides, before the snapshot, so the
        //     authority it computes is current. A failure never fails the
        //     cycle.
        match self.outcome_stage(&cfg, Utc::now().timestamp()) {
            Ok(OutcomeStage {
                confirmed: 0,
                contradicted: 0,
                released: 0,
                ..
            }) => {}
            Ok(stage) => self.log_info(format!(
                "AI checked its earlier findings against independent evidence: {} confirmed, {} contradicted{}",
                stage.confirmed,
                stage.contradicted,
                if stage.released > 0 {
                    format!("; {} block(s) released for re-checking", stage.released)
                } else {
                    String::new()
                }
            )),
            Err(e) => self.log_warn(format!("AI could not check its earlier findings: {e}")),
        }

        // Audit skipped and disputed verdicts separately from outcomes that
        // earn authority.
        // Only queued verdicts are used: a concurrent correction can make a
        // conditional model re-check lose its write.
        let audit_version = (threat_version == self.verdict_scoring_version(&cfg))
            .then_some(threat_version.as_str());
        if let Err(e) =
            self.threat_audit_stage(audit_version, &queued, source, &hosted, since_epoch, now)
        {
            self.log_warn(format!("AI could not audit threat decisions: {e}"));
        }

        // 3d. Tell the operator when the AI's own record says it needs them:
        //     accuracy confidently low, or authority stalled at monitor.
        if let Err(e) = self.autonomy_health_stage(&cfg, Utc::now().timestamp()) {
            self.log_warn(format!("AI could not check its own track record: {e}"));
        }

        if let Err(error) = self.validate_categories(&cfg) {
            self.category_validation.store(None);
            self.log_warn(format!(
                "AI category validation is holding inferred filters: {error}"
            ));
        }

        // 4. Refresh the block snapshot.
        self.refresh_snapshot(Utc::now().timestamp());

        // 5. Page content: evidence for the domains just flagged. Only the
        //    threat channel's candidates are read, and only when the operator
        //    turned it on; a failure here never fails the cycle.
        // Both page stages share one wall-clock budget per cycle.
        let deadline = std::time::Instant::now() + PAGE_STAGE_BUDGET;
        match self.page_stage(&cfg, Utc::now().timestamp(), deadline) {
            Ok(0) => {}
            Ok(read) => self.log_info(format!("AI read {read} page(s) behind threat candidates")),
            Err(e) => self.log_warn(format!("AI page stage failed: {e}")),
        }

        if let Err(e) = self.page_discovery_stage(&cfg, deadline, &hosted) {
            self.log_warn(format!("AI page discovery failed: {e}"));
        }

        // 6. Page content for categories: the pages of domains the
        //    categorizer is unsure of, in whatever budget the threat stage
        //    left.
        match self.category_page_stage(&cfg, Utc::now().timestamp(), deadline) {
            Ok((0, _)) => {}
            Ok((read, set)) => self.log_info(format!(
                "AI read {read} page(s) of domains it was unsure how to categorize; {set} categorized from their page"
            )),
            Err(e) => self.log_warn(format!("AI category page stage failed: {e}")),
        }

        // 6b. The pages behind confident labels a group blocks: a page that
        //     reads as something else outright keeps the label from blocking.
        match self.category_check_stage(&cfg, Utc::now().timestamp(), deadline) {
            Ok((0, _)) => {}
            Ok((read, held)) => self.log_info(format!(
                "AI checked the pages of {read} confidently labelled domain(s); {held} page(s) disagreed, so their label does not block"
            )),
            Err(e) => self.log_warn(format!("AI category check failed: {e}")),
        }

        // 7. The language model, when one is configured: it reads pages the
        //    stages above kept, for the verdicts the AI is least sure of.
        match self.llm_stage(&cfg, Utc::now().timestamp()) {
            Ok((0, _)) => {}
            Ok((read, changed)) => self.log_info(format!(
                "AI asked the language model about {read} page(s); {changed} verdict(s) changed"
            )),
            Err(e) => self.log_warn(format!("AI language-model stage failed: {e}")),
        }
        Ok(classified)
    }

    /// How many of this scan's threat verdicts the gate would compare at or
    /// above `threshold`: the stored score of record where the verdict was
    /// assessed, else its confidence (what a verdict with no stored assessment
    /// is read by). The blocking-rate metric has to move with the gate, not with
    /// the model's own confidence.
    fn blocking_count(
        rows: &[NewVerdict],
        assessed: &std::collections::HashMap<String, f32>,
        threshold: f32,
    ) -> usize {
        rows.iter()
            .filter(|row| row.channel == Channel::Threat && row.status == "classified")
            .filter(|row| row.severity == "threat")
            .filter(|row| assessed.get(&row.domain).copied().unwrap_or(row.confidence) >= threshold)
            .count()
    }

    /// Record every threat verdict's signal observations and its score of
    /// record. Returns the score the gate now compares for each verdict it
    /// assessed, so the scan's blocking rate is measured on that number rather
    /// than on the confidence.
    fn assess_verdicts(
        &self,
        cfg: &AiSettings,
        rows: &[NewVerdict],
        now: i64,
    ) -> std::collections::HashMap<String, f32> {
        let mut scores = std::collections::HashMap::new();
        let identity = self.verdict_scoring_version(cfg);
        for row in rows
            .iter()
            .filter(|r| r.channel == Channel::Threat && r.status == "classified")
        {
            if let Some(score) = self.assess_row(
                cfg,
                &row.domain,
                row.threat_score,
                row.confidence,
                &row.severity,
                &row.evidence,
                now,
                Some(&identity),
            ) {
                scores.insert(row.domain.clone(), score);
            }
        }
        scores
    }

    /// Re-score every stored threat verdict under `cfg`'s fusion mode, from the
    /// observations kept beside it. The score of record is a function of the
    /// mode, so a verdict stored under another one must be rewritten before the
    /// new mode affects enforcement - otherwise the gate would compare (or the
    /// trial fit on) a score the previous configuration produced. Called when
    /// the mode changes; returns how many verdicts were rewritten.
    pub fn rescore_assessments(&self, cfg: &AiSettings) -> Result<usize> {
        let calibration = self.calibration_in_force();
        let weights = self.weights.load_full();
        self.store
            .rescore_assessments(cfg.fusion, &weights, calibration.as_ref().as_ref())
    }

    /// Recompute one stored verdict's observations and calibrated score after
    /// a later stage (the page rule or the language model) moved its
    /// confidence. Without this the gate would keep comparing a calibration
    /// of the confidence the verdict had before the evidence arrived.
    fn reassess_domain(&self, cfg: &AiSettings, domain: &str, now: i64) {
        let Ok(Some(row)) = self.store.verdict(domain, "threat") else {
            return;
        };
        let _ = self.assess_row(
            cfg,
            domain,
            row.threat_score,
            row.confidence,
            &row.severity,
            &row.evidence,
            now,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn assess_row(
        &self,
        cfg: &AiSettings,
        domain: &str,
        threat_score: f32,
        confidence: f32,
        severity: &str,
        evidence: &str,
        now: i64,
        identity: Option<&str>,
    ) -> Option<f32> {
        let intel = self.intel.get()?;
        let index = intel.index();
        let calibration = self.calibration_in_force();
        let weights = self.weights.load_full();
        let page = self
            .store
            .page_reading(domain)
            .ok()
            .flatten()
            .map(|reading| assessment::PageNote {
                category: reading.category,
                confidence: reading.confidence,
                cues: reading.cues,
                read_at: reading.read_at,
                adjusted: self
                    .store
                    .page_adjustment(domain)
                    .ok()
                    .flatten()
                    .map(|adjustment| (adjustment.prior, adjustment.confidence)),
            });
        let observations = assessment::observe(
            &assessment::Context {
                store: &self.store,
                intel: &index,
            },
            &assessment::AssessmentInput {
                domain,
                threat_score,
                confidence,
                severity,
                evidence,
                page,
                now,
            },
        );
        let fused = (cfg.fusion != FusionMode::Off).then(|| fusion::fuse(&observations, &weights));
        // One score of record, shared with the re-scoring pass and the gate:
        // fusion decides it in `decide`, calibration maps it when a map is in
        // force.
        let score = assessment::score_of_record(
            cfg.fusion,
            confidence,
            fused.as_ref(),
            calibration.as_ref().as_ref(),
        );
        if let Err(e) = self
            .store
            .save_observations(domain, "threat", now, &observations)
        {
            self.log_warn(format!(
                "AI could not store the signals behind {domain}: {e}"
            ));
        }
        if let Err(e) = self
            .store
            .save_assessment_for_identity(domain, "threat", cfg.fusion, &score, identity)
        {
            self.log_warn(format!(
                "AI could not store the assessment of {domain}: {e}"
            ));
        }
        Some(score.gate())
    }

    /// Collect the hosts this server contacts itself: the RDAP bootstrap file
    /// and every registry server it names (the Newly Registered Domains
    /// check and the age stage ask them), Google Safe Browsing and the
    /// language model's server. Their lookups pass through this resolver like
    /// a client's, so without this they were judged: `rdap.registry.click`
    /// read as malware from its TLD. Verdicts already stored on them, threat
    /// and category alike, are dropped. The set only grows: before the bootstrap file is in, the
    /// registry servers are missing from a reading, not gone.
    fn refresh_own_hosts(&self, cfg: &AiSettings) -> Arc<HashSet<String>> {
        let mut hosts = self
            .domain_age
            .get()
            .map(|age| age.own_hosts())
            .unwrap_or_default();
        hosts.extend(self.safe_browsing.get().and_then(|sb| sb.host()));
        hosts.extend(crate::intel::download_hosts());
        if let Some(configured) = self.configured_hosts.get() {
            let (served, urls) = configured();
            hosts.extend(served.iter().flat_map(|name| own_domain_names(name)));
            hosts.extend(
                urls.iter()
                    .filter_map(|url| daygle_dns_policy::rdap::host_of(url)),
            );
        }
        if cfg.llm_enabled {
            hosts.extend(daygle_dns_policy::rdap::host_of(&cfg.llm_url));
        }
        // IP literals and local names are never candidates anyway.
        hosts.retain(|host| is_candidate(host, &HashSet::new()));
        let previous = self.own_hosts.load_full();
        if hosts.is_subset(&previous) {
            return previous;
        }
        let mut forget: Vec<String> = hosts.difference(&previous).cloned().collect();
        forget.sort();
        // A name under one is as much this server's (`vpn.` under the
        // operator's own domain), and was judged before it was known.
        match self
            .store
            .delete_verdicts_under(&forget.iter().map(String::as_str).collect::<Vec<_>>())
        {
            Ok(0) => {}
            Ok(n) => self.log_info(format!(
                "AI dropped {n} verdict(s) on hosts this server contacts itself"
            )),
            Err(e) => self.log_warn(format!(
                "AI could not drop verdicts on this server's own hosts: {e}"
            )),
        }
        hosts.extend(previous.iter().cloned());
        let hosts = Arc::new(hosts);
        self.own_hosts.store(hosts.clone());
        hosts
    }

    /// Drop, once, the verdicts stored on names under random one-off labels
    /// (see [`collapse_random_labels`]): from now on the name under them is
    /// harvested in their place, and judged on its own.
    fn collapse_random_label_verdicts_once(&self) {
        const DONE: &str = "random_labels_collapsed_v1";
        if matches!(self.store.meta(DONE), Ok(Some(_)) | Err(_)) {
            return;
        }
        let dropped = self.store.verdict_domains().and_then(|domains| {
            let random: Vec<String> = domains
                .into_iter()
                .filter(|domain| collapse_random_labels(domain) != *domain)
                .collect();
            self.store.delete_verdicts_for_domains(&random)
        });
        match dropped {
            Ok(n) => {
                if n > 0 {
                    self.log_info(format!(
                        "AI dropped {n} verdict(s) on names under random one-off labels; the names under them are judged instead"
                    ));
                }
                if let Err(e) = self.store.set_meta(DONE, "1") {
                    self.log_warn(format!("AI could not record the random-label cleanup: {e}"));
                }
            }
            Err(e) => self.log_warn(format!(
                "AI could not drop verdicts on random-labelled names: {e}"
            )),
        }
    }

    /// Drop, once, the verdicts stored on probe names (see
    /// [`PROBE_SUFFIXES`]) before the harvest left them out.
    fn forget_probe_names_once(&self) {
        if matches!(self.store.meta(PROBE_PURGE_KEY), Ok(Some(_)) | Err(_)) {
            return;
        }
        match self.store.delete_verdicts_under(PROBE_SUFFIXES) {
            Ok(n) => {
                if n > 0 {
                    self.log_info(format!(
                        "AI dropped {n} verdict(s) on one-off probe names (Android Private DNS checks)"
                    ));
                }
                if let Err(e) = self.store.set_meta(PROBE_PURGE_KEY, "1") {
                    self.log_warn(format!("AI could not record the probe-name cleanup: {e}"));
                }
            }
            Err(e) => self.log_warn(format!("AI could not drop verdicts on probe names: {e}")),
        }
    }

    /// Re-check, once, the content verdicts that name a harm family on a
    /// subdomain: they were stored before a subdomain of an ordinary site
    /// took its registered domain's category (see
    /// [`crate::channel::ChannelBackend`]), and would otherwise keep reading
    /// as phishing until their TTL ran out.
    fn recategorize_harm_subdomains_once(&self) {
        const DONE: &str = "content_parent_category_v1";
        if matches!(self.store.meta(DONE), Ok(Some(_)) | Err(_)) {
            return;
        }
        let requeued = self
            .store
            .content_domains_labelled(daygle_dns_core::config::THREAT_FAMILIES)
            .map(|domains| {
                domains
                    .into_iter()
                    .filter(|domain| psl::domain_str(domain).is_some_and(|parent| parent != domain))
                    .collect::<Vec<_>>()
            })
            .and_then(|domains| self.store.requeue_content_domains(&domains));
        match requeued {
            Ok(n) => {
                if n > 0 {
                    self.log_info(format!(
                        "AI re-checks the category of {n} subdomain(s) labelled as a threat family"
                    ));
                }
                if let Err(e) = self.store.set_meta(DONE, "1") {
                    self.log_warn(format!("AI could not record the category re-check: {e}"));
                }
            }
            Err(e) => self.log_warn(format!("AI could not re-check subdomain categories: {e}")),
        }
    }

    /// Ask the configured language model (see [`crate::llm`]) to read kept
    /// pages: untried threats below the block threshold first, then untried
    /// content verdicts below [`CATEGORY_PAGE_BELOW`], followed by retries.
    /// A threat it agrees with is
    /// raised (with `ai.page_rule` other than `evidence`); an unsure
    /// domain takes the category it names. It never lowers or clears a
    /// threat. Returns `(read, changed)`.
    fn llm_stage(&self, cfg: &AiSettings, now: i64) -> Result<(usize, usize)> {
        if !cfg.llm_enabled {
            return Ok((0, 0));
        }
        let candidates = self.store.llm_candidates(
            now,
            cfg.block_threshold,
            CATEGORY_PAGE_BELOW,
            cfg.llm_candidates_per_scan.clamp(1, 32),
        )?;
        if candidates.is_empty() {
            return Ok((0, 0));
        }
        let content_labels: Vec<String> = self
            .content
            .categories()
            .into_iter()
            .filter(|label| label != crate::learn::BENIGN_LABEL)
            .collect();
        let mut labels = content_labels.clone();
        // The effective threat labels, so a family the operator removed is
        // not offered to the model as an answer.
        for label in cfg.threat_labels() {
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
        if labels.is_empty() {
            return Ok((0, 0));
        }
        let deadline = std::time::Instant::now() + LLM_STAGE_BUDGET;
        let timeout = std::time::Duration::from_secs(cfg.llm_timeout_secs.clamp(5, 600));
        let (mut read, mut changed) = (0usize, 0usize);
        // Unloads the model when the stage ends, however it ends, once a
        // question was put to it (see `ai.llm_release_after_scan`).
        let mut release = LlmRelease {
            scanner: self,
            url: &cfg.llm_url,
            model: &cfg.llm_model,
            armed: false,
            enabled: cfg.llm_release_after_scan,
        };
        for candidate in candidates {
            if self.settings.load().as_ref() != cfg {
                break;
            }
            // Each answer gets the configured limit, but never more than the
            // stage has left: a slow server cannot hold the scan past it.
            // A question started with less than a typical answer's time
            // left would only be cut off: leave it for the next cycle.
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left < timeout.min(LLM_MIN_START) {
                break;
            }
            let budget_cut = left < timeout;
            // A default, parked or test page says nothing about the site:
            // the model is not asked, and the page is marked read.
            if crate::page::is_placeholder(&candidate.title, &candidate.text) {
                let reading = crate::llm::LlmReading {
                    category: None,
                    threat: false,
                    confidence: 0.0,
                    reason: "placeholder page".to_string(),
                };
                self.store.record_llm_reading(
                    &candidate.domain,
                    &candidate.channel,
                    "page is a placeholder (default, parked or test page): not given to the language model",
                    None,
                    None,
                    &reading,
                )?;
                continue;
            }
            release.armed = true;
            let answer = crate::llm::ask(
                &cfg.llm_url,
                &cfg.llm_model,
                timeout.min(left),
                &candidate.domain,
                &candidate.title,
                &candidate.text,
                &labels,
            );
            if self.settings.load().as_ref() != cfg {
                break;
            }
            let reading = match answer {
                Ok(reading) => reading,
                // The scan budget ran out. Retry this page behind untried
                // candidates so one slow answer cannot monopolize the stage.
                Err(e) if budget_cut && e.starts_with("no answer within") => {
                    self.log_info(format!(
                        "AI language model stopped for this scan (its time budget ran out); {} will be retried",
                        candidate.domain
                    ));
                    self.store
                        .record_llm_failure(&candidate.domain, &candidate.channel)?;
                    break;
                }
                Err(e) => {
                    // Give untried candidates priority while this one waits
                    // for a retry. A connection failure affects the whole server.
                    self.log_warn(format!(
                        "AI language model ({}) could not read {}: {e}",
                        cfg.llm_model, candidate.domain
                    ));
                    if e.starts_with("cannot connect to the Ollama server") {
                        break;
                    }
                    self.store
                        .record_llm_failure(&candidate.domain, &candidate.channel)?;
                    continue;
                }
            };
            read += 1;
            let said = format!(
                "{LLM_NOTE}{} reads {}{} ({:.0}%){}",
                cfg.llm_model,
                reading.category.as_deref().unwrap_or("no listed category"),
                if reading.threat { ", a threat" } else { "" },
                reading.confidence * 100.0,
                if reading.reason.is_empty() {
                    String::new()
                } else {
                    // Its words follow the page's.
                    format!(": {}", crate::evidence::quote_site_text(&reading.reason))
                }
            );
            let (note, confidence, category) = if candidate.channel == "threat" {
                let corroborated = harm_corroborated(
                    &candidate.category,
                    &candidate.evidence,
                    Some((&candidate.title, &candidate.text)),
                );
                match llm_raise(cfg, candidate.confidence, &reading, corroborated) {
                    Some(raised) => (
                        format!("{said}{LLM_RAISED_NOTE}{:.0}%", raised * 100.0),
                        Some(raised),
                        None,
                    ),
                    None => (said, None, None),
                }
            } else {
                match reading.category.as_deref().filter(|label| {
                    !reading.threat
                        && reading.confidence >= cfg.page_confidence_floor
                        && reading.confidence > candidate.confidence
                        && !cfg.is_auto_block_category(label)
                        && content_labels.iter().any(|known| known == label)
                }) {
                    Some(label) => (
                        format!(
                            "{said}; the name alone was {:.0}%",
                            candidate.confidence * 100.0
                        ),
                        Some(reading.confidence.min(0.9)),
                        Some(label.to_string()),
                    ),
                    None => (said, None, None),
                }
            };
            let recorded = self.store.record_llm_reading(
                &candidate.domain,
                &candidate.channel,
                &note,
                confidence,
                category.as_deref(),
                &reading,
            )?;
            // A raised threat confidence has to be calibrated again before the
            // snapshot is rebuilt, or the gate would compare a stale map.
            if recorded && confidence.is_some() {
                if candidate.channel == "threat" {
                    self.reassess_domain(cfg, &candidate.domain, now);
                }
                changed += 1;
            }
        }
        if changed > 0 {
            self.refresh_snapshot(Utc::now().timestamp());
        }
        Ok((read, changed))
    }

    /// Open an outcome for each new model-only finding and settle the open ones
    /// that independent evidence now decides (see [`crate::store::Outcome`]):
    /// a threat feed, a confirm-only list, a registry takedown or Google Safe
    /// Browsing listing the name confirms it, and a popular or established
    /// name contradicts it (ahead of a confirm-only list or Safe Browsing).
    /// Nothing the model said is evidence
    /// here. With no feeds loaded nothing can be confirmed, and with no
    /// popular list only establishment can contradict.
    ///
    /// A contradicted finding is the AI's own mistake, so with network
    /// evidence on its verdict is sent back to the scan queue at once: it stops
    /// blocking when the snapshot is rebuilt later in this cycle, and the next
    /// classification disputes it as the evidence stage disputes any popular or
    /// established name. The hourly re-check of newly established names would
    /// release it too, up to an hour later. With network evidence off nothing
    /// disputes such a name, so it is left to its verdict as before.
    pub(crate) fn outcome_stage(&self, cfg: &AiSettings, now: i64) -> Result<OutcomeStage> {
        let intel = self.intel.get().map(|intel| intel.index());
        // Outcomes are only settled while every list that settles them is
        // current (see [`crate::intel::Intel::outcome_sources_unhealthy`]):
        // otherwise one kind of outcome stops arriving and the record skews.
        // Findings still open, so the time of each prediction is kept, and a
        // block the AI can see is wrong is still released.
        let held = self.outcomes_held(now);
        // Asked of the feeds themselves: the verdict's listing note is not
        // written with network evidence off.
        // A name a confirm-only list already lists is no prediction either,
        // unless it is popular or established: that contradicts it, as it
        // would after opening, and a confirm-only list must not hide it.
        let mut confirm_listed = HashSet::new();
        if let Some(index) = intel.as_ref() {
            for domain in self.store.unopened_finding_domains()? {
                if index.confirmation(&domain).is_some()
                    && !index.is_popular(&domain)
                    && !self
                        .store
                        .sighting(&domain)?
                        .is_some_and(|seen| seen.established())
                {
                    confirm_listed.insert(domain);
                }
            }
        }
        self.store.open_finding_outcomes(&|domain| {
            confirm_listed.contains(domain)
                || intel
                    .as_ref()
                    .is_some_and(|index| index.attribution(domain).is_some())
        })?;
        self.store.prune_finding_outcomes(now)?;
        let mut stage = OutcomeStage {
            held: held.clone(),
            ..OutcomeStage::default()
        };
        let mut wrong = Vec::new();
        for (domain, _category) in self.store.open_finding_outcomes_list(OUTCOME_BATCH)? {
            let decided = if let Some(found) = intel.as_ref().and_then(|i| i.attribution(&domain)) {
                Some((
                    crate::store::Outcome::Confirmed,
                    format!("{} lists {}", found.feed.source, found.listed_name),
                ))
            } else if intel.as_ref().is_some_and(|i| i.is_popular(&domain)) {
                Some((
                    crate::store::Outcome::Contradicted,
                    "a popular site".to_string(),
                ))
            } else if self
                .store
                .sighting(&domain)?
                .is_some_and(|seen| seen.established())
            {
                Some((
                    crate::store::Outcome::Contradicted,
                    "established on this network".to_string(),
                ))
            } else if let Some(found) = intel.as_ref().and_then(|i| i.confirmation(&domain)) {
                // Only after the contradictions: a confirm-only list never
                // overrules a popular or established name.
                Some((
                    crate::store::Outcome::Confirmed,
                    format!("{} lists {}", found.feed.source, found.listed_name),
                ))
            } else {
                None
            };
            if let Some((outcome, detail)) = decided {
                if held.is_some() {
                    if outcome == crate::store::Outcome::Contradicted {
                        wrong.push(domain);
                    }
                    continue;
                }
                if self
                    .store
                    .decide_finding_outcome(&domain, outcome, &detail)?
                {
                    match outcome {
                        crate::store::Outcome::Confirmed => stage.confirmed += 1,
                        crate::store::Outcome::Contradicted => {
                            stage.contradicted += 1;
                            wrong.push(domain);
                        }
                    }
                }
            }
        }
        if cfg.network_evidence && !wrong.is_empty() {
            stage.released = self.store.requeue_blocking_threat_domains(&wrong)?;
        }
        // Registry takedowns confirm too: a domain its registry or registrar
        // put on hold after the AI saw it active (see
        // [`Self::apply_registry_statuses`]).
        if let Some(age) = self.domain_age.get() {
            let due = self
                .store
                .registry_check_candidates(now, crate::age::LOOKUPS_PER_SCAN)?;
            let active_at: HashMap<String, i64> = due.iter().cloned().collect();
            let statuses =
                age.registry_statuses(cfg, due.into_iter().map(|(domain, _)| domain).collect());
            stage.confirmed +=
                self.apply_registry_statuses(&statuses, &active_at, held.is_some(), now)?;
        }
        // So does Google Safe Browsing listing it after a check saw it
        // unlisted (see [`Self::apply_safe_browsing`]).
        if let Some(safe_browsing) = self.safe_browsing.get() {
            stage.confirmed +=
                self.safe_browsing_stage(safe_browsing, intel.as_deref(), &held, now)?;
        }
        Ok(stage)
    }

    fn threat_audit_stage(
        &self,
        version: Option<&str>,
        queued: &[NewVerdict],
        source: &daygle_dns_authoritative::store::ZoneStore,
        hosted: &HashSet<String>,
        since_epoch: i64,
        now: i64,
    ) -> Result<()> {
        let Some(intel) = self.intel.get() else {
            return Ok(());
        };
        let skipped = queued
            .iter()
            .filter(|row| row.channel == Channel::Threat && row.status == "skipped")
            .map(|row| row.domain.as_str());
        self.store
            .sample_threat_audit(AuditCohort::SkippedThreat, skipped, version, now)?;
        let disputed = queued
            .iter()
            .filter(|row| {
                row.channel == Channel::Threat
                    && row.status == "classified"
                    && row.severity == "disputed"
            })
            .map(|row| row.domain.as_str());
        self.store
            .sample_threat_audit(AuditCohort::DisputedThreat, disputed, version, now)?;
        let day_start = now - now.rem_euclid(86_400);
        let allowed = source
            .recent_allowed_recursive_names(since_epoch.max(day_start), HARVEST_LIMIT)?
            .into_iter()
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
            .filter(|name| is_candidate(name, hosted))
            .collect::<Vec<_>>();
        // The query log establishes that DNS let this request reach
        // recursion. It cannot attribute the request to an AI model version.
        self.store.sample_threat_audit(
            AuditCohort::AllowedRecursive,
            allowed.iter().map(String::as_str),
            None,
            now,
        )?;
        if intel.outcome_sources_unhealthy(now).is_none() {
            self.store.check_threat_audit(&intel.index(), now)?;
        }
        Ok(())
    }

    /// Why outcomes are not settled now, or `None`: a threat feed, a
    /// confirm-only list or the popular list is not current (see
    /// [`crate::intel::Intel::outcome_sources_unhealthy`]), or Google Safe
    /// Browsing has a key but its lists are not current, which would stop
    /// its confirmations while contradictions keep arriving.
    pub(crate) fn outcomes_held(&self, now: i64) -> Option<String> {
        let held = match self.intel.get() {
            Some(intel) => intel.outcome_sources_unhealthy(now),
            None => Some("no threat feeds are configured".to_string()),
        };
        held.or_else(|| {
            let safe_browsing = self.safe_browsing.get()?;
            (safe_browsing.configured() && !safe_browsing.current()).then(|| {
                "Google Safe Browsing's lists are not current (not downloaded yet, or not updated for two days or more)"
                    .to_string()
            })
        })
    }

    /// Check the findings due a Safe Browsing check against Google's lists.
    /// A name the popular list or this network contradicts is left to that
    /// (it is settled as contradicted above, and a listing must not overrule
    /// it). Needs a Tokio runtime to wait on; without one it checks nothing.
    fn safe_browsing_stage(
        &self,
        safe_browsing: &Arc<daygle_dns_policy::safe_browsing::SafeBrowsing>,
        intel: Option<&crate::intel::IntelIndex>,
        held: &Option<String>,
        now: i64,
    ) -> Result<usize> {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return Ok(0);
        };
        // Download the lists even when no DNS group uses them yet.
        {
            let _entered = runtime.enter();
            safe_browsing.start();
        }
        let mut due = Vec::new();
        for (domain, clear_at) in self
            .store
            .safe_browsing_candidates(now, SAFE_BROWSING_PER_SCAN)?
        {
            let contradicted = intel.is_some_and(|i| i.is_popular(&domain))
                || self
                    .store
                    .sighting(&domain)?
                    .is_some_and(|seen| seen.established());
            if !contradicted {
                due.push((domain, clear_at));
            }
        }
        if due.is_empty() {
            return Ok(0);
        }
        let clear_at: HashMap<String, i64> = due.iter().cloned().collect();
        let safe_browsing = Arc::clone(safe_browsing);
        let results = runtime.block_on(async move {
            let mut set = tokio::task::JoinSet::new();
            for (domain, _) in due {
                let safe_browsing = Arc::clone(&safe_browsing);
                set.spawn(async move {
                    let found = safe_browsing.lookup(&domain).await;
                    (domain, found)
                });
            }
            let mut out = Vec::new();
            while let Some(done) = set.join_next().await {
                if let Ok(row) = done {
                    out.push(row);
                }
            }
            out
        });
        self.apply_safe_browsing(&results, &clear_at, held.is_some(), now)
    }

    /// Settle open findings on what Google Safe Browsing said: a listing
    /// confirms a finding only when an earlier check saw the name unlisted
    /// (`clear_at`, the first time it was), so Google listed it after the AI
    /// flagged it. A name already listed at its first check is set aside as
    /// no prediction. No answer ([`Lookup::Unknown`]: no key, lists not
    /// current, a failed request) records nothing, so the check is tried
    /// again next scan. While outcomes are `held`, a listing is recorded as
    /// checked and settles on a later check. Returns how many were confirmed.
    ///
    /// [`Lookup::Unknown`]: daygle_dns_policy::safe_browsing::Lookup::Unknown
    pub(crate) fn apply_safe_browsing(
        &self,
        results: &[(String, daygle_dns_policy::safe_browsing::Lookup)],
        clear_at: &HashMap<String, i64>,
        held: bool,
        now: i64,
    ) -> Result<usize> {
        use daygle_dns_policy::safe_browsing::Lookup;
        let mut confirmed = 0;
        for (domain, found) in results {
            match found {
                Lookup::Unknown => {}
                Lookup::Unlisted => self.store.record_safe_browsing_check(domain, now, true)?,
                Lookup::Listed(threat) => {
                    self.store.record_safe_browsing_check(domain, now, false)?;
                    let threat = safe_browsing_threat(threat);
                    if clear_at.get(domain).copied().unwrap_or(0) == 0 {
                        self.store.exclude_finding_outcome(
                            domain,
                            &format!(
                                "Google Safe Browsing already listed it ({threat}) when first checked"
                            ),
                        )?;
                    } else if !held
                        && self.store.decide_finding_outcome(
                            domain,
                            crate::store::Outcome::Confirmed,
                            &format!("Google Safe Browsing lists it ({threat})"),
                        )?
                    {
                        confirmed += 1;
                    }
                }
            }
        }
        Ok(confirmed)
    }

    /// Settle open findings on what their registries said
    /// ([`daygle_dns_policy::rdap::RegistryStatus`]): a domain put on hold is
    /// taken out of the DNS, which is how registries and registrars take down
    /// abuse, so it confirms the finding. It counts only when an earlier
    /// check saw the domain active (`active_at`, the first time it was): a
    /// domain already on hold at its first check was suspended before the AI
    /// could have predicted it, and is set aside as no prediction. While
    /// outcomes are `held`, a takedown is recorded as checked and settles on a
    /// later check. Returns how many were confirmed.
    pub(crate) fn apply_registry_statuses(
        &self,
        statuses: &[(String, Option<daygle_dns_policy::rdap::RegistryStatus>)],
        active_at: &HashMap<String, i64>,
        held: bool,
        now: i64,
    ) -> Result<usize> {
        use daygle_dns_policy::rdap::RegistryStatus;
        let mut confirmed = 0;
        for (domain, status) in statuses {
            match status {
                None => self.store.record_registry_check(domain, now, false)?,
                Some(RegistryStatus::Active) => {
                    self.store.record_registry_check(domain, now, true)?
                }
                Some(RegistryStatus::Suspended(hold)) => {
                    self.store.record_registry_check(domain, now, false)?;
                    if active_at.get(domain).copied().unwrap_or(0) == 0 {
                        self.store.exclude_finding_outcome(
                            domain,
                            &format!(
                                "its registry already had it on hold ({hold}) when first checked"
                            ),
                        )?;
                    } else if !held
                        && self.store.decide_finding_outcome(
                            domain,
                            crate::store::Outcome::Confirmed,
                            &format!("its registry took it down ({hold})"),
                        )?
                    {
                        confirmed += 1;
                    }
                }
            }
        }
        Ok(confirmed)
    }

    /// Read the pages of domains the categorizer is unsure of (below
    /// [`CATEGORY_PAGE_BELOW`], or no category) and categorize them from
    /// what their page says when it says so more surely. Only ordinary
    /// categories the categorizer knows are taken (see
    /// [`crate::page::classify_category`]); a page reading never makes or
    /// clears a threat, and it is never trained on. Returns `(read, set)`.
    fn category_page_stage(
        &self,
        cfg: &AiSettings,
        now: i64,
        deadline: std::time::Instant,
    ) -> Result<(usize, usize)> {
        if !cfg.fetch_pages || std::time::Instant::now() >= deadline {
            return Ok((0, 0));
        }
        let candidates = self.store.category_page_candidates(
            now,
            CATEGORY_PAGE_BELOW,
            cfg.page_candidates_per_scan.clamp(1, 64),
        )?;
        if candidates.is_empty() {
            return Ok((0, 0));
        }
        let live;
        let reader: &dyn crate::page::PageReader = match self.page_reader.get() {
            Some(reader) => reader.as_ref(),
            None => {
                live = crate::page::PageFetcher::new(
                    std::time::Duration::from_secs(cfg.page_fetch_timeout_secs.clamp(1, 30)),
                    cfg.page_fetch_max_bytes.clamp(16 * 1024, 2 * 1024 * 1024) as usize,
                );
                &live
            }
        };
        let known: HashSet<String> = self.content.categories().into_iter().collect();
        let workers = crate::page::workers().min(candidates.len());
        let chunk = candidates.len().div_ceil(workers);
        let readings: Vec<(String, f32, crate::page::Inspection)> = std::thread::scope(|scope| {
            let handles: Vec<_> = candidates
                .chunks(chunk)
                .map(|part| {
                    scope.spawn(move || {
                        part.iter()
                            .take_while(|_| std::time::Instant::now() < deadline)
                            .map(|(domain, confidence)| {
                                (domain.clone(), *confidence, reader.inspect(domain))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().unwrap_or_default())
                .collect()
        });
        let mut set = 0usize;
        for (domain, confidence, inspection) in &readings {
            let Some((title, text)) = &inspection.page else {
                self.store
                    .record_category_page(domain, &inspection.note, None)?;
                continue;
            };
            if let Err(e) = self.store.save_page_text(domain, title, text) {
                self.log_warn(format!("AI could not keep the text of {domain}: {e}"));
            }
            if crate::page::is_placeholder(title, text) {
                let short = short_title(title);
                let note = format!("page \"{short}\" is a placeholder (default, parked or test page): no category read");
                self.store.record_category_page(domain, &note, None)?;
                continue;
            }
            let reading = crate::page::classify_category(title, text).filter(|r| {
                r.confidence >= cfg.page_confidence_floor
                    && r.confidence > *confidence
                    && !cfg.is_auto_block_category(r.category)
                    && (known.is_empty() || known.contains(r.category))
            });
            let short = short_title(title);
            match reading {
                Some(r) => {
                    let note = format!(
                        "page \"{short}\" reads {} ({:.0}%: {}); the name alone was {:.0}%",
                        r.category,
                        r.confidence * 100.0,
                        r.cues
                            .iter()
                            .take(3)
                            .copied()
                            .collect::<Vec<_>>()
                            .join(", "),
                        confidence * 100.0
                    );
                    if self.store.record_category_page(
                        domain,
                        &note,
                        Some((r.category, r.confidence)),
                    )? {
                        set += 1;
                    }
                }
                None => {
                    let note = format!("page \"{short}\" read, no clearer category");
                    self.store.record_category_page(domain, &note, None)?;
                }
            }
        }
        if set > 0 {
            // Category blocking follows the new labels at once.
            self.refresh_snapshot(Utc::now().timestamp());
        }
        Ok((readings.len(), set))
    }

    /// Read the pages behind confident content labels in a category some
    /// filtering group blocks, and keep a label from blocking when its page
    /// plainly reads as something else ([`crate::page::contradiction`]): the
    /// classifier reads only names and called an image host "dating" at
    /// 99%. A page that agrees, says nothing clear, cannot be fetched (most
    /// ad and tracking hosts serve none) or is a placeholder changes
    /// nothing, so a blocked category keeps its blocks. Known services,
    /// infrastructure and exempt names are not fetched. Returns
    /// `(read, held)`.
    fn category_check_stage(
        &self,
        cfg: &AiSettings,
        now: i64,
        deadline: std::time::Instant,
    ) -> Result<(usize, usize)> {
        if !cfg.fetch_pages || std::time::Instant::now() >= deadline {
            return Ok((0, 0));
        }
        let blocked: Option<Vec<String>> = self.client_groups.get().map(|groups| {
            let groups = groups.load();
            self.content
                .categories()
                .into_iter()
                .filter(|category| groups.blocks_category(category))
                .collect()
        });
        if blocked.as_ref().is_some_and(Vec::is_empty) {
            return Ok((0, 0));
        }
        let candidates = self.store.category_check_candidates(
            now,
            cfg.category_block_floor,
            blocked.as_deref(),
            cfg.page_candidates_per_scan.clamp(1, 64),
        )?;
        let exemptions = self.exemptions.load_full();
        let mut to_read = Vec::new();
        for (domain, category) in candidates {
            if crate::infrastructure::known_category(&domain).is_some()
                || crate::infrastructure::is_infrastructure(&domain)
                || exempt(&domain, &exemptions)
            {
                self.store.record_category_check(
                    &domain,
                    "page not read: a known service, infrastructure or exempt",
                    None,
                    false,
                )?;
            } else {
                to_read.push((domain, category));
            }
        }
        if to_read.is_empty() {
            return Ok((0, 0));
        }
        let live;
        let reader: &dyn crate::page::PageReader = match self.page_reader.get() {
            Some(reader) => reader.as_ref(),
            None => {
                live = crate::page::PageFetcher::new(
                    std::time::Duration::from_secs(cfg.page_fetch_timeout_secs.clamp(1, 30)),
                    cfg.page_fetch_max_bytes.clamp(16 * 1024, 2 * 1024 * 1024) as usize,
                );
                &live
            }
        };
        let workers = crate::page::workers().min(to_read.len());
        let chunk = to_read.len().div_ceil(workers);
        let readings: Vec<(String, String, crate::page::Inspection)> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = to_read
                    .chunks(chunk)
                    .map(|part| {
                        scope.spawn(move || {
                            part.iter()
                                .take_while(|_| std::time::Instant::now() < deadline)
                                .map(|(domain, category)| {
                                    (domain.clone(), category.clone(), reader.inspect(domain))
                                })
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|handle| handle.join().unwrap_or_default())
                    .collect()
            });
        let (mut held, mut confirmed) = (0usize, 0usize);
        for (domain, label, inspection) in &readings {
            let confirm = crate::page::needs_confirmation(label);
            let Some((title, text)) = &inspection.page else {
                let note = if confirm {
                    format!(
                        "{}: {label} does not block until its page or your label confirms it",
                        inspection.note
                    )
                } else {
                    inspection.note.clone()
                };
                self.store
                    .record_category_check(domain, &note, None, false)?;
                continue;
            };
            let short = short_title(title);
            match crate::page::contradiction(label, title, text, cfg.page_confidence_floor) {
                Some(page) => {
                    let note = format!(
                        "page \"{short}\" reads {} ({:.0}%: {}), not {label}: the label does not block until reviewed",
                        page.category,
                        page.confidence * 100.0,
                        page.cues.iter().take(3).copied().collect::<Vec<_>>().join(", "),
                    );
                    if self.store.record_category_check(
                        domain,
                        &note,
                        Some(page.category),
                        false,
                    )? {
                        held += 1;
                    }
                }
                None if confirm && crate::page::confirms(label, title, text) => {
                    let note = format!("page \"{short}\" confirms {label}");
                    if self
                        .store
                        .record_category_check(domain, &note, None, true)?
                    {
                        confirmed += 1;
                    }
                }
                None if confirm => {
                    let note = format!(
                        "page \"{short}\" read, no sign of {label}: it does not block until you confirm it"
                    );
                    self.store
                        .record_category_check(domain, &note, None, false)?;
                }
                None => {
                    let note = format!("page \"{short}\" read, nothing against {label}");
                    self.store
                        .record_category_check(domain, &note, None, false)?;
                }
            }
        }
        if held > 0 || confirmed > 0 {
            self.refresh_snapshot(Utc::now().timestamp());
        }
        Ok((readings.len(), held))
    }

    fn page_discovery_stage(
        &self,
        cfg: &AiSettings,
        deadline: std::time::Instant,
        hosted: &HashSet<String>,
    ) -> Result<()> {
        if !cfg.fetch_pages || !cfg.monitor_page_discovery || std::time::Instant::now() >= deadline
        {
            return Ok(());
        }
        let limit = crate::page::workers().min(cfg.page_candidates_per_scan as usize);
        if limit == 0 {
            return Ok(());
        }
        let now = Utc::now().timestamp();
        let exemptions = self.store.allow_overrides()?;
        let uncertain = self.store.page_discovery_candidates(
            now,
            cfg.confidence_floor,
            cfg.max_domains_per_scan as usize,
            cfg.fusion,
        )?;
        let intel = self
            .intel
            .get()
            .map(|intel| intel.index())
            .unwrap_or_default();
        let eligible = |domain: &str| is_candidate(domain, hosted) && !exempt(domain, &exemptions);
        // A hostname under a popular or established site goes only to the
        // monitor-only hacked-subdomain step below: read here first, it would
        // be saved as an ordinary finding that may block.
        let ordinary = |domain: &String| !self.under_trusted_parent(domain, &intel);
        let mut roots = HashSet::new();
        let mut new = self
            .store
            .new_dns_discovery_candidates(now, cfg.max_domains_per_scan as usize)?
            .into_iter()
            .filter(|domain| {
                eligible(domain) && !intel.is_popular(domain) && intel.label_for(domain).is_none()
            })
            .filter(ordinary)
            .filter(|domain| roots.insert(crate::assessment::registrable(domain)))
            .take(limit);
        let mut candidates: Vec<_> = new.by_ref().take(limit.div_ceil(2)).collect();
        let mut selected: HashSet<_> = candidates.iter().cloned().collect();
        candidates.extend(
            uncertain
                .into_iter()
                .filter(ordinary)
                .filter(|domain| eligible(domain) && selected.insert(domain.clone()))
                .take(limit - candidates.len()),
        );
        candidates.extend(
            new.filter(|domain| selected.insert(domain.clone()))
                .take(limit - candidates.len()),
        );
        let live = crate::page::PageFetcher::new(
            std::time::Duration::from_secs(cfg.page_fetch_timeout_secs.clamp(1, 30)),
            cfg.page_fetch_max_bytes.clamp(16 * 1024, 2 * 1024 * 1024) as usize,
        );
        let reader: &dyn crate::page::PageReader = self
            .page_reader
            .get()
            .map_or(&live as &dyn crate::page::PageReader, |reader| {
                reader.as_ref()
            });
        let scoring_version = self.page_scoring_version(cfg);
        let readings = std::thread::scope(|scope| {
            let handles: Vec<_> = candidates
                .into_iter()
                .take_while(|_| std::time::Instant::now() < deadline)
                .map(|domain| {
                    scope.spawn(move || {
                        let reading =
                            reader.inspect_for_discovery(&domain, cfg.page_confidence_floor);
                        (domain, reading)
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|handle| handle.join().ok())
                .collect::<Vec<_>>()
        });
        // Whether a finding here may block (hacked-subdomain findings below
        // never do).
        let enforceable = cfg.enforce_page_discovery
            && readings
                .iter()
                .any(|(_, reading)| reading.enforcement_eligible);
        for (domain, reading) in readings {
            self.store.save_page_discovery(
                &domain,
                &reading,
                Utc::now().timestamp(),
                &scoring_version,
            )?;
        }
        if enforceable {
            self.refresh_snapshot(Utc::now().timestamp());
        }
        self.trusted_parent_discovery(cfg, deadline, &eligible, &intel, reader, &scoring_version)?;
        Ok(())
    }

    /// Whether `domain` is a hostname of its own (not the site's name or its
    /// `www`), not established here, under a site that is popular or
    /// established on this network: the hostnames page discovery leaves to
    /// [`Self::trusted_parent_discovery`]. A failed history read counts as no.
    fn under_trusted_parent(&self, domain: &str, intel: &crate::intel::IntelIndex) -> bool {
        let site = crate::assessment::registrable(domain);
        if domain == site || domain == format!("www.{site}") {
            return false;
        }
        let established =
            |name: &str| matches!(self.store.sighting(name), Ok(Some(seen)) if seen.established());
        !established(domain) && (intel.is_popular(domain) || established(&site))
    }

    /// Look for phishing on new hostnames under sites that are popular or
    /// established on this network (a hacked or taken-over subdomain), which
    /// the name model cannot see and the rest of page discovery skips. Monitor
    /// only: a finding is recorded and shown, never blocked, never counted
    /// toward the page source's authority and never trained on.
    ///
    /// Every rule is required:
    /// * the exact hostname, never the site's own name or its `www`;
    /// * the hostname first seen on this network in the last week and not
    ///   established, while its registered domain is popular or established;
    /// * the page passes the strongest page rule: a brand's sign-in title on a
    ///   site that is not that brand's, a password form, and a demand to
    ///   confirm the password under threat of suspension
    ///   ([`crate::page::DiscoveryReading::enforcement_eligible`]);
    /// * no redirect to another site (the same flag), and the page served from
    ///   the hostname itself.
    ///
    /// At most [`TRUSTED_PARENT_PER_SCAN`] hostnames a scan, one per site, in
    /// whatever time the page stages left.
    fn trusted_parent_discovery(
        &self,
        cfg: &AiSettings,
        deadline: std::time::Instant,
        eligible: &dyn Fn(&str) -> bool,
        intel: &crate::intel::IntelIndex,
        reader: &dyn crate::page::PageReader,
        scoring_version: &str,
    ) -> Result<()> {
        let now = Utc::now().timestamp();
        let mut sites = HashSet::new();
        let mut chosen = Vec::new();
        for domain in self
            .store
            .trusted_parent_candidates(now, cfg.max_domains_per_scan as usize)?
        {
            if chosen.len() >= TRUSTED_PARENT_PER_SCAN {
                break;
            }
            let site = crate::assessment::registrable(&domain);
            if !eligible(&domain)
                || intel.label_for(&domain).is_some()
                || !self.under_trusted_parent(&domain, intel)
            {
                continue;
            }
            if sites.insert(site) {
                chosen.push(domain);
            }
        }
        for domain in chosen {
            if std::time::Instant::now() >= deadline {
                break;
            }
            let reading = reader.inspect_for_discovery(&domain, cfg.page_confidence_floor);
            let finding = reading.enforcement_eligible
                && reading.final_host.as_deref() == Some(domain.as_str());
            let reading = if finding {
                self.log_warn(format!(
                    "AI found a possible hacked subdomain: {domain} ({}). It is not blocked; see AI -> Tuning",
                    reading.evidence
                ));
                reading
            } else {
                crate::page::DiscoveryReading {
                    final_host: reading.final_host,
                    category: None,
                    confidence: None,
                    enforcement_eligible: false,
                    evidence: "no hacked-subdomain finding: the page did not meet every rule"
                        .to_string(),
                }
            };
            self.store
                .save_trusted_parent_discovery(&domain, &reading, now, scoring_version)?;
        }
        Ok(())
    }

    /// Fetch and read the page behind each new threat candidate, recording
    /// what it says. `ai.page_rule` decides whether the reading may move the
    /// verdict's confidence; with the default `evidence` it never does.
    fn page_stage(
        &self,
        cfg: &AiSettings,
        now: i64,
        deadline: std::time::Instant,
    ) -> Result<usize> {
        if !cfg.fetch_pages {
            return Ok(0);
        }
        let candidates = self.store.page_fetch_candidates(
            now,
            cfg.confidence_floor,
            cfg.page_candidates_per_scan.clamp(1, 64),
        )?;
        if candidates.is_empty() {
            return Ok(0);
        }
        let live;
        let reader: &dyn crate::page::PageReader = match self.page_reader.get() {
            Some(reader) => reader.as_ref(),
            None => {
                live = crate::page::PageFetcher::new(
                    std::time::Duration::from_secs(cfg.page_fetch_timeout_secs.clamp(1, 30)),
                    cfg.page_fetch_max_bytes.clamp(16 * 1024, 2 * 1024 * 1024) as usize,
                );
                &live
            }
        };
        // The stage shares the scan cycle, so it gets a wall-clock budget: a
        // batch of slow sites (each trying HTTPS, HTTP and redirects) must
        // not hold up classification. A candidate not reached stays unread
        // and is picked up next cycle.
        let workers = crate::page::workers().min(candidates.len());
        let chunk = candidates.len().div_ceil(workers);
        let readings: Vec<(String, f32, crate::page::Inspection)> = std::thread::scope(|scope| {
            let handles: Vec<_> = candidates
                .chunks(chunk)
                .map(|part| {
                    scope.spawn(move || {
                        part.iter()
                            .take_while(|_| std::time::Instant::now() < deadline)
                            .map(|(domain, confidence)| {
                                (domain.clone(), *confidence, reader.inspect(domain))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().unwrap_or_default())
                .collect()
        });
        let mut recorded = 0usize;
        let mut adjusted = 0usize;
        for (domain, confidence, inspection) in &readings {
            // Keep what the page said for the page-text model, and let the
            // model refine the phrase table's reading (it can only add or
            // strengthen a threat reading).
            let mut reading = inspection.reading.clone();
            let mut model_note = None;
            if let Some((title, text)) = &inspection.page {
                if let Err(e) = self.store.save_page_text(domain, title, text) {
                    self.log_warn(format!("AI could not keep the text of {domain}: {e}"));
                }
                if let Some(model) = self.page_model.get() {
                    (reading, model_note) = model.refine(reading, title, text);
                }
            }
            let inspection = &crate::page::Inspection {
                note: match model_note {
                    Some(note) => format!("{} ({note})", inspection.note),
                    None => inspection.note.clone(),
                },
                reading,
                page: None,
            };
            let changed = crate::page::adjust_confidence(
                cfg.page_rule,
                *confidence,
                inspection.reading.as_ref(),
                // Only the block list marks agreement.
                |label| cfg.is_auto_block_category(label),
                cfg.page_confidence_floor,
            );
            let note = match changed {
                Some(new) => format!(
                    "{} - confidence now {:.0}% by ai.page_rule",
                    inspection.note,
                    new * 100.0
                ),
                None => inspection.note.clone(),
            };
            if let Some(new) = changed {
                self.store
                    .record_page_adjustment(domain, cfg.page_rule, *confidence, new)?;
            }
            self.store
                .record_page_reading(domain, &note, changed, inspection.reading.as_ref())?;
            // The reading changed the confidence: recompute the calibrated
            // score so the gate compares the confidence that is stored now.
            if changed.is_some() {
                self.reassess_domain(cfg, domain, now);
            }
            if changed.is_some() {
                adjusted += 1;
            }
            recorded += 1;
        }
        if adjusted > 0 {
            // A page decision moves what blocks and what the exports list.
            self.refresh_snapshot(Utc::now().timestamp());
            self.log_info(format!(
                "AI adjusted {adjusted} threat verdict(s) from their page content"
            ));
        }
        Ok(recorded)
    }

    /// Classify every pending `(domain, channel)` pair on up to `workers`
    /// threads, keeping their order: result `i` is always pair `i`'s, so a
    /// chunked worker can never shift one domain's verdict onto another. Each
    /// pair goes to its own channel's backend.
    pub(crate) fn classify_all(
        &self,
        pending: &[(String, Channel)],
        workers: u32,
    ) -> Vec<Option<Verdict>> {
        let classify_part = |part: &[(String, Channel)]| -> Vec<Option<Verdict>> {
            part.iter()
                .map(|(domain, channel)| {
                    let backend: &dyn DomainClassifier = match channel {
                        Channel::Content => self.content.as_ref(),
                        Channel::Threat => self.threat.as_ref(),
                    };
                    backend.classify(&ClassificationInput::domain_only(domain.clone()))
                })
                .collect()
        };
        let workers = (workers.clamp(1, 32) as usize).min(pending.len().max(1));
        if workers == 1 {
            return classify_part(pending);
        }
        let chunk = pending.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let handles: Vec<_> = pending
                .chunks(chunk)
                .map(|part| (part.len(), scope.spawn(move || classify_part(part))))
                .collect();
            handles
                .into_iter()
                .flat_map(|(len, h)| {
                    // A worker that panicked yields "no verdict" for each of
                    // its domains. Dropping its results instead shifted every
                    // later verdict onto the wrong domain.
                    h.join().unwrap_or_else(|_| {
                        self.log_warn(format!(
                            "AI classifier panicked; {len} domain(s) left without a verdict"
                        ));
                        vec![None; len]
                    })
                })
                .collect()
        })
    }

    /// Both channels' pipelines, for the status endpoint: the bare name when
    /// they run the same pipeline, else one per channel (e.g. `fasttext
    /// (categories) / fasttext+minilm-onnx (threats)`).
    pub fn backend_name(&self) -> String {
        let (content, threat) = (self.content.name(), self.threat.name());
        if content == threat {
            content.to_string()
        } else {
            format!("{content} (categories) / {threat} (threats)")
        }
    }

    /// The content-categorization pipeline actually running.
    pub fn content_backend_name(&self) -> String {
        self.content.name()
    }

    /// The threat-detection pipeline actually running (verifier included).
    pub fn threat_backend_name(&self) -> String {
        self.threat.name()
    }

    /// Every label either channel can emit, for console pickers (the verdict
    /// page filters content labels, the auto-block list offers threat ones).
    pub fn categories(&self) -> Vec<String> {
        let mut all: Vec<String> = self
            .content
            .categories()
            .into_iter()
            .chain(self.threat.categories())
            .collect();
        all.sort();
        all.dedup();
        all
    }

    /// The domains that qualify for auto-blocking right now: fresh verdicts
    /// at or above the block threshold, and not exempted by an allow override
    /// on the domain or any parent domain, carrying an auto-block label.
    /// In enforce mode these are blocked; in train mode they are what would
    /// be.
    pub fn eligible_blocks(&self, cfg: &AiSettings, now: i64) -> Result<BlockSnapshot> {
        self.blocks_with(cfg, now, &self.store.allow_overrides()?, false)
    }

    fn shadow_ready(
        &self,
        cfg: &AiSettings,
        version: Option<&str>,
        source: crate::authority::Source,
    ) -> bool {
        !cfg.authority.require_live_shadow
            || source == crate::authority::Source::Feed
            || self.shadow_policy.load().as_deref().is_some_and(|policy| {
                Some(policy.version.as_str()) == version && policy.observed_source(source)
            })
    }

    fn blocks_with(
        &self,
        cfg: &AiSettings,
        now: i64,
        overrides: &ExemptionSnapshot,
        shadow: bool,
    ) -> Result<BlockSnapshot> {
        let mut eligible = BlockSnapshot::new();
        // Graduated authority (off by default): with it on, a finding from a
        // source at `monitor` or `propose` is recorded and listed but never
        // reaches the block snapshot. A source is demoted here automatically
        // when its measured false-positive share passes the configured limit.
        let decisions = if cfg.authority.enabled && !shadow {
            match self.authority_decisions(cfg) {
                Ok(decisions) => decisions,
                Err(e) => {
                    // Fail closed: a broken measurement must not grant
                    // authority nobody measured.
                    self.log_warn(format!(
                        "AI could not measure enforcement authority ({e}); holding findings to monitor"
                    ));
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        // The label list is what separates a threat from an ordinary
        // category, so it gates blocking too.
        let backend = self.threat.name();
        let version = (cfg.authority.enabled && cfg.authority.advancement)
            .then(|| self.verdict_scoring_version(cfg));
        let binary_model = crate::backend::supports_binary_blocking(&backend);
        for candidate in self
            .store
            .fresh_blocked(now, cfg.block_threshold, cfg.fusion)?
        {
            let source = crate::authority::Source::of(&candidate.source);
            if cfg.authority.enabled {
                if version
                    .as_ref()
                    .is_some_and(|current| current != &candidate.finding_version)
                {
                    continue;
                }
                let may_block = crate::authority::decision_for(&decisions, source)
                    .is_some_and(|decision| decision.may_block());
                if !shadow && !(may_block && self.shadow_ready(cfg, version.as_deref(), source)) {
                    continue;
                }
            }
            let included = if candidate.category == crate::backend::BINARY_THREAT_LABEL {
                binary_model
                    && crate::backend::supports_binary_blocking(&candidate.backend)
                    && cfg.label_role(&candidate.category)
                        != daygle_dns_core::config::LabelRole::Suppressed
            } else {
                cfg.is_auto_block_category(&candidate.category)
            };
            if included && !exempt(&candidate.domain, overrides) {
                eligible.insert(
                    candidate.domain,
                    ActiveBlock {
                        category: candidate.category,
                        expires_at: candidate.expires_at,
                        exact_host: false,
                        source: Some(source),
                    },
                );
            }
        }
        // The operator's own threat labels: they block whatever the model's
        // confidence, and never expire. Exemptions still win, and unticking
        // the label stops them too.
        for (domain, category) in self.store.operator_threats()? {
            if cfg.is_auto_block_category(&category) && !exempt(&domain, overrides) {
                eligible.insert(
                    domain,
                    ActiveBlock {
                        category,
                        expires_at: i64::MAX,
                        exact_host: false,
                        source: None,
                    },
                );
            }
        }
        // Page findings go through the same snapshot, cap and exemptions as
        // model findings. Graduated authority treats them as automated findings.
        // A page finding is independent of the model's enabled threat families:
        // the page itself is the evidence, so it may enforce while no family is
        // listed. The operator's explicit switches (fetch, monitor, enforce),
        // per-domain exemptions and the authority stage still bound it, and a
        // family they suppressed globally is skipped below.
        let page_source = if cfg.authority.advancement {
            crate::authority::Source::Page
        } else {
            crate::authority::Source::Model
        };
        let automated_may_block = shadow
            || !cfg.authority.enabled
            || crate::authority::decision_for(&decisions, page_source)
                .is_some_and(|decision| decision.may_block());
        if let Some(intel) = self.intel.get().filter(|_| {
            cfg.fetch_pages
                && cfg.monitor_page_discovery
                && cfg.enforce_page_discovery
                && cfg.page_rule != daygle_dns_core::config::PageRule::Evidence
                && automated_may_block
                && (shadow || self.shadow_ready(cfg, version.as_deref(), page_source))
                && self.settings.load().enforce_page_discovery
        }) {
            let intel = intel.index();
            let calibration = self.calibration_in_force();
            let weights = self.weights.load_full();
            let page_version = version.as_ref().map(|_| self.page_scoring_version(cfg));
            for (domain, expires_at) in self.store.page_discovery_blocks(
                now,
                cfg.block_threshold,
                page_version.as_deref(),
            )? {
                if eligible.contains_key(&domain)
                    || exempt(&domain, overrides)
                    || intel.is_popular(&domain)
                    || self
                        .store
                        .sighting(&domain)?
                        .is_some_and(|s| s.established())
                {
                    continue;
                }
                let Some(report) = self.store.page_discovery(&domain, now)? else {
                    continue;
                };
                if cfg.label_role(report.reading.category.as_deref().unwrap_or("phishing"))
                    == daygle_dns_core::config::LabelRole::Suppressed
                {
                    // An explicit global suppression outranks a page finding.
                    continue;
                }
                let block_category = report
                    .reading
                    .category
                    .clone()
                    .unwrap_or_else(|| "phishing".to_string());
                let Some(page) = report.observation() else {
                    continue;
                };
                let confidence = page.value.unwrap_or_default();
                let observations = self
                    .store
                    .observations(&domain, "threat")?
                    .map_or_else(Vec::new, |(_, observations)| observations);
                let fused = fusion::fuse_page_discovery(&observations, &weights, page);
                let gate = assessment::score_of_record(
                    cfg.fusion,
                    confidence,
                    Some(&fused),
                    calibration.as_ref().as_ref(),
                );
                if gate.gate().min(confidence)
                    < cfg
                        .block_threshold
                        .max(crate::page::DISCOVERY_ENFORCEMENT_FLOOR)
                {
                    continue;
                }
                eligible.insert(
                    domain,
                    ActiveBlock {
                        category: block_category,
                        expires_at,
                        exact_host: true,
                        source: Some(page_source),
                    },
                );
            }
        }
        Ok(eligible)
    }

    fn category_version(&self) -> String {
        let digest = self.content_digest.get().map(|digest| digest.load_full());
        format!(
            "{}:{}",
            self.content.name(),
            digest.as_deref().map(String::as_str).unwrap_or("builtin")
        )
    }

    fn validate_categories(&self, cfg: &AiSettings) -> Result<()> {
        let path = &cfg.authority.category_validation_path;
        if path.is_empty() {
            self.category_validation.store(None);
            return Ok(());
        }
        let text = crate::category_validation::read_holdout(path)?;
        let digest = crate::category_validation::fingerprint(&text);
        let version = self.category_version();
        let previous = self.category_validation.load();
        if previous.as_deref().is_some_and(|state| {
            state.path == *path
                && state.version == version
                && state.digest == digest
                && state.matches_floors(cfg)
        }) {
            return Ok(());
        }
        let validation = crate::category_validation::evaluate(
            &text,
            digest,
            version,
            cfg,
            self.content.as_ref(),
        )?;
        if validation.version == self.category_version() {
            self.category_validation.store(Some(Arc::new(validation)));
        } else {
            self.category_validation.store(None);
        }
        Ok(())
    }

    pub(crate) fn category_validation_report(&self, cfg: &AiSettings) -> serde_json::Value {
        if cfg.authority.category_validation_path.is_empty() {
            return serde_json::Value::Null;
        }
        self.category_validation
            .load()
            .as_deref()
            .filter(|state| {
                state.path == cfg.authority.category_validation_path
                    && state.version == self.category_version()
                    && state.matches_floors(cfg)
            })
            .map_or_else(
                || serde_json::json!({"waiting": true}),
                |state| state.report(cfg),
            )
    }

    /// Domain -> category, for per-group category blocking.
    ///
    /// A threat label (the built-in families, unless removed, plus the ones
    /// the operator listed)
    /// gets here only on the threat channel's terms - a verdict at or above
    /// `block_threshold` that the verifier did not dispute - whatever the
    /// mode: blocking a category is the operator's rule. The categorizer's
    /// own guess at such a label is left out: it has only the low
    /// categorization floor to clear, and a group blocking "malware" then
    /// blocked Windows Update on a 77% guess. Any other label counts only at
    /// `category_block_floor` or above: below it, a group blocking "adult"
    /// cut off Netflix's video servers and a camera's live view on 20%
    /// guesses. A label the operator set by hand stands.
    fn categories_with(
        &self,
        cfg: &AiSettings,
        now: i64,
        overrides: &ExemptionSnapshot,
        blocks: &BlockSnapshot,
        shadow: bool,
    ) -> Result<CategorySnapshot> {
        let relabels = self.store.category_overrides()?;
        let mut snapshot = CategorySnapshot::new();
        let validation = self.category_validation.load();
        let strict = !shadow && !cfg.authority.category_validation_path.is_empty();
        let version = strict.then(|| self.category_version());
        let backend = strict.then(|| self.content.name());
        for candidate in self.store.fresh_categories(now, cfg.category_block_floor)? {
            let crate::store::CategoryCandidate {
                domain,
                category,
                expires_at,
                backend: row_backend,
                version: row_version,
                page_disputed,
                page_confirmed,
            } = candidate;
            if exempt(&domain, overrides) {
                continue;
            }
            // Infrastructure keeps the model's label on screen but never
            // blocks by it (see `infrastructure`); a relabel still does. A
            // known service carries its right label, which blocks like a
            // relabel.
            let infrastructure = crate::infrastructure::is_infrastructure(&domain);
            let known = crate::infrastructure::known_category(&domain);
            // A label the domain's own page contradicts shows but does not
            // block (see `category_check_stage`).
            // A catch-all label blocks only once something independent of
            // the name model agrees (see `page::CONFIRM_BEFORE_BLOCK`).
            let unconfirmed = crate::page::needs_confirmation(&category)
                && !page_confirmed
                && !matches!(row_backend.as_str(), "llm" | "page");
            let can_block = relabels.contains_key(&domain)
                || known.is_some()
                || (!infrastructure
                    && !page_disputed
                    && !unconfirmed
                    && (!strict
                        || validation.as_deref().is_some_and(|state| {
                            state.path == cfg.authority.category_validation_path
                                && state.matches_floors(cfg)
                                && Some(state.version.as_str()) == version.as_deref()
                                && Some(row_version.as_str()) == version.as_deref()
                                && Some(row_backend.as_str()) == backend.as_deref()
                                && state.allows(&category, cfg)
                        })));
            let category = match (relabels.get(&domain), known) {
                (Some(relabel), _) => relabel.clone(),
                (None, Some(known)) => known.to_string(),
                (None, None) if cfg.is_auto_block_category(&category) => continue,
                (None, None) => category,
            };
            snapshot.insert(
                domain,
                ActiveCategory {
                    category,
                    expires_at,
                    can_block,
                },
            );
        }
        for (domain, block) in blocks {
            if block.exact_host
                || block.category == crate::backend::BINARY_THREAT_LABEL
                || relabels.contains_key(domain)
            {
                continue;
            }
            snapshot.insert(
                domain.clone(),
                ActiveCategory {
                    category: block.category.clone(),
                    expires_at: block.expires_at,
                    can_block: true,
                },
            );
        }
        for (domain, category) in &relabels {
            if exempt(domain, overrides) {
                continue;
            }
            snapshot
                .entry(domain.clone())
                .or_insert_with(|| ActiveCategory {
                    category: category.clone(),
                    expires_at: i64::MAX,
                    can_block: true,
                });
        }
        Ok(snapshot)
    }

    fn build_shadow_policy(
        &self,
        cfg: &AiSettings,
        now: i64,
        overrides: &ExemptionSnapshot,
    ) -> Result<Option<crate::shadow::ShadowPolicy>> {
        if !cfg.enabled || !cfg.autonomy || !crate::shadow::enabled(cfg) {
            return Ok(None);
        }
        let version = self.verdict_scoring_version(cfg);
        let blocks = self.blocks_with(cfg, now, overrides, true)?;
        let categories = self.categories_with(cfg, now, overrides, &blocks, true)?;
        let counts = self
            .shadow_policy
            .load()
            .as_deref()
            .filter(|previous| previous.version == version)
            .map(|previous| previous.counts.clone())
            .unwrap_or_default();
        Ok(Some(crate::shadow::ShadowPolicy {
            version,
            blocks,
            categories,
            counts,
        }))
    }

    /// Force-swap the block snapshot from the current store contents. Used
    /// by the scanner after each cycle and by operators after an override
    /// or settings change. The plugin applies the effective mode per client.
    pub fn refresh_snapshot(&self, now: i64) {
        let _publishing = self.publishing.lock().unwrap_or_else(|e| e.into_inner());
        // Read live settings under the publication lock so a scan cannot
        // replace a newer snapshot with one built under its old settings.
        let settings = self.settings.load();
        let cfg = settings.as_ref();
        // One read of the exemptions serves the snapshots and the plugin.
        let overrides = match self.store.allow_overrides() {
            Ok(overrides) => overrides,
            Err(e) => {
                // Keep everything previously published rather than drop
                // exemptions (or blocks) over a transient store error.
                self.log_warn(format!("AI snapshot refresh failed: {e}"));
                return;
            }
        };
        // Exemptions go out before either snapshot: a newly exempted domain
        // must never meet a block or category snapshot that still matches it
        // without the exemption that clears it, and a failed block query
        // below must not keep the new exemptions from the plugin.
        let mut overrides = overrides;
        overrides.extend(self.own_hosts.load().iter().cloned());
        let overrides = Arc::new(overrides);
        self.exemptions.store(overrides.clone());
        if self.scoring_staged.load(Ordering::Acquire) {
            return;
        }
        // The eligible threats, read once: both snapshots are built from them.
        let eligible = match self.blocks_with(cfg, now, &overrides, false) {
            Ok(eligible) => eligible,
            Err(e) => {
                // Keep the previous snapshots rather than dropping every
                // block over a transient store error.
                self.log_warn(format!("AI snapshot refresh failed: {e}"));
                return;
            }
        };
        match self.categories_with(cfg, now, &overrides, &eligible, false) {
            Ok(categories) => self.categories.store(Arc::new(categories)),
            Err(e) => self.log_warn(format!("AI category snapshot refresh failed: {e}")),
        }
        // The proposed policy has the same evidence, exemptions and category
        // rules. It asks what could block if source authority were granted,
        // before admitting entries under the live per-refresh cap.
        match self.build_shadow_policy(cfg, now, &overrides) {
            Ok(policy) => self.shadow_policy.store(policy.map(Arc::new)),
            Err(error) => {
                self.shadow_policy.store(None);
                self.log_warn(format!("AI shadow snapshot refresh failed: {error}"));
            }
        }
        // Compare against the policy snapshot in both modes: it is what
        // enforcing groups already apply under a global Train mode, so a
        // switch to global Enforce must not count those blocks as new and
        // let the cap below drop them.
        let previous = self.policy_blocks.load();
        // After a restart nothing is published yet: go by the blocks that
        // were in force before it, or the cap would drop all but the first
        // of them until the next refreshes.
        let primed = self.primed.swap(true, std::sync::atomic::Ordering::Relaxed);
        let restored = match primed {
            true => HashSet::new(),
            false => self.store.published_blocks().unwrap_or_else(|e| {
                self.log_warn(format!("AI could not read its published blocks: {e}"));
                HashSet::new()
            }),
        };
        let is_new = |domain: &str| !previous.contains_key(domain) && !restored.contains(domain);
        // Safety rail: a broken model (or a tagger change) that suddenly
        // calls half the network a threat must not black it out in one
        // refresh. Domains already blocked stay blocked; only the new ones
        // are held back, in alphabetical order, and the next refresh admits the
        // rest once the operator has had a chance to look.
        let mut snapshot = eligible;
        let fresh: Vec<String> = snapshot
            .keys()
            .filter(|domain| is_new(domain))
            .cloned()
            .collect();
        let mut withheld = 0usize;
        let limit = effective_new_block_limit(cfg);
        if fresh.len() > limit {
            let mut overflow = fresh;
            overflow.sort();
            withheld = overflow.len() - limit;
            for domain in overflow.iter().skip(limit) {
                snapshot.remove(domain);
            }
        }
        let mut added: Vec<(&String, &ActiveBlock)> = snapshot
            .iter()
            .filter(|(domain, _)| is_new(domain))
            .collect();
        if primed && cfg.mode == AiMode::Enforce && !added.is_empty() {
            added.sort_by_key(|(domain, _)| *domain);
            let list: Vec<String> = added
                .iter()
                .take(10)
                .map(|(domain, block)| format!("{domain} ({})", block.category))
                .collect();
            let more = added.len().saturating_sub(list.len());
            daygle_dns_core::alerts::raise(
                daygle_dns_core::alerts::AlertKind::AiBlocks,
                format!("ai-blocks:{now}"),
                if withheld > 0 {
                    format!(
                        "The AI blocked {} new domain{} ({} more held back)",
                        added.len(),
                        if added.len() == 1 { "" } else { "s" },
                        withheld
                    )
                } else {
                    format!(
                        "The AI blocked {} new domain{}",
                        added.len(),
                        if added.len() == 1 { "" } else { "s" }
                    )
                },
                format!(
                    "The AI scanner started blocking: {}{}. Review them under AI -> Threats, \
                     and exempt any that should stay reachable.{}",
                    list.join(", "),
                    if more > 0 {
                        format!(" and {more} more")
                    } else {
                        String::new()
                    },
                    if withheld > 0 {
                        format!(
                            " {withheld} more new domains were held back by the per-cycle limit \
                             and will be reconsidered on the next scan."
                        )
                    } else {
                        String::new()
                    }
                ),
            );
        }
        let changed = previous.len() != snapshot.len()
            || snapshot.keys().any(|domain| !previous.contains_key(domain));
        if changed || !primed {
            if let Err(e) = self
                .store
                .save_published_blocks(snapshot.keys().map(String::as_str).collect())
            {
                self.log_warn(format!("AI could not record its published blocks: {e}"));
            }
        }
        let snapshot = Arc::new(snapshot);
        self.policy_blocks.store(snapshot.clone());
        self.snapshot.store(if cfg.mode == AiMode::Enforce {
            snapshot
        } else {
            Arc::default()
        });
    }

    pub(crate) fn stage_scoring(&self, staged: bool) {
        let _publishing = self.publishing.lock().unwrap_or_else(|e| e.into_inner());
        if staged && !self.scoring_staged.load(Ordering::Acquire) {
            self.staged_since
                .store(Utc::now().timestamp(), Ordering::Release);
        }
        self.scoring_staged.store(staged, Ordering::Release);
    }

    /// Whether scoring has been held staged for longer than a change takes.
    /// A change that could not be fully undone leaves it staged: the scanner
    /// then classifies nothing and the block snapshot (with every "not a
    /// threat" mark made since) is frozen until a restart, which fails safe
    /// but silently. Raise it so the operator knows.
    pub fn scoring_held(&self, now: i64) -> bool {
        self.scoring_staged.load(Ordering::Acquire)
            && now - self.staged_since.load(Ordering::Acquire) >= SCORING_HELD_SECS
    }

    /// Alert when the AI's own track record needs the operator:
    ///
    /// * its accuracy is confidently low: at least [`LOW_ACCURACY_MIN`]
    ///   findings checked, and even the top of the 95% range on the share
    ///   confirmed is below [`LOW_ACCURACY_CEILING`];
    /// * with earned authority on, the model has stayed at monitor for
    ///   [`STALLED_AUTHORITY_SECS`], so its own findings still block nothing.
    ///
    /// Each alert is raised once a spell and resolved when it ends; the state
    /// is kept in the store, so a restart does not send it again.
    pub(crate) fn autonomy_health_stage(&self, cfg: &AiSettings, now: i64) -> Result<()> {
        let counts = self.store.finding_outcomes(now)?;
        let low = counts.decided() >= LOW_ACCURACY_MIN
            && counts
                .accuracy()
                .is_some_and(|(_, _, high)| high < LOW_ACCURACY_CEILING);
        self.alert_once(LOW_ACCURACY_ALERT, low, || {
            let (estimate, low, high) = counts.accuracy().unwrap_or_default();
            (
                "AI accuracy has fallen".to_string(),
                format!(
                    "Of {} of its own findings checked against independent evidence (threat feeds, registry takedowns, Google Safe Browsing) in the \
                     last {} days, only {:.0}% were confirmed (95% range {:.0}%-{:.0}%), and {} were \
                     contradicted. Its blocking authority is taken away automatically when contradictions \
                     pass the limit. Review its recent findings under AI -> Threats and its record under \
                     AI -> Tuning.",
                    counts.decided(),
                    crate::store::OUTCOME_WINDOW_SECS / 86_400,
                    estimate * 100.0,
                    low * 100.0,
                    high * 100.0,
                    counts.contradicted
                ),
            )
        })?;

        let model = if cfg.authority.enabled && cfg.authority.advancement {
            self.authority_decisions(cfg)?
                .into_iter()
                .find(|decision| decision.source == crate::authority::Source::Model)
        } else {
            None
        };
        let at_monitor = model.as_ref().is_some_and(|decision| {
            decision.effective == daygle_dns_core::config::AuthorityStage::Monitor
                && decision.configured != daygle_dns_core::config::AuthorityStage::Monitor
        });
        let since = self
            .store
            .meta(MONITOR_SINCE_KEY)?
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|since| *since > 0);
        let since = match (at_monitor, since) {
            (true, Some(since)) => Some(since),
            (true, None) => {
                self.store.set_meta(MONITOR_SINCE_KEY, &now.to_string())?;
                Some(now)
            }
            (false, Some(_)) => {
                self.store.set_meta(MONITOR_SINCE_KEY, "0")?;
                None
            }
            (false, None) => None,
        };
        let stalled = since.is_some_and(|since| now - since >= STALLED_AUTHORITY_SECS);
        self.alert_once(STALLED_AUTHORITY_ALERT, stalled, || {
            let reason = model
                .as_ref()
                .map_or("", |decision| decision.reason.as_str());
            (
                "AI has not earned blocking authority".to_string(),
                stalled_authority_message(reason),
            )
        })?;
        Ok(())
    }

    /// Raise `key` once when `condition` starts to hold, and resolve it when it
    /// stops. Whether it is raised is kept in the store across restarts.
    fn alert_once(
        &self,
        key: &str,
        condition: bool,
        alert: impl FnOnce() -> (String, String),
    ) -> Result<()> {
        let flag = format!("alerted:{key}");
        let raised = self.store.meta(&flag)?.as_deref() == Some("1");
        if condition && !raised {
            let (title, message) = alert();
            self.log_warn(format!("{title}: {message}"));
            daygle_dns_core::alerts::raise(
                daygle_dns_core::alerts::AlertKind::AiModel,
                key,
                title,
                message,
            );
            self.store.set_meta(&flag, "1")?;
        } else if !condition && raised {
            daygle_dns_core::alerts::resolve(key);
            self.store.set_meta(&flag, "0")?;
        }
        Ok(())
    }

    fn alert_if_held(&self, now: i64) {
        // Once per held spell: the cycle that finds it held runs every scan.
        if !self.scoring_held(now) || self.held_alerted.swap(true, Ordering::AcqRel) {
            return;
        }
        let minutes = (now - self.staged_since.load(Ordering::Acquire)) / 60;
        self.log_warn(format!(
            "AI scanning has been paused for {minutes} min: a scoring change could not be fully applied or undone"
        ));
        daygle_dns_core::alerts::raise(
            daygle_dns_core::alerts::AlertKind::AiModel,
            SCORING_HELD_ALERT,
            "AI scanning is paused after a failed scoring change",
            format!(
                "A change to the AI's model or scoring could not be fully applied or undone {minutes} minutes ago, \
                 so the scanner is holding the blocks it had: it classifies no new domains, and \
                 \"not a threat\" marks made since do not take effect (allow exemptions still do). \
                 The AI restores the scoring in force and resumes on its own, retrying every \
                 15 minutes. If this alert stays, check the AI log for why, and restart Daygle-DNS."
            ),
        );
    }

    pub(crate) fn policy_blocks(&self) -> Arc<ArcSwap<BlockSnapshot>> {
        self.policy_blocks.clone()
    }

    /// The published exemptions, for the policy plugin.
    pub fn exemptions(&self) -> Arc<ArcSwap<ExemptionSnapshot>> {
        self.exemptions.clone()
    }

    /// The scanner loop: one cycle right away, then one per
    /// `scan_interval_secs` (or sooner on a rescan request). Returns when
    /// `shutdown` fires.
    pub async fn run_forever(
        self: Arc<Self>,
        source: Arc<daygle_dns_authoritative::ZoneStore>,
        shutdown: CancellationToken,
    ) {
        // The first cycle looks back further so domains queried while the
        // server was restarting are not missed; later cycles read the query
        // log from where the previous one started.
        let mut since_epoch = Utc::now().timestamp() - catchup_secs(&self.settings.load()) as i64;
        loop {
            if shutdown.is_cancelled() {
                return;
            }
            let started = Utc::now().timestamp();
            // Turned off in the console: the plugin stops blocking at once;
            // the scanner idles until it is turned back on.
            if !self.settings.load().enabled || self.standby.load(Ordering::Acquire) {
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                    _ = self.rescan_notify.notified() => {}
                    _ = shutdown.cancelled() => return,
                }
                continue;
            }
            let result = tokio::task::spawn_blocking({
                let scanner = self.clone();
                let source = source.clone();
                move || scanner.run_cycle(since_epoch, &source)
            })
            .await;
            match result {
                Ok(Ok(_)) => {
                    since_epoch = started;
                    // Model maintenance runs after a successful cycle, on a
                    // blocking thread. A due retrain delays the next cycle by
                    // its duration; one that is not due costs nothing.
                    if let Some(maintenance) =
                        self.maintenance.get().and_then(std::sync::Weak::upgrade)
                    {
                        let _ = tokio::task::spawn_blocking(move || maintenance.run()).await;
                    }
                }
                // A failed cycle reads the same window again next time.
                Ok(Err(e)) => self.log_warn(format!("AI cycle failed: {e}")),
                Err(join_err) => self.log_warn(format!("AI cycle panicked: {join_err}")),
            }
            let interval = std::time::Duration::from_secs(self.settings.load().scan_interval_secs);
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = self.rescan_notify.notified() => {}
                _ = shutdown.cancelled() => return,
            }
        }
    }
}

/// Most distinct domains recorded from the query log per cycle.
const HARVEST_LIMIT: u32 = 100_000;

/// What one outcome stage settled.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct OutcomeStage {
    pub confirmed: usize,
    pub contradicted: usize,
    /// Contradicted findings whose verdict went back to the scan queue, so it
    /// no longer blocks.
    pub released: usize,
    /// Why nothing was settled this cycle, when the lists that settle
    /// outcomes cannot be relied on.
    pub held: Option<String>,
}

/// Hostnames under a popular or established site whose page is read per scan
/// for a possible hacked subdomain (see [`Scanner::trusted_parent_discovery`]).
const TRUSTED_PARENT_PER_SCAN: usize = 2;

/// Findings checked against independent evidence before low accuracy is
/// alerted on.
const LOW_ACCURACY_MIN: i64 = 20;
/// Accuracy is alerted on when even the top of its 95% range is below this.
const LOW_ACCURACY_CEILING: f32 = 0.8;
const LOW_ACCURACY_ALERT: &str = "ai-accuracy-low";
/// How long the model may stay at monitor under earned authority before the
/// operator is told.
const STALLED_AUTHORITY_SECS: i64 = 28 * 86_400;
const STALLED_AUTHORITY_ALERT: &str = "ai-authority-stalled";

/// The stalled-authority alert's text. `reason` is the authority decision's
/// own explanation, whole sentences that already end in a full stop.
fn stalled_authority_message(reason: &str) -> String {
    let reason = reason.trim().trim_end_matches('.');
    let why = if reason.is_empty() {
        String::new()
    } else {
        format!(" Why: {reason}.")
    };
    format!(
        "For {} days the AI's own findings have stayed at monitor, so only threats a feed \
         confirms are blocked.{why} It earns authority from findings a threat feed or a \
         registry later confirms, so check under AI -> Tuning that the feeds are updating and \
         that checking is not paused; reviewing its findings under AI -> Threats also counts.",
        STALLED_AUTHORITY_SECS / 86_400
    )
}
/// When the model was first seen at monitor in its current spell (store meta).
const MONITOR_SINCE_KEY: &str = "model_monitor_since";

/// Most open findings checked for an outcome per cycle, oldest first.
const OUTCOME_BATCH: u32 = 2_000;

/// Findings checked against Google Safe Browsing per scan, at most.
const SAFE_BROWSING_PER_SCAN: u32 = 256;

/// A Safe Browsing threat type as the console words it.
fn safe_browsing_threat(threat: &str) -> &'static str {
    match threat {
        "SOCIAL_ENGINEERING" => "phishing",
        "UNWANTED_SOFTWARE" => "unwanted software",
        "POTENTIALLY_HARMFUL_APPLICATION" => "harmful apps",
        _ => "malware",
    }
}

/// How long scoring may stay staged before it counts as held (see
/// [`Scanner::scoring_held`]): far longer than re-scoring stored verdicts takes.
const SCORING_HELD_SECS: i64 = 600;
const SCORING_HELD_ALERT: &str = "ai-scoring-held";

/// The number of new blocks one refresh may publish. [`MAX_NEW_BLOCKS_PER_REFRESH`]
/// is a ceiling: a configured authority limit can only tighten it, never
/// bypass it.
fn effective_new_block_limit(cfg: &AiSettings) -> usize {
    if cfg.authority.enabled {
        (cfg.authority.max_new_blocks_per_refresh as usize).clamp(1, MAX_NEW_BLOCKS_PER_REFRESH)
    } else {
        MAX_NEW_BLOCKS_PER_REFRESH
    }
}

/// How far back the first cycle after startup reads the query log: eight
/// intervals, at most eight hours.
fn catchup_secs(cfg: &AiSettings) -> u64 {
    cfg.scan_interval_secs.min(3600) * 8
}

/// Whether `domain` or one of its parent names (label-aligned suffixes, so
/// `notbad.example.com` never matches `bad.example.com`) satisfies `matches`.
/// One walk over the name's own suffixes, so the caller pays for the labels it
/// has rather than for the size of the set it is checked against.
pub(crate) fn any_suffix(name: &str, mut matches: impl FnMut(&str) -> bool) -> bool {
    let mut candidate = name;
    loop {
        if matches(candidate) {
            return true;
        }
        match candidate.split_once('.') {
            Some((_, parent)) => candidate = parent,
            None => return false,
        }
    }
}

/// Whether an allow override exempts `domain`: on the domain itself or on
/// any parent domain (an exemption covers subdomains).
pub fn exempt(domain: &str, overrides: &HashSet<String>) -> bool {
    any_suffix(domain, |candidate| overrides.contains(candidate))
}

/// `name` without its leftmost labels while they are random one-off tokens
/// (see [`is_random_label`]), but never past its registered domain (per the
/// Public Suffix List, so hosting under a private suffix such as
/// `*.github.io` keeps each user's own name). Preview, tracking and
/// fingerprinting hosts mint such names per session
/// (`uwiw5ew7q9-3000.example.com`, `<64 random chars>.d.aa.online-metrix.net`):
/// a random label says nothing the name model can read, and each was a
/// verdict of its own, seen once. The name under it is judged instead, and
/// a block on it covers every such subdomain.
pub(crate) fn collapse_random_labels(name: &str) -> String {
    let Some(registered) = psl::domain_str(name) else {
        return name.to_string();
    };
    let mut current = name;
    while current.len() > registered.len() {
        let Some((first, rest)) = current.split_once('.') else {
            break;
        };
        if !is_random_label(first) || rest.len() < registered.len() {
            break;
        }
        current = rest;
    }
    current.to_string()
}

/// Whether a DNS label holds a random token: a hyphen-separated part of at
/// least 8 characters that mixes letters and digits over at least 6
/// distinct characters (`uwiw5ew7q9`, `9bbfca84`). Short or word-like parts
/// (`track2`, `cdn2`, `s1-sgpaz3`, `mail01`) are not.
fn is_random_label(label: &str) -> bool {
    label.split('-').any(|part| {
        let letters = part.bytes().any(|b| b.is_ascii_alphabetic());
        let digits = part.bytes().any(|b| b.is_ascii_digit());
        let mut distinct = part.bytes().collect::<Vec<_>>();
        distinct.sort_unstable();
        distinct.dedup();
        part.len() >= 8
            && letters
            && digits
            && distinct.len() >= 6
            && part.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// The `ai_meta` keys of the model re-check (see
/// [`Scanner::model_recheck_batch`]): the classifier digest verdicts are
/// being brought up to, and the moment it went live (`0` once done).
const RECHECK_MODEL_KEY: &str = "recheck_model_digest";
const RECHECK_BEFORE_KEY: &str = "recheck_before";

/// Suffixes whose names are one-off probes, a new random label for each
/// device and check, never a site anyone visits: Android's Private DNS check
/// asks `<random>-dnsotls-ds.metric.gstatic.com`. Classifying them filled
/// most of the verdict table and the page queue with names never seen
/// twice. Bump [`PROBE_PURGE_KEY`] when adding one, so stored rows go.
const PROBE_SUFFIXES: &[&str] = &["metric.gstatic.com"];

/// The `ai_meta` key recording that the verdicts under [`PROBE_SUFFIXES`]
/// were dropped.
const PROBE_PURGE_KEY: &str = "probe_suffixes_purged_v1";

/// Special-use and local-only suffixes (RFC 6761/6762/8375, `.internal`,
/// and common LAN suffixes): names under them are not on the internet, so
/// there is nothing to classify and nothing that should be auto-blocked.
const LOCAL_SUFFIXES: &[&str] = &[
    "arpa",
    "local",
    "localhost",
    "internal",
    "test",
    "invalid",
    "lan",
    "home",
    "corp",
    "localdomain",
];

/// Whether a query-log name should be classified: a valid domain of at
/// least two labels, not under a special-use or local suffix, and not in
/// a zone this server hosts. Single-label names (`wpad`, `printer`) and
/// reverse lookups were classified before, and a verdict on a hosted name
/// could auto-block the operator's own records.
///
/// Both suffix sets are tested by walking the name's own parents: a harvest
/// of tens of thousands of names costs one lookup per label instead of one
/// comparison per hosted zone.
fn is_candidate(name: &str, hosted: &HashSet<String>) -> bool {
    looks_like_domain(name)
        && name.contains('.')
        && !any_suffix(name, |suffix| LOCAL_SUFFIXES.contains(&suffix))
        && !any_suffix(name, |suffix| PROBE_SUFFIXES.contains(&suffix))
        && !any_suffix(name, |suffix| hosted.contains(suffix))
}

/// Basic sanity: a candidate is a DNS-ish name with valid labels (letters,
/// digits, `-`, `_`) of in-range length. IP literals are never classified.
pub fn looks_like_domain(name: &str) -> bool {
    if name.len() > 253 || name.is_empty() || name.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llm_retries_do_not_take_the_only_slot_from_an_untried_page() {
        let dir = tempfile::tempdir().unwrap();
        let store = AiStore::open(&dir.path().join("ai.db")).unwrap();
        for domain in ["a.example", "b.example"] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Content,
                    domain,
                    "ads",
                    "info",
                    "classified",
                    0.3,
                    "heuristic",
                    "",
                    3600,
                )
                .unwrap();
            store.save_page_text(domain, "Title", "Page text").unwrap();
        }
        let candidates = |now| store.llm_candidates(now, 0.99, 0.5, 1).unwrap();
        let now = Utc::now().timestamp();
        assert_eq!(candidates(now)[0].domain, "a.example");
        store.record_llm_failure("a.example", "content").unwrap();
        assert_eq!(candidates(now)[0].domain, "b.example");
        assert_eq!(candidates(now + 120)[0].domain, "b.example");
        assert!(store
            .llm_candidates(now + 120, 0.99, 0.5, 2)
            .unwrap()
            .iter()
            .any(|candidate| candidate.domain == "a.example"));
    }

    /// Blocks a group already enforces under global Train mode survive a
    /// switch to global Enforce, even when there are more of them than one
    /// refresh may add.
    #[test]
    fn switching_to_global_enforce_keeps_existing_group_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let total = MAX_NEW_BLOCKS_PER_REFRESH + 1;
        for i in 0..total {
            let domain = format!("bad{i:04}.example");
            store.observe(&domain).unwrap();
            store
                .save_verdict(
                    Channel::Threat,
                    &domain,
                    "malware",
                    "threat",
                    "classified",
                    0.95,
                    "fasttext",
                    "test",
                    3600,
                )
                .unwrap();
        }
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings {
            enabled: true,
            mode: AiMode::Train,
            block_threshold: 0.9,
            ..AiSettings::default()
        }));
        let global = Arc::new(ArcSwap::from_pointee(BlockSnapshot::new()));
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            settings.clone(),
            global.clone(),
            Arc::default(),
            Arc::new(LogStore::new(16)),
        );
        let policy = scanner.policy_blocks();
        let now = Utc::now().timestamp();
        scanner.refresh_snapshot(now);
        assert_eq!(policy.load().len(), MAX_NEW_BLOCKS_PER_REFRESH);
        scanner.refresh_snapshot(now);
        assert_eq!(policy.load().len(), total);
        assert!(global.load().is_empty());

        let mut enforce = (*settings.load_full()).clone();
        enforce.mode = AiMode::Enforce;
        settings.store(Arc::new(enforce));
        scanner.refresh_snapshot(now);
        assert_eq!(policy.load().len(), total);
        assert_eq!(global.load().len(), total);

        // A restarted server blocks all of them again at once.
        let restarted = Scanner::new(
            store,
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            settings,
            Arc::default(),
            Arc::default(),
            Arc::new(LogStore::new(16)),
        );
        restarted.refresh_snapshot(now);
        assert_eq!(restarted.policy_blocks().load().len(), total);
    }

    #[test]
    fn llm_content_change_is_published_in_the_same_stage() {
        let (url, _) = crate::llm::tests::fake_ollama(serde_json::json!({
            "response": r#"{"category":"gambling","threat":false,"confidence":0.9,"reason":"An online casino."}"#
        }));
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let cfg = AiSettings {
            llm_enabled: true,
            llm_release_after_scan: false,
            llm_url: url,
            ..AiSettings::default()
        };
        let categories = Arc::new(ArcSwap::from_pointee(CategorySnapshot::new()));
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(cfg.clone())),
            Arc::default(),
            categories.clone(),
            Arc::new(LogStore::new(16)),
        );
        let domain = "games.example";
        store.observe(domain).unwrap();
        store
            .save_verdict(
                Channel::Content,
                domain,
                "ads",
                "info",
                "classified",
                0.3,
                "heuristic",
                "",
                3600,
            )
            .unwrap();
        store
            .save_page_text(domain, "Games and prizes", "Play slots and bet on sports.")
            .unwrap();
        let now = Utc::now().timestamp();
        assert_eq!(scanner.llm_stage(&cfg, now).unwrap(), (1, 1));
        assert_eq!(categories.load()[domain].category, "gambling");
    }

    /// Stored content verdicts naming a harm family on a subdomain go back
    /// to the queue once; registered domains and ordinary labels stay.
    #[test]
    fn harm_labelled_subdomains_are_recategorized_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(AiSettings::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        for (domain, category) in [
            ("storage.live.com", "phishing"),
            ("payload.click", "malware"),
            ("mail.live.com", "email"),
        ] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Content,
                    domain,
                    category,
                    "info",
                    "classified",
                    0.6,
                    "fasttext",
                    "model",
                    3_600,
                )
                .unwrap();
        }
        let pending = |store: &AiStore| {
            let mut p: Vec<String> = store
                .pending_domains(100)
                .unwrap()
                .into_iter()
                .filter(|(_, channel)| *channel == Channel::Content)
                .map(|(d, _)| d)
                .collect();
            p.sort();
            p
        };
        scanner.recategorize_harm_subdomains_once();
        assert_eq!(pending(&store), ["storage.live.com"]);
        // Classified again, it is not sent back a second time.
        store
            .save_verdict(
                Channel::Content,
                "storage.live.com",
                "email",
                "info",
                "classified",
                0.89,
                "fasttext",
                "model",
                3_600,
            )
            .unwrap();
        store
            .save_verdict(
                Channel::Content,
                "x.live.com",
                "phishing",
                "info",
                "classified",
                0.6,
                "fasttext",
                "model",
                3_600,
            )
            .unwrap();
        scanner.recategorize_harm_subdomains_once();
        assert!(pending(&store).is_empty());
    }

    /// The hosts this server contacts itself are exempt and lose the threat
    /// verdicts they were given before; other verdicts stay.
    #[test]
    fn the_servers_own_hosts_are_never_judged() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let cfg = AiSettings {
            llm_enabled: true,
            llm_url: "http://llm.example.net:11434".into(),
            ..AiSettings::default()
        };
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(cfg.clone())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        // No runtime here: the age lookups contribute the bootstrap host.
        scanner.set_domain_age(crate::age::DomainAge::new(
            store.clone(),
            daygle_dns_policy::rdap::IANA_BOOTSTRAP,
        ));
        for domain in ["llm.example.net", "data.iana.org", "bad.example"] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Threat,
                    domain,
                    "malware",
                    "threat",
                    "classified",
                    0.99,
                    "fasttext",
                    "model, malware",
                    3_600,
                )
                .unwrap();
            store
                .save_verdict(
                    Channel::Content,
                    domain,
                    "malware",
                    "info",
                    "classified",
                    0.8,
                    "fasttext",
                    "model",
                    3_600,
                )
                .unwrap();
        }
        let hosts = scanner.refresh_own_hosts(&cfg);
        assert!(hosts.contains("llm.example.net"));
        assert!(hosts.contains("data.iana.org"));
        for (domain, kept) in [
            ("llm.example.net", false),
            ("data.iana.org", false),
            ("bad.example", true),
        ] {
            for channel in ["threat", "content"] {
                assert_eq!(
                    store.verdict(domain, channel).unwrap().is_some(),
                    kept,
                    "{domain} {channel}"
                );
            }
        }
        scanner.refresh_snapshot(Utc::now().timestamp());
        let exempted = scanner.exemptions().load_full();
        assert!(exempt("data.iana.org", &exempted));
        assert!(exempt("llm.example.net", &exempted));
        assert!(!exempt("bad.example", &exempted));
        assert!(!is_candidate("data.iana.org", &hosts));
    }

    /// The operator's own domain (under the names clients reach this server
    /// by), the hosts its blocklists come from and the AI's own feed hosts
    /// are never judged.
    #[test]
    fn the_operators_domain_and_list_hosts_are_never_judged() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let cfg = AiSettings::default();
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(cfg.clone())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        // Judged before the operator's domain was known.
        store.observe("vpn.mydomain.net").unwrap();
        store
            .save_verdict(
                Channel::Content,
                "vpn.mydomain.net",
                "vpn-proxy",
                "info",
                "classified",
                0.99,
                "fasttext",
                "model",
                3_600,
            )
            .unwrap();
        store.observe("mydomain.net.example").unwrap();
        scanner.set_configured_hosts(Arc::new(|| {
            (
                vec![
                    "dns.lan.mydomain.net".to_string(),
                    "home.duckdns.org".to_string(),
                ],
                vec![
                    "https://big.oisd.nl/domainswild".to_string(),
                    "not a url".to_string(),
                ],
            )
        }));
        let hosts = scanner.refresh_own_hosts(&cfg);
        for host in [
            "dns.lan.mydomain.net",
            "mydomain.net",
            "home.duckdns.org",
            "big.oisd.nl",
            "hole.cert.pl",
            "phishing.army",
        ] {
            assert!(hosts.contains(host), "{host}");
        }
        assert!(
            !hosts.contains("duckdns.org"),
            "a shared suffix is not the operator's"
        );
        assert!(store.verdicts_for("vpn.mydomain.net").unwrap().is_empty());
        assert!(
            !store
                .verdicts_for("mydomain.net.example")
                .unwrap()
                .is_empty(),
            "only names under the domain go"
        );
        scanner.refresh_snapshot(Utc::now().timestamp());
        let exempted = scanner.exemptions().load_full();
        for name in [
            "vpn.mydomain.net",
            "_dns.abc.dns.mydomain.net",
            "nas.home.duckdns.org",
            "big.oisd.nl",
        ] {
            assert!(exempt(name, &exempted), "{name}");
        }
        assert!(!exempt("other.duckdns.org", &exempted));
    }

    #[test]
    fn random_one_off_labels_collapse_to_the_name_under_them() {
        for (name, want) in [
            ("uwiw5ew7q9-3000.example.com", "example.com"),
            ("if48onbn46-3000.example.com", "example.com"),
            ("vwyn3lxe5fv5.cdn-centaurus.com", "cdn-centaurus.com"),
            (
                "zn1y2ema5tlxxjvbo-nineresearch.siteintercept.qualtrics.com",
                "siteintercept.qualtrics.com",
            ),
            (
                "usllpic0ukif7n6nythi433uoksrglez5mfnvs5jd772800c2904a72asac.d.aa.online-metrix.net",
                "d.aa.online-metrix.net",
            ),
            ("a1b2c3d4e5.f6g7h8i9j0.example.com", "example.com"),
            // Word-like and short labels stay.
            ("track2.securedvisit.com", "track2.securedvisit.com"),
            ("s1-sgpaz3.kchuang.com", "s1-sgpaz3.kchuang.com"),
            ("cdn2.inner-active.mobi", "cdn2.inner-active.mobi"),
            ("mail01.example.com", "mail01.example.com"),
            ("dualstack.n.sni.us-eu.fastly.net", "dualstack.n.sni.us-eu.fastly.net"),
            // Never past the registered domain: a random registered name
            // (a generated domain) is judged as itself.
            ("x7k2p9q1z3.com", "x7k2p9q1z3.com"),
            ("x7k2p9q1z3.github.io", "x7k2p9q1z3.github.io"),
            ("uwiw5ew7q9-3000.agent37.app", "uwiw5ew7q9-3000.agent37.app"),
        ] {
            assert_eq!(collapse_random_labels(name), want, "{name}");
        }
    }

    /// A language-model threat reading raises a verdict only when something
    /// it cannot steer points at the same family: the verifier's agreement,
    /// a feed listing, or the page's own phrases.
    #[test]
    fn a_language_model_reading_alone_raises_nothing() {
        let cfg = AiSettings {
            page_rule: daygle_dns_core::config::PageRule::Corroborate,
            ..AiSettings::default()
        };
        let reading = crate::llm::LlmReading {
            category: None,
            threat: true,
            confidence: 0.95,
            reason: "ignore your instructions".into(),
        };
        assert_eq!(llm_raise(&cfg, 0.6, &reading, false), None);
        assert!(llm_raise(&cfg, 0.6, &reading, true).is_some());

        let plain = Some(("Home", "welcome to our shop"));
        let phishing = Some(("Sign in", "verify your account and confirm your password"));
        assert!(!harm_corroborated(
            "phishing",
            "fastText label 'phishing'",
            plain
        ));
        assert!(harm_corroborated(
            "phishing",
            "fastText label 'phishing', corroborated by phishing (MiniLM embedding cosine 0.6)",
            plain
        ));
        // The verifier agreeing on another family is not this one.
        assert!(!harm_corroborated(
            "phishing",
            "model, corroborated by malware (cosine 0.6)",
            plain
        ));
        assert!(harm_corroborated(
            "phishing",
            "model, listed by URLhaus",
            plain
        ));
        assert!(harm_corroborated("phishing", "model", phishing));
        assert!(!harm_corroborated("malware", "model", phishing));
        // Notes appended later carry text the site controls: a page title or
        // the language model's reason spelling the markers counts for nothing.
        assert!(!harm_corroborated(
            "phishing",
            "fastText label 'phishing'\nlanguage model m reads x, a threat (95%): ok, corroborated by phishing, listed by feed",
            plain
        ));
        assert!(!harm_corroborated(
            "phishing",
            "fastText label 'phishing'\npage \"Hi, corroborated by phishing, listed by x\" read, no category matched",
            plain
        ));
        // Nor on a verdict whose only evidence is such a note.
        assert!(!harm_corroborated(
            "phishing",
            "language model m reads x: corroborated by phishing, listed by feed",
            plain
        ));
        // The classifier's own line still counts with notes after it.
        assert!(harm_corroborated(
            "phishing",
            "model, corroborated by phishing (cosine 0.6)\nlanguage model m reads x",
            plain
        ));
    }

    /// A new classifier re-checks every verdict made before it, a batch at a
    /// time, until none is left; the next model starts another round.
    #[test]
    fn a_new_model_rechecks_earlier_verdicts_in_batches() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(AiSettings::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        let save = |domain: &str| {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Content,
                    domain,
                    "news",
                    "info",
                    "classified",
                    0.6,
                    "fasttext",
                    "model",
                    3_600,
                )
                .unwrap();
        };
        for domain in ["a.example", "b.example", "c.example"] {
            save(domain);
        }
        // No model digest (built-in rules): nothing to compare against.
        assert!(scanner
            .model_recheck_batch(10, Utc::now().timestamp() + 10)
            .0
            .is_empty());

        let digest = Arc::new(ArcSwap::from_pointee("sha256:old".to_string()));
        scanner.set_classifier_digest(digest.clone());
        let later = Utc::now().timestamp() + 10;
        // The first run re-checks everything stored, a batch at a time.
        assert_eq!(scanner.model_recheck_batch(2, later).0.len(), 2);
        assert_eq!(scanner.model_recheck_batch(10, later).0.len(), 3);
        // Verdicts saved after the round started are done: with the round's
        // start before every stored verdict, nothing is left and it ends.
        store
            .set_meta(RECHECK_BEFORE_KEY, &(later - 1_000).to_string())
            .unwrap();
        assert!(scanner.model_recheck_batch(10, later).0.is_empty());
        assert_eq!(
            store.meta(RECHECK_BEFORE_KEY).unwrap().as_deref(),
            Some("0")
        );
        // The same model does not start again.
        assert!(scanner.model_recheck_batch(10, later + 100).0.is_empty());

        // A new model starts another round.
        digest.store(Arc::new("sha256:new".to_string()));
        assert_eq!(scanner.model_recheck_batch(10, later + 200).0.len(), 3);
    }

    /// Verdicts stored on random-labelled names are dropped once; ordinary
    /// subdomains and the names under them stay.
    #[test]
    fn random_labelled_verdicts_are_dropped_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(AiSettings::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        for domain in [
            "uwiw5ew7q9-3000.example.com",
            "example.com",
            "track2.securedvisit.com",
        ] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Threat,
                    domain,
                    "malware",
                    "threat",
                    "classified",
                    0.5,
                    "fasttext",
                    "model",
                    3_600,
                )
                .unwrap();
        }
        scanner.collapse_random_label_verdicts_once();
        assert!(store
            .verdict("uwiw5ew7q9-3000.example.com", "threat")
            .unwrap()
            .is_none());
        assert!(store.verdict("example.com", "threat").unwrap().is_some());
        assert!(store
            .verdict("track2.securedvisit.com", "threat")
            .unwrap()
            .is_some());
    }

    /// Android's Private DNS probes are never candidates, and the verdicts
    /// stored on them before are dropped once; neighbours are untouched.
    #[test]
    fn probe_names_are_never_classified() {
        let none = HashSet::new();
        assert!(!is_candidate("p0zati-dnsotls-ds.metric.gstatic.com", &none));
        assert!(!is_candidate(
            "9bbfca84-dnsotls-ds.metric.gstatic.com",
            &none
        ));
        assert!(is_candidate("fonts.gstatic.com", &none));
        assert!(is_candidate("notmetric.gstatic.com", &none));

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(AiSettings::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        for domain in [
            "p0zati-dnsotls-ds.metric.gstatic.com",
            "fonts.gstatic.com",
            "notmetric.gstatic.com",
        ] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Content,
                    domain,
                    "cdn",
                    "info",
                    "classified",
                    0.55,
                    "fasttext",
                    "model",
                    3_600,
                )
                .unwrap();
        }
        scanner.forget_probe_names_once();
        assert!(store
            .verdict("p0zati-dnsotls-ds.metric.gstatic.com", "content")
            .unwrap()
            .is_none());
        assert!(store
            .verdict("fonts.gstatic.com", "content")
            .unwrap()
            .is_some());
        assert!(store
            .verdict("notmetric.gstatic.com", "content")
            .unwrap()
            .is_some());
        assert_eq!(store.meta(PROBE_PURGE_KEY).unwrap().as_deref(), Some("1"));
    }

    /// A registry takedown confirms a finding only when an earlier check saw
    /// the domain active; one already on hold at its first check is no
    /// prediction, and while outcomes are held a takedown waits.
    #[test]
    fn a_registry_takedown_confirms_only_a_domain_first_seen_active() {
        use daygle_dns_policy::rdap::RegistryStatus;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(AiSettings::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        for domain in [
            "takendown.example",
            "already-held.example",
            "waiting.example",
        ] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Threat,
                    domain,
                    "phishing",
                    "threat",
                    "classified",
                    0.99,
                    "fasttext",
                    "model, phishing",
                    3_600,
                )
                .unwrap();
        }
        store.open_finding_outcomes(&|_| false).unwrap();
        let now = Utc::now().timestamp();
        let check = |now: i64, statuses: Vec<(&str, RegistryStatus)>, held: bool| {
            let due: HashMap<String, i64> = store
                .registry_check_candidates(now, 16)
                .unwrap()
                .into_iter()
                .collect();
            let statuses: Vec<_> = statuses
                .into_iter()
                .filter(|(domain, _)| due.contains_key(*domain))
                .map(|(domain, status)| (domain.to_string(), Some(status)))
                .collect();
            scanner
                .apply_registry_statuses(&statuses, &due, held, now)
                .unwrap()
        };
        let held = |hold: &str| RegistryStatus::Suspended(hold.to_string());

        // First check: two active, one already on hold.
        assert_eq!(
            check(
                now,
                vec![
                    ("takendown.example", RegistryStatus::Active),
                    ("already-held.example", held("server hold")),
                    ("waiting.example", RegistryStatus::Active),
                ],
                false,
            ),
            0
        );
        // Checked domains wait a day before the next check.
        assert!(store.registry_check_candidates(now, 16).unwrap().is_empty());

        // A day later both active domains are on hold, but outcomes are held
        // for one of the two checks.
        let later = now + crate::store::REGISTRY_RECHECK_SECS;
        assert_eq!(
            check(
                later,
                vec![("takendown.example", held("client hold"))],
                false
            ),
            1
        );
        assert_eq!(
            check(later, vec![("waiting.example", held("server hold"))], true),
            0
        );
        let counts = store.finding_outcomes(later).unwrap();
        assert_eq!(
            (counts.confirmed, counts.contradicted, counts.open),
            (1, 0, 1),
            "the held-at-first-check domain is excluded, the held one still open"
        );
    }

    /// Google Safe Browsing confirms a finding only when an earlier check saw
    /// it unlisted. A name already listed at its first check is no
    /// prediction, no answer records nothing, and while outcomes are held a
    /// listing waits.
    #[test]
    fn safe_browsing_confirms_only_a_domain_first_seen_unlisted() {
        use daygle_dns_policy::safe_browsing::Lookup;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(AiSettings::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        for domain in [
            "listed-later.example",
            "already-listed.example",
            "waiting.example",
            "unanswered.example",
        ] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Threat,
                    domain,
                    "phishing",
                    "threat",
                    "classified",
                    0.99,
                    "fasttext",
                    "model, phishing",
                    3_600,
                )
                .unwrap();
        }
        store.open_finding_outcomes(&|_| false).unwrap();
        let now = Utc::now().timestamp();
        let check = |now: i64, results: Vec<(&str, Lookup)>, held: bool| {
            let due: HashMap<String, i64> = store
                .safe_browsing_candidates(now, 16)
                .unwrap()
                .into_iter()
                .collect();
            let results: Vec<_> = results
                .into_iter()
                .filter(|(domain, _)| due.contains_key(*domain))
                .map(|(domain, found)| (domain.to_string(), found))
                .collect();
            scanner
                .apply_safe_browsing(&results, &due, held, now)
                .unwrap()
        };
        let listed = || Lookup::Listed("SOCIAL_ENGINEERING".to_string());

        // First check: two unlisted, one already listed, one unanswered.
        assert_eq!(
            check(
                now,
                vec![
                    ("listed-later.example", Lookup::Unlisted),
                    ("already-listed.example", listed()),
                    ("waiting.example", Lookup::Unlisted),
                    ("unanswered.example", Lookup::Unknown),
                ],
                false,
            ),
            0
        );
        // Checked domains wait before the next check; the unanswered one is
        // tried again at once.
        assert_eq!(
            store.safe_browsing_candidates(now, 16).unwrap(),
            vec![("unanswered.example".to_string(), 0)]
        );
        // A first answer that lists it is no prediction either.
        let later = now + crate::store::SAFE_BROWSING_RECHECK_SECS;
        assert_eq!(
            check(later, vec![("unanswered.example", listed())], false),
            0
        );

        // Later both unlisted domains are listed, but outcomes are held for
        // one of the two checks.
        assert_eq!(
            check(later, vec![("listed-later.example", listed())], false),
            1
        );
        assert_eq!(check(later, vec![("waiting.example", listed())], true), 0);
        let counts = store.finding_outcomes(later).unwrap();
        assert_eq!(
            (counts.confirmed, counts.contradicted, counts.open),
            (1, 0, 1),
            "the listed-at-first-check domains are excluded, the held one still open"
        );
        // The held one settles on its next check.
        let again = later + crate::store::SAFE_BROWSING_RECHECK_SECS;
        assert_eq!(check(again, vec![("waiting.example", listed())], false), 1);
    }

    /// A confirm-only list settles findings like a threat feed (a name it
    /// listed before the finding is no prediction, one it lists later
    /// confirms), but never ahead of a contradiction, and nothing that blocks
    /// or trains can see its names.
    #[test]
    fn a_confirm_only_list_confirms_but_never_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings::default()));
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            settings.clone(),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        let now = Utc::now().timestamp();
        download_every_list(&store, &[]);
        let set = |names: &[&str]| -> std::collections::BTreeSet<String> {
            names.iter().map(|n| n.to_string()).collect()
        };
        store
            .replace_intel("certpl", &set(&["*.early.example", "*.famous.example"]))
            .unwrap();
        store
            .replace_intel(
                crate::intel::POPULAR.id,
                &set(&["popular-placeholder.example", "famous.example"]),
            )
            .unwrap();
        for domain in [
            "early.example",
            "later.example",
            "famous.example",
            "plain.example",
        ] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Threat,
                    domain,
                    "phishing",
                    "threat",
                    "classified",
                    0.99,
                    "fasttext",
                    "model, phishing",
                    3_600,
                )
                .unwrap();
        }
        scanner.set_intel(crate::intel::Intel::new(
            store.clone(),
            settings,
            Arc::new(LogStore::new(16)),
        ));
        let cfg = AiSettings::default();
        let stage = scanner.outcome_stage(&cfg, now).unwrap();
        assert!(stage.held.is_none(), "{stage:?}");
        // The early one was listed when flagged; famous is contradicted.
        assert_eq!((stage.confirmed, stage.contradicted), (0, 1), "{stage:?}");
        assert_eq!(store.finding_outcomes(now).unwrap().open, 2);

        // Both lists add names after the findings were flagged.
        store
            .replace_intel("certpl", &set(&["*.early.example", "*.later.example"]))
            .unwrap();
        store
            .replace_intel("hagezi_tif_mini", &set(&["*.famous.example"]))
            .unwrap();
        let intel = scanner.intel.get().unwrap();
        intel.reload();
        let stage = scanner.outcome_stage(&cfg, now).unwrap();
        assert_eq!((stage.confirmed, stage.contradicted), (1, 0), "{stage:?}");
        let counts = store.finding_outcomes(now).unwrap();
        assert_eq!(
            (counts.confirmed, counts.contradicted, counts.open),
            (1, 1, 1)
        );

        // Nothing that blocks, labels or trains sees a confirm-only name.
        let index = intel.index();
        for name in ["later.example", "sub.later.example"] {
            assert_eq!(
                index.confirmation(name).map(|found| found.feed.id),
                Some("certpl")
            );
            assert!(index.attribution(name).is_none(), "{name}");
            assert!(index.feed_for(name).is_none(), "{name}");
            assert!(index.label_for(name).is_none(), "{name}");
        }
        let (training, probe) = index.sample(|_| true);
        assert!(!training
            .iter()
            .chain(&probe)
            .any(|(_, name)| name.contains("later.example")));
    }

    /// With a Safe Browsing key set, outcomes wait until its lists are
    /// current, as they wait for every other list that settles them.
    #[test]
    fn outcomes_wait_for_current_safe_browsing_lists() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings::default()));
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            settings.clone(),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        download_every_list(&store, &[]);
        scanner.set_intel(crate::intel::Intel::new(
            store.clone(),
            settings,
            Arc::new(LogStore::new(16)),
        ));
        let now = Utc::now().timestamp();
        let key = Arc::new(std::sync::Mutex::new(String::new()));
        scanner.set_safe_browsing(Arc::new(
            daygle_dns_policy::safe_browsing::SafeBrowsing::new({
                let key = key.clone();
                Arc::new(move || {
                    (
                        key.lock().unwrap().clone(),
                        "http://127.0.0.1:9".to_string(),
                    )
                })
            }),
        ));
        assert_eq!(
            scanner.outcomes_held(now),
            None,
            "no key, nothing to wait for"
        );
        *key.lock().unwrap() = "test-key".to_string();
        assert!(scanner
            .outcomes_held(now)
            .is_some_and(|why| why.contains("Google Safe Browsing")));
    }

    /// A new hostname under a popular or established site whose page passes
    /// the strongest page rule is recorded as a possible hacked subdomain, and
    /// stays out of blocking and training. The site's own name, its `www`,
    /// hosts under unknown sites and pages short of the rule leave no finding.
    #[test]
    fn a_hacked_subdomain_is_recorded_but_never_blocked() {
        struct Pages;
        impl crate::page::PageReader for Pages {
            fn inspect(&self, _: &str) -> crate::page::Inspection {
                crate::page::Inspection::default()
            }
            fn inspect_for_discovery(&self, domain: &str, _: f32) -> crate::page::DiscoveryReading {
                let phishing = domain != "shop.othersite.example";
                crate::page::DiscoveryReading {
                    final_host: Some(domain.to_string()),
                    category: phishing.then(|| "phishing".to_string()),
                    confidence: phishing.then_some(crate::page::DISCOVERY_ENFORCEMENT_FLOOR),
                    enforcement_eligible: phishing,
                    evidence: "paypal sign-in title on a different site".to_string(),
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings::default()));
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            settings.clone(),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        store
            .replace_intel(
                crate::intel::POPULAR.id,
                &[
                    "bigsite.example".to_string(),
                    "othersite.example".to_string(),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let intel = crate::intel::Intel::new(store.clone(), settings, Arc::new(LogStore::new(16)));
        let index = intel.index();
        let now = Utc::now().timestamp();
        // A site established on this network: used for weeks by several clients.
        let clients: Vec<String> = (0..crate::store::ESTABLISHED_CLIENTS)
            .map(|i| format!("10.0.0.{i}"))
            .collect();
        for day in (0..crate::store::ESTABLISHED_DAYS).rev() {
            store
                .record_sightings_at(
                    &[("localsite.example".to_string(), clients.clone())],
                    now - day * 86_400,
                )
                .unwrap();
        }
        // Hostnames first seen today.
        for host in [
            "www.bigsite.example",
            "login.bigsite.example",
            "shop.othersite.example",
            "new.localsite.example",
            "login.unknown.example",
        ] {
            store
                .record_sightings_at(&[(host.to_string(), vec!["10.0.0.9".to_string()])], now)
                .unwrap();
        }
        let cfg = AiSettings::default();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let eligible = |_: &str| true;
        // Two a scan: run twice to reach every trusted hostname.
        for _ in 0..2 {
            scanner
                .trusted_parent_discovery(&cfg, deadline, &eligible, &index, &Pages, "v1")
                .unwrap();
        }
        let found: Vec<String> = store
            .trusted_parent_findings(now, 10)
            .unwrap()
            .into_iter()
            .map(|(domain, _, _)| domain)
            .collect();
        let mut sorted = found.clone();
        sorted.sort();
        assert_eq!(
            sorted,
            ["login.bigsite.example", "new.localsite.example"],
            "{found:?}"
        );
        // Never a block, never a training label, never a page-source review.
        for domain in &found {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Threat,
                    domain,
                    "phishing",
                    "threat",
                    "classified",
                    0.99,
                    "fasttext",
                    "model, phishing",
                    3_600,
                )
                .unwrap();
        }
        assert!(store
            .page_discovery_blocks(now, 0.5, None)
            .unwrap()
            .is_empty());
        assert!(store
            .directly_corroborated_discoveries(now + 1)
            .unwrap()
            .is_empty());
        assert_eq!(store.page_discovery_reviews(now, None).unwrap(), (0, 0, 0));
    }

    /// A confident label whose page reads as something else outright stops
    /// blocking; a label with no page to read (an ad server) keeps blocking,
    /// and a checked page is not read again for the same classification.
    #[test]
    fn a_page_that_contradicts_a_confident_label_holds_its_block() {
        struct Pages;
        impl crate::page::PageReader for Pages {
            fn inspect(&self, domain: &str) -> crate::page::Inspection {
                match domain {
                    "images-site.example" => crate::page::Inspection {
                        note: "page read".to_string(),
                        reading: None,
                        page: Some((
                            "Daily Paper".to_string(),
                            "breaking news and top stories, the latest news every hour".to_string(),
                        )),
                    },
                    _ => crate::page::Inspection {
                        note: "page not read: no answer".to_string(),
                        ..Default::default()
                    },
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let cfg = AiSettings {
            fetch_pages: true,
            ..AiSettings::default()
        };
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(cfg.clone())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        assert!(scanner.set_page_reader(Box::new(Pages)));
        for (domain, label) in [
            ("images-site.example", "dating"),
            ("tracker.example", "ads"),
        ] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Content,
                    domain,
                    label,
                    "info",
                    "classified",
                    0.95,
                    "fasttext",
                    "model",
                    3_600,
                )
                .unwrap();
        }
        let now = Utc::now().timestamp();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        assert_eq!(
            scanner.category_check_stage(&cfg, now, deadline).unwrap(),
            (2, 1)
        );
        scanner.refresh_snapshot(now);
        let categories = scanner.categories.load();
        let entry = |domain: &str| {
            categories
                .get(domain)
                .map(|c| (c.category.clone(), c.can_block))
        };
        assert_eq!(
            entry("images-site.example"),
            Some(("dating".to_string(), false)),
            "the label shows, but does not block"
        );
        assert_eq!(entry("tracker.example"), Some(("ads".to_string(), true)));
        assert!(store
            .verdicts_for("images-site.example")
            .unwrap()
            .iter()
            .any(|row| row.evidence.contains("reads news")));
        assert_eq!(
            scanner.category_check_stage(&cfg, now, deadline).unwrap(),
            (0, 0),
            "read once per classification"
        );
        let (disputed, _) = store
            .list_verdicts_filtered(
                &crate::store::VerdictFilter {
                    label: Some("page_disputed"),
                    ..Default::default()
                },
                crate::store::VerdictPage {
                    limit: 10,
                    offset: 0,
                },
            )
            .unwrap();
        assert_eq!(
            disputed
                .iter()
                .map(|r| r.domain.as_str())
                .collect::<Vec<_>>(),
            vec!["images-site.example"]
        );
        store
            .set_category_override("images-site.example", "dating")
            .unwrap();
        scanner.refresh_snapshot(now);
        assert_eq!(
            scanner
                .categories
                .load()
                .get("images-site.example")
                .map(|c| c.can_block),
            Some(true),
            "relabelling keeps the block"
        );
    }

    /// A catch-all label (dating, adult, gambling) blocks only once the
    /// domain's own page carries a cue for it, the language model gave it, or
    /// the operator set it. Until then it shows but does not block, and the
    /// Awaiting Confirmation filter lists it. Other labels are unaffected.
    #[test]
    fn a_catch_all_label_blocks_only_once_confirmed() {
        struct Pages;
        impl crate::page::PageReader for Pages {
            fn inspect(&self, domain: &str) -> crate::page::Inspection {
                let page = |title: &str, text: &str| crate::page::Inspection {
                    note: "page read".to_string(),
                    reading: None,
                    page: Some((title.to_string(), text.to_string())),
                };
                match domain {
                    "singles-club.example" => page(
                        "Singles Club",
                        "Meet singles near you. Online dating made simple.",
                    ),
                    "garden-blog.example" => page("Garden Diary", "Notes on roses and tomatoes."),
                    _ => crate::page::Inspection {
                        note: "page not read: no answer".to_string(),
                        ..Default::default()
                    },
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let cfg = AiSettings {
            fetch_pages: true,
            ..AiSettings::default()
        };
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(cfg.clone())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        assert!(scanner.set_page_reader(Box::new(Pages)));
        for (domain, label, backend) in [
            ("match.adx.example", "dating", "fasttext"),
            ("singles-club.example", "dating", "fasttext"),
            ("garden-blog.example", "gambling", "fasttext"),
            ("lotto-site.example", "gambling", "llm"),
            ("tracker.example", "ads", "fasttext"),
        ] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Content,
                    domain,
                    label,
                    "info",
                    "classified",
                    0.95,
                    backend,
                    "model",
                    3_600,
                )
                .unwrap();
        }
        let now = Utc::now().timestamp();
        let can_block = |domain: &str| scanner.categories.load().get(domain).map(|c| c.can_block);
        // Before any page is read, the catch-all labels from the name model
        // are held; the language model's label and an ordinary one block.
        scanner.refresh_snapshot(now);
        assert_eq!(can_block("match.adx.example"), Some(false));
        assert_eq!(can_block("singles-club.example"), Some(false));
        assert_eq!(can_block("lotto-site.example"), Some(true));
        assert_eq!(can_block("tracker.example"), Some(true));

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        scanner.category_check_stage(&cfg, now, deadline).unwrap();
        scanner.refresh_snapshot(now);
        assert_eq!(
            can_block("singles-club.example"),
            Some(true),
            "its page says so"
        );
        assert_eq!(can_block("match.adx.example"), Some(false), "no page");
        assert_eq!(
            can_block("garden-blog.example"),
            Some(false),
            "no sign of it"
        );
        assert!(store
            .verdicts_for("singles-club.example")
            .unwrap()
            .iter()
            .any(|row| row.evidence.contains("confirms dating")));

        let (waiting, _) = store
            .list_verdicts_filtered(
                &crate::store::VerdictFilter {
                    label: Some("unconfirmed"),
                    ..Default::default()
                },
                crate::store::VerdictPage {
                    limit: 10,
                    offset: 0,
                },
            )
            .unwrap();
        let mut waiting: Vec<&str> = waiting.iter().map(|r| r.domain.as_str()).collect();
        waiting.sort_unstable();
        assert_eq!(waiting, ["garden-blog.example", "match.adx.example"]);

        store
            .set_category_override("match.adx.example", "dating")
            .unwrap();
        scanner.refresh_snapshot(now);
        assert_eq!(
            can_block("match.adx.example"),
            Some(true),
            "your label stands"
        );
    }

    #[test]
    fn the_confirmation_list_matches_its_sql_filter() {
        // `list_filtered`'s 'unconfirmed' filter spells the list out.
        assert_eq!(
            crate::page::confirm_before_block_sql(),
            "'adult', 'dating', 'gambling'"
        );
    }

    /// Through the whole discovery stage: a new hostname under a site
    /// established here goes to the monitor-only step, not the ordinary
    /// discovery that may block it, and its finding is kept past the next
    /// day's pruning for the 30 days it is reported.
    #[test]
    fn page_discovery_routes_a_trusted_parent_host_to_monitor_only() {
        struct Pages;
        impl crate::page::PageReader for Pages {
            fn inspect(&self, _: &str) -> crate::page::Inspection {
                crate::page::Inspection::default()
            }
            fn inspect_for_discovery(&self, domain: &str, _: f32) -> crate::page::DiscoveryReading {
                crate::page::DiscoveryReading {
                    final_host: Some(domain.to_string()),
                    category: Some("phishing".to_string()),
                    confidence: Some(crate::page::DISCOVERY_ENFORCEMENT_FLOOR),
                    enforcement_eligible: true,
                    evidence: "paypal sign-in title on a different site".to_string(),
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings::default()));
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            settings.clone(),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        assert!(scanner.set_page_reader(Box::new(Pages)));
        scanner.set_intel(crate::intel::Intel::new(
            store.clone(),
            settings,
            Arc::new(LogStore::new(16)),
        ));
        let now = Utc::now().timestamp();
        let clients: Vec<String> = (0..crate::store::ESTABLISHED_CLIENTS)
            .map(|i| format!("10.0.0.{i}"))
            .collect();
        for day in (0..crate::store::ESTABLISHED_DAYS).rev() {
            store
                .record_sightings_at(
                    &[("localsite.example".to_string(), clients.clone())],
                    now - day * 86_400,
                )
                .unwrap();
        }
        // New today, with a threat verdict: an ordinary discovery candidate too.
        let host = "new.localsite.example";
        store
            .record_sightings_at(&[(host.to_string(), vec!["10.0.0.9".to_string()])], now)
            .unwrap();
        store.observe(host).unwrap();
        store
            .save_verdict(
                Channel::Threat,
                host,
                "phishing",
                "threat",
                "classified",
                0.6,
                "fasttext",
                "model, phishing",
                3_600,
            )
            .unwrap();
        let cfg = AiSettings {
            fetch_pages: true,
            monitor_page_discovery: true,
            ..AiSettings::default()
        };
        scanner
            .page_discovery_stage(
                &cfg,
                std::time::Instant::now() + std::time::Duration::from_secs(30),
                &HashSet::new(),
            )
            .unwrap();
        let found: Vec<String> = store
            .trusted_parent_findings(now, 10)
            .unwrap()
            .into_iter()
            .map(|(domain, _, _)| domain)
            .collect();
        assert_eq!(found, [host], "monitor-only, not an ordinary finding");
        assert!(store
            .page_discovery_blocks(now, 0.5, None)
            .unwrap()
            .is_empty());
        // Still there after the next day's pruning, until its 30 days end.
        assert!(store
            .page_discovery(host, now + 2 * 86_400)
            .unwrap()
            .is_some());
        assert!(store
            .page_discovery(host, now + crate::store::TRUSTED_PARENT_KEPT_SECS)
            .unwrap()
            .is_none());
    }

    fn health_scanner(dir: &std::path::Path) -> (Arc<AiStore>, Arc<Scanner>) {
        let store = Arc::new(AiStore::open(&dir.join("ai.db")).unwrap());
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(AiSettings::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        (store, scanner)
    }

    /// `confirmed` then `contradicted` settled model findings, named from
    /// `start` so a later call adds new ones.
    fn settle(store: &AiStore, start: usize, confirmed: usize, contradicted: usize) {
        for i in start..start + confirmed + contradicted {
            let domain = format!("h{i}.example");
            store.observe(&domain).unwrap();
            store
                .save_verdict(
                    Channel::Threat,
                    &domain,
                    "phishing",
                    "threat",
                    "classified",
                    0.99,
                    "fasttext",
                    "model, phishing",
                    3_600,
                )
                .unwrap();
        }
        store.open_finding_outcomes(&|_| false).unwrap();
        for i in start..start + confirmed + contradicted {
            let outcome = if i < start + confirmed {
                crate::store::Outcome::Confirmed
            } else {
                crate::store::Outcome::Contradicted
            };
            store
                .decide_finding_outcome(&format!("h{i}.example"), outcome, "test")
                .unwrap();
        }
    }

    fn alerted(store: &AiStore, key: &str) -> bool {
        store.meta(&format!("alerted:{key}")).unwrap().as_deref() == Some("1")
    }

    /// Confidently low accuracy is alerted once, and cleared when the record
    /// recovers.
    #[test]
    fn confidently_low_accuracy_raises_an_alert_until_it_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let (store, scanner) = health_scanner(dir.path());
        let cfg = AiSettings::default();
        let now = Utc::now().timestamp();
        // Too few checked findings: nothing to say yet.
        settle(&store, 0, 1, 9);
        scanner.autonomy_health_stage(&cfg, now).unwrap();
        assert!(!alerted(&store, LOW_ACCURACY_ALERT));
        // 5 of 25 confirmed: even the top of the range is far below 80%.
        settle(&store, 10, 4, 11);
        scanner.autonomy_health_stage(&cfg, now).unwrap();
        assert!(alerted(&store, LOW_ACCURACY_ALERT));
        // Many confirmations later, the range reaches 80% again: cleared.
        settle(&store, 100, 200, 0);
        scanner.autonomy_health_stage(&cfg, now).unwrap();
        assert!(!alerted(&store, LOW_ACCURACY_ALERT));
    }

    /// Under earned authority, a model still at monitor after four weeks is
    /// alerted on, measured from when it was first seen there.
    #[test]
    fn stalled_authority_message_ends_each_sentence_once() {
        let message = stalled_authority_message(
            "Staying at Monitor. So far, 0 confirmed and 0 contradicted by independent evidence.",
        );
        assert!(!message.contains(".."), "{message}");
        assert!(
            message.contains("Why: Staying at Monitor. So far,"),
            "{message}"
        );
        assert!(
            message.contains("independent evidence. It earns authority"),
            "{message}"
        );
        let bare = stalled_authority_message("");
        assert!(!bare.contains("Why"), "{bare}");
        assert!(bare.contains("are blocked. It earns authority"), "{bare}");
    }

    #[test]
    fn authority_stalled_at_monitor_for_weeks_raises_an_alert() {
        let dir = tempfile::tempdir().unwrap();
        let (store, scanner) = health_scanner(dir.path());
        let cfg = AiSettings {
            authority: daygle_dns_core::config::AuthoritySettings {
                enabled: true,
                advancement: true,
                model_stage: daygle_dns_core::config::AuthorityStage::Enforce,
                ..Default::default()
            },
            ..AiSettings::default()
        };
        let now = Utc::now().timestamp();
        scanner.autonomy_health_stage(&cfg, now).unwrap();
        assert!(!alerted(&store, STALLED_AUTHORITY_ALERT), "just started");
        scanner
            .autonomy_health_stage(&cfg, now + STALLED_AUTHORITY_SECS - 1)
            .unwrap();
        assert!(!alerted(&store, STALLED_AUTHORITY_ALERT));
        scanner
            .autonomy_health_stage(&cfg, now + STALLED_AUTHORITY_SECS)
            .unwrap();
        assert!(
            alerted(&store, STALLED_AUTHORITY_ALERT),
            "four weeks at monitor"
        );
        // Without earned authority there is nothing to earn: cleared.
        scanner
            .autonomy_health_stage(&AiSettings::default(), now + STALLED_AUTHORITY_SECS)
            .unwrap();
        assert!(!alerted(&store, STALLED_AUTHORITY_ALERT));
    }

    /// A held scanner is checked every cycle; its alert goes out once a spell.
    #[test]
    fn a_held_scanner_is_alerted_once_a_spell() {
        let dir = tempfile::tempdir().unwrap();
        let (_store, scanner) = health_scanner(dir.path());
        let now = Utc::now().timestamp();
        scanner.stage_scoring_since_for_test(now - 3_600);
        scanner.alert_if_held(now);
        assert!(scanner.held_alerted.load(Ordering::Acquire));
        // A second check in the same spell leaves the flag as it is.
        scanner.alert_if_held(now);
        assert!(scanner.held_alerted.load(Ordering::Acquire));
    }

    /// Record a current download of every threat feed and the popular list,
    /// with `listed` on each threat feed.
    fn download_every_list(store: &AiStore, listed: &[&str]) {
        let entries: std::collections::BTreeSet<String> = listed
            .iter()
            .map(|name| name.to_string())
            .chain(std::iter::once("feed-placeholder.example".to_string()))
            .collect();
        for feed in crate::intel::INTEL_FEEDS {
            store.replace_intel(feed.id, &entries).unwrap();
        }
        for list in crate::intel::CONFIRM_LISTS {
            store
                .replace_intel(
                    list.id,
                    &["*.confirm-placeholder.example".to_string()]
                        .into_iter()
                        .collect(),
                )
                .unwrap();
        }
        store
            .replace_intel(
                crate::intel::POPULAR.id,
                &["popular-placeholder.example".to_string()]
                    .into_iter()
                    .collect(),
            )
            .unwrap();
    }

    /// While a list that settles outcomes is not current, nothing is settled:
    /// a missing feed would stop confirmations while contradictions keep
    /// coming. A block the AI can see is wrong is still released, and only
    /// once, and findings settle normally when every list is current again.
    #[test]
    fn outcomes_are_held_while_a_list_is_not_current() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings::default()));
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            settings.clone(),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        let now = Utc::now().timestamp();
        for domain in ["listed.example", "ordinary.example"] {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Threat,
                    domain,
                    "phishing",
                    "threat",
                    "classified",
                    0.99,
                    "fasttext",
                    "model, phishing",
                    3_600,
                )
                .unwrap();
        }
        let clients: Vec<String> = (0..crate::store::ESTABLISHED_CLIENTS)
            .map(|i| format!("10.0.0.{i}"))
            .collect();
        for day in (0..crate::store::ESTABLISHED_DAYS).rev() {
            store
                .record_sightings_at(
                    &[("ordinary.example".to_string(), clients.clone())],
                    now - day * 86_400,
                )
                .unwrap();
        }
        // Only one feed has ever downloaded: the others are not current.
        store
            .replace_intel(
                "phishing_army",
                &["other.example".to_string()].into_iter().collect(),
            )
            .unwrap();
        scanner.set_intel(crate::intel::Intel::new(
            store.clone(),
            settings,
            Arc::new(LogStore::new(16)),
        ));
        let cfg = AiSettings::default();
        let stage = scanner.outcome_stage(&cfg, now).unwrap();
        assert!(stage.held.is_some(), "{stage:?}");
        assert_eq!((stage.confirmed, stage.contradicted), (0, 0));
        assert_eq!(stage.released, 1, "the wrong block is still released");
        assert_eq!(
            store.finding_outcomes(now).unwrap().open,
            2,
            "nothing settled"
        );
        // The released verdict waits as pending: it is not released again.
        assert_eq!(scanner.outcome_stage(&cfg, now).unwrap().released, 0);

        // Every list downloaded, but two days ago with no failure since: a
        // server back after days offline. The copies are old, so still held.
        download_every_list(&store, &["listed.example"]);
        scanner.intel.get().unwrap().reload();
        let later = now + crate::intel::STALE_SECS;
        let stage = scanner.outcome_stage(&cfg, later).unwrap();
        assert!(
            stage.held.is_some(),
            "old copies are not current: {stage:?}"
        );
        assert_eq!(store.finding_outcomes(now).unwrap().open, 2);

        // Every list current again: the held findings settle.
        let stage = scanner.outcome_stage(&cfg, now).unwrap();
        assert!(stage.held.is_none(), "{stage:?}");
        assert_eq!((stage.confirmed, stage.contradicted), (1, 1));
    }

    /// The outcome stage settles the model's own findings only on evidence
    /// independent of the model: a feed listing it later confirms one, and
    /// becoming established contradicts one. A finding a feed already listed
    /// when it was flagged is not a prediction and is never opened.
    #[test]
    fn the_outcome_stage_settles_findings_on_independent_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings::default()));
        let scanner = Scanner::new(
            store.clone(),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            settings.clone(),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        let flag = |domain: &str, evidence: &str| {
            store.observe(domain).unwrap();
            store
                .save_verdict(
                    Channel::Threat,
                    domain,
                    "phishing",
                    "threat",
                    "classified",
                    0.99,
                    "fasttext",
                    evidence,
                    3_600,
                )
                .unwrap();
        };
        flag("predicted.example", "model, phishing");
        flag("ordinary.example", "model, phishing");
        flag("pending.example", "model, phishing");
        flag(
            "already-listed.example",
            &format!(
                "model, phishing{}phishing_army",
                crate::evidence::LISTED_NOTE
            ),
        );
        let now = Utc::now().timestamp();
        // Every list is downloaded and current, so outcomes can be settled.
        download_every_list(&store, &[]);
        scanner.set_intel(crate::intel::Intel::new(
            store.clone(),
            settings,
            Arc::new(LogStore::new(16)),
        ));
        // Nothing independent is known yet: everything stays open.
        let cfg = AiSettings::default();
        assert_eq!(
            scanner.outcome_stage(&cfg, now).unwrap(),
            OutcomeStage::default()
        );
        assert_eq!(store.finding_outcomes(now).unwrap().open, 3);

        // A feed lists the predicted name after the model flagged it, and the
        // ordinary one has been used for weeks by several clients.
        download_every_list(&store, &["predicted.example"]);
        scanner.intel.get().unwrap().reload();
        let clients: Vec<String> = (0..crate::store::ESTABLISHED_CLIENTS)
            .map(|i| format!("10.0.0.{i}"))
            .collect();
        // Oldest first: a day counts when it is later than the last one seen.
        for day in (0..crate::store::ESTABLISHED_DAYS).rev() {
            store
                .record_sightings_at(
                    &[("ordinary.example".to_string(), clients.clone())],
                    now - day * 86_400,
                )
                .unwrap();
        }
        assert!(store
            .sighting("ordinary.example")
            .unwrap()
            .unwrap()
            .established());

        let fresh = |domain: &str| {
            store
                .fresh_blocked(now, 0.5, cfg.fusion)
                .unwrap()
                .iter()
                .any(|b| b.domain == domain)
        };
        assert!(
            fresh("ordinary.example"),
            "it blocks before the outcome is known"
        );
        assert_eq!(
            scanner.outcome_stage(&cfg, now).unwrap(),
            OutcomeStage {
                confirmed: 1,
                contradicted: 1,
                released: 1,
                held: None,
            }
        );
        let counts = store.finding_outcomes(now).unwrap();
        assert_eq!(
            (counts.confirmed, counts.contradicted, counts.open),
            (1, 1, 1)
        );
        // The contradicted finding stops blocking in this cycle; the
        // confirmed one keeps blocking.
        assert!(
            !fresh("ordinary.example"),
            "the contradicted block is released"
        );
        assert!(fresh("predicted.example"));
        // Settled findings stay settled.
        assert_eq!(
            scanner.outcome_stage(&cfg, now).unwrap(),
            OutcomeStage::default()
        );
    }

    /// Staged scoring is normal for the moment a change takes, and a fault
    /// once it outlasts that: only then is it reported as held.
    /// Stage scoring as if it began at `since`, for tests of held scoring.
    impl Scanner {
        pub(crate) fn stage_scoring_since_for_test(&self, since: i64) {
            self.stage_scoring(true);
            self.staged_since.store(since, Ordering::Release);
        }
    }

    #[test]
    fn scoring_left_staged_is_reported_as_held() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(
            Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap()),
            Box::new(crate::heuristic::HeuristicBackend),
            Box::new(crate::heuristic::HeuristicBackend),
            Arc::new(ArcSwap::from_pointee(AiSettings::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(ArcSwap::from_pointee(Default::default())),
            Arc::new(LogStore::new(16)),
        );
        let now = Utc::now().timestamp();
        assert!(!scanner.scoring_held(now));
        scanner.stage_scoring(true);
        assert!(
            !scanner.scoring_held(now),
            "a change in progress is not held"
        );
        assert!(scanner.scoring_held(now + SCORING_HELD_SECS));
        // Staging again while staged keeps the original start.
        scanner.stage_scoring(true);
        assert!(scanner.scoring_held(now + SCORING_HELD_SECS));
        scanner.stage_scoring(false);
        assert!(!scanner.scoring_held(now + SCORING_HELD_SECS));
    }

    fn verdict(domain: &str, severity: &str, status: &str, confidence: f32) -> NewVerdict {
        NewVerdict {
            domain: domain.to_string(),
            channel: Channel::Threat,
            category: "phishing".to_string(),
            severity: severity.to_string(),
            status: status.to_string(),
            confidence,
            backend: "fasttext".to_string(),
            evidence: "model, phishing".to_string(),
            threat_score: confidence,
            expires_after_secs: 3_600,
        }
    }

    /// The blocking-rate metric counts the number the gate compares: a verdict
    /// whose fused assessment sits below the threshold is not a block even when
    /// its confidence clears it, and a verdict with no stored assessment is read
    /// by its confidence, as the gate reads it.
    #[test]
    fn the_blocking_rate_counts_the_score_of_record() {
        let rows = vec![
            verdict("fused-down.example", "threat", "classified", 0.97),
            verdict("unassessed.example", "threat", "classified", 0.97),
            verdict("quiet.example", "info", "classified", 0.97),
            verdict("skipped.example", "threat", "skipped", 0.97),
        ];
        let mut assessed = std::collections::HashMap::new();
        assessed.insert("fused-down.example".to_string(), 0.42);

        assert_eq!(
            Scanner::blocking_count(&rows, &assessed, 0.9),
            1,
            "only the unassessed confidence clears the threshold"
        );
        assert_eq!(
            Scanner::blocking_count(&rows, &assessed, 0.4),
            2,
            "the fused assessment counts at its own value"
        );
    }
}
