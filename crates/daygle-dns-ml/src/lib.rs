//! # daygle-dns-ml
//!
//! The AI subsystem of Daygle DNS: a CPU-only background classifier that
//! scans domains *already observed in the query log*, records verdicts with
//! TTLs, and (in enforce mode) auto-blocks fresh, high-confidence threat
//! verdicts.
//!
//! The codebase:
//!
//! | Module                      | Role |
//! |-----------------------------|------|
//! | [`backend`]                 | the pluggable classifier trait and its two [`backend::Channel`]s |
//! | [`channel`]                 | scopes a classifier to one job (categorize, or detect threats) |
//! | [`heuristic`]               | zero-model keyword fallback |
//! | [`fasttext_backend`]        | supervised fastText `.bin` models |
//! | [`store`]                   | SQLite verdict + override store |
//! | [`scanner`]                 | background worker, block + category snapshots |
//! | [`plugin`]                  | the policy engine integration |
//!
//! Design guards:
//!
//! 1. **Two jobs, two channels.** Categorization and threat detection are
//!    separate passes (`Channel::Content` / `Channel::Threat`), each with its
//!    own model, confidence floor and verdict TTL. Only the threat channel
//!    feeds the auto-block snapshot; content labels feed the category
//!    snapshot instead, which is only read by per-group category policy. So
//!    a label never blocks by itself, and a blocked category is always an
//!    operator rule over a label.
//! 2. **Never on the DNS hot path.** The plugin consults a pre-built,
//!    atomically-swapped map; the classifier itself only runs on the
//!    background scan cycle.
//! 3. **Train-first.** The default `AiMode::Train` records verdicts only -
//!    flipping to enforce is a deliberate operator action.
//! 4. **Operator overrides always win.** The user's allowlist is checked
//!    by the policy engine *before* plugins, and `ai_overrides` rows veto
//!    individual verdicts at snapshot build time.
//! 5. **Expiry means re-check, not stale blocking.** Verdicts carry TTLs;
//!    expired verdicts re-enter the scan queue and drop out of the block
//!    snapshot until a fresh classification exists.

pub mod age;
pub mod assessment;
pub mod authority;
pub mod backend;
pub mod calibration;
pub mod candidate;
mod category_validation;
pub mod channel;
pub mod detector;
pub mod evidence;
pub mod fasttext_backend;
pub mod fusion;
pub mod heuristic;
pub mod infrastructure;
pub mod intel;
pub mod learn;
pub mod llm;
pub mod maintain;
pub mod page;
pub mod page_model;
pub mod plugin;
#[cfg(feature = "verifier-onnx")]
pub mod reference;
pub mod replay;
pub mod scanner;
mod shadow;
pub mod signals;
pub mod store;
pub mod synced;
pub mod threshold;
pub mod verify;

#[cfg(feature = "verifier-onnx")]
pub mod verifier_onnx;

/// Whether this build can run the MiniLM/ONNX verifier. Static and musl
/// builds leave ONNX Runtime out, and a configured verifier then never loads.
pub const VERIFIER_SUPPORTED: bool = cfg!(feature = "verifier-onnx");

use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use daygle_dns_core::config::AiSettings;
use daygle_dns_core::error::{DaygleError, Result};
use daygle_dns_core::LogStore;
use tokio_util::sync::CancellationToken;

use crate::backend::{Channel, DomainClassifier};
use crate::scanner::{BlockSnapshot, CategorySnapshot, Scanner};
use crate::store::AiStore;
use std::path::Path;

/// How many scored verdicts one threshold trial reads.
const THRESHOLD_SAMPLES: u32 = 50_000;

/// Rebuilds the threat channel in place.
type ReloadThreat = dyn Fn() -> Result<()> + Send + Sync;

/// One model the scanner maintains: the file it writes, what is live, and
/// the retrainer that looks after it.
struct Maintained {
    learned: std::path::PathBuf,
    /// Whether the learned file is the one the live channel loaded.
    active: Arc<std::sync::atomic::AtomicBool>,
    /// The model file the live channel loaded: the baseline every candidate
    /// is judged against.
    model: Arc<ArcSwap<String>>,
    retrainer: Arc<maintain::Retrainer>,
}

impl Maintained {
    fn active(&self) -> bool {
        self.active.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn record(&self) -> Option<serde_json::Value> {
        let raw = std::fs::read(learn::stats_path(&self.learned)).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    /// The maintenance state of this model, as the status API reports it.
    fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "path": self.learned.display().to_string(),
            "present": self.learned.is_file(),
            "active": self.active(),
            "previous": self.retrainer.has_previous(),
            "candidate": self.retrainer.has_candidate(),
            "last": self.record(),
            "trial": self.retrainer.trial().to_json(),
            // The watch on a model that went live on its own: undone
            // automatically if it misbehaves before `until`.
            "watch": self.retrainer.watching().map(|(promoted_at, until)| {
                serde_json::json!({ "promoted_at": promoted_at, "until": until })
            }),
        })
    }
}

/// Everything the scanner, plugin and API need, wired together once.
pub struct AiEngine {
    pub store: Arc<AiStore>,
    pub scanner: Arc<Scanner>,
    pub settings: Arc<ArcSwap<AiSettings>>,
    snapshot: Arc<ArcSwap<BlockSnapshot>>,
    categories: Arc<ArcSwap<CategorySnapshot>>,
    plugin: Arc<plugin::AiBlockPlugin>,
    query_store: Arc<daygle_dns_authoritative::ZoneStore>,
    /// The classifier the scanner maintains for itself.
    shared: Maintained,
    maintenance: Arc<maintain::Maintenance>,
    /// Rebuilds the threat channel (live model, current verifier settings).
    reload_threat: Arc<ReloadThreat>,
    /// The maintained threat feeds.
    intel: Arc<intel::Intel>,
    /// The page-text model the maintenance step keeps trained.
    page_model: Arc<page_model::PageModel>,
    /// Registration-date lookups for new threats.
    domain_age: Arc<age::DomainAge>,
    /// The language-model server's management side (models, downloads).
    llm: Arc<llm::LlmManager>,
    install_model: ModelInstaller,
    /// The binary threat detector (`ai.binary_threat_detector`).
    detector: Arc<detector::Detector>,
    /// The model file the threat channel loaded: the classifier's, or the
    /// detector's while it is on.
    threat_model: Arc<ArcSwap<String>>,
    /// Held while what the operator said about a domain is changed.
    marks: std::sync::Mutex<()>,
}

/// Loads a model path into both live channels: what a candidate promotion and a
/// candidate rollback use to put the version's artifact in force.
type ModelInstaller = Arc<dyn Fn(&Path) -> Result<()> + Send + Sync>;

/// One verdict's structured evidence, for the console and the API.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SignalReport {
    pub domain: String,
    pub observations: Vec<assessment::SignalObservation>,
    pub observed_at: i64,
    pub confidence: f32,
    pub threat_score: f32,
    pub severity: String,
    /// The fused view of the observations.
    pub fusion: fusion::Fusion,
    /// The calibrated score, when a calibration map is in force.
    pub calibrated: Option<f32>,
    pub calibration_version: String,
    /// The score the gate compares under the live fusion mode: the calibrated
    /// assessment when a map was in force, else the assessment score (the fused
    /// one when fusion decides, the confidence otherwise).
    pub gate_score: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_discovery: Option<PageDiscoveryReport>,
    /// Read-only preview of the score with discovery evidence included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_discovery_fusion: Option<fusion::Fusion>,
    /// Whether an exact-host page finding is in the published block snapshot.
    pub page_discovery_active: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PageDiscoveryReport {
    #[serde(flatten)]
    pub reading: page::DiscoveryReading,
    pub inspected_at: i64,
    pub retry_at: i64,
    /// The page reader, calibration map and fusion mode that produced the
    /// finding. A review counts only under the scoring version that made the
    /// finding it reviewed.
    pub scoring_version: String,
}

impl PageDiscoveryReport {
    fn observation(&self) -> Option<assessment::SignalObservation> {
        Some(assessment::SignalObservation::new(
            assessment::SignalSource::Page,
            assessment::Direction::Threat,
            Some(self.reading.confidence?),
            &self.reading.evidence,
            self.inspected_at,
            assessment::ObservationScope {
                value: self.reading.final_host.clone()?,
                kind: assessment::Scope::Hostname,
            },
        ))
    }
}

impl AiEngine {
    /// Pause scheduled scans and local enforcement without changing operator settings.
    pub fn set_ha_standby(&self, paused: bool) {
        use std::sync::atomic::Ordering;
        self.plugin.standby.store(paused, Ordering::Release);
        if self.scanner.standby.swap(paused, Ordering::AcqRel) != paused {
            self.scanner.rescan_notify.notify_one();
        }
    }

    pub fn ha_standby(&self) -> bool {
        self.scanner
            .standby
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn learned_detector_path(&self) -> &Path {
        self.detector.learned_model()
    }

    /// Build the engine. `authoritative_database` locates the default
    /// verdict-store path (`ai.db` beside the zone DB) when
    /// `settings.database` is empty; `query_store` is the authoritative
    /// zone store supplying the query-log harvest.
    pub fn new(
        settings: &AiSettings,
        authoritative_database: &str,
        query_store: Arc<daygle_dns_authoritative::ZoneStore>,
        logs: Arc<LogStore>,
    ) -> Result<Arc<Self>> {
        let database_path = database_path(settings, authoritative_database);
        let store = Arc::new(AiStore::open(&database_path)?);
        // Live settings, shared by the scanner, the plugin and the threat
        // channel's threat label set, so editing `auto_block_categories` or
        // `auto_block_removals` takes effect without a restart.
        let settings_swap = Arc::new(ArcSwap::from_pointee(settings.clone()));
        // Outside evidence: the threat feeds (the last good download, until
        // the refresh loop fetches newer) and how this network uses each
        // domain.
        let intel = intel::Intel::new(store.clone(), settings_swap.clone(), logs.clone());
        let network =
            evidence::NetworkEvidence::new(store.clone(), intel.clone(), settings_swap.clone());
        let page_model = page_model::PageModel::new(
            database_path.with_file_name(page_model::PAGE_MODEL_FILE),
            store.clone(),
            network.clone(),
            logs.clone(),
        );

        // A model the scanner retrained for itself wins over the configured
        // one while it is the newer artifact and loads; a model the operator
        // configured more recently wins, so pointing a path at a new file is
        // never silently ignored, and a damaged learned file never stops the
        // AI from starting. The shipped model is the exception: updates
        // refresh it, so its timestamp says nothing about the operator's
        // choice, and the retrained model always wins over it (see
        // [`prefer_learned`]).
        let learned_shared = learn::learned_model_path(&database_path);
        if maintain::recover_rotation(&store, &learned_shared)? {
            logs.warn(
                "ai",
                "restored learned model files after an interrupted rotation",
            );
        }
        // The scoring version and this pending marker commit together before
        // the scheduled model-file rotation. If the process stopped in that
        // window, startup restores the version's artifact before choosing
        // either model channel, rebuilds its assessments and finishes the trial
        // watch/history before clearing the marker.
        let recovered_scheduled_activation =
            recover_scheduled_activation(&store, &learned_shared, &logs)?;
        let learned_reference = database_path.with_file_name(LEARNED_REFERENCE_FILE);
        let pick = |learned: &Path, configured: &str, what: &str| -> bool {
            if !prefer_learned(learned, configured) {
                return false;
            }
            if learn::model_labels(learned).is_none() {
                logs.push(
                    daygle_dns_core::LogLevel::Warn,
                    "ai",
                    format!(
                        "the retrained {what} {} could not be loaded; using the configured model instead",
                        learned.display()
                    ),
                );
                return false;
            }
            logs.push(
                daygle_dns_core::LogLevel::Info,
                "ai",
                format!(
                    "using the {what} the AI retrained for itself: {}",
                    learned.display()
                ),
            );
            true
        };
        let configured = if settings.model_path.trim() == learn::BUILTIN_BINARY_MODEL {
            let starter = database_path.with_file_name(learn::BINARY_STARTER_FILE);
            learn::prepare_binary_starter(&starter)?;
            starter.to_string_lossy().into_owned()
        } else {
            settings.model_path.clone()
        };
        let learned_binary = learn::is_binary_model(&learned_shared);
        let configured_binary = learn::is_binary_model(Path::new(configured.trim()));
        let recorded_binary_reference = learn::binary_training_record(&learned_shared)
            .as_ref()
            .and_then(|record| record["reference"].as_str())
            == Some(settings.model_path.trim());
        let recovered_binary_reference =
            if configured_binary && learned_binary && !recorded_binary_reference {
                store.active_candidate()?.is_some_and(|active| {
                    active.validation_report["binary_reference"].as_str()
                        == Some(settings.model_path.trim())
                        && threshold::model_version(&learned_shared.to_string_lossy())
                            == format!("sha256:{}", active.model_sha256)
                })
            } else {
                false
            };
        let shared_learned = recovered_scheduled_activation.is_some()
            || if configured_binary {
                learned_binary
                    && (recorded_binary_reference || recovered_binary_reference)
                    && (settings.model_path.trim() == learn::BUILTIN_BINARY_MODEL
                        || pick(&learned_shared, &configured, "classifier"))
            } else {
                !learned_binary && pick(&learned_shared, &configured, "classifier")
            };
        let shared_path = if shared_learned {
            learned_shared.to_string_lossy().into_owned()
        } else {
            configured
        };
        // Both channels run the one model, unless the binary threat detector
        // is on: then the threat channel runs it instead.
        let detector = Arc::new(detector::Detector::new(
            store.clone(),
            settings_swap.clone(),
            logs.clone(),
            network.clone(),
            &database_path,
        ));
        let threat_path = threat_model_path(&shared_path, settings, &detector, &logs);
        let content = content_channel(&shared_path, &logs)?;
        let threat = threat_channel(
            &threat_path,
            settings,
            &settings_swap,
            &logs,
            &learned_reference,
            &network,
        )?;

        // A model file that changed while the server was down (a release
        // bundle, a new configured path) is re-checked like a promotion: the
        // scanner compares the classifier's digest with the one its stored
        // verdicts were brought up to (`Scanner::model_recheck_batch`).
        let classifier_digest = Arc::new(ArcSwap::from_pointee(classifier_identity(
            &shared_path,
            &threat_path,
        )));
        let content_digest = Arc::new(ArcSwap::from_pointee(threshold::model_version(
            &shared_path,
        )));
        // The model file the threat channel loaded.
        let threat_model = Arc::new(ArcSwap::from_pointee(threat_path));

        // The channels sit behind reloadable handles, so a new model goes
        // live without a restart.
        // Whether the classifier itself is a binary model (not the threat
        // channel, which may run the detector).
        let binary_name_model = learn::is_binary_model(Path::new(shared_path.trim()));
        let content_swap = backend::Reloadable::new(content);
        let threat_swap = backend::Reloadable::new(threat);
        let snapshot = Arc::new(ArcSwap::from_pointee(BlockSnapshot::new()));
        let categories = Arc::new(ArcSwap::from_pointee(CategorySnapshot::new()));

        let shared = {
            let model = Arc::new(ArcSwap::from_pointee(shared_path));
            Maintained {
                learned: learned_shared.clone(),
                active: Arc::new(std::sync::atomic::AtomicBool::new(shared_learned)),
                retrainer: Arc::new(maintain::Retrainer::new(
                    store.clone(),
                    settings_swap.clone(),
                    logs.clone(),
                    learned_shared.clone(),
                    model.clone(),
                )),
                model,
            }
        };
        shared.retrainer.set_evidence(network.clone());
        shared.retrainer.set_binary_name_model(binary_name_model);

        // Every model that goes live - a promotion, a manual retrain or a
        // rollback - goes through these.
        let install_model: ModelInstaller = {
            let retrainer = Arc::downgrade(&shared.retrainer);
            let content_digest = content_digest.clone();
            let classifier_digest = classifier_digest.clone();
            let settings = settings_swap.clone();
            let logs = logs.clone();
            let content_swap = content_swap.clone();
            let threat_swap = threat_swap.clone();
            let model = shared.model.clone();
            let active = shared.active.clone();
            let learned = learned_shared.clone();
            let reference = learned_reference.clone();
            let network = network.clone();
            let detector = detector.clone();
            let threat_model = threat_model.clone();
            Arc::new(move |path: &Path| {
                let current = settings.load_full();
                let file = path.to_string_lossy().into_owned();
                let threat_file = threat_model_path(&file, &current, &detector, &logs);
                // Build both before installing either, so a load failure
                // never leaves the channels on different models.
                let content = content_channel(&file, &logs)?;
                let threat = threat_channel(
                    &threat_file,
                    &current,
                    &settings,
                    &logs,
                    &reference,
                    &network,
                )?;
                if let Some(retrainer) = retrainer.upgrade() {
                    retrainer.set_binary_name_model(learn::is_binary_model(path));
                }
                content_digest.store(Arc::new(String::new()));
                content_swap.replace(content);
                content_digest.store(Arc::new(threshold::model_version(&file)));
                threat_swap.replace(threat);
                announce(&logs, path == learned, "classifier", &file);
                classifier_digest.store(Arc::new(classifier_identity(&file, &threat_file)));
                threat_model.store(Arc::new(threat_file));
                model.store(Arc::new(file));
                active.store(path == learned, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            })
        };
        shared.retrainer.set_installer({
            let install = install_model.clone();
            Box::new(move |path: &Path| install(path))
        });
        // Rebuild the threat channel from the live threat model and the
        // current settings: a new verifier reference, or the verifier
        // switched on or off, takes effect without a restart.
        let reload_threat: Arc<ReloadThreat> = {
            let settings = settings_swap.clone();
            let logs = logs.clone();
            let threat_swap = threat_swap.clone();
            let reference = learned_reference.clone();
            let network = network.clone();
            let live_model = shared.model.clone();
            let detector = detector.clone();
            let threat_model = threat_model.clone();
            let classifier_digest = classifier_digest.clone();
            Arc::new(move || {
                let current = settings.load_full();
                let shared_file = live_model.load_full();
                let file = threat_model_path(&shared_file, &current, &detector, &logs);
                let channel =
                    threat_channel(&file, &current, &settings, &logs, &reference, &network)?;
                threat_swap.replace(channel);
                classifier_digest.store(Arc::new(classifier_identity(&shared_file, &file)));
                threat_model.store(Arc::new(file));
                Ok(())
            })
        };
        // A retrained or restored detector goes live in the threat channel
        // while the detector is on; off, it only waits on disk.
        detector.set_installer({
            let settings = settings_swap.clone();
            let logs = logs.clone();
            let threat_swap = threat_swap.clone();
            let reference = learned_reference.clone();
            let network = network.clone();
            let live_model = shared.model.clone();
            let threat_model = threat_model.clone();
            let classifier_digest = classifier_digest.clone();
            Box::new(move |path: &Path| {
                let current = settings.load_full();
                if !current.binary_threat_detector {
                    return Ok(());
                }
                let file = path.to_string_lossy().into_owned();
                let channel =
                    threat_channel(&file, &current, &settings, &logs, &reference, &network)?;
                threat_swap.replace(channel);
                announce(&logs, true, "threat detector", &file);
                classifier_digest.store(Arc::new(classifier_identity(
                    &live_model.load_full(),
                    &file,
                )));
                threat_model.store(Arc::new(file));
                Ok(())
            })
        });

        // The verifier's reference is refreshed from operator truth after
        // each maintenance step, and the threat channel reloaded with it.
        let refresh_reference: maintain::Step = {
            let store = store.clone();
            let settings = settings_swap.clone();
            let logs = logs.clone();
            let reference = learned_reference.clone();
            let reload = reload_threat.clone();
            let page_model = page_model.clone();
            Box::new(move || {
                let current = settings.load_full();
                page_model.maybe_retrain(&current);
                if !refresh_verifier_reference(&store, &current, &reference, &logs) {
                    return;
                }
                if let Err(e) = reload() {
                    logs.push(
                        daygle_dns_core::LogLevel::Warn,
                        "ai",
                        format!("could not reload the threat channel with the new verifier reference: {e}"),
                    );
                }
            })
        };
        let maintenance = Arc::new(maintain::Maintenance::new(
            shared.retrainer.clone(),
            refresh_reference,
        ));
        maintenance.set_detector(detector.clone());

        let scanner = Scanner::new(
            store.clone(),
            Box::new(content_swap.clone()),
            Box::new(threat_swap.clone()),
            settings_swap.clone(),
            snapshot.clone(),
            categories.clone(),
            logs.clone(),
        );
        scanner.set_maintenance(&maintenance);
        scanner.suspend_calibration(threat_model.load().as_str() != shared.model.load().as_str());
        maintenance.set_recovery({
            let store = store.clone();
            let scanner = scanner.clone();
            let settings_swap = settings_swap.clone();
            let model = shared.model.clone();
            let install = install_model.clone();
            let retrainer = shared.retrainer.clone();
            let learned = learned_shared.clone();
            let logs = logs.clone();
            let last_attempt = std::sync::atomic::AtomicI64::new(0);
            Box::new(move || {
                let now = chrono::Utc::now().timestamp();
                if !change_left_unfinished(&store, &scanner, now).unwrap_or(false)
                    || now - last_attempt.load(std::sync::atomic::Ordering::Relaxed)
                        < HELD_RECOVERY_RETRY_SECS
                {
                    return;
                }
                last_attempt.store(now, std::sync::atomic::Ordering::Relaxed);
                if let Err(error) = recover_held_scoring(
                    &store,
                    &scanner,
                    &settings_swap,
                    &model,
                    &install,
                    &retrainer,
                    &learned,
                    &logs,
                ) {
                    logs.warn(
                        "ai",
                        format!(
                            "AI could not recover from the failed scoring change ({error}); it tries again in {} minutes",
                            HELD_RECOVERY_RETRY_SECS / 60
                        ),
                    );
                }
            })
        });
        scanner.set_page_model(page_model.clone());
        scanner.set_intel(intel.clone());
        scanner.set_classifier_digest(classifier_digest);
        scanner.set_content_digest(content_digest);
        // A promoted candidate is already in force at startup: its calibration
        // map and signal weights are what the scanner applies from the first
        // cycle. With no active candidate (every existing install) these stay
        // the identity map and the default weights.
        let startup_model = shared.model.load_full();
        let mismatched_candidate =
            reconcile_scoring(&store, &scanner, &settings_swap, &startup_model, &logs)?;
        if mismatched_candidate || recovered_scheduled_activation.is_some() {
            // A scheduled version is committed before its in-memory scoring
            // and model installation. Re-score on startup even when artifact
            // recovery succeeded, so a stop between record commit and rescore
            // cannot leave stored verdicts tagged with the prior calibration.
            scanner.rescore_assessments(&settings_swap.load_full())?;
        }
        // Maintenance installs models too (a retrain, a scheduled promotion, a
        // restore), and the scanner is the only holder of the map in force, so
        // the engine hands the retrainer the step that retires a stale one.
        let installed_scanner = scanner.clone();
        shared.retrainer.set_shadow_scoring(Box::new({
            let store = store.clone();
            let logs = logs.clone();
            let reference = learned_reference.clone();
            let network = network.clone();
            let intel = intel.clone();
            let scanner = scanner.clone();
            move |path, settings, started, ends| {
                let model_path = path.to_string_lossy();
                let model = threshold::model_version(&model_path);
                if model.starts_with("unreadable:") {
                    return Err(DaygleError::Config(
                        "shadow model artifact is unreadable".to_string(),
                    ));
                }
                let mut seen = std::collections::HashSet::new();
                let mut reviewed = Vec::new();
                let binary = learn::is_binary_model(path);
                let index = intel.index();
                if binary {
                    reviewed = learn::binary_outcomes(&store, settings, &index, true, ends)?;
                }
                for correction in if binary {
                    Vec::new()
                } else {
                    store.corrections_between(started, ends)?
                } {
                    let domain = correction
                        .domain
                        .trim()
                        .trim_matches('.')
                        .to_ascii_lowercase();
                    if !seen.insert(domain.clone()) {
                        continue;
                    }
                    let threat = match correction.action.as_str() {
                        "category" if settings.is_auto_block_category(&correction.category) => true,
                        "not_threat" => false,
                        _ => continue,
                    };
                    reviewed.push((domain, threat, threshold::LabelSource::OperatorCorrection));
                    if reviewed.len() == 512 {
                        break;
                    }
                }
                if reviewed.len() < calibration::MIN_FIT_SAMPLES + calibration::MIN_EVAL_SAMPLES {
                    return Ok(serde_json::json!({
                        "scope": "hostname_and_network",
                        "passed": false,
                        "reason": if binary { "insufficient independent held-out binary outcomes" }
                            else { "insufficient explicit reviews during the shadow trial" },
                        "reviews": reviewed.len(),
                        // A classifier short of reviews is still promoted on
                        // the automatic checks it passed, under the scoring
                        // in force (see `conclude_trial`). A binary candidate
                        // short of held-out outcomes has no such fallback.
                        "insufficient_reviews": !binary,
                    }));
                }
                let frozen = Arc::new(ArcSwap::from_pointee(settings.clone()));
                let backend =
                    threat_channel(&model_path, settings, &frozen, &logs, &reference, &network)?;
                // A listing used as the label must not also boost the score
                // that gets credit for detecting this evaluation name.
                let withheld_intel = intel::IntelIndex::default();
                let replay_index = if binary {
                    &withheld_intel
                } else {
                    index.as_ref()
                };
                let weights = scanner.signal_weights();
                // Replay each reviewed domain through the same assessment,
                // page/LLM evidence and policy rails the live gate uses. The
                // active calibration is the one in force; the trial's own map
                // is fitted below on these replayed scores.
                let calibration = store.active_calibration()?;
                let context = replay::ReplayContext::new(
                    &store,
                    settings,
                    calibration.as_ref(),
                    weights.clone(),
                )?;
                let mut policy_blocked = 0usize;
                let mut escalation_blocked = 0usize;
                let samples = reviewed
                    .into_iter()
                    .map(|(domain, threat, label)| {
                        let verdict = backend
                            .classify(&backend::ClassificationInput::domain_only(domain.clone()));
                        let outcome =
                            context.replay_review(&domain, verdict.as_ref(), replay_index, ends);
                        if outcome.policy_blocked.is_some() {
                            policy_blocked += 1;
                            if outcome.threat {
                                escalation_blocked += 1;
                            }
                        }
                        threshold::Sample {
                            registrable: assessment::registrable(&domain),
                            domain,
                            score: outcome.score,
                            group: match label {
                                threshold::LabelSource::FeedListing => threshold::Group::Confirmed,
                                threshold::LabelSource::Popular
                                | threshold::LabelSource::Established => {
                                    threshold::Group::Established
                                }
                                _ => threshold::Group::Correction,
                            },
                            label,
                            threat: Some(threat),
                            scored_at: ends,
                            policy_blocked: outcome.policy_blocked,
                        }
                    })
                    .collect();
                let mut report = if binary {
                    threshold::tune_replayed_scores_for_model(samples, &model, settings, ends, true)
                } else {
                    threshold::tune_replayed_scores(samples, &model, settings, ends)
                };
                if binary {
                    report["binary_reference"] = serde_json::json!(settings.model_path.trim());
                }
                report["scope"] = serde_json::json!("hostname_page_llm_network_and_policy");
                report["policy_rails"] = context.rails();
                report["policy_blocked"] = serde_json::json!(policy_blocked);
                report["escalation_blocked"] = serde_json::json!(escalation_blocked);
                report["signal_weights"] =
                    serde_json::to_value(&weights).unwrap_or(serde_json::Value::Null);
                Ok(report)
            }
        }));
        shared.retrainer.set_installed(Box::new({
            let store = store.clone();
            let settings = settings_swap.clone();
            let logs = logs.clone();
            move |path: &Path| {
                if let Err(error) = restore_binary_rollback_scoring(
                    &store,
                    &installed_scanner,
                    &settings,
                    &path.to_string_lossy(),
                ) {
                    installed_scanner.stage_scoring(true);
                    logs.warn(
                        "ai",
                        format!(
                            "could not restore scoring for the rolled-back binary model: {error}"
                        ),
                    );
                    return;
                }
                retire_calibration_for_changed_model(
                    &store,
                    &installed_scanner,
                    &settings.load_full(),
                    &path.to_string_lossy(),
                    &logs,
                );
            }
        }));
        let domain_age =
            age::DomainAge::new(store.clone(), daygle_dns_policy::rdap::IANA_BOOTSTRAP);
        scanner.set_domain_age(domain_age.clone());

        let plugin = plugin::AiBlockPlugin::new(
            scanner.policy_blocks(),
            categories.clone(),
            scanner.exemptions(),
            settings_swap.clone(),
        );
        plugin.set_shadow_policy(scanner.shadow_policy.clone());
        let engine = Arc::new(Self {
            store,
            scanner,
            settings: settings_swap,
            snapshot,
            categories,
            plugin,
            query_store,
            shared,
            maintenance,
            reload_threat,
            intel,
            page_model,
            domain_age,
            llm: llm::LlmManager::new(),
            install_model,
            detector,
            threat_model,
            marks: std::sync::Mutex::new(()),
        });
        // A scheduled promotion records what it validated through the same
        // candidate ledger a manual promotion uses. The hook is installed
        // once, after the engine exists, so the retrainer can call back into
        // the activation service without owning the configuration.
        engine.shared.retrainer.set_activation(Box::new({
            let owner = Arc::downgrade(&engine);
            move |artifact, live, activation| {
                let engine = owner.upgrade().ok_or_else(|| {
                    DaygleError::Internal(
                        "the engine shut down before scheduled activation".to_string(),
                    )
                })?;
                let (promoted, undo) =
                    engine.record_scheduled_activation(artifact, live, activation)?;
                let engine_for_undo = engine.clone();
                let engine_for_complete = engine.clone();
                Ok(crate::maintain::ActivationUndo::new(
                    move || engine_for_undo.undo_scheduled_activation(undo),
                    move || {
                        engine_for_complete.publish_scheduled_scoring(&promoted);
                        engine_for_complete
                            .shared
                            .retrainer
                            .complete_recovered_activation(&promoted)
                    },
                ))
            }
        }));
        if let Some(candidate) = recovered_scheduled_activation {
            engine
                .shared
                .retrainer
                .complete_recovered_activation(&candidate)?;
        }
        Ok(engine)
    }

    /// Keep the threat feeds downloaded and fresh until `shutdown`. `mirror`
    /// gives `policy.feed_mirror` (a base URL, or empty).
    pub async fn run_threat_feeds(
        &self,
        mirror: impl Fn() -> String + Send + 'static,
        shutdown: CancellationToken,
    ) {
        self.intel.clone().run(mirror, shutdown).await;
    }

    /// Look registration dates up through `url` (`policy.rdap_bootstrap`).
    pub fn set_rdap_bootstrap(&self, url: &str) {
        self.domain_age.set_bootstrap(url);
    }

    /// Never judge the server's own names, the operator's domain they sit
    /// under, or the hosts it downloads blocklists and feeds from (see
    /// [`scanner::ConfiguredHosts`]). Read from the live configuration at
    /// each refresh. Set once, at startup.
    pub fn set_configured_hosts(&self, hosts: scanner::ConfiguredHosts) {
        self.scanner.set_configured_hosts(hosts);
    }

    /// Confirm the AI's own findings with Google Safe Browsing: the server's
    /// one copy of the lists, which does nothing until
    /// `policy.safe_browsing_key` is set. Set once, at startup.
    pub fn set_safe_browsing(
        &self,
        safe_browsing: Arc<daygle_dns_policy::safe_browsing::SafeBrowsing>,
    ) {
        self.scanner.set_safe_browsing(safe_browsing);
    }

    /// The threat feed listing `domain` (as the AI uses the feeds now).
    pub fn threat_feed_for(&self, domain: &str) -> Option<&'static intel::IntelFeed> {
        self.intel.index().feed_for(domain)
    }

    /// The evidence inputs behind a stored threat verdict, each scored on its
    /// own: what the console shows as the Signals column and in the explain
    /// panel. None of them decides anything yet (see [`crate::signals`]).
    pub fn verdict_signals(
        &self,
        domain: &str,
        threat_score: f32,
        evidence: &str,
    ) -> Vec<signals::Signal> {
        let index = self.intel.index();
        signals::for_verdict(
            &signals::Context {
                store: &self.store,
                intel: &index,
            },
            domain,
            threat_score,
            evidence,
        )
    }

    /// The threshold trial in force (if any) and the most recent trials.
    pub fn threshold_status(
        &self,
        limit: u32,
    ) -> Result<(Option<store::ThresholdTrial>, Vec<store::ThresholdTrial>)> {
        Ok((
            self.store.applied_threshold_trial()?,
            self.store.threshold_trials(limit)?,
        ))
    }

    /// Download every threat feed now (the update-feeds API).
    pub fn update_threat_feeds(&self) {
        self.intel.update_now();
    }

    /// The language-model server's management side, for the console.
    pub fn llm(&self) -> Arc<llm::LlmManager> {
        self.llm.clone()
    }

    /// Each threat feed with its download state, for the status API.
    pub fn intel_status(&self) -> Vec<serde_json::Value> {
        self.intel.status()
    }

    /// The page-text model's state, for the status API.
    pub fn page_model_status(&self) -> serde_json::Value {
        self.page_model.status()
    }

    /// The plugin to install into the policy engine.
    pub fn block_plugin(&self) -> Arc<plugin::AiBlockPlugin> {
        self.plugin.clone()
    }

    /// Let the live client groups override the enforcement mode per client
    /// (their `ai_mode` setting: inherit, enforce, record only).
    pub fn set_client_groups(&self, groups: Arc<ArcSwap<daygle_dns_policy::AdvancedBlocking>>) {
        self.scanner.set_client_groups(groups.clone());
        self.shared.retrainer.set_client_groups(groups.clone());
        self.plugin.set_client_groups(groups);
    }

    /// The model the scanner maintains for itself, beside `ai.db`.
    pub fn learned_model_path(&self) -> &Path {
        &self.shared.learned
    }

    /// The model's maintenance state, for the status API.
    pub fn maintained_status(&self) -> serde_json::Value {
        let mut status = self.shared.status();
        status["detector"] = self.detector.status();
        status["detector"]["active"] = serde_json::json!(self.detector_active());
        status
    }

    /// The identity of the model whose threat scores the gate compares: the
    /// classifier's digest, joined by the detector's while the detector runs.
    /// Threshold trials are measured on threat scores, so they are recorded
    /// against this, not against the classifier alone.
    pub fn scoring_model(&self) -> String {
        classifier_identity(
            &self.shared.model.load_full(),
            &self.threat_model.load_full(),
        )
    }

    /// What decides the scores now: the models, the calibration, the
    /// candidate and the block threshold.
    pub fn in_force(&self) -> Result<Vec<String>> {
        // Neither model file need be the one that scores threats now, so both
        // are told by their time and size.
        let file = |path: &Path| {
            let found = std::fs::metadata(path).ok();
            let changed = found.as_ref().and_then(|m| m.modified().ok());
            format!("{changed:?} {:?}", found.map(|m| m.len()))
        };
        let calibration = self.store.active_calibration()?;
        let trial = self.store.applied_threshold_trial()?;
        let candidate = self.store.active_candidate()?;
        Ok(vec![
            self.scoring_model(),
            file(self.shared.retrainer.learned_model()),
            file(self.detector.learned_model()),
            calibration.map(|c| c.version).unwrap_or_default(),
            trial.map(|t| t.id.to_string()).unwrap_or_default(),
            candidate.map(|c| c.id.to_string()).unwrap_or_default(),
            self.settings.load().block_threshold.to_string(),
        ])
    }

    /// Whether the threat channel runs the binary threat detector now.
    pub fn detector_active(&self) -> bool {
        self.threat_model.load().as_str() != self.shared.model.load().as_str()
    }

    /// Retrain the binary threat detector now; it goes live if it passes its
    /// checks.
    pub fn retrain_detector(&self) -> Result<detector::DetectorStats> {
        self.detector.retrain()
    }

    /// Put the previous binary threat detector back.
    pub fn rollback_detector(&self) -> Result<()> {
        self.detector.rollback()
    }

    pub fn autonomy_readiness(&self) -> Result<serde_json::Value> {
        let settings = self.settings.load_full();
        let mut status = self.shared.retrainer.readiness()?;
        status["advancement"] = serde_json::json!(settings.authority.advancement);
        status["authority"] = serde_json::Value::Array(
            self.scanner
                .authority_decisions(&settings)?
                .iter()
                .map(authority::AuthorityDecision::to_json)
                .collect(),
        );
        let page_can_enforce = settings.fetch_pages
            && settings.monitor_page_discovery
            && settings.enforce_page_discovery
            && settings.page_rule != daygle_dns_core::config::PageRule::Evidence;
        let now = chrono::Utc::now().timestamp();
        status["accuracy"] = self
            .store
            .finding_outcomes(now)?
            .accuracy_json(self.outcome_sources_unhealthy(now).as_deref());
        let held = self.intel.outcome_sources_unhealthy(now);
        for (cohort, key) in [
            (store::AuditCohort::SkippedThreat, "skipped_threat_audit"),
            (store::AuditCohort::DisputedThreat, "disputed_threat_audit"),
            (
                store::AuditCohort::AllowedRecursive,
                "allowed_traffic_audit",
            ),
        ] {
            let mut audit = self.store.threat_audit(cohort, now)?;
            audit["held"] = serde_json::json!(held);
            status[key] = audit;
        }
        status["category_validation"] = self.scanner.category_validation_report(&settings);
        status["live_shadow"] = serde_json::json!(self
            .scanner
            .shadow_policy
            .load()
            .as_deref()
            .map(shadow::ShadowPolicy::report));
        status["recent_finding_decisions"] =
            serde_json::json!(self.store.recent_finding_decisions(now)?);
        // Possible hacked subdomains (monitor only): what was found, and
        // whether a threat feed has since listed the exact hostname, which is
        // the independent check a later rollout would earn blocking from.
        let index = self.intel.index();
        let findings: Vec<serde_json::Value> = self
            .store
            .trusted_parent_findings(now, 50)?
            .into_iter()
            .map(|(domain, evidence, inspected_at)| {
                serde_json::json!({
                    "domain": domain,
                    "evidence": evidence,
                    "inspected_at": inspected_at,
                    "listed_by_feed": index.attribution(&domain).is_some(),
                })
            })
            .collect();
        status["hacked_subdomains"] = serde_json::json!({
            "monitor_only": true,
            "findings": findings,
        });
        status["enforcement_holds"] = serde_json::json!({
            "global_record_only": settings.mode != daygle_dns_core::config::AiMode::Enforce,
            "binary_starter": backend::is_binary_starter(&self.threat_backend_name()),
            "page_policy": !page_can_enforce,
        });
        Ok(status)
    }

    /// Why outcomes of the model's findings are not being settled now (see
    /// [`intel::Intel::outcome_sources_unhealthy`]; also while Google Safe
    /// Browsing has a key but no current lists), or `None`.
    pub fn outcome_sources_unhealthy(&self, now: i64) -> Option<String> {
        self.scanner.outcomes_held(now)
    }

    /// The accuracy line for the scheduled report.
    pub fn accuracy_report_line(&self) -> Result<String> {
        let now = chrono::Utc::now().timestamp();
        Ok(self
            .store
            .finding_outcomes(now)?
            .accuracy_line(self.outcome_sources_unhealthy(now).as_deref()))
    }

    /// Run the scheduled maintenance step now - judge a candidate whose
    /// trial ended, or build one when due, then refresh the verifier
    /// reference. The scan loop calls the same step after each cycle.
    /// Returns the build, if one ran.
    pub fn run_due_maintenance(&self) -> Option<Result<learn::TrainingStats>> {
        // With autonomy off the AI does not build, trial or promote models on
        // its own (see `Maintenance::run`, which the scan loop calls too); the
        // operator's explicit retrain still runs.
        self.maintenance.run()
    }

    /// Reserve the scoring lifecycle across a manual operation, including
    /// publication to the configuration store when the caller owns it.
    pub async fn lock_scoring_change(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.maintenance.lock_scoring_change().await
    }

    pub fn threshold_evidence(
        &self,
    ) -> Result<(threshold::Readiness, Vec<store::ThresholdVerifiedDomain>)> {
        let settings = self.settings.load_full();
        let verified = self.store.threshold_verified_domains()?;
        let samples = self.threshold_samples(&settings, &verified, false)?;
        Ok((
            threshold::readiness(&samples, settings.threshold_fpr_target),
            verified,
        ))
    }

    pub fn add_threshold_verified_domains(&self, domains: &[String], threat: bool) -> Result<()> {
        if domains.is_empty() || domains.len() > 500 {
            return Err(DaygleError::Config("Enter 1 to 500 hostnames".to_string()));
        }
        let normalized = daygle_dns_core::config::normalize_domains(domains.iter().cloned());
        for domain in &normalized {
            if domain.len() > 253
                || !domain.contains('.')
                || domain.parse::<std::net::IpAddr>().is_ok()
                || domain.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return Err(DaygleError::Config(format!("Invalid hostname: {domain}")));
            }
        }
        if normalized.is_empty() {
            return Err(DaygleError::Config(
                "Enter at least one hostname".to_string(),
            ));
        }
        self.store
            .save_threshold_verified_domains(&normalized.into_iter().collect::<Vec<_>>(), threat)
    }

    fn threshold_samples(
        &self,
        settings: &AiSettings,
        verified: &[store::ThresholdVerifiedDomain],
        score_verified: bool,
    ) -> Result<Vec<threshold::Sample>> {
        let index = self.intel.index();
        let mut samples = threshold::collect(&self.store, &index, settings, THRESHOLD_SAMPLES)?;
        if verified.is_empty() {
            return Ok(samples);
        }
        let names: std::collections::HashSet<_> =
            verified.iter().map(|entry| entry.domain.as_str()).collect();
        samples.retain(|sample| !names.contains(sample.domain.as_str()));
        let calibration = self.scanner.calibration_map();
        let scored = if score_verified {
            let context = replay::ReplayContext::new(
                &self.store,
                settings,
                calibration.as_ref(),
                self.scanner.signal_weights(),
            )?;
            let pending: Vec<_> = verified
                .iter()
                .map(|entry| (entry.domain.clone(), Channel::Threat))
                .collect();
            let now = chrono::Utc::now().timestamp();
            self.scanner
                .classify_all(&pending, 1)
                .iter()
                .zip(verified)
                .map(|(verdict, entry)| {
                    let replay = context.replay_threshold_review(
                        &entry.domain,
                        verdict.as_ref(),
                        &index,
                        now,
                    );
                    (replay.gate_score(), replay.policy_blocked)
                })
                .collect()
        } else {
            vec![(0.0, None); verified.len()]
        };
        for (entry, (score, policy_blocked)) in verified.iter().zip(scored) {
            samples.push(threshold::Sample {
                domain: entry.domain.clone(),
                registrable: assessment::registrable(&entry.domain),
                score,
                group: threshold::Group::Correction,
                label: threshold::LabelSource::VerifiedDomain,
                threat: Some(entry.threat),
                // A replay has no historical live classification time.
                scored_at: 0,
                policy_blocked,
            });
        }
        Ok(samples)
    }

    /// Run a threshold trial over the stored verdicts and the operator's
    /// corrections, and record it. It changes nothing: the candidate is
    /// applied only when the operator says so.
    pub fn run_threshold_trial(&self) -> Result<store::ThresholdTrial> {
        let settings = self.settings.load_full();
        let model = self.scoring_model();
        let scoring = self.threshold_scoring_context(&settings);
        let verified = self.store.threshold_verified_domains()?;
        let samples = self.threshold_samples(&settings, &verified, true)?;
        let report = threshold::run_above(
            &samples,
            settings.threshold_fpr_target,
            settings.block_threshold,
            settings.confidence_floor,
        );
        if model != self.scoring_model()
            || scoring != self.threshold_scoring_context(&self.settings.load_full())
        {
            return Err(DaygleError::Config(
                "scoring changed during the threshold trial; run it again".to_string(),
            ));
        }
        let mut report_json = serde_json::to_value(&report).map_err(|error| {
            DaygleError::Internal(format!("could not serialize threshold trial: {error}"))
        })?;
        report_json["scoring"] = scoring;
        let record = store::NewThresholdTrial {
            model,
            base_threshold: settings.block_threshold,
            candidate: report.candidate.unwrap_or(settings.block_threshold),
            fpr_target: settings.threshold_fpr_target,
            passed: report.passed,
            report: report_json.to_string(),
        };
        self.store.save_threshold_trial(&record)
    }

    /// The scoring inputs a threshold trial measures, apart from the model
    /// artifact identity recorded in its own column.
    pub fn threshold_scoring_context(&self, settings: &AiSettings) -> serde_json::Value {
        serde_json::json!({
            "fusion": settings.fusion,
            "confidence_floor": settings.confidence_floor,
            "calibration": self.scanner.calibration_map().map(|map| map.version),
            "weights": self.scanner.signal_weights(),
            "threat_labels": settings.threat_labels(),
        })
    }

    /// Put the previous model back in front of the scanner, live. Reversible:
    /// the model it replaces becomes the previous one.
    pub fn rollback_learned_model(&self) -> Result<()> {
        self.shared.retrainer.rollback()
    }

    /// Retrain the classifier now and put it live at once (the
    /// operator's explicit choice, so no shadow trial).
    pub fn retrain_learned_model(&self) -> Result<learn::TrainingStats> {
        self.shared.retrainer.retrain()
    }

    /// Kick the scanner for one immediate cycle (used by the rescan API).
    pub fn trigger_rescan(&self) {
        self.scanner.rescan_notify.notify_one();
    }

    /// Add an `allow` override and refresh the snapshots immediately.
    pub fn set_allow_override(&self, domain: &str, reason: &str) -> Result<()> {
        self.store.set_override(domain, "allow", reason)?;
        self.refresh_snapshot_now();
        Ok(())
    }

    /// Operator correction: `domain` is not a threat, whatever the model said.
    /// The threat verdict is kept for audit and retraining, but it stops
    /// blocking and leaves the exported threat list until the mark is cleared.
    pub fn set_not_threat_override(&self, domain: &str, reason: &str) -> Result<()> {
        // A threat label the operator set earlier says the opposite: the
        // newer decision wins.
        if self
            .store
            .category_override(domain)?
            .is_some_and(|label| self.settings.load().is_auto_block_category(&label))
        {
            self.store.clear_category_override(domain)?;
        }
        self.store.set_override(domain, "not_threat", reason)?;
        self.refresh_snapshot_now();
        Ok(())
    }

    /// Relabel `domain` as `category`: the operator's word on the domain,
    /// on both tabs. A label ticked as a threat makes it a threat (it
    /// blocks in enforce mode, whatever the model said); any other label is
    /// an ordinary category and stops the model's threat verdict from
    /// blocking. The scanner keeps classifying the domain underneath.
    pub fn set_category_override(&self, domain: &str, category: &str) -> Result<()> {
        if self.settings.load().is_auto_block_category(category) {
            // "Not a threat" says the opposite; the newer decision wins.
            if self
                .store
                .list_overrides()?
                .iter()
                .any(|o| o.domain == domain && o.action == "not_threat")
            {
                self.store.clear_override(domain)?;
            }
        }
        self.store.set_category_override(domain, category)?;
        self.refresh_snapshot_now();
        Ok(())
    }

    /// Change what the operator said about `domain` with `change`, if what
    /// they said so far passes `check`. Returns what `change` does, and the
    /// mark as it is then.
    pub fn change_mark(
        &self,
        domain: &str,
        check: impl Fn(&store::DomainMark) -> bool,
        change: impl FnOnce(&Self) -> Result<bool>,
    ) -> Result<(bool, store::DomainMark)> {
        let _marks = self.marks.lock().unwrap_or_else(|e| e.into_inner());
        if !check(&self.store.domain_mark(domain)?) {
            return Err(DaygleError::Changed("what was said about it".to_string()));
        }
        let changed = change(self)?;
        Ok((changed, self.store.domain_mark(domain)?))
    }

    /// Drop a category relabel, so the model's label applies again.
    pub fn clear_category_override(&self, domain: &str) -> Result<bool> {
        let existed = self.store.clear_category_override(domain)?;
        if existed {
            self.refresh_snapshot_now();
        }
        Ok(existed)
    }

    /// Drop an override and refresh the block snapshot immediately.
    pub fn clear_override(&self, domain: &str) -> Result<bool> {
        let existed = self.store.clear_override(domain)?;
        if existed {
            self.refresh_snapshot_now();
        }
        Ok(existed)
    }

    /// Apply edited settings to the running engine: the scanner, the plugin
    /// and the threat channel read them live, the snapshots are rebuilt
    /// under the new rules and a scan is started. A verifier change reloads
    /// the threat channel in place. Returns whether the change also needs a
    /// restart: the models and the database are loaded once, at startup.
    pub fn apply_settings(&self, new: &AiSettings) -> bool {
        let old = self.settings.load_full();
        let mut restart = needs_restart(&old, new);
        let verifier_changed = verifier_changed(&old, new);
        self.settings.store(Arc::new(new.clone()));
        // The outside evidence was switched: the threat verdicts it touches
        // are re-checked on the next scan rather than at their expiry.
        if old.threat_feeds != new.threat_feeds
            || old.network_evidence != new.network_evidence
            || old.domain_age != new.domain_age
        {
            self.intel.recheck_evidence();
        }
        let detector_changed = old.binary_threat_detector != new.binary_threat_detector;
        if (verifier_changed || detector_changed) && !restart {
            if let Err(e) = (self.reload_threat)() {
                tracing::warn!(error = %e, "could not reload the threat channel");
                restart = true;
            }
        }
        if detector_changed && !restart {
            // The calibration map was fitted on the model that scored threats
            // before, so it applies only while that model is back; the stored
            // scores follow at once. The changed model identity re-checks the
            // stored verdicts a batch per scan.
            self.scanner.suspend_calibration(self.detector_active());
            if let Err(e) = self.scanner.rescore_assessments(new) {
                tracing::warn!(
                    error = %e,
                    "could not re-score stored verdicts for the threat detector change"
                );
            }
            self.detector.note(if new.binary_threat_detector {
                "the binary threat detector now detects threats; the category model keeps naming sites"
            } else {
                "the category model detects threats again; the binary threat detector is off"
            });
        }
        // The label list moving is a decision about what the stored threat
        // verdicts mean, so the store follows it now: a label the operator
        // stopped treating as a threat takes its detections with it (a later
        // re-tick starts over from a fresh classification), and a label newly
        // declared a threat re-queues the domains whose categorization
        // already carries it, since while it was an ordinary category the
        // threat channel stored a `skipped` row. Both are bounded to the
        // domains in question and start the moment the list changes rather
        // than at each verdict's TTL.
        // Both sides are the effective set, so unticking a built-in family
        // through `auto_block_removals` withdraws its verdicts exactly as
        // editing the list does.
        let old_labels = old.threat_labels();
        let new_labels = new.threat_labels();
        let mut removed: Vec<String> = old_labels
            .iter()
            .filter(|label| !new.is_auto_block_category(label))
            .cloned()
            .collect();
        // `binary-threat` counts as a threat without being listed, until it
        // is unticked; unticking it withdraws its verdicts like any label.
        let binary = backend::BINARY_THREAT_LABEL;
        if old.label_role(binary) != daygle_dns_core::config::LabelRole::Suppressed
            && new.label_role(binary) == daygle_dns_core::config::LabelRole::Suppressed
            && !removed.iter().any(|label| label == binary)
        {
            removed.push(binary.to_string());
        }
        if !removed.is_empty() {
            match self.store.delete_threats_for_labels(&removed) {
                Ok(deleted) if deleted > 0 => tracing::info!(
                    labels = ?removed,
                    deleted,
                    "deleted threat verdicts for labels no longer treated as threats"
                ),
                Ok(_) => {}
                Err(e) => tracing::warn!(
                    error = %e,
                    "could not delete threat verdicts for removed labels"
                ),
            }
        }
        let added: Vec<String> = new_labels
            .iter()
            .filter(|label| !old.is_auto_block_category(label))
            .cloned()
            .collect();
        if !added.is_empty() {
            match self.store.requeue_threats_for_labels(&added) {
                Ok(queued) if queued > 0 => tracing::info!(
                    labels = ?added,
                    queued,
                    "re-queued threat verdicts for newly declared threat labels"
                ),
                Ok(_) => {}
                Err(e) => tracing::warn!(
                    error = %e,
                    "could not re-queue threat verdicts for newly declared labels"
                ),
            }
        }
        // Fusion decides which score the gate compares, so a mode change makes
        // every stored assessment describe the previous rule. Re-score them
        // before the snapshots are rebuilt: enforcement never compares a score
        // another mode produced, and the trial and the export then read the
        // numbers the gate uses.
        if old.fusion != new.fusion {
            match self.scanner.rescore_assessments(new) {
                Ok(0) => {}
                Ok(rescored) => tracing::info!(
                    rescored,
                    fusion = new.fusion.as_str(),
                    "re-scored stored verdicts for the new fusion mode"
                ),
                Err(e) => tracing::warn!(
                    error = %e,
                    "could not re-score stored verdicts for the changed fusion mode; they keep their confidence until reclassified"
                ),
            }
        }
        self.refresh_snapshot_now();
        self.trigger_rescan();
        restart
    }

    /// Force a snapshot rebuild from the current store contents.
    pub fn refresh_snapshot_now(&self) {
        self.scanner
            .refresh_snapshot(chrono::Utc::now().timestamp());
    }

    /// Run scan + expiry cycles until `shutdown` fires.
    pub async fn run_forever(self: Arc<Self>, shutdown: CancellationToken) {
        self.scanner
            .clone()
            .run_forever(self.query_store.clone(), shutdown)
            .await;
    }

    /// Snapshot accessor for the block test harness.
    pub fn snapshot(&self) -> Arc<ArcSwap<BlockSnapshot>> {
        self.snapshot.clone()
    }

    /// The category model in use: the learned model when one is active,
    /// otherwise the configured one. It finds threats too, unless the binary
    /// threat detector does.
    pub fn live_model_path(&self) -> String {
        self.shared.model.load_full().to_string()
    }

    /// Snapshot accessor for the category snapshot (tests and diagnostics).
    pub fn category_snapshot(&self) -> Arc<ArcSwap<CategorySnapshot>> {
        self.categories.clone()
    }

    /// The pipelines actually running, one per channel (e.g.
    /// `fasttext (categories) / fasttext+minilm-onnx (threats)`); both
    /// channels collapse to the bare name when they run the same pipeline. A
    /// missing model file falls back to `heuristic`, whatever the settings
    /// say.
    pub fn backend_name(&self) -> String {
        self.scanner.backend_name()
    }

    /// The content-categorization pipeline actually running.
    pub fn content_backend_name(&self) -> String {
        self.scanner.content_backend_name()
    }

    /// The threat-detection pipeline actually running (verifier included).
    pub fn threat_backend_name(&self) -> String {
        self.scanner.threat_backend_name()
    }

    pub fn binary_name_model_active(&self) -> bool {
        backend::is_binary_backend(&self.threat_backend_name())
    }

    /// The labels treated as threats right now: the settings' list, plus
    /// `binary-threat` while a binary model detects threats.
    pub fn effective_threat_labels(&self) -> Vec<String> {
        let mut labels = self.settings.load().threat_labels();
        let binary = backend::BINARY_THREAT_LABEL;
        if self.binary_name_model_active()
            && self.automatic_threat_label_role(binary)
                == daygle_dns_core::config::LabelRole::Threat
            && !labels.iter().any(|label| label == binary)
        {
            labels.push(binary.to_string());
        }
        labels
    }

    pub fn automatic_threat_label_role(
        &self,
        category: &str,
    ) -> daygle_dns_core::config::LabelRole {
        use daygle_dns_core::config::LabelRole;
        let role = self.settings.load().label_role(category);
        if category == backend::BINARY_THREAT_LABEL
            && self.binary_name_model_active()
            && role != LabelRole::Suppressed
        {
            LabelRole::Threat
        } else {
            role
        }
    }

    /// Domains that qualify for auto-blocking now, counted by category:
    /// blocked in enforce mode, what would be blocked in train mode.
    pub fn blockable_counts(&self) -> Result<std::collections::BTreeMap<String, usize>> {
        let cfg = self.settings.load();
        let mut counts = std::collections::BTreeMap::new();
        for block in self
            .scanner
            .eligible_blocks(&cfg, chrono::Utc::now().timestamp())?
            .values()
        {
            *counts.entry(block.category.clone()).or_insert(0) += 1;
        }
        Ok(counts)
    }

    /// The threat list as blocking sees it, with the confidence that qualified
    /// each row: the stored threats narrowed by everything the block snapshot
    /// applies (the label list with the shared classifier, and exemptions on
    /// the domain or any parent), strongest first.
    pub fn export_threats(&self) -> Result<Vec<(String, String, f32, i64)>> {
        let cfg = self.settings.load_full();
        let now = chrono::Utc::now().timestamp();
        let eligible = self.scanner.eligible_blocks(&cfg, now)?;
        // The operator's own threat labels are exported at full confidence,
        // with their label and no expiry, in place of the model's row.
        let mut rows: Vec<(String, String, f32, i64)> = self
            .store
            .export_threats(now, cfg.block_threshold, cfg.fusion)?
            .into_iter()
            .filter(|(domain, ..)| {
                eligible
                    .get(domain)
                    .is_some_and(|block| block.expires_at != i64::MAX)
            })
            .collect();
        let mut labelled: Vec<(String, String, f32, i64)> = eligible
            .into_iter()
            .filter(|(_, block)| block.expires_at == i64::MAX)
            .map(|(domain, block)| (domain, block.category, 1.0, i64::MAX))
            .collect();
        labelled.sort_by(|a, b| a.0.cmp(&b.0));
        labelled.append(&mut rows);
        Ok(labelled)
    }

    /// Categories the loaded backend can emit (model labels or heuristic
    /// rules), for the console's auto-block category picker.
    pub fn backend_categories(&self) -> Vec<String> {
        self.scanner.categories()
    }
}

impl AiEngine {
    /// The structured observations behind one threat verdict, with the fused
    /// view and the score the gate compares. Stored observations are returned
    /// as they were recorded; a verdict from before observations existed has
    /// them rebuilt from the sources available now, which the report marks
    /// with its `observed_at`.
    pub fn signal_report(&self, domain: &str) -> Result<Option<SignalReport>> {
        let Some(row) = self.store.verdict(domain, "threat")? else {
            return Ok(None);
        };
        let (observations, observed_at) = match self.store.observations(domain, "threat")? {
            Some((at, observations)) => (observations, at),
            None => {
                let index = self.intel.index();
                let now = chrono::Utc::now().timestamp();
                (
                    assessment::observe(
                        &assessment::Context {
                            store: &self.store,
                            intel: &index,
                        },
                        &assessment::AssessmentInput {
                            domain,
                            threat_score: row.threat_score,
                            confidence: row.confidence,
                            severity: &row.severity,
                            evidence: &row.evidence,
                            page: None,
                            now,
                        },
                    ),
                    now,
                )
            }
        };
        // The version, not the value, says whether a map was in force: a map
        // may legitimately calibrate a name to zero.
        let (calibrated, calibration_version) = self
            .store
            .verdict_scores(domain, "threat")?
            .map(|(score, version, _)| {
                if version.is_empty() {
                    (None, version)
                } else {
                    (Some(score), version)
                }
            })
            .unwrap_or((None, String::new()));
        // The number the gate compares for this verdict, read through the same
        // expression the gate, the trial and the export use.
        let gate_score = self
            .store
            .gate_score(domain, "threat", self.settings.load().fusion)?
            .unwrap_or(row.confidence);
        let page_discovery = if self.settings.load().monitor_page_discovery {
            self.store
                .page_discovery(domain, chrono::Utc::now().timestamp())?
        } else {
            None
        };
        let weights = self.scanner.signal_weights();
        let page_discovery_fusion = page_discovery
            .as_ref()
            .and_then(PageDiscoveryReport::observation)
            .map(|page| fusion::fuse_page_discovery(&observations, &weights, page));
        let page_discovery_active = self.snapshot.load().get(domain).is_some_and(|block| {
            block.exact_host && block.expires_at > chrono::Utc::now().timestamp()
        });
        Ok(Some(SignalReport {
            domain: domain.to_string(),
            fusion: fusion::fuse(&observations, &weights),
            observations,
            observed_at,
            confidence: row.confidence,
            threat_score: row.threat_score,
            severity: row.severity,
            calibrated,
            calibration_version,
            gate_score,
            page_discovery,
            page_discovery_fusion,
            page_discovery_active,
        }))
    }

    /// Calibration maps are tied to the classifier's threat scores, and the
    /// scanner applies none while the binary threat detector scores threats.
    fn refuse_calibration_for_detector(&self) -> Result<()> {
        if self.detector_active() {
            return Err(DaygleError::Config(
                "calibration is not available while the binary threat detector finds threats: a map is fitted to the category model's threat scores".to_string(),
            ));
        }
        Ok(())
    }

    /// The calibration map in force, the recorded candidates and the note
    /// that an uncalibrated confidence is not a real-world probability.
    pub fn calibration_status(&self) -> Result<serde_json::Value> {
        let active = self.store.active_calibration()?;
        let records = self.store.calibrations(50)?;
        let detector = self.detector_active();
        Ok(serde_json::json!({
            "live_model": threshold::model_version(&self.live_model_path()),
            // Maps are fitted to the classifier's threat scores; while the
            // binary threat detector scores threats none applies.
            "detector_active": detector,
            "active": active.as_ref().map(calibration_json),
            "calibration_active": active.is_some(),
            "candidates": records
                .iter()
                .map(|record| serde_json::json!({
                    "version": record.map.version,
                    "method": calibration_method(record.map.method),
                    "active": record.active,
                    "created_at": record.created_at,
                    "fitted_on": record.map.fitted_on,
                    "source_model": record.map.source_model,
                    "metrics": record.metrics,
                }))
                .collect::<Vec<_>>(),
            "note": "until a calibration map is active, the score is an assessment score, not a calibrated probability",
        }))
    }

    /// Fit a calibration map on the tuning split and evaluate it on the
    /// held-out split. It is recorded only when it is no worse than the map in
    /// force, and never activated: applying is a separate operator step.
    pub fn fit_calibration(&self) -> Result<serde_json::Value> {
        self.refuse_calibration_for_detector()?;
        let settings = self.settings.load_full();
        let index = self.intel.index();
        let samples =
            threshold::collect_for_calibration(&self.store, &index, &settings, THRESHOLD_SAMPLES)?;
        let (mut tuning, mut holdout) = (Vec::new(), Vec::new());
        for sample in &samples {
            let Some(threat) = sample.threat else {
                continue;
            };
            let labelled = calibration::Labelled {
                score: sample.score,
                threat,
            };
            if threshold::held_out(&sample.domain) {
                holdout.push(labelled);
            } else {
                tuning.push(labelled);
            }
        }
        let source_model = threshold::model_version(&self.live_model_path());
        if source_model.starts_with("unreadable:") {
            return Err(DaygleError::Config(format!(
                "cannot fit calibration without a readable model artifact ({source_model})"
            )));
        }
        let Some(mut map) =
            calibration::fit(&tuning, &source_model, chrono::Utc::now().timestamp())
        else {
            return Ok(serde_json::json!({
                "fitted": false,
                "accepted": false,
                "reason": format!(
                    "not enough labelled evidence to fit a calibration: {} tuning and {} held-out sample(s)",
                    tuning.len(),
                    holdout.len()
                ),
                "tuning_samples": tuning.len(),
                "holdout_samples": holdout.len(),
            }));
        };
        let metrics = calibration::evaluate(&holdout, &map);
        let incumbent = self.store.active_calibration()?.and_then(|m| m.metrics);
        let acceptance = calibration::accept(&metrics, incumbent.as_ref());
        map.metrics = Some(metrics.clone());
        let recorded = if acceptance.accepted {
            self.store.save_calibration(&map, Some(&metrics))?
        } else {
            false
        };
        Ok(serde_json::json!({
            "fitted": true,
            "accepted": acceptance.accepted,
            "recorded": recorded,
            "reason": acceptance.reason,
            "version": map.version,
            "map": calibration_json(&map),
            "tuning_samples": tuning.len(),
            "holdout_samples": holdout.len(),
        }))
    }

    /// Put a recorded calibration map in force. A map that scores worse than
    /// the one in force on its held-out report is refused.
    pub fn apply_calibration(&self, version: &str) -> Result<serde_json::Value> {
        self.refuse_calibration_for_detector()?;
        let records = self.store.calibrations(200)?;
        let record = records
            .into_iter()
            .find(|record| record.map.version == version)
            .ok_or_else(|| DaygleError::NotFound(format!("no calibration map {version}")))?;
        // A map is fitted to one model's score distribution. A retrain after
        // the fit replaces that distribution, so the held-out report no longer
        // describes the scores the map would be applied to.
        let live = threshold::model_version(&self.live_model_path());
        if record.map.source_model != live || live.starts_with("unreadable:") {
            return Err(DaygleError::Config(format!(
                "that calibration map was fitted for {}, but the live model is {live}: fit it again",
                record.map.source_model
            )));
        }
        let Some(metrics) = record
            .metrics
            .clone()
            .or_else(|| record.map.metrics.clone())
        else {
            return Err(DaygleError::Config(
                "that calibration map has no held-out report, so it cannot be compared with the one in force"
                    .to_string(),
            ));
        };
        let incumbent = self.store.active_calibration()?.and_then(|m| m.metrics);
        let acceptance = calibration::accept(&metrics, incumbent.as_ref());
        if !acceptance.accepted {
            return Err(DaygleError::Config(acceptance.reason));
        }
        let previous = self.store.active_calibration()?;
        self.store.activate_calibration(Some(version))?;
        self.scanner.set_calibration(Some(record.map.clone()));
        // The scores stored beside each verdict were produced with whatever map
        // was in force when it was classified. Apply the new map to all of them
        // before the snapshot is rebuilt, so enforcement never compares a
        // mixture of calibrated and uncalibrated scores. The re-score is one
        // transaction, so a failure leaves every row as it was and the previous
        // map can go back.
        if let Err(e) = self.rescore_stored_verdicts("the calibration map changed") {
            let mut failures = Vec::new();
            if let Err(undo) = self
                .store
                .activate_calibration(previous.as_ref().map(|m| m.version.as_str()))
            {
                failures.push(format!("could not put the previous map back: {undo}"));
            }
            self.scanner.set_calibration(previous.clone());
            return Err(failed_change(
                "could not apply the calibration map to the stored verdicts",
                e,
                &failures,
            ));
        }
        self.refresh_snapshot_now();
        Ok(serde_json::json!({
            "active": calibration_json(&record.map),
            "reason": acceptance.reason,
            "metrics": metrics,
        }))
    }

    /// Go back to the uncalibrated score: the confidence the gate compared
    /// before any map existed.
    pub fn disable_calibration(&self) -> Result<serde_json::Value> {
        let previous = self.store.active_calibration()?;
        self.store.activate_calibration(None)?;
        self.scanner.set_calibration(None);
        // Turning the map off makes every calibrated score describe a rule that
        // no longer applies, exactly as activating one does.
        if let Err(e) = self.rescore_stored_verdicts("calibration was turned off") {
            let mut failures = Vec::new();
            if let Some(map) = previous.as_ref() {
                if let Err(undo) = self.store.activate_calibration(Some(&map.version)) {
                    failures.push(format!("could not put the previous map back: {undo}"));
                }
                self.scanner.set_calibration(Some(map.clone()));
            }
            return Err(failed_change(
                "could not return the stored verdicts to the uncalibrated score",
                e,
                &failures,
            ));
        }
        self.refresh_snapshot_now();
        Ok(serde_json::json!({
            "active": null,
            "message": "calibration is off; the assessment score is compared directly, as before",
        }))
    }

    /// Record the complete scoring system as it stands now as a candidate
    /// version. Nothing is promoted.
    pub fn snapshot_candidate(&self) -> Result<store::CandidateVersion> {
        let settings = self.settings.load_full();
        let model_path = self.live_model_path();
        let model = threshold::model_version(&model_path);
        let scoring = self.threshold_scoring_context(&settings);
        let calibration = self.store.active_calibration()?;
        let validation = self
            .store
            .applied_threshold_trial()?
            .filter(|trial| {
                trial.passed
                    && trial.model == model
                    && trial.applied_model == model
                    && !model.starts_with("unreadable:")
                    && trial.candidate == settings.block_threshold
                    && trial.fpr_target <= settings.threshold_fpr_target
                    && trial.report.get("scoring") == Some(&scoring)
            })
            .map(|trial| trial.report)
            .unwrap_or(serde_json::Value::Null);
        let metrics = calibration.as_ref().and_then(|m| m.metrics.clone());
        candidate::build(
            &self.store,
            &candidate::CandidateSpec {
                model_path,
                block_threshold: settings.block_threshold,
                calibration,
                signal_weights: self.scanner.signal_weights(),
                // The AI overlay shape, so a promotion can restore these
                // fields through the same settings path the console uses.
                scoring_config: serde_json::json!({
                    "block_threshold": settings.block_threshold,
                    "fusion": settings.fusion,
                    "threshold_fpr_target": settings.threshold_fpr_target,
                    "confidence_floor": settings.confidence_floor,
                    "authority": settings.authority,
                    "auto_block_categories": settings.auto_block_categories,
                    "auto_block_removals": settings.auto_block_removals,
                    "threat_labels": settings.threat_labels(),
                }),
                validation_report: validation,
                metrics,
            },
        )
    }

    /// Put a passed trial's validated scoring in force as one candidate
    /// version before its model is installed. The artifact is read from
    /// `artifact` but the version belongs at `live`, so a failed record write
    /// happens while the incumbent is still the live model. On success the
    /// calibration map, threshold, signal weights and validation report are
    /// active together; the caller installs the model next and can hand the
    /// returned undo back to [`Self::undo_scheduled_activation`] if that
    /// install fails. A restart reads the same active version, so a scheduled
    /// promotion is as recoverable as a manual one.
    pub fn record_scheduled_activation(
        &self,
        artifact: &Path,
        live: &Path,
        activation: &maintain::TrialActivation,
    ) -> Result<(store::CandidateVersion, ScheduledActivationUndo)> {
        let settings = self.settings.load_full();
        // What the persisted configuration still says, so a restart can tell
        // this promotion from a newer operator threshold. A second scheduled
        // promotion keeps the root of the chain unless the operator changed
        // the threshold in between.
        let replaces_threshold = match self.store.active_candidate()? {
            Some(prior)
                if prior.scoring_config.get("replaces_threshold").is_some()
                    && (settings.block_threshold - prior.block_threshold).abs() <= f32::EPSILON =>
            {
                prior
                    .scoring_config
                    .get("replaces_threshold")
                    .and_then(serde_json::Value::as_f64)
                    .map(|value| value as f32)
                    .unwrap_or(settings.block_threshold)
            }
            _ => settings.block_threshold,
        };
        let live_model = live.to_string_lossy().into_owned();
        // The scoring the version being recorded replaces. The model itself is
        // not installed until after this record is written, so an undo of a
        // failed install only has to put the ledger and scoring back.
        let previous_calibration = self.store.active_calibration()?;
        let previous_weights = self.scanner.signal_weights();
        let previous_threshold = settings.block_threshold;
        let spec = candidate::CandidateSpec {
            model_path: live_model,
            block_threshold: activation.threshold,
            calibration: activation.calibration.clone(),
            signal_weights: activation.signal_weights.clone(),
            scoring_config: serde_json::json!({
                "block_threshold": activation.threshold,
                "replaces_threshold": replaces_threshold,
                "fusion": settings.fusion,
                "threshold_fpr_target": settings.threshold_fpr_target,
                "confidence_floor": settings.confidence_floor,
                "authority": settings.authority,
                "auto_block_categories": settings.auto_block_categories,
                "auto_block_removals": settings.auto_block_removals,
                "threat_labels": settings.threat_labels(),
                "binary_previous_scoring": activation.report.get("binary_reference").map(|_| serde_json::json!({
                    "model": threshold::model_version(&self.live_model_path()),
                    "threshold": previous_threshold,
                    "calibration": previous_calibration,
                    "weights": previous_weights,
                })),
            }),
            validation_report: activation.report.clone(),
            metrics: activation
                .calibration
                .as_ref()
                .and_then(|map| map.metrics.clone()),
        };
        let candidate = candidate::build_from(&self.store, &spec, artifact)?;
        let promoted = self.store.promote_scheduled_candidate(candidate.id)?;
        let undo = ScheduledActivationUndo {
            promoted: promoted.clone(),
            previous_calibration,
            previous_weights,
            previous_threshold,
        };
        self.scanner.stage_scoring(true);
        match self.store.rescore_assessments(
            settings.fusion,
            &promoted.signal_weights,
            promoted.calibration.as_ref(),
        ) {
            Ok(_) => Ok((promoted, undo)),
            Err(e) => {
                let failures = self.undo_scheduled_activation(undo);
                Err(failed_change(
                    "could not apply the new version's scores to the stored verdicts",
                    e,
                    &failures,
                ))
            }
        }
    }

    fn publish_scheduled_scoring(&self, promoted: &store::CandidateVersion) {
        self.scanner.set_calibration(promoted.calibration.clone());
        self.scanner
            .set_signal_weights(promoted.signal_weights.clone());
        let mut live = (*self.settings.load_full()).clone();
        live.block_threshold = promoted.block_threshold;
        self.settings.store(Arc::new(live));
        self.scanner.stage_scoring(false);
        self.refresh_snapshot_now();
        self.trigger_rescan();
    }

    /// Take a passed trial's scoring back out of force after the model it was
    /// recorded for could not be installed, restoring the version, calibration,
    /// weights, threshold and stored scores that were in force before it.
    /// Returns what could not be restored. A later promotion or rollback wins
    /// over this undo, the same way [`Self::abandon_promotion`] does.
    pub fn undo_scheduled_activation(&self, undo: ScheduledActivationUndo) -> Vec<String> {
        match self.store.active_candidate() {
            Ok(Some(active)) if active.id == undo.promoted.id => {}
            Ok(_) => return Vec::new(),
            Err(e) => {
                return vec![format!(
                    "could not read the version in force before undoing the activation: {e}"
                )]
            }
        }
        let mut failures = Vec::new();
        match self.store.rollback_active_candidate() {
            Ok(Some(restored)) => {
                self.scanner
                    .set_signal_weights(restored.signal_weights.clone());
                match self.store.active_calibration() {
                    Ok(map) => self.scanner.set_calibration(map),
                    Err(e) => {
                        failures.push(format!("could not read the calibration map in force: {e}"))
                    }
                }
            }
            // A first activation supersedes no stored version: take it out of
            // force and put back the calibration and weights it replaced.
            Ok(None) => {
                if let Err(e) = self.store.retire_active_candidate(undo.promoted.id) {
                    failures.push(format!(
                        "could not take candidate {} out of force: {e}",
                        undo.promoted.version
                    ));
                }
                if let Err(e) = self.store.activate_calibration(
                    undo.previous_calibration
                        .as_ref()
                        .map(|m| m.version.as_str()),
                ) {
                    failures.push(format!("could not put the calibration map back: {e}"));
                }
                self.scanner
                    .set_calibration(undo.previous_calibration.clone());
                self.scanner
                    .set_signal_weights(undo.previous_weights.clone());
            }
            Err(e) => failures.push(format!("could not restore the previous version: {e}")),
        }
        let mut live = (*self.settings.load_full()).clone();
        live.block_threshold = undo.previous_threshold;
        self.settings.store(Arc::new(live));
        // The activation re-scored the verdicts under its own calibration, so
        // the version that comes back has to own them again.
        if let Err(e) = self.rescore_stored_verdicts("a scheduled activation was undone") {
            failures.push(format!(
                "could not put the stored verdicts back under the scoring that was in force: {e}"
            ));
        }
        if let Err(e) = self.store.finish_scheduled_activation(undo.promoted.id) {
            failures.push(format!(
                "could not clear the pending activation marker: {e}"
            ));
        }
        if failures.is_empty() {
            self.scanner.stage_scoring(false);
            self.refresh_snapshot_now();
            self.trigger_rescan();
        }
        failures
    }

    /// Every recorded candidate version, newest first.
    pub fn candidates_status(&self) -> Result<serde_json::Value> {
        let candidates = self.store.candidates(50)?;
        Ok(serde_json::json!({
            "active": candidates.iter().find(|c| c.is_active()).map(candidate_json),
            "candidates": candidates.iter().map(candidate_json).collect::<Vec<_>>(),
        }))
    }

    /// Activate a candidate as one version: its artifact is written back and
    /// loaded, and its calibration and signal weights are published. The
    /// caller publishes the candidate's threshold through the config path (the
    /// engine does not own the configuration).
    pub fn promote_candidate(&self, id: i64) -> Result<store::CandidateVersion> {
        self.promote_candidate_with_undo(id)
            .map(|(promoted, _undo)| promoted)
    }

    /// [`Self::promote_candidate`] with what undoing it needs while the caller
    /// confirms it. The engine does not own the configuration, so a promotion is
    /// complete only once the caller has published the version's threshold
    /// through the config path; when that fails, the caller passes the record to
    /// [`Self::abandon_promotion`] and the version leaves force exactly as if the
    /// promotion had failed inside the engine, a first promotion included.
    pub fn promote_candidate_with_undo(
        &self,
        id: i64,
    ) -> Result<(store::CandidateVersion, PromotionUndo)> {
        let Some(candidate) = self.store.candidate(id)? else {
            return Err(DaygleError::NotFound(format!("no candidate version {id}")));
        };
        // The version in force now, so a promotion that cannot be completed
        // puts exactly that back instead of leaving the candidate half applied.
        let previous = self.store.active_candidate()?;
        let previous_calibration = self.store.active_calibration()?;
        let previous_weights = self.scanner.signal_weights();
        let live_model = self.live_model_path();
        // A first promotion supersedes no stored version, so the bytes its
        // artifact is about to replace are the only copy of what the live path
        // held if the promotion has to be undone.
        let displaced = match previous.is_none() {
            true => std::fs::read(&candidate.model_path).ok(),
            false => None,
        };
        // Write the artifact and load it *before* the store says the version is
        // in force: a model that does not load is not a version, and while it is
        // tried the store still describes the previous one.
        candidate::restore_artifact(&self.store, &candidate)?;
        if let Err(e) = (self.install_model)(Path::new(&candidate.model_path)) {
            return Err(self.undo_promotion(
                previous.as_ref(),
                &candidate.model_path,
                displaced.as_deref(),
                &live_model,
                "could not load the candidate's model",
                e,
            ));
        }
        let promoted = match self.store.promote_candidate(id) {
            Ok(promoted) => promoted,
            Err(e) => {
                return Err(self.undo_promotion(
                    previous.as_ref(),
                    &candidate.model_path,
                    displaced.as_deref(),
                    &live_model,
                    "could not record the promotion",
                    e,
                ));
            }
        };
        self.scanner
            .set_signal_weights(promoted.signal_weights.clone());
        let calibration = self.store.active_calibration()?;
        self.scanner.set_calibration(calibration);
        // A version is its whole scoring system, calibration included: the
        // stored scores describe the previous one until they are re-scored.
        if let Err(e) = self.rescore_stored_verdicts("a candidate was promoted") {
            let mut failures = Vec::new();
            match self.store.rollback_active_candidate() {
                Ok(Some(restored)) => failures.extend(self.restore_version(&restored)),
                // A first promotion supersedes nothing: undo it by taking the
                // candidate out of force and putting back the scoring it
                // replaced, rather than leaving it active over scores it never
                // produced. Its artifact bytes and the loaded model are the
                // other half: neither has a stored version to be read from, so
                // the bytes kept from before the promotion go back.
                Ok(None) => {
                    if let Err(e) = self.store.retire_active_candidate(promoted.id) {
                        failures.push(format!(
                            "could not take candidate {} out of force: {e}",
                            promoted.version
                        ));
                    }
                    if let Err(e) = self.store.activate_calibration(
                        previous_calibration.as_ref().map(|m| m.version.as_str()),
                    ) {
                        failures.push(format!("could not put the calibration map back: {e}"));
                    }
                    self.scanner.set_calibration(previous_calibration.clone());
                    self.scanner.set_signal_weights(previous_weights.clone());
                    failures.extend(self.undo_first_promotion(
                        &promoted.model_path,
                        displaced.as_deref(),
                        &live_model,
                    ));
                }
                Err(e) => {
                    failures.push(format!("could not restore the previous version: {e}"));
                }
            }
            return Err(failed_change(
                "could not apply the new version's scores to the stored verdicts",
                e,
                &failures,
            ));
        }
        self.refresh_snapshot_now();
        self.trigger_rescan();
        let undo = PromotionUndo {
            promoted: promoted.clone(),
            previous_calibration,
            previous_weights,
            displaced,
            live_model,
        };
        Ok((promoted, undo))
    }

    /// Restore the complete previous version: artifact bytes, threshold (the
    /// caller publishes it), calibration and signal weights together.
    pub fn rollback_candidate(&self) -> Result<Option<store::CandidateVersion>> {
        let Some(active) = self.store.active_candidate()? else {
            return Ok(None);
        };
        let Some(restored) = self.store.rollback_active_candidate()? else {
            return Ok(None);
        };
        // The store lists `restored` from here on, so the artifact, the loaded
        // model, the weights and the calibration have to follow it: a failure
        // at any of those stages puts `active` back rather than returning with
        // the store and the runtime describing different versions.
        let failures = self.restore_version(&restored);
        if failures.is_empty() {
            if let Err(e) = self.rescore_stored_verdicts("a candidate was rolled back") {
                // The restored version is only in force once the stored scores
                // describe it: put the version that was rolled back from back.
                let undone = self.put_candidate_back(&active);
                return Err(failed_change(
                    "could not apply the restored version's scores to the stored verdicts",
                    e,
                    &undone,
                ));
            }
            self.refresh_snapshot_now();
            self.trigger_rescan();
            return Ok(Some(restored));
        }
        let undone = self.put_candidate_back(&active);
        Err(failed_change(
            "could not put the rolled-back version in force",
            failures.join("; "),
            &undone,
        ))
    }

    /// Take a promotion that the caller could not confirm back out of force: the
    /// version that was in force before it comes back at every layer and the
    /// stored scores describe it again. Used when the engine has already returned
    /// the promotion - the configuration that travels with the version could not
    /// be published - so it works from the record captured before anything
    /// changed. Returns what could not be put back, so the caller can report it
    /// rather than leave the version half applied.
    pub fn abandon_promotion(&self, undo: PromotionUndo) -> Vec<String> {
        match self.store.active_candidate() {
            // A later promotion or rollback already decided what runs: undoing
            // this one would take that decision back.
            Ok(Some(active)) if active.id != undo.promoted.id => return Vec::new(),
            Ok(None) => return Vec::new(),
            Ok(Some(_)) => {}
            Err(e) => {
                return vec![format!(
                    "could not read the version in force before undoing the promotion: {e}"
                )]
            }
        }
        let mut failures = Vec::new();
        match self.store.rollback_active_candidate() {
            Ok(Some(restored)) => failures.extend(self.restore_version(&restored)),
            // A first promotion supersedes nothing, so what it replaced has no
            // stored version to be read from: the calibration map, weights and
            // artifact bytes captured before it go back instead.
            Ok(None) => {
                if let Err(e) = self.store.retire_active_candidate(undo.promoted.id) {
                    failures.push(format!(
                        "could not take candidate {} out of force: {e}",
                        undo.promoted.version
                    ));
                }
                if let Err(e) = self.store.activate_calibration(
                    undo.previous_calibration
                        .as_ref()
                        .map(|m| m.version.as_str()),
                ) {
                    failures.push(format!("could not put the calibration map back: {e}"));
                }
                self.scanner
                    .set_calibration(undo.previous_calibration.clone());
                self.scanner
                    .set_signal_weights(undo.previous_weights.clone());
                failures.extend(self.undo_first_promotion(
                    &undo.promoted.model_path,
                    undo.displaced.as_deref(),
                    &undo.live_model,
                ));
            }
            Err(e) => failures.push(format!("could not restore the previous version: {e}")),
        }
        // The promotion re-scored the verdicts under its own calibration, so the
        // version that comes back has to own them again.
        if let Err(e) = self.rescore_stored_verdicts("a promotion was abandoned") {
            failures.push(format!(
                "could not put the stored verdicts back under the scoring that was in force: {e}"
            ));
        }
        if failures.is_empty() {
            self.refresh_snapshot_now();
            self.trigger_rescan();
        }
        failures
    }

    /// Put one recorded version back in force as one version, stored scores
    /// included: the rollback a caller has to take back when the restored
    /// version's configuration cannot be published. Returns what could not be
    /// put back.
    pub fn restore_candidate_version(&self, id: i64) -> Vec<String> {
        let version = match self.store.candidate(id) {
            Ok(Some(version)) => version,
            Ok(None) => return vec![format!("no candidate version {id} to put back")],
            Err(e) => return vec![format!("could not read candidate version {id}: {e}")],
        };
        let mut failures = self.put_candidate_back(&version);
        if let Err(e) = self.rescore_stored_verdicts("a rollback was taken back") {
            failures.push(format!(
                "could not put the stored verdicts back under the version that was in force: {e}"
            ));
        }
        if failures.is_empty() {
            self.refresh_snapshot_now();
            self.trigger_rescan();
        }
        failures
    }

    /// Re-score the stored assessments for `settings` and report what could not
    /// be written, so a caller can refuse a configuration change before
    /// publishing it rather than apply it with scores from another fusion mode.
    pub fn rescore_for_settings(&self, settings: &AiSettings) -> Result<usize> {
        self.scanner.rescore_assessments(settings)
    }

    /// Re-score every stored threat verdict from the observations kept beside it
    /// under the calibration map and fusion mode in force now. A score is a
    /// function of both, so rows scored before either changed would otherwise be
    /// compared - and fitted - under a rule that no longer applies.
    fn rescore_stored_verdicts(&self, what: &str) -> Result<usize> {
        let rescored = self
            .scanner
            .rescore_assessments(&self.settings.load_full())?;
        if rescored > 0 {
            tracing::info!(rescored, "re-scored stored verdicts: {what}");
        }
        Ok(rescored)
    }

    /// Undo a promotion that failed before the store changed: the file the
    /// candidate's artifact was written to takes the previous version's bytes
    /// back, and the channels load the model that was in force again. Returns
    /// the original failure, naming anything that could not be undone.
    ///
    /// With no previous candidate there is no stored artifact to read back, so
    /// the bytes the live path held before the promotion wrote over them are
    /// put there and that model is loaded again; when there are none the error
    /// says which file was left holding the failed version's bytes.
    #[allow(clippy::too_many_arguments)]
    fn undo_promotion(
        &self,
        previous: Option<&store::CandidateVersion>,
        artifact_path: &str,
        displaced: Option<&[u8]>,
        live_model: &str,
        what: &str,
        cause: DaygleError,
    ) -> DaygleError {
        let failures = match previous {
            Some(previous) => {
                let mut failures = Vec::new();
                if let Err(e) = candidate::restore_artifact(&self.store, previous) {
                    failures.push(format!(
                        "could not write candidate {}'s artifact back: {e}",
                        previous.version
                    ));
                }
                if let Err(e) = (self.install_model)(Path::new(live_model)) {
                    failures.push(format!(
                        "could not load the model that was in force again: {e}"
                    ));
                }
                failures
            }
            None => self.undo_first_promotion(artifact_path, displaced, live_model),
        };
        failed_change(what, cause, &failures)
    }

    /// Put back what a first promotion displaced when no stored version holds
    /// it: the artifact bytes the promotion wrote over, and the model the
    /// channels were running, so the file the next start reads and the runtime
    /// both describe the scoring that was in force before it. Returns what
    /// could not be undone, rather than leaving it to be discovered later.
    fn undo_first_promotion(
        &self,
        artifact_path: &str,
        displaced: Option<&[u8]>,
        live_model: &str,
    ) -> Vec<String> {
        let mut failures = Vec::new();
        match (artifact_path.trim().is_empty(), displaced) {
            // The built-in heuristic has no artifact to overwrite or restore.
            (true, _) => {}
            (false, Some(bytes)) => {
                if let Err(e) = candidate::write_artifact(Path::new(artifact_path), bytes) {
                    failures.push(format!(
                        "could not put the configured artifact back at {artifact_path}: {e}"
                    ));
                }
            }
            (false, None) => failures.push(format!(
                "there was no configured artifact at {artifact_path} before the promotion, so the bytes the failed version left there cannot be put back"
            )),
        }
        if let Err(e) = (self.install_model)(Path::new(live_model)) {
            failures.push(format!(
                "could not load the model that was in force again: {e}"
            ));
        }
        failures
    }

    /// Put one recorded version back in force at every layer, returning what
    /// failed: the other half of a promotion or rollback that could not be
    /// completed.
    fn put_candidate_back(&self, version: &store::CandidateVersion) -> Vec<String> {
        let mut failures = Vec::new();
        match self.store.promote_candidate(version.id) {
            Ok(_) => failures.extend(self.restore_version(version)),
            Err(e) => failures.push(format!(
                "could not put candidate {} back: {e}",
                version.version
            )),
        }
        failures
    }

    /// Put one recorded version back into force: its artifact bytes, the loaded
    /// model, its signal weights and the calibration map the store holds for it.
    /// Returns what failed, so the caller can report it rather than drop it.
    fn restore_version(&self, version: &store::CandidateVersion) -> Vec<String> {
        let mut failures = Vec::new();
        if let Err(e) = candidate::restore_artifact(&self.store, version) {
            failures.push(format!(
                "could not write candidate {}'s artifact: {e}",
                version.version
            ));
        }
        if let Err(e) = (self.install_model)(Path::new(&version.model_path)) {
            failures.push(format!("could not load candidate {}: {e}", version.version));
        }
        self.scanner
            .set_signal_weights(version.signal_weights.clone());
        match self.store.active_calibration() {
            Ok(map) => self.scanner.set_calibration(map),
            Err(e) => failures.push(format!("could not read the calibration map in force: {e}")),
        }
        failures
    }

    /// Each source's graduated authority, its measured performance and the
    /// stage in force.
    pub fn authority_status(&self) -> Result<serde_json::Value> {
        let settings = self.settings.load_full();
        let decisions = self.scanner.authority_decisions(&settings)?;
        let now = chrono::Utc::now().timestamp();
        let reviews = self.store.authority_reviews(now)?;
        let reviewed_sources = [authority::Source::Feed, authority::Source::Model]
            .iter()
            .map(|source| {
                let (_, findings, corrected, confirmed) = reviews
                    .iter()
                    .find(|(name, ..)| name == source.as_str())
                    .cloned()
                    .unwrap_or_default();
                serde_json::json!({
                    "source": source.as_str(),
                    "unreviewed": findings - corrected - confirmed,
                    "corrected": corrected,
                    "confirmed": confirmed,
                })
            })
            .collect::<Vec<_>>();
        let scoring_version = self.scanner.scoring_version();
        let page_discovery_review = if settings.monitor_page_discovery {
            // The status reports every finding and the review that attaches
            // to it; each row carries the scoring version that made it. Only
            // advancement restricts credit to the version in force.
            let (findings, corrected, confirmed) = self.store.page_discovery_reviews(now, None)?;
            let reviewed = corrected + confirmed;
            Some(serde_json::json!({
                "scoring_version": scoring_version,
                "findings": findings,
                "unreviewed": findings.saturating_sub(reviewed),
                "corrected": corrected,
                "confirmed": confirmed,
                "reviewed_correction_share": (reviewed > 0).then_some(corrected as f64 / reviewed as f64),
                "reviews": self.store.page_discovery_review_rows(now, None)?,
            }))
        } else {
            None
        };
        Ok(serde_json::json!({
            "enabled": settings.authority.enabled,
            "reviewed_sources": reviewed_sources,
            "page_discovery_review": page_discovery_review,
            "settings": {
                "feed_stage": settings.authority.feed_stage.as_str(),
                "model_stage": settings.authority.model_stage.as_str(),
                "operator_stage": settings.authority.operator_stage.as_str(),
                "max_new_blocks_per_refresh": settings.authority.max_new_blocks_per_refresh,
                "safety_limit": crate::scanner::MAX_NEW_BLOCKS_PER_REFRESH,
                "demote_fp_rate": settings.authority.demote_fp_rate,
                "demote_min_samples": settings.authority.demote_min_samples,
                "advancement": settings.authority.advancement,
                "advance_min_reviews": settings.authority.advance_min_reviews,
                "advance_fp_rate": settings.authority.advance_fp_rate,
            },
            "sources": decisions
                .iter()
                .map(authority::AuthorityDecision::to_json)
                .collect::<Vec<_>>(),
            "recorded": self
                .store
                .authority()?
                .iter()
                .map(|row| serde_json::json!({
                    "source": row.source,
                    "stage": row.stage,
                    "false_positives": row.false_positives,
                    "true_positives": row.true_positives,
                    "demoted_at": row.demoted_at,
                }))
                .collect::<Vec<_>>(),
            "note": "operator labels and overrides are never filtered or demoted by this",
        }))
    }
}

fn calibration_method(method: calibration::Method) -> &'static str {
    match method {
        calibration::Method::Identity => "identity",
        calibration::Method::Isotonic => "isotonic",
    }
}

fn calibration_json(map: &calibration::CalibrationMap) -> serde_json::Value {
    serde_json::json!({
        "version": map.version,
        "method": calibration_method(map.method),
        "points": map.points,
        "source_model": map.source_model,
        "fitted_on": map.fitted_on,
        "fitted_at": map.fitted_at,
        "metrics": map.metrics,
    })
}

pub fn candidate_json(candidate: &store::CandidateVersion) -> serde_json::Value {
    serde_json::json!({
        "id": candidate.id,
        "version": candidate.version,
        "status": candidate.status,
        "model_path": candidate.model_path,
        "model_sha256": candidate.model_sha256,
        "model_size": candidate.model_size,
        "block_threshold": candidate.block_threshold,
        "calibration_version": candidate.calibration_version,
        "calibration": candidate.calibration.as_ref().map(calibration_json),
        "signal_weights": candidate.signal_weights,
        "scoring_config": candidate.scoring_config,
        "validation_report": candidate.validation_report,
        "metrics": candidate.metrics,
        "superseded_id": candidate.superseded_id,
        "created_at": candidate.created_at,
        "promoted_at": candidate.promoted_at,
        "rolled_back_at": candidate.rolled_back_at,
    })
}

/// The model file the threat channel runs: the binary threat detector while
/// it is on, else the classifier. A detector that cannot be prepared leaves
/// the classifier on threats, and says so.
fn threat_model_path(
    shared: &str,
    settings: &AiSettings,
    detector: &detector::Detector,
    logs: &LogStore,
) -> String {
    if !settings.binary_threat_detector {
        return shared.to_string();
    }
    match detector.live_model() {
        Ok(path) => path.to_string_lossy().into_owned(),
        Err(error) => {
            logs.warn(
                "ai",
                format!(
                    "the binary threat detector could not be prepared ({error}); the category model keeps detecting threats"
                ),
            );
            shared.to_string()
        }
    }
}

/// The identity of the models in use, for the re-check and the scoring
/// version: the classifier's digest, and the detector's while it runs.
fn classifier_identity(shared: &str, threat: &str) -> String {
    let classifier = threshold::model_version(shared);
    if shared == threat {
        classifier
    } else {
        format!("{classifier}+detector:{}", threshold::model_version(threat))
    }
}

/// Whether going from `old` to `new` changes what is loaded at startup: a
/// model or the database.
fn needs_restart(old: &AiSettings, new: &AiSettings) -> bool {
    old.model_path != new.model_path || old.database != new.database
}

/// Whether the verifier (its files or threshold) changed: applied live by
/// rebuilding the threat channel.
fn verifier_changed(old: &AiSettings, new: &AiSettings) -> bool {
    old.verifier_model_path != new.verifier_model_path
        || old.verifier_reference_path != new.verifier_reference_path
        || old.verifier_threshold != new.verifier_threshold
}

fn content_channel(
    model: &str,
    logs: &Arc<LogStore>,
) -> Result<Box<dyn DomainClassifier + Send + Sync>> {
    let primary = load_primary(model, Channel::Content, logs)?;
    let content = if backend::is_binary_backend(&primary.name()) {
        Box::new(heuristic::HeuristicBackend)
    } else {
        primary
    };
    Ok(Box::new(channel::ChannelBackend::content(content)))
}

#[cfg_attr(not(feature = "verifier-onnx"), allow(unused_variables))]
fn threat_channel(
    model: &str,
    settings: &AiSettings,
    settings_swap: &Arc<ArcSwap<AiSettings>>,
    logs: &Arc<LogStore>,
    learned_reference: &Path,
    network: &Arc<evidence::NetworkEvidence>,
) -> Result<Box<dyn DomainClassifier + Send + Sync>> {
    let threat: Box<dyn DomainClassifier + Send + Sync> =
        Box::new(channel::ChannelBackend::threat(
            load_primary(model, Channel::Threat, logs)?,
            settings_swap.clone(),
        ));
    // The verifier second-checks the threat channel only: categorization
    // needs no second opinion, and a content label never blocks. A load
    // failure degrades to the primary classifier - it never disables the
    // AI subsystem.
    #[cfg(feature = "verifier-onnx")]
    let threat = wrap_verifier(threat, settings, settings_swap, logs, learned_reference);
    // Network evidence sits outside the verifier: a feed listing outranks a
    // MiniLM dispute, and it is the second opinion an install without ONNX
    // has. It reads `ai.network_evidence` live, so it is always in place.
    Ok(Box::new(evidence::EvidenceBackend::new(
        threat,
        network.clone(),
    )))
}

/// What taking a promotion back needs, captured before it changed anything. The
/// API publishes a version's configuration after the engine has committed the
/// promotion; when that fails the version has to leave force again, and a first
/// promotion has no stored version to be restored from, so its displaced
/// artifact bytes, calibration and weights travel here instead.
#[derive(Debug, Clone)]
pub struct PromotionUndo {
    /// The version the promotion put in force.
    pub promoted: store::CandidateVersion,
    previous_calibration: Option<calibration::CalibrationMap>,
    previous_weights: fusion::SignalWeights,
    displaced: Option<Vec<u8>>,
    live_model: String,
}

/// What undoing a scheduled activation needs: the version it recorded and the
/// scoring it replaced. The model was not installed before the version was
/// written, so the artifact and the loaded model need no restore; the retrainer
/// owns the threshold, so it is put back here rather than by a caller that
/// publishes configuration.
pub struct ScheduledActivationUndo {
    promoted: store::CandidateVersion,
    previous_calibration: Option<calibration::CalibrationMap>,
    previous_weights: fusion::SignalWeights,
    previous_threshold: f32,
}

/// An error for a scoring change that could not be applied everywhere: the
/// original failure, plus whatever also failed while putting the previous
/// version back. Both are named, so a half-applied change is never silent.
fn failed_change(
    what: &str,
    cause: impl std::fmt::Display,
    restorations: &[String],
) -> DaygleError {
    let mut message = format!("{what}: {cause}");
    if !restorations.is_empty() {
        message.push_str("; putting the previous version back did not fully succeed: ");
        message.push_str(&restorations.join("; "));
    }
    tracing::error!(error = %message, "a scoring change could not be applied");
    DaygleError::Internal(message)
}

/// Put the scanner's scoring back to what the store records as in force for
/// the model `live_model`: the active calibration map, the active version's
/// signal weights when that version belongs to this model (default weights
/// otherwise), a rolled-back binary model's predecessor scoring, and no map
/// fitted for a different model. Startup does this from a fresh scanner, and
/// [`recover_held_scoring`] does it in place, so both reach the same state.
/// Returns whether the active version belongs to another model.
fn reconcile_scoring(
    store: &AiStore,
    scanner: &Scanner,
    settings_swap: &ArcSwap<AiSettings>,
    live_model: &str,
    logs: &LogStore,
) -> Result<bool> {
    // A promoted candidate's calibration map and signal weights are what the
    // scanner applies. With no active candidate (every existing install) these
    // are the identity map and the default weights.
    scanner.set_calibration(store.active_calibration()?);
    scanner.set_signal_weights(fusion::SignalWeights::default());
    // A map recorded for a model that is no longer live - a retrain or a
    // restore finished while the service was down - must not be applied
    // again: fit and apply it to the model this start loaded, or it stays off.
    restore_binary_rollback_scoring(store, scanner, settings_swap, live_model)?;
    let mismatched_candidate = if let Some(active) = store.active_candidate()? {
        let expected = if active.model_sha256 == "builtin" {
            "builtin".to_string()
        } else {
            format!("sha256:{}", active.model_sha256)
        };
        if expected == threshold::model_version(live_model) {
            // A scheduled promotion records its validated threshold in the
            // candidate version; a manual one publishes it through the config
            // path. The recorded number is what the gate must compare again,
            // but only while the persisted threshold is still the one the
            // version replaced: an operator who has since set a newer threshold
            // keeps it.
            let current = settings_swap.load_full();
            let replaced = active
                .scoring_config
                .get("replaces_threshold")
                .and_then(serde_json::Value::as_f64)
                .map(|value| value as f32);
            let stale = (current.block_threshold - active.block_threshold).abs() > f32::EPSILON
                && replaced
                    .is_some_and(|prior| (current.block_threshold - prior).abs() <= f32::EPSILON);
            if stale {
                let mut live = (*current).clone();
                live.block_threshold = active.block_threshold;
                settings_swap.store(Arc::new(live));
            }
            scanner.set_signal_weights(active.signal_weights);
            false
        } else {
            logs.warn(
                "ai",
                format!(
                    "candidate {} belongs to a different model; using default signal weights",
                    active.version
                ),
            );
            true
        }
    } else {
        false
    };
    retire_calibration_for_changed_model(
        store,
        scanner,
        &settings_swap.load_full(),
        live_model,
        logs,
    );
    Ok(mismatched_candidate)
}

/// What a change that did not finish left behind, for
/// [`recover_held_scoring`]: the scanner's scoring held staged, an interrupted
/// model-file rotation, or a scheduled activation still marked pending.
/// Recovery runs under the scoring-change lock, so any of these it finds
/// belongs to no change still in progress.
fn change_left_unfinished(store: &AiStore, scanner: &Scanner, now: i64) -> Result<bool> {
    Ok(scanner.scoring_held(now)
        || maintain::rotation_pending(store)?
        || store.pending_scheduled_activation()?.is_some())
}

/// Finish what a change that did not complete left behind, without a
/// restart, by doing what startup does. First an interrupted model-file
/// rotation has its files put back. Then a scheduled activation still marked
/// pending has its model file restored or confirmed, and loaded into the
/// running channels. The scanner's scoring then goes back to what the store
/// records as in force, every stored verdict is re-scored under it, the
/// activation's trial and watch bookkeeping is completed, and scanning
/// resumes. A model that cannot be loaded fails the attempt, which is retried
/// later as a restart would retry it.
#[allow(clippy::too_many_arguments)]
fn recover_held_scoring(
    store: &AiStore,
    scanner: &Scanner,
    settings_swap: &ArcSwap<AiSettings>,
    model: &ArcSwap<String>,
    install: &ModelInstaller,
    retrainer: &maintain::Retrainer,
    learned: &Path,
    logs: &LogStore,
) -> Result<()> {
    if maintain::recover_rotation(store, learned)? {
        logs.warn(
            "ai",
            "restored learned model files after an interrupted rotation",
        );
        // The channels may hold a model the files no longer match.
        let live = model.load_full();
        if !live.trim().is_empty() {
            install(Path::new(live.as_str()))?;
        }
    }
    let activation = recover_scheduled_activation(store, learned, logs)?;
    if activation.is_some() {
        install(learned)?;
    }
    reconcile_scoring(store, scanner, settings_swap, &model.load_full(), logs)?;
    let settings = settings_swap.load_full();
    let rescored = scanner.rescore_assessments(&settings)?;
    if let Some(candidate) = &activation {
        retrainer.complete_recovered_activation(candidate)?;
    }
    scanner.stage_scoring(false);
    scanner.refresh_snapshot(chrono::Utc::now().timestamp());
    logs.push(
        daygle_dns_core::LogLevel::Info,
        "ai",
        format!(
            "AI recovered from a scoring change that could not be completed: the scoring in force was restored and {rescored} stored verdict(s) re-scored; scanning has resumed"
        ),
    );
    Ok(())
}

/// How long after a failed attempt to recover held scoring the next one runs.
const HELD_RECOVERY_RETRY_SECS: i64 = 900;

/// Reconcile a watcher rollback after its file rotation, including a restart
/// between restoring the predecessor artifact and restoring its scoring.
fn restore_binary_rollback_scoring(
    store: &AiStore,
    scanner: &Scanner,
    settings: &ArcSwap<AiSettings>,
    path: &str,
) -> Result<()> {
    let Some(active) = store.active_candidate()? else {
        return Ok(());
    };
    let digest = threshold::model_version(path);
    let previous = &active.scoring_config["binary_previous_scoring"];
    if previous["model"].as_str() != Some(digest.as_str())
        || digest == format!("sha256:{}", active.model_sha256)
    {
        return Ok(());
    }
    let threshold = previous["threshold"].as_f64().ok_or_else(|| {
        DaygleError::Database("binary rollback has no predecessor threshold".to_string())
    })? as f32;
    let calibration: Option<calibration::CalibrationMap> =
        serde_json::from_value(previous["calibration"].clone()).map_err(|error| {
            DaygleError::Database(format!("invalid binary rollback calibration: {error}"))
        })?;
    let weights: fusion::SignalWeights = serde_json::from_value(previous["weights"].clone())
        .map_err(|error| {
            DaygleError::Database(format!("invalid binary rollback signal weights: {error}"))
        })?;
    let mut config = (*settings.load_full()).clone();
    config.block_threshold = threshold;
    scanner.stage_scoring(true);
    store.rescore_assessments(config.fusion, &weights, calibration.as_ref())?;
    let previous_version_matches = active.superseded_id != 0
        && store
            .candidate(active.superseded_id)?
            .is_some_and(|version| digest == format!("sha256:{}", version.model_sha256));
    if previous_version_matches {
        store.rollback_active_candidate()?;
    } else {
        store.activate_calibration(calibration.as_ref().map(|map| map.version.as_str()))?;
        store.retire_active_candidate(active.id)?;
    }
    scanner.set_calibration(calibration);
    scanner.set_signal_weights(weights);
    settings.store(Arc::new(config));
    scanner.stage_scoring(false);
    scanner.refresh_snapshot(chrono::Utc::now().timestamp());
    Ok(())
}

/// Turn off a calibration map that a different model has made stale, and
/// re-score the verdicts stored under it. A map is fitted to one model's score
/// distribution (its `source_model`); a retrain, a scheduled promotion or a
/// restore replaces that distribution, so leaving the map in force would
/// compare every verdict by a calibration of the previous model's confidence.
/// Never fails the caller: the model is already live, so a logged, named
/// failure is better than leaving the map applied silently.
fn retire_calibration_for_changed_model(
    store: &AiStore,
    scanner: &Scanner,
    settings: &AiSettings,
    path: &str,
    logs: &LogStore,
) {
    let live = threshold::model_version(path);
    let Ok(Some(map)) = store.active_calibration() else {
        return;
    };
    if map.source_model == live && !live.starts_with("unreadable:") {
        return;
    }
    let mut failures = Vec::new();
    if let Err(e) = store.activate_calibration(None) {
        failures.push(format!("could not record that calibration is off: {e}"));
    }
    // The scanner's map is what the next verdict is scored through, so the
    // store's record alone would not stop it being applied.
    scanner.set_calibration(None);
    if let Err(e) = scanner.rescore_assessments(settings) {
        failures.push(format!("could not re-score the stored verdicts: {e}"));
        // A stored verdict is read by the map version recorded on it, so a row
        // that still names the retired map keeps being decided by that map's
        // score. Clearing the version is what puts the gate on the assessment
        // score; without it this failure would leave a stale calibration in
        // force over every stored verdict.
        match store.clear_stored_calibration() {
            Ok(0) => {}
            Ok(n) => failures.push(format!(
                "{n} stored verdict(s) no longer name the retired map, so the gate compares their assessment score"
            )),
            Err(e) => failures.push(format!(
                "could not clear the retired map from the stored verdicts: {e}; they are still compared by its calibrated scores until a map is fitted for this model"
            )),
        }
    }
    let note = if failures.is_empty() {
        String::new()
    } else {
        format!(" ({})", failures.join("; "))
    };
    logs.push(
        daygle_dns_core::LogLevel::Warn,
        "ai",
        format!(
            "the model in use changed ({0} -> {live}): the calibration map fitted for the previous model is off, so the gate compares the assessment score{note}; fit a map for this model to calibrate again",
            map.source_model
        ),
    );
}

/// Complete the file half of a scheduled activation if its scoring record
/// committed but the learned model rotation did not. The active record stores
/// the model bytes in `ai_model_artifacts`; restoring them here makes startup
/// load the exact model whose calibration, weights and threshold are active.
///
/// Return the pending version after verifying/restoring its artifact, so
/// startup gives it precedence over an older configured model, rebuilds stored
/// scores and completes its watch/history before clearing the marker.
fn recover_scheduled_activation(
    store: &AiStore,
    learned: &Path,
    logs: &LogStore,
) -> Result<Option<store::CandidateVersion>> {
    let Some(active) = store.pending_scheduled_activation()? else {
        return Ok(None);
    };
    if Path::new(&active.model_path) != learned {
        return Err(DaygleError::Database(format!(
            "pending scheduled activation {} points at unexpected model path {}",
            active.version, active.model_path
        )));
    }
    let expected = if active.model_sha256 == "builtin" {
        "builtin".to_string()
    } else {
        format!("sha256:{}", active.model_sha256)
    };
    let already_installed = threshold::model_version(&learned.to_string_lossy()) == expected;
    if !already_installed {
        // Rotation recovery restores the incumbent files first. Preserve that
        // learned model as the watch rollback target before writing the active
        // candidate over it; otherwise a crash during file promotion followed
        // by a restart would complete the new version but lose its predecessor.
        if learned.is_file() {
            let previous = learn::previous_model_path(learned);
            candidate::write_artifact(&previous, &std::fs::read(learned)?)?;
            let current_stats = learn::stats_path(learned);
            let previous_stats = learn::previous_stats_path(learned);
            if current_stats.is_file() {
                candidate::write_artifact(&previous_stats, &std::fs::read(&current_stats)?)?;
                std::fs::remove_file(current_stats)?;
            } else if let Err(error) = std::fs::remove_file(previous_stats) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    return Err(error.into());
                }
            }
        }
        candidate::restore_artifact(store, &active)?;
    }
    let actual = threshold::model_version(&learned.to_string_lossy());
    if actual != expected {
        return Err(DaygleError::Config(format!(
            "could not recover the model for scheduled activation {}: expected {expected}, found {actual}",
            active.version
        )));
    }
    if already_installed {
        logs.push(
            daygle_dns_core::LogLevel::Info,
            "ai",
            format!(
                "completed scheduled activation {} after confirming its model artifact",
                active.version
            ),
        );
    } else {
        logs.warn(
            "ai",
            format!(
                "completed scheduled activation {} after restoring its interrupted model install",
                active.version
            ),
        );
    }
    // Always select the learned path for this active scheduled version. This
    // also covers a restart after the file move but before the in-memory model
    // channels were switched, even if the older configured model has a newer
    // timestamp than the candidate artifact.
    Ok(Some(active))
}

/// The shipped classifier's file name in the models bundle. Updates install
/// and refresh it; the operator never points at it to replace a model.
pub const SHIPPED_MODEL_FILE: &str = "daygle-starter.bin";

/// Whether a learned model should be preferred over the configured one: it
/// exists and is at least as new (or nothing is configured).
fn prefer_learned(learned: &Path, configured: &str) -> bool {
    if !learned.is_file() {
        return false;
    }
    // The shipped model is refreshed by updates (Install New Shipped Models,
    // Update AI Models), which give it a new timestamp. A refresh is not the
    // operator choosing a model: the model retrained for this network stays
    // in use, and its next retrain learns from the shipped training corpus
    // the refresh brought. On one network an update rewrote the bundle at
    // night and the retrained classifier silently stopped being used.
    if Path::new(configured.trim())
        .file_name()
        .is_some_and(|name| name == SHIPPED_MODEL_FILE)
    {
        return true;
    }
    match Path::new(configured.trim())
        .metadata()
        .and_then(|m| m.modified())
    {
        Ok(configured_at) => learned
            .metadata()
            .and_then(|m| m.modified())
            .map(|learned_at| learned_at >= configured_at)
            .unwrap_or(false),
        // No configured model file (heuristic backend): the trained one is
        // all there is.
        Err(_) => true,
    }
}

fn announce(logs: &Arc<LogStore>, learned: bool, what: &str, file: &str) {
    logs.push(
        daygle_dns_core::LogLevel::Info,
        "ai",
        if learned {
            format!("the retrained {what} is now in use")
        } else {
            format!("the configured {what} is in use again: {file}")
        },
    );
}

/// The verifier reference the scanner refreshes from operator truth, beside
/// `ai.db`.
pub const LEARNED_REFERENCE_FILE: &str = "learned-centroids.json";

#[cfg(feature = "verifier-onnx")]
fn refresh_verifier_reference(
    store: &AiStore,
    settings: &AiSettings,
    out: &Path,
    logs: &Arc<LogStore>,
) -> bool {
    match reference::refresh(store, settings, out) {
        Ok(Some(note)) => {
            logs.push(
                daygle_dns_core::LogLevel::Info,
                "ai",
                format!("AI refreshed the verifier's reference from your corrections: {note}"),
            );
            true
        }
        Ok(None) => false,
        Err(e) => {
            logs.push(
                daygle_dns_core::LogLevel::Info,
                "ai",
                format!("verifier reference not refreshed: {e}"),
            );
            false
        }
    }
}

#[cfg(not(feature = "verifier-onnx"))]
fn refresh_verifier_reference(
    _store: &AiStore,
    _settings: &AiSettings,
    _out: &Path,
    _logs: &Arc<LogStore>,
) -> bool {
    false
}

/// Load a channel's primary classifier: the configured model, or the
/// zero-model heuristic rules.
///
/// A configured-but-corrupt model is a startup error (fail fast) rather than a
/// silent downgrade. A configured-but-*missing* file only degrades that channel
/// to the heuristic backend (with a log line naming the channel), so installs
/// stay alive if a bundled model was moved or deleted.
fn load_primary(
    model_path: &str,
    channel: Channel,
    logs: &Arc<LogStore>,
) -> Result<Box<dyn DomainClassifier + Send + Sync>> {
    let path = model_path.trim();
    if path.is_empty() {
        return Ok(Box::new(heuristic::HeuristicBackend));
    }
    if !Path::new(path).is_file() {
        logs.push(
            daygle_dns_core::LogLevel::Warn,
            "ai",
            format!(
                "AI {} model '{path}' not found on disk; using the built-in heuristic backend",
                channel.as_str()
            ),
        );
        return Ok(Box::new(heuristic::HeuristicBackend));
    }
    Ok(Box::new(fasttext_backend::FastTextBackend::load(path)?))
}

/// Wrap the threat channel in the MiniLM/ONNX verifier when one is configured.
#[cfg(feature = "verifier-onnx")]
fn wrap_verifier(
    inner: Box<dyn DomainClassifier + Send + Sync>,
    settings: &AiSettings,
    settings_swap: &Arc<ArcSwap<AiSettings>>,
    logs: &Arc<LogStore>,
    learned_reference: &Path,
) -> Box<dyn DomainClassifier + Send + Sync> {
    // Trimmed as the emptiness checks are: a path pasted with a trailing
    // space was "configured" yet failed to load.
    let model_path = settings.verifier_model_path.trim();
    if model_path.is_empty() {
        return inner;
    }
    // A configured reference wins; else the one refreshed from your
    // corrections; else the one shipped beside the verifier model.
    let learned = learned_reference.to_string_lossy();
    let configured_reference = settings.verifier_reference_path.trim();
    let reference = if !configured_reference.is_empty() {
        Some(configured_reference)
    } else if learned_reference.is_file() {
        Some(learned.as_ref())
    } else {
        None
    };
    match verifier_onnx::MiniLmVerifier::load(model_path, reference) {
        Ok(verifier) => {
            logs.push(
                daygle_dns_core::LogLevel::Info,
                "ai",
                format!(
                    "AI verifier active: MiniLM model '{}' corroborates threat verdicts",
                    settings.verifier_model_path
                ),
            );
            Box::new(
                verify::VerifyingBackend::new(inner, verifier, settings.verifier_threshold)
                    .with_binary_policy(settings_swap.clone()),
            )
        }
        Err(e) => {
            logs.push(
                daygle_dns_core::LogLevel::Warn,
                "ai",
                format!("MiniLM verifier not loaded ({e}); threat verdicts rely on the primary classifier only"),
            );
            inner
        }
    }
}

/// Resolve the database path: the config value, or `ai.db` beside the
/// authoritative zone database.
pub fn database_path(settings: &AiSettings, authoritative_database: &str) -> PathBuf {
    if !settings.database.trim().is_empty() {
        PathBuf::from(&settings.database)
    } else if let Some(parent) = Path::new(authoritative_database).parent() {
        parent.join("ai.db")
    } else {
        PathBuf::from("ai.db")
    }
}

/// Startup helper used by the binary: builds the engine (or `None` when the
/// AI subsystem is disabled), logging why it is missing so misconfiguration
/// never stalls startup.
pub fn build_ai_engine(
    settings: &AiSettings,
    authoritative_database: &str,
    query_store: Arc<daygle_dns_authoritative::ZoneStore>,
    logs: Arc<LogStore>,
) -> Option<Arc<AiEngine>> {
    if !settings.enabled {
        return None;
    }
    match AiEngine::new(settings, authoritative_database, query_store, logs.clone()) {
        Ok(engine) => Some(engine),
        Err(e) => {
            logs.push(
                daygle_dns_core::LogLevel::Error,
                "ai",
                format!("AI subsystem disabled at startup: {e}"),
            );
            tracing::warn!(error = %e, "AI subsystem disabled at startup");
            None
        }
    }
}

/// A convenience error for callers that expect the engine to exist.
pub fn ai_disabled_error() -> DaygleError {
    DaygleError::NotFound("AI subsystem is disabled for this server".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A retrained model is newer-wins against a model the operator
    /// configured, but always wins against the shipped model, which updates
    /// rewrite with a new timestamp.
    #[test]
    fn the_retrained_model_wins_over_a_refreshed_shipped_model() {
        let dir = tempfile::tempdir().unwrap();
        let learned = dir.path().join("learned.bin");
        std::fs::write(&learned, b"learned").unwrap();
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(86_400);
        std::fs::File::options()
            .write(true)
            .open(&learned)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let shipped = dir.path().join(SHIPPED_MODEL_FILE);
        std::fs::write(&shipped, b"shipped, refreshed just now").unwrap();
        assert!(prefer_learned(&learned, &shipped.to_string_lossy()));
        let chosen = dir.path().join("my-model.bin");
        std::fs::write(&chosen, b"configured by the operator just now").unwrap();
        assert!(!prefer_learned(&learned, &chosen.to_string_lossy()));
        // No retrained model: the configured one, shipped or not.
        assert!(!prefer_learned(
            &dir.path().join("none.bin"),
            &shipped.to_string_lossy()
        ));
    }

    /// A scoring change left staged (an undo that did not fully succeed) is
    /// recovered by the next maintenance step, with no restart: the scanner's
    /// scoring goes back to what the store records as in force, and scanning
    /// resumes. A change still being applied is never touched.
    #[test]
    fn held_scoring_is_recovered_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let settings = AiSettings {
            database: dir.path().join("ai.db").to_string_lossy().into_owned(),
            ..AiSettings::default()
        };
        let ai = AiEngine::new(
            &settings,
            ":memory:",
            Arc::new(daygle_dns_authoritative::ZoneStore::open(":memory:").unwrap()),
            Arc::new(LogStore::new(64)),
        )
        .unwrap();
        // A failed undo left weights the store does not record in force.
        let stray = fusion::SignalWeights {
            feed: 0.9,
            ..fusion::SignalWeights::default()
        };
        ai.scanner.set_signal_weights(stray.clone());
        let now = chrono::Utc::now().timestamp();

        // Staged a moment ago: a change in progress, left alone.
        ai.scanner.stage_scoring_since_for_test(now);
        ai.run_due_maintenance();
        assert_eq!(ai.scanner.signal_weights(), stray);
        assert!(!ai.scanner.scoring_held(now), "not yet held");

        // Staged for longer than any change takes: recovered.
        ai.scanner.stage_scoring_since_for_test(now - 3_600);
        assert!(ai.scanner.scoring_held(now));
        ai.run_due_maintenance();
        assert!(!ai.scanner.scoring_held(now + 3_600), "scanning resumed");
        assert_eq!(
            ai.scanner.signal_weights(),
            fusion::SignalWeights::default(),
            "the store records no version in force, so the default weights are"
        );
    }

    #[test]
    fn only_load_time_settings_need_a_restart() {
        let old = AiSettings::default();
        let mut live = old.clone();
        live.mode = daygle_dns_core::config::AiMode::Enforce;
        live.block_threshold = 0.99;
        live.auto_block_categories = vec!["scam".to_string()];
        assert!(!needs_restart(&old, &live));
        for change in [
            |s: &mut AiSettings| s.model_path = "/m/other.bin".to_string(),
            |s: &mut AiSettings| s.database = "/d/ai.db".to_string(),
        ] {
            let mut new = old.clone();
            change(&mut new);
            assert!(needs_restart(&old, &new));
        }
        // The verifier is reloaded in place, not at a restart.
        for change in [
            |s: &mut AiSettings| s.verifier_model_path = "/m/v.onnx".to_string(),
            |s: &mut AiSettings| s.verifier_threshold += 0.1,
        ] {
            let mut new = old.clone();
            change(&mut new);
            assert!(!needs_restart(&old, &new));
            assert!(verifier_changed(&old, &new));
        }
    }
}
