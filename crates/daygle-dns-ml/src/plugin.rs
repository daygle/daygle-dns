//! The AI policy plugin: two independent jobs, one per channel.
//!
//! - **Threats** consult the block snapshot and return `Action::Block` for
//!   fresh, high-confidence threat verdicts in enforce mode. In `train` mode
//!   they defer: verdicts are recorded, nothing blocks.
//! - **Categories** consult the category snapshot and block a query whose
//!   domain (or a parent domain) is labelled with a category one of the
//!   client's groups blocks. This is the operator's rule, not the model's
//!   decision, so it applies in both modes; `ai.mode` only governs
//!   auto-blocking of detected threats. A threat label (malware, phishing,
//!   scam) is in that snapshot only for a threat verdict at or above
//!   `ai.block_threshold`, never on the categorizer's guess.
//!
//! Placement in the engine's evaluation order does the safety work:
//!
//! 1. ACLs run first (unchanged).
//! 2. The user allowlist runs *before* plugins, so an explicitly trusted
//!    domain can never be auto-blocked by the AI.
//! 3. Static/remote blocklists and per-client rules run before plugins, so
//!    operator decisions always supersede AI verdicts.
//! 4. This plugin runs last.
//!
//! Client groups can override the enforcement mode for their clients
//! (`ai_mode`: inherit, enforce, record only): the first enabled group a
//! client belongs to decides, and clients in no group follow `ai.mode`.
//! That group's Custom Allow rules hold against both jobs: the groups are
//! evaluated after the policy engine, so without this check a name the
//! group allows could still be blocked by the AI for its clients.

use std::borrow::Cow;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use chrono::Utc;
use daygle_dns_core::config::{AiMode, AiSettings};
use daygle_dns_policy::{
    Action, AdvancedBlocking, AiPolicy, Decision, PolicyContext, PolicyPlugin,
};

use crate::scanner::{exempt, BlockSnapshot, CategorySnapshot, ExemptionSnapshot};

/// Longest suffix match against the snapshot: a verdict recorded on
/// `bad.example.com` also blocks `www.bad.example.com`, while a verdict on
/// `example.com` covers every subdomain. Anchor on label boundaries. Walks
/// borrowed suffixes of one lowercased copy (no allocation per label).
fn suffix_match<'a, T>(
    name: &str,
    snapshot: &'a std::collections::HashMap<String, T>,
    eligible: impl Fn(&T, bool) -> bool,
) -> Option<&'a T> {
    let mut candidate = name;
    loop {
        if let Some(found) = snapshot.get(candidate) {
            if eligible(found, candidate == name) {
                return Some(found);
            }
        }
        candidate = candidate.split_once('.')?.1;
    }
}

/// The plugin installed into the [`daygle_dns_policy::PolicyEngine`].
pub struct AiBlockPlugin {
    snapshot: Arc<ArcSwap<BlockSnapshot>>,
    categories: Arc<ArcSwap<CategorySnapshot>>,
    /// Operator exemptions. Snapshots already leave out exempt domains and
    /// their subdomains; this also covers a query for an exempt subdomain
    /// whose verdict sits on a parent domain.
    exemptions: Arc<ArcSwap<ExemptionSnapshot>>,
    settings: Arc<ArcSwap<AiSettings>>,
    /// The live client groups, consulted for their per-group enforcement mode
    /// (installed once the server has built them).
    groups: arc_swap::ArcSwapOption<ArcSwap<AdvancedBlocking>>,
    shadow: std::sync::OnceLock<Arc<arc_swap::ArcSwapOption<crate::shadow::ShadowPolicy>>>,
    pub(crate) standby: std::sync::atomic::AtomicBool,
    /// Whose AI found these results, when they were copied from another
    /// node (High Availability): blocks then name it, e.g. "dns1's AI
    /// (synced)". `None` for this node's own AI.
    origin: ArcSwap<Option<String>>,
}

impl AiBlockPlugin {
    pub fn new(
        snapshot: Arc<ArcSwap<BlockSnapshot>>,
        categories: Arc<ArcSwap<CategorySnapshot>>,
        exemptions: Arc<ArcSwap<ExemptionSnapshot>>,
        settings: Arc<ArcSwap<AiSettings>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            snapshot,
            categories,
            exemptions,
            settings,
            groups: arc_swap::ArcSwapOption::empty(),
            shadow: std::sync::OnceLock::new(),
            standby: Default::default(),
            origin: ArcSwap::from_pointee(None),
        })
    }

    /// Name the node whose AI produced these results (see `origin`).
    pub fn set_origin(&self, node: Option<String>) {
        self.origin.store(Arc::new(node));
    }

    pub(crate) fn set_shadow_policy(
        &self,
        policy: Arc<arc_swap::ArcSwapOption<crate::shadow::ShadowPolicy>>,
    ) {
        let _ = self.shadow.set(policy);
    }

    /// Let the client groups decide which clients AI blocking covers.
    pub fn set_client_groups(&self, groups: Arc<ArcSwap<AdvancedBlocking>>) {
        self.groups.store(Some(groups));
    }
}

impl std::fmt::Debug for AiBlockPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiBlockPlugin")
            .field("snapshot_len", &self.snapshot.load().len())
            .finish()
    }
}

#[async_trait]
impl PolicyPlugin for AiBlockPlugin {
    fn name(&self) -> &str {
        "ai"
    }

    async fn evaluate(&self, context: &PolicyContext) -> Option<Decision> {
        // `load()` guards are cheaper than `load_full()` Arc clones, and
        // this runs once per DNS query.
        let settings = self.settings.load();
        if !settings.enabled || self.standby.load(std::sync::atomic::Ordering::Acquire) {
            return None; // scanner off: no verdicts to act on
        }
        let now = Utc::now().timestamp();
        // Query names normally arrive normalized; only copy one that is not.
        let trimmed = context.query_name.trim_end_matches('.');
        let name: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            Cow::Borrowed(trimmed)
        };
        let name = name.as_ref();
        // The group deciding for this client: its AI mode, the categories
        // it blocks and its allow rules (one scan of the groups).
        let groups = self.groups.load();
        let groups = groups.as_deref().map(|groups| groups.load());
        let policy = match &groups {
            Some(groups) => groups.ai_policy(context.client, context.listener, settings.mode),
            None => AiPolicy::ungrouped(settings.mode),
        };
        // Checked only once something would block, so the common no-match
        // query pays nothing for them.
        let is_exempt = || exempt(name, &self.exemptions.load()) || policy.allows(name);

        let blocks = self.snapshot.load();
        let categories = self.categories.load();
        let (live_threat, live_category) = match_policy(
            name,
            now,
            &settings,
            &policy,
            &blocks,
            &categories,
            is_exempt,
        );
        // Resolve the same client and listener under the proposed default.
        // Explicit record-only groups and all group allow rules still apply.
        if let Some(shadow) = self
            .shadow
            .get()
            .filter(|_| settings.autonomy && crate::shadow::enabled(&settings))
            .and_then(|slot| slot.load_full())
        {
            let proposed = match &groups {
                Some(groups) => groups.ai_policy(context.client, context.listener, AiMode::Enforce),
                None => AiPolicy::ungrouped(AiMode::Enforce),
            };
            let (threat, category) = match_policy(
                name,
                now,
                &settings,
                &proposed,
                &shadow.blocks,
                &shadow.categories,
                is_exempt,
            );
            shadow.observe(
                threat,
                category.is_some(),
                live_threat.is_some() || live_category.is_some(),
            );
        }
        // The filtering group whose AI settings applied, kept as the
        // decision's group (the console shows it apart from the reason);
        // none when the device is in no group.
        let with_group = |decision: Decision| match policy.group() {
            Some(group) => decision.with_group(group),
            None => decision,
        };
        let origin = self.origin.load();
        if let Some(threat) = live_threat {
            let category = &threat.category;
            return Some(with_group(
                Decision::new(
                    match origin.as_deref() {
                        Some(node) => format!(
                            "'{}' blocked by {node}'s AI (synced) (category '{}')",
                            context.query_name, category
                        ),
                        None => format!(
                            "'{}' auto-blocked by AI threat detection (category '{}')",
                            context.query_name, category
                        ),
                    },
                    Action::Block,
                )
                .with_source(daygle_dns_policy::source::AI, Some(category.to_string())),
            ));
        }
        let category = live_category?;
        Some(with_group(
            Decision::new(
                format!(
                    "'{}' blocked by category policy (category '{}', group '{}'){}",
                    context.query_name,
                    category,
                    policy.group().unwrap_or("filtering group"),
                    match origin.as_deref() {
                        Some(node) => format!(", labelled by {node}'s AI (synced)"),
                        None => String::new(),
                    }
                ),
                Action::Block,
            )
            .with_source(daygle_dns_policy::source::AI, Some(category.to_string())),
        ))
    }
}

/// One evaluator for live and shadow policy. The closest unexpired category
/// decides before checking whether the client's group blocks that category.
fn match_policy<'a>(
    name: &str,
    now: i64,
    settings: &AiSettings,
    policy: &AiPolicy<'_>,
    blocks: &'a BlockSnapshot,
    categories: &'a CategorySnapshot,
    is_exempt: impl Fn() -> bool,
) -> (Option<&'a crate::scanner::ActiveBlock>, Option<&'a str>) {
    if policy.mode == AiMode::Enforce {
        if let Some(threat) = suffix_match(name, blocks, |b, exact| {
            b.expires_at > now && (exact || !b.exact_host)
        }) {
            return if is_exempt() {
                (None, None)
            } else {
                (Some(threat), None)
            };
        }
    }
    let category = (!policy.blocked_categories.is_empty())
        .then(|| suffix_match(name, categories, |c, _| c.expires_at > now))
        .flatten()
        .filter(|c| c.can_block)
        // A content label found on a parent never blocks an infrastructure
        // name (`ocsp.` on a labelled CA domain); a label on the name itself
        // has already been decided by `can_block`. A threat label (a verdict
        // on the threat channel's terms, or the operator's) still covers
        // every name under it: `ocsp.bad.example` stays blocked.
        .filter(|c| {
            settings.is_auto_block_category(&c.category)
                || categories.get(name).is_some_and(|c| c.expires_at > now)
                || !crate::infrastructure::is_infrastructure(name)
        })
        .map(|c| c.category.as_str())
        .filter(|category| {
            policy
                .blocked_categories
                .iter()
                .any(|c| c.eq_ignore_ascii_case(category))
        })
        .filter(|_| !is_exempt());
    (None, category)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::ActiveBlock;

    fn plugin(mode: AiMode, snapshot: BlockSnapshot) -> Arc<AiBlockPlugin> {
        plugin_with(mode, snapshot, CategorySnapshot::new())
    }

    fn plugin_with(
        mode: AiMode,
        snapshot: BlockSnapshot,
        categories: CategorySnapshot,
    ) -> Arc<AiBlockPlugin> {
        let settings = AiSettings {
            enabled: true,
            mode,
            ..AiSettings::default()
        };
        AiBlockPlugin::new(
            Arc::new(ArcSwap::from_pointee(snapshot)),
            Arc::new(ArcSwap::from_pointee(categories)),
            Arc::default(),
            Arc::new(ArcSwap::from_pointee(settings)),
        )
    }

    fn exempting(p: &AiBlockPlugin, domains: &[&str]) {
        p.exemptions
            .store(Arc::new(domains.iter().map(|d| d.to_string()).collect()));
    }

    fn category(domain: &str, category: &str) -> CategorySnapshot {
        let mut snapshot = CategorySnapshot::new();
        snapshot.insert(
            domain.to_string(),
            crate::scanner::ActiveCategory {
                can_block: true,
                category: category.to_string(),
                expires_at: i64::MAX,
            },
        );
        snapshot
    }

    /// A group covering 10.0.0.0/24 that blocks `categories`, with the given
    /// AI enforcement override (`None` follows the global mode).
    fn groups_blocking(
        categories: &[&str],
        ai_mode: Option<AiMode>,
    ) -> Arc<ArcSwap<AdvancedBlocking>> {
        groups_allowing(categories, ai_mode, &[])
    }

    /// [`groups_blocking`] with Custom Allow entries.
    fn groups_allowing(
        categories: &[&str],
        ai_mode: Option<AiMode>,
        allow: &[&str],
    ) -> Arc<ArcSwap<AdvancedBlocking>> {
        let group = daygle_dns_core::blocking::BlockingGroup {
            id: "g".to_string(),
            name: "kids".to_string(),
            enabled: true,
            clients: vec!["10.0.0.0/24".to_string()],
            allow: allow.iter().map(|d| d.to_string()).collect(),
            block: vec![],
            allow_regex: vec![],
            block_regex: vec![],
            blocklists: vec![],
            response: Default::default(),
            ai_mode,
            safe_search: false,
            youtube_restricted: false,
            schedule: vec![],
            blocked_services: vec![],
            blocked_categories: categories.iter().map(|c| c.to_string()).collect(),
            blocked_security: vec![],
            blocked_tlds: vec![],
            block_local_addresses: false,
            limit_payloads: false,
            sections: None,
            position: 0,
            last_modified_at: None,
        };
        Arc::new(ArcSwap::from_pointee(AdvancedBlocking::build(
            &[group],
            Arc::default(),
        )))
    }

    fn ctx(query_name: &str) -> PolicyContext {
        PolicyContext {
            client: "10.0.0.5".parse().unwrap(),
            query_name: query_name.to_string(),
            record_type: "A".to_string(),
            listener: None,
        }
    }

    #[tokio::test]
    async fn train_mode_never_blocks() {
        let mut snapshot = BlockSnapshot::new();
        snapshot.insert(
            "bad.example.com".to_string(),
            ActiveBlock {
                source: None,
                category: "phishing".to_string(),
                expires_at: i64::MAX,
                exact_host: false,
            },
        );
        let p = plugin(AiMode::Train, snapshot);
        assert!(p.evaluate(&ctx("bad.example.com")).await.is_none());
    }

    #[tokio::test]
    async fn enforce_blocks_exact_and_subdomains() {
        let mut snapshot = BlockSnapshot::new();
        snapshot.insert(
            "bad.example.com".to_string(),
            ActiveBlock {
                source: None,
                category: "malware".to_string(),
                expires_at: i64::MAX,
                exact_host: false,
            },
        );
        let p = plugin(AiMode::Enforce, snapshot);

        p.standby.store(true, std::sync::atomic::Ordering::Release);
        assert!(p.evaluate(&ctx("bad.example.com")).await.is_none());
        p.standby.store(false, std::sync::atomic::Ordering::Release);
        let d = p.evaluate(&ctx("bad.example.com")).await.unwrap();
        assert_eq!(d.action, Action::Block);
        // No filtering group covers the client: the decision names none.
        assert_eq!(d.group, None);

        let d = p.evaluate(&ctx("www.bad.example.com")).await.unwrap();
        assert_eq!(d.action, Action::Block);

        // unmatched domain
        assert!(p.evaluate(&ctx("fine.example.org")).await.is_none());
        // does not match label-suffix collisions
        assert!(p.evaluate(&ctx("notbad.example.com")).await.is_none());
    }

    /// A client group that records only exempts its clients; others are still
    /// blocked.
    #[tokio::test]
    async fn a_group_can_record_only_while_the_rest_enforce() {
        let mut snapshot = BlockSnapshot::new();
        snapshot.insert(
            "bad.example.com".to_string(),
            ActiveBlock {
                source: None,
                category: "malware".to_string(),
                expires_at: i64::MAX,
                exact_host: false,
            },
        );
        let p = plugin(AiMode::Enforce, snapshot);
        p.set_client_groups(groups_blocking(&[], Some(AiMode::Train)));
        // ctx() queries from 10.0.0.5, inside the group.
        assert!(p.evaluate(&ctx("bad.example.com")).await.is_none());
        let mut outside = ctx("bad.example.com");
        outside.client = "192.0.2.1".parse().unwrap();
        assert!(p.evaluate(&outside).await.is_some());
    }

    /// The other direction: one group enforces while the global mode (and a
    /// client in no group) records only.
    #[tokio::test]
    async fn a_group_can_enforce_while_the_rest_record() {
        use crate::{
            backend::Channel, heuristic::HeuristicBackend, scanner::Scanner, store::AiStore,
        };
        use daygle_dns_core::LogStore;

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AiStore::open(&dir.path().join("ai.db")).unwrap());
        store.observe("bad.example.com").unwrap();
        store
            .save_verdict(
                Channel::Threat,
                "bad.example.com",
                "malware",
                "threat",
                "classified",
                0.95,
                "fasttext",
                "test",
                3600,
            )
            .unwrap();
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings {
            enabled: true,
            mode: AiMode::Train,
            block_threshold: 0.9,
            ..AiSettings::default()
        }));
        let global_snapshot = Arc::new(ArcSwap::from_pointee(BlockSnapshot::new()));
        let categories = Arc::new(ArcSwap::from_pointee(CategorySnapshot::new()));
        let scanner = Scanner::new(
            store,
            Box::new(HeuristicBackend),
            Box::new(HeuristicBackend),
            settings.clone(),
            global_snapshot.clone(),
            categories.clone(),
            Arc::new(LogStore::new(16)),
        );
        let p = AiBlockPlugin::new(
            scanner.policy_blocks(),
            categories,
            scanner.exemptions(),
            settings.clone(),
        );
        scanner.refresh_snapshot(Utc::now().timestamp());
        assert!(global_snapshot.load().is_empty());
        assert!(p.evaluate(&ctx("bad.example.com")).await.is_none());

        p.set_client_groups(groups_blocking(&[], Some(AiMode::Enforce)));
        let d = p.evaluate(&ctx("bad.example.com")).await.unwrap();
        assert_eq!(d.action, Action::Block);
        let mut outside = ctx("bad.example.com");
        outside.client = "192.0.2.1".parse().unwrap();
        assert!(p.evaluate(&outside).await.is_none());

        let mut stricter = (*settings.load_full()).clone();
        stricter.block_threshold = 0.99;
        settings.store(Arc::new(stricter));
        scanner.refresh_snapshot(Utc::now().timestamp());
        assert!(p.evaluate(&ctx("bad.example.com")).await.is_none());
    }

    /// An exemption on a subdomain holds even though the verdict that
    /// matches the query is on its parent; the parent and its other
    /// subdomains stay blocked.
    #[tokio::test]
    async fn exempt_subdomain_of_a_blocked_parent_is_not_blocked() {
        let mut snapshot = BlockSnapshot::new();
        snapshot.insert(
            "bad.example.com".to_string(),
            ActiveBlock {
                source: None,
                category: "malware".to_string(),
                expires_at: i64::MAX,
                exact_host: false,
            },
        );
        let p = plugin(AiMode::Enforce, snapshot);
        exempting(&p, &["www.bad.example.com"]);

        assert!(p.evaluate(&ctx("www.bad.example.com")).await.is_none());
        assert!(p.evaluate(&ctx("WWW.Bad.Example.com.")).await.is_none());
        assert!(p.evaluate(&ctx("cdn.www.bad.example.com")).await.is_none());
        assert!(p.evaluate(&ctx("bad.example.com")).await.is_some());
        assert!(p.evaluate(&ctx("api.bad.example.com")).await.is_some());
    }

    /// The same for category blocking: an exempt subdomain of a labelled
    /// domain is not blocked for the group.
    #[tokio::test]
    async fn exempt_subdomain_escapes_category_blocking() {
        let p = plugin_with(
            AiMode::Train,
            BlockSnapshot::new(),
            category("casino.example", "gambling"),
        );
        p.set_client_groups(groups_blocking(&["gambling"], None));
        exempting(&p, &["help.casino.example"]);

        assert!(p.evaluate(&ctx("help.casino.example")).await.is_none());
        let d = p.evaluate(&ctx("www.casino.example")).await.unwrap();
        // The decision names the filtering group that blocks the category,
        // and the category as what matched.
        assert_eq!(d.group.as_deref(), Some("kids"));
        assert_eq!(d.matched.as_deref(), Some("gambling"));
    }

    #[tokio::test]
    async fn expired_verdicts_stop_blocking() {
        let mut snapshot = BlockSnapshot::new();
        snapshot.insert(
            "old.example.com".to_string(),
            ActiveBlock {
                source: None,
                category: "phishing".to_string(),
                expires_at: chrono::Utc::now().timestamp() - 1,
                exact_host: false,
            },
        );
        let p = plugin(AiMode::Enforce, snapshot);
        assert!(p.evaluate(&ctx("old.example.com")).await.is_none());
    }

    #[tokio::test]
    async fn disabled_plugin_never_blocks() {
        let settings = AiSettings {
            enabled: false,
            mode: AiMode::Enforce,
            ..AiSettings::default()
        };
        let mut snapshot = BlockSnapshot::new();
        snapshot.insert(
            "bad.example.com".to_string(),
            ActiveBlock {
                source: None,
                category: "malware".to_string(),
                expires_at: i64::MAX,
                exact_host: false,
            },
        );
        let p = AiBlockPlugin::new(
            Arc::new(ArcSwap::from_pointee(snapshot)),
            Arc::new(ArcSwap::from_pointee(CategorySnapshot::new())),
            Arc::default(),
            Arc::new(ArcSwap::from_pointee(settings)),
        );
        assert!(p.evaluate(&ctx("bad.example.com")).await.is_none());
    }

    /// A category the group blocks is blocked for its clients and nobody
    /// else, and in train mode too: this is the operator's rule, not a
    /// verdict the AI acted on.
    #[tokio::test]
    async fn blocked_category_blocks_group_clients_in_both_modes() {
        for mode in [AiMode::Train, AiMode::Enforce] {
            let p = plugin_with(
                mode,
                BlockSnapshot::new(),
                category("casino.example", "gambling"),
            );
            p.set_client_groups(groups_blocking(&["gambling"], None));

            let d = p.evaluate(&ctx("www.casino.example")).await.unwrap();
            assert_eq!(d.action, Action::Block);
            assert!(d.reason.contains("gambling"), "{}", d.reason);

            // A client outside the group is untouched.
            let mut outside = ctx("casino.example");
            outside.client = "192.0.2.1".parse().unwrap();
            assert!(p.evaluate(&outside).await.is_none());
        }
    }

    #[tokio::test]
    async fn shadow_respects_group_allows_and_leaves_live_decisions_unchanged() {
        let p = plugin(AiMode::Train, BlockSnapshot::new());
        let mut settings = p.settings.load_full().as_ref().clone();
        settings.autonomy = true;
        settings.authority.enabled = true;
        settings.authority.advancement = true;
        p.settings.store(Arc::new(settings));
        p.set_client_groups(groups_allowing(&["gambling"], None, &["allow.bad.example"]));

        let mut proposed = BlockSnapshot::new();
        proposed.insert(
            "bad.example".into(),
            ActiveBlock {
                source: Some(crate::authority::Source::Model),
                category: "phishing".into(),
                expires_at: i64::MAX,
                exact_host: false,
            },
        );
        let policy = Arc::new(crate::shadow::ShadowPolicy {
            version: "v1".into(),
            blocks: proposed,
            categories: category("casino.example", "gambling"),
            counts: Arc::default(),
        });
        p.set_shadow_policy(Arc::new(arc_swap::ArcSwapOption::from(Some(
            policy.clone(),
        ))));
        assert!(p.evaluate(&ctx("bad.example")).await.is_none());
        assert!(p.evaluate(&ctx("allow.bad.example")).await.is_none());
        assert!(p.evaluate(&ctx("casino.example")).await.is_none());
        let mut outside = ctx("casino.example");
        outside.client = "192.0.2.1".parse().unwrap();
        assert!(p.evaluate(&outside).await.is_none());

        let report = policy.report();
        assert_eq!(report["queries"], 4);
        assert_eq!(report["additional_blocks"], 2);
        assert_eq!(report["threat_matches"], 1);
        assert_eq!(report["category_matches"], 1);
        assert!(policy.observed_source(crate::authority::Source::Model));
        assert!(!policy.observed_source(crate::authority::Source::Page));
    }

    /// A label on a parent never blocks an infrastructure name under it,
    /// while ordinary names under that parent stay blocked.
    #[tokio::test]
    async fn a_parent_label_does_not_block_an_infrastructure_name() {
        let p = plugin_with(
            AiMode::Enforce,
            BlockSnapshot::new(),
            category("someca.example", "ads"),
        );
        p.set_client_groups(groups_blocking(&["ads"], None));
        assert!(p.evaluate(&ctx("ocsp.someca.example")).await.is_none());
        assert!(p.evaluate(&ctx("crl3.someca.example")).await.is_none());
        assert!(p.evaluate(&ctx("www.someca.example")).await.is_some());
    }

    /// A threat label on a parent still blocks an infrastructure-looking
    /// name under it, as a group blocking "phishing" expects.
    #[tokio::test]
    async fn a_parent_threat_label_still_blocks_an_infrastructure_name() {
        let p = plugin_with(
            AiMode::Train,
            BlockSnapshot::new(),
            category("bad.example", "phishing"),
        );
        p.set_client_groups(groups_blocking(&["phishing"], None));
        assert!(p.evaluate(&ctx("ocsp.bad.example")).await.is_some());
    }

    #[tokio::test]
    async fn a_held_category_does_not_fall_back_to_a_blocked_parent() {
        let mut categories = category("casino.example", "gambling");
        categories.insert(
            "held.casino.example".into(),
            crate::scanner::ActiveCategory {
                category: "gambling".into(),
                expires_at: i64::MAX,
                can_block: false,
            },
        );
        let p = plugin_with(AiMode::Enforce, BlockSnapshot::new(), categories);
        p.set_client_groups(groups_blocking(&["gambling"], None));
        assert!(p.evaluate(&ctx("www.casino.example")).await.is_some());
        assert!(p.evaluate(&ctx("held.casino.example")).await.is_none());
    }

    #[tokio::test]
    async fn unlisted_category_is_not_blocked() {
        let p = plugin_with(
            AiMode::Train,
            BlockSnapshot::new(),
            category("shop.example", "shopping"),
        );
        p.set_client_groups(groups_blocking(&["gambling"], None));
        assert!(p.evaluate(&ctx("shop.example")).await.is_none());
    }

    #[tokio::test]
    async fn clients_in_no_group_block_no_categories() {
        let p = plugin_with(
            AiMode::Train,
            BlockSnapshot::new(),
            category("casino.example", "gambling"),
        );
        // No client groups installed at all.
        assert!(p.evaluate(&ctx("casino.example")).await.is_none());
        // Installed, but this client belongs to none of them.
        p.set_client_groups(groups_blocking(&["gambling"], None));
        let mut outside = ctx("casino.example");
        outside.client = "192.0.2.1".parse().unwrap();
        assert!(p.evaluate(&outside).await.is_none());
    }

    /// A name the client's group allows is never blocked by the AI for its
    /// clients, by category or as a detected threat; other clients and
    /// other names are unaffected.
    #[tokio::test]
    async fn the_groups_allow_rules_hold_against_the_ai() {
        let mut snapshot = BlockSnapshot::new();
        snapshot.insert(
            "bad.example.com".to_string(),
            ActiveBlock {
                source: None,
                category: "malware".to_string(),
                expires_at: i64::MAX,
                exact_host: false,
            },
        );
        let p = plugin_with(
            AiMode::Enforce,
            snapshot,
            category("casino.example", "gambling"),
        );
        p.set_client_groups(groups_allowing(
            &["gambling"],
            None,
            &["*.casino.example", "bad.example.com"],
        ));
        assert!(p.evaluate(&ctx("www.casino.example")).await.is_none());
        assert!(p.evaluate(&ctx("bad.example.com")).await.is_none());
        // Not on the allow list: still blocked.
        assert!(p.evaluate(&ctx("casino.example")).await.is_some());
        assert!(p.evaluate(&ctx("www.bad.example.com")).await.is_some());
        // Outside the group the allow list does not apply.
        let mut outside = ctx("bad.example.com");
        outside.client = "192.0.2.1".parse().unwrap();
        assert!(p.evaluate(&outside).await.is_some());
    }
}
