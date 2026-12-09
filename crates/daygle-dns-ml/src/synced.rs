//! AI results copied from another node (High Availability).
//!
//! A backup keeps blocking what the primary's AI found without running a
//! model: the primary sends its block snapshot (threats, enforce mode only),
//! its category labels and its operator exemptions, and the backup applies
//! them as plain data through its own [`AiBlockPlugin`] instance, apart from
//! anything the backup's own AI (if any) holds.
//!
//! - Threats block for every client (filtering groups' AI mode and allow
//!   rules still apply, as on the primary).
//! - Labels feed the filtering groups' category blocks.
//! - Each entry expires at its synced `expires_at`, even while the primary
//!   is down, so nothing blocks forever on stale data.
//! - Synced exemptions also hold against the backup's own AI: the
//!   [`SyncedAiPlugin`] is installed before it and answers "allow" for an
//!   exempt name, so both nodes agree on corrections.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use daygle_dns_authoritative::ha_store::{SyncedAiKind, SyncedAiResult};
use daygle_dns_core::config::{AiMode, AiSettings};
use daygle_dns_policy::{Action, AdvancedBlocking, Decision, PolicyContext, PolicyPlugin};

use crate::plugin::AiBlockPlugin;
use crate::scanner::{exempt, ActiveBlock, ActiveCategory, BlockSnapshot, CategorySnapshot};

/// The synced AI results and the plugin that applies them.
pub struct SyncedAi {
    blocks: Arc<ArcSwap<BlockSnapshot>>,
    categories: Arc<ArcSwap<CategorySnapshot>>,
    exemptions: Arc<ArcSwap<HashSet<String>>>,
    plugin: Arc<AiBlockPlugin>,
    origin: ArcSwap<Option<String>>,
}

impl Default for SyncedAi {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncedAi {
    pub fn new() -> Self {
        let blocks = Arc::new(ArcSwap::from_pointee(BlockSnapshot::new()));
        let categories = Arc::new(ArcSwap::from_pointee(CategorySnapshot::new()));
        let exemptions = Arc::new(ArcSwap::from_pointee(HashSet::new()));
        // The results are applied as found: enforce, whatever this node's
        // own AI is set to (it may be off altogether).
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings {
            enabled: true,
            mode: AiMode::Enforce,
            autonomy: false,
            ..AiSettings::default()
        }));
        let plugin = AiBlockPlugin::new(
            blocks.clone(),
            categories.clone(),
            exemptions.clone(),
            settings,
        );
        Self {
            blocks,
            categories,
            exemptions,
            plugin,
            origin: ArcSwap::from_pointee(None),
        }
    }

    /// The policy plugin to install (before this node's own AI plugin).
    pub fn plugin(self: &Arc<Self>) -> Arc<SyncedAiPlugin> {
        Arc::new(SyncedAiPlugin {
            synced: self.clone(),
        })
    }

    /// Let filtering groups decide AI mode, categories and allow rules.
    pub fn set_client_groups(&self, groups: Arc<ArcSwap<AdvancedBlocking>>) {
        self.plugin.set_client_groups(groups);
    }

    /// The node the results came from (shown in block reasons).
    pub fn set_origin(&self, node: Option<String>) {
        self.plugin.set_origin(node.clone());
        self.origin.store(Arc::new(node));
    }

    pub fn origin(&self) -> Option<String> {
        self.origin.load().as_ref().clone()
    }

    /// Replace the results of one kind.
    pub fn set(&self, kind: SyncedAiKind, results: &[SyncedAiResult]) {
        match kind {
            SyncedAiKind::Threat => {
                let map: HashMap<String, ActiveBlock> = results
                    .iter()
                    .map(|r| {
                        (
                            r.domain.to_ascii_lowercase(),
                            ActiveBlock {
                                category: r.category.clone(),
                                expires_at: r.expires_at,
                                exact_host: r.exact_host,
                                source: None,
                            },
                        )
                    })
                    .collect();
                self.blocks.store(Arc::new(map));
            }
            SyncedAiKind::Label => {
                let map: HashMap<String, ActiveCategory> = results
                    .iter()
                    .map(|r| {
                        (
                            r.domain.to_ascii_lowercase(),
                            ActiveCategory {
                                category: r.category.clone(),
                                expires_at: r.expires_at,
                                can_block: r.can_block,
                            },
                        )
                    })
                    .collect();
                self.categories.store(Arc::new(map));
            }
            SyncedAiKind::Exempt => {
                let set: HashSet<String> = results
                    .iter()
                    .map(|r| r.domain.to_ascii_lowercase())
                    .collect();
                self.exemptions.store(Arc::new(set));
            }
        }
    }

    /// Drop everything (the node was promoted, or HA turned off).
    pub fn clear(&self) {
        self.blocks.store(Arc::default());
        self.categories.store(Arc::default());
        self.exemptions.store(Arc::default());
    }

    /// `(threats, labels, exemptions)` held now.
    pub fn counts(&self) -> (usize, usize, usize) {
        (
            self.blocks.load().len(),
            self.categories.load().len(),
            self.exemptions.load().len(),
        )
    }

    /// Why `domain` is (or is not) blocked by the synced results: the
    /// matching threat or label and its expiry, or an exemption. `None`
    /// when nothing synced mentions it.
    pub fn explain(&self, domain: &str, now: i64) -> Option<serde_json::Value> {
        let name = domain.trim_end_matches('.').to_ascii_lowercase();
        let origin = self.origin().unwrap_or_else(|| "the primary".to_string());
        if exempt(&name, &self.exemptions.load()) {
            return Some(serde_json::json!({
                "synced": true,
                "origin": origin,
                "blocked": false,
                "reason": format!("exempted on {origin} (synced)"),
            }));
        }
        let mut candidate = name.as_str();
        loop {
            if let Some(b) = self.blocks.load().get(candidate) {
                if b.expires_at > now && (candidate == name || !b.exact_host) {
                    return Some(serde_json::json!({
                        "synced": true,
                        "origin": origin,
                        "blocked": true,
                        "domain": candidate,
                        "category": b.category,
                        "expires_at": b.expires_at,
                        "reason": format!("blocked by {origin}'s AI (synced)"),
                    }));
                }
            }
            if let Some(c) = self.categories.load().get(candidate) {
                if c.expires_at > now {
                    return Some(serde_json::json!({
                        "synced": true,
                        "origin": origin,
                        "blocked": false,
                        "domain": candidate,
                        "category": c.category,
                        "expires_at": c.expires_at,
                        "reason": format!(
                            "labelled '{}' by {origin}'s AI (synced); blocked only for filtering groups that block that category",
                            c.category
                        ),
                    }));
                }
            }
            match candidate.split_once('.') {
                Some((_, rest)) => candidate = rest,
                None => return None,
            }
        }
    }
}

/// The plugin a backup installs: synced exemptions answer "allow" (so this
/// node's own AI, evaluated after it, cannot block them), everything else
/// goes to the synced [`AiBlockPlugin`].
pub struct SyncedAiPlugin {
    synced: Arc<SyncedAi>,
}

impl std::fmt::Debug for SyncedAiPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncedAiPlugin").finish_non_exhaustive()
    }
}

#[async_trait]
impl PolicyPlugin for SyncedAiPlugin {
    fn name(&self) -> &str {
        "ai-synced"
    }

    async fn evaluate(&self, context: &PolicyContext) -> Option<Decision> {
        let exemptions = self.synced.exemptions.load();
        if !exemptions.is_empty() {
            let name = context
                .query_name
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if exempt(&name, &exemptions) {
                let origin = self.synced.origin();
                return Some(Decision::new(
                    format!(
                        "'{}' exempted from AI blocking on {} (synced)",
                        context.query_name,
                        origin.as_deref().unwrap_or("the primary")
                    ),
                    Action::Allow,
                ));
            }
        }
        if self.synced.blocks.load().is_empty() && self.synced.categories.load().is_empty() {
            return None;
        }
        self.synced.plugin.evaluate(context).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(name: &str) -> PolicyContext {
        PolicyContext {
            client: "10.0.0.1".parse().unwrap(),
            query_name: name.to_string(),
            record_type: "A".to_string(),
            listener: None,
        }
    }

    fn result(domain: &str, expires_at: i64) -> SyncedAiResult {
        SyncedAiResult {
            domain: domain.into(),
            category: "malware".into(),
            expires_at,
            exact_host: false,
            can_block: true,
        }
    }

    #[tokio::test]
    async fn threats_block_until_they_expire() {
        let synced = Arc::new(SyncedAi::new());
        synced.set_origin(Some("dns1".into()));
        let plugin = synced.plugin();
        let now = chrono::Utc::now().timestamp();
        synced.set(
            SyncedAiKind::Threat,
            &[result("bad.test", now + 3600), result("old.test", now - 1)],
        );
        let d = plugin.evaluate(&ctx("www.bad.test")).await.unwrap();
        assert_eq!(d.action, Action::Block);
        assert!(d.reason.contains("dns1's AI (synced)"), "{}", d.reason);
        assert!(plugin.evaluate(&ctx("old.test")).await.is_none());
        assert!(synced.explain("www.bad.test", now).unwrap()["blocked"]
            .as_bool()
            .unwrap());

        synced.set(SyncedAiKind::Exempt, &[result("bad.test", 0)]);
        let d = plugin.evaluate(&ctx("bad.test")).await.unwrap();
        assert_eq!(d.action, Action::Allow);
    }
}
