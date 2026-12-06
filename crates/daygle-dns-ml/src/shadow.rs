//! Observe the candidate AI policy on live queries without enforcing it.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering::Relaxed};
use std::sync::Arc;

use crate::authority::Source;
use crate::scanner::{ActiveBlock, BlockSnapshot, CategorySnapshot};

pub(crate) fn enabled(settings: &daygle_dns_core::config::AiSettings) -> bool {
    !settings.authority.category_validation_path.is_empty()
        || (settings.authority.enabled && settings.authority.advancement)
}

#[derive(Default)]
pub(crate) struct Counts {
    queries: AtomicU64,
    threat_matches: AtomicU64,
    category_matches: AtomicU64,
    additional_blocks: AtomicU64,
    sources: AtomicU8,
}

pub(crate) struct ShadowPolicy {
    pub version: String,
    pub blocks: BlockSnapshot,
    pub categories: CategorySnapshot,
    pub counts: Arc<Counts>,
}

impl ShadowPolicy {
    pub fn observe(&self, threat: Option<&ActiveBlock>, category: bool, live_block: bool) {
        self.counts.queries.fetch_add(1, Relaxed);
        if let Some(threat) = threat {
            self.counts.threat_matches.fetch_add(1, Relaxed);
            if let Some(source) = threat.source {
                self.counts.sources.fetch_or(source_bit(source), Relaxed);
            }
        }
        if category {
            self.counts.category_matches.fetch_add(1, Relaxed);
        }
        if (threat.is_some() || category) && !live_block {
            self.counts.additional_blocks.fetch_add(1, Relaxed);
        }
    }

    pub fn observed_source(&self, source: Source) -> bool {
        self.counts.sources.load(Relaxed) & source_bit(source) != 0
    }

    pub fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "scoring_version": self.version,
            "queries": self.counts.queries.load(Relaxed),
            "threat_matches": self.counts.threat_matches.load(Relaxed),
            "category_matches": self.counts.category_matches.load(Relaxed),
            "additional_blocks": self.counts.additional_blocks.load(Relaxed),
            "model_observed": self.observed_source(Source::Model),
            "page_observed": self.observed_source(Source::Page),

        })
    }
}

fn source_bit(source: Source) -> u8 {
    match source {
        Source::Feed => 1,
        Source::Model => 2,
        Source::Page => 4,
    }
}
