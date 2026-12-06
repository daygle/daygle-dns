//! Audit bounded samples of skipped, disputed and allowed names. The log is
//! observational and is never read by enforcement, authority or training.

use daygle_dns_core::error::Result;
use rusqlite::params;
use sha2::{Digest, Sha256};

use super::AiStore;
use crate::intel::IntelIndex;

const DAY_SECS: i64 = 86_400;
const WINDOW_DAYS: i64 = 30;
const DAILY_SAMPLE: i64 = 24;

pub(super) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS ai_threat_audit (
    cohort          TEXT NOT NULL,
    day             INTEGER NOT NULL,
    domain          TEXT NOT NULL,
    priority        BLOB NOT NULL,
    sampled_at      INTEGER NOT NULL,
    scoring_version TEXT NOT NULL,
    matched_at      INTEGER NOT NULL DEFAULT 0,
    evidence        TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cohort, day, domain)
);
";

#[derive(Clone, Copy)]
pub(crate) enum AuditCohort {
    SkippedThreat,
    DisputedThreat,
    AllowedRecursive,
}

impl AuditCohort {
    fn as_str(self) -> &'static str {
        match self {
            Self::SkippedThreat => "skipped_threat",
            Self::DisputedThreat => "disputed_threat",
            Self::AllowedRecursive => "allowed_recursive",
        }
    }
}

impl AiStore {
    /// Keep the lowest 24 stable hash ranks across the entire UTC day's
    /// scans, independent of scan order, worker count and earlier restarts.
    /// Repeated verdicts for a sampled hostname retain its first version.
    pub(crate) fn sample_threat_audit<'a>(
        &self,
        cohort: AuditCohort,
        domains: impl Iterator<Item = &'a str>,
        version: Option<&str>,
        now: i64,
    ) -> Result<()> {
        let day = now.div_euclid(DAY_SECS);
        let mut candidates: Vec<_> = domains
            .map(|domain| {
                let mut hash = Sha256::new();
                hash.update(day.to_be_bytes());
                hash.update(domain.as_bytes());
                let priority: [u8; 32] = hash.finalize().into();
                (priority, domain)
            })
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT OR IGNORE INTO ai_threat_audit
                    (day, domain, priority, sampled_at, scoring_version, cohort)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for (priority, domain) in candidates.into_iter().take(DAILY_SAMPLE as usize) {
                insert.execute(params![
                    day,
                    domain,
                    &priority[..],
                    now,
                    version.unwrap_or_default(),
                    cohort.as_str()
                ])?;
            }
        }
        tx.execute(
            "DELETE FROM ai_threat_audit WHERE day = ?1 AND cohort = ?3 AND domain IN (
                SELECT domain FROM ai_threat_audit WHERE day = ?1 AND cohort = ?3
                ORDER BY priority, domain LIMIT -1 OFFSET ?2
             )",
            params![day, DAILY_SAMPLE, cohort.as_str()],
        )?;
        tx.execute(
            "DELETE FROM ai_threat_audit WHERE day <= ?1",
            [day - WINDOW_DAYS],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Revisit completed daily samples using local threat intelligence.
    /// An unlisted name stays unresolved and can match on a future cycle.
    /// Use the same source precedence as positive finding follow-up: a
    /// confirm-only listing cannot overrule the popular list.
    pub(crate) fn check_threat_audit(&self, intel: &IntelIndex, now: i64) -> Result<usize> {
        let day = now.div_euclid(DAY_SECS);
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let matches = {
            let mut select = tx.prepare_cached(
                "SELECT day, domain, cohort FROM ai_threat_audit
                 WHERE day > ?1 AND day < ?2 AND matched_at = 0",
            )?;
            let mut update = tx.prepare_cached(
                "UPDATE ai_threat_audit SET matched_at = ?3, evidence = ?4
                 WHERE day = ?1 AND domain = ?2 AND matched_at = 0 AND cohort = ?5",
            )?;
            let pending = select
                .query_map(params![day - WINDOW_DAYS, day], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut matches = 0;
            for (sample_day, domain, cohort) in pending {
                let listed = intel.attribution(&domain).or_else(|| {
                    if intel.is_popular(&domain) {
                        return None;
                    }
                    intel.confirmation(&domain)
                });
                if let Some(found) = listed {
                    let evidence = format!("{} lists {}", found.feed.source, found.listed_name);
                    matches +=
                        update.execute(params![sample_day, domain, now, evidence, cohort])?;
                }
            }
            matches
        };
        tx.commit()?;
        Ok(matches)
    }

    pub(crate) fn threat_audit(&self, cohort: AuditCohort, now: i64) -> Result<serde_json::Value> {
        let cutoff = now.div_euclid(DAY_SECS) - WINDOW_DAYS;
        let conn = self.lock()?;
        let (sampled, matched): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COUNT(CASE WHEN matched_at > 0 THEN 1 END)
             FROM ai_threat_audit WHERE day > ?1 AND cohort = ?2",
            params![cutoff, cohort.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mut recent = conn.prepare_cached(
            "SELECT domain, sampled_at, NULLIF(scoring_version, ''), matched_at, evidence
             FROM ai_threat_audit WHERE day > ?1 AND cohort = ?2 AND matched_at > 0
             ORDER BY matched_at DESC, day DESC, domain LIMIT 10",
        )?;
        let recent_matches = recent
            .query_map(params![cutoff, cohort.as_str()], |r| {
                Ok(serde_json::json!({
                    "domain": r.get::<_, String>(0)?,
                    "sampled_at": r.get::<_, i64>(1)?,
                    "scoring_version": r.get::<_, Option<String>>(2)?,
                    "matched_at": r.get::<_, i64>(3)?,
                    "evidence": r.get::<_, String>(4)?,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(serde_json::json!({
            "window_days": WINDOW_DAYS,
            "daily_limit": DAILY_SAMPLE,
            "sampled": sampled,
            "matched": matched,
            "unresolved": sampled - matched,
            "recent_matches": recent_matches,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daily_sample_is_bounded_and_independent_of_scan_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = AiStore::open(&dir.path().join("first.db")).unwrap();
        let reversed = AiStore::open(&dir.path().join("reversed.db")).unwrap();
        let domains: Vec<_> = (0..96).map(|i| format!("host-{i}.example")).collect();
        for chunk in domains.chunks(8) {
            store
                .sample_threat_audit(
                    AuditCohort::SkippedThreat,
                    chunk.iter().map(String::as_str),
                    Some("v1"),
                    DAY_SECS,
                )
                .unwrap();
        }
        for chunk in domains.rchunks(10) {
            reversed
                .sample_threat_audit(
                    AuditCohort::SkippedThreat,
                    chunk.iter().rev().map(String::as_str),
                    Some("v1"),
                    DAY_SECS,
                )
                .unwrap();
        }
        let sampled_domains = |store: &AiStore| {
            let conn = store.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT domain FROM ai_threat_audit ORDER BY domain")
                .unwrap();
            stmt.query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let names = sampled_domains(&store);
        assert_eq!(names.len(), DAILY_SAMPLE as usize);
        assert_eq!(names, sampled_domains(&reversed));
    }

    #[test]
    fn followup_keeps_unlisted_names_open_and_preserves_original_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ai.db");
        let names = ["miss.example", "unlisted.example"];
        {
            let store = AiStore::open(&path).unwrap();
            store
                .sample_threat_audit(
                    AuditCohort::SkippedThreat,
                    names.into_iter(),
                    Some("v1"),
                    DAY_SECS,
                )
                .unwrap();
        }
        let store = AiStore::open(&path).unwrap();
        store
            .sample_threat_audit(
                AuditCohort::SkippedThreat,
                names.into_iter(),
                Some("v2"),
                DAY_SECS + 1,
            )
            .unwrap();
        let intel =
            IntelIndex::from_entries([("miss.example".into(), false, "phishing_army".into())]);
        assert_eq!(store.check_threat_audit(&intel, DAY_SECS + 1).unwrap(), 0);
        assert_eq!(
            store
                .check_threat_audit(&IntelIndex::default(), DAY_SECS * 2)
                .unwrap(),
            0
        );
        assert_eq!(store.check_threat_audit(&intel, DAY_SECS * 3).unwrap(), 1);
        assert_eq!(store.check_threat_audit(&intel, DAY_SECS * 4).unwrap(), 0);

        let report = store
            .threat_audit(AuditCohort::SkippedThreat, DAY_SECS * 4)
            .unwrap();
        assert_eq!(report["sampled"], 2);
        assert_eq!(report["unresolved"], 1);
        assert_eq!(report["matched"], 1);
        let finding = &report["recent_matches"][0];
        assert_eq!(finding["domain"], "miss.example");
        assert_eq!(finding["scoring_version"], "v1");
        assert_eq!(finding["matched_at"], DAY_SECS * 3);
        assert_eq!(finding["evidence"], "Phishing Army lists miss.example");
        assert_eq!(store.finding_outcomes(DAY_SECS * 4).unwrap().decided(), 0);

        let expired_at = (WINDOW_DAYS + 1) * DAY_SECS;
        store
            .sample_threat_audit(
                AuditCohort::SkippedThreat,
                std::iter::empty(),
                Some("v2"),
                expired_at,
            )
            .unwrap();
        let rows: i64 = store
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM ai_threat_audit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }
}
