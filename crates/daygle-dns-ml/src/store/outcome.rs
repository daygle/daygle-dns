//! What later happened to the model's own findings.
//!
//! A model-only threat finding (no threat feed listed the name when it was
//! flagged) is a prediction. The AI cannot grade its predictions with its own
//! verdicts, so each one is held open here until something independent of the
//! model settles it:
//!
//! * **confirmed** - a threat feed lists the name (or covers it with a
//!   wildcard) after the model flagged it. The feed did not list it at flag
//!   time, so the model found it first. Or its registry or registrar takes
//!   the domain down (puts it on hold) after a registry check saw it active,
//!   with `ai.domain_age` allowing those lookups. Or Google Safe Browsing
//!   lists it after a check saw it unlisted (with `policy.safe_browsing_key`
//!   set), or a confirm-only list ([`crate::intel::CONFIRM_LISTS`]) lists it.
//! * **contradicted** - the name turned out to be a popular site, or became
//!   established on this network (used on many days by several clients).
//!
//! A finding an operator reviewed is left to the review (see
//! `authority_review_rows`), so one finding is never counted twice. Decided
//! outcomes inside [`OUTCOME_WINDOW_SECS`] earn and lose the model channel's
//! blocking authority in [`crate::authority`]. The window is measured across
//! model versions: a promoted model has passed its shadow trial and is watched
//! for days, and tying authority to one version would send every daily
//! retrain back to monitor.

use daygle_dns_core::error::Result;
use rusqlite::{params, Connection};

use super::{now_epoch, AiStore};

/// How far back decided outcomes count toward authority.
pub const OUTCOME_WINDOW_SECS: i64 = 90 * 86_400;

/// How long a finding nothing has settled is kept open before it is dropped.
const OPEN_FOR_SECS: i64 = 180 * 86_400;

pub(super) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS ai_finding_outcomes (
    domain     TEXT PRIMARY KEY,
    category   TEXT NOT NULL,
    flagged_at INTEGER NOT NULL,
    outcome    TEXT NOT NULL DEFAULT '',
    decided_at INTEGER NOT NULL DEFAULT 0,
    detail     TEXT NOT NULL DEFAULT '',
    scoring_version TEXT NOT NULL DEFAULT '',
    checked_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ai_finding_outcomes_open
    ON ai_finding_outcomes (outcome, checked_at, flagged_at);
";

/// Model-only threat findings with no outcome opened yet: domain, category
/// and when each was flagged.
const UNOPENED_FINDINGS: &str =
    "SELECT v.domain, v.category, v.classified_at, v.finding_version FROM ai_verdicts v
     WHERE v.channel = 'threat' AND v.status = 'classified'
       AND v.severity = 'threat' AND v.classified_at > 0
       AND instr(v.evidence, ', listed by ') = 0
       AND NOT EXISTS (SELECT 1 FROM ai_finding_outcomes f WHERE f.domain = v.domain)";

/// The outcome of a finding a threat feed already listed when it was opened:
/// not a prediction, and never counted.
const EXCLUDED: &str = "excluded";

/// Add the check columns a table from before them lacks:
/// `registry_checked_at` (when the registry was last asked about the
/// finding's domain), `registry_active_at` (when it was first seen
/// registered and not on hold; 0 when never), `safe_browsing_checked_at`
/// (when Google Safe Browsing was last asked) and `safe_browsing_clear_at`
/// (when Safe Browsing was first seen not listing it; 0 when never).
pub(super) fn upgrade(conn: &Connection) -> rusqlite::Result<()> {
    for column in [
        "registry_checked_at",
        "registry_active_at",
        "safe_browsing_checked_at",
        "safe_browsing_clear_at",
    ] {
        let has: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('ai_finding_outcomes') WHERE name = ?1)",
            [column],
            |r| r.get(0),
        )?;
        if !has {
            conn.execute(
                &format!(
                    "ALTER TABLE ai_finding_outcomes ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0"
                ),
                [],
            )?;
        }
    }
    let versioned: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('ai_finding_outcomes') WHERE name = 'scoring_version')",
        [],
        |r| r.get(0),
    )?;
    if !versioned {
        conn.execute(
            "ALTER TABLE ai_finding_outcomes ADD COLUMN scoring_version TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    Ok(())
}

/// How long after one registry check a finding's domain is asked about again.
pub const REGISTRY_RECHECK_SECS: i64 = 86_400;

/// How long after one Safe Browsing check a finding's domain is checked
/// again. A check reads the local lists, and asks Google only when a hash
/// prefix matches, so it can be frequent.
pub const SAFE_BROWSING_RECHECK_SECS: i64 = 6 * 3600;

/// What settled one finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Confirmed,
    Contradicted,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Contradicted => "contradicted",
        }
    }
}

/// Decided outcomes inside the window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutcomeCounts {
    pub confirmed: i64,
    pub contradicted: i64,
    /// Findings still waiting for independent evidence.
    pub open: i64,
}

impl OutcomeCounts {
    pub fn decided(&self) -> i64 {
        self.confirmed + self.contradicted
    }

    /// The share of the model's own findings that independent evidence bore
    /// out, with the two-sided 95% Wilson interval around it: `(estimate,
    /// low, high)`, or `None` before anything was decided. Only decided
    /// findings count, and a finding no source can settle (a threat no feed
    /// ever lists) never does, so this measures the findings that could be
    /// checked, not every finding.
    pub fn accuracy(&self) -> Option<(f32, f32, f32)> {
        let n = self.decided();
        if n <= 0 {
            return None;
        }
        let (n, p) = (n as f64, self.confirmed as f64 / n as f64);
        let z = 1.96_f64;
        let z2 = z * z;
        let centre = p + z2 / (2.0 * n);
        let spread = z * (p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt();
        let denominator = 1.0 + z2 / n;
        Some((
            p as f32,
            ((centre - spread) / denominator).max(0.0) as f32,
            ((centre + spread) / denominator).min(1.0) as f32,
        ))
    }

    /// The estimate as JSON for the status API and console.
    pub fn accuracy_json(&self, held: Option<&str>) -> serde_json::Value {
        let accuracy = self.accuracy();
        serde_json::json!({
            "window_days": OUTCOME_WINDOW_SECS / 86_400,
            "confirmed": self.confirmed,
            "contradicted": self.contradicted,
            "open": self.open,
            "estimate": accuracy.map(|a| a.0),
            "low": accuracy.map(|a| a.1),
            "high": accuracy.map(|a| a.2),
            "held": held,
        })
    }

    /// One plain-text line for the scheduled report.
    pub fn accuracy_line(&self, held: Option<&str>) -> String {
        let days = OUTCOME_WINDOW_SECS / 86_400;
        let mut line = match self.accuracy() {
            Some((estimate, low, high)) => format!(
                "AI accuracy (last {days} days): {:.0}% of {} checked findings confirmed independently (a threat feed, a registry takedown or Google Safe Browsing) \
                 (95% range {:.0}%-{:.0}%), {} contradicted, {} not yet checkable.",
                estimate * 100.0,
                self.decided(),
                low * 100.0,
                high * 100.0,
                self.contradicted,
                self.open
            ),
            None => format!(
                "AI accuracy (last {days} days): none of its own findings could be checked yet ({} waiting).",
                self.open
            ),
        };
        if let Some(why) = held {
            line.push_str(&format!(" Checking is paused: {why}."));
        }
        line
    }
}

impl AiStore {
    /// Open an outcome for every model-only threat finding not yet tracked.
    /// Only the first flag counts: a later re-scan that a feed listing turned
    /// into a feed finding must not reopen it as one. Returns how many opened.
    ///
    /// `already_listed` says whether a threat feed lists the name now. It is
    /// asked, rather than the verdict's evidence trusted, because the listing
    /// note is only written when network evidence is on and the feed's label
    /// is an enabled threat family: without it a name the feeds already had
    /// would open as a prediction and confirm at once. Such a finding is kept
    /// as excluded, so a feed that later drops and relists the name cannot
    /// reopen it either.
    pub(crate) fn open_finding_outcomes(
        &self,
        already_listed: &dyn Fn(&str) -> bool,
    ) -> Result<usize> {
        let mut conn = self.lock()?;
        let candidates: Vec<(String, String, i64, String)> = {
            let mut stmt = conn.prepare(UNOPENED_FINDINGS)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        let now = now_epoch();
        let tx = conn.transaction()?;
        let mut opened = 0;
        {
            let mut insert = tx.prepare(
                "INSERT OR IGNORE INTO ai_finding_outcomes
                     (domain, category, flagged_at, outcome, decided_at, detail, scoring_version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for (domain, category, flagged_at, scoring_version) in candidates {
                if already_listed(&domain) {
                    insert.execute(params![
                        domain,
                        category,
                        flagged_at,
                        EXCLUDED,
                        now,
                        "a threat list already listed it",
                        scoring_version
                    ])?;
                } else {
                    opened += insert.execute(params![
                        domain,
                        category,
                        flagged_at,
                        "",
                        0,
                        "",
                        scoring_version
                    ])?;
                }
            }
        }
        tx.commit()?;
        Ok(opened)
    }

    /// The next batch of open findings to check, with their category: the
    /// ones checked longest ago (never checked first), so findings nothing
    /// settles cannot hold the batch while newer ones wait. Each one returned
    /// is marked checked now. Findings an operator reviewed are left out: the
    /// review settles them.
    pub(crate) fn open_finding_outcomes_list(&self, limit: u32) -> Result<Vec<(String, String)>> {
        let mut conn = self.lock()?;
        let rows: Vec<(String, String)> = {
            let mut stmt = conn.prepare(
                "SELECT f.domain, f.category FROM ai_finding_outcomes f
                 WHERE f.outcome = ''
                   AND NOT EXISTS (SELECT 1 FROM ai_overrides o WHERE o.domain = f.domain)
                   AND NOT EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = f.domain)
                 ORDER BY f.checked_at, f.flagged_at, f.domain LIMIT ?1",
            )?;
            let rows = stmt
                .query_map(params![limit], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        let now = now_epoch();
        let tx = conn.transaction()?;
        {
            let mut mark =
                tx.prepare("UPDATE ai_finding_outcomes SET checked_at = ?2 WHERE domain = ?1")?;
            for (domain, _) in &rows {
                mark.execute(params![domain, now])?;
            }
        }
        tx.commit()?;
        Ok(rows)
    }

    /// Settle one open finding. A finding already decided keeps its outcome.
    pub(crate) fn decide_finding_outcome(
        &self,
        domain: &str,
        outcome: Outcome,
        detail: &str,
    ) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE ai_finding_outcomes SET outcome = ?2, decided_at = ?3, detail = ?4
             WHERE domain = ?1 AND outcome = ''",
            params![domain, outcome.as_str(), now_epoch(), detail],
        )?;
        Ok(changed > 0)
    }

    /// Drop open findings nothing settled in time, and decided ones past the
    /// window, so the table stays bounded.
    /// Open findings whose domain is due a registry check, with when it was
    /// first seen active (0: never), checked longest ago first. Findings an
    /// operator reviewed are left to the review.
    pub(crate) fn registry_check_candidates(
        &self,
        now: i64,
        limit: u32,
    ) -> Result<Vec<(String, i64)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT f.domain, f.registry_active_at FROM ai_finding_outcomes f
             WHERE f.outcome = '' AND f.registry_checked_at <= ?1
               AND NOT EXISTS (SELECT 1 FROM ai_overrides o WHERE o.domain = f.domain)
               AND NOT EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = f.domain)
             ORDER BY f.registry_checked_at, f.flagged_at, f.domain LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![now - REGISTRY_RECHECK_SECS, limit], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Record a registry check of `domain`'s finding: `active` when the
    /// registry had it registered and not on hold, which keeps the first time
    /// that was seen.
    pub(crate) fn record_registry_check(&self, domain: &str, now: i64, active: bool) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE ai_finding_outcomes SET registry_checked_at = ?2,
                 registry_active_at = CASE WHEN ?3 AND registry_active_at = 0 THEN ?2
                                           ELSE registry_active_at END
             WHERE domain = ?1",
            params![domain, now, active],
        )?;
        Ok(())
    }

    /// The domains of model-only findings no outcome is open for yet (those
    /// the next [`Self::open_finding_outcomes`] opens).
    pub(crate) fn unopened_finding_domains(&self) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(UNOPENED_FINDINGS)?;
        let rows = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Open findings whose domain is due a Safe Browsing check, with when it
    /// was first seen unlisted (0: never), checked longest ago first.
    /// Findings an operator reviewed are left to the review.
    pub(crate) fn safe_browsing_candidates(
        &self,
        now: i64,
        limit: u32,
    ) -> Result<Vec<(String, i64)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT f.domain, f.safe_browsing_clear_at FROM ai_finding_outcomes f
             WHERE f.outcome = '' AND f.safe_browsing_checked_at <= ?1
               AND NOT EXISTS (SELECT 1 FROM ai_overrides o WHERE o.domain = f.domain)
               AND NOT EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = f.domain)
             ORDER BY f.safe_browsing_checked_at, f.flagged_at, f.domain LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![now - SAFE_BROWSING_RECHECK_SECS, limit], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Record a Safe Browsing check of `domain`'s finding: `clear` when the
    /// current lists did not list it, which keeps the first time that was
    /// seen.
    pub(crate) fn record_safe_browsing_check(
        &self,
        domain: &str,
        now: i64,
        clear: bool,
    ) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE ai_finding_outcomes SET safe_browsing_checked_at = ?2,
                 safe_browsing_clear_at = CASE WHEN ?3 AND safe_browsing_clear_at = 0 THEN ?2
                                               ELSE safe_browsing_clear_at END
             WHERE domain = ?1",
            params![domain, now, clear],
        )?;
        Ok(())
    }

    /// Set an open finding aside for good, never counted: `why` says what
    /// made it no prediction.
    pub(crate) fn exclude_finding_outcome(&self, domain: &str, why: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE ai_finding_outcomes SET outcome = ?2, decided_at = ?3, detail = ?4
             WHERE domain = ?1 AND outcome = ''",
            params![domain, EXCLUDED, now_epoch(), why],
        )?;
        Ok(changed > 0)
    }

    pub(crate) fn prune_finding_outcomes(&self, now: i64) -> Result<usize> {
        let conn = self.lock()?;
        let pruned = conn.execute(
            "DELETE FROM ai_finding_outcomes
             WHERE (outcome = '' AND flagged_at < ?1)
                OR (outcome <> '' AND decided_at < ?2)",
            params![now - OPEN_FOR_SECS, now - OUTCOME_WINDOW_SECS],
        )?;
        Ok(pruned)
    }

    /// Recent independent decisions with their original version. Historical
    /// decisions without a captured version are explicitly unidentified.
    pub(crate) fn recent_finding_decisions(&self, now: i64) -> Result<Vec<serde_json::Value>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT domain, category, outcome, decided_at, detail, NULLIF(scoring_version, '')
             FROM ai_finding_outcomes
             WHERE outcome IN ('confirmed', 'contradicted') AND decided_at >= ?1
             ORDER BY decided_at DESC, domain LIMIT 20",
        )?;
        let decisions = stmt
            .query_map([now - OUTCOME_WINDOW_SECS], |r| {
                Ok(serde_json::json!({
                    "domain": r.get::<_, String>(0)?,
                    "category": r.get::<_, String>(1)?,
                    "outcome": r.get::<_, String>(2)?,
                    "decided_at": r.get::<_, i64>(3)?,
                    "evidence": r.get::<_, String>(4)?,
                    "scoring_version": r.get::<_, Option<String>>(5)?,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(decisions)
    }

    /// Independent, current-version trials for advancement. A registrable
    /// domain contributes once, and disagreement on any of its hosts wins.
    pub(crate) fn versioned_finding_outcomes(
        &self,
        now: i64,
        version: &str,
    ) -> Result<OutcomeCounts> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT f.domain, f.outcome = 'contradicted' FROM ai_finding_outcomes f
             WHERE f.scoring_version = ?1 AND f.decided_at >= ?2
               AND f.outcome IN ('confirmed', 'contradicted')
               AND NOT EXISTS (SELECT 1 FROM ai_overrides o WHERE o.domain = f.domain)
               AND NOT EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = f.domain)",
        )?;
        let mut roots = std::collections::HashMap::new();
        for row in stmt.query_map(params![version, now - OUTCOME_WINDOW_SECS], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?))
        })? {
            let (domain, contradicted) = row?;
            let result = roots
                .entry(crate::assessment::registrable(&domain))
                .or_insert(false);
            *result |= contradicted;
        }
        let contradicted = roots.values().filter(|result| **result).count() as i64;
        Ok(OutcomeCounts {
            confirmed: roots.len() as i64 - contradicted,
            contradicted,
            open: 0,
        })
    }

    /// Decided outcomes in the window, and how many are still open. Findings
    /// an operator has since reviewed are left out, as when deciding them.
    pub fn finding_outcomes(&self, now: i64) -> Result<OutcomeCounts> {
        let conn = self.lock()?;
        let (confirmed, contradicted, open) = conn.query_row(
            "SELECT
                 count(CASE WHEN f.outcome = 'confirmed' AND f.decided_at >= ?1 THEN 1 END),
                 count(CASE WHEN f.outcome = 'contradicted' AND f.decided_at >= ?1 THEN 1 END),
                 count(CASE WHEN f.outcome = '' THEN 1 END)
             FROM ai_finding_outcomes f
             WHERE NOT EXISTS (SELECT 1 FROM ai_overrides o WHERE o.domain = f.domain)
               AND NOT EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = f.domain)",
            params![now - OUTCOME_WINDOW_SECS],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok(OutcomeCounts {
            confirmed,
            contradicted,
            open,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Channel;

    #[test]
    fn finding_evidence_retains_the_version_at_opening() {
        let dir = tempfile::tempdir().unwrap();
        let store = AiStore::open(&dir.path().join("ai.db")).unwrap();
        let domain = "versioned.example";
        finding(&store, domain, "model");
        let set_version = |version: &str| {
            store.lock().unwrap().execute(
                "UPDATE ai_verdicts SET finding_version = ?1 WHERE domain = ?2 AND channel = 'threat'",
                params![version, domain],
            ).unwrap();
        };
        set_version("v1");
        store.open_finding_outcomes(&|_| false).unwrap();
        set_version("v2");
        store
            .decide_finding_outcome(domain, Outcome::Confirmed, "independent list")
            .unwrap();
        let decisions = store.recent_finding_decisions(now_epoch()).unwrap();
        assert_eq!(decisions[0]["scoring_version"], "v1");
        assert_eq!(decisions[0]["evidence"], "independent list");
        assert_eq!(
            store
                .versioned_finding_outcomes(now_epoch(), "v1")
                .unwrap()
                .confirmed,
            1
        );
        assert_eq!(
            store
                .versioned_finding_outcomes(now_epoch(), "v2")
                .unwrap()
                .decided(),
            0
        );
    }

    fn finding(store: &AiStore, domain: &str, evidence: &str) {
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
    }

    /// A feed may already list a name whose verdict carries no listing note
    /// (network evidence off, or the feed's label not an enabled family). It
    /// is not a prediction: it is kept as excluded and never confirms.
    #[test]
    fn a_name_a_feed_already_lists_never_opens_as_a_prediction() {
        let dir = tempfile::tempdir().unwrap();
        let store = AiStore::open(&dir.path().join("ai.db")).unwrap();
        finding(&store, "known.example", "model, phishing");
        finding(&store, "new.example", "model, phishing");
        let listed = |domain: &str| domain == "known.example";
        assert_eq!(store.open_finding_outcomes(&listed).unwrap(), 1);
        let open = store.open_finding_outcomes_list(10).unwrap();
        assert_eq!(
            open,
            vec![("new.example".to_string(), "phishing".to_string())]
        );
        assert!(!store
            .decide_finding_outcome("known.example", Outcome::Confirmed, "feed")
            .unwrap());
        // Excluded stays excluded once the feed changes its mind.
        assert_eq!(store.open_finding_outcomes(&|_| false).unwrap(), 0);
        assert_eq!(store.finding_outcomes(now_epoch()).unwrap().decided(), 0);
    }

    /// Findings nothing settles do not hold the batch: each check moves the
    /// checked ones behind the rest.
    #[test]
    fn unsettled_findings_rotate_through_the_batch() {
        let dir = tempfile::tempdir().unwrap();
        let store = AiStore::open(&dir.path().join("ai.db")).unwrap();
        for i in 0..5 {
            finding(&store, &format!("f{i}.example"), "model, phishing");
        }
        store.open_finding_outcomes(&|_| false).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..3 {
            for (domain, _) in store.open_finding_outcomes_list(2).unwrap() {
                seen.insert(domain);
            }
        }
        assert_eq!(seen.len(), 5, "{seen:?}");
    }

    /// The estimate is the confirmed share with a Wilson interval: wide on a
    /// few findings, narrow on many, and absent before any was checked.
    #[test]
    fn accuracy_is_reported_with_its_95_percent_range() {
        assert_eq!(OutcomeCounts::default().accuracy(), None);
        let few = OutcomeCounts {
            confirmed: 9,
            contradicted: 1,
            open: 3,
        };
        let (estimate, low, high) = few.accuracy().unwrap();
        assert!((estimate - 0.9).abs() < 1e-6);
        assert!(
            (low - 0.596).abs() < 0.005 && (high - 0.982).abs() < 0.005,
            "{low} {high}"
        );
        let many = OutcomeCounts {
            confirmed: 900,
            contradicted: 100,
            open: 0,
        };
        let (_, low, high) = many.accuracy().unwrap();
        assert!(high - low < 0.04, "{low} {high}");
        let line = few.accuracy_line(Some("URLhaus has not updated for two days or more"));
        assert!(line.contains("90% of 10 checked findings"), "{line}");
        assert!(line.contains("Checking is paused"), "{line}");
    }

    /// A database from before the check columns gains them on open, with
    /// its findings kept and never yet checked.
    #[test]
    fn an_older_outcome_table_gains_the_check_columns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ai.db");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE ai_finding_outcomes (
                     domain TEXT PRIMARY KEY, category TEXT NOT NULL,
                     flagged_at INTEGER NOT NULL, outcome TEXT NOT NULL DEFAULT '',
                     decided_at INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '',
                     checked_at INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO ai_finding_outcomes (domain, category, flagged_at)
                     VALUES ('old.example', 'phishing', 1);",
            )
            .unwrap();
        }
        let store = AiStore::open(&path).unwrap();
        assert_eq!(
            store.registry_check_candidates(now_epoch(), 10).unwrap(),
            vec![("old.example".to_string(), 0)]
        );
        assert_eq!(
            store.safe_browsing_candidates(now_epoch(), 10).unwrap(),
            vec![("old.example".to_string(), 0)]
        );
        // Opening again is a no-op.
        drop(store);
        AiStore::open(&path).unwrap();
    }

    #[test]
    fn only_model_findings_open_and_each_is_settled_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = AiStore::open(&dir.path().join("ai.db")).unwrap();
        finding(&store, "predicted.example", "model, phishing");
        finding(
            &store,
            "listed.example",
            "model, listed by urlhaus as malware",
        );
        finding(&store, "reviewed.example", "model, phishing");
        assert_eq!(store.open_finding_outcomes(&|_| false).unwrap(), 2);
        // Re-opening never duplicates a finding.
        assert_eq!(store.open_finding_outcomes(&|_| false).unwrap(), 0);
        store
            .set_override("reviewed.example", "not_threat", "checked")
            .unwrap();
        let open = store.open_finding_outcomes_list(10).unwrap();
        assert_eq!(
            open,
            vec![("predicted.example".to_string(), "phishing".to_string())]
        );

        assert!(store
            .decide_finding_outcome("predicted.example", Outcome::Confirmed, "urlhaus")
            .unwrap());
        assert!(!store
            .decide_finding_outcome("predicted.example", Outcome::Contradicted, "late")
            .unwrap());
        let now = now_epoch();
        assert_eq!(
            store.finding_outcomes(now).unwrap(),
            OutcomeCounts {
                confirmed: 1,
                contradicted: 0,
                open: 0
            }
        );
        // Past the window the outcome no longer counts, and is pruned.
        let later = now + OUTCOME_WINDOW_SECS + 1;
        assert_eq!(store.finding_outcomes(later).unwrap().decided(), 0);
        assert_eq!(store.prune_finding_outcomes(later).unwrap(), 1);
    }
}
