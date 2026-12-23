//! Verdict storage: a small SQLite database dedicated to the AI subsystem.
//!
//! Keeping AI verdicts in a separate database file (rather than a table in
//! the authoritative zone store) has two reasons: the scanner writes in
//! bursts that should never contend with the DNS query log writer, and the
//! whole subsystem can be deleted/trained/rebuilt without touching serving
//! data. The layout:
//!
//! - `ai_verdicts` - one row per observed domain *per channel* (PRIMARY KEY
//!   `(domain, channel)`), with category, severity, confidence, TTL metadata
//!   and observation counters. The categorizer and the threat detector are
//!   separate passes, so each keeps its own verdict, status, confidence and
//!   expiry for the same domain. A row not queried again since its verdict
//!   was made is dropped when the verdict expires (and comes back as new if
//!   it is queried later), so the table tracks the domains in use rather
//!   than every domain ever seen.
//! - `ai_overrides` - operator vetoes: `allow` rows that the policy plugin
//!   honours over its own block snapshot (manual operator blocks go through
//!   the normal policy blocklist instead of this table).
//! - `ai_category_overrides` - operator relabels: a domain's category as the
//!   operator set it. The scanner keeps its own verdict (and re-checks it),
//!   but the console shows this label and category blocking matches it.
//!
//! All timestamps are Unix epoch seconds so snapshot building compares plain
//! integers. The connection is mutex-guarded (rusqlite `Connection` is
//! `Send` but not `Sync`), matching `ZoneStore`'s pattern, so the store can
//! be shared between the scanner thread and the API handlers.

use std::sync::{Arc, Mutex};

use daygle_dns_core::config::{FusionMode, PageRule};
use daygle_dns_core::error::{DaygleError, Result};
use rusqlite::{params, params_from_iter, types::Value, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::backend::Channel;

mod assessment;
mod evidence;
mod negative_audit;
pub(crate) use negative_audit::AuditCohort;
mod outcome;
mod threshold;
use crate::page::TextVerdict;
pub use assessment::{AuthorityRow, CalibrationRecord, CandidateVersion, NewCandidate};
pub use evidence::{
    client_tag, FeedState, Sighting, AGE_RETRY_SECS, ESTABLISHED_CLIENTS, ESTABLISHED_DAYS,
    PAGE_TEXT_CHARS, TRUSTED_PARENT_KEPT_SECS,
};
pub use outcome::{
    Outcome, OutcomeCounts, OUTCOME_WINDOW_SECS, REGISTRY_RECHECK_SECS, SAFE_BROWSING_RECHECK_SECS,
};
pub use threshold::{NewThresholdTrial, ThresholdTrial, ThresholdVerifiedDomain, TrialDeletion};

/// Filters shared by the paginated verdict and threat lists.
#[derive(Debug, Default)]
pub struct VerdictFilter<'a> {
    pub status: Option<&'a str>,
    pub category: Option<&'a str>,
    pub severity: Option<&'a str>,
    /// `exempt` or `not_exempt`.
    pub exemption: Option<&'a str>,
    pub search: Option<&'a str>,
    /// Whose category the domain carries: `set` (the operator relabelled
    /// it) or `scanner`.
    pub label: Option<&'a str>,
    /// `content` or `threat`. `None` keeps the list's own default: the
    /// verdict list shows the categorization channel, the threat list the
    /// threat channel.
    pub channel: Option<&'a str>,
    /// The labels the threat list may show: those currently treated as
    /// threats. `None` applies no label filter; an empty slice matches
    /// nothing (no label is a threat). Only the threat channel reads it.
    pub threat_labels: Option<&'a [String]>,
}

/// Most rows one verdict or threat list query returns: a list export's
/// whole list, far past any real table. A console page asks for far fewer
/// (the API clamps `per_page` itself).
pub const MAX_LIST_ROWS: u32 = 100_000;

/// Page bounds for a paginated verdict or threat list.
#[derive(Debug, Clone, Copy)]
pub struct VerdictPage {
    pub limit: u32,
    pub offset: u32,
}

/// One verdict for the language model to read, with its page.
#[derive(Debug, Clone, PartialEq)]
pub struct LlmCandidate {
    pub domain: String,
    pub channel: String,
    pub category: String,
    pub confidence: f32,
    pub title: String,
    pub text: String,
    /// The verdict's evidence, for what else points at its threat family.
    pub evidence: String,
}

/// One stored verdict row.
#[derive(Debug, Clone)]
pub struct VerdictRow {
    pub domain: String,
    /// Which pass produced the row: `content` (categorization) or `threat`.
    pub channel: String,
    /// Category label; empty when no verdict yet (`status` explains).
    pub category: String,
    /// `info`, `threat`, or `disputed` (a threat the verifier disagreed
    /// with, never auto-blocked); empty when no verdict yet.
    pub severity: String,
    /// `pending`, `classified`, `skipped` (below confidence floor / no
    /// signal), or `stale` (verdict expired and is awaiting re-scan).
    pub status: String,
    pub confidence: f32,
    /// Backend that produced the verdict (`fasttext`, `heuristic`).
    pub backend: String,
    pub evidence: String,
    /// The model's own threat score: its highest probability for a threat
    /// label, independent of the label it reported. 0 when unknown.
    pub threat_score: f32,
    /// In how many scan cycles the domain showed up in the query log.
    pub observations: u32,
    /// Unix epoch seconds of the latest classification (0 when pending).
    pub classified_at: i64,
    /// Unix epoch seconds at which the verdict expires (0 when pending).
    pub expires_at: i64,
    /// Unix epoch seconds at which the domain was first found a threat (a
    /// threat or disputed verdict), kept across re-checks; 0 when it is
    /// not one.
    pub first_detected_at: i64,
    /// The domain itself has an operator `allow` override (it is exempt).
    pub overridden: bool,
    /// The operator relabelled this domain: `category` is their label, not
    /// the model's.
    pub category_overridden: bool,
    /// What the categorization pass called the domain, kept apart from the
    /// threat assessment: the model's top label can be an ordinary category
    /// (`news`) while the threat channel reports the family it scored.
    pub classification: Option<String>,
}

/// Which mechanism put a domain in the block snapshot. The graduated
/// authority layer ([`crate::authority`]) applies a stage per source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockSource {
    /// A threat feed lists it: the strongest AI-side source.
    Feed,
    /// The model (with independent evidence) detected it without a listing.
    Model,
}

impl BlockSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Feed => "feed",
            Self::Model => "model",
        }
    }
}

/// One fresh verdict that qualifies for the block snapshot, with the source
/// that qualified it.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockCandidate {
    pub(crate) finding_version: String,
    pub domain: String,
    pub category: String,
    pub expires_at: i64,
    pub source: BlockSource,
    pub backend: String,
}

/// One classification to store (see [`AiStore::save_verdicts`]).
#[derive(Debug, Clone)]
pub struct NewVerdict {
    pub domain: String,
    /// The pass that produced it ([`Channel`]).
    pub channel: Channel,
    pub category: String,
    pub severity: String,
    /// `classified` or `skipped`.
    pub status: String,
    pub confidence: f32,
    pub backend: String,
    pub evidence: String,
    /// The model's own threat score for this verdict (see
    /// [`VerdictRow::threat_score`]).
    pub threat_score: f32,
    /// Seconds until the verdict expires (0: at once, so it is classified
    /// again on the next scan).
    pub expires_after_secs: i64,
}

pub(crate) struct CategoryCandidate {
    pub domain: String,
    pub category: String,
    pub expires_at: i64,
    pub backend: String,
    pub version: String,
    /// The domain's own page, read after this label was given, reads as
    /// another category (see [`AiStore::record_category_check`]).
    pub page_disputed: bool,
    /// The domain's own page, read after this label was given, carries a cue
    /// for it (see [`crate::page::CONFIRM_BEFORE_BLOCK`]).
    pub page_confirmed: bool,
}

/// One operator correction: an exemption, a "not a threat" mark or a
/// category relabel. Collected as training data for an offline model; the
/// engine never learns from it at runtime.
#[derive(Debug, Clone)]
pub struct CorrectionRow {
    pub domain: String,
    /// `allow`, `not_threat` or `category`.
    pub action: String,
    /// The operator's label for a `category` correction, else empty.
    pub category: String,
    pub reason: String,
    pub created_at: i64,
}

/// One operator override.
#[derive(Debug, Clone)]
pub struct OverrideRow {
    pub domain: String,
    pub action: String,
    pub reason: String,
    pub created_at: i64,
}

/// What the operator said about one domain itself: at most one override and
/// one category.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct DomainMark {
    /// `allow` or `not_threat`.
    pub action: Option<String>,
    pub reason: String,
    pub created_at: i64,
    pub category: Option<String>,
}

fn now_epoch() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A case-insensitive "contains" LIKE pattern for `ESCAPE '\\'`, with the
/// wildcard characters in `text` escaped (`%%` when `text` is blank).
fn contains_pattern(text: Option<&str>) -> String {
    let escaped = text
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// The verdict table: one row per domain per channel. Both channels classify
/// the same domain independently, each keeping its own category, status,
/// confidence and expiry.
const VERDICTS_TABLE: &str = "CREATE TABLE IF NOT EXISTS ai_verdicts (
    domain        TEXT NOT NULL,
    channel       TEXT NOT NULL,
    category      TEXT NOT NULL DEFAULT '',
    severity      TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'pending',
    confidence    REAL NOT NULL DEFAULT 0,
    backend       TEXT NOT NULL DEFAULT '',
    evidence      TEXT NOT NULL DEFAULT '',
    observations  INTEGER NOT NULL DEFAULT 0,
    classified_at INTEGER NOT NULL DEFAULT 0,
    expires_at    INTEGER NOT NULL DEFAULT 0,
    first_detected_at INTEGER NOT NULL DEFAULT 0,
    last_seen     INTEGER NOT NULL DEFAULT 0,
    page_fetched_at INTEGER NOT NULL DEFAULT 0,
    llm_checked_at INTEGER NOT NULL DEFAULT 0,
    llm_failed_at INTEGER NOT NULL DEFAULT 0,
    llm_reading   TEXT NOT NULL DEFAULT '',
    page_category TEXT NOT NULL DEFAULT '',
    page_agrees INTEGER NOT NULL DEFAULT 0,
    finding_version TEXT NOT NULL DEFAULT '',
    threat_score  REAL NOT NULL DEFAULT 0,
    calibrated_score REAL NOT NULL DEFAULT 0,
    calibration_version TEXT NOT NULL DEFAULT '',
    fusion_score REAL NOT NULL DEFAULT 0,
    assessment_score REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (domain, channel)
)";

/// Give every relabelled domain a threat-channel row (pending, so the
/// scanner fills it in): the Threats tab lists from those rows, and a threat
/// label must stay listed, with its undo, for as long as it blocks.
fn list_relabelled(conn: &Connection) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT OR IGNORE INTO ai_verdicts (domain, channel, last_seen)
         SELECT domain, 'threat', created_at FROM ai_category_overrides",
        [],
    )
}

const OVERRIDES_TABLE: &str = "CREATE TABLE IF NOT EXISTS ai_overrides (
    domain     TEXT PRIMARY KEY,
    action     TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
)";

/// Operator category relabels: the model keeps classifying (and re-checking)
/// the domain; the console and category blocking use this label instead.
const CATEGORY_OVERRIDES_TABLE: &str = "CREATE TABLE IF NOT EXISTS ai_category_overrides (
    domain     TEXT PRIMARY KEY,
    category   TEXT NOT NULL,
    created_at INTEGER NOT NULL
)";

/// The page rule's decision on a threat verdict: which rule ran, what the
/// confidence was before and after, and when. Kept beside the verdict (rather
/// than in its row) so both channels keep one verdict schema, and read back for
/// the console's explanation of why a verdict moved.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PageAdjustment {
    pub rule: PageRule,
    pub prior: f32,
    pub confidence: f32,
    pub adjusted_at: i64,
}

const PAGE_ADJUSTMENTS_TABLE: &str = "CREATE TABLE IF NOT EXISTS ai_page_adjustments (
    domain           TEXT PRIMARY KEY,
    rule             TEXT NOT NULL,
    prior_confidence REAL NOT NULL,
    confidence       REAL NOT NULL,
    adjusted_at      INTEGER NOT NULL
)";

/// What a page read said, independent of what the rule did with it: the
/// category, how sure it was, and the phrases that matched.
#[derive(Debug, Clone, PartialEq)]
pub struct PageReading {
    pub category: String,
    pub confidence: f32,
    pub cues: Vec<String>,
    pub read_at: i64,
}

const PAGE_READINGS_TABLE: &str = "CREATE TABLE IF NOT EXISTS ai_page_readings (
    domain     TEXT PRIMARY KEY,
    category   TEXT NOT NULL,
    confidence REAL NOT NULL,
    cues       TEXT NOT NULL DEFAULT '',
    read_at    INTEGER NOT NULL
)";

/// The columns every verdict query returns, in [`VerdictRow`] order.
const VERDICT_COLUMNS: &str = concat!(
    "v.domain, v.channel, ",
    // The operator's relabel wins over the model's label for display and
    // filtering; the model's own verdict is still stored and re-checked.
    // A relabel is a categorization decision: the threat channel's rows keep
    // the model's own label.
    "COALESCE((SELECT c.category FROM ai_category_overrides c ",
    "WHERE c.domain = v.domain AND v.channel = 'content'), ",
    "CASE WHEN v.channel = 'content' AND v.status = 'classified' ",
    "THEN known_category(v.domain) END, v.category), ",
    "v.severity, v.status, v.confidence, ",
    "v.backend, v.evidence, v.observations, v.classified_at, v.expires_at, ",
    "v.threat_score, ",
    "v.first_detected_at, ",
    "EXISTS (SELECT 1 FROM ai_overrides o ",
    "WHERE o.domain = v.domain AND o.action = 'allow'), ",
    // Only a categorization carries the relabel (see above).
    "v.channel = 'content' AND ",
    "EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain), ",
    // The classification output, read from the domain's content verdict on
    // the same pass: the threat row's own `category` is the assessment.
    "(SELECT COALESCE(known_category(c.domain), c.category) FROM ai_verdicts c ",
    "WHERE c.domain = v.domain AND c.channel = 'content' AND c.status = 'classified')"
);

/// Map a row selected with [`VERDICT_COLUMNS`].
fn verdict_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<VerdictRow> {
    Ok(VerdictRow {
        domain: r.get(0)?,
        channel: r.get(1)?,
        category: r.get(2)?,
        severity: r.get(3)?,
        status: r.get(4)?,
        confidence: r.get::<_, f64>(5)? as f32,
        backend: r.get(6)?,
        evidence: r.get(7)?,
        observations: r.get::<_, i64>(8)? as u32,
        classified_at: r.get(9)?,
        expires_at: r.get(10)?,
        threat_score: r.get::<_, f64>(11)? as f32,
        first_detected_at: r.get(12)?,
        overridden: r.get(13)?,
        category_overridden: r.get(14)?,
        classification: r.get(15)?,
    })
}

/// Drop page readings and page-rule decisions whose domain no longer has a
/// threat verdict: page history describes that verdict and goes with it.
fn delete_orphaned_page_history(conn: &Connection) -> rusqlite::Result<()> {
    for table in ["ai_page_readings", "ai_page_adjustments"] {
        conn.execute(
            &format!(
                "DELETE FROM {table} WHERE domain NOT IN
                     (SELECT domain FROM ai_verdicts WHERE channel = 'threat')"
            ),
            [],
        )?;
    }
    // Signal observations describe the verdict they were taken for. Rows whose
    // verdict is gone would otherwise accumulate once per domain ever
    // classified.
    conn.execute(
        "DELETE FROM ai_signal_observations WHERE NOT EXISTS (
             SELECT 1 FROM ai_verdicts v
             WHERE v.domain = ai_signal_observations.domain
               AND v.channel = ai_signal_observations.channel)",
        [],
    )?;
    Ok(())
}

/// SQLite-backed verdict + override store for the AI subsystem.
pub struct AiStore {
    conn: Arc<Mutex<Connection>>,
}

impl AiStore {
    /// Open (creating tables if needed) the AI verdicts database at `path`.
    pub fn open(path: &std::path::Path) -> Result<Self> {
        // Parent directories: the default layout puts `ai.db` next to the
        // authoritative database, which may live in a fresh data dir.
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(DaygleError::Io)?;
            }
        }
        let mut conn = Connection::open(path).map_err(|e| {
            DaygleError::Database(format!("cannot open AI store {}: {e}", path.display()))
        })?;
        // Scanner bursts are small and infrequent; WAL keeps readers (API)
        // unblocked while a verdict batch commits.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        // A known service's right label (see `infrastructure::known_category`),
        // so lists, filters, counts and exports read the label it blocks by.
        conn.create_scalar_function(
            "known_category",
            1,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8
                | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
            |ctx| {
                let domain: String = ctx.get(0)?;
                Ok(crate::infrastructure::known_category(&domain))
            },
        )?;
        conn.execute_batch(&format!(
            "{VERDICTS_TABLE};\n{OVERRIDES_TABLE};\n{CATEGORY_OVERRIDES_TABLE};\n\
             {PAGE_ADJUSTMENTS_TABLE};\n{PAGE_READINGS_TABLE};\n{}\n{}\n{}\n{}\n{}",
            evidence::TABLES,
            threshold::TABLES,
            assessment::TABLES,
            outcome::TABLES,
            negative_audit::TABLES
        ))?;
        evidence::upgrade(&conn)?;
        outcome::upgrade(&conn)?;
        threshold::upgrade(&conn)?;
        let has_column = |name: &str| -> Result<bool> {
            Ok(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('ai_verdicts') WHERE name = ?1)",
                params![name],
                |r| r.get(0),
            )?)
        };
        // When the domain was last seen in the query log. Rows from before
        // the column get the upgrade time, so each is checked once more.
        if !has_column("last_seen")? {
            conn.execute(
                "ALTER TABLE ai_verdicts ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
            conn.execute(
                "UPDATE ai_verdicts SET last_seen = ?1",
                params![now_epoch()],
            )?;
        }
        // When the page behind this threat verdict was last read. Rows from
        // before the column read as "never", so each is read once more when
        // page fetching is on.
        if !has_column("page_fetched_at")? {
            conn.execute(
                "ALTER TABLE ai_verdicts ADD COLUMN page_fetched_at INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        // The model's own threat score, independent of the label it
        // reported. Rows from before the column show 0 (unknown), which the
        // console renders as "not scored" rather than "no threat".
        if !has_column("threat_score")? {
            conn.execute(
                "ALTER TABLE ai_verdicts ADD COLUMN threat_score REAL NOT NULL DEFAULT 0",
                [],
            )?;
        }
        // When the language model last read this verdict's page.
        if !has_column("llm_checked_at")? {
            conn.execute(
                "ALTER TABLE ai_verdicts ADD COLUMN llm_checked_at INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        if !has_column("llm_failed_at")? {
            conn.execute(
                "ALTER TABLE ai_verdicts ADD COLUMN llm_failed_at INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        if !has_column("llm_reading")? {
            conn.execute(
                "ALTER TABLE ai_verdicts ADD COLUMN llm_reading TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        // What the page said when it contradicted a confident content
        // label (see `record_category_check`); empty when it did not.
        if !has_column("page_category")? {
            conn.execute(
                "ALTER TABLE ai_verdicts ADD COLUMN page_category TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        // Whether the page carried a cue for the content label when it was
        // read (see `record_category_check`). Added with the rule that a
        // label in `page::CONFIRM_BEFORE_BLOCK` blocks only once confirmed,
        // so those labels' pages are read again: one read before the rule
        // recorded no agreement.
        let page_agrees_existed = has_column("page_agrees")?;
        if !page_agrees_existed {
            conn.execute(
                "ALTER TABLE ai_verdicts ADD COLUMN page_agrees INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        // A database from before the channel column gets it further down,
        // with its pages never read; the reset is only for one that has it.
        // Only labels that now need confirmation are read again: one the
        // language model or the page gave needs none, and a page that
        // already contradicted its label keeps holding it (the dispute is
        // only current while `page_fetched_at` is).
        if !page_agrees_existed && has_column("channel")? {
            conn.execute(
                &format!(
                    "UPDATE ai_verdicts SET page_fetched_at = 0
                     WHERE channel = 'content' AND lower(category) IN ({})
                       AND backend NOT IN ('llm', 'page') AND page_category = ''",
                    crate::page::confirm_before_block_sql()
                ),
                [],
            )?;
        }
        if !has_column("finding_version")? {
            conn.execute(
                "ALTER TABLE ai_verdicts ADD COLUMN finding_version TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        // Threats the verifier disputed used to be stored as plain `info`
        // verdicts, which the block snapshot did not tell apart.
        conn.execute(
            "UPDATE ai_verdicts SET severity = 'disputed'
             WHERE severity = 'info' AND evidence LIKE '%disagrees%: downgraded'",
            [],
        )?;
        // Upgrade from one row per domain to one row per domain and channel:
        // an existing verdict becomes the channel its severity implies, and
        // the other channel gets a pending row so the next cycle fills it in.
        // Nothing that was blocking stops blocking on upgrade.
        if !has_column("channel")? {
            // One transaction: SQLite DDL is transactional, so an interrupted
            // upgrade leaves the old table untouched instead of orphaning
            // verdicts in a half-renamed database.
            let tx = conn.transaction()?;
            tx.execute_batch(&format!(
                "ALTER TABLE ai_verdicts RENAME TO ai_verdicts_pre_channel;
                 {VERDICTS_TABLE};
                 INSERT INTO ai_verdicts
                     (domain, channel, category, severity, status, confidence,
                      backend, evidence, observations, classified_at, expires_at,
                      last_seen)
                 SELECT domain,
                        CASE WHEN severity IN ('threat', 'disputed') THEN 'threat'
                             ELSE 'content' END,
                        category, severity, status, confidence, backend, evidence,
                        observations, classified_at, expires_at, last_seen
                 FROM ai_verdicts_pre_channel;
                 INSERT OR IGNORE INTO ai_verdicts
                     (domain, channel, observations, last_seen)
                 SELECT domain,
                        CASE WHEN severity IN ('threat', 'disputed') THEN 'content'
                             ELSE 'threat' END,
                        observations, last_seen
                 FROM ai_verdicts_pre_channel;
                 DROP TABLE ai_verdicts_pre_channel;"
            ))?;
            tx.commit()?;
        }
        // The assessment columns are added after the channel migration: that
        // migration rebuilds `ai_verdicts` from an older schema, so adding
        // them first would drop them with the old table.
        assessment::upgrade(&conn)?;
        // When a threat verdict was first made, kept across re-checks (the
        // console's Detected column; `classified_at` is the latest one).
        // Added after the channel migration, which rebuilds the table. Rows
        // from before the column take their latest classification.
        let has_first_detected: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('ai_verdicts')
             WHERE name = 'first_detected_at')",
            [],
            |r| r.get(0),
        )?;
        if !has_first_detected {
            conn.execute(
                "ALTER TABLE ai_verdicts ADD COLUMN first_detected_at INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        conn.execute(
            "UPDATE ai_verdicts SET first_detected_at = classified_at
             WHERE first_detected_at = 0 AND channel = 'threat' AND status = 'classified'
               AND severity IN ('threat', 'disputed') AND classified_at > 0",
            [],
        )?;
        // Kept in step by a trigger, so every path that changes a threat
        // verdict (scans, re-checks, page reads, relabels) agrees: set once
        // when the row becomes a threat, kept while it stays one (a re-check
        // passes through `pending` and keeps it), and cleared when it is
        // classified as no threat, so a later detection starts afresh. A row
        // dropped on expiry is deleted, and a new one starts from 0.
        conn.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS ai_verdicts_first_detected
                AFTER UPDATE OF severity, status ON ai_verdicts
                WHEN NEW.channel = 'threat'
             BEGIN
                UPDATE ai_verdicts SET first_detected_at = CASE
                    WHEN NEW.status = 'classified' AND NEW.severity IN ('threat', 'disputed')
                        THEN CASE WHEN OLD.first_detected_at > 0 THEN OLD.first_detected_at
                                  WHEN NEW.classified_at > 0 THEN NEW.classified_at
                                  ELSE CAST(strftime('%s', 'now') AS INTEGER) END
                    WHEN NEW.status IN ('classified', 'skipped') THEN 0
                    ELSE OLD.first_detected_at END
                WHERE domain = NEW.domain AND channel = NEW.channel;
             END;",
        )?;
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_ai_verdicts_status
                ON ai_verdicts (status);
             CREATE INDEX IF NOT EXISTS idx_ai_verdicts_expires
                ON ai_verdicts (expires_at);",
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// The connection. A panic while the lock was held poisons it; the
    /// connection itself is still usable (SQLite rolls back any open
    /// transaction), so recover the guard instead of failing every later
    /// call - an error here used to stop the scanner and the AI API for good.
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        Ok(self.conn.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Record that `domain` was observed (bumping the observation counter)
    /// and create a pending row on first sight. Returns whether a *new*
    /// candidate appeared (an upsert touching an existing row is `false`).
    pub fn observe(&self, domain: &str) -> Result<bool> {
        Ok(self.observe_all(&[domain.to_string()])? == 1)
    }

    /// [`Self::observe`] for many domains in one transaction (a cycle's
    /// harvest can be tens of thousands of names; one commit each made the
    /// harvest the slowest part of a cycle). Returns how many were new.
    pub fn observe_all(&self, domains: &[String]) -> Result<usize> {
        let mut conn = self.lock()?;
        let now = now_epoch();
        let tx = conn.transaction()?;
        let mut new = 0;
        {
            let mut insert = tx.prepare(
                "INSERT INTO ai_verdicts (domain, channel, observations, last_seen)
                 VALUES (?1, ?2, 1, ?3)
                 ON CONFLICT(domain, channel) DO NOTHING",
            )?;
            let mut bump = tx.prepare(
                "UPDATE ai_verdicts SET observations = observations + 1, last_seen = ?3
                 WHERE domain = ?1 AND channel = ?2",
            )?;
            for domain in domains {
                // A new domain starts a pending row in *both* channels: the
                // categorizer and the threat detector classify it
                // independently, each on its own schedule. A channel row that
                // already existed counts the sighting instead - also when the
                // other channel's row was dropped on expiry and is recreated
                // here, which used to leave the surviving row's `last_seen`
                // stale, so it was deleted rather than re-checked.
                let mut inserted = false;
                for channel in Channel::all() {
                    if insert.execute(params![domain, channel.as_str(), now])? == 1 {
                        inserted = true;
                    } else {
                        bump.execute(params![domain, channel.as_str(), now])?;
                    }
                }
                if inserted {
                    new += 1;
                }
            }
        }
        tx.commit()?;
        Ok(new)
    }

    /// Classifications waiting to run: a domain and the channel that still
    /// owes it a verdict (new, re-queued after expiry, or left pending by an
    /// interrupted cycle), most-seen first. `limit` bounds verdicts, not
    /// domains, because each domain has one pending row per channel.
    pub fn pending_domains(&self, limit: u32) -> Result<Vec<(String, Channel)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT domain, channel FROM ai_verdicts WHERE status = 'pending'
             ORDER BY observations DESC, domain LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows
            .into_iter()
            // An unreadable channel cannot auto-block (the content channel
            // never does), so that is the safe fallback.
            .map(|(domain, channel)| {
                (
                    domain,
                    Channel::from_stored(&channel).unwrap_or(Channel::Content),
                )
            })
            .collect())
    }

    /// Verdicts made before `before` (UNIX seconds) and not waiting in the
    /// queue, most-seen first: the ones a newer model has not judged yet.
    pub fn recheck_candidates(&self, before: i64, limit: u32) -> Result<Vec<(String, Channel)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT domain, channel FROM ai_verdicts
             WHERE status IN ('classified', 'skipped') AND classified_at < ?1
             ORDER BY observations DESC, domain LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![before, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|(domain, channel)| Some((domain, Channel::from_stored(&channel)?)))
            .collect())
    }

    /// Persist a classification. `expires_after_secs` is the verdict's TTL:
    /// callers pass the channel's configured TTL. `0` is not a "never
    /// expires" pin - it stores `expires_at = 0`, which every freshness query
    /// reads as already stale, so such a row neither blocks nor categorizes.
    #[allow(clippy::too_many_arguments)]
    pub fn save_verdict(
        &self,
        channel: Channel,
        domain: &str,
        category: &str,
        severity: &str,
        status: &str,
        confidence: f32,
        backend: &str,
        evidence: &str,
        expires_after_secs: i64,
    ) -> Result<()> {
        self.save_verdicts(&[NewVerdict {
            domain: domain.to_string(),
            channel,
            category: category.to_string(),
            severity: severity.to_string(),
            status: status.to_string(),
            confidence,
            backend: backend.to_string(),
            evidence: evidence.to_string(),
            // The shorthand leaves the score unknown; callers that have one
            // use `save_verdicts` with a `NewVerdict`.
            threat_score: 0.0,
            expires_after_secs,
        }])
    }

    /// [`Self::save_verdict`] for a whole cycle's results, in one
    /// transaction.
    pub fn save_verdicts(&self, verdicts: &[NewVerdict]) -> Result<()> {
        self.save_verdicts_where(verdicts, "status = 'pending'", 0, "")
    }

    pub(crate) fn save_versioned_verdicts(
        &self,
        verdicts: &[NewVerdict],
        version: &str,
    ) -> Result<()> {
        self.save_verdicts_where(verdicts, "status = 'pending'", 0, version)
    }

    /// Save the re-check of verdicts a model made before `before` (see
    /// `Scanner::model_recheck_batch`). They were never queued, so the
    /// pending-only save dropped every result: the same rows came back each
    /// cycle and kept the old model's labels. A row is overwritten only
    /// while it is still the one picked (classified or skipped, and not
    /// re-classified since the round began).
    pub(crate) fn save_versioned_rechecks(
        &self,
        verdicts: &[NewVerdict],
        before: i64,
        version: &str,
    ) -> Result<()> {
        self.save_verdicts_where(
            verdicts,
            "status IN ('classified', 'skipped') AND classified_at < ?12",
            before,
            version,
        )
    }

    fn save_verdicts_where(
        &self,
        verdicts: &[NewVerdict],
        guard: &str,
        before: i64,
        version: &str,
    ) -> Result<()> {
        let now = now_epoch();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        {
            // `?12` is only named by the re-check guard; SQLite allows the
            // pending guard to leave it unused.
            let mut update = tx.prepare(&format!(
                "UPDATE ai_verdicts
                 SET category = ?3, severity = ?4, status = ?5, confidence = ?6,
                     backend = ?7, evidence = ?8, classified_at = ?9, expires_at = ?10,
                     threat_score = ?11, finding_version = CASE WHEN channel = 'content' THEN ?13 ELSE '' END,
                     llm_reading = '', llm_checked_at = 0,
                     llm_failed_at = 0
                 WHERE domain = ?1 AND channel = ?2 AND {guard} AND ?12 = ?12"
            ))?;
            for v in verdicts {
                let expires_at = if v.expires_after_secs > 0 {
                    now + v.expires_after_secs
                } else {
                    0
                };
                update.execute(params![
                    v.domain,
                    v.channel.as_str(),
                    v.category,
                    v.severity,
                    v.status,
                    v.confidence,
                    v.backend,
                    v.evidence,
                    now,
                    expires_at,
                    v.threat_score,
                    before,
                    version
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Verdicts expired by `until_epoch` (bounded by `limit` per call): those
    /// of domains queried since they were classified are re-queued to
    /// `pending` so the next scan cycle re-classifies them; the rest are
    /// dropped (a domain queried again later starts over as new). Returns
    /// the number re-queued. Categories are cleared - a changed site must
    /// never inherit the old verdict; freshness is decided by a new
    /// classification, not a memory.
    pub fn expire_old(&self, until_epoch: i64, limit: u32) -> Result<usize> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let expired: Vec<(String, String, bool)> = {
            let mut stmt = tx.prepare(
                // A domain the operator relabelled keeps its rows: the
                // relabel lists it (and may block it) whether or not it is
                // still queried.
                "SELECT domain, channel, last_seen > classified_at OR EXISTS (
                     SELECT 1 FROM ai_category_overrides c WHERE c.domain = ai_verdicts.domain)
                 FROM ai_verdicts
                 WHERE status IN ('classified', 'skipped')
                   AND expires_at > 0 AND expires_at <= ?1
                 LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(params![until_epoch, limit as i64], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        if expired.is_empty() {
            // Nothing aged out: skip the page-history sweep below, which
            // scans both page tables against the verdicts on every call.
            return Ok(0);
        }
        let mut requeued = 0usize;
        let mut dropped_threat = false;
        // Expiry is per channel: a threat verdict and a content verdict for
        // the same domain age out on their own TTLs.
        {
            let mut requeue = tx.prepare(
                "UPDATE ai_verdicts SET status = 'pending', category = '', severity = '',
                     confidence = 0, evidence = ''
                 WHERE domain = ?1 AND channel = ?2 AND status IN ('classified', 'skipped')",
            )?;
            let mut remove =
                tx.prepare("DELETE FROM ai_verdicts WHERE domain = ?1 AND channel = ?2")?;
            for (domain, channel, seen_since) in &expired {
                if *seen_since {
                    requeued += requeue.execute(params![domain, channel])?;
                } else {
                    remove.execute(params![domain, channel])?;
                    dropped_threat |= channel == Channel::Threat.as_str();
                }
            }
        }
        // Page history belongs to the threat verdict it describes. Rows whose
        // verdict has been dropped would otherwise accumulate once per domain
        // ever read, long after the verdict itself is gone. Only a dropped
        // threat row can orphan them.
        if dropped_threat {
            delete_orphaned_page_history(&tx)?;
        }
        tx.commit()?;
        Ok(requeued)
    }

    /// Drop the threat-channel verdicts carrying one of `labels`: the
    /// operator stopped treating them as threats, so the stored detections go
    /// with the decision. Unticking is a decision to forget, not to hide -
    /// ticking the label again starts over from a fresh classification
    /// instead of resurrecting old detections. Content verdicts are untouched
    /// (categorization never was a threat decision), and page readings belong
    /// to the threat verdict they describe, so rows for domains left without
    /// one go too. Returns how many verdicts were deleted.
    pub fn delete_threats_for_labels(&self, labels: &[String]) -> Result<usize> {
        let labels: Vec<String> = labels
            .iter()
            .map(|label| label.trim().to_ascii_lowercase())
            .filter(|label| !label.is_empty())
            .collect();
        if labels.is_empty() {
            return Ok(0);
        }
        let marks = (0..labels.len())
            .map(|i| format!("?{}", 1 + i))
            .collect::<Vec<_>>()
            .join(", ");
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let deleted = tx.execute(
            &format!(
                "DELETE FROM ai_verdicts WHERE channel = 'threat' AND lower(category) IN ({marks})"
            ),
            params_from_iter(labels.iter()),
        )?;
        if deleted > 0 {
            delete_orphaned_page_history(&tx)?;
        }
        list_relabelled(&tx)?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Drop every verdict, threat and category alike, on `domains` (exact
    /// names): hosts this server contacts itself, which were judged before
    /// they were known to be its own. Page readings left without a verdict
    /// go too, as for [`Self::delete_threats_for_labels`]. Returns how many
    /// were deleted.
    pub fn delete_verdicts_for_domains(&self, domains: &[String]) -> Result<usize> {
        if domains.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let mut deleted = 0;
        for chunk in domains.chunks(500) {
            let marks = (0..chunk.len())
                .map(|i| format!("?{}", 1 + i))
                .collect::<Vec<_>>()
                .join(", ");
            deleted += tx.execute(
                &format!("DELETE FROM ai_verdicts WHERE domain IN ({marks})"),
                params_from_iter(chunk.iter()),
            )?;
        }
        if deleted > 0 {
            delete_orphaned_page_history(&tx)?;
            list_relabelled(&tx)?;
        }
        tx.commit()?;
        Ok(deleted)
    }

    /// Every domain with a stored verdict, on either channel.
    pub fn verdict_domains(&self) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT DISTINCT domain FROM ai_verdicts")?;
        let rows = stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<Vec<String>, _>>()?;
        Ok(rows)
    }

    /// Drop every verdict on a name under one of `suffixes` (or equal to
    /// one): names the scanner no longer classifies. Returns how many were
    /// deleted.
    pub fn delete_verdicts_under(&self, suffixes: &[&str]) -> Result<usize> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let mut deleted = 0;
        for suffix in suffixes {
            let suffix = suffix.trim().trim_matches('.').to_ascii_lowercase();
            if suffix.is_empty() {
                continue;
            }
            deleted += tx.execute(
                "DELETE FROM ai_verdicts WHERE domain = ?1 OR substr(domain, -length(?2)) = ?2",
                params![suffix, format!(".{suffix}")],
            )?;
        }
        if deleted > 0 {
            delete_orphaned_page_history(&tx)?;
            list_relabelled(&tx)?;
        }
        tx.commit()?;
        Ok(deleted)
    }

    /// Re-queue the threat-channel verdicts of the domains whose *content*
    /// verdict already carries one of `labels`: they were classified while
    /// the label was not treated as a threat, so the threat channel reported
    /// nothing for them and their rows are `skipped`. Clearing those rows
    /// puts them back in front of the next scan cycle, where the label can now
    /// be reported as a threat - no TTL wait, and no promotion of a content
    /// verdict, which would bypass the threat channel's own floor and
    /// verifier. Returns how many rows were re-queued.
    pub fn requeue_threats_for_labels(&self, labels: &[String]) -> Result<usize> {
        let labels: Vec<String> = labels
            .iter()
            .map(|label| label.trim().to_ascii_lowercase())
            .filter(|label| !label.is_empty())
            .collect();
        if labels.is_empty() {
            return Ok(0);
        }
        let marks = (0..labels.len())
            .map(|i| format!("?{}", 1 + i))
            .collect::<Vec<_>>()
            .join(", ");
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let queued = tx.execute(
            &format!(
                "UPDATE ai_verdicts SET status = 'pending', category = '', severity = '',
                     confidence = 0, evidence = ''
                 WHERE channel = 'threat' AND status = 'skipped'
                   AND domain IN (
                       SELECT c.domain FROM ai_verdicts c
                       WHERE c.channel = 'content' AND lower(c.category) IN ({marks}))"
            ),
            params_from_iter(labels.iter()),
        )?;
        tx.commit()?;
        Ok(queued)
    }

    /// Whether verdicts expired by `until_epoch` are still waiting for
    /// [`Self::expire_old`] (a backlog larger than one batch).
    pub fn has_expired(&self, until_epoch: i64) -> Result<bool> {
        let conn = self.lock()?;
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM ai_verdicts
                            WHERE status IN ('classified', 'skipped')
                              AND expires_at > 0 AND expires_at <= ?1)",
            params![until_epoch],
            |r| r.get(0),
        )?)
    }

    /// Fresh (non-expired) classified *threat-channel* verdicts at or above
    /// `threshold`, minus exact operator `allow` vetoes and threats the
    /// verifier disputed. The block snapshot narrows these to domains no
    /// parent override exempts and, when the threat channel shares the
    /// classifier, to the auto-block labels. Content-channel rows are
    /// categorizations: they never reach the snapshot.
    pub fn fresh_blocked(
        &self,
        now_epoch: i64,
        threshold: f32,
        fusion: FusionMode,
    ) -> Result<Vec<BlockCandidate>> {
        let conn = self.lock()?;
        // A domain the operator relabelled is decided by that label (see
        // [`Self::operator_threats`]), never by the model's verdict.
        //
        // The score compared here is [`self::threshold::GATE_SCORE`]: the
        // calibrated assessment when a map was in force for the verdict, else
        // the assessment score (the fused one when fusion decides, the
        // confidence otherwise). A verdict scored under another fusion mode
        // falls back to its confidence rather than being read as if this mode
        // had produced it. [`Self::gate_samples`] reads the same expression, so
        // a threshold trial measures the decision the gate actually makes. A
        // verdict whose evidence carries a feed listing is `feed`-sourced,
        // which the graduated authority layer treats separately from a
        // model-only one.
        let mut stmt = conn.prepare(&format!(
            "SELECT domain, category, expires_at,
                    CASE WHEN instr(evidence, ', listed by ') > 0 THEN 'feed' ELSE 'model' END,
                    backend, finding_version
             FROM ai_verdicts
             WHERE channel = 'threat' AND status = 'classified'
               AND severity != 'disputed'
               AND {gate} >= :threshold
               AND expires_at > :now
               AND NOT EXISTS (
                   SELECT 1 FROM ai_overrides o
                   WHERE o.domain = ai_verdicts.domain
                     AND o.action IN ('allow', 'not_threat')
               )
               AND NOT EXISTS (
                   SELECT 1 FROM ai_category_overrides c
                   WHERE c.domain = ai_verdicts.domain
               )",
            gate = self::threshold::GATE_SCORE
        ))?;
        let collected = stmt
            .query_map(
                rusqlite::named_params! {
                    ":fusion": fusion.as_str(),
                    ":threshold": threshold,
                    ":now": now_epoch,
                },
                |r| {
                    Ok(BlockCandidate {
                        domain: r.get(0)?,
                        category: r.get(1)?,
                        expires_at: r.get(2)?,
                        backend: r.get(4)?,
                        finding_version: r.get(5)?,
                        source: match r.get::<_, String>(3)?.as_str() {
                            "feed" => BlockSource::Feed,
                            _ => BlockSource::Model,
                        },
                    })
                },
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// The operator's relabels, as `(domain, label)`, of domains not marked
    /// "not a threat": the caller keeps those whose label is a threat. A
    /// relabel is the operator's word on the domain, so a threat label
    /// blocks whatever the model said, and any other label stops the model's
    /// threat verdict from blocking.
    pub fn operator_threats(&self) -> Result<Vec<(String, String)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT c.domain, lower(c.category) FROM ai_category_overrides c
             WHERE NOT EXISTS (SELECT 1 FROM ai_overrides o
                               WHERE o.domain = c.domain AND o.action = 'not_threat')
             ORDER BY c.domain",
        )?;
        let collected = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// The operator's category relabel of `domain`, if any.
    pub fn category_override(&self, domain: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        Ok(conn
            .query_row(
                "SELECT category FROM ai_category_overrides WHERE domain = ?1",
                params![domain],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Apply an operator override row (insert or replace).
    pub fn set_override(&self, domain: &str, action: &str, reason: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO ai_overrides (domain, action, reason, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(domain) DO UPDATE
             SET action = ?2, reason = ?3, created_at = ?4",
            params![domain, action, reason, now_epoch()],
        )?;
        Ok(())
    }

    /// Clear an operator override; the AI verdict (if any) applies normally
    /// again. Returns whether one existed.
    pub fn clear_override(&self, domain: &str) -> Result<bool> {
        let conn = self.lock()?;
        Ok(conn.execute(
            "DELETE FROM ai_overrides WHERE domain = ?1",
            params![domain],
        )? > 0)
    }

    /// What the operator said about `domain`.
    pub fn domain_mark(&self, domain: &str) -> Result<DomainMark> {
        let conn = self.lock()?;
        let mut mark = conn
            .query_row(
                "SELECT action, reason, created_at FROM ai_overrides WHERE domain = ?1",
                params![domain],
                |r| {
                    Ok(DomainMark {
                        action: Some(r.get(0)?),
                        reason: r.get(1)?,
                        created_at: r.get(2)?,
                        category: None,
                    })
                },
            )
            .optional()?
            .unwrap_or_default();
        mark.category = conn
            .query_row(
                "SELECT category FROM ai_category_overrides WHERE domain = ?1",
                params![domain],
                |r| r.get(0),
            )
            .optional()?;
        Ok(mark)
    }

    /// Every override, newest first.
    pub fn list_overrides(&self) -> Result<Vec<OverrideRow>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT domain, action, reason, created_at FROM ai_overrides
             ORDER BY created_at DESC, domain",
        )?;
        let collected = stmt
            .query_map([], |r| {
                Ok(OverrideRow {
                    domain: r.get(0)?,
                    action: r.get(1)?,
                    reason: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// Relabel `domain` as `category`, overriding the model's label until
    /// cleared. The model keeps classifying the domain; this only changes
    /// what the console shows and what category blocking matches.
    pub fn set_category_override(&self, domain: &str, category: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO ai_category_overrides (domain, category, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(domain) DO UPDATE SET category = ?2, created_at = ?3",
            params![domain, category.to_ascii_lowercase(), now_epoch()],
        )?;
        list_relabelled(&conn)?;
        Ok(())
    }

    /// Drop a category relabel, so the model's own label applies again.
    /// Returns whether one existed.
    pub fn clear_category_override(&self, domain: &str) -> Result<bool> {
        let conn = self.lock()?;
        Ok(conn.execute(
            "DELETE FROM ai_category_overrides WHERE domain = ?1",
            params![domain],
        )? > 0)
    }

    /// Every category relabel, as `domain -> category`.
    pub fn category_overrides(&self) -> Result<std::collections::HashMap<String, String>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT domain, category FROM ai_category_overrides")?;
        let collected = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(collected)
    }

    /// Fresh, classified *content-channel* verdicts: the domains that carry a
    /// category the console can show and a group can block. The scanner
    /// narrows these to non-exempt domains and applies operator relabels.
    /// Verdicts below `min_confidence` are left out.
    pub(crate) fn fresh_categories(
        &self,
        now_epoch: i64,
        min_confidence: f32,
    ) -> Result<Vec<CategoryCandidate>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT domain, category, expires_at, backend, finding_version,
                    page_category != '' AND page_fetched_at >= classified_at,
                    page_agrees = 1 AND page_fetched_at >= classified_at
             FROM ai_verdicts
             WHERE channel = 'content' AND status = 'classified'
               AND category != '' AND expires_at > ?1 AND confidence >= ?2",
        )?;
        let collected = stmt
            .query_map(params![now_epoch, f64::from(min_confidence)], |r| {
                Ok(CategoryCandidate {
                    domain: r.get(0)?,
                    category: r.get(1)?,
                    expires_at: r.get(2)?,
                    backend: r.get(3)?,
                    version: r.get(4)?,
                    page_disputed: r.get(5)?,
                    page_confirmed: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// The domains with an `allow` override.
    pub fn allow_overrides(&self) -> Result<std::collections::HashSet<String>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT domain FROM ai_overrides WHERE action = 'allow'")?;
        let collected = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(collected)
    }

    /// Classified, unexpired verdicts confident enough to train on:
    /// `(channel, category, domain)`, strongest first. Overrides are excluded -
    /// an exempted or corrected domain is not evidence for the model - and so
    /// is every name under one: an allow on `vendor.com` exempts
    /// `tps.vendor.com` from blocking, and the same name kept training (and
    /// sitting in the update gate's threat sample) as a confirmed threat.
    pub fn confident_verdicts(
        &self,
        content_floor: f32,
        threat_floor: f32,
        now_epoch: i64,
        limit: u32,
    ) -> Result<Vec<(String, String, String)>> {
        let conn = self.lock()?;
        // Parent overrides are matched in Rust: the exact-name case is the
        // SQL below, and walking each name's parents is one set lookup per
        // label.
        let mut stmt = conn
            .prepare("SELECT domain FROM ai_overrides WHERE action IN ('allow', 'not_threat')")?;
        let overridden: std::collections::HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut stmt = conn.prepare(
            "SELECT channel, category, domain FROM ai_verdicts v
             WHERE status = 'classified' AND severity != 'disputed' AND category != ''
               AND backend NOT IN ('page', 'llm')
               -- A label its own page contradicts is not evidence either.
               AND NOT (channel = 'content' AND page_category != ''
                        AND page_fetched_at >= classified_at)
               AND NOT (channel = 'threat' AND substr(evidence, 1, length(?4)) = ?4)
               AND expires_at > ?3
               AND confidence >= CASE channel WHEN 'threat' THEN ?2 ELSE ?1 END
               AND NOT EXISTS (
                   SELECT 1 FROM ai_overrides o
                   WHERE o.domain = v.domain
                     AND o.action IN ('allow', 'not_threat')
               )
             ORDER BY confidence DESC",
        )?;
        // The cap counts kept rows, not rows read: with `LIMIT` in the SQL,
        // subdomains of an overridden parent near the top took slots and were
        // then dropped, so eligible rows below them never came back. Rows
        // stream strongest first, so reading stops once `limit` are kept.
        let rows = stmt.query_map(
            params![
                content_floor,
                threat_floor,
                now_epoch,
                crate::evidence::UNFLAGGED_NOTE
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )?;
        let limit = limit as usize;
        let mut kept = Vec::new();
        for row in rows {
            if kept.len() >= limit {
                break;
            }
            let row = row?;
            if !crate::scanner::any_suffix(&row.2, |name| overridden.contains(name)) {
                kept.push(row);
            }
        }
        Ok(kept)
    }

    /// The domains the operator marked "not a threat": a correction, not an
    /// exemption. The threat verdict stays stored for audit and retraining,
    /// but it never blocks and is left out of the exported threat list.
    pub fn not_threat_overrides(&self) -> Result<std::collections::HashSet<String>> {
        let conn = self.lock()?;
        let mut stmt =
            conn.prepare("SELECT domain FROM ai_overrides WHERE action = 'not_threat'")?;
        let collected = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(collected)
    }

    /// Threat verdicts worth reading a page for, with the confidence the
    /// reading may adjust: classified, fresh, not disputed, at or above
    /// `floor`, not exempted, and not already read for this classification.
    /// Strongest first, capped at `limit`.
    pub fn page_fetch_candidates(
        &self,
        now_epoch: i64,
        floor: f32,
        limit: u32,
    ) -> Result<Vec<(String, f32)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT domain, confidence FROM ai_verdicts
             WHERE channel = 'threat' AND status = 'classified'
               AND confidence >= ?1 AND expires_at > ?2
               AND page_fetched_at < classified_at
               AND NOT EXISTS (
                   SELECT 1 FROM ai_overrides o
                   WHERE o.domain = ai_verdicts.domain
                     AND o.action IN ('allow', 'not_threat')
               )
             ORDER BY severity = 'disputed', confidence DESC, domain
             LIMIT ?3",
        )?;
        let collected = stmt
            .query_map(params![floor, now_epoch, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, f32>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// Unread verdicts with retained page text and no operator override.
    /// The queue takes untried verdicts first, then the oldest failed
    /// attempts. Threats below `block_threshold` without a feed listing
    /// precede content verdicts below `below` at the same retry priority.
    pub fn llm_candidates(
        &self,
        now_epoch: i64,
        block_threshold: f32,
        below: f32,
        limit: u32,
    ) -> Result<Vec<LlmCandidate>> {
        const RETRY_DELAY_SECS: i64 = 60;
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT v.domain, v.channel, v.category, v.confidence, p.title, p.text, v.evidence
             FROM ai_verdicts v JOIN ai_page_texts p ON p.domain = v.domain
             WHERE v.expires_at > ?1 AND v.llm_checked_at < v.classified_at
               AND (v.llm_failed_at = 0 OR v.llm_failed_at <= ?6)
               AND (
                   (v.channel = 'threat' AND v.status = 'classified' AND v.severity = 'threat'
                    AND v.confidence < ?2 AND instr(v.evidence, ?5) = 0)
                OR (v.channel = 'content' AND v.status IN ('classified', 'skipped')
                    AND v.confidence < ?3 AND v.backend != 'page')
               )
               AND NOT EXISTS (
                   SELECT 1 FROM ai_overrides o
                   WHERE o.domain = v.domain AND o.action IN ('allow', 'not_threat')
               )
               AND NOT EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain)
             ORDER BY v.llm_failed_at, v.channel = 'content', v.observations DESC, v.domain
             LIMIT ?4",
        )?;
        let rows = stmt
            .query_map(
                params![
                    now_epoch,
                    block_threshold,
                    below,
                    limit as i64,
                    crate::evidence::LISTED_NOTE,
                    now_epoch - RETRY_DELAY_SECS
                ],
                |r| {
                    Ok(LlmCandidate {
                        domain: r.get(0)?,
                        channel: r.get(1)?,
                        category: r.get(2)?,
                        confidence: r.get(3)?,
                        title: r.get(4)?,
                        text: r.get(5)?,
                        evidence: r.get(6)?,
                    })
                },
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Defer a failed reading without marking the verdict as read.
    pub(crate) fn record_llm_failure(&self, domain: &str, channel: &str) -> Result<()> {
        self.lock()?.execute(
            "UPDATE ai_verdicts SET llm_failed_at = ?3 WHERE domain = ?1 AND channel = ?2",
            params![domain, channel, now_epoch()],
        )?;
        Ok(())
    }

    /// Record what the language model said on one verdict: always a note in
    /// the evidence and the read time; with `confidence`, a threat's raised
    /// confidence; with `category`, a content verdict's new label, marked
    /// as the language model's (`backend = 'llm'`) so it is never trained
    /// on.
    pub fn record_llm_reading(
        &self,
        domain: &str,
        channel: &str,
        note: &str,
        confidence: Option<f32>,
        category: Option<&str>,
        reading: &crate::llm::LlmReading,
    ) -> Result<bool> {
        let reading = serde_json::to_string(reading)
            .map_err(|error| DaygleError::Database(error.to_string()))?;
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE ai_verdicts
             SET evidence = CASE
                     WHEN ?5 IS NOT NULL THEN ?3
                     WHEN evidence = '' THEN ?3
                     WHEN length(evidence) > 2000 THEN evidence
                     ELSE evidence || char(10) || ?3
                 END,
                 confidence = COALESCE(?4, confidence),
                 category = COALESCE(?5, category),
                 status = CASE WHEN ?5 IS NOT NULL THEN 'classified' ELSE status END,
                 severity = CASE WHEN ?5 IS NOT NULL THEN 'info' ELSE severity END,
                 backend = CASE WHEN ?5 IS NOT NULL THEN 'llm' ELSE backend END,
                 llm_checked_at = ?6,
                 llm_failed_at = 0,
                 llm_reading = ?7
             WHERE domain = ?1 AND channel = ?2",
            params![
                domain,
                channel,
                note,
                confidence,
                category,
                now_epoch(),
                reading
            ],
        )?;
        Ok(changed > 0)
    }

    pub(crate) fn threat_llm_reading(
        &self,
        domain: &str,
    ) -> Result<Option<crate::llm::LlmReading>> {
        let conn = self.lock()?;
        let reading: Option<String> = conn
            .query_row(
                "SELECT llm_reading FROM ai_verdicts WHERE domain = ?1 AND channel = 'threat'
             AND llm_reading <> '' AND llm_checked_at >= classified_at",
                [domain],
                |row| row.get(0),
            )
            .optional()?;
        reading
            .map(|raw| {
                serde_json::from_str(&raw).map_err(|error| DaygleError::Database(error.to_string()))
            })
            .transpose()
    }

    /// Domains whose category the categorizer is unsure of (below `below`
    /// confidence, or no category at all) and whose page has not been read
    /// for this verdict: `(domain, confidence)`, most looked-up first. A
    /// relabelled domain is settled, and a threat candidate's page is read
    /// by the threat stage, so both are left out.
    pub fn category_page_candidates(
        &self,
        now_epoch: i64,
        below: f32,
        limit: u32,
    ) -> Result<Vec<(String, f32)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT domain, confidence FROM ai_verdicts v
             WHERE channel = 'content' AND status IN ('classified', 'skipped')
               AND confidence < ?1 AND expires_at > ?2
               AND page_fetched_at < classified_at
               AND NOT EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain)
               AND NOT EXISTS (
                   SELECT 1 FROM ai_verdicts t
                   WHERE t.domain = v.domain AND t.channel = 'threat'
                     AND t.status = 'classified' AND t.severity IN ('threat', 'disputed')
               )
             ORDER BY observations DESC, domain
             LIMIT ?3",
        )?;
        let collected = stmt
            .query_map(params![below, now_epoch, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, f32>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// Confident content labels whose page has not been read since they
    /// were given: `(domain, category)`, most looked-up first. Relabelled
    /// domains and domains with a threat finding are left out.
    pub fn category_check_candidates(
        &self,
        now_epoch: i64,
        at_least: f32,
        categories: Option<&[String]>,
        limit: u32,
    ) -> Result<Vec<(String, String)>> {
        let conn = self.lock()?;
        // Only the categories asked for (any case); `None` takes every one.
        let wanted: Vec<String> = categories
            .unwrap_or(&[])
            .iter()
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let category_filter = if categories.is_none() {
            String::new()
        } else {
            let marks = (0..wanted.len())
                .map(|i| format!("?{}", 4 + i))
                .collect::<Vec<_>>()
                .join(", ");
            format!(" AND lower(category) IN ({marks})")
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT domain, category FROM ai_verdicts v
             WHERE channel = 'content' AND status = 'classified' AND category != ''
               AND backend != 'page'
               AND confidence >= ?1 AND expires_at > ?2
               AND page_fetched_at < classified_at
               AND NOT EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain)
               AND NOT EXISTS (
                   SELECT 1 FROM ai_verdicts t
                   WHERE t.domain = v.domain AND t.channel = 'threat'
                     AND t.status = 'classified' AND t.severity IN ('threat', 'disputed')
               ){category_filter}
             ORDER BY observations DESC, domain
             LIMIT ?3",
        ))?;
        let mut values: Vec<rusqlite::types::Value> = vec![
            f64::from(at_least).into(),
            now_epoch.into(),
            i64::from(limit).into(),
        ];
        values.extend(wanted.into_iter().map(rusqlite::types::Value::from));
        let collected = stmt
            .query_map(params_from_iter(values), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// Record the page check of a confident content label: `note` joins the
    /// evidence, and `contradicts` is the category the page read as when it
    /// disagreed with the label (the label then shows but does not block,
    /// until the domain is classified again or relabelled), or `None`.
    pub fn record_category_check(
        &self,
        domain: &str,
        note: &str,
        contradicts: Option<&str>,
        agrees: bool,
    ) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE ai_verdicts
             SET evidence = CASE
                     WHEN evidence = '' THEN ?2
                     WHEN length(evidence) > 2000 THEN evidence
                     ELSE evidence || char(10) || ?2
                 END,
                 page_fetched_at = ?3,
                 page_category = ?4,
                 page_agrees = ?5
             WHERE domain = ?1 AND channel = 'content'",
            params![domain, note, now_epoch(), contradicts.unwrap_or(""), agrees],
        )?;
        Ok(changed > 0)
    }

    /// Record a page read for the domain's content verdict. With a
    /// `category`, the page's reading replaces the categorizer's: the
    /// verdict is marked as the page's (`backend = 'page'`), which keeps it
    /// out of retraining - a site writes its own page, and the shared model
    /// must not learn a label from it.
    pub fn record_category_page(
        &self,
        domain: &str,
        note: &str,
        category: Option<(&str, f32)>,
    ) -> Result<bool> {
        let conn = self.lock()?;
        let changed = match category {
            Some((category, confidence)) => conn.execute(
                "UPDATE ai_verdicts
                 SET category = ?2, confidence = ?3, status = 'classified', severity = 'info',
                     backend = 'page', evidence = ?4, page_fetched_at = ?5,
                     page_category = '', page_agrees = 0
                 WHERE domain = ?1 AND channel = 'content'",
                params![domain, category, confidence, note, now_epoch()],
            )?,
            None => conn.execute(
                "UPDATE ai_verdicts
                 SET evidence = CASE
                         WHEN evidence = '' THEN ?2
                         WHEN length(evidence) > 2000 THEN evidence
                         ELSE evidence || char(10) || ?2
                     END,
                     page_fetched_at = ?3,
                     page_category = ''
                 WHERE domain = ?1 AND channel = 'content'",
                params![domain, note, now_epoch()],
            )?,
        };
        Ok(changed > 0)
    }

    /// Record what a page said on the domain's threat verdict, optionally
    /// replacing its confidence (the page rule's decision), and mark it read
    /// for this classification so the next cycle does not fetch it again.
    pub fn record_page_reading(
        &self,
        domain: &str,
        note: &str,
        confidence: Option<f32>,
        reading: Option<&TextVerdict>,
    ) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE ai_verdicts
             SET evidence = CASE
                     WHEN evidence = '' THEN ?2
                     -- Bounded: a verdict reclassified for months must not
                     -- grow a page note per scan without limit.
                     WHEN length(evidence) > 2000 THEN evidence
                     ELSE evidence || char(10) || ?2
                 END,
                 confidence = COALESCE(?4, confidence),
                 page_fetched_at = ?3
             WHERE domain = ?1 AND channel = 'threat'",
            params![domain, note, now_epoch(), confidence],
        )?;
        if changed > 0 {
            if let Some(reading) = reading {
                // The reading behind the note, so the console can say why a
                // page agreed or disagreed without parsing the evidence line.
                conn.execute(
                    "INSERT INTO ai_page_readings
                         (domain, category, confidence, cues, read_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(domain) DO UPDATE SET
                         category = ?2, confidence = ?3, cues = ?4, read_at = ?5",
                    params![
                        domain,
                        reading.category,
                        reading.confidence,
                        reading.cues.join(", "),
                        now_epoch()
                    ],
                )?;
            }
        }
        Ok(changed > 0)
    }

    /// What each domain's page said on its current threat verdict, keyed by
    /// domain: an independent reading a retrain may use to confirm one of
    /// the scanner's own labels.
    pub fn current_page_labels(&self) -> Result<std::collections::HashMap<String, String>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT p.domain, p.category
             FROM ai_page_readings p
             JOIN ai_verdicts v ON v.domain = p.domain AND v.channel = 'threat'
             WHERE p.read_at >= v.classified_at AND p.category != ''",
        )?;
        let collected = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(collected)
    }

    /// Distinct domains with a verdict classified in `[from, to)`, newest
    /// first: the live traffic a model in trial is compared on.
    pub fn domains_classified_between(
        &self,
        from: i64,
        to: i64,
        limit: u32,
    ) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT domain FROM ai_verdicts
             WHERE status = 'classified' AND classified_at >= ?1 AND classified_at < ?2
             GROUP BY domain
             ORDER BY MAX(classified_at) DESC
             LIMIT ?3",
        )?;
        let collected = stmt
            .query_map(params![from, to, limit as i64], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(collected)
    }

    /// Threat verdicts the verifier model corroborated, by domain: a second,
    /// independent model gave the same label, so the label is confirmed by
    /// something other than the classifier that made it.
    pub fn corroborated_threats(&self) -> Result<std::collections::HashMap<String, String>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT domain, category FROM ai_verdicts
             WHERE channel = 'threat' AND status = 'classified'
               AND severity != 'disputed' AND category != ''
               AND instr(evidence, ?1) > 0",
        )?;
        let collected = stmt
            .query_map([crate::verify::CORROBORATED_NOTE], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(collected)
    }

    /// Independent confirmations of a label, by domain: the page reading
    /// where there is one, the verifier's corroboration, and a page discovery
    /// the operator explicitly confirmed. A discovery nobody reviewed, or one
    /// only exempted from policy, is not a label: a retrain must not learn the
    /// scanner's own unreviewed prediction as ground truth.
    pub fn independent_labels(&self) -> Result<std::collections::HashMap<String, String>> {
        let mut labels = self.corroborated_threats()?;
        labels.extend(self.current_page_labels()?);
        labels.extend(self.reviewed_page_discovery_labels(now_epoch())?);
        Ok(labels)
    }

    /// What the page behind `domain` said on its current threat verdict, or
    /// `None` when it has not been read since that verdict was made.
    pub fn page_reading(&self, domain: &str) -> Result<Option<PageReading>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT p.category, p.confidence, p.cues, p.read_at
             FROM ai_page_readings p
             JOIN ai_verdicts v ON v.domain = p.domain AND v.channel = 'threat'
             WHERE p.domain = ?1 AND p.read_at >= v.classified_at",
        )?;
        let mut rows = stmt.query(params![domain])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let cues: String = row.get(2)?;
        Ok(Some(PageReading {
            category: row.get(0)?,
            confidence: row.get::<_, f64>(1)? as f32,
            cues: cues
                .split(", ")
                .filter(|cue| !cue.is_empty())
                .map(str::to_string)
                .collect(),
            read_at: row.get(3)?,
        }))
    }

    /// Record the page rule's decision beside the threat verdict. Read back by
    /// `GET /api/ai/explain` so the console can show why a verdict moved,
    /// without parsing the evidence line.
    pub fn record_page_adjustment(
        &self,
        domain: &str,
        rule: PageRule,
        prior: f32,
        confidence: f32,
    ) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO ai_page_adjustments
                 (domain, rule, prior_confidence, confidence, adjusted_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(domain) DO UPDATE SET
                 rule = ?2, prior_confidence = ?3, confidence = ?4, adjusted_at = ?5",
            params![domain, rule.as_str(), prior, confidence, now_epoch()],
        )?;
        Ok(())
    }

    /// The latest page-rule decision on `domain`'s current threat verdict, or
    /// `None` when the rule has not moved it (or the verdict was classified
    /// again since, which makes the old decision history).
    pub fn page_adjustment(&self, domain: &str) -> Result<Option<PageAdjustment>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT a.rule, a.prior_confidence, a.confidence, a.adjusted_at
             FROM ai_page_adjustments a
             JOIN ai_verdicts v ON v.domain = a.domain AND v.channel = 'threat'
             WHERE a.domain = ?1 AND a.adjusted_at >= v.classified_at",
        )?;
        let mut rows = stmt.query(params![domain])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let rule: String = row.get(0)?;
        let Some(rule) = PageRule::parse(&rule) else {
            return Ok(None);
        };
        Ok(Some(PageAdjustment {
            rule,
            prior: row.get::<_, f64>(1)? as f32,
            confidence: row.get::<_, f64>(2)? as f32,
            adjusted_at: row.get(3)?,
        }))
    }

    /// Stored threats that may block, with the score that qualified them: the
    /// one expression [`self::threshold::GATE_SCORE`] the gate compares, so the
    /// exported list is the enforcement list - fresh, undisputed, at or above
    /// `threshold`, and vetoed by no exact override. Strongest first.
    /// [`crate::AiEngine::export_threats`] narrows this to the block snapshot's
    /// rules before it is served.
    pub fn export_threats(
        &self,
        now_epoch: i64,
        threshold: f32,
        fusion: FusionMode,
    ) -> Result<Vec<(String, String, f32, i64)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT domain, category,
                    {gate},
                    expires_at
             FROM ai_verdicts
             WHERE channel = 'threat' AND status = 'classified'
               AND severity != 'disputed'
               AND {gate} >= :threshold
               AND expires_at > :now
               AND NOT EXISTS (
                   SELECT 1 FROM ai_overrides o
                   WHERE o.domain = ai_verdicts.domain
                     AND o.action IN ('allow', 'not_threat')
               )
             ORDER BY {gate} DESC,
                      domain",
            gate = self::threshold::GATE_SCORE
        ))?;
        let collected = stmt
            .query_map(
                rusqlite::named_params! {
                    ":fusion": fusion.as_str(),
                    ":threshold": threshold,
                    ":now": now_epoch,
                },
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, f64>(2)? as f32,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// Every verdict for one domain, both channels: what the console's
    /// "explain this domain" view reads.
    pub fn verdicts_for(&self, domain: &str) -> Result<Vec<VerdictRow>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {VERDICT_COLUMNS} FROM ai_verdicts v WHERE v.domain = ?1
             ORDER BY v.channel"
        ))?;
        let collected = stmt
            .query_map(params![domain], verdict_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// Every operator correction, newest first: exemptions, "not a threat"
    /// marks and category relabels.
    pub fn corrections(&self) -> Result<Vec<CorrectionRow>> {
        self.corrections_between(i64::MIN, i64::MAX)
    }

    pub(crate) fn corrections_between(&self, from: i64, to: i64) -> Result<Vec<CorrectionRow>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT domain, action, '' AS category, reason, created_at
             FROM ai_overrides WHERE created_at >= ?1 AND created_at < ?2
             UNION ALL
             SELECT domain, 'category', category, '', created_at
             FROM ai_category_overrides WHERE created_at >= ?1 AND created_at < ?2
             ORDER BY created_at DESC, domain",
        )?;
        let collected = stmt
            .query_map(params![from, to], |r| {
                Ok(CorrectionRow {
                    domain: r.get(0)?,
                    action: r.get(1)?,
                    category: r.get(2)?,
                    reason: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// One verdict row, with the operator relabel and exemption applied.
    pub fn verdict(&self, domain: &str, channel: &str) -> Result<Option<VerdictRow>> {
        let conn = self.lock()?;
        Ok(conn
            .query_row(
                &format!(
                    "SELECT {VERDICT_COLUMNS} FROM ai_verdicts v
                     WHERE v.domain = ?1 AND v.channel = ?2"
                ),
                params![domain, channel],
                verdict_row,
            )
            .optional()?)
    }

    /// Paginated verdict list, most recently classified first (pending rows
    /// last), with an optional status filter and a domain substring search.
    /// Returns the page plus the total row count under the same filter.
    pub fn list_verdicts(
        &self,
        status: Option<&str>,
        search: Option<&str>,
        limit: u32,
        offset: u32,
    ) -> Result<(Vec<VerdictRow>, u64)> {
        let conn = self.lock()?;
        let limit = limit.clamp(1, 500);
        let offset = offset.min(u32::MAX - limit);
        let status = status.unwrap_or("").trim().to_string();
        let pattern = contains_pattern(search);
        let filter = "(?1 = '' OR v.status = ?1) AND v.domain LIKE ?2 ESCAPE '\\'";
        let total: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM ai_verdicts v WHERE {filter}"),
            params![status, pattern],
            |r| r.get(0),
        )?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {VERDICT_COLUMNS}
             FROM ai_verdicts v WHERE {filter}
             ORDER BY v.classified_at DESC, v.domain, v.channel
             LIMIT {limit} OFFSET {offset}"
        ))?;
        let collected = stmt
            .query_map(params![status, pattern], verdict_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok((collected, total as u64))
    }

    /// Paginated verdict list with optional status, category, severity,
    /// exemption and domain filters.
    pub fn list_verdicts_filtered(
        &self,
        filter: &VerdictFilter<'_>,
        page: VerdictPage,
    ) -> Result<(Vec<VerdictRow>, u64)> {
        self.list_filtered(false, filter, page)
    }

    /// Paginated threat list with optional category, severity and exemption
    /// filters, plus a domain search.
    pub fn list_threats_filtered(
        &self,
        filter: &VerdictFilter<'_>,
        page: VerdictPage,
    ) -> Result<(Vec<VerdictRow>, u64)> {
        self.list_filtered(true, filter, page)
    }

    fn list_filtered(
        &self,
        threats_only: bool,
        filter: &VerdictFilter<'_>,
        page: VerdictPage,
    ) -> Result<(Vec<VerdictRow>, u64)> {
        let conn = self.lock()?;
        let limit = page.limit.clamp(1, MAX_LIST_ROWS);
        let offset = page.offset.min(u32::MAX - limit);
        let status = filter.status.unwrap_or("").trim().to_ascii_lowercase();
        let category = contains_pattern(filter.category);
        let severity = filter.severity.unwrap_or("").trim().to_ascii_lowercase();
        let exemption = filter.exemption.unwrap_or("").trim().to_ascii_lowercase();
        let search = contains_pattern(filter.search);
        let label = filter.label.unwrap_or("").trim().to_ascii_lowercase();
        // Each list shows its own channel: the verdict list the
        // categorizer's labels, the threat list the threat detector's.
        let channel = filter
            .channel
            .unwrap_or(if threats_only { "threat" } else { "content" })
            .trim()
            .to_ascii_lowercase();
        // The threat list follows the labels that are threats *now*: a
        // verdict stored for a label the operator has since unticked is
        // historical, not a detected threat, so it drops out of the list at
        // once (and comes back if the label is ticked again) instead of
        // waiting for a rescan or lingering as a "not blocked" row.
        let threat_labels: Vec<String> = filter
            .threat_labels
            .unwrap_or(&[])
            .iter()
            .map(|label| label.trim().to_ascii_lowercase())
            .filter(|label| !label.is_empty())
            .collect();
        let label_filter = match filter.threat_labels {
            None => String::new(),
            // No label is a threat: nothing to report.
            Some(_) if threat_labels.is_empty() => " AND 0".to_string(),
            Some(_) => {
                let marks = (0..threat_labels.len())
                    .map(|i| format!("?{}", 9 + i))
                    .collect::<Vec<_>>()
                    .join(", ");
                // The operator's relabel stands in for the model's label: a
                // threat label lists the domain, any other label removes it.
                format!(
                    " AND lower(COALESCE((SELECT c.category FROM ai_category_overrides c
                        WHERE c.domain = v.domain), v.category)) IN ({marks})"
                )
            }
        };
        // The category filter matches the operator's relabel in place of a
        // content row's label; a threat row shows both its detected label
        // and the relabel, so it matches either.
        let filter =
            "(?1 = 0 OR EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain)
                OR (v.status = 'classified' AND v.severity IN ('threat', 'disputed')))
            AND (?2 = '' OR v.status = ?2)
            AND (?3 = '%%' OR lower(COALESCE((SELECT c.category FROM ai_category_overrides c
                WHERE c.domain = v.domain AND v.channel = 'content'),
                CASE WHEN v.channel = 'content' AND v.status = 'classified'
                THEN known_category(v.domain) END, v.category))
                LIKE ?3 ESCAPE '\\'
                OR (v.channel = 'threat' AND EXISTS (SELECT 1 FROM ai_category_overrides c
                WHERE c.domain = v.domain AND lower(c.category) LIKE ?3 ESCAPE '\\')))
            AND (?4 = '' OR v.severity = ?4 OR (?1 = 1 AND ?4 = 'threat' AND EXISTS (
                SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain)))
            AND (?5 = '' OR (?5 = 'exempt' AND EXISTS (
                SELECT 1 FROM ai_overrides o WHERE o.domain = v.domain AND o.action = 'allow'))
                OR (?5 = 'not_exempt' AND NOT EXISTS (
                SELECT 1 FROM ai_overrides o WHERE o.domain = v.domain AND o.action = 'allow')))
            AND v.domain LIKE ?6 ESCAPE '\\'
            AND v.channel = ?7
            AND (?8 = '' OR (?8 = 'set' AND v.channel = 'content' AND EXISTS (
                SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain))
                OR (?8 = 'scanner' AND NOT (v.channel = 'content' AND EXISTS (
                SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain)))
                OR (?8 = 'page_disputed' AND v.channel = 'content'
                    AND v.page_category != '' AND v.page_fetched_at >= v.classified_at
                    AND NOT EXISTS (
                    SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain))
                OR (?8 = 'unconfirmed' AND v.channel = 'content' AND v.status = 'classified'
                    AND lower(v.category) IN ('adult', 'dating', 'gambling')
                    AND known_category(v.domain) IS NULL
                    AND v.backend NOT IN ('llm', 'page')
                    AND NOT (v.page_agrees = 1 AND v.page_fetched_at >= v.classified_at)
                    AND NOT EXISTS (
                    SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain)))";
        // Numbered parameters built as values so the label list can add as
        // many as it names, after the filter's own eight.
        let mut params: Vec<Value> = vec![
            Value::Integer(i64::from(threats_only)),
            Value::Text(status),
            Value::Text(category),
            Value::Text(severity),
            Value::Text(exemption),
            Value::Text(search),
            Value::Text(channel),
            Value::Text(label),
        ];
        params.extend(threat_labels.into_iter().map(Value::Text));
        let total: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM ai_verdicts v WHERE {filter}{label_filter}"),
            params_from_iter(params.iter().cloned()),
            |r| r.get(0),
        )?;
        let order = if threats_only {
            "EXISTS (SELECT 1 FROM ai_category_overrides c WHERE c.domain = v.domain) DESC,
             v.confidence DESC, v.classified_at DESC, v.domain"
        } else {
            "v.classified_at DESC, v.domain"
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT {VERDICT_COLUMNS}
             FROM ai_verdicts v WHERE {filter}{label_filter}
             ORDER BY {order} LIMIT {limit} OFFSET {offset}"
        ))?;
        let collected = stmt
            .query_map(params_from_iter(params.iter().cloned()), verdict_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok((collected, total as u64))
    }

    /// Stored threat verdicts by label, lowercased and sorted: exactly what
    /// deleting a label would remove ([`Self::delete_threats_for_labels`]).
    /// The console warns with these counts before saving a label list that
    /// drops one. Rows still pending carry no label and are not counted.
    pub fn threat_verdict_counts(&self) -> Result<Vec<(String, usize)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT lower(category), COUNT(*) FROM ai_verdicts
             WHERE channel = 'threat' AND category != ''
             GROUP BY lower(category) ORDER BY lower(category)",
        )?;
        let collected = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }

    /// Per-channel verdict counts, so the content and threat totals can be read independently.
    pub fn channel_status_counts(
        &self,
    ) -> Result<std::collections::BTreeMap<String, std::collections::BTreeMap<String, usize>>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT channel, status, COUNT(*) FROM ai_verdicts GROUP BY channel, status",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as usize,
            ))
        })?;
        let mut counts = std::collections::BTreeMap::<_, std::collections::BTreeMap<_, _>>::new();
        for row in rows {
            let (channel, status, count) = row?;
            counts.entry(channel).or_default().insert(status, count);
        }
        Ok(counts)
    }

    /// Per-status domain counts, for the status endpoint (missing statuses are
    /// absent). Counted by domain, not by row: a domain has one row per
    /// channel, and the console talks about domains.
    pub fn status_counts(&self) -> Result<Vec<(String, usize)>> {
        let conn = self.lock()?;
        let mut stmt =
            conn.prepare("SELECT status, COUNT(DISTINCT domain) FROM ai_verdicts GROUP BY status")?;
        let collected = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(collected)
    }
}

#[cfg(test)]
mod first_detected_tests {
    use super::*;

    fn save(store: &AiStore, severity: &str) {
        store
            .save_verdict(
                Channel::Threat,
                "bad.example",
                "phishing",
                severity,
                "classified",
                0.9,
                "test",
                "",
                3600,
            )
            .unwrap();
    }

    /// Put the row back in the queue, as a re-check does.
    fn requeue(store: &AiStore) {
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE ai_verdicts SET status = 'pending', category = '', severity = ''
                 WHERE domain = 'bad.example' AND channel = 'threat'",
                [],
            )
            .unwrap();
    }

    fn set_first(store: &AiStore, epoch: i64) {
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE ai_verdicts SET first_detected_at = ?1
                 WHERE domain = 'bad.example' AND channel = 'threat'",
                params![epoch],
            )
            .unwrap();
    }

    fn first(store: &AiStore) -> i64 {
        store
            .verdict("bad.example", "threat")
            .unwrap()
            .unwrap()
            .first_detected_at
    }

    #[test]
    fn first_detection_is_kept_across_rechecks_and_cleared_when_clean() {
        let dir = tempfile::tempdir().unwrap();
        let store = AiStore::open(&dir.path().join("ai.db")).unwrap();
        store.observe("bad.example").unwrap();
        assert_eq!(first(&store), 0, "pending rows are not detections");

        save(&store, "threat");
        let row = store.verdict("bad.example", "threat").unwrap().unwrap();
        assert!(row.first_detected_at > 0);
        assert_eq!(row.first_detected_at, row.classified_at);

        // A re-check that still finds a threat keeps the first time.
        set_first(&store, 1_000);
        requeue(&store);
        assert_eq!(first(&store), 1_000, "kept while waiting in the queue");
        save(&store, "disputed");
        assert_eq!(first(&store), 1_000);

        // A re-check that finds no threat clears it, and a later detection
        // starts afresh.
        requeue(&store);
        save(&store, "info");
        assert_eq!(first(&store), 0);
        requeue(&store);
        save(&store, "threat");
        assert!(first(&store) > 1_000);
    }

    #[test]
    fn rows_from_before_the_column_take_their_latest_classification() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ai.db");
        {
            let store = AiStore::open(&path).unwrap();
            store.observe("bad.example").unwrap();
            save(&store, "threat");
            // As an older version left it: no first-detection time.
            set_first(&store, 0);
        }
        let store = AiStore::open(&path).unwrap();
        let row = store.verdict("bad.example", "threat").unwrap().unwrap();
        assert_eq!(row.first_detected_at, row.classified_at);
    }
}
