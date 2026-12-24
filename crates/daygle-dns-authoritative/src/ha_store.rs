//! Storage for high availability (primary → backup configuration sync).
//!
//! - [`health_check_zone`] finds the zone `daygle-dns ha-check` asks for,
//!   reading the database without writing to it.
//! - [`ZoneStore::export_sync_table`] / [`ZoneStore::import_sync_tables`]
//!   copy whole tables of synced data (accounts, filtering groups, users,
//!   ...) as rows. Only the tables named in [`SYNC_TABLES`] can be read or
//!   written this way, and only the columns this database has, so a
//!   snapshot can never name a table or column of its own.
//! - The AI results a backup copies from the primary live in their own table
//!   (`ha_ai_results`), apart from the backup's own AI data.

use std::collections::{BTreeMap, BTreeSet};

use daygle_dns_core::{DaygleError, Result};
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::store::ZoneStore;

/// A table the sync copies, and the columns of it that stay per node
/// (usage stamps, replay counters): never sent, never overwritten.
pub struct SyncTable {
    pub name: &'static str,
    pub local_columns: &'static [&'static str],
}

/// Every table the snapshot may carry, in the order they are written
/// (parents before the rows that reference them).
pub const SYNC_TABLES: &[SyncTable] = &[
    SyncTable {
        name: "dns_accounts",
        local_columns: &["last_seen_at"],
    },
    SyncTable {
        name: "blocking_groups",
        local_columns: &[],
    },
    SyncTable {
        name: "split_horizon_networks",
        local_columns: &[],
    },
    SyncTable {
        name: "split_horizon_entries",
        local_columns: &["last_used_at"],
    },
    SyncTable {
        name: "device_names",
        local_columns: &[],
    },
    SyncTable {
        name: "console_users",
        local_columns: &["last_login_at"],
    },
    SyncTable {
        name: "console_user_two_factor",
        // The last TOTP step used: replay protection is per node.
        local_columns: &["last_step"],
    },
    SyncTable {
        name: "api_tokens",
        local_columns: &["last_used_at"],
    },
];

/// The tables that hold console users (copied only with `ha.sync_users`).
pub const USER_TABLES: &[&str] = &["console_users", "console_user_two_factor", "api_tokens"];

fn sync_table(name: &str) -> Option<&'static SyncTable> {
    SYNC_TABLES.iter().find(|t| t.name == name)
}

/// One row: column name → value (text, integer, real or null).
pub type SyncRow = BTreeMap<String, serde_json::Value>;

/// The zone the health check asks for: the first enabled zone this node
/// is the primary for, else the first replicated (secondary or catalog)
/// zone that has completed a transfer. Read with a read-only connection: the
/// health check runs every two seconds and must never write to, migrate or
/// lock the live database.
pub fn health_check_zone(path: &str) -> Result<Option<String>> {
    Ok(health_check_inputs(path)?.zone)
}

#[derive(Default)]
pub struct HealthCheckInputs {
    pub zone: Option<String>,
    pub virtual_address: Option<String>,
}

/// Read only the two values the probe needs, without opening a writable store.
pub fn health_check_inputs(path: &str) -> Result<HealthCheckInputs> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_millis(300))?;
    let name = conn
        .query_row(
            // A zone this node is the primary for first. A backup usually
            // holds only zones replicated from the primary (catalog members
            // are secondaries too): then a secondary that has completed a
            // transfer answers its SOA.
            "SELECT z.name FROM zones z
             LEFT JOIN secondary_zones s ON s.zone_id = z.id
             WHERE z.enabled = 1
               AND (
                 (s.zone_id IS NULL
                  AND NOT EXISTS (SELECT 1 FROM catalog_members c WHERE c.zone_id = z.id))
                 OR s.last_transfer IS NOT NULL
               )
             ORDER BY s.zone_id IS NOT NULL, z.name
             LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let virtual_address = conn.query_row(
        "SELECT json_extract(value, '$.ha.virtual_address') FROM runtime_settings WHERE name = 'runtime'",
        [],
        |row| row.get::<_, Option<String>>(0),
    ).optional()?.flatten();
    Ok(HealthCheckInputs {
        zone: name,
        virtual_address,
    })
}

fn columns(conn: &Connection, table: &str) -> Result<Vec<(String, bool)>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT name, pk FROM pragma_table_info('{table}')"
    ))?;
    let cols = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? > 0))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(cols)
}

/// Give the rows of `table` placeholder values in its `UNIQUE` columns before
/// `rows` are written over them. Rows are written one at a time, so without
/// this two rows that traded values on the primary (two groups that swapped
/// names) would collide halfway, on every sync from then on.
///
/// Only for columns every incoming row carries, so no placeholder is left.
fn park_unique_values(conn: &Connection, table: &SyncTable, rows: &[SyncRow]) -> Result<()> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT i.name FROM pragma_index_list(?1) l, pragma_index_info(l.name) i
         WHERE l.origin = 'u'",
    )?;
    let unique: Vec<String> = stmt
        .query_map([table.name], |row| row.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    for column in unique {
        if table.local_columns.contains(&column.as_str())
            || !rows.iter().all(|row| row.contains_key(&column))
        {
            continue;
        }
        conn.execute(
            &format!(
                "UPDATE \"{}\" SET \"{column}\" = 'sync-' || hex(randomblob(16))",
                table.name
            ),
            [],
        )?;
    }
    Ok(())
}

fn to_json(value: SqlValue) -> serde_json::Value {
    match value {
        SqlValue::Null => serde_json::Value::Null,
        SqlValue::Integer(i) => serde_json::json!(i),
        SqlValue::Real(f) => serde_json::json!(f),
        SqlValue::Text(t) => serde_json::Value::String(t),
        // No synced table holds blobs; carried as hex if one ever does.
        SqlValue::Blob(b) => {
            serde_json::Value::String(b.iter().map(|x| format!("{x:02x}")).collect())
        }
    }
}

fn to_sql(value: &serde_json::Value) -> Result<SqlValue> {
    Ok(match value {
        serde_json::Value::Null => SqlValue::Null,
        serde_json::Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(i) => SqlValue::Integer(i),
            None => SqlValue::Real(n.as_f64().unwrap_or(0.0)),
        },
        serde_json::Value::String(s) => SqlValue::Text(s.clone()),
        _ => {
            return Err(DaygleError::Config(
                "a synced row holds a value that is not text or a number".into(),
            ))
        }
    })
}

fn export_rows(conn: &Connection, table: &SyncTable) -> Result<Vec<SyncRow>> {
    let cols: Vec<String> = columns(conn, table.name)?
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| !table.local_columns.contains(&name.as_str()))
        .collect();
    if cols.is_empty() {
        return Ok(Vec::new());
    }
    let list = cols
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let pks: Vec<String> = columns(conn, table.name)?
        .into_iter()
        .filter(|(_, pk)| *pk)
        .map(|(n, _)| format!("\"{n}\""))
        .collect();
    let order = if pks.is_empty() {
        "rowid".to_string()
    } else {
        pks.join(", ")
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT {list} FROM \"{}\" ORDER BY {order}",
        table.name
    ))?;
    let rows = stmt
        .query_map([], |row| {
            let mut out = SyncRow::new();
            for (i, col) in cols.iter().enumerate() {
                out.insert(col.clone(), to_json(row.get::<_, SqlValue>(i)?));
            }
            Ok(out)
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Restricted view of the writer. All reads see earlier writes in the same snapshot.
pub struct HaWrite<'a>(pub(crate) &'a Connection);

impl ZoneStore {
    /// A single commit point for the entire HA snapshot, including its revision.
    /// Do not call back into the parent store while holding this transaction.
    pub fn ha_transaction<T>(&self, write: impl FnOnce(&HaWrite<'_>) -> Result<T>) -> Result<T> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let result = write(&HaWrite(&tx))?;
            tx.commit()?;
            Ok(result)
        })
    }
}

impl HaWrite<'_> {
    pub fn import_sync_tables(&self, tables: &[(String, Vec<SyncRow>)]) -> Result<Vec<String>> {
        for (name, _) in tables {
            if sync_table(name).is_none() {
                return Err(DaygleError::Config(format!(
                    "the snapshot names '{name}', which is not a synced table"
                )));
            }
        }
        // Written in SYNC_TABLES order, whatever order they came in.
        let mut ordered: Vec<(&SyncTable, &Vec<SyncRow>)> = SYNC_TABLES
            .iter()
            .filter_map(|t| {
                tables
                    .iter()
                    .find(|(n, _)| n == t.name)
                    .map(|(_, r)| (t, r))
            })
            .collect();
        let tx = self.0;

        let mut changed = Vec::new();
        // Deletes run children first, so a removed user takes its
        // tokens and two-factor row with it before they are compared.
        let mut current: BTreeMap<&str, Vec<SyncRow>> = BTreeMap::new();
        for (table, _) in &ordered {
            current.insert(table.name, export_rows(tx, table)?);
        }
        ordered.retain(|(table, rows)| current.get(table.name) != Some(rows));
        for (table, rows) in ordered.iter().rev() {
            let cols = columns(tx, table.name)?;
            let pks: Vec<&String> = cols.iter().filter(|(_, pk)| *pk).map(|(n, _)| n).collect();
            if pks.is_empty() {
                tx.execute(&format!("DELETE FROM \"{}\"", table.name), [])?;
                continue;
            }
            let keep: BTreeSet<Vec<String>> = rows
                .iter()
                .map(|row| {
                    pks.iter()
                        .map(|pk| row.get(*pk).map(|v| v.to_string()).unwrap_or_default())
                        .collect()
                })
                .collect();
            let existing = export_rows(tx, table)?;
            for row in existing {
                let key: Vec<String> = pks
                    .iter()
                    .map(|pk| row.get(*pk).map(|v| v.to_string()).unwrap_or_default())
                    .collect();
                if keep.contains(&key) {
                    continue;
                }
                let clause = pks
                    .iter()
                    .enumerate()
                    .map(|(i, pk)| format!("\"{pk}\" = ?{}", i + 1))
                    .collect::<Vec<_>>()
                    .join(" AND ");
                let values: Vec<SqlValue> = pks
                    .iter()
                    .map(|pk| to_sql(row.get(*pk).unwrap_or(&serde_json::Value::Null)))
                    .collect::<Result<_>>()?;
                tx.execute(
                    &format!("DELETE FROM \"{}\" WHERE {clause}", table.name),
                    rusqlite::params_from_iter(values),
                )?;
            }
        }
        for (table, rows) in &ordered {
            park_unique_values(tx, table, rows)?;
            let cols = columns(tx, table.name)?;
            let known: BTreeSet<&str> = cols
                .iter()
                .map(|(n, _)| n.as_str())
                .filter(|n| !table.local_columns.contains(n))
                .collect();
            let pks: Vec<&str> = cols
                .iter()
                .filter(|(_, pk)| *pk)
                .map(|(n, _)| n.as_str())
                .collect();
            for row in rows.iter() {
                let names: Vec<&str> = row
                    .keys()
                    .map(String::as_str)
                    .filter(|k| known.contains(k))
                    .collect();
                if names.is_empty() {
                    continue;
                }
                let values: Vec<SqlValue> = names
                    .iter()
                    .map(|n| to_sql(&row[*n]))
                    .collect::<Result<_>>()?;
                let col_list = names
                    .iter()
                    .map(|n| format!("\"{n}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                let placeholders = (1..=names.len())
                    .map(|i| format!("?{i}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let updates: Vec<String> = names
                    .iter()
                    .filter(|n| !pks.contains(n))
                    .map(|n| format!("\"{n}\" = excluded.\"{n}\""))
                    .collect();
                let conflict = if pks.is_empty() || updates.is_empty() {
                    "DO NOTHING".to_string()
                } else {
                    format!("DO UPDATE SET {}", updates.join(", "))
                };
                let target = pks
                    .iter()
                    .map(|p| format!("\"{p}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql = if pks.is_empty() {
                    format!(
                        "INSERT INTO \"{}\" ({col_list}) VALUES ({placeholders})",
                        table.name
                    )
                } else {
                    format!(
                            "INSERT INTO \"{}\" ({col_list}) VALUES ({placeholders}) ON CONFLICT({target}) {conflict}",
                            table.name
                        )
                };
                tx.execute(&sql, rusqlite::params_from_iter(values))?;
            }
            changed.push(table.name.to_string());
        }

        Ok(changed)
    }

    pub fn replace_synced_ai_batch(
        &self,
        changes: &[(SyncedAiKind, &[SyncedAiResult])],
    ) -> Result<()> {
        let tx = self.0;
        for &(kind, results) in changes {
            tx.execute("DELETE FROM ha_ai_results WHERE kind = ?1", [kind.as_str()])?;
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO ha_ai_results
                     (kind, domain, category, expires_at, exact_host, can_block)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for r in results {
                stmt.execute(params![
                    kind.as_str(),
                    r.domain,
                    r.category,
                    r.expires_at,
                    i64::from(r.exact_host),
                    i64::from(r.can_block)
                ])?;
            }
        }

        Ok(())
    }
    pub fn replace_synced_zone_extras(&self, extras: &[ZoneExtra]) -> Result<()> {
        let tx = self.0;
        tx.execute("DELETE FROM ha_zone_extras", [])?;
        {
            let mut stmt = tx.prepare("INSERT INTO ha_zone_extras (extra) VALUES (?1)")?;
            for extra in extras {
                let json = serde_json::to_string(extra)
                    .map_err(|e| DaygleError::Config(format!("zone extra: {e}")))?;
                stmt.execute([json])?;
            }
        }

        Ok(())
    }
    pub fn synced_zone_extras(&self) -> Result<Vec<ZoneExtra>> {
        let mut stmt = self.0.prepare("SELECT extra FROM ha_zone_extras")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(extra) = serde_json::from_str::<ZoneExtra>(&row?) {
                out.push(extra);
            }
        }
        Ok(out)
    }
}

impl ZoneStore {
    /// Every row of a synced table, without its per-node columns.
    pub fn export_sync_table(&self, table: &str) -> Result<Vec<SyncRow>> {
        let table = sync_table(table)
            .ok_or_else(|| DaygleError::Config(format!("'{table}' is not a synced table")))?;
        self.with_conn(|conn| export_rows(conn, table))
    }

    /// Make each named table hold exactly `rows` (per-node columns kept),
    /// all in one transaction. Tables not in [`SYNC_TABLES`] are refused,
    /// columns this database does not have are ignored. Returns the names
    /// of the tables that changed.
    pub fn import_sync_tables(&self, tables: &[(String, Vec<SyncRow>)]) -> Result<Vec<String>> {
        self.ha_transaction(|tx| tx.import_sync_tables(tables))
    }
}

/// What kind of AI result a backup holds for a domain.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum SyncedAiKind {
    /// A domain the primary's AI blocks (its block snapshot).
    Threat,
    /// A content or threat label (feeds filtering groups' category blocks).
    Label,
    /// An operator "allow" / "not a threat" correction made on the primary.
    Exempt,
}

impl SyncedAiKind {
    fn as_str(self) -> &'static str {
        match self {
            SyncedAiKind::Threat => "threat",
            SyncedAiKind::Label => "label",
            SyncedAiKind::Exempt => "exempt",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "threat" => SyncedAiKind::Threat,
            "label" => SyncedAiKind::Label,
            "exempt" => SyncedAiKind::Exempt,
            _ => return None,
        })
    }
}

/// One AI result copied from the primary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncedAiResult {
    pub domain: String,
    /// The label (empty for exemptions).
    #[serde(default)]
    pub category: String,
    /// Unix seconds; `i64::MAX` for an operator label with no expiry.
    pub expires_at: i64,
    /// A page finding: blocks the host itself only.
    #[serde(default)]
    pub exact_host: bool,
    /// Whether a label may block (the primary's `can_block`).
    #[serde(default = "yes")]
    pub can_block: bool,
}

fn yes() -> bool {
    true
}

/// Create the tables of what a backup keeps from the primary. Done once, when
/// the database is opened: the health monitor reads one of them every second,
/// and creating it there held the writer.
pub(crate) fn create_synced_tables(conn: &Connection) -> Result<()> {
    conn.execute(AI_RESULTS_TABLE, [])?;
    conn.execute(ZONE_EXTRAS_TABLE, [])?;
    Ok(())
}

const AI_RESULTS_TABLE: &str = "CREATE TABLE IF NOT EXISTS ha_ai_results (
    kind       TEXT NOT NULL,
    domain     TEXT NOT NULL,
    category   TEXT NOT NULL DEFAULT '',
    expires_at INTEGER NOT NULL,
    exact_host INTEGER NOT NULL DEFAULT 0,
    can_block  INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (kind, domain)
)";

impl ZoneStore {
    /// Replace every synced AI result of `kind`.
    pub fn replace_synced_ai_results(
        &self,
        kind: SyncedAiKind,
        results: &[SyncedAiResult],
    ) -> Result<()> {
        self.replace_synced_ai_batch(&[(kind, results)])
    }

    /// Commit all changed kinds together. An omitted label set stays intact.
    pub fn replace_synced_ai_batch(
        &self,
        changes: &[(SyncedAiKind, &[SyncedAiResult])],
    ) -> Result<()> {
        self.ha_transaction(|tx| tx.replace_synced_ai_batch(changes))
    }

    /// Every synced AI result, by kind (expired ones included: the reader
    /// checks expiry per query).
    pub fn synced_ai_results(&self) -> Result<BTreeMap<SyncedAiKind, Vec<SyncedAiResult>>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT kind, domain, category, expires_at, exact_host, can_block
             FROM ha_ai_results ORDER BY kind, domain",
        )?;
        let mut out: BTreeMap<SyncedAiKind, Vec<SyncedAiResult>> = BTreeMap::new();
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                SyncedAiResult {
                    domain: row.get(1)?,
                    category: row.get(2)?,
                    expires_at: row.get(3)?,
                    exact_host: row.get::<_, i64>(4)? != 0,
                    can_block: row.get::<_, i64>(5)? != 0,
                },
            ))
        })?;
        for row in rows {
            let (kind, result) = row?;
            if let Some(kind) = SyncedAiKind::parse(&kind) {
                out.entry(kind).or_default().push(result);
            }
        }
        Ok(out)
    }

    /// Drop every synced AI result (a promoted backup, or HA turned off).
    pub fn clear_synced_ai_results(&self) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute("DELETE FROM ha_ai_results", [])?;
            Ok(())
        })
    }
}

// ---- Zone extras ---------------------------------------------------------
//
// A zone transfer carries DNS records only. Three things the primary keeps
// beside its records are not DNS data, so the backup's copy of a zone would
// lose them: a record's health check, its load-balancing weight and its
// failover priority (A/AAAA), and the zone's aliases. The snapshot carries
// them keyed by what the backup can match (zone, owner name, type, content),
// since the backup's transferred records have ids of their own. They are
// matched to the backup's secondary zones each time they are read, so a
// transfer that rewrites a zone's records loses nothing.

/// One extra the primary keeps beside a zone's records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneExtra {
    /// The zone (lowercase, no trailing dot).
    pub zone: String,
    /// `record` (a record's priority, weight or health check) or `alias`.
    pub kind: String,
    /// The record's owner name; for an alias, the alias itself.
    pub name: String,
    #[serde(default)]
    pub rtype: String,
    #[serde(default)]
    pub content: String,
    /// A/AAAA failover priority (lower is preferred).
    #[serde(default)]
    pub priority: u16,
    /// Load-balancing weight (0: none).
    #[serde(default)]
    pub weight: u32,
    #[serde(default)]
    pub check: Option<ZoneExtraCheck>,
}

/// A record's health check, without the primary's record id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneExtraCheck {
    pub kind: String,
    pub port: u16,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
    pub interval_secs: u32,
}

/// The synced extras matched to this node's own records and zones.
#[derive(Debug, Default)]
pub struct ServedZoneExtras {
    /// Weight by record id.
    pub weights: std::collections::HashMap<String, u32>,
    /// Failover priority by record id.
    pub priorities: std::collections::HashMap<String, u16>,
    /// Health checks, with the record they check.
    pub checks: Vec<(crate::model::HealthCheck, crate::model::Record)>,
    pub aliases: Vec<crate::model::ZoneAlias>,
}

impl ServedZoneExtras {
    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
            && self.priorities.is_empty()
            && self.checks.is_empty()
            && self.aliases.is_empty()
    }
}

const ZONE_EXTRAS_TABLE: &str = "CREATE TABLE IF NOT EXISTS ha_zone_extras (
    extra TEXT NOT NULL
)";

/// A record's content in one canonical form, so the primary's typed-in
/// content and the backup's transferred content compare equal (`192.0.2.1`
/// either way, `www.example.com` and `www.example.com.` alike).
fn canonical_content(rtype: &str, content: &str) -> String {
    let parsed = rtype
        .parse::<hickory_proto::rr::RecordType>()
        .ok()
        .and_then(|t| hickory_proto::rr::RData::try_from_str(t, content.trim()).ok());
    let text = match parsed {
        Some(rdata) => rdata.to_string(),
        None => content.trim().to_string(),
    };
    // Names inside the data compare the same with or without their final dot.
    text.split_whitespace()
        .map(|part| part.trim_end_matches('.').to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ")
}

fn record_key(name: &str, rtype: &str, content: &str) -> (String, String, String) {
    (
        crate::store::normalize_fqdn(name),
        rtype.to_ascii_uppercase(),
        canonical_content(rtype, content),
    )
}

impl ZoneStore {
    /// The primary's extras for its own (not secondary) zones, sorted, for
    /// the snapshot.
    pub fn export_zone_extras(&self) -> Result<Vec<ZoneExtra>> {
        let conn = self.read_conn()?;
        let mut out = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT z.name, r.name, r.rtype, r.content, r.priority,
                        COALESCE(w.weight, 0),
                        h.kind, h.port, h.path, h.host, h.interval_secs
                 FROM records r
                 JOIN zones z ON z.id = r.zone_id
                 LEFT JOIN record_weights w ON w.record_id = r.id
                 LEFT JOIN health_checks h ON h.record_id = r.id
                 WHERE r.disabled = 0
                   AND z.id NOT IN (SELECT zone_id FROM secondary_zones)
                   AND (w.record_id IS NOT NULL OR h.record_id IS NOT NULL
                        OR (r.rtype IN ('A', 'AAAA') AND r.priority != 0))",
            )?;
            let rows = stmt.query_map([], |row| {
                let check = match row.get::<_, Option<String>>(6)? {
                    Some(kind) => Some(ZoneExtraCheck {
                        kind,
                        port: row.get(7)?,
                        path: row.get(8)?,
                        host: row.get(9)?,
                        interval_secs: row.get(10)?,
                    }),
                    None => None,
                };
                Ok(ZoneExtra {
                    zone: crate::store::normalize_fqdn(&row.get::<_, String>(0)?),
                    kind: "record".to_string(),
                    name: crate::store::normalize_fqdn(&row.get::<_, String>(1)?),
                    rtype: row.get(2)?,
                    content: row.get(3)?,
                    priority: row.get(4)?,
                    weight: row.get(5)?,
                    check,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        {
            let mut stmt = conn.prepare(
                "SELECT z.name, a.name FROM zone_aliases a JOIN zones z ON z.id = a.zone_id
                 WHERE z.id NOT IN (SELECT zone_id FROM secondary_zones)",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(ZoneExtra {
                    zone: crate::store::normalize_fqdn(&row.get::<_, String>(0)?),
                    kind: "alias".to_string(),
                    name: crate::store::normalize_fqdn(&row.get::<_, String>(1)?),
                    rtype: String::new(),
                    content: String::new(),
                    priority: 0,
                    weight: 0,
                    check: None,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        out.sort_by(|a, b| {
            (&a.zone, &a.kind, &a.name, &a.rtype, &a.content)
                .cmp(&(&b.zone, &b.kind, &b.name, &b.rtype, &b.content))
        });
        Ok(out)
    }

    /// Replace the extras synced from the primary.
    pub fn replace_synced_zone_extras(&self, extras: &[ZoneExtra]) -> Result<()> {
        self.ha_transaction(|tx| tx.replace_synced_zone_extras(extras))
    }

    /// The extras synced from the primary, as stored.
    pub fn synced_zone_extras(&self) -> Result<Vec<ZoneExtra>> {
        HaWrite(&*self.read_conn()?).synced_zone_extras()
    }

    /// The synced extras matched to this node's secondary zones: a record
    /// extra applies to every record of that zone with the same owner name,
    /// type and content; an alias to the zone of that name. A zone this
    /// node hosts itself (not as a secondary) is never touched.
    pub fn served_zone_extras(&self) -> Result<ServedZoneExtras> {
        let extras = self.synced_zone_extras()?;
        let mut served = ServedZoneExtras::default();
        if extras.is_empty() {
            return Ok(served);
        }
        let conn = self.read_conn()?;
        let mut zones: std::collections::HashMap<String, String> = Default::default();
        {
            let mut stmt = conn.prepare(
                "SELECT z.id, z.name FROM zones z JOIN secondary_zones s ON s.zone_id = z.id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (id, name) = row?;
                zones.insert(crate::store::normalize_fqdn(&name), id);
            }
        }
        let mut wanted: std::collections::HashMap<(String, (String, String, String)), &ZoneExtra> =
            Default::default();
        for extra in &extras {
            let Some(zone_id) = zones.get(&extra.zone) else {
                continue;
            };
            match extra.kind.as_str() {
                "alias" => served.aliases.push(crate::model::ZoneAlias {
                    name: extra.name.clone(),
                    zone_id: zone_id.clone(),
                    created_at: String::new(),
                }),
                "record" => {
                    wanted.insert(
                        (
                            zone_id.clone(),
                            record_key(&extra.name, &extra.rtype, &extra.content),
                        ),
                        extra,
                    );
                }
                _ => {}
            }
        }
        if wanted.is_empty() {
            return Ok(served);
        }
        let zone_ids: BTreeSet<&String> = wanted.keys().map(|(z, _)| z).collect();
        let mut stmt = conn.prepare(
            "SELECT id, zone_id, name, rtype, content, ttl, priority, disabled,
                    last_modified_at, last_used_at
             FROM records WHERE zone_id = ?1 AND disabled = 0",
        )?;
        for zone_id in zone_ids {
            let rows = stmt.query_map([zone_id], |row| {
                Ok(crate::model::Record {
                    id: row.get(0)?,
                    zone_id: row.get(1)?,
                    name: row.get(2)?,
                    rtype: row.get(3)?,
                    content: row.get(4)?,
                    ttl: row.get(5)?,
                    priority: row.get(6)?,
                    disabled: row.get::<_, i64>(7)? != 0,
                    last_modified_at: row.get(8)?,
                    last_used_at: row.get(9)?,
                })
            })?;
            for row in rows {
                let mut record = row?;
                let key = (
                    zone_id.clone(),
                    record_key(&record.name, &record.rtype, &record.content),
                );
                let Some(extra) = wanted.get(&key) else {
                    continue;
                };
                let address = matches!(record.rtype.as_str(), "A" | "AAAA");
                if address && extra.priority != 0 {
                    served.priorities.insert(record.id.clone(), extra.priority);
                    record.priority = extra.priority;
                }
                if address && extra.weight != 0 {
                    served.weights.insert(record.id.clone(), extra.weight);
                }
                if let (true, Some(check)) = (address, &extra.check) {
                    served.checks.push((
                        crate::model::HealthCheck {
                            record_id: record.id.clone(),
                            kind: check.kind.clone(),
                            port: check.port,
                            path: check.path.clone(),
                            host: check.host.clone(),
                            interval_secs: check.interval_secs,
                        },
                        record,
                    ));
                }
            }
        }
        Ok(served)
    }

    /// Health checks this node runs: its own, then those synced from the
    /// primary for its secondary zones.
    pub fn served_health_checks(
        &self,
    ) -> Result<Vec<(crate::model::HealthCheck, crate::model::Record)>> {
        let mut checks = self.list_health_checks()?;
        checks.extend(self.served_zone_extras()?.checks);
        Ok(checks)
    }
    /// A promoted backup takes over the zones a consumed catalog copied from
    /// the old primary. An unsigned copy becomes this node's own zone, with
    /// the weights, failover priorities, health checks and aliases synced for
    /// it, so it can be edited and published to a new backup. A signed copy
    /// is kept as transferred (this node has no keys to sign it again), but
    /// refreshes from no one. Either way the zone leaves the catalog, so
    /// dropping the catalog does not delete it. One transaction.
    pub fn adopt_catalog_zones(&self, catalog: &str) -> Result<AdoptedZones> {
        let catalog = crate::store::normalize_fqdn(catalog);
        // Matched while the zones are still secondaries.
        let extras = self.served_zone_extras()?;
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let members: Vec<(String, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT z.id, z.name FROM catalog_members m
                     JOIN zones z ON z.id = m.zone_id
                     JOIN secondary_zones s ON s.zone_id = z.id
                     WHERE lower(rtrim(m.catalog, '.')) = ?1
                     ORDER BY z.name",
                )?;
                let rows = stmt.query_map([&catalog], |row| Ok((row.get(0)?, row.get(1)?)))?;
                rows.collect::<std::result::Result<_, _>>()?
            };
            let mut adopted = AdoptedZones::default();
            for (zone_id, name) in members {
                let wire: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT records FROM zone_transfers WHERE zone_id = ?1",
                        [&zone_id],
                        |row| row.get(0),
                    )
                    .optional()?;
                let signed = match &wire {
                    Some(wire) => crate::catalog::decode_transfer(wire)?.iter().any(|r| {
                        matches!(
                            r.record_type(),
                            hickory_proto::rr::RecordType::DNSKEY
                                | hickory_proto::rr::RecordType::RRSIG
                        )
                    }),
                    None => false,
                };
                tx.execute("DELETE FROM catalog_members WHERE zone_id = ?1", [&zone_id])?;
                if signed {
                    tx.execute(
                        "UPDATE secondary_zones SET masters = '[]' WHERE zone_id = ?1",
                        [&zone_id],
                    )?;
                    adopted.signed.push(name);
                    continue;
                }
                for (record_id, weight) in &extras.weights {
                    tx.execute(
                        "INSERT INTO record_weights (record_id, weight)
                         SELECT id, ?2 FROM records WHERE id = ?1 AND zone_id = ?3
                         ON CONFLICT(record_id) DO UPDATE SET weight = excluded.weight",
                        params![record_id, weight, zone_id],
                    )?;
                }
                for (record_id, priority) in &extras.priorities {
                    tx.execute(
                        "UPDATE records SET priority = ?2 WHERE id = ?1 AND zone_id = ?3",
                        params![record_id, priority, zone_id],
                    )?;
                }
                for (check, record) in &extras.checks {
                    if record.zone_id != zone_id {
                        continue;
                    }
                    tx.execute(
                        "INSERT INTO health_checks (record_id, kind, port, path, host, interval_secs)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                         ON CONFLICT(record_id) DO UPDATE SET kind = excluded.kind,
                            port = excluded.port, path = excluded.path,
                            host = excluded.host, interval_secs = excluded.interval_secs",
                        params![
                            check.record_id,
                            check.kind,
                            check.port,
                            check.path,
                            check.host,
                            check.interval_secs
                        ],
                    )?;
                }
                for alias in extras.aliases.iter().filter(|a| a.zone_id == zone_id) {
                    tx.execute(
                        "INSERT OR IGNORE INTO zone_aliases (name, zone_id, created_at)
                         VALUES (?1, ?2, ?3)",
                        params![alias.name, zone_id, chrono::Utc::now().to_rfc3339()],
                    )?;
                }
                tx.execute("DELETE FROM zone_transfers WHERE zone_id = ?1", [&zone_id])?;
                tx.execute("DELETE FROM secondary_zones WHERE zone_id = ?1", [&zone_id])?;
                adopted.adopted.push(name);
            }
            tx.commit()?;
            Ok(adopted)
        })
    }

    /// Secondary zones that refresh from no one: signed copies a promoted
    /// backup kept as the old primary signed them.
    pub fn orphaned_secondaries(&self) -> Result<Vec<String>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT z.name FROM secondary_zones s JOIN zones z ON z.id = s.zone_id
             WHERE s.masters = '[]' ORDER BY z.name",
        )?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }
}

/// What [`ZoneStore::adopt_catalog_zones`] did, by zone name.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct AdoptedZones {
    /// Now this node's own zones.
    pub adopted: Vec<String>,
    /// Kept as signed by the old primary; read-only, refreshed by no one.
    pub signed: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConsoleUserInput;
    use daygle_dns_core::config::Role;

    #[test]
    fn zone_extras_match_copied_records_only() {
        use crate::model::{HealthCheck, RecordInput, ZoneInput};
        let dir = tempfile::tempdir().unwrap();
        let primary = ZoneStore::open(&dir.path().join("p.db").to_string_lossy()).unwrap();
        let zone = primary
            .create_zone(&ZoneInput {
                name: "Ex.Test".to_string(),
                ..Default::default()
            })
            .unwrap();
        let add = |store: &ZoneStore,
                   zone_id: &str,
                   name: &str,
                   rtype: &str,
                   content: &str,
                   priority: u16| {
            store
                .upsert_record(
                    zone_id,
                    &RecordInput {
                        name: name.to_string(),
                        rtype: rtype.to_string(),
                        content: content.to_string(),
                        ttl: 60,
                        priority,
                        disabled: false,
                    },
                )
                .unwrap()
        };
        let a = add(&primary, &zone.id, "www", "A", "192.0.2.1", 5);
        add(&primary, &zone.id, "plain", "A", "192.0.2.9", 0);
        primary
            .set_record_weight(&a.id, 7, &crate::store::any)
            .unwrap();
        primary
            .set_health_check(
                &HealthCheck {
                    record_id: a.id.clone(),
                    kind: "tcp".into(),
                    port: 80,
                    path: String::new(),
                    host: String::new(),
                    interval_secs: 10,
                },
                &crate::store::any,
            )
            .unwrap();
        primary
            .set_zone_aliases(&zone.id, &["alias.test".to_string()], &crate::store::any)
            .unwrap();
        let extras = primary.export_zone_extras().unwrap();
        // The plain record has nothing beside it: not sent.
        assert_eq!(extras.len(), 2, "{extras:?}");
        assert_eq!(extras[0].kind, "alias");
        assert_eq!(extras[1].zone, "ex.test");
        assert_eq!((extras[1].priority, extras[1].weight), (5, 7));

        // The backup: a copied (secondary) zone with the same record, and
        // a zone of its own with the same name inside another.
        let backup = ZoneStore::open(&dir.path().join("b.db").to_string_lossy()).unwrap();
        let copied = backup
            .create_zone(&ZoneInput {
                name: "ex.test".to_string(),
                ..Default::default()
            })
            .unwrap();
        backup
            .set_secondary(&copied.id, &["192.0.2.53".to_string()], 60)
            .unwrap();
        let copy = add(&backup, &copied.id, "WWW.ex.test", "A", "192.0.2.1", 0);
        backup.replace_synced_zone_extras(&extras).unwrap();
        let served = backup.served_zone_extras().unwrap();
        assert_eq!(served.weights.get(&copy.id), Some(&7));
        assert_eq!(served.priorities.get(&copy.id), Some(&5));
        assert_eq!(served.checks.len(), 1);
        assert_eq!(served.checks[0].0.record_id, copy.id);
        assert_eq!(served.checks[0].1.priority, 5);
        assert_eq!(served.aliases.len(), 1);
        assert_eq!(served.aliases[0].zone_id, copied.id);
        assert_eq!(backup.served_health_checks().unwrap().len(), 1);
        // The backup's own lists are its own.
        assert!(backup.list_record_weights().unwrap().is_empty());
        assert!(backup.list_zone_aliases().unwrap().is_empty());

        // A zone the node hosts itself is never touched.
        let own = ZoneStore::open(&dir.path().join("o.db").to_string_lossy()).unwrap();
        let hosted = own
            .create_zone(&ZoneInput {
                name: "ex.test".to_string(),
                ..Default::default()
            })
            .unwrap();
        add(&own, &hosted.id, "www", "A", "192.0.2.1", 0);
        own.replace_synced_zone_extras(&extras).unwrap();
        assert!(own.served_zone_extras().unwrap().is_empty());
    }

    #[test]
    fn content_compares_in_canonical_form() {
        assert_eq!(
            canonical_content("CNAME", "Target.Example.com"),
            canonical_content("CNAME", "target.example.com.")
        );
        assert_eq!(
            canonical_content("AAAA", "2001:db8::1"),
            canonical_content("AAAA", "2001:0db8:0:0::1")
        );
    }

    fn user(store: &ZoneStore, name: &str, hash: &str) {
        store
            .create_console_user(
                name,
                &ConsoleUserInput {
                    password_hash: hash.into(),
                    role: Role::Admin,
                    enabled: true,
                    ..ConsoleUserInput::default()
                },
            )
            .unwrap();
    }

    #[test]
    fn tables_round_trip_and_keep_local_columns() {
        let primary = ZoneStore::open(":memory:").unwrap();
        let backup = ZoneStore::open(":memory:").unwrap();
        user(&primary, "alice", "h1");
        user(&primary, "bob", "h2");
        user(&backup, "alice", "old");
        user(&backup, "mallory", "x");
        backup
            .with_conn(|c| {
                c.execute(
                    "UPDATE console_users SET last_login_at = 'local' WHERE username = 'alice'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let rows = primary.export_sync_table("console_users").unwrap();
        assert!(rows.iter().all(|r| !r.contains_key("last_login_at")));
        let changed = backup
            .import_sync_tables(&[("console_users".into(), rows.clone())])
            .unwrap();
        assert_eq!(changed, ["console_users"]);
        assert_eq!(backup.export_sync_table("console_users").unwrap(), rows);
        assert!(backup.get_console_user("mallory").unwrap().is_none());
        assert_eq!(
            backup
                .get_console_user("alice")
                .unwrap()
                .unwrap()
                .password_hash,
            "h1"
        );
        let local: Option<String> = backup
            .with_conn(|c| {
                Ok(c.query_row(
                    "SELECT last_login_at FROM console_users WHERE username = 'alice'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(local.as_deref(), Some("local"));
        // Unchanged: nothing written.
        assert!(backup
            .import_sync_tables(&[("console_users".into(), rows)])
            .unwrap()
            .is_empty());
    }

    /// Two rows that swapped a unique value on the primary are copied, not
    /// refused as a duplicate on every sync.
    #[test]
    fn rows_that_swapped_unique_names_are_synced() {
        let table = "split_horizon_networks";
        let store = ZoneStore::open(":memory:").unwrap();
        for name in ["lan", "guests"] {
            store
                .upsert_split_horizon_network(&crate::model::SplitHorizonNetworkInput {
                    name: name.to_string(),
                    cidrs: vec!["10.0.0.0/8".to_string()],
                })
                .unwrap();
        }
        let mut rows = store.export_sync_table(table).unwrap();
        let names = [rows[1]["name"].clone(), rows[0]["name"].clone()];
        for (row, name) in rows.iter_mut().zip(names) {
            row.insert("name".to_string(), name);
        }
        assert_eq!(
            store
                .import_sync_tables(&[(table.into(), rows.clone())])
                .unwrap(),
            [table]
        );
        assert_eq!(store.export_sync_table(table).unwrap(), rows);
    }

    #[test]
    fn unknown_tables_and_columns() {
        let store = ZoneStore::open(":memory:").unwrap();
        assert!(store
            .import_sync_tables(&[("zones".into(), vec![])])
            .is_err());
        assert!(store.export_sync_table("audit_log").is_err());
        let mut row = SyncRow::new();
        row.insert("client".into(), serde_json::json!("aa:bb:cc:dd:ee:ff"));
        row.insert("name".into(), serde_json::json!("laptop"));
        row.insert("updated_at".into(), serde_json::json!("now"));
        row.insert("drop table".into(), serde_json::json!("ignored"));
        store
            .import_sync_tables(&[("device_names".into(), vec![row])])
            .unwrap();
        let rows = store.export_sync_table("device_names").unwrap();
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].contains_key("drop table"));
    }

    #[test]
    fn ai_results() {
        let store = ZoneStore::open(":memory:").unwrap();
        let r = |d: &str| SyncedAiResult {
            domain: d.into(),
            category: "malware".into(),
            expires_at: 10,
            exact_host: false,
            can_block: true,
        };
        store
            .replace_synced_ai_results(SyncedAiKind::Threat, &[r("a.test"), r("b.test")])
            .unwrap();
        store
            .replace_synced_ai_results(SyncedAiKind::Threat, &[r("c.test")])
            .unwrap();
        let all = store.synced_ai_results().unwrap();
        assert_eq!(all[&SyncedAiKind::Threat], vec![r("c.test")]);
        store
            .with_conn(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER fail_labels BEFORE INSERT ON ha_ai_results
                WHEN NEW.kind = 'label' BEGIN SELECT RAISE(ABORT, 'failed label'); END;",
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store
            .replace_synced_ai_batch(&[
                (SyncedAiKind::Threat, &[r("new.test")]),
                (SyncedAiKind::Label, &[r("label.test")]),
            ])
            .is_err());
        assert_eq!(store.synced_ai_results().unwrap(), all);
        store.clear_synced_ai_results().unwrap();
        assert!(store.synced_ai_results().unwrap().is_empty());
    }

    #[test]
    fn health_check_zone_reads_primaries_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let path = path.to_str().unwrap();
        let store = ZoneStore::open(path).unwrap();
        assert_eq!(health_check_zone(path).unwrap(), None);
        store
            .create_zone(&crate::model::ZoneInput {
                name: "b.test".into(),
                ..Default::default()
            })
            .unwrap();
        store
            .create_zone(&crate::model::ZoneInput {
                name: "a.test".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(health_check_zone(path).unwrap().as_deref(), Some("a.test"));
    }

    #[test]
    fn a_backup_checks_a_transferred_secondary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let path = path.to_str().unwrap();
        let store = ZoneStore::open(path).unwrap();
        let empty = store
            .create_zone(&crate::model::ZoneInput {
                name: "a.test".into(),
                ..Default::default()
            })
            .unwrap();
        store
            .set_secondary(&empty.id, &["192.0.2.1".to_string()], 300)
            .unwrap();
        // Not transferred yet: nothing to ask for.
        assert_eq!(health_check_zone(path).unwrap(), None);
        let loaded = store
            .create_zone(&crate::model::ZoneInput {
                name: "b.test".into(),
                ..Default::default()
            })
            .unwrap();
        store
            .set_secondary(&loaded.id, &["192.0.2.1".to_string()], 300)
            .unwrap();
        store.touch_secondary(&loaded.id).unwrap();
        assert_eq!(health_check_zone(path).unwrap().as_deref(), Some("b.test"));
        // A zone of its own still comes first.
        store
            .create_zone(&crate::model::ZoneInput {
                name: "z.test".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(health_check_zone(path).unwrap().as_deref(), Some("z.test"));
    }

    #[test]
    fn a_promoted_backup_adopts_unsigned_copies_and_keeps_signed_ones() {
        use crate::model::{RecordInput, ZoneInput};
        use hickory_proto::rr::{rdata::A, Name, RData, Record};
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::open(&dir.path().join("b.db").to_string_lossy()).unwrap();
        let catalog = "catalog.ha.invalid";
        let copy = |name: &str, signed: bool| {
            let zone = store
                .create_zone(&ZoneInput {
                    name: name.to_string(),
                    ..Default::default()
                })
                .unwrap();
            store
                .set_secondary(&zone.id, &["192.0.2.53".to_string()], 60)
                .unwrap();
            store
                .add_catalog_member(&zone.id, "Catalog.HA.invalid.")
                .unwrap();
            let record = store
                .upsert_record(
                    &zone.id,
                    &RecordInput {
                        name: "www".to_string(),
                        rtype: "A".to_string(),
                        content: "192.0.2.1".to_string(),
                        ttl: 60,
                        priority: 0,
                        disabled: false,
                    },
                )
                .unwrap();
            let origin = Name::from_ascii(format!("{name}.")).unwrap();
            let mut wire = vec![Record::from_rdata(
                origin.prepend_label("www").unwrap(),
                60,
                RData::A(A::new(192, 0, 2, 1)),
            )];
            if signed {
                let (algorithm, der) = crate::catalog::generate_signing_key("ED25519").unwrap();
                wire.push(
                    crate::catalog::build_dnskey_record(&origin, algorithm, &der, 60).unwrap(),
                );
            }
            store
                .set_transfer_data(&zone.id, &crate::catalog::encode_transfer(&wire).unwrap())
                .unwrap();
            store.touch_secondary(&zone.id).unwrap();
            (zone, record)
        };
        let (plain, plain_www) = copy("ex.test", false);
        let (signed, _) = copy("signed.test", true);
        // Another catalog's copy is left alone.
        let other = store
            .create_zone(&ZoneInput {
                name: "other.test".to_string(),
                ..Default::default()
            })
            .unwrap();
        store
            .set_secondary(&other.id, &["192.0.2.99".to_string()], 60)
            .unwrap();
        store
            .add_catalog_member(&other.id, "elsewhere.test")
            .unwrap();
        let extra = |zone: &str, kind: &str, name: &str| ZoneExtra {
            zone: zone.to_string(),
            kind: kind.to_string(),
            name: name.to_string(),
            rtype: if kind == "record" {
                "A".into()
            } else {
                String::new()
            },
            content: if kind == "record" {
                "192.0.2.1".into()
            } else {
                String::new()
            },
            priority: if kind == "record" { 5 } else { 0 },
            weight: if kind == "record" { 7 } else { 0 },
            check: (kind == "record").then(|| ZoneExtraCheck {
                kind: "tcp".into(),
                port: 80,
                path: String::new(),
                host: String::new(),
                interval_secs: 10,
            }),
        };
        store
            .replace_synced_zone_extras(&[
                extra("ex.test", "alias", "alias.test"),
                extra("ex.test", "record", "www.ex.test"),
                extra("signed.test", "record", "www.signed.test"),
            ])
            .unwrap();

        let adopted = store.adopt_catalog_zones(catalog).unwrap();
        assert_eq!(adopted.adopted, vec!["ex.test".to_string()]);
        assert_eq!(adopted.signed, vec!["signed.test".to_string()]);

        // The unsigned copy is this node's own zone, extras included.
        assert!(!store.is_secondary_zone(&plain.id).unwrap());
        assert!(store.transfer_data(&plain.id).unwrap().is_none());
        assert_eq!(
            store.list_record_weights().unwrap().get(&plain_www.id),
            Some(&7)
        );
        let checks = store.list_health_checks().unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].0.record_id, plain_www.id);
        assert_eq!(checks[0].1.priority, 5);
        let aliases = store.list_zone_aliases().unwrap();
        assert_eq!(aliases.len(), 1);
        assert_eq!(
            (aliases[0].name.as_str(), aliases[0].zone_id.as_str()),
            ("alias.test", plain.id.as_str())
        );
        // Its extras now go to a new backup with the snapshot.
        assert_eq!(store.export_zone_extras().unwrap().len(), 2);

        // The signed copy is still served as transferred, from no master,
        // and keeps the synced extras.
        assert!(store.is_secondary_zone(&signed.id).unwrap());
        assert!(store.transfer_data(&signed.id).unwrap().is_some());
        assert_eq!(
            store.orphaned_secondaries().unwrap(),
            vec!["signed.test".to_string()]
        );
        assert_eq!(store.served_zone_extras().unwrap().weights.len(), 1);

        // Neither belongs to the catalog any more; the other catalog's does.
        let members = store.catalog_members().unwrap();
        assert_eq!(members.len(), 1);
        assert!(members.contains_key(&other.id));
    }
}
