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
/// zone that has completed a transfer. Read with a read-only connection: the health check runs every two seconds
/// and must never write to, migrate or lock the live database.
pub fn health_check_zone(path: &str) -> Result<Option<String>> {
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
    Ok(name)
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
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut changed = Vec::new();
            // Deletes run children first, so a removed user takes its
            // tokens and two-factor row with it before they are compared.
            let mut current: BTreeMap<&str, Vec<SyncRow>> = BTreeMap::new();
            for (table, _) in &ordered {
                current.insert(table.name, export_rows(&tx, table)?);
            }
            ordered.retain(|(table, rows)| current.get(table.name) != Some(rows));
            for (table, rows) in ordered.iter().rev() {
                let cols = columns(&tx, table.name)?;
                let pks: Vec<&String> = cols.iter().filter(|(_, pk)| *pk).map(|(n, _)| n).collect();
                if pks.is_empty() {
                    tx.execute(&format!("DELETE FROM \"{}\"", table.name), [])?;
                    continue;
                }
                let keep: BTreeSet<Vec<String>> = rows
                    .iter()
                    .map(|row| pks.iter().map(|pk| row.get(*pk).map(|v| v.to_string()).unwrap_or_default()).collect())
                    .collect();
                let existing = export_rows(&tx, table)?;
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
                let cols = columns(&tx, table.name)?;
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
            tx.commit()?;
            Ok(changed)
        })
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
        self.with_conn(|conn| {
            conn.execute(AI_RESULTS_TABLE, [])?;
            let tx = conn.unchecked_transaction()?;
            tx.execute("DELETE FROM ha_ai_results WHERE kind = ?1", [kind.as_str()])?;
            {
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
            tx.commit()?;
            Ok(())
        })
    }

    /// Every synced AI result, by kind (expired ones included: the reader
    /// checks expiry per query).
    pub fn synced_ai_results(&self) -> Result<BTreeMap<SyncedAiKind, Vec<SyncedAiResult>>> {
        self.with_conn(|conn| {
            conn.execute(AI_RESULTS_TABLE, [])?;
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
        })
    }

    /// Drop every synced AI result (a promoted backup, or HA turned off).
    pub fn clear_synced_ai_results(&self) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(AI_RESULTS_TABLE, [])?;
            conn.execute("DELETE FROM ha_ai_results", [])?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConsoleUserInput;
    use daygle_dns_core::config::Role;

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
}
