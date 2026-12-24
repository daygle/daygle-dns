//! SQLite-backed zone and record storage.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{Timelike, Utc};
use hickory_proto::rr::{RData, RecordType};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{
    DynamicUpdate, MoveDirection, Record, RecordInput, RecordState, SigningKeyRecord, SoaEdit,
    SplitHorizonEntry, SplitHorizonEntryInput, SplitHorizonNetwork, SplitHorizonNetworkInput,
    SplitHorizonRecord, Zone, ZoneInput, ZoneState,
};
use crate::validate_name;
use daygle_dns_core::blocking::{
    BlockingGroup, BlockingGroupInput, DEFAULT_GROUP_ID, DEFAULT_GROUP_NAME,
};
use daygle_dns_core::config::{AiMode, DisplaySettings, Role};
use daygle_dns_core::error::{DaygleError, Result};

/// How a record that breaks the zone's rules is handled when it is added:
/// a second SOA, or data next to a CNAME (RFC 1034 §3.6.2, RFC 2181 §10.1:
/// a CNAME's owner has no other data, and at most one CNAME).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddMode {
    /// Refuse it, saying why: someone is adding it (the console, a zone
    /// import) and should know.
    Strict,
    /// Leave it out: RFC 2136 says an update ignores such records, and data
    /// from elsewhere (a master's transfer, a zone file read at start-up)
    /// should not be lost whole because of one record.
    Lenient,
}

/// What adding one record did.
enum Added {
    /// Stored.
    Inserted(Record),
    /// An identical enabled record was already there (adding is idempotent,
    /// as RFC 2136 §3.4.2.2 requires of updates); nothing changed.
    Exists(Record),
    /// Left out under [`AddMode::Lenient`].
    Skipped,
}

/// Record data of type `rtype` in canonical wire form (RFC 4034 §6.2: the
/// names in it lowercased), which is what is served; `None` when it does not
/// parse.
fn canonical_rdata(rtype: &str, content: &str) -> Option<Vec<u8>> {
    use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
    let rr_type: RecordType = rtype.parse().ok()?;
    let rdata = RData::try_from_str(rr_type, content.trim()).ok()?;
    let mut bytes = Vec::new();
    let mut encoder = BinEncoder::new(&mut bytes);
    encoder.set_canonical_form(true);
    rdata.emit(&mut encoder).ok()?;
    Some(bytes)
}

/// Whether two stored contents of type `rtype` are the same record data:
/// `2001:DB8::1` and `2001:db8::1`, or a name with and without its root dot.
/// Compared as text when either does not parse.
pub(crate) fn same_rdata(rtype: &str, a: &str, b: &str) -> bool {
    match (canonical_rdata(rtype, a), canonical_rdata(rtype, b)) {
        (Some(a), Some(b)) => a == b,
        _ => a.trim() == b.trim(),
    }
}

/// The highest load-balancing weight a record can have.
pub const MAX_RECORD_WEIGHT: u32 = 10_000;

/// Every zone paired with its records and signing keys, as consumed by the
/// catalog builder.
pub type CatalogData = Vec<(Zone, Vec<Record>, Vec<SigningKeyRecord>)>;

/// One step of a zone's change journal: the records removed and added
/// between two consecutive SOA serials, for IXFR (RFC 1995).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ZoneDelta {
    pub from_serial: u32,
    pub to_serial: u32,
    pub deleted: Vec<Record>,
    pub added: Vec<Record>,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS zones (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    primary_ns     TEXT NOT NULL,
    admin_mailbox  TEXT NOT NULL,
    serial         INTEGER NOT NULL DEFAULT 1,
    refresh        INTEGER NOT NULL DEFAULT 3600,
    retry          INTEGER NOT NULL DEFAULT 600,
    expire         INTEGER NOT NULL DEFAULT 86400,
    minimum        INTEGER NOT NULL DEFAULT 3600,
    created_at     TEXT NOT NULL,
    enabled        INTEGER NOT NULL DEFAULT 1,
    last_modified_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS records (
    id       TEXT PRIMARY KEY,
    zone_id  TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    name     TEXT NOT NULL,
    rtype    TEXT NOT NULL,
    content  TEXT NOT NULL,
    ttl      INTEGER NOT NULL DEFAULT 3600,
    priority INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    last_modified_at TEXT NOT NULL DEFAULT '',
    last_used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_records_zone ON records(zone_id);
CREATE INDEX IF NOT EXISTS idx_records_name ON records(name);

CREATE TABLE IF NOT EXISTS dnssec_keys (
    id         TEXT PRIMARY KEY,
    zone_id    TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    algorithm  INTEGER NOT NULL,
    key_der    BLOB NOT NULL,
    state      TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    retired_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_dnssec_keys_zone ON dnssec_keys(zone_id);

-- Health checks on A/AAAA records (no foreign key: editing a record
-- re-inserts its row, which must not drop the check; orphans are cleared at
-- start-up and ignored when read).
CREATE TABLE IF NOT EXISTS health_checks (
    record_id      TEXT PRIMARY KEY,
    kind           TEXT NOT NULL,
    port           INTEGER NOT NULL,
    path           TEXT NOT NULL DEFAULT '',
    host           TEXT NOT NULL DEFAULT '',
    interval_secs  INTEGER NOT NULL DEFAULT 30
);

-- Load-balancing weights on A/AAAA records (no foreign key, like
-- health_checks: editing a record re-inserts its row).
CREATE TABLE IF NOT EXISTS record_weights (
    record_id  TEXT PRIMARY KEY,
    weight     INTEGER NOT NULL
);

-- Other names a zone is served under (zone aliases).
CREATE TABLE IF NOT EXISTS zone_aliases (
    name       TEXT PRIMARY KEY,
    zone_id    TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);

-- Zones added by a consumed catalog zone (RFC 9432), and which catalog.
CREATE TABLE IF NOT EXISTS catalog_members (
    zone_id  TEXT PRIMARY KEY REFERENCES zones(id) ON DELETE CASCADE,
    catalog  TEXT NOT NULL
);

-- The published catalog zone's serial, and a digest of the member list it
-- was last bumped for.
CREATE TABLE IF NOT EXISTS catalog_state (
    name    TEXT PRIMARY KEY,
    digest  TEXT NOT NULL,
    serial  INTEGER NOT NULL
);

-- How a signed zone proves names and types do not exist (NSEC or NSEC3).
CREATE TABLE IF NOT EXISTS zone_dnssec (
    zone_id  TEXT PRIMARY KEY REFERENCES zones(id) ON DELETE CASCADE,
    nsec3    INTEGER NOT NULL DEFAULT 0
);

-- A secondary zone's records exactly as its master last transferred them
-- (wire format), signatures included, so the zone is served unaltered.
CREATE TABLE IF NOT EXISTS zone_transfers (
    zone_id  TEXT PRIMARY KEY REFERENCES zones(id) ON DELETE CASCADE,
    records  BLOB NOT NULL
);

-- Recent zone changes, so IXFR can answer with real difference sequences
-- (RFC 1995) instead of the whole zone. Deleted and added records are JSON
-- arrays of record rows; the newest configured number of changes are kept.
CREATE TABLE IF NOT EXISTS zone_changes (
    zone_id     TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    from_serial INTEGER NOT NULL,
    to_serial   INTEGER NOT NULL,
    deleted     TEXT NOT NULL,
    added       TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (zone_id, to_serial)
);

CREATE TABLE IF NOT EXISTS secondary_zones (
    zone_id      TEXT PRIMARY KEY REFERENCES zones(id) ON DELETE CASCADE,
    masters      TEXT NOT NULL,
    refresh_secs INTEGER NOT NULL DEFAULT 3600,
    last_transfer TEXT
);

CREATE TABLE IF NOT EXISTS split_horizon_networks (
    id    TEXT PRIMARY KEY,
    name  TEXT NOT NULL UNIQUE,
    cidrs TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS split_horizon_entries (
    id       TEXT PRIMARY KEY,
    domain   TEXT NOT NULL,
    networks TEXT NOT NULL,
    ips      TEXT NOT NULL,
    records  TEXT NOT NULL DEFAULT '[]',
    ttl      INTEGER NOT NULL DEFAULT 60,
    disabled INTEGER NOT NULL DEFAULT 0,
    position INTEGER NOT NULL DEFAULT 0,
    last_modified_at TEXT,
    last_used_at     TEXT
);

CREATE INDEX IF NOT EXISTS idx_split_horizon_domain ON split_horizon_entries(domain);

CREATE TABLE IF NOT EXISTS blocking_groups (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    enabled     INTEGER NOT NULL DEFAULT 1,
    clients     TEXT NOT NULL DEFAULT '[]',
    allow       TEXT NOT NULL DEFAULT '[]',
    block       TEXT NOT NULL DEFAULT '[]',
    allow_regex TEXT NOT NULL DEFAULT '[]',
    block_regex TEXT NOT NULL DEFAULT '[]',
    blocklists  TEXT NOT NULL DEFAULT '[]',
    response    TEXT NOT NULL DEFAULT '{"kind":"nx_domain"}',
    position    INTEGER NOT NULL DEFAULT 0,
    last_modified_at TEXT,
    ai_blocking INTEGER NOT NULL DEFAULT 1,
    ai_mode     TEXT,
    safe_search INTEGER NOT NULL DEFAULT 0,
    youtube_restricted INTEGER NOT NULL DEFAULT 0,
    schedule    TEXT NOT NULL DEFAULT '[]',
    blocked_services TEXT NOT NULL DEFAULT '[]',
    blocked_categories TEXT NOT NULL DEFAULT '[]',
    blocked_security TEXT NOT NULL DEFAULT '[]',
    blocked_tlds TEXT NOT NULL DEFAULT '[]',
    block_local_addresses INTEGER NOT NULL DEFAULT 0,
    limit_payloads INTEGER NOT NULL DEFAULT 0,
    sections    TEXT
);

CREATE TABLE IF NOT EXISTS console_users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'admin',
    enabled       INTEGER NOT NULL DEFAULT 1,
    first_name    TEXT NOT NULL DEFAULT '',
    last_name     TEXT NOT NULL DEFAULT '',
    email         TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    time_zone     TEXT NOT NULL DEFAULT '',
    date_format   TEXT NOT NULL DEFAULT '',
    time_format   TEXT NOT NULL DEFAULT '',
    theme         TEXT NOT NULL DEFAULT '',
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS console_user_two_factor (
    username        TEXT PRIMARY KEY REFERENCES console_users(username) ON DELETE CASCADE,
    secret          TEXT NOT NULL DEFAULT '',
    pending_secret  TEXT NOT NULL DEFAULT '',
    recovery_hashes TEXT NOT NULL DEFAULT '[]',
    last_step       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS console_sessions (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL REFERENCES console_users(username) ON DELETE CASCADE,
    role       TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id           TEXT PRIMARY KEY,
    username     TEXT NOT NULL REFERENCES console_users(username) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    read_only    INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL DEFAULT 0,
    expires_at   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       INTEGER NOT NULL,
    username TEXT NOT NULL,
    via      TEXT NOT NULL,
    client   TEXT NOT NULL DEFAULT '',
    action   TEXT NOT NULL,
    method   TEXT NOT NULL,
    path     TEXT NOT NULL,
    status   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log (ts DESC);

CREATE TABLE IF NOT EXISTS tls_certificates (
    name        TEXT PRIMARY KEY,
    server_name TEXT NOT NULL DEFAULT '',
    cert_pem    TEXT NOT NULL,
    key_pem     TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS acme_certificates (
    name         TEXT PRIMARY KEY,
    domains      TEXT NOT NULL DEFAULT '[]',
    challenge    TEXT NOT NULL DEFAULT 'http',
    status       TEXT NOT NULL DEFAULT 'pending',
    last_error   TEXT NOT NULL DEFAULT '',
    last_attempt INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS runtime_settings (
    name  TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dhcp_leases (
    address     TEXT PRIMARY KEY,
    scope       TEXT NOT NULL,
    client_id   TEXT NOT NULL,
    hw_address  TEXT NOT NULL DEFAULT '',
    hostname    TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL,
    expires     INTEGER NOT NULL,
    dns_name    TEXT NOT NULL DEFAULT '',
    dns_records TEXT NOT NULL DEFAULT '[]',
    updated_at  TEXT NOT NULL
);

-- Names given to devices by hand, keyed by MAC address (aa:bb:cc:dd:ee:ff)
-- or by IP address.
CREATE TABLE IF NOT EXISTS device_names (
    client     TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"#;

/// The query log, kept in a database file of its own (see
/// [`query_log_path`]) so that heavy logging never waits on, or holds up,
/// zone and settings writes. The `block_*` and `account` columns are added
/// by [`migrate_query_log_columns`] to tables made by older versions.
const QUERY_LOG_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS query_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    client     TEXT NOT NULL,
    qname      TEXT NOT NULL,
    qtype      TEXT NOT NULL,
    protocol   TEXT NOT NULL,
    outcome    TEXT NOT NULL,
    rcode      TEXT,
    elapsed_ms INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_query_logs_ts ON query_logs (ts DESC);
CREATE INDEX IF NOT EXISTS idx_query_logs_qname ON query_logs (qname);
CREATE INDEX IF NOT EXISTS idx_query_logs_client ON query_logs (client);
"#;

/// The columns of a query-log row, in [`QUERY_LOG_SCHEMA`] order plus the
/// migrated ones (everything but `id`).
const QUERY_LOG_COLUMNS: &str = "ts, client, qname, qtype, protocol, outcome, rcode, elapsed_ms,
     block_source, block_group, block_matched, block_reason, account";

/// Where the query log of the database at `database` is kept: next to it,
/// named after it (`daygle.db` keeps its log in `daygle-querylog.db`).
/// `None` for an in-memory database, whose log is in memory too.
pub fn query_log_path(database: &str) -> Option<std::path::PathBuf> {
    if database.is_empty() || database == ":memory:" {
        return None;
    }
    let path = Path::new(database);
    let stem = path.file_stem()?.to_string_lossy();
    let name = match path.extension() {
        Some(ext) => format!("{stem}-querylog.{}", ext.to_string_lossy()),
        None => format!("{stem}-querylog"),
    };
    Some(path.with_file_name(name))
}

/// SQLite-backed storage for zones and records.
///
/// The store owns one writing [`rusqlite::Connection`] behind a mutex, and,
/// for a database file, a few read-only ones ([`ReadPool`]) that the
/// read-only methods use: query log pages, reports and stats, audit log
/// searches and the `list_*` calls. The file is in WAL mode, so those reads
/// run alongside each other and alongside a write (a query-log batch, a
/// retention trim, a console save) instead of queueing behind it. The
/// [`crate::AuthorityCatalog`] keeps the DNS hot path in memory either way.
#[derive(Clone)]
pub struct ZoneStore {
    conn: Arc<Mutex<Connection>>,
    readers: Option<Arc<ReadPool>>,
    /// The query log's own database (see [`QUERY_LOG_SCHEMA`]): its writer
    /// and read connections.
    log_conn: Arc<Mutex<Connection>>,
    log_readers: Option<Arc<ReadPool>>,
    log_path: Option<std::path::PathBuf>,
    journal_depth: Arc<AtomicUsize>,
}

/// How long a connection waits for another one's lock before giving up with
/// "database is locked". In WAL mode readers never wait for the writer; this
/// covers the writer waiting for a checkpoint, and other processes (the HA
/// health check, the command-line backup) using the file.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Read-only connections to the database file, each behind its own lock.
/// A read takes the first one free, so up to [`READERS`] reads run at once.
pub(crate) struct ReadPool {
    conns: Vec<Mutex<Connection>>,
    next: AtomicUsize,
}

/// Read connections per store: enough for the console, the API, reports and
/// the HA sync to read at once; each costs a file handle and its page cache.
const READERS: usize = 4;

impl ReadPool {
    fn open(path: &str) -> Result<Self> {
        let conns = (0..READERS)
            .map(|_| {
                let conn = Connection::open(path)?;
                conn.busy_timeout(BUSY_TIMEOUT)?;
                // A write on a read connection is a bug: refuse it rather
                // than let it bypass the writer's lock.
                conn.pragma_update(None, "query_only", true)?;
                Ok(Mutex::new(conn))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            conns,
            next: AtomicUsize::new(0),
        })
    }

    /// A free read connection, or (all busy) the next one in turn, waited
    /// for.
    fn get(&self) -> std::result::Result<std::sync::MutexGuard<'_, Connection>, DaygleError> {
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let n = self.conns.len();
        for i in 0..n {
            if let Ok(conn) = self.conns[(start + i) % n].try_lock() {
                return Ok(conn);
            }
        }
        self.conns[start % n]
            .lock()
            .map_err(|e| DaygleError::Internal(format!("database lock poisoned: {e}")))
    }
}

/// Put a database file in WAL mode (SQLite's write-ahead log):
/// readers see the last committed state without waiting for a writer, and
/// a write appends to the `-wal` file instead of rewriting pages in place.
/// `synchronous = NORMAL` is SQLite's recommended setting for WAL: a commit
/// is durable once checkpointed, and a power cut can lose only the last
/// commits, never corrupt the file.
fn enable_wal(conn: &Connection) -> Result<()> {
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        // A filesystem without shared memory (some network mounts) keeps the
        // rollback journal: slower under load, but correct.
        tracing::warn!(journal_mode = %mode, "database could not switch to WAL mode");
    }
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(())
}

/// Open (or create) the writer connection of a database file, in WAL
/// mode and readable by its owner only; `":memory:"` opens a private
/// in-memory database.
fn open_writer(path: &str) -> Result<Connection> {
    if path == ":memory:" {
        return Ok(Connection::open_in_memory()?);
    }
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut conn = Connection::open(path)?;
    restrict_permissions(Path::new(path))?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    // Every transaction here writes. One that only took the write lock at
    // its first write, after a read, would fail at once instead of waiting
    // while another connection writes.
    conn.set_transaction_behavior(TransactionBehavior::Immediate);
    enable_wal(&conn)?;
    Ok(conn)
}

/// The read connections of a database file whose schema is in place.
fn open_readers(path: &str) -> Result<ReadPool> {
    // The `-wal` and `-shm` files hold the same data as the database.
    // SQLite creates them with the database's own mode; this makes sure of
    // it (the `-wal` file exists once the schema has been written).
    for suffix in ["-wal", "-shm"] {
        let side = std::path::PathBuf::from(format!("{path}{suffix}"));
        if side.exists() {
            restrict_permissions(&side)?;
        }
    }
    ReadPool::open(path)
}

impl std::fmt::Debug for ZoneStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneStore").finish_non_exhaustive()
    }
}

impl ZoneStore {
    /// Open (or create) the database at `path`. An in-memory database is used
    /// when `path` is `":memory:"`.
    pub fn open(path: &str) -> Result<Self> {
        let conn = open_writer(path)?;
        let log_path = query_log_path(path);
        let log_conn =
            match &log_path {
                Some(log_path) => open_writer(log_path.to_str().ok_or_else(|| {
                    DaygleError::Config("database path is not valid UTF-8".into())
                })?)?,
                None => open_writer(":memory:")?,
            };
        let mut store = Self {
            conn: Arc::new(Mutex::new(conn)),
            readers: None,
            log_conn: Arc::new(Mutex::new(log_conn)),
            log_readers: None,
            log_path,
            journal_depth: Arc::new(AtomicUsize::new(64)),
        };
        store.init()?;
        // Opened after the schema and migrations, which they must see. An
        // in-memory database is private to its connection, so it has none.
        if path != ":memory:" {
            store.readers = Some(Arc::new(open_readers(path)?));
        }
        if let Some(log_path) = store.log_path.clone() {
            store.log_readers = Some(Arc::new(open_readers(
                log_path.to_str().unwrap_or_default(),
            )?));
        }
        Ok(store)
    }

    /// Set the number of recent serial transitions retained for IXFR and
    /// immediately prune older entries. Config validation bounds this to
    /// 1..=4096.
    pub fn set_ixfr_journal_depth(&self, depth: usize) -> Result<()> {
        if !(1..=4096).contains(&depth) {
            return Err(DaygleError::Config(
                "IXFR journal depth must be between 1 and 4096".to_string(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let conn = conn.transaction()?;
        let mut stmt = conn.prepare("SELECT id FROM zones")?;
        let zones = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(stmt);
        for zone_id in zones {
            conn.execute(
                "DELETE FROM zone_changes WHERE zone_id = ?1 AND rowid NOT IN (
                     SELECT rowid FROM zone_changes WHERE zone_id = ?1
                     ORDER BY rowid DESC LIMIT ?2)",
                params![zone_id, depth as i64],
            )?;
        }
        conn.commit()?;
        self.journal_depth.store(depth, Ordering::Release);
        Ok(())
    }

    fn ixfr_journal_depth(&self) -> usize {
        self.journal_depth.load(Ordering::Acquire)
    }

    /// Lock the internal SQLite connection. Converts mutex-poison into
    /// [`DaygleError::Internal`] so callers never need to handle it.
    fn lock_conn(&self) -> std::result::Result<std::sync::MutexGuard<'_, Connection>, DaygleError> {
        self.conn
            .lock()
            .map_err(|e| DaygleError::Internal(format!("database lock poisoned: {e}")))
    }

    /// A connection for a read-only method: one of the read connections, or
    /// the writer for an in-memory database.
    pub(crate) fn read_conn(&self) -> std::result::Result<ConnGuard<'_>, DaygleError> {
        match &self.readers {
            Some(pool) => ConnGuard::reader(pool.get()?),
            None => self.lock_conn().map(ConnGuard::writer),
        }
    }

    /// Lock the query log's writer connection.
    fn lock_log_conn(
        &self,
    ) -> std::result::Result<std::sync::MutexGuard<'_, Connection>, DaygleError> {
        self.log_conn
            .lock()
            .map_err(|e| DaygleError::Internal(format!("query log lock poisoned: {e}")))
    }

    /// A connection for reading the query log: one of its read connections,
    /// or the writer for an in-memory database.
    fn log_read_conn(&self) -> std::result::Result<ConnGuard<'_>, DaygleError> {
        match &self.log_readers {
            Some(pool) => ConnGuard::reader(pool.get()?),
            None => self.lock_log_conn().map(ConnGuard::writer),
        }
    }

    /// Run `f` with the query log's writer locked (for backups).
    pub(crate) fn with_log_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self.lock_log_conn()?;
        f(&conn)
    }

    /// Run `f` with the connection locked (for whole-database operations
    /// such as backups).
    pub(crate) fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self.lock_conn()?;
        f(&conn)
    }

    fn init(&self) -> Result<()> {
        {
            let log = self.lock_log_conn()?;
            log.execute_batch(QUERY_LOG_SCHEMA)?;
            migrate_query_log_columns(&log)?;
        }
        let conn = self.lock_conn()?;
        conn.execute_batch(SCHEMA)?;
        crate::ha_store::create_synced_tables(&conn)?;
        migrate_zone_metadata(&conn)?;
        migrate_record_metadata(&conn)?;
        self.move_query_log_out(&conn)?;
        crate::accounts::migrate(&conn)?;
        migrate_split_horizon_records(&conn)?;
        migrate_split_horizon_timestamps(&conn)?;
        migrate_dnssec_keys(&conn)?;
        migrate_dnssec_key_retirement(&conn)?;
        migrate_console_user_profile(&conn)?;
        migrate_blocking_group_lists(&conn)?;
        migrate_blocking_group_timestamps(&conn)?;
        drop_retired_tables(&conn)?;
        // SQLite ships with foreign-key enforcement off (per connection), so
        // the schema's `ON DELETE CASCADE` never fired and deleting a zone
        // left its records, DNSSEC private keys and secondary state behind.
        // Purge what earlier versions orphaned, then turn enforcement on (the
        // migrations above run first: they copy rows between tables and must
        // not trip over legacy orphans).
        conn.execute_batch(
            "DELETE FROM records WHERE zone_id NOT IN (SELECT id FROM zones);
             DELETE FROM dnssec_keys WHERE zone_id NOT IN (SELECT id FROM zones);
             DELETE FROM zone_dnssec WHERE zone_id NOT IN (SELECT id FROM zones);
             DELETE FROM catalog_members WHERE zone_id NOT IN (SELECT id FROM zones);
             DELETE FROM health_checks WHERE record_id NOT IN (SELECT id FROM records);
             DELETE FROM record_weights WHERE record_id NOT IN (SELECT id FROM records);
             DELETE FROM zone_aliases WHERE zone_id NOT IN (SELECT id FROM zones);
             DELETE FROM secondary_zones WHERE zone_id NOT IN (SELECT id FROM zones);
             PRAGMA foreign_keys = ON;",
        )?;
        Ok(())
    }

    /// Databases made before the query log had a file of its own (and
    /// backups, which carry it inside) keep it in a `query_logs` table:
    /// move its rows to the query log's database and drop the table.
    fn move_query_log_out(&self, conn: &Connection) -> Result<()> {
        let legacy: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'query_logs')",
            [],
            |r| r.get(0),
        )?;
        if !legacy {
            return Ok(());
        }
        migrate_query_log_columns(conn)?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {QUERY_LOG_COLUMNS} FROM query_logs ORDER BY id"
        ))?;
        let mut rows = stmt.query([])?;
        let mut log = self.lock_log_conn()?;
        let tx = log.transaction()?;
        let mut moved = 0usize;
        {
            let mut insert = tx.prepare(&format!(
                "INSERT INTO query_logs ({QUERY_LOG_COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
            ))?;
            while let Some(row) = rows.next()? {
                let values = (0..13)
                    .map(|i| row.get::<_, rusqlite::types::Value>(i))
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                insert.execute(rusqlite::params_from_iter(values))?;
                moved += 1;
            }
        }
        // Committed before the table is dropped: an interruption between the
        // two can only copy rows twice, never lose them.
        tx.commit()?;
        drop(rows);
        drop(stmt);
        drop(log);
        conn.execute_batch("DROP TABLE query_logs")?;
        if moved > 0 {
            tracing::info!(
                rows = moved,
                "moved the query log into its own database file"
            );
        }
        Ok(())
    }

    // ---- Zones -----------------------------------------------------------

    /// List all zones ordered by name.
    pub fn list_zones(&self) -> Result<Vec<Zone>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(&format!("SELECT {ZONE_COLUMNS} FROM zones ORDER BY name"))?;
        let rows = stmt.query_map([], row_to_zone)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get_zone(&self, id: &str) -> Result<Option<Zone>> {
        let conn = self.read_conn()?;
        conn.query_row(
            &format!("SELECT {ZONE_COLUMNS} FROM zones WHERE id = ?1"),
            [id],
            row_to_zone,
        )
        .optional()
        .map_err(Into::into)
    }

    /// A zone with its aliases and how it is signed.
    pub fn zone_state(&self, id: &str) -> Result<Option<ZoneState>> {
        let conn = self.read_conn()?;
        zone_state_in(&conn, id)
    }

    pub fn find_zone_by_name(&self, name: &str) -> Result<Option<Zone>> {
        let normalized = normalize_fqdn(name);
        let conn = self.read_conn()?;
        conn.query_row(
            &format!("SELECT {ZONE_COLUMNS} FROM zones WHERE name = ?1"),
            [&normalized],
            row_to_zone,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Create a zone, synthesizing an SOA and a default NS record.
    pub fn create_zone(&self, input: &ZoneInput) -> Result<Zone> {
        let name = normalize_fqdn(&input.name);
        validate_name(&name, false)?;

        let primary_ns = input
            .primary_ns
            .clone()
            .unwrap_or_else(|| format!("ns1.{name}."));
        let admin_mailbox = input
            .admin_mailbox
            .clone()
            .unwrap_or_else(|| format!("admin.{name}."));
        validate_soa_names(&primary_ns, &admin_mailbox)?;

        let now = Utc::now().to_rfc3339();
        let zone = Zone {
            id: Uuid::new_v4().to_string(),
            name,
            primary_ns,
            admin_mailbox,
            serial: input.serial.unwrap_or(1),
            refresh: input.refresh.unwrap_or(3600),
            retry: input.retry.unwrap_or(600),
            expire: input.expire.unwrap_or(86400),
            minimum: input.minimum.unwrap_or(3600),
            created_at: now.clone(),
            enabled: true,
            last_modified_at: now,
        };

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let aliased: Option<String> = tx
            .query_row(
                "SELECT z.name FROM zone_aliases a JOIN zones z ON z.id = a.zone_id
                 WHERE a.name = ?1",
                [&zone.name],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(target) = aliased {
            return Err(DaygleError::AlreadyExists(format!(
                "{} is an alias of the zone {target}: remove the alias first",
                zone.name
            )));
        }
        tx.execute(
            "INSERT INTO zones (id, name, primary_ns, admin_mailbox, serial,
                                refresh, retry, expire, minimum, created_at, enabled, last_modified_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                zone.id,
                zone.name,
                zone.primary_ns,
                zone.admin_mailbox,
                zone.serial,
                zone.refresh,
                zone.retry,
                zone.expire,
                zone.minimum,
                zone.created_at,
                zone.enabled,
                zone.last_modified_at,
            ],
        )
        .map_err(map_unique_violation)?;

        // Default NS record pointing at the primary nameserver's host.
        let ns_host = zone.primary_ns.trim_end_matches('.');
        let ns_record = RecordInput {
            name: "@".to_string(),
            rtype: "NS".to_string(),
            content: format!("{ns_host}."),
            ttl: zone.minimum.max(3600),
            priority: 0,
            disabled: false,
        };
        insert_record_in_tx(&tx, &zone.id, &zone.name, &ns_record, AddMode::Strict)?;
        let last_modified_at = Utc::now().to_rfc3339();
        tx.execute(
            "UPDATE zones SET last_modified_at = ?2 WHERE id = ?1",
            params![zone.id, last_modified_at],
        )?;
        tx.commit()?;

        Ok(Zone {
            last_modified_at,
            ..zone
        })
    }

    pub fn delete_zone(&self, id: &str) -> Result<bool> {
        self.delete_zone_if(id, &any)
    }

    /// [`Self::delete_zone`], if the zone passes `check`.
    pub fn delete_zone_if(&self, id: &str, check: Check<'_, ZoneState>) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        checked(zone_state_in(&tx, id)?, "the zone", check)?;
        let changed = tx.execute("DELETE FROM zones WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Update the SOA serial (and refresh/retry timers if provided).
    pub fn bump_serial(&self, id: &str) -> Result<u32> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let before = journal_snapshot(&tx, id)?;
        let serial = bump_serial_in(&tx, id)?;
        journal_commit(&tx, id, before, self.ixfr_journal_depth())?;
        tx.commit()?;
        Ok(serial)
    }

    /// Change a primary zone's SOA. The serial is never set back by it: it is
    /// taken as it is now, whatever record changes came in between. Returns
    /// `None` when there is no such zone.
    pub fn edit_zone_soa(
        &self,
        id: &str,
        edit: &SoaEdit,
        check: Check<'_, ZoneState>,
    ) -> Result<Option<ZoneState>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let Some(ZoneState { zone, .. }) = checked(zone_state_in(&tx, id)?, "the zone", check)?
        else {
            return Ok(None);
        };
        let before = journal_snapshot(&tx, id)?;
        let edit = edit.clone();
        let serial = edit.serial.filter(|_| !edit.bump_serial);
        let soa = (
            edit.primary_ns.unwrap_or(zone.primary_ns),
            edit.admin_mailbox.unwrap_or(zone.admin_mailbox),
            serial.unwrap_or(zone.serial),
            edit.refresh.unwrap_or(zone.refresh),
            edit.retry.unwrap_or(zone.retry),
            edit.expire.unwrap_or(zone.expire),
            edit.minimum.unwrap_or(zone.minimum),
        );
        set_zone_soa_in(&tx, id, &soa)?;
        if edit.bump_serial {
            bump_serial_in(&tx, id)?;
        }
        // A serial set forward by hand is a step like any other. One set back
        // is not: no secondary follows it.
        if edit.bump_serial || crate::secondary::serial_newer(soa.2, before.0) {
            journal_commit(&tx, id, before, self.ixfr_journal_depth())?;
        }
        let state = zone_state_in(&tx, id)?;
        tx.commit()?;
        Ok(state)
    }

    /// Store a secondary zone's transfer: its SOA, its records (one that
    /// breaks the zone's rules is left out, not refused: the primary's data
    /// is taken as it came), the transfer itself in wire form, and the time.
    /// All of it or, on any error, none.
    pub(crate) fn store_transfer(
        &self,
        zone_id: &str,
        soa: &crate::secondary::SoaFields,
        records: &[RecordInput],
        wire: &[u8],
    ) -> Result<()> {
        let zone = self
            .get_zone(zone_id)?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        set_zone_soa_in(&tx, zone_id, soa)?;
        replace_records_in(&tx, &zone, records, AddMode::Lenient)?;
        set_transfer_data_in(&tx, zone_id, wire)?;
        touch_secondary_in(&tx, zone_id)?;
        tx.commit()?;
        Ok(())
    }

    /// Enable or disable a zone while retaining its data and configuration.
    /// Returns `None` when there is no such zone.
    pub fn set_zone_enabled(
        &self,
        id: &str,
        enabled: bool,
        check: Check<'_, ZoneState>,
    ) -> Result<Option<ZoneState>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        checked(zone_state_in(&tx, id)?, "the zone", check)?;
        tx.execute(
            "UPDATE zones SET enabled = ?2, last_modified_at = ?3 WHERE id = ?1 AND enabled != ?2",
            params![id, enabled, Utc::now().to_rfc3339()],
        )?;
        let state = zone_state_in(&tx, id)?;
        tx.commit()?;
        Ok(state)
    }

    // ---- Secondary zones --------------------------------------------------

    /// Mark a zone as secondary, replacing its master list and refresh interval.
    pub fn set_secondary(
        &self,
        zone_id: &str,
        masters: &[String],
        refresh_secs: u64,
    ) -> Result<()> {
        let masters = serde_json::to_string(masters)
            .map_err(|e| DaygleError::Database(format!("encode masters: {e}")))?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO secondary_zones (zone_id, masters, refresh_secs, last_transfer)
             VALUES (?1, ?2, ?3, NULL)
             ON CONFLICT(zone_id) DO UPDATE SET masters = ?2, refresh_secs = ?3",
            params![zone_id, masters, refresh_secs as i64],
        )?;
        Ok(())
    }

    /// Check whether a zone is secondary without loading all its metadata.
    pub fn is_secondary_zone(&self, zone_id: &str) -> Result<bool> {
        let conn = self.read_conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM secondary_zones WHERE zone_id = ?1)",
            params![zone_id],
            |row| row.get(0),
        )?)
    }

    /// List all secondary zones with their metadata.
    pub fn list_secondary(&self) -> Result<Vec<crate::model::SecondaryZone>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT zone_id, masters, refresh_secs, last_transfer
             FROM secondary_zones ORDER BY zone_id",
        )?;
        let rows = stmt.query_map([], |row| {
            let masters_json: String = row.get(1)?;
            let masters: Vec<String> = serde_json::from_str(&masters_json).unwrap_or_default();
            Ok(crate::model::SecondaryZone {
                zone_id: row.get(0)?,
                masters,
                refresh_secs: row.get::<_, i64>(2)? as u64,
                last_transfer: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Record a successful transfer timestamp for a secondary zone.
    pub fn touch_secondary(&self, zone_id: &str) -> Result<()> {
        touch_secondary_in(&*self.lock_conn()?, zone_id)
    }

    // ---- Advanced blocking groups ----------------------------------------

    /// All Advanced Blocking groups, ordered by `position` then name.
    pub fn list_blocking_groups(&self) -> Result<Vec<BlockingGroup>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {BLOCKING_GROUP_COLUMNS} FROM blocking_groups
             ORDER BY id = '{DEFAULT_GROUP_ID}', position, name"
        ))?;
        let rows = stmt.query_map([], row_to_blocking_group)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Fetch a single blocking group by id.
    pub fn get_blocking_group(&self, id: &str) -> Result<Option<BlockingGroup>> {
        let conn = self.read_conn()?;
        blocking_group_in(&conn, id)
    }

    /// Create a blocking group, or update one in place (its id and position
    /// are preserved): the group with `input.id` when given (which may rename
    /// it), else the one with the same name. Names are unique ignoring
    /// (ASCII) case, as the console and the explanations tell groups apart
    /// by name.
    ///
    /// The Default group (id [`DEFAULT_GROUP_ID`]) is created by its first
    /// save. It is always named [`DEFAULT_GROUP_NAME`], enabled, for every
    /// client and unscheduled, and follows no other group; no other group
    /// may take its name.
    pub fn upsert_blocking_group(&self, input: &BlockingGroupInput) -> Result<BlockingGroup> {
        self.upsert_blocking_group_if(input, &any)
    }

    /// [`Self::upsert_blocking_group`], if a group that is there already
    /// passes `check`. The Default group counts as there, and as
    /// [`BlockingGroup::unsaved_default`] until its first save.
    pub fn upsert_blocking_group_if(
        &self,
        input: &BlockingGroupInput,
        check: Check<'_, BlockingGroup>,
    ) -> Result<BlockingGroup> {
        let is_default = input.id.as_deref() == Some(DEFAULT_GROUP_ID);
        let sanitized;
        let input = if is_default {
            sanitized = BlockingGroupInput {
                name: DEFAULT_GROUP_NAME.to_string(),
                enabled: true,
                clients: Vec::new(),
                schedule: Vec::new(),
                sections: None,
                ..input.clone()
            };
            &sanitized
        } else {
            input
        };
        let name = input.name.trim().to_string();
        if name.is_empty() {
            return Err(DaygleError::InvalidRecord(
                "filtering group name is empty".to_string(),
            ));
        }
        if !is_default && name.eq_ignore_ascii_case(DEFAULT_GROUP_NAME) {
            return Err(DaygleError::InvalidRecord(format!(
                "the name '{DEFAULT_GROUP_NAME}' is reserved for the default settings: choose another name"
            )));
        }
        let sections = match &input.sections {
            Some(map) => Some(
                serde_json::to_string(map)
                    .map_err(|e| DaygleError::Database(format!("encode sections: {e}")))?,
            ),
            None => None,
        };
        let clients = encode_json(&input.clients, "clients")?;
        let allow = encode_json(&input.allow, "allow")?;
        let block = encode_json(&input.block, "block")?;
        let allow_regex = encode_json(&input.allow_regex, "allow_regex")?;
        let block_regex = encode_json(&input.block_regex, "block_regex")?;
        let blocklists = encode_json(&input.blocklists, "blocklists")?;
        let schedule = serde_json::to_string(&input.schedule)
            .map_err(|e| DaygleError::Database(format!("encode schedule: {e}")))?;
        let blocked_services = encode_json(&input.blocked_services, "blocked_services")?;
        let blocked_categories = encode_json(&input.blocked_categories, "blocked_categories")?;
        let blocked_security = encode_json(&input.blocked_security, "blocked_security")?;
        let blocked_tlds = encode_json(&input.blocked_tlds, "blocked_tlds")?;
        let response = serde_json::to_string(&input.response)
            .map_err(|e| DaygleError::Database(format!("encode response: {e}")))?;
        // Both branches below stamp the wall-clock time of this create/edit.
        let now = Utc::now().to_rfc3339();
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        if is_default && !conn_exists_default(&tx)? {
            // Created on first save, at the end of the order (the order is
            // not used for it: it is always evaluated last).
            let taken: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM blocking_groups WHERE name = ?1 COLLATE NOCASE)",
                [DEFAULT_GROUP_NAME],
                |r| r.get(0),
            )?;
            if taken {
                return Err(DaygleError::InvalidRecord(format!(
                    "a filtering group is already named '{DEFAULT_GROUP_NAME}': rename it first, as that name is now used by the default settings"
                )));
            }
            tx.execute(
                "INSERT INTO blocking_groups (id, name, position)
                 VALUES (?1, ?2, (SELECT COALESCE(MAX(position), -1) + 1 FROM blocking_groups))",
                params![DEFAULT_GROUP_ID, DEFAULT_GROUP_NAME],
            )?;
        }
        let id = match &input.id {
            Some(id) => Some(id.clone()),
            None => tx
                .query_row(
                    "SELECT id FROM blocking_groups WHERE name = ?1 COLLATE NOCASE",
                    [&name],
                    |r| r.get::<_, String>(0),
                )
                .optional()?,
        };
        if let Some(id) = &id {
            checked(blocking_group_in(&tx, id)?, "the filtering group", check)?;
            let duplicate: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM blocking_groups
                                WHERE name = ?1 COLLATE NOCASE AND id != ?2)",
                params![name, id],
                |r| r.get(0),
            )?;
            if duplicate {
                return Err(DaygleError::InvalidRecord(format!(
                    "a filtering group named '{name}' already exists"
                )));
            }
            let updated = tx.execute(
                "UPDATE blocking_groups SET name = ?2, enabled = ?3, clients = ?4,
                    allow = ?5, block = ?6, allow_regex = ?7, block_regex = ?8,
                    response = ?9, blocklists = ?10, last_modified_at = ?11,
                    ai_blocking = ?12, safe_search = ?13, youtube_restricted = ?14,
                    schedule = ?15, blocked_services = ?16, blocked_categories = ?17,
                    ai_mode = ?18, blocked_security = ?19, blocked_tlds = ?20,
                    block_local_addresses = ?21, limit_payloads = ?22, sections = ?23
                 WHERE id = ?1",
                params![
                    id,
                    name,
                    input.enabled as i64,
                    clients,
                    allow,
                    block,
                    allow_regex,
                    block_regex,
                    response,
                    blocklists,
                    now,
                    // `ai_blocking` is the pre-override column: keep it in
                    // step (on unless this group records only) so a
                    // downgraded binary still reads the nearest equivalent.
                    !matches!(input.ai_mode, Some(AiMode::Train)) as i64,
                    input.safe_search as i64,
                    input.youtube_restricted as i64,
                    schedule,
                    blocked_services,
                    blocked_categories,
                    ai_mode_name(input.ai_mode),
                    blocked_security,
                    blocked_tlds,
                    input.block_local_addresses as i64,
                    input.limit_payloads as i64,
                    sections,
                ],
            )?;
            if updated == 0 {
                return Err(DaygleError::NotFound(format!("filtering group {id}")));
            }
            let group = blocking_group_in(&tx, id)?
                .ok_or_else(|| DaygleError::NotFound(format!("filtering group {id}")))?;
            tx.commit()?;
            return Ok(group);
        }
        let id = Uuid::new_v4().to_string();
        // New rows land after every existing group; updates keep their spot.
        // No group has this name (checked above, under the same lock).
        tx.execute(
            "INSERT INTO blocking_groups
                (id, name, enabled, clients, allow, block, allow_regex, block_regex,
                 response, blocklists, position, last_modified_at, ai_blocking,
                 safe_search, youtube_restricted, schedule, blocked_services,
                 blocked_categories, ai_mode, blocked_security, blocked_tlds,
                 block_local_addresses, limit_payloads, sections)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                 (SELECT COALESCE(MAX(position), -1) + 1 FROM blocking_groups), ?11, ?12,
                 ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
            params![
                id,
                name,
                input.enabled as i64,
                clients,
                allow,
                block,
                allow_regex,
                block_regex,
                response,
                blocklists,
                now,
                !matches!(input.ai_mode, Some(AiMode::Train)) as i64,
                input.safe_search as i64,
                input.youtube_restricted as i64,
                schedule,
                blocked_services,
                blocked_categories,
                ai_mode_name(input.ai_mode),
                blocked_security,
                blocked_tlds,
                input.block_local_addresses as i64,
                input.limit_payloads as i64,
                sections,
            ],
        )?;
        let group = blocking_group_in(&tx, &id)?.ok_or_else(|| {
            DaygleError::Internal("blocking group vanished after upsert".to_string())
        })?;
        tx.commit()?;
        Ok(group)
    }

    /// The stored settings that name the network `name` (any case): split
    /// horizon entries and filtering groups, labelled for the console.
    pub fn network_users(&self, name: &str) -> Result<Vec<String>> {
        let named = |list: &[String]| {
            list.iter()
                .any(|e| e.trim().eq_ignore_ascii_case(name.trim()))
        };
        let mut users = Vec::new();
        for entry in self.list_split_horizon_entries()? {
            if named(&entry.networks) {
                users.push(format!("Split horizon '{}'", entry.domain));
            }
        }
        for group in self.list_blocking_groups()? {
            if named(&group.clients) {
                users.push(format!("Filtering group '{}'", group.name));
            }
        }
        Ok(users)
    }

    /// Point the stored references to the network `old` (any case) at
    /// `new`: split horizon entries and filtering groups, all or none.
    pub fn rename_network_refs(&self, old: &str, new: &str) -> Result<()> {
        let rename = |list: &[String]| -> Option<Vec<String>> {
            let hit = list
                .iter()
                .any(|e| e.trim().eq_ignore_ascii_case(old.trim()));
            hit.then(|| {
                list.iter()
                    .map(|e| {
                        if e.trim().eq_ignore_ascii_case(old.trim()) {
                            new.to_string()
                        } else {
                            e.clone()
                        }
                    })
                    .collect()
            })
        };
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        for (table, column) in [
            ("split_horizon_entries", "networks"),
            ("blocking_groups", "clients"),
        ] {
            let lists = {
                let mut stmt = tx.prepare(&format!("SELECT id, {column} FROM {table}"))?;
                let rows = stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, decode_list(row, 1)?))
                })?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            for (id, list) in lists {
                if let Some(renamed) = rename(&list) {
                    tx.execute(
                        &format!("UPDATE {table} SET {column} = ?2 WHERE id = ?1"),
                        params![id, encode_json(&renamed, column)?],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Delete a blocking group by id. Returns whether a row was removed.
    pub fn delete_blocking_group(&self, id: &str, check: Check<'_, BlockingGroup>) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        checked(blocking_group_in(&tx, id)?, "the filtering group", check)?;
        let changed = tx.execute("DELETE FROM blocking_groups WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    // ---- Records ---------------------------------------------------------

    /// List records for a zone.
    pub fn list_records(&self, zone_id: &str) -> Result<Vec<Record>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {RECORD_COLUMNS}
             FROM records WHERE zone_id = ?1 ORDER BY name, rtype"
        ))?;
        let rows = stmt.query_map([zone_id], row_to_record)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// All records across all zones (used to rebuild the in-memory catalog).
    pub fn list_all_records(&self) -> Result<Vec<Record>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {RECORD_COLUMNS}
             FROM records ORDER BY zone_id, name, rtype"
        ))?;
        let rows = stmt.query_map([], row_to_record)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get_record(&self, id: &str) -> Result<Option<Record>> {
        let conn = self.read_conn()?;
        conn.query_row(
            &format!("SELECT {RECORD_COLUMNS} FROM records WHERE id = ?1"),
            [id],
            row_to_record,
        )
        .optional()
        .map_err(Into::into)
    }

    /// A record with its weight and health check.
    pub fn record_state(&self, id: &str) -> Result<Option<RecordState>> {
        let conn = self.read_conn()?;
        record_state_in(&conn, id)
    }

    /// Mark stored records at an owner name as used after a successful
    /// authoritative answer. Only the first answer per record and minute is
    /// written, but the stored timestamp retains that answer's exact time.
    pub fn mark_records_used(&self, name: &str, rtype: &str, used_at: &str) -> Result<usize> {
        let parsed = chrono::DateTime::parse_from_rfc3339(used_at)
            .map_err(|e| DaygleError::Internal(format!("invalid record-use timestamp: {e}")))?;
        let minute_start = parsed
            .with_second(0)
            .and_then(|time| time.with_nanosecond(0))
            .ok_or_else(|| DaygleError::Internal("invalid record-use minute".to_string()))?
            .to_rfc3339();
        let used_at = parsed.to_rfc3339();
        let conn = self.lock_conn()?;
        Ok(conn.execute(
            "UPDATE records SET last_used_at = ?3
             WHERE name = ?1 AND disabled = 0
               AND (rtype = ?2 OR rtype = 'CNAME' OR (?2 IN ('A', 'AAAA') AND rtype = 'ALIAS') OR ?2 = 'ANY')
               AND (last_used_at IS NULL OR julianday(last_used_at) < julianday(?4))",
            params![
                name.trim_end_matches('.').to_ascii_lowercase(),
                rtype.to_ascii_uppercase(),
                used_at,
                minute_start,
            ],
        )?)
    }

    /// Add a record, returning the stored record. The zone serial is bumped
    /// in the same transaction so secondaries and IXFR/AXFR clients detect
    /// the change. Adding a record identical to an enabled one returns that
    /// one and changes nothing (re-registering a name is harmless).
    pub fn upsert_record(&self, zone_id: &str, input: &RecordInput) -> Result<Record> {
        let zone = self
            .get_zone(zone_id)?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let before = journal_snapshot(&tx, zone_id)?;
        let record = match insert_record_in_tx(&tx, zone_id, &zone.name, input, AddMode::Strict)? {
            Added::Inserted(record) => record,
            Added::Exists(record) => return Ok(record),
            Added::Skipped => {
                return Err(DaygleError::Internal(
                    "a strict add left the record out".to_string(),
                ))
            }
        };
        bump_serial_in(&tx, zone_id)?;
        journal_commit(&tx, zone_id, before, self.ixfr_journal_depth())?;
        tx.commit()?;
        Ok(record)
    }

    /// Enable or disable an existing record (Technitium-style staging):
    /// disabled records stay in the database for later re-enable but are
    /// skipped when the serving catalog is rebuilt. The zone serial is bumped
    /// in the same transaction. Returns `None` when there is no such record.
    pub fn set_record_disabled(
        &self,
        id: &str,
        disabled: bool,
        check: Check<'_, RecordState>,
    ) -> Result<Option<RecordState>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let Some(state) = checked_record(&tx, id, check)? else {
            return Ok(None);
        };
        if state.record.disabled == disabled {
            return Ok(Some(state));
        }
        let zone_id = state.record.zone_id.clone();
        // Enabling puts it in service: the CNAME rules a new record meets
        // apply (a disabled record is a staging copy, free to conflict).
        if !disabled {
            let zone_name: String =
                tx.query_row("SELECT name FROM zones WHERE id = ?1", [&zone_id], |row| {
                    row.get(0)
                })?;
            let Record {
                name,
                rtype,
                content,
                ..
            } = &state.record;
            if let Some(conflict) =
                enable_conflict(&tx, &zone_id, &zone_name, name, rtype, content)?
            {
                return Err(DaygleError::InvalidRecord(conflict));
            }
        }
        let before = journal_snapshot(&tx, &zone_id)?;
        tx.execute(
            "UPDATE records SET disabled = ?2, last_modified_at = ?3 WHERE id = ?1",
            params![id, disabled as i64, Utc::now().to_rfc3339()],
        )?;
        bump_serial_in(&tx, &zone_id)?;
        journal_commit(&tx, &zone_id, before, self.ixfr_journal_depth())?;
        let state = record_state_in(&tx, id)?;
        tx.commit()?;
        Ok(state)
    }

    /// Render a zone (SOA + every record, including disabled ones marked with
    /// a `; disabled` comment) as a BIND-style zone file.
    pub fn export_zone_file(&self, zone_id: &str) -> Result<String> {
        let zone = self
            .get_zone(zone_id)?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        let records = self.list_records(zone_id)?;
        Ok(render_zone_file(&zone, &records))
    }

    /// Delete a record by id. When a record is removed, the owning zone's
    /// serial is bumped in the same transaction (matching [`Self::upsert_record`]),
    /// so callers no longer need a separate [`Self::bump_serial`]. The zone's
    /// last-modified timestamp is updated at the same time.
    pub fn delete_record(&self, id: &str) -> Result<bool> {
        self.delete_record_if(id, &any)
    }

    /// [`Self::delete_record`], if the record passes `check`.
    pub fn delete_record_if(&self, id: &str, check: Check<'_, RecordState>) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let Some(state) = checked_record(&tx, id, check)? else {
            return Ok(false);
        };
        let zone_id = state.record.zone_id;
        let before = journal_snapshot(&tx, &zone_id)?;
        tx.execute("DELETE FROM records WHERE id = ?1", [id])?;
        bump_serial_in(&tx, &zone_id)?;
        journal_commit(&tx, &zone_id, before, self.ixfr_journal_depth())?;
        tx.commit()?;
        Ok(true)
    }

    /// Replace an existing record in place, keeping its id and staged
    /// (disabled) state. The old row is removed and the new one validated and
    /// inserted in one transaction, so a rejected value leaves the original
    /// untouched. Returns `None` when no record with `record_id` exists in
    /// `zone_id`.
    pub fn replace_record(
        &self,
        zone_id: &str,
        record_id: &str,
        input: &RecordInput,
        check: Check<'_, RecordState>,
    ) -> Result<Option<RecordState>> {
        let zone = self
            .get_zone(zone_id)?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let Some(prior) = checked_record(&tx, record_id, check)?
            .map(|state| state.record)
            .filter(|record| record.zone_id == zone_id)
        else {
            return Ok(None);
        };
        let before = journal_snapshot(&tx, zone_id)?;
        tx.execute("DELETE FROM records WHERE id = ?1", [record_id])?;
        let input = RecordInput {
            disabled: prior.disabled,
            ..input.clone()
        };
        let record = match insert_record_in_tx(&tx, zone_id, &zone.name, &input, AddMode::Strict)? {
            Added::Inserted(record) => record,
            // Edited into a copy of another record: two would be one.
            Added::Exists(_) => {
                return Err(DaygleError::InvalidRecord(
                    "an identical record already exists".to_string(),
                ))
            }
            Added::Skipped => {
                return Err(DaygleError::Internal(
                    "a strict add left the record out".to_string(),
                ))
            }
        };
        tx.execute(
            "UPDATE records SET id = ?1, last_modified_at = ?3, last_used_at = ?4 WHERE id = ?2",
            params![
                record_id,
                record.id,
                Utc::now().to_rfc3339(),
                prior.last_used_at
            ],
        )?;
        bump_serial_in(&tx, zone_id)?;
        journal_commit(&tx, zone_id, before, self.ixfr_journal_depth())?;
        let state = record_state_in(&tx, record_id)?;
        tx.commit()?;
        Ok(state)
    }

    /// Apply a batch of RFC 2136 dynamic-update changes to a zone atomically.
    ///
    /// All additions, deletions, and the optional SOA rewrite happen in one
    /// transaction: either every change lands or none do. When no explicit
    /// SOA is supplied, the zone serial is bumped (RFC 2136 §3.4.2.2 requires
    /// the serial to increase on any successful update).
    pub fn apply_dynamic_updates(&self, zone_id: &str, update: &DynamicUpdate) -> Result<()> {
        let zone = self
            .get_zone(zone_id)?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let before = journal_snapshot(&tx, zone_id)?;

        for del in &update.deletes {
            let name = normalize_fqdn(&del.name);
            match (&del.rtype, &del.content) {
                // One RR: matched by what its data means, not how it is
                // written (a record typed into the console as `2001:DB8::1`
                // or with a relative-looking name is the RR an update names
                // in canonical form).
                (Some(rtype), Some(content)) => {
                    let rtype = rtype.to_ascii_uppercase();
                    let matching: Vec<String> = {
                        let mut stmt = tx.prepare(
                            "SELECT id, content FROM records
                             WHERE zone_id = ?1 AND name = ?2 AND rtype = ?3",
                        )?;
                        let rows = stmt.query_map(params![zone_id, name, rtype], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                        })?;
                        rows.filter_map(std::result::Result::ok)
                            .filter(|(_, stored)| same_rdata(&rtype, stored, content))
                            .map(|(id, _)| id)
                            .collect()
                    };
                    for id in matching {
                        tx.execute("DELETE FROM records WHERE id = ?1", [id])?;
                    }
                }
                (Some(rtype), None) => {
                    tx.execute(
                        "DELETE FROM records WHERE zone_id = ?1 AND name = ?2 AND rtype = ?3",
                        params![zone_id, name, rtype.to_ascii_uppercase()],
                    )?;
                }
                (None, _) => {
                    tx.execute(
                        "DELETE FROM records WHERE zone_id = ?1 AND name = ?2",
                        params![zone_id, name],
                    )?;
                }
            }
        }

        for add in &update.adds {
            insert_record_in_tx(&tx, zone_id, &zone.name, add, AddMode::Lenient)?;
        }

        match &update.soa {
            Some(soa) => {
                let changed = tx.execute(
                    "UPDATE zones SET primary_ns = ?2, admin_mailbox = ?3, serial = ?4,
                                     refresh = ?5, retry = ?6, expire = ?7, minimum = ?8,
                                     last_modified_at = ?9
                     WHERE id = ?1",
                    params![
                        zone_id,
                        soa.primary_ns,
                        soa.admin_mailbox,
                        soa.serial,
                        soa.refresh,
                        soa.retry,
                        soa.expire,
                        soa.minimum,
                        Utc::now().to_rfc3339(),
                    ],
                )?;
                if changed == 0 {
                    return Err(DaygleError::NotFound(format!("zone {zone_id}")));
                }
            }
            None => {
                // Read inside this transaction, never from the zone snapshot
                // taken before its write lock: two updates that start
                // together would otherwise both read the same serial and
                // write the same next value, so one change never reaches a
                // secondary (RFC 2136 §3.4.2.2 requires the serial to grow).
                bump_serial_in(&tx, zone_id)?;
            }
        }

        journal_commit(&tx, zone_id, before, self.ixfr_journal_depth())?;
        tx.commit()?;
        Ok(())
    }

    /// The contiguous change history from `from_serial` to the zone's
    /// current serial, oldest first.
    ///
    /// Empty when the journal no longer starts at `from_serial` (the caller
    /// then answers with a full zone, which RFC 1995 §4 always permits).
    pub fn zone_deltas(&self, zone_id: &str, from_serial: u32) -> Result<Vec<ZoneDelta>> {
        let conn = self.read_conn()?;
        let current: u32 = conn
            .query_row("SELECT serial FROM zones WHERE id = ?1", [zone_id], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        let mut stmt = conn.prepare(
            "SELECT from_serial, to_serial, deleted, added FROM zone_changes
             WHERE zone_id = ?1 ORDER BY rowid",
        )?;
        let rows = stmt.query_map([zone_id], |row| {
            Ok((
                row.get::<_, u32>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut deltas = Vec::new();
        let mut expected = from_serial;
        for row in rows {
            let (from, to, deleted, added) = row?;
            if from != expected {
                continue;
            }
            let (Ok(deleted), Ok(added)) = (
                serde_json::from_str::<Vec<Record>>(&deleted),
                serde_json::from_str::<Vec<Record>>(&added),
            ) else {
                return Ok(Vec::new());
            };
            deltas.push(ZoneDelta {
                from_serial: from,
                to_serial: to,
                deleted,
                added,
            });
            expected = to;
        }
        if expected != current {
            return Ok(Vec::new());
        }
        Ok(deltas)
    }

    /// The records a secondary zone's master last transferred, as stored
    /// by [`Self::set_transfer_data`].
    pub fn transfer_data(&self, zone_id: &str) -> Result<Option<Vec<u8>>> {
        let conn = self.read_conn()?;
        Ok(conn
            .query_row(
                "SELECT records FROM zone_transfers WHERE zone_id = ?1",
                [zone_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Keep a secondary zone's transferred records (wire format).
    pub fn set_transfer_data(&self, zone_id: &str, records: &[u8]) -> Result<()> {
        set_transfer_data_in(&*self.lock_conn()?, zone_id, records)
    }

    /// Bulk import: replace all records of a zone (keeping the zone row).
    /// Identical records are stored once; `mode` decides whether a record
    /// that breaks the zone's rules fails the import or is left out.
    pub fn replace_records(
        &self,
        zone_id: &str,
        records: &[RecordInput],
        mode: AddMode,
    ) -> Result<()> {
        let zone = self
            .get_zone(zone_id)?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        replace_records_in(&tx, &zone, records, mode)?;
        tx.commit()?;
        Ok(())
    }

    /// Like [`Self::replace_records`] for a primary zone whose data comes
    /// from outside (a zone file re-read at start-up): when the served
    /// records actually change, the serial is bumped and the change is
    /// journalled, so secondaries notice it and IXFR carries it. Unchanged
    /// data leaves the serial alone. Returns whether anything changed.
    pub fn replace_records_bumping_serial(
        &self,
        zone_id: &str,
        records: &[RecordInput],
    ) -> Result<bool> {
        let zone = self
            .get_zone(zone_id)?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let before = journal_snapshot(&tx, zone_id)?;
        tx.execute("DELETE FROM records WHERE zone_id = ?1", [zone_id])?;
        for record in records {
            insert_record_in_tx(&tx, zone_id, &zone.name, record, AddMode::Lenient)?;
        }
        let (_, after) = journal_snapshot(&tx, zone_id)?;
        let served = |records: &[Record]| {
            let mut keys: Vec<JournalKey> = records.iter().map(journal_key).collect();
            keys.sort();
            keys
        };
        let changed = served(&before.1) != served(&after);
        if changed {
            bump_serial_in(&tx, zone_id)?;
            journal_commit(&tx, zone_id, before, self.ixfr_journal_depth())?;
        }
        tx.execute(
            "UPDATE zones SET last_modified_at = ?2 WHERE id = ?1",
            params![zone_id, Utc::now().to_rfc3339()],
        )?;
        tx.commit()?;
        Ok(changed)
    }

    pub fn count_zones(&self) -> Result<u64> {
        let conn = self.read_conn()?;
        Ok(conn.query_row("SELECT COUNT(*) FROM zones", [], |r| {
            Ok(r.get::<_, i64>(0)? as u64)
        })?)
    }

    pub fn count_records(&self) -> Result<u64> {
        let conn = self.read_conn()?;
        Ok(conn.query_row("SELECT COUNT(*) FROM records", [], |r| {
            Ok(r.get::<_, i64>(0)? as u64)
        })?)
    }

    // ---- Split horizon ---------------------------------------------------

    /// List all split-horizon networks ordered by name.
    pub fn list_split_horizon_networks(&self) -> Result<Vec<SplitHorizonNetwork>> {
        let conn = self.read_conn()?;
        let mut stmt =
            conn.prepare("SELECT id, name, cidrs FROM split_horizon_networks ORDER BY name")?;
        let rows = stmt.query_map([], |row| {
            let cidrs: Vec<String> =
                serde_json::from_str(&row.get::<_, String>(2)?).unwrap_or_default();
            Ok(SplitHorizonNetwork {
                id: row.get(0)?,
                name: row.get(1)?,
                cidrs,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Create a split-horizon network, or update the CIDRs of an existing
    /// network with the same name (the id is kept stable on update).
    pub fn upsert_split_horizon_network(
        &self,
        input: &SplitHorizonNetworkInput,
    ) -> Result<SplitHorizonNetwork> {
        validate_split_horizon_network(input)?;
        let name = input.name.trim().to_string();
        if name.is_empty() {
            return Err(DaygleError::InvalidRecord(
                "split-horizon network name is empty".to_string(),
            ));
        }
        let cidrs = serde_json::to_string(&input.cidrs)
            .map_err(|e| DaygleError::Database(format!("encode cidrs: {e}")))?;
        let id = Uuid::new_v4().to_string();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO split_horizon_networks (id, name, cidrs)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(name) DO UPDATE SET cidrs = ?3",
            params![id, name, cidrs],
        )?;
        drop(conn);
        self.list_split_horizon_networks()?
            .into_iter()
            .find(|n| n.name == name)
            .ok_or_else(|| DaygleError::Internal("network vanished after upsert".to_string()))
    }

    /// Delete a split-horizon network by name. Entries that referenced it are
    /// kept but simply never match until the name is recreated.
    pub fn delete_split_horizon_network(&self, name: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let changed = conn.execute("DELETE FROM split_horizon_networks WHERE name = ?1", [name])?;
        Ok(changed > 0)
    }

    /// Move a blocking group one place up (`-1`) or down (`1`) in the
    /// evaluation order. Returns false when the group does not exist; moving
    /// past either end is a no-op. `check` is asked about the order: the
    /// groups' ids, without the Default group.
    pub fn move_blocking_group(
        &self,
        id: &str,
        delta: i64,
        check: Check<'_, Vec<String>>,
    ) -> Result<bool> {
        // Read and renumber in one transaction, so two moves at once cannot
        // interleave and write positions from a stale order.
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let mut ids: Vec<String> = {
            // The Default group is always evaluated last: it has no place
            // in the order to move to or past.
            let mut stmt = tx
                .prepare("SELECT id FROM blocking_groups WHERE id != ?1 ORDER BY position, name")?;
            let rows = stmt.query_map([DEFAULT_GROUP_ID], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        if !check(&ids) {
            return Err(DaygleError::Changed("the order of the groups".to_string()));
        }
        if id == DEFAULT_GROUP_ID {
            return conn_exists_default(&tx);
        }
        let Some(from) = ids.iter().position(|g| g == id) else {
            return Ok(false);
        };
        let to = from as i64 + delta;
        if to < 0 || to >= ids.len() as i64 {
            return Ok(true);
        }
        ids.swap(from, to as usize);
        // Renumber everything, which also repairs duplicate positions.
        for (position, group) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE blocking_groups SET position = ?2 WHERE id = ?1",
                params![group, position as i64],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// List all split-horizon entries ordered by domain then position.
    pub fn list_split_horizon_entries(&self) -> Result<Vec<SplitHorizonEntry>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {SPLIT_HORIZON_COLUMNS} FROM split_horizon_entries
             ORDER BY domain, position, id"
        ))?;
        let rows = stmt.query_map([], row_to_split_horizon_entry)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get_split_horizon_entry(&self, id: &str) -> Result<Option<SplitHorizonEntry>> {
        let conn = self.read_conn()?;
        split_horizon_entry_in(&conn, id)
    }

    /// Create a split-horizon entry. Entries for the same domain are ordered
    /// by position (first match wins), so new entries go to the end.
    pub fn create_split_horizon_entry(
        &self,
        input: &SplitHorizonEntryInput,
    ) -> Result<SplitHorizonEntry> {
        let domain = normalize_fqdn(&input.domain);
        validate_split_horizon_entry(&domain, input)?;
        let (ips, records) = canonicalize_split_horizon_records(input)?;
        let networks = serde_json::to_string(&input.networks)
            .map_err(|e| DaygleError::Database(format!("encode networks: {e}")))?;
        let ips_json = serde_json::to_string(&ips)
            .map_err(|e| DaygleError::Database(format!("encode ips: {e}")))?;
        let records_json = serde_json::to_string(&records)
            .map_err(|e| DaygleError::Database(format!("encode records: {e}")))?;

        let conn = self.lock_conn()?;
        let next_position: i64 = conn.query_row(
            "SELECT COALESCE(MAX(position), -1) + 1 FROM split_horizon_entries
                 WHERE domain = ?1",
            [&domain],
            |r| r.get(0),
        )?;
        let now = chrono::Utc::now().to_rfc3339();
        let entry = SplitHorizonEntry {
            id: Uuid::new_v4().to_string(),
            domain,
            networks: input.networks.clone(),
            ips,
            records,
            ttl: input.ttl,
            disabled: input.disabled,
            position: next_position,
            last_modified_at: Some(now.clone()),
            last_used_at: None,
        };
        conn.execute(
            "INSERT INTO split_horizon_entries
                (id, domain, networks, ips, records, ttl, disabled, position, last_modified_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                entry.id,
                entry.domain,
                networks,
                ips_json,
                records_json,
                entry.ttl as i64,
                entry.disabled as i64,
                entry.position,
                now,
            ],
        )?;
        Ok(entry)
    }

    /// Update an existing split-horizon entry by id, keeping its position. One
    /// whose domain changed goes to the end of the new domain's order, as a
    /// new entry would: its old position belongs to another list and may be
    /// taken there.
    pub fn update_split_horizon_entry(
        &self,
        id: &str,
        input: &SplitHorizonEntryInput,
        check: Check<'_, SplitHorizonEntry>,
    ) -> Result<Option<SplitHorizonEntry>> {
        let domain = normalize_fqdn(&input.domain);
        validate_split_horizon_entry(&domain, input)?;
        let (ips, records) = canonicalize_split_horizon_records(input)?;
        let networks = serde_json::to_string(&input.networks)
            .map_err(|e| DaygleError::Database(format!("encode networks: {e}")))?;
        let ips_json = serde_json::to_string(&ips)
            .map_err(|e| DaygleError::Database(format!("encode ips: {e}")))?;
        let records_json = serde_json::to_string(&records)
            .map_err(|e| DaygleError::Database(format!("encode records: {e}")))?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        checked(split_horizon_entry_in(&tx, id)?, "the entry", check)?;
        tx.execute(
            "UPDATE split_horizon_entries
             SET position = CASE WHEN domain = ?2 THEN position ELSE (
                     SELECT COALESCE(MAX(e.position), -1) + 1
                     FROM split_horizon_entries e WHERE e.domain = ?2) END,
                 domain = ?2, networks = ?3, ips = ?4, records = ?5, ttl = ?6, disabled = ?7,
                 last_modified_at = ?8
             WHERE id = ?1",
            params![
                id,
                domain,
                networks,
                ips_json,
                records_json,
                input.ttl as i64,
                input.disabled as i64,
                chrono::Utc::now().to_rfc3339(),
            ],
        )?;
        let entry = split_horizon_entry_in(&tx, id)?;
        tx.commit()?;
        Ok(entry)
    }

    /// Delete a split-horizon entry by id.
    pub fn delete_split_horizon_entry(
        &self,
        id: &str,
        check: Check<'_, SplitHorizonEntry>,
    ) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        checked(split_horizon_entry_in(&tx, id)?, "the entry", check)?;
        let changed = tx.execute("DELETE FROM split_horizon_entries WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Mark a split-horizon entry as having served an answer. Only the first
    /// use per minute is written, but the stored timestamp keeps that use's
    /// exact time (the same coalescing as [`Self::mark_records_used`]).
    pub fn mark_split_horizon_used(&self, id: &str, used_at: &str) -> Result<usize> {
        let parsed = chrono::DateTime::parse_from_rfc3339(used_at)
            .map_err(|e| DaygleError::Internal(format!("invalid record-use timestamp: {e}")))?;
        let minute_start = parsed
            .with_second(0)
            .and_then(|time| time.with_nanosecond(0))
            .ok_or_else(|| DaygleError::Internal("invalid record-use minute".to_string()))?
            .to_rfc3339();
        let used_at = parsed.to_rfc3339();
        let conn = self.lock_conn()?;
        Ok(conn.execute(
            "UPDATE split_horizon_entries SET last_used_at = ?2
             WHERE id = ?1
               AND (last_used_at IS NULL OR julianday(last_used_at) < julianday(?3))",
            params![id, used_at, minute_start],
        )?)
    }

    /// Move a split-horizon entry one position up or down within the ordering
    /// of its domain, renumbering that domain's entries. `check` is asked
    /// about the order: every entry's id, as they are listed.
    ///
    /// The caller must reload the catalog afterwards for the change to take
    /// effect. Entries of other domains are never affected.
    pub fn move_split_horizon_entry(
        &self,
        id: &str,
        direction: MoveDirection,
        check: Check<'_, Vec<String>>,
    ) -> Result<MoveResult> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let order = {
            let mut stmt =
                tx.prepare("SELECT id FROM split_horizon_entries ORDER BY domain, position, id")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<std::result::Result<Vec<String>, _>>()?
        };
        if !check(&order) {
            return Err(DaygleError::Changed("the order of the entries".to_string()));
        }
        let domain: Option<String> = tx
            .query_row(
                "SELECT domain FROM split_horizon_entries WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(domain) = domain else {
            return Ok(MoveResult::NotFound);
        };

        let mut ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT id FROM split_horizon_entries WHERE domain = ?1 ORDER BY position, id",
            )?;
            let rows = stmt.query_map([&domain], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };

        let Some(idx) = ids.iter().position(|rid| rid == id) else {
            return Ok(MoveResult::NotFound);
        };
        let swap_idx = match direction {
            MoveDirection::Up => idx.checked_sub(1),
            MoveDirection::Down => Some(idx + 1),
        };
        let Some(swap_idx) = swap_idx else {
            return Ok(MoveResult::AtBoundary);
        };
        if swap_idx >= ids.len() {
            return Ok(MoveResult::AtBoundary);
        }

        ids.swap(idx, swap_idx);
        // Renumber everything, which also repairs duplicate positions.
        for (position, entry) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE split_horizon_entries SET position = ?2 WHERE id = ?1",
                params![entry, position as i64],
            )?;
        }
        tx.commit()?;
        Ok(MoveResult::Moved)
    }

    // ---- Health checks ---------------------------------------------------

    /// Every health check on an existing A or AAAA record, with the record.
    pub fn list_health_checks(&self) -> Result<Vec<(crate::model::HealthCheck, Record)>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT r.id, r.zone_id, r.name, r.rtype, r.content, r.ttl, r.priority, r.disabled,
                    r.last_modified_at, r.last_used_at,
                    h.kind, h.port, h.path, h.host, h.interval_secs
             FROM health_checks h JOIN records r ON r.id = h.record_id
             WHERE r.rtype IN ('A', 'AAAA')
             ORDER BY r.name",
        )?;
        let rows = stmt.query_map([], |row| {
            let record = row_to_record(row)?;
            Ok((
                crate::model::HealthCheck {
                    record_id: record.id.clone(),
                    kind: row.get(10)?,
                    port: row.get(11)?,
                    path: row.get(12)?,
                    host: row.get(13)?,
                    interval_secs: row.get(14)?,
                },
                record,
            ))
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Add or replace the health check on a record. Returns `None` when there
    /// is no such record.
    pub fn set_health_check(
        &self,
        health: &crate::model::HealthCheck,
        check: Check<'_, RecordState>,
    ) -> Result<Option<RecordState>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        if checked_record(&tx, &health.record_id, check)?.is_none() {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO health_checks (record_id, kind, port, path, host, interval_secs)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(record_id) DO UPDATE SET kind = excluded.kind, port = excluded.port,
                 path = excluded.path, host = excluded.host,
                 interval_secs = excluded.interval_secs",
            params![
                health.record_id,
                health.kind,
                health.port,
                health.path,
                health.host,
                health.interval_secs
            ],
        )?;
        let state = record_state_in(&tx, &health.record_id)?;
        tx.commit()?;
        Ok(state)
    }

    /// Remove a record's health check. Returns whether it had one.
    pub fn delete_health_check(
        &self,
        record_id: &str,
        check: Check<'_, RecordState>,
    ) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        if checked_record(&tx, record_id, check)?.is_none() {
            return Ok(false);
        }
        let deleted = tx.execute(
            "DELETE FROM health_checks WHERE record_id = ?1",
            [record_id],
        )?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    // ---- Record weights --------------------------------------------------

    /// The load-balancing weight of every weighted A or AAAA record, by
    /// record id.
    pub fn list_record_weights(&self) -> Result<HashMap<String, u32>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT w.record_id, w.weight FROM record_weights w
             JOIN records r ON r.id = w.record_id
             WHERE r.rtype IN ('A', 'AAAA')",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<HashMap<_, _>, _>>()?)
    }

    /// Set a record's load-balancing weight; 0 removes it. Returns `None`
    /// when there is no such record.
    pub fn set_record_weight(
        &self,
        record_id: &str,
        weight: u32,
        check: Check<'_, RecordState>,
    ) -> Result<Option<RecordState>> {
        if weight > MAX_RECORD_WEIGHT {
            return Err(DaygleError::InvalidRecord(format!(
                "weight must be 0 to {MAX_RECORD_WEIGHT}"
            )));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        if checked_record(&tx, record_id, check)?.is_none() {
            return Ok(None);
        }
        if weight == 0 {
            tx.execute(
                "DELETE FROM record_weights WHERE record_id = ?1",
                [record_id],
            )?;
        } else {
            tx.execute(
                "INSERT INTO record_weights (record_id, weight) VALUES (?1, ?2)
                 ON CONFLICT(record_id) DO UPDATE SET weight = excluded.weight",
                params![record_id, weight],
            )?;
        }
        let state = record_state_in(&tx, record_id)?;
        tx.commit()?;
        Ok(state)
    }

    // ---- Zone aliases ----------------------------------------------------

    /// Every zone alias, by name.
    pub fn list_zone_aliases(&self) -> Result<Vec<crate::model::ZoneAlias>> {
        let conn = self.read_conn()?;
        let mut stmt =
            conn.prepare("SELECT name, zone_id, created_at FROM zone_aliases ORDER BY name")?;
        let rows = stmt.query_map([], row_to_zone_alias)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Replace the aliases of `zone_id` with `names`, returning the zone with
    /// them as stored. A name may not be a hosted zone, another zone's alias, or
    /// inside or above the zone itself.
    pub fn set_zone_aliases(
        &self,
        zone_id: &str,
        names: &[String],
        check: Check<'_, ZoneState>,
    ) -> Result<ZoneState> {
        let zone = self
            .get_zone(zone_id)?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        let mut wanted: Vec<String> = Vec::new();
        for name in names {
            let name = normalize_fqdn(name);
            if name.is_empty() {
                continue;
            }
            validate_name(&name, false)?;
            if name == "arpa" || name.ends_with(".arpa") {
                return Err(DaygleError::InvalidRecord(format!(
                    "{name}: reverse zones cannot be aliases"
                )));
            }
            let inside = |a: &str, b: &str| a == b || a.ends_with(&format!(".{b}"));
            if inside(&name, &zone.name) || inside(&zone.name, &name) {
                return Err(DaygleError::InvalidRecord(format!(
                    "{name} overlaps the zone {} itself",
                    zone.name
                )));
            }
            if !wanted.contains(&name) {
                wanted.push(name);
            }
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        checked(zone_state_in(&tx, zone_id)?, "the zone", check)?;
        for name in &wanted {
            let hosted: i64 =
                tx.query_row("SELECT COUNT(*) FROM zones WHERE name = ?1", [name], |r| {
                    r.get(0)
                })?;
            if hosted > 0 {
                return Err(DaygleError::AlreadyExists(format!(
                    "{name} is a zone hosted here"
                )));
            }
            let other: Option<String> = tx
                .query_row(
                    "SELECT z.name FROM zone_aliases a JOIN zones z ON z.id = a.zone_id
                     WHERE a.name = ?1 AND a.zone_id != ?2",
                    params![name, zone_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(other) = other {
                return Err(DaygleError::AlreadyExists(format!(
                    "{name} is already an alias of the zone {other}"
                )));
            }
        }
        let now = Utc::now().to_rfc3339();
        let mut kept: HashMap<String, String> = HashMap::new();
        {
            let mut stmt =
                tx.prepare("SELECT name, created_at FROM zone_aliases WHERE zone_id = ?1")?;
            let rows = stmt.query_map([zone_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
            for row in rows {
                let (name, created): (String, String) = row?;
                kept.insert(name, created);
            }
        }
        tx.execute("DELETE FROM zone_aliases WHERE zone_id = ?1", [zone_id])?;
        for name in wanted {
            let created_at = kept.remove(&name).unwrap_or_else(|| now.clone());
            tx.execute(
                "INSERT INTO zone_aliases (name, zone_id, created_at) VALUES (?1, ?2, ?3)",
                params![name, zone_id, created_at],
            )?;
        }
        let state = zone_state_in(&tx, zone_id)?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        tx.commit()?;
        Ok(state)
    }

    // ---- Catalog zones (RFC 9432) ----------------------------------------

    /// Record that `catalog` added the zone `zone_id`.
    pub fn add_catalog_member(&self, zone_id: &str, catalog: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO catalog_members (zone_id, catalog) VALUES (?1, ?2)
             ON CONFLICT(zone_id) DO UPDATE SET catalog = excluded.catalog",
            params![zone_id, catalog],
        )?;
        Ok(())
    }

    /// Every zone added by a consumed catalog: zone id → catalog name.
    pub fn catalog_members(&self) -> Result<std::collections::HashMap<String, String>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare("SELECT zone_id, catalog FROM catalog_members")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The serial of the published catalog zone `name` for a member list
    /// with this `digest`: bumped (and `true` returned) when the list
    /// changed since last time.
    pub fn catalog_serial(&self, name: &str, digest: &str) -> Result<(u32, bool)> {
        let conn = self.lock_conn()?;
        let current: Option<(String, u32)> = conn
            .query_row(
                "SELECT digest, serial FROM catalog_state WHERE name = ?1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match current {
            Some((d, serial)) if d == digest => Ok((serial, false)),
            current => {
                // Start from the time, so a catalog that is turned off and
                // on again (or renamed back) still moves forward.
                let now = u32::try_from(chrono::Utc::now().timestamp()).unwrap_or(u32::MAX);
                let serial = current
                    .map(|(_, s)| s.wrapping_add(1))
                    .unwrap_or(now)
                    .max(1);
                conn.execute(
                    "INSERT INTO catalog_state (name, digest, serial) VALUES (?1, ?2, ?3)
                     ON CONFLICT(name) DO UPDATE SET digest = excluded.digest,
                         serial = excluded.serial",
                    params![name, digest, serial],
                )?;
                Ok((serial, true))
            }
        }
    }

    // ---- DNSSEC signing keys --------------------------------------------

    /// Whether a signed zone uses NSEC3 (rather than NSEC) for denial of
    /// existence.
    pub fn zone_nsec3(&self, zone_id: &str) -> Result<bool> {
        let conn = self.read_conn()?;
        zone_nsec3_in(&conn, zone_id)
    }

    /// Sign a zone: choose NSEC3 (`Some(true)`) or NSEC (`Some(false)`) for
    /// denial of existence, or neither, and store the key `new_key` makes if
    /// it has none yet. Returns whether it stored one.
    pub fn sign_zone(
        &self,
        zone_id: &str,
        nsec3: Option<bool>,
        new_key: impl FnOnce() -> Result<(u8, Vec<u8>)>,
        check: Check<'_, ZoneState>,
    ) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let zone = checked(zone_state_in(&tx, zone_id)?, "the zone", check)?
            .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
        if let Some(nsec3) = nsec3 {
            tx.execute(
                "INSERT INTO zone_dnssec (zone_id, nsec3) VALUES (?1, ?2)
                 ON CONFLICT(zone_id) DO UPDATE SET nsec3 = excluded.nsec3",
                params![zone_id, nsec3],
            )?;
        }
        if !zone.dnssec {
            let (algorithm, key_der) = new_key()?;
            store_signing_key_in(&tx, zone_id, algorithm, &key_der, Utc::now())?;
        }
        tx.commit()?;
        Ok(!zone.dnssec)
    }

    /// List every stored signing key for a zone (active and retired), oldest
    /// first.
    pub fn list_signing_keys(&self, zone_id: &str) -> Result<Vec<SigningKeyRecord>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, zone_id, algorithm, key_der, state, created_at, retired_at
             FROM dnssec_keys WHERE zone_id = ?1 ORDER BY created_at",
        )?;
        let rows = stmt.query_map([zone_id], row_to_key)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Store a new signing key created now; returns its id.
    pub fn store_signing_key(
        &self,
        zone_id: &str,
        algorithm: u8,
        key_der: &[u8],
    ) -> Result<String> {
        self.store_signing_key_created(zone_id, algorithm, key_der, Utc::now())
    }

    /// Store a new signing key with an explicit creation timestamp (used for
    /// rollover bookkeeping and imports); returns its id.
    pub fn store_signing_key_created(
        &self,
        zone_id: &str,
        algorithm: u8,
        key_der: &[u8],
        created_at: chrono::DateTime<Utc>,
    ) -> Result<String> {
        let conn = self.lock_conn()?;
        store_signing_key_in(&conn, zone_id, algorithm, key_der, created_at)
    }

    /// Move a key between states (`active` <-> `retired`), recording when
    /// it was retired.
    pub fn set_key_state(&self, key_id: &str, state: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let retired_at = (state == "retired").then(|| Utc::now().to_rfc3339());
        let changed = conn.execute(
            "UPDATE dnssec_keys SET state = ?2, retired_at = ?3 WHERE id = ?1",
            params![key_id, state, retired_at],
        )?;
        Ok(changed > 0)
    }

    /// Rewrite a retired key's retirement time (tests and imports).
    pub fn set_key_retired_at(
        &self,
        key_id: &str,
        retired_at: chrono::DateTime<Utc>,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let changed = conn.execute(
            "UPDATE dnssec_keys SET retired_at = ?2 WHERE id = ?1",
            params![key_id, retired_at.to_rfc3339()],
        )?;
        Ok(changed > 0)
    }

    /// Rewrite a key's creation timestamp (used to backfill/import keys with
    /// known creation dates).
    pub fn set_key_created_at(
        &self,
        key_id: &str,
        created_at: chrono::DateTime<Utc>,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let changed = conn.execute(
            "UPDATE dnssec_keys SET created_at = ?2 WHERE id = ?1",
            params![key_id, created_at.to_rfc3339()],
        )?;
        Ok(changed > 0)
    }

    /// Delete a single key row.
    pub fn delete_key(&self, key_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let changed = conn.execute("DELETE FROM dnssec_keys WHERE id = ?1", [key_id])?;
        Ok(changed > 0)
    }

    /// The algorithm and private key of the zone's first signing key (of any
    /// state), if it has one.
    pub fn get_signing_key(&self, zone_id: &str) -> Result<Option<(u8, Vec<u8>)>> {
        Ok(self
            .list_signing_keys(zone_id)?
            .into_iter()
            .next()
            .map(|k| (k.algorithm, k.key_der)))
    }

    /// Delete every signing key for a zone (used by "unsign zone").
    pub fn delete_signing_key(&self, zone_id: &str, check: Check<'_, ZoneState>) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        checked(zone_state_in(&tx, zone_id)?, "the zone", check)?;
        let changed = tx.execute("DELETE FROM dnssec_keys WHERE zone_id = ?1", [zone_id])?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// All zones paired with their records and every signing key, for the
    /// catalog builder.
    pub fn load_catalog_data(&self) -> Result<CatalogData> {
        let zones = self.list_zones()?;
        // Grouped in one pass: filtering every record once per zone cost
        // zones x records on every reload.
        let mut by_zone: std::collections::HashMap<String, Vec<Record>> =
            std::collections::HashMap::new();
        for record in self.list_all_records()? {
            by_zone
                .entry(record.zone_id.clone())
                .or_default()
                .push(record);
        }
        let mut out = Vec::with_capacity(zones.len());
        for zone in zones {
            let recs = by_zone.remove(&zone.id).unwrap_or_default();
            let keys = self.list_signing_keys(&zone.id)?;
            out.push((zone, recs, keys));
        }
        Ok(out)
    }
}

const ZONE_COLUMNS: &str = "id, name, primary_ns, admin_mailbox, serial, refresh, retry, expire,
    minimum, created_at, enabled, last_modified_at";

fn row_to_zone(row: &rusqlite::Row<'_>) -> rusqlite::Result<Zone> {
    Ok(Zone {
        id: row.get(0)?,
        name: row.get(1)?,
        primary_ns: row.get(2)?,
        admin_mailbox: row.get(3)?,
        serial: row.get(4)?,
        refresh: row.get(5)?,
        retry: row.get(6)?,
        expire: row.get(7)?,
        minimum: row.get(8)?,
        created_at: row.get(9)?,
        enabled: row.get::<_, i64>(10)? != 0,
        last_modified_at: row.get(11)?,
    })
}

/// The columns [`row_to_record`] reads, in its order.
const RECORD_COLUMNS: &str =
    "id, zone_id, name, rtype, content, ttl, priority, disabled, last_modified_at, last_used_at";

/// Asked, under the lock a change is written with, whether what it changes
/// is still what the change was based on.
pub type Check<'a, T> = &'a dyn Fn(&T) -> bool;

/// A [`Check`] for a change that does not depend on what is there.
pub fn any<T>(_: &T) -> bool {
    true
}

/// `current`, or [`DaygleError::Changed`] when `check` no longer knows it.
pub(crate) fn checked<T>(current: Option<T>, what: &str, check: Check<'_, T>) -> Result<Option<T>> {
    match current {
        Some(now) if !check(&now) => Err(DaygleError::Changed(what.to_string())),
        current => Ok(current),
    }
}

fn checked_record(
    conn: &Connection,
    id: &str,
    check: Check<'_, RecordState>,
) -> Result<Option<RecordState>> {
    checked(record_state_in(conn, id)?, "the record", check)
}

/// Store a new, active signing key; returns its id.
fn store_signing_key_in(
    conn: &Connection,
    zone_id: &str,
    algorithm: u8,
    key_der: &[u8],
    created_at: chrono::DateTime<Utc>,
) -> Result<String> {
    let id = Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO dnssec_keys (id, zone_id, algorithm, key_der, state, created_at)
         VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
        params![
            id,
            zone_id,
            algorithm as i64,
            key_der,
            created_at.to_rfc3339()
        ],
    )?;
    Ok(id)
}

/// Whether a zone is to be signed with NSEC3 rather than NSEC.
fn zone_nsec3_in(conn: &Connection, zone_id: &str) -> Result<bool> {
    let nsec3: Option<bool> = conn
        .query_row(
            "SELECT nsec3 FROM zone_dnssec WHERE zone_id = ?1",
            [zone_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(nsec3.unwrap_or(false))
}

/// A zone with its aliases and how it is signed.
fn zone_state_in(conn: &Connection, id: &str) -> Result<Option<ZoneState>> {
    let zone = conn
        .query_row(
            &format!("SELECT {ZONE_COLUMNS} FROM zones WHERE id = ?1"),
            [id],
            row_to_zone,
        )
        .optional()?;
    let Some(zone) = zone else {
        return Ok(None);
    };
    let mut stmt = conn.prepare(
        "SELECT name, zone_id, created_at FROM zone_aliases WHERE zone_id = ?1 ORDER BY name",
    )?;
    let aliases = stmt
        .query_map([id], row_to_zone_alias)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut stmt =
        conn.prepare("SELECT id, state FROM dnssec_keys WHERE zone_id = ?1 ORDER BY id")?;
    let keys = stmt
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let dnssec = !keys.is_empty();
    Ok(Some(ZoneState {
        zone,
        aliases,
        dnssec,
        nsec3: dnssec && zone_nsec3_in(conn, id)?,
        keys,
    }))
}

/// A record with its weight and health check, which only A and AAAA records
/// use.
fn record_state_in(conn: &Connection, id: &str) -> Result<Option<RecordState>> {
    let Some(record) = conn
        .query_row(
            &format!("SELECT {RECORD_COLUMNS} FROM records WHERE id = ?1"),
            [id],
            row_to_record,
        )
        .optional()?
    else {
        return Ok(None);
    };
    if !matches!(record.rtype.as_str(), "A" | "AAAA") {
        return Ok(Some(RecordState {
            record,
            weight: 0,
            health_check: None,
        }));
    }
    let weight = conn
        .query_row(
            "SELECT weight FROM record_weights WHERE record_id = ?1",
            [id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(0);
    let health_check = conn
        .query_row(
            "SELECT kind, port, path, host, interval_secs FROM health_checks WHERE record_id = ?1",
            [id],
            |row| {
                Ok(crate::model::HealthCheck {
                    record_id: id.to_string(),
                    kind: row.get(0)?,
                    port: row.get(1)?,
                    path: row.get(2)?,
                    host: row.get(3)?,
                    interval_secs: row.get(4)?,
                })
            },
        )
        .optional()?;
    Ok(Some(RecordState {
        record,
        weight,
        health_check,
    }))
}

const SPLIT_HORIZON_COLUMNS: &str = "id, domain, networks, ips, records, ttl, disabled, position,
    last_modified_at, last_used_at";

fn row_to_split_horizon_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<SplitHorizonEntry> {
    let networks: Vec<String> = serde_json::from_str(&row.get::<_, String>(2)?).unwrap_or_default();
    let ips: Vec<String> = serde_json::from_str(&row.get::<_, String>(3)?).unwrap_or_default();
    let mut records: Vec<SplitHorizonRecord> =
        serde_json::from_str(&row.get::<_, String>(4)?).unwrap_or_default();
    // Rows written before typed records existed carry ips only; derive the
    // A/AAAA records so callers always see both in sync.
    if records.is_empty() && !ips.is_empty() {
        records = ips_to_records(&ips);
    }
    Ok(SplitHorizonEntry {
        id: row.get(0)?,
        domain: row.get(1)?,
        networks,
        ips,
        records,
        ttl: row.get(5)?,
        disabled: row.get::<_, i64>(6)? != 0,
        position: row.get(7)?,
        last_modified_at: row.get(8)?,
        last_used_at: row.get(9)?,
    })
}

fn split_horizon_entry_in(conn: &Connection, id: &str) -> Result<Option<SplitHorizonEntry>> {
    Ok(conn
        .query_row(
            &format!("SELECT {SPLIT_HORIZON_COLUMNS} FROM split_horizon_entries WHERE id = ?1"),
            [id],
            row_to_split_horizon_entry,
        )
        .optional()?)
}

fn device_name_in(conn: &Connection, address: &str, key: &str) -> Result<String> {
    Ok(conn
        .query_row(
            "SELECT name FROM device_names WHERE client IN (?1, ?2) ORDER BY client = ?2 DESC",
            [address, key],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or_default())
}

fn console_user_in(conn: &Connection, username: &str) -> Result<Option<ConsoleUser>> {
    conn.query_row(
        "SELECT username, password_hash, role, enabled, first_name, last_name, email, created_at,
                    time_zone, date_format, time_format,
                    EXISTS(SELECT 1 FROM console_user_two_factor t
                           WHERE t.username = console_users.username AND t.secret != ''),
                    last_login_at, theme
             FROM console_users WHERE username = ?1",
        [username],
        row_to_console_user,
    )
    .optional()
    .map_err(Into::into)
}

fn row_to_zone_alias(row: &rusqlite::Row<'_>) -> rusqlite::Result<crate::model::ZoneAlias> {
    Ok(crate::model::ZoneAlias {
        name: row.get(0)?,
        zone_id: row.get(1)?,
        created_at: row.get(2)?,
    })
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<Record> {
    Ok(Record {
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
}

fn row_to_key(row: &rusqlite::Row<'_>) -> rusqlite::Result<SigningKeyRecord> {
    Ok(SigningKeyRecord {
        id: row.get(0)?,
        zone_id: row.get(1)?,
        algorithm: row.get::<_, i64>(2)? as u8,
        key_der: row.get(3)?,
        state: row.get(4)?,
        created_at: row.get(5)?,
        retired_at: row.get(6)?,
    })
}

/// JSON-encode a list column, mapping serialization errors to `DaygleError`.
fn encode_json(value: &[String], field: &str) -> Result<String> {
    serde_json::to_string(value).map_err(|e| DaygleError::Database(format!("encode {field}: {e}")))
}

/// Decode a JSON string list column, falling back to empty on malformed data.
fn decode_list(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<Vec<String>> {
    Ok(serde_json::from_str(&row.get::<_, String>(idx)?).unwrap_or_default())
}

/// A group's stored AI enforcement override (`NULL` = follow the global
/// `ai.mode`), spelled as the settings enum serializes it.
fn ai_mode_name(mode: Option<AiMode>) -> Option<&'static str> {
    match mode {
        None => None,
        Some(AiMode::Train) => Some("train"),
        Some(AiMode::Enforce) => Some("enforce"),
    }
}

/// Parse a stored override. Anything unrecognised follows the global mode, so
/// a hand-edited database cannot leave a group with no answer.
fn parse_ai_mode(value: Option<String>) -> Option<AiMode> {
    match value.as_deref() {
        Some("train") => Some(AiMode::Train),
        Some("enforce") => Some(AiMode::Enforce),
        _ => None,
    }
}

/// The `blocking_groups` columns [`row_to_blocking_group`] reads, in order.
const BLOCKING_GROUP_COLUMNS: &str = "id, name, enabled, clients, allow, block, allow_regex,
    block_regex, response, position, blocklists, last_modified_at, ai_mode, safe_search,
    youtube_restricted, schedule, blocked_services, blocked_categories, blocked_security,
    blocked_tlds, block_local_addresses, limit_payloads, sections";

/// Build a [`BlockingGroup`] from a `blocking_groups` row. Malformed JSON
/// list/response columns fall back to safe defaults rather than erroring.
fn row_to_blocking_group(row: &rusqlite::Row<'_>) -> rusqlite::Result<BlockingGroup> {
    let response = serde_json::from_str(&row.get::<_, String>(8)?).unwrap_or_default();
    Ok(BlockingGroup {
        id: row.get(0)?,
        name: row.get(1)?,
        enabled: row.get::<_, i64>(2)? != 0,
        clients: decode_list(row, 3)?,
        allow: decode_list(row, 4)?,
        block: decode_list(row, 5)?,
        allow_regex: decode_list(row, 6)?,
        block_regex: decode_list(row, 7)?,
        blocklists: decode_list(row, 10)?,
        response,
        position: row.get(9)?,
        last_modified_at: row.get(11)?,
        ai_mode: parse_ai_mode(row.get::<_, Option<String>>(12)?),
        safe_search: row.get::<_, i64>(13)? != 0,
        youtube_restricted: row.get::<_, i64>(14)? != 0,
        schedule: serde_json::from_str(&row.get::<_, String>(15)?).unwrap_or_default(),
        blocked_services: decode_list(row, 16)?,
        blocked_categories: decode_list(row, 17)?,
        blocked_security: decode_list(row, 18)?,
        blocked_tlds: decode_list(row, 19)?,
        block_local_addresses: row.get::<_, i64>(20)? != 0,
        limit_payloads: row.get::<_, i64>(21)? != 0,
        // Unreadable modes fall back to deriving each section, as for a
        // group saved before they existed.
        sections: row
            .get::<_, Option<String>>(22)?
            .and_then(|s| serde_json::from_str(&s).ok()),
    })
}

fn blocking_group_in(conn: &Connection, id: &str) -> Result<Option<BlockingGroup>> {
    Ok(conn
        .query_row(
            &format!("SELECT {BLOCKING_GROUP_COLUMNS} FROM blocking_groups WHERE id = ?1"),
            [id],
            row_to_blocking_group,
        )
        .optional()?)
}

/// Whether the Default filtering group has been saved.
fn conn_exists_default(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM blocking_groups WHERE id = ?1)",
        [DEFAULT_GROUP_ID],
        |r| r.get(0),
    )?)
}

/// Build a [`ConsoleUser`] from a `console_users` row.
fn row_to_console_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConsoleUser> {
    let role: String = row.get(2)?;
    Ok(ConsoleUser {
        username: row.get(0)?,
        password_hash: row.get(1)?,
        role: match role.as_str() {
            "viewer" => Role::Viewer,
            _ => Role::Admin,
        },
        enabled: row.get::<_, i64>(3)? != 0,
        first_name: row.get(4)?,
        last_name: row.get(5)?,
        email: row.get(6)?,
        created_at: row.get(7)?,
        preferences: DisplaySettings {
            time_zone: row.get(8)?,
            date_format: row.get(9)?,
            time_format: row.get(10)?,
            theme: row.get(13)?,
        },
        two_factor: row.get(11)?,
        last_login_at: row.get(12)?,
    })
}

/// A console account, with its password hash.
#[derive(Debug, Clone, Serialize)]
pub struct ConsoleUser {
    pub username: String,
    pub password_hash: String,
    pub role: Role,
    pub enabled: bool,
    pub first_name: String,
    pub last_name: String,
    pub email: String,
    pub created_at: String,
    /// The account's own date and time display choices. An empty field
    /// means the server default (`display` in the configuration) applies.
    pub preferences: DisplaySettings,
    /// Whether the account signs in with a code from an authenticator app
    /// as well as its password.
    pub two_factor: bool,
    /// RFC 3339 time of the most recent successful password sign-in.
    pub last_login_at: Option<String>,
}

impl ConsoleUser {
    /// The account as the admin UI should see it: password material redacted.
    pub fn redacted(&self) -> Self {
        Self {
            password_hash: "[redacted]".to_string(),
            ..self.clone()
        }
    }
}

/// Input for creating or updating a console account.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConsoleUserInput {
    pub password_hash: String,
    pub role: Role,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub email: String,
}

/// A TLS certificate managed from the console (created as self-signed or
/// uploaded), stored PEM-encoded in the database. Listeners reference one by
/// `name`; the server materializes it to disk before binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCertificate {
    pub name: String,
    /// Subject/display name (the CN / SAN used when generated self-signed).
    pub server_name: String,
    /// PEM certificate chain (leaf first).
    pub cert_pem: String,
    /// PEM private key.
    pub key_pem: String,
    pub created_at: String,
}

/// A certificate, its ACME settings, or both: one that was requested is not
/// issued yet, and one that was uploaded is not renewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateState {
    pub cert: Option<TlsCertificate>,
    pub acme: Option<AcmeCertificate>,
}

fn certificate_state_in(conn: &Connection, name: &str) -> Result<Option<CertificateState>> {
    let cert = crate::ha_store::HaWrite(conn).get_tls_certificate(name)?;
    let acme = acme_certificate_in(conn, name)?;
    let there = cert.is_some() || acme.is_some();
    Ok(there.then_some(CertificateState { cert, acme }))
}

fn row_to_tls_certificate(row: &rusqlite::Row<'_>) -> rusqlite::Result<TlsCertificate> {
    Ok(TlsCertificate {
        name: row.get(0)?,
        server_name: row.get(1)?,
        cert_pem: row.get(2)?,
        key_pem: row.get(3)?,
        created_at: row.get(4)?,
    })
}

// ---- TLS certificates (console-managed) ---------------------------------

impl ZoneStore {
    /// List every managed TLS certificate ordered by name.
    pub fn list_tls_certificates(&self) -> Result<Vec<TlsCertificate>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT name, server_name, cert_pem, key_pem, created_at
             FROM tls_certificates ORDER BY name",
        )?;
        let rows = stmt.query_map([], row_to_tls_certificate)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get_tls_certificate(&self, name: &str) -> Result<Option<TlsCertificate>> {
        let conn = self.read_conn()?;
        crate::ha_store::HaWrite(&conn).get_tls_certificate(name)
    }

    /// Insert or replace a managed TLS certificate (keyed by `name`).
    pub fn put_tls_certificate(&self, cert: &TlsCertificate) -> Result<()> {
        let conn = self.lock_conn()?;
        crate::ha_store::HaWrite(&conn).put_tls_certificate(cert)
    }

    /// [`Self::put_tls_certificate`], unless `refuse` gives an error for what
    /// the name stands for now.
    pub fn put_tls_certificate_if(
        &self,
        cert: &TlsCertificate,
        refuse: impl FnOnce(Option<&CertificateState>) -> Result<()>,
    ) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        refuse(certificate_state_in(&tx, &cert.name)?.as_ref())?;
        crate::ha_store::HaWrite(&tx).put_tls_certificate(cert)?;
        tx.commit()?;
        Ok(())
    }

    /// Delete a managed TLS certificate by name (and stop renewing it, if
    /// it came from an ACME CA). Returns whether one existed.
    pub fn delete_tls_certificate(
        &self,
        name: &str,
        check: Check<'_, CertificateState>,
    ) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        checked(certificate_state_in(&tx, name)?, "the certificate", check)?;
        let deleted = crate::ha_store::HaWrite(&tx).delete_tls_certificate(name)?;
        tx.commit()?;
        Ok(deleted)
    }

    /// A certificate with how it is renewed.
    pub fn certificate_state(&self, name: &str) -> Result<Option<CertificateState>> {
        let conn = self.read_conn()?;
        certificate_state_in(&conn, name)
    }
}

/// A certificate issued and renewed by an ACME CA such as Let's Encrypt.
/// Its key and chain live in `tls_certificates` under the same name once
/// issued.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeCertificate {
    pub name: String,
    pub domains: Vec<String>,
    /// How control of the names is proven: `http` (HTTP-01, served by the
    /// web console) or `dns` (DNS-01, a TXT record in a zone hosted here).
    pub challenge: String,
    /// `pending` (being issued), `valid` or `failed`.
    pub status: String,
    pub last_error: String,
    /// UNIX time of the last issue or renewal attempt.
    pub last_attempt: i64,
}

fn row_to_acme_certificate(row: &rusqlite::Row<'_>) -> rusqlite::Result<AcmeCertificate> {
    let domains: String = row.get(1)?;
    Ok(AcmeCertificate {
        name: row.get(0)?,
        domains: serde_json::from_str(&domains).unwrap_or_default(),
        challenge: row.get(2)?,
        status: row.get(3)?,
        last_error: row.get(4)?,
        last_attempt: row.get(5)?,
    })
}

fn put_acme_certificate_in(conn: &Connection, cert: &AcmeCertificate) -> Result<()> {
    conn.execute(
        "INSERT INTO acme_certificates (name, domains, challenge, status, last_error, last_attempt)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(name) DO UPDATE SET
            domains = excluded.domains, challenge = excluded.challenge,
            status = excluded.status, last_error = excluded.last_error,
            last_attempt = excluded.last_attempt",
        params![
            cert.name,
            serde_json::to_string(&cert.domains).expect("strings serialize"),
            cert.challenge,
            cert.status,
            cert.last_error,
            cert.last_attempt
        ],
    )?;
    Ok(())
}

fn acme_certificate_in(conn: &Connection, name: &str) -> Result<Option<AcmeCertificate>> {
    conn.query_row(
        "SELECT name, domains, challenge, status, last_error, last_attempt
         FROM acme_certificates WHERE name = ?1",
        [name],
        row_to_acme_certificate,
    )
    .optional()
    .map_err(Into::into)
}

impl ZoneStore {
    pub fn list_acme_certificates(&self) -> Result<Vec<AcmeCertificate>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT name, domains, challenge, status, last_error, last_attempt
             FROM acme_certificates ORDER BY name",
        )?;
        let rows = stmt.query_map([], row_to_acme_certificate)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get_acme_certificate(&self, name: &str) -> Result<Option<AcmeCertificate>> {
        let conn = self.read_conn()?;
        acme_certificate_in(&conn, name)
    }

    /// Insert or replace an ACME certificate's settings and state.
    pub fn put_acme_certificate(&self, cert: &AcmeCertificate) -> Result<()> {
        let conn = self.lock_conn()?;
        put_acme_certificate_in(&conn, cert)
    }

    /// [`Self::put_acme_certificate`], if there is no certificate of that
    /// name yet. Returns whether it was added.
    pub fn add_acme_certificate(&self, cert: &AcmeCertificate) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        if certificate_state_in(&tx, &cert.name)?.is_some() {
            return Ok(false);
        }
        put_acme_certificate_in(&tx, cert)?;
        tx.commit()?;
        Ok(true)
    }

    /// Record the outcome of an issue or renewal attempt.
    pub fn set_acme_certificate_status(
        &self,
        name: &str,
        status: &str,
        last_error: &str,
        last_attempt: i64,
    ) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE acme_certificates SET status = ?2, last_error = ?3, last_attempt = ?4
             WHERE name = ?1",
            params![name, status, last_error, last_attempt],
        )?;
        Ok(())
    }
}

// ---- Two-factor login --------------------------------------------------

/// An account's two-factor state. `secret` is set once two-factor login is
/// on; `pending_secret` while it is being set up (until a first code
/// confirms the authenticator app has it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TwoFactor {
    pub secret: String,
    pub pending_secret: String,
    /// Hashes of the unused recovery codes.
    pub recovery_hashes: Vec<String>,
    /// Time step of the last code accepted (a code works once).
    pub last_step: u64,
}

impl ZoneStore {
    pub fn get_two_factor(&self, username: &str) -> Result<Option<TwoFactor>> {
        let conn = self.read_conn()?;
        let row: Option<(String, String, String, i64)> = conn
            .query_row(
                "SELECT secret, pending_secret, recovery_hashes, last_step
                 FROM console_user_two_factor WHERE username = ?1",
                [username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        Ok(
            row.map(|(secret, pending_secret, hashes, last_step)| TwoFactor {
                secret,
                pending_secret,
                recovery_hashes: serde_json::from_str(&hashes).unwrap_or_default(),
                last_step: last_step.max(0) as u64,
            }),
        )
    }

    /// Start setting up two-factor login: keep `secret` until a code
    /// confirms it. Two-factor login already on stays on meanwhile.
    pub fn set_two_factor_pending(&self, username: &str, secret: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO console_user_two_factor (username, pending_secret) VALUES (?1, ?2)
             ON CONFLICT(username) DO UPDATE SET pending_secret = excluded.pending_secret",
            params![username, secret],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                DaygleError::NotFound(format!("user '{username}'"))
            }
            other => other.into(),
        })?;
        Ok(())
    }

    /// Turn two-factor login on with the pending secret, confirmed by the
    /// code for `step`, and these recovery code hashes.
    pub fn enable_two_factor(
        &self,
        username: &str,
        step: u64,
        recovery_hashes: &[String],
    ) -> Result<()> {
        let conn = self.lock_conn()?;
        let n = conn.execute(
            "UPDATE console_user_two_factor
             SET secret = pending_secret, pending_secret = '', recovery_hashes = ?2, last_step = ?3
             WHERE username = ?1 AND pending_secret != ''",
            params![
                username,
                serde_json::to_string(recovery_hashes).expect("strings serialize"),
                step as i64
            ],
        )?;
        if n == 0 {
            return Err(DaygleError::Config(
                "start two-factor setup first".to_string(),
            ));
        }
        Ok(())
    }

    /// Replace the recovery codes.
    pub fn set_two_factor_recovery(
        &self,
        username: &str,
        recovery_hashes: &[String],
    ) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE console_user_two_factor SET recovery_hashes = ?2 WHERE username = ?1",
            params![
                username,
                serde_json::to_string(recovery_hashes).expect("strings serialize")
            ],
        )?;
        Ok(())
    }

    /// Record that the code for `step` was used. False when it (or a later
    /// one) already was: a code works once, even when two sign-ins race.
    pub fn use_two_factor_step(&self, username: &str, step: u64) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.execute(
            "UPDATE console_user_two_factor SET last_step = ?2
             WHERE username = ?1 AND last_step < ?2",
            params![username, step as i64],
        )? > 0)
    }

    /// Use up the recovery code with this hash. False when it is not one of
    /// the account's unused codes.
    pub fn use_two_factor_recovery_code(&self, username: &str, hash: &str) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let stored: Option<String> = tx
            .query_row(
                "SELECT recovery_hashes FROM console_user_two_factor WHERE username = ?1",
                [username],
                |r| r.get(0),
            )
            .optional()?;
        let mut hashes: Vec<String> = stored
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let before = hashes.len();
        hashes.retain(|h| h != hash);
        if hashes.len() == before {
            return Ok(false);
        }
        tx.execute(
            "UPDATE console_user_two_factor SET recovery_hashes = ?2 WHERE username = ?1",
            params![
                username,
                serde_json::to_string(&hashes).expect("strings serialize")
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Turn two-factor login off (and drop any setup in progress). Returns
    /// whether it was on.
    pub fn disable_two_factor(&self, username: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let was_on: bool = conn
            .query_row(
                "SELECT secret != '' FROM console_user_two_factor WHERE username = ?1",
                [username],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false);
        conn.execute(
            "DELETE FROM console_user_two_factor WHERE username = ?1",
            [username],
        )?;
        Ok(was_on)
    }
}

// ---- Login sessions and API tokens ---------------------------------------

/// A stored login session (the token itself is never stored, only its
/// hash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSession {
    pub token_hash: String,
    pub username: String,
    pub role: Role,
    /// UNIX seconds.
    pub expires_at: i64,
}

/// A personal API token: a long-lived credential for scripts, made by a
/// signed-in account for itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiToken {
    pub id: String,
    pub username: String,
    pub name: String,
    #[serde(skip)]
    pub token_hash: String,
    /// Limited to reading, whatever the account's role.
    pub read_only: bool,
    /// UNIX seconds; `last_used_at` 0 = never, `expires_at` 0 = never.
    pub created_at: i64,
    pub last_used_at: i64,
    pub expires_at: i64,
}

fn role_from_str(role: &str) -> Role {
    if role == Role::Viewer.as_str() {
        Role::Viewer
    } else {
        Role::Admin
    }
}

fn row_to_api_token(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApiToken> {
    Ok(ApiToken {
        id: row.get(0)?,
        username: row.get(1)?,
        name: row.get(2)?,
        token_hash: row.get(3)?,
        read_only: row.get::<_, i64>(4)? != 0,
        created_at: row.get(5)?,
        last_used_at: row.get(6)?,
        expires_at: row.get(7)?,
    })
}

const API_TOKEN_COLUMNS: &str =
    "id, username, name, token_hash, read_only, created_at, last_used_at, expires_at";

impl ZoneStore {
    pub fn put_session(&self, session: &StoredSession) -> Result<()> {
        let conn = self.lock_conn()?;
        // Expired sessions are otherwise only deleted by `load_sessions` at
        // startup, so a server that stays up for months kept one row per
        // login for ever. Clearing them here bounds the table at the live
        // sessions.
        conn.execute(
            "DELETE FROM console_sessions WHERE expires_at <= ?1",
            [chrono::Utc::now().timestamp()],
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO console_sessions (token_hash, username, role, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                session.token_hash,
                session.username,
                session.role.as_str(),
                session.expires_at
            ],
        )?;
        Ok(())
    }

    /// Unexpired sessions (expired ones are deleted).
    pub fn load_sessions(&self, now: i64) -> Result<Vec<StoredSession>> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM console_sessions WHERE expires_at <= ?1", [now])?;
        let mut stmt =
            conn.prepare("SELECT token_hash, username, role, expires_at FROM console_sessions")?;
        let rows = stmt.query_map([], |r| {
            let role: String = r.get(2)?;
            Ok(StoredSession {
                token_hash: r.get(0)?,
                username: r.get(1)?,
                role: role_from_str(&role),
                expires_at: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM console_sessions WHERE token_hash = ?1",
            [token_hash],
        )?;
        Ok(())
    }

    /// Delete `username`'s sessions, except the one with `keep_hash`.
    pub fn delete_user_sessions(&self, username: &str, keep_hash: Option<&str>) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM console_sessions WHERE username = ?1 AND token_hash != ?2",
            params![username, keep_hash.unwrap_or("")],
        )?;
        Ok(())
    }

    pub fn create_api_token(&self, token: &ApiToken) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            &format!("INSERT INTO api_tokens ({API_TOKEN_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"),
            params![
                token.id,
                token.username,
                token.name,
                token.token_hash,
                token.read_only as i64,
                token.created_at,
                token.last_used_at,
                token.expires_at
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                DaygleError::NotFound(format!("user '{}'", token.username))
            }
            other => other.into(),
        })?;
        Ok(())
    }

    /// `username`'s tokens, newest first.
    pub fn list_api_tokens(&self, username: &str) -> Result<Vec<ApiToken>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {API_TOKEN_COLUMNS} FROM api_tokens WHERE username = ?1
             ORDER BY created_at DESC, name"
        ))?;
        let rows = stmt.query_map([username], row_to_api_token)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn find_api_token(&self, token_hash: &str) -> Result<Option<ApiToken>> {
        let conn = self.read_conn()?;
        conn.query_row(
            &format!("SELECT {API_TOKEN_COLUMNS} FROM api_tokens WHERE token_hash = ?1"),
            [token_hash],
            row_to_api_token,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Note that the token was used (at most once a minute).
    pub fn touch_api_token(&self, id: &str, now: i64) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE api_tokens SET last_used_at = ?2 WHERE id = ?1 AND last_used_at < ?2 - 60",
            params![id, now],
        )?;
        Ok(())
    }

    /// Delete one of `username`'s tokens. Returns whether it existed.
    pub fn delete_api_token(&self, username: &str, id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.execute(
            "DELETE FROM api_tokens WHERE id = ?1 AND username = ?2",
            params![id, username],
        )? > 0)
    }
}

// ---- Audit log ------------------------------------------------------------

/// One change made through the API (or a sign-in): who, how, what, and
/// whether it worked. Request bodies are never kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    /// UNIX seconds.
    pub ts: i64,
    pub username: String,
    /// How the caller signed in: `session`, `api_token`, `static_token`,
    /// `open` (authentication turned off), or `password` for a sign-in.
    pub via: String,
    pub client: String,
    /// What was done, in words ("Created zone", "Signed in"...).
    pub action: String,
    pub method: String,
    pub path: String,
    /// HTTP status of the response.
    pub status: u16,
}

/// Filters for [`ZoneStore::search_audit_log`].
#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    /// Only entries older than this id (paging).
    pub before_id: Option<i64>,
    pub username: Option<String>,
    /// Matches the action or path.
    pub text: Option<String>,
    pub limit: u32,
}

/// Audit entries older than this are dropped.
const AUDIT_KEEP_SECS: i64 = 365 * 86_400;

impl ZoneStore {
    pub fn add_audit_entry(&self, entry: &AuditEntry) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO audit_log (ts, username, via, client, action, method, path, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                entry.ts,
                entry.username,
                entry.via,
                entry.client,
                entry.action,
                entry.method,
                entry.path,
                entry.status
            ],
        )?;
        // Trim now and then rather than on every write.
        if conn.last_insert_rowid() % 500 == 0 {
            conn.execute(
                "DELETE FROM audit_log WHERE ts < ?1",
                [entry.ts - AUDIT_KEEP_SECS],
            )?;
        }
        Ok(())
    }

    /// Newest first.
    pub fn search_audit_log(&self, query: &AuditQuery) -> Result<Vec<AuditEntry>> {
        let conn = self.read_conn()?;
        let mut sql = String::from(
            "SELECT id, ts, username, via, client, action, method, path, status
             FROM audit_log WHERE 1 = 1",
        );
        let mut values: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if let Some(before) = query.before_id {
            sql.push_str(" AND id < ?");
            values.push(Box::new(before));
        }
        if let Some(user) = query.username.as_ref().filter(|u| !u.is_empty()) {
            sql.push_str(" AND username = ?");
            values.push(Box::new(user.clone()));
        }
        if let Some(text) = query.text.as_ref().filter(|t| !t.is_empty()) {
            sql.push_str(" AND (action LIKE ? OR path LIKE ?)");
            let pattern = format!("%{}%", text.replace(['%', '_'], ""));
            values.push(Box::new(pattern.clone()));
            values.push(Box::new(pattern));
        }
        sql.push_str(" ORDER BY id DESC LIMIT ?");
        values.push(Box::new(i64::from(query.limit.clamp(1, 1000))));
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(values.iter().map(|v| v.as_ref())),
            |r| {
                Ok(AuditEntry {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    username: r.get(2)?,
                    via: r.get(3)?,
                    client: r.get(4)?,
                    action: r.get(5)?,
                    method: r.get(6)?,
                    path: r.get(7)?,
                    status: r.get::<_, i64>(8)? as u16,
                })
            },
        )?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }
}

// ---- Console users (login accounts) ------------------------------------

impl ZoneStore {
    /// List every console account ordered by username.
    pub fn list_console_users(&self) -> Result<Vec<ConsoleUser>> {
        let conn = self.read_conn()?;
        crate::ha_store::HaWrite(&conn).list_console_users()
    }

    /// Number of console accounts (enabled or not). Cheaper than listing
    /// them for callers that only need to know whether any exist.
    pub fn count_console_users(&self) -> Result<usize> {
        let conn = self.read_conn()?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM console_users", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    /// Count enabled admin accounts (used by the last-admin guard).
    pub fn count_enabled_admins(&self) -> Result<usize> {
        let conn = self.read_conn()?;
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM console_users WHERE role = 'admin' AND enabled = 1",
            [],
            |r| r.get(0),
        )?;
        Ok(n as usize)
    }

    pub fn get_console_user(&self, username: &str) -> Result<Option<ConsoleUser>> {
        let conn = self.read_conn()?;
        console_user_in(&conn, username)
    }

    /// Create a console account. The password must already be hashed.
    pub fn create_console_user(
        &self,
        username: &str,
        input: &ConsoleUserInput,
    ) -> Result<ConsoleUser> {
        validate_username(username)?;
        let user = ConsoleUser {
            username: username.to_string(),
            password_hash: input.password_hash.clone(),
            role: input.role,
            enabled: input.enabled,
            first_name: input.first_name.clone(),
            last_name: input.last_name.clone(),
            email: input.email.clone(),
            created_at: Utc::now().to_rfc3339(),
            preferences: DisplaySettings {
                time_zone: String::new(),
                date_format: String::new(),
                time_format: String::new(),
                theme: String::new(),
            },
            two_factor: false,
            last_login_at: None,
        };
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO console_users (username, password_hash, role, enabled, first_name, last_name, email, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                user.username,
                user.password_hash,
                user.role.as_str(),
                user.enabled as i64,
                user.first_name,
                user.last_name,
                user.email,
                user.created_at
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(ref failure, _)
                if failure.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY =>
            {
                DaygleError::AlreadyExists(format!("user '{username}'"))
            }
            other => other.into(),
        })?;
        Ok(user)
    }

    /// Record a successful interactive login for an existing console user.
    pub fn touch_console_user_login(&self, username: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        let changed = conn.execute(
            "UPDATE console_users SET last_login_at = ?2 WHERE username = ?1",
            params![username, Utc::now().to_rfc3339()],
        )?;
        if changed == 0 {
            return Err(DaygleError::NotFound(format!("user '{username}'")));
        }
        Ok(())
    }

    /// Store a console account's own display preferences (empty fields
    /// fall back to the server default).
    pub fn set_console_user_preferences(
        &self,
        username: &str,
        preferences: &DisplaySettings,
        check: Check<'_, DisplaySettings>,
    ) -> Result<()> {
        preferences
            .check(true)
            .map_err(DaygleError::InvalidRecord)?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let current = console_user_in(&tx, username)?.map(|user| user.preferences);
        checked(current, "the preferences", check)?;
        let n = tx.execute(
            "UPDATE console_users SET time_zone = ?2, date_format = ?3, time_format = ?4,
                    theme = ?5
             WHERE username = ?1",
            params![
                username,
                preferences.time_zone,
                preferences.date_format,
                preferences.time_format,
                preferences.theme
            ],
        )?;
        if n == 0 {
            return Err(DaygleError::NotFound(format!("user '{username}'")));
        }
        tx.commit()?;
        Ok(())
    }

    /// Apply several changes to a console account at once: all of them or,
    /// on any error, none. `None` leaves a field unchanged. Refuses a change
    /// that would leave no enabled admin.
    #[allow(clippy::too_many_arguments)]
    pub fn update_console_user(
        &self,
        username: &str,
        password_hash: Option<&str>,
        role: Option<Role>,
        enabled: Option<bool>,
        first_name: Option<&str>,
        last_name: Option<&str>,
        email: Option<&str>,
    ) -> Result<()> {
        let conn = self.lock_conn()?;
        let (current_role, was_enabled): (String, i64) = conn
            .query_row(
                "SELECT role, enabled FROM console_users WHERE username = ?1",
                [username],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| DaygleError::Config(format!("user '{username}' not found")))?;
        let enabled_admin = current_role == Role::Admin.as_str() && was_enabled != 0;
        let demoted = role.is_some_and(|r| r != Role::Admin);
        let disabled = enabled == Some(false);
        if enabled_admin && (demoted || disabled) {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM console_users WHERE role = 'admin' AND enabled = 1",
                [],
                |r| r.get(0),
            )?;
            if count <= 1 {
                return Err(DaygleError::Config(if demoted {
                    "cannot demote the last enabled admin".to_string()
                } else {
                    "cannot disable the last enabled admin".to_string()
                }));
            }
        }
        // One statement, under the writer lock: the changes land together.
        let n = conn.execute(
            "UPDATE console_users
             SET password_hash = COALESCE(?2, password_hash),
                 role          = COALESCE(?3, role),
                 enabled       = COALESCE(?4, enabled),
                 first_name    = COALESCE(?5, first_name),
                 last_name     = COALESCE(?6, last_name),
                 email         = COALESCE(?7, email)
             WHERE username = ?1",
            params![
                username,
                password_hash,
                role.map(|r| r.as_str()),
                enabled.map(i64::from),
                first_name,
                last_name,
                email
            ],
        )?;
        if n == 0 {
            return Err(DaygleError::Config(format!("user '{username}' not found")));
        }
        Ok(())
    }

    /// Set a console account's stored password hash.
    pub fn set_console_user_password(&self, username: &str, password_hash: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        let n = conn.execute(
            "UPDATE console_users SET password_hash = ?2 WHERE username = ?1",
            params![username, password_hash],
        )?;
        if n == 0 {
            return Err(DaygleError::Config(format!("user '{username}' not found")));
        }
        Ok(())
    }

    /// Replace a console account's password hash with a stronger hash of
    /// the same password, but only if `old_hash` is still the stored one:
    /// a password change that lands first is never overwritten. Returns
    /// whether the hash was replaced. Sessions are deliberately left alone
    /// (the password did not change).
    pub fn upgrade_console_user_password(
        &self,
        username: &str,
        old_hash: &str,
        new_hash: &str,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let n = conn.execute(
            "UPDATE console_users SET password_hash = ?3
             WHERE username = ?1 AND password_hash = ?2",
            params![username, old_hash, new_hash],
        )?;
        Ok(n > 0)
    }

    /// Delete a console account. Returns whether a row was removed.
    ///
    /// Refuses to delete the last enabled admin.
    pub fn delete_console_user(&self, username: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT role, enabled FROM console_users WHERE username = ?1",
                [username],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((role, was_enabled)) = row else {
            return Err(DaygleError::Config(format!("user '{username}' not found")));
        };
        if role == Role::Admin.as_str() && was_enabled != 0 {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM console_users WHERE role = 'admin' AND enabled = 1",
                [],
                |r| r.get(0),
            )?;
            if count <= 1 {
                return Err(DaygleError::Config(
                    "cannot delete the last enabled admin".to_string(),
                ));
            }
        }
        let n = conn.execute("DELETE FROM console_users WHERE username = ?1", [username])?;
        Ok(n > 0)
    }

    /// The email of the earliest-created enabled administrator that has
    /// one (normally the account made at first-run setup), or `None`.
    pub fn first_admin_email(&self) -> Result<Option<String>> {
        let conn = self.read_conn()?;
        conn.query_row(
            "SELECT email FROM console_users
             WHERE role = 'admin' AND enabled = 1 AND TRIM(email) != ''
             ORDER BY created_at, username LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map(|e| e.map(|e| e.trim().to_string()))
        .map_err(Into::into)
    }
}

fn validate_username(username: &str) -> Result<()> {
    if username.is_empty() || username.len() > 64 || username.contains(char::is_whitespace) {
        return Err(DaygleError::Config(
            "username must be 1-64 characters with no whitespace".to_string(),
        ));
    }
    Ok(())
}

// ---- Runtime settings (DB-backed overlay) -------------------------------

impl ZoneStore {
    /// Read the DB-backed runtime settings, deserialized into `T`.
    /// `Ok(None)` when nothing has been persisted yet (first boot).
    pub fn get_runtime_settings<T: serde::de::DeserializeOwned>(&self) -> Result<Option<T>> {
        let conn = self.lock_conn()?;
        let text: Option<String> = conn
            .query_row(
                "SELECT value FROM runtime_settings WHERE name = 'runtime'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match text {
            None => Ok(None),
            Some(text) => serde_json::from_str(&text).map(Some).map_err(|e| {
                DaygleError::Config(format!("stored runtime settings are invalid: {e}"))
            }),
        }
    }

    /// A setting stored on its own (beside the runtime overlay) under
    /// `name`, such as the ACME settings and account.
    pub fn get_named_setting<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
    ) -> Result<Option<T>> {
        let conn = self.lock_conn()?;
        crate::ha_store::HaWrite(&conn).get_named_setting(name)
    }

    pub fn put_named_setting<T: serde::Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let conn = self.lock_conn()?;
        crate::ha_store::HaWrite(&conn).put_named_setting(name, value)
    }

    /// Change a stored setting (its default when it was never stored) and
    /// return it, in one transaction, so that changes made at the same time
    /// all count. Nothing is stored when `change` fails.
    pub fn update_named_setting<T: serde::Serialize + serde::de::DeserializeOwned + Default>(
        &self,
        name: &str,
        change: impl FnOnce(&mut T) -> Result<()>,
    ) -> Result<T> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let settings = crate::ha_store::HaWrite(&tx);
        let mut value: T = settings.get_named_setting(name)?.unwrap_or_default();
        change(&mut value)?;
        settings.put_named_setting(name, &value)?;
        tx.commit()?;
        Ok(value)
    }

    /// Persist the DB-backed runtime settings, replacing any previous value.
    pub fn put_runtime_settings<T: serde::Serialize>(&self, settings: &T) -> Result<()> {
        let conn = self.lock_conn()?;
        crate::ha_store::HaWrite(&conn).put_runtime_settings(settings)
    }
}

// ---- Query logs (searchable per-query history) ---------------------------

/// One recorded query: a row of the searchable query log.
#[derive(Debug, Clone, Serialize)]
pub struct QueryLogRow {
    pub id: i64,
    /// RFC 3339 timestamp.
    pub ts: String,
    pub client: String,
    pub qname: String,
    pub qtype: String,
    /// Transport: `udp`, `tcp`, `tls`, `https`, `quic`, `h3`.
    pub protocol: String,
    /// Outcome classification (`authoritative`, `recursive`, `blocked`, ...).
    pub outcome: String,
    /// Response code (`NOERROR`, `NXDOMAIN`, ...) when known.
    pub rcode: Option<String>,
    pub elapsed_ms: i64,
    /// Why it was blocked, for blocked queries (`null` otherwise, and for
    /// queries logged before reasons were kept).
    pub block: Option<daygle_dns_core::block_log::BlockReason>,
    /// The DNS account the query came from, when it named one.
    #[serde(default)]
    pub account: Option<String>,
}

/// Filters for [`ZoneStore::search_query_logs`]; `None`/empty means unfiltered.
#[derive(Debug, Clone, Default)]
pub struct QueryLogFilter {
    pub client: Option<String>,
    /// Exact qname, or a `*`-wildcard / substring pattern.
    pub qname: Option<String>,
    pub qtype: Option<String>,
    pub protocol: Option<String>,
    pub outcome: Option<String>,
    pub rcode: Option<String>,
    /// What blocked it (a `block.source` value).
    pub block_source: Option<String>,
    /// The DNS account it came from (exact name).
    pub account: Option<String>,
    /// Inclusive lower bound (RFC 3339).
    pub from: Option<String>,
    /// Inclusive upper bound (RFC 3339).
    pub to: Option<String>,
    /// 1-based page (default 1).
    pub page: Option<u32>,
    /// Rows per page (default 50; capped at 500, or 10 000 for an export).
    pub per_page: Option<u32>,
}

/// Escape a LIKE pattern so user input matches literally, then translate a
/// leading or trailing `*` into a `%` wildcard. Plain input becomes a
/// substring match, matching how the GUI search box feels.
fn qname_like_pattern(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return "%".to_string();
    }
    let escaped = trimmed
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    if let Some(stripped) = escaped.strip_prefix('*') {
        format!("%{}", stripped)
    } else if let Some(stripped) = escaped.strip_suffix('*') {
        format!("{}%", stripped)
    } else {
        format!("%{}%", escaped)
    }
}

impl ZoneStore {
    /// Every DHCP lease (and offer), by address.
    pub fn list_dhcp_leases(&self) -> Result<Vec<daygle_dns_core::dhcp::DhcpLease>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT address, scope, client_id, hw_address, hostname, state, expires,
                    dns_name, dns_records, updated_at
             FROM dhcp_leases ORDER BY address",
        )?;
        let rows = stmt.query_map([], |r| {
            let address: String = r.get(0)?;
            Ok((
                address,
                daygle_dns_core::dhcp::DhcpLease {
                    address: std::net::IpAddr::from([0, 0, 0, 0]),
                    scope: r.get(1)?,
                    client_id: r.get(2)?,
                    hw_address: r.get(3)?,
                    hostname: r.get(4)?,
                    state: r.get(5)?,
                    expires: r.get(6)?,
                    dns_name: r.get(7)?,
                    dns_records: decode_list(r, 8)?,
                    updated_at: r.get(9)?,
                },
            ))
        })?;
        let mut leases = Vec::new();
        for row in rows {
            let (address, mut lease) = row?;
            // A row whose address does not parse is skipped, not fatal.
            if let Ok(ip) = address.parse() {
                lease.address = ip;
                leases.push(lease);
            }
        }
        Ok(leases)
    }

    /// Create or replace the lease on `lease.address`.
    pub fn put_dhcp_lease(&self, lease: &daygle_dns_core::dhcp::DhcpLease) -> Result<()> {
        let records = encode_json(&lease.dns_records, "dns_records")?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO dhcp_leases (address, scope, client_id, hw_address, hostname, state,
                 expires, dns_name, dns_records, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(address) DO UPDATE SET scope = ?2, client_id = ?3, hw_address = ?4,
                 hostname = ?5, state = ?6, expires = ?7, dns_name = ?8, dns_records = ?9,
                 updated_at = ?10",
            params![
                lease.address.to_string(),
                lease.scope,
                lease.client_id,
                lease.hw_address,
                lease.hostname,
                lease.state,
                lease.expires,
                lease.dns_name,
                records,
                lease.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Forget the lease on `address`; whether there was one.
    pub fn delete_dhcp_lease(&self, address: &std::net::IpAddr) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.execute(
            "DELETE FROM dhcp_leases WHERE address = ?1",
            [address.to_string()],
        )? > 0)
    }

    /// The names given to devices by hand: (MAC or IP address, name).
    pub fn list_device_names(&self) -> Result<Vec<(String, String)>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare("SELECT client, name FROM device_names ORDER BY client")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// The name given by hand to the device at `address`, kept under `key`
    /// (its MAC address when known, else the address); empty when there is
    /// none.
    pub fn device_name(&self, address: &str, key: &str) -> Result<String> {
        let conn = self.read_conn()?;
        device_name_in(&conn, address, key)
    }

    /// Name that device; an empty name forgets it. A name kept for its
    /// address gives way to one kept for the device.
    pub fn set_device_name(
        &self,
        address: &str,
        key: &str,
        name: &str,
        check: Check<'_, String>,
    ) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        checked(
            Some(device_name_in(&tx, address, key)?),
            "the device's name",
            check,
        )?;
        tx.execute(
            "DELETE FROM device_names WHERE client IN (?1, ?2)",
            [address, key],
        )?;
        if !name.is_empty() {
            tx.execute(
                "INSERT INTO device_names (client, name, updated_at) VALUES (?1, ?2, ?3)",
                params![key, name, Utc::now().to_rfc3339()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The clients in the query log from `since` (RFC 3339) on, busiest
    /// first, at most `limit`.
    pub fn recent_clients(&self, since: &str, limit: usize) -> Result<Vec<ClientActivity>> {
        let conn = self.log_read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT client, COUNT(*), COALESCE(SUM(outcome = 'blocked'), 0), MAX(ts)
             FROM query_logs WHERE ts >= ?1
             GROUP BY client ORDER BY COUNT(*) DESC, client LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![since, limit as i64], |r| {
                Ok(ClientActivity {
                    client: r.get(0)?,
                    queries: r.get::<_, i64>(1)? as u64,
                    blocked: r.get::<_, i64>(2)? as u64,
                    last_seen: r.get(3)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

/// Query counts for one client in a report.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClientActivity {
    pub client: String,
    pub queries: u64,
    pub blocked: u64,
    /// RFC 3339.
    pub last_seen: String,
}

/// A name and how many times it was asked.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NameCount {
    pub name: String,
    pub count: u64,
}

/// A blocked name, how often it was blocked, and the rule that blocked
/// the most of those queries.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BlockedName {
    pub name: String,
    pub count: u64,
    /// What blocked the dominant share (a `BlockReason` source). Empty for
    /// blocks logged before reasons were kept.
    pub source: String,
    /// The filtering group that decided, when known.
    pub group: Option<String>,
    /// The blocklist entry or list that matched, when known.
    pub matched: Option<String>,
}

/// Queries and blocks in one hour of a report's period.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HourCount {
    /// RFC 3339: the start of the hour, in UTC.
    pub hour: String,
    pub queries: u64,
    pub blocked: u64,
}

/// How many queries one blocking rule blocked: what blocked them (a
/// `BlockReason` source), and the group and entry/list/zone when known.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BlockRuleCount {
    /// Empty for blocks logged before reasons were kept.
    pub source: String,
    pub group: Option<String>,
    pub matched: Option<String>,
    pub count: u64,
}

/// A name that failed to resolve, and how often with that response code.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FailingName {
    pub name: String,
    pub rcode: String,
    pub count: u64,
}

/// How long resolved (recursive) queries took, in milliseconds.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct LatencySummary {
    /// How many queries the figures cover.
    pub queries: u64,
    pub average_ms: u64,
    pub median_ms: u64,
    pub p95_ms: u64,
    pub max_ms: u64,
}

/// A name that was slow to resolve.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SlowName {
    pub name: String,
    pub queries: u64,
    pub average_ms: u64,
    pub max_ms: u64,
}

/// A name asked for the first time (in the kept query log) in the period.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NewName {
    pub name: String,
    /// RFC 3339.
    pub first_seen: String,
    pub queries: u64,
    pub blocked: u64,
}

/// Queries one hosted zone (or one of its aliases) answered.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ZoneTraffic {
    pub zone: String,
    pub queries: u64,
    /// Of those, answered NXDOMAIN (a name the zone does not have).
    pub nxdomain: u64,
}

/// Encrypted queries grouped by the account name recorded at query time.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DnsAccountTraffic {
    pub with_account: u64,
    pub without_account: u64,
    pub top_accounts: Vec<DnsAccountActivity>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DnsAccountActivity {
    pub account: String,
    pub queries: u64,
    pub blocked: u64,
}

/// A summary of the query log since a moment (for one client, or all).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct QueryLogReport {
    /// RFC 3339: the start of the period.
    pub since: String,
    pub queries: u64,
    pub blocked: u64,
    /// Distinct clients.
    pub clients_seen: u64,
    /// The most active clients.
    pub clients: Vec<ClientActivity>,
    pub top_domains: Vec<NameCount>,
    /// Most blocked names, each with the rule that blocked it most (a
    /// `BlockedName`; `source` empty for blocks logged before reasons were
    /// kept).
    pub top_blocked: Vec<BlockedName>,
    /// Queries per UTC hour, oldest first; hours with none are left out.
    pub timeline: Vec<HourCount>,
    /// Queries by outcome (`recursive`, `authoritative`, `blocked`, ...),
    /// most first.
    pub outcomes: Vec<NameCount>,
    /// Queries by response code (`NOERROR`, `NXDOMAIN`, ...; empty when
    /// none was recorded), most first.
    pub rcodes: Vec<NameCount>,
    /// Blocked queries by what blocked them (a `BlockReason` source; empty
    /// for blocks logged before reasons were kept), most first.
    pub block_sources: Vec<NameCount>,
    /// The blocking rules that blocked most.
    pub block_rules: Vec<BlockRuleCount>,
    /// The names that failed most (NXDOMAIN, SERVFAIL or REFUSED answers
    /// the server gave, not counting its own blocks or rate limiting).
    pub failing: Vec<FailingName>,
    /// Queries by record type (`A`, `AAAA`, `HTTPS`, ...), most first.
    pub qtypes: Vec<NameCount>,
    /// Queries by transport (`udp`, `tcp`, `tls`, `https`, `quic`, `h3`),
    /// most first.
    pub protocols: Vec<NameCount>,
    /// Encrypted DNS queries by logged account name.
    pub dns_accounts: DnsAccountTraffic,
    /// Response times of resolved queries (cache hits included).
    pub latency: LatencySummary,
    /// Resolved queries by response time: `under_10`, `10_50`, `50_200`,
    /// `200_1000` and `over_1000` milliseconds, in that order.
    pub latency_buckets: Vec<NameCount>,
    /// The slowest names to resolve (asked at least 3 times), slowest first.
    pub slowest: Vec<SlowName>,
    /// How many names were asked for the first time in the period (as far
    /// back as the query log is kept).
    pub new_names_total: u64,
    /// The most recent of those, newest first.
    pub new_names: Vec<NewName>,
    /// Queries answered from each hosted zone, most first (a zone's
    /// aliases count towards it).
    pub zones: Vec<ZoneTraffic>,
}

impl ZoneStore {
    /// Summarize the query log from `since` (RFC 3339) on: totals, the
    /// `top` most active clients and the `top` most asked and most blocked
    /// names, for every client or only `client`.
    pub fn query_log_report(
        &self,
        since: &str,
        client: Option<&str>,
        top: usize,
    ) -> Result<QueryLogReport> {
        // Hosted zone names and aliases, from the main database, for the
        // per-zone breakdown below: `[[name, zone], ...]` as JSON.
        let zone_names = {
            let main = self.read_conn()?;
            let mut stmt = main.prepare(
                "SELECT json_group_array(json_array(n, zone)) FROM (
                     SELECT lower(rtrim(name, '.')) AS n, name AS zone FROM zones
                     UNION ALL
                     SELECT lower(rtrim(a.name, '.')), z.name
                     FROM zone_aliases a JOIN zones z ON z.id = a.zone_id
                 )",
            )?;
            stmt.query_row([], |r| r.get::<_, String>(0))?
        };
        let conn = self.log_read_conn()?;
        let filter = if client.is_some() {
            "ts >= ?1 AND client = ?2"
        } else {
            "ts >= ?1 AND ?2 IS NULL"
        };
        let top = top as i64;
        let (queries, blocked, clients_seen): (i64, i64, i64) = conn.query_row(
            &format!(
                "SELECT COUNT(*), COALESCE(SUM(outcome = 'blocked'), 0), COUNT(DISTINCT client)
                 FROM query_logs WHERE {filter}"
            ),
            params![since, client],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let mut stmt = conn.prepare(&format!(
            "SELECT client, COUNT(*), COALESCE(SUM(outcome = 'blocked'), 0), MAX(ts)
             FROM query_logs WHERE {filter}
             GROUP BY client ORDER BY COUNT(*) DESC, client LIMIT ?3"
        ))?;
        let clients = stmt
            .query_map(params![since, client, top], |r| {
                Ok(ClientActivity {
                    client: r.get(0)?,
                    queries: r.get::<_, i64>(1)? as u64,
                    blocked: r.get::<_, i64>(2)? as u64,
                    last_seen: r.get(3)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let names = |extra: &str| -> Result<Vec<NameCount>> {
            let mut stmt = conn.prepare(&format!(
                "SELECT qname, COUNT(*) FROM query_logs WHERE {filter}{extra}
                 GROUP BY qname ORDER BY COUNT(*) DESC, qname LIMIT ?3"
            ))?;
            let rows = stmt
                .query_map(params![since, client, top], |r| {
                    Ok(NameCount {
                        name: r.get(0)?,
                        count: r.get::<_, i64>(1)? as u64,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        };
        let top_domains = names("")?;
        // The most blocked names, with the rule behind most of their
        // blocks as the reason (a name blocked by several keeps the
        // dominant one). No reason is kept for blocks logged before the
        // query log recorded them; those show empty fields.
        let top_blocked_names = names(" AND outcome = 'blocked'")?;
        let mut top_blocked: Vec<BlockedName> = top_blocked_names
            .iter()
            .map(|n| BlockedName {
                name: n.name.clone(),
                count: n.count,
                source: String::new(),
                group: None,
                matched: None,
            })
            .collect();
        if !top_blocked.is_empty() {
            let mut params_vec: Vec<Box<dyn rusqlite::ToSql>> = vec![
                Box::new(since.to_string()),
                Box::new(client.map(str::to_string)),
            ];
            for name in &top_blocked {
                params_vec.push(Box::new(name.name.clone()));
            }
            let placeholders = vec!["?"; top_blocked.len()].join(", ");
            let mut reason_stmt = conn.prepare(&format!(
                "SELECT qname, COALESCE(block_source, ''), block_group, block_matched, COUNT(*)
                 FROM query_logs
                 WHERE {filter} AND outcome = 'blocked' AND qname IN ({placeholders})
                 GROUP BY 1, 2, 3, 4"
            ))?;
            let params_ref: Vec<&dyn rusqlite::ToSql> =
                params_vec.iter().map(|p| p.as_ref()).collect();
            let mut best: std::collections::HashMap<String, u64> =
                top_blocked.iter().map(|n| (n.name.clone(), 0)).collect();
            let reason_rows = reason_stmt
                .query_map(
                    rusqlite::params_from_iter(params_ref.iter().copied()),
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, i64>(4)? as u64,
                        ))
                    },
                )?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            for (name, source, group, matched, count) in reason_rows {
                let Some(entry) = top_blocked.iter_mut().find(|n| n.name == name) else {
                    continue;
                };
                // Blocks logged without a reason name no rule: they must not
                // outrank one that does (which group comes first is up to
                // SQLite).
                if source.is_empty() {
                    continue;
                }
                let best = best.entry(name).or_insert(0);
                // Keep the rule with the largest share of the name's
                // blocks; the total count on the entry stays the total.
                if count > *best {
                    *best = count;
                    entry.source = source;
                    entry.group = group;
                    entry.matched = matched;
                }
            }
        }
        // Every row of `column` grouped, most first (no limit: these have a
        // handful of values each).
        let breakdown = |column: &str, extra: &str| -> Result<Vec<NameCount>> {
            let mut stmt = conn.prepare(&format!(
                "SELECT COALESCE({column}, ''), COUNT(*) FROM query_logs WHERE {filter}{extra}
                 GROUP BY 1 ORDER BY 2 DESC, 1"
            ))?;
            let rows = stmt
                .query_map(params![since, client], |r| {
                    Ok(NameCount {
                        name: r.get(0)?,
                        count: r.get::<_, i64>(1)? as u64,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        };
        let outcomes = breakdown("outcome", "")?;
        let rcodes = breakdown("rcode", "")?;
        let block_sources = breakdown("block_source", " AND outcome = 'blocked'")?;
        let qtypes = breakdown("qtype", "")?;
        let protocols = breakdown("protocol", "")?;

        let mut stmt = conn.prepare(&format!(
            "SELECT COALESCE(account, ''), COUNT(*), COALESCE(SUM(outcome = 'blocked'), 0)
             FROM query_logs WHERE {filter} AND protocol IN ('tls', 'https', 'quic', 'h3')
             GROUP BY 1 ORDER BY 2 DESC, 1"
        ))?;
        let mut dns_accounts = DnsAccountTraffic::default();
        for row in stmt.query_map(params![since, client], |r| {
            Ok(DnsAccountActivity {
                account: r.get(0)?,
                queries: r.get::<_, i64>(1)? as u64,
                blocked: r.get::<_, i64>(2)? as u64,
            })
        })? {
            let row = row?;
            if row.account.is_empty() {
                dns_accounts.without_account = row.queries;
            } else {
                dns_accounts.with_account += row.queries;
                if dns_accounts.top_accounts.len() < top as usize {
                    dns_accounts.top_accounts.push(row);
                }
            }
        }

        // One histogram supplies the latency summary and buckets. In
        // particular, we needn't sort individual queries once per percentile.
        let resolved = format!("{filter} AND outcome = 'recursive'");
        let mut stmt = conn.prepare(&format!(
            "SELECT MAX(0, elapsed_ms), COUNT(*) FROM query_logs WHERE {resolved}
             GROUP BY 1 ORDER BY 1"
        ))?;
        let histogram = stmt
            .query_map(params![since, client], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let queries_in_histogram: u64 = histogram.iter().map(|(_, count)| count).sum();
        let mut seen = 0;
        let mut durations = histogram.iter().peekable();
        let mut at_rank = |rank| {
            while let Some(&&(ms, count)) = durations.peek() {
                if seen + count >= rank {
                    return ms;
                }
                seen += count;
                durations.next();
            }
            0
        };
        // Standard median; rounded to the nearest whole millisecond.
        let low = at_rank(queries_in_histogram.div_ceil(2));
        let high = at_rank(queries_in_histogram / 2 + 1);
        let latency = LatencySummary {
            queries: queries_in_histogram,
            average_ms: if queries_in_histogram == 0 {
                0
            } else {
                let total: u128 = histogram
                    .iter()
                    .map(|&(ms, count)| u128::from(ms) * u128::from(count))
                    .sum();
                ((total + u128::from(queries_in_histogram / 2)) / u128::from(queries_in_histogram))
                    as u64
            },
            median_ms: low.midpoint(high) + ((low ^ high) & 1),
            // 95th percentile by nearest rank; n - floor(n / 20) = ceil(.95n).
            p95_ms: at_rank(queries_in_histogram - queries_in_histogram / 20),
            max_ms: histogram.last().map_or(0, |&(ms, _)| ms),
        };
        let mut counts = [0; 5];
        for (ms, count) in histogram {
            let i = match ms {
                0..10 => 0,
                10..50 => 1,
                50..200 => 2,
                200..1000 => 3,
                _ => 4,
            };
            counts[i] += count;
        }
        let latency_buckets = ["under_10", "10_50", "50_200", "200_1000", "over_1000"]
            .into_iter()
            .zip(counts)
            .map(|(name, count)| NameCount {
                name: name.to_string(),
                count,
            })
            .collect();
        let mut stmt = conn.prepare(&format!(
            "SELECT qname, COUNT(*), AVG(elapsed_ms), MAX(elapsed_ms) FROM query_logs
             WHERE {resolved} GROUP BY qname HAVING COUNT(*) >= 3
             ORDER BY 3 DESC, 1 LIMIT ?3"
        ))?;
        let slowest = stmt
            .query_map(params![since, client, top], |r| {
                Ok(SlowName {
                    name: r.get(0)?,
                    queries: r.get::<_, i64>(1)? as u64,
                    average_ms: r.get::<_, f64>(2)?.round().max(0.0) as u64,
                    max_ms: r.get::<_, i64>(3)?.max(0) as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        // Names first asked in the period: their earliest row in the whole
        // log (for this client, when there is one) falls inside it.
        let history_filter = if client.is_some() {
            "client = ?2"
        } else {
            "?2 IS NULL"
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT qname, MIN(ts) AS first, COUNT(*),
                    COALESCE(SUM(outcome = 'blocked'), 0), COUNT(*) OVER ()
             FROM query_logs WHERE {history_filter}
             GROUP BY qname HAVING MIN(ts) >= ?1
             ORDER BY first DESC, qname LIMIT ?3"
        ))?;
        let mut new_names_total = 0;
        let mut new_names = Vec::new();
        // Even with top=0 a single result carries the untruncated count.
        for row in stmt.query_map(params![since, client, top.max(1)], |r| {
            Ok((
                NewName {
                    name: r.get(0)?,
                    first_seen: r.get(1)?,
                    queries: r.get::<_, i64>(2)? as u64,
                    blocked: r.get::<_, i64>(3)? as u64,
                },
                r.get::<_, i64>(4)? as u64,
            ))
        })? {
            let (row, total) = row?;
            new_names_total = total;
            if top > 0 {
                new_names.push(row);
            }
        }

        // Hosted zones: each answered name goes to the longest zone or alias
        // it is in. (Suffix compare, not LIKE: `_` is a LIKE wildcard.)
        let mut stmt = conn.prepare(&format!(
            "WITH names AS (
                 SELECT value ->> 0 AS n, value ->> 1 AS zone FROM json_each(?4)
             ),
             asked AS (
                 SELECT qname, COUNT(*) AS c, COALESCE(SUM(rcode = 'NXDOMAIN'), 0) AS nx
                 FROM query_logs WHERE {filter} AND outcome = 'authoritative'
                 GROUP BY qname
             ),
             matched AS (
                 SELECT c, nx, (SELECT zone FROM names
                                WHERE asked.qname = n
                                   OR substr(asked.qname, -length(n) - 1) = '.' || n
                                ORDER BY length(n) DESC LIMIT 1) AS zone
                 FROM asked
             )
             SELECT zone, SUM(c), SUM(nx) FROM matched WHERE zone IS NOT NULL
             GROUP BY zone ORDER BY 2 DESC, 1 LIMIT ?3"
        ))?;
        let zones = stmt
            .query_map(params![since, client, top, zone_names], |r| {
                Ok(ZoneTraffic {
                    zone: r.get(0)?,
                    queries: r.get::<_, i64>(1)? as u64,
                    nxdomain: r.get::<_, i64>(2)? as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        // Timestamps are UTC RFC 3339 (`2026-10-20T09:15:00...+00:00`), so
        // the first 13 characters name the hour.
        let mut stmt = conn.prepare(&format!(
            "SELECT substr(ts, 1, 13), COUNT(*), COALESCE(SUM(outcome = 'blocked'), 0)
             FROM query_logs WHERE {filter} GROUP BY 1 ORDER BY 1"
        ))?;
        let timeline = stmt
            .query_map(params![since, client], |r| {
                Ok(HourCount {
                    hour: format!("{}:00:00Z", r.get::<_, String>(0)?),
                    queries: r.get::<_, i64>(1)? as u64,
                    blocked: r.get::<_, i64>(2)? as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT COALESCE(block_source, ''), block_group, block_matched, COUNT(*)
             FROM query_logs WHERE {filter} AND outcome = 'blocked'
             GROUP BY 1, 2, 3 ORDER BY 4 DESC, 1, 2, 3 LIMIT ?3"
        ))?;
        let block_rules = stmt
            .query_map(params![since, client, top], |r| {
                Ok(BlockRuleCount {
                    source: r.get(0)?,
                    group: r.get(1)?,
                    matched: r.get(2)?,
                    count: r.get::<_, i64>(3)? as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        // A block can answer NXDOMAIN or REFUSED too, and rate limiting
        // REFUSED; neither is a name failing to resolve.
        let mut stmt = conn.prepare(&format!(
            "SELECT qname, rcode, COUNT(*) FROM query_logs
             WHERE {filter} AND outcome NOT IN ('blocked', 'rate_limited')
               AND rcode IN ('NXDOMAIN', 'SERVFAIL', 'REFUSED')
             GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2 LIMIT ?3"
        ))?;
        let failing = stmt
            .query_map(params![since, client, top], |r| {
                Ok(FailingName {
                    name: r.get(0)?,
                    rcode: r.get(1)?,
                    count: r.get::<_, i64>(2)? as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(QueryLogReport {
            since: since.to_string(),
            queries: queries as u64,
            blocked: blocked as u64,
            clients_seen: clients_seen as u64,
            clients,
            top_domains,
            top_blocked,
            timeline,
            outcomes,
            rcodes,
            block_sources,
            block_rules,
            failing,
            qtypes,
            protocols,
            dns_accounts,
            latency,
            latency_buckets,
            slowest,
            new_names_total,
            new_names,
            zones,
        })
    }

    /// Append one query-log entry.
    pub fn insert_query_log(&self, entry: &QueryLogRow) -> Result<()> {
        let conn = self.lock_log_conn()?;
        insert_query_log_row(&conn, entry)
    }

    /// Append many entries in one transaction (the background writer's bulk path).
    pub fn insert_query_logs(&self, entries: &[QueryLogRow]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_log_conn()?;
        let tx = conn.transaction()?;
        for entry in entries {
            insert_query_log_row(&tx, entry)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Largest page [`Self::search_query_logs`] returns (the console's paged
    /// view).
    pub const QUERY_LOG_MAX_PAGE: u32 = 500;
    /// Largest page [`Self::export_query_logs`] returns (CSV export).
    pub const QUERY_LOG_MAX_EXPORT: u32 = 10_000;

    /// Search the query log with filters and pagination. Returns the page of
    /// rows (newest first) plus the total count under the same filter.
    pub fn search_query_logs(&self, filter: &QueryLogFilter) -> Result<(Vec<QueryLogRow>, u64)> {
        self.query_logs_page(filter, Self::QUERY_LOG_MAX_PAGE)
    }

    /// Like [`Self::search_query_logs`], with the larger export page cap so a
    /// CSV export is not silently cut to one console page.
    pub fn export_query_logs(&self, filter: &QueryLogFilter) -> Result<(Vec<QueryLogRow>, u64)> {
        self.query_logs_page(filter, Self::QUERY_LOG_MAX_EXPORT)
    }

    fn query_logs_page(
        &self,
        filter: &QueryLogFilter,
        max_per_page: u32,
    ) -> Result<(Vec<QueryLogRow>, u64)> {
        let mut wheres: Vec<String> = vec![];
        let mut params_vec: Vec<Box<dyn rusqlite::ToSql>> = vec![];
        if let Some(client) = filter
            .client
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            params_vec.push(Box::new(client.to_string()));
            wheres.push(format!("client = ?{}", params_vec.len()));
        }
        if let Some(qname) = filter
            .qname
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            params_vec.push(Box::new(qname_like_pattern(qname)));
            wheres.push(format!("qname LIKE ?{} ESCAPE '\\'", params_vec.len()));
        }
        for (value, column) in [
            (filter.qtype.as_deref(), "qtype"),
            (filter.protocol.as_deref(), "protocol"),
            (filter.outcome.as_deref(), "outcome"),
            (filter.rcode.as_deref(), "rcode"),
            (filter.block_source.as_deref(), "block_source"),
            (filter.account.as_deref(), "account"),
        ] {
            if let Some(v) = value.map(str::trim).filter(|s| !s.is_empty()) {
                params_vec.push(Box::new(v.to_string()));
                wheres.push(format!("{column} = ?{}", params_vec.len()));
            }
        }
        if let Some(from) = filter
            .from
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            params_vec.push(Box::new(from.to_string()));
            wheres.push(format!("ts >= ?{}", params_vec.len()));
        }
        if let Some(to) = filter
            .to
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            params_vec.push(Box::new(to.to_string()));
            wheres.push(format!("ts <= ?{}", params_vec.len()));
        }
        let where_clause = if wheres.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", wheres.join(" AND "))
        };

        let per_page = filter.per_page.unwrap_or(50).clamp(1, max_per_page);
        let page = filter.page.unwrap_or(1).max(1);
        let offset = (page - 1).saturating_mul(per_page);

        let params_ref: Vec<&dyn rusqlite::ToSql> = params_vec.iter().map(|p| p.as_ref()).collect();
        let conn = self.log_read_conn()?;
        let count: u64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM query_logs {where_clause}"),
            rusqlite::params_from_iter(params_ref.iter().copied()),
            |r| r.get::<_, i64>(0),
        )? as u64;
        let mut stmt = conn.prepare(&format!(
            "SELECT id, {QUERY_LOG_COLUMNS} FROM query_logs {where_clause}
             ORDER BY id DESC LIMIT {per_page} OFFSET {offset}"
        ))?;
        let rows = stmt
            .query_map(
                rusqlite::params_from_iter(params_ref.iter().copied()),
                row_to_query_log,
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok((rows, count))
    }

    /// The latest `limit` blocked queries for exactly `qname`, newest first.
    pub fn recent_blocks(&self, qname: &str, limit: u32) -> Result<Vec<QueryLogRow>> {
        let conn = self.log_read_conn()?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT id, {QUERY_LOG_COLUMNS} FROM query_logs
             WHERE qname = ?1 AND outcome = 'blocked' ORDER BY id DESC LIMIT ?2"
        ))?;
        let rows = stmt
            .query_map(params![qname, limit], row_to_query_log)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Delete every query-log row (the console's Clear button). Returns the
    /// number of deleted rows.
    pub fn clear_query_logs(&self) -> Result<usize> {
        let conn = self.lock_log_conn()?;
        Ok(conn.execute("DELETE FROM query_logs", [])?)
    }

    /// Public-recursion names that reached resolution. A blocked, refused or
    /// rate-limited request does not qualify. Return no client identifiers.
    pub fn recent_allowed_recursive_names(
        &self,
        since_epoch: i64,
        limit: u32,
    ) -> Result<Vec<String>> {
        let cutoff = chrono::DateTime::<Utc>::from_timestamp(since_epoch, 0)
            .unwrap_or(chrono::DateTime::<Utc>::UNIX_EPOCH)
            .to_rfc3339();
        let conn = self.log_read_conn()?;
        let mut stmt = conn.prepare_cached(
            "SELECT qname FROM query_logs
             WHERE ts >= ?1 AND outcome = 'recursive' AND rcode IN ('NOERROR', 'NXDOMAIN')
             GROUP BY qname ORDER BY MAX(ts) DESC, qname LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![cutoff, i64::from(limit)], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Distinct query names logged at or after `since_epoch` (UNIX seconds),
    /// most recently queried first, capped at `limit`, each with the distinct
    /// clients that looked it up (at most `MAX_CLIENTS`). The AI scanner
    /// harvests domains from live traffic with it, and keeps how widely a
    /// domain is used as evidence beside its name.
    pub fn recent_query_name_clients(
        &self,
        since_epoch: i64,
        limit: u32,
    ) -> Result<Vec<(String, Vec<String>)>> {
        const MAX_CLIENTS: usize = 16;
        let cutoff = chrono::DateTime::<Utc>::from_timestamp(since_epoch, 0)
            .unwrap_or(chrono::DateTime::<Utc>::UNIX_EPOCH)
            .to_rfc3339();
        let conn = self.log_read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT qname, GROUP_CONCAT(DISTINCT client) FROM query_logs
             WHERE ts >= ?1
             GROUP BY qname
             ORDER BY MAX(ts) DESC
             LIMIT ?2",
        )?;
        let names = stmt
            .query_map(params![cutoff, limit as i64], |r| {
                let clients: Option<String> = r.get(1)?;
                Ok((
                    r.get::<_, String>(0)?,
                    clients
                        .unwrap_or_default()
                        .split(',')
                        .filter(|c| !c.is_empty())
                        .take(MAX_CLIENTS)
                        .map(str::to_string)
                        .collect(),
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(names)
    }

    /// Enforce the retention cap by deleting rows beyond the newest `max`
    /// (0 disables the cap). Called opportunistically by the log writer.
    pub fn trim_query_logs(&self, max: usize) -> Result<usize> {
        if max == 0 {
            return Ok(0);
        }
        // An offset larger than SQLite's signed row range cannot trim
        // anything. Casting it to a negative OFFSET would delete every row.
        let Ok(offset) = i64::try_from(max) else {
            return Ok(0);
        };
        let conn = self.lock_log_conn()?;
        // The id of the row just past the kept window: everything at or below
        // it is surplus. (A single DELETE with subqueries on the same table is
        // unsafe here: SQLite may re-evaluate them mid-scan as rows vanish.)
        let cutoff: Option<i64> = conn
            .query_row(
                "SELECT id FROM query_logs ORDER BY id DESC LIMIT 1 OFFSET ?1",
                [offset],
                |r| r.get(0),
            )
            .optional()?;
        match cutoff {
            Some(cutoff) => Ok(conn.execute("DELETE FROM query_logs WHERE id <= ?1", [cutoff])?),
            None => Ok(0),
        }
    }

    /// Delete query-log rows older than `before` (RFC 3339, UTC as the log
    /// writes it), returning how many went. Uses the `ts` index.
    pub fn delete_query_logs_before(&self, before: &str) -> Result<usize> {
        let conn = self.lock_log_conn()?;
        Ok(conn.execute("DELETE FROM query_logs WHERE ts < ?1", [before])?)
    }

    /// How big the query log is: its rows, the oldest row's time, the size
    /// of its database file, and of both files (settings, zones and logs)
    /// together.
    pub fn query_log_stats(&self) -> Result<QueryLogStats> {
        let main_bytes = {
            let main = self.read_conn()?;
            database_size(&main)?
        };
        let conn = self.log_read_conn()?;
        // MAX(id) - MIN(id) would be cheaper but overcounts after deletes in
        // the middle; COUNT(*) on the rowid table is quick enough.
        let (rows, oldest): (i64, Option<String>) =
            conn.query_row("SELECT COUNT(*), MIN(ts) FROM query_logs", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        let log_bytes = database_size(&conn)?;
        Ok(QueryLogStats {
            rows: rows as u64,
            oldest,
            query_log_bytes: log_bytes,
            database_bytes: main_bytes + log_bytes,
        })
    }
}

/// The size of a connection's main database, from its page count.
fn database_size(conn: &Connection) -> Result<u64> {
    let page_count: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    Ok((page_count * page_size).max(0) as u64)
}

/// See [`ZoneStore::query_log_stats`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct QueryLogStats {
    pub rows: u64,
    /// RFC 3339; `None` when the log is empty.
    pub oldest: Option<String>,
    /// The query log's own database file.
    pub query_log_bytes: u64,
    /// Both database files: settings and zones, and the query log.
    pub database_bytes: u64,
}

/// Render a zone as a BIND-style zone file (used by the export API).
///
/// The SOA is emitted from the zone row; every record follows in
/// presentation format. Disabled records are included as comments (with a
/// `; disabled` marker) so an export captures the *full* zone state and can
/// be re-imported as a backup.
fn render_zone_file(zone: &Zone, records: &[Record]) -> String {
    let mut out = String::with_capacity(1024 + records.len() * 64);
    out.push_str(&format!(
        "; zone file exported by daygle-dns for {}\n",
        zone.name
    ));
    out.push_str(&format!("$ORIGIN {}.\n", zone.name));
    out.push_str(&format!("$TTL {}\n", zone.minimum.max(300)));

    out.push_str(&format!(
        "{}. {} IN SOA {} {} (\n\t{}\t; serial\n\t{}\t; refresh\n\t{}\t; retry\n\t{}\t; expire\n\t{}\t; minimum\n)\n",
        zone.name,
        zone.minimum.max(300),
        zone.primary_ns,
        zone.admin_mailbox,
        zone.serial,
        zone.refresh,
        zone.retry,
        zone.expire,
        zone.minimum,
    ));

    for record in records {
        // The SOA is written above from the zone's settings; a stored SOA
        // row (zones imported before such rows were refused) would make a
        // second one, and the file could not be imported again.
        if record.rtype == "SOA" {
            continue;
        }
        let name = format!("{}.", record.name.trim_end_matches('.'));
        let line = format!(
            "{} {} IN {} {}\n",
            name, record.ttl, record.rtype, record.content
        );
        if record.disabled {
            out.push_str("; disabled: ");
            out.push_str(line.trim_end());
            out.push('\n');
        } else {
            out.push_str(&line);
        }
    }
    out
}

/// Identity of a record for the change journal: the fields a transfer
/// carries. Disabled records are never served, so they are not journaled.
type JournalKey = (String, String, String, u32);

fn journal_key(record: &Record) -> JournalKey {
    (
        record.name.trim_end_matches('.').to_ascii_lowercase(),
        record.rtype.to_ascii_uppercase(),
        record.content.trim().to_string(),
        record.ttl,
    )
}

/// The zone's serial and served records, as a change journal needs them.
fn journal_snapshot(conn: &Connection, zone_id: &str) -> Result<(u32, Vec<Record>)> {
    let serial: u32 = conn
        .query_row("SELECT serial FROM zones WHERE id = ?1", [zone_id], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
    let mut stmt = conn.prepare(&format!(
        "SELECT {RECORD_COLUMNS} FROM records WHERE zone_id = ?1 AND disabled = 0"
    ))?;
    let rows = stmt.query_map([zone_id], row_to_record)?;
    let mut records = Vec::new();
    for row in rows {
        let record = row?;
        // ALIAS and AUTOPTR are answered by the dispatcher, never served as
        // records, so a transfer does not carry them either.
        if record.rtype == "ALIAS" || record.rtype == "AUTOPTR" {
            continue;
        }
        records.push(record);
    }
    Ok((serial, records))
}

/// Record one journal entry when a mutation advanced the zone's serial.
fn journal_commit(
    conn: &Connection,
    zone_id: &str,
    before: (u32, Vec<Record>),
    depth: usize,
) -> Result<()> {
    let (from_serial, before_records) = before;
    let (to_serial, after_records) = journal_snapshot(conn, zone_id)?;
    if to_serial == from_serial {
        return Ok(());
    }
    let mut counts: std::collections::HashMap<JournalKey, (i64, Record)> =
        std::collections::HashMap::new();
    for record in &before_records {
        counts
            .entry(journal_key(record))
            .or_insert((0, record.clone()))
            .0 -= 1;
    }
    for record in &after_records {
        counts
            .entry(journal_key(record))
            .or_insert((0, record.clone()))
            .0 += 1;
    }
    let mut deleted = Vec::new();
    let mut added = Vec::new();
    for (count, record) in counts.into_values() {
        if count < 0 {
            deleted.extend(std::iter::repeat_n(record, (-count) as usize));
        } else if count > 0 {
            added.extend(std::iter::repeat_n(record, count as usize));
        }
    }
    // A serial bump with no record change is still journaled (with empty
    // lists): dropping it would leave a hole that forces every later IXFR
    // client back to a full transfer.
    conn.execute(
        "INSERT OR REPLACE INTO zone_changes
             (zone_id, from_serial, to_serial, deleted, added, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            zone_id,
            from_serial,
            to_serial,
            serde_json::to_string(&deleted)
                .map_err(|e| DaygleError::Internal(format!("journal encode: {e}")))?,
            serde_json::to_string(&added)
                .map_err(|e| DaygleError::Internal(format!("journal encode: {e}")))?,
            Utc::now().to_rfc3339(),
        ],
    )?;
    conn.execute(
        "DELETE FROM zone_changes WHERE zone_id = ?1 AND rowid NOT IN (
             SELECT rowid FROM zone_changes WHERE zone_id = ?1
             ORDER BY rowid DESC LIMIT ?2)",
        params![zone_id, depth as i64],
    )?;
    Ok(())
}

/// Set a zone's SOA fields, on a connection (or in a transaction).
fn set_zone_soa_in(conn: &Connection, id: &str, soa: &crate::secondary::SoaFields) -> Result<()> {
    let (primary_ns, admin_mailbox, serial, refresh, retry, expire, minimum) = soa;
    validate_soa_names(primary_ns, admin_mailbox)?;
    let changed = conn.execute(
        "UPDATE zones SET primary_ns = ?2, admin_mailbox = ?3, serial = ?4,
                         refresh = ?5, retry = ?6, expire = ?7, minimum = ?8,
                         last_modified_at = ?9
         WHERE id = ?1",
        params![
            id,
            primary_ns,
            admin_mailbox,
            serial,
            refresh,
            retry,
            expire,
            minimum,
            Utc::now().to_rfc3339(),
        ],
    )?;
    if changed == 0 {
        return Err(DaygleError::NotFound(format!("zone {id}")));
    }
    Ok(())
}

/// [`ZoneStore::replace_records`] in a transaction.
fn replace_records_in(
    tx: &rusqlite::Transaction<'_>,
    zone: &Zone,
    records: &[RecordInput],
    mode: AddMode,
) -> Result<()> {
    tx.execute("DELETE FROM records WHERE zone_id = ?1", [&zone.id])?;
    for record in records {
        insert_record_in_tx(tx, &zone.id, &zone.name, record, mode)?;
    }
    tx.execute(
        "UPDATE zones SET last_modified_at = ?2 WHERE id = ?1",
        params![zone.id, Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

/// [`ZoneStore::set_transfer_data`] on a connection (or in a transaction).
fn set_transfer_data_in(conn: &Connection, zone_id: &str, records: &[u8]) -> Result<()> {
    conn.execute(
        "INSERT INTO zone_transfers (zone_id, records) VALUES (?1, ?2)
         ON CONFLICT(zone_id) DO UPDATE SET records = excluded.records",
        params![zone_id, records],
    )?;
    Ok(())
}

/// [`ZoneStore::touch_secondary`] on a connection (or in a transaction).
fn touch_secondary_in(conn: &Connection, zone_id: &str) -> Result<()> {
    conn.execute(
        "UPDATE secondary_zones SET last_transfer = ?2 WHERE zone_id = ?1",
        params![zone_id, Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

fn bump_serial_in(conn: &Connection, zone_id: &str) -> Result<u32> {
    let current: u32 = conn
        .query_row("SELECT serial FROM zones WHERE id = ?1", [zone_id], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| DaygleError::NotFound(format!("zone {zone_id}")))?;
    let next = current.wrapping_add(1).max(1);
    conn.execute(
        "UPDATE zones SET serial = ?2, last_modified_at = ?3 WHERE id = ?1",
        params![zone_id, next, Utc::now().to_rfc3339()],
    )?;
    Ok(next)
}

/// The largest TTL a record may carry (RFC 2181 §8: larger values are
/// treated as 0 by resolvers, which is surely not what was meant).
const MAX_TTL: u32 = i32::MAX as u32;

/// Validate one record and store it unless it is already there or breaks the
/// zone's rules (see [`AddMode`]).
fn insert_record_in_tx(
    tx: &rusqlite::Transaction<'_>,
    zone_id: &str,
    zone_name: &str,
    input: &RecordInput,
    mode: AddMode,
) -> Result<Added> {
    let rtype = input.rtype.to_ascii_uppercase();
    if !crate::model::KNOWN_RECORD_TYPES.contains(&rtype.as_str()) {
        return Err(DaygleError::InvalidRecord(format!(
            "unsupported record type '{}'",
            input.rtype
        )));
    }
    // The zone's SOA is made from its settings; a stored one would join it
    // in the served SOA set (which holds one, and keeps the higher serial).
    if rtype == "SOA" {
        return match mode {
            AddMode::Strict => Err(DaygleError::InvalidRecord(
                "the zone's SOA comes from its SOA settings; it cannot be added as a record"
                    .to_string(),
            )),
            AddMode::Lenient => Ok(Added::Skipped),
        };
    }
    let ttl = if input.ttl <= MAX_TTL {
        input.ttl
    } else if mode == AddMode::Strict {
        return Err(DaygleError::InvalidRecord(format!(
            "TTL {} is over the largest allowed, {MAX_TTL} (RFC 2181)",
            input.ttl
        )));
    } else {
        // RFC 2181 section 8 treats a received TTL with its high bit set as zero.
        0
    };

    let name = match qualify_name(&input.name, zone_name) {
        Ok(name) => name,
        // A record outside the zone is left out of data from elsewhere.
        Err(_) if mode == AddMode::Lenient => return Ok(Added::Skipped),
        Err(e) => return Err(e),
    };
    crate::validate_owner_name(&name)?;

    // Reject content the catalog could not serve: it parses records with the
    // same presentation-format parser and would otherwise skip them silently.
    let mut content = input.content.trim().to_string();
    if rtype == "ALIAS" {
        content = check_alias(tx, zone_id, &name, &content)?;
    } else if rtype == "AUTOPTR" {
        content = check_auto_ptr(tx, zone_id, &name, &content, input.disabled)?;
    } else {
        let rr_type = rtype
            .parse::<RecordType>()
            .map_err(|e| DaygleError::InvalidRecord(format!("record type '{rtype}': {e}")))?;
        let rdata = RData::try_from_str(rr_type, &content).map_err(|e| {
            // hickory refuses rdata larger than a whole DNS message before its
            // encoded size can be measured, so the size check below never runs
            // on it: name the real problem here.
            if crate::model::content_cannot_fit(&content) {
                return DaygleError::InvalidRecord(format!(
                    "the record is larger than the {} bytes that fit in one DNS message: {e}",
                    crate::model::MAX_RECORD_WIRE_BYTES
                ));
            }
            DaygleError::InvalidRecord(format!("invalid {rtype} record '{content}': {e}"))
        })?;
        // A record too large for one DNS message would be stored and then fail
        // every transfer that reached it, so it is refused where it is written.
        crate::model::check_record_fits_a_message(&name, ttl, &rdata)
            .map_err(DaygleError::InvalidRecord)?;
        if !input.disabled {
            if let Some(existing) = identical_record(tx, zone_id, &name, &rtype, &content)? {
                return Ok(Added::Exists(existing));
            }
            if let Some(conflict) = cname_conflict(tx, zone_id, zone_name, &name, &rtype)? {
                return match mode {
                    AddMode::Strict => Err(DaygleError::InvalidRecord(conflict)),
                    AddMode::Lenient => {
                        tracing::debug!(zone = zone_name, "record left out: {conflict}");
                        Ok(Added::Skipped)
                    }
                };
            }
        }
        if matches!(rtype.as_str(), "A" | "AAAA" | "CNAME") && !input.disabled {
            let alias: i64 = tx.query_row(
                "SELECT COUNT(*) FROM records
                 WHERE zone_id = ?1 AND name = ?2 AND rtype = 'ALIAS' AND disabled = 0",
                params![zone_id, name],
                |r| r.get(0),
            )?;
            if alias > 0 {
                return Err(DaygleError::InvalidRecord(format!(
                    "{name} has an ALIAS record, which supplies its addresses: remove it to add {rtype} records"
                )));
            }
        }
    }

    let record = Record {
        id: Uuid::new_v4().to_string(),
        zone_id: zone_id.to_string(),
        name,
        rtype,
        content,
        ttl,
        priority: input.priority,
        disabled: input.disabled,
        last_modified_at: Utc::now().to_rfc3339(),
        last_used_at: None,
    };
    tx.execute(
        "INSERT INTO records (id, zone_id, name, rtype, content, ttl, priority, disabled, last_modified_at, last_used_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            &record.id,
            &record.zone_id,
            &record.name,
            &record.rtype,
            &record.content,
            record.ttl,
            record.priority,
            record.disabled as i64,
            &record.last_modified_at,
            record.last_used_at.as_deref(),
        ],
    )?;
    Ok(Added::Inserted(record))
}

/// Why a staged (disabled) record cannot be enabled: the rules a new
/// enabled record meets in [`insert_record_in_tx`] - no identical enabled
/// record, the CNAME rules, and the ALIAS and AUTOPTR clashes. The record
/// itself is still disabled, so it never conflicts with itself.
fn enable_conflict(
    tx: &rusqlite::Transaction<'_>,
    zone_id: &str,
    zone_name: &str,
    name: &str,
    rtype: &str,
    content: &str,
) -> Result<Option<String>> {
    let enabled_at = |types: &str| -> Result<Option<String>> {
        Ok(tx
            .query_row(
                &format!(
                    "SELECT rtype FROM records
                     WHERE zone_id = ?1 AND name = ?2 AND disabled = 0 AND rtype IN ({types})
                     LIMIT 1"
                ),
                params![zone_id, name],
                |r| r.get(0),
            )
            .optional()?)
    };
    match rtype {
        "ALIAS" => Ok(enabled_at("'A', 'AAAA', 'CNAME', 'ALIAS'")?.map(|other| {
            if other == "ALIAS" {
                format!("{name} already has an ALIAS record")
            } else {
                format!("{name} has {other} records: an ALIAS supplies the addresses itself, so remove them first")
            }
        })),
        "AUTOPTR" => Ok(enabled_at("'AUTOPTR'")?
            .map(|_| format!("{name} already has an AUTOPTR record"))),
        _ => {
            if identical_record(tx, zone_id, name, rtype, content)?.is_some() {
                return Ok(Some(format!(
                    "{name} already has an identical enabled {rtype} record"
                )));
            }
            if let Some(conflict) = cname_conflict(tx, zone_id, zone_name, name, rtype)? {
                return Ok(Some(conflict));
            }
            if matches!(rtype, "A" | "AAAA" | "CNAME") && enabled_at("'ALIAS'")?.is_some() {
                return Ok(Some(format!(
                    "{name} has an ALIAS record, which supplies its addresses: remove it to enable {rtype} records"
                )));
            }
            Ok(None)
        }
    }
}

/// The enabled record at `name` of type `rtype` whose data means the same as
/// `content` (see [`same_rdata`]), if there is one.
fn identical_record(
    tx: &rusqlite::Transaction<'_>,
    zone_id: &str,
    name: &str,
    rtype: &str,
    content: &str,
) -> Result<Option<Record>> {
    let mut stmt = tx.prepare(&format!(
        "SELECT {RECORD_COLUMNS} FROM records
         WHERE zone_id = ?1 AND name = ?2 AND rtype = ?3 AND disabled = 0"
    ))?;
    let rows = stmt.query_map(params![zone_id, name, rtype], row_to_record)?;
    for row in rows {
        let record = row?;
        if same_rdata(rtype, &record.content, content) {
            return Ok(Some(record));
        }
    }
    Ok(None)
}

/// Why an enabled `rtype` record at `name` cannot sit beside the zone's
/// other enabled records (RFC 1034 §3.6.2, RFC 2181 §10.1): a CNAME's owner
/// has no other data - so no CNAME at the apex, which has SOA and NS - and at
/// most one CNAME. ALIAS and AUTOPTR are checked on their own.
fn cname_conflict(
    tx: &rusqlite::Transaction<'_>,
    zone_id: &str,
    zone_name: &str,
    name: &str,
    rtype: &str,
) -> Result<Option<String>> {
    if rtype == "CNAME" {
        if name == zone_name {
            return Ok(Some(format!(
                "{name} is the zone apex, which holds the SOA and NS records: a CNAME cannot be there"
            )));
        }
        let other: Option<String> = tx
            .query_row(
                "SELECT rtype FROM records
                 WHERE zone_id = ?1 AND name = ?2 AND disabled = 0 LIMIT 1",
                params![zone_id, name],
                |r| r.get(0),
            )
            .optional()?;
        return Ok(other.map(|other| {
            if other == "CNAME" {
                format!("{name} already has a CNAME record: a name has at most one")
            } else {
                format!("{name} has {other} records: a CNAME cannot sit beside other records")
            }
        }));
    }
    let cname: i64 = tx.query_row(
        "SELECT COUNT(*) FROM records
         WHERE zone_id = ?1 AND name = ?2 AND rtype = 'CNAME' AND disabled = 0",
        params![zone_id, name],
        |r| r.get(0),
    )?;
    Ok(
        (cname > 0)
            .then(|| format!("{name} has a CNAME record: no other record can sit beside it")),
    )
}

/// Check an ALIAS record (a name whose A and AAAA answers are looked up from
/// its target when asked) and return its target in stored form
/// (lowercase, trailing dot). ALIAS answers are made at query time, so they
/// cannot be DNSSEC-signed; they are kept out of signed zones.
fn check_alias(
    tx: &rusqlite::Transaction<'_>,
    zone_id: &str,
    name: &str,
    target: &str,
) -> Result<String> {
    let target = target.trim().trim_end_matches('.').to_ascii_lowercase();
    validate_name(&target, false).map_err(|_| {
        DaygleError::InvalidRecord(format!("ALIAS target '{target}' is not a domain name"))
    })?;
    if target == name {
        return Err(DaygleError::InvalidRecord(
            "an ALIAS cannot point to itself".to_string(),
        ));
    }
    let signed: i64 = tx.query_row(
        "SELECT COUNT(*) FROM dnssec_keys WHERE zone_id = ?1",
        [zone_id],
        |r| r.get(0),
    )?;
    if signed > 0 {
        return Err(DaygleError::InvalidRecord(
            "ALIAS records cannot be used in a DNSSEC-signed zone: their answers are made when asked and cannot be signed".to_string(),
        ));
    }
    let clash: Option<String> = tx
        .query_row(
            "SELECT rtype FROM records
             WHERE zone_id = ?1 AND name = ?2 AND rtype IN ('A', 'AAAA', 'CNAME', 'ALIAS')
             LIMIT 1",
            params![zone_id, name],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(rtype) = clash {
        return Err(DaygleError::InvalidRecord(if rtype == "ALIAS" {
            format!("{name} already has an ALIAS record")
        } else {
            format!("{name} has {rtype} records: an ALIAS supplies the addresses itself, so remove them first")
        }));
    }
    Ok(format!("{target}."))
}

/// Check an AUTOPTR record (PTR answers made up for every address in a
/// reverse zone that has no PTR record of its own) and return its template
/// in stored form (lowercase, trailing dot). Like ALIAS, its answers are
/// made when asked, so it is kept out of signed zones.
fn check_auto_ptr(
    tx: &rusqlite::Transaction<'_>,
    zone_id: &str,
    name: &str,
    template: &str,
    disabled: bool,
) -> Result<String> {
    let under = |suffix: &str| name == suffix || name.ends_with(&format!(".{suffix}"));
    if !(under("in-addr.arpa") || under("ip6.arpa")) {
        return Err(DaygleError::InvalidRecord(
            "AUTOPTR records belong in a reverse zone (in-addr.arpa or ip6.arpa)".to_string(),
        ));
    }
    let template = template.trim().trim_end_matches('.').to_ascii_lowercase();
    if !template.contains(crate::auto_ptr::IP_PLACEHOLDER) {
        return Err(DaygleError::InvalidRecord(format!(
            "the AUTOPTR template must contain {0}, e.g. ip-{0}.home.arpa",
            crate::auto_ptr::IP_PLACEHOLDER
        )));
    }
    for sample in ["192.0.2.255", "2001:db8::ffff:1"] {
        let host = crate::auto_ptr::expand(&template, sample.parse().expect("valid address"));
        validate_name(&host, false).map_err(|_| {
            DaygleError::InvalidRecord(format!(
                "the AUTOPTR template '{template}' does not make a host name ({host})"
            ))
        })?;
    }
    let signed: i64 = tx.query_row(
        "SELECT COUNT(*) FROM dnssec_keys WHERE zone_id = ?1",
        [zone_id],
        |r| r.get(0),
    )?;
    if signed > 0 {
        return Err(DaygleError::InvalidRecord(
            "AUTOPTR records cannot be used in a DNSSEC-signed zone: their answers are made when asked and cannot be signed".to_string(),
        ));
    }
    if !disabled {
        let clash: i64 = tx.query_row(
            "SELECT COUNT(*) FROM records
             WHERE zone_id = ?1 AND name = ?2 AND rtype = 'AUTOPTR' AND disabled = 0",
            params![zone_id, name],
            |r| r.get(0),
        )?;
        if clash > 0 {
            return Err(DaygleError::InvalidRecord(format!(
                "{name} already has an AUTOPTR record"
            )));
        }
    }
    Ok(format!("{template}."))
}

/// Check the SOA's primary name server and administrator mailbox (RNAME,
/// whose first label may hold escaped dots: `jane\.doe.example.com.`):
/// each must be one domain name, which the served SOA and an exported zone
/// file write as given.
fn validate_soa_names(primary_ns: &str, admin_mailbox: &str) -> Result<()> {
    for (label, value) in [
        ("primary name server", primary_ns),
        ("administrator mailbox", admin_mailbox),
    ] {
        let value = value.trim();
        let plain = !value.is_empty()
            && value.len() <= 254
            && value
                .chars()
                .all(|c| c.is_ascii_graphic() && !matches!(c, ';' | '(' | ')' | '"' | '@' | '$'));
        if !plain || hickory_proto::rr::Name::from_ascii(value).is_err() {
            return Err(DaygleError::InvalidRecord(format!(
                "the SOA {label} '{value}' is not a domain name"
            )));
        }
    }
    Ok(())
}

/// Resolve `@`, bare relative names, and trailing dots against the zone name.
/// A name that ends up outside the zone is refused.
pub fn qualify_name(owner: &str, zone_name: &str) -> Result<String> {
    let owner = owner.trim().to_ascii_lowercase();
    let zone = zone_name.trim().trim_end_matches('.').to_ascii_lowercase();
    let in_zone =
        |name: &str| zone.is_empty() || name == zone || name.ends_with(&format!(".{zone}"));
    // The bare zone name is the apex too: the console's edit form fills in a
    // stored record's full name, which for an apex record is the zone itself.
    let resolved = if owner == "@" || owner.is_empty() || owner == zone {
        zone.clone()
    } else if let Some(stripped) = owner.strip_suffix('.') {
        stripped.to_string()
    } else if in_zone(&owner) {
        owner
    } else {
        format!("{owner}.{zone}")
    };
    if !in_zone(&resolved) {
        return Err(DaygleError::InvalidRecord(format!(
            "{resolved} is outside the zone {zone}"
        )));
    }
    Ok(resolved)
}

/// Normalize an FQDN: trim, strip a single trailing dot, lowercase.
pub fn normalize_fqdn(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Result of [`ZoneStore::move_split_horizon_entry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveResult {
    /// The entry was swapped with its neighbour.
    Moved,
    /// The entry is already at the edge of its domain's ordering.
    AtBoundary,
    /// No entry with the given id exists.
    NotFound,
}

/// Validate a split-horizon network payload: every CIDR must parse.
fn validate_split_horizon_network(input: &SplitHorizonNetworkInput) -> Result<()> {
    for cidr in &input.cidrs {
        cidr.parse::<ipnet::IpNet>()
            .map_err(|e| DaygleError::InvalidRecord(format!("split-horizon CIDR '{cidr}': {e}")))?;
    }
    Ok(())
}

/// Validate a split-horizon entry payload. `domain` must already be
/// normalized (lowercase, no trailing dot). Record content validation happens
/// in [`canonicalize_split_horizon_records`].
fn validate_split_horizon_entry(domain: &str, _input: &SplitHorizonEntryInput) -> Result<()> {
    // `*.example.com` covers every name below example.com.
    crate::validate_owner_name(domain)
}

/// Convert an `ips`-style list (IPv4/IPv6 addresses) into A/AAAA records.
fn ips_to_records(ips: &[String]) -> Vec<SplitHorizonRecord> {
    ips.iter()
        .filter_map(|ip| {
            if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
                Some(SplitHorizonRecord {
                    rtype: "A".to_string(),
                    content: v4.to_string(),
                })
            } else if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
                Some(SplitHorizonRecord {
                    rtype: "AAAA".to_string(),
                    content: v6.to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

/// Maximum number of records allowed in a single split-horizon entry.
/// Prevents unbounded memory allocation from adversarial input.
const MAX_SPLIT_HORIZON_RECORDS: usize = 1024;

/// Build the canonical `(ips, records)` pair for an entry input. `records` is
/// authoritative when provided; otherwise `ips` is converted to A/AAAA
/// records. Every record is validated: the type must be supported and the
/// content must parse as that type's RDATA in zone-file presentation format
/// (TXT values are auto-quoted). The returned `ips` is always the A/AAAA
/// subset of the canonical records.
fn canonicalize_split_horizon_records(
    input: &SplitHorizonEntryInput,
) -> Result<(Vec<String>, Vec<SplitHorizonRecord>)> {
    let records = if input.records.is_empty() {
        // The legacy `ips` path: every address must parse - reject junk
        // instead of silently dropping it.
        for ip in &input.ips {
            ip.parse::<std::net::IpAddr>()
                .map_err(|e| DaygleError::InvalidRecord(format!("split-horizon IP '{ip}': {e}")))?;
        }
        ips_to_records(&input.ips)
    } else {
        input.records.clone()
    };

    if records.len() > MAX_SPLIT_HORIZON_RECORDS {
        return Err(DaygleError::InvalidRecord(format!(
            "split-horizon entry has {} records, maximum is {}",
            records.len(),
            MAX_SPLIT_HORIZON_RECORDS,
        )));
    }

    // Grown on push rather than pre-sized from the request: the bound above
    // already caps it, and the allocation never trusts a client-supplied length.
    let mut canonical = Vec::new();
    for record in &records {
        let rtype = record.rtype.trim().to_ascii_uppercase();
        if !crate::model::SPLIT_HORIZON_RECORD_TYPES.contains(&rtype.as_str()) {
            return Err(DaygleError::InvalidRecord(format!(
                "unsupported split-horizon record type '{rtype}'"
            )));
        }
        let rr_type = rtype
            .parse::<RecordType>()
            .map_err(|e| DaygleError::InvalidRecord(format!("record type '{rtype}': {e}")))?;
        let content = if rtype == "TXT" && !record.content.trim_start().starts_with('"') {
            format!("\"{}\"", record.content.trim())
        } else {
            record.content.trim().to_string()
        };
        RData::try_from_str(rr_type, &content).map_err(|e| {
            DaygleError::InvalidRecord(format!("invalid {rtype} record '{content}': {e}"))
        })?;
        canonical.push(SplitHorizonRecord { rtype, content });
    }

    let ips = canonical
        .iter()
        .filter(|r| r.rtype == "A" || r.rtype == "AAAA")
        .map(|r| r.content.clone())
        .collect();
    Ok((ips, canonical))
}

/// Write one query-log row.
fn insert_query_log_row(conn: &Connection, entry: &QueryLogRow) -> Result<()> {
    let block = entry.block.as_ref();
    conn.execute(
        "INSERT INTO query_logs (ts, client, qname, qtype, protocol, outcome, rcode, elapsed_ms,
                                 block_source, block_group, block_matched, block_reason,
                                 account)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            entry.ts,
            entry.client,
            entry.qname,
            entry.qtype,
            entry.protocol,
            entry.outcome,
            entry.rcode,
            entry.elapsed_ms,
            block.map(|b| b.source.as_str()),
            block.and_then(|b| b.group.as_deref()),
            block.and_then(|b| b.matched.as_deref()),
            block.map(|b| b.reason.as_str()),
            entry.account,
        ],
    )?;
    Ok(())
}

/// A row of `id` and [`QUERY_LOG_COLUMNS`].
fn row_to_query_log(row: &rusqlite::Row<'_>) -> rusqlite::Result<QueryLogRow> {
    Ok(QueryLogRow {
        id: row.get(0)?,
        ts: row.get(1)?,
        client: row.get(2)?,
        qname: row.get(3)?,
        qtype: row.get(4)?,
        protocol: row.get(5)?,
        outcome: row.get(6)?,
        rcode: row.get(7)?,
        elapsed_ms: row.get(8)?,
        block: block_reason_columns(row, 9)?,
        account: row.get(13)?,
    })
}

/// The block reason stored in a query-log row's four `block_*` columns,
/// starting at `first`.
fn block_reason_columns(
    row: &rusqlite::Row<'_>,
    first: usize,
) -> rusqlite::Result<Option<daygle_dns_core::block_log::BlockReason>> {
    let source: Option<String> = row.get(first)?;
    Ok(match source {
        Some(source) => Some(daygle_dns_core::block_log::BlockReason {
            source,
            group: row.get(first + 1)?,
            matched: row.get(first + 2)?,
            reason: row.get::<_, Option<String>>(first + 3)?.unwrap_or_default(),
        }),
        None => None,
    })
}

/// Add the query-log columns older versions lack: why a query was blocked
/// and the DNS account that asked.
fn migrate_query_log_columns(conn: &Connection) -> Result<()> {
    for column in [
        "block_source",
        "block_group",
        "block_matched",
        "block_reason",
        "account",
    ] {
        let has: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info('query_logs') WHERE name = ?1
             )",
            [column],
            |row| row.get(0),
        )?;
        if !has {
            conn.execute(
                &format!("ALTER TABLE query_logs ADD COLUMN {column} TEXT"),
                [],
            )?;
        }
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_query_logs_block_source ON query_logs (block_source)",
        [],
    )?;
    Ok(())
}

/// Add per-record last-modified/last-used metadata to older databases.
fn migrate_record_metadata(conn: &Connection) -> Result<()> {
    for (column, definition) in [
        ("last_modified_at", "TEXT NOT NULL DEFAULT ''"),
        ("last_used_at", "TEXT"),
    ] {
        let has: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info('records') WHERE name = ?1
             )",
            [column],
            |row| row.get(0),
        )?;
        if !has {
            conn.execute(
                &format!("ALTER TABLE records ADD COLUMN {column} {definition}"),
                [],
            )?;
        }
    }
    conn.execute(
        "UPDATE records SET last_modified_at = (
            SELECT zones.created_at FROM zones WHERE zones.id = records.zone_id
         ) WHERE last_modified_at = ''",
        [],
    )?;
    Ok(())
}

/// Record when signing keys are retired (older databases lack the column).
/// Keys already retired start their grace period now.
fn migrate_dnssec_key_retirement(conn: &Connection) -> Result<()> {
    let has: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM pragma_table_info('dnssec_keys') WHERE name = 'retired_at'
         )",
        [],
        |r| r.get(0),
    )?;
    if !has {
        conn.execute("ALTER TABLE dnssec_keys ADD COLUMN retired_at TEXT", [])?;
    }
    conn.execute(
        "UPDATE dnssec_keys SET retired_at = ?1 WHERE state = 'retired' AND retired_at IS NULL",
        [Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

/// Drop tables earlier versions created but nothing reads any more:
/// `tsig_keys` (TSIG keys live in `authoritative.tsig_keys` in the config; the
/// table only ever held unused copies of the shared secrets) and
/// `stub_zones` (stub zones live in `authoritative.stub_zones`).
fn drop_retired_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "DROP TABLE IF EXISTS tsig_keys;
         DROP TABLE IF EXISTS stub_zones;",
    )?;
    Ok(())
}

/// Add zone enablement and modification metadata to older databases.
fn migrate_zone_metadata(conn: &Connection) -> Result<()> {
    for (column, definition) in [
        ("enabled", "INTEGER NOT NULL DEFAULT 1"),
        ("last_modified_at", "TEXT NOT NULL DEFAULT ''"),
    ] {
        let has: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info('zones') WHERE name = ?1
             )",
            [column],
            |r| r.get(0),
        )?;
        if !has {
            conn.execute(
                &format!("ALTER TABLE zones ADD COLUMN {column} {definition}"),
                [],
            )?;
        }
    }
    conn.execute(
        "UPDATE zones SET last_modified_at = created_at WHERE last_modified_at = ''",
        [],
    )?;
    Ok(())
}

/// Add the `last_modified_at` / `last_used_at` columns to
/// `split_horizon_entries` for databases created before entry usage was
/// tracked. Existing rows keep NULL (shown as never / unknown).
fn migrate_split_horizon_timestamps(conn: &Connection) -> Result<()> {
    for column in ["last_modified_at", "last_used_at"] {
        let has: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info('split_horizon_entries') WHERE name = ?1
             )",
            [column],
            |r| r.get(0),
        )?;
        if !has {
            conn.execute(
                &format!("ALTER TABLE split_horizon_entries ADD COLUMN {column} TEXT"),
                [],
            )?;
        }
    }
    Ok(())
}

/// Add the `records` column to `split_horizon_entries` for databases created
/// before typed records existed. Rows written with only `ips` keep working:
/// the A/AAAA records are derived on read.
fn migrate_split_horizon_records(conn: &Connection) -> Result<()> {
    let has_records: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM pragma_table_info('split_horizon_entries') WHERE name = 'records'
         )",
        [],
        |r| r.get(0),
    )?;
    if !has_records {
        conn.execute(
            "ALTER TABLE split_horizon_entries ADD COLUMN records TEXT NOT NULL DEFAULT '[]'",
            [],
        )?;
    }
    Ok(())
}

/// Add the `blocklists` column (remote blocklist sources a group selects) to
/// `blocking_groups` for databases created before it existed.
fn migrate_blocking_group_lists(conn: &Connection) -> Result<()> {
    let has: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM pragma_table_info('blocking_groups') WHERE name = 'blocklists'
         )",
        [],
        |r| r.get(0),
    )?;
    if !has {
        conn.execute(
            "ALTER TABLE blocking_groups ADD COLUMN blocklists TEXT NOT NULL DEFAULT '[]'",
            [],
        )?;
    }
    Ok(())
}

/// Add the `last_modified_at` column to `blocking_groups` for databases
/// created before it existed (existing rows stay `NULL` until first edited),
/// `ai_blocking` (on, as before it existed), the Safe Search switches
/// (off), `schedule` (none: always active), `blocked_services`,
/// `blocked_security` and `blocked_tlds` (none), the response filters
/// `block_local_addresses` and `limit_payloads` (off) and
/// `ai_mode` (the per-group enforcement override, migrated from
/// `ai_blocking`: off becomes record-only, on keeps following `ai.mode`).
fn migrate_blocking_group_timestamps(conn: &Connection) -> Result<()> {
    for (column, definition) in [
        ("last_modified_at", "TEXT"),
        ("ai_blocking", "INTEGER NOT NULL DEFAULT 1"),
        ("safe_search", "INTEGER NOT NULL DEFAULT 0"),
        ("youtube_restricted", "INTEGER NOT NULL DEFAULT 0"),
        ("schedule", "TEXT NOT NULL DEFAULT '[]'"),
        ("blocked_services", "TEXT NOT NULL DEFAULT '[]'"),
        ("blocked_categories", "TEXT NOT NULL DEFAULT '[]'"),
        ("ai_mode", "TEXT"),
        ("blocked_security", "TEXT NOT NULL DEFAULT '[]'"),
        ("blocked_tlds", "TEXT NOT NULL DEFAULT '[]'"),
        ("block_local_addresses", "INTEGER NOT NULL DEFAULT 0"),
        ("limit_payloads", "INTEGER NOT NULL DEFAULT 0"),
        ("sections", "TEXT"),
    ] {
        let has: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info('blocking_groups') WHERE name = ?1
             )",
            [column],
            |r| r.get(0),
        )?;
        if !has {
            conn.execute(
                &format!("ALTER TABLE blocking_groups ADD COLUMN {column} {definition}"),
                [],
            )?;
        }
    }
    // Groups that predate the override kept their choice in `ai_blocking`:
    // off means they record threats without blocking, on follows the global
    // mode (the value `NULL` already carries).
    conn.execute(
        "UPDATE blocking_groups SET ai_mode = 'train' WHERE ai_mode IS NULL AND ai_blocking = 0",
        [],
    )?;
    Ok(())
}

/// Add the personal profile columns (`first_name`, `last_name`, `email`) and
/// display preference columns to `console_users` for databases created
/// before they existed.
fn migrate_console_user_profile(conn: &Connection) -> Result<()> {
    for (column, default) in [
        ("first_name", "''"),
        ("last_name", "''"),
        ("email", "''"),
        ("time_zone", "''"),
        ("date_format", "''"),
        ("time_format", "''"),
        ("theme", "''"),
    ] {
        let has: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info('console_users') WHERE name = ?1
             )",
            [column],
            |r| r.get(0),
        )?;
        if !has {
            conn.execute(
                &format!(
                    "ALTER TABLE console_users ADD COLUMN {column} TEXT NOT NULL DEFAULT {default}"
                ),
                [],
            )?;
        }
    }
    let has_last_login: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM pragma_table_info('console_users') WHERE name = 'last_login_at'
         )",
        [],
        |r| r.get(0),
    )?;
    if !has_last_login {
        conn.execute(
            "ALTER TABLE console_users ADD COLUMN last_login_at TEXT",
            [],
        )?;
    }
    Ok(())
}

/// Convert a pre-rollover `dnssec_keys` table (one key per zone, `zone_id`
/// primary key) to the multi-key schema. Existing keys are kept as `active`;
/// their ids are synthesized and their original `created_at` is preserved so
/// rollover timing continues from the key's real age.
fn migrate_dnssec_keys(conn: &Connection) -> Result<()> {
    let has_id: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM pragma_table_info('dnssec_keys') WHERE name = 'id'
         )",
        [],
        |r| r.get(0),
    )?;
    if has_id {
        return Ok(());
    }
    conn.execute_batch(
        "BEGIN;
         ALTER TABLE dnssec_keys RENAME TO dnssec_keys_legacy;
         DROP INDEX IF EXISTS idx_dnssec_keys_zone;
         CREATE TABLE dnssec_keys (
             id         TEXT PRIMARY KEY,
             zone_id    TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
             algorithm  INTEGER NOT NULL,
             key_der    BLOB NOT NULL,
             state      TEXT NOT NULL DEFAULT 'active',
             created_at TEXT NOT NULL
         );
         CREATE INDEX idx_dnssec_keys_zone ON dnssec_keys(zone_id);
         INSERT INTO dnssec_keys (id, zone_id, algorithm, key_der, state, created_at)
             SELECT lower(hex(randomblob(16))), zone_id, algorithm, key_der,
                    'active', created_at
             FROM dnssec_keys_legacy;
         DROP TABLE dnssec_keys_legacy;
         COMMIT;",
    )?;
    Ok(())
}

/// A locked connection, from the read pool or the writer.
///
/// A pooled read connection holds a read transaction for as long as the
/// guard lives, so a method that runs several SELECTs (a report's totals
/// and its breakdowns, a search's count and its page) sees one snapshot,
/// not a log batch or retention trim that commits between them. In WAL
/// mode the snapshot does not block the writer.
pub(crate) struct ConnGuard<'a> {
    conn: std::sync::MutexGuard<'a, Connection>,
    snapshot: bool,
}

impl<'a> ConnGuard<'a> {
    /// The writer (in-memory databases): its lock already keeps writes out.
    fn writer(conn: std::sync::MutexGuard<'a, Connection>) -> Self {
        Self {
            conn,
            snapshot: false,
        }
    }

    /// A read connection, inside a read transaction of its own.
    fn reader(
        conn: std::sync::MutexGuard<'a, Connection>,
    ) -> std::result::Result<Self, DaygleError> {
        // A transaction left open (its end failed) would pin an old
        // snapshot: close it before starting this one.
        if !conn.is_autocommit() {
            conn.execute_batch("ROLLBACK")?;
        }
        conn.execute_batch("BEGIN DEFERRED")?;
        Ok(Self {
            conn,
            snapshot: true,
        })
    }
}

impl std::ops::Deref for ConnGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.conn
    }
}

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        if self.snapshot && !self.conn.is_autocommit() {
            // Nothing to keep: a read transaction just releases its
            // snapshot. A failure is cleared by the next `reader`.
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

/// Make the database file readable by its owner only. It holds console
/// password hashes, TLS and DNSSEC private keys and TSIG secrets, and SQLite
/// otherwise creates it (and its journals, which inherit the file's mode)
/// with the process umask - typically world-readable.
fn restrict_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        if perms.mode() & 0o077 != 0 {
            perms.set_mode(perms.mode() & 0o700);
            std::fs::set_permissions(path, perms)?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn map_unique_violation(e: rusqlite::Error) -> DaygleError {
    match &e {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            DaygleError::AlreadyExists("zone already exists".to_string())
        }
        other => DaygleError::Database(other.to_string()),
    }
}

impl crate::ha_store::HaWrite<'_> {
    pub fn get_tls_certificate(&self, name: &str) -> Result<Option<TlsCertificate>> {
        let conn = self.0;
        conn.query_row(
            "SELECT name, server_name, cert_pem, key_pem, created_at
             FROM tls_certificates WHERE name = ?1",
            [name],
            row_to_tls_certificate,
        )
        .optional()
        .map_err(Into::into)
    }
    pub fn put_tls_certificate(&self, cert: &TlsCertificate) -> Result<()> {
        let conn = self.0;
        conn.execute(
            "INSERT INTO tls_certificates (name, server_name, cert_pem, key_pem, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(name) DO UPDATE SET
                server_name = excluded.server_name,
                cert_pem    = excluded.cert_pem,
                key_pem     = excluded.key_pem,
                created_at  = excluded.created_at",
            params![
                cert.name,
                cert.server_name,
                cert.cert_pem,
                cert.key_pem,
                cert.created_at
            ],
        )?;
        Ok(())
    }
    pub fn delete_tls_certificate(&self, name: &str) -> Result<bool> {
        let conn = self.0;
        let n = conn.execute("DELETE FROM tls_certificates WHERE name = ?1", [name])?;
        let acme = conn.execute("DELETE FROM acme_certificates WHERE name = ?1", [name])?;
        Ok(n > 0 || acme > 0)
    }
    pub fn list_console_users(&self) -> Result<Vec<ConsoleUser>> {
        let conn = self.0;
        let mut stmt = conn.prepare(
            "SELECT username, password_hash, role, enabled, first_name, last_name, email, created_at,
                    time_zone, date_format, time_format,
                    EXISTS(SELECT 1 FROM console_user_two_factor t
                           WHERE t.username = console_users.username AND t.secret != ''),
                    last_login_at, theme
             FROM console_users ORDER BY username",
        )?;
        let rows = stmt.query_map([], row_to_console_user)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }
    pub fn get_named_setting<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
    ) -> Result<Option<T>> {
        let conn = self.0;
        let text: Option<String> = conn
            .query_row(
                "SELECT value FROM runtime_settings WHERE name = ?1",
                [name],
                |r| r.get(0),
            )
            .optional()?;
        text.map(|text| {
            serde_json::from_str(&text).map_err(|e| {
                DaygleError::Config(format!("stored setting '{name}' is invalid: {e}"))
            })
        })
        .transpose()
    }
    pub fn put_named_setting<T: serde::Serialize>(&self, name: &str, value: &T) -> Result<()> {
        if name == "runtime" {
            return Err(DaygleError::Config(
                "'runtime' is the settings overlay".into(),
            ));
        }
        let text = serde_json::to_string(value)
            .map_err(|e| DaygleError::Config(format!("cannot serialize setting '{name}': {e}")))?;
        let conn = self.0;
        conn.execute(
            "INSERT INTO runtime_settings (name, value) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![name, text],
        )?;
        Ok(())
    }
    pub fn put_runtime_settings<T: serde::Serialize>(&self, settings: &T) -> Result<()> {
        let text = serde_json::to_string(settings)
            .map_err(|e| DaygleError::Config(format!("cannot serialize settings: {e}")))?;
        let conn = self.0;
        conn.execute(
            "INSERT INTO runtime_settings (name, value) VALUES ('runtime', ?1)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![text],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_file_is_in_wal_mode_with_private_side_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wal.db");
        let store = ZoneStore::open(path.to_str().unwrap()).unwrap();
        let mode: String = store
            .with_conn(|c| Ok(c.query_row("PRAGMA journal_mode", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(mode, "wal");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["", "-wal", "-shm"] {
                let file = format!("{}{suffix}", path.display());
                let mode = std::fs::metadata(&file).unwrap().permissions().mode();
                assert_eq!(mode & 0o077, 0, "{file} is readable by others");
            }
        }
    }

    #[test]
    fn reads_see_committed_writes_and_cannot_write() {
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::open(dir.path().join("r.db").to_str().unwrap()).unwrap();
        store
            .create_zone(&ZoneInput {
                name: "read.test".to_string(),
                ..Default::default()
            })
            .unwrap();
        // A read connection, not the writer, sees the new zone at once.
        assert_eq!(store.count_zones().unwrap(), 1);
        assert!(store.find_zone_by_name("read.test").unwrap().is_some());
        let conn = store.read_conn().unwrap();
        let refused = conn.execute("DELETE FROM zones", []);
        assert!(refused.is_err(), "a read connection must not write");
    }

    #[test]
    fn a_read_runs_while_the_writer_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::open(dir.path().join("busy.db").to_str().unwrap()).unwrap();
        store
            .create_zone(&ZoneInput {
                name: "busy.test".to_string(),
                ..Default::default()
            })
            .unwrap();
        // Hold the writer inside an open write transaction, as a long
        // query-log trim would.
        let writer = store.lock_conn().unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        writer
            .execute("DELETE FROM zones WHERE name = 'busy.test'", [])
            .unwrap();
        let reader = store.clone();
        let read = std::thread::spawn(move || reader.list_zones().unwrap().len());
        // Answered from the last commit, without waiting for the writer.
        assert_eq!(read.join().unwrap(), 1);
        writer.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    fn a_read_keeps_one_snapshot_across_its_statements() {
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::open(dir.path().join("snap.db").to_str().unwrap()).unwrap();
        let count = |conn: &Connection| -> i64 {
            conn.query_row("SELECT COUNT(*) FROM zones", [], |r| r.get(0))
                .unwrap()
        };
        let reader = store.read_conn().unwrap();
        assert_eq!(count(&reader), 0);
        // A write commits between two statements of the same read...
        store
            .create_zone(&ZoneInput {
                name: "snap.test".to_string(),
                ..Default::default()
            })
            .unwrap();
        // ...and that read still sees the state it started from.
        assert_eq!(count(&reader), 0);
        drop(reader);
        // The next read sees the commit, and the connection is back out
        // of its transaction.
        let reader = store.read_conn().unwrap();
        assert_eq!(count(&reader), 1);
        drop(reader);
        for conn in &store.readers.as_ref().unwrap().conns {
            assert!(conn.lock().unwrap().is_autocommit());
        }
    }

    fn store() -> ZoneStore {
        ZoneStore::open(":memory:").unwrap()
    }

    fn session(token_hash: &str, expires_at: i64) -> StoredSession {
        StoredSession {
            token_hash: token_hash.to_string(),
            username: "admin".to_string(),
            role: Role::Admin,
            expires_at,
        }
    }

    #[test]
    fn saving_a_session_drops_expired_rows() {
        // A file-backed store so a second connection can count the rows.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zones.db");
        let path = path.to_str().unwrap();
        let s = ZoneStore::open(path).unwrap();
        s.create_console_user(
            "admin",
            &ConsoleUserInput {
                enabled: true,
                ..ConsoleUserInput::default()
            },
        )
        .unwrap();
        let now = chrono::Utc::now().timestamp();
        s.put_session(&session("stale", now - 60)).unwrap();
        s.put_session(&session("live", now + 3600)).unwrap();
        let stale: i64 = rusqlite::Connection::open(path)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM console_sessions WHERE token_hash = 'stale'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stale, 0, "the expired row must be pruned when saving");
    }

    #[test]
    fn recursive_audit_queries_exclude_denials_and_duplicates() {
        let s = store();
        let row = |name: &str, outcome: &str, rcode: &str| QueryLogRow {
            id: 0,
            ts: "2026-10-20T00:00:00+00:00".into(),
            client: "10.0.0.1".into(),
            qname: name.into(),
            qtype: "A".into(),
            protocol: "udp".into(),
            outcome: outcome.into(),
            rcode: Some(rcode.into()),
            elapsed_ms: 1,
            block: None,
            account: None,
        };
        s.insert_query_logs(&[
            row("served.example", "recursive", "NOERROR"),
            row("served.example", "recursive", "NOERROR"),
            row("missing.example", "recursive", "NXDOMAIN"),
            row("blocked.example", "blocked", "NXDOMAIN"),
            row("refused.example", "recursive", "REFUSED"),
            row("internal.example", "authoritative", "NOERROR"),
        ])
        .unwrap();
        assert_eq!(
            s.recent_allowed_recursive_names(0, 10).unwrap(),
            ["missing.example", "served.example"]
        );
    }

    #[test]
    fn query_log_report_summarizes_a_period() {
        let s = store();
        let row = |ts: &str, client: &str, qname: &str, outcome: &str| QueryLogRow {
            id: 0,
            ts: ts.to_string(),
            client: client.to_string(),
            qname: qname.to_string(),
            qtype: "A".to_string(),
            protocol: "udp".to_string(),
            outcome: outcome.to_string(),
            rcode: None,
            elapsed_ms: 1,
            block: None,
            account: None,
        };
        s.insert_query_logs(&[
            row(
                "2026-10-01T00:00:00+00:00",
                "10.0.0.1",
                "old.example",
                "recursive",
            ),
            row(
                "2026-10-20T00:00:00+00:00",
                "10.0.0.1",
                "a.example",
                "recursive",
            ),
            row(
                "2026-10-20T00:01:00+00:00",
                "10.0.0.1",
                "a.example",
                "recursive",
            ),
            row(
                "2026-10-20T00:02:00+00:00",
                "10.0.0.1",
                "ads.example",
                "blocked",
            ),
            row(
                "2026-10-20T00:03:00+00:00",
                "10.0.0.2",
                "ads.example",
                "blocked",
            ),
        ])
        .unwrap();
        let report = s
            .query_log_report("2026-10-15T00:00:00+00:00", None, 10)
            .unwrap();
        assert_eq!(
            (report.queries, report.blocked, report.clients_seen),
            (4, 2, 2)
        );
        assert_eq!(report.clients[0].client, "10.0.0.1");
        assert_eq!(report.clients[0].queries, 3);
        assert_eq!(report.clients[0].last_seen, "2026-10-20T00:02:00+00:00");
        assert_eq!(report.top_domains[0].name, "a.example");
        assert_eq!(report.top_blocked[0].name, "ads.example");
        assert_eq!(report.top_blocked[0].count, 2);
        let one = s
            .query_log_report("2026-10-15T00:00:00+00:00", Some("10.0.0.2"), 10)
            .unwrap();
        assert_eq!((one.queries, one.blocked, one.clients_seen), (1, 1, 1));
    }

    #[test]
    fn query_log_report_covers_speed_types_new_names_and_zones() {
        let s = store();
        {
            let conn = s.lock_conn().unwrap();
            conn.execute_batch(
                "INSERT INTO zones (id, name, primary_ns, admin_mailbox, created_at)
                     VALUES ('z1', 'home.example', 'ns1.home.example.', 'admin.home.example.', '');
                 INSERT INTO zones (id, name, primary_ns, admin_mailbox, created_at)
                     VALUES ('z2', 'lab.home.example', 'ns1.home.example.', 'admin.home.example.', '');
                 INSERT INTO zone_aliases (name, zone_id, created_at) VALUES ('home.test', 'z1', '');",
            )
            .unwrap();
        }
        let row = |ts: &str, qname: &str, qtype: &str, protocol: &str, outcome: &str, ms: i64| {
            QueryLogRow {
                id: 0,
                ts: ts.to_string(),
                client: "10.0.0.1".to_string(),
                qname: qname.to_string(),
                qtype: qtype.to_string(),
                protocol: protocol.to_string(),
                outcome: outcome.to_string(),
                rcode: Some("NOERROR".to_string()),
                elapsed_ms: ms,
                block: None,
                account: None,
            }
        };
        let mut rows = vec![
            // Seen before the period: not new.
            row(
                "2026-10-01T00:00:00+00:00",
                "old.example",
                "A",
                "udp",
                "recursive",
                5,
            ),
            row(
                "2026-10-20T00:00:00+00:00",
                "old.example",
                "A",
                "udp",
                "recursive",
                5,
            ),
            row(
                "2026-10-20T01:00:00+00:00",
                "nas.home.example",
                "A",
                "udp",
                "authoritative",
                0,
            ),
            row(
                "2026-10-20T01:01:00+00:00",
                "nas.home.test",
                "AAAA",
                "tls",
                "authoritative",
                0,
            ),
            row(
                "2026-10-20T01:02:00+00:00",
                "pi.lab.home.example",
                "A",
                "https",
                "authoritative",
                0,
            ),
            row(
                "2026-10-20T01:03:00+00:00",
                "ads.example",
                "A",
                "udp",
                "blocked",
                0,
            ),
        ];
        for (i, ms) in [400, 600, 800].into_iter().enumerate() {
            rows.push(row(
                &format!("2026-10-20T02:0{i}:00+00:00"),
                "slow.example",
                "A",
                "udp",
                "recursive",
                ms,
            ));
        }
        s.insert_query_logs(&rows).unwrap();
        let report = s
            .query_log_report("2026-10-15T00:00:00+00:00", None, 10)
            .unwrap();

        assert_eq!(
            report.qtypes[0],
            NameCount {
                name: "A".to_string(),
                count: 7
            }
        );
        assert_eq!(report.protocols[0].name, "udp");
        // Resolved only: 5, 400, 600, 800 ms.
        assert_eq!(
            report.latency,
            LatencySummary {
                queries: 4,
                average_ms: 451,
                median_ms: 500,
                p95_ms: 800,
                max_ms: 800,
            }
        );
        let buckets: Vec<_> = report.latency_buckets.iter().map(|b| b.count).collect();
        assert_eq!(buckets, [1, 0, 0, 3, 0]);
        assert_eq!(
            report.slowest.len(),
            1,
            "names asked fewer than 3 times are left out"
        );
        assert_eq!(report.slowest[0].name, "slow.example");
        assert_eq!(
            (report.slowest[0].average_ms, report.slowest[0].max_ms),
            (600, 800)
        );
        assert_eq!(report.new_names_total, 5);
        assert!(report.new_names.iter().all(|n| n.name != "old.example"));
        assert_eq!(report.new_names[0].name, "slow.example");
        assert_eq!(report.new_names[0].queries, 3);
        let ads = report
            .new_names
            .iter()
            .find(|n| n.name == "ads.example")
            .unwrap();
        assert_eq!(ads.blocked, 1);
        // The alias counts towards its zone; the child zone keeps its own.
        let zones: Vec<_> = report
            .zones
            .iter()
            .map(|z| (z.zone.as_str(), z.queries))
            .collect();
        assert_eq!(zones, [("home.example", 2), ("lab.home.example", 1)]);
    }

    #[test]
    fn query_log_report_counts_logged_encrypted_accounts_and_exact_latency_ranks() {
        let s = store();
        let since = "2026-10-20T00:00:00+00:00";
        let rows: Vec<_> = (1..=20)
            .map(|i| {
                let (protocol, account) = match i {
                    1..=4 => ("tls", Some("Phone")),
                    5 => ("quic", Some("Tablet")),
                    6 => ("h3", None),
                    7 => ("https", Some("")),
                    8 => ("unknown", Some("Phone")),
                    9 => ("udp", Some("Phone")),
                    _ => ("udp", None),
                };
                QueryLogRow {
                    id: 0,
                    ts: since.to_string(),
                    client: if i <= 4 { "10.0.0.1" } else { "10.0.0.2" }.to_string(),
                    qname: "example.test".to_string(),
                    qtype: "A".to_string(),
                    protocol: protocol.to_string(),
                    outcome: "recursive".to_string(),
                    rcode: None,
                    elapsed_ms: i,
                    block: None,
                    account: account.map(str::to_string),
                }
            })
            .collect();
        s.insert_query_logs(&rows).unwrap();
        s.insert_query_log(&QueryLogRow {
            outcome: "blocked".to_string(),
            ..rows[0].clone()
        })
        .unwrap();
        let report = s.query_log_report(since, None, 1).unwrap();
        assert_eq!(report.latency.median_ms, 11);
        assert_eq!(report.latency.p95_ms, 19);
        assert_eq!(report.latency.max_ms, 20);
        assert_eq!(report.dns_accounts.with_account, 6);
        assert_eq!(report.dns_accounts.without_account, 2);
        assert_eq!(
            report.dns_accounts.top_accounts,
            [DnsAccountActivity {
                account: "Phone".to_string(),
                queries: 5,
                blocked: 1,
            }]
        );
        let one = s.query_log_report(since, Some("10.0.0.2"), 0).unwrap();
        assert_eq!(one.dns_accounts.with_account, 1);
        assert_eq!(one.dns_accounts.without_account, 2);
        assert!(one.dns_accounts.top_accounts.is_empty());
        assert_eq!(one.new_names_total, 1);
        assert!(one.new_names.is_empty());
        let empty = s.query_log_report(since, Some("10.0.0.3"), 10).unwrap();
        assert_eq!(empty.dns_accounts, DnsAccountTraffic::default());
        assert_eq!(empty.latency, LatencySummary::default());
        assert_eq!(empty.new_names_total, 0);
    }

    #[test]
    fn query_log_report_breaks_queries_down() {
        let s = store();
        let row = |ts: &str, qname: &str, outcome: &str, rcode: &str| QueryLogRow {
            id: 0,
            ts: ts.to_string(),
            client: "10.0.0.1".to_string(),
            qname: qname.to_string(),
            qtype: "A".to_string(),
            protocol: "udp".to_string(),
            outcome: outcome.to_string(),
            rcode: Some(rcode.to_string()),
            elapsed_ms: 1,
            block: None,
            account: None,
        };
        let blocked = |ts: &str, source: &str, matched: &str| QueryLogRow {
            block: Some(daygle_dns_core::block_log::BlockReason {
                source: source.to_string(),
                group: None,
                matched: Some(matched.to_string()),
                reason: String::new(),
            }),
            ..row(ts, "ads.example", "blocked", "NXDOMAIN")
        };
        s.insert_query_logs(&[
            row(
                "2026-10-20T09:05:00+00:00",
                "a.example",
                "recursive",
                "NOERROR",
            ),
            row(
                "2026-10-20T09:40:00+00:00",
                "gone.example",
                "recursive",
                "NXDOMAIN",
            ),
            row(
                "2026-10-20T09:50:00+00:00",
                "gone.example",
                "recursive",
                "NXDOMAIN",
            ),
            row(
                "2026-10-20T11:00:00+00:00",
                "broken.example",
                "error",
                "SERVFAIL",
            ),
            row(
                "2026-10-20T11:01:00+00:00",
                "flood.example",
                "rate_limited",
                "REFUSED",
            ),
            blocked("2026-10-20T11:02:00+00:00", "blocklist_source", "Ads List"),
            blocked("2026-10-20T11:03:00+00:00", "blocklist_source", "Ads List"),
            blocked("2026-10-20T11:04:00+00:00", "ai", "malware"),
            // Logged before block reasons were kept.
            row(
                "2026-10-20T11:05:00+00:00",
                "old.example",
                "blocked",
                "NXDOMAIN",
            ),
        ])
        .unwrap();
        let report = s
            .query_log_report("2026-10-15T00:00:00+00:00", None, 10)
            .unwrap();

        let hours: Vec<_> = report
            .timeline
            .iter()
            .map(|h| (h.hour.as_str(), h.queries, h.blocked))
            .collect();
        assert_eq!(
            hours,
            [
                ("2026-10-20T09:00:00Z", 3, 0),
                ("2026-10-20T11:00:00Z", 6, 4)
            ]
        );
        let counts = |rows: &[NameCount]| -> Vec<(String, u64)> {
            rows.iter().map(|r| (r.name.clone(), r.count)).collect()
        };
        assert_eq!(
            counts(&report.outcomes),
            [
                ("blocked".to_string(), 4),
                ("recursive".to_string(), 3),
                ("error".to_string(), 1),
                ("rate_limited".to_string(), 1),
            ]
        );
        assert_eq!(
            report.rcodes[0],
            NameCount {
                name: "NXDOMAIN".to_string(),
                count: 6
            }
        );
        assert_eq!(
            counts(&report.block_sources),
            [
                ("blocklist_source".to_string(), 2),
                (String::new(), 1),
                ("ai".to_string(), 1),
            ]
        );
        assert_eq!(report.block_rules[0].source, "blocklist_source");
        assert_eq!(report.block_rules[0].matched.as_deref(), Some("Ads List"));
        assert_eq!(report.block_rules[0].count, 2);
        // Blocks and rate limiting answer NXDOMAIN/REFUSED too, but only real
        // failures are listed.
        let failing: Vec<_> = report
            .failing
            .iter()
            .map(|f| (f.name.as_str(), f.rcode.as_str(), f.count))
            .collect();
        assert_eq!(
            failing,
            [
                ("gone.example", "NXDOMAIN", 2),
                ("broken.example", "SERVFAIL", 1),
            ]
        );
    }

    #[test]
    fn query_logs_are_deleted_by_age_and_counted() {
        let s = store();
        let row = |ts: &str| QueryLogRow {
            id: 0,
            ts: ts.to_string(),
            client: "10.0.0.1".to_string(),
            qname: "a.example".to_string(),
            qtype: "A".to_string(),
            protocol: "udp".to_string(),
            outcome: "recursive".to_string(),
            rcode: None,
            elapsed_ms: 1,
            block: None,
            account: None,
        };
        s.insert_query_logs(&[
            row("2026-09-01T00:00:00+00:00"),
            row("2026-10-01T00:00:00+00:00"),
            row("2026-10-20T00:00:00+00:00"),
        ])
        .unwrap();
        let stats = s.query_log_stats().unwrap();
        assert_eq!(stats.rows, 3);
        assert_eq!(stats.oldest.as_deref(), Some("2026-09-01T00:00:00+00:00"));
        assert!(stats.database_bytes > 0);
        assert_eq!(
            s.delete_query_logs_before("2026-10-01T00:00:00+00:00")
                .unwrap(),
            1
        );
        let stats = s.query_log_stats().unwrap();
        assert_eq!(stats.rows, 2);
        assert_eq!(stats.oldest.as_deref(), Some("2026-10-01T00:00:00+00:00"));
        s.clear_query_logs().unwrap();
        assert_eq!(s.query_log_stats().unwrap().oldest, None);
    }

    /// Only blocks of the very name count: a busy name that merely contains
    /// it must not push them out.
    #[test]
    fn recent_blocks_match_the_exact_name() {
        let s = store();
        let row = |i: usize, qname: &str, outcome: &str| QueryLogRow {
            outcome: outcome.to_string(),
            ..log_row(&format!("2026-10-01T00:00:{:02}+00:00", i % 60), qname)
        };
        let mut rows = vec![
            row(1, "ads.example", "blocked"),
            row(2, "ads.example", "blocked"),
            row(3, "ads.example", "recursive"),
        ];
        rows.extend((0..300).map(|i| row(i, "www.ads.example", "blocked")));
        s.insert_query_logs(&rows).unwrap();
        let recent = s.recent_blocks("ads.example", 10).unwrap();
        assert_eq!(recent.len(), 2);
        assert!(recent.iter().all(|r| r.qname == "ads.example"));
        assert!(recent[0].id > recent[1].id, "newest first");
        assert_eq!(s.recent_blocks("ads.example", 1).unwrap().len(), 1);
    }

    fn log_row(ts: &str, qname: &str) -> QueryLogRow {
        QueryLogRow {
            id: 0,
            ts: ts.to_string(),
            client: "10.0.0.1".to_string(),
            qname: qname.to_string(),
            qtype: "A".to_string(),
            protocol: "udp".to_string(),
            outcome: "recursive".to_string(),
            rcode: None,
            elapsed_ms: 1,
            block: None,
            account: None,
        }
    }

    #[test]
    fn query_log_has_a_file_of_its_own() {
        assert_eq!(
            query_log_path("/var/lib/daygle/daygle.db").unwrap(),
            Path::new("/var/lib/daygle/daygle-querylog.db")
        );
        assert_eq!(query_log_path("data").unwrap(), Path::new("data-querylog"));
        assert!(query_log_path(":memory:").is_none());

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("own.db");
        let s = ZoneStore::open(db.to_str().unwrap()).unwrap();
        s.insert_query_logs(&[log_row("2026-10-20T00:00:00+00:00", "a.example")])
            .unwrap();
        let main = Connection::open(&db).unwrap();
        let in_main: bool = main
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'query_logs')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!in_main, "the main database still has a query_logs table");
        let log = Connection::open(dir.path().join("own-querylog.db")).unwrap();
        let rows: i64 = log
            .query_row("SELECT COUNT(*) FROM query_logs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
        let stats = s.query_log_stats().unwrap();
        assert!(stats.query_log_bytes > 0);
        assert!(stats.database_bytes > stats.query_log_bytes);
    }

    #[test]
    fn a_query_log_write_does_not_hold_up_zone_writes() {
        let dir = tempfile::tempdir().unwrap();
        let s = ZoneStore::open(dir.path().join("w.db").to_str().unwrap()).unwrap();
        // A long log write (a retention trim) in progress...
        let log = s.lock_log_conn().unwrap();
        log.execute_batch("BEGIN IMMEDIATE; DELETE FROM query_logs;")
            .unwrap();
        // ...and a zone is still created.
        let other = s.clone();
        let created = std::thread::spawn(move || {
            other
                .create_zone(&ZoneInput {
                    name: "free.test".to_string(),
                    ..Default::default()
                })
                .is_ok()
        });
        assert!(created.join().unwrap());
        log.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    fn a_query_log_in_the_main_database_is_moved_out() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("old.db");
        {
            // The layout older versions wrote: the log inside the database,
            // without the later columns.
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE query_logs (
                     id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
                     client TEXT NOT NULL, qname TEXT NOT NULL, qtype TEXT NOT NULL,
                     protocol TEXT NOT NULL, outcome TEXT NOT NULL, rcode TEXT,
                     elapsed_ms INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO query_logs (ts, client, qname, qtype, protocol, outcome)
                     VALUES ('2026-10-01T00:00:00+00:00', '10.0.0.1', 'first.example', 'A', 'udp', 'recursive'),
                            ('2026-10-02T00:00:00+00:00', '10.0.0.2', 'second.example', 'A', 'udp', 'blocked');",
            )
            .unwrap();
        }
        let s = ZoneStore::open(db.to_str().unwrap()).unwrap();
        let (rows, total) = s.search_query_logs(&QueryLogFilter::default()).unwrap();
        assert_eq!(total, 2);
        let mut names: Vec<_> = rows.iter().map(|r| r.qname.as_str()).collect();
        names.sort();
        assert_eq!(names, ["first.example", "second.example"]);
        drop(s);
        // Only once: opening again leaves the moved rows alone.
        let s = ZoneStore::open(db.to_str().unwrap()).unwrap();
        assert_eq!(s.query_log_stats().unwrap().rows, 2);
    }

    #[test]
    fn query_log_export_is_not_capped_at_one_console_page() {
        let s = store();
        let rows: Vec<QueryLogRow> = (0..600)
            .map(|i| QueryLogRow {
                id: 0,
                ts: "2026-10-19T00:00:00Z".to_string(),
                client: "10.0.0.1".to_string(),
                qname: format!("host{i}.example"),
                qtype: "A".to_string(),
                protocol: "udp".to_string(),
                outcome: "recursive".to_string(),
                rcode: Some("NOERROR".to_string()),
                elapsed_ms: 1,
                block: None,
                account: None,
            })
            .collect();
        s.insert_query_logs(&rows).unwrap();
        let filter = QueryLogFilter {
            per_page: Some(ZoneStore::QUERY_LOG_MAX_EXPORT),
            ..Default::default()
        };
        let (page, total) = s.search_query_logs(&filter).unwrap();
        assert_eq!((page.len(), total), (500, 600));
        let (export, total) = s.export_query_logs(&filter).unwrap();
        assert_eq!((export.len(), total), (600, 600));
    }

    #[test]
    fn default_blocking_group_is_last_unmovable_and_reserves_its_name() {
        use daygle_dns_core::blocking::{
            BlockingGroupInput, GroupSection, SectionMode, DEFAULT_GROUP_ID,
        };
        let s = store();
        let input = |id: Option<&str>, name: &str| {
            serde_json::from_value::<BlockingGroupInput>(serde_json::json!({
                "id": id,
                "name": name,
                "clients": ["10.0.0.0/8"],
                "block": ["ads.test"],
                "sections": { "rules": "add", "services": "default" },
            }))
            .unwrap()
        };
        let kids = s.upsert_blocking_group(&input(None, "Kids")).unwrap();
        assert_eq!(
            kids.sections.as_ref().unwrap()[&GroupSection::Rules],
            SectionMode::Add
        );
        // No other group may be called Default.
        assert!(s.upsert_blocking_group(&input(None, "default")).is_err());
        // The Default group is created on save, named, for every client,
        // and without modes of its own.
        let d = s
            .upsert_blocking_group(&input(Some(DEFAULT_GROUP_ID), "anything"))
            .unwrap();
        assert_eq!(
            (d.id.as_str(), d.name.as_str()),
            (DEFAULT_GROUP_ID, "Default")
        );
        assert!(d.clients.is_empty() && d.sections.is_none() && d.enabled);
        // Saved again, it is updated in place.
        s.upsert_blocking_group(&input(Some(DEFAULT_GROUP_ID), "Default"))
            .unwrap();
        // Groups added after it still list before it, and moving cannot
        // take it out of last place.
        let later = s.upsert_blocking_group(&input(None, "Later")).unwrap();
        assert!(s.move_blocking_group(&later.id, 1, &any).unwrap());
        assert!(s.move_blocking_group(DEFAULT_GROUP_ID, -1, &any).unwrap());
        let ids: Vec<String> = s
            .list_blocking_groups()
            .unwrap()
            .into_iter()
            .map(|g| g.id)
            .collect();
        assert_eq!(ids, vec![kids.id, later.id, DEFAULT_GROUP_ID.to_string()]);
    }

    #[test]
    fn blocking_group_crud_roundtrip() {
        use daygle_dns_core::blocking::{BlockResponse, BlockingGroupInput};
        let s = store();
        let created = s
            .upsert_blocking_group(&BlockingGroupInput {
                id: None,
                name: "  Kids  ".to_string(),
                enabled: true,
                clients: vec!["192.168.1.0/24".to_string()],
                allow: vec!["school.test".to_string()],
                block: vec!["*.games.test".to_string()],
                allow_regex: vec![],
                block_regex: vec![r"^ad".to_string()],
                blocklists: vec![],
                ai_mode: Some(AiMode::Enforce),
                safe_search: false,
                youtube_restricted: false,
                schedule: vec![],
                blocked_services: vec![],
                blocked_categories: vec![],
                blocked_security: vec![],
                blocked_tlds: vec![],
                block_local_addresses: false,
                limit_payloads: false,
                sections: None,
                response: BlockResponse::Redirect("0.0.0.0".parse().unwrap()),
            })
            .unwrap();
        assert_eq!(created.name, "Kids");
        assert_eq!(created.ai_mode, Some(AiMode::Enforce));
        assert_eq!(created.block, vec!["*.games.test".to_string()]);
        assert_eq!(
            created.response,
            BlockResponse::Redirect("0.0.0.0".parse().unwrap())
        );
        // Creating records a wall-clock last-modified time.
        assert!(created.last_modified_at.is_some());

        // Upsert by the same name updates in place (id and position preserved).
        // A second passes first so the rewritten timestamp is observable.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let updated = s
            .upsert_blocking_group(&BlockingGroupInput {
                id: None,
                name: "Kids".to_string(),
                enabled: false,
                clients: vec![],
                allow: vec![],
                block: vec!["*.social.test".to_string()],
                allow_regex: vec![],
                block_regex: vec![],
                blocklists: vec![],
                // Back to inheriting: `NULL` must survive the round trip.
                ai_mode: None,
                safe_search: false,
                youtube_restricted: false,
                schedule: vec![],
                blocked_services: vec![],
                blocked_categories: vec![],
                blocked_security: vec![],
                blocked_tlds: vec![],
                block_local_addresses: false,
                limit_payloads: false,
                sections: None,
                response: BlockResponse::NxDomain,
            })
            .unwrap();
        assert_eq!(updated.id, created.id);
        assert_eq!(updated.position, created.position);
        assert!(!updated.enabled);
        assert_eq!(updated.ai_mode, None, "inherit is stored as NULL");
        assert_ne!(
            created.last_modified_at, updated.last_modified_at,
            "editing a group rewrites its last-modified time"
        );
        assert_eq!(s.list_blocking_groups().unwrap().len(), 1);

        assert_eq!(
            s.get_blocking_group(&created.id).unwrap().unwrap().id,
            created.id
        );
        assert!(s.delete_blocking_group(&created.id, &any).unwrap());
        assert!(s.list_blocking_groups().unwrap().is_empty());
        assert!(!s.delete_blocking_group(&created.id, &any).unwrap());
    }

    /// A database written before the per-group override kept "AI blocking
    /// off" in `ai_blocking`: that becomes record-only, so an upgrade never
    /// starts auto-blocking for clients an operator had excluded.
    #[test]
    fn retired_tables_are_dropped_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("retired.db");
        let path = db.to_string_lossy().to_string();
        drop(ZoneStore::open(&path).unwrap());
        // Recreate the tables the way older versions left them, with a row.
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE tsig_keys (name TEXT PRIMARY KEY, algorithm TEXT NOT NULL,
                     secret TEXT NOT NULL, created_at TEXT NOT NULL);
                 INSERT INTO tsig_keys VALUES ('k.', 'hmac-sha256', 'c2VjcmV0', 'now');
                 CREATE TABLE stub_zones (name TEXT PRIMARY KEY);",
            )
            .unwrap();
        }
        drop(ZoneStore::open(&path).unwrap());
        let conn = rusqlite::Connection::open(&db).unwrap();
        let left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name IN ('tsig_keys', 'stub_zones')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn legacy_ai_blocking_flag_migrates_to_record_only() {
        use daygle_dns_core::blocking::BlockingGroupInput;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("legacy-ai.db");
        let path = db.to_string_lossy().to_string();
        let s = ZoneStore::open(&path).unwrap();
        let group = s
            .upsert_blocking_group(&BlockingGroupInput {
                id: None,
                name: "guests".to_string(),
                enabled: true,
                clients: vec![],
                allow: vec![],
                block: vec![],
                allow_regex: vec![],
                block_regex: vec![],
                blocklists: vec![],
                ai_mode: None,
                safe_search: false,
                youtube_restricted: false,
                schedule: vec![],
                blocked_services: vec![],
                blocked_categories: vec![],
                blocked_security: vec![],
                blocked_tlds: vec![],
                block_local_addresses: false,
                limit_payloads: false,
                sections: None,
                response: Default::default(),
            })
            .unwrap();
        drop(s);

        // Rewrite the row the way the old schema left it: no override, flag
        // off.
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE blocking_groups SET ai_mode = NULL, ai_blocking = 0 WHERE id = ?1",
                [&group.id],
            )
            .unwrap();
        }

        let s = ZoneStore::open(&path).unwrap();
        let migrated = s.get_blocking_group(&group.id).unwrap().unwrap();
        assert_eq!(migrated.ai_mode, Some(AiMode::Train));
    }

    #[test]
    fn blocking_groups_rename_by_id_and_reorder() {
        use daygle_dns_core::blocking::BlockingGroupInput;
        let s = store();
        let input = |id: Option<String>, name: &str| BlockingGroupInput {
            id,
            name: name.to_string(),
            enabled: true,
            clients: vec![],
            allow: vec![],
            block: vec![],
            allow_regex: vec![],
            block_regex: vec![],
            blocklists: vec![],
            ai_mode: None,
            safe_search: false,
            youtube_restricted: false,
            schedule: vec![],
            blocked_services: vec![],
            blocked_categories: vec![],
            blocked_security: vec![],
            blocked_tlds: vec![],
            block_local_addresses: false,
            limit_payloads: false,
            sections: None,
            response: Default::default(),
        };
        let a = s.upsert_blocking_group(&input(None, "A")).unwrap();
        let b = s.upsert_blocking_group(&input(None, "B")).unwrap();

        // Renaming by id updates the same group instead of adding one.
        let renamed = s
            .upsert_blocking_group(&input(Some(a.id.clone()), "Kids"))
            .unwrap();
        assert_eq!(renamed.id, a.id);
        let names: Vec<String> = s
            .list_blocking_groups()
            .unwrap()
            .into_iter()
            .map(|g| g.name)
            .collect();
        assert_eq!(names, vec!["Kids", "B"]);
        // ...but not onto another group's name, nor for a missing id.
        assert!(s
            .upsert_blocking_group(&input(Some(a.id.clone()), "B"))
            .is_err());
        assert!(s
            .upsert_blocking_group(&input(Some("nope".into()), "C"))
            .is_err());
        // Names are unique ignoring case: "kids" without an id updates
        // "Kids" in place rather than adding a near-duplicate, and renaming
        // B to "KIDS" is refused.
        let same = s.upsert_blocking_group(&input(None, "kids")).unwrap();
        assert_eq!(same.id, a.id);
        assert_eq!(same.name, "kids");
        assert_eq!(s.list_blocking_groups().unwrap().len(), 2);
        assert!(s
            .upsert_blocking_group(&input(Some(b.id.clone()), "KIDS"))
            .is_err());
        s.upsert_blocking_group(&input(Some(a.id.clone()), "Kids"))
            .unwrap();

        // Reorder: B moves above Kids; moving past the top is a no-op.
        assert!(s.move_blocking_group(&b.id, -1, &any).unwrap());
        assert!(s.move_blocking_group(&b.id, -1, &any).unwrap());
        let names: Vec<String> = s
            .list_blocking_groups()
            .unwrap()
            .into_iter()
            .map(|g| g.name)
            .collect();
        assert_eq!(names, vec!["B", "Kids"]);
        assert!(!s.move_blocking_group("nope", 1, &any).unwrap());
    }

    /// A combined account change is all or nothing: demoting the last admin
    /// is refused, and the password given with it is not saved either.
    #[test]
    fn console_user_updates_land_together_or_not_at_all() {
        let s = store();
        s.create_console_user("alice", &console_admin("alice"))
            .unwrap();
        let before = s.get_console_user("alice").unwrap().unwrap();
        let err = s
            .update_console_user(
                "alice",
                Some("new-hash"),
                Some(Role::Viewer),
                None,
                Some("Alice"),
                None,
                None,
            )
            .unwrap_err();
        assert!(err.to_string().contains("last enabled admin"), "{err}");
        let after = s.get_console_user("alice").unwrap().unwrap();
        assert_eq!(after.password_hash, before.password_hash);
        assert_eq!(after.role, Role::Admin);

        s.update_console_user(
            "alice",
            Some("new-hash"),
            None,
            None,
            Some("Alice"),
            None,
            None,
        )
        .unwrap();
        let after = s.get_console_user("alice").unwrap().unwrap();
        assert_eq!(after.password_hash, "new-hash");
        assert!(s
            .update_console_user("nobody", None, None, None, None, None, None)
            .is_err());
    }

    #[test]
    fn password_upgrade_only_replaces_the_hash_it_was_given() {
        let s = store();
        s.create_console_user("alice", &console_admin("alice"))
            .unwrap();
        let old = s.get_console_user("alice").unwrap().unwrap().password_hash;
        // A password change landed first: the stale upgrade must not undo it.
        s.set_console_user_password("alice", "changed").unwrap();
        assert!(!s
            .upgrade_console_user_password("alice", &old, "stronger")
            .unwrap());
        assert_eq!(
            s.get_console_user("alice").unwrap().unwrap().password_hash,
            "changed"
        );
        // Against the current hash it goes through.
        assert!(s
            .upgrade_console_user_password("alice", "changed", "stronger")
            .unwrap());
        assert_eq!(
            s.get_console_user("alice").unwrap().unwrap().password_hash,
            "stronger"
        );
        assert!(!s.upgrade_console_user_password("nobody", "x", "y").unwrap());
    }

    #[test]
    fn console_user_last_login_starts_empty_and_persists_after_touch() {
        let s = store();
        let user = s
            .create_console_user("login-user", &console_admin("login-user"))
            .unwrap();
        assert_eq!(user.last_login_at, None);
        assert_eq!(
            s.get_console_user("login-user")
                .unwrap()
                .unwrap()
                .last_login_at,
            None
        );

        s.touch_console_user_login("login-user").unwrap();
        let logged_in = s.get_console_user("login-user").unwrap().unwrap();
        assert!(logged_in.last_login_at.is_some());
        assert_eq!(
            s.list_console_users().unwrap()[0].last_login_at,
            logged_in.last_login_at
        );
        assert!(s.touch_console_user_login("missing").is_err());
    }

    #[test]
    fn creates_and_lists_zones() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "Example.COM.".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();
        assert_eq!(zone.name, "example.com");
        assert!(!zone.last_modified_at.is_empty());
        assert_eq!(
            s.get_zone(&zone.id).unwrap().unwrap().last_modified_at,
            zone.last_modified_at
        );
        assert!(zone.enabled);
        assert_eq!(s.list_zones().unwrap().len(), 1);
        assert_eq!(s.count_zones().unwrap(), 1);
    }

    #[test]
    fn toggling_zone_enablement_updates_state_and_last_modified() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();

        assert!(s.set_zone_enabled(&zone.id, false, &any).unwrap().is_some());
        let disabled = s.get_zone(&zone.id).unwrap().unwrap();
        assert!(!disabled.enabled);
        assert!(disabled.last_modified_at >= zone.last_modified_at);

        // Repeating the current state is a successful no-op, not a new edit.
        let unchanged_timestamp = disabled.last_modified_at.clone();
        assert!(s.set_zone_enabled(&zone.id, false, &any).unwrap().is_some());
        assert_eq!(
            s.get_zone(&zone.id).unwrap().unwrap().last_modified_at,
            unchanged_timestamp
        );

        assert!(s.set_zone_enabled(&zone.id, true, &any).unwrap().is_some());
        assert!(s.get_zone(&zone.id).unwrap().unwrap().enabled);
        assert!(s.set_zone_enabled("missing", true, &any).unwrap().is_none());
    }

    #[test]
    fn duplicate_zone_is_rejected() {
        let s = store();
        let input = ZoneInput {
            name: "example.com".to_string(),
            ..zone_input_defaults()
        };
        s.create_zone(&input).unwrap();
        assert!(matches!(
            s.create_zone(&input),
            Err(DaygleError::AlreadyExists(_))
        ));
    }

    #[test]
    fn deleting_a_zone_cascades_to_its_dependents() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();
        s.set_secondary(&zone.id, &["192.0.2.53".to_string()], 3600)
            .unwrap();
        assert!(s.count_records().unwrap() > 0, "zone creation adds records");

        assert!(s.delete_zone(&zone.id).unwrap());
        assert_eq!(
            s.count_records().unwrap(),
            0,
            "records must not be orphaned"
        );
        assert!(s.list_secondary().unwrap().is_empty());
    }

    #[test]
    fn count_console_users_tracks_accounts() {
        let s = store();
        assert_eq!(s.count_console_users().unwrap(), 0);
        s.create_console_user("alice", &console_admin("alice"))
            .unwrap();
        assert_eq!(s.count_console_users().unwrap(), 1);
    }

    #[test]
    fn upsert_and_delete_records() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();

        let record = s
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: "www".to_string(),
                    rtype: "A".to_string(),
                    content: "192.0.2.1".to_string(),
                    ttl: 300,
                    priority: 0,
                    disabled: false,
                },
            )
            .unwrap();
        assert_eq!(record.name, "www.example.com");

        // Default NS record plus our A record.
        let records = s.list_records(&zone.id).unwrap();
        assert_eq!(records.len(), 2);
        assert!(records.iter().any(|r| r.rtype == "NS"));
        assert!(records.iter().any(|r| r.rtype == "A"));

        assert!(s.delete_record(&record.id).unwrap());
        assert_eq!(s.list_records(&zone.id).unwrap().len(), 1);
    }

    #[test]
    fn record_changes_bump_the_zone_serial() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                serial: Some(10),
                ..zone_input_defaults()
            })
            .unwrap();

        let record = s
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: "www".to_string(),
                    rtype: "A".to_string(),
                    content: "192.0.2.1".to_string(),
                    ttl: 300,
                    priority: 0,
                    disabled: false,
                },
            )
            .unwrap();
        // Adding a record must advance the serial so secondaries notice.
        assert_eq!(s.get_zone(&zone.id).unwrap().unwrap().serial, 11);

        // Deleting a record advances it again, in the delete's own transaction.
        assert!(s.delete_record(&record.id).unwrap());
        assert_eq!(s.get_zone(&zone.id).unwrap().unwrap().serial, 12);

        // Deleting a non-existent record neither succeeds nor bumps the serial.
        assert!(!s.delete_record("does-not-exist").unwrap());
        assert_eq!(s.get_zone(&zone.id).unwrap().unwrap().serial, 12);
    }

    #[test]
    fn zone_changes_replay_contiguously_from_a_serial() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                serial: Some(10),
                ..zone_input_defaults()
            })
            .unwrap();
        let input = |content: &str| RecordInput {
            name: "www".to_string(),
            rtype: "A".to_string(),
            content: content.to_string(),
            ttl: 300,
            priority: 0,
            disabled: false,
        };
        let record = s.upsert_record(&zone.id, &input("192.0.2.1")).unwrap();
        s.replace_record(&zone.id, &record.id, &input("192.0.2.2"), &any)
            .unwrap();
        s.delete_record(&record.id).unwrap();

        let deltas = s.zone_deltas(&zone.id, 10).unwrap();
        assert_eq!(deltas.len(), 3, "{deltas:?}");
        assert_eq!((deltas[0].from_serial, deltas[0].to_serial), (10, 11));
        assert_eq!(deltas[2].to_serial, 13);
        assert!(deltas[0]
            .added
            .iter()
            .any(|record| record.content == "192.0.2.1"));
        assert!(deltas[1]
            .deleted
            .iter()
            .any(|record| record.content == "192.0.2.1"));
        assert!(deltas[1]
            .added
            .iter()
            .any(|record| record.content == "192.0.2.2"));
        assert!(deltas[2]
            .deleted
            .iter()
            .any(|record| record.content == "192.0.2.2"));

        // A serial bump with no record change leaves an empty difference
        // sequence, so clients can still walk the history.
        let serial = s.bump_serial(&zone.id).unwrap();
        assert_eq!(serial, 14);
        let deltas = s.zone_deltas(&zone.id, 13).unwrap();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].to_serial, 14);
        assert!(deltas[0].deleted.is_empty() && deltas[0].added.is_empty());

        // A current client needs nothing; one older than the journal gets a
        // full transfer (empty history).
        assert!(s.zone_deltas(&zone.id, 14).unwrap().is_empty());
        assert!(s.zone_deltas(&zone.id, 9).unwrap().is_empty());
    }

    #[test]
    fn a_serial_set_forward_by_hand_keeps_the_history_whole() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                serial: Some(10),
                ..zone_input_defaults()
            })
            .unwrap();
        let set = |serial: u32| {
            let edit = SoaEdit {
                serial: Some(serial),
                ..Default::default()
            };
            s.edit_zone_soa(&zone.id, &edit, &any).unwrap().unwrap();
        };
        s.bump_serial(&zone.id).unwrap();
        set(2_026_010_100);
        s.bump_serial(&zone.id).unwrap();
        let steps: Vec<(u32, u32)> = s
            .zone_deltas(&zone.id, 10)
            .unwrap()
            .iter()
            .map(|d| (d.from_serial, d.to_serial))
            .collect();
        assert_eq!(
            steps,
            [
                (10, 11),
                (11, 2_026_010_100),
                (2_026_010_100, 2_026_010_101)
            ]
        );

        // Set back: no step leads there, so a client gets the whole zone.
        set(5);
        assert!(s.zone_deltas(&zone.id, 10).unwrap().is_empty());
        assert!(s.zone_deltas(&zone.id, 2_026_010_101).unwrap().is_empty());
    }

    #[test]
    fn reimported_records_bump_the_serial_only_when_they_change() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "import.example".to_string(),
                serial: Some(10),
                ..zone_input_defaults()
            })
            .unwrap();
        let input = |ip: &str| RecordInput {
            name: "www".to_string(),
            rtype: "A".to_string(),
            content: ip.to_string(),
            ttl: 300,
            priority: 0,
            disabled: false,
        };
        let serial = |s: &ZoneStore| s.get_zone(&zone.id).unwrap().unwrap().serial;

        assert!(s
            .replace_records_bumping_serial(&zone.id, &[input("192.0.2.1")])
            .unwrap());
        assert_eq!(serial(&s), 11);
        // The same file again: nothing served changes, so neither does the serial.
        assert!(!s
            .replace_records_bumping_serial(&zone.id, &[input("192.0.2.1")])
            .unwrap());
        assert_eq!(serial(&s), 11);
        // A changed file bumps the serial and journals the difference, so a
        // secondary at the old serial receives it by IXFR.
        assert!(s
            .replace_records_bumping_serial(&zone.id, &[input("192.0.2.2")])
            .unwrap());
        assert_eq!(serial(&s), 12);
        let deltas = s.zone_deltas(&zone.id, 11).unwrap();
        assert_eq!(deltas.len(), 1);
        assert!(deltas[0].deleted.iter().any(|r| r.content == "192.0.2.1"));
        assert!(deltas[0].added.iter().any(|r| r.content == "192.0.2.2"));
    }

    #[test]
    fn ixfr_journal_depth_prunes_and_applies_to_future_changes() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "depth.example".to_string(),
                serial: Some(10),
                ..zone_input_defaults()
            })
            .unwrap();
        let input = |host: &str, ip: &str| RecordInput {
            name: host.to_string(),
            rtype: "A".to_string(),
            content: ip.to_string(),
            ttl: 300,
            priority: 0,
            disabled: false,
        };
        s.upsert_record(&zone.id, &input("a", "192.0.2.1")).unwrap();
        s.upsert_record(&zone.id, &input("b", "192.0.2.2")).unwrap();
        s.upsert_record(&zone.id, &input("c", "192.0.2.3")).unwrap();

        s.set_ixfr_journal_depth(2).unwrap();
        assert!(s.zone_deltas(&zone.id, 10).unwrap().is_empty());
        let deltas = s.zone_deltas(&zone.id, 11).unwrap();
        assert_eq!(deltas.len(), 2);
        assert_eq!(deltas.last().unwrap().to_serial, 13);

        s.upsert_record(&zone.id, &input("d", "192.0.2.4")).unwrap();
        let deltas = s.zone_deltas(&zone.id, 12).unwrap();
        assert_eq!(deltas.len(), 2);
        assert_eq!(deltas.last().unwrap().to_serial, 14);
        assert!(s.set_ixfr_journal_depth(0).is_err());
        assert!(s.set_ixfr_journal_depth(4097).is_err());
    }

    #[test]
    fn record_usage_updates_matching_enabled_rrsets_without_bumping_serial() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                serial: Some(10),
                ..zone_input_defaults()
            })
            .unwrap();
        let input = |name: &str, rtype: &str, content: &str, disabled| RecordInput {
            name: name.to_string(),
            rtype: rtype.to_string(),
            content: content.to_string(),
            ttl: 300,
            priority: 0,
            disabled,
        };
        let a = s
            .upsert_record(&zone.id, &input("www", "A", "192.0.2.1", false))
            .unwrap();
        let cname = s
            .upsert_record(
                &zone.id,
                &input("alias", "CNAME", "target.example.com.", false),
            )
            .unwrap();
        let disabled = s
            .upsert_record(&zone.id, &input("www", "AAAA", "2001:db8::1", true))
            .unwrap();
        let unrelated = s
            .upsert_record(&zone.id, &input("mail", "A", "192.0.2.2", false))
            .unwrap();
        let serial = s.get_zone(&zone.id).unwrap().unwrap().serial;

        assert_eq!(
            s.mark_records_used("WWW.example.com.", "a", "2026-10-20T12:34:56Z")
                .unwrap(),
            1
        );
        assert_eq!(
            s.get_record(&a.id)
                .unwrap()
                .unwrap()
                .last_used_at
                .as_deref(),
            Some("2026-10-20T12:34:56+00:00")
        );
        assert_eq!(
            s.mark_records_used("www.example.com", "A", "2026-10-20T12:34:59Z")
                .unwrap(),
            0,
            "same-minute queries do not rewrite the timestamp"
        );
        assert_eq!(s.get_record(&cname.id).unwrap().unwrap().last_used_at, None);
        assert_eq!(
            s.get_record(&disabled.id).unwrap().unwrap().last_used_at,
            None
        );
        assert_eq!(
            s.get_record(&unrelated.id).unwrap().unwrap().last_used_at,
            None
        );

        // CNAME queries match the CNAME, while ANY marks each enabled RRset
        // at that owner. Usage metadata never changes the DNS serial.
        assert_eq!(
            s.mark_records_used("alias.example.com", "TXT", "2026-10-20T12:35:30Z")
                .unwrap(),
            1
        );
        assert_eq!(
            s.get_record(&cname.id)
                .unwrap()
                .unwrap()
                .last_used_at
                .as_deref(),
            Some("2026-10-20T12:35:30+00:00")
        );
        assert_eq!(
            s.mark_records_used("www.example.com", "ANY", "2026-10-20T12:36:10Z")
                .unwrap(),
            1
        );
        assert_eq!(
            s.get_record(&a.id)
                .unwrap()
                .unwrap()
                .last_used_at
                .as_deref(),
            Some("2026-10-20T12:36:10+00:00")
        );
        assert_eq!(s.get_zone(&zone.id).unwrap().unwrap().serial, serial);
    }

    #[test]
    fn serial_bumps() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                serial: Some(41),
                ..zone_input_defaults()
            })
            .unwrap();
        assert_eq!(s.bump_serial(&zone.id).unwrap(), 42);
        assert_eq!(s.bump_serial(&zone.id).unwrap(), 43);
    }

    #[test]
    fn record_validation_rejects_bad_type() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();
        let err = s
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: "www".to_string(),
                    rtype: "BOGUS".to_string(),
                    content: "x".to_string(),
                    ttl: 60,
                    priority: 0,
                    disabled: false,
                },
            )
            .unwrap_err();
        assert!(matches!(err, DaygleError::InvalidRecord(_)));
    }

    #[test]
    fn extended_record_types_round_trip() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();
        let samples = [
            ("HTTPS", "1 . alpn=h2,h3"),
            ("SVCB", "1 svc.example.com. port=8443"),
            (
                "DS",
                "12345 13 2 3F2A6B1C9D8E7F60514233241506F7E8D9C0B1A2938475665748392A1B0C0D0E",
            ),
            (
                "TLSA",
                "3 1 1 0C72AC70B745AC19998811B131D662C9AC69DBDBE7CB23E5B514B56664C5D3D6",
            ),
            (
                "SSHFP",
                "4 2 9F6B2C1D0E3A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F9012345678",
            ),
            (
                "NAPTR",
                "100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.example.com.",
            ),
        ];
        for (rtype, content) in samples {
            let record = s
                .upsert_record(
                    &zone.id,
                    &RecordInput {
                        name: "svc".to_string(),
                        rtype: rtype.to_string(),
                        content: content.to_string(),
                        ttl: 300,
                        priority: 0,
                        disabled: false,
                    },
                )
                .unwrap_or_else(|e| panic!("{rtype} '{content}' rejected: {e}"));
            assert_eq!(record.rtype, rtype);

            // Secondary zones store the transferred RDATA's display form, so
            // it must parse back to the same data.
            let rr_type = rtype.parse::<RecordType>().unwrap();
            let rdata = RData::try_from_str(rr_type, content).unwrap();
            let reparsed = RData::try_from_str(rr_type, &rdata.to_string())
                .unwrap_or_else(|e| panic!("{rtype} display form '{rdata}' does not reparse: {e}"));
            assert_eq!(rdata, reparsed, "{rtype} round trip");
        }
    }

    #[test]
    fn qualify_name_treats_the_bare_zone_name_as_the_apex() {
        assert_eq!(
            qualify_name("example.com", "example.com").unwrap(),
            "example.com"
        );
        assert_eq!(
            qualify_name("Example.COM", "example.com").unwrap(),
            "example.com"
        );
        assert_eq!(qualify_name("@", "example.com").unwrap(), "example.com");
        assert_eq!(
            qualify_name("www", "example.com").unwrap(),
            "www.example.com"
        );
        assert_eq!(
            qualify_name("www.example.com", "example.com").unwrap(),
            "www.example.com"
        );
    }

    #[test]
    fn replace_record_updates_in_place() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();
        let input = |content: &str| RecordInput {
            name: "www".to_string(),
            rtype: "A".to_string(),
            content: content.to_string(),
            ttl: 300,
            priority: 0,
            disabled: false,
        };
        let original = s.upsert_record(&zone.id, &input("192.0.2.1")).unwrap();
        assert!(!original.last_modified_at.is_empty());
        assert_eq!(original.last_used_at, None);
        let last_used_at = "2026-10-20T12:00:00+00:00";
        assert_eq!(
            s.mark_records_used("www.example.com", "A", last_used_at)
                .unwrap(),
            1
        );
        s.set_record_disabled(&original.id, true, &any).unwrap();
        let serial = s.get_zone(&zone.id).unwrap().unwrap().serial;

        let replaced = s
            .replace_record(&zone.id, &original.id, &input("192.0.2.2"), &any)
            .unwrap()
            .expect("record exists");
        assert_eq!(replaced.record.id, original.id);
        assert!(replaced.record.disabled, "staged state is kept");
        assert!(replaced.record.last_modified_at >= original.last_modified_at);
        assert_eq!(replaced.record.last_used_at.as_deref(), Some(last_used_at));

        let a_records: Vec<_> = s
            .list_records(&zone.id)
            .unwrap()
            .into_iter()
            .filter(|r| r.rtype == "A")
            .collect();
        assert_eq!(a_records.len(), 1, "edit must not leave a duplicate");
        assert_eq!(a_records[0].content, "192.0.2.2");
        assert_eq!(s.get_zone(&zone.id).unwrap().unwrap().serial, serial + 1);

        // A rejected value leaves the original untouched.
        assert!(s
            .replace_record(&zone.id, &original.id, &input("not-an-ip"), &any)
            .is_err());
        let after = s.list_records(&zone.id).unwrap();
        assert!(after
            .iter()
            .any(|r| r.id == original.id && r.content == "192.0.2.2"));

        // Unknown ids report None.
        assert!(s
            .replace_record(&zone.id, "missing", &input("192.0.2.3"), &any)
            .unwrap()
            .is_none());
    }

    #[test]
    fn record_validation_rejects_unparseable_content() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();
        for (rtype, content) in [
            ("A", "not-an-ip"),
            ("TLSA", "3 1 1 nothex"),
            ("DS", "12345"),
        ] {
            let err = s
                .upsert_record(
                    &zone.id,
                    &RecordInput {
                        name: "www".to_string(),
                        rtype: rtype.to_string(),
                        content: content.to_string(),
                        ttl: 60,
                        priority: 0,
                        disabled: false,
                    },
                )
                .unwrap_err();
            assert!(
                matches!(err, DaygleError::InvalidRecord(_)),
                "{rtype} '{content}' must be rejected"
            );
        }
    }

    /// Updates that start together must not write the same next serial: each
    /// one reads the serial inside its own transaction, not from the zone
    /// snapshot that was read before its write lock was taken. Read from the
    /// snapshot, two updates could both see serial N and both store N+1, so a
    /// secondary comparing serials never learned about one of the changes.
    #[test]
    fn concurrent_dynamic_updates_never_share_a_serial() {
        const THREADS: u32 = 8;
        const EACH: u32 = 25;

        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();
        let before = zone.serial;

        let handles: Vec<_> = (0..THREADS)
            .map(|thread| {
                let store = s.clone();
                let zone_id = zone.id.clone();
                std::thread::spawn(move || {
                    for i in 0..EACH {
                        let plan = DynamicUpdate {
                            adds: vec![RecordInput {
                                name: format!("t{thread}-{i}.example.com."),
                                rtype: "A".to_string(),
                                content: format!("192.0.2.{}", (thread * EACH + i) % 254 + 1),
                                ttl: 60,
                                priority: 0,
                                disabled: false,
                            }],
                            deletes: Vec::new(),
                            soa: None,
                        };
                        store.apply_dynamic_updates(&zone_id, &plan).unwrap();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(
            s.get_zone(&zone.id).unwrap().unwrap().serial,
            before + THREADS * EACH,
            "every update must advance the serial"
        );
    }

    #[test]
    fn applies_dynamic_updates_atomically() {
        use crate::model::{DeleteSpec, SoaUpdate};

        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();
        let serial_before = zone.serial;

        let mut plan = DynamicUpdate {
            adds: vec![RecordInput {
                name: "host.example.com.".to_string(),
                rtype: "A".to_string(),
                content: "192.0.2.55".to_string(),
                ttl: 120,
                priority: 0,
                disabled: false,
            }],
            deletes: vec![DeleteSpec {
                name: "www.example.com".to_string(),
                rtype: Some("TXT".to_string()),
                content: None,
            }],
            soa: None,
        };

        // Deleting a non-existent RRset is fine; the add lands and serial bumps.
        s.apply_dynamic_updates(&zone.id, &plan).unwrap();
        let records = s.list_records(&zone.id).unwrap();
        assert!(records.iter().any(|r| {
            r.name == "host.example.com" && r.rtype == "A" && r.content == "192.0.2.55"
        }));
        assert_eq!(
            s.get_zone(&zone.id).unwrap().unwrap().serial,
            serial_before + 1
        );

        // Deleting the RRset we just added works and bumps the serial again.
        plan.deletes = vec![DeleteSpec {
            name: "host.example.com".to_string(),
            rtype: Some("A".to_string()),
            content: None,
        }];
        plan.adds.clear();
        s.apply_dynamic_updates(&zone.id, &plan).unwrap();
        let records = s.list_records(&zone.id).unwrap();
        assert!(!records
            .iter()
            .any(|r| r.name == "host.example.com" && r.rtype == "A"));

        // An explicit SOA rewrite is applied and keeps its serial.
        let soa = SoaUpdate {
            primary_ns: "ns1.example.com.".to_string(),
            admin_mailbox: "admin.example.com.".to_string(),
            serial: 42,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        };
        s.apply_dynamic_updates(
            &zone.id,
            &DynamicUpdate {
                adds: vec![],
                deletes: vec![],
                soa: Some(soa),
            },
        )
        .unwrap();
        let zone = s.get_zone(&zone.id).unwrap().unwrap();
        assert_eq!(zone.serial, 42);
        assert_eq!(zone.primary_ns, "ns1.example.com.");
        assert_eq!(zone.minimum, 300);
    }

    #[test]
    fn dynamic_update_failure_rolls_back() {
        use crate::model::DeleteSpec;

        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();
        let serial_before = s.get_zone(&zone.id).unwrap().unwrap().serial;

        // A valid add followed by an invalid add must leave no trace.
        let plan = DynamicUpdate {
            adds: vec![
                RecordInput {
                    name: "ok.example.com.".to_string(),
                    rtype: "A".to_string(),
                    content: "192.0.2.10".to_string(),
                    ttl: 60,
                    priority: 0,
                    disabled: false,
                },
                RecordInput {
                    name: "bad.example.com.".to_string(),
                    rtype: "BOGUS".to_string(),
                    content: "x".to_string(),
                    ttl: 60,
                    priority: 0,
                    disabled: false,
                },
            ],
            deletes: vec![],
            soa: None,
        };
        assert!(s.apply_dynamic_updates(&zone.id, &plan).is_err());

        let records = s.list_records(&zone.id).unwrap();
        assert!(!records.iter().any(|r| r.name == "ok.example.com"));
        assert_eq!(s.get_zone(&zone.id).unwrap().unwrap().serial, serial_before);
        let _ = DeleteSpec::default();
    }

    #[test]
    fn qualifies_relative_names() {
        assert_eq!(qualify_name("@", "example.com").unwrap(), "example.com");
        assert_eq!(
            qualify_name("www", "example.com").unwrap(),
            "www.example.com"
        );
        assert_eq!(
            qualify_name("a.b.example.com.", "example.com").unwrap(),
            "a.b.example.com"
        );
        assert_eq!(
            qualify_name("WWW", "EXAMPLE.COM").unwrap(),
            "www.example.com"
        );
        // A name already in the zone is not qualified twice, whatever its case.
        assert_eq!(
            qualify_name("WWW.Example.COM", "example.com").unwrap(),
            "www.example.com"
        );
        // An absolute name outside the zone is refused.
        assert!(qualify_name("www.other.org.", "example.com").is_err());
        assert!(qualify_name("badexample.com.", "example.com").is_err());
    }

    #[test]
    fn split_horizon_network_crud() {
        let s = store();
        let net = s
            .upsert_split_horizon_network(&SplitHorizonNetworkInput {
                name: "LAN".to_string(),
                cidrs: vec!["192.168.20.0/24".to_string(), "10.0.0.0/8".to_string()],
            })
            .unwrap();
        assert_eq!(net.name, "LAN");
        assert_eq!(net.cidrs.len(), 2);

        // Upsert by name updates the CIDRs but keeps the id stable.
        let updated = s
            .upsert_split_horizon_network(&SplitHorizonNetworkInput {
                name: "LAN".to_string(),
                cidrs: vec!["192.168.20.0/24".to_string()],
            })
            .unwrap();
        assert_eq!(updated.id, net.id);
        assert_eq!(updated.cidrs, vec!["192.168.20.0/24".to_string()]);

        // A malformed CIDR is rejected.
        assert!(matches!(
            s.upsert_split_horizon_network(&SplitHorizonNetworkInput {
                name: "Bad".to_string(),
                cidrs: vec!["not-a-cidr".to_string()],
            }),
            Err(DaygleError::InvalidRecord(_))
        ));

        assert!(s.delete_split_horizon_network("LAN").unwrap());
        assert!(!s.delete_split_horizon_network("LAN").unwrap());
        assert!(s.list_split_horizon_networks().unwrap().is_empty());
    }

    #[test]
    fn split_horizon_entry_crud() {
        let s = store();
        let a = s
            .create_split_horizon_entry(&SplitHorizonEntryInput {
                domain: "www.example.com.".to_string(),
                networks: vec!["LAN".to_string()],
                ips: vec!["10.0.0.5".to_string()],
                records: vec![],
                ttl: 30,
                disabled: false,
            })
            .unwrap();
        assert_eq!(a.domain, "www.example.com");
        assert_eq!(a.position, 0);

        let b = s
            .create_split_horizon_entry(&SplitHorizonEntryInput {
                domain: "www.example.com".to_string(),
                networks: vec![],
                ips: vec!["10.0.0.6".to_string(), "fd00::1".to_string()],
                records: vec![],
                ttl: 60,
                disabled: false,
            })
            .unwrap();
        assert_eq!(b.position, 1);

        // Update by id keeps position and rewrites the fields.
        let updated = s
            .update_split_horizon_entry(
                &a.id,
                &SplitHorizonEntryInput {
                    domain: "www.example.com".to_string(),
                    networks: vec!["VPN".to_string()],
                    ips: vec!["10.0.0.7".to_string()],
                    records: vec![],
                    ttl: 120,
                    disabled: true,
                },
                &any,
            )
            .unwrap()
            .unwrap();
        assert_eq!(updated.position, 0);
        assert_eq!(updated.ips, vec!["10.0.0.7".to_string()]);
        assert!(updated.disabled);

        // A malformed IP is rejected; a missing id yields None.
        assert!(matches!(
            s.create_split_horizon_entry(&SplitHorizonEntryInput {
                domain: "x.example.com".to_string(),
                networks: vec![],
                ips: vec!["999.1.1.1".to_string()],
                records: vec![],
                ttl: 60,
                disabled: false,
            }),
            Err(DaygleError::InvalidRecord(_))
        ));
        assert!(s
            .update_split_horizon_entry(
                "missing",
                &SplitHorizonEntryInput {
                    domain: "x.example.com".to_string(),
                    networks: vec![],
                    ips: vec!["10.0.0.1".to_string()],
                    records: vec![],
                    ttl: 60,
                    disabled: false,
                },
                &any
            )
            .unwrap()
            .is_none());

        assert!(s.delete_split_horizon_entry(&a.id, &any).unwrap());
        assert_eq!(s.list_split_horizon_entries().unwrap().len(), 1);
    }

    #[test]
    fn split_horizon_typed_records_are_canonicalized() {
        use crate::model::SplitHorizonRecord;

        let s = store();
        let entry = s
            .create_split_horizon_entry(&SplitHorizonEntryInput {
                domain: "mail.example.com".to_string(),
                networks: vec![],
                ips: vec![],
                records: vec![
                    SplitHorizonRecord {
                        rtype: "mx".to_string(),
                        content: "10 mailhost.example.com.".to_string(),
                    },
                    SplitHorizonRecord {
                        rtype: "TXT".to_string(),
                        content: "v=spf1 -all".to_string(), // auto-quoted below
                    },
                    SplitHorizonRecord {
                        rtype: "A".to_string(),
                        content: "10.0.0.5".to_string(),
                    },
                    SplitHorizonRecord {
                        rtype: "SRV".to_string(),
                        content: "0 5 5060 sip.example.com.".to_string(),
                    },
                    SplitHorizonRecord {
                        rtype: "CNAME".to_string(),
                        content: "target.example.com.".to_string(),
                    },
                ],
                ttl: 60,
                disabled: false,
            })
            .unwrap();

        // `ips` holds only the A/AAAA subset of the canonical records.
        assert_eq!(entry.ips, vec!["10.0.0.5".to_string()]);
        assert_eq!(entry.records.len(), 5);
        let mx = entry.records.iter().find(|r| r.rtype == "MX").unwrap();
        assert_eq!(mx.content, "10 mailhost.example.com.");
        let txt = entry.records.iter().find(|r| r.rtype == "TXT").unwrap();
        assert_eq!(txt.content, "\"v=spf1 -all\""); // auto-quoted

        // Relisted from the database: both stay in sync.
        let listed = s.list_split_horizon_entries().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].records, entry.records);
        assert_eq!(listed[0].ips, entry.ips);

        // Unsupported types and malformed content are rejected.
        assert!(matches!(
            s.create_split_horizon_entry(&SplitHorizonEntryInput {
                domain: "x.example.com".to_string(),
                networks: vec![],
                ips: vec![],
                records: vec![SplitHorizonRecord {
                    rtype: "BOGUS".to_string(),
                    content: "x".to_string(),
                }],
                ttl: 60,
                disabled: false,
            }),
            Err(DaygleError::InvalidRecord(_))
        ));
        assert!(matches!(
            s.create_split_horizon_entry(&SplitHorizonEntryInput {
                domain: "x.example.com".to_string(),
                networks: vec![],
                ips: vec![],
                records: vec![SplitHorizonRecord {
                    rtype: "A".to_string(),
                    content: "not-an-ip".to_string(),
                }],
                ttl: 60,
                disabled: false,
            }),
            Err(DaygleError::InvalidRecord(_))
        ));

        // An ips-only input still works and is converted to A/AAAA records.
        let legacy = s
            .create_split_horizon_entry(&SplitHorizonEntryInput {
                domain: "legacy.example.com".to_string(),
                networks: vec![],
                ips: vec!["10.0.0.9".to_string()],
                records: vec![],
                ttl: 60,
                disabled: false,
            })
            .unwrap();
        assert_eq!(legacy.records.len(), 1);
        assert_eq!(legacy.records[0].rtype, "A");
        assert_eq!(legacy.records[0].content, "10.0.0.9");
    }

    #[test]
    fn split_horizon_entry_reorder_swaps_positions() {
        use crate::model::MoveDirection;
        use crate::store::MoveResult;

        let s = store();
        let mk = |ip: &str, domain: &str| {
            s.create_split_horizon_entry(&SplitHorizonEntryInput {
                domain: domain.to_string(),
                networks: vec![],
                ips: vec![ip.to_string()],
                records: vec![],
                ttl: 60,
                disabled: false,
            })
            .unwrap()
        };
        let a = mk("10.0.0.1", "a.example.com");
        let b = mk("10.0.0.2", "a.example.com");
        let c = mk("10.0.0.3", "a.example.com");
        let other = mk("10.0.0.9", "b.example.com");

        let pos = |id: &str| {
            s.list_split_horizon_entries()
                .unwrap()
                .into_iter()
                .find(|e| e.id == id)
                .unwrap()
                .position
        };
        assert_eq!(pos(&a.id), 0);
        assert_eq!(pos(&b.id), 1);
        assert_eq!(pos(&c.id), 2);
        assert_eq!(pos(&other.id), 0); // separate ordering per domain

        // Move the middle entry up: b,a,c.
        assert_eq!(
            s.move_split_horizon_entry(&b.id, MoveDirection::Up, &any)
                .unwrap(),
            MoveResult::Moved
        );
        assert!(pos(&b.id) < pos(&a.id));
        assert!(pos(&a.id) < pos(&c.id));

        // The other domain is untouched.
        assert_eq!(pos(&other.id), 0);

        // Edges report AtBoundary without changing anything.
        assert_eq!(
            s.move_split_horizon_entry(&b.id, MoveDirection::Up, &any)
                .unwrap(),
            MoveResult::AtBoundary
        );
        assert_eq!(
            s.move_split_horizon_entry(&c.id, MoveDirection::Down, &any)
                .unwrap(),
            MoveResult::AtBoundary
        );
        assert_eq!(pos(&b.id), 0);
        assert_eq!(pos(&c.id), 2);

        // Move the last entry up: b,c,a.
        assert_eq!(
            s.move_split_horizon_entry(&c.id, MoveDirection::Up, &any)
                .unwrap(),
            MoveResult::Moved
        );
        assert!(pos(&c.id) < pos(&a.id));

        // Unknown ids are reported as NotFound.
        assert_eq!(
            s.move_split_horizon_entry("nope", MoveDirection::Up, &any)
                .unwrap(),
            MoveResult::NotFound
        );

        // An entry moved to another domain goes to the end of its order.
        let moved = s
            .update_split_horizon_entry(
                &other.id,
                &SplitHorizonEntryInput {
                    domain: "a.example.com".to_string(),
                    networks: vec![],
                    ips: vec!["10.0.0.9".to_string()],
                    records: vec![],
                    ttl: 60,
                    disabled: false,
                },
                &any,
            )
            .unwrap()
            .unwrap();
        assert_eq!(moved.position, 3);

        // Entries an older version left on one position still move.
        s.with_conn(|c| {
            c.execute("UPDATE split_horizon_entries SET position = 0", [])?;
            Ok(())
        })
        .unwrap();
        let order = || -> Vec<String> {
            s.list_split_horizon_entries()
                .unwrap()
                .into_iter()
                .map(|e| e.id)
                .collect()
        };
        let mut expected = order();
        assert_eq!(
            s.move_split_horizon_entry(&expected[1], MoveDirection::Up, &any)
                .unwrap(),
            MoveResult::Moved
        );
        expected.swap(0, 1);
        assert_eq!(order(), expected);
    }

    #[test]
    fn signing_key_lifecycle_and_legacy_migration() {
        let s = store();
        let zone = s
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..zone_input_defaults()
            })
            .unwrap();

        // No keys yet.
        assert!(s.list_signing_keys(&zone.id).unwrap().is_empty());

        // Two keys can coexist (rollover double-signing state).
        let k1 = s.store_signing_key(&zone.id, 13, b"der-1").unwrap();
        let k2 = s
            .store_signing_key_created(
                &zone.id,
                13,
                b"der-2",
                Utc::now() - chrono::Duration::hours(48),
            )
            .unwrap();
        assert_ne!(k1, k2);

        let keys = s.list_signing_keys(&zone.id).unwrap();
        assert_eq!(keys.len(), 2);
        // Oldest first: the backdated key is returned first.
        assert_eq!(keys[0].id, k2);
        assert!(keys[0].is_active());

        // State transitions.
        assert!(s.set_key_state(&k2, "retired").unwrap());
        let keys = s.list_signing_keys(&zone.id).unwrap();
        assert!(keys.iter().find(|k| k.id == k2).unwrap().is_retired());

        // Timestamp rewrite (import/backfill).
        assert!(s
            .set_key_created_at(&k2, Utc::now() - chrono::Duration::hours(96))
            .unwrap());

        // Single-key deletion leaves the other key.
        assert!(s.delete_key(&k2).unwrap());
        let keys = s.list_signing_keys(&zone.id).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].id, k1);

        // Deleting every key for the zone ("unsign").
        assert!(s.delete_signing_key(&zone.id, &any).unwrap());
        assert!(s.list_signing_keys(&zone.id).unwrap().is_empty());
    }

    #[test]
    fn legacy_single_key_schema_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("legacy.db");

        // Build a database with the pre-rollover schema: one key per zone,
        // keyed by zone_id, no id/state columns.
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE zones (
                     id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
                     primary_ns TEXT NOT NULL, admin_mailbox TEXT NOT NULL,
                     serial INTEGER NOT NULL, refresh INTEGER NOT NULL,
                     retry INTEGER NOT NULL, expire INTEGER NOT NULL,
                     minimum INTEGER NOT NULL, created_at TEXT NOT NULL
                 );
                 CREATE TABLE dnssec_keys (
                     zone_id TEXT PRIMARY KEY REFERENCES zones(id) ON DELETE CASCADE,
                     algorithm INTEGER NOT NULL, key_der BLOB NOT NULL,
                     created_at TEXT NOT NULL
                 );
                 INSERT INTO zones VALUES ('z1', 'example.com', 'ns1.example.com.',
                     'admin.example.com.', 1, 3600, 600, 86400, 300, '2024-01-01T00:00:00Z');
                 INSERT INTO dnssec_keys VALUES ('z1', 13, x'de726572',
                     '2020-05-05T00:00:00+00:00');",
            )
            .unwrap();
        }

        // Opening through ZoneStore migrates in place.
        let s = ZoneStore::open(db.to_string_lossy().as_ref()).unwrap();
        let keys = s.list_signing_keys("z1").unwrap();
        assert_eq!(keys.len(), 1, "legacy key preserved");
        let key = &keys[0];
        assert_eq!(key.algorithm, 13);
        assert_eq!(key.key_der, b"\xde\x72\x65\x72");
        assert!(key.is_active(), "legacy key imported as active");
        // The original creation timestamp survives so rollover timing
        // continues from the key's real age.
        assert_eq!(key.created_at, "2020-05-05T00:00:00+00:00");
        assert!(key.id.len() == 32, "synthesized hex id");

        // The migrated store accepts new keys immediately.
        let _ = s.store_signing_key("z1", 13, b"der-new").unwrap();
        assert_eq!(s.list_signing_keys("z1").unwrap().len(), 2);
    }

    #[test]
    fn tls_certificate_crud_roundtrip() {
        let s = store();
        assert!(s.list_tls_certificates().unwrap().is_empty());
        assert!(s.get_tls_certificate("lan").unwrap().is_none());

        let cert = TlsCertificate {
            name: "lan".to_string(),
            server_name: "dns.home.test".to_string(),
            cert_pem: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----".to_string(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----".to_string(),
            created_at: "2026-09-06T00:00:00+00:00".to_string(),
        };
        s.put_tls_certificate(&cert).unwrap();

        let got = s.get_tls_certificate("lan").unwrap().expect("stored");
        assert_eq!(got.cert_pem, cert.cert_pem);
        assert_eq!(got.server_name, "dns.home.test");
        assert_eq!(s.list_tls_certificates().unwrap().len(), 1);

        // Upsert by name replaces the material.
        let replacement = TlsCertificate {
            created_at: cert.created_at.clone(),
            cert_pem: "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----".to_string(),
            ..cert.clone()
        };
        s.put_tls_certificate(&replacement).unwrap();
        assert_eq!(
            s.get_tls_certificate("lan").unwrap().unwrap().cert_pem,
            replacement.cert_pem
        );
        assert_eq!(s.list_tls_certificates().unwrap().len(), 1);

        assert!(s.delete_tls_certificate("lan", &any).unwrap());
        assert!(!s.delete_tls_certificate("lan", &any).unwrap());
        assert!(s.list_tls_certificates().unwrap().is_empty());
    }

    fn zone_input_defaults() -> ZoneInput {
        ZoneInput {
            name: String::new(),
            primary_ns: None,
            admin_mailbox: None,
            serial: None,
            refresh: None,
            retry: None,
            expire: None,
            minimum: None,
        }
    }

    fn console_admin(_name: &str) -> ConsoleUserInput {
        ConsoleUserInput {
            password_hash: "not-a-real-hash".to_string(),
            role: Role::Admin,
            enabled: true,
            first_name: String::new(),
            last_name: String::new(),
            email: String::new(),
        }
    }

    fn console_viewer(_name: &str) -> ConsoleUserInput {
        ConsoleUserInput {
            role: Role::Viewer,
            enabled: true,
            first_name: String::new(),
            last_name: String::new(),
            email: String::new(),
            password_hash: "not-a-real-hash".to_string(),
        }
    }

    #[test]
    fn duplicate_console_user_does_not_replace_existing_account() {
        let s = store();
        let original = s
            .create_console_user("alice", &console_viewer("alice"))
            .unwrap();
        let replacement = ConsoleUserInput {
            password_hash: "different-hash".to_string(),
            ..console_admin("alice")
        };
        assert!(matches!(
            s.create_console_user("alice", &replacement),
            Err(DaygleError::AlreadyExists(_))
        ));
        let saved = s.get_console_user("alice").unwrap().unwrap();
        assert_eq!(saved.password_hash, original.password_hash);
        assert_eq!(saved.role, Role::Viewer);
    }

    /// The last-enabled-admin store methods used to self-deadlock: they called
    /// `count_enabled_admins()` while already holding the connection mutex.
    /// Run each on a helper thread and fail instead of hanging if it regresses.
    #[test]
    fn admin_writes_do_not_deadlock_on_the_lock() {
        let s = store();
        s.create_console_user("admin", &console_admin("admin"))
            .unwrap();
        s.create_console_user("root2", &console_admin("root2"))
            .unwrap();
        s.create_console_user("auditor", &console_viewer("auditor"))
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let s2 = s.clone();
        std::thread::spawn(move || {
            let _ = tx.send(("delete", s2.delete_console_user("root2")));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(("delete", Ok(true))) => {}
            Ok(("delete", Err(e))) => panic!("delete failed: {e:?}"),
            Ok(_) => panic!("unexpected result"),
            Err(_) => panic!("delete_console_user deadlocked"),
        }
        assert!(s.count_enabled_admins().unwrap() == 1);

        // With only one enabled admin left, disabling it is refused (the
        // guard must return an error, not deadlock).
        let (tx, rx) = std::sync::mpsc::channel();
        let s2 = s.clone();
        std::thread::spawn(move || {
            let _ = tx.send((
                "disable",
                s2.update_console_user("admin", None, None, Some(false), None, None, None),
            ));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(("disable", Err(_))) => {}
            Ok(("disable", Ok(()))) => panic!("last enabled admin unexpectedly disabled"),
            Ok(_) => panic!("unexpected result"),
            Err(_) => panic!("update_console_user deadlocked"),
        }
        assert!(s.count_enabled_admins().unwrap() == 1);
    }

    #[test]
    fn last_enabled_admin_table_ops_are_rejected_without_deadlock() {
        let s = store();
        s.create_console_user("admin", &console_admin("admin"))
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let s2 = s.clone();
        std::thread::spawn(move || {
            let _ = tx.send(("delete", s2.delete_console_user("admin")));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(("delete", Err(_))) => {}
            Ok(("delete", Ok(_))) => panic!("last admin unexpectedly deleted"),
            Ok(_) => panic!("unexpected result"),
            Err(_) => panic!("delete_console_user deadlocked"),
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let s2 = s.clone();
        std::thread::spawn(move || {
            let _ = tx.send((
                "demote",
                s2.update_console_user("admin", None, Some(Role::Viewer), None, None, None, None),
            ));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(("demote", Err(_))) => {}
            Ok(("demote", Ok(()))) => panic!("last admin unexpectedly demoted"),
            Ok(_) => panic!("unexpected result"),
            Err(_) => panic!("update_console_user deadlocked"),
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let s2 = s.clone();
        std::thread::spawn(move || {
            let _ = tx.send((
                "disable",
                s2.update_console_user("admin", None, None, Some(false), None, None, None),
            ));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(("disable", Err(_))) => {}
            Ok(("disable", Ok(()))) => panic!("last admin unexpectedly disabled"),
            Ok(_) => panic!("unexpected result"),
            Err(_) => panic!("update_console_user deadlocked"),
        }

        // A viewer can still be removed freely, and an admin stays enabled.
        s.create_console_user("auditor", &console_viewer("auditor"))
            .unwrap();
        assert!(s.clone().delete_console_user("auditor").unwrap());
    }

    fn rec(name: &str, rtype: &str, content: &str) -> RecordInput {
        RecordInput {
            name: name.to_string(),
            rtype: rtype.to_string(),
            content: content.to_string(),
            ttl: 300,
            priority: 0,
            disabled: false,
        }
    }

    fn zone_in(s: &ZoneStore, name: &str) -> Zone {
        s.create_zone(&ZoneInput {
            name: name.to_string(),
            ..Default::default()
        })
        .unwrap()
    }

    /// A transfer that fails part way leaves the zone as it was: a new
    /// serial over the old records would look up to date from then on.
    #[test]
    fn a_failed_transfer_stores_nothing() {
        let s = ZoneStore::open(":memory:").unwrap();
        let zone = zone_in(&s, "copy.test");
        s.upsert_record(&zone.id, &rec("www", "A", "192.0.2.1"))
            .unwrap();
        let before = s.get_zone(&zone.id).unwrap().unwrap().serial;
        s.lock_conn()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER full BEFORE INSERT ON zone_transfers
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END",
            )
            .unwrap();
        let soa = (
            "ns.copy.test.".to_string(),
            "admin.copy.test.".to_string(),
            before + 10,
            3600,
            600,
            86400,
            300,
        );
        let records = [rec("www", "A", "192.0.2.2")];
        let contents = |s: &ZoneStore| {
            s.list_records(&zone.id)
                .unwrap()
                .into_iter()
                .filter(|r| r.rtype == "A")
                .map(|r| r.content)
                .collect::<Vec<_>>()
        };

        s.store_transfer(&zone.id, &soa, &records, b"wire")
            .unwrap_err();
        assert_eq!(s.get_zone(&zone.id).unwrap().unwrap().serial, before);
        assert_eq!(contents(&s), ["192.0.2.1"]);

        s.lock_conn()
            .unwrap()
            .execute_batch("DROP TRIGGER full")
            .unwrap();
        s.store_transfer(&zone.id, &soa, &records, b"wire").unwrap();
        assert_eq!(s.get_zone(&zone.id).unwrap().unwrap().serial, before + 10);
        assert_eq!(contents(&s), ["192.0.2.2"]);
    }

    #[test]
    fn record_data_is_compared_by_meaning() {
        assert!(same_rdata("AAAA", "2001:DB8::1", "2001:db8:0:0:0:0:0:1"));
        assert!(same_rdata(
            "CNAME",
            "Target.Example.com",
            "target.example.com."
        ));
        assert!(same_rdata(
            "MX",
            "10 mail.example.com",
            "10 MAIL.example.com."
        ));
        assert!(!same_rdata(
            "MX",
            "10 mail.example.com.",
            "20 mail.example.com."
        ));
        // TXT is case-sensitive.
        assert!(!same_rdata("TXT", "\"Hello\"", "\"hello\""));
        assert!(same_rdata("TXT", "\"v=spf1 -all\"", "\"v=spf1 -all\""));
    }

    /// Adding a record that is already there (in any spelling) changes
    /// nothing: no second row, no serial bump.
    #[test]
    fn adding_an_existing_record_is_idempotent() {
        let s = store();
        let zone = zone_in(&s, "dup.test");
        let first = s
            .upsert_record(&zone.id, &rec("www", "AAAA", "2001:db8::1"))
            .unwrap();
        let serial = s.get_zone(&zone.id).unwrap().unwrap().serial;
        let again = s
            .upsert_record(&zone.id, &rec("www.dup.test.", "AAAA", "2001:DB8::1"))
            .unwrap();
        assert_eq!(again.id, first.id);
        assert_eq!(s.get_zone(&zone.id).unwrap().unwrap().serial, serial);
        let aaaa = |s: &ZoneStore| {
            s.list_records(&zone.id)
                .unwrap()
                .iter()
                .filter(|r| r.rtype == "AAAA")
                .count()
        };
        assert_eq!(aaaa(&s), 1);
        // A zone file listing a record twice stores it once.
        s.replace_records(
            &zone.id,
            &[rec("a", "A", "192.0.2.1"), rec("a", "A", "192.0.2.1")],
            AddMode::Strict,
        )
        .unwrap();
        assert_eq!(s.list_records(&zone.id).unwrap().len(), 1);
    }

    /// RFC 1034 §3.6.2 / RFC 2181 §10.1: a CNAME's owner has nothing else.
    #[test]
    fn cname_rules_are_enforced() {
        let s = store();
        let zone = zone_in(&s, "cname.test");
        let err = |input: RecordInput| s.upsert_record(&zone.id, &input).unwrap_err().to_string();
        assert!(err(rec("@", "CNAME", "elsewhere.test.")).contains("apex"));
        s.upsert_record(&zone.id, &rec("www", "A", "192.0.2.1"))
            .unwrap();
        assert!(err(rec("www", "CNAME", "elsewhere.test.")).contains("A records"));
        s.upsert_record(&zone.id, &rec("alias", "CNAME", "one.test."))
            .unwrap();
        assert!(err(rec("alias", "CNAME", "two.test.")).contains("at most one"));
        assert!(err(rec("alias", "TXT", "\"x\"")).contains("CNAME"));
        // The same CNAME again is not a conflict, just already there.
        s.upsert_record(&zone.id, &rec("alias", "CNAME", "ONE.test"))
            .unwrap();
        // A disabled record is staging, not served: it is allowed.
        let mut staged = rec("www", "CNAME", "staged.test.");
        staged.disabled = true;
        s.upsert_record(&zone.id, &staged).unwrap();

        // A dynamic update leaves a conflicting record out, as RFC 2136 says.
        s.apply_dynamic_updates(
            &zone.id,
            &DynamicUpdate {
                adds: vec![
                    rec("alias.cname.test.", "A", "192.0.2.9"),
                    rec("new.cname.test.", "A", "192.0.2.10"),
                ],
                ..Default::default()
            },
        )
        .unwrap();
        let names: Vec<String> = s
            .list_records(&zone.id)
            .unwrap()
            .into_iter()
            .filter(|r| r.rtype == "A")
            .map(|r| r.name)
            .collect();
        assert!(names.contains(&"new.cname.test".to_string()), "{names:?}");
        assert!(
            !names.contains(&"alias.cname.test".to_string()),
            "{names:?}"
        );
    }

    /// Enabling a staged record meets the same CNAME rules as adding one.
    #[test]
    fn enabling_a_record_checks_cname_rules() {
        let s = store();
        let zone = zone_in(&s, "stage.test");
        s.upsert_record(&zone.id, &rec("www", "A", "192.0.2.1"))
            .unwrap();
        let mut staged = rec("www", "CNAME", "elsewhere.test.");
        staged.disabled = true;
        let staged = s.upsert_record(&zone.id, &staged).unwrap();
        let err = s.set_record_disabled(&staged.id, false, &any).unwrap_err();
        assert!(err.to_string().contains("CNAME"), "{err}");
        assert!(s.get_record(&staged.id).unwrap().unwrap().disabled);
    }

    /// Enabling a staged record also meets the duplicate and ALIAS rules.
    #[test]
    fn enabling_a_record_checks_duplicates_and_alias() {
        let s = store();
        let zone = zone_in(&s, "stage2.test");
        s.upsert_record(&zone.id, &rec("www", "A", "192.0.2.1"))
            .unwrap();
        let mut copy = rec("www", "A", "192.0.2.1");
        copy.disabled = true;
        let copy = s.upsert_record(&zone.id, &copy).unwrap();
        let err = s.set_record_disabled(&copy.id, false, &any).unwrap_err();
        assert!(err.to_string().contains("identical"), "{err}");

        let mut alias = rec("www", "ALIAS", "target.example.");
        alias.disabled = true;
        let alias = s.upsert_record(&zone.id, &alias);
        // An ALIAS beside A records cannot be staged at all, or not enabled.
        if let Ok(alias) = alias {
            let err = s.set_record_disabled(&alias.id, false, &any).unwrap_err();
            assert!(err.to_string().contains("ALIAS"), "{err}");
        }
    }

    /// The zone's SOA comes from its settings; one cannot be added as a
    /// record (served, it could replace the real one).
    #[test]
    fn soa_records_and_oversized_ttls_are_refused() {
        let s = store();
        let zone = zone_in(&s, "soa.test");
        let soa = rec(
            "@",
            "SOA",
            "ns1.soa.test. admin.soa.test. 99 3600 600 86400 300",
        );
        assert!(s
            .upsert_record(&zone.id, &soa)
            .unwrap_err()
            .to_string()
            .contains("SOA"));
        // Lenient (a master's transfer): left out, the rest kept.
        s.replace_records(
            &zone.id,
            &[soa, rec("a", "A", "192.0.2.1")],
            AddMode::Lenient,
        )
        .unwrap();
        let records = s.list_records(&zone.id).unwrap();
        assert!(records.iter().all(|r| r.rtype != "SOA"), "{records:?}");
        assert_eq!(records.len(), 1);
        let mut long = rec("b", "A", "192.0.2.2");
        long.ttl = u32::MAX;
        assert!(s
            .upsert_record(&zone.id, &long)
            .unwrap_err()
            .to_string()
            .contains("TTL"));
        s.replace_records(&zone.id, &[long], AddMode::Lenient)
            .unwrap();
        let records = s.list_records(&zone.id).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].ttl, 0);
    }

    /// An update deleting one RR finds it however the console spelled it.
    #[test]
    fn dynamic_update_deletes_match_record_data_not_spelling() {
        let s = store();
        let zone = zone_in(&s, "del.test");
        s.upsert_record(&zone.id, &rec("host", "AAAA", "2001:DB8::1"))
            .unwrap();
        s.upsert_record(&zone.id, &rec("host", "AAAA", "2001:db8::2"))
            .unwrap();
        s.upsert_record(&zone.id, &rec("mail", "MX", "10 Mx.Del.test"))
            .unwrap();
        s.apply_dynamic_updates(
            &zone.id,
            &DynamicUpdate {
                deletes: vec![
                    crate::model::DeleteSpec {
                        name: "host.del.test".to_string(),
                        rtype: Some("AAAA".to_string()),
                        content: Some("2001:db8::1".to_string()),
                    },
                    crate::model::DeleteSpec {
                        name: "mail.del.test".to_string(),
                        rtype: Some("MX".to_string()),
                        content: Some("10 mx.del.test.".to_string()),
                    },
                ],
                ..Default::default()
            },
        )
        .unwrap();
        let left: Vec<(String, String)> = s
            .list_records(&zone.id)
            .unwrap()
            .into_iter()
            .filter(|r| r.rtype != "NS")
            .map(|r| (r.name, r.content))
            .collect();
        assert_eq!(
            left,
            vec![("host.del.test".to_string(), "2001:db8::2".to_string())]
        );
    }

    /// A stored SOA row (zones imported before such rows were refused) is
    /// not written to the exported file, which has the zone's SOA once.
    #[test]
    fn exports_carry_one_soa() {
        let s = store();
        let zone = zone_in(&s, "legacy.test");
        s.with_conn(|conn| {
            conn.execute(
                "INSERT INTO records (id, zone_id, name, rtype, content, ttl, priority, disabled, last_modified_at)
                 VALUES ('legacy-soa', ?1, 'legacy.test', 'SOA',
                         'ns.other. admin.other. 4000000000 1 1 1 1', 300, 0, 0, '')",
                [&zone.id],
            )?;
            Ok(())
        })
        .unwrap();
        let file = s.export_zone_file(&zone.id).unwrap();
        assert_eq!(file.matches(" SOA ").count(), 1, "{file}");
        assert!(!file.contains("4000000000"));
    }

    /// A change made while another program writes to the database file waits
    /// for it, also when it first reads what it is about to change.
    #[test]
    fn changes_wait_for_another_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zones.db");
        let s = ZoneStore::open(path.to_str().unwrap()).unwrap();
        let zone = zone_in(&s, "busy.test");
        let account = s.create_dns_account(&account_input("Phone")).unwrap();

        type Change<'a> = Box<dyn Fn() -> Result<()> + 'a>;
        let changes: [(&str, Change<'_>); 4] = [
            (
                "device name",
                Box::new(|| s.set_device_name("192.0.2.1", "192.0.2.1", "tv", &any)),
            ),
            (
                "zone state",
                Box::new(|| s.set_zone_enabled(&zone.id, false, &any).map(drop)),
            ),
            (
                "filtering group",
                Box::new(|| {
                    let group = BlockingGroup::unsaved_default().to_input();
                    s.upsert_blocking_group(&group).map(drop)
                }),
            ),
            (
                "account",
                Box::new(|| {
                    s.update_dns_account(&account.id, &account_input("Tablet"), &any)
                        .map(drop)
                }),
            ),
        ];
        for (what, change) in changes {
            let other = Connection::open(&path).unwrap();
            other.execute_batch("BEGIN IMMEDIATE").unwrap();
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    other.execute_batch("ROLLBACK").unwrap();
                });
                change().unwrap_or_else(|e| panic!("{what}: {e}"));
            });
        }
    }

    fn account_input(name: &str) -> crate::accounts::DnsAccountInput {
        serde_json::from_value(serde_json::json!({ "name": name })).unwrap()
    }
}
