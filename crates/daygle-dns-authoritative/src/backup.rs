//! Backup and restore of the server's database.
//!
//! A backup is a single SQLite file: a consistent copy of the main database
//! (zones, records, DNSSEC keys, settings, console users, certificates,
//! blocking groups, split horizon, ...) made with `VACUUM INTO`, plus the
//! AI scanner's operator overrides (from `ai.db`; its verdicts are a cache
//! and are not kept) and a `backup_info` row describing it. Query logs are
//! left out unless asked for, and login sessions always are.
//!
//! Restoring never swaps the database under a running server. The backup is
//! checked and staged next to the database as `<database>.restore`, and the
//! next start moves the current database aside (as
//! `<database>.before-restore-<time>`) and opens the backup in its place.

use std::path::{Path, PathBuf};

use daygle_dns_core::error::{DaygleError, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::Serialize;

use crate::store::ZoneStore;

/// Version of the backup layout (the `backup_info.format` column).
const FORMAT: i64 = 1;

/// Tables a file must have to be a Daygle DNS backup.
const REQUIRED_TABLES: &[&str] = &[
    "backup_info",
    "zones",
    "records",
    "console_users",
    "runtime_settings",
];

/// What a backup holds, for the console and before a restore.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackupInfo {
    /// Unix time the backup was made.
    pub created_at: i64,
    /// Version of the server that made it.
    pub app_version: String,
    pub zones: i64,
    pub records: i64,
    pub users: i64,
    pub certificates: i64,
    pub query_logs: i64,
    pub ai_overrides: i64,
}

/// Where a restore is staged for `database`.
pub fn pending_restore_path(database: &str) -> PathBuf {
    PathBuf::from(format!("{database}.restore"))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn db_err(context: &str, e: impl std::fmt::Display) -> DaygleError {
    DaygleError::Database(format!("{context}: {e}"))
}

impl ZoneStore {
    /// Write a backup to `dest`, which must not exist or be an empty file
    /// (create it owner-only first to keep the copy private from the
    /// start). `ai_database` is the
    /// AI scanner's database, whose operator overrides are included when the
    /// file exists.
    pub fn backup_to(
        &self,
        dest: &Path,
        include_query_logs: bool,
        ai_database: Option<&Path>,
    ) -> Result<BackupInfo> {
        let dest_text = dest
            .to_str()
            .ok_or_else(|| DaygleError::Config("backup path is not valid UTF-8".into()))?;
        // Owner-only from the first byte: `VACUUM INTO` would create the file
        // with the default mode.
        if !dest.exists() {
            create_private(dest)?;
        }
        // A consistent copy, taken under the store's lock.
        self.with_conn(|conn| {
            conn.execute("VACUUM INTO ?1", params![dest_text])
                .map_err(|e| db_err("cannot copy the database", e))?;
            Ok(())
        })?;
        // The query log has a database of its own: a backup carries it as a
        // `query_logs` table, which a restore moves back out.
        let result = if include_query_logs {
            self.copy_query_log_into(dest_text)
        } else {
            Ok(())
        }
        .and_then(|()| finish_backup(dest, include_query_logs, ai_database));
        if result.is_err() {
            let _ = std::fs::remove_file(dest);
        }
        result
    }
}

impl ZoneStore {
    /// Copy the query log into a `query_logs` table of the backup at `dest`.
    fn copy_query_log_into(&self, dest: &str) -> Result<()> {
        self.with_log_conn(|conn| {
            conn.execute("ATTACH DATABASE ?1 AS backup", params![dest])
                .map_err(|e| db_err("cannot open the backup", e))?;
            let copied = conn.execute_batch(
                "CREATE TABLE backup.query_logs AS SELECT * FROM main.query_logs WHERE 0;
                 INSERT INTO backup.query_logs SELECT * FROM main.query_logs ORDER BY id;",
            );
            let _ = conn.execute("DETACH DATABASE backup", []);
            copied.map_err(|e| db_err("cannot copy query logs", e))
        })
    }
}

fn finish_backup(
    dest: &Path,
    include_query_logs: bool,
    ai_database: Option<&Path>,
) -> Result<BackupInfo> {
    restrict(dest);
    let conn = Connection::open(dest).map_err(|e| db_err("cannot open the backup", e))?;
    // Zero what is deleted below rather than leaving it in free pages: a
    // backup that keeps its query logs skips the final VACUUM, and the
    // login-session rows must not survive in the file.
    conn.pragma_update(None, "secure_delete", true)
        .map_err(|e| db_err("cannot open the backup", e))?;
    // Login sessions belong to the running server, not to the backup.
    conn.execute("DELETE FROM console_sessions", [])
        .map_err(|e| db_err("cannot leave out login sessions", e))?;
    conn.execute_batch(
        "CREATE TABLE backup_ai_overrides (
             domain     TEXT PRIMARY KEY,
             action     TEXT NOT NULL,
             reason     TEXT NOT NULL DEFAULT '',
             created_at INTEGER NOT NULL
         );",
    )
    .map_err(|e| db_err("cannot write the backup", e))?;
    if let Some(ai) = ai_database.filter(|p| p.exists()) {
        let ai_text = ai.to_str().unwrap_or_default();
        conn.execute(
            "ATTACH DATABASE ?1 AS ai",
            params![format!("file:{ai_text}?mode=ro")],
        )
        .map_err(|e| db_err("cannot read the AI database", e))?;
        let has_overrides: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM ai.sqlite_master WHERE type = 'table' AND name = 'ai_overrides'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .unwrap_or(false);
        if has_overrides {
            conn.execute(
                "INSERT INTO backup_ai_overrides SELECT domain, action, reason, created_at
                 FROM ai.ai_overrides",
                [],
            )
            .map_err(|e| db_err("cannot copy AI overrides", e))?;
        }
        conn.execute("DETACH DATABASE ai", [])
            .map_err(|e| db_err("cannot read the AI database", e))?;
    }
    conn.execute_batch(
        "CREATE TABLE backup_info (
             format      INTEGER NOT NULL,
             app_version TEXT NOT NULL,
             created_at  INTEGER NOT NULL
         );",
    )
    .map_err(|e| db_err("cannot write the backup", e))?;
    conn.execute(
        "INSERT INTO backup_info (format, app_version, created_at) VALUES (?1, ?2, ?3)",
        params![FORMAT, env!("CARGO_PKG_VERSION"), now()],
    )
    .map_err(|e| db_err("cannot write the backup", e))?;
    if !include_query_logs {
        conn.execute("VACUUM", [])
            .map_err(|e| db_err("cannot compact the backup", e))?;
    }
    describe(&conn)
}

/// Check that `path` is an intact Daygle DNS backup and say what it holds.
pub fn check_backup(path: &Path) -> Result<BackupInfo> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| DaygleError::Config("the file is not a Daygle DNS backup".into()))?;
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|_| DaygleError::Config("the file is not a Daygle DNS backup".into()))?;
    if integrity != "ok" {
        return Err(DaygleError::Config(format!(
            "the backup is damaged: {integrity}"
        )));
    }
    for table in REQUIRED_TABLES {
        let found: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![table],
                |r| r.get(0),
            )
            .map_err(|e| db_err("cannot read the backup", e))?;
        if found == 0 {
            return Err(DaygleError::Config(
                "the file is not a Daygle DNS backup".into(),
            ));
        }
    }
    let format: i64 = conn
        .query_row("SELECT format FROM backup_info", [], |r| r.get(0))
        .map_err(|e| db_err("cannot read the backup", e))?;
    if format > FORMAT {
        return Err(DaygleError::Config(
            "the backup was made by a newer version of Daygle DNS: update this server first".into(),
        ));
    }
    describe(&conn)
}

fn describe(conn: &Connection) -> Result<BackupInfo> {
    let count = |table: &str| -> Result<i64> {
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![table],
                |r| r.get(0),
            )
            .map_err(|e| db_err("cannot read the backup", e))?;
        if exists == 0 {
            return Ok(0);
        }
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .map_err(|e| db_err("cannot read the backup", e))
    };
    let (created_at, app_version) = conn
        .query_row("SELECT created_at, app_version FROM backup_info", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(|e| db_err("cannot read the backup", e))?;
    Ok(BackupInfo {
        created_at,
        app_version,
        zones: count("zones")?,
        records: count("records")?,
        users: count("console_users")?,
        certificates: count("tls_certificates")?,
        query_logs: count("query_logs")?,
        ai_overrides: count("backup_ai_overrides")?,
    })
}

/// Check the backup at `backup` and stage it to replace `database` on the
/// next start. Replaces any restore already staged.
pub fn stage_restore(database: &str, backup: &Path) -> Result<BackupInfo> {
    let info = check_backup(backup)?;
    let staged = pending_restore_path(database);
    let partial = PathBuf::from(format!("{database}.restore.partial"));
    // Written into an owner-only file (`fs::copy` would take the backup
    // file's own mode, and leave it readable until changed).
    let _ = std::fs::remove_file(&partial);
    let copied = create_private(&partial).and_then(|mut out| {
        let mut input = std::fs::File::open(backup)?;
        std::io::copy(&mut input, &mut out)?;
        out.sync_all()?;
        Ok(())
    });
    if let Err(e) = copied.and_then(|()| Ok(std::fs::rename(&partial, &staged)?)) {
        let _ = std::fs::remove_file(&partial);
        return Err(e);
    }
    Ok(info)
}

/// The restore staged for `database`, if any.
pub fn pending_restore(database: &str) -> Option<BackupInfo> {
    let staged = pending_restore_path(database);
    staged
        .exists()
        .then(|| check_backup(&staged).ok())
        .flatten()
}

/// Drop the restore staged for `database`. Returns whether there was one.
pub fn cancel_restore(database: &str) -> Result<bool> {
    match std::fs::remove_file(pending_restore_path(database)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// At start-up, before the database is opened: put a staged restore in
/// place. The current database (and its journal files) moves aside, and
/// its new name is returned. A staged file that no longer checks out is
/// renamed `<database>.restore.rejected` and the database is left alone.
pub fn apply_pending_restore(database: &str) -> Result<Option<PathBuf>> {
    let staged = pending_restore_path(database);
    if !staged.exists() {
        return Ok(None);
    }
    if let Err(e) = check_backup(&staged) {
        std::fs::rename(&staged, format!("{database}.restore.rejected"))?;
        return Err(DaygleError::Config(format!(
            "the staged restore was not applied: {e}"
        )));
    }
    let time = now();
    let aside = PathBuf::from(format!("{database}.before-restore-{time}"));
    move_aside(Path::new(database), &aside)?;
    // The query log goes with it: the restored database brings the backup's
    // (moved into a fresh query log file when it is opened).
    let log = crate::store::query_log_path(database).map(|log| {
        let log_aside = PathBuf::from(format!("{}.before-restore-{time}", log.display()));
        (log, log_aside)
    });
    let swapped = log
        .as_ref()
        .map_or(Ok(()), |(log, log_aside)| move_aside(log, log_aside))
        .and_then(|()| Ok(std::fs::rename(&staged, database)?));
    if let Err(e) = swapped {
        // Put everything back: the server must not start without its
        // database, or with an empty query log beside the old one.
        if let Some((log, log_aside)) = &log {
            let _ = move_aside(log_aside, log);
        }
        let _ = move_aside(&aside, Path::new(database));
        return Err(e);
    }
    Ok(Some(aside))
}

/// Rename a database file and its journal files, when they exist.
fn move_aside(database: &Path, aside: &Path) -> Result<()> {
    if database.exists() {
        std::fs::rename(database, aside)?;
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let file = PathBuf::from(format!("{}{suffix}", database.display()));
        if file.exists() {
            std::fs::rename(&file, format!("{}{suffix}", aside.display()))?;
        }
    }
    Ok(())
}

impl ZoneStore {
    /// After a restore: move the backup's AI overrides into `ai_database`
    /// (replacing the ones there) and drop the backup-only tables. Does
    /// nothing for a database that was not restored from a backup.
    pub fn finish_restore(&self, ai_database: &Path) -> Result<usize> {
        self.with_conn(|conn| {
            let restored: Option<i64> = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'backup_ai_overrides'",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| db_err("cannot read the database", e))?;
            if restored.unwrap_or(0) == 0 {
                return Ok(0);
            }
            let ai_text = ai_database
                .to_str()
                .ok_or_else(|| DaygleError::Config("AI database path is not valid UTF-8".into()))?;
            if let Some(parent) = ai_database.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            conn.execute("ATTACH DATABASE ?1 AS ai", params![ai_text])
                .map_err(|e| db_err("cannot open the AI database", e))?;
            let moved = (|| -> rusqlite::Result<usize> {
                conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS ai.ai_overrides (
                         domain     TEXT PRIMARY KEY,
                         action     TEXT NOT NULL,
                         reason     TEXT NOT NULL DEFAULT '',
                         created_at INTEGER NOT NULL
                     );
                     DELETE FROM ai.ai_overrides;",
                )?;
                let n = conn.execute(
                    "INSERT INTO ai.ai_overrides SELECT domain, action, reason, created_at
                     FROM backup_ai_overrides",
                    [],
                )?;
                conn.execute_batch(
                    "DROP TABLE backup_ai_overrides;
                     DROP TABLE IF EXISTS backup_info;",
                )?;
                Ok(n)
            })();
            let _ = conn.execute("DETACH DATABASE ai", []);
            moved.map_err(|e| db_err("cannot restore AI overrides", e))
        })
    }
}

/// Create `path` (which must not exist) owner-only on Unix.
fn create_private(path: &Path) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    Ok(options.open(path)?)
}

/// Backups hold private keys and password hashes: owner-only.
fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ZoneInput;

    #[test]
    fn backups_keeping_query_logs_hold_no_trace_of_login_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("daygle-dns.db");
        let store = ZoneStore::open(db.to_str().unwrap()).unwrap();
        let hash = "f00dfacecafe".repeat(5);
        store
            .create_console_user(
                "admin",
                &crate::store::ConsoleUserInput {
                    // Any password: the account only has to exist.
                    password_hash: daygle_dns_core::auth::hash_password_with(
                        &uuid::Uuid::new_v4().to_string(),
                        1,
                    ),
                    role: daygle_dns_core::config::Role::Admin,
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        store
            .put_session(&crate::store::StoredSession {
                token_hash: hash.clone(),
                username: "admin".into(),
                role: daygle_dns_core::config::Role::Admin,
                expires_at: i64::MAX,
            })
            .unwrap();
        // With query logs the backup skips its final VACUUM, so the deleted
        // session row would otherwise stay readable in a free page.
        let backup = dir.path().join("backup.db");
        store.backup_to(&backup, true, None).unwrap();
        let bytes = std::fs::read(&backup).unwrap();
        assert!(
            !bytes.windows(hash.len()).any(|w| w == hash.as_bytes()),
            "a login session's token hash survived in the backup file"
        );
    }

    #[test]
    fn backup_stage_and_restore_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("daygle-dns.db");
        let db_text = db.to_str().unwrap();
        let ai = dir.path().join("ai.db");
        {
            let ai_conn = Connection::open(&ai).unwrap();
            ai_conn
                .execute_batch(
                    "CREATE TABLE ai_overrides (domain TEXT PRIMARY KEY, action TEXT NOT NULL,
                         reason TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
                     INSERT INTO ai_overrides VALUES ('good.example', 'allow', 'mine', 1);",
                )
                .unwrap();
        }
        let store = ZoneStore::open(db_text).unwrap();
        store
            .create_zone(&ZoneInput {
                name: "kept.test".into(),
                ..Default::default()
            })
            .unwrap();

        let backup = dir.path().join("backup.db");
        let info = store.backup_to(&backup, false, Some(&ai)).unwrap();
        assert_eq!(info.zones, 1);
        assert_eq!(info.ai_overrides, 1);
        assert_eq!(info.query_logs, 0);
        assert_eq!(check_backup(&backup).unwrap(), info);

        // Changes after the backup are undone by the restore.
        store
            .create_zone(&ZoneInput {
                name: "later.test".into(),
                ..Default::default()
            })
            .unwrap();
        Connection::open(&ai)
            .unwrap()
            .execute("DELETE FROM ai_overrides", [])
            .unwrap();
        stage_restore(db_text, &backup).unwrap();
        assert_eq!(pending_restore(db_text).unwrap().zones, 1);
        drop(store);

        let aside = apply_pending_restore(db_text).unwrap().unwrap();
        assert!(aside.exists());
        assert!(pending_restore(db_text).is_none());
        let store = ZoneStore::open(db_text).unwrap();
        assert_eq!(store.finish_restore(&ai).unwrap(), 1);
        let names: Vec<String> = store
            .list_zones()
            .unwrap()
            .into_iter()
            .map(|z| z.name)
            .collect();
        assert_eq!(names, ["kept.test"]);
        let overrides: i64 = Connection::open(&ai)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM ai_overrides", [], |r| r.get(0))
            .unwrap();
        assert_eq!(overrides, 1);
        // Only once.
        assert_eq!(store.finish_restore(&ai).unwrap(), 0);
        assert!(apply_pending_restore(db_text).unwrap().is_none());
    }

    #[test]
    fn query_logs_go_into_the_backup_and_come_back_on_restore() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("daygle-dns.db");
        let db_text = db.to_str().unwrap();
        let row = |qname: &str| crate::store::QueryLogRow {
            id: 0,
            ts: "2026-10-20T00:00:00+00:00".to_string(),
            client: "10.0.0.1".to_string(),
            qname: qname.to_string(),
            qtype: "A".to_string(),
            protocol: "udp".to_string(),
            outcome: "recursive".to_string(),
            rcode: None,
            elapsed_ms: 1,
            block: None,
            account: Some("home".to_string()),
        };
        let store = ZoneStore::open(db_text).unwrap();
        store.insert_query_logs(&[row("kept.example")]).unwrap();
        let backup = dir.path().join("backup.db");
        assert_eq!(store.backup_to(&backup, true, None).unwrap().query_logs, 1);
        let without = dir.path().join("without.db");
        assert_eq!(
            store.backup_to(&without, false, None).unwrap().query_logs,
            0
        );

        store.insert_query_logs(&[row("later.example")]).unwrap();
        stage_restore(db_text, &backup).unwrap();
        drop(store);
        apply_pending_restore(db_text).unwrap().unwrap();
        let store = ZoneStore::open(db_text).unwrap();
        let (rows, total) = store
            .search_query_logs(&crate::store::QueryLogFilter::default())
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0].qname, "kept.example");
        assert_eq!(rows[0].account.as_deref(), Some("home"));
    }

    #[test]
    fn rejects_files_that_are_not_backups() {
        let dir = tempfile::tempdir().unwrap();
        let junk = dir.path().join("junk.db");
        std::fs::write(&junk, b"not a database at all").unwrap();
        assert!(check_backup(&junk).is_err());
        // A plain database (not made by backup_to) is refused too.
        let plain = dir.path().join("plain.db");
        drop(ZoneStore::open(plain.to_str().unwrap()).unwrap());
        assert!(check_backup(&plain)
            .unwrap_err()
            .to_string()
            .contains("not a Daygle DNS backup"));
        let db = dir.path().join("daygle-dns.db");
        assert!(stage_restore(db.to_str().unwrap(), &plain).is_err());
        assert!(!pending_restore_path(db.to_str().unwrap()).exists());
        assert!(!cancel_restore(db.to_str().unwrap()).unwrap());
    }
}
