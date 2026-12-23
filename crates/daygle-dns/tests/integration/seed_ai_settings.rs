//! `daygle-dns seed-ai-settings`, which the installer runs: it says what it
//! did, and fails when the settings could not be written.

use std::process::{Command, Output};

use crate::common::base_config;

#[test]
fn seeding_fails_when_the_settings_cannot_be_written() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let config = dir.path().join("daygle-dns.toml");
    let mut settings = base_config(&db);
    // Never opened, but a config file must name them.
    settings.server.port = 5353;
    settings.dot.port = 8853;
    settings.doh.port = 8443;
    settings.api.port = 5380;
    std::fs::write(&config, toml::to_string(&settings).unwrap()).unwrap();
    let seed = || -> Output {
        Command::new(env!("CARGO_BIN_EXE_daygle-dns"))
            .arg("--config")
            .arg(&config)
            .arg("seed-ai-settings")
            .output()
            .unwrap()
    };
    // Creates the database, which then has no room for the settings.
    drop(daygle_dns_authoritative::store::ZoneStore::open(db.to_str().unwrap()).unwrap());
    let sql = |sql: &str| {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(sql).unwrap();
    };
    let full = "CREATE TRIGGER full BEFORE INSERT ON runtime_settings WHEN NEW.name = 'runtime'
                BEGIN SELECT RAISE(ABORT, 'no room'); END;";

    // Both when nothing is stored yet, and when what is stored was never
    // changed in the console.
    for done in ["ai settings seeded from", "ai settings synchronized from"] {
        sql(full);
        let failed = seed();
        let said = String::from_utf8_lossy(&failed.stderr);
        assert_eq!(failed.status.code(), Some(1), "{done}: {said}");
        assert!(said.contains("no room"), "{done}: {said}");
        // Log lines go there too, but nothing that says it was done.
        let said = String::from_utf8_lossy(&failed.stdout);
        assert!(!said.contains("ai settings"), "{done}: {said}");

        sql("DROP TRIGGER full;");
        let worked = seed();
        assert!(worked.status.success(), "{worked:?}");
        let said = String::from_utf8_lossy(&worked.stdout);
        assert!(said.contains(done), "{said}");
    }
}
