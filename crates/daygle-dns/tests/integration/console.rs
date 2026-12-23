//! Integration tests: console login (users + sessions), settings update
//! (`PUT /api/config`), and DNS-over-QUIC (RFC 9250) end to end.

use crate::common;

use std::path::PathBuf;
use std::sync::Arc;

use chrono::Datelike;
use common::*;
use daygle_dns::BoundServer;
use daygle_dns_authoritative::model::{RecordInput, ZoneInput};
use daygle_dns_core::config::DaygleConfig;
use daygle_dns_core::hash_password;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use rustls_pki_types::pem::PemObject;
use serde_json::json;

/// Spawn a server with console users configured (admin / secret).
/// Low PBKDF2 iterations keep logins fast; verification uses the stored
/// count, so this is safe.
async fn spawn_with_users(dir: &tempfile::TempDir, config_path: Option<PathBuf>) -> BoundServer {
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    // Real (validated) ports: settings updates re-validate the merged
    // config, which must mirror a production-loaded file.
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    cfg.api.users = vec![daygle_dns_core::config::ApiUser {
        username: "admin".to_string(),
        password_hash: hash_password("secret"),
        role: daygle_dns_core::config::Role::Admin,
    }];
    bind_with_config(cfg, config_path).await
}

/// Spawn a server with one admin account and DNSSEC signing on, so a zone can
/// be signed and unsigned for real.
async fn spawn_with_users_and_dnssec(dir: &tempfile::TempDir) -> BoundServer {
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    cfg.authoritative.dnssec_enabled = true;
    cfg.api.users = vec![daygle_dns_core::config::ApiUser {
        username: "admin".to_string(),
        password_hash: daygle_dns_core::auth::hash_password_with("secret", 100),
        role: daygle_dns_core::config::Role::Admin,
    }];
    spawn(cfg).await
}

/// Spawn a server with an admin and a read-only viewer account.
/// Low PBKDF2 iterations keep logins fast; verification uses the stored
/// count, so this is safe.
async fn spawn_with_roles(dir: &tempfile::TempDir) -> BoundServer {
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    cfg.log_export.url = "https://example.org/private-export".into();
    cfg.telemetry.endpoint = "https://example.org/private-telemetry".into();
    let low = |pw: &str| daygle_dns_core::auth::hash_password_with(pw, 100);
    cfg.api.users = vec![
        daygle_dns_core::config::ApiUser {
            username: "admin".to_string(),
            password_hash: low("secret"),
            role: daygle_dns_core::config::Role::Admin,
        },
        daygle_dns_core::config::ApiUser {
            username: "auditor".to_string(),
            password_hash: low("watch"),
            role: daygle_dns_core::config::Role::Viewer,
        },
    ];
    spawn(cfg).await
}

/// Login and return the token + role from the response (plus the raw
/// response when `expect_status` is given, for negative tests).
async fn login_status(addr: std::net::SocketAddr, username: &str, password: &str) -> u16 {
    reqwest::Client::new()
        .post(api_url(addr, "/api/auth/login"))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// Login and return the token + role from the response.
async fn login(addr: std::net::SocketAddr, username: &str, password: &str) -> (String, String) {
    let resp = reqwest::Client::new()
        .post(api_url(addr, "/api/auth/login"))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "login as {username} failed");
    let body: serde_json::Value = resp.json().await.unwrap();
    (
        body["token"].as_str().unwrap().to_string(),
        body["role"].as_str().unwrap().to_string(),
    )
}

/// Like `common::spawn` but optionally with a config file path so settings
/// updates can be persisted.
async fn bind_with_config(cfg: DaygleConfig, path: Option<PathBuf>) -> BoundServer {
    if let Some(path) = path {
        daygle_dns::bind_with(Arc::new(cfg), Some(path))
            .await
            .expect("server should bind")
    } else {
        spawn(cfg).await
    }
}

fn api_url(addr: std::net::SocketAddr, path: &str) -> String {
    format!("http://{addr}{path}")
}

/// An account whose hash predates today's PBKDF2 iteration count is
/// re-hashed at the default on its next successful login, without signing
/// out its sessions; a wrong password leaves the hash alone.
#[tokio::test]
async fn login_upgrades_a_weak_password_hash() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_roles(&dir).await; // 100-iteration hashes
    let store = server.catalog.store();
    let stored = |name: &str| store.get_console_user(name).unwrap().unwrap().password_hash;
    let before = stored("auditor");
    assert!(daygle_dns_core::auth::needs_rehash(&before));

    assert_eq!(login_status(server.api_addr, "auditor", "wrong").await, 401);
    assert_eq!(stored("auditor"), before, "a failed login must not rehash");

    let (token, _) = login(server.api_addr, "auditor", "watch").await;
    let after = stored("auditor");
    assert_ne!(after, before);
    assert!(!daygle_dns_core::auth::needs_rehash(&after));
    assert!(daygle_dns_core::auth::verify_password("watch", &after));

    // The session from that login is still good, and the password still works.
    let resp = reqwest::Client::new()
        .get(api_url(server.api_addr, "/api/status"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(login_status(server.api_addr, "auditor", "watch").await, 200);
    // Other accounts are untouched until they sign in themselves.
    assert!(daygle_dns_core::auth::needs_rehash(&stored("admin")));
}

#[tokio::test]
async fn console_users_live_in_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_users(&dir, None).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");
    let (token, role) = login(server.api_addr, "admin", "secret").await;
    assert_eq!(role, "admin");

    // The config-seeded account is listed with its hash redacted and its successful login recorded.
    let resp = client
        .get(format!("{base}/api/users"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let users: serde_json::Value = resp.json().await.unwrap();
    let admin = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "admin")
        .unwrap();
    assert_eq!(admin["password_hash"], json!("[redacted]"));
    assert!(admin["last_login_at"].as_str().is_some());

    // Create a viewer and an extra admin through the API.
    for (name, user_role) in [("auditor", "viewer"), ("root2", "admin")] {
        let resp = client
            .post(format!("{base}/api/users"))
            .bearer_auth(&token)
            .json(&json!({ "username": name, "password": "long-enough-pw", "role": user_role }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "create {name}");
    }
    // Duplicate and weak-password creates are rejected.
    assert_eq!(
        client
            .post(format!("{base}/api/users"))
            .bearer_auth(&token)
            .json(&json!({ "username": "auditor", "password": "long-enough-pw" }))
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    assert_eq!(
        client
            .post(format!("{base}/api/users"))
            .bearer_auth(&token)
            .json(&json!({ "username": "shorty", "password": "tiny" }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // The new accounts can actually log in with their roles.
    let (_, auditor_role) = login(server.api_addr, "auditor", "long-enough-pw").await;
    assert_eq!(auditor_role, "viewer");

    // Disabling an account revokes its sessions and blocks login.
    let resp = client
        .patch(format!("{base}/api/users/auditor"))
        .bearer_auth(&token)
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        login_status(server.api_addr, "auditor", "long-enough-pw").await,
        401
    );

    // Re-enable, then reset the password: the old one stops working.
    let resp = client
        .patch(format!("{base}/api/users/auditor"))
        .bearer_auth(&token)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resp = client
        .patch(format!("{base}/api/users/auditor"))
        .bearer_auth(&token)
        .json(&json!({ "password": "rotated-password" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        login_status(server.api_addr, "auditor", "long-enough-pw").await,
        401
    );
    let _ = login(server.api_addr, "auditor", "rotated-password").await;

    // The last enabled admin is protected: with two admins, deleting one
    // works, but deleting the remaining one is refused.
    let resp = client
        .delete(format!("{base}/api/users/root2"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert_eq!(
        login_status(server.api_addr, "root2", "long-enough-pw").await,
        401
    );
    let resp = client
        .delete(format!("{base}/api/users/admin"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
    // ... and demotion is guarded the same way.
    let resp = client
        .patch(format!("{base}/api/users/admin"))
        .bearer_auth(&token)
        .json(&json!({ "role": "viewer" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);

    // Deleted accounts cannot log in.
    assert_eq!(
        login_status(server.api_addr, "root2", "long-enough-pw").await,
        401
    );

    shutdown(server).await;
}

#[tokio::test]
async fn user_can_rotate_their_own_password() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_users(&dir, None).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");

    // Two sessions for the same account (two "devices").
    let (token_a, _) = login(server.api_addr, "admin", "secret").await;
    let (token_b, _) = login(server.api_addr, "admin", "secret").await;

    // Wrong current password is rejected.
    let resp = client
        .post(format!("{base}/api/auth/password"))
        .bearer_auth(&token_a)
        .json(&json!({ "current_password": "wrong", "new_password": "new-secret-pw" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // Short and unchanged new passwords are rejected.
    let resp = client
        .post(format!("{base}/api/auth/password"))
        .bearer_auth(&token_a)
        .json(&json!({ "current_password": "secret", "new_password": "tiny" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let resp = client
        .post(format!("{base}/api/auth/password"))
        .bearer_auth(&token_a)
        .json(&json!({ "current_password": "secret", "new_password": "secret" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // The rotation succeeds and keeps the calling session alive.
    let resp = client
        .post(format!("{base}/api/auth/password"))
        .bearer_auth(&token_a)
        .json(&json!({ "current_password": "secret", "new_password": "new-secret-pw" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    let resp = client
        .get(format!("{base}/api/auth/me"))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "calling session stays signed in");

    // The other session of the same account is revoked...
    let resp = client
        .get(format!("{base}/api/auth/me"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401, "other sessions are signed out");

    // ... the old password no longer works...
    assert_eq!(login_status(server.api_addr, "admin", "secret").await, 401);

    // ... and the new one does. A viewer may rotate their own password too.
    let resp = client
        .post(format!("{base}/api/users"))
        .bearer_auth(&token_a)
        .json(&json!({ "username": "auditor", "password": "watch-secret", "role": "viewer" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let (viewer_token, _) = login(server.api_addr, "auditor", "watch-secret").await;
    let resp = client
        .post(format!("{base}/api/auth/password"))
        .bearer_auth(&viewer_token)
        .json(&json!({ "current_password": "watch-secret", "new_password": "watch-secret-2" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204, "viewer can rotate their own password");
    let _ = login(server.api_addr, "auditor", "watch-secret-2").await;

    shutdown(server).await;
}

#[tokio::test]
async fn first_run_setup_creates_admin_and_locks_the_console() {
    let dir = tempfile::tempdir().unwrap();
    // Default config (auth_required defaults to true, no users, no token)
    // written to a file so the setup can persist the account and a restarted
    // process can load it back. The console is locked and setup is pending.
    let cfg_path = dir.path().join("daygle-dns.toml");
    std::fs::write(
        &cfg_path,
        DaygleConfig::default().to_toml().expect("serialize"),
    )
    .unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    // Simulate a fresh install: auth back on (base_config opts out for the
    // other tests), no users, no token.
    cfg.api.auth_required = true;
    let server = bind_with_config(cfg, Some(cfg_path.clone())).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");

    // Everything is locked, and 401 bodies point the GUI at setup.
    let resp = reqwest::get(format!("{base}/api/status")).await.unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["login"], json!(true));
    assert_eq!(body["setup"], json!(true));

    // The setup status is public and reports pending; login is not possible.
    let resp = reqwest::get(format!("{base}/api/auth/setup"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let status: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(status["setup_pending"], json!(true));

    let resp = client
        .post(format!("{base}/api/auth/login"))
        .json(&json!({ "username": "admin", "password": "whatever" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // Short passwords are rejected.
    let resp = client
        .post(format!("{base}/api/auth/setup"))
        .json(&json!({ "username": "admin", "password": "short" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Completing setup returns a session for the new admin.
    let resp = client
        .post(format!("{base}/api/auth/setup"))
        .json(&json!({ "username": "admin", "password": "first-run-secret" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "setup body: {}",
        resp.text().await.unwrap_or_default()
    );
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let created: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(created["username"], json!("admin"));
    assert_eq!(created["role"], json!("admin"));
    let token = created["token"].as_str().unwrap().to_string();

    // The session authorizes reads and mutations immediately.
    let resp = client
        .get(format!("{base}/api/status"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let resp = client
        .post(format!("{base}/api/zones"))
        .bearer_auth(&token)
        .json(&json!({ "name": "setup.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);

    // Setup is one-time: a second attempt is refused.
    let resp = client
        .post(format!("{base}/api/auth/setup"))
        .json(&json!({ "username": "evil", "password": "second-attempt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);

    // The account survives a restart: the new process (which loads the
    // persisted file) enforces login and accepts the created credentials.
    shutdown(server).await;
    let mut cfg = DaygleConfig::load(&cfg_path).expect("reload persisted config");
    // Keep the test's ephemeral ports/database; the persisted file only
    // supplies the (now DB-backed) account plus auth settings.
    cfg.server.listen = "127.0.0.1".to_string();
    cfg.server.port = free_port();
    cfg.api.listen = "127.0.0.1".to_string();
    cfg.api.port = free_port();
    cfg.dot.enabled = false;
    cfg.doh.enabled = false;
    cfg.doq.enabled = false;
    cfg.recursive.enabled = false;
    cfg.recursive.use_system_config = false;
    cfg.authoritative.database = dir
        .path()
        .join("daygle-dns.db")
        .to_string_lossy()
        .into_owned();
    let server = bind_with_config(cfg, Some(cfg_path)).await;
    let resp = reqwest::get(api_url(server.api_addr, "/api/status"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let (token, role) = login(server.api_addr, "admin", "first-run-secret").await;
    assert_eq!(role, "admin");
    let resp = reqwest::Client::new()
        .get(api_url(server.api_addr, "/api/status"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    shutdown(server).await;
}

#[tokio::test]
async fn auth_can_be_disabled_explicitly() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    cfg.api.auth_required = false;
    let server = spawn(cfg).await;

    // The opt-out serves the console open, and no setup is pending.
    let resp = reqwest::get(api_url(server.api_addr, "/api/status"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resp = reqwest::get(api_url(server.api_addr, "/api/auth/setup"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let status: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(status["setup_pending"], json!(false));

    // The setup endpoint refuses to run while auth is disabled.
    let resp = reqwest::Client::new()
        .post(api_url(server.api_addr, "/api/auth/setup"))
        .json(&json!({ "username": "admin", "password": "not-used-here" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);

    shutdown(server).await;
}

#[tokio::test]
async fn login_flow_full_auth() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_users(&dir, None).await;

    // With users configured, read endpoints require authentication.
    let resp = reqwest::get(api_url(server.api_addr, "/api/status"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["login"], json!(true));

    // Wrong password is rejected.
    let resp = reqwest::Client::new()
        .post(api_url(server.api_addr, "/api/auth/login"))
        .json(&json!({ "username": "admin", "password": "wrong" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // Correct credentials issue a token.
    let client = reqwest::Client::new();
    let resp = client
        .post(api_url(server.api_addr, "/api/auth/login"))
        .json(&json!({ "username": "admin", "password": "secret" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "login body: {}",
        resp.text().await.unwrap_or_default()
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    let token = body["token"].as_str().unwrap().to_string();

    // Only a fully authenticated login updates the account's last-login time.
    let users: serde_json::Value = client
        .get(api_url(server.api_addr, "/api/users"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin = users
        .as_array()
        .unwrap()
        .iter()
        .find(|user| user["username"] == "admin")
        .unwrap();
    assert!(admin["last_login_at"].as_str().is_some());

    // The token authorizes reads and mutations.
    let client = reqwest::Client::new();
    let resp = client
        .get(api_url(server.api_addr, "/api/status"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp = client
        .post(api_url(server.api_addr, "/api/zones"))
        .bearer_auth(&token)
        .json(&json!({ "name": "login.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);

    // `GET /api/auth/me` identifies the session.
    let resp = client
        .get(api_url(server.api_addr, "/api/auth/me"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let me: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(me["username"], json!("admin"));

    // Logout revokes the session.
    client
        .post(api_url(server.api_addr, "/api/auth/logout"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    let resp = client
        .get(api_url(server.api_addr, "/api/status"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    shutdown(server).await;
}

#[tokio::test]
async fn static_api_token_still_works() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.api.api_token = "legacy-token".to_string();
    let server = spawn(cfg).await;

    // Legacy mode: GETs stay open, mutations need the static token.
    let resp = reqwest::get(api_url(server.api_addr, "/api/status"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp = reqwest::Client::new()
        .post(api_url(server.api_addr, "/api/zones"))
        .json(&json!({ "name": "x.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    let resp = reqwest::Client::new()
        .post(api_url(server.api_addr, "/api/zones"))
        .bearer_auth("legacy-token")
        .json(&json!({ "name": "x.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);

    // Privileged GETs (server-side fetches) are not part of the open reads.
    let resp = reqwest::get(api_url(
        server.api_addr,
        "/api/policy/blocklist/sources/validate?url=http://127.0.0.1:1/x",
    ))
    .await
    .unwrap();
    assert_eq!(resp.status(), 401);

    // A near-miss token is rejected.
    let resp = reqwest::Client::new()
        .post(api_url(server.api_addr, "/api/zones"))
        .bearer_auth("legacy-tokeN")
        .json(&json!({ "name": "y.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    shutdown(server).await;
}

#[tokio::test]
async fn responses_carry_security_headers_and_configured_cors() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.api.auth_required = false;
    cfg.api.cors_origins = vec!["https://ops.example".to_string()];
    let server = spawn(cfg).await;
    let client = reqwest::Client::new();

    let resp = client
        .get(api_url(server.api_addr, "/api/health"))
        .header("Origin", "https://ops.example")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-frame-options"], "DENY");
    assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
    assert_eq!(
        resp.headers()["access-control-allow-origin"],
        "https://ops.example"
    );
    // A page there can read a version, and send it back with a change.
    assert_eq!(resp.headers()["access-control-expose-headers"], "etag");
    let preflight = client
        .request(
            reqwest::Method::OPTIONS,
            api_url(server.api_addr, "/api/config"),
        )
        .header("Origin", "https://ops.example")
        .header("Access-Control-Request-Method", "PUT")
        .header("Access-Control-Request-Headers", "if-match")
        .send()
        .await
        .unwrap();
    let allowed = preflight.headers()["access-control-allow-headers"]
        .to_str()
        .unwrap();
    assert!(allowed.contains("if-match"), "{allowed}");

    // An origin outside the allow-list gets no CORS grant.
    let resp = client
        .get(api_url(server.api_addr, "/api/health"))
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert!(resp.headers().get("access-control-allow-origin").is_none());

    shutdown(server).await;
}

#[tokio::test]
async fn oversized_login_is_rejected_without_bloating_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_roles(&dir).await;
    let huge = "u".repeat(512 * 1024);
    assert_eq!(login_status(server.api_addr, &huge, "watch").await, 401);
    // A long (but not absurd) unknown username is logged truncated.
    let long = "v".repeat(200);
    assert_eq!(login_status(server.api_addr, &long, "watch").await, 401);
    let logged = server
        .logs
        .tail(50)
        .into_iter()
        .map(|e| e.message)
        .filter(|m| m.to_ascii_lowercase().contains("failed login"))
        .collect::<Vec<_>>();
    assert!(!logged.is_empty());
    assert!(logged.iter().all(|m| m.len() < 200), "{logged:?}");

    shutdown(server).await;
}

#[tokio::test]
async fn repeated_failed_logins_are_throttled_per_client() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_roles(&dir).await;
    for _ in 0..daygle_dns_api::LoginThrottle::MAX_FAILURES {
        assert_eq!(login_status(server.api_addr, "admin", "wrong").await, 401);
    }
    // Further attempts are refused - even with the right password - until
    // the window lapses, so the password cannot be brute-forced.
    let resp = reqwest::Client::new()
        .post(api_url(server.api_addr, "/api/auth/login"))
        .json(&json!({ "username": "admin", "password": "secret" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    assert!(resp.headers().contains_key("retry-after"));

    shutdown(server).await;
}

/// Password confirmation and login share the same per-client throttle and
/// the same four password-work slots, even when they arrive together.
#[tokio::test]
async fn concurrent_login_and_password_confirmation_are_throttled() {
    const CONCURRENT: usize = 20;
    const PASSWORD_SLOTS: usize = 4;

    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_roles(&dir).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");
    let (token, _) = login(server.api_addr, "admin", "secret").await;

    // Leave one failure before the limit. Include a password confirmation,
    // proving that its failure is counted together with login failures.
    for _ in 2..daygle_dns_api::LoginThrottle::MAX_FAILURES {
        assert_eq!(login_status(server.api_addr, "admin", "wrong").await, 401);
    }
    let confirmation = client
        .post(format!("{base}/api/auth/password"))
        .bearer_auth(&token)
        .json(&json!({ "current_password": "wrong", "new_password": "new-secret-pw" }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirmation.status(), 401);

    let start = Arc::new(tokio::sync::Barrier::new(CONCURRENT + 1));
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..CONCURRENT {
        let client = client.clone();
        let base = base.clone();
        let token = token.clone();
        let start = start.clone();
        tasks.spawn(async move {
            start.wait().await;
            let request = if i == 0 {
                client
                    .post(format!("{base}/api/auth/password"))
                    .bearer_auth(token)
                    .json(&json!({ "current_password": "wrong", "new_password": "new-secret-pw" }))
            } else {
                client
                    .post(format!("{base}/api/auth/login"))
                    .json(&json!({ "username": "admin", "password": "wrong" }))
            };
            (i == 0, request.send().await.unwrap().status())
        });
    }
    start.wait().await;

    let mut failures = 0;
    let mut throttled = 0;
    let mut saw_confirmation = false;
    while let Some(result) = tasks.join_next().await {
        let (confirmation, status) = result.unwrap();
        saw_confirmation |= confirmation;
        match status.as_u16() {
            401 => failures += 1,
            429 => throttled += 1,
            other => panic!("unexpected status {other} (confirmation: {confirmation})"),
        }
    }
    assert!(saw_confirmation);
    assert!(
        failures > 0 && failures <= PASSWORD_SLOTS,
        "{failures} failed checks"
    );
    assert_eq!(failures + throttled, CONCURRENT);
    assert!(throttled > 0);
    assert_eq!(login_status(server.api_addr, "admin", "secret").await, 429);

    shutdown(server).await;
}

/// The console's session rides in an HttpOnly, SameSite cookie; changes
/// made with only the cookie need the console's own request header (CSRF),
/// and signing out clears the cookie and ends the session.
#[tokio::test]
async fn console_sessions_use_an_httponly_cookie() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_roles(&dir).await;
    let client = reqwest::Client::new();
    let resp = client
        .post(api_url(server.api_addr, "/api/auth/login"))
        .json(&json!({ "username": "auditor", "password": "watch" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let set_cookie = resp.headers()["set-cookie"].to_str().unwrap().to_string();
    for part in [
        "daygle_session=",
        "HttpOnly",
        "SameSite=Strict",
        "Path=/api",
    ] {
        assert!(set_cookie.contains(part), "{set_cookie}");
    }
    // Plain HTTP: a Secure cookie would be dropped by the browser.
    assert!(!set_cookie.contains("Secure"), "{set_cookie}");
    let cookie = set_cookie.split(';').next().unwrap().to_string();

    // Reads work with the cookie alone.
    let me = client
        .get(api_url(server.api_addr, "/api/auth/me"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(me.status(), 200);

    // A change with only the cookie, as a forged cross-site form would send
    // it, is refused; the console's header lets it through.
    let prefs = api_url(server.api_addr, "/api/auth/preferences");
    let forged = client
        .put(&prefs)
        .header("cookie", &cookie)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), 403);
    let ok = client
        .put(&prefs)
        .header("cookie", &cookie)
        .header("x-daygle-console", "1")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(ok.status().is_success(), "{}", ok.status());

    // A viewer can clear their session cookie and revoke the session behind it.
    let out = client
        .post(api_url(server.api_addr, "/api/auth/logout"))
        .header("cookie", &cookie)
        .header("x-daygle-console", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(out.status(), 204);
    let cleared = out.headers()["set-cookie"].to_str().unwrap();
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
    let me = client
        .get(api_url(server.api_addr, "/api/auth/me"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(me.status(), 401);

    shutdown(server).await;
}

/// Behind a trusted reverse proxy each forwarded client has its own failed
/// login count: one guesser locked out does not lock out everyone else.
#[tokio::test]
async fn trusted_proxies_throttle_each_forwarded_client() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    cfg.api.users = vec![daygle_dns_core::config::ApiUser {
        username: "admin".to_string(),
        password_hash: daygle_dns_core::auth::hash_password_with("secret", 100),
        role: daygle_dns_core::config::Role::Admin,
    }];
    // The test client connects over loopback: it plays the proxy.
    cfg.api.trusted_proxies = vec!["127.0.0.0/8".to_string(), "::1".to_string()];
    let server = spawn(cfg).await;
    let attempt = |client: &'static str, password: &'static str| {
        let addr = server.api_addr;
        async move {
            reqwest::Client::new()
                .post(api_url(addr, "/api/auth/login"))
                .header("x-forwarded-for", client)
                .json(&json!({ "username": "admin", "password": password }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    for _ in 0..daygle_dns_api::LoginThrottle::MAX_FAILURES {
        assert_eq!(attempt("198.51.100.7", "wrong").await, 401);
    }
    assert_eq!(attempt("198.51.100.7", "secret").await, 429);
    // Another client behind the same proxy still signs in.
    assert_eq!(attempt("198.51.100.8", "secret").await, 200);
    // A spoofed leftmost entry does not escape the guesser's own lockout.
    assert_eq!(attempt("192.0.2.1, 198.51.100.7", "secret").await, 429);

    // TLS ended at the proxy: its X-Forwarded-Proto makes the cookie Secure.
    let resp = reqwest::Client::new()
        .post(api_url(server.api_addr, "/api/auth/login"))
        .header("x-forwarded-for", "198.51.100.9")
        .header("x-forwarded-proto", "https")
        .json(&json!({ "username": "admin", "password": "secret" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let set_cookie = resp.headers()["set-cookie"].to_str().unwrap();
    assert!(set_cookie.contains("; Secure"), "{set_cookie}");

    shutdown(server).await;
}

#[tokio::test]
async fn tsig_secrets_are_redacted_from_the_config_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    cfg.api.users = vec![daygle_dns_core::config::ApiUser {
        username: "auditor".to_string(),
        password_hash: daygle_dns_core::auth::hash_password_with("watch", 100),
        role: daygle_dns_core::config::Role::Viewer,
    }];
    cfg.authoritative.tsig_keys = vec![daygle_dns_core::config::TsigKeyConfig {
        name: "xfer-key.".to_string(),
        algorithm: "hmac-sha256".to_string(),
        secret: "MDEyMzQ1Njc4OWFiY2RlZg==".to_string(),
    }];
    let server = spawn(cfg).await;

    let (token, _) = login(server.api_addr, "auditor", "watch").await;
    let body = reqwest::Client::new()
        .get(api_url(server.api_addr, "/api/config"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !body.contains("MDEyMzQ1Njc4OWFiY2RlZg=="),
        "TSIG secret leaked"
    );
    let cfg_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    let key = &cfg_json["authoritative"]["tsig_keys"][0];
    assert_eq!(key["name"], json!("xfer-key."));
    assert_eq!(key["secret"], json!("[redacted]"));

    shutdown(server).await;
}

#[tokio::test]
async fn config_defaults_endpoint_returns_built_in_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    cfg.api.users = vec![daygle_dns_core::config::ApiUser {
        username: "auditor".to_string(),
        password_hash: daygle_dns_core::auth::hash_password_with("watch", 100),
        role: daygle_dns_core::config::Role::Viewer,
    }];
    cfg.recursive.prefetch_enabled = false;
    cfg.recursive.serve_stale_secs = 0;
    let server = spawn(cfg).await;

    let (token, _) = login(server.api_addr, "auditor", "watch").await;
    let defaults: serde_json::Value = reqwest::Client::new()
        .get(api_url(server.api_addr, "/api/config/defaults"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let expected = DaygleConfig::default().recursive;
    assert_eq!(
        defaults["recursive"]["prefetch_enabled"],
        json!(expected.prefetch_enabled)
    );
    assert_eq!(
        defaults["recursive"]["serve_stale_secs"],
        json!(expected.serve_stale_secs)
    );
    // Clean-install defaults: a 24h positive-cache cap, queries sent over
    // both IP families, and an 8s client answer budget.
    assert_eq!(defaults["recursive"]["max_cache_ttl"], json!(86400));
    assert_eq!(defaults["recursive"]["outbound_ip_versions"], json!("both"));
    assert_eq!(defaults["server"]["client_timeout_ms"], json!(8000));
    assert_eq!(defaults["api"]["users"], json!([]));

    shutdown(server).await;
}

#[tokio::test]
async fn db_settings_survive_restart_and_win_over_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("daygle-dns.toml");
    std::fs::write(
        &cfg_path,
        DaygleConfig::default().to_toml().expect("serialize"),
    )
    .unwrap();
    let server = spawn_with_users(&dir, Some(cfg_path.clone())).await;
    let client = reqwest::Client::new();
    let (token, _) = login(server.api_addr, "admin", "secret").await;

    // Change a runtime setting through the console.
    let resp = client
        .put(api_url(server.api_addr, "/api/config"))
        .bearer_auth(&token)
        // Every cache field the Settings page edits must be accepted.
        .json(&json!({ "recursive": {
            "cache_size": 12345,
            "min_cache_ttl": 30,
            "negative_cache_ttl": 120,
            "use_system_config": false,
        } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    shutdown(server).await;

    // Edit the FILE to a different value, as a hand-edit would.
    let mut file_cfg = DaygleConfig::load(&cfg_path).unwrap();
    file_cfg.recursive.cache_size = 999;
    std::fs::write(&cfg_path, file_cfg.to_toml().unwrap()).unwrap();

    // Restart. The DB overlay must win: 12345, not the file's 999.
    let server = spawn_with_users(&dir, Some(cfg_path.clone())).await;
    let client = reqwest::Client::new();
    let (token, _) = login(server.api_addr, "admin", "secret").await;
    let cfg = client
        .get(api_url(server.api_addr, "/api/config"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(cfg["recursive"]["cache_size"], json!(12345));
    assert_eq!(cfg["recursive"]["min_cache_ttl"], json!(30));
    assert_eq!(cfg["recursive"]["negative_cache_ttl"], json!(120));
    assert_eq!(cfg["recursive"]["use_system_config"], json!(false));

    shutdown(server).await;
}

#[tokio::test]
async fn settings_update_applies_and_persists() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("daygle-dns.toml");
    std::fs::write(
        &cfg_path,
        DaygleConfig::default().to_toml().expect("serialize"),
    )
    .unwrap();

    let server = spawn_with_users(&dir, Some(cfg_path.clone())).await;
    let client = reqwest::Client::new();

    // Login.
    let resp = client
        .post(api_url(server.api_addr, "/api/auth/login"))
        .json(&json!({ "username": "admin", "password": "secret" }))
        .send()
        .await
        .unwrap();
    let token: String = resp.json::<serde_json::Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .into();

    // Update recursion + DoQ settings through the console. DoQ makes a
    // self-signed certificate: keep it in the temp dir, not the default
    // /etc/daygle-dns/certs (a leftover /etc/daygle-dns makes later tests
    // take this host for an install).
    let resp = client
        .put(api_url(server.api_addr, "/api/config"))
        .bearer_auth(&token)
        .json(&json!({
            "recursive": {
                "dnssec_validate": true,
                "serve_stale_secs": 1800,
            },
            "doq": {
                "enabled": true,
                "cert_path": dir.path().join("doq.crt"),
                "key_path": dir.path().join("doq.key"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "body: {}", resp.text().await.unwrap());
    let updated: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(updated["recursive"]["dnssec_validate"], json!(true));
    assert_eq!(updated["recursive"]["serve_stale_secs"], json!(1800));
    assert_eq!(updated["doq"]["enabled"], json!(true));

    // The update was persisted to the DATABASE (the config file is
    // bootstrap-only now) and re-applies on a fresh boot.
    let store = daygle_dns_authoritative::ZoneStore::open(
        dir.path().join("daygle-dns.db").to_string_lossy().as_ref(),
    )
    .unwrap();
    let overlay = store
        .get_runtime_settings::<daygle_dns_core::config::RuntimeSettings>()
        .unwrap()
        .expect("runtime settings should be stored");
    drop(store);
    let mut from_file = DaygleConfig::load(&cfg_path).expect("persisted config should parse");
    overlay.apply_to(&mut from_file);
    assert!(from_file.recursive.dnssec_validate);
    assert_eq!(from_file.recursive.serve_stale_secs, 1800);
    assert!(from_file.doq.enabled);

    // The config file itself was NOT rewritten by the console save: its
    // serve-stale value is still the file's default, not the console's 1800.
    assert_ne!(
        DaygleConfig::load(&cfg_path)
            .unwrap()
            .recursive
            .serve_stale_secs,
        1800
    );

    // A genuinely new validation error is rejected and nothing changes.
    let resp = client
        .put(api_url(server.api_addr, "/api/config"))
        .bearer_auth(&token)
        .json(&json!({ "recursive": { "prefetch_ttl_fraction_pct": 0 } }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        400,
        "body: {}",
        resp.text().await.unwrap_or_default()
    );
    let after = client
        .get(api_url(server.api_addr, "/api/config"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_ne!(after["recursive"]["prefetch_ttl_fraction_pct"], json!(0));

    shutdown(server).await;
}

#[tokio::test]
async fn client_policies_last_modified_is_stamped_by_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("daygle-dns.toml");
    std::fs::write(
        &cfg_path,
        DaygleConfig::default().to_toml().expect("serialize"),
    )
    .unwrap();

    let server = spawn_with_users(&dir, Some(cfg_path)).await;
    let client = reqwest::Client::new();
    let (token, _) = login(server.api_addr, "admin", "secret").await;

    /// The `modified_at` of the first policy in the stored list.
    async fn stamp(
        client: &reqwest::Client,
        token: &str,
        addr: std::net::SocketAddr,
    ) -> serde_json::Value {
        client
            .get(api_url(addr, "/api/config"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()["recursive"]["client_policies"][0]["modified_at"]
            .clone()
    }

    async fn put_policies(
        client: &reqwest::Client,
        token: &str,
        addr: std::net::SocketAddr,
        policies: serde_json::Value,
    ) -> reqwest::Response {
        client
            .put(api_url(addr, "/api/config"))
            .bearer_auth(token)
            .json(&json!({ "recursive": { "client_policies": policies } }))
            .send()
            .await
            .unwrap()
    }

    let policy = json!({
        "name": "kids",
        "enabled": true,
        "clients": ["192.168.4.0/24"],
        "action": "forward",
        "upstreams": ["1.1.1.3"],
    });

    // Creating the policy stamps it.
    let resp = put_policies(&client, &token, server.api_addr, json!([policy.clone()])).await;
    assert_eq!(resp.status(), 200, "body: {}", resp.text().await.unwrap());
    let first = stamp(&client, &token, server.api_addr).await;
    assert!(first.is_string(), "missing stamp after create: {first:?}");

    // Saving the same policy again (a no-op edit) keeps the stamp, and a
    // modified_at sent in the request is ignored - the server owns it.
    let mut unchanged = policy.clone();
    unchanged["modified_at"] = json!("1999-01-01T00:00:00Z");
    let resp = put_policies(&client, &token, server.api_addr, json!([unchanged])).await;
    assert_eq!(resp.status(), 200, "body: {}", resp.text().await.unwrap());
    let second = stamp(&client, &token, server.api_addr).await;
    assert_eq!(second, first, "an unchanged policy must keep its stamp");
    assert_ne!(second, json!("1999-01-01T00:00:00Z"), "client value won");

    // Editing the policy re-stamps it.
    let mut changed = policy.clone();
    changed["upstreams"] = json!(["9.9.9.9"]);
    let resp = put_policies(&client, &token, server.api_addr, json!([changed])).await;
    assert_eq!(resp.status(), 200, "body: {}", resp.text().await.unwrap());
    let third = stamp(&client, &token, server.api_addr).await;
    assert!(third.is_string());
    assert_ne!(third, first, "an edited policy must get a fresh stamp");

    shutdown(server).await;
}

#[tokio::test]
async fn zone_form_creates_primary_import_and_secondary_zones() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    let server = spawn(cfg).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");

    let primary = client
        .post(format!("{base}/api/zones"))
        .json(&json!({
            "name": "imported.test",
            "zone_type": "primary",
            "primary_ns": "ns1.imported.test.",
            "admin_mailbox": "admin.imported.test.",
            "serial": 42,
            "refresh": 1800,
            "retry": 300,
            "expire": 86400,
            "minimum": 60,
            "import_text": "$ORIGIN imported.test.\n$TTL 300\n@ IN SOA ns1.imported.test. admin.imported.test. 99 3600 600 86400 300\n@ IN NS ns1.imported.test.\nns1 IN A 192.0.2.10\n"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        primary.status(),
        201,
        "primary body: {}",
        primary.text().await.unwrap_or_default()
    );
    let primary: serde_json::Value = client
        .get(format!("{base}/api/zones"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let imported = primary
        .as_array()
        .unwrap()
        .iter()
        .find(|zone| zone["name"] == "imported.test")
        .unwrap();
    assert_eq!(imported["zone_type"], json!("primary"));
    assert_eq!(imported["serial"], json!(42));

    let records: Vec<serde_json::Value> = client
        .get(format!(
            "{base}/api/zones/{}/records",
            imported["id"].as_str().unwrap()
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(records.iter().any(|record| record["rtype"] == "A"));

    let date_based = client
        .post(format!("{base}/api/zones"))
        .json(&json!({ "name": "dated.test", "serial_date_scheme": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(date_based.status(), 201);
    let dated: serde_json::Value = date_based.json().await.unwrap();
    let today = chrono::Utc::now();
    let date_prefix = (today.year() as u32) * 10_000 + today.month() * 100 + today.day();
    let serial = dated["serial"].as_u64().unwrap() as u32;
    assert!((date_prefix * 100 + 1..=date_prefix * 100 + 99).contains(&serial));

    let secondary = client
        .post(format!("{base}/api/zones"))
        .json(&json!({
            "name": "branch.test",
            "zone_type": "secondary",
            "masters": ["192.0.2.10", "192.0.2.11:5353"],
            "refresh_secs": 600
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        secondary.status(),
        201,
        "secondary body: {}",
        secondary.text().await.unwrap_or_default()
    );

    let zones: Vec<serde_json::Value> = client
        .get(format!("{base}/api/zones"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let branch = zones
        .iter()
        .find(|zone| zone["name"] == "branch.test")
        .unwrap();
    assert_eq!(branch["zone_type"], json!("secondary"));
    assert_eq!(branch["masters"], json!(["192.0.2.10", "192.0.2.11:5353"]));
    assert_eq!(branch["refresh_secs"], json!(600));

    let mutation = client
        .put(format!(
            "{base}/api/zones/{}/records",
            branch["id"].as_str().unwrap()
        ))
        .json(&json!({ "name": "host", "rtype": "A", "content": "192.0.2.20" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mutation.status(), 409);

    shutdown(server).await;
}

// The zone id in the route must own the record: `ZoneStore::delete_record`
// and `ZoneStore::set_record_disabled` key off the record id alone, so a
// mismatched zone id would delete or stage a record of a *different* zone -
// and slip past `reject_secondary_mutation`, which only inspects the zone in
// the path.
#[tokio::test]
async fn record_routes_only_reach_records_of_their_own_zone() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    let server = spawn(cfg).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");

    let owner: serde_json::Value = client
        .post(format!("{base}/api/zones"))
        .json(&json!({ "name": "owner.test", "zone_type": "primary" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_id = owner["id"].as_str().unwrap().to_string();

    let other: serde_json::Value = client
        .post(format!("{base}/api/zones"))
        .json(&json!({ "name": "other.test", "zone_type": "primary" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let other_id = other["id"].as_str().unwrap().to_string();

    let created: serde_json::Value = client
        .put(format!("{base}/api/zones/{other_id}/records"))
        .json(&json!({ "name": "www", "rtype": "A", "content": "192.0.2.1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rid = created["id"].as_str().unwrap().to_string();

    // A zone that does not own the record cannot delete it...
    let resp = client
        .delete(format!("{base}/api/zones/{owner_id}/records/{rid}"))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(status, 404, "delete through another zone's url: {body}");

    // ...nor stage it...
    let resp = client
        .put(format!(
            "{base}/api/zones/{owner_id}/records/{rid}/disabled"
        ))
        .json(&json!({ "disabled": true }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(status, 404, "disable through another zone's url: {body}");

    // ...and the record is untouched in the zone that does own it.
    let records: Vec<serde_json::Value> = client
        .get(format!("{base}/api/zones/{other_id}/records"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let found = records
        .iter()
        .find(|r| r["id"] == json!(rid))
        .expect("the record survived a delete through another zone");
    assert_eq!(found["disabled"], json!(false), "{found}");

    // The owning zone's own URL still works.
    let resp = client
        .put(format!(
            "{base}/api/zones/{other_id}/records/{rid}/disabled"
        ))
        .json(&json!({ "disabled": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "body: {}", resp.text().await.unwrap());
    let resp = client
        .delete(format!("{base}/api/zones/{other_id}/records/{rid}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    shutdown(server).await;
}

#[tokio::test]
async fn editing_a_record_replaces_it_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    let server = spawn(cfg).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");

    let zone: serde_json::Value = client
        .post(format!("{base}/api/zones"))
        .json(&json!({ "name": "edit.test", "zone_type": "primary" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let zone_id = zone["id"].as_str().unwrap().to_string();
    let records_url = format!("{base}/api/zones/{zone_id}/records");

    let created: serde_json::Value = client
        .put(&records_url)
        .json(&json!({ "name": "www", "rtype": "A", "content": "192.0.2.1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rid = created["id"].as_str().unwrap().to_string();

    let replaced = client
        .put(format!("{records_url}/{rid}"))
        .json(&json!({ "name": "www", "rtype": "A", "content": "192.0.2.2" }))
        .send()
        .await
        .unwrap();
    assert_eq!(replaced.status(), 200);
    let replaced: serde_json::Value = replaced.json().await.unwrap();
    assert_eq!(replaced["id"], json!(rid));

    let records: Vec<serde_json::Value> = client
        .get(&records_url)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a: Vec<_> = records.iter().filter(|r| r["rtype"] == "A").collect();
    assert_eq!(a.len(), 1, "edit must not leave the old record behind");
    assert_eq!(a[0]["content"], json!("192.0.2.2"));

    let missing = client
        .put(format!("{records_url}/does-not-exist"))
        .json(&json!({ "name": "www", "rtype": "A", "content": "192.0.2.3" }))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);

    shutdown(server).await;
}

#[tokio::test]
async fn viewer_role_is_read_only_and_secrets_are_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_roles(&dir).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");

    // Login reports the role, and `/auth/me` echoes it.
    let (viewer_token, role) = login(server.api_addr, "auditor", "watch").await;
    assert_eq!(role, "viewer");
    let me: serde_json::Value = client
        .get(format!("{base}/api/auth/me"))
        .bearer_auth(&viewer_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["role"], json!("viewer"));

    // Reads are allowed...
    let resp = client
        .get(format!("{base}/api/status"))
        .bearer_auth(&viewer_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resp = client
        .get(format!("{base}/api/stats"))
        .bearer_auth(&viewer_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let stats: serde_json::Value = resp.json().await.unwrap();
    assert!(stats.get("series").is_some());

    let config: serde_json::Value = client
        .get(format!("{base}/api/config"))
        .bearer_auth(&viewer_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(config["api"]["users"], json!([]));
    assert_eq!(config["log_export"]["url"], "");
    assert_eq!(config["telemetry"]["endpoint"], "");

    // Backups hold password hashes and private keys: admins only.
    let resp = client
        .get(format!("{base}/api/backup"))
        .bearer_auth(&viewer_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // ...but every mutating method is rejected with 403.
    let resp = client
        .post(format!("{base}/api/zones"))
        .bearer_auth(&viewer_token)
        .json(&json!({ "name": "viewer.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let resp = client
        .put(format!("{base}/api/config"))
        .bearer_auth(&viewer_token)
        .json(&json!({ "recursive": { "enabled": false } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let resp = client
        .post(format!("{base}/api/cache/clear"))
        .bearer_auth(&viewer_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    // GETs that make the server reach out are admin-only too: a viewer must
    // not be able to make the server fetch arbitrary URLs.
    for path in [
        "/api/policy/blocklist/sources/validate?url=http://127.0.0.1:1/x",
        "/api/update/preflight",
        // These ask the configured Ollama endpoint or the HA peer.
        "/api/ai/llm",
        "/api/ha",
        "/api/ha/status",
    ] {
        let resp = client
            .get(format!("{base}{path}"))
            .bearer_auth(&viewer_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "viewer reached {path}");
    }
    // ...and reads that hand back a credential or every account's profile. A
    // DNS account's client ID is the device's identity, and the user list
    // names every administrator and their address.
    for path in ["/api/accounts", "/api/users"] {
        let resp = client
            .get(format!("{base}{path}"))
            .bearer_auth(&viewer_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "viewer reached {path}");
    }

    // Admin keeps full access.
    let (admin_token, role) = login(server.api_addr, "admin", "secret").await;
    assert_eq!(role, "admin");
    // The admin is not blocked from the reach-out reads (the AI engine and HA
    // are off here, so the handler answers with its own refusal, not a 403).
    for path in ["/api/ai/llm", "/api/ha", "/api/ha/status"] {
        let resp = client
            .get(format!("{base}{path}"))
            .bearer_auth(&admin_token)
            .send()
            .await
            .unwrap();
        assert_ne!(resp.status(), 403, "admin blocked from {path}");
    }
    let resp = client
        .post(format!("{base}/api/zones"))
        .bearer_auth(&admin_token)
        .json(&json!({ "name": "admin.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);

    // Secrets are redacted in GET /api/config for every authenticated user,
    // the alert webhook URL included.
    let cfg_json: serde_json::Value = client
        .get(format!("{base}/api/config"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        cfg_json["log_export"]["url"],
        "https://example.org/private-export"
    );
    assert_eq!(
        cfg_json["telemetry"]["endpoint"],
        "https://example.org/private-telemetry"
    );
    let users = cfg_json["api"]["users"].as_array().unwrap();
    assert!(users.iter().any(|user| user["username"] == "admin"));
    for u in users {
        assert_eq!(u["password_hash"], json!("[redacted]"), "hash leaked");
    }

    // ...and in the configuration echoed back by a settings update.
    let resp = client
        .put(format!("{base}/api/config"))
        .bearer_auth(&admin_token)
        .json(&json!({ "recursive": { "prefetch_enabled": true } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let echoed: serde_json::Value = resp.json().await.unwrap();
    for u in echoed["api"]["users"].as_array().unwrap() {
        assert_eq!(u["password_hash"], json!("[redacted]"), "hash leaked");
    }

    for path in ["/api/accounts", "/api/users"] {
        let resp = client
            .get(format!("{base}{path}"))
            .bearer_auth(&admin_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "admin blocked from {path}");
    }

    // Status reports the database accounts.
    let status: serde_json::Value = client
        .get(format!("{base}/api/status"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["users_configured"], json!(true));

    shutdown(server).await;
}

#[tokio::test]
async fn stats_endpoint_tracks_served_queries() {
    let dir = tempfile::tempdir().unwrap();
    let zone_db = dir.path().join("daygle-dns.db");
    let mut cfg = base_config(&zone_db);
    cfg.server.port = free_port();
    cfg.api.port = free_port();

    // One authoritative zone + record, in the database the server opens.
    let store = daygle_dns_authoritative::ZoneStore::open(&zone_db.to_string_lossy()).unwrap();
    let catalog = Arc::new(
        daygle_dns_authoritative::AuthorityCatalog::new(
            store,
            daygle_dns_core::config::AuthoritativeSettings::default(),
        )
        .unwrap(),
    );
    let zone = catalog
        .store()
        .create_zone(&ZoneInput {
            name: "stats.test".to_string(),
            ..Default::default()
        })
        .unwrap();
    catalog
        .store()
        .upsert_record(
            &zone.id,
            &RecordInput {
                name: "host".to_string(),
                rtype: "A".to_string(),
                content: "192.0.2.7".to_string(),
                ttl: 300,
                priority: 0,
                disabled: false,
            },
        )
        .unwrap();
    catalog.reload().unwrap();
    drop(catalog);

    let server = spawn(cfg).await;

    // Serve a handful of queries from two "clients".
    for _ in 0..3 {
        udp_query(server.udp_addr.unwrap(), "host.stats.test.", RecordType::A).await;
    }
    udp_query(server.udp_addr.unwrap(), "other.stats.test.", RecordType::A).await;

    let client = reqwest::Client::new();
    let stats: serde_json::Value = client
        .get(api_url(server.api_addr, "/api/stats?window=1h"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let total: u64 = stats["series"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["queries"].as_u64().unwrap_or(0))
        .sum();
    assert!(total >= 4, "expected >= 4 recorded queries, got {total}");
    assert_eq!(stats["series"].as_array().unwrap().len(), 60);

    let top_domains: Vec<&str> = stats["top_domains"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["key"].as_str())
        .collect();
    assert!(
        top_domains.contains(&"host.stats.test"),
        "top domains: {top_domains:?}"
    );
    let top_clients: Vec<&str> = stats["top_clients"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["key"].as_str())
        .collect();
    assert!(
        top_clients.iter().any(|k| k.starts_with("127.0.0.1")),
        "{top_clients:?}"
    );

    shutdown(server).await;
}

#[tokio::test]
async fn doq_query_end_to_end() {
    use quinn::Connection as QuinnConnection;

    let dir = tempfile::tempdir().unwrap();
    // The zone lives in the same database the server will open, so the
    // dispatcher can answer authoritatively (recursion is disabled in the
    // test config; an unknown name would be refused).
    let zone_db = dir.path().join("daygle-dns.db");
    let mut cfg = base_config(&zone_db);
    cfg.dot.enabled = false;
    cfg.doq.enabled = true;
    cfg.doq.listen = "127.0.0.1".to_string();
    cfg.doq.port = 0;
    cfg.doq.server_name = "daygle.test".to_string();
    // Local cert paths inside the temp dir.
    cfg.doq.cert_path = dir.path().join("doq.crt").to_string_lossy().into_owned();
    cfg.doq.key_path = dir.path().join("doq.key").to_string_lossy().into_owned();

    // Authoritative zone with one record.
    let store = daygle_dns_authoritative::ZoneStore::open(&zone_db.to_string_lossy()).unwrap();
    let catalog = Arc::new(
        daygle_dns_authoritative::AuthorityCatalog::new(
            store,
            daygle_dns_core::config::AuthoritativeSettings::default(),
        )
        .unwrap(),
    );
    let zone = catalog
        .store()
        .create_zone(&ZoneInput {
            name: "doq.test".to_string(),
            ..Default::default()
        })
        .unwrap();
    catalog
        .store()
        .upsert_record(
            &zone.id,
            &RecordInput {
                name: "host".to_string(),
                rtype: "A".to_string(),
                content: "192.0.2.10".to_string(),
                ttl: 300,
                priority: 0,
                disabled: false,
            },
        )
        .unwrap();
    catalog.reload().unwrap();
    drop(catalog);

    let server = spawn(cfg).await;
    let doq_addr = server.doq_addr.expect("DoQ should be bound");

    // QUIC client that trusts the generated self-signed certificate by
    // loading it as a root.
    let cert_path = dir.path().join("doq.crt");
    let mut roots = rustls::RootCertStore::empty();
    for cert in
        rustls::pki_types::CertificateDer::<'_>::pem_file_iter(&cert_path).expect("open cert")
    {
        roots.add(cert.expect("parse cert")).expect("add root");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));

    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let conn: QuinnConnection = endpoint
        .connect(doq_addr, "daygle.test")
        .unwrap()
        .await
        .expect("quic connect");

    // RFC 9250 §4.2: one bidirectional stream per query; messages carry a
    // 2-octet length prefix exactly like DNS-over-TCP; §4.2.1: message ID 0.
    let (mut send, mut recv) = conn.open_bi().await.expect("open stream");
    let query = {
        let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(
            Name::from_utf8("host.doq.test.").unwrap(),
            RecordType::A,
        ));
        msg.to_vec().unwrap()
    };
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(&query);
    send.write_all(&framed).await.expect("send query");
    send.finish().unwrap();

    let response = recv.read_to_end(64 * 1024).await.expect("read response");
    assert!(response.len() >= 2, "response must carry a length prefix");
    let (len_bytes, body) = response.split_at(2);
    let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    assert_eq!(len, body.len(), "length prefix must match the message");
    let msg = Message::from_vec(body).expect("decode response");
    assert_eq!(
        msg.metadata.response_code,
        hickory_proto::op::ResponseCode::NoError
    );
    let answer = msg
        .answers
        .first()
        .map(|r| r.data.to_string())
        .expect("answer present");
    assert_eq!(answer, "192.0.2.10");

    // A second query on a new stream over the same connection works.
    let (mut send, mut recv) = conn.open_bi().await.expect("open second stream");
    let query2 = {
        let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(
            Name::from_utf8("host.doq.test.").unwrap(),
            RecordType::AAAA,
        ));
        msg.to_vec().unwrap()
    };
    let mut framed2 = Vec::with_capacity(query2.len() + 2);
    framed2.extend_from_slice(&(query2.len() as u16).to_be_bytes());
    framed2.extend_from_slice(&query2);
    send.write_all(&framed2).await.expect("send query");
    send.finish().unwrap();
    let response2 = recv.read_to_end(64 * 1024).await.expect("read response");
    let (len2, body2) = response2.split_at(2);
    let len2 = u16::from_be_bytes([len2[0], len2[1]]) as usize;
    assert_eq!(len2, body2.len());
    let msg2 = Message::from_vec(body2).unwrap();
    assert_eq!(
        msg2.metadata.response_code,
        hickory_proto::op::ResponseCode::NoError
    );

    shutdown(server).await;
}

#[tokio::test]
async fn gui_cache_headers_allow_updates_without_hard_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_users(&dir, None).await;
    let base = api_url(server.api_addr, "");

    // The HTML shell is served at a stable URL, so it is revalidated on
    // every load: after an update the embedded shell references new hashed
    // bundles, and a browser holding a stale shell would request assets the
    // new binary no longer carries.
    let resp = reqwest::get(format!("{base}/")).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap(),
        "no-cache"
    );
    assert!(resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/html"));

    // The hashed entry bundle the shell references is immutable-cached.
    let shell = resp.text().await.unwrap();
    let scripts: Vec<&str> = shell
        .split("src=\"")
        .skip(1)
        .filter_map(|s| s.split('"').next())
        .collect();
    let src = scripts
        .iter()
        .find(|s| s.starts_with("/assets/"))
        .unwrap_or_else(|| panic!("expected a hashed Vite asset among {scripts:?}"));
    // The early theme script has a stable name, so it is revalidated too.
    let resp = reqwest::get(format!("{base}/theme-init.js")).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-cache");
    let resp = reqwest::get(format!("{base}{src}")).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap(),
        "public, max-age=31536000, immutable"
    );

    shutdown(server).await;
}

#[tokio::test]
async fn update_endpoints_report_state_and_gate_start() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(base_config(&dir.path().join("update.db"))).await;
    let base = api_url(server.api_addr, "");

    // The info endpoint feeds the Update page: version, layout flags, the
    // host-side command, and the last run's state snapshot.
    let info: serde_json::Value = reqwest::get(format!("{base}/api/update"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(info["version"].as_str().unwrap_or("").contains('.'));
    assert!(info["can_update"].is_boolean());
    assert!(info["gates"].is_array());
    assert!(info["has_config_file"].is_boolean());
    assert!(info["has_systemd"].is_boolean());
    assert!(info["update_command"]
        .as_str()
        .unwrap_or("")
        .contains("install.sh"));
    assert!(info["preserves"].is_array());
    assert!(info["state"]["phase"].is_string());

    // The status endpoint is safe to poll while an update runs (or after a
    // restart): it reads the shared state file rather than live state.
    let status: serde_json::Value = reqwest::get(format!("{base}/api/update/status"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(status["version"].is_string());
    assert!(status["state"]["phase"].is_string());
    assert!(status["log"].is_string());

    // Starting an update is refused unless the host is a real install-managed
    // Linux host (systemd unit, /usr/local/bin binary, or /etc config). A
    // test/dep build never qualifies, so expect 409 here.
    if !info["can_update"].as_bool().unwrap_or(false) {
        let resp = reqwest::Client::new()
            .post(format!("{base}/api/update/start"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(body["error"].as_str().unwrap_or("").contains("update"));
    }

    // The manual release check needs the same host evidence; elsewhere it
    // would be a wasted GitHub request, so it is also 409.
    if !info["can_update"].as_bool().unwrap_or(false) {
        let resp = reqwest::Client::new()
            .post(format!("{base}/api/update/check"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(body["error"].as_str().unwrap_or("").contains("self-update"));
    }

    // Cadence metadata for the Update page's check schedule display. The
    // cache age is null until the first successful fetch (which never
    // happens on a non-updatable host: the background warmer and the manual
    // check both decline there).
    assert!(info["checks_enabled"].is_boolean());
    assert!(info["check_interval_secs"].is_u64());
    assert!(info["latest_checked_secs_ago"].is_null());

    shutdown(server).await;
}

#[tokio::test]
async fn redirect_answers_nodata_for_types_the_target_cannot_serve() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(base_config(&dir.path().join("daygle-dns.db"))).await;
    let resp = reqwest::Client::new()
        .post(api_url(server.api_addr, "/api/policy/blocking"))
        .json(&json!({
            "name": "sinkhole",
            "block": ["ads.test"],
            "response": { "kind": "redirect", "address": "0.0.0.0" },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // The created group reports when it was last changed.
    let created: serde_json::Value = resp.json().await.unwrap();
    assert!(
        created["last_modified_at"].is_string(),
        "expected an RFC 3339 last_modified_at: {created}"
    );
    let udp = server.addrs().udp.unwrap();

    let a = udp_query(udp, "ads.test.", RecordType::A).await;
    assert_eq!(a.response_code, hickory_proto::op::ResponseCode::NoError);
    assert_eq!(first_answer(&a).as_deref(), Some("0.0.0.0"));

    // A null sinkhole answers IPv6 with its null address too (::), so
    // IPv6 clients are blocked as plainly as IPv4 ones.
    let aaaa = udp_query(udp, "ads.test.", RecordType::AAAA).await;
    assert_eq!(aaaa.response_code, hickory_proto::op::ResponseCode::NoError);
    assert_eq!(first_answer(&aaaa).as_deref(), Some("::"));

    // The name exists (it redirects), so a type the target cannot serve is
    // NODATA, not NXDOMAIN (which would negatively cache every type).
    let mx = udp_query(udp, "ads.test.", RecordType::MX).await;
    assert_eq!(mx.response_code, hickory_proto::op::ResponseCode::NoError);
    assert!(mx.answers.is_empty());

    shutdown(server).await;
}

#[tokio::test]
async fn display_defaults_and_personal_preferences() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_roles(&dir).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");
    let (admin, _) = login(server.api_addr, "admin", "secret").await;
    let (viewer, _) = login(server.api_addr, "auditor", "watch").await;
    let me = |token: String| {
        let client = client.clone();
        let url = format!("{base}/api/auth/me");
        async move {
            client
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()
        }
    };

    // Out of the box everything follows the viewer's device, and nobody
    // has personal preferences.
    let m = me(viewer.clone()).await;
    assert_eq!(m["display_defaults"]["time_zone"], json!("system"));
    assert_eq!(m["preferences"]["time_zone"], json!(""));

    // The admin sets the server-wide defaults; bad values are rejected.
    let put = |body: serde_json::Value| {
        client
            .put(format!("{base}/api/config"))
            .bearer_auth(&admin)
            .json(&body)
            .send()
    };
    let resp = put(json!({ "display": { "time_zone": "Not A Zone" } }))
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let resp = put(json!({ "display": { "date_format": "yyyy" } }))
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let resp = put(json!({ "display": { "theme": "purple" } }))
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    // The colour theme defaults to light.
    assert_eq!(
        me(viewer.clone()).await["display_defaults"]["theme"],
        json!("light")
    );
    let resp = put(json!({ "display": {
        "time_zone": "Australia/Sydney",
        "date_format": "dmy",
        "time_format": "24h",
        "theme": "system",
    } }))
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);
    let m = me(viewer.clone()).await;
    assert_eq!(
        m["display_defaults"]["time_zone"],
        json!("Australia/Sydney")
    );
    assert_eq!(m["display_defaults"]["date_format"], json!("dmy"));
    assert_eq!(m["display_defaults"]["theme"], json!("system"));

    // A read-only account may set its own preferences (and only those).
    let resp = client
        .put(format!("{base}/api/auth/preferences"))
        .bearer_auth(&viewer)
        .json(&json!({ "time_zone": "UTC", "date_format": "", "time_format": "12h", "theme": "light" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resp = client
        .put(format!("{base}/api/auth/preferences"))
        .bearer_auth(&viewer)
        .json(&json!({ "time_zone": "UTC", "date_format": "nope", "time_format": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let m = me(viewer.clone()).await;
    assert_eq!(m["preferences"]["time_zone"], json!("UTC"));
    assert_eq!(m["preferences"]["date_format"], json!(""));
    assert_eq!(m["preferences"]["time_format"], json!("12h"));
    assert_eq!(m["preferences"]["theme"], json!("light"));
    // Another account's preferences are untouched.
    let m = me(admin.clone()).await;
    assert_eq!(m["preferences"]["time_zone"], json!(""));

    // Without a session there is nothing to save to.
    let resp = client
        .put(format!("{base}/api/auth/preferences"))
        .json(&json!({ "time_zone": "UTC", "date_format": "", "time_format": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    shutdown(server).await;

    // Both survive a restart: the defaults with the DB settings, the
    // preferences with the account.
    let server = spawn_with_roles(&dir).await;
    let (viewer, _) = login(server.api_addr, "auditor", "watch").await;
    let m: serde_json::Value = reqwest::Client::new()
        .get(api_url(server.api_addr, "/api/auth/me"))
        .bearer_auth(viewer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        m["display_defaults"]["time_zone"],
        json!("Australia/Sydney")
    );
    assert_eq!(m["preferences"]["time_format"], json!("12h"));
    assert_eq!(m["preferences"]["theme"], json!("light"));
    assert_eq!(m["display_defaults"]["theme"], json!("system"));
    shutdown(server).await;
}

#[tokio::test]
async fn certificates_report_their_details() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_roles(&dir).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");
    let (admin, _) = login(server.api_addr, "admin", "secret").await;
    let list = || async {
        client
            .get(format!("{base}/api/certificates"))
            .bearer_auth(&admin)
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    };

    // A generated certificate lists who it is for and when it expires.
    let resp = client
        .post(format!("{base}/api/certificates"))
        .bearer_auth(&admin)
        .json(&json!({ "name": "lan", "server_name": "dns.lan.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let certs = list().await;
    let lan = &certs[0];
    assert_eq!(lan["name"], json!("lan"));
    assert_eq!(lan["self_signed"], json!(true));
    // P-384: a self-signed certificate is its own CA, and P-256 CA keys
    // stop being trusted in 2027.
    assert_eq!(lan["key_type"], json!("ECDSA P-384"));
    assert_eq!(lan["p256_ca"], json!(null));
    assert!(lan["names"]
        .as_array()
        .unwrap()
        .contains(&json!("dns.lan.test")));
    let not_after = chrono::DateTime::parse_from_rfc3339(lan["not_after"].as_str().unwrap())
        .expect("not_after is RFC 3339");
    assert!(not_after > chrono::Utc::now());

    // A generated certificate can also name the server's addresses (for
    // Automatic Discovery); something that is not an address is refused.
    let resp = client
        .post(format!("{base}/api/certificates"))
        .bearer_auth(&admin)
        .json(&json!({ "name": "lan-ip", "server_name": "dns.lan.test",
                       "addresses": ["192.168.1.10", " fd00::53 ", ""] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let certs = list().await;
    let lan_ip = certs
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == json!("lan-ip"))
        .unwrap();
    let names = lan_ip["names"].as_array().unwrap();
    assert!(names.contains(&json!("192.168.1.10")), "{names:?}");
    assert!(names.contains(&json!("fd00::53")), "{names:?}");
    let resp = client
        .post(format!("{base}/api/certificates"))
        .bearer_auth(&admin)
        .json(&json!({ "name": "bad-ip", "server_name": "dns.lan.test",
                       "addresses": ["not-an-ip"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let resp = client
        .delete(format!("{base}/api/certificates/lan-ip"))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    // Uploading under the same name replaces it (how a renewal is applied).
    let (cert_pem, key_pem) = daygle_dns_dot::generate_self_signed_pem("dns2.lan.test").unwrap();
    let resp = client
        .post(format!("{base}/api/certificates"))
        .bearer_auth(&admin)
        .json(&json!({ "name": "lan", "cert_pem": cert_pem, "key_pem": key_pem }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let certs = list().await;
    assert_eq!(certs.as_array().unwrap().len(), 1);
    assert!(certs[0]["names"]
        .as_array()
        .unwrap()
        .contains(&json!("dns2.lan.test")));

    // An older self-signed P-256 certificate is flagged: it is its own
    // P-256 certificate authority.
    let old_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["old.lan.test".to_string()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "old.lan.test");
    let old_pem = params.self_signed(&old_key).unwrap().pem();
    let resp = client
        .post(format!("{base}/api/certificates"))
        .bearer_auth(&admin)
        .json(&json!({ "name": "old", "cert_pem": old_pem, "key_pem": old_key.serialize_pem() }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let certs = list().await;
    let old = certs
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == json!("old"))
        .unwrap();
    assert_eq!(old["key_type"], json!("ECDSA P-256"));
    assert_eq!(old["p256_ca"], json!("old.lan.test"));
    let resp = client
        .delete(format!("{base}/api/certificates/old"))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    // A key that does not belong to the certificate is refused.
    let (_, other_key) = daygle_dns_dot::generate_self_signed_pem("other.test").unwrap();
    let resp = client
        .post(format!("{base}/api/certificates"))
        .bearer_auth(&admin)
        .json(&json!({ "name": "bad", "cert_pem": cert_pem, "key_pem": other_key }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    let resp = client
        .delete(format!("{base}/api/certificates/lan"))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert_eq!(list().await, json!([]));

    shutdown(server).await;
}

#[tokio::test]
async fn new_zones_use_the_default_admin_mailbox() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_roles(&dir).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");
    let (admin, _) = login(server.api_addr, "admin", "secret").await;
    let put = |body: serde_json::Value| {
        client
            .put(format!("{base}/api/config"))
            .bearer_auth(&admin)
            .json(&body)
            .send()
    };
    let (client2, base2, admin2) = (client.clone(), base.clone(), admin.clone());
    let create = move |body: serde_json::Value| {
        let (client, base, admin) = (client2.clone(), base2.clone(), admin2.clone());
        async move {
            let resp = client
                .post(format!("{}/api/zones", base))
                .bearer_auth(admin)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 201);
            resp.json::<serde_json::Value>().await.unwrap()
        }
    };

    // Set in Settings (the trailing dot is added).
    let resp =
        put(json!({ "authoritative": { "default_admin_mailbox": "hostmaster.example.net" } }))
            .await
            .unwrap();
    assert_eq!(resp.status(), 200);
    let zone = create(json!({ "name": "one.test" })).await;
    assert_eq!(zone["admin_mailbox"], json!("hostmaster.example.net."));

    // An explicit mailbox still wins.
    let zone = create(json!({ "name": "two.test", "admin_mailbox": "dns.two.test." })).await;
    assert_eq!(zone["admin_mailbox"], json!("dns.two.test."));

    // Cleared: back to the per-zone admin.<zone>. fallback.
    let resp = put(json!({ "authoritative": { "default_admin_mailbox": "" } }))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let zone = create(json!({ "name": "three.test" })).await;
    assert_eq!(zone["admin_mailbox"], json!("admin.three.test."));

    shutdown(server).await;
}

#[tokio::test]
async fn new_zones_default_to_this_server_and_the_first_admin() {
    use hickory_proto::rr::{RData, RecordType};

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    cfg.api.port = free_port();
    cfg.api.auth_required = true;
    let server = bind_with_config(cfg, None).await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");

    // First-run setup with an email address.
    let resp = client
        .post(format!("{base}/api/auth/setup"))
        .json(&json!({
            "username": "glen",
            "password": "correct horse",
            "email": "Glen.Day@example.com",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let token = resp.json::<serde_json::Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // Nothing set in Settings: the mailbox comes from that admin, and the
    // nameserver from this machine's host name (when it can be read).
    let defaults: serde_json::Value = client
        .get(format!("{base}/api/zones/defaults"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(defaults["admin_mailbox"], json!("glen\\.day.example.com."));
    assert_eq!(defaults["admin_email"], json!("Glen.Day@example.com"));
    assert_eq!(defaults["admin_mailbox_source"], json!("admin_email"));
    let detected = daygle_dns_core::config::detect_server_name();
    assert_eq!(defaults["primary_ns"], json!(detected));
    assert_eq!(defaults["server_name"], json!(detected));
    assert_eq!(defaults["first_admin_email"], json!("Glen.Day@example.com"));

    let zone: serde_json::Value = client
        .post(format!("{base}/api/zones"))
        .bearer_auth(&token)
        .json(&json!({ "name": "home.test" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(zone["admin_mailbox"], json!("glen\\.day.example.com."));

    // The escaped mailbox is served as a valid SOA.
    server.catalog.reload().unwrap();
    let udp = server.udp_addr.expect("UDP is enabled");
    let reply = udp_query(udp, "home.test.", RecordType::SOA).await;
    let soa = reply
        .answers
        .iter()
        .find_map(|r| match &r.data {
            RData::SOA(soa) => Some(soa.clone()),
            _ => None,
        })
        .expect("SOA answer");
    assert_eq!(soa.rname.to_string(), "glen\\.day.example.com.");

    // Settings take an email address too, and override both defaults.
    let resp = client
        .put(format!("{base}/api/config"))
        .bearer_auth(&token)
        .json(&json!({ "authoritative": {
            "default_admin_mailbox": "dns-admin@example.net",
            "default_primary_ns": "ns.example.net",
        } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resp = client
        .put(format!("{base}/api/config"))
        .bearer_auth(&token)
        .json(&json!({ "authoritative": { "default_admin_mailbox": "not an address" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let zone: serde_json::Value = client
        .post(format!("{base}/api/zones"))
        .bearer_auth(&token)
        .json(&json!({ "name": "work.test" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(zone["admin_mailbox"], json!("dns-admin.example.net."));
    assert_eq!(zone["primary_ns"], json!("ns.example.net."));

    // An explicit email on the zone is converted as well.
    let zone: serde_json::Value = client
        .post(format!("{base}/api/zones"))
        .bearer_auth(&token)
        .json(&json!({ "name": "lab.test", "admin_mailbox": "lab@example.org" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(zone["admin_mailbox"], json!("lab.example.org."));

    shutdown(server).await;
}

/// Hidden table columns are kept per account, and read-only accounts may
/// keep their own.
#[tokio::test]
async fn hidden_columns_are_kept_per_account() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_roles(&dir).await;
    let client = reqwest::Client::new();
    let (viewer, _) = login(server.api_addr, "auditor", "watch").await;
    let (admin, _) = login(server.api_addr, "admin", "secret").await;
    let put = |token: &str, body: serde_json::Value| {
        client
            .put(api_url(server.api_addr, "/api/auth/columns"))
            .bearer_auth(token)
            .json(&body)
            .send()
    };
    let get = |token: &str| {
        client
            .get(api_url(server.api_addr, "/api/auth/columns"))
            .bearer_auth(token)
            .send()
    };

    let resp = put(
        &viewer,
        json!({ "table": "query-log", "hidden": ["took", "protocol", "took"] }),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = get(&viewer).await.unwrap().json().await.unwrap();
    assert_eq!(body["columns"]["query-log"], json!(["protocol", "took"]));
    // Each account has its own.
    let body: serde_json::Value = get(&admin).await.unwrap().json().await.unwrap();
    assert_eq!(body["columns"], json!({}));

    // Showing every column again forgets the table.
    put(&viewer, json!({ "table": "query-log", "hidden": [] }))
        .await
        .unwrap();
    let body: serde_json::Value = get(&viewer).await.unwrap().json().await.unwrap();
    assert_eq!(body["columns"], json!({}));

    // Bad names are refused, and signing in is required.
    let resp = put(&admin, json!({ "table": "Query Log", "hidden": [] }))
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let resp = client
        .get(api_url(server.api_addr, "/api/auth/columns"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    shutdown(server).await;
}

/// The settings added to the console (Client Timeout, nameserver timeout,
/// prefetch window, root hints, TCP idle timeout, DNS cookies, DoQ idle
/// timeout, query rate limiting and DNSSEC timing) are accepted, checked,
/// published and kept across a restart.
#[tokio::test]
async fn newly_exposed_settings_apply_and_persist() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("daygle-dns.toml");
    std::fs::write(
        &cfg_path,
        DaygleConfig::default().to_toml().expect("serialize"),
    )
    .unwrap();
    let server = spawn_with_users(&dir, Some(cfg_path.clone())).await;
    let client = reqwest::Client::new();
    let (token, _) = login(server.api_addr, "admin", "secret").await;

    // Out of range is refused.
    for bad in [
        json!({ "server": { "client_timeout_ms": 500 } }),
        json!({ "server": { "tcp_timeout_ms": 0 } }),
        json!({ "recursive": { "timeout_secs": 0 } }),
        json!({ "recursive": { "prefetch_window_secs": 0 } }),
        json!({ "rate_limit": { "enabled": true, "client_max_queries": 0 } }),
        json!({ "authoritative": { "dnssec_maintenance_secs": 10 } }),
    ] {
        let resp = client
            .put(api_url(server.api_addr, "/api/config"))
            .bearer_auth(&token)
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{bad} was accepted");
    }

    let resp = client
        .put(api_url(server.api_addr, "/api/config"))
        .bearer_auth(&token)
        .json(&json!({
            "server": { "client_timeout_ms": 3500, "tcp_timeout_ms": 7000, "dns_cookies": false },
            "recursive": {
                "timeout_secs": 4,
                "prefetch_window_secs": 120,
                "root_hints": ["198.41.0.4"],
            },
            "doq": { "idle_timeout_secs": 900 },
            "rate_limit": {
                "enabled": true,
                "client_max_queries": 500,
                "client_window_secs": 2,
                "domain_max_queries": 800,
                "domain_window_secs": 3,
                "exempt_loopback": true,
                "client_ipv6_prefix": 56,
            },
            "authoritative": {
                "dnssec_enabled": true,
                "dnssec_sig_validity_days": 21,
                "dnssec_rollover_days": 60,
                "dnssec_rollover_overlap_days": 10,
                "dnssec_rollover_retire_days": 5,
                "dnssec_maintenance_secs": 1800,
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());

    let check = |cfg: &serde_json::Value| {
        assert_eq!(cfg["server"]["client_timeout_ms"], json!(3500));
        assert_eq!(cfg["server"]["tcp_timeout_ms"], json!(7000));
        assert_eq!(cfg["server"]["dns_cookies"], json!(false));
        assert_eq!(cfg["recursive"]["timeout_secs"], json!(4));
        assert_eq!(cfg["recursive"]["prefetch_window_secs"], json!(120));
        assert_eq!(cfg["recursive"]["root_hints"], json!(["198.41.0.4"]));
        assert_eq!(cfg["doq"]["idle_timeout_secs"], json!(900));
        assert_eq!(cfg["rate_limit"]["enabled"], json!(true));
        assert_eq!(cfg["rate_limit"]["client_max_queries"], json!(500));
        assert_eq!(cfg["rate_limit"]["client_ipv6_prefix"], json!(56));
        assert_eq!(cfg["authoritative"]["dnssec_sig_validity_days"], json!(21));
        assert_eq!(cfg["authoritative"]["dnssec_rollover_days"], json!(60));
        assert_eq!(cfg["authoritative"]["dnssec_maintenance_secs"], json!(1800));
    };
    let get = |addr, token: String| async move {
        reqwest::Client::new()
            .get(api_url(addr, "/api/config"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    };
    check(&get(server.api_addr, token.clone()).await);
    shutdown(server).await;

    // Restart: the database overlay brings them back.
    let server = spawn_with_users(&dir, Some(cfg_path.clone())).await;
    let (token, _) = login(server.api_addr, "admin", "secret").await;
    check(&get(server.api_addr, token).await);
    shutdown(server).await;
}

/// A zone id is an id, not a filter: an unknown one must answer `404` on the
/// record list and the DNSSEC routes, not an empty list, a silent `204`, or a
/// server error from the foreign key on the key insert.
#[tokio::test]
async fn an_unknown_zone_id_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_with_users_and_dnssec(&dir).await;
    let (token, _) = login(server.api_addr, "admin", "secret").await;
    let client = reqwest::Client::new();
    let base = api_url(server.api_addr, "");

    let resp = client
        .get(format!("{base}/api/zones/no-such-zone/records"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404, "an unknown zone listed as empty");
    for path in [
        "/api/zones/no-such-zone/sign",
        "/api/zones/no-such-zone/unsign",
    ] {
        let resp = client
            .post(format!("{base}{path}"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{path} on an unknown zone");
    }

    // A real zone still answers on all three routes, so the check is not
    // wider than it should be.
    let created = client
        .post(format!("{base}/api/zones"))
        .bearer_auth(&token)
        .json(&json!({ "name": "known.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201);
    let zones: Vec<serde_json::Value> = client
        .get(format!("{base}/api/zones"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = zones
        .iter()
        .find(|zone| zone["name"] == "known.test")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let resp = client
        .get(format!("{base}/api/zones/{id}/records"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "a real zone listed as missing");
    for path in ["sign", "unsign"] {
        let resp = client
            .post(format!("{base}/api/zones/{id}/{path}"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        assert_eq!(
            status,
            204,
            "{path} on a real zone: {}",
            resp.text().await.unwrap_or_default()
        );
    }

    shutdown(server).await;
}
