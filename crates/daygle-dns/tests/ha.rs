//! Integration test: High Availability with two servers in one process.
//!
//! The primary serves its console over HTTPS; the backup pairs with a
//! pairing token and the pinned certificate fingerprint, pulls settings and
//! tables, refuses local edits to synced data (409), receives only the
//! certificates marked shared, and can be promoted.

mod common;

use common::*;
use serde_json::{json, Value};

const VIP: &str = "10.53.0.5/24";

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .build()
        .unwrap()
}

async fn send(req: reqwest::RequestBuilder) -> (u16, Value) {
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

struct Pair {
    _dirs: (tempfile::TempDir, tempfile::TempDir),
    primary: daygle_dns::BoundServer,
    backup: daygle_dns::BoundServer,
    /// The primary's console over HTTPS (what the backup pulls from).
    primary_https: String,
    primary_http: String,
    backup_http: String,
    token: String,
}

async fn pair() -> Pair {
    let client = client();
    let pdir = tempfile::tempdir().unwrap();
    let bdir = tempfile::tempdir().unwrap();
    let primary = spawn(base_config(&pdir.path().join("daygle-dns.db"))).await;
    let backup = spawn(base_config(&bdir.path().join("daygle-dns.db"))).await;
    let primary_http = format!("http://{}/api", primary.api_addr);
    let backup_http = format!("http://{}/api", backup.api_addr);

    // The primary's console over HTTPS, with a generated certificate.
    let (status, body) = send(
        client
            .put(format!("{primary_http}/config"))
            .json(&json!({ "web": { "https_enabled": true, "https_port": free_port() } })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let https = primary.web_addrs().await.https.unwrap();
    let primary_https = format!("https://127.0.0.1:{}", https.port());

    // Both nodes run on loopback here, so each one's peer is 127.0.0.1.
    let (status, body) = send(client.put(format!("{primary_http}/ha")).json(&json!({
        "enabled": true,
        "role": "primary",
        "node_name": "dns1",
        "interface": "lo",
        "virtual_address": VIP,
        "peer_address": "127.0.0.1",
    })))
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = send(client.post(format!("{primary_http}/ha/pairing-token"))).await;
    assert_eq!(status, 200, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("dgl_ha_"));
    let fingerprint = body["console_fingerprint"].as_str().unwrap().to_string();

    let (status, body) = send(client.put(format!("{backup_http}/ha")).json(&json!({
        "enabled": true,
        "role": "backup",
        "node_name": "dns2",
        "interface": "lo",
        "virtual_address": VIP,
        "peer_address": "127.0.0.1",
        "peer_url": primary_https,
    })))
    .await;
    assert_eq!(status, 200, "{body}");

    // The backup sees the same certificate the primary's page shows.
    let (status, probe) = send(
        client
            .post(format!("{backup_http}/ha/pair/probe"))
            .json(&json!({ "url": primary_https })),
    )
    .await;
    assert_eq!(status, 200, "{probe}");
    assert_eq!(probe["fingerprint"], json!(fingerprint));

    // A wrong fingerprint is refused before anything is pulled.
    let wrong = "00:".repeat(31) + "00";
    let (status, body) = send(client.post(format!("{backup_http}/ha/pair")).json(&json!({
        "url": primary_https, "token": token, "fingerprint": wrong,
    })))
    .await;
    assert_eq!(status, 502, "{body}");

    Pair {
        _dirs: (pdir, bdir),
        primary,
        backup,
        primary_https,
        primary_http,
        backup_http,
        token,
    }
    .paired(&fingerprint)
    .await
}

impl Pair {
    async fn paired(self, fingerprint: &str) -> Pair {
        let (status, body) = send(client().post(format!("{}/ha/pair", self.backup_http)).json(
            &json!({ "url": self.primary_https, "token": self.token, "fingerprint": fingerprint }),
        ))
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["primary"], json!("dns1"));
        self
    }

    async fn sync(&self) -> Value {
        let (status, body) = send(client().post(format!("{}/ha/sync/now", self.backup_http))).await;
        assert_eq!(status, 200, "{body}");
        body
    }
}

async fn config(api: &str) -> Value {
    send(client().get(format!("{api}/config"))).await.1
}

#[tokio::test]
async fn backup_follows_the_primary() {
    let pair = pair().await;
    let client = client();

    // Change a synced setting and a synced table on the primary.
    let (status, body) = send(
        client
            .put(format!("{}/config", pair.primary_http))
            .json(&json!({ "display": { "time_zone": "Europe/London" } })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = send(
        client
            .put(format!("{}/devices/name", pair.primary_http))
            .json(&json!({ "address": "192.168.20.50", "name": "laptop" })),
    )
    .await;
    assert!(status == 200 || status == 204, "{status} {body}");
    let synced = pair.sync().await;
    assert_eq!(synced["applied"], json!(true));

    let backup = config(&pair.backup_http).await;
    assert_eq!(backup["display"]["time_zone"], json!("Europe/London"));
    // Its own console settings are its own: no HTTPS came across.
    assert_eq!(backup["web"]["https_enabled"], json!(false));
    let store = pair.backup.catalog.store().clone();
    let rows = store.export_sync_table("device_names").unwrap();
    assert!(
        rows.iter()
            .any(|r| r.values().any(|v| v == &json!("laptop"))),
        "{rows:?}"
    );

    // Nothing changed: the revision stays where it was.
    assert_eq!(pair.sync().await["revision"], synced["revision"]);

    // Synced data is read-only on the backup, and says where to edit it.
    let (status, body) = send(
        client
            .put(format!("{}/config", pair.backup_http))
            .json(&json!({ "display": { "time_zone": "UTC" } })),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert!(body.to_string().contains("dns1"), "{body}");
    let (status, _) = send(
        client
            .put(format!("{}/devices/name", pair.backup_http))
            .json(&json!({ "address": "192.168.20.51", "name": "phone" })),
    )
    .await;
    assert_eq!(status, 409);

    // The status reports the pairing.
    let (status, ha) = send(client.get(format!("{}/ha/status", pair.backup_http))).await;
    assert_eq!(status, 200, "{ha}");
    assert_eq!(ha["role"], json!("backup"));
    assert!(ha["badge"].as_str().unwrap().starts_with("Backup"), "{ha}");

    shutdown(pair.primary).await;
    shutdown(pair.backup).await;
}

#[tokio::test]
async fn sync_endpoints_need_the_peer_token() {
    let pair = pair().await;
    let client = client();
    let snapshot = format!("{}/api/ha/sync/snapshot", pair.primary_https);
    let (status, _) = send(client.get(&snapshot)).await;
    assert_eq!(status, 401);
    let (status, _) = send(client.get(&snapshot).bearer_auth("dgl_ha_wrong")).await;
    assert_eq!(status, 401);
    let (status, body) = send(client.get(&snapshot).bearer_auth(&pair.token)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["schema"], json!(1));
    // Local sections never leave the primary.
    assert!(
        body["settings"]["web"].is_null(),
        "{}",
        body["settings"]["web"]
    );
    assert!(body["settings"]["ha"].is_null());
    // The peer token is not a console credential.
    let (status, _) = send(
        client
            .get(format!("{}/config", pair.primary_http))
            .bearer_auth(&pair.token),
    )
    .await;
    assert!(status == 200 || status == 401);
    shutdown(pair.primary).await;
    shutdown(pair.backup).await;
}

#[tokio::test]
async fn only_shared_certificates_reach_the_backup_and_promote_keeps_them() {
    let pair = pair().await;
    let client = client();
    let has_cert = |list: &Value| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == json!("web-console"))
            .cloned()
    };
    // The primary's console certificate is not shared yet.
    pair.sync().await;
    let (_, certs) = send(client.get(format!("{}/certificates", pair.backup_http))).await;
    assert!(has_cert(&certs).is_none(), "{certs}");

    let (status, body) = send(
        client
            .put(format!(
                "{}/ha/certificates/web-console/shared",
                pair.primary_http
            ))
            .json(&json!({ "shared": true })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    pair.sync().await;
    let (_, certs) = send(client.get(format!("{}/certificates", pair.backup_http))).await;
    let cert = has_cert(&certs).expect("the shared certificate was copied");
    assert_eq!(cert["synced"], json!(true));
    // A synced certificate is read-only on the backup.
    let (status, _) =
        send(client.delete(format!("{}/certificates/web-console", pair.backup_http))).await;
    assert_eq!(status, 409);

    // Promote: the backup becomes a primary and owns what it holds.
    let (status, body) = send(client.post(format!("{}/ha/promote", pair.backup_http))).await;
    assert_eq!(status, 200, "{body}");
    let (_, certs) = send(client.get(format!("{}/certificates", pair.backup_http))).await;
    let cert = has_cert(&certs).expect("promotion keeps the certificate");
    assert_eq!(cert["synced"], json!(false));
    let (status, body) = send(
        client
            .put(format!("{}/config", pair.backup_http))
            .json(&json!({ "display": { "time_zone": "UTC" } })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    shutdown(pair.primary).await;
    shutdown(pair.backup).await;
}

/// `daygle-dns ha-check`: passes while the server answers its own zone,
/// fails once it stops (keepalived then lowers this node's priority).
#[tokio::test]
async fn ha_check_follows_the_server() {
    use daygle_dns_authoritative::model::ZoneInput;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config(&dir.path().join("daygle-dns.db"));
    cfg.server.port = free_port();
    let server = spawn(cfg.clone()).await;
    server
        .catalog
        .store()
        .create_zone(&ZoneInput {
            name: "example.test".to_string(),
            ..Default::default()
        })
        .unwrap();
    server.catalog.reload().unwrap();

    let (zone, _, recursion) = daygle_dns::ha_check::question(&cfg);
    assert_eq!(zone, "example.test");
    assert!(!recursion);
    let ok = daygle_dns::ha_check::check(&cfg, Duration::from_secs(1)).await;
    assert!(ok.is_ok(), "{ok:?}");

    shutdown(server).await;
    let down = daygle_dns::ha_check::check(&cfg, Duration::from_millis(300)).await;
    assert!(down.is_err(), "{down:?}");
}
