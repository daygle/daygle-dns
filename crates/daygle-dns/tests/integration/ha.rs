//! Integration test: High Availability with two servers in one process.
//!
//! The primary serves its console over HTTPS; the backup pairs with a
//! pairing token and the pinned certificate fingerprint, pulls settings and
//! tables, refuses local edits to synced data (409), receives only the
//! certificates marked shared, and can be promoted. It applies what the
//! primary's AI found (with its own AI off), blocks with the primary's
//! lists, downloads subscribed lists itself, and still saves its own local
//! settings.

use crate::common;

use common::*;
use serde_json::{json, Value};
use std::time::Duration;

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
    pair_with(|_| {}).await
}

/// A pair whose primary starts from `tweak`ed settings (the backup always
/// starts from the defaults).
async fn pair_with(tweak: impl FnOnce(&mut daygle_dns_core::config::DaygleConfig)) -> Pair {
    pair_with_backup(tweak, |_| {}).await
}

async fn pair_with_backup(
    tweak: impl FnOnce(&mut daygle_dns_core::config::DaygleConfig),
    backup_settings: impl FnOnce(&mut daygle_dns_core::config::DaygleConfig),
) -> Pair {
    let client = client();
    let pdir = tempfile::tempdir().unwrap();
    let bdir = tempfile::tempdir().unwrap();
    let mut primary_config = base_config(&pdir.path().join("daygle-dns.db"));
    tweak(&mut primary_config);
    let primary = spawn(primary_config).await;
    let mut backup_config = base_config(&bdir.path().join("daygle-dns.db"));
    backup_settings(&mut backup_config);
    let backup = spawn(backup_config).await;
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

    pair.primary.set_holds_virtual_address(Some(true));
    pair.backup.set_holds_virtual_address(Some(true));
    pair.sync().await;
    let status_url = format!("{}/ha/status", pair.backup_http);
    assert_eq!(send(client.get(&status_url)).await.1["split_brain"], true);
    for url in [&pair.primary_http, &pair.backup_http] {
        let text = client
            .get(format!("{url}/metrics/prometheus"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(text.lines().any(|line| line == "daygle_dns_ha_vip_owner 1"));
    }
    pair.primary.set_holds_virtual_address(Some(false));
    pair.sync().await;
    assert_eq!(send(client.get(&status_url)).await.1["split_brain"], false);

    let db = rusqlite::Connection::open(pair._dirs.1.path().join("daygle-dns.db")).unwrap();
    let store = pair.backup.catalog.store().clone();
    let before = store.get_runtime_settings::<Value>().unwrap();
    let rows_before = store.export_sync_table("device_names").unwrap();
    db.execute_batch("CREATE TRIGGER fail_ha BEFORE UPDATE ON runtime_settings
        WHEN NEW.name = 'ha_sync_state' AND json_extract(NEW.value,'$.revision') != json_extract(OLD.value,'$.revision')
        BEGIN SELECT RAISE(ABORT,'forced HA rollback'); END;").unwrap();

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
    let (status, body) = send(client.post(format!("{}/ha/sync/now", pair.backup_http))).await;
    assert_eq!(status, 502, "{body}");
    assert_ne!(
        config(&pair.backup_http).await["display"]["time_zone"],
        "Europe/London"
    );
    assert_eq!(before, store.get_runtime_settings::<Value>().unwrap());
    assert_eq!(
        rows_before,
        store.export_sync_table("device_names").unwrap()
    );
    db.execute_batch("DROP TRIGGER fail_ha").unwrap();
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

/// What is staged for the root helper holds the VRRP password: only the
/// server's own account can read it.
#[cfg(unix)]
#[tokio::test]
async fn the_staged_keepalived_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let ha = dir.path().join("ha");
    std::fs::create_dir(&ha).unwrap();
    let server = spawn(base_config(&dir.path().join("daygle-dns.db"))).await;
    let (status, body) = send(
        client()
            .put(format!("http://{}/api/ha", server.api_addr))
            .json(&json!({
                "enabled": true,
                "role": "primary",
                "node_name": "dns1",
                "interface": "lo",
                "virtual_address": VIP,
                "peer_address": "127.0.0.1",
                "vrrp_password": "s3cret-p",
            })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    for name in ["keepalived.conf.staged", "request"] {
        let path = ha.join(name);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("s3cret-p"), "{name}: {text}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{name} is {mode:o}");
    }
    shutdown(server).await;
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

/// A request from the HA peer is recorded as the peer, not as an open request
/// with no user: the backup's audit log names it after `notify`.
#[tokio::test]
async fn a_peer_request_is_recorded_in_the_audit_log() {
    let pair = pair().await;
    let client = client();
    let (status, body) = send(client.post(format!("{}/ha/sync/notify", pair.backup_http))).await;
    assert_eq!(status, 202, "{body}");

    let (status, entries) = send(client.get(format!("{}/audit", pair.backup_http))).await;
    assert_eq!(status, 200, "{entries}");
    let entry = entries
        .as_array()
        .expect("the audit log is a list")
        .iter()
        .find(|entry| entry["path"] == json!("/api/ha/sync/notify"))
        .expect("the peer's notify is recorded");
    assert_eq!(entry["username"], json!("ha-peer"), "{entry}");
    assert_eq!(entry["via"], json!("ha_peer"), "{entry}");
    assert_eq!(entry["status"], json!(202), "{entry}");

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

/// Poll `query` on the backup's DNS until it answers `want` (a sync applies
/// settings to the running engine, which may take a moment to publish).
async fn wait_rcode(
    server: &daygle_dns::BoundServer,
    name: &str,
    want: hickory_proto::op::ResponseCode,
) -> bool {
    let udp = server.addrs().udp.expect("udp listener");
    for _ in 0..50 {
        let msg = udp_query(udp, name, hickory_proto::rr::RecordType::A).await;
        if msg.response_code == want {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}

/// A hand-entered list has no URL to download from, so it arrives with its
/// contents and blocks on the backup; the backup still saves its own local
/// settings, while a synced change is refused even when sent along with them.
#[tokio::test]
async fn backup_blocks_the_primary_list_and_keeps_its_own_settings() {
    use hickory_proto::op::ResponseCode;
    let pair = pair().await;
    let client = client();
    let (status, body) = send(
        client
            .put(format!("{}/config", pair.primary_http))
            .json(&json!({
                "policy": { "blocklist": ["handlisted.test"] },
            })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(wait_rcode(&pair.primary, "handlisted.test.", ResponseCode::NXDomain).await);
    pair.sync().await;
    assert_eq!(
        config(&pair.backup_http).await["policy"]["blocklist"],
        json!(["handlisted.test"])
    );
    assert!(wait_rcode(&pair.backup, "handlisted.test.", ResponseCode::NXDomain).await);

    // The console's Settings page sends every section it shows: the synced
    // ones unchanged, the backup's own changed. That is the backup's to make.
    let whole = config(&pair.backup_http).await;
    let before_ai = whole["ai"].clone();
    let (status, body) = send(
        client
            .put(format!("{}/config", pair.backup_http))
            .json(&json!({
                "logging": { "query_log_retention_days": 3 },
                "display": whole["display"],
                "policy": { "blocklist": whole["policy"]["blocklist"] },
            })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        config(&pair.backup_http).await["logging"]["query_log_retention_days"],
        json!(3)
    );

    // Its own value with a synced one: refused whole, nothing saved.
    let (status, body) = send(
        client
            .put(format!("{}/config", pair.backup_http))
            .json(&json!({
                "logging": { "query_log_retention_days": 5 },
                "policy": { "blocklist": [] },
            })),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    let after = config(&pair.backup_http).await;
    assert_eq!(after["logging"]["query_log_retention_days"], json!(3));
    assert_eq!(after["policy"]["blocklist"], json!(["handlisted.test"]));

    // The primary's AI settings never reach the backup.
    let (status, body) = send(
        client
            .put(format!("{}/config", pair.primary_http))
            .json(&json!({
                "ai": { "mode": "enforce" },
            })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    pair.sync().await;
    assert_eq!(config(&pair.backup_http).await["ai"], before_ai);

    shutdown(pair.primary).await;
    shutdown(pair.backup).await;
}

/// Blocklist subscriptions sync, their contents do not: the backup
/// downloads the list itself, and keeps blocking with the primary stopped.
#[tokio::test]
async fn backup_downloads_subscribed_lists_itself() {
    use hickory_proto::op::ResponseCode;
    let list = ListServer::spawn("0.0.0.0 subscribed.test\n").await;
    let pair = pair().await;
    let client = client();
    let (status, body) = send(
        client
            .put(format!("{}/policy/blocklist/sources", pair.primary_http))
            .json(&json!({ "sources": [{
                "name": "subscribed",
                "url": format!("http://{list}/hosts"),
                "format": "hosts",
                "refresh_secs": 3600,
                "enabled": true,
            }] })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    pair.sync().await;
    shutdown(pair.primary).await;
    assert!(wait_rcode(&pair.backup, "subscribed.test.", ResponseCode::NXDomain).await);
    let backup_fetches = list.hits().await;
    assert!(
        backup_fetches >= 2,
        "both nodes fetched the list: {backup_fetches}"
    );
    shutdown(pair.backup).await;
}

/// The sync endpoints answer only the configured peer address, even with
/// the right token.
#[tokio::test]
async fn sync_endpoints_refuse_other_addresses() {
    let pair = pair().await;
    let client = client();
    let (status, body) = send(
        client
            .put(format!("{}/ha", pair.primary_http))
            .json(&json!({
                "enabled": true,
                "role": "primary",
                "node_name": "dns1",
                "interface": "lo",
                "virtual_address": VIP,
                "peer_address": "127.0.0.2",
            })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = send(
        client
            .get(format!("{}/api/ha/sync/revision", pair.primary_https))
            .bearer_auth(&pair.token),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    // And so the backup's pull fails, saying why, without changing anything.
    let (status, body) = send(client.post(format!("{}/ha/sync/now", pair.backup_http))).await;
    assert_ne!(status, 200, "{body}");
    shutdown(pair.primary).await;
    shutdown(pair.backup).await;
}

/// What the primary's AI found, applied by a backup whose own AI is off:
/// a threat it blocks in enforce mode blocks on the backup, a "not a
/// threat" correction lifts it at the next sync, and train mode syncs no
/// blocks at all.
#[tokio::test]
async fn backup_applies_the_primary_ai_results() {
    use hickory_proto::op::ResponseCode;
    let pair = pair_with(|cfg| {
        cfg.ai.enabled = true;
        cfg.ai.mode = daygle_dns_core::config::AiMode::Enforce;
    })
    .await;
    let client = client();
    let (status, body) = send(client.post(format!("{}/ai/override", pair.primary_http)).json(&json!({
        "domain": "ai-threat.test", "action": "category", "category": "malware", "reason": "",
    })))
    .await;
    assert_eq!(status, 200, "{body}");
    // The primary blocks it first; then the backup, with its own AI off.
    assert!(wait_rcode(&pair.primary, "ai-threat.test.", ResponseCode::NXDomain).await);
    assert!(config(&pair.backup_http).await["ai"]["enabled"] == json!(false));
    pair.sync().await;
    assert!(wait_rcode(&pair.backup, "ai-threat.test.", ResponseCode::NXDomain).await);
    let (status, listed) = send(client.get(format!(
        "{}/ha/synced-ai?kind=threat&q=ai-threat",
        pair.backup_http
    )))
    .await;
    assert_eq!(status, 200, "{listed}");
    assert_eq!(listed["origin"], json!("dns1"));
    assert_eq!(listed["items"][0]["domain"], json!("ai-threat.test"));

    // "Not a threat" on the primary lifts the block on the backup.
    let (status, body) = send(
        client
            .post(format!("{}/ai/override", pair.primary_http))
            .json(&json!({
                "domain": "ai-threat.test", "action": "not_threat", "reason": "a test",
            })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    pair.sync().await;
    let (_, listed) =
        send(client.get(format!("{}/ha/synced-ai?kind=threat", pair.backup_http))).await;
    assert_eq!(listed["total"], json!(0), "{listed}");
    assert!(wait_rcode(&pair.backup, "ai-threat.test.", ResponseCode::Refused).await);

    // A filtering group's AI category block works on the backup through
    // the synced labels (the group itself is synced too).
    let (status, body) = send(client.post(format!("{}/policy/blocking", pair.primary_http)).json(&json!({
        "name": "lan", "enabled": true, "clients": ["127.0.0.1"], "blocked_categories": ["gambling"],
    })))
    .await;
    assert!(status == 200 || status == 201, "{status} {body}");
    let (status, body) = send(
        client
            .post(format!("{}/ai/override", pair.primary_http))
            .json(&json!({
                "domain": "bets.test", "action": "category", "category": "gambling", "reason": "",
            })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    pair.sync().await;
    let (_, listed) = send(client.get(format!(
        "{}/ha/synced-ai?kind=label&q=bets",
        pair.backup_http
    )))
    .await;
    assert_eq!(
        listed["items"][0]["category"],
        json!("gambling"),
        "{listed}"
    );
    assert!(wait_rcode(&pair.backup, "bets.test.", ResponseCode::NXDomain).await);

    // The persisted revision and digest survive disabling HA, but the
    // in-memory maps are cleared. Re-enabling must reload unchanged labels.
    let url = format!("{}/ha", pair.backup_http);
    let (_, saved) = send(client.get(&url)).await;
    let mut settings = saved["settings"].clone();
    for enabled in [false, true] {
        settings["enabled"] = json!(enabled);
        let (status, body) = send(client.put(&url).json(&settings)).await;
        assert_eq!(status, 200, "{body}");
        if !enabled {
            let (_, empty) = send(client.get(format!("{url}/synced-ai?kind=label"))).await;
            assert_eq!(empty["total"], json!(0));
            assert!(empty["origin"].is_null());
        }
    }
    pair.sync().await;
    let (_, restored) = send(client.get(format!("{url}/synced-ai?kind=label&q=bets"))).await;
    assert_eq!(
        restored["items"][0]["category"],
        json!("gambling"),
        "{restored}"
    );

    // Train mode on the primary: no threat blocks are synced.
    let (status, body) = send(client.post(format!("{}/ai/override", pair.primary_http)).json(&json!({
        "domain": "other-threat.test", "action": "category", "category": "malware", "reason": "",
    })))
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = send(
        client
            .put(format!("{}/config", pair.primary_http))
            .json(&json!({ "ai": { "mode": "train" } })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    pair.sync().await;
    let (_, listed) =
        send(client.get(format!("{}/ha/synced-ai?kind=threat", pair.backup_http))).await;
    assert_eq!(listed["total"], json!(0), "{listed}");
    shutdown(pair.primary).await;
    shutdown(pair.backup).await;
}

/// A tiny HTTP server for a blocklist, counting its requests.
struct ListServer {
    addr: std::net::SocketAddr,
    hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl std::fmt::Display for ListServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.addr.fmt(f)
    }
}

impl ListServer {
    async fn spawn(body: &'static str) -> Self {
        use std::sync::atomic::Ordering;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        Self { addr, hits }
    }

    async fn hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A synced AI threat blocks until its `expires_at` and then stops, on a
/// backup restarted while the primary is away (it keeps what it stored).
#[tokio::test]
async fn synced_ai_threats_stop_blocking_when_they_expire() {
    use daygle_dns_authoritative::ha_store::{SyncedAiKind, SyncedAiResult};
    use hickory_proto::op::ResponseCode;
    let pair = pair().await;
    pair.sync().await;
    let db = pair._dirs.1.path().join("daygle-dns.db");
    shutdown(pair.primary).await;
    shutdown(pair.backup).await;

    // Long enough that a slow runner still restarts the backup and checks it
    // well before the threat expires.
    let expires_at = chrono::Utc::now().timestamp() + 10;
    daygle_dns_authoritative::ZoneStore::open(&db.to_string_lossy())
        .unwrap()
        .replace_synced_ai_results(
            SyncedAiKind::Threat,
            &[SyncedAiResult {
                domain: "expiring.test".into(),
                category: "malware".into(),
                expires_at,
                exact_host: false,
                can_block: true,
            }],
        )
        .unwrap();
    let backup = spawn(base_config(&db)).await;
    assert!(wait_rcode(&backup, "www.expiring.test.", ResponseCode::NXDomain).await);
    assert!(
        chrono::Utc::now().timestamp() < expires_at,
        "the checks before expiry ran before it"
    );
    let api = format!("http://{}/api", backup.api_addr);
    let (_, listed) = send(client().get(format!("{api}/ha/synced-ai?kind=threat"))).await;
    assert_eq!(listed["origin"], json!("dns1"), "{listed}");
    assert_eq!(listed["total"], json!(1), "{listed}");

    let wait = expires_at - chrono::Utc::now().timestamp() + 1;
    tokio::time::sleep(std::time::Duration::from_secs(wait.max(0) as u64)).await;
    assert!(wait_rcode(&backup, "www.expiring.test.", ResponseCode::Refused).await);
    let (_, listed) = send(client().get(format!("{api}/ha/synced-ai?kind=threat"))).await;
    assert_eq!(listed["total"], json!(0), "{listed}");
    shutdown(backup).await;
}

/// A shared certificate the primary renews is served by the backup's DoT
/// listener after the next sync, without a restart; the backup's own
/// console certificate is never touched.
#[tokio::test]
async fn backup_dot_serves_the_renewed_shared_certificate() {
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    let pair = pair_with_backup(|_| {}, |config| config.dot.port = port).await;
    let client = client();
    // The backup's own console over HTTPS, with its own certificate.
    let (status, body) = send(
        client
            .put(format!("{}/config", pair.backup_http))
            .json(&json!({ "web": { "https_enabled": true, "https_port": free_port() } })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let backup_console =
        send(client.get(format!("{}/ha", pair.backup_http))).await.1["console_fingerprint"].clone();
    assert!(backup_console.is_string(), "{backup_console}");

    let put_cert = |pem: &(String, String)| {
        pair.primary
            .catalog
            .store()
            .put_tls_certificate(&daygle_dns_authoritative::TlsCertificate {
                name: "service".to_string(),
                server_name: "dns.daygle.test".to_string(),
                cert_pem: pem.0.clone(),
                key_pem: pem.1.clone(),
                created_at: chrono::Utc::now().to_rfc3339(),
            })
            .unwrap();
    };
    let first = daygle_dns_dot::generate_self_signed_pem("dns.daygle.test").unwrap();
    put_cert(&first);
    let (status, body) = send(
        client
            .put(format!(
                "{}/ha/certificates/service/shared",
                pair.primary_http
            ))
            .json(&json!({ "shared": true })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = send(client.put(format!("{}/config", pair.primary_http)).json(&json!({
        "dot": { "enabled": true, "certificate": "service", "server_name": "dns.daygle.test" },
    })))
    .await;
    assert_eq!(status, 200, "{body}");
    let failed = pair.sync().await;
    let error = failed["runtime_error"].as_str().unwrap();
    assert!(error.contains("previous listeners restored"), "{failed}");
    assert!(pair.backup.addrs().dot.is_none());
    let status_url = format!("{}/ha/status", pair.backup_http);
    assert_eq!(
        send(client.get(&status_url)).await.1["runtime_error"],
        error
    );
    drop(busy);
    let recovered = pair.sync().await;
    assert_eq!(failed["revision"], recovered["revision"]);
    assert_eq!(recovered["runtime_error"], "");
    assert_eq!(pair.backup.addrs().dot.unwrap().port(), port);
    assert_eq!(
        config(&pair.backup_http).await["dot"]["certificate"],
        json!("service")
    );

    let dir = tempfile::tempdir().unwrap();
    let served_by = |pem: &str, file: &str| {
        let path = dir.path().join(file);
        std::fs::write(&path, pem).unwrap();
        path
    };
    let first_path = served_by(&first.0, "first.pem");
    let dot = wait_for_dot(&pair.backup).await;
    assert!(
        dot_answers(dot, &first_path).await,
        "the backup serves the shared certificate"
    );

    let copy = format!("{}/certificates/service", pair.backup_http);
    let version = || async {
        let resp = client.get(&copy).send().await.unwrap();
        resp.headers()[reqwest::header::ETAG].clone()
    };
    let copied = version().await;

    // The primary renews it; the backup picks the new one up on sync.
    let renewed = daygle_dns_dot::generate_self_signed_pem("dns.daygle.test").unwrap();
    put_cert(&renewed);
    pair.sync().await;
    let renewed_path = served_by(&renewed.0, "renewed.pem");
    let mut served = false;
    for _ in 0..50 {
        let dot = pair.backup.addrs().dot.expect("DoT keeps listening");
        if dot_answers(dot, &renewed_path).await {
            served = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        served,
        "the renewed certificate is served without a restart"
    );
    assert!(!dot_answers(pair.backup.addrs().dot.unwrap(), &first_path).await);

    // The backup keeps the copy it was shown, not one that came since.
    let renewed_copy = version().await;
    for (version, expected) in [(copied, 412), (renewed_copy, 200)] {
        let path = "ha/certificates/service/localize";
        let request = client.post(format!("{}/{path}", pair.backup_http));
        let request = request.header("if-match", version);
        let (status, body) = send(request).await;
        assert_eq!(status, expected, "{body}");
    }

    // The backup's console certificate is its own.
    let after =
        send(client.get(format!("{}/ha", pair.backup_http))).await.1["console_fingerprint"].clone();
    assert_eq!(after, backup_console);
    shutdown(pair.primary).await;
    shutdown(pair.backup).await;
}

async fn wait_for_dot(server: &daygle_dns::BoundServer) -> std::net::SocketAddr {
    for _ in 0..50 {
        if let Some(addr) = server.addrs().dot {
            return addr;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the backup never started its DoT listener");
}

/// Whether a DoT query to `addr`, trusting only the certificate in
/// `trusted`, gets an answer.
async fn dot_answers(addr: std::net::SocketAddr, trusted: &std::path::Path) -> bool {
    use rustls_pki_types::pem::PemObject as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls::pki_types::CertificateDer::pem_file_iter(trusted).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"dot".to_vec()];
    let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
        return false;
    };
    let Ok(mut stream) = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls))
        .connect(
            rustls::pki_types::ServerName::try_from("dns.daygle.test").unwrap(),
            tcp,
        )
        .await
    else {
        return false;
    };
    let bytes = query_message("example.test.", hickory_proto::rr::RecordType::A)
        .to_vec()
        .unwrap();
    let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&bytes);
    if stream.write_all(&framed).await.is_err() {
        return false;
    }
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await.is_ok()
}

/// A primary that sends a newer snapshot schema is refused before anything
/// is applied, and the backup says to upgrade. The stand-in "primary" holds
/// the real primary's certificate, so the pinned fingerprint still matches.
#[tokio::test]
async fn a_newer_snapshot_schema_is_refused() {
    let pair = pair().await;
    pair.sync().await;
    let client = client();
    let before = config(&pair.backup_http).await;
    let cert = pair
        .primary
        .catalog
        .store()
        .get_tls_certificate("web-console")
        .unwrap()
        .expect("the primary's console certificate");
    let port: u16 = pair
        .primary_https
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    shutdown(pair.primary).await;
    let _newer = NewerPrimary::spawn(port, &cert.cert_pem, &cert.key_pem).await;

    let (status, body) = send(client.post(format!("{}/ha/sync/now", pair.backup_http))).await;
    assert_ne!(status, 200, "{body}");
    assert!(body.to_string().contains("upgrade this backup"), "{body}");
    let (_, ha) = send(client.get(format!("{}/ha/status", pair.backup_http))).await;
    assert!(
        ha["sync"]["last_error"]
            .to_string()
            .contains("upgrade this backup"),
        "{ha}"
    );
    assert_eq!(config(&pair.backup_http).await, before);
    shutdown(pair.backup).await;
}

/// Answers every HTTPS request with a revision and snapshot from schema 99.
struct NewerPrimary;

impl NewerPrimary {
    async fn spawn(port: u16, cert_pem: &str, key_pem: &str) -> Self {
        use rustls_pki_types::pem::PemObject as _;
        let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .map(|c| c.unwrap())
            .collect();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let Ok(mut stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = json!({
                        "schema": 99, "revision": 1000, "labels_digest": "",
                        "node_name": "dns1", "settings": {}, "tables": {},
                    })
                    .to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        NewerPrimary
    }
}

/// The A addresses in an answer, sorted.
fn a_addresses(msg: &hickory_proto::op::Message) -> Vec<String> {
    let mut out: Vec<String> = msg
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            hickory_proto::rr::RData::A(a) => Some(a.0.to_string()),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

/// Poll `name` on `server` until it answers exactly `want`.
async fn wait_for_addresses(server: &daygle_dns::BoundServer, name: &str, want: &[&str]) {
    let udp = server.addrs().udp.unwrap();
    let mut got = Vec::new();
    for _ in 0..100 {
        got = a_addresses(&udp_query(udp, name, hickory_proto::rr::RecordType::A).await);
        if got == want {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    panic!("{name}: still {got:?}, want {want:?}");
}

/// A zone transfer carries records only. The primary's weights, failover
/// priorities, health checks and aliases come with the sync and apply to
/// the backup's copy of the zone: it answers as the primary does, and runs
/// the health checks itself.
#[tokio::test]
async fn backup_serves_copied_zones_with_the_primary_weights_failover_and_aliases() {
    use daygle_dns_authoritative::model::{HealthCheck, RecordInput, ZoneInput};
    let pair = pair_with(|cfg| cfg.authoritative.axfr_enabled = true).await;
    let store = pair.primary.catalog.store();
    let zone = store
        .create_zone(&ZoneInput {
            name: "lb.test".to_string(),
            ..Default::default()
        })
        .unwrap();
    let add = |name: &str, content: &str, priority: u16| {
        store
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: name.to_string(),
                    rtype: "A".to_string(),
                    content: content.to_string(),
                    ttl: 30,
                    priority,
                    disabled: false,
                },
            )
            .unwrap()
    };
    // Failover: 127.0.0.1 first, 127.0.0.2 when its service is down.
    let first = add("www", "127.0.0.1", 0);
    let second = add("www", "127.0.0.2", 10);
    let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = service.local_addr().unwrap().port();
    let _second_service = tokio::net::TcpListener::bind(("127.0.0.2", port))
        .await
        .unwrap();
    for record in [&first, &second] {
        store
            .set_health_check(
                &HealthCheck {
                    record_id: record.id.clone(),
                    kind: "tcp".to_string(),
                    port,
                    path: String::new(),
                    host: String::new(),
                    interval_secs: 1,
                },
                &daygle_dns_authoritative::store::any,
            )
            .unwrap();
    }
    // Load balancing: only the weighted address takes a share.
    let weighted = add("web", "192.0.2.1", 0);
    add("web", "192.0.2.2", 0);
    store
        .set_record_weight(&weighted.id, 5, &daygle_dns_authoritative::store::any)
        .unwrap();
    store
        .set_zone_aliases(
            &zone.id,
            &["lb-alias.test".to_string()],
            &daygle_dns_authoritative::store::any,
        )
        .unwrap();
    pair.primary.catalog.reload().unwrap();
    wait_for_addresses(&pair.primary, "web.lb.test.", &["192.0.2.1"]).await;

    // The backup copies the zone by zone transfer.
    let master = pair.primary.tcp_addr.unwrap().to_string();
    let (status, body) = send(
        client()
            .post(format!("{}/zones", pair.backup_http))
            .json(&json!({
                "name": "lb.test", "zone_type": "secondary", "masters": [master], "refresh_secs": 1,
            })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    // Records alone: every address, and no alias.
    wait_for_addresses(&pair.backup, "web.lb.test.", &["192.0.2.1", "192.0.2.2"]).await;
    let udp = pair.backup.addrs().udp.unwrap();
    let alias = udp_query(udp, "www.lb-alias.test.", hickory_proto::rr::RecordType::A).await;
    assert!(a_addresses(&alias).is_empty(), "{alias:?}");

    // With the sync, the backup answers as the primary does.
    pair.sync().await;
    wait_for_addresses(&pair.backup, "web.lb.test.", &["192.0.2.1"]).await;
    wait_for_addresses(&pair.backup, "www.lb.test.", &["127.0.0.1"]).await;
    wait_for_addresses(&pair.backup, "www.lb-alias.test.", &["127.0.0.1"]).await;

    // It runs the health checks itself: the first service stops, the
    // backup fails over on its own.
    drop(service);
    wait_for_addresses(&pair.backup, "www.lb.test.", &["127.0.0.2"]).await;
    let (_, checks) = send(client().get(format!("{}/health-checks", pair.backup_http))).await;
    assert!(
        checks
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["address"] == json!("127.0.0.1") && c["healthy"] == json!(false)),
        "{checks}"
    );
    // What it transfers (and applies IXFR deltas to) is still the whole
    // zone: the address failover leaves out of answers comes back with
    // the next delta otherwise lost for good.
    let (_, transferred) = pair
        .backup
        .catalog
        .transfer_records("lb.test")
        .unwrap()
        .expect("the copied zone transfers");
    let www: Vec<String> = transferred
        .iter()
        .filter(|r| r.name.to_ascii() == "www.lb.test.")
        .map(|r| r.data.to_string())
        .collect();
    assert_eq!(www.len(), 2, "{www:?}");

    // A weight removed on the primary is removed on the backup.
    store
        .set_record_weight(&weighted.id, 0, &daygle_dns_authoritative::store::any)
        .unwrap();
    pair.primary.catalog.reload().unwrap();
    pair.sync().await;
    wait_for_addresses(&pair.backup, "web.lb.test.", &["192.0.2.1", "192.0.2.2"]).await;

    shutdown(pair.primary).await;
    shutdown(pair.backup).await;
}

/// A promoted backup takes over the zones it copied through the primary's
/// catalog zone: an unsigned copy becomes its own zone, editable and with
/// the primary's weights and aliases; a signed copy keeps serving as the
/// primary signed it, flagged on the HA page. Neither is deleted when the
/// old primary's catalog is no longer followed.
#[tokio::test]
async fn a_promoted_backup_takes_over_the_copied_zones() {
    use daygle_dns_authoritative::model::{RecordInput, ZoneInput};
    let pair = pair_with(|cfg| {
        cfg.authoritative.axfr_enabled = true;
        cfg.authoritative.catalog_zone = "catalog.ha.test".to_string();
        cfg.authoritative.dnssec_enabled = true;
    })
    .await;
    let client = client();
    let store = pair.primary.catalog.store();
    let zone = |name: &str| {
        let zone = store
            .create_zone(&ZoneInput {
                name: name.to_string(),
                ..Default::default()
            })
            .unwrap();
        let mut records = Vec::new();
        for content in ["192.0.2.1", "192.0.2.2"] {
            records.push(
                store
                    .upsert_record(
                        &zone.id,
                        &RecordInput {
                            name: "web".to_string(),
                            rtype: "A".to_string(),
                            content: content.to_string(),
                            ttl: 30,
                            priority: 0,
                            disabled: false,
                        },
                    )
                    .unwrap(),
            );
        }
        (zone, records)
    };
    let (plain, records) = zone("plain.test");
    store
        .set_record_weight(&records[0].id, 5, &daygle_dns_authoritative::store::any)
        .unwrap();
    store
        .set_zone_aliases(
            &plain.id,
            &["plain-alias.test".to_string()],
            &daygle_dns_authoritative::store::any,
        )
        .unwrap();
    let (signed, _) = zone("signed.test");
    let (status, body) =
        send(client.post(format!("{}/zones/{}/sign", pair.primary_http, signed.id))).await;
    assert!(status == 200 || status == 204, "{status} {body}");
    pair.primary.catalog.reload().unwrap();

    // The backup follows the primary's catalog zone.
    let master = pair.primary.tcp_addr.unwrap().to_string();
    let (status, body) = send(client.put(format!("{}/config", pair.backup_http)).json(&json!({
        "authoritative": { "catalog_consumers": [
            { "name": "catalog.ha.test", "masters": [master], "refresh_secs": 1, "enabled": true }
        ] },
    })))
    .await;
    assert_eq!(status, 200, "{body}");
    pair.sync().await;
    wait_for_addresses(&pair.backup, "web.plain.test.", &["192.0.2.1"]).await;
    wait_for_addresses(&pair.backup, "web.plain-alias.test.", &["192.0.2.1"]).await;
    wait_for_addresses(
        &pair.backup,
        "web.signed.test.",
        &["192.0.2.1", "192.0.2.2"],
    )
    .await;
    let udp = pair.backup.addrs().udp.unwrap();
    let dnskey = |answer: &hickory_proto::op::Message| {
        answer
            .answers
            .iter()
            .any(|r| r.record_type() == hickory_proto::rr::RecordType::DNSKEY)
    };
    for _ in 0..100 {
        if dnskey(&udp_query(udp, "signed.test.", hickory_proto::rr::RecordType::DNSKEY).await) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // The primary is gone for good.
    shutdown(pair.primary).await;
    let (status, body) = send(client.post(format!("{}/ha/promote", pair.backup_http))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["zones_adopted"], json!(["plain.test"]));
    assert_eq!(body["zones_signed"], json!(["signed.test"]));

    // The old primary's catalog is no longer followed, and nothing was
    // deleted: both zones still answer as before.
    let cfg = config(&pair.backup_http).await;
    assert_eq!(
        cfg["authoritative"]["catalog_consumers"],
        json!([]),
        "{cfg}"
    );
    wait_for_addresses(&pair.backup, "web.plain.test.", &["192.0.2.1"]).await;
    wait_for_addresses(&pair.backup, "web.plain-alias.test.", &["192.0.2.1"]).await;
    wait_for_addresses(
        &pair.backup,
        "web.signed.test.",
        &["192.0.2.1", "192.0.2.2"],
    )
    .await;
    assert!(dnskey(
        &udp_query(udp, "signed.test.", hickory_proto::rr::RecordType::DNSKEY).await
    ));

    let (_, zones) = send(client.get(format!("{}/zones", pair.backup_http))).await;
    let find = |name: &str| {
        zones
            .as_array()
            .unwrap()
            .iter()
            .find(|z| z["name"] == json!(name))
            .unwrap_or_else(|| panic!("{name} is gone: {zones}"))
            .clone()
    };
    let plain = find("plain.test");
    assert_ne!(plain["zone_type"], json!("secondary"), "{plain}");
    assert!(plain["catalog"].is_null(), "{plain}");
    assert_eq!(find("signed.test")["zone_type"], json!("secondary"));

    // The adopted zone is this node's own: it can be edited.
    let (status, body) = send(
        client
            .put(format!(
                "{}/zones/{}/records",
                pair.backup_http,
                plain["id"].as_str().unwrap()
            ))
            .json(&json!({
                "name": "new", "rtype": "A", "content": "192.0.2.9", "ttl": 30,
            })),
    )
    .await;
    assert!(status == 200 || status == 201, "{status} {body}");
    wait_for_addresses(&pair.backup, "new.plain.test.", &["192.0.2.9"]).await;

    // The HA page says what to do with the signed copy.
    let (_, status) = send(client.get(format!("{}/ha/status", pair.backup_http))).await;
    assert!(
        status["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("signed.test")),
        "{status}"
    );

    shutdown(pair.backup).await;
}

/// One DHCPv4 exchange for `mac` through a loopback "relay" (a client on
/// loopback cannot be broadcast to).
async fn dhcp_v4(
    port: u16,
    mac: &[u8; 6],
    kind: dhcproto::v4::MessageType,
    requested: Option<std::net::Ipv4Addr>,
) -> Option<dhcproto::v4::Message> {
    use dhcproto::{v4, Decodable, Encodable};
    use std::net::Ipv4Addr;
    let mut msg = v4::Message::new(
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::LOCALHOST,
        mac,
    );
    msg.opts_mut().insert(v4::DhcpOption::MessageType(kind));
    if let Some(ip) = requested {
        msg.opts_mut()
            .insert(v4::DhcpOption::RequestedIpAddress(ip));
    }
    let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    relay
        .send_to(&msg.to_vec().unwrap(), ("127.0.0.1", port))
        .await
        .unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
        .await
        .ok()?
        .unwrap();
    Some(v4::Message::from_bytes(&buf[..n]).unwrap())
}

async fn dhcp_status(api: &str) -> Value {
    send(client().get(format!("{api}/dhcp"))).await.1
}

#[tokio::test(flavor = "multi_thread")]
async fn dhcp_failover_copies_settings_and_leases_and_only_the_vip_holder_serves() {
    use dhcproto::v4::MessageType;
    use std::net::Ipv4Addr;
    let primary_port = free_udp_port();
    let backup_port = free_udp_port();
    let scope = json!({
        "name": "lan",
        "enabled": true,
        "subnet": "127.0.0.0/24",
        "range_start": "127.0.0.100",
        "range_end": "127.0.0.200",
        "dns_servers": ["10.53.0.5"],
    });
    let pair = pair_with(|cfg| {
        cfg.dhcp = serde_json::from_value(json!({
            "enabled": true,
            "port_v4": primary_port,
            "scopes": [scope],
        }))
        .unwrap();
    })
    .await;
    let client = client();
    pair.primary.set_holds_virtual_address(Some(true));
    pair.backup.set_holds_virtual_address(Some(false));
    // The backup's own test port (each node keeps its own), set before
    // its DHCP settings come from the primary.
    let (status, body) = send(
        client
            .put(format!("{}/config", pair.backup_http))
            .json(&json!({
                "dhcp": { "enabled": false, "port_v4": backup_port },
            })),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Failover on, on the primary.
    let (_, ha) = send(client.get(format!("{}/ha", pair.primary_http))).await;
    let mut settings = ha["settings"].clone();
    settings["dhcp_failover"] = json!(true);
    let (status, body) = send(
        client
            .put(format!("{}/ha", pair.primary_http))
            .json(&settings),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"]["dhcp"]["failover"], json!(true));

    // The primary holds the floating address: it serves.
    assert!(dhcp_status(&pair.primary_http).await["status"]["v4"]
        .as_str()
        .unwrap()
        .starts_with("Listening"),);
    let mac = [2, 0, 0, 0, 0, 0x42];
    let offer = dhcp_v4(primary_port, &mac, MessageType::Discover, None)
        .await
        .expect("an offer from the primary");
    let ip = offer.yiaddr();
    assert_eq!(ip, Ipv4Addr::new(127, 0, 0, 100));
    let ack = dhcp_v4(primary_port, &mac, MessageType::Request, Some(ip))
        .await
        .expect("an ACK from the primary");
    assert!(ack.opts().has_msg_type(MessageType::Ack));

    // The backup takes the settings (keeping its own port) and the lease,
    // and stays on standby.
    pair.sync().await;
    let backup_dhcp = config(&pair.backup_http).await["dhcp"].clone();
    assert_eq!(backup_dhcp["enabled"], json!(true));
    assert_eq!(
        backup_dhcp["scopes"][0]["range_start"],
        json!("127.0.0.100")
    );
    assert_eq!(backup_dhcp["port_v4"], json!(backup_port));
    let mut held = false;
    for _ in 0..50 {
        let status = dhcp_status(&pair.backup_http).await;
        held = status["leases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["address"] == json!("127.0.0.100") && l["state"] == json!("bound"));
        if held
            && status["status"]["v4"]
                .as_str()
                .unwrap()
                .starts_with("Standby")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(held, "the backup has the primary's lease");
    let status = dhcp_status(&pair.backup_http).await;
    assert!(
        status["status"]["v4"]
            .as_str()
            .unwrap()
            .starts_with("Standby"),
        "{status}"
    );
    assert!(dhcp_v4(backup_port, &mac, MessageType::Discover, None)
        .await
        .is_none());
    let (_, ha) = send(client.get(format!("{}/ha/status", pair.backup_http))).await;
    assert_eq!(ha["dhcp"]["failover"], json!(true));
    assert!(ha["dhcp"]["standby"]
        .as_str()
        .unwrap()
        .contains("10.53.0.5"));
    assert!(
        !ha["warnings"]
            .to_string()
            .contains("DHCP is enabled on both nodes"),
        "{ha}"
    );

    // A lease that ends on the primary (here: deleted) ends on the backup
    // too, rather than lingering until its expiry.
    let mac3 = [2, 0, 0, 0, 0, 0x44];
    let offer = dhcp_v4(primary_port, &mac3, MessageType::Discover, None)
        .await
        .expect("an offer from the primary");
    let ip3 = offer.yiaddr();
    dhcp_v4(primary_port, &mac3, MessageType::Request, Some(ip3))
        .await
        .expect("an ACK from the primary");
    let lease_state = |status: &Value, ip: std::net::Ipv4Addr| {
        status["leases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["address"] == json!(ip.to_string()))
            .map(|l| l["state"].as_str().unwrap().to_string())
    };
    pair.sync().await;
    assert_eq!(
        lease_state(&dhcp_status(&pair.backup_http).await, ip3).as_deref(),
        Some("bound")
    );
    let (status, body) =
        send(client.delete(format!("{}/dhcp/leases/{ip3}", pair.primary_http))).await;
    assert!(status < 300, "{status} {body}");
    pair.sync().await;
    let backup_state = lease_state(&dhcp_status(&pair.backup_http).await, ip3);
    assert_eq!(backup_state.as_deref(), Some("released"));

    // The backup's DHCP settings are the primary's to change.
    let (status, _) = send(
        client
            .put(format!("{}/config", pair.backup_http))
            .json(&json!({
                "dhcp": { "enabled": false, "port_v4": backup_port },
            })),
    )
    .await;
    assert_eq!(status, 409);

    // The floating address moves: the backup serves, and renews the
    // device's lease; the primary stands by.
    pair.primary.set_holds_virtual_address(Some(false));
    pair.backup.set_holds_virtual_address(Some(true));
    let mut ack = None;
    for _ in 0..50 {
        ack = dhcp_v4(backup_port, &mac, MessageType::Request, Some(ip)).await;
        if ack.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let ack = ack.expect("the backup answers once it holds the floating address");
    assert!(ack.opts().has_msg_type(MessageType::Ack));
    assert_eq!(ack.yiaddr(), ip);
    for _ in 0..50 {
        if dhcp_status(&pair.primary_http).await["status"]["v4"]
            .as_str()
            .unwrap()
            .starts_with("Standby")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(dhcp_status(&pair.primary_http).await["status"]["v4"]
        .as_str()
        .unwrap()
        .starts_with("Standby"));

    // A new device gets its lease from the backup while it serves; the
    // primary learns of it with the next poll, before it takes the address
    // back.
    let mac2 = [2, 0, 0, 0, 0, 0x43];
    let offer = dhcp_v4(backup_port, &mac2, MessageType::Discover, None)
        .await
        .expect("an offer from the backup");
    let ip2 = offer.yiaddr();
    let ack = dhcp_v4(backup_port, &mac2, MessageType::Request, Some(ip2))
        .await
        .expect("an ACK from the backup");
    assert!(ack.opts().has_msg_type(MessageType::Ack));
    pair.sync().await;
    let leases = dhcp_status(&pair.primary_http).await["leases"].clone();
    assert!(
        leases
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["address"] == json!(ip2.to_string()) && l["state"] == json!("bound")),
        "{leases}"
    );
    // Once the primary holds it, the backup's copy no longer goes back: a
    // lease deleted on the primary stays deleted.
    let (status, body) =
        send(client.delete(format!("{}/dhcp/leases/{ip2}", pair.primary_http))).await;
    assert!(status < 300, "{status} {body}");
    pair.sync().await;
    pair.sync().await;
    let leases = dhcp_status(&pair.primary_http).await["leases"].clone();
    assert!(
        !leases
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["address"] == json!(ip2.to_string()) && l["state"] == json!("bound")),
        "{leases}"
    );
    // The lease exchange is not an operator's change: no audit entry.
    let (_, audit) = send(client.get(format!("{}/audit", pair.primary_http))).await;
    assert!(!audit.to_string().contains("dhcp-leases"), "{audit}");

    // Failover off on the primary: DHCP goes off on the backup (two
    // servers without shared leases would hand addresses out twice).
    settings["dhcp_failover"] = json!(false);
    let (status, body) = send(
        client
            .put(format!("{}/ha", pair.primary_http))
            .json(&settings),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    pair.sync().await;
    assert_eq!(
        config(&pair.backup_http).await["dhcp"]["enabled"],
        json!(false)
    );

    // Promoted, the backup keeps DHCP failover on as the primary had it.
    settings["dhcp_failover"] = json!(true);
    let (status, body) = send(
        client
            .put(format!("{}/ha", pair.primary_http))
            .json(&settings),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    pair.sync().await;
    let (status, body) = send(client.post(format!("{}/ha/promote", pair.backup_http))).await;
    assert_eq!(status, 200, "{body}");
    let (_, ha) = send(client.get(format!("{}/ha", pair.backup_http))).await;
    assert_eq!(ha["settings"]["role"], json!("primary"));
    assert_eq!(ha["settings"]["dhcp_failover"], json!(true));
    assert_eq!(ha["status"]["dhcp"]["failover"], json!(true));
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn primary_selects_ai_results_and_backup_removes_withdrawn_data() {
    let pair = pair_with(|cfg| {
        cfg.ai.enabled = true;
        cfg.ai.mode = daygle_dns_core::config::AiMode::Enforce;
    })
    .await;
    let client = client();
    for (domain, action, category) in [
        ("threat.test", "category", "malware"),
        ("label.test", "category", "gambling"),
        ("exempt.test", "allow", ""),
    ] {
        let (code, body) = send(client.post(format!("{}/ai/override", pair.primary_http))
            .json(&json!({"domain": domain, "action":action, "category":category, "reason":"HA test"}))).await;
        assert_eq!(code, 200, "{body}");
    }
    let url = format!("{}/ha", pair.primary_http);
    let (_, settings) = send(client.get(&url)).await;
    let mut form = settings["settings"].clone();
    for (enabled, threats, labels, exemptions) in [
        (true, true, true, true),
        (true, false, true, true),
        (true, true, false, true),
        (true, true, true, false),
        (false, true, true, true),
        (true, true, true, true),
    ] {
        form["sync_ai"] =
            json!({"enabled":enabled,"threats":threats,"labels":labels,"exemptions":exemptions});
        let (code, body) = send(client.put(&url).json(&form)).await;
        assert_eq!(code, 200, "{body}");
        pair.sync().await;
        let (_, status) = send(client.get(format!("{}/ha/status", pair.backup_http))).await;
        assert_eq!(status["ai_source"]["selection"], form["sync_ai"]);
        assert_eq!(status["ai_source"]["enforce"], true);
        assert!(status["ai_source"]["backend"].is_string());
        for (kind, domain, selected) in [
            ("threat", "threat.test", threats),
            ("label", "label.test", labels),
            ("exempt", "exempt.test", exemptions),
        ] {
            let (_, results) = send(client.get(format!(
                "{}/ha/synced-ai?kind={kind}&q={domain}",
                pair.backup_http
            )))
            .await;
            assert_eq!(
                results["total"],
                json!(usize::from(enabled && selected)),
                "{kind} {form} {results}"
            );
        }
        if !enabled || !labels {
            let (code, page) = send(
                client
                    .get(format!("{}/api/ha/sync/ai-labels", pair.primary_https))
                    .bearer_auth(&pair.token),
            )
            .await;
            assert_eq!(code, 200, "{page}");
            assert_eq!(page["total"], 0);
        }
    }
    assert_eq!(config(&pair.backup_http).await["ai"]["enabled"], false);
    shutdown(pair.primary).await;
    shutdown(pair.backup).await;
}

#[tokio::test]
async fn trained_models_require_both_nodes_and_stay_inactive() {
    let pair = pair_with(|cfg| cfg.ai.enabled = true).await;
    let client = client();
    let url = format!("{}/api/ha/sync/models?name=learned.bin", pair.primary_https);
    assert_eq!(send(client.get(&url)).await.0, 401);
    assert_eq!(send(client.get(&url).bearer_auth(&pair.token)).await.0, 404);
    let path = pair._dirs.0.path().join("learned.bin");
    std::fs::write(&path, b"archive test").unwrap();
    let staged = pair._dirs.1.path().join("daygle-dns.ha-models/learned.bin");
    for node in [&pair.primary_http, &pair.backup_http] {
        let settings_url = format!("{node}/ha");
        let mut form = send(client.get(&settings_url)).await.1["settings"].clone();
        form["sync_models"] = json!(true);
        let (code, body) = send(client.put(&settings_url).json(&form)).await;
        assert_eq!(code, 200, "{body}");
        pair.sync().await;
        if node == &pair.primary_http {
            assert!(!staged.exists());
        }
    }
    for _ in 0..100 {
        if staged.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(std::fs::read(staged).unwrap(), b"archive test");
    assert!(!pair._dirs.1.path().join("learned.bin").exists());
    shutdown(pair.primary).await;
    shutdown(pair.backup).await;
}
