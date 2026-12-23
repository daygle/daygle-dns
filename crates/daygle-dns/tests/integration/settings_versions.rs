//! Conditional saves: `ETag` and `If-Match` on the settings and on every item
//! with a dialog of its own.

use reqwest::header::{ETAG, IF_MATCH};
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};

use crate::common::{base_config, spawn};

#[derive(Clone)]
struct Api {
    client: Client,
    base: String,
}

impl Api {
    /// The settings at `path` and their version.
    async fn read(&self, path: &str) -> (Value, String) {
        let resp = self
            .client
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .unwrap();
        let tag = resp.headers()[ETAG].to_str().unwrap().to_string();
        (resp.json().await.unwrap(), tag)
    }

    async fn put(&self, path: &str, body: &Value, version: Option<&str>) -> reqwest::Response {
        self.send(Method::PUT, path, body, version).await
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: &Value,
        version: Option<&str>,
    ) -> reqwest::Response {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .json(body);
        if let Some(version) = version {
            request = request.header(IF_MATCH, version);
        }
        request.send().await.unwrap()
    }
}

/// Settings read before someone else changed them cannot be saved over that
/// change, unless the save asks for no check.
#[tokio::test]
async fn a_save_can_be_refused_when_the_settings_changed() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(base_config(&dir.path().join("daygle-dns.db"))).await;
    let api = Api {
        client: Client::new(),
        base: format!("http://{}/api", server.api_addr),
    };
    let policy = |name: &str| json!({ "policy": { "blocklist": [name] } });

    // Reading does not change the version.
    let (_, first) = api.read("/config").await;
    assert_eq!(api.read("/config").await.1, first);

    let saved = api.put("/config", &policy("one.test"), Some(&first)).await;
    assert_eq!(saved.status(), StatusCode::OK);
    let second = saved.headers()[ETAG].to_str().unwrap().to_string();
    assert_ne!(first, second);
    assert_eq!(api.read("/config").await.1, second);

    // The old version is refused, for the settings and the blocklist sources
    // in them, and nothing changes.
    let stale = api.put("/config", &policy("two.test"), Some(&first)).await;
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
    let error: Value = stale.json().await.unwrap();
    assert!(error["error"].as_str().unwrap().contains("was changed"));
    let sources = json!({ "sources": [{
        "name": "List", "url": "http://127.0.0.1:9/list.txt", "enabled": false,
    }] });
    let path = "/policy/blocklist/sources";
    let stale = api.put(path, &sources, Some(&first)).await;
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
    let (config, version) = api.read("/config").await;
    assert_eq!(version, second);
    assert_eq!(config["policy"]["blocklist"], json!(["one.test"]));
    assert_eq!(config["policy"]["blocklist_sources"], json!([]));

    let resp = api.put(path, &sources, Some(&second)).await;
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    assert_ne!(api.read("/config").await.1, second);

    // No version: no check.
    let resp = api.put("/config", &policy("three.test"), None).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

/// Saves sent at the same moment from the same version: one goes through.
#[tokio::test]
async fn simultaneous_saves_cannot_both_win() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(base_config(&dir.path().join("daygle-dns.db"))).await;
    let api = Api {
        client: Client::new(),
        base: format!("http://{}/api", server.api_addr),
    };
    let (_, version) = api.read("/config").await;
    let mut saves = tokio::task::JoinSet::new();
    for i in 0..6 {
        let (api, version) = (api.clone(), version.clone());
        saves.spawn(async move {
            let body = json!({ "policy": { "blocklist": [format!("n{i}.test")] } });
            api.put("/config", &body, Some(&version)).await.status()
        });
    }
    let statuses = saves.join_all().await;
    let count = |status| statuses.iter().filter(|s| **s == status).count();
    assert_eq!(count(StatusCode::OK), 1, "{statuses:?}");
    assert_eq!(count(StatusCode::PRECONDITION_FAILED), 5, "{statuses:?}");
}

/// The High Availability and ACME settings have versions of their own, which
/// notice a changed secret although it always reads as `[redacted]`.
#[tokio::test]
async fn ha_and_acme_settings_have_their_own_versions() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(base_config(&dir.path().join("daygle-dns.db"))).await;
    let api = Api {
        client: Client::new(),
        base: format!("http://{}/api", server.api_addr),
    };
    for (path, secret, field, [one, two]) in [
        ("/ha", "vrrp_password", "node_name", ["dns1", "dns2"]),
        (
            "/acme",
            "cloudflare_api_token",
            "email",
            ["a@example.com", "b@example.com"],
        ),
    ] {
        let (_, mut version) = api.read(path).await;
        for value in ["secret-1", "secret-2"] {
            let (mut settings, read) = api.read(path).await;
            assert_eq!(read, version, "{path}");
            settings["settings"][secret] = json!(value);
            let resp = api.put(path, &settings["settings"], Some(&version)).await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let next = resp.headers()[ETAG].to_str().unwrap().to_string();
            assert_ne!(next, version, "{path}");
            version = next;
        }
        let (mut settings, version) = api.read(path).await;
        assert_eq!(settings["settings"][secret], "[redacted]");
        // Its own version tells that it was replaced.
        let stamp = settings["secret_versions"][secret].clone();
        assert!(stamp.is_string(), "{path}: {settings}");
        let mut third = settings["settings"].clone();
        for (value, kept) in [("[redacted]", true), ("secret-3", false)] {
            third[secret] = json!(value);
            assert_eq!(api.put(path, &third, None).await.status(), StatusCode::OK);
            let (now, _) = api.read(path).await;
            assert_eq!(now["secret_versions"][secret] == stamp, kept, "{path}");
        }
        let (now, version_now) = api.read(path).await;
        assert_ne!(version_now, version, "{path}");
        settings = now;
        let version = version_now;

        // Settings of another kind do not count.
        let body = json!({ "policy": { "blocklist": [format!("{field}.test")] } });
        assert!(api.put("/config", &body, None).await.status().is_success());
        settings["settings"][field] = json!(one);
        let resp = api.put(path, &settings["settings"], Some(&version)).await;
        assert_eq!(resp.status(), StatusCode::OK, "{path}");

        settings["settings"][field] = json!(two);
        let resp = api.put(path, &settings["settings"], Some(&version)).await;
        assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED, "{path}");
        assert_eq!(api.read(path).await.0["settings"][field], one);
    }
}

fn version(resp: &reqwest::Response) -> String {
    assert_eq!(resp.status(), StatusCode::OK);
    resp.headers()[ETAG].to_str().unwrap().to_string()
}

/// A record's version covers its content, state, weight and health check, and
/// each of those is refused when any of them changed.
#[tokio::test]
async fn a_record_is_not_saved_over_a_newer_one() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(base_config(&dir.path().join("daygle-dns.db"))).await;
    let api = Api {
        client: Client::new(),
        base: format!("http://{}/api", server.api_addr),
    };
    let zone = json!({ "name": "versions.test" });
    let zone = api.send(Method::POST, "/zones", &zone, None).await;
    let zone: Value = zone.json().await.unwrap();
    let records = format!("/zones/{}/records", zone["id"].as_str().unwrap());
    let address = |n: u8| json!({ "name": "www", "rtype": "A", "content": format!("192.0.2.{n}"), "ttl": 60 });
    let added = api.put(&records, &address(1), None).await;
    let added: Value = added.json().await.unwrap();
    let id = added["id"].as_str().unwrap();
    let path = format!("{records}/{id}");
    let check = json!({ "kind": "tcp", "port": 443 });

    let (record, first) = api.read(&path).await;
    assert_eq!(record["content"], "192.0.2.1");
    assert_eq!(
        (&record["weight"], &record["health_check"]),
        (&json!(0), &Value::Null)
    );
    // Being served is not a change.
    let store = server.catalog.store();
    let used = store.mark_records_used("www.versions.test", "A", "2026-12-22T12:00:00Z");
    assert_eq!(used.unwrap(), 1);
    assert_eq!(api.read(&path).await.1, first);

    // Each save answers with the version the next one needs.
    let second = version(&api.put(&path, &address(2), Some(&first)).await);
    let disabled = (format!("{path}/disabled"), json!({ "disabled": true }));
    let weight = (format!("{path}/weight"), json!({ "weight": 3 }));
    let health = (format!("{path}/health"), check);
    let mut versions = vec![first, second];
    for (path, body) in [&disabled, &weight, &health] {
        let next = version(
            &api.put(path, body, versions.last().map(String::as_str))
                .await,
        );
        assert!(!versions.contains(&next), "{path}");
        versions.push(next);
    }
    let (record, current) = api.read(&path).await;
    assert_eq!(Some(&current), versions.last());
    assert_eq!(record["content"], "192.0.2.2");
    assert_eq!(record["disabled"], true);
    assert_eq!(record["weight"], 3);
    assert_eq!(record["health_check"]["port"], 443);

    // Anything older is refused everywhere, and changes nothing.
    let old = Some(versions[3].as_str());
    let enable = json!({ "disabled": false });
    for (path, body) in [
        (&path, &address(3)),
        (&disabled.0, &enable),
        (&weight.0, &json!({ "weight": 9 })),
        (&health.0, &json!({ "kind": "tcp", "port": 80 })),
    ] {
        let refused = api.put(path, body, old).await;
        assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED, "{path}");
    }
    let refused = api.send(Method::DELETE, &health.0, &json!({}), old).await;
    assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(api.read(&path).await, (record, current.clone()));

    // An up-to-date version, or none, goes through.
    let removed = api
        .send(Method::DELETE, &health.0, &json!({}), Some(&current))
        .await;
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);
    version(&api.put(&path, &address(4), None).await);

    // A record is only found under its own zone.
    let other = format!("/zones/other/records/{id}");
    let resp = api.send(Method::GET, &other, &json!({}), None).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// Records saved at the same moment from the same version: one goes through.
#[tokio::test]
async fn simultaneous_record_saves_cannot_both_win() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(base_config(&dir.path().join("daygle-dns.db"))).await;
    let api = Api {
        client: Client::new(),
        base: format!("http://{}/api", server.api_addr),
    };
    let zone = json!({ "name": "versions.test" });
    let zone = api.send(Method::POST, "/zones", &zone, None).await;
    let zone: Value = zone.json().await.unwrap();
    let records = format!("/zones/{}/records", zone["id"].as_str().unwrap());
    let address = |n: usize| json!({ "name": "www", "rtype": "A", "content": format!("192.0.2.{n}"), "ttl": 60 });
    let added = api.put(&records, &address(100), None).await;
    let added: Value = added.json().await.unwrap();
    let path = format!("{records}/{}", added["id"].as_str().unwrap());
    let (_, first) = api.read(&path).await;
    let mut saves = tokio::task::JoinSet::new();
    for n in 1..=6 {
        let (api, path, body, first) = (api.clone(), path.clone(), address(n), first.clone());
        saves.spawn(async move { api.put(&path, &body, Some(&first)).await.status() });
    }
    let statuses = saves.join_all().await;
    let count = |status| statuses.iter().filter(|s| **s == status).count();
    assert_eq!(count(StatusCode::OK), 1, "{statuses:?}");
    assert_eq!(count(StatusCode::PRECONDITION_FAILED), 5, "{statuses:?}");
}

/// A console account's version notices a new password but not a sign-in, and
/// one account is as private as the list of them.
#[tokio::test]
async fn an_account_is_not_saved_over_a_newer_one() {
    use daygle_dns_core::config::{ApiUser, Role};
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.api.auth_required = true;
    config.api.users = [("root", Role::Admin), ("reader", Role::Viewer)]
        .map(|(name, role)| ApiUser {
            username: name.to_string(),
            password_hash: daygle_dns_core::auth::hash_password_with("password", 100),
            role,
        })
        .to_vec();
    let server = spawn(config).await;
    let base = format!("http://{}/api", server.api_addr);
    let login = |name: &'static str| {
        let request = Client::new()
            .post(format!("{base}/auth/login"))
            .json(&json!({ "username": name, "password": "password" }));
        async move {
            let body: Value = request.send().await.unwrap().json().await.unwrap();
            body["token"].as_str().unwrap().to_string()
        }
    };
    let as_user = |token: String| {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        Api {
            client: Client::builder().default_headers(headers).build().unwrap(),
            base: base.clone(),
        }
    };
    let api = as_user(login("root").await);
    // The first sign-in stores the password's hash anew.
    login("reader").await;

    let path = "/users/reader";
    let (user, first) = api.read(path).await;
    assert_eq!(user["username"], "reader");
    assert_eq!(user["password_hash"], "[redacted]");
    let reader = as_user(login("reader").await);
    assert_eq!(api.read(path).await.1, first);
    for path in ["/users", path, "/users/root"] {
        let resp = reader.send(Method::GET, path, &json!({}), None).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
    }

    let patch = |body: Value, version: String| {
        let api = api.clone();
        async move { api.send(Method::PATCH, path, &body, Some(&version)).await }
    };
    let second = version(&patch(json!({ "email": "a@example.com" }), first.clone()).await);
    // The profile and the password change apart: each is only in the way of
    // its own kind, and of a change to both.
    let third = version(&patch(json!({ "password": "password2" }), first.clone()).await);
    let (email, password) = (
        json!({ "email": "b@example.com" }),
        json!({ "password": "password3" }),
    );
    let both = json!({ "email": "b@example.com", "password": "password3" });
    for (body, old) in [
        (&email, &first),
        (&password, &first),
        (&password, &second),
        (&both, &first),
        (&both, &second),
    ] {
        let refused = patch(body.clone(), old.clone()).await;
        assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED, "{body}");
    }
    let same = json!({ "email": "a@example.com" });
    assert_eq!(version(&patch(same, second).await), third);
    let (user, current) = api.read(path).await;
    assert_eq!((&user["email"], current), (&json!("a@example.com"), third));
    let missing = api
        .send(Method::GET, "/users/nobody", &json!({}), None)
        .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Neither is a two-factor login that was set up again turned off, nor an
    // account deleted that was changed.
    let store = server.catalog.store();
    let set_up = |secret: &str| {
        store.set_two_factor_pending("reader", secret).unwrap();
        store.enable_two_factor("reader", 1, &[]).unwrap();
    };
    set_up("ONE");
    let (_, first) = api.read(path).await;
    set_up("TWO");
    let (_, second) = api.read(path).await;
    let off = format!("{path}/two-factor");
    let delete = |at: &str, version: &str| {
        let (api, at, version) = (api.clone(), at.to_string(), version.to_string());
        async move {
            let nothing = Value::Null;
            let sent = api.send(Method::DELETE, &at, &nothing, Some(&version));
            sent.await.status()
        }
    };
    assert_eq!(delete(&off, &first).await, StatusCode::PRECONDITION_FAILED);
    let kept = store.get_two_factor("reader").unwrap().unwrap();
    assert_eq!(kept.secret, "TWO");
    assert!(delete(&off, &second).await.is_success());
    assert_eq!(delete(path, &second).await, StatusCode::PRECONDITION_FAILED);
    let (_, third) = api.read(path).await;
    assert!(delete(path, &third).await.is_success());
    assert_eq!(delete(path, &third).await, StatusCode::NOT_FOUND);
}

async fn open_api(dir: &tempfile::TempDir) -> (daygle_dns::BoundServer, Api) {
    let server = spawn(base_config(&dir.path().join("daygle-dns.db"))).await;
    let api = Api {
        client: Client::new(),
        base: format!("http://{}/api", server.api_addr),
    };
    (server, api)
}

/// Read `path`, save there with `save`, and check that the version read
/// before that is refused by every one of `saves` and nothing is changed.
/// Returns the version now.
async fn refuses_old_versions(api: &Api, path: &str, saves: &[(Method, String, Value)]) -> String {
    let (_, first) = api.read(path).await;
    assert_eq!(api.read(path).await.1, first, "{path}");
    let (method, at, body) = &saves[0];
    let saved = api.send(method.clone(), at, body, Some(&first)).await;
    assert!(saved.status().is_success(), "{path}: {}", saved.status());
    let answered = saved.headers().get(ETAG).cloned();
    let (now, second) = api.read(path).await;
    assert_ne!(first, second, "{path}");
    if let Some(answered) = answered {
        assert_eq!(answered.to_str().unwrap(), second, "{path}");
    }
    for (method, at, body) in saves {
        let refused = api.send(method.clone(), at, body, Some(&first)).await;
        assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED, "{at}");
        let error: Value = refused.json().await.unwrap();
        assert!(error["error"].as_str().unwrap().contains("was changed"));
    }
    assert_eq!(api.read(path).await, (now, second.clone()), "{path}");
    second
}

/// A zone's version covers its SOA, state and aliases. A record change
/// advances the serial, which is only in the way of deleting the zone, and
/// which is never set back.
#[tokio::test]
async fn a_zones_settings_are_not_saved_over_newer_ones() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    let zone = json!({ "name": "versions.test" });
    let zone = api.send(Method::POST, "/zones", &zone, None).await;
    let zone: Value = zone.json().await.unwrap();
    let path = format!("/zones/{}", zone["id"].as_str().unwrap());
    let put = |at: &str, body: Value| (Method::PUT, format!("{path}/{at}"), body);
    let saves = [
        put("soa", json!({ "refresh": 111, "bump_serial": true })),
        put("enabled", json!({ "enabled": false })),
        put("aliases", json!({ "aliases": ["other.test"] })),
    ];
    let mut version_now = refuses_old_versions(&api, &path, &saves).await;

    let (before, _) = api.read(&path).await;
    let record = json!({ "name": "www", "rtype": "A", "content": "192.0.2.1", "ttl": 60 });
    api.put(&format!("{path}/records"), &record, None).await;
    let (bumped, with_record) = api.read(&path).await;
    assert!(bumped["serial"].as_u64() > before["serial"].as_u64());
    let nothing = Value::Null;
    let delete = api.send(Method::DELETE, &path, &nothing, Some(&version_now));
    assert_eq!(delete.await.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(api.read(&path).await.1, with_record);

    let soa = json!({ "retry": 222 });
    let saved = api
        .put(&format!("{path}/soa"), &soa, Some(&version_now))
        .await;
    version_now = version(&saved);
    let saved: Value = saved.json().await.unwrap();
    assert_eq!(saved["serial"], bumped["serial"]);
    assert_eq!(
        (&saved["refresh"], &saved["retry"]),
        (&json!(111), &json!(222))
    );
    for (_, at, body) in &saves[1..] {
        version_now = version(&api.put(at, body, Some(&version_now)).await);
    }
    let (zone, current) = api.read(&path).await;
    assert_eq!(current, version_now);
    assert_eq!(zone["enabled"], false);
    assert_eq!(zone["aliases"][0]["name"], "other.test");
    let missing = api.send(Method::GET, "/zones/none", &json!({}), None).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let delete = api.send(Method::DELETE, &path, &nothing, Some(&current));
    assert!(delete.await.status().is_success());
    drop(server);
}

/// A second pairing token would end the first, so it is refused to whoever
/// has not seen that one. So are the other actions on that page once its
/// settings changed, and what is done to a certificate that was replaced.
#[tokio::test]
async fn ha_actions_go_by_the_page_as_it_was_read() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    let settings = |node: &str| {
        json!({
            "enabled": true, "role": "primary", "node_name": node, "interface": "lo",
            "virtual_address": "192.0.2.53/24", "peer_address": "127.0.0.1",
        })
    };
    let saved = api.put("/ha", &settings("dns1"), None).await;
    assert!(saved.status().is_success(), "{:?}", saved.text().await);

    let (_, first) = api.read("/ha").await;
    let token = |version: String| {
        let api = api.clone();
        async move {
            let path = "/ha/pairing-token";
            api.send(Method::POST, path, &json!({}), Some(&version))
                .await
        }
    };
    let (one, two) = tokio::join!(token(first.clone()), token(first.clone()));
    let mut statuses = [one.status(), two.status()];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::PRECONDITION_FAILED]);

    // A token is not a setting, so it is not in the way of saving them.
    let saved = api.put("/ha", &settings("dns2"), Some(&first)).await;
    assert_eq!(saved.status(), StatusCode::OK);
    let second = version(&saved);
    assert_eq!(api.read("/ha").await.1, second);
    let pair = json!({ "url": "https://127.0.0.1:9", "token": "x", "fingerprint": "x" });
    for (path, body) in [
        ("/ha/pairing-token", json!({})),
        ("/ha/pair", pair),
        ("/ha/promote", json!({})),
        ("/ha/zones", json!({})),
    ] {
        let refused = api.send(Method::POST, path, &body, Some(&first)).await;
        assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED, "{path}");
    }
    assert_eq!(api.read("/ha").await.1, second);
    let zones = json!({ "catalog_zone": "catalog.test" });
    let path = "/ha/zones";
    let zones = api.send(Method::POST, path, &zones, Some(&second)).await;
    // Not saved here: a test server has no fixed DNS port to publish with.
    assert_eq!(zones.status(), StatusCode::BAD_REQUEST);

    let cert = json!({ "name": "lan", "server_name": "a.test" });
    api.send(Method::POST, "/certificates", &cert, None).await;
    let replace = (Method::POST, "/certificates", cert);
    let path = "/ha/certificates/lan/shared";
    let share = (Method::PUT, path, json!({ "shared": true }));
    acts_on_what_was_read(&api, "/certificates/lan", replace, share).await;
    drop(server);
}

/// With `api.require_versions`, a change that has a version must name it.
#[tokio::test]
async fn versions_can_be_required() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.api.require_versions = true;
    let server = spawn(config).await;
    let api = Api {
        client: Client::new(),
        base: format!("http://{}/api", server.api_addr),
    };
    let body = json!({ "policy": { "blocklist": ["one.test"] } });
    let refused = api.put("/config", &body, None).await;
    assert_eq!(refused.status(), StatusCode::PRECONDITION_REQUIRED);
    let error: Value = refused.json().await.unwrap();
    let error = error["error"].as_str().unwrap();
    assert!(error.contains("GET /api/config as If-Match"), "{error}");
    let (config, version) = api.read("/config").await;
    assert_eq!(config["policy"]["blocklist"], json!([]));
    for version in [version.as_str(), "*"] {
        let saved = api.put("/config", &body, Some(version)).await;
        assert_eq!(saved.status(), StatusCode::OK);
    }

    // Adding is not changing: a new zone needs none, and a group (or a
    // network) only has to say that it is new.
    let zone = json!({ "name": "versions.test" });
    let zone = api.send(Method::POST, "/zones", &zone, None).await;
    let zone: Value = zone.json().await.unwrap();
    let path = format!("/zones/{}", zone["id"].as_str().unwrap());
    let refused = api.send(Method::DELETE, &path, &Value::Null, None).await;
    assert_eq!(refused.status(), StatusCode::PRECONDITION_REQUIRED);
    for (path, body, taken) in [
        (
            "/policy/blocking",
            json!({ "name": "Kids" }),
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            "/networks",
            json!({ "name": "Kids", "cidrs": ["10.0.0.0/24"] }),
            StatusCode::CONFLICT,
        ),
    ] {
        let refused = api.send(Method::POST, path, &body, None).await;
        assert_eq!(refused.status(), StatusCode::PRECONDITION_REQUIRED);
        let error: Value = refused.json().await.unwrap();
        assert!(error["error"].as_str().unwrap().contains("If-None-Match"));
        for expected in [StatusCode::OK, taken] {
            let url = format!("{}{path}", api.base);
            let request = api.client.post(url).json(&body);
            let added = request.header("if-none-match", "*").send().await.unwrap();
            assert_eq!(added.status(), expected, "{path}");
        }
    }
    // Saying so does not get a change to an existing one past the check.
    let rename = json!({ "original_name": "Kids", "name": "Guests", "cidrs": ["10.0.0.0/24"] });
    let url = format!("{}/networks", api.base);
    let request = api.client.post(url).json(&rename);
    let refused = request.header("if-none-match", "*").send().await.unwrap();
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let kids = json!({ "name": "Kids", "allow": ["a.test"] });
    let refused = api
        .send(Method::POST, "/policy/blocking", &kids, None)
        .await;
    assert_eq!(refused.status(), StatusCode::PRECONDITION_REQUIRED);
    drop(server);
}

/// A filtering group, the Default one before its first save included.
#[tokio::test]
async fn a_filtering_group_is_not_saved_over_a_newer_one() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    let post = |body: Value| [(Method::POST, "/policy/blocking".to_string(), body)];
    let default = json!({ "id": "default", "name": "Default", "block": ["ads.test"] });
    refuses_old_versions(&api, "/policy/blocking/default", &post(default)).await;

    let mut ids = Vec::new();
    for name in ["Kids", "Guests"] {
        let [(method, path, body)] = post(json!({ "name": name, "clients": ["10.0.0.0/24"] }));
        let added: Value = api
            .send(method, &path, &body, None)
            .await
            .json()
            .await
            .unwrap();
        ids.push(added["id"].as_str().unwrap().to_string());
    }
    let path = format!("/policy/blocking/{}", ids[1]);
    let renamed = json!({ "id": ids[1], "name": "Visitors", "clients": ["10.0.1.0/24"] });
    let current = refuses_old_versions(&api, &path, &post(renamed)).await;
    // Where it stands in the order is not part of it.
    let up = json!({ "direction": "up" });
    let moved = api
        .send(Method::POST, &format!("{path}/move"), &up, None)
        .await;
    assert_eq!(moved.status(), StatusCode::OK);
    assert_eq!(api.read(&path).await.1, current);

    // Domains allowed at the same moment are all kept.
    let mut saves = tokio::task::JoinSet::new();
    for n in 0..8 {
        let (api, path) = (api.clone(), format!("{path}/allow"));
        saves.spawn(async move {
            let body = json!({ "domain": format!("allowed{n}.test") });
            api.send(Method::POST, &path, &body, None).await.status()
        });
    }
    assert!(saves.join_all().await.iter().all(|s| s.is_success()));
    let (group, _) = api.read(&path).await;
    assert_eq!(group["allow"].as_array().unwrap().len(), 8, "{group}");
    drop(server);
}

/// Networks, split-horizon entries, DNS accounts and device names.
#[tokio::test]
async fn other_items_are_not_saved_over_newer_ones() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    let store = server.catalog.store();

    let network = json!({ "name": "LAN", "cidrs": ["10.0.0.0/24"] });
    let added = api.send(Method::POST, "/networks", &network, None).await;
    assert_eq!(added.status(), StatusCode::OK);
    let body = json!({ "original_name": "LAN", "name": "LAN", "cidrs": ["10.0.1.0/24"] });
    let save = [(Method::POST, "/networks".to_string(), body)];
    refuses_old_versions(&api, "/networks/lan", &save).await;

    let entry =
        |ip: &str| json!({ "domain": "nas.test", "networks": ["LAN"], "ips": [ip], "ttl": 60 });
    let added = api
        .send(
            Method::POST,
            "/split-horizon/entries",
            &entry("10.0.0.5"),
            None,
        )
        .await;
    let added: Value = added.json().await.unwrap();
    let id = added["id"].as_str().unwrap();
    let path = format!("/split-horizon/entries/{id}");
    let save = [(Method::PUT, path.clone(), entry("10.0.0.6"))];
    let current = refuses_old_versions(&api, &path, &save).await;
    let used = store.mark_split_horizon_used(id, "2026-12-22T12:00:00Z");
    assert_eq!(used.unwrap(), 1);
    assert_eq!(api.read(&path).await.1, current, "being used is no change");
    // A second entry for the domain is no second use of the network.
    let again = entry("10.0.0.7");
    let again = api.send(Method::POST, "/split-horizon/entries", &again, None);
    assert!(again.await.status().is_success());
    let networks = api.send(Method::GET, "/networks", &Value::Null, None).await;
    let networks: Value = networks.json().await.unwrap();
    let lan = networks["networks"].as_array().unwrap().iter();
    let lan = lan.clone().find(|n| n["name"] == "LAN").unwrap();
    assert_eq!(lan["used_by"].as_array().unwrap().len(), 1, "{lan}");
    // Renaming a network it names is one.
    let body = json!({ "original_name": "LAN", "name": "Home", "cidrs": ["10.0.1.0/24"] });
    api.send(Method::POST, "/networks", &body, None).await;
    let (entry, renamed) = api.read(&path).await;
    assert_ne!(renamed, current);
    assert_eq!(entry["networks"], json!(["Home"]));

    let account = json!({ "name": "Phone" });
    let added = api.send(Method::POST, "/accounts", &account, None).await;
    let added: Value = added.json().await.unwrap();
    let path = format!("/accounts/{}", added["id"].as_str().unwrap());
    let save = [(
        Method::PUT,
        path.clone(),
        json!({ "name": "Tablet", "enabled": false }),
    )];
    let current = refuses_old_versions(&api, &path, &save).await;
    store
        .touch_dns_account("Tablet", "2026-12-22T12:00:00Z")
        .unwrap();
    let (account, unchanged) = api.read(&path).await;
    assert!(account["last_seen_at"].is_string());
    assert_eq!(unchanged, current);

    // A name kept for the address moves to the MAC address once known.
    let name = |mac: &str, name: &str| {
        let body = json!({ "address": "10.0.1.9", "mac": mac, "name": name });
        [(Method::PUT, "/devices/name".to_string(), body)]
    };
    let by_address = "/devices/name?address=10.0.1.9";
    refuses_old_versions(&api, by_address, &name("", "Printer")).await;
    let mac = "02:00:00:00:00:01";
    let by_mac = format!("{by_address}&mac={mac}");
    assert_eq!(api.read(&by_mac).await.0["name"], "Printer");
    refuses_old_versions(&api, &by_mac, &name(mac, "Scanner")).await;
    assert_eq!(store.list_device_names().unwrap().len(), 1);
    for path in ["/networks/none", "/split-horizon/entries/x", "/accounts/x"] {
        let missing = api.send(Method::GET, path, &json!({}), None).await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

/// A user's own preferences and columns, which viewers save too; and a DNS account is as
/// private as the list of them.
#[tokio::test]
async fn preferences_are_not_saved_over_newer_ones() {
    use daygle_dns_core::config::{ApiUser, Role};
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.api.auth_required = true;
    config.api.users = vec![ApiUser {
        username: "reader".to_string(),
        password_hash: daygle_dns_core::auth::hash_password_with("password", 100),
        role: Role::Viewer,
    }];
    let server = spawn(config).await;
    let base = format!("http://{}/api", server.api_addr);
    let login = Client::new()
        .post(format!("{base}/auth/login"))
        .json(&json!({ "username": "reader", "password": "password" }));
    let login: Value = login.send().await.unwrap().json().await.unwrap();
    let mut headers = reqwest::header::HeaderMap::new();
    let token = format!("Bearer {}", login["token"].as_str().unwrap());
    headers.insert("authorization", token.parse().unwrap());
    let client = Client::builder().default_headers(headers).build().unwrap();
    let api = Api { client, base };
    let path = "/auth/preferences";
    let body = json!({ "time_zone": "UTC", "theme": "dark" });
    refuses_old_versions(&api, path, &[(Method::PUT, path.to_string(), body)]).await;
    assert_eq!(api.read(path).await.0["preferences"]["theme"], "dark");

    // The columns they hid too, whichever table was changed since.
    let hide = |table: &str| json!({ "table": table, "hidden": ["took"] });
    let path = "/auth/columns";
    let saves = [
        (Method::PUT, path.to_string(), hide("query-log")),
        (Method::PUT, path.to_string(), hide("devices")),
    ];
    let current = refuses_old_versions(&api, path, &saves).await;
    let both = api.put(path, &hide("devices"), Some(&current)).await;
    let both: Value = both.json().await.unwrap();
    assert_eq!(both["columns"].as_object().unwrap().len(), 2);
    let acme = api.send(Method::GET, "/acme", &json!({}), None).await;
    let acme: Value = acme.json().await.unwrap();
    assert!(acme["settings"].is_object() && acme["secret_versions"].is_null());
    let hidden = api.send(Method::GET, "/accounts/x", &json!({}), None).await;
    assert_eq!(hidden.status(), StatusCode::FORBIDDEN);
}

/// Which certificates are shared is one list, saved an entry at a time:
/// entries saved at the same moment all count.
#[tokio::test(flavor = "multi_thread")]
async fn certificates_shared_at_the_same_moment_all_count() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    let store = server.catalog.store();
    let mut saves = tokio::task::JoinSet::new();
    // Enough at once that, without the lock, some are all but sure to be lost.
    for n in 0..64 {
        let name = format!("cert{n}");
        store
            .put_tls_certificate(&daygle_dns_authoritative::TlsCertificate {
                name: name.clone(),
                server_name: "a.test".to_string(),
                cert_pem: String::new(),
                key_pem: String::new(),
                created_at: String::new(),
            })
            .unwrap();
        let api = api.clone();
        saves.spawn(async move {
            let path = format!("/ha/certificates/{name}/shared");
            let shared = json!({ "shared": true });
            api.put(&path, &shared, None).await.status()
        });
    }
    assert!(saves.join_all().await.iter().all(|s| s.is_success()));
    let shared: Vec<String> = store
        .get_named_setting("ha_shared_certificates")
        .unwrap()
        .unwrap();
    assert_eq!(shared.len(), 64, "{shared:?}");
}

/// A stored secret reads back the same whichever it is; its version tells
/// that it was replaced.
#[tokio::test]
async fn a_replaced_secret_can_be_told() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    let key = |key: &str| json!({ "policy": { "safe_browsing_key": key } });
    let name = "policy.safe_browsing_key";
    let (config, _) = api.read("/config").await;
    assert_eq!(config["secret_versions"], json!({}));

    let mut versions = Vec::new();
    for secret in ["one", "two", "[redacted]"] {
        let saved = api.put("/config", &key(secret), None).await;
        assert_eq!(saved.status(), StatusCode::OK);
        let (config, _) = api.read("/config").await;
        assert_eq!(config["policy"]["safe_browsing_key"], "[redacted]");
        versions.push(
            config["secret_versions"][name]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    assert_ne!(versions[0], versions[1]);
    assert_eq!(versions[1], versions[2], "the stored key was kept");
    drop(server);
}

/// Change the item at `path` with `change`, and check that whoever read it
/// before that cannot do `act` to it any more. What was read after it does.
async fn acts_on_what_was_read(
    api: &Api,
    path: &str,
    change: (Method, &str, Value),
    act: (Method, &str, Value),
) {
    let (_, first) = api.read(path).await;
    let changed = api.send(change.0, change.1, &change.2, None).await;
    let status = changed.status();
    let text = changed.text().await.unwrap();
    assert!(status.is_success(), "{path}: {status} {text}");
    let (now, second) = api.read(path).await;
    assert_ne!(first, second, "{path}");
    let refused = api.send(act.0.clone(), act.1, &act.2, Some(&first)).await;
    assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED, "{path}");
    let error: Value = refused.json().await.unwrap();
    assert!(error["error"].as_str().unwrap().contains("was changed"));
    assert_eq!(api.read(path).await, (now, second.clone()), "{path}");
    let done = api.send(act.0, act.1, &act.2, Some(&second)).await;
    assert!(done.status().is_success(), "{path}: {}", done.status());
}

/// Deleting an item that was changed since it was read is refused.
#[tokio::test]
async fn an_item_changed_meanwhile_is_not_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    let add = |path: &'static str, body: Value| {
        let api = api.clone();
        async move {
            let added = api.send(Method::POST, path, &body, None).await;
            assert!(added.status().is_success(), "{path}: {}", added.status());
            added.json::<Value>().await.unwrap_or_default()
        }
    };
    let id = |added: &Value| added["id"].as_str().unwrap().to_string();
    let delete = |path: &'_ str| (Method::DELETE, path.to_string(), Value::Null);

    let zone = format!(
        "/zones/{}",
        id(&add("/zones", json!({ "name": "versions.test" })).await)
    );
    let record = json!({ "name": "www", "rtype": "A", "content": "192.0.2.1", "ttl": 60 });
    let added = api.put(&format!("{zone}/records"), &record, None).await;
    let record = format!(
        "{zone}/records/{}",
        id(&added.json::<Value>().await.unwrap())
    );
    let group = json!({ "name": "Kids", "clients": ["10.0.0.0/24"] });
    let group = id(&add("/policy/blocking", group).await);
    let group_path = format!("/policy/blocking/{group}");
    add(
        "/networks",
        json!({ "name": "LAN", "cidrs": ["10.0.0.0/24"] }),
    )
    .await;
    let answer = |ip: &str| json!({ "domain": "nas.test", "networks": [], "ips": [ip], "ttl": 60 });
    let entry = id(&add("/split-horizon/entries", answer("10.0.0.5")).await);
    let entry = format!("/split-horizon/entries/{entry}");
    let account = id(&add("/accounts", json!({ "name": "Phone" })).await);
    let account = format!("/accounts/{account}");
    let cert = json!({ "name": "lan", "server_name": "a.test" });
    add("/certificates", cert.clone()).await;

    let weight = json!({ "weight": 3 });
    let cases = [
        (&*record, Method::PUT, format!("{record}/weight"), weight),
        (
            &*zone,
            Method::PUT,
            format!("{zone}/aliases"),
            json!({ "aliases": ["other.test"] }),
        ),
        (
            &*group_path,
            Method::POST,
            "/policy/blocking".to_string(),
            json!({ "id": group, "name": "Guests" }),
        ),
        (
            "/networks/lan",
            Method::POST,
            "/networks".to_string(),
            json!({ "original_name": "LAN", "name": "LAN", "cidrs": ["10.0.1.0/24"] }),
        ),
        (&*entry, Method::PUT, entry.clone(), answer("10.0.0.6")),
        (
            &*account,
            Method::PUT,
            account.clone(),
            json!({ "name": "Tablet", "enabled": true }),
        ),
        (
            "/certificates/lan",
            Method::POST,
            "/certificates".to_string(),
            cert,
        ),
    ];
    for (path, method, at, body) in cases {
        let act = delete(path);
        acts_on_what_was_read(&api, path, (method, &at, body), (act.0, &act.1, act.2)).await;
        let gone = api.send(Method::GET, path, &Value::Null, None).await;
        assert_eq!(gone.status(), StatusCode::NOT_FOUND, "{path}");
    }
    drop(server);
}

/// A certificate requested from a CA has a version before it is issued, and
/// how the request goes makes no new one.
#[tokio::test]
async fn a_requested_certificate_has_a_version() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    let store = server.catalog.store();
    let requested = daygle_dns_authoritative::store::AcmeCertificate {
        name: "web".to_string(),
        domains: vec!["a.test".to_string()],
        challenge: "http".to_string(),
        status: "pending".to_string(),
        ..Default::default()
    };
    assert!(store.add_acme_certificate(&requested).unwrap());
    assert!(!store.add_acme_certificate(&requested).unwrap());
    let (listed, first) = api.read("/certificates/web").await;
    assert_eq!(listed["acme"]["status"], "pending");
    store
        .set_acme_certificate_status("web", "failed", "no answer", 5)
        .unwrap();
    assert_eq!(api.read("/certificates/web").await.1, first);
    let mut other = requested;
    other.domains.push("b.test".to_string());
    store.put_acme_certificate(&other).unwrap();
    let path = "/certificates/web";
    for (version, status) in [
        (Some(first), StatusCode::PRECONDITION_FAILED),
        (None, StatusCode::NO_CONTENT),
    ] {
        let resp = api
            .send(Method::DELETE, path, &Value::Null, version.as_deref())
            .await;
        assert_eq!(resp.status(), status);
    }
}

/// Signing and unsigning go by the zone as it was read, and two requests to
/// sign it at the same moment make one key.
#[tokio::test(flavor = "multi_thread")]
async fn a_zone_is_signed_once_and_as_it_was_read() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.authoritative.dnssec_enabled = true;
    let server = spawn(config).await;
    let api = Api {
        client: Client::new(),
        base: format!("http://{}/api", server.api_addr),
    };
    let zone = json!({ "name": "versions.test" });
    let zone = api.send(Method::POST, "/zones", &zone, None).await;
    let zone: Value = zone.json().await.unwrap();
    let path = format!("/zones/{}", zone["id"].as_str().unwrap());
    let (sign, unsign) = (format!("{path}/sign"), format!("{path}/unsign"));

    let mut signs = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let (api, sign) = (api.clone(), sign.clone());
        signs.spawn(async move {
            let sent = api.send(Method::POST, &sign, &json!({}), None).await;
            let status = sent.status();
            assert!(
                status.is_success(),
                "{status} {}",
                sent.text().await.unwrap()
            );
        });
    }
    signs.join_all().await;
    let (zone, signed) = api.read(&path).await;
    assert_eq!(
        (&zone["dnssec"], &zone["nsec3"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(zone["ds"].as_array().unwrap().len(), 1, "{zone}");

    // Unsigned by someone else: switching it to NSEC3 does not sign it again.
    let nsec3 = json!({ "nsec3": true });
    let unsigned = (Method::POST, unsign.as_str(), Value::Null);
    acts_on_what_was_read(
        &api,
        &path,
        unsigned.clone(),
        (Method::POST, &sign, nsec3.clone()),
    )
    .await;
    assert_ne!(api.read(&path).await.1, signed);
    // Signed anew by someone else: that key is not removed.
    let sent = api.send(Method::POST, &unsign, &Value::Null, None).await;
    assert!(sent.status().is_success());
    acts_on_what_was_read(&api, &path, (Method::POST, &sign, nsec3), unsigned).await;
    assert_eq!(api.read(&path).await.0["dnssec"], false);
    drop(server);
}

/// Moving a group or an entry goes by the order that was read.
#[tokio::test]
async fn items_are_moved_in_the_order_that_was_read() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    for (list, add, names) in [
        ("/policy/blocking", "/policy/blocking", "name"),
        ("/split-horizon", "/split-horizon/entries", "domain"),
    ] {
        let mut ids = Vec::new();
        for n in 0..3 {
            let body = match names {
                "name" => json!({ "name": format!("g{n}") }),
                _ => json!({ "domain": "a.test", "networks": [], "ips": [format!("10.0.0.{n}")] }),
            };
            let added = api.send(Method::POST, add, &body, None).await;
            let added: Value = added.json().await.unwrap();
            ids.push(added["id"].as_str().unwrap().to_string());
        }
        let to = |id: &str| format!("{add}/{id}/move");
        let up = json!({ "direction": "up" });
        acts_on_what_was_read(
            &api,
            list,
            (Method::POST, &to(&ids[1]), up.clone()),
            (Method::POST, &to(&ids[2]), up),
        )
        .await;
        let (now, _) = api.read(list).await;
        let now = now.get("entries").unwrap_or(&now).as_array().unwrap();
        let order: Vec<_> = now
            .iter()
            .filter_map(|i| i["id"].as_str())
            .filter(|id| *id != "default")
            .collect();
        assert_eq!(order, [&ids[1], &ids[2], &ids[0]], "{list}");
    }
    drop(server);
}

/// A second new client ID for an account is refused.
#[tokio::test]
async fn a_client_id_is_not_replaced_twice() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    let account = json!({ "name": "Phone" });
    let added = api.send(Method::POST, "/accounts", &account, None).await;
    let added: Value = added.json().await.unwrap();
    let path = format!("/accounts/{}", added["id"].as_str().unwrap());
    let new_id = (Method::POST, format!("{path}/new-id"), json!({}));
    let saved = refuses_old_versions(&api, &path, std::slice::from_ref(&new_id)).await;
    let (account, now) = api.read(&path).await;
    assert_eq!(saved, now);
    assert_ne!(account["client_id"], added["client_id"]);
    drop(server);
}

/// Groups and certificates added under one name at the same moment do not
/// replace each other when asked not to.
#[tokio::test(flavor = "multi_thread")]
async fn adding_does_not_replace_an_item_of_the_same_name() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    for (path, field) in [("/policy/blocking", "allow"), ("/certificates", "")] {
        let add = |n: usize, only_new: bool| {
            let mut body = json!({ "name": "Kids" });
            if !field.is_empty() {
                body[field] = json!([format!("a{n}.test")]);
            }
            let url = format!("{}{path}", api.base);
            let mut request = api.client.post(url).json(&body);
            if only_new {
                request = request.header("if-none-match", "*");
            }
            async move { request.send().await.unwrap() }
        };
        let mut adds = tokio::task::JoinSet::new();
        for n in 0..6 {
            let add = add(n, true);
            adds.spawn(async move { add.await.status() });
        }
        let statuses = adds.join_all().await;
        let count = |status| statuses.iter().filter(|s| **s == status).count();
        assert_eq!(count(StatusCode::OK), 1, "{path}: {statuses:?}");
        assert_eq!(count(StatusCode::PRECONDITION_FAILED), 5, "{statuses:?}");
        let error: Value = add(6, true).await.json().await.unwrap();
        assert!(error["error"].as_str().unwrap().contains("already exists"));
        // Without it, the one there is replaced, as before.
        assert_eq!(add(7, false).await.status(), StatusCode::OK);
    }
    drop(server);
}

/// A staged restore is dropped, or replaced by another, only by whoever
/// knows which one it is.
#[tokio::test]
async fn a_staged_restore_is_the_one_that_was_read() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = open_api(&dir).await;
    let stage = |version: Option<String>| {
        let api = api.clone();
        async move {
            let backup = api.client.get(format!("{}/backup", api.base));
            let backup = backup.send().await.unwrap().bytes().await.unwrap();
            let request = api.client.post(format!("{}/backup/restore", api.base));
            let request = match version {
                Some(version) => request.header(IF_MATCH, version),
                None => request,
            };
            request.body(backup).send().await.unwrap()
        }
    };
    let path = "/backup/restore";
    let (_, none) = api.read(path).await;
    let first = version(&stage(Some(none.clone())).await);
    assert_eq!(api.read(path).await.1, first);
    assert_eq!(
        stage(Some(none)).await.status(),
        StatusCode::PRECONDITION_FAILED
    );
    // Another backup, of a server with one more zone.
    let zone = json!({ "name": "versions.test" });
    api.send(Method::POST, "/zones", &zone, None).await;
    let second = version(&stage(None).await);
    assert_ne!(first, second);
    for (version, status) in [
        (&first, StatusCode::PRECONDITION_FAILED),
        (&second, StatusCode::NO_CONTENT),
    ] {
        let resp = api
            .send(Method::DELETE, path, &Value::Null, Some(version))
            .await;
        assert_eq!(resp.status(), status);
    }
    drop(server);
}
