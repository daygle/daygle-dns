//! Conditional saves: `ETag` and `If-Match` on the settings, DNS records and
//! console accounts.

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
    let third = version(&patch(json!({ "password": "password2" }), second.clone()).await);
    assert_ne!(second, third);
    for old in [first, second] {
        let refused = patch(json!({ "email": "b@example.com" }), old).await;
        assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED);
    }
    let (user, current) = api.read(path).await;
    assert_eq!((&user["email"], current), (&json!("a@example.com"), third));
    let missing = api
        .send(Method::GET, "/users/nobody", &json!({}), None)
        .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}
