//! Conditional saves: `ETag` and `If-Match` on the settings.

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
        let mut request = self
            .client
            .request(Method::PUT, format!("{}{path}", self.base))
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
    assert!(error["error"].as_str().unwrap().contains("were changed"));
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
