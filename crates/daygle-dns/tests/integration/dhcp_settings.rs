//! DHCP settings through the API.

use daygle_dns_core::dhcp::Dhcp6Scope;
use serde_json::json;

use crate::common::{base_config, spawn};

/// Overlapping IPv6 scopes saved before they were looked at never stop the
/// server or a change to anything else; saving them is refused.
#[tokio::test]
async fn overlapping_v6_scopes_are_refused_but_still_load() {
    let dir = tempfile::tempdir().unwrap();
    let scope = |name: &str, start: &str, end: &str| Dhcp6Scope {
        name: name.to_string(),
        prefix: "fd00:1::/64".to_string(),
        range_start: start.to_string(),
        range_end: end.to_string(),
        ..Default::default()
    };
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.dhcp.scopes_v6 = vec![
        scope("One", "fd00:1::100", "fd00:1::1ff"),
        scope("Two", "fd00:1::180", "fd00:1::2ff"),
    ];
    let server = spawn(config).await;
    let url = format!("http://{}/api/config", server.api_addr);
    let client = reqwest::Client::new();
    let put = |body: serde_json::Value| client.put(&url).json(&body).send();

    let resp = put(json!({ "policy": { "blocklist": ["bad.test"] } }))
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());

    let saved: serde_json::Value = client.get(&url).send().await.unwrap().json().await.unwrap();
    let mut dhcp = saved["dhcp"].clone();
    let resp = put(json!({ "dhcp": dhcp })).await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let text = resp.text().await.unwrap();
    assert!(text.contains("'Two' overlaps 'One'"), "{text}");

    dhcp["scopes_v6"].as_array_mut().unwrap().pop();
    let resp = put(json!({ "dhcp": dhcp })).await.unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
}
