//! Integration test: PROXY protocol on the TCP listener. A trusted proxy's
//! header decides who the client is (here, for a per-client policy rule).

use crate::common;

use common::*;
use daygle_dns_core::config::PolicyRule;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Send `header` then one TCP DNS query for `who.test` A; `None` when the
/// server closes the connection instead of answering.
async fn ask(addr: std::net::SocketAddr, header: &[u8]) -> Option<Message> {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let query = query_message("who.test.", RecordType::A).to_vec().unwrap();
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&(query.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&query);
    stream.write_all(&bytes).await.ok()?;
    let mut len = [0u8; 2];
    tokio::time::timeout(
        std::time::Duration::from_secs(8),
        stream.read_exact(&mut len),
    )
    .await
    .ok()?
    .ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut body).await.ok()?;
    Some(Message::from_vec(&body).unwrap())
}

fn v2(command: u8, src: [u8; 4]) -> Vec<u8> {
    let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    header.extend_from_slice(&[0x20 | command, 0x11, 0, 12]);
    header.extend_from_slice(&src);
    header.extend_from_slice(&[127, 0, 0, 1]);
    header.extend_from_slice(&40000u16.to_be_bytes());
    header.extend_from_slice(&53u16.to_be_bytes());
    header
}

/// The trusted proxies can be a named network: `LAN` stands for the
/// load balancer's address, and trust follows the network.
#[tokio::test]
async fn trusted_proxies_accept_named_networks() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.networks = vec![daygle_dns_core::config::NamedNetwork {
        name: "LAN".to_string(),
        cidrs: vec!["127.0.0.0/8".to_string()],
        description: String::new(),
    }];
    config.server.proxy_protocol = vec!["lan".to_string()];
    config.policy.rules = vec![PolicyRule {
        clients: vec!["203.0.113.7/32".to_string()],
        domains: vec!["who.test".to_string()],
        action: "redirect".to_string(),
        redirect: Some("192.0.2.77".parse().unwrap()),
    }];
    let server = spawn(config).await;
    let tcp = server.tcp_addr.unwrap();

    // The LAN proxy (the test connects from loopback, inside LAN) names the
    // client: the rule applies. Refusing untrusted proxies is covered by
    // `trusted_proxies_name_the_client`.
    let msg = ask(tcp, &v2(1, [203, 0, 113, 7])).await.expect("answer");
    assert_eq!(first_answer(&msg).as_deref(), Some("192.0.2.77"));

    shutdown(server).await;
}

#[tokio::test]
async fn trusted_proxies_name_the_client() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.server.proxy_protocol = vec!["127.0.0.0/8".to_string()];
    config.policy.rules = vec![PolicyRule {
        clients: vec!["203.0.113.7/32".to_string()],
        domains: vec!["who.test".to_string()],
        action: "redirect".to_string(),
        redirect: Some("192.0.2.77".parse().unwrap()),
    }];
    let server = spawn(config).await;
    let tcp = server.tcp_addr.unwrap();

    // v1 and v2 headers naming 203.0.113.7: the rule applies.
    let msg = ask(tcp, b"PROXY TCP4 203.0.113.7 127.0.0.1 40000 53\r\n")
        .await
        .expect("answer");
    assert_eq!(first_answer(&msg).as_deref(), Some("192.0.2.77"));
    let msg = ask(tcp, &v2(1, [203, 0, 113, 7])).await.expect("answer");
    assert_eq!(first_answer(&msg).as_deref(), Some("192.0.2.77"));

    // Another client, or a LOCAL header (the proxy itself): it does not.
    let msg = ask(tcp, &v2(1, [203, 0, 113, 8])).await.expect("answer");
    assert_eq!(first_answer(&msg), None);
    let msg = ask(tcp, &v2(0, [0, 0, 0, 0])).await.expect("answer");
    assert_eq!(first_answer(&msg), None);

    // Invalid v1 metadata is rejected, rather than used to attribute a client.
    for header in [
        &b"PROXY TCP4 203.0.113.7 127.0.0.1 40000\r\n"[..],
        &b"PROXY TCP6 203.0.113.7 ::1 40000 53\r\n"[..],
        &b"PROXY TCP4 203.0.113.7 127.0.0.1 40000 53 extra\r\n"[..],
    ] {
        assert!(ask(tcp, header).await.is_none());
    }
    // A v2 datagram address does not name a TCP client.
    let mut datagram = v2(1, [203, 0, 113, 7]);
    datagram[13] = 0x12;
    let msg = ask(tcp, &datagram).await.expect("answer");
    assert_eq!(first_answer(&msg), None);

    // A trusted address that sends no header is not served.
    assert!(ask(tcp, b"").await.is_none());

    shutdown(server).await;
}

/// How many times the listeners have been rebound (with DoT on, each rebind
/// logs a TLS reload).
fn rebinds(server: &daygle_dns::BoundServer) -> usize {
    server
        .logs
        .entries()
        .iter()
        .filter(|e| e.component == "tls" && e.message.contains("listeners rebound"))
        .count()
}

async fn wait_for_rebinds(server: &daygle_dns::BoundServer, want: usize) {
    for _ in 0..100 {
        if rebinds(server) >= want {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("expected {want} listener rebinds, saw {}", rebinds(server));
}

fn stored_proxy_protocol(server: &daygle_dns::BoundServer) -> Option<Vec<String>> {
    server
        .catalog
        .store()
        .get_runtime_settings::<daygle_dns_core::config::RuntimeSettings>()
        .unwrap()
        .expect("runtime settings are stored")
        .server
        .and_then(|s| s.proxy_protocol)
}

/// The trusted load balancers are a console setting: a `PUT /api/config`
/// applies them at once (the listeners rebind), stores them in the database
/// so they survive a restart, rejects a bad entry without changing
/// anything, follows a renamed network, and a save that changes nothing does
/// not rebind the listeners.
#[tokio::test]
async fn trusted_proxies_are_a_stored_console_setting() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    // Real ports: a save re-validates the whole config, and an error the
    // old config already had (port 0) would hide the one under test.
    config.server.port = free_port();
    config.api.port = free_port();
    config.dot.enabled = true;
    config.dot.port = free_port();
    config.dot.self_signed = true;
    config.dot.cert_path = dir.path().join("server.crt").to_string_lossy().to_string();
    config.dot.key_path = dir.path().join("server.key").to_string_lossy().to_string();
    config.dot.server_name = "daygle.test".to_string();
    let server = spawn(config).await;
    let tcp = server.tcp_addr.unwrap();
    let api = format!("http://{}/api", server.api_addr);
    let client = reqwest::Client::new();
    let put = |body: serde_json::Value| {
        let client = client.clone();
        let url = format!("{api}/config");
        async move { client.put(url).json(&body).send().await.unwrap() }
    };

    // Off: a plain TCP query without a header is answered.
    assert!(ask(tcp, b"").await.is_some());
    assert_eq!(stored_proxy_protocol(&server), Some(vec![]));
    let before = rebinds(&server);

    // Trust loopback: the listeners rebind, and a loopback connection
    // without a PROXY header is now closed.
    let resp = put(serde_json::json!({ "server": { "proxy_protocol": ["127.0.0.1/32"] } })).await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    wait_for_rebinds(&server, before + 1).await;
    assert!(ask(tcp, b"").await.is_none(), "a header is required now");
    assert!(ask(tcp, &v2(1, [203, 0, 113, 7])).await.is_some());
    // Stored in the database, so a restart keeps it.
    assert_eq!(
        stored_proxy_protocol(&server),
        Some(vec!["127.0.0.1/32".to_string()])
    );
    let cfg: serde_json::Value = client
        .get(format!("{api}/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        cfg["server"]["proxy_protocol"],
        serde_json::json!(["127.0.0.1/32"])
    );

    // Saving the same value again does not bounce the listeners.
    let resp = put(serde_json::json!({ "server": { "proxy_protocol": ["127.0.0.1/32"] } })).await;
    assert_eq!(resp.status(), 200);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(rebinds(&server), before + 1, "a no-op save must not rebind");

    // A bad entry is refused and nothing changes.
    let resp = put(serde_json::json!({ "server": { "proxy_protocol": ["not-a-network"] } })).await;
    assert_eq!(resp.status(), 400);
    let body = resp.text().await.unwrap();
    assert!(body.contains("proxy_protocol"), "{body}");
    assert_eq!(
        stored_proxy_protocol(&server),
        Some(vec!["127.0.0.1/32".to_string()])
    );

    // A named network is accepted and resolves to its addresses.
    let resp = client
        .post(format!("{api}/networks"))
        .json(&serde_json::json!({ "name": "LAN", "cidrs": ["127.0.0.1"] }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    let resp = put(serde_json::json!({ "server": { "proxy_protocol": ["LAN"] } })).await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    assert_eq!(
        stored_proxy_protocol(&server),
        Some(vec!["LAN".to_string()])
    );
    // Renaming the network renames the stored entry.
    let resp = client
        .post(format!("{api}/networks"))
        .json(
            &serde_json::json!({ "original_name": "LAN", "name": "Edge", "cidrs": ["127.0.0.1"] }),
        )
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    assert_eq!(
        stored_proxy_protocol(&server),
        Some(vec!["Edge".to_string()])
    );

    // Cleared: off again, and the empty list is what is stored.
    let resp = put(serde_json::json!({ "server": { "proxy_protocol": [] } })).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(stored_proxy_protocol(&server), Some(vec![]));
    let mut answered = false;
    for _ in 0..50 {
        if ask(tcp, b"").await.is_some() {
            answered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(answered, "turned off: plain TCP is answered again");

    shutdown(server).await;
}

/// A restart reads the trusted load balancers from the database, over the
/// file's value: an empty list saved from the console keeps it off.
#[tokio::test]
async fn stored_trusted_proxies_win_over_the_file_at_boot() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let mut config = base_config(&db);
    config.server.proxy_protocol = vec!["127.0.0.1/32".to_string()];
    let server = spawn(config.clone()).await;
    let resp = reqwest::Client::new()
        .put(format!("http://{}/api/config", server.api_addr))
        .json(&serde_json::json!({ "server": { "proxy_protocol": [] } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    shutdown(server).await;

    // Same file value on the next boot; the stored empty list wins.
    let server = spawn(config).await;
    assert!(ask(server.tcp_addr.unwrap(), b"").await.is_some());
    assert_eq!(stored_proxy_protocol(&server), Some(vec![]));
    shutdown(server).await;
}
