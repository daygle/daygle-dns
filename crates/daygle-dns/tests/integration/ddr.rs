//! Integration test: Discovery of Designated Resolvers (DDR, RFC 9462).

use crate::common;

use common::*;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;

fn svcb(reply: &hickory_proto::op::Message) -> Vec<String> {
    reply
        .answers
        .iter()
        .filter(|r| r.record_type() == RecordType::SVCB)
        .map(|r| r.data.to_string())
        .collect()
}

/// The encrypted listeners are advertised at `_dns.resolver.arpa` and
/// `_dns.<name>`, only to clients allowed on them; the rest of
/// `resolver.arpa` stays local.
#[tokio::test]
async fn encrypted_listeners_are_advertised() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    for (enabled, cert, key, name) in [
        (
            &mut config.dot.enabled,
            &mut config.dot.cert_path,
            &mut config.dot.key_path,
            &mut config.dot.server_name,
        ),
        (
            &mut config.doh.enabled,
            &mut config.doh.cert_path,
            &mut config.doh.key_path,
            &mut config.doh.server_name,
        ),
    ] {
        *enabled = true;
        *cert = dir.path().join("server.crt").to_string_lossy().to_string();
        *key = dir.path().join("server.key").to_string_lossy().to_string();
        *name = "dns.daygle.test".to_string();
    }
    config.dot.self_signed = true;
    config.doh.self_signed = true;
    config.doh.http3 = true;
    config.dot.port = 0;
    config.doh.port = 0;
    let server = spawn(config).await;
    let udp = server.udp_addr.unwrap();

    let reply = udp_query(udp, "_dns.resolver.arpa.", RecordType::SVCB).await;
    assert_eq!(reply.response_code, ResponseCode::NoError);
    let records = svcb(&reply);
    assert_eq!(records.len(), 2, "{records:?}");
    let doh = records
        .iter()
        .find(|r| r.contains("h2"))
        .expect("DoH record");
    assert!(doh.contains("dns.daygle.test."), "{doh}");
    assert!(doh.contains("h3"), "{doh}");
    assert!(doh.contains("dns-query{?dns}"), "{doh}");
    assert!(records.iter().any(|r| r.contains("dot")), "{records:?}");
    // By name too.
    let reply = udp_query(udp, "_dns.dns.daygle.test.", RecordType::SVCB).await;
    assert_eq!(svcb(&reply).len(), 2);
    // Other types and names under resolver.arpa are answered here.
    let reply = udp_query(udp, "_dns.resolver.arpa.", RecordType::A).await;
    assert!(reply.answers.is_empty() && reply.response_code == ResponseCode::NoError);
    let reply = udp_query(udp, "other.resolver.arpa.", RecordType::SVCB).await;
    assert_eq!(reply.response_code, ResponseCode::NXDomain);

    // A listener this client may not use is not advertised.
    let resp = reqwest::Client::new()
        .put(format!("http://{}/api/config", server.api_addr))
        .json(&serde_json::json!({ "dot": { "allowed_networks": ["10.0.0.0/8"] } }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    let records = svcb(&udp_query(udp, "_dns.resolver.arpa.", RecordType::SVCB).await);
    assert_eq!(records.len(), 1, "{records:?}");

    let put = |body: serde_json::Value| {
        let url = format!("http://{}/api/config", server.api_addr);
        async move {
            let resp = reqwest::Client::new()
                .put(url)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
        }
    };

    // The targets are derived once per configuration: a new name applies
    // to the very next query, by `_dns.resolver.arpa` and by name.
    put(serde_json::json!({ "ddr": { "enabled": true, "name": "other.daygle.test" } })).await;
    let records = svcb(&udp_query(udp, "_dns.resolver.arpa.", RecordType::SVCB).await);
    assert!(
        records.iter().all(|r| r.contains("other.daygle.test.")),
        "{records:?}"
    );
    assert_eq!(
        svcb(&udp_query(udp, "_dns.other.daygle.test.", RecordType::SVCB).await).len(),
        1
    );

    // With DNS accounts required, a device that switched over would carry
    // no account and be refused: nothing is advertised.
    put(serde_json::json!({
        "accounts": { "domain": "dns.daygle.test", "require": true }
    }))
    .await;
    let reply = udp_query(udp, "_dns.resolver.arpa.", RecordType::SVCB).await;
    assert!(reply.answers.is_empty() && reply.response_code == ResponseCode::NoError);
    put(serde_json::json!({ "accounts": { "domain": "dns.daygle.test", "require": false } })).await;
    assert_eq!(
        svcb(&udp_query(udp, "_dns.resolver.arpa.", RecordType::SVCB).await).len(),
        1
    );

    // Off: nothing is advertised.
    let resp = reqwest::Client::new()
        .put(format!("http://{}/api/config", server.api_addr))
        .json(&serde_json::json!({ "ddr": { "enabled": false } }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let reply = udp_query(udp, "_dns.resolver.arpa.", RecordType::SVCB).await;
    assert!(reply.answers.is_empty() && reply.response_code == ResponseCode::NoError);

    shutdown(server).await;
}

/// A wildcard-only certificate (`*.dns.daygle.test`, as an ACME DNS-01
/// order makes) covers no single host name: its stored server name is the
/// wildcard itself, which no device can connect to. Nothing is advertised
/// for that listener until the DDR name names a host under the wildcard.
#[tokio::test]
async fn a_wildcard_only_certificate_needs_a_ddr_name() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let (cert_pem, key_pem) =
        daygle_dns_dot::generate_self_signed_pem("*.dns.daygle.test").unwrap();
    daygle_dns_authoritative::ZoneStore::open(&db.to_string_lossy())
        .unwrap()
        .put_tls_certificate(&daygle_dns_authoritative::TlsCertificate {
            name: "wildcard".to_string(),
            server_name: "*.dns.daygle.test".to_string(),
            cert_pem,
            key_pem,
            created_at: chrono::Utc::now().to_rfc3339(),
        })
        .unwrap();
    let mut config = base_config(&db);
    config.dot.enabled = true;
    config.dot.port = 0;
    config.dot.certificate = "wildcard".to_string();
    config.dot.server_name = "dns.daygle.test".to_string();
    let server = spawn(config).await;
    let udp = server.udp_addr.unwrap();

    let reply = udp_query(udp, "_dns.resolver.arpa.", RecordType::SVCB).await;
    assert!(svcb(&reply).is_empty(), "{:?}", svcb(&reply));
    let warned = server.logs.entries().into_iter().any(|e| {
        e.message.contains("does not advertise DoT") && e.message.contains("DDR server name")
    });
    assert!(warned, "the listener start explains why");

    let resp = reqwest::Client::new()
        .put(format!("http://{}/api/config", server.api_addr))
        .json(&serde_json::json!({ "ddr": { "enabled": true, "name": "ddr.dns.daygle.test" } }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    let records = svcb(&udp_query(udp, "_dns.resolver.arpa.", RecordType::SVCB).await);
    assert_eq!(records.len(), 1, "{records:?}");
    assert!(records[0].contains("ddr.dns.daygle.test."), "{records:?}");

    shutdown(server).await;
}
