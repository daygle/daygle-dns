//! Integration tests: DNSSEC maintenance - a signed zone serves its DNSKEY
//! with RRSIGs, and automatic rollover transitions are observable over the
//! wire: two DNSKEYs while double-signing, the old key stays published while
//! retired, then only the new key remains. The zone stays signed throughout.

use crate::common;

use std::time::Duration;

use common::*;
use daygle_dns_authoritative::model::{RecordInput, ZoneInput};
use daygle_dns_authoritative::DnssecMaintenance;
use daygle_dns_core::config::DaygleConfig;
use hickory_proto::dnssec::PublicKey;
use hickory_proto::op::{Edns, Message, ResponseCode};
use hickory_proto::rr::RecordType;

/// DNSSEC config with 1-day rollover thresholds so backdated keys drive the
/// full state machine inside the test. The spawned maintenance task's
/// interval is long enough to stay idle; rollover steps are invoked manually
/// for determinism.
fn dnssec_config(db: &std::path::Path) -> DaygleConfig {
    let mut cfg = base_config(db);
    cfg.authoritative.dnssec_enabled = true;
    cfg.authoritative.dnssec_sig_validity_days = 14;
    cfg.authoritative.dnssec_rollover_days = 1;
    cfg.authoritative.dnssec_rollover_overlap_days = 1;
    cfg.authoritative.dnssec_rollover_retire_days = 1;
    cfg.authoritative.dnssec_maintenance_secs = 3600;
    cfg
}

/// Query over UDP with the DO bit set (EDNS), so answers carry RRSIGs.
async fn udp_query_do(addr: std::net::SocketAddr, name: &str, rtype: RecordType) -> Message {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client socket");
    let mut msg = query_message(name, rtype);
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    msg.set_edns(edns);
    let bytes = msg.to_vec().expect("encode query");
    socket.send_to(&bytes, addr).await.expect("send query");
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("timeout waiting for response")
        .expect("receive response");
    Message::from_vec(&buf[..n]).expect("decode response")
}

fn dnskey_count(msg: &Message) -> usize {
    msg.answers
        .iter()
        .filter(|r| r.record_type() == RecordType::DNSKEY)
        .count()
}

fn rrsig_count(msg: &Message) -> usize {
    msg.answers
        .iter()
        .filter(|r| r.record_type() == RecordType::RRSIG)
        .count()
}

async fn seed_zone(server: &daygle_dns::BoundServer, name: &str) -> String {
    let store = server.catalog.store();
    let zone = store
        .create_zone(&ZoneInput {
            name: name.to_string(),
            ..Default::default()
        })
        .unwrap();
    store
        .upsert_record(
            &zone.id,
            &RecordInput {
                name: "www".to_string(),
                rtype: "A".to_string(),
                content: "192.0.2.10".to_string(),
                ttl: 300,
                priority: 0,
                disabled: false,
            },
        )
        .unwrap();
    server.catalog.reload().unwrap();
    zone.id
}

/// Run one rollover pass against the server's store + catalog.
fn pass_rollover(server: &daygle_dns::BoundServer) {
    let settings = server.catalog.settings().clone();
    let maintenance = DnssecMaintenance::new(
        server.catalog.store().clone(),
        server.catalog.clone(),
        &settings,
    );
    maintenance.process_rollover().unwrap();
}

/// A signed zone serves its DNSKEY, and the RRset is signed.
#[tokio::test]
async fn signed_zone_serves_dnskey_and_rrsigs() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(dnssec_config(&db)).await;
    let zone_id = seed_zone(&server, "signed.test").await;
    server.catalog.sign_zone(&zone_id).unwrap();

    let udp = server.udp_addr.expect("UDP enabled");
    let reply = udp_query_do(udp, "signed.test.", RecordType::DNSKEY).await;
    assert_eq!(reply.response_code, ResponseCode::NoError);
    assert_eq!(dnskey_count(&reply), 1, "one DNSKEY expected");
    assert!(rrsig_count(&reply) >= 1, "DNSKEY RRset must be signed");

    // The served DNSKEY flags mark it as a zone-signing key.
    let dnskey = reply
        .answers
        .iter()
        .find(|r| r.record_type() == RecordType::DNSKEY)
        .unwrap();
    match &dnskey.data {
        hickory_proto::rr::RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::DNSKEY(
            key,
        )) => {
            assert!(key.zone_key(), "zone key flag expected");
            assert!(key.secure_entry_point(), "SEP (KSK) flag expected");
        }
        other => panic!("unexpected DNSKEY rdata: {other:?}"),
    }

    // Plain A answers still work alongside DNSSEC.
    let reply = udp_query(udp, "www.signed.test.", RecordType::A).await;
    assert_eq!(first_answer(&reply).as_deref(), Some("192.0.2.10"));

    shutdown(server).await;
}

/// Rollover over the wire: two DNSKEYs during double-signing, the old key
/// stays published while retired, then only the new key remains - and the
/// zone stays signed at every step.
#[tokio::test]
async fn rollover_transitions_are_served() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(dnssec_config(&db)).await;
    let store = server.catalog.store();
    let zone_id = seed_zone(&server, "roll.test").await;
    let udp = server.udp_addr.expect("UDP enabled");

    // The first key is backdated 2 days (past the 1-day rollover threshold)
    // and the zone is signed with it.
    let (algorithm, der) = daygle_dns_authoritative::generate_signing_key("").unwrap();
    store
        .store_signing_key_created(
            &zone_id,
            algorithm,
            &der,
            chrono::Utc::now() - chrono::Duration::hours(48),
        )
        .unwrap();
    server.catalog.reload().unwrap();

    // Baseline: one DNSKEY, signed.
    let reply = udp_query_do(udp, "roll.test.", RecordType::DNSKEY).await;
    assert_eq!(dnskey_count(&reply), 1);
    assert!(rrsig_count(&reply) >= 1);

    // Pass 1: new key generated -> two DNSKEYs published (double-signing).
    pass_rollover(&server);
    let reply = udp_query_do(udp, "roll.test.", RecordType::DNSKEY).await;
    assert_eq!(dnskey_count(&reply), 2, "pre-publish: both keys served");
    assert!(rrsig_count(&reply) >= 1);

    // The old key keeps signing until its successor has been out for the
    // overlap (1 day here).
    pass_rollover(&server);
    assert!(store
        .list_signing_keys(&zone_id)
        .unwrap()
        .iter()
        .all(|k| k.is_active()));
    let successor = store.list_signing_keys(&zone_id).unwrap().pop().unwrap();
    store
        .set_key_created_at(
            &successor.id,
            chrono::Utc::now() - chrono::Duration::hours(25),
        )
        .unwrap();

    // Pass 2: old key retired -> still two DNSKEYs (grace publication),
    // signed by the surviving key.
    pass_rollover(&server);
    let reply = udp_query_do(udp, "roll.test.", RecordType::DNSKEY).await;
    assert_eq!(dnskey_count(&reply), 2, "retired key stays published");
    assert!(rrsig_count(&reply) >= 1);

    // Age the retirement past the grace period and advance once more: only
    // the new key remains, and the zone keeps serving signed answers.
    let old_key = store
        .list_signing_keys(&zone_id)
        .unwrap()
        .into_iter()
        .find(|k| k.is_retired())
        .unwrap();
    store
        .set_key_retired_at(
            &old_key.id,
            chrono::Utc::now() - chrono::Duration::hours(96),
        )
        .unwrap();
    pass_rollover(&server);
    let reply = udp_query_do(udp, "roll.test.", RecordType::DNSKEY).await;
    assert_eq!(dnskey_count(&reply), 1, "old key fully removed");
    assert!(rrsig_count(&reply) >= 1);

    // Exactly one active key remains.
    let stored = store.list_signing_keys(&zone_id).unwrap();
    assert_eq!(stored.len(), 1);
    assert!(stored[0].is_active());

    shutdown(server).await;
}

/// Every supported algorithm name (canonical, number, default fallback)
/// generates a key of the right DNSSEC algorithm number.
#[test]
fn each_supported_algorithm_generates_a_key() {
    for (name, id) in [
        ("", 13),
        ("ECDSAP256SHA256", 13),
        ("13", 13),
        ("ECDSAP384SHA384", 14),
        ("14", 14),
        ("ED25519", 15),
        ("15", 15),
    ] {
        let (algorithm, der) = daygle_dns_authoritative::generate_signing_key(name).unwrap();
        assert_eq!(algorithm, id, "wrong id for {name:?}");
        assert!(!der.is_empty());
    }
    // An unknown name falls back to the default so signing never stalls.
    assert_eq!(
        daygle_dns_authoritative::generate_signing_key("RSA")
            .unwrap()
            .0,
        13
    );
}

/// The configured signing algorithm is what new keys get, here Ed25519
/// (15): the served DNSKEY and every RRSIG in the zone carry algorithm 15.
#[tokio::test]
async fn signing_uses_the_configured_algorithm() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let mut cfg = dnssec_config(&db);
    cfg.authoritative.dnssec_algorithm = "ED25519".to_string();
    let server = spawn(cfg).await;
    let zone_id = seed_zone(&server, "ed.test").await;
    server.catalog.sign_zone(&zone_id).unwrap();

    let udp = server.udp_addr.expect("UDP enabled");
    let reply = udp_query_do(udp, "ed.test.", RecordType::DNSKEY).await;
    assert_eq!(reply.response_code, ResponseCode::NoError);

    let dnskey = reply
        .answers
        .iter()
        .find(|r| r.record_type() == RecordType::DNSKEY)
        .expect("DNSKEY expected");
    let hickory_proto::rr::RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::DNSKEY(key)) =
        &dnskey.data
    else {
        panic!("unexpected DNSKEY rdata");
    };
    assert_eq!(
        u8::from(key.public_key().algorithm()),
        15,
        "DNSKEY must use Ed25519"
    );

    let rrsigs: Vec<&hickory_proto::rr::Record> = reply
        .answers
        .iter()
        .filter(|r| r.record_type() == RecordType::RRSIG)
        .collect();
    assert!(!rrsigs.is_empty(), "signatures expected");
    for rrsig in rrsigs {
        let hickory_proto::rr::RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(sig)) =
            &rrsig.data
        else {
            panic!("unexpected RRSIG rdata");
        };
        assert_eq!(
            u8::from(sig.input().algorithm),
            15,
            "RRSIG must use Ed25519"
        );
    }

    shutdown(server).await;
}

fn authority_types(msg: &Message) -> Vec<RecordType> {
    msg.authorities.iter().map(|r| r.record_type()).collect()
}

/// A zone signed with NSEC3 proves non-existence with NSEC3 records and
/// publishes NSEC3PARAM; signing it again with NSEC switches back.
#[tokio::test]
async fn nsec3_denial_of_existence() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(dnssec_config(&db)).await;
    let zone_id = seed_zone(&server, "hashed.test").await;
    server
        .catalog
        .sign_zone_with(&zone_id, Some(true), &daygle_dns_authoritative::store::any)
        .unwrap();
    assert!(server.catalog.store().zone_nsec3(&zone_id).unwrap());

    let udp = server.udp_addr.expect("UDP enabled");
    let reply = udp_query_do(udp, "missing.hashed.test.", RecordType::A).await;
    assert_eq!(reply.response_code, ResponseCode::NXDomain);
    let types = authority_types(&reply);
    assert!(types.contains(&RecordType::NSEC3), "{types:?}");
    assert!(!types.contains(&RecordType::NSEC), "{types:?}");

    let reply = udp_query_do(udp, "hashed.test.", RecordType::NSEC3PARAM).await;
    assert_eq!(reply.response_code, ResponseCode::NoError);
    let param = reply
        .answers
        .iter()
        .find(|r| r.record_type() == RecordType::NSEC3PARAM)
        .expect("NSEC3PARAM at the apex");
    match &param.data {
        hickory_proto::rr::RData::DNSSEC(
            hickory_proto::dnssec::rdata::DNSSECRData::NSEC3PARAM(p),
        ) => {
            assert_eq!(p.iterations(), 0, "RFC 9276: no extra iterations");
            assert!(p.salt().is_empty(), "RFC 9276: no salt");
        }
        other => panic!("unexpected NSEC3PARAM rdata: {other:?}"),
    }

    // NODATA is proven with NSEC3 too.
    let reply = udp_query_do(udp, "www.hashed.test.", RecordType::TXT).await;
    assert_eq!(reply.response_code, ResponseCode::NoError);
    assert!(authority_types(&reply).contains(&RecordType::NSEC3));

    // Back to NSEC; the key stays the same.
    let keys = server.catalog.store().list_signing_keys(&zone_id).unwrap();
    server
        .catalog
        .sign_zone_with(&zone_id, Some(false), &daygle_dns_authoritative::store::any)
        .unwrap();
    assert_eq!(
        server
            .catalog
            .store()
            .list_signing_keys(&zone_id)
            .unwrap()
            .len(),
        keys.len()
    );
    let reply = udp_query_do(udp, "missing.hashed.test.", RecordType::A).await;
    assert_eq!(reply.response_code, ResponseCode::NXDomain);
    let types = authority_types(&reply);
    assert!(types.contains(&RecordType::NSEC), "{types:?}");
    assert!(!types.contains(&RecordType::NSEC3), "{types:?}");

    shutdown(server).await;
}

/// A signed zone publishes RFC 8078 CDS and CDNSKEY at the apex for its
/// active key so the parent can be told which DS to trust.
#[tokio::test]
async fn cds_and_cdnskey_are_published() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(dnssec_config(&db)).await;
    let zone_id = seed_zone(&server, "dele.test").await;
    server.catalog.sign_zone(&zone_id).unwrap();

    let udp = server.udp_addr.expect("UDP enabled");
    for rtype in [RecordType::CDS, RecordType::CDNSKEY] {
        let reply = udp_query_do(udp, "dele.test.", rtype).await;
        assert_eq!(reply.response_code, ResponseCode::NoError);
        let count = reply
            .answers
            .iter()
            .filter(|r| r.record_type() == rtype)
            .count();
        assert_eq!(count, 1, "one {rtype} expected");

        let record = reply
            .answers
            .iter()
            .find(|r| r.record_type() == rtype)
            .unwrap();
        match &record.data {
            hickory_proto::rr::RData::DNSSEC(
                hickory_proto::dnssec::rdata::DNSSECRData::CDNSKEY(key),
            ) => {
                assert!(key.zone_key(), "CDNSKEY zone-key flag expected");
                assert!(key.secure_entry_point(), "CDNSKEY SEP flag expected");
                assert_eq!(
                    key.algorithm().map(u8::from),
                    Some(13),
                    "CDNSKEY must carry the key's algorithm"
                );
                assert!(!key.public_key().unwrap().public_bytes().is_empty());

                // The CDNSKEY the zone publishes must mirror the DNSKEY the
                // zone serves, so what a parent reads matches what it would
                // trust from the child itself.
                let dnskey_reply = udp_query_do(udp, "dele.test.", RecordType::DNSKEY).await;
                let served_dnskey = dnskey_reply
                    .answers
                    .iter()
                    .find(|r| r.record_type() == RecordType::DNSKEY)
                    .unwrap();
                let hickory_proto::rr::RData::DNSSEC(
                    hickory_proto::dnssec::rdata::DNSSECRData::DNSKEY(dnskey),
                ) = &served_dnskey.data
                else {
                    panic!("unexpected DNSKEY rdata");
                };
                assert_eq!(
                    dnskey.public_key().public_bytes(),
                    key.public_key().unwrap().public_bytes(),
                    "CDNSKEY must mirror the served DNSKEY"
                );
            }
            hickory_proto::rr::RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::CDS(
                ds,
            )) => {
                assert_eq!(u8::from(ds.algorithm().unwrap()), 13);
                assert_eq!(
                    u8::from(ds.digest_type()),
                    2,
                    "CDS digest must be SHA-256 (RFC 4509)"
                );
                assert_eq!(ds.digest().len(), 32, "SHA-256 digest is 32 bytes");
            }
            other => panic!("unexpected rdata for {rtype}: {other:?}"),
        }
    }

    shutdown(server).await;
}

/// Over the API: `sign` with no body signs with NSEC, `{nsec3}` switches,
/// and the zone list reports the choice.
#[tokio::test]
async fn api_signs_with_nsec_or_nsec3() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(dnssec_config(&db)).await;
    let zone_id = seed_zone(&server, "api.test").await;
    let client = reqwest::Client::new();
    let api = format!("http://{}/api", server.api_addr);
    let zone = || async {
        let zones: serde_json::Value = client
            .get(format!("{api}/zones"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        zones
            .as_array()
            .unwrap()
            .iter()
            .find(|z| z["id"] == zone_id.as_str())
            .unwrap()
            .clone()
    };
    let sign = format!("{api}/zones/{zone_id}/sign");

    let resp = client.post(&sign).send().await.unwrap();
    assert_eq!(resp.status(), 204);
    let z = zone().await;
    assert_eq!(
        (z["dnssec"].as_bool(), z["nsec3"].as_bool()),
        (Some(true), Some(false))
    );

    let resp = client
        .post(&sign)
        .json(&serde_json::json!({ "nsec3": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert_eq!(zone().await["nsec3"], true);
    // No body keeps the choice.
    client.post(&sign).send().await.unwrap();
    assert_eq!(zone().await["nsec3"], true);

    let resp = client
        .post(&sign)
        .json(&serde_json::json!({ "nsec3": "yes" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error());

    shutdown(server).await;
}
