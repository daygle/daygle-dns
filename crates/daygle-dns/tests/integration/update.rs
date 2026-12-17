//! Integration test: RFC 2136 dynamic updates (UPDATE) with write-through to
//! SQLite and immediate catalog reload.

use crate::common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use daygle_dns_authoritative::model::{RecordInput, ZoneInput};
use daygle_dns_core::config::DaygleConfig;
use hickory_proto::op::update_message::UpdateMessage;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

fn config_with_updates(db: &std::path::Path) -> DaygleConfig {
    let mut cfg = base_config(db);
    cfg.authoritative.allow_dynamic_updates = true;
    // Unsigned updates need a client allow-list.
    cfg.authoritative.update_networks = vec!["127.0.0.1".to_string()];
    cfg
}

/// Build an UPDATE message targeting `zone` with the given prerequisites and
/// updates.
fn update_message(zone: &str, prereqs: Vec<Record>, updates: Vec<Record>) -> Message {
    let mut msg = Message::new(0x2a01, MessageType::Query, OpCode::Update);
    msg.add_zone(Query::query(
        Name::from_utf8(zone).expect("valid zone name"),
        RecordType::SOA,
    ));
    for prereq in prereqs {
        msg.add_pre_requisite(prereq);
    }
    for update in updates {
        msg.add_update(update);
    }
    msg
}

/// Send a message over plaintext UDP and return the response.
async fn udp_send(addr: SocketAddr, msg: &Message) -> Message {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client socket");
    let bytes = msg.to_vec().expect("encode message");
    socket.send_to(&bytes, addr).await.expect("send message");
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("timeout waiting for response")
        .expect("receive response");
    Message::from_vec(&buf[..n]).expect("decode response")
}

fn add_a_record(name: &str, ip: [u8; 4], ttl: u32) -> Record {
    Record::from_rdata(
        Name::from_utf8(name).expect("valid name"),
        ttl,
        RData::A(A(ip.into())),
    )
}

fn delete_rrset(name: &str, rtype: RecordType) -> Record {
    let mut record = Record::from_rdata(
        Name::from_utf8(name).expect("valid name"),
        0,
        RData::Update0(rtype),
    );
    record.dns_class = DNSClass::ANY;
    record
}

/// Prerequisite "name is not in use" (class NONE, type ANY).
fn prereq_name_not_in_use(name: &str) -> Record {
    let mut record = Record::from_rdata(
        Name::from_utf8(name).expect("valid name"),
        0,
        RData::Update0(RecordType::ANY),
    );
    record.dns_class = DNSClass::NONE;
    record
}

/// Prerequisite "RRset exists (value independent)" (class ANY, type `rtype`).
fn prereq_rrset_exists(name: &str, rtype: RecordType) -> Record {
    let mut record = Record::from_rdata(
        Name::from_utf8(name).expect("valid name"),
        0,
        RData::Update0(rtype),
    );
    record.dns_class = DNSClass::ANY;
    record
}

async fn setup_zone(server: &daygle_dns::BoundServer, name: &str) -> String {
    let store = server.catalog.store();
    let zone = store
        .create_zone(&ZoneInput {
            name: name.to_string(),
            ..Default::default()
        })
        .unwrap();
    server.catalog.reload().unwrap();
    zone.id
}

#[tokio::test]
async fn update_adds_record_and_answers_live() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(config_with_updates(&db)).await;
    let zone_id = setup_zone(&server, "upd.test").await;
    let udp = server.udp_addr.expect("UDP is enabled");

    // Add host.upd.test A 192.0.2.99, guarded by "name is not in use".
    let msg = update_message(
        "upd.test.",
        vec![prereq_name_not_in_use("host.upd.test.")],
        vec![add_a_record("host.upd.test.", [192, 0, 2, 99], 300)],
    );
    let resp = udp_send(udp, &msg).await;
    assert_eq!(resp.response_code, ResponseCode::NoError);

    // The record is immediately served authoritatively.
    let query = udp_query(udp, "host.upd.test.", RecordType::A).await;
    assert_eq!(query.response_code, ResponseCode::NoError);
    assert_eq!(first_answer(&query).as_deref(), Some("192.0.2.99"));

    // The serial was bumped by the update.
    let zone = server.catalog.store().get_zone(&zone_id).unwrap().unwrap();
    assert!(zone.serial > 1);

    shutdown(server).await;
}

#[tokio::test]
async fn update_prerequisite_failures_return_rcodes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(config_with_updates(&db)).await;
    setup_zone(&server, "prereq.test").await;
    let udp = server.udp_addr.expect("UDP is enabled");

    // Add the record first (no prereqs).
    let add = update_message(
        "prereq.test.",
        vec![],
        vec![add_a_record("box.prereq.test.", [192, 0, 2, 10], 60)],
    );
    assert_eq!(
        udp_send(udp, &add).await.response_code,
        ResponseCode::NoError
    );

    // "Name is not in use" now fails with YXDOMAIN.
    let again = update_message(
        "prereq.test.",
        vec![prereq_name_not_in_use("box.prereq.test.")],
        vec![add_a_record("box.prereq.test.", [192, 0, 2, 11], 60)],
    );
    assert_eq!(
        udp_send(udp, &again).await.response_code,
        ResponseCode::YXDomain
    );

    // "RRset exists" for an absent name fails with NXRRSet.
    let missing = update_message(
        "prereq.test.",
        vec![prereq_rrset_exists("ghost.prereq.test.", RecordType::A)],
        vec![add_a_record("ghost.prereq.test.", [192, 0, 2, 12], 60)],
    );
    assert_eq!(
        udp_send(udp, &missing).await.response_code,
        ResponseCode::NXRRSet
    );

    // The failed updates left nothing behind.
    let query = udp_query(udp, "ghost.prereq.test.", RecordType::A).await;
    assert_eq!(query.response_code, ResponseCode::NXDomain);

    shutdown(server).await;
}

#[tokio::test]
async fn value_dependent_prerequisites_match_the_whole_rrset() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(config_with_updates(&dir.path().join("daygle-dns.db"))).await;
    setup_zone(&server, "exact.test").await;
    let udp = server.udp_addr.unwrap();
    let name = "box.exact.test.";
    let one = add_a_record(name, [192, 0, 2, 10], 0);
    let two = add_a_record(name, [192, 0, 2, 11], 0);
    let seed = update_message("exact.test.", vec![], vec![one.clone(), two.clone()]);
    assert_eq!(
        udp_send(udp, &seed).await.response_code,
        ResponseCode::NoError
    );

    let guarded = |prereqs| {
        update_message(
            "exact.test.",
            prereqs,
            vec![add_a_record("new.exact.test.", [192, 0, 2, 12], 60)],
        )
    };
    assert_eq!(
        udp_send(udp, &guarded(vec![one.clone()]))
            .await
            .response_code,
        ResponseCode::NXRRSet
    );
    assert_eq!(
        udp_query(udp, "new.exact.test.", RecordType::A)
            .await
            .response_code,
        ResponseCode::NXDomain
    );
    assert_eq!(
        udp_send(udp, &guarded(vec![two, one])).await.response_code,
        ResponseCode::NoError
    );
    shutdown(server).await;
}

#[tokio::test]
async fn value_dependent_prerequisites_compare_dns_names_case_insensitively() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(config_with_updates(&dir.path().join("daygle-dns.db"))).await;
    let zone_id = setup_zone(&server, "case.test").await;
    server
        .catalog
        .store()
        .upsert_record(
            &zone_id,
            &RecordInput {
                name: "alias.case.test".to_string(),
                rtype: "CNAME".to_string(),
                content: "Target.Case.Test.".to_string(),
                ttl: 300,
                priority: 0,
                disabled: false,
            },
        )
        .unwrap();
    server.catalog.reload().unwrap();
    let prereq = Record::from_rdata(
        Name::from_utf8("alias.case.test.").unwrap(),
        0,
        RData::try_from_str(RecordType::CNAME, "target.case.test.").unwrap(),
    );
    let msg = update_message(
        "case.test.",
        vec![prereq],
        vec![add_a_record("new.case.test.", [192, 0, 2, 12], 60)],
    );
    assert_eq!(
        udp_send(server.udp_addr.unwrap(), &msg).await.response_code,
        ResponseCode::NoError
    );
    shutdown(server).await;
}

#[tokio::test]
async fn malformed_update_prerequisite_and_delete_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(config_with_updates(&dir.path().join("daygle-dns.db"))).await;
    setup_zone(&server, "malformed.test").await;
    let udp = server.udp_addr.unwrap();
    let mut prerequisite = prereq_name_not_in_use("box.malformed.test.");
    prerequisite.ttl = 1;
    let msg = update_message(
        "malformed.test.",
        vec![prerequisite],
        vec![add_a_record("box.malformed.test.", [192, 0, 2, 10], 60)],
    );
    assert_eq!(
        udp_send(udp, &msg).await.response_code,
        ResponseCode::FormErr
    );
    let mut deletion = delete_rrset("box.malformed.test.", RecordType::A);
    deletion.ttl = 1;
    let msg = update_message("malformed.test.", vec![], vec![deletion]);
    assert_eq!(
        udp_send(udp, &msg).await.response_code,
        ResponseCode::FormErr
    );
    assert_eq!(
        udp_query(udp, "box.malformed.test.", RecordType::A)
            .await
            .response_code,
        ResponseCode::NXDomain
    );
    shutdown(server).await;
}

#[tokio::test]
async fn update_delete_rrset_and_persistence_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(config_with_updates(&db)).await;
    let zone_id = setup_zone(&server, "persist.test").await;
    let udp = server.udp_addr.expect("UDP is enabled");

    // Seed a record through the API path (store) and one through UPDATE.
    server
        .catalog
        .store()
        .upsert_record(
            &zone_id,
            &RecordInput {
                name: "seed.persist.test".to_string(),
                rtype: "A".to_string(),
                content: "192.0.2.1".to_string(),
                ttl: 300,
                priority: 0,
                disabled: false,
            },
        )
        .unwrap();
    server.catalog.reload().unwrap();

    let add = update_message(
        "persist.test.",
        vec![],
        vec![add_a_record("dyn.persist.test.", [192, 0, 2, 77], 300)],
    );
    assert_eq!(
        udp_send(udp, &add).await.response_code,
        ResponseCode::NoError
    );
    let q = udp_query(udp, "dyn.persist.test.", RecordType::A).await;
    assert_eq!(first_answer(&q).as_deref(), Some("192.0.2.77"));

    // Delete dyn.persist.test A RRset; seed.persist.test must survive.
    let del = update_message(
        "persist.test.",
        vec![],
        vec![delete_rrset("dyn.persist.test.", RecordType::A)],
    );
    assert_eq!(
        udp_send(udp, &del).await.response_code,
        ResponseCode::NoError
    );
    let gone = udp_query(udp, "dyn.persist.test.", RecordType::A).await;
    assert_eq!(gone.response_code, ResponseCode::NXDomain);
    let kept = udp_query(udp, "seed.persist.test.", RecordType::A).await;
    assert_eq!(first_answer(&kept).as_deref(), Some("192.0.2.1"));

    // Add dyn.persist.test again so it exists in the DB when we restart.
    let re_add = update_message(
        "persist.test.",
        vec![prereq_name_not_in_use("dyn.persist.test.")],
        vec![add_a_record("dyn.persist.test.", [192, 0, 2, 77], 300)],
    );
    assert_eq!(
        udp_send(udp, &re_add).await.response_code,
        ResponseCode::NoError
    );

    shutdown(server).await;

    // The dynamically added record persists in SQLite across a restart.
    let restarted = spawn(config_with_updates(&db)).await;
    let again = udp_query(
        restarted.udp_addr.unwrap(),
        "dyn.persist.test.",
        RecordType::A,
    )
    .await;
    assert_eq!(first_answer(&again).as_deref(), Some("192.0.2.77"));

    shutdown(restarted).await;
}

/// A named network gates dynamic updates: the list names `LAN`, and
/// widening LAN through the API lets the update through.
#[tokio::test]
async fn update_acl_accepts_named_networks() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let mut config = config_with_updates(&db);
    config.authoritative.update_networks = vec!["LAN".to_string()];
    config.networks = vec![daygle_dns_core::config::NamedNetwork {
        name: "LAN".to_string(),
        cidrs: vec!["10.0.0.0/8".to_string()],
        description: String::new(),
    }];
    let server = spawn(config).await;
    setup_zone(&server, "named-upd.test").await;
    let udp = server.udp_addr.expect("UDP is enabled");
    let api = format!("http://{}/api", server.api_addr);
    let client = reqwest::Client::new();

    // 127.0.0.1 is not in LAN, so the update is refused.
    let msg = update_message(
        "named-upd.test.",
        vec![],
        vec![add_a_record("x.named-upd.test.", [192, 0, 2, 7], 60)],
    );
    let resp = udp_send(udp, &msg).await;
    assert_eq!(resp.response_code, ResponseCode::Refused);

    // Widening LAN to cover the test client lets the update through.
    let resp = client
        .post(format!("{api}/networks"))
        .json(&serde_json::json!({
            "original_name": "LAN",
            "name": "LAN",
            "cidrs": ["127.0.0.0/8"],
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    let resp = udp_send(udp, &msg).await;
    assert_eq!(resp.response_code, ResponseCode::NoError);

    shutdown(server).await;
}

/// Updates on, but neither a client allow-list nor a TSIG key for the
/// zone: an unauthenticated update from anywhere is refused.
#[tokio::test]
async fn open_unsigned_update_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let mut config = config_with_updates(&db);
    config.authoritative.update_networks.clear();
    let server = spawn(config).await;
    setup_zone(&server, "open.test").await;
    let udp = server.udp_addr.expect("UDP is enabled");

    let msg = update_message(
        "open.test.",
        vec![],
        vec![add_a_record("x.open.test.", [192, 0, 2, 6], 60)],
    );
    let resp = udp_send(udp, &msg).await;
    assert_eq!(resp.response_code, ResponseCode::Refused);
    let query = udp_query(udp, "x.open.test.", RecordType::A).await;
    assert_eq!(query.response_code, ResponseCode::NXDomain);

    shutdown(server).await;
}

/// Authenticated UPDATE replies must carry a valid request-chained TSIG,
/// including error replies and EDNS cookie options.
#[tokio::test]
async fn signed_updates_authenticate_success_and_error_replies() {
    use daygle_dns_authoritative::tsig::{sign_request_with_mac, ResponseVerifier, TsigKey};
    use hickory_proto::op::Edns;
    use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let mut config = config_with_updates(&dir.path().join("daygle-dns.db"));
    config.authoritative.update_networks.clear();
    let key_config = daygle_dns_core::config::TsigKeyConfig {
        name: "update-key".into(),
        algorithm: "hmac-sha256".into(),
        secret: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".into(),
    };
    config.authoritative.tsig_keys = vec![key_config.clone()];
    config.authoritative.tsig_update_zones = vec!["signed.test=update-key".into()];
    let server = spawn(config).await;
    setup_zone(&server, "signed.test").await;
    let udp = server.udp_addr.unwrap();
    let key = TsigKey::from_config(&key_config).unwrap();

    let mut msg = update_message(
        "signed.test.",
        vec![prereq_name_not_in_use("host.signed.test.")],
        vec![add_a_record("host.signed.test.", [192, 0, 2, 12], 60)],
    );
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Unknown(u16::from(EdnsCode::Cookie), vec![1; 8]));
    msg.set_edns(edns);
    let (wire, request_mac) = sign_request_with_mac(&msg, &key).unwrap();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = vec![0; 4096];

    // First request applies; the duplicate fails its prerequisite. Both
    // outcomes must be signed, with a server cookie included in the MAC.
    for expected in [ResponseCode::NoError, ResponseCode::YXDomain] {
        socket.send_to(&wire, udp).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let mut verifier = ResponseVerifier::new(key.clone(), request_mac.clone());
        verifier.verify(&buf[..n]).expect("valid TSIG reply");
        verifier.finish().unwrap();
        let mut tampered = buf[..n].to_vec();
        tampered[3] ^= 1;
        assert!(ResponseVerifier::new(key.clone(), request_mac.clone())
            .verify(&tampered)
            .is_err());
        let response = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(response.response_code, expected);
        match response
            .edns
            .as_ref()
            .and_then(|e| e.option(EdnsCode::Cookie))
        {
            Some(EdnsOption::Unknown(_, cookie)) => assert_eq!(cookie.len(), 24),
            other => panic!("missing server cookie: {other:?}"),
        }
    }

    // TCP uses the same request-chained signature.
    let mut stream = tokio::net::TcpStream::connect(server.tcp_addr.unwrap())
        .await
        .unwrap();
    stream
        .write_all(&(wire.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&wire).await.unwrap();
    let mut len = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len))
        .await
        .unwrap()
        .unwrap();
    let mut body = vec![0; u16::from_be_bytes(len) as usize];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut body))
        .await
        .unwrap()
        .unwrap();
    let mut verifier = ResponseVerifier::new(key.clone(), request_mac.clone());
    verifier.verify(&body).expect("valid TCP TSIG reply");
    verifier.finish().unwrap();
    assert_eq!(
        Message::from_vec(&body).unwrap().response_code,
        ResponseCode::YXDomain
    );
    drop(stream);

    // An unsigned update cannot change a TSIG-protected zone.
    assert_eq!(
        udp_send(udp, &msg).await.response_code,
        ResponseCode::Refused
    );
    shutdown(server).await;
}

#[tokio::test]
async fn update_refused_when_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    // `base_config` leaves allow_dynamic_updates off.
    let server = spawn(base_config(&db)).await;
    setup_zone(&server, "locked.test").await;
    let udp = server.udp_addr.expect("UDP is enabled");

    let msg = update_message(
        "locked.test.",
        vec![],
        vec![add_a_record("x.locked.test.", [192, 0, 2, 5], 60)],
    );
    let resp = udp_send(udp, &msg).await;
    assert_eq!(resp.response_code, ResponseCode::Refused);

    // Nothing was written.
    let query = udp_query(udp, "x.locked.test.", RecordType::A).await;
    assert_eq!(query.response_code, ResponseCode::NXDomain);

    shutdown(server).await;
}

#[tokio::test]
async fn update_unknown_zone_is_not_auth() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(config_with_updates(&db)).await;
    let udp = server.udp_addr.expect("UDP is enabled");

    let msg = update_message(
        "nowhere.invalid.",
        vec![],
        vec![add_a_record("x.nowhere.invalid.", [192, 0, 2, 5], 60)],
    );
    let resp = udp_send(udp, &msg).await;
    assert_eq!(resp.response_code, ResponseCode::NotAuth);

    shutdown(server).await;
}

#[tokio::test]
async fn update_with_explicit_soa_writes_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(config_with_updates(&db)).await;
    let zone_id = setup_zone(&server, "soa.test").await;
    let udp = server.udp_addr.expect("UDP is enabled");

    // Update the apex SOA record with new metadata, including a serial.
    let soa = RData::try_from_str(
        RecordType::SOA,
        "ns1.soa.test. admin.soa.test. 9001 3600 600 86400 300",
    )
    .unwrap();
    let mut record = Record::from_rdata(Name::from_utf8("soa.test.").unwrap(), 300, soa);
    record.dns_class = DNSClass::IN;
    let msg = update_message("soa.test.", vec![], vec![record]);
    assert_eq!(
        udp_send(udp, &msg).await.response_code,
        ResponseCode::NoError
    );

    let zone = server.catalog.store().get_zone(&zone_id).unwrap().unwrap();
    assert_eq!(zone.serial, 9001);
    assert_eq!(zone.primary_ns, "ns1.soa.test.");
    assert_eq!(zone.minimum, 300);

    // The SOA answer reflects the new metadata.
    let q = udp_query(udp, "soa.test.", RecordType::SOA).await;
    assert_eq!(q.response_code, ResponseCode::NoError);
    assert!(first_answer(&q).unwrap().contains("9001"));

    shutdown(server).await;
}

#[tokio::test]
async fn update_refuses_deleting_last_apex_ns() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(config_with_updates(&db)).await;
    setup_zone(&server, "ns.test").await;
    let udp = server.udp_addr.expect("UDP is enabled");

    // The default zone has exactly one apex NS; deleting it must be refused.
    let msg = update_message(
        "ns.test.",
        vec![],
        vec![delete_rrset("ns.test.", RecordType::NS)],
    );
    assert_eq!(
        udp_send(udp, &msg).await.response_code,
        ResponseCode::Refused
    );

    shutdown(server).await;
}

#[tokio::test]
async fn update_replaces_last_apex_ns_in_one_message() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("daygle-dns.db");
    let server = spawn(config_with_updates(&db)).await;
    setup_zone(&server, "ns.test").await;
    let udp = server.udp_addr.expect("UDP is enabled");

    // Deleting the apex NS RRset and adding a new NS in the same message
    // leaves the zone with an apex NS: it must be applied, not refused.
    let new_ns = Record::from_rdata(
        Name::from_utf8("ns.test.").unwrap(),
        300,
        RData::NS(hickory_proto::rr::rdata::NS(
            Name::from_utf8("ns2.ns.test.").unwrap(),
        )),
    );
    let msg = update_message(
        "ns.test.",
        vec![],
        vec![delete_rrset("ns.test.", RecordType::NS), new_ns],
    );
    assert_eq!(
        udp_send(udp, &msg).await.response_code,
        ResponseCode::NoError
    );
    let query = udp_query(udp, "ns.test.", RecordType::NS).await;
    assert_eq!(query.response_code, ResponseCode::NoError);
    assert_eq!(first_answer(&query).as_deref(), Some("ns2.ns.test."));

    shutdown(server).await;
}

/// Updates to an internationalized zone apply: its names arrive and are
/// stored in punycode (they were once compared, and written, in Unicode,
/// so the zone was never found and such updates were refused).
#[tokio::test]
async fn update_to_an_internationalized_zone_applies() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(config_with_updates(&dir.path().join("daygle-dns.db"))).await;
    setup_zone(&server, "xn--bcher-kva.test").await;
    let udp = server.udp_addr.expect("UDP is enabled");

    let msg = update_message(
        "xn--bcher-kva.test.",
        vec![prereq_name_not_in_use("host.xn--bcher-kva.test.")],
        vec![add_a_record(
            "host.xn--bcher-kva.test.",
            [192, 0, 2, 77],
            300,
        )],
    );
    let resp = udp_send(udp, &msg).await;
    assert_eq!(resp.response_code, ResponseCode::NoError, "{resp:?}");
    let query = udp_query(udp, "host.xn--bcher-kva.test.", RecordType::A).await;
    assert_eq!(first_answer(&query).as_deref(), Some("192.0.2.77"));

    shutdown(server).await;
}
