//! Integration tests: minimal `ANY` answers over UDP (RFC 8482), and the
//! UDP listener spread over several SO_REUSEPORT sockets.

use crate::common;

use std::collections::BTreeSet;

use common::*;
use daygle_dns::BoundServer;
use daygle_dns_authoritative::model::{RecordInput, SplitHorizonEntryInput, ZoneInput};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;

/// A zone whose `www` holds three RRsets: A (two records), MX and TXT; and
/// a split-horizon name, `www.split.test`, answering every client with an
/// A and an AAAA RRset.
///
/// The zone's own `ANY` answers already hold one RRset (Hickory's zone
/// store picks one, as RFC 8482 allows); the split-horizon answers, like
/// recursive ones and RPZ local data, are the ones the responder cuts down.
async fn spawn_with_zone(
    minimal_any: bool,
    udp_sockets: usize,
) -> (BoundServer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.server.minimal_any = minimal_any;
    config.server.udp_sockets = udp_sockets;
    let server = spawn(config).await;
    let store = server.catalog.store();
    let zone = store
        .create_zone(&ZoneInput {
            name: "any.test".to_string(),
            ..Default::default()
        })
        .unwrap();
    for (rtype, content, priority) in [
        ("A", "192.0.2.1", 0),
        ("A", "192.0.2.2", 0),
        ("MX", "10 mail.any.test.", 0),
        ("TXT", "v=spf1 -all", 0),
    ] {
        store
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: "www".to_string(),
                    rtype: rtype.to_string(),
                    content: content.to_string(),
                    ttl: 300,
                    priority,
                    disabled: false,
                },
            )
            .unwrap();
    }
    store
        .create_split_horizon_entry(&SplitHorizonEntryInput {
            domain: "www.split.test".to_string(),
            networks: vec![],
            ips: vec!["10.0.0.5".to_string(), "2001:db8::5".to_string()],
            records: vec![],
            ttl: 30,
            disabled: false,
        })
        .unwrap();
    server.catalog.reload().unwrap();
    (server, dir)
}

fn types(msg: &hickory_proto::op::Message) -> BTreeSet<RecordType> {
    msg.answers.iter().map(|r| r.record_type()).collect()
}

const BOTH: [RecordType; 2] = [RecordType::A, RecordType::AAAA];

#[tokio::test]
async fn a_udp_any_query_gets_one_rrset() {
    let (server, _dir) = spawn_with_zone(true, 1).await;
    let udp = server.udp_addr.unwrap();
    let reply = udp_query(udp, "www.split.test.", RecordType::ANY).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    let kept = types(&reply);
    assert_eq!(kept.len(), 1, "one RRset, got {kept:?}");

    // A hosted zone's answer is one whole RRset too: both A records when
    // the A RRset is the one picked.
    let reply = udp_query(udp, "www.any.test.", RecordType::ANY).await;
    let kept = types(&reply);
    assert_eq!(kept.len(), 1, "one RRset, got {kept:?}");
    if kept.contains(&RecordType::A) {
        assert_eq!(reply.answers.len(), 2);
    }

    // Other query types are untouched.
    let reply = udp_query(udp, "www.any.test.", RecordType::A).await;
    assert_eq!(reply.answers.len(), 2);
    shutdown(server).await;
}

#[tokio::test]
async fn a_tcp_any_query_gets_every_rrset() {
    let (server, _dir) = spawn_with_zone(true, 1).await;
    let reply = tcp_query(server.tcp_addr.unwrap(), "www.split.test.", RecordType::ANY).await;
    assert_eq!(types(&reply), BTreeSet::from(BOTH));
    shutdown(server).await;
}

#[tokio::test]
async fn minimal_any_can_be_turned_off() {
    let (server, _dir) = spawn_with_zone(false, 1).await;
    let reply = udp_query(server.udp_addr.unwrap(), "www.split.test.", RecordType::ANY).await;
    assert_eq!(types(&reply), BTreeSet::from(BOTH));
    shutdown(server).await;
}

#[tokio::test]
async fn an_any_query_for_a_missing_name_is_still_nxdomain() {
    let (server, _dir) = spawn_with_zone(true, 1).await;
    let reply = udp_query(server.udp_addr.unwrap(), "nope.any.test.", RecordType::ANY).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
    assert!(reply.answers.is_empty());
    assert!(!reply.authorities.is_empty(), "the SOA stays");
    shutdown(server).await;
}

/// Several sockets share the UDP port: queries from many client ports (the
/// kernel spreads them across the sockets) are all answered.
#[tokio::test]
async fn a_udp_listener_on_several_sockets_answers_every_client() {
    let (server, _dir) = spawn_with_zone(true, 4).await;
    let addr = server.udp_addr.unwrap();
    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..32 {
        clients.spawn(async move { udp_query(addr, "www.any.test.", RecordType::A).await });
    }
    while let Some(reply) = clients.join_next().await {
        assert_eq!(reply.unwrap().answers.len(), 2);
    }
    shutdown(server).await;
}
