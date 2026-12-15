//! Integration test: a split-horizon entry is answered from the entry's typed
//! records, not from a zone, so a record too large for one DNS message can
//! reach a lookup that way too. A lookup that would hit one skips and reports
//! it, like every other large-record path.

use crate::common;

use common::*;
use daygle_dns_authoritative::model::{SplitHorizonEntryInput, SplitHorizonRecord};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Send one query over TCP with EDNS, so the answer is not held to the 512
/// byte UDP limit and the oversized record has to be encoded.
async fn tcp_query_with_edns(addr: std::net::SocketAddr, name: &str, rtype: RecordType) -> Message {
    let mut message = Message::new(0x1234, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(
        Name::from_utf8(name).expect("valid name"),
        rtype,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(4096);
    message.edns = Some(edns);

    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect TCP");
    let bytes = message.to_vec().expect("encode query");
    let mut framed = Vec::with_capacity(bytes.len() + 2);
    framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    framed.extend_from_slice(&bytes);
    stream.write_all(&framed).await.expect("write query");

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.expect("read length");
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await.expect("read body");
    Message::from_vec(&resp).expect("decode response")
}

/// TXT RDATA of 65,475 bytes: the record comes to 65,500 bytes on the wire,
/// too large for the answer this server builds (header, question and OPT
/// record included), though a single record can still be stored and parsed.
fn oversized_txt() -> String {
    let mut strings: Vec<String> = (0..260)
        .map(|_| format!("\"{}\"", "x".repeat(250)))
        .collect();
    strings.push(format!("\"{}\"", "y".repeat(215)));
    strings.join(" ")
}

#[tokio::test]
async fn a_split_horizon_lookup_skips_a_record_it_cannot_encode() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(base_config(&dir.path().join("daygle-dns.db"))).await;
    let store = server.catalog.store();
    store
        .create_split_horizon_entry(&SplitHorizonEntryInput {
            domain: "big.split.test".to_string(),
            networks: vec![],
            ips: vec![],
            records: vec![
                SplitHorizonRecord {
                    rtype: "A".to_string(),
                    content: "192.0.2.53".to_string(),
                },
                SplitHorizonRecord {
                    rtype: "TXT".to_string(),
                    content: oversized_txt(),
                },
            ],
            ttl: 300,
            disabled: false,
        })
        .unwrap();
    // A wildcard entry holding only the oversized record: its answer must be
    // skipped too, and reported under the domain it was written for.
    store
        .create_split_horizon_entry(&SplitHorizonEntryInput {
            domain: "*.split.test".to_string(),
            networks: vec![],
            ips: vec![],
            records: vec![SplitHorizonRecord {
                rtype: "TXT".to_string(),
                content: oversized_txt(),
            }],
            ttl: 300,
            disabled: false,
        })
        .unwrap();
    server.catalog.reload().unwrap();

    let tcp = server.tcp_addr.expect("TCP enabled");

    // Before, this answer carried the oversized record and could not be
    // encoded: the client got a truncated answer. Now the entry has nothing
    // for TXT, so the query falls through - here to no zone at all, which is
    // refused with the recursion the test configuration turns off.
    let resp = tcp_query_with_edns(tcp, "big.split.test.", RecordType::TXT).await;
    assert_eq!(resp.response_code, ResponseCode::Refused);
    assert!(!resp.truncation, "the answer must not be truncated");
    assert!(
        resp.answers.is_empty(),
        "the oversized record was served: {:?}",
        resp.answers
    );

    // The entry's other records still answer.
    let resp = tcp_query(tcp, "big.split.test.", RecordType::A).await;
    assert_eq!(resp.response_code, ResponseCode::NoError);
    assert_eq!(resp.answers.len(), 1, "{:?}", resp.answers);

    // A wildcard entry's oversized record is skipped as well.
    let resp = tcp_query_with_edns(tcp, "x.split.test.", RecordType::TXT).await;
    assert!(!resp.truncation, "the answer must not be truncated");
    assert!(resp.answers.is_empty(), "{:?}", resp.answers);

    // Skipping them is reported, so the stale records can be found and removed.
    let entries = server.logs.entries();
    let logged = |name: &str| {
        entries
            .iter()
            .any(|entry| entry.component == "query" && entry.message.contains(name))
    };
    assert!(
        logged("big.split.test"),
        "the skipped record was not logged"
    );
    assert!(
        logged("*.split.test"),
        "the skipped wildcard record was not logged"
    );

    shutdown(server).await;
}
