//! Integration tests: DNS error reporting (RFC 9567).
//!
//! Authoritative side: answers from hosted zones name the configured agent
//! in the Report-Channel EDNS option. Resolver side: a fake hierarchy
//! (root 127.0.0.2, `test.` 127.0.0.3, the agent's zone 127.0.0.4 and a
//! zone that advertises the agent, then stops answering, 127.0.0.5) on one
//! unprivileged port; the failed lookup must reach the agent as a TXT
//! report query.

mod common;

use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Duration;

use common::*;
use daygle_dns_authoritative::model::{RecordInput, ZoneInput};
use daygle_dns_core::config::{DaygleConfig, ResolutionMode};
use hickory_proto::op::{Edns, Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::rdata::{NS, SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};

const REPORT_CHANNEL: u16 = 18;

fn name(n: &str) -> Name {
    Name::from_ascii(n).unwrap()
}

/// The option data naming `agent` (its uncompressed wire form).
fn agent_data(agent: &str) -> Vec<u8> {
    let mut data = Vec::new();
    for label in agent.trim_end_matches('.').split('.') {
        data.push(label.len() as u8);
        data.extend_from_slice(label.as_bytes());
    }
    data.push(0);
    data
}

fn report_channel(message: &Message) -> Option<Vec<u8>> {
    match message
        .edns
        .as_ref()?
        .option(EdnsCode::Unknown(REPORT_CHANNEL))?
    {
        EdnsOption::Unknown(_, data) => Some(data.clone()),
        _ => None,
    }
}

async fn udp_exchange(addr: std::net::SocketAddr, query: Message) -> Message {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&query.to_vec().unwrap(), addr)
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let len = tokio::time::timeout(Duration::from_secs(10), socket.recv(&mut buf))
        .await
        .expect("a reply")
        .unwrap();
    Message::from_vec(&buf[..len]).unwrap()
}

fn with_edns(mut query: Message) -> Message {
    query.set_edns(Edns::new());
    query
}

async fn spawn_authoritative(agent: &str) -> (daygle_dns::BoundServer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.authoritative.error_reporting_agent = agent.to_string();
    let server = spawn(config).await;
    let store = server.catalog.store();
    let zone = store
        .create_zone(&ZoneInput {
            name: "hosted.test".to_string(),
            ..Default::default()
        })
        .unwrap();
    store
        .upsert_record(
            &zone.id,
            &RecordInput {
                name: "www".to_string(),
                rtype: "A".to_string(),
                content: "192.0.2.1".to_string(),
                ttl: 300,
                priority: 0,
                disabled: false,
            },
        )
        .unwrap();
    server.catalog.reload().unwrap();
    (server, dir)
}

#[tokio::test]
async fn authoritative_answers_name_the_agent() {
    let (server, _dir) = spawn_authoritative("Agent.Example.").await;
    let udp = server.udp_addr.unwrap();

    let reply = udp_exchange(
        udp,
        with_edns(query_message("www.hosted.test.", RecordType::A)),
    )
    .await;
    assert!(reply.metadata.authoritative);
    assert_eq!(report_channel(&reply), Some(agent_data("agent.example")));
    // NXDOMAIN answers from the zone name it too.
    let reply = udp_exchange(
        udp,
        with_edns(query_message("nope.hosted.test.", RecordType::A)),
    )
    .await;
    assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(report_channel(&reply), Some(agent_data("agent.example")));

    // Without EDNS there is nowhere to put it.
    let reply = udp_exchange(udp, query_message("www.hosted.test.", RecordType::A)).await;
    assert!(reply.edns.is_none());
    // Not an authoritative answer (recursion is off): no agent.
    let reply = udp_exchange(
        udp,
        with_edns(query_message("www.elsewhere.test.", RecordType::A)),
    )
    .await;
    assert!(!reply.metadata.authoritative);
    assert_eq!(report_channel(&reply), None);
    shutdown(server).await;
}

#[tokio::test]
async fn no_agent_is_named_by_default() {
    let (server, _dir) = spawn_authoritative("").await;
    let reply = udp_exchange(
        server.udp_addr.unwrap(),
        with_edns(query_message("www.hosted.test.", RecordType::A)),
    )
    .await;
    assert!(reply.metadata.authoritative);
    assert_eq!(report_channel(&reply), None);
    shutdown(server).await;
}

const ROOT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const TLD: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
const AGENT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
const BROKEN: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 5);
const ALIAS: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 6);

/// The report queries the agent's servers received.
static REPORTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

enum Reply {
    Answer(Vec<Record>),
    Referral(Vec<Record>, Vec<Record>),
    /// NXDOMAIN with the SOA of this zone.
    NxDomain(&'static str),
    /// No reply at all.
    Silence,
}

fn ns(owner: &str, target: &str) -> Record {
    Record::from_rdata(name(owner), 300, RData::NS(NS(name(target))))
}

fn a(owner: &str, ip: Ipv4Addr) -> Record {
    Record::from_rdata(name(owner), 300, RData::A(ip.into()))
}

fn soa(zone: &str) -> Record {
    Record::from_rdata(
        name(zone),
        300,
        RData::SOA(SOA::new(
            name("ns.test."),
            name("hostmaster.test."),
            1,
            3600,
            600,
            86400,
            60,
        )),
    )
}

fn is_under(qname: &str, zone: &str) -> bool {
    qname == zone || qname.ends_with(&format!(".{zone}"))
}

fn root_server(qname: &str, _: RecordType) -> Reply {
    if is_under(qname, "test.") {
        return Reply::Referral(vec![ns("test.", "ns.test.")], vec![a("ns.test.", TLD)]);
    }
    Reply::NxDomain(".")
}

fn tld_server(qname: &str, _: RecordType) -> Reply {
    if is_under(qname, "agent.test.") {
        return Reply::Referral(
            vec![ns("agent.test.", "ns.agent.test.")],
            vec![a("ns.agent.test.", AGENT)],
        );
    }
    // The alias zone's agent is logged by the same server.
    if is_under(qname, "alias-agent.test.") {
        return Reply::Referral(
            vec![ns("alias-agent.test.", "ns.agent.test.")],
            vec![a("ns.agent.test.", AGENT)],
        );
    }
    if is_under(qname, "alias.test.") {
        return Reply::Referral(
            vec![ns("alias.test.", "ns.alias.test.")],
            vec![a("ns.alias.test.", ALIAS)],
        );
    }
    if is_under(qname, "broken.test.") {
        return Reply::Referral(
            vec![ns("broken.test.", "ns.broken.test.")],
            vec![a("ns.broken.test.", BROKEN)],
        );
    }
    Reply::NxDomain("test.")
}

fn agent_server(qname: &str, qtype: RecordType) -> Reply {
    if qtype == RecordType::TXT && qname.starts_with("_er.") {
        REPORTS.lock().unwrap().push(qname.to_string());
        return Reply::Answer(vec![Record::from_rdata(
            name(qname),
            60,
            RData::TXT(TXT::try_from("thanks".to_string()).unwrap()),
        )]);
    }
    Reply::NxDomain("agent.test.")
}

/// `www.alias.test` is an alias of `cdn.broken.test`, in the zone that
/// stops answering. This zone names an agent of its own, which must not
/// hear about the target's failure.
fn alias_server(qname: &str, _: RecordType) -> Reply {
    match qname {
        "www.alias.test." => Reply::Answer(vec![Record::from_rdata(
            name(qname),
            300,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(name("cdn.broken.test."))),
        )]),
        "ns.alias.test." => Reply::Answer(vec![a(qname, ALIAS)]),
        _ => Reply::NxDomain("alias.test."),
    }
}

/// Answers (naming the agent) everything but AAAA queries for hosts,
/// which it never answers.
fn broken_server(qname: &str, qtype: RecordType) -> Reply {
    match (qname, qtype) {
        ("broken.test.", RecordType::NS) => {
            Reply::Answer(vec![ns("broken.test.", "ns.broken.test.")])
        }
        ("ns.broken.test.", RecordType::A) => Reply::Answer(vec![a(qname, BROKEN)]),
        ("ns.broken.test.", _) | ("broken.test.", _) => Reply::NxDomain("broken.test."),
        (_, RecordType::A) => Reply::Answer(vec![a(qname, Ipv4Addr::new(198, 51, 100, 9))]),
        (_, RecordType::AAAA) => Reply::Silence,
        _ => Reply::NxDomain("broken.test."),
    }
}

fn spawn_fake(
    socket: tokio::net::UdpSocket,
    handler: fn(&str, RecordType) -> Reply,
    agent: Option<&'static str>,
) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let Ok(query) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let mut response = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            let mut silent = false;
            for q in query.queries.iter() {
                response.queries.push(q.clone());
                let qname = q.name().to_ascii().to_ascii_lowercase();
                match handler(&qname, q.query_type()) {
                    Reply::Answer(records) => {
                        response.metadata.authoritative = true;
                        response.answers.extend(records);
                    }
                    Reply::Referral(authority, glue) => {
                        response.authorities.extend(authority);
                        response.additionals.extend(glue);
                    }
                    Reply::NxDomain(zone) => {
                        response.metadata.authoritative = true;
                        response.metadata.response_code = ResponseCode::NXDomain;
                        response.authorities.push(soa(zone));
                    }
                    Reply::Silence => silent = true,
                }
            }
            if silent {
                continue;
            }
            if query.edns.is_some() {
                let mut edns = Edns::new();
                if let Some(agent) = agent {
                    edns.options_mut()
                        .insert(EdnsOption::Unknown(REPORT_CHANNEL, agent_data(agent)));
                }
                response.set_edns(edns);
            }
            if socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .is_err()
            {
                return;
            }
        }
    });
}

async fn spawn_hierarchy() -> u16 {
    loop {
        let root = tokio::net::UdpSocket::bind((ROOT, 0)).await.unwrap();
        let port = root.local_addr().unwrap().port();
        let (Ok(tld), Ok(agent), Ok(broken), Ok(alias)) = (
            tokio::net::UdpSocket::bind((TLD, port)).await,
            tokio::net::UdpSocket::bind((AGENT, port)).await,
            tokio::net::UdpSocket::bind((BROKEN, port)).await,
            tokio::net::UdpSocket::bind((ALIAS, port)).await,
        ) else {
            continue;
        };
        spawn_fake(root, root_server, None);
        spawn_fake(tld, tld_server, None);
        spawn_fake(agent, agent_server, None);
        spawn_fake(broken, broken_server, Some("agent.test."));
        spawn_fake(alias, alias_server, Some("alias-agent.test."));
        return port;
    }
}

fn recursive_config(dir: &tempfile::TempDir, port: u16, reporting: bool) -> DaygleConfig {
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.recursive.enabled = true;
    config.recursive.mode = Some(ResolutionMode::Recursive);
    config.recursive.root_hints = vec![ROOT.to_string()];
    config.recursive.test_outbound_port = Some(port);
    config.recursive.dnssec_validate = false;
    config.recursive.timeout_secs = 1;
    config.recursive.error_reporting = reporting;
    config
}

async fn wait_for_report(expected: &str) -> bool {
    for _ in 0..50 {
        if REPORTS.lock().unwrap().iter().any(|r| r == expected) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// One test drives both settings: the reporting switch and the learned
/// agents are process-wide.
#[tokio::test]
async fn a_failed_lookup_is_reported_to_the_zones_agent() {
    let port = spawn_hierarchy().await;

    // Off (the default): the failure is not reported.
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(recursive_config(&dir, port, false)).await;
    let udp = server.udp_addr.unwrap();
    let reply = udp_query(udp, "quiet.broken.test.", RecordType::A).await;
    assert_eq!(first_answer(&reply).as_deref(), Some("198.51.100.9"));
    let reply = udp_query(udp, "quiet.broken.test.", RecordType::AAAA).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    // Checked below, once a later report has arrived: a report for this
    // failure would have been sent first, so it would be there by then.
    shutdown(server).await;

    // On: the zone named the agent in its answer; the failure reaches it.
    let dir = tempfile::tempdir().unwrap();
    let server = spawn(recursive_config(&dir, port, true)).await;
    let udp = server.udp_addr.unwrap();
    let reply = udp_query(udp, "www.broken.test.", RecordType::A).await;
    assert_eq!(first_answer(&reply).as_deref(), Some("198.51.100.9"));
    let reply = udp_query(udp, "www.broken.test.", RecordType::AAAA).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert!(
        wait_for_report("_er.28.www.broken.test.22._er.agent.test.").await,
        "no report; the agent saw {:?}",
        REPORTS.lock().unwrap()
    );
    assert!(
        !REPORTS.lock().unwrap().iter().any(|r| r.contains("quiet")),
        "reported with reporting off: {:?}",
        REPORTS.lock().unwrap()
    );

    // An alias into the failing zone: the report is about the target, to
    // the target zone's agent; the alias zone, which answered, hears
    // nothing.
    let reply = udp_query(udp, "www.alias.test.", RecordType::A).await;
    assert!(
        reply
            .answers
            .iter()
            .any(|r| r.data.to_string() == "198.51.100.9"),
        "no address through the alias: {reply:?}"
    );
    let reply = udp_query(udp, "www.alias.test.", RecordType::AAAA).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert!(
        wait_for_report("_er.28.cdn.broken.test.22._er.agent.test.").await,
        "no report on the target; the agent saw {:?}",
        REPORTS.lock().unwrap()
    );
    assert!(
        !REPORTS.lock().unwrap().iter().any(|r| r.contains("alias")),
        "the alias was reported: {:?}",
        REPORTS.lock().unwrap()
    );
    shutdown(server).await;
}
