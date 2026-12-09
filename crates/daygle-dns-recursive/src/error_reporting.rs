//! DNS error reporting (RFC 9567), resolver side.
//!
//! An authoritative server can name a monitoring agent for its zones in the
//! Report-Channel EDNS option (code 18) of its answers. When a lookup in
//! such a zone fails with an Extended DNS Error (a DNSSEC failure, no
//! reachable authority...), the resolver tells the agent by resolving a TXT
//! query for
//!
//! ```text
//! _er.<qtype>.<qname>.<info-code>._er.<agent domain>
//! ```
//!
//! whose answer is ignored: the query itself is the report, and the
//! agent's logs are the zone operator's view of failures their users see.
//!
//! Here every authoritative answer the recursor reads is checked for the
//! option ([`note_response`]), and the agent is remembered for the name
//! asked. A failed client lookup is reported only to an agent advertised
//! for that very name ([`report_for`]), never one found higher up: a
//! parent zone's agent did not ask to hear about its delegated children,
//! and a report tells it which names clients looked up. For the same
//! reason DS answers, which come from the parent zone's servers, are not
//! taken as the child's advertisement. One report per name, type and code
//! is sent an hour at most.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable};

/// The Report-Channel EDNS option code (RFC 9567 section 6.1).
pub const REPORT_CHANNEL: u16 = 18;
/// How long an advertised agent is remembered.
const AGENT_TTL: Duration = Duration::from_secs(24 * 3600);
/// How long the same report is held back after one was sent (RFC 9567
/// section 6.3 asks resolvers to avoid repeating reports).
const REPEAT_AFTER: Duration = Duration::from_secs(3600);
/// Bounds on the remembered agents and sent reports.
const MAX_AGENTS: usize = 10_000;
const MAX_SENT: usize = 10_000;

/// Whether failures are reported (`recursive.error_reporting`); while
/// off, answers are not even checked for the option.
static ENABLED: AtomicBool = AtomicBool::new(false);

/// Turn reporting on or off (see [`ENABLED`]).
pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

/// Whether failures are reported.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

static AGENTS: parking_lot::Mutex<Option<HashMap<Name, (Name, Instant)>>> =
    parking_lot::Mutex::new(None);
static SENT: parking_lot::Mutex<Option<HashMap<Name, Instant>>> = parking_lot::Mutex::new(None);

/// The agent domain in a Report-Channel option's data: one uncompressed
/// domain name, not the root.
pub fn parse_agent(data: &[u8]) -> Option<Name> {
    let mut decoder = BinDecoder::new(data);
    let name = Name::read(&mut decoder).ok()?;
    (decoder.is_empty() && !name.is_root()).then(|| name.to_lowercase())
}

/// The option data advertising `agent` (its wire form, uncompressed).
pub fn agent_option_data(agent: &str) -> Option<Vec<u8>> {
    let name = Name::from_ascii(agent.trim()).ok()?;
    if name.is_root() {
        return None;
    }
    let mut name = name.to_lowercase();
    name.set_fqdn(true);
    name.to_bytes().ok()
}

/// Remember the agent an authoritative answer to `query` advertises.
pub(crate) fn note_response(query: &Query, response: &Message) {
    // A DS RRset is served by the parent zone: its agent is the parent's.
    if !response.metadata.authoritative || query.query_type() == RecordType::DS {
        return;
    }
    let qname = query.name();
    let Some(edns) = response.edns.as_ref() else {
        return;
    };
    let Some(EdnsOption::Unknown(_, data)) = edns.option(EdnsCode::Unknown(REPORT_CHANNEL)) else {
        return;
    };
    let Some(agent) = parse_agent(data) else {
        return;
    };
    let mut agents = AGENTS.lock();
    let agents = agents.get_or_insert_with(HashMap::new);
    if agents.len() >= MAX_AGENTS {
        let now = Instant::now();
        agents.retain(|_, (_, at)| now.duration_since(*at) < AGENT_TTL);
        if agents.len() >= MAX_AGENTS {
            agents.clear();
        }
    }
    agents.insert(qname.to_lowercase(), (agent, Instant::now()));
}

/// The agent advertised in answers for `qname` itself.
fn agent_for(qname: &Name) -> Option<Name> {
    let agents = AGENTS.lock();
    let (agent, at) = agents.as_ref()?.get(&qname.to_lowercase())?;
    (at.elapsed() < AGENT_TTL).then(|| agent.clone())
}

/// The report query name for a failure of `qname`/`qtype` with EDE
/// `code`, sent to `agent` (RFC 9567 section 6.1.1). `None` when it would
/// be longer than a domain name may be.
pub fn report_name(qname: &Name, qtype: RecordType, code: u16, agent: &Name) -> Option<Name> {
    let mut labels: Vec<Vec<u8>> = vec![b"_er".to_vec(), u16::from(qtype).to_string().into_bytes()];
    labels.extend(qname.iter().map(|l| l.to_ascii_lowercase()));
    labels.push(code.to_string().into_bytes());
    labels.push(b"_er".to_vec());
    labels.extend(agent.iter().map(|l| l.to_vec()));
    let mut name = Name::from_labels(labels).ok()?;
    name.set_fqdn(true);
    Some(name)
}

/// The report to send for a failed client lookup, if its zone names an
/// agent and the same report was not sent within the hour.
pub fn report_for(qname: &Name, qtype: RecordType, code: u16) -> Option<Name> {
    if !enabled() {
        return None;
    }
    // Never report on a report (RFC 9567 section 6.3), nor loop on one.
    if qname.iter().any(|l| l.eq_ignore_ascii_case(b"_er")) {
        return None;
    }
    let agent = agent_for(qname)?;
    let report = report_name(qname, qtype, code, &agent)?;
    let mut sent = SENT.lock();
    let sent = sent.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    if sent
        .get(&report)
        .is_some_and(|at| now.duration_since(*at) < REPEAT_AFTER)
    {
        return None;
    }
    if sent.len() >= MAX_SENT {
        sent.retain(|_, at| now.duration_since(*at) < REPEAT_AFTER);
        if sent.len() >= MAX_SENT {
            sent.clear();
        }
    }
    sent.insert(report.clone(), now);
    Some(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns, OpCode};

    fn name(n: &str) -> Name {
        Name::from_ascii(n).unwrap()
    }

    fn answer(agent: Option<&str>, authoritative: bool) -> Message {
        let mut message = Message::response(1, OpCode::Query);
        message.metadata.authoritative = authoritative;
        let mut edns = Edns::new();
        if let Some(agent) = agent {
            edns.options_mut().insert(EdnsOption::Unknown(
                REPORT_CHANNEL,
                agent_option_data(agent).unwrap(),
            ));
        }
        message.set_edns(edns);
        message
    }

    #[test]
    fn the_report_name_follows_rfc_9567() {
        // The example of RFC 9567 section 6.1.1.
        let report = report_name(
            &name("broken.test."),
            RecordType::A,
            7,
            &name("a01.agent-domain.example."),
        )
        .unwrap();
        assert_eq!(
            report.to_ascii(),
            "_er.1.broken.test.7._er.a01.agent-domain.example."
        );
        // Too long for a domain name: no report.
        let long = name(&format!("{}.test.", vec!["a".repeat(63); 3].join(".")));
        assert!(report_name(&long, RecordType::A, 7, &long).is_none());
    }

    #[test]
    fn the_agent_option_round_trips() {
        let data = agent_option_data("Agent.Example").unwrap();
        assert_eq!(parse_agent(&data), Some(name("agent.example.")));
        assert_eq!(agent_option_data("."), None);
        assert_eq!(parse_agent(&[0]), None);
        assert_eq!(parse_agent(&[3, b'a']), None);
    }

    fn query(n: &str, rtype: RecordType) -> Query {
        Query::query(name(n), rtype)
    }

    #[test]
    fn a_failure_is_reported_to_the_agent_named_for_it_once_an_hour() {
        set_enabled(true);
        // Only authoritative answers count.
        note_response(
            &query("www.rfc9567-a.test.", RecordType::A),
            &answer(Some("ignored.example"), false),
        );
        assert_eq!(
            report_for(&name("www.rfc9567-a.test."), RecordType::A, 6),
            None
        );

        note_response(
            &query("www.rfc9567-b.test.", RecordType::A),
            &answer(Some("agent.example"), true),
        );
        note_response(
            &query("www.rfc9567-c.test.", RecordType::A),
            &answer(None, true),
        );
        let report = report_for(&name("www.RFC9567-b.test."), RecordType::AAAA, 6).unwrap();
        assert_eq!(
            report.to_ascii(),
            "_er.28.www.rfc9567-b.test.6._er.agent.example."
        );
        // The same report is held back; another type or code is not.
        assert_eq!(
            report_for(&name("www.rfc9567-b.test."), RecordType::AAAA, 6),
            None
        );
        assert!(report_for(&name("www.rfc9567-b.test."), RecordType::A, 6).is_some());
        assert!(report_for(&name("www.rfc9567-b.test."), RecordType::AAAA, 22).is_some());
        // No agent advertised: nothing to report to.
        assert_eq!(
            report_for(&name("www.rfc9567-c.test."), RecordType::A, 6),
            None
        );
        // A report is never reported on.
        note_response(
            &query("_er.1.x.rfc9567-b.test.", RecordType::TXT),
            &answer(Some("agent.example"), true),
        );
        assert_eq!(
            report_for(&name("_er.1.x.rfc9567-b.test."), RecordType::TXT, 22),
            None
        );
    }

    #[test]
    fn a_parent_zones_agent_hears_nothing_about_its_children() {
        set_enabled(true);
        // The parent's own names name its agent...
        note_response(
            &query("rfc9567-p.test.", RecordType::NS),
            &answer(Some("parent-agent.example"), true),
        );
        // ...and so does its DS answer for the child, asked of the parent.
        note_response(
            &query("child.rfc9567-p.test.", RecordType::DS),
            &answer(Some("parent-agent.example"), true),
        );
        assert_eq!(
            report_for(&name("child.rfc9567-p.test."), RecordType::A, 6),
            None
        );
        assert_eq!(
            report_for(&name("www.child.rfc9567-p.test."), RecordType::A, 6),
            None
        );
        assert!(report_for(&name("rfc9567-p.test."), RecordType::NS, 6).is_some());
    }
}
