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
//!
//! A client name that is an alias fails where its chain fails: the
//! recursor follows a CNAME into another zone by asking for the target, so
//! the report is about the last name of the chain that the failed lookup
//! asked for ([`note_failure`]), and goes to that name's agent. The alias
//! zone, which answered, is not told about a failure that is not its own.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, RecordType};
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
/// How long a failed lookup's failing name waits for its report.
const FAILURE_TTL: Duration = Duration::from_secs(60);
/// Longest CNAME chain followed to the failing name.
const MAX_CHAIN: usize = 16;
/// Most queries remembered for one lookup.
const MAX_ASKED: usize = 256;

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
/// CNAME links (alias -> target) seen in authoritative answers.
static ALIASES: parking_lot::Mutex<Option<HashMap<Name, (Name, Instant)>>> =
    parking_lot::Mutex::new(None);
/// For a failed lookup of an alias: the client name and type, and the
/// name further down the chain where it failed.
#[allow(clippy::type_complexity)]
static FAILURES: parking_lot::Mutex<Option<HashMap<(Name, RecordType), (Name, Instant)>>> =
    parking_lot::Mutex::new(None);

tokio::task_local! {
    /// The queries (name, type) the lookup running in this task sent
    /// upstream.
    static ASKED: RefCell<Vec<(Name, RecordType)>>;
}

/// Insert into a bounded map, first dropping entries `keep` rejects, and
/// everything when that is not enough.
fn insert_bounded<K: std::hash::Hash + Eq, V>(
    map: &mut Option<HashMap<K, V>>,
    key: K,
    value: V,
    max: usize,
    keep: impl Fn(&V) -> bool,
) {
    let map = map.get_or_insert_with(HashMap::new);
    if map.len() >= max {
        map.retain(|_, v| keep(v));
        if map.len() >= max {
            map.clear();
        }
    }
    map.insert(key, value);
}

/// Run one recursive lookup, remembering the queries it sends upstream
/// (see [`note_asked`] and [`note_failure`]).
pub(crate) async fn scope_lookup<F: Future>(lookup: F) -> F::Output {
    ASKED.scope(RefCell::new(Vec::new()), lookup).await
}

/// Remember that the lookup running in this task asked `query` upstream.
pub(crate) fn note_asked(query: &Query) {
    let _ = ASKED.try_with(|asked| {
        let mut asked = asked.borrow_mut();
        if asked.len() < MAX_ASKED {
            asked.push((query.name().to_lowercase(), query.query_type()));
        }
    });
}

/// The lookup of `qname`/`qtype` running in this task failed: remember
/// where in its CNAME chain, for [`report_for`].
pub(crate) fn note_failure(qname: &Name, qtype: RecordType) {
    let asked = ASKED
        .try_with(|asked| asked.borrow().clone())
        .unwrap_or_default();
    let qname = fqdn_lower(qname);
    let failing = failing_name(&qname, qtype, &asked);
    if failing != qname {
        let mut failures = FAILURES.lock();
        insert_bounded(
            &mut failures,
            (qname, qtype),
            (failing, Instant::now()),
            MAX_SENT,
            |(_, at)| at.elapsed() < FAILURE_TTL,
        );
    }
}

fn fqdn_lower(name: &Name) -> Name {
    let mut name = name.to_lowercase();
    name.set_fqdn(true);
    name
}

/// Where the lookup of `qname`/`qtype` failed: follow its CNAME chain as
/// far as the lookup asked for the targets (an alias whose own answer
/// failed is not followed, nor is a target served from a cache).
fn failing_name(qname: &Name, qtype: RecordType, asked: &[(Name, RecordType)]) -> Name {
    let aliases = ALIASES.lock();
    let mut name = qname.clone();
    for _ in 0..MAX_CHAIN {
        let Some((target, at)) = aliases.as_ref().and_then(|a| a.get(&name)) else {
            break;
        };
        if at.elapsed() >= AGENT_TTL || !asked.iter().any(|(n, t)| n == target && *t == qtype) {
            break;
        }
        name = target.clone();
    }
    name
}

/// The failing name recorded for the client's lookup, if it was an alias.
fn take_failure(qname: &Name, qtype: RecordType) -> Option<Name> {
    let mut failures = FAILURES.lock();
    let (failing, at) = failures.as_mut()?.remove(&(fqdn_lower(qname), qtype))?;
    (at.elapsed() < FAILURE_TTL).then_some(failing)
}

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
    let now = Instant::now();
    for record in &response.answers {
        if let RData::CNAME(target) = &record.data {
            let mut aliases = ALIASES.lock();
            insert_bounded(
                &mut aliases,
                fqdn_lower(&record.name),
                (fqdn_lower(&target.0), now),
                MAX_AGENTS,
                |(_, at)| at.elapsed() < AGENT_TTL,
            );
        }
    }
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
    insert_bounded(
        &mut agents,
        fqdn_lower(query.name()),
        (agent, now),
        MAX_AGENTS,
        |(_, at)| at.elapsed() < AGENT_TTL,
    );
}

/// The agent advertised in answers for `qname` itself.
fn agent_for(qname: &Name) -> Option<Name> {
    let agents = AGENTS.lock();
    let (agent, at) = agents.as_ref()?.get(&fqdn_lower(qname))?;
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
    // An alias is reported where its chain failed.
    let failing = take_failure(qname, qtype);
    let qname = failing.as_ref().unwrap_or(qname);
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

    fn cname(owner: &str, target: &str) -> Message {
        let mut message = answer(None, true);
        message.answers.push(hickory_proto::rr::Record::from_rdata(
            name(owner),
            300,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(name(target))),
        ));
        message
    }

    #[test]
    fn an_alias_is_reported_where_its_chain_failed() {
        set_enabled(true);
        // www.rfc9567-alias.test -> mid.rfc9567-mid.test -> end.rfc9567-end.test,
        // each zone naming its own agent.
        for (owner, agent) in [
            ("www.rfc9567-alias.test.", "alias-agent.example"),
            ("mid.rfc9567-mid.test.", "mid-agent.example"),
            ("end.rfc9567-end.test.", "end-agent.example"),
        ] {
            note_response(&query(owner, RecordType::A), &answer(Some(agent), true));
        }
        note_response(
            &query("www.rfc9567-alias.test.", RecordType::A),
            &cname("www.rfc9567-alias.test.", "mid.rfc9567-mid.test."),
        );
        note_response(
            &query("mid.rfc9567-mid.test.", RecordType::A),
            &cname("mid.rfc9567-mid.test.", "end.rfc9567-end.test."),
        );

        // The lookup asked for the whole chain: the end failed.
        ASKED.sync_scope(
            RefCell::new(vec![
                (name("mid.rfc9567-mid.test."), RecordType::A),
                (name("end.rfc9567-end.test."), RecordType::A),
            ]),
            || note_failure(&name("WWW.rfc9567-alias.test"), RecordType::A),
        );
        assert_eq!(
            report_for(&name("www.rfc9567-alias.test."), RecordType::A, 22)
                .unwrap()
                .to_ascii(),
            "_er.1.end.rfc9567-end.test.22._er.end-agent.example."
        );

        // It got no further than the middle (the end was not asked, or
        // asked for another type): the middle failed.
        ASKED.sync_scope(
            RefCell::new(vec![
                (name("mid.rfc9567-mid.test."), RecordType::AAAA),
                (name("end.rfc9567-end.test."), RecordType::A),
            ]),
            || note_failure(&name("www.rfc9567-alias.test."), RecordType::AAAA),
        );
        assert_eq!(
            report_for(&name("www.rfc9567-alias.test."), RecordType::AAAA, 22)
                .unwrap()
                .to_ascii(),
            "_er.28.mid.rfc9567-mid.test.22._er.mid-agent.example."
        );

        // Nothing past the alias was asked: the alias itself failed.
        ASKED.sync_scope(RefCell::new(Vec::new()), || {
            note_failure(&name("www.rfc9567-alias.test."), RecordType::TXT)
        });
        assert_eq!(
            report_for(&name("www.rfc9567-alias.test."), RecordType::TXT, 6)
                .unwrap()
                .to_ascii(),
            "_er.16.www.rfc9567-alias.test.6._er.alias-agent.example."
        );
    }
}
