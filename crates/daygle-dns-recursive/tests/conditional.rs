//! Focused tests for the conditional-forwarding resolver against a real UDP
//! DNS stub, isolating the resolver from the full server/dispatcher stack.
//!
//! The stub answers `host.<zone>` with a fixed A record and NXDOMAIN for
//! everything else, which is enough to exercise routing.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use daygle_dns_core::config::{ConditionalZoneConfig, RecursiveSettings};
use daygle_dns_core::Metrics;
use daygle_dns_recursive::RecursiveResolver;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_resolver::lookup::Lookup;

/// A UDP DNS stub that answers every name under `<zone>.` with `ip` and
/// NXDOMAIN for everything else.
async fn spawn_stub(zone: &str, ip: &str) -> SocketAddr {
    let suffix = format!(".{zone}.");
    let ip: std::net::Ipv4Addr = ip.parse().unwrap();
    spawn_stub_with(move |query, response| {
        if query.name().to_string().ends_with(&suffix) {
            response.metadata.response_code = ResponseCode::NoError;
            response.answers.push(Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(ip.into()),
            ));
        } else {
            response.metadata.response_code = ResponseCode::NXDomain;
        }
    })
    .await
}

async fn spawn_stub_with(
    answer: impl Fn(&hickory_proto::op::Query, &mut Message) + Send + 'static,
) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let mut buf = vec![0u8; 4096];

    tokio::spawn(async move {
        loop {
            let (len, peer) = match socket.recv_from(&mut buf).await {
                Ok(x) => x,
                Err(_) => return,
            };
            let query = match Message::from_vec(&buf[..len]) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let mut response = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            response.metadata.recursion_available = true;
            for q in query.queries.iter() {
                response.queries.push(q.clone());
                answer(q, &mut response);
            }
            let bytes = response.to_vec().unwrap();
            if socket.send_to(&bytes, peer).await.is_err() {
                return;
            }
        }
    });

    addr
}

fn settings(upstream: SocketAddr, conditional: Vec<ConditionalZoneConfig>) -> RecursiveSettings {
    RecursiveSettings {
        enabled: true,
        use_system_config: false,
        upstreams: vec![upstream.to_string()],
        dnssec_validate: false,
        attempts: 2,
        timeout_secs: 3,
        conditional_zones: conditional,
        ..Default::default()
    }
}

fn first_ip(lookup: &Lookup) -> String {
    lookup
        .answers()
        .first()
        .expect("at least one record")
        .data
        .to_string()
}

#[tokio::test]
async fn conditional_subdomain_routes_to_dedicated_upstream() {
    // Default upstream answers zonea; the conditional zone answers zoneb.
    let stub_a = spawn_stub("zonea.test", "198.51.100.10").await;
    let stub_b = spawn_stub("zoneb.test", "198.51.100.20").await;

    let resolver = RecursiveResolver::build(
        &settings(
            stub_a,
            vec![ConditionalZoneConfig {
                name: "zoneb.test".to_string(),
                upstreams: vec![stub_b.to_string()],
            }],
        ),
        Arc::new(Metrics::default()),
        &[],
        None,
    )
    .unwrap();

    // Default path: zonea via stub_a.
    let apex = resolver
        .lookup("host.zonea.test.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(first_ip(&apex), "198.51.100.10");

    // Conditional path: apex and subdomains of zoneb via stub_b.
    let apex = resolver
        .lookup("host.zoneb.test.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(first_ip(&apex), "198.51.100.20");

    // Deep subdomains of the conditional zone route there too.
    let deep = resolver
        .lookup("deep.host.zoneb.test.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(first_ip(&deep), "198.51.100.20");

    // Nothing outside the conditional zone leaks into it.
    let outside = resolver
        .lookup("deep.host.zonea.test.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(first_ip(&outside), "198.51.100.10");
}

#[tokio::test]
async fn names_legal_on_the_wire_but_not_as_idna_reach_the_upstream() {
    // The dispatcher passes the query name in its escaped ASCII form. A label
    // starting with a hyphen (Windows TPM attestation asks one) or holding a
    // zero byte used to fail parsing and was answered SERVFAIL at once.
    let stub = spawn_stub("zonea.test", "198.51.100.10").await;
    let resolver = RecursiveResolver::build(
        &settings(stub, Vec::new()),
        Arc::new(Metrics::default()),
        &[],
        None,
    )
    .unwrap();

    for name in [
        "\\-keyid-45ce-v2.zonea.test",
        "3o\\0004az-dnsotls-ds.zonea.test",
    ] {
        let lookup = resolver
            .lookup(name, RecordType::A)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(first_ip(&lookup), "198.51.100.10", "{name}");
    }
}

#[tokio::test]
async fn the_console_lookup_accepts_names_legal_on_the_wire() {
    let stub = spawn_stub("zonea.test", "198.51.100.10").await;
    let resolver = RecursiveResolver::build(
        &settings(stub, Vec::new()),
        Arc::new(Metrics::default()),
        &[],
        None,
    )
    .unwrap();

    let diagnosis = resolver
        .diagnose("\\-keyid-45ce-v2.zonea.test", "A", false)
        .await
        .expect("the name parses");
    assert_eq!(diagnosis.rcode, "NOERROR", "{:?}", diagnosis.error);
    assert_eq!(diagnosis.answers.len(), 1);
}

#[tokio::test]
async fn upstream_servfail_uses_the_last_good_answer_and_caches_the_failure() {
    use daygle_dns_recursive::track_stale;

    let failed = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_stub_with({
        let failed = failed.clone();
        let requests = requests.clone();
        move |query, response| {
            requests.fetch_add(1, Ordering::Relaxed);
            if failed.load(Ordering::Relaxed) {
                response.metadata.response_code = ResponseCode::ServFail;
            } else {
                let ip = std::net::Ipv4Addr::new(192, 0, 2, 7);
                response.answers.push(Record::from_rdata(
                    query.name().clone(),
                    0,
                    RData::A(ip.into()),
                ));
            }
        }
    })
    .await;
    let config = RecursiveSettings {
        min_cache_ttl: 0,
        serve_stale_secs: 60,
        failure_cache_ttl: 10,
        ..settings(upstream, vec![])
    };
    let resolver =
        RecursiveResolver::build(&config, Arc::new(Metrics::default()), &[], None).unwrap();
    let name = "cached.zonea.test.";
    let (original, stale) = track_stale(resolver.lookup(name, RecordType::A)).await;
    assert!(!stale);
    assert_eq!(first_ip(&original.unwrap()), "192.0.2.7");

    failed.store(true, Ordering::Relaxed);
    let before_failure = requests.load(Ordering::Relaxed);
    let (answer, stale) = track_stale(resolver.lookup(name, RecordType::A)).await;
    assert!(
        stale,
        "did not serve stale after upstream SERVFAIL: {answer:?}"
    );
    assert_eq!(first_ip(&answer.unwrap()), "192.0.2.7");
    let after_failure = requests.load(Ordering::Relaxed);
    assert!(
        after_failure > before_failure,
        "did not try to refresh the answer"
    );

    let (answer, stale) = track_stale(resolver.lookup(name, RecordType::A)).await;
    assert!(
        stale,
        "did not serve stale during the failure cache window: {answer:?}"
    );
    assert_eq!(first_ip(&answer.unwrap()), "192.0.2.7");
    assert_eq!(requests.load(Ordering::Relaxed), after_failure);

    let (answer, stale) = track_stale(resolver.lookup("uncached.zonea.test.", RecordType::A)).await;
    assert!(!stale);
    assert!(
        answer.is_err(),
        "serve-stale cannot fabricate a missing answer"
    );
    let after_uncached_failure = requests.load(Ordering::Relaxed);
    let (answer, stale) = track_stale(resolver.lookup("uncached.zonea.test.", RecordType::A)).await;
    assert!(!stale);
    assert!(
        answer.is_err(),
        "a cached SERVFAIL is still a failure without an answer"
    );
    assert_eq!(requests.load(Ordering::Relaxed), after_uncached_failure);
}
