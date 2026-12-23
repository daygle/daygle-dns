//! A check that runs after the lookup must not hold the answer past
//! `server.client_timeout_ms`: the Client Timeout is one budget for the
//! whole query, not one for the lookup and another for each check.

use crate::common;

use common::*;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::{RData, Record, RecordType};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A TCP listener that accepts connections and never answers: a stalled
/// HTTP server. A request to it waits out the client's own request timeout,
/// which is longer than the Client Timeout used below.
async fn spawn_stalled_http() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the stalled HTTP server");
    let addr = listener.local_addr().expect("a bound address");
    tokio::spawn(async move {
        // Hold every connection open, and send nothing back.
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    addr
}

/// A UDP DNS responder that answers `host.slow.test.` A with 198.51.100.40
/// after `delay`, and never answers any other name: an upstream that is
/// fast enough for the first lookup and dead for the next one.
pub(crate) async fn spawn_half_dead_upstream(delay: Duration) -> std::net::SocketAddr {
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind the half-dead upstream"),
    );
    let addr = socket.local_addr().expect("a bound address");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let Ok(request) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            let Some(query) = request.queries.first().cloned() else {
                continue;
            };
            if query.name().to_ascii() != "host.slow.test." {
                continue;
            }
            let mut reply = Message::new(
                request.metadata.id,
                MessageType::Response,
                request.metadata.op_code,
            );
            reply.metadata.recursion_desired = request.metadata.recursion_desired;
            reply.metadata.recursion_available = false;
            reply.metadata.authoritative = true;
            reply.queries.push(query.clone());
            reply.answers.push(Record::from_rdata(
                query.name().clone(),
                300,
                RData::A(Ipv4Addr::new(198, 51, 100, 40).into()),
            ));
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                if let Ok(bytes) = reply.to_vec() {
                    let _ = socket.send_to(&bytes, peer).await;
                }
            });
        }
    });
    addr
}

/// The newly registered domains check asks RDAP after the lookup has
/// answered, and its wait (2 s) and its request timeout (10 s) are both
/// longer than the Client Timeout here. With a stalled RDAP server the
/// check must be skipped when the budget runs out: the client still gets
/// the answer, inside the budget, and the skip is counted in the metrics.
#[tokio::test]
async fn a_stalled_post_lookup_check_still_answers_inside_the_client_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let stalled = spawn_stalled_http().await;
    let upstream = spawn_upstream_with(
        &dir.path().join("upstream.db"),
        "co.zz",
        &[("www.old", "A", "198.51.100.31")],
    )
    .await;
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.recursive.enabled = true;
    config.recursive.use_system_config = false;
    config.recursive.upstreams = vec![upstream.to_string()];
    config.recursive.dnssec_validate = false;
    config.server.client_timeout_ms = 1_000;
    config.policy.rdap_bootstrap = format!("http://{stalled}/dns.json");
    let server = spawn(config).await;
    let udp = server.udp_addr.unwrap();
    let base = format!("http://{}/api", server.api_addr);

    let resp = reqwest::Client::new()
        .post(format!("{base}/policy/blocking"))
        .json(&serde_json::json!({
            "name": "secure",
            "blocked_security": ["newly_registered"],
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());

    let started = Instant::now();
    let reply = udp_query(udp, "www.old.co.zz.", RecordType::A).await;
    let elapsed = started.elapsed();

    assert_eq!(reply.response_code, ResponseCode::NoError, "{reply:?}");
    assert_eq!(first_answer(&reply).as_deref(), Some("198.51.100.31"));
    assert!(
        elapsed < Duration::from_millis(1_500),
        "the answer took {elapsed:?}, past the 1000 ms Client Timeout"
    );
    let prometheus = server.metrics.render_prometheus(&[]);
    assert!(
        prometheus.contains("daygle_dns_checks_skipped_total{check=\"response_filter\"} 1"),
        "the skipped check is not counted:\n{prometheus}"
    );

    shutdown(server).await;
}

/// A response policy zone Local rule on an answer trigger runs after the
/// lookup. Its ALIAS lookup must use what is left of the client's answer
/// budget, not a fresh Client Timeout: a client must never wait out two
/// budgets in one query. Here the first lookup takes 800 ms of a 1000 ms
/// budget, so the alias lookup has about 200 ms left, not another 1000.
///
/// The first answer is late in the budget on purpose: the gap between the two
/// outcomes is the time the first lookup used (about 800 ms here). The fix
/// ends near the 1000 ms budget, the old code near 1800 ms, and the check at
/// 1400 ms sits 400 ms from each, so a slow machine does not flip the result.
#[tokio::test]
async fn an_rpz_local_alias_after_the_lookup_stays_inside_the_client_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = spawn_half_dead_upstream(Duration::from_millis(800)).await;
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.recursive.enabled = true;
    config.recursive.use_system_config = false;
    config.recursive.upstreams = vec![upstream.to_string()];
    config.recursive.dnssec_validate = false;
    config.server.client_timeout_ms = 1_000;
    let server = spawn(config).await;
    let udp = server.udp_addr.unwrap();
    let base = format!("http://{}/api", server.api_addr);

    // The answer 198.51.100.40 is replaced with a CNAME to a name the
    // upstream never answers, so the alias lookup has to wait.
    let resp = reqwest::Client::new()
        .put(format!("{base}/config"))
        .json(&serde_json::json!({
            "rpz": [{
                "name": "rpz.local",
                "rules": "32.40.100.51.198.rpz-ip CNAME garden.example.\n",
            }],
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());

    let started = Instant::now();
    let reply = udp_query(udp, "host.slow.test.", RecordType::A).await;
    let elapsed = started.elapsed();

    assert_eq!(reply.response_code, ResponseCode::NoError, "{reply:?}");
    assert_eq!(first_answer(&reply).as_deref(), Some("garden.example."));
    assert!(
        elapsed < Duration::from_millis(1_400),
        "the answer took {elapsed:?}: with a fresh Client Timeout the alias \
         lookup waits 800 ms and then 1000 ms more, about 1800 ms in all"
    );

    shutdown(server).await;
}

/// A Safe Search rewrite answers a search engine's name with a CNAME and
/// the safe address's records, looked up during the query. With an upstream
/// that never answers, that lookup must end at the client's answer budget.
#[tokio::test]
async fn a_safe_search_alias_stays_inside_the_client_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = spawn_half_dead_upstream(Duration::from_millis(0)).await;
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.recursive.enabled = true;
    config.recursive.use_system_config = false;
    config.recursive.upstreams = vec![upstream.to_string()];
    config.recursive.dnssec_validate = false;
    config.server.client_timeout_ms = 400;
    config.policy.safe_search = true;
    let server = spawn(config).await;
    let udp = server.udp_addr.unwrap();

    let started = Instant::now();
    let reply = udp_query(udp, "www.google.com.", RecordType::A).await;
    let elapsed = started.elapsed();

    assert_eq!(reply.response_code, ResponseCode::ServFail, "{reply:?}");
    assert!(
        elapsed < Duration::from_millis(600),
        "the answer took {elapsed:?}, past the 400 ms Client Timeout"
    );

    shutdown(server).await;
}
