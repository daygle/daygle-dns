//! A check that runs after the lookup must not hold the answer past
//! `server.client_timeout_ms`: the Client Timeout is one budget for the
//! whole query, not one for the lookup and another for each check.

mod common;

use common::*;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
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
