//! Integration test: OpenTelemetry export. A fake OTLP/HTTP collector
//! records what it is sent; a fake root server (127.0.0.2) answers every
//! name, so a recursive lookup sends one query upstream. With every query
//! sampled, the collector must receive the query's server span, the
//! upstream query's client span below it, and the metrics.

mod common;

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use daygle_dns_core::config::{ResolutionMode, TelemetrySettings};
use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::{RData, Record, RecordType};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const ROOT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// One request the collector received: path, headers (lower-case names)
/// and JSON body.
#[derive(Clone, Debug)]
struct Received {
    path: String,
    headers: Vec<(String, String)>,
    body: Value,
}

/// A minimal HTTP/1.1 server that answers `200 {}` to every POST.
async fn spawn_collector() -> (String, Arc<Mutex<Vec<Received>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let received = Arc::new(Mutex::new(Vec::new()));
    let store = received.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let store = store.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                loop {
                    let mut request_line = String::new();
                    if stream.read_line(&mut request_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("")
                        .to_string();
                    let mut headers = Vec::new();
                    let mut length = 0;
                    loop {
                        let mut line = String::new();
                        if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let line = line.trim_end();
                        if line.is_empty() {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':') {
                            let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
                            if name == "content-length" {
                                length = value.parse().unwrap_or(0);
                            }
                            headers.push((name, value.to_string()));
                        }
                    }
                    let mut body = vec![0u8; length];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    store.lock().unwrap().push(Received {
                        path,
                        headers,
                        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                    });
                    let reply = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}";
                    if stream.get_mut().write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (url, received)
}

/// A root server that answers every name with an address, authoritatively.
async fn spawn_root() -> u16 {
    let socket = tokio::net::UdpSocket::bind((ROOT, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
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
            response.metadata.authoritative = true;
            for q in query.queries.iter() {
                response.queries.push(q.clone());
                if q.query_type() == RecordType::A {
                    response.answers.push(Record::from_rdata(
                        q.name().clone(),
                        300,
                        RData::A(Ipv4Addr::new(198, 51, 100, 20).into()),
                    ));
                }
            }
            let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
        }
    });
    port
}

fn spans(received: &[Received]) -> Vec<Value> {
    received
        .iter()
        .filter(|r| r.path == "/v1/traces")
        .flat_map(|r| {
            r.body["resourceSpans"][0]["scopeSpans"][0]["spans"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

fn attribute<'a>(span: &'a Value, key: &str) -> Option<&'a Value> {
    span["attributes"]
        .as_array()?
        .iter()
        .find(|a| a["key"] == key)
        .map(|a| &a["value"])
}

#[tokio::test]
async fn traces_and_metrics_reach_the_collector() {
    let (collector, received) = spawn_collector().await;
    let port = spawn_root().await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.recursive.enabled = true;
    config.recursive.mode = Some(ResolutionMode::Recursive);
    config.recursive.root_hints = vec![ROOT.to_string()];
    config.recursive.test_outbound_port = Some(port);
    config.recursive.dnssec_validate = false;
    config.telemetry = TelemetrySettings {
        enabled: true,
        endpoint: collector,
        headers: "x-api-key: s3cret".to_string(),
        service_name: "dns-under-test".to_string(),
        trace_sample_ratio: 1.0,
        metrics_interval_secs: 10,
        ..TelemetrySettings::default()
    };
    let server = spawn(config).await;
    let udp = server.udp_addr.unwrap();

    // Sampling starts with the exporter's first pass (a few seconds in):
    // ask new names until one's trace arrives.
    let mut traced = None;
    for i in 0..60 {
        let qname = format!("host{i}.example.");
        let reply = udp_query(udp, &qname, RecordType::A).await;
        assert_eq!(first_answer(&reply).as_deref(), Some("198.51.100.20"));
        tokio::time::sleep(Duration::from_millis(500)).await;
        let all = spans(&received.lock().unwrap());
        if let Some(span) = all
            .iter()
            .find(|s| {
                attribute(s, "dns.question.name").and_then(|v| v["stringValue"].as_str())
                    == Some(qname.trim_end_matches('.'))
            })
            .filter(|s| s["kind"] == 2)
        {
            traced = Some((span.clone(), all));
            break;
        }
    }
    let (query, all) = traced.expect("no query span reached the collector");
    assert_eq!(query["name"], "DNS A");
    assert!(query.get("parentSpanId").is_none());
    assert_eq!(
        attribute(&query, "dns.response_code").unwrap()["stringValue"],
        "NOERROR"
    );
    assert_eq!(
        attribute(&query, "network.protocol.name").unwrap()["stringValue"],
        "udp"
    );
    assert_eq!(
        attribute(&query, "daygle.outcome").unwrap()["stringValue"],
        "recursive"
    );

    // The upstream query is a client span in the same trace, below it.
    let upstream = all
        .iter()
        .find(|s| s["kind"] == 3 && s["traceId"] == query["traceId"])
        .unwrap_or_else(|| panic!("no upstream span in {all:#?}"));
    assert_eq!(upstream["parentSpanId"], query["spanId"]);
    assert_eq!(upstream["name"], "DNS upstream");
    assert_eq!(
        attribute(upstream, "server.address").unwrap()["stringValue"],
        "127.0.0.2"
    );
    assert_eq!(
        attribute(upstream, "dns.response_code").unwrap()["stringValue"],
        "NOERROR"
    );

    // The metrics, with the resource and the configured header.
    let mut metrics = None;
    for _ in 0..30 {
        metrics = received
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.path == "/v1/metrics")
            .cloned();
        if metrics.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let metrics = metrics.expect("no metrics reached the collector");
    assert!(metrics
        .headers
        .iter()
        .any(|(k, v)| k == "x-api-key" && v == "s3cret"));
    let resource = &metrics.body["resourceMetrics"][0]["resource"]["attributes"];
    assert_eq!(resource[0]["value"]["stringValue"], "dns-under-test");
    let names: Vec<&str> = metrics.body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["name"].as_str())
        .collect();
    assert!(names.contains(&"daygle_dns_queries_total"), "{names:?}");
    assert!(
        names.contains(&"daygle_dns_resolver_lookup_duration_seconds"),
        "{names:?}"
    );
    shutdown(server).await;
}
