//! Benchmarks of the query path: `cargo bench -p daygle-dns`.
//!
//! - `dispatcher/*`: one query through the dispatcher in process (parsing
//!   aside): policy checks, the authoritative lookup and the response
//!   encoding, with no sockets. A regression here is a regression in
//!   per-query CPU cost.
//! - `udp/*`: queries over loopback UDP to a real listener, with one socket
//!   and with several (`server.udp_sockets`), from many clients at once.
//!   Loopback hides network latency, so this measures how fast the server
//!   takes queries in and answers them.
//!
//! Compare runs with `cargo bench -p daygle-dns -- --save-baseline before`
//! and then `-- --baseline before`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use daygle_dns::dispatcher::DnsDispatcher;
use daygle_dns_authoritative::{AuthorityCatalog, RecordInput, ZoneInput, ZoneStore};
use daygle_dns_core::config::DaygleConfig;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, Record, RecordType};
use hickory_proto::serialize::binary::BinEncoder;
use hickory_server::net::runtime::TokioTime;
use hickory_server::net::xfer::Protocol;
use hickory_server::net::NetError;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponse;

/// The records of the benchmark zone `bench.test`.
const RECORDS: &[(&str, &str, &str, u16)] = &[
    ("www", "A", "192.0.2.1", 0),
    ("www", "A", "192.0.2.2", 0),
    ("www", "AAAA", "2001:db8::1", 0),
    ("www", "MX", "10 mail.bench.test.", 0),
    ("www", "TXT", "v=spf1 -all", 0),
    ("alias", "CNAME", "www.bench.test.", 0),
];

fn add_zone(store: &ZoneStore) {
    let zone = store
        .create_zone(&ZoneInput {
            name: "bench.test".to_string(),
            ..Default::default()
        })
        .unwrap();
    for &(name, rtype, content, priority) in RECORDS {
        store
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: name.to_string(),
                    rtype: rtype.to_string(),
                    content: content.to_string(),
                    ttl: 300,
                    priority,
                    disabled: false,
                },
            )
            .unwrap();
    }
}

fn query(name: &str, rtype: RecordType) -> Vec<u8> {
    let mut message = Message::new(0x1234, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), rtype));
    message.to_vec().unwrap()
}

/// Encodes the response, as a transport would, and drops it.
#[derive(Clone)]
struct Discard;

#[async_trait::async_trait]
impl ResponseHandler for Discard {
    async fn send_response<'a>(
        &mut self,
        response: MessageResponse<
            '_,
            'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
        >,
    ) -> Result<ResponseInfo, NetError> {
        let mut bytes = Vec::with_capacity(512);
        let mut encoder = BinEncoder::new(&mut bytes);
        encoder.set_max_size(u16::MAX);
        Ok(response.destructive_emit(&mut encoder)?)
    }
}

fn dispatcher_benches(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dispatcher = runtime.block_on(async {
        let store = ZoneStore::open(":memory:").unwrap();
        add_zone(&store);
        let catalog = Arc::new(AuthorityCatalog::new(store, Default::default()).unwrap());
        DnsDispatcher::from_components(
            catalog,
            None,
            daygle_dns_policy::PolicyEngine::new(false),
            Arc::new(daygle_dns_core::Metrics::default()),
            Arc::new(daygle_dns_core::LogStore::new(64)),
        )
        .with_minimal_any(true)
    });
    let src: SocketAddr = ([192, 0, 2, 10], 5353).into();

    let mut group = c.benchmark_group("dispatcher");
    group.throughput(Throughput::Elements(1));
    for (label, name, rtype, protocol) in [
        ("a", "www.bench.test.", RecordType::A, Protocol::Udp),
        ("cname", "alias.bench.test.", RecordType::A, Protocol::Udp),
        ("nxdomain", "nope.bench.test.", RecordType::A, Protocol::Udp),
        (
            "any_udp_minimal",
            "www.bench.test.",
            RecordType::ANY,
            Protocol::Udp,
        ),
        (
            "any_tcp_full",
            "www.bench.test.",
            RecordType::ANY,
            Protocol::Tcp,
        ),
    ] {
        let bytes = query(name, rtype);
        group.bench_function(label, |b| {
            b.to_async(&runtime).iter(|| {
                let request = Request::from_bytes(bytes.clone(), src, protocol).unwrap();
                let dispatcher = &dispatcher;
                async move {
                    dispatcher
                        .handle_request::<_, TokioTime>(&request, Discard)
                        .await
                }
            })
        });
    }
    group.finish();
}

/// Queries sent per measured iteration of the UDP benchmark, and the
/// clients (each its own socket and source port) sending them.
const UDP_QUERIES: usize = 512;
const UDP_CLIENTS: usize = 16;

fn udp_benches(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut group = c.benchmark_group("udp");
    group.throughput(Throughput::Elements(UDP_QUERIES as u64));
    group.measurement_time(Duration::from_secs(10));
    let bytes = Arc::new(query("www.bench.test.", RecordType::A));

    for sockets in [1usize, 4] {
        let dir = tempfile::tempdir().unwrap();
        let server = runtime.block_on(async {
            let mut config = DaygleConfig::default();
            config.server.listen = "127.0.0.1".to_string();
            config.server.port = 0;
            config.server.tcp_enabled = false;
            config.server.udp_sockets = sockets;
            config.dot.enabled = false;
            config.doh.enabled = false;
            config.doq.enabled = false;
            config.api.enabled = false;
            config.recursive.enabled = false;
            config.rate_limit.enabled = false;
            config.rrl.enabled = false;
            config.logging.query_db_enabled = false;
            config.authoritative.dnssec_enabled = false;
            config.authoritative.database =
                dir.path().join("bench.db").to_string_lossy().to_string();
            let server = daygle_dns::bind(Arc::new(config)).await.unwrap();
            add_zone(&server.catalog.store());
            server.catalog.reload().unwrap();
            server
        });
        let addr = server.udp_addr.unwrap();
        let clients: Vec<Arc<tokio::net::UdpSocket>> = runtime.block_on(async {
            let mut clients = Vec::new();
            for _ in 0..UDP_CLIENTS {
                let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                socket.connect(addr).await.unwrap();
                clients.push(Arc::new(socket));
            }
            clients
        });

        group.bench_with_input(BenchmarkId::new("sockets", sockets), &sockets, |b, _| {
            b.to_async(&runtime).iter(|| {
                let clients = clients.clone();
                let bytes = Arc::clone(&bytes);
                async move {
                    let mut tasks = tokio::task::JoinSet::new();
                    for client in clients {
                        let bytes = Arc::clone(&bytes);
                        tasks.spawn(async move {
                            let mut buf = [0u8; 1500];
                            let mut answered = 0;
                            for _ in 0..UDP_QUERIES / UDP_CLIENTS {
                                client.send(&bytes).await.unwrap();
                                // A lost datagram (a full buffer) must not
                                // stall the run: count it and go on.
                                if tokio::time::timeout(
                                    Duration::from_secs(1),
                                    client.recv(&mut buf),
                                )
                                .await
                                .is_ok()
                                {
                                    answered += 1;
                                }
                            }
                            answered
                        });
                    }
                    let mut answered = 0;
                    while let Some(n) = tasks.join_next().await {
                        answered += n.unwrap();
                    }
                    answered
                }
            })
        });
        runtime.block_on(async { server.stop().await.unwrap() });
    }
    group.finish();
}

criterion_group!(benches, dispatcher_benches, udp_benches);
criterion_main!(benches);
