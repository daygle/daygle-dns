//! The whole query path: any bytes a client sends over UDP or TCP are parsed
//! and handed to the dispatcher (policy, authoritative answers, minimal ANY,
//! cookies, RRL), which must answer or drop them without panicking.
#![no_main]

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use daygle_dns::dispatcher::DnsDispatcher;
use daygle_dns_authoritative::{AuthorityCatalog, RecordInput, ZoneInput, ZoneStore};
use hickory_proto::rr::Record;
use hickory_proto::serialize::binary::BinEncoder;
use hickory_server::net::runtime::TokioTime;
use hickory_server::net::xfer::Protocol;
use hickory_server::net::NetError;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponse;
use libfuzzer_sys::fuzz_target;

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

struct Harness {
    runtime: tokio::runtime::Runtime,
    dispatcher: DnsDispatcher,
}

fn harness() -> &'static Harness {
    static HARNESS: OnceLock<Harness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let dispatcher = runtime.block_on(async {
            let store = ZoneStore::open(":memory:").expect("store");
            let zone = store
                .create_zone(&ZoneInput {
                    name: "fuzz.test".to_string(),
                    ..Default::default()
                })
                .expect("zone");
            for (name, rtype, content, priority) in [
                ("www", "A", "192.0.2.1", 0),
                ("www", "AAAA", "2001:db8::1", 0),
                ("www", "MX", "10 mail.fuzz.test.", 0),
                ("www", "TXT", "hello", 0),
                ("alias", "CNAME", "www.fuzz.test.", 0),
                ("*.wild", "A", "192.0.2.2", 0),
            ] {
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
                    .expect("record");
            }
            let catalog =
                Arc::new(AuthorityCatalog::new(store, Default::default()).expect("catalog"));
            DnsDispatcher::from_components(
                catalog,
                None,
                daygle_dns_policy::PolicyEngine::new(false),
                Arc::new(daygle_dns_core::Metrics::default()),
                Arc::new(daygle_dns_core::logs::LogStore::new(64)),
            )
            .with_minimal_any(true)
        });
        Harness {
            runtime,
            dispatcher,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let protocol = if selector & 1 == 0 {
        Protocol::Udp
    } else {
        Protocol::Tcp
    };
    let src: SocketAddr = ([192, 0, 2, 10], 5353).into();
    let Ok(request) = Request::from_bytes(body.to_vec(), src, protocol) else {
        return;
    };
    let harness = harness();
    harness.runtime.block_on(
        harness
            .dispatcher
            .handle_request::<_, TokioTime>(&request, Discard),
    );
});
