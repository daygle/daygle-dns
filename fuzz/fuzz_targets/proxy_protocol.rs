//! The PROXY protocol header reader runs on bytes from the network before
//! anything else: it must return or fail, never panic or loop.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    let mut stream = data;
    let _ = runtime().block_on(daygle_dns::proxy_protocol::read_header(&mut stream));
});
