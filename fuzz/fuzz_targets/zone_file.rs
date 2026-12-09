//! The BIND zone-file importer (console and API zone import) must never
//! panic, whatever text it is given.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = daygle_dns_authoritative::parse::parse_zone_file(text);
    }
});
