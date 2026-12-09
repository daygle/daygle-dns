//! Blocklists are downloaded from third parties: every format's parser, and
//! the format detection, must take any body without panicking.
#![no_main]

use daygle_dns_core::config::BlocklistFormat;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(body) else {
        return;
    };
    let format = match selector % 6 {
        0 => BlocklistFormat::Domains,
        1 => BlocklistFormat::Wildcard,
        2 => BlocklistFormat::Hosts,
        3 => BlocklistFormat::Adblock,
        4 => BlocklistFormat::Rpz,
        _ => daygle_dns_policy::detect_blocklist_format(text).unwrap_or_default(),
    };
    for entry in daygle_dns_policy::parse_blocklist(text, format) {
        // Whatever is kept must be a plausible name: no blanks, no case.
        assert!(!entry.is_empty());
        assert_eq!(entry, entry.to_ascii_lowercase());
    }
});
