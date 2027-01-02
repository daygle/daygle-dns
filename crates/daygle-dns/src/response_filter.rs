//! Checks on a resolved answer before it goes back to the client:
//!
//! - **Local network addresses** (DNS rebinding protection): a public name
//!   that answers with a private, loopback or link-local address lets a web
//!   page reach devices on the client's own network. Names that are local by
//!   nature (single labels, `home.arpa`, `.lan`, ...) are left alone, as are
//!   conditional forwarders and stub zones, which the caller skips.
//! - **DNS payloads**: DNS can carry commands and files to malware in TXT and
//!   NULL records. Everyday use needs neither NULL records nor more than a
//!   few hundred bytes of TXT data in one answer (SPF, DKIM and verification
//!   strings), so an answer over those limits is blocked.

use std::net::IpAddr;
use std::sync::OnceLock;

use daygle_dns_core::config::REBINDING_DENY_NETWORKS;
use hickory_proto::rr::rdata::svcb::{SvcParamValue, SVCB};
use hickory_proto::rr::{RData, Record};
use ipnet::IpNet;

/// Most TXT data (the bytes of every string of every TXT record) one answer
/// may carry. A 4096-bit DKIM key is about 750 bytes; SPF records and
/// verification strings are far smaller.
pub const TXT_LIMIT: usize = 1024;

/// Most bytes one record of a type this server does not know may carry.
pub const UNKNOWN_LIMIT: usize = 255;

/// Name suffixes that are local by convention, whose answers are expected to
/// hold private addresses (a home router answering `nas.lan`).
const LOCAL_SUFFIXES: &[&str] = &[
    "home.arpa",
    "local",
    "lan",
    "internal",
    "localdomain",
    "localhost",
    "home",
    "corp",
    "intranet",
    "private",
    "fritz.box",
];

fn deny_networks() -> &'static [IpNet] {
    static NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
    NETS.get_or_init(|| {
        REBINDING_DENY_NETWORKS
            .iter()
            .filter_map(|n| n.parse().ok())
            .collect()
    })
}

/// Whether `qname` (lowercase, no trailing dot) is a local name whose
/// answers may hold private addresses.
pub fn is_local_name(qname: &str) -> bool {
    !qname.contains('.')
        || LOCAL_SUFFIXES.iter().any(|suffix| {
            qname == *suffix
                || qname
                    .strip_suffix(suffix)
                    .is_some_and(|rest| rest.ends_with('.'))
        })
}

/// Public names whose owners answer with a fixed local address on purpose,
/// and that address. Windows checks IPv6 connectivity by resolving
/// `dns.msftncsi.com` AAAA and expecting exactly Microsoft's ULA
/// `fd3e:4f5a:5b81::1`; blocking it makes Windows report IPv6 as having no
/// internet access. Only the exact pair passes: any other local address in
/// the answer is still blocked.
const EXPECTED_LOCAL_ANSWERS: &[(&str, &str)] = &[("dns.msftncsi.com", "fd3e:4f5a:5b81::1")];

fn expected_local_answer(qname: &str, ip: &IpAddr) -> bool {
    EXPECTED_LOCAL_ANSWERS
        .iter()
        .any(|(name, addr)| *name == qname && addr.parse::<IpAddr>().is_ok_and(|a| a == *ip))
}

/// The first local network address among `answers` for `qname` (lowercase,
/// no trailing dot) that its owner does not answer with on purpose (see
/// [`EXPECTED_LOCAL_ANSWERS`]).
pub fn unexpected_local_address(qname: &str, answers: &[Record]) -> Option<IpAddr> {
    local_addresses(answers).find(|ip| !expected_local_answer(qname, ip))
}

/// The first local network address among `answers`: in A and AAAA records,
/// and in the address hints of SVCB and HTTPS records, which browsers
/// connect to without asking for the address itself (RFC 9460 section 7.3).
#[cfg(test)]
fn local_address(answers: &[Record]) -> Option<IpAddr> {
    local_addresses(answers).next()
}

/// Every local network address among `answers`, in order.
fn local_addresses(answers: &[Record]) -> impl Iterator<Item = IpAddr> + '_ {
    let local = |ip: &IpAddr| deny_networks().iter().any(|net| net.contains(ip));
    answers
        .iter()
        .flat_map(|record| -> Box<dyn Iterator<Item = IpAddr> + '_> {
            match &record.data {
                RData::A(a) => Box::new(std::iter::once(IpAddr::V4(a.0))),
                RData::AAAA(a) => Box::new(std::iter::once(IpAddr::V6(a.0))),
                RData::SVCB(svcb) => Box::new(hinted_addresses(svcb)),
                RData::HTTPS(https) => Box::new(hinted_addresses(&https.0)),
                _ => Box::new(std::iter::empty()),
            }
        })
        .filter(local)
}

/// The addresses in an SVCB record's `ipv4hint` and `ipv6hint`.
fn hinted_addresses(svcb: &SVCB) -> impl Iterator<Item = IpAddr> + '_ {
    svcb.svc_params.iter().flat_map(|(_, value)| {
        let (v4, v6) = match value {
            SvcParamValue::Ipv4Hint(hint) => (hint.0.as_slice(), &[][..]),
            SvcParamValue::Ipv6Hint(hint) => (&[][..], hint.0.as_slice()),
            _ => (&[][..], &[][..]),
        };
        v4.iter()
            .map(|a| IpAddr::V4(a.0))
            .chain(v6.iter().map(|a| IpAddr::V6(a.0)))
    })
}

/// Why `answers` carry more data than everyday DNS use needs, if they do.
pub fn oversized_payload(answers: &[Record]) -> Option<String> {
    let mut txt = 0;
    for record in answers {
        match &record.data {
            RData::NULL(_) => return Some("NULL record".to_string()),
            RData::Unknown { code, rdata } if rdata.anything.len() > UNKNOWN_LIMIT => {
                return Some(format!("{} bytes in a {code} record", rdata.anything.len()));
            }
            RData::TXT(data) => txt += data.txt_data.iter().map(|s| s.len()).sum::<usize>(),
            _ => {}
        }
    }
    (txt > TXT_LIMIT).then(|| format!("{txt} bytes of TXT data"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, AAAA, NULL, TXT};
    use hickory_proto::rr::Name;

    fn record(data: RData) -> Record {
        Record::from_rdata(Name::from_ascii("example.com.").unwrap(), 60, data)
    }

    #[test]
    fn finds_local_addresses() {
        let public = record(RData::A(A::new(93, 184, 216, 34)));
        assert_eq!(local_address(std::slice::from_ref(&public)), None);
        let private = record(RData::A(A::new(192, 168, 1, 10)));
        assert_eq!(
            local_address(&[public, private]),
            Some("192.168.1.10".parse().unwrap())
        );
        let mapped = record(RData::AAAA(AAAA("::ffff:127.0.0.1".parse().unwrap())));
        assert!(local_address(&[mapped]).is_some());
        let ula = record(RData::AAAA(AAAA("fd00::1".parse().unwrap())));
        assert!(local_address(&[ula]).is_some());
    }

    #[test]
    fn windows_ipv6_probe_answer_is_not_a_rebinding() {
        let probe = record(RData::AAAA(AAAA("fd3e:4f5a:5b81::1".parse().unwrap())));
        assert_eq!(
            unexpected_local_address("dns.msftncsi.com", std::slice::from_ref(&probe)),
            None
        );
        // Only that exact answer for that exact name.
        assert!(unexpected_local_address("evil.example", std::slice::from_ref(&probe)).is_some());
        let other = record(RData::AAAA(AAAA("fd00::1".parse().unwrap())));
        assert_eq!(
            unexpected_local_address("dns.msftncsi.com", &[probe, other]),
            Some("fd00::1".parse().unwrap())
        );
    }

    /// Browsers connect to the address hints of an HTTPS record.
    #[test]
    fn finds_local_addresses_in_service_hints() {
        use hickory_proto::rr::rdata::svcb::{IpHint, SvcParamKey};
        use hickory_proto::rr::rdata::HTTPS;
        let svcb = |v4: [u8; 4], v6: &str| {
            SVCB::new(
                1,
                Name::root(),
                vec![
                    (
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec![A(v4.into())])),
                    ),
                    (
                        SvcParamKey::Ipv6Hint,
                        SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(v6.parse().unwrap())])),
                    ),
                ],
            )
        };
        let public = svcb([93, 184, 216, 34], "2606:2800:220:1::1");
        assert_eq!(local_address(&[record(RData::SVCB(public))]), None);
        let v4 = svcb([192, 168, 1, 10], "2606:2800:220:1::1");
        assert_eq!(
            local_address(&[record(RData::HTTPS(HTTPS(v4)))]),
            Some("192.168.1.10".parse().unwrap())
        );
        let v6 = svcb([93, 184, 216, 34], "fd00::1");
        assert_eq!(
            local_address(&[record(RData::SVCB(v6))]),
            Some("fd00::1".parse().unwrap())
        );
    }

    #[test]
    fn local_names_are_exempt() {
        for name in [
            "nas",
            "nas.lan",
            "printer.home.arpa",
            "box.fritz.box",
            "lan",
        ] {
            assert!(is_local_name(name), "{name}");
        }
        for name in [
            "example.com",
            "plan",
            "evil.example.com",
            "notlan.com",
            "xlan",
        ] {
            assert_eq!(is_local_name(name), !name.contains('.'), "{name}");
        }
        assert!(!is_local_name("myfritz.box.example"));
    }

    #[test]
    fn limits_payloads() {
        let txt = |len: usize| {
            record(RData::TXT(
                TXT::try_new(vec!["a".repeat(len).into_bytes()].into_iter())
                    .expect("a TXT chunk fits"),
            ))
        };
        assert_eq!(oversized_payload(&[txt(200), txt(200)]), None);
        assert_eq!(
            oversized_payload(&[txt(250), txt(250), txt(250), txt(250), txt(250)]).as_deref(),
            Some("1250 bytes of TXT data")
        );
        let null = record(RData::NULL(NULL::with(vec![1, 2, 3])));
        assert_eq!(oversized_payload(&[null]).as_deref(), Some("NULL record"));
    }
}
