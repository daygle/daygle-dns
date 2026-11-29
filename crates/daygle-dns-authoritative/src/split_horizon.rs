//! Split-horizon DNS: per-client synthetic answers for a domain.
//!
//! A [`SplitHorizonIndex`] is built from the named networks (Settings ->
//! Networks) and the stored entries. For
//! each query the dispatcher asks the index which records a given client
//! should receive for a domain and query type; the first entry whose domain
//! matches and whose networks contain the client wins. A domain may be a
//! wildcard, `*.example.com`, covering every name below `example.com` (not
//! `example.com` itself); entries for the exact name are tried before
//! wildcards, and a closer wildcard before a farther one. Entries with no
//! networks match every client, so a catch-all "external" entry can sit
//! behind specific internal ones (order is controlled by `position`).
//!
//! An entry holds typed records (A, AAAA, MX, TXT, CNAME, SRV). A query is
//! answered only by records of its own type - except that a CNAME answers
//! every query type, as it does in the real DNS (RFC 1034 §3.6.2). When the
//! matching entry has nothing for the queried type the lookup returns `None`
//! and the dispatcher falls through to normal resolution.

use std::collections::HashMap;
use std::net::IpAddr;

use daygle_dns_core::config::{parse_network, NamedNetwork};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ipnet::IpNet;
use tracing::warn;

use crate::catalog::OversizedRecord;
use crate::model::{record_fits_a_message, SplitHorizonEntry};

/// The result of a split-horizon lookup: the records to synthesize for the
/// queried name. An empty `records` list would mean the entry matched but has
/// nothing for the query type; [`SplitHorizonIndex::lookup`] returns `None`
/// in that case instead, so callers fall through to normal resolution.
pub struct SplitHorizonMatch {
    /// The matched entry's id, for usage tracking.
    pub entry_id: String,
    pub records: Vec<Record>,
}

/// Immutable, pre-resolved split-horizon rules. Cheap to clone (it lives
/// behind an `Arc` inside the [`crate::AuthorityCatalog`]).
pub struct SplitHorizonIndex {
    /// All entries, ordered by `position` (ascending). `Vec::sort_by_key` is
    /// stable, so entries with equal positions keep their insertion order.
    entries: Vec<ResolvedEntry>,
    /// Records left out of the entries because they cannot be encoded into one
    /// DNS message, each named by the entry's domain. They are reported by
    /// [`SplitHorizonIndex::oversized_records`] when a lookup would reach them.
    oversized: Vec<OversizedRecord>,
}

/// One rule with network names resolved to CIDRs and records pre-parsed.
struct ResolvedEntry {
    /// The stored entry's id (for usage tracking).
    id: String,
    /// Fully qualified domain, lowercase, no trailing dot.
    domain: String,
    /// Client networks that match; empty means every client *only when the
    /// entry declared no networks at all* (see `match_all`).
    networks: Vec<IpNet>,
    /// True when the entry listed no networks and therefore matches every
    /// client. Distinct from "networks listed but none resolved", which never
    /// matches.
    match_all: bool,
    /// Parsed records: the query type plus its RDATA.
    records: Vec<(RecordType, RData)>,
    ttl: u32,
    /// Ordering: lower positions win on ties. Stable sort keeps the original
    /// row order for equal positions.
    position: i64,
}

impl SplitHorizonIndex {
    /// Build the index from the named networks and the stored entries.
    ///
    /// Network names (any case) are resolved to their addresses; a name with
    /// no matching network (deleted or never created) is treated as an empty
    /// network, so the entry can never match. Disabled, empty, and malformed
    /// entries are skipped entirely.
    pub fn build(networks: &[NamedNetwork], entries: &[SplitHorizonEntry]) -> Self {
        let mut by_name: HashMap<String, Vec<IpNet>> = HashMap::new();
        for net in networks {
            let cidrs: Vec<IpNet> = net.cidrs.iter().filter_map(|c| parse_network(c)).collect();
            if !cidrs.is_empty() {
                by_name.insert(net.name.trim().to_ascii_lowercase(), cidrs);
            }
        }

        let mut resolved: Vec<ResolvedEntry> = Vec::new();
        let mut oversized: Vec<OversizedRecord> = Vec::new();
        for e in entries
            .iter()
            .filter(|e| !e.disabled && (!e.ips.is_empty() || !e.records.is_empty()))
        {
            let networks = if e.networks.is_empty() {
                Vec::new()
            } else {
                e.networks
                    .iter()
                    .flat_map(|n| {
                        // A literal CIDR or address, or a network's name.
                        if let Some(ipnet) = parse_network(n) {
                            vec![ipnet]
                        } else {
                            by_name
                                .get(&n.trim().to_ascii_lowercase())
                                .cloned()
                                .unwrap_or_default()
                        }
                    })
                    .collect()
            };
            let domain = e.domain.trim().trim_end_matches('.').to_ascii_lowercase();
            resolved.push(ResolvedEntry {
                id: e.id.clone(),
                records: servable_records(&domain, e.ttl, parse_records(e), &mut oversized),
                domain,
                networks,
                match_all: e.networks.is_empty(),
                ttl: e.ttl,
                position: e.position,
            });
        }

        // Stable sort: earlier positions take precedence over later ones.
        resolved.sort_by_key(|e| e.position);
        Self {
            entries: resolved,
            oversized,
        }
    }

    /// Whether any entry record was left out for being too large.
    pub fn has_oversized(&self) -> bool {
        !self.oversized.is_empty()
    }

    /// Whether the index contains any usable rule.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The records an entry matching `qname` (the name itself, or a wildcard
    /// covering it) holds but that were left out of the index because they
    /// cannot be encoded into one DNS message. `rtype` matches one type, and
    /// `ANY` matches all of them. Empty unless such an entry was written
    /// before the limit, or straight into the database.
    pub fn oversized_records(&self, qname: &str, rtype: &str) -> Vec<OversizedRecord> {
        // Asked on every split-horizon query: with nothing left out (the
        // normal case) it must not build a name list per query.
        if self.oversized.is_empty() {
            return Vec::new();
        }
        let qname = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        let any = rtype.eq_ignore_ascii_case("ANY");
        // The same domains `lookup` tries, in the same order.
        let domains: Vec<String> = std::iter::once(qname.clone())
            .chain(
                qname
                    .match_indices('.')
                    .map(|(i, _)| format!("*{}", &qname[i..])),
            )
            .collect();
        self.oversized
            .iter()
            .filter(|record| {
                domains.contains(&record.name) && (any || record.rtype.eq_ignore_ascii_case(rtype))
            })
            .cloned()
            .collect()
    }

    /// The records to synthesize for `client` querying `qname` with `rtype`,
    /// if any entry matches both the domain and the client's network.
    ///
    /// `qname` may carry a trailing dot and any case; it is normalized before
    /// matching. Returns `None` when no entry matches, or when the matching
    /// entry has no record for `rtype` (and no CNAME) - the caller then falls
    /// through to normal resolution.
    pub fn lookup(
        &self,
        client: IpAddr,
        qname: &str,
        rtype: RecordType,
    ) -> Option<SplitHorizonMatch> {
        let qname = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        let name = Name::from_utf8(format!("{qname}.")).ok()?;
        // Entries for the name itself come first; then wildcard entries,
        // closest first: `a.b.example.com` tries `*.b.example.com`, then
        // `*.example.com`, and so on. A wildcard never covers its own
        // suffix (`*.example.com` does not answer `example.com`).
        let wildcards = qname
            .match_indices('.')
            .map(|(i, _)| format!("*{}", &qname[i..]));
        for domain in std::iter::once(qname.clone()).chain(wildcards) {
            for entry in self.entries.iter().filter(|e| e.domain == domain) {
                if let Some(found) = entry.answer(client, &name, rtype) {
                    return Some(found);
                }
            }
        }
        None
    }
}

impl ResolvedEntry {
    /// This entry's records for `client` asking for `rtype` at `name`, if
    /// the client is in its networks and it holds something of that type.
    fn answer(&self, client: IpAddr, name: &Name, rtype: RecordType) -> Option<SplitHorizonMatch> {
        let in_network = self.match_all || self.networks.iter().any(|net| net.contains(&client));
        if !in_network || self.records.is_empty() {
            return None;
        }

        // A CNAME at the name answers every query type (RFC 1034 §3.6.2).
        let has_cname = self.records.iter().any(|(t, _)| *t == RecordType::CNAME);
        let selected: Vec<&(RecordType, RData)> = if has_cname {
            self.records
                .iter()
                .filter(|(t, _)| *t == RecordType::CNAME)
                .collect()
        } else if rtype == RecordType::ANY {
            self.records.iter().collect()
        } else {
            self.records.iter().filter(|(t, _)| *t == rtype).collect()
        };
        if selected.is_empty() {
            return None;
        }

        // Records are owned by the queried name, as a wildcard's are
        // (RFC 4592 §3.3.1), never by `*.suffix`.
        let records: Vec<Record> = selected
            .into_iter()
            .map(|(_, rdata)| Record::from_rdata(name.clone(), self.ttl, rdata.clone()))
            .collect();
        Some(SplitHorizonMatch {
            entry_id: self.id.clone(),
            records,
        })
    }
}

/// The records an entry can serve: those that encode into one DNS message.
///
/// A record that cannot (a TXT of 65,000 bytes, say) would make every answer
/// containing it unencodable, so it is left out and reported instead - the
/// same skip stored zone records get. Entries can be written by an older
/// build, or straight into the database, so this is checked when the index is
/// built rather than only on the write path.
fn servable_records(
    domain: &str,
    ttl: u32,
    records: Vec<(RecordType, RData)>,
    oversized: &mut Vec<OversizedRecord>,
) -> Vec<(RecordType, RData)> {
    // The owner name the record is served with; a wildcard's `*` label is part
    // of it, as it is on the wire.
    let owner = Name::from_utf8(format!("{domain}.")).ok();
    records
        .into_iter()
        .filter(|(rtype, rdata)| {
            // An entry whose domain does not parse can never be served (see
            // `lookup`), so it is kept rather than reported as oversized.
            let fits = owner.as_ref().is_none_or(|owner| {
                record_fits_a_message(&Record::from_rdata(owner.clone(), ttl, rdata.clone()))
            });
            if !fits {
                warn!(
                    "skipping split-horizon record {domain} ({rtype}): it cannot fit in one DNS message"
                );
                oversized.push(OversizedRecord {
                    name: domain.to_string(),
                    rtype: rtype.to_string(),
                });
            }
            fits
        })
        .collect()
}

/// Parse an entry's records into `(RecordType, RData)` pairs, skipping
/// anything malformed. Entries carrying only `ips` (written before typed
/// records existed) are converted to A/AAAA records.
fn parse_records(e: &SplitHorizonEntry) -> Vec<(RecordType, RData)> {
    if !e.records.is_empty() {
        return e
            .records
            .iter()
            .filter_map(|r| {
                let rtype = r.rtype.parse::<RecordType>().ok()?;
                let rdata = RData::try_from_str(rtype, &r.content).ok()?;
                Some((rtype, rdata))
            })
            .collect();
    }
    e.ips
        .iter()
        .filter_map(|ip| {
            if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
                Some((RecordType::A, RData::A(v4.into())))
            } else if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
                Some((RecordType::AAAA, RData::AAAA(v6.into())))
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{SplitHorizonEntryInput, SplitHorizonRecord};
    use crate::store::ZoneStore;

    fn entry(
        position: u8,
        domain: &str,
        nets: &[&str],
        records: &[(&str, &str)],
    ) -> SplitHorizonEntry {
        SplitHorizonEntry {
            id: format!("e-{domain}-{position}"),
            domain: domain.to_string(),
            networks: nets.iter().map(|n| n.to_string()).collect(),
            ips: vec![],
            records: records
                .iter()
                .map(|(t, c)| SplitHorizonRecord {
                    rtype: t.to_string(),
                    content: c.to_string(),
                })
                .collect(),
            ttl: 60,
            disabled: false,
            position: position as i64,
            last_modified_at: None,
            last_used_at: None,
        }
    }

    fn index(networks: &[(&str, &[&str])], entries: &[SplitHorizonEntry]) -> SplitHorizonIndex {
        let networks: Vec<NamedNetwork> = networks
            .iter()
            .map(|(name, cidrs)| NamedNetwork {
                name: name.to_string(),
                cidrs: cidrs.iter().map(|c| c.to_string()).collect(),
                description: String::new(),
            })
            .collect();
        SplitHorizonIndex::build(&networks, entries)
    }

    fn lan() -> IpAddr {
        "192.168.20.10".parse().unwrap()
    }

    fn vpn() -> IpAddr {
        "192.168.30.10".parse().unwrap()
    }

    fn outside() -> IpAddr {
        "8.8.8.8".parse().unwrap()
    }

    /// `(record_type, rdata presentation)` of the `i`-th synthesized record.
    fn rec(m: &SplitHorizonMatch, i: usize) -> (RecordType, String) {
        (m.records[i].record_type(), m.records[i].data.to_string())
    }

    #[test]
    fn matches_by_network_name() {
        let idx = index(
            &[("LAN", &["192.168.20.0/24"])],
            &[entry(0, "www.example.com", &["LAN"], &[("A", "10.0.0.5")])],
        );
        let m = idx
            .lookup(lan(), "www.example.com", RecordType::A)
            .expect("LAN client matches");
        assert_eq!(rec(&m, 0), (RecordType::A, "10.0.0.5".to_string()));
        assert!(idx
            .lookup(vpn(), "www.example.com", RecordType::A)
            .is_none());
        assert!(idx
            .lookup(outside(), "www.example.com", RecordType::A)
            .is_none());
    }

    #[test]
    fn empty_networks_match_every_client() {
        let idx = index(
            &[],
            &[entry(0, "www.example.com", &[], &[("A", "10.0.0.5")])],
        );
        assert!(idx
            .lookup(lan(), "www.example.com", RecordType::A)
            .is_some());
        assert!(idx
            .lookup(outside(), "www.example.com", RecordType::A)
            .is_some());
    }

    #[test]
    fn literal_cidr_in_entry() {
        let idx = index(
            &[],
            &[entry(
                0,
                "www.example.com",
                &["192.168.30.0/24"],
                &[("A", "10.0.0.9")],
            )],
        );
        assert!(idx
            .lookup(vpn(), "www.example.com", RecordType::A)
            .is_some());
        assert!(idx
            .lookup(lan(), "www.example.com", RecordType::A)
            .is_none());
    }

    #[test]
    fn first_position_wins() {
        let idx = index(
            &[("LAN", &["192.168.20.0/24"])],
            &[
                entry(1, "www.example.com", &[], &[("A", "203.0.113.1")]),
                entry(0, "www.example.com", &["LAN"], &[("A", "10.0.0.5")]),
            ],
        );
        let lan_match = idx.lookup(lan(), "www.example.com", RecordType::A).unwrap();
        assert_eq!(rec(&lan_match, 0), (RecordType::A, "10.0.0.5".to_string()));
        let outside_match = idx
            .lookup(outside(), "www.example.com", RecordType::A)
            .unwrap();
        assert_eq!(
            rec(&outside_match, 0),
            (RecordType::A, "203.0.113.1".to_string())
        );
    }

    #[test]
    fn domain_matching_is_case_and_dot_insensitive() {
        let idx = index(
            &[],
            &[entry(0, "WWW.Example.COM", &[], &[("A", "10.0.0.5")])],
        );
        assert!(idx
            .lookup(lan(), "www.example.com.", RecordType::A)
            .is_some());
        assert!(idx
            .lookup(lan(), "WWW.EXAMPLE.COM", RecordType::A)
            .is_some());
        assert!(idx
            .lookup(lan(), "other.example.com", RecordType::A)
            .is_none());
    }

    #[test]
    fn disabled_entries_are_skipped() {
        let store = ZoneStore::open(":memory:").unwrap();
        let network = NamedNetwork {
            name: "LAN".to_string(),
            cidrs: vec!["192.168.20.0/24".to_string()],
            description: String::new(),
        };
        let entry = store
            .create_split_horizon_entry(&SplitHorizonEntryInput {
                domain: "www.example.com".to_string(),
                networks: vec!["LAN".to_string()],
                ips: vec![],
                records: vec![SplitHorizonRecord {
                    rtype: "A".to_string(),
                    content: "10.0.0.5".to_string(),
                }],
                ttl: 60,
                disabled: true,
            })
            .unwrap();
        let idx = SplitHorizonIndex::build(&[network], &[entry]);
        assert!(idx.is_empty());
        assert!(idx
            .lookup(lan(), "www.example.com", RecordType::A)
            .is_none());
    }

    #[test]
    fn unknown_network_name_never_matches() {
        let idx = index(
            &[("LAN", &["192.168.20.0/24"])],
            &[entry(0, "www.example.com", &["VPN"], &[("A", "10.0.0.5")])],
        );
        assert!(idx
            .lookup(lan(), "www.example.com", RecordType::A)
            .is_none());
    }

    #[test]
    fn lookup_matches_record_type() {
        let idx = index(
            &[],
            &[entry(
                0,
                "mail.example.com",
                &[],
                &[
                    ("A", "10.0.0.5"),
                    ("MX", "10 mailhost.example.com."),
                    ("TXT", "\"v=spf1 -all\""),
                ],
            )],
        );
        let mx = idx
            .lookup(lan(), "mail.example.com", RecordType::MX)
            .unwrap();
        assert_eq!(mx.records.len(), 1);
        assert_eq!(rec(&mx, 0).0, RecordType::MX);
        assert!(rec(&mx, 0).1.contains("10 mailhost.example.com"));

        let txt = idx
            .lookup(lan(), "mail.example.com", RecordType::TXT)
            .unwrap();
        assert_eq!(txt.records.len(), 1);
        assert_eq!(rec(&txt, 0).0, RecordType::TXT);
        assert!(rec(&txt, 0).1.contains("v=spf1 -all"));

        let a = idx
            .lookup(lan(), "mail.example.com", RecordType::A)
            .unwrap();
        assert_eq!(a.records.len(), 1);
        assert_eq!(rec(&a, 0), (RecordType::A, "10.0.0.5".to_string()));

        // No SRV record: fall through to normal resolution.
        assert!(idx
            .lookup(lan(), "mail.example.com", RecordType::SRV)
            .is_none());
    }

    #[test]
    fn any_returns_all_records() {
        let idx = index(
            &[],
            &[entry(
                0,
                "x.example.com",
                &[],
                &[("A", "10.0.0.5"), ("MX", "10 mail.example.com.")],
            )],
        );
        let m = idx.lookup(lan(), "x.example.com", RecordType::ANY).unwrap();
        assert_eq!(m.records.len(), 2);
    }

    #[test]
    fn cname_answers_every_query_type() {
        let idx = index(
            &[],
            &[entry(
                0,
                "alias.example.com",
                &[],
                &[("CNAME", "target.example.com."), ("TXT", "\"note\"")],
            )],
        );
        for rtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::MX,
            RecordType::TXT,
            RecordType::CNAME,
        ] {
            let m = idx
                .lookup(lan(), "alias.example.com", rtype)
                .expect("a CNAME answers every query type");
            assert_eq!(m.records.len(), 1);
            assert_eq!(rec(&m, 0).0, RecordType::CNAME);
            assert!(rec(&m, 0).1.contains("target.example.com"));
        }
    }

    #[test]
    fn invalid_records_are_skipped() {
        let idx = index(
            &[],
            &[entry(
                0,
                "www.example.com",
                &[],
                &[("A", "not-an-ip"), ("TXT", "\"ok\"")],
            )],
        );
        let m = idx
            .lookup(lan(), "www.example.com", RecordType::TXT)
            .unwrap();
        assert_eq!(m.records.len(), 1);
        assert_eq!(rec(&m, 0).0, RecordType::TXT);
        assert!(idx
            .lookup(lan(), "www.example.com", RecordType::A)
            .is_none());
    }

    #[test]
    fn ips_only_entries_still_resolve_as_a_aaaa() {
        let e = SplitHorizonEntry {
            id: "legacy".to_string(),
            domain: "www.example.com".to_string(),
            networks: vec![],
            ips: vec!["10.0.0.5".to_string(), "fd00::5".to_string()],
            records: vec![],
            ttl: 60,
            disabled: false,
            position: 0,
            last_modified_at: None,
            last_used_at: None,
        };
        let idx = SplitHorizonIndex::build(&[], &[e]);
        let a = idx.lookup(lan(), "www.example.com", RecordType::A).unwrap();
        assert_eq!(a.records.len(), 1);
        assert_eq!(rec(&a, 0), (RecordType::A, "10.0.0.5".to_string()));
        let aaaa = idx
            .lookup(lan(), "www.example.com", RecordType::AAAA)
            .unwrap();
        assert_eq!(rec(&aaaa, 0), (RecordType::AAAA, "fd00::5".to_string()));
        assert!(idx
            .lookup(lan(), "www.example.com", RecordType::MX)
            .is_none());
    }

    #[test]
    fn wildcard_entries_cover_names_below_their_suffix() {
        let idx = index(
            &[("LAN", &["192.168.20.0/24"])],
            &[entry(
                0,
                "*.dns.example.com",
                &["LAN"],
                &[("A", "10.0.0.53")],
            )],
        );
        for qname in ["abc123.dns.example.com", "a.b.dns.example.com."] {
            let m = idx.lookup(lan(), qname, RecordType::A).expect(qname);
            assert_eq!(rec(&m, 0), (RecordType::A, "10.0.0.53".to_string()));
            // Owned by the queried name, not by `*.dns.example.com`.
            assert_eq!(
                m.records[0].name.to_string().trim_end_matches('.'),
                qname.trim_end_matches('.')
            );
        }
        // Not the suffix itself, a sibling, or a client outside the network.
        assert!(idx
            .lookup(lan(), "dns.example.com", RecordType::A)
            .is_none());
        assert!(idx.lookup(lan(), "x.example.com", RecordType::A).is_none());
        assert!(idx
            .lookup(outside(), "abc123.dns.example.com", RecordType::A)
            .is_none());
    }

    #[test]
    fn exact_entries_beat_wildcards_and_closer_wildcards_beat_farther() {
        let idx = index(
            &[("LAN", &["192.168.20.0/24"])],
            &[
                // Wildcards first by position, to show position does not
                // outrank a closer match.
                entry(0, "*.example.com", &["LAN"], &[("A", "10.0.0.1")]),
                entry(1, "*.dns.example.com", &["LAN"], &[("A", "10.0.0.2")]),
                entry(2, "www.dns.example.com", &["LAN"], &[("A", "10.0.0.3")]),
            ],
        );
        let a = |q| rec(&idx.lookup(lan(), q, RecordType::A).unwrap(), 0).1;
        assert_eq!(a("www.dns.example.com"), "10.0.0.3");
        assert_eq!(a("abc.dns.example.com"), "10.0.0.2");
        assert_eq!(a("dns.example.com"), "10.0.0.1");
        assert_eq!(a("other.example.com"), "10.0.0.1");
    }

    #[test]
    fn a_wildcard_answers_when_the_exact_entry_does_not() {
        // The exact entry is for another network, or lacks the type: the
        // wildcard still answers.
        let idx = index(
            &[("LAN", &["192.168.20.0/24"]), ("VPN", &["192.168.30.0/24"])],
            &[
                entry(0, "www.example.com", &["VPN"], &[("A", "10.0.0.9")]),
                entry(1, "mail.example.com", &["LAN"], &[("TXT", "\"x\"")]),
                entry(2, "*.example.com", &["LAN"], &[("A", "10.0.0.1")]),
            ],
        );
        let a = |c, q| rec(&idx.lookup(c, q, RecordType::A).unwrap(), 0).1;
        assert_eq!(a(vpn(), "www.example.com"), "10.0.0.9");
        assert_eq!(a(lan(), "www.example.com"), "10.0.0.1");
        assert_eq!(a(lan(), "mail.example.com"), "10.0.0.1");
    }

    #[test]
    fn store_accepts_wildcard_domains_only_as_the_first_label() {
        let store = ZoneStore::open(":memory:").unwrap();
        let input = |domain: &str| SplitHorizonEntryInput {
            domain: domain.to_string(),
            records: vec![SplitHorizonRecord {
                rtype: "A".to_string(),
                content: "10.0.0.53".to_string(),
            }],
            networks: vec![],
            ips: vec![],
            ttl: 60,
            disabled: false,
        };
        let made = store
            .create_split_horizon_entry(&input("*.DNS.example.com."))
            .unwrap();
        assert_eq!(made.domain, "*.dns.example.com");
        for bad in [
            "www.*.example.com",
            "*foo.example.com",
            "*.com",
            "*",
            "*. example.com",
        ] {
            assert!(
                store.create_split_horizon_entry(&input(bad)).is_err(),
                "{bad}"
            );
        }
    }
}
