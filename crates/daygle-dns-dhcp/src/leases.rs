//! The lease table: every address handed out (or offered, declined), kept
//! in memory and written through to the store. Changes are recorded so the
//! service can persist them and keep DNS registrations in step.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use daygle_dns_core::dhcp::DhcpLease;

pub const OFFERED: &str = "offered";
pub const BOUND: &str = "bound";
pub const DECLINED: &str = "declined";
pub const RELEASED: &str = "released";

/// How long an offer holds its address.
pub const OFFER_SECS: i64 = 120;
/// How long a declined (in use by someone else) address is skipped.
pub const DECLINE_SECS: i64 = 3600;

/// The leases, by address.
#[derive(Debug, Default)]
pub struct Leases {
    by_address: BTreeMap<IpAddr, DhcpLease>,
    /// Addresses changed since the last [`Leases::take_changes`].
    changed: BTreeSet<IpAddr>,
    /// Addresses newly bound to a client (not renewals), for the log.
    granted: Vec<IpAddr>,
    /// DHCP failover: addresses this node bound (or renewed) itself that
    /// the other node has not been seen to hold yet. Only these go back to
    /// it: a copy of the other node's own lease never does, so a lease the
    /// other node has since released stays released.
    unshared: BTreeSet<IpAddr>,
    /// DHCP failover: bound leases that ended here (released, declined,
    /// expired or deleted), with the client that held them and when, so the
    /// other node drops its copies. Kept a day.
    ended: BTreeMap<IpAddr, (String, i64)>,
}

impl Leases {
    pub fn new(leases: Vec<DhcpLease>) -> Self {
        Self {
            by_address: leases.into_iter().map(|l| (l.address, l)).collect(),
            changed: BTreeSet::new(),
            granted: Vec::new(),
            unshared: BTreeSet::new(),
            ended: BTreeMap::new(),
        }
    }

    pub fn get(&self, address: &IpAddr) -> Option<&DhcpLease> {
        self.by_address.get(address)
    }

    pub fn all(&self) -> impl Iterator<Item = &DhcpLease> {
        self.by_address.values()
    }

    /// The live lease or offer `client_id` holds in `scope`.
    pub fn of_client(&self, scope: &str, client_id: &str, now: i64) -> Option<&DhcpLease> {
        self.by_address.values().find(|l| {
            l.scope == scope
                && l.client_id == client_id
                && matches!(l.state.as_str(), OFFERED | BOUND)
                && l.expires > now
        })
    }

    /// Whether `address` is free for `client_id`: nobody else holds it.
    pub fn free_for(&self, address: &IpAddr, client_id: &str, now: i64) -> bool {
        match self.by_address.get(address) {
            None => true,
            Some(l) if l.client_id == client_id && l.state != DECLINED => true,
            Some(l) => l.expires <= now || l.state == RELEASED,
        }
    }

    /// Insert or replace a lease. DNS records registered for the address are
    /// carried over, whoever held it: an address can be given out again
    /// before the service has removed the last holder's records, and their
    /// ids are the only way to find them.
    pub fn put(&mut self, mut lease: DhcpLease) {
        self.keep_dns(&mut lease);
        let renewal = self
            .by_address
            .get(&lease.address)
            .is_some_and(|old| old.state == BOUND && old.client_id == lease.client_id);
        if lease.state == BOUND && !renewal {
            self.granted.push(lease.address);
        }
        if lease.state == BOUND {
            self.unshared.insert(lease.address);
            self.ended.remove(&lease.address);
        } else {
            self.unshared.remove(&lease.address);
            self.note_ended(&lease.address);
        }
        self.changed.insert(lease.address);
        self.by_address.insert(lease.address, lease);
    }

    /// Update the lease on `address` in place.
    pub fn update(&mut self, address: &IpAddr, change: impl FnOnce(&mut DhcpLease)) {
        let Some(lease) = self.by_address.get_mut(address) else {
            return;
        };
        let was = (lease.state == BOUND).then(|| lease.client_id.clone());
        change(lease);
        if lease.state != BOUND {
            self.unshared.remove(address);
            if let Some(client) = was {
                self.ended
                    .insert(*address, (client, chrono::Utc::now().timestamp()));
            }
        }
        self.changed.insert(*address);
    }

    /// DHCP failover: take in the other node's bound leases. Each replaces
    /// this table's entry for its address unless that entry is bound and
    /// runs at least as long; this node's DNS records for the address are
    /// kept, so its records can still be removed. Expired leases are
    /// skipped. Returns how many entries changed.
    pub fn merge(&mut self, incoming: Vec<DhcpLease>, now: i64) -> usize {
        let mut changed = 0;
        for mut lease in incoming {
            if lease.state != BOUND || lease.expires <= now {
                continue;
            }
            let ours = self.by_address.get(&lease.address);
            // The other node holds our lease as it stands: no need to send it.
            if ours.is_some_and(|o| o.client_id == lease.client_id && o.expires <= lease.expires) {
                self.unshared.remove(&lease.address);
            }
            let keep_ours = ours.is_some_and(|o| o.state == BOUND && o.expires >= lease.expires);
            if keep_ours {
                continue;
            }
            self.unshared.remove(&lease.address);
            // Bound again (by the other node): no longer ended here.
            self.ended.remove(&lease.address);
            // Record ids of the other node mean nothing here.
            lease.dns_name.clear();
            lease.dns_records.clear();
            self.keep_dns(&mut lease);
            self.changed.insert(lease.address);
            self.by_address.insert(lease.address, lease);
            changed += 1;
        }
        changed
    }

    /// Move the DNS records of the entry `lease` replaces onto it, when it
    /// has none itself.
    fn keep_dns(&self, lease: &mut DhcpLease) {
        if !lease.dns_records.is_empty() {
            return;
        }
        if let Some(old) = self.by_address.get(&lease.address) {
            lease.dns_name = old.dns_name.clone();
            lease.dns_records = old.dns_records.clone();
        }
    }

    /// Record that the bound lease on `address`, if there is one, ends.
    fn note_ended(&mut self, address: &IpAddr) {
        if let Some(lease) = self.by_address.get(address).filter(|l| l.state == BOUND) {
            self.ended.insert(
                *address,
                (lease.client_id.clone(), chrono::Utc::now().timestamp()),
            );
        }
    }

    /// DHCP failover: the bound leases that ended here in the last day,
    /// as (address, client).
    pub fn ended(&self) -> Vec<(IpAddr, String)> {
        self.ended
            .iter()
            // An address bound again since is not ended, whoever bound it.
            .filter(|(a, _)| !self.by_address.get(a).is_some_and(|l| l.state == BOUND))
            .map(|(a, (client, _))| (*a, client.clone()))
            .collect()
    }

    /// DHCP failover: the other node's ended leases. A copy held here of
    /// the same client's lease ends too; one this node gave out or renewed
    /// itself since (not yet held there) stays. Returns how many ended.
    pub fn apply_ended(&mut self, ended: Vec<(IpAddr, String)>) -> usize {
        let mut count = 0;
        for (address, client) in ended {
            let copy = !self.unshared.contains(&address)
                && self
                    .by_address
                    .get(&address)
                    .is_some_and(|l| l.state == BOUND && l.client_id == client);
            if copy {
                self.update(&address, |l| l.state = RELEASED.to_string());
                // Ended there, not here: nothing to send back.
                self.ended.remove(&address);
                count += 1;
            }
        }
        count
    }

    /// DHCP failover: the bound leases this node gave out (or renewed) that
    /// the other node has not been seen to hold.
    pub fn unshared(&self, now: i64) -> Vec<DhcpLease> {
        self.unshared
            .iter()
            .filter_map(|a| self.by_address.get(a))
            .filter(|l| l.state == BOUND && l.expires > now)
            .cloned()
            .collect()
    }

    /// Forget the lease on `address`.
    pub fn remove(&mut self, address: &IpAddr) -> Option<DhcpLease> {
        self.note_ended(address);
        let removed = self.by_address.remove(address);
        self.unshared.remove(address);
        if removed.is_some() {
            self.changed.insert(*address);
        }
        removed
    }

    /// Replace a lease without recording a change (for bookkeeping the
    /// service has already written out).
    pub fn restore(&mut self, lease: DhcpLease) {
        self.by_address.insert(lease.address, lease);
    }

    /// Record every lease as changed, so all are looked at again.
    pub fn touch_all(&mut self) {
        self.changed.extend(self.by_address.keys().copied());
    }

    /// Whether anything changed since the last [`Leases::take_changes`].
    pub fn has_changes(&self) -> bool {
        !self.changed.is_empty()
    }

    /// The addresses newly bound since the last call.
    pub fn take_granted(&mut self) -> Vec<IpAddr> {
        std::mem::take(&mut self.granted)
    }

    /// Have the lease on `address` written out again.
    pub fn mark_changed(&mut self, address: &IpAddr) {
        self.changed.insert(*address);
    }

    /// Drop a pending change already written out.
    pub fn forget_change(&mut self, address: &IpAddr) {
        self.changed.remove(address);
    }

    /// The addresses changed since the last call.
    pub fn take_changes(&mut self) -> Vec<IpAddr> {
        std::mem::take(&mut self.changed).into_iter().collect()
    }

    /// Mark leases past their expiry: bound ones become released (so their
    /// DNS names are removed), offers and declines are forgotten. An entry
    /// that still has DNS records is never forgotten: it is kept, released,
    /// until the service has removed them.
    pub fn expire(&mut self, now: i64) {
        let expired: Vec<IpAddr> = self
            .by_address
            .values()
            .filter(|l| l.expires <= now && l.state != RELEASED)
            .map(|l| l.address)
            .collect();
        for address in expired {
            let keep = self
                .by_address
                .get(&address)
                .is_some_and(|l| l.state == BOUND || !l.dns_records.is_empty());
            if keep {
                self.update(&address, |l| l.state = RELEASED.to_string());
            } else {
                self.remove(&address);
            }
        }
        self.ended.retain(|_, (_, at)| *at + 86_400 > now);
        // Released leases are kept a day for the record, then dropped.
        let stale: Vec<IpAddr> = self
            .by_address
            .values()
            .filter(|l| {
                l.state == RELEASED && l.expires + 86_400 <= now && l.dns_records.is_empty()
            })
            .map(|l| l.address)
            .collect();
        for address in stale {
            self.remove(&address);
        }
    }
}

/// A fresh lease record.
pub fn lease(
    address: IpAddr,
    scope: &str,
    client_id: &str,
    hw_address: &str,
    hostname: &str,
    state: &str,
    expires: i64,
) -> DhcpLease {
    DhcpLease {
        address,
        scope: scope.to_string(),
        client_id: client_id.to_string(),
        hw_address: hw_address.to_string(),
        hostname: hostname.to_string(),
        state: state.to_string(),
        expires,
        dns_name: String::new(),
        dns_records: Vec::new(),
        updated_at: chrono::Utc::now().to_rfc3339(),
    }
}

/// A host name made safe for DNS: one lowercase label of letters, digits
/// and hyphens; empty when nothing usable is left.
pub fn clean_hostname(name: &str) -> String {
    let label = name.trim().split('.').next().unwrap_or_default();
    let cleaned: String = label
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches('-');
    cleaned
        .chars()
        .take(63)
        .collect::<String>()
        .trim_end_matches('-')
        .to_string()
}

/// [`clean_hostname`] for a name a client chose itself. Names that make
/// other devices trust their holder are refused: Windows and browsers look up
/// `wpad` to find a proxy and `isatap` to find an IPv6 router (CERT
/// VU#598349). A reservation can still give a device such a name.
pub fn client_hostname(name: &str) -> String {
    let name = clean_hostname(name);
    if matches!(name.as_str(), "wpad" | "isatap") {
        return String::new();
    }
    name
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    // One pre-sized string rather than a `format!` allocation per byte.
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn merge_takes_the_longer_bound_lease() {
        let mut leases = Leases::default();
        let mut ours = lease(ip("10.0.0.5"), "lan", "a", "", "", BOUND, 500);
        ours.dns_name = "a.home.arpa".into();
        ours.dns_records = vec!["r1".into()];
        leases.put(ours);
        leases.put(lease(ip("10.0.0.6"), "lan", "b", "", "", BOUND, 900));
        leases.take_changes();
        let mut theirs_a = lease(ip("10.0.0.5"), "lan", "a", "", "", BOUND, 800);
        theirs_a.dns_records = vec!["elsewhere".into()];
        let changed = leases.merge(
            vec![
                // Runs longer than ours: taken, our DNS bookkeeping kept.
                theirs_a,
                // Shorter than ours: ours stays.
                lease(ip("10.0.0.6"), "lan", "b", "", "", BOUND, 700),
                // New to us.
                lease(ip("10.0.0.7"), "lan", "c", "", "", BOUND, 600),
                // Expired, or not bound: skipped.
                lease(ip("10.0.0.8"), "lan", "d", "", "", BOUND, 50),
                lease(ip("10.0.0.9"), "lan", "e", "", "", OFFERED, 600),
            ],
            100,
        );
        assert_eq!(changed, 2);
        let a = leases.get(&ip("10.0.0.5")).unwrap();
        assert_eq!(
            (a.expires, a.dns_records.clone()),
            (800, vec!["r1".to_string()])
        );
        assert_eq!(leases.get(&ip("10.0.0.6")).unwrap().expires, 900);
        assert!(leases.get(&ip("10.0.0.7")).unwrap().dns_records.is_empty());
        assert!(leases.get(&ip("10.0.0.8")).is_none());
        assert!(leases.get(&ip("10.0.0.9")).is_none());
        // Now held: nobody else is offered the merged address.
        assert!(!leases.free_for(&ip("10.0.0.7"), "x", 200));
        assert_eq!(leases.take_changes().len(), 2);
    }

    /// The records registered for an address stay with its entry until the
    /// service removes them, however the entry changes.
    #[test]
    fn dns_records_survive_a_new_holder_and_expiry() {
        let mut leases = Leases::default();
        let mut old = lease(ip("10.0.0.5"), "lan", "a", "", "laptop", RELEASED, 100);
        old.dns_name = "laptop.home.arpa".into();
        old.dns_records = vec!["a1".into(), "ptr1".into()];
        leases.put(old.clone());
        let records = |leases: &Leases| leases.get(&ip("10.0.0.5")).unwrap().dns_records.clone();

        // Offered, declined, bound or merged in for somebody else.
        for state in [OFFERED, DECLINED, BOUND] {
            leases.put(lease(ip("10.0.0.5"), "lan", "b", "", "tv", state, 300));
            assert_eq!(records(&leases), old.dns_records, "{state}");
        }
        leases.merge(
            vec![lease(ip("10.0.0.5"), "lan", "c", "", "", BOUND, 900)],
            200,
        );
        assert_eq!(records(&leases), old.dns_records);

        // A lease that ran out while the server was down for days, and an
        // offer that lapsed: both wait for their records to be removed.
        leases.expire(1_000_000);
        assert_eq!(leases.get(&ip("10.0.0.5")).unwrap().state, RELEASED);
        leases.put(lease(ip("10.0.0.5"), "lan", "d", "", "", OFFERED, 300));
        leases.expire(1_000_000);
        assert_eq!(records(&leases), old.dns_records);
        leases.update(&ip("10.0.0.5"), |l| {
            l.dns_name.clear();
            l.dns_records.clear();
        });
        leases.expire(1_000_000);
        assert!(leases.get(&ip("10.0.0.5")).is_none());
    }

    #[test]
    fn clients_cannot_take_names_others_trust() {
        for name in ["wpad", "WPAD.example.com", "isatap", " wpad "] {
            assert_eq!(client_hostname(name), "", "{name}");
            assert!(!clean_hostname(name).is_empty(), "{name}");
        }
        assert_eq!(client_hostname("Wpad-Phone"), "wpad-phone");
    }

    #[test]
    fn only_leases_given_out_here_and_not_yet_held_there_go_back() {
        let addresses = |v: Vec<DhcpLease>| v.into_iter().map(|l| l.address).collect::<Vec<_>>();
        let mut leases = Leases::default();
        // A copy of the other node's lease is never sent back, so a release
        // there is not undone.
        leases.merge(
            vec![lease(ip("10.0.0.5"), "lan", "a", "", "", BOUND, 500)],
            100,
        );
        assert!(leases.unshared(100).is_empty());
        // One given out here goes back until the other node holds it.
        leases.put(lease(ip("10.0.0.6"), "lan", "b", "", "", BOUND, 900));
        assert_eq!(addresses(leases.unshared(100)), vec![ip("10.0.0.6")]);
        leases.merge(
            vec![lease(ip("10.0.0.6"), "lan", "b", "", "", BOUND, 900)],
            100,
        );
        assert!(leases.unshared(100).is_empty());
        // A renewal here goes back again; a release here stops it.
        leases.put(lease(ip("10.0.0.6"), "lan", "b", "", "", BOUND, 1200));
        assert_eq!(addresses(leases.unshared(100)), vec![ip("10.0.0.6")]);
        leases.update(&ip("10.0.0.6"), |l| l.state = RELEASED.to_string());
        assert!(leases.unshared(100).is_empty());
        // So does an older copy from the other node.
        leases.put(lease(ip("10.0.0.7"), "lan", "c", "", "", BOUND, 900));
        leases.merge(
            vec![lease(ip("10.0.0.7"), "lan", "c", "", "", BOUND, 600)],
            100,
        );
        assert_eq!(addresses(leases.unshared(100)), vec![ip("10.0.0.7")]);
    }

    #[test]
    fn leases_ended_there_end_their_copies_here() {
        // The serving node: one release, one deletion, one decline.
        let mut there = Leases::default();
        for (addr, client) in [("10.0.0.5", "a"), ("10.0.0.6", "b"), ("10.0.0.7", "c")] {
            there.put(lease(ip(addr), "lan", client, "", "", BOUND, 900));
        }
        there.update(&ip("10.0.0.5"), |l| l.state = RELEASED.to_string());
        there.remove(&ip("10.0.0.6"));
        there.put(lease(ip("10.0.0.7"), "lan", "c", "", "", DECLINED, 900));
        let mut ended = there.ended();
        ended.sort();
        assert_eq!(
            ended,
            vec![
                (ip("10.0.0.5"), "a".to_string()),
                (ip("10.0.0.6"), "b".to_string()),
                (ip("10.0.0.7"), "c".to_string()),
            ]
        );
        // Bound again: no longer ended.
        there.put(lease(ip("10.0.0.6"), "lan", "b", "", "", BOUND, 900));
        assert_eq!(there.ended().len(), 2);

        // The standby node holds copies of all three, and gave 10.0.0.7 out
        // again itself meanwhile (to the same client, say after a
        // switchover): that one stays.
        let mut here = Leases::default();
        here.merge(
            ["10.0.0.5", "10.0.0.6"]
                .iter()
                .zip(["a", "b"])
                .map(|(a, c)| lease(ip(a), "lan", c, "", "", BOUND, 900))
                .collect(),
            100,
        );
        here.put(lease(ip("10.0.0.7"), "lan", "c", "", "", BOUND, 1000));
        // Another client's lease on an ended address is not touched.
        here.merge(
            vec![lease(ip("10.0.0.8"), "lan", "d", "", "", BOUND, 900)],
            100,
        );
        let n = here.apply_ended(vec![
            (ip("10.0.0.5"), "a".to_string()),
            (ip("10.0.0.7"), "c".to_string()),
            (ip("10.0.0.8"), "z".to_string()),
        ]);
        assert_eq!(n, 1);
        assert_eq!(here.get(&ip("10.0.0.5")).unwrap().state, RELEASED);
        assert_eq!(here.get(&ip("10.0.0.6")).unwrap().state, BOUND);
        assert_eq!(here.get(&ip("10.0.0.7")).unwrap().state, BOUND);
        assert_eq!(here.get(&ip("10.0.0.8")).unwrap().state, BOUND);
        // Ended there, not here: nothing of it to report back.
        assert!(here.ended().is_empty());
    }

    #[test]
    fn a_lease_given_out_again_by_the_other_node_is_not_ended_again() {
        // The primary ends a lease; the backup, after taking over, gives the
        // same address to the same client and sends it back.
        let mut primary = Leases::default();
        primary.put(lease(ip("10.0.0.5"), "lan", "a", "", "", BOUND, 900));
        primary.update(&ip("10.0.0.5"), |l| l.state = RELEASED.to_string());
        let mut backup = Leases::default();
        backup.put(lease(ip("10.0.0.5"), "lan", "a", "", "", BOUND, 2000));
        assert_eq!(primary.merge(backup.unshared(100), 100), 1);
        // The primary's answer confirms it holds the lease...
        let held: Vec<DhcpLease> = primary
            .all()
            .filter(|l| l.state == BOUND)
            .cloned()
            .collect();
        backup.merge(held, 100);
        assert!(backup.unshared(100).is_empty());
        // ...and its next poll no longer reports it ended, so the backup
        // keeps the live lease.
        assert!(primary.ended().is_empty());
        assert_eq!(backup.apply_ended(primary.ended()), 0);
        assert_eq!(backup.get(&ip("10.0.0.5")).unwrap().state, BOUND);
    }

    #[test]
    fn leases_are_freed_and_expired() {
        let mut leases = Leases::default();
        leases.put(lease(ip("10.0.0.5"), "lan", "a", "", "", BOUND, 100));
        leases.put(lease(ip("10.0.0.6"), "lan", "b", "", "", OFFERED, 100));
        assert!(leases.free_for(&ip("10.0.0.5"), "a", 50));
        assert!(!leases.free_for(&ip("10.0.0.5"), "b", 50));
        assert!(leases.free_for(&ip("10.0.0.5"), "b", 150));
        assert_eq!(
            leases.of_client("lan", "a", 50).map(|l| l.address),
            Some(ip("10.0.0.5"))
        );
        leases.take_changes();
        assert_eq!(leases.take_granted(), vec![ip("10.0.0.5")]);
        // Binding it again for the same client is a renewal.
        leases.put(lease(ip("10.0.0.5"), "lan", "a", "", "", BOUND, 100));
        assert!(leases.take_granted().is_empty());
        leases.take_changes();
        leases.expire(150);
        assert_eq!(leases.get(&ip("10.0.0.5")).unwrap().state, RELEASED);
        assert!(leases.get(&ip("10.0.0.6")).is_none());
        assert_eq!(leases.take_changes().len(), 2);
        leases.expire(150 + 86_400);
        assert!(leases.get(&ip("10.0.0.5")).is_none());
    }

    #[test]
    fn host_names_are_cleaned() {
        assert_eq!(clean_hostname("Kids-iPad"), "kids-ipad");
        assert_eq!(clean_hostname("Sam's Phone.local"), "sam-s-phone");
        assert_eq!(clean_hostname("--"), "");
        assert_eq!(clean_hostname(&"a".repeat(80)).len(), 63);
    }
}
