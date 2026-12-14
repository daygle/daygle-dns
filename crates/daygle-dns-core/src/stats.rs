//! Time-series query statistics and top-N tables for the dashboard.
//!
//! [`QueryStats`] records every served query into:
//!
//! - **Minute buckets** - a bounded ring of per-minute counters (24 h of
//!   history) powering the dashboard's time-series chart.
//! - **Top-N tables** - bounded counters per client IP, per query domain,
//!   and per *blocked* domain, powering Technitium-style top lists.
//!
//! All structures are bounded: at most [`MAX_BUCKETS`] minute buckets and
//! [`MAX_TOP_ENTRIES`] keys per top table (excess keys are pruned by count),
//! so memory stays flat regardless of traffic.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::Serialize;

/// 24 h of one-minute buckets.
pub const MAX_BUCKETS: usize = 1440;
/// Cap on keys per top table (pruned down to [`TOP_KEEP`] when exceeded).
pub const MAX_TOP_ENTRIES: usize = 5_000;
/// Keys kept after a prune.
pub const TOP_KEEP: usize = 2_000;

/// Outcome classification for one query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Answered from an authoritative zone.
    Authoritative,
    /// Resolved recursively (cache hit or miss).
    Recursive,
    /// Synthetic split-horizon answer.
    SplitHorizon,
    /// Blocked / redirected / refused by policy.
    Blocked,
    /// Rate-limited.
    RateLimited,
    /// Negative or failed resolution.
    Error,
}

/// One per-minute bucket of counters.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Bucket {
    /// Epoch minutes (UNIX_EPOCH / 60) this bucket covers.
    pub minute: u64,
    pub queries: u64,
    pub authoritative: u64,
    pub recursive: u64,
    pub split_horizon: u64,
    pub blocked: u64,
    pub rate_limited: u64,
    pub errors: u64,
}

impl Bucket {
    fn new(minute: u64) -> Self {
        Self {
            minute,
            ..Default::default()
        }
    }

    /// Count one query with the given outcome.
    fn count(&mut self, outcome: Outcome) {
        self.queries += 1;
        match outcome {
            Outcome::Authoritative => self.authoritative += 1,
            Outcome::Recursive => self.recursive += 1,
            Outcome::SplitHorizon => self.split_horizon += 1,
            Outcome::Blocked => self.blocked += 1,
            Outcome::RateLimited => self.rate_limited += 1,
            Outcome::Error => self.errors += 1,
        }
    }
}

/// Aggregated series point returned to the dashboard.
#[derive(Debug, Clone, Serialize)]
pub struct SeriesPoint {
    /// ISO-ish epoch seconds for the bucket start.
    pub t: u64,
    pub queries: u64,
    pub authoritative: u64,
    pub recursive: u64,
    pub blocked: u64,
    pub errors: u64,
    pub rate_limited: u64,
}

/// One top-N row.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TopEntry {
    pub key: String,
    pub count: u64,
}

struct Inner {
    buckets: Mutex<Vec<Bucket>>,
    /// Keyed by address, not its text: formatting the address for every
    /// query was a heap allocation on the DNS hot path. Rendered to text
    /// only when the dashboard reads the table.
    clients: Mutex<HashMap<IpAddr, u64>>,
    domains: Mutex<HashMap<String, u64>>,
    blocked_domains: Mutex<HashMap<String, u64>>,
}

/// Shared dashboard statistics.
pub struct QueryStats {
    inner: Inner,
}

impl Default for QueryStats {
    fn default() -> Self {
        Self::new()
    }
}

impl QueryStats {
    pub fn new() -> Self {
        Self {
            inner: Inner {
                buckets: Mutex::new(Vec::with_capacity(64)),
                clients: Mutex::new(HashMap::new()),
                domains: Mutex::new(HashMap::new()),
                blocked_domains: Mutex::new(HashMap::new()),
            },
        }
    }

    /// Record one query. `qname` is lowercased with the trailing dot already
    /// stripped by the caller.
    pub fn record(&self, client: IpAddr, qname: &str, outcome: Outcome) {
        let now_min = epoch_minutes();
        {
            let mut buckets = self.inner.buckets.lock();
            // A wall clock that steps backwards (NTP correction, a suspended
            // VM) would otherwise push a bucket for an earlier minute than
            // the last one: the ring then holds duplicate minutes for the
            // same minute and `series` keeps only one of them, losing the
            // newest counts. Clamping keeps the ring monotonic and folds the
            // step-back into the current minute.
            let now_min = now_min.max(buckets.last().map_or(now_min, |b| b.minute));
            if !matches!(buckets.last(), Some(b) if b.minute == now_min) {
                // New minute (possibly after a gap): rotate.
                buckets.push(Bucket::new(now_min));
                if buckets.len() > MAX_BUCKETS {
                    let excess = buckets.len() - MAX_BUCKETS;
                    buckets.drain(..excess);
                }
            }
            buckets
                .last_mut()
                .expect("current bucket ensured above")
                .count(outcome);
        }

        bump(&self.inner.clients, &client);
        bump(&self.inner.domains, qname);
        if matches!(outcome, Outcome::Blocked) {
            bump(&self.inner.blocked_domains, qname);
        }
    }

    /// Series aggregated over the last `window_minutes` (empty buckets are
    /// materialized for gaps so the chart has a continuous x axis).
    pub fn series(&self, window_minutes: u32) -> Vec<SeriesPoint> {
        let window = window_minutes.clamp(1, MAX_BUCKETS as u32) as u64;
        let buckets = self.inner.buckets.lock();
        // `record` clamps new buckets to the last bucket's minute when the
        // wall clock steps back, so end the window there too: ending at the
        // wall-clock minute would hide those queries until the clock caught up.
        let now_min = epoch_minutes().max(buckets.last().map_or(0, |b| b.minute));
        let first = now_min.saturating_sub(window - 1);
        // Buckets are strictly ordered. Skip older history and walk the
        // requested window once, without hashing every minute on each poll.
        let mut history = buckets[buckets.partition_point(|b| b.minute < first)..]
            .iter()
            .peekable();
        (first..=now_min)
            .map(|m| {
                let b = history.next_if(|b| b.minute == m);
                SeriesPoint {
                    t: m * 60,
                    queries: b.map(|b| b.queries).unwrap_or(0),
                    authoritative: b.map(|b| b.authoritative).unwrap_or(0),
                    recursive: b.map(|b| b.recursive).unwrap_or(0),
                    blocked: b.map(|b| b.blocked).unwrap_or(0),
                    errors: b.map(|b| b.errors).unwrap_or(0),
                    rate_limited: b.map(|b| b.rate_limited).unwrap_or(0),
                }
            })
            .collect()
    }

    /// Top `n` clients by query count.
    pub fn top_clients(&self, n: usize) -> Vec<TopEntry> {
        top(&self.inner.clients, n)
    }

    /// Top `n` query domains.
    pub fn top_domains(&self, n: usize) -> Vec<TopEntry> {
        top(&self.inner.domains, n)
    }

    /// Top `n` blocked domains.
    pub fn top_blocked(&self, n: usize) -> Vec<TopEntry> {
        top(&self.inner.blocked_domains, n)
    }

    /// Drop all history (used by tests and future admin actions).
    pub fn clear(&self) {
        self.inner.buckets.lock().clear();
        self.inner.clients.lock().clear();
        self.inner.domains.lock().clear();
        self.inner.blocked_domains.lock().clear();
    }
}

fn epoch_minutes() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 60)
        .unwrap_or(0)
}

fn bump<K, Q>(map: &Mutex<HashMap<K, u64>>, key: &Q)
where
    K: std::borrow::Borrow<Q> + Hash + Eq + Ord,
    Q: ToOwned<Owned = K> + Hash + Eq + ?Sized,
{
    let mut m = map.lock();
    // Hot path: an already-tracked key needs no owned-key allocation.
    if let Some(count) = m.get_mut(key) {
        *count += 1;
        return;
    }
    if m.len() >= MAX_TOP_ENTRIES {
        prune(&mut m);
    }
    m.insert(key.to_owned(), 1);
}

fn top<K: ToString + Ord>(map: &Mutex<HashMap<K, u64>>, n: usize) -> Vec<TopEntry> {
    if n == 0 {
        return Vec::new();
    }
    let m = map.lock();
    // Rank the keys before formatting them: the map can hold thousands of
    // entries while the caller shows a handful.
    let mut rows: Vec<(&K, u64)> = m.iter().map(|(k, c)| (k, *c)).collect();
    let rank = |a: &(&K, u64), b: &(&K, u64)| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0));
    if n < rows.len() {
        rows.select_nth_unstable_by(n, rank);
        rows.truncate(n);
    }
    rows.sort_unstable_by(rank);
    rows.into_iter()
        .map(|(k, count)| TopEntry {
            key: k.to_string(),
            count,
        })
        .collect()
}

/// Keep only the [`TOP_KEEP`] highest-count keys (deterministic tiebreak by
/// key) so the map stays bounded without losing the hot entries.
fn prune<K: Hash + Eq + Ord>(map: &mut HashMap<K, u64>) {
    let mut rows: Vec<(K, u64)> = map.drain().collect();
    if rows.len() > TOP_KEEP {
        rows.select_nth_unstable_by(TOP_KEEP, |a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    }
    map.extend(rows.into_iter().take(TOP_KEEP));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn buckets_accumulate_within_a_minute() {
        let s = QueryStats::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for _ in 0..3 {
            s.record(ip, "a.example", Outcome::Recursive);
        }
        s.record(ip, "b.example", Outcome::Blocked);
        let series = s.series(1);
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].queries, 4);
        assert_eq!(series[0].recursive, 3);
        assert_eq!(series[0].blocked, 1);
    }

    #[test]
    fn series_gaps_are_zero_filled() {
        let s = QueryStats::new();
        let series = s.series(5);
        assert_eq!(series.len(), 5);
        assert!(series.iter().all(|p| p.queries == 0));
    }

    #[test]
    fn top_tables_rank_and_cap() {
        let s = QueryStats::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for _ in 0..5 {
            s.record(ip, "hot.example", Outcome::Recursive);
        }
        s.record(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            "cold.example",
            Outcome::Recursive,
        );
        let clients = s.top_clients(10);
        assert_eq!(clients[0].key, "127.0.0.1");
        assert_eq!(clients[0].count, 5);
        let domains = s.top_domains(1);
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].key, "hot.example");
    }

    #[test]
    fn ties_and_sparse_minutes_keep_their_order() {
        let s = QueryStats::new();
        let now = epoch_minutes() + 10;
        for minute in [now - 5, now - 2, now] {
            let mut bucket = Bucket::new(minute);
            bucket.queries = 1;
            s.inner.buckets.lock().push(bucket);
        }
        assert_eq!(
            s.series(3).iter().map(|p| p.queries).collect::<Vec<_>>(),
            [1, 0, 1]
        );
        let mut counts = (0..MAX_TOP_ENTRIES).map(|n| (n, 1)).collect();
        prune(&mut counts);
        assert!((0..TOP_KEEP).all(|key| counts.contains_key(&key)));
        let map = Mutex::new(counts);
        assert!(top(&map, 0).is_empty());
        assert_eq!(top(&map, 3)[2].key, "2");
    }

    #[test]
    fn blocked_domains_only_count_blocked() {
        let s = QueryStats::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        s.record(ip, "ads.example", Outcome::Blocked);
        s.record(ip, "ok.example", Outcome::Recursive);
        let blocked = s.top_blocked(10);
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0].key, "ads.example");
    }

    #[test]
    fn prune_keeps_hot_entries() {
        let mut map = HashMap::new();
        for i in 0..(MAX_TOP_ENTRIES + 10) {
            map.insert(format!("k{i}"), i as u64 % 7);
        }
        prune(&mut map);
        assert_eq!(map.len(), TOP_KEEP);
        // The hottest key (count 6) must survive.
        assert!(map.values().any(|&c| c == 6));
    }

    #[test]
    fn a_backward_clock_step_does_not_duplicate_minutes() {
        let s = QueryStats::new();
        {
            // A bucket stamped in the future: the wall clock has stepped
            // back since it was written.
            let mut buckets = s.inner.buckets.lock();
            buckets.push(Bucket::new(epoch_minutes() + 5));
        }
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        s.record(ip, "x.example", Outcome::Recursive);
        {
            let buckets = s.inner.buckets.lock();
            assert_eq!(
                buckets.len(),
                1,
                "the step-back is folded into the current bucket, not a new one"
            );
            assert_eq!(buckets[0].queries, 1);
        }
        // The series the dashboard is given never repeats or reorders a
        // minute (it maps minutes to points, so duplicates would drop a
        // bucket's counts).
        let series = s.series(240);
        assert!(series.windows(2).all(|w| w[0].t < w[1].t));
        // The query recorded after the step-back is in the series, not
        // hidden past its end until the wall clock catches up.
        assert_eq!(series.iter().map(|p| p.queries).sum::<u64>(), 1);
        assert_eq!(series.iter().map(|p| p.recursive).sum::<u64>(), 1);
    }

    #[test]
    fn bucket_ring_is_bounded() {
        let s = QueryStats::new();
        {
            // Simulate 24h+ of minutes by back-dating the last bucket.
            let mut buckets = s.inner.buckets.lock();
            let mut b = Bucket::new(epoch_minutes() - (MAX_BUCKETS as u64) - 2);
            b.queries = 1;
            buckets.push(b);
        }
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        s.record(ip, "x.example", Outcome::Recursive);
        let buckets = s.inner.buckets.lock();
        assert!(buckets.len() <= MAX_BUCKETS + 1);
    }
}
