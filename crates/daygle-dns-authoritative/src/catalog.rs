//! Assembles SQLite-backed zones into a Hickory [`Catalog`] for serving, with
//! optional DNSSEC signing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::dnssec::crypto::{EcdsaSigningKey, Ed25519SigningKey};
use hickory_proto::dnssec::rdata::cdnskey::CDNSKEY;
use hickory_proto::dnssec::rdata::cds::CDS;
use hickory_proto::dnssec::rdata::dnskey::DNSKEY;
use hickory_proto::dnssec::rdata::ds::DS;
use hickory_proto::dnssec::rdata::DNSSECRData;
use hickory_proto::dnssec::DigestType;
use hickory_proto::dnssec::PublicKey;
use hickory_proto::dnssec::{Algorithm, DnssecSigner, SigningKey};
use hickory_proto::rr::{LowerName, Name, RData, Record, RecordSet, RecordType, RrKey};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder};
use hickory_server::dnssec::NxProofKind;
use hickory_server::net::runtime::{RuntimeProvider, Time, TokioRuntimeProvider, TokioTime};
use hickory_server::store::in_memory::InMemoryZoneHandler;
use hickory_server::zone_handler::{AxfrPolicy, Catalog, ZoneHandler, ZoneType};
use tracing::{info, warn};

use crate::auto_ptr::AutoPtrIndex;
use crate::model::Record as DbRecord;
use crate::model::{SigningKeyRecord, ZoneState};
use crate::split_horizon::SplitHorizonIndex;
use crate::store::{Check, ZoneStore};
use daygle_dns_core::config::AuthoritativeSettings;
use daygle_dns_core::error::{DaygleError, Result};

/// Signature validity derived from the configured day count.
pub(crate) fn sig_duration(settings: &AuthoritativeSettings) -> Duration {
    Duration::from_secs(u64::from(settings.dnssec_sig_validity_days) * 60 * 60 * 24)
}

/// An authoritative catalog backed by a [`ZoneStore`].
///
/// The catalog is rebuilt from the database whenever zones change
/// ([`AuthorityCatalog::reload`]). It is cheap to share: it wraps the Hickory
/// `Catalog` in an `Arc<RwLock<..>>`, and the DNS dispatcher takes a short
/// read lock per query.
pub struct AuthorityCatalog {
    store: ZoneStore,
    // `ArcSwap` so the console can hot-swap the per-request gate settings
    // (AXFR and dynamic-update policy) without rebuilding the zones.
    settings: arc_swap::ArcSwap<AuthoritativeSettings>,
    // `ArcSwap` lets readers clone out an owned `Arc<Catalog>` (which is `Send`)
    // instead of holding a lock guard across an `.await` in the dispatcher.
    catalog: arc_swap::ArcSwap<Catalog>,
    /// Pre-resolved split-horizon rules (client network → synthetic answer),
    /// rebuilt alongside the catalog so DNS and API changes stay in sync.
    split_horizon: arc_swap::ArcSwap<SplitHorizonIndex>,
    /// The named networks split-horizon entries refer to (built-in and
    /// configured; see [`Self::set_networks`]).
    networks: arc_swap::ArcSwap<Vec<daygle_dns_core::config::NamedNetwork>>,
    /// ALIAS records by owner name (lowercase, no trailing dot), rebuilt
    /// with the catalog.
    aliases: arc_swap::ArcSwap<std::collections::HashMap<String, Alias>>,
    /// The A and AAAA records at the hosted names ALIAS records point to,
    /// rebuilt with the catalog.
    alias_targets: arc_swap::ArcSwap<HashMap<String, Vec<Record>>>,
    /// Weighted A/AAAA RRsets (load balancing), rebuilt with the catalog.
    weighted: arc_swap::ArcSwap<WeightedIndex>,
    /// AUTOPTR records (made-up PTR answers), rebuilt with the catalog.
    auto_ptr: arc_swap::ArcSwap<AutoPtrIndex>,
    /// Woken when the published catalog zone's member list changes, so
    /// its secondaries can be sent a NOTIFY.
    catalog_zone_changed: Arc<tokio::sync::Notify>,
    /// Ids of health-checked records currently failing their check.
    unhealthy: arc_swap::ArcSwap<std::collections::HashSet<String>>,
    /// Held while a catalog is built and published, so a slow rebuild that
    /// read the database first cannot replace a newer one.
    reload_lock: Mutex<()>,
    /// The served data of zones whose transfers must carry it verbatim
    /// (signed zones, and secondaries kept as their master sent them), by
    /// lowercase zone name.
    transfer_sets: arc_swap::ArcSwap<HashMap<String, Arc<ServedRecords>>>,
    /// Stored records left out of the served zones because they cannot be
    /// encoded into one DNS message (see [`OversizedRecord`]).
    oversized: arc_swap::ArcSwap<Vec<OversizedRecord>>,
    /// The SOA serial each primary zone was last served with.
    serials: Mutex<HashMap<String, u32>>,
    /// Primary zones whose serial changed since [`Self::take_changed_zones`]
    /// was last called.
    changed_zones: Mutex<BTreeSet<String>>,
    /// Woken when `changed_zones` gains a zone, so its secondaries can be
    /// sent a NOTIFY.
    zones_changed: Arc<tokio::sync::Notify>,
    /// Dynamic updates run one at a time (RFC 2136 §3.7): prerequisites are
    /// checked against the zone as it will be when the update applies.
    pub(crate) update_lock: tokio::sync::Mutex<()>,
    /// GSS-TSIG contexts clients established (RFC 3645).
    gss_tsig: crate::gss_tsig::GssTsig,
    /// Signed zones as last built, by zone id (see [`SignedZone`]). Only
    /// touched under `reload_lock`.
    signed_zones: Mutex<HashMap<String, SignedZone>>,
}

/// A zone as last signed. Signing is most of what a reload costs (one
/// signature per RRset and key: about 50 µs each), and every reload - a
/// record edited anywhere, a health check flipping - rebuilds every zone.
/// So a signed zone is reused while nothing it is made from changed
/// ([`signed_fingerprint`]) and its signatures are younger than a quarter of
/// their validity. The DNSSEC maintenance reload, every half validity, then
/// always re-signs: served signatures are never older than without reuse.
#[derive(Clone)]
struct SignedZone {
    fingerprint: u64,
    signed_at: std::time::Instant,
    handler: Arc<dyn ZoneHandler>,
    served: Arc<ServedRecords>,
}

/// A signed zone is reused while its signatures are younger than this share
/// of their validity.
const SIGNED_REUSE_DIVISOR: u32 = 4;

/// Everything [`signed_zone`] makes a zone from: its SOA settings, the
/// records it serves (after failover), its active and retired keys, its
/// denial proofs (NSEC or NSEC3) and the signature validity.
fn signed_fingerprint(
    zone: &crate::model::Zone,
    records: &[DbRecord],
    active: &[&SigningKeyRecord],
    retired: &[&SigningKeyRecord],
    nsec3: bool,
    validity: Duration,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    (
        &zone.name,
        zone.serial,
        &zone.primary_ns,
        &zone.admin_mailbox,
        zone.refresh,
        zone.retry,
        zone.expire,
        zone.minimum,
    )
        .hash(&mut hasher);
    records.len().hash(&mut hasher);
    for record in records {
        (
            &record.name,
            &record.rtype,
            &record.content,
            record.ttl,
            record.disabled,
        )
            .hash(&mut hasher);
    }
    for keys in [active, retired] {
        keys.len().hash(&mut hasher);
        for key in keys {
            (&key.id, key.algorithm, &key.key_der, &key.state).hash(&mut hasher);
        }
    }
    (nsec3, validity).hash(&mut hasher);
    hasher.finish()
}

/// A zone's served records, with their signatures.
pub type ServedRecords = BTreeMap<RrKey, Arc<RecordSet>>;

/// Weighted A/AAAA RRsets by owner name (lowercase, no trailing dot) and
/// type: each answer holds one of the records, picked in proportion to
/// its weight.
pub type WeightedIndex = HashMap<(String, RecordType), Vec<(Record, u32)>>;

/// How far signature inceptions are backdated. Hickory stamps each RRSIG
/// with the signing time; a validator whose clock runs behind ours would
/// reject a signature made moments ago as not yet valid, after every
/// re-sign, until its clock caught up. An hour (as BIND uses) absorbs
/// ordinary clock skew.
const INCEPTION_BACKDATE_SECS: u64 = 3600;

/// Hickory's Tokio runtime, with a clock that reads [`INCEPTION_BACKDATE_SECS`]
/// early. Zone handlers use the clock only to stamp signature inceptions.
#[derive(Clone, Default)]
pub struct SigningRuntime(TokioRuntimeProvider);

/// The backdated signing clock of [`SigningRuntime`].
pub struct SigningClock;

#[async_trait::async_trait]
impl Time for SigningClock {
    async fn delay_for(duration: Duration) {
        TokioTime::delay_for(duration).await
    }

    async fn timeout<F: 'static + Future + Send>(
        duration: Duration,
        future: F,
    ) -> std::io::Result<F::Output> {
        TokioTime::timeout(duration, future).await
    }

    fn current_time() -> u64 {
        TokioTime::current_time().saturating_sub(INCEPTION_BACKDATE_SECS)
    }
}

impl RuntimeProvider for SigningRuntime {
    type Handle = <TokioRuntimeProvider as RuntimeProvider>::Handle;
    type Timer = SigningClock;
    type Udp = <TokioRuntimeProvider as RuntimeProvider>::Udp;
    type Tcp = <TokioRuntimeProvider as RuntimeProvider>::Tcp;

    fn create_handle(&self) -> Self::Handle {
        self.0.create_handle()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = std::io::Result<Self::Tcp>>>> {
        self.0.connect_tcp(server_addr, bind_addr, timeout)
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = std::io::Result<Self::Udp>>>> {
        self.0.bind_udp(local_addr, server_addr)
    }
}

/// The zone handler every hosted zone is served by.
type ZoneData = InMemoryZoneHandler<SigningRuntime>;

/// A stored record too large to be encoded into one DNS message.
///
/// Records written before they were size-checked can still be in the
/// database. Such a record makes every answer that contains it unencodable,
/// so zones are built without it (a transfer has its own skip), and a lookup
/// that would have reached it reports it here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OversizedRecord {
    /// Owner name in the form the server matches names in: lowercase ASCII,
    /// no trailing dot.
    pub name: String,
    /// Record type as stored, e.g. `TXT`.
    pub rtype: String,
}

/// A freshly built catalog and what changed in it.
struct Built {
    catalog: Catalog,
    catalog_zone_changed: bool,
    /// Served SOA serial of each primary zone, by lowercase name.
    serials: HashMap<String, u32>,
    transfer_sets: HashMap<String, Arc<ServedRecords>>,
    /// ALIAS records by owner name.
    aliases: HashMap<String, Alias>,
    alias_targets: HashMap<String, Vec<Record>>,
    weighted: WeightedIndex,
    auto_ptr: AutoPtrIndex,
    /// Records no zone serves because they do not fit in one DNS message.
    oversized: Vec<OversizedRecord>,
}

/// Whether two zone names are the same zone, comparing their ASCII
/// (punycode) forms: a TSIG binding written `bücher.de=key` must still
/// guard a zone stored, or asked for, as `xn--bcher-kva.de` (and the
/// reverse), or the key requirement would silently not apply.
fn same_zone(a: &str, b: &str) -> bool {
    ascii_name(a) == ascii_name(b)
}

/// A domain name in the one form the server matches names in: its ASCII
/// (punycode) labels, lowercase, without the trailing dot - the form
/// queries arrive in and hosted names are stored in (`validate_name` admits
/// ASCII labels only), so `bücher.de` and `xn--bcher-kva.de` are the same
/// name here. An ASCII name is only lowercased; one that is not a valid
/// name is lowercased as it is.
pub fn ascii_name(name: &str) -> String {
    let name = name.trim().trim_end_matches('.');
    if name.is_ascii() {
        return name.to_ascii_lowercase();
    }
    Name::from_utf8(name)
        .map(|n| n.to_ascii().trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_else(|_| name.to_lowercase())
}

/// The key zones are filed under: lowercase, no trailing dot.
fn zone_key(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// An ALIAS record: A and AAAA queries for its name are answered with its
/// target's addresses, looked up when asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    /// The target (lowercase, trailing dot).
    pub target: String,
    pub ttl: u32,
}

/// Add a served zone's ALIAS and AUTOPTR records, PTR names and (when
/// `weights` is given: the zone is served unsigned) weighted A/AAAA
/// records to `built`'s indexes.
fn index_records(built: &mut Built, records: &[DbRecord], weights: Option<&HashMap<String, u32>>) {
    for record in records.iter().filter(|r| !r.disabled) {
        let owner = record.name.trim_end_matches('.').to_ascii_lowercase();
        match record.rtype.as_str() {
            "ALIAS" => {
                built.aliases.insert(
                    owner,
                    Alias {
                        target: record.content.clone(),
                        ttl: record.ttl,
                    },
                );
            }
            "AUTOPTR" => built.auto_ptr.add_rule(&owner, &record.content, record.ttl),
            "PTR" => built.auto_ptr.add_ptr_name(&owner),
            "A" | "AAAA" => {
                let Some(weight) = weights.and_then(|w| w.get(&record.id)).copied() else {
                    continue;
                };
                if weight == 0 {
                    continue;
                }
                let Ok(rr) = record_to_hickory(record) else {
                    continue;
                };
                built
                    .weighted
                    .entry((owner, rr.record_type()))
                    .or_default()
                    .push((rr, weight));
            }
            _ => {}
        }
    }
}

/// The A and AAAA records served at the names `aliases` point to, by name, from
/// `zones` (name, records, weighted). A target's records are those of the most
/// specific zone holding it.
fn alias_targets(
    aliases: &HashMap<String, Alias>,
    zones: &[(String, Vec<DbRecord>, bool)],
) -> HashMap<String, Vec<Record>> {
    let mut found: HashMap<String, Vec<Record>> = HashMap::new();
    let mut wanted: HashMap<&str, HashSet<String>> = HashMap::new();
    for alias in aliases.values() {
        let target = alias.target.trim_end_matches('.').to_ascii_lowercase();
        let zone = zones
            .iter()
            .map(|(zone, _, _)| zone.as_str())
            .filter(|zone| {
                target
                    .strip_suffix(zone)
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            })
            .max_by_key(|zone| zone.len());
        if let Some(zone) = zone {
            wanted.entry(zone).or_default().insert(target);
        }
    }
    for (zone, records, _) in zones {
        let Some(targets) = wanted.get(zone.as_str()) else {
            continue;
        };
        for record in records {
            if record.disabled || !matches!(record.rtype.as_str(), "A" | "AAAA") {
                continue;
            }
            let owner = record.name.trim_end_matches('.').to_ascii_lowercase();
            if targets.contains(&owner) {
                if let Ok(rr) = record_to_hickory(record) {
                    found.entry(owner).or_default().push(rr);
                }
            }
        }
    }
    found
}

/// `zone`'s records as served under its alias `alias`: every owner name
/// moved from the zone into the alias (`www.example.com` becomes
/// `www.example.net`); record data is left as it is.
fn alias_records(zone: &str, alias: &str, records: &[DbRecord]) -> Vec<DbRecord> {
    let suffix = format!(".{zone}");
    records
        .iter()
        .filter_map(|r| {
            let name = r.name.trim_end_matches('.').to_ascii_lowercase();
            let renamed = if name == zone {
                alias.to_string()
            } else {
                format!("{}.{alias}", name.strip_suffix(&suffix)?)
            };
            Some(DbRecord {
                name: renamed,
                ..r.clone()
            })
        })
        .collect()
}

/// Pick one of a weighted RRset's records, in proportion to the weights.
fn pick_weighted(choices: &[(Record, u32)]) -> Option<&Record> {
    let total: u64 = choices.iter().map(|(_, w)| u64::from(*w)).sum();
    if total == 0 {
        return None;
    }
    let mut point = rand::random::<u64>() % total;
    for (record, weight) in choices {
        let weight = u64::from(*weight);
        if point < weight {
            return Some(record);
        }
        point -= weight;
    }
    choices.last().map(|(r, _)| r)
}

impl AuthorityCatalog {
    /// Build a catalog from the store without any DNSSEC signing.
    pub fn new(store: ZoneStore, settings: AuthoritativeSettings) -> Result<Self> {
        store.set_ixfr_journal_depth(settings.ixfr_journal_depth)?;
        let built = build_catalog(
            &store,
            &settings,
            false,
            &Default::default(),
            &mut HashMap::new(),
        )?;
        let networks = daygle_dns_core::config::builtin_networks();
        let split_horizon = Arc::new(build_split_horizon(&store, &networks)?);
        Ok(Self {
            store,
            settings: arc_swap::ArcSwap::from_pointee(settings),
            catalog: arc_swap::ArcSwap::from_pointee(built.catalog),
            split_horizon: arc_swap::ArcSwap::from(split_horizon),
            networks: arc_swap::ArcSwap::from_pointee(networks),
            aliases: arc_swap::ArcSwap::from_pointee(built.aliases),
            alias_targets: arc_swap::ArcSwap::from_pointee(built.alias_targets),
            weighted: arc_swap::ArcSwap::from_pointee(built.weighted),
            auto_ptr: arc_swap::ArcSwap::from_pointee(built.auto_ptr),
            catalog_zone_changed: Arc::new(tokio::sync::Notify::new()),
            unhealthy: Default::default(),
            reload_lock: Mutex::new(()),
            transfer_sets: arc_swap::ArcSwap::from_pointee(built.transfer_sets),
            oversized: arc_swap::ArcSwap::from_pointee(built.oversized),
            serials: Mutex::new(built.serials),
            changed_zones: Mutex::new(BTreeSet::new()),
            zones_changed: Arc::new(tokio::sync::Notify::new()),
            update_lock: tokio::sync::Mutex::new(()),
            gss_tsig: crate::gss_tsig::GssTsig::default(),
            signed_zones: Mutex::default(),
        })
    }

    /// Woken when a primary zone is served with a new serial (any change:
    /// console edit, import, dynamic update, re-sign), so its secondaries
    /// can be sent a NOTIFY. Collect the zones with
    /// [`Self::take_changed_zones`].
    pub fn zones_changed(&self) -> Arc<tokio::sync::Notify> {
        self.zones_changed.clone()
    }

    /// The primary zones whose serial changed since the last call.
    pub fn take_changed_zones(&self) -> Vec<String> {
        std::mem::take(&mut *self.changed_zones.lock().unwrap_or_else(|e| e.into_inner()))
            .into_iter()
            .collect()
    }

    /// The health-checked records now failing their check.
    pub fn unhealthy(&self) -> Arc<std::collections::HashSet<String>> {
        self.unhealthy.load_full()
    }

    /// Record which health-checked records are failing, and reload when
    /// that changed (so answers fail over to the healthy ones). A failed
    /// reload keeps the previous set, so the next call tries again.
    pub fn set_unhealthy(&self, unhealthy: std::collections::HashSet<String>) -> Result<()> {
        let previous = self.unhealthy.load_full();
        if *previous == unhealthy {
            return Ok(());
        }
        self.unhealthy.store(Arc::new(unhealthy));
        self.reload()
            .inspect_err(|_| self.unhealthy.store(previous))
    }

    /// Woken whenever the published catalog zone's member list changes.
    pub fn catalog_zone_changed(&self) -> Arc<tokio::sync::Notify> {
        self.catalog_zone_changed.clone()
    }

    /// Publish the catalog zone under `name` (empty: stop publishing it)
    /// and reload.
    pub fn set_catalog_zone(&self, name: &str) -> Result<()> {
        let name = daygle_dns_core::config::normalize_zone_name(name);
        self.settings.rcu(|s| {
            let mut s = AuthoritativeSettings::clone(s);
            s.catalog_zone = name.clone();
            s
        });
        self.reload()
    }

    pub fn store(&self) -> &ZoneStore {
        &self.store
    }

    /// Clone the store handle for best-effort background writes.
    pub fn store_handle(&self) -> ZoneStore {
        self.store.clone()
    }

    /// GSS-TSIG state (RFC 3645).
    pub fn gss_tsig(&self) -> &crate::gss_tsig::GssTsig {
        &self.gss_tsig
    }

    /// A snapshot of the authoritative settings. Returned owned (not a
    /// reference) so callers may hold it across `.await` points.
    pub fn settings(&self) -> std::sync::Arc<AuthoritativeSettings> {
        self.settings.load_full()
    }

    /// Update the IXFR journal retention and response ceiling immediately.
    /// Reducing retention prunes older history from every zone.
    pub fn update_ixfr_settings(&self, depth: usize, max_records: usize) -> Result<()> {
        if max_records > 1_000_000 {
            return Err(DaygleError::Config(
                "IXFR record ceiling must be between 0 and 1000000".to_string(),
            ));
        }
        self.store.set_ixfr_journal_depth(depth)?;
        self.settings.rcu(|s| {
            let mut s = AuthoritativeSettings::clone(s);
            s.ixfr_journal_depth = depth;
            s.ixfr_max_records = max_records;
            s
        });
        Ok(())
    }

    /// Hot-swap the per-request gate settings: the AXFR/IXFR policy and the
    /// RFC 2136 dynamic-update policy. The dispatcher and update handler read
    /// these per request, so changes apply immediately.
    ///
    /// DNSSEC signing parameters are swapped separately, by
    /// [`Self::update_dnssec_settings`].
    pub fn update_gate_settings(
        &self,
        axfr_enabled: bool,
        axfr_networks: Vec<String>,
        allow_dynamic_updates: bool,
        update_networks: Vec<String>,
    ) {
        self.settings.rcu(|s| {
            let mut s = AuthoritativeSettings::clone(s);
            s.axfr_enabled = axfr_enabled;
            s.axfr_networks = axfr_networks.clone();
            s.allow_dynamic_updates = allow_dynamic_updates;
            s.update_networks = update_networks.clone();
            s
        });
    }

    /// Hot-swap the DNSSEC signing and key-rollover settings. Returns
    /// whether the signed zone data is now stale (signing turned on or off,
    /// or a new signature validity), in which case the caller reloads to
    /// re-sign. The maintenance task reads the rest on its next check.
    pub fn update_dnssec_settings(&self, new: &AuthoritativeSettings) -> bool {
        let old = self.settings.load_full();
        let resign = old.dnssec_enabled != new.dnssec_enabled
            || old.dnssec_sig_validity_days != new.dnssec_sig_validity_days;
        let unchanged = !resign
            && old.dnssec_rollover_days == new.dnssec_rollover_days
            && old.dnssec_rollover_overlap_days == new.dnssec_rollover_overlap_days
            && old.dnssec_rollover_retire_days == new.dnssec_rollover_retire_days
            && old.dnssec_maintenance_secs == new.dnssec_maintenance_secs;
        if unchanged {
            return false;
        }
        self.settings.rcu(|s| {
            let mut s = AuthoritativeSettings::clone(s);
            s.dnssec_enabled = new.dnssec_enabled;
            s.dnssec_sig_validity_days = new.dnssec_sig_validity_days;
            s.dnssec_rollover_days = new.dnssec_rollover_days;
            s.dnssec_rollover_overlap_days = new.dnssec_rollover_overlap_days;
            s.dnssec_rollover_retire_days = new.dnssec_rollover_retire_days;
            s.dnssec_maintenance_secs = new.dnssec_maintenance_secs;
            s
        });
        resign
    }

    /// The TSIG key ring built from the authoritative settings. Keys are
    /// validated at load time; an invalid key is a configuration error that
    /// surfaces at startup/reload rather than at first use.
    pub fn tsig_key_ring(&self) -> std::sync::Arc<crate::tsig::TsigKeyRing> {
        let settings = self.settings.load_full();
        let ring = crate::tsig::TsigKeyRing::from_configs(&settings.tsig_keys).unwrap_or_default();
        std::sync::Arc::new(ring)
    }

    /// The TSIG key (if any) required for transfers of `zone_name`.
    pub fn tsig_transfer_key(&self, zone_name: &str) -> Option<crate::tsig::TsigKey> {
        let settings = self.settings.load_full();
        let ring = crate::tsig::TsigKeyRing::from_configs(&settings.tsig_keys).unwrap_or_default();
        for binding in &settings.tsig_transfer_zones {
            if let Some((zone, key)) = binding.split_once('=') {
                if same_zone(zone, zone_name) {
                    return ring.get_by_config_name(key).cloned();
                }
            }
        }
        None
    }

    /// The TSIG key (if any) required for updates to `zone_name`.
    pub fn tsig_update_key(&self, zone_name: &str) -> Option<crate::tsig::TsigKey> {
        let settings = self.settings.load_full();
        let ring = crate::tsig::TsigKeyRing::from_configs(&settings.tsig_keys).unwrap_or_default();
        for binding in &settings.tsig_update_zones {
            if let Some((zone, key)) = binding.split_once('=') {
                if same_zone(zone, zone_name) {
                    return ring.get_by_config_name(key).cloned();
                }
            }
        }
        None
    }

    /// Clone out the current catalog for serving (cheap `Arc` bump).
    pub fn read(&self) -> Arc<Catalog> {
        self.catalog.load_full()
    }

    /// Whether `name` falls inside an authoritative zone (recursive search
    /// from the name up to the root).
    pub fn contains(&self, name: &LowerName) -> bool {
        self.catalog.load().find(name).is_some()
    }

    /// Rebuild the catalog and split-horizon index from the database,
    /// applying DNSSEC signing when keys are present and signing is enabled.
    pub fn reload(&self) -> Result<()> {
        let _reload = self.reload_lock.lock().unwrap_or_else(|e| e.into_inner());
        let settings = self.settings.load_full();
        let mut signed_zones = self.signed_zones.lock().unwrap_or_else(|e| e.into_inner());
        let built = build_catalog(
            &self.store,
            &settings,
            settings.dnssec_enabled,
            &self.unhealthy.load(),
            &mut signed_zones,
        )?;
        drop(signed_zones);
        // Finish every fallible read before replacing any live index.
        let split_horizon = Arc::new(build_split_horizon(&self.store, &self.networks.load())?);
        self.catalog.store(Arc::new(built.catalog));
        self.transfer_sets.store(Arc::new(built.transfer_sets));
        self.oversized.store(Arc::new(built.oversized));
        self.alias_targets.store(Arc::new(built.alias_targets));
        self.aliases.store(Arc::new(built.aliases));
        self.weighted.store(Arc::new(built.weighted));
        self.auto_ptr.store(Arc::new(built.auto_ptr));
        if built.catalog_zone_changed {
            // Kept when its one listener is busy sending an earlier NOTIFY.
            self.catalog_zone_changed.notify_one();
        }
        self.split_horizon.store(split_horizon);

        let mut serials = self.serials.lock().unwrap_or_else(|e| e.into_inner());
        let changed: Vec<String> = built
            .serials
            .iter()
            .filter(|(name, serial)| serials.get(*name) != Some(*serial))
            .map(|(name, _)| name.clone())
            .collect();
        *serials = built.serials;
        drop(serials);
        if !changed.is_empty() {
            self.changed_zones
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend(changed);
            self.zones_changed.notify_one();
        }
        info!("authoritative catalog reloaded");
        Ok(())
    }

    /// The DS records (SHA-256 digest) a parent zone should publish for the
    /// signed zone `zone_id`, one per active key, in presentation form.
    /// Empty when the zone is not served signed.
    pub fn ds_records(&self, zone_id: &str) -> Result<Vec<String>> {
        if !self.settings.load().dnssec_enabled {
            return Ok(Vec::new());
        }
        let Some(zone) = self.store.get_zone(zone_id)? else {
            return Ok(Vec::new());
        };
        let origin = fqdn_name(&zone.name)?;
        let mut out = Vec::new();
        for key in self.store.list_signing_keys(zone_id)? {
            if !key.is_active() {
                continue;
            }
            let record = build_dnskey_record(&origin, key.algorithm, &key.key_der, 0)?;
            let RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)) = &record.data else {
                continue;
            };
            let tag = dnskey
                .calculate_key_tag()
                .map_err(|e| DaygleError::Internal(format!("DNSKEY key tag: {e}")))?;
            let digest = dnskey
                .to_digest(&origin, hickory_proto::dnssec::DigestType::SHA256)
                .map_err(|e| DaygleError::Internal(format!("DNSKEY digest: {e}")))?;
            let hex: String = digest.as_ref().iter().map(|b| format!("{b:02X}")).collect();
            out.push(format!("{origin} IN DS {tag} {} 2 {hex}", key.algorithm));
        }
        Ok(out)
    }

    /// The ALIAS record at `name` (lowercase, with or without the trailing
    /// dot), if any.
    pub fn alias(&self, name: &str) -> Option<Alias> {
        let aliases = self.aliases.load();
        if aliases.is_empty() {
            return None;
        }
        aliases.get(name.trim_end_matches('.')).cloned()
    }

    /// One record of the weighted `rtype` RRset at `name` (lowercase, no
    /// trailing dot), picked in proportion to the records' weights; `None`
    /// when the RRset is not weighted.
    pub fn weighted_answer(&self, name: &str, rtype: RecordType) -> Option<Record> {
        let weighted = self.weighted.load();
        if weighted.is_empty() {
            return None;
        }
        let choices = weighted.get(&(name.trim_end_matches('.').to_string(), rtype))?;
        pick_weighted(choices).cloned()
    }

    /// The PTR target (with a trailing dot) and TTL an AUTOPTR record makes
    /// up for `name` (lowercase, no trailing dot), if one covers it and the
    /// name has no PTR record of its own.
    pub fn auto_ptr(&self, name: &str) -> Option<(String, u32)> {
        let index = self.auto_ptr.load();
        if index.is_empty() {
            return None;
        }
        index.lookup(name.trim_end_matches('.'))
    }

    /// The `rtype` (A or AAAA) records an ALIAS pointing to the hosted name
    /// `name` answers with. Kept in memory with the catalog; only a target
    /// without any address is looked up in the database.
    pub fn alias_target_records(&self, name: &str, rtype: RecordType) -> Result<Vec<Record>> {
        let key = name.trim_end_matches('.').to_ascii_lowercase();
        if let Some(records) = self.alias_targets.load().get(&key) {
            return Ok(records
                .iter()
                .filter(|r| r.record_type() == rtype)
                .cloned()
                .collect());
        }
        self.local_records(&key, rtype)
    }

    /// The enabled `rtype` records stored at `name` (lowercase, no trailing
    /// dot), read from the database.
    pub fn local_records(&self, name: &str, rtype: RecordType) -> Result<Vec<Record>> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        // The most specific hosted zone holding the name.
        let Some(zone) = self
            .store
            .list_zones()?
            .into_iter()
            .filter(|z| z.enabled && (name == z.name || name.ends_with(&format!(".{}", z.name))))
            .max_by_key(|z| z.name.len())
        else {
            return Ok(Vec::new());
        };
        let wanted = rtype.to_string();
        Ok(self
            .store
            .list_records(&zone.id)?
            .iter()
            .filter(|r| !r.disabled && r.rtype == wanted && r.name.eq_ignore_ascii_case(&name))
            .filter_map(|r| record_to_hickory(r).ok())
            .collect())
    }

    /// The records at `name` that nothing serves because they cannot be
    /// encoded into one DNS message: oversized rows of the record table, and
    /// oversized records of the split-horizon entries matching the name
    /// (including through a wildcard). `rtype` matches one type, and `ANY`
    /// matches all of them. Empty unless such a row was written before
    /// records were size-checked, or straight into the database.
    pub fn oversized_records(&self, name: &str, rtype: &str) -> Vec<OversizedRecord> {
        // Asked on every authoritative and split-horizon query, and almost
        // always empty: skip the name conversion and scans then.
        let zone_oversized = self.oversized.load();
        let split_horizon = self.split_horizon.load();
        if zone_oversized.is_empty() && !split_horizon.has_oversized() {
            return Vec::new();
        }
        let name = ascii_name(name);
        let any = rtype.eq_ignore_ascii_case("ANY");
        let mut found: Vec<OversizedRecord> = zone_oversized
            .iter()
            .filter(|record| {
                record.name == name && (any || record.rtype.eq_ignore_ascii_case(rtype))
            })
            .cloned()
            .collect();
        found.extend(split_horizon.oversized_records(&name, rtype));
        found
    }

    /// The oversized rows of one zone's record table: the records
    /// [`Self::transfer_records`] leaves out of a transfer for the same reason
    /// a lookup leaves them out of an answer (see [`served_records`]), so the
    /// caller can report them. Empty for an unknown or disabled zone.
    pub fn oversized_records_in_zone(&self, zone_name: &str) -> Result<Vec<OversizedRecord>> {
        let Some(zone) = self.store.find_zone_by_name(zone_name)? else {
            return Ok(Vec::new());
        };
        if !zone.enabled {
            return Ok(Vec::new());
        }
        Ok(served_records(self.store.list_records(&zone.id)?).1)
    }

    /// Replace the named networks (built-in and configured) and rebuild the
    /// split-horizon index that refers to them.
    pub fn set_networks(&self, networks: Vec<daygle_dns_core::config::NamedNetwork>) -> Result<()> {
        if **self.networks.load() == networks {
            return Ok(());
        }
        // A reload running now would publish an index of the old networks.
        let _reload = self.reload_lock.lock().unwrap_or_else(|e| e.into_inner());
        let index = build_split_horizon(&self.store, &networks)?;
        self.networks.store(Arc::new(networks));
        self.split_horizon.store(Arc::new(index));
        Ok(())
    }

    /// Clone out the current split-horizon index (cheap `Arc` bump).
    pub fn split_horizon(&self) -> Arc<SplitHorizonIndex> {
        self.split_horizon.load_full()
    }

    /// Generate (if necessary) a DNSSEC signing key for `zone_id`, sign the
    /// zone, and reload the catalog.
    pub fn sign_zone(&self, zone_id: &str) -> Result<()> {
        self.sign_zone_with(zone_id, None, &crate::store::any)
    }

    /// [`sign_zone`](Self::sign_zone), also choosing NSEC3 (`Some(true)`)
    /// or NSEC (`Some(false)`) for denial of existence; `None` keeps the
    /// zone's current choice (NSEC for a zone never signed before). Signing
    /// an already-signed zone again just switches the proof.
    pub fn sign_zone_with(
        &self,
        zone_id: &str,
        nsec3: Option<bool>,
        check: Check<'_, ZoneState>,
    ) -> Result<()> {
        if self
            .store
            .list_records(zone_id)?
            .iter()
            .any(|r| r.rtype == "ALIAS" || r.rtype == "AUTOPTR")
        {
            return Err(DaygleError::InvalidRecord(
                "the zone has ALIAS or AUTOPTR records, whose answers are made when asked and cannot be signed: replace them with A/AAAA, CNAME or PTR records first".to_string(),
            ));
        }
        // With signing turned off the key would be stored but never used:
        // the zone would read as signed while it is served unsigned, and a
        // DS published for it would make it bogus.
        if !self.settings.load().dnssec_enabled {
            return Err(DaygleError::Config(
                "DNSSEC signing is turned off (authoritative.dnssec_enabled = false)".to_string(),
            ));
        }
        let new_key = || generate_signing_key(&self.settings.load().dnssec_algorithm);
        if self.store.sign_zone(zone_id, nsec3, new_key, check)? {
            info!("generated DNSSEC signing key for zone {zone_id}");
        }
        self.reload()
    }

    /// Remove the signing key for a zone and reload.
    pub fn unsign_zone(&self, zone_id: &str, check: Check<'_, ZoneState>) -> Result<()> {
        self.store.delete_signing_key(zone_id, check)?;
        self.reload()
    }

    /// The RFC 1995 difference sequences that bring a client at
    /// `client_serial` up to the zone's current version, or `None` when the
    /// caller must send the full zone instead.
    ///
    /// `None` also covers zones whose transfer is not built from stored
    /// records (signed zones and secondaries kept exactly as their master
    /// sent them), where a record-level history would not describe what is
    /// served.
    ///
    /// A client already at (or ahead of) the current serial gets the current
    /// SOA alone, which is how RFC 1995 §4 says there is nothing to send.
    pub fn transfer_delta(
        &self,
        zone_name: &str,
        client_serial: u32,
    ) -> Result<Option<Vec<Record>>> {
        if self
            .transfer_sets
            .load()
            .get(&zone_key(zone_name))
            .is_some()
        {
            return Ok(None);
        }
        let Some(zone) = self.store.find_zone_by_name(zone_name)? else {
            return Ok(None);
        };
        if !zone.enabled {
            return Ok(None);
        }
        if !crate::secondary::serial_newer(zone.serial, client_serial) {
            return Ok(Some(vec![soa_record(&zone, zone.serial)?]));
        }
        let deltas = self.store.zone_deltas(&zone.id, client_serial)?;
        if deltas.is_empty() {
            return Ok(None);
        }
        let changed: usize = deltas
            .iter()
            .map(|delta| delta.deleted.len() + delta.added.len())
            .sum();
        // Past this point the whole zone is the smaller answer (RFC 1995 §5).
        let max_records = self.settings.load().ixfr_max_records;
        if max_records == 0 || changed > max_records {
            return Ok(None);
        }

        let mut answers = Vec::with_capacity(changed + deltas.len() * 2 + 2);
        answers.push(soa_record(&zone, zone.serial)?);
        for delta in &deltas {
            answers.push(soa_record(&zone, delta.from_serial)?);
            answers.extend(delta.deleted.iter().filter_map(delta_record));
            answers.push(soa_record(&zone, delta.to_serial)?);
            answers.extend(delta.added.iter().filter_map(delta_record));
        }
        answers.push(soa_record(&zone, zone.serial)?);
        Ok(Some(answers))
    }

    /// Build the record list for a zone transfer (AXFR/IXFR response): the
    /// synthesized SOA, plus every other record in the zone. The caller is
    /// responsible for placing the SOA at both the start and end of the
    /// answer section, as RFC 5936 requires.
    ///
    /// Returns `None` when no zone with exactly `zone_name` exists.
    pub fn transfer_records(&self, zone_name: &str) -> Result<Option<(Record, Vec<Record>)>> {
        // Signed zones (and secondaries kept as their master sent them) are
        // transferred exactly as served, signatures, NSEC chain and DNSKEYs
        // included: a secondary given the bare records would serve the zone
        // unsigned, which validators reject once the parent has a DS.
        if let Some(served) = self.transfer_sets.load().get(&zone_key(zone_name)) {
            let mut soa = None;
            let mut others = Vec::with_capacity(served.len() * 2);
            for set in served.values() {
                if set.record_type() == RecordType::SOA {
                    soa = set.records_without_rrsigs().next().cloned();
                    others.extend(set.rrsigs().iter().cloned());
                } else {
                    others.extend(set.records_with_rrsigs().cloned());
                }
            }
            return Ok(soa.map(|soa| (soa, others)));
        }
        let map = match self.store.find_zone_by_name(zone_name)? {
            Some(zone) if zone.enabled => {
                let records = self.store.list_records(&zone.id)?;
                zone_rrsets(&zone, &records)?
            }
            Some(_) => return Ok(None),
            None => {
                let catalog = self.settings.load().catalog_zone.clone();
                if catalog.is_empty()
                    || daygle_dns_core::config::normalize_zone_name(zone_name) != catalog
                {
                    return Ok(None);
                }
                catalog_zone_rrsets(&self.store, &catalog)?.0
            }
        };

        let mut soa = None;
        let mut others = Vec::with_capacity(map.len() * 2);
        for set in map.values() {
            for record in set.records_without_rrsigs() {
                if record.record_type() == RecordType::SOA {
                    soa = Some(record.clone());
                } else {
                    others.push(record.clone());
                }
            }
        }
        let Some(soa) = soa else {
            return Ok(None);
        };
        Ok(Some((soa, others)))
    }
}

/// Generate a signing key with the configured algorithm, returning
/// `(algorithm, pkcs8_der)`. An empty or unknown name falls back to
/// ECDSA P-256 (the config loader reports unknown values; signing must
/// never stall on a corrupt setting).
pub fn generate_signing_key(algorithm_name: &str) -> Result<(u8, Vec<u8>)> {
    let (_, id) = daygle_dns_core::config::parse_dnssec_algorithm(algorithm_name)
        .unwrap_or(("ECDSAP256SHA256".to_string(), 13));
    let der = match id {
        14 => EcdsaSigningKey::generate_pkcs8(Algorithm::ECDSAP384SHA384),
        15 => Ed25519SigningKey::generate_pkcs8(),
        _ => EcdsaSigningKey::generate_pkcs8(Algorithm::ECDSAP256SHA256),
    }
    .map_err(|e| DaygleError::Internal(format!("key generation failed: {e}")))?;
    Ok((id, der.secret_pkcs8_der().to_vec()))
}

/// Build the split-horizon index from the named networks and the store's
/// entries.
fn build_split_horizon(
    store: &ZoneStore,
    networks: &[daygle_dns_core::config::NamedNetwork],
) -> Result<SplitHorizonIndex> {
    let entries = store.list_split_horizon_entries()?;
    Ok(SplitHorizonIndex::build(networks, &entries))
}

/// Build a fresh Hickory `Catalog` from the store.
fn build_catalog(
    store: &ZoneStore,
    settings: &AuthoritativeSettings,
    sign_zones: bool,
    unhealthy: &std::collections::HashSet<String>,
    signed_zones: &mut HashMap<String, SignedZone>,
) -> Result<Built> {
    // Kept only for zones still signed in this build.
    let previous = std::mem::take(signed_zones);
    let mut catalog = Catalog::new();
    // An HA backup also applies what the primary keeps beside the records
    // of the zones it copies (weights, failover priorities, health checks,
    // aliases): a zone transfer does not carry them.
    let synced = store.served_zone_extras()?;
    let mut weights = store.list_record_weights()?;
    weights.extend(synced.weights.clone());
    let mut zone_aliases: HashMap<String, Vec<String>> = HashMap::new();
    let mut alias_names: std::collections::HashSet<String> = Default::default();
    for alias in store
        .list_zone_aliases()?
        .into_iter()
        .chain(synced.aliases.clone())
    {
        if alias_names.insert(alias.name.clone()) {
            zone_aliases
                .entry(alias.zone_id)
                .or_default()
                .push(alias.name);
        }
    }
    let checked: std::collections::HashSet<String> = store
        .list_health_checks()?
        .into_iter()
        .chain(synced.checks.iter().cloned())
        .map(|(check, _)| check.record_id)
        .collect();
    let synced_ids: std::collections::HashSet<&String> = synced
        .weights
        .keys()
        .chain(synced.priorities.keys())
        .chain(synced.checks.iter().map(|(check, _)| &check.record_id))
        .collect();
    let data = store.load_catalog_data()?;
    let secondary_ids: std::collections::HashSet<String> = store
        .list_secondary()?
        .into_iter()
        .map(|s| s.zone_id)
        .collect();

    let hosted: std::collections::HashSet<String> = data
        .iter()
        .map(|(zone, _, _)| zone_key(&zone.name))
        .collect();

    let sig_validity = sig_duration(settings);
    let mut built = Built {
        catalog: Catalog::new(),
        catalog_zone_changed: false,
        serials: HashMap::new(),
        transfer_sets: HashMap::new(),
        aliases: HashMap::new(),
        alias_targets: HashMap::new(),
        weighted: HashMap::new(),
        auto_ptr: AutoPtrIndex::default(),
        oversized: Vec::new(),
    };
    let serials = &mut built.serials;
    let transfer_sets = &mut built.transfer_sets;
    // Zones served under other names, with the records they serve:
    // indexed (ALIAS, AUTOPTR, weights) once the loop is done.
    let mut alias_zones: Vec<(crate::model::Zone, String, Vec<DbRecord>)> = Vec::new();
    let mut indexed: Vec<(String, Vec<DbRecord>, bool)> = Vec::new();

    for (zone, records, keys) in data {
        if !zone.enabled {
            continue;
        }
        // A record too large for one DNS message can never be served: any
        // answer holding it fails to encode, so the whole query gets nothing.
        // Leave it out of the zone and report it here; a transfer, which
        // reads the stored rows itself, skips and reports it there.
        let (records, oversized) = served_records(records);
        built.oversized.extend(oversized);
        let origin = fqdn_name(&zone.name)?;
        let lower = LowerName::from(origin.clone());

        if secondary_ids.contains(&zone.id) {
            let wire = store.transfer_data(&zone.id)?;
            // The primary's weights and failover apply to a copied zone as
            // they do on the primary: only when it is unsigned (picking or
            // dropping records would break the master's signatures).
            if records.iter().any(|r| synced_ids.contains(&r.id))
                && !wire.as_deref().is_some_and(transfer_is_signed)
            {
                let records: Vec<DbRecord> = records
                    .into_iter()
                    .map(|mut r| {
                        if let Some(priority) = synced.priorities.get(&r.id) {
                            r.priority = *priority;
                        }
                        r
                    })
                    .collect();
                // Transfers (and IXFR, which applies its deltas to them)
                // get the whole zone as the master sent it, never the
                // records failover leaves out of answers for now.
                let mut whole = match wire.as_ref().map(|w| secondary_zone(&origin, w)) {
                    Some(Ok((handler, oversized))) => {
                        built.oversized.extend(oversized);
                        handler
                    }
                    _ => ZoneData::new(
                        origin.clone(),
                        zone_rrsets(&zone, &records)?,
                        ZoneType::Secondary,
                        AxfrPolicy::Deny,
                        None,
                    )
                    .map_err(DaygleError::InvalidRecord)?,
                };
                transfer_sets.insert(
                    zone_key(&zone.name),
                    Arc::new(whole.records_get_mut().clone()),
                );
                let records = failover(records, &checked, unhealthy);
                let handler = ZoneData::new(
                    origin.clone(),
                    zone_rrsets(&zone, &records)?,
                    ZoneType::Secondary,
                    AxfrPolicy::Deny,
                    None,
                )
                .map_err(DaygleError::InvalidRecord)?;
                catalog.upsert(lower, vec![Arc::new(handler) as Arc<dyn ZoneHandler>]);
                for alias in zone_aliases.get(&zone.id).into_iter().flatten() {
                    let renamed = alias_records(&zone_key(&zone.name), alias, &records);
                    alias_zones.push((zone.clone(), alias.clone(), renamed));
                }
                indexed.push((zone_key(&zone.name), records, true));
                continue;
            }
            let handler = match wire {
                // As the master sent it: its signatures stay valid only if
                // every record is served byte for byte as signed.
                Some(wire) => match secondary_zone(&origin, &wire) {
                    Ok((handler, oversized)) => {
                        built.oversized.extend(oversized);
                        Some(handler)
                    }
                    Err(e) => {
                        warn!(zone = %zone.name, error = %e, "stored transfer is unreadable; serving the record table");
                        None
                    }
                },
                None => None,
            };
            let mut handler = match handler {
                Some(handler) => handler,
                None => ZoneData::new(
                    origin.clone(),
                    zone_rrsets(&zone, &records)?,
                    ZoneType::Secondary,
                    AxfrPolicy::Deny,
                    None,
                )
                .map_err(DaygleError::InvalidRecord)?,
            };
            transfer_sets.insert(
                zone_key(&zone.name),
                Arc::new(handler.records_get_mut().clone()),
            );
            catalog.upsert(lower, vec![Arc::new(handler) as Arc<dyn ZoneHandler>]);
            for alias in zone_aliases.get(&zone.id).into_iter().flatten() {
                let renamed = alias_records(&zone_key(&zone.name), alias, &records);
                alias_zones.push((zone.clone(), alias.clone(), renamed));
            }
            indexed.push((zone_key(&zone.name), records, false));
            continue;
        }

        let records = failover(records, &checked, unhealthy);

        // Every active key signs every RRset (and the DNSKEY RRset), which
        // is what makes pre-publish/double-sign rollover work: validators
        // can pick either key while both are published.
        let active: Vec<&SigningKeyRecord> = keys.iter().filter(|k| k.is_active()).collect();
        let signed = if sign_zones && !active.is_empty() {
            let retired: Vec<&SigningKeyRecord> = keys.iter().filter(|k| k.is_retired()).collect();
            let nsec3 = store.zone_nsec3(&zone.id).unwrap_or(false);
            let fingerprint =
                signed_fingerprint(&zone, &records, &active, &retired, nsec3, sig_validity);
            let fresh = previous.get(&zone.id).filter(|cached| {
                cached.fingerprint == fingerprint
                    && cached.signed_at.elapsed() < sig_validity / SIGNED_REUSE_DIVISOR
            });
            match fresh {
                Some(cached) => Some(cached.clone()),
                None => {
                    let signers: Vec<DnssecSigner> = active
                        .iter()
                        .filter_map(|key| {
                            build_signer(origin.clone(), key.algorithm, &key.key_der, sig_validity)
                                .map_err(|e| {
                                    warn!("cannot reconstruct signing key for {}: {e}", zone.name)
                                })
                                .ok()
                        })
                        .collect();
                    if signers.is_empty() {
                        None
                    } else {
                        match signed_zone(
                            store, &zone, &records, &origin, signers, &active, &retired,
                        ) {
                            Ok(mut handler) => Some(SignedZone {
                                fingerprint,
                                signed_at: std::time::Instant::now(),
                                served: Arc::new(handler.records_get_mut().clone()),
                                handler: Arc::new(handler),
                            }),
                            Err(e) => {
                                warn!(zone = %zone.name, error = %e, "failed to sign zone; serving it unsigned");
                                None
                            }
                        }
                    }
                }
            }
        } else {
            None
        };
        let handler: Arc<dyn ZoneHandler> = match &signed {
            Some(zone_signed) => {
                transfer_sets.insert(zone_key(&zone.name), zone_signed.served.clone());
                zone_signed.handler.clone()
            }
            None => Arc::new(
                ZoneData::new(
                    origin.clone(),
                    zone_rrsets(&zone, &records)?,
                    ZoneType::Primary,
                    AxfrPolicy::Deny,
                    None,
                )
                .map_err(DaygleError::InvalidRecord)?,
            ),
        };
        let signed = match signed {
            Some(zone_signed) => {
                signed_zones.insert(zone.id.clone(), zone_signed);
                true
            }
            None => false,
        };
        serials.insert(zone_key(&zone.name), zone.serial);
        catalog.upsert(lower, vec![handler]);
        for alias in zone_aliases.get(&zone.id).into_iter().flatten() {
            let renamed = alias_records(&zone_key(&zone.name), alias, &records);
            alias_zones.push((zone.clone(), alias.clone(), renamed));
        }
        // Signed RRsets are served whole: picking one record would break
        // their signatures.
        indexed.push((zone_key(&zone.name), records, !signed));
    }

    // Zone aliases: the zone's records under the alias's name, served
    // unsigned. A zone hosted under the same name wins.
    for (zone, alias, records) in alias_zones {
        if hosted.contains(&alias) {
            warn!(alias = %alias, zone = %zone.name, "a hosted zone has the alias's name; not serving the alias");
            continue;
        }
        let served_as = crate::model::Zone {
            name: alias.clone(),
            ..zone.clone()
        };
        let origin = fqdn_name(&alias)?;
        let handler = ZoneData::new(
            origin.clone(),
            zone_rrsets(&served_as, &records)?,
            ZoneType::Primary,
            AxfrPolicy::Deny,
            None,
        )
        .map_err(DaygleError::InvalidRecord)?;
        catalog.upsert(
            LowerName::from(origin),
            vec![Arc::new(handler) as Arc<dyn ZoneHandler>],
        );
        indexed.push((zone_key(&alias), records, true));
    }

    let mut catalog_changed = false;
    let catalog_zone = &settings.catalog_zone;
    if !catalog_zone.is_empty() {
        if store
            .find_zone_by_name(catalog_zone)?
            .is_some_and(|zone| zone.enabled)
        {
            warn!(
                zone = %catalog_zone,
                "a hosted zone has the catalog zone's name; not publishing the catalog"
            );
        } else {
            let (map, changed) = catalog_zone_rrsets(store, catalog_zone)?;
            catalog_changed = changed;
            let origin = fqdn_name(catalog_zone)?;
            let handler = ZoneData::new(
                origin.clone(),
                map,
                ZoneType::Primary,
                AxfrPolicy::Deny,
                None,
            )
            .map_err(DaygleError::InvalidRecord)?;
            catalog.upsert(
                LowerName::from(origin),
                vec![Arc::new(handler) as Arc<dyn ZoneHandler>],
            );
        }
    }

    built.catalog = catalog;
    built.catalog_zone_changed = catalog_changed;
    for (_, records, weighted) in &indexed {
        index_records(&mut built, records, weighted.then_some(&weights));
    }
    built.alias_targets = alias_targets(&built.aliases, &indexed);
    Ok(built)
}

/// Build and sign a primary zone with `signers`; the zone publishes the
/// RFC 8078 CDS/CDNSKEY RRsets for the KSKs in `active` so the parent can
/// fetch the DS it should trust.
fn signed_zone(
    store: &ZoneStore,
    zone: &crate::model::Zone,
    records: &[DbRecord],
    origin: &Name,
    signers: Vec<DnssecSigner>,
    active: &[&SigningKeyRecord],
    retired: &[&SigningKeyRecord],
) -> Result<ZoneData> {
    // Hickory bumps the SOA serial when it signs. Start one below the
    // stored serial so the zone is served (and transferred) with the serial
    // the console shows, and unsigning it later does not move it backwards.
    let mut unbumped = zone.clone();
    unbumped.serial = zone.serial.wrapping_sub(1);
    let mut map = zone_rrsets(&unbumped, records)?;

    // Retired keys no longer sign, but their DNSKEY stays published for the
    // retirement grace period so validators holding cached RRSIGs made by
    // the old key can still build a chain of trust (RFC 6781).
    for key in retired {
        match build_dnskey_record(origin, key.algorithm, &key.key_der, zone.minimum.max(300)) {
            Ok(record) => insert_record_set(&mut map, record)?,
            Err(e) => warn!(zone = %zone.name, error = %e, "cannot publish retired DNSKEY"),
        }
    }

    // CDS/CDNSKEY for every active key (RFC 8078): the parent's automating
    // (CDS scans like dnssec-monitor, or the operator clicking through) reads
    // the apex for the DS it should publish. Hashed as SHA-256 (RFC 4509).
    let key_ttl = zone.minimum.max(300);
    for key in active {
        match build_dnskey_rdata(key.algorithm, &key.key_der) {
            Ok(dnskey) => {
                if let Err(e) = insert_record_set(
                    &mut map,
                    Record::from_rdata(
                        origin.clone(),
                        key_ttl,
                        RData::DNSSEC(DNSSECRData::CDNSKEY(CDNSKEY::new(
                            true,
                            true,
                            false,
                            Some(Algorithm::from_u8(key.algorithm)),
                            dnskey.public_key().public_bytes().to_vec(),
                        ))),
                    ),
                ) {
                    warn!(zone = %zone.name, error = %e, "cannot publish CDNSKEY");
                }
                match DS::from_key(dnskey.public_key(), origin, DigestType::SHA256) {
                    Ok(ds) => {
                        if let Err(e) = insert_record_set(
                            &mut map,
                            Record::from_rdata(
                                origin.clone(),
                                key_ttl,
                                RData::DNSSEC(DNSSECRData::CDS(CDS::new(
                                    ds.key_tag(),
                                    Some(ds.algorithm()),
                                    ds.digest_type(),
                                    ds.digest().to_vec(),
                                ))),
                            ),
                        ) {
                            warn!(zone = %zone.name, error = %e, "cannot publish CDS");
                        }
                    }
                    Err(e) => warn!(zone = %zone.name, error = %e, "cannot build CDS digest"),
                }
            }
            Err(e) => warn!(
                zone = %zone.name,
                error = %e,
                "cannot build the child key's DNSKEY for CDS/CDNSKEY"
            ),
        }
    }

    let nx_proof_kind = if store.zone_nsec3(&zone.id).unwrap_or(false) {
        // RFC 9276: SHA-1, no extra iterations, no salt, no opt-out.
        NxProofKind::Nsec3 {
            algorithm: Default::default(),
            salt: Arc::new([]),
            iterations: 0,
            opt_out: false,
        }
    } else {
        NxProofKind::Nsec
    };
    let mut handler = ZoneData::new(
        origin.clone(),
        map,
        ZoneType::Primary,
        AxfrPolicy::Deny,
        Some(nx_proof_kind),
    )
    .map_err(DaygleError::InvalidRecord)?;
    let keys = signers.len();
    for signer in signers {
        handler
            .add_zone_signing_key_mut(signer)
            .map_err(|e| DaygleError::Internal(format!("add signing key: {e}")))?;
    }
    handler
        .secure_zone_mut()
        .map_err(|e| DaygleError::Internal(format!("sign zone: {e}")))?;
    info!(zone = %zone.name, keys, retired = retired.len(), "zone signed with DNSSEC");
    Ok(handler)
}

/// Whether a stored transfer holds signatures (the master signs the zone).
fn transfer_is_signed(wire: &[u8]) -> bool {
    decode_transfer(wire).is_ok_and(|records| {
        records
            .iter()
            .any(|r| matches!(r.data, RData::DNSSEC(DNSSECRData::RRSIG(_))))
    })
}

/// Serve a secondary zone from the records its master transferred
/// (`wire`, see [`encode_transfer`]), signatures and denial proofs
/// included, without re-signing anything.
///
/// A transferred record too large to be encoded into one DNS message could
/// never travel in an answer, so it is left out and returned to be reported
/// with the record table's oversized rows (see [`served_records`]).
fn secondary_zone(origin: &Name, wire: &[u8]) -> Result<(ZoneData, Vec<OversizedRecord>)> {
    let mut map: BTreeMap<RrKey, RecordSet> = BTreeMap::new();
    let mut rrsigs = Vec::new();
    let mut oversized = Vec::new();
    let mut nsec = false;
    let mut nsec3: Option<NxProofKind> = None;
    let mut opt_out = false;
    for record in decode_transfer(wire)? {
        if !crate::model::record_fits_a_message(&record) {
            warn!(
                "skipping record {} ({}): it cannot fit in one DNS message",
                record.name,
                record.record_type()
            );
            oversized.push(OversizedRecord {
                name: ascii_name(&record.name.to_ascii()),
                rtype: record.record_type().to_string(),
            });
            continue;
        }
        match &record.data {
            RData::DNSSEC(DNSSECRData::RRSIG(_)) => {
                rrsigs.push(record);
                continue;
            }
            RData::DNSSEC(DNSSECRData::NSEC(_)) => nsec = true,
            RData::DNSSEC(DNSSECRData::NSEC3(n)) => opt_out |= n.opt_out(),
            RData::DNSSEC(DNSSECRData::NSEC3PARAM(p)) if record.name == *origin => {
                nsec3 = Some(NxProofKind::Nsec3 {
                    algorithm: p.hash_algorithm(),
                    salt: Arc::from(p.salt()),
                    iterations: p.iterations(),
                    opt_out: false,
                });
            }
            _ => {}
        }
        insert_record_set(&mut map, record)?;
    }
    let nx_proof_kind = match nsec3 {
        Some(NxProofKind::Nsec3 {
            algorithm,
            salt,
            iterations,
            ..
        }) => Some(NxProofKind::Nsec3 {
            algorithm,
            salt,
            iterations,
            opt_out,
        }),
        _ if nsec => Some(NxProofKind::Nsec),
        other => other,
    };
    let mut handler = ZoneData::new(
        origin.clone(),
        map,
        ZoneType::Secondary,
        AxfrPolicy::Deny,
        nx_proof_kind,
    )
    .map_err(DaygleError::InvalidRecord)?;
    // The handler takes records only; signatures are attached to their
    // RRsets afterwards.
    let served = handler.records_get_mut();
    for rrsig in rrsigs {
        let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &rrsig.data else {
            continue;
        };
        let key = RrKey::new(
            LowerName::from(rrsig.name.clone()),
            sig.input().type_covered,
        );
        if let Some(set) = served.get_mut(&key) {
            Arc::make_mut(set).insert_rrsig(rrsig);
        }
    }
    Ok((handler, oversized))
}

/// Encode a transfer's records for storage: each in wire format, after
/// its length (4 bytes). The closing SOA of the transfer must already be
/// removed.
pub(crate) fn encode_transfer(records: &[Record]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for record in records {
        let mut buf = Vec::new();
        let mut encoder = BinEncoder::new(&mut buf);
        record
            .emit(&mut encoder)
            .map_err(|e| DaygleError::Internal(format!("encode transferred record: {e}")))?;
        out.extend_from_slice(&(buf.len() as u32).to_be_bytes());
        out.extend_from_slice(&buf);
    }
    Ok(out)
}

/// Decode records stored by [`encode_transfer`].
pub(crate) fn decode_transfer(mut wire: &[u8]) -> Result<Vec<Record>> {
    let corrupt = || DaygleError::Internal("stored transfer is truncated".to_string());
    let mut records = Vec::new();
    while !wire.is_empty() {
        let (len, rest) = wire.split_first_chunk::<4>().ok_or_else(corrupt)?;
        let len = u32::from_be_bytes(*len) as usize;
        let (record, rest) = rest.split_at_checked(len).ok_or_else(corrupt)?;
        let mut decoder = BinDecoder::new(record);
        records.push(
            Record::read(&mut decoder)
                .map_err(|e| DaygleError::Internal(format!("decode stored transfer: {e}")))?,
        );
        wire = rest;
    }
    Ok(records)
}

/// Health-checked failover: in each A or AAAA RRset holding a
/// health-checked record, serve only the healthy records with the lowest
/// priority (lower numbers are primaries, higher ones backups). Records
/// without a check count as healthy. When none is healthy, the whole RRset
/// is served: answering with every address beats answering with none.
fn failover(
    records: Vec<DbRecord>,
    checked: &std::collections::HashSet<String>,
    unhealthy: &std::collections::HashSet<String>,
) -> Vec<DbRecord> {
    if checked.is_empty() {
        return records;
    }
    let key = |r: &DbRecord| (r.name.to_ascii_lowercase(), r.rtype.clone());
    let mut keep: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut groups: BTreeMap<(String, String), Vec<&DbRecord>> = BTreeMap::new();
    for record in &records {
        if matches!(record.rtype.as_str(), "A" | "AAAA") && !record.disabled {
            groups.entry(key(record)).or_default().push(record);
        }
    }
    let mut filtered: std::collections::HashSet<(String, String)> = Default::default();
    for (group_key, group) in &groups {
        if !group.iter().any(|r| checked.contains(&r.id)) {
            continue;
        }
        let healthy: Vec<&&DbRecord> = group
            .iter()
            .filter(|r| !unhealthy.contains(&r.id))
            .collect();
        let Some(best) = healthy.iter().map(|r| r.priority).min() else {
            continue;
        };
        filtered.insert(group_key.clone());
        keep.extend(
            healthy
                .iter()
                .filter(|r| r.priority == best)
                .map(|r| r.id.clone()),
        );
    }
    records
        .into_iter()
        .filter(|r| !filtered.contains(&key(r)) || r.disabled || keep.contains(&r.id))
        .collect()
}

/// The catalog zone (RFC 9432, schema version 2) this server publishes as
/// `name`: one PTR per primary zone, under `zones.<name>`, with a unique
/// label that stays the same for the life of the zone. Also returns whether
/// the member list changed since the serial was last bumped.
fn catalog_zone_rrsets(
    store: &ZoneStore,
    name: &str,
) -> Result<(BTreeMap<RrKey, RecordSet>, bool)> {
    use hickory_proto::rr::rdata::{NS, PTR, SOA, TXT};

    let origin = fqdn_name(name)?;
    let secondary: std::collections::HashSet<String> = store
        .list_secondary()?
        .into_iter()
        .map(|s| s.zone_id)
        .collect();
    let mut members: Vec<(String, Name)> = Vec::new();
    for zone in store.list_zones()? {
        if !zone.enabled || secondary.contains(&zone.id) || zone.name.eq_ignore_ascii_case(name) {
            continue;
        }
        let label: String = zone
            .id
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(63)
            .collect::<String>()
            .to_ascii_lowercase();
        members.push((label, fqdn_name(&zone.name)?));
    }
    members.sort();
    let digest = members
        .iter()
        .map(|(label, zone)| format!("{label}={zone}"))
        .collect::<Vec<_>>()
        .join(",");
    let (serial, changed) = store.catalog_serial(name, &digest)?;

    let invalid = Name::from_ascii("invalid.").expect("valid name");
    let at = |prefix: &str| -> Result<Name> {
        Name::from_ascii(prefix)
            .and_then(|p| p.append_domain(&origin))
            .map_err(|e| DaygleError::InvalidRecord(format!("catalog name {prefix}: {e}")))
    };
    let mut map = BTreeMap::new();
    let records = [
        Record::from_rdata(
            origin.clone(),
            0,
            RData::SOA(SOA::new(
                invalid.clone(),
                invalid.clone(),
                serial,
                600,
                300,
                2_419_200,
                0,
            )),
        ),
        Record::from_rdata(origin.clone(), 0, RData::NS(NS(invalid))),
        Record::from_rdata(
            at("version")?,
            0,
            RData::TXT(TXT::try_new(vec![b"2".to_vec()].into_iter()).expect("a TXT chunk fits")),
        ),
    ];
    for record in records {
        insert_record_set(&mut map, record)?;
    }
    for (label, zone) in members {
        insert_record_set(
            &mut map,
            Record::from_rdata(at(&format!("{label}.zones"))?, 0, RData::PTR(PTR(zone))),
        )?;
    }
    Ok((map, changed))
}

/// The records a zone may serve: the stored rows minus those that cannot be
/// encoded into one DNS message, each reported. Rows a zone never serves
/// (disabled, ALIAS, AUTOPTR, stored SOA) pass through; [`served_as_record`]
/// leaves them out later.
fn served_records(records: Vec<DbRecord>) -> (Vec<DbRecord>, Vec<OversizedRecord>) {
    let mut kept = Vec::with_capacity(records.len());
    let mut oversized = Vec::new();
    for record in records {
        if served_as_record(&record) {
            let fits = match record_to_hickory(&record) {
                Ok(decoded) => crate::model::record_fits_a_message(&decoded),
                // hickory-proto refuses to parse RDATA larger than a whole DNS
                // message, so such a row never reaches the size check above: it
                // is reported like any other record too large to encode. A row
                // that does not parse for any other reason is skipped, with a
                // warning, by the zone builder already.
                Err(_) => !crate::model::content_cannot_fit(&record.content),
            };
            if !fits {
                warn!(
                    "skipping record {} ({}): it cannot fit in one DNS message",
                    record.name, record.rtype
                );
                oversized.push(OversizedRecord {
                    name: ascii_name(&record.name),
                    rtype: record.rtype.clone(),
                });
                continue;
            }
        }
        kept.push(record);
    }
    (kept, oversized)
}

/// Build the full set of `RrKey -> RecordSet` for one zone, including the
/// synthesized SOA record. Shared by the catalog builder and zone transfers.
fn zone_rrsets(
    zone: &crate::model::Zone,
    records: &[DbRecord],
) -> Result<BTreeMap<RrKey, RecordSet>> {
    let origin = fqdn_name(&zone.name)?;
    let mut map: BTreeMap<RrKey, RecordSet> = BTreeMap::new();

    // Synthesize the SOA record from zone metadata.
    let soa_rdata = RData::try_from_str(
        RecordType::SOA,
        &format!(
            "{} {} {} {} {} {} {}",
            zone.primary_ns,
            zone.admin_mailbox,
            zone.serial,
            zone.refresh,
            zone.retry,
            zone.expire,
            zone.minimum,
        ),
    )
    .map_err(|e| DaygleError::InvalidRecord(format!("SOA for {}: {e}", zone.name)))?;
    insert_record(&mut map, &origin, zone.minimum.max(300), soa_rdata)?;

    // Insert every enabled record.
    for record in records {
        if !served_as_record(record) {
            continue;
        }
        match record_to_hickory(record) {
            Ok(rec) => insert_record_set(&mut map, rec)?,
            Err(e) => warn!("skipping record {} ({}): {e}", record.name, record.rtype),
        }
    }
    Ok(map)
}

/// Parse a domain string as an absolute Hickory [`Name`].
fn fqdn_name(name: &str) -> Result<Name> {
    Name::from_utf8(format!("{}.", name.trim().trim_end_matches('.')))
        .map_err(|e| DaygleError::InvalidRecord(format!("name '{name}': {e}")))
}

/// The zone's SOA with `serial` substituted, as served in transfers.
fn soa_record(zone: &crate::model::Zone, serial: u32) -> Result<Record> {
    let rdata = RData::try_from_str(
        RecordType::SOA,
        &format!(
            "{} {} {} {} {} {} {}",
            zone.primary_ns,
            zone.admin_mailbox,
            serial,
            zone.refresh,
            zone.retry,
            zone.expire,
            zone.minimum,
        ),
    )
    .map_err(|e| DaygleError::InvalidRecord(format!("SOA for {}: {e}", zone.name)))?;
    Ok(Record::from_rdata(
        fqdn_name(&zone.name)?,
        zone.minimum.max(300),
        rdata,
    ))
}

/// A journalled record as it goes on the wire; records the zone never serves
/// are left out.
fn delta_record(record: &DbRecord) -> Option<Record> {
    served_as_record(record)
        .then(|| record_to_hickory(record).ok())
        .flatten()
}

/// Whether a stored record goes into the zone as a record. Not when it is
/// disabled; not ALIAS or AUTOPTR, which the dispatcher answers itself; and
/// not a stored SOA row (zones imported before such rows were refused): the
/// zone's SOA is made from its settings, and a second one would join it in
/// the SOA set - which holds one, keeping the higher serial - or turn up in
/// the middle of an IXFR.
fn served_as_record(record: &DbRecord) -> bool {
    !record.disabled && !matches!(record.rtype.as_str(), "ALIAS" | "AUTOPTR" | "SOA")
}

/// Convert a database record into a Hickory record.
fn record_to_hickory(record: &DbRecord) -> Result<Record> {
    let name = fqdn_name(&record.name)?;
    let rtype = record
        .rtype
        .parse::<RecordType>()
        .map_err(|e| DaygleError::InvalidRecord(format!("type {}: {e}", record.rtype)))?;
    let rdata = RData::try_from_str(rtype, &record.content)
        .map_err(|e| DaygleError::InvalidRecord(format!("rdata '{}': {e}", record.content)))?;
    Ok(Record::from_rdata(name, record.ttl, rdata))
}

/// Insert a single record, creating or appending to the owning `RecordSet`.
fn insert_record(
    map: &mut BTreeMap<RrKey, RecordSet>,
    name: &Name,
    ttl: u32,
    rdata: RData,
) -> Result<()> {
    let rec = Record::from_rdata(name.clone(), ttl, rdata);
    insert_record_set(map, rec)
}

fn insert_record_set(map: &mut BTreeMap<RrKey, RecordSet>, record: Record) -> Result<()> {
    let key = RrKey::new(LowerName::from(record.name.clone()), record.record_type());
    let ttl = record.ttl;
    match map.get_mut(&key) {
        Some(set) => {
            set.insert(record, 0);
        }
        None => {
            let mut set = RecordSet::with_ttl(record.name.clone(), record.record_type(), ttl);
            set.insert(record, 0);
            map.insert(key, set);
        }
    }
    Ok(())
}

/// Reconstruct a [`DnssecSigner`] from stored PKCS#8 key material.
pub(crate) fn build_signer(
    origin: Name,
    algorithm: u8,
    der: &[u8],
    sig_duration: Duration,
) -> Result<DnssecSigner> {
    let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(der);
    let dnskey = match Algorithm::from_u8(algorithm) {
        Algorithm::ED25519 => {
            let key = Ed25519SigningKey::from_pkcs8(&key_der)
                .map_err(|e| DaygleError::Internal(format!("invalid signing key: {e}")))?;
            let public = key
                .to_public_key()
                .map_err(|e| DaygleError::Internal(format!("cannot derive public key: {e}")))?;
            (
                DNSKEY::new(true, true, false, public),
                Box::new(key) as Box<dyn SigningKey>,
            )
        }
        algorithm => {
            let key = EcdsaSigningKey::from_pkcs8(&key_der, algorithm)
                .map_err(|e| DaygleError::Internal(format!("invalid signing key: {e}")))?;
            let public = key
                .to_public_key()
                .map_err(|e| DaygleError::Internal(format!("cannot derive public key: {e}")))?;
            (
                DNSKEY::new(true, true, false, public),
                Box::new(key) as Box<dyn SigningKey>,
            )
        }
    };
    Ok(DnssecSigner::new(dnskey.0, dnskey.1, origin, sig_duration))
}

/// Reconstruct the DNSKEY record data for a stored pkcs8 key.
pub(crate) fn build_dnskey_rdata(algorithm: u8, der: &[u8]) -> Result<DNSKEY> {
    let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(der);
    let public = match Algorithm::from_u8(algorithm) {
        Algorithm::ED25519 => Ed25519SigningKey::from_pkcs8(&key_der)
            .and_then(|key| key.to_public_key())
            .map_err(|e| DaygleError::Internal(format!("invalid signing key: {e}")))?,
        algorithm => EcdsaSigningKey::from_pkcs8(&key_der, algorithm)
            .and_then(|key| key.to_public_key())
            .map_err(|e| DaygleError::Internal(format!("invalid signing key: {e}")))?,
    };
    Ok(DNSKEY::new(true, true, false, public))
}

/// Build the DNSKEY record for a stored key without a signer (used to keep
/// retired keys published during the rollover grace period).
pub(crate) fn build_dnskey_record(
    origin: &Name,
    algorithm: u8,
    der: &[u8],
    ttl: u32,
) -> Result<Record> {
    let dnskey = build_dnskey_rdata(algorithm, der)?;
    Ok(Record::from_rdata(
        origin.clone(),
        ttl,
        RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RecordInput, ZoneInput};
    use chrono::Utc;

    /// DNSSEC keys stored before signing moved from ring to aws-lc-rs were
    /// generated by ring (fixed test keys below). They must still load, with
    /// the same public key, so existing DS records at the parent stay valid.
    #[test]
    fn keys_generated_by_ring_still_load() {
        use base64::Engine as _;
        // (algorithm, ring PKCS#8, the DNSKEY public key ring derived).
        const RING_KEYS: [(u8, &str, &str); 3] = [
            (
                13,
                "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqRLLhpHv/kvD2JiF49V5wJG+PDupLVl+RHhz\
                 RTSUaImhRANCAARfiHZXokcEOXJdwNWfAi2ZcK6fqZcZy+KLl/0c50RMJzcRtZdDVWmipWLMbNTPdTD9ioax\
                 b93uCQyCjdnCwLN9",
                "X4h2V6JHBDlyXcDVnwItmXCun6mXGcvii5f9HOdETCc3EbWXQ1VpoqVizGzUz3Uw/YqGsW/d7gkMgo3ZwsCzfQ==",
            ),
            (
                14,
                "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAPJwmjz0dUK50idl416RFVTWL5ILC0VUN2VLiF\
                 8J6HJa6A+HlubGhsBesZAR4fz3ChZANiAATLTIIasp6qp/VMkg/2v1oJ7w+PZ0lwHfZS8UDEyOky7oxdpS86\
                 YbU0INYVFvMBLWg18N365Bh6sz+JxZAE/wTeFgPPP/hbwqbPMHWQxJCwn5ezkRyIr2CuuSEG1ODQIRE=",
                "y0yCGrKeqqf1TJIP9r9aCe8Pj2dJcB32UvFAxMjpMu6MXaUvOmG1NCDWFRbzAS1oNfDd+uQYerM/icWQBP8E3hYD\
                 zz/4W8KmzzB1kMSQsJ+Xs5EciK9grrkhBtTg0CER",
            ),
            (
                15,
                "MFECAQEwBQYDK2VwBCIEIIw6/p9OYILL1ya55QT7WJQKQIw2x1lwNPgoK4OMGdLPgSEAexxyv0LgoV8jDZ3S\
                 MdQnomXitNeQLjIxAib5dns1T9o=",
                "exxyv0LgoV8jDZ3SMdQnomXitNeQLjIxAib5dns1T9o=",
            ),
        ];
        let decode = |text: &str| {
            let text: String = text.split_whitespace().collect();
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .unwrap()
        };
        for (algorithm, pkcs8, public) in RING_KEYS {
            let der = decode(pkcs8);
            let dnskey = build_dnskey_rdata(algorithm, &der).unwrap();
            assert_eq!(
                dnskey.public_key().public_bytes(),
                decode(public).as_slice(),
                "algorithm {algorithm}"
            );
            build_signer(
                Name::from_ascii("example.test.").unwrap(),
                algorithm,
                &der,
                Duration::from_secs(3600),
            )
            .unwrap_or_else(|e| panic!("algorithm {algorithm}: {e}"));
        }
    }

    #[test]
    fn names_have_one_ascii_form() {
        assert_eq!(ascii_name("Bücher.DE."), "xn--bcher-kva.de");
        assert_eq!(ascii_name("*.bücher.de"), "*.xn--bcher-kva.de");
        assert_eq!(
            ascii_name("_sip._tcp.bücher.de"),
            "_sip._tcp.xn--bcher-kva.de"
        );
        assert_eq!(ascii_name("WWW.Example.com."), "www.example.com");
    }

    #[test]
    fn tsig_zone_bindings_match_either_name_form() {
        assert!(same_zone("bücher.de", "xn--bcher-kva.de."));
        assert!(same_zone("XN--BCHER-KVA.DE", "Bücher.de"));
        assert!(same_zone("Example.com.", "example.com"));
        assert!(!same_zone("example.com", "example.org"));
    }

    #[test]
    fn failover_serves_the_healthy_records_of_the_best_priority() {
        let rec = |id: &str, name: &str, rtype: &str, priority: u16| DbRecord {
            id: id.to_string(),
            zone_id: "z".to_string(),
            name: name.to_string(),
            rtype: rtype.to_string(),
            content: String::new(),
            ttl: 60,
            priority,
            disabled: false,
            last_modified_at: String::new(),
            last_used_at: None,
        };
        let records = vec![
            rec("p1", "www.example.com", "A", 0),
            rec("p2", "www.example.com", "A", 0),
            rec("b1", "www.example.com", "A", 10),
            rec("v6", "www.example.com", "AAAA", 0),
            rec("other", "api.example.com", "A", 5),
            rec("mx", "www.example.com", "TXT", 0),
        ];
        let set = |ids: &[&str]| ids.iter().map(|s| s.to_string()).collect();
        let served = |unhealthy: &[&str]| {
            let mut ids: Vec<String> =
                failover(records.clone(), &set(&["p1", "p2", "b1"]), &set(unhealthy))
                    .into_iter()
                    .map(|r| r.id)
                    .collect();
            ids.sort();
            ids
        };
        // All up: the primaries (priority 0); the backup waits.
        assert_eq!(served(&[]), ["mx", "other", "p1", "p2", "v6"]);
        // One primary down: the other primary.
        assert_eq!(served(&["p1"]), ["mx", "other", "p2", "v6"]);
        // Both primaries down: the backup.
        assert_eq!(served(&["p1", "p2"]), ["b1", "mx", "other", "v6"]);
        // Everything down: all of them, rather than nothing.
        assert_eq!(
            served(&["p1", "p2", "b1"]),
            ["b1", "mx", "other", "p1", "p2", "v6"]
        );
        // No checks: untouched.
        assert_eq!(failover(records.clone(), &set(&[]), &set(&["p1"])).len(), 6);
    }

    fn catalog() -> AuthorityCatalog {
        let store = ZoneStore::open(":memory:").unwrap();
        let settings = AuthoritativeSettings {
            dnssec_enabled: false,
            ..Default::default()
        };
        let zone = store
            .create_zone(&ZoneInput {
                name: "example.com".to_string(),
                ..Default::default()
            })
            .unwrap();
        store
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: "www".to_string(),
                    rtype: "A".to_string(),
                    content: "192.0.2.10".to_string(),
                    ttl: 300,
                    priority: 0,
                    disabled: false,
                },
            )
            .unwrap();
        AuthorityCatalog::new(store, settings).unwrap()
    }

    #[test]
    fn ixfr_max_records_selects_delta_or_full_transfer() {
        let catalog = catalog();
        let store = catalog.store();
        let zone = store.find_zone_by_name("example.com").unwrap().unwrap();
        let before = zone.serial;
        let record = store
            .list_records(&zone.id)
            .unwrap()
            .into_iter()
            .find(|record| record.rtype == "A")
            .unwrap();
        store
            .replace_record(
                &zone.id,
                &record.id,
                &RecordInput {
                    name: "www".to_string(),
                    rtype: "A".to_string(),
                    content: "192.0.2.11".to_string(),
                    ttl: 300,
                    priority: 0,
                    disabled: false,
                },
                &crate::store::any,
            )
            .unwrap();
        catalog.reload().unwrap();

        // Replacing one value changes two records (delete + add).
        catalog.update_ixfr_settings(64, 2).unwrap();
        assert!(catalog
            .transfer_delta("example.com", before)
            .unwrap()
            .is_some());
        catalog.update_ixfr_settings(64, 1).unwrap();
        assert!(catalog
            .transfer_delta("example.com", before)
            .unwrap()
            .is_none());
        catalog.update_ixfr_settings(64, 0).unwrap();
        assert!(catalog
            .transfer_delta("example.com", before)
            .unwrap()
            .is_none());
    }

    #[test]
    fn weighted_answers_draw_from_healthy_records_under_aliases_too() {
        let catalog = catalog();
        let store = catalog.store();
        let zone = store.find_zone_by_name("example.com").unwrap().unwrap();
        let second = store
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: "www".to_string(),
                    rtype: "A".to_string(),
                    content: "192.0.2.11".to_string(),
                    ttl: 300,
                    priority: 0,
                    disabled: false,
                },
            )
            .unwrap();
        let first = store
            .list_records(&zone.id)
            .unwrap()
            .into_iter()
            .find(|r| r.content == "192.0.2.10")
            .unwrap();
        catalog.reload().unwrap();
        assert!(
            catalog
                .weighted_answer("www.example.com", RecordType::A)
                .is_none(),
            "no weights: served whole by the zone"
        );
        store
            .set_record_weight(&first.id, 1, &crate::store::any)
            .unwrap();
        store
            .set_record_weight(&second.id, 1, &crate::store::any)
            .unwrap();
        store
            .set_health_check(
                &crate::model::HealthCheck {
                    record_id: first.id.clone(),
                    kind: "tcp".to_string(),
                    port: 1,
                    path: String::new(),
                    host: String::new(),
                    interval_secs: 30,
                },
                &crate::store::any,
            )
            .unwrap();
        catalog.reload().unwrap();
        let drawn: BTreeSet<String> = (0..200)
            .map(|_| {
                catalog
                    .weighted_answer("www.example.com", RecordType::A)
                    .unwrap()
                    .data
                    .to_string()
            })
            .collect();
        assert_eq!(drawn.len(), 2, "{drawn:?}");

        // A record that is down is not drawn.
        catalog
            .set_unhealthy([first.id.clone()].into_iter().collect())
            .unwrap();
        for _ in 0..50 {
            let answer = catalog
                .weighted_answer("www.example.com", RecordType::A)
                .unwrap();
            assert_eq!(answer.data.to_string(), "192.0.2.11");
        }

        // Under an alias, with the alias's name.
        store
            .set_zone_aliases(&zone.id, &["Example.NET.".to_string()], &crate::store::any)
            .unwrap();
        catalog.reload().unwrap();
        let answer = catalog
            .weighted_answer("www.example.net", RecordType::A)
            .unwrap();
        assert_eq!(answer.data.to_string(), "192.0.2.11");
        assert!(catalog.contains(&LowerName::from(
            Name::from_ascii("www.example.net.").unwrap()
        )));
    }

    /// An ALIAS to a hosted name is answered from memory: with what that name
    /// itself serves, and without reading the database.
    #[test]
    fn alias_targets_are_kept_in_memory() {
        let catalog = catalog();
        let store = catalog.store();
        let zone = store.find_zone_by_name("example.com").unwrap().unwrap();
        let input = |name: &str, rtype: &str, content: &str| RecordInput {
            name: name.to_string(),
            rtype: rtype.to_string(),
            content: content.to_string(),
            ttl: 300,
            priority: 0,
            disabled: false,
        };
        store
            .upsert_record(&zone.id, &input("shop", "ALIAS", "WWW.example.com"))
            .unwrap();
        let second = store
            .upsert_record(&zone.id, &input("www", "A", "192.0.2.11"))
            .unwrap();
        store
            .set_health_check(
                &crate::model::HealthCheck {
                    record_id: second.id.clone(),
                    kind: "tcp".to_string(),
                    port: 1,
                    path: String::new(),
                    host: String::new(),
                    interval_secs: 30,
                },
                &crate::store::any,
            )
            .unwrap();
        catalog.reload().unwrap();
        let target = catalog.alias("shop.example.com").unwrap().target;
        let addresses = |rtype| -> Vec<String> {
            let mut found: Vec<String> = catalog
                .alias_target_records(&target, rtype)
                .unwrap()
                .iter()
                .map(|r| r.data.to_string())
                .collect();
            found.sort();
            found
        };
        assert_eq!(addresses(RecordType::A), ["192.0.2.10", "192.0.2.11"]);

        let rename = |from: &str, to: &str| {
            store
                .with_conn(|c| Ok(c.execute(&format!("ALTER TABLE {from} RENAME TO {to}"), [])?))
                .unwrap()
        };
        rename("records", "records_away");
        assert_eq!(addresses(RecordType::A), ["192.0.2.10", "192.0.2.11"]);
        assert!(addresses(RecordType::AAAA).is_empty());
        rename("records_away", "records");

        // An address that is down is left out here as it is at the target.
        catalog.set_unhealthy([second.id].into()).unwrap();
        assert_eq!(addresses(RecordType::A), ["192.0.2.10"]);

        // A target without an address, and one in a zone of its own.
        store
            .upsert_record(&zone.id, &input("none", "ALIAS", "missing.example.com"))
            .unwrap();
        store
            .upsert_record(&zone.id, &input("deep", "ALIAS", "a.sub.example.com"))
            .unwrap();
        store
            .upsert_record(&zone.id, &input("a.sub", "A", "192.0.2.66"))
            .unwrap();
        let sub = store
            .create_zone(&ZoneInput {
                name: "sub.example.com".to_string(),
                ..Default::default()
            })
            .unwrap();
        store
            .upsert_record(&sub.id, &input("a", "A", "192.0.2.77"))
            .unwrap();
        catalog.reload().unwrap();
        assert!(catalog
            .alias_target_records("missing.example.com.", RecordType::A)
            .unwrap()
            .is_empty());
        let deep = catalog
            .alias_target_records("a.sub.example.com.", RecordType::A)
            .unwrap();
        assert_eq!(deep.len(), 1);
        assert_eq!(deep[0].data.to_string(), "192.0.2.77");
    }

    /// Health results a failed reload could not apply are not remembered as
    /// applied: the same results are tried again.
    #[test]
    fn unhealthy_records_are_retried_after_a_failed_reload() {
        let catalog = catalog();
        let rename = |from: &str, to: &str| {
            catalog
                .store()
                .with_conn(|c| Ok(c.execute(&format!("ALTER TABLE {from} RENAME TO {to}"), [])?))
                .unwrap()
        };
        let down = std::collections::HashSet::from(["record-1".to_string()]);
        rename("zones", "zones_away");
        assert!(catalog.set_unhealthy(down.clone()).is_err());
        assert!(catalog.unhealthy().is_empty());
        rename("zones_away", "zones");
        catalog.set_unhealthy(down.clone()).unwrap();
        assert_eq!(*catalog.unhealthy(), down);
    }

    /// DNSSEC settings swap live; only turning signing on or off, or a new
    /// signature validity, asks for a re-sign.
    #[test]
    fn dnssec_settings_swap_live() {
        let catalog = catalog();
        let mut new = AuthoritativeSettings::clone(&catalog.settings());
        assert!(!catalog.update_dnssec_settings(&new), "nothing changed");

        new.dnssec_maintenance_secs += 60;
        new.dnssec_rollover_days += 1;
        assert!(
            !catalog.update_dnssec_settings(&new),
            "timing needs no re-sign"
        );
        assert_eq!(
            catalog.settings().dnssec_maintenance_secs,
            new.dnssec_maintenance_secs
        );
        assert_eq!(
            catalog.settings().dnssec_rollover_days,
            new.dnssec_rollover_days
        );

        new.dnssec_sig_validity_days += 1;
        assert!(catalog.update_dnssec_settings(&new), "validity re-signs");
        new.dnssec_enabled = !new.dnssec_enabled;
        assert!(catalog.update_dnssec_settings(&new), "on/off re-signs");
        assert_eq!(catalog.settings().dnssec_enabled, new.dnssec_enabled);
    }

    /// Every change to a primary zone's serial, however it was made, is
    /// reported once, so the zone's secondaries are sent a NOTIFY.
    #[test]
    fn serial_changes_are_reported_for_notify() {
        let catalog = catalog();
        catalog.reload().unwrap();
        assert!(
            catalog.take_changed_zones().is_empty(),
            "nothing changed yet"
        );

        let zone = catalog
            .store()
            .find_zone_by_name("example.com")
            .unwrap()
            .unwrap();
        catalog
            .store()
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: "mail".to_string(),
                    rtype: "A".to_string(),
                    content: "192.0.2.25".to_string(),
                    ttl: 300,
                    priority: 0,
                    disabled: false,
                },
            )
            .unwrap();
        catalog.reload().unwrap();
        assert_eq!(
            catalog.take_changed_zones(),
            vec!["example.com".to_string()]
        );
        catalog.reload().unwrap();
        assert!(catalog.take_changed_zones().is_empty());
    }

    /// Signing keeps the stored serial (hickory's own bump is undone), and
    /// signatures start an hour back so validators with a slow clock accept
    /// them at once.
    #[tokio::test]
    async fn signed_zones_keep_their_serial_and_backdate_inception() {
        let store = ZoneStore::open(":memory:").unwrap();
        let zone = store
            .create_zone(&ZoneInput {
                name: "signed.example".to_string(),
                ..Default::default()
            })
            .unwrap();
        let catalog = AuthorityCatalog::new(
            store,
            AuthoritativeSettings {
                dnssec_enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        catalog.sign_zone(&zone.id).unwrap();
        assert!(
            catalog.take_changed_zones().is_empty(),
            "signing changes no serial"
        );

        let (soa, records) = catalog.transfer_records("signed.example").unwrap().unwrap();
        let RData::SOA(soa) = &soa.data else {
            panic!("not an SOA")
        };
        assert_eq!(soa.serial, zone.serial);
        let now = Utc::now().timestamp() as u32;
        let inceptions: Vec<u32> = records
            .iter()
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(sig)) => Some(sig.input().sig_inception.get()),
                _ => None,
            })
            .collect();
        assert!(!inceptions.is_empty());
        for inception in inceptions {
            let behind = now - inception;
            assert!((3590..=3700).contains(&behind), "inception {behind}s back");
        }
    }

    /// A stored SOA row (zones imported before such rows were refused)
    /// must not join the SOA the zone serves: the SOA set holds one and
    /// keeps the higher serial, so it could replace the real one.
    #[test]
    fn a_stored_soa_row_is_not_served() {
        let store = ZoneStore::open(":memory:").unwrap();
        let zone = store
            .create_zone(&ZoneInput {
                name: "legacy.test".into(),
                ..Default::default()
            })
            .unwrap();
        let stored = DbRecord {
            id: "legacy-soa".into(),
            zone_id: zone.id.clone(),
            name: "legacy.test".into(),
            rtype: "SOA".into(),
            content: "ns.other. admin.other. 4000000000 1 1 1 1".into(),
            ttl: 300,
            priority: 0,
            disabled: false,
            last_modified_at: String::new(),
            last_used_at: None,
        };
        let map = zone_rrsets(&zone, std::slice::from_ref(&stored)).unwrap();
        let soa: Vec<_> = map
            .values()
            .filter(|set| set.record_type() == RecordType::SOA)
            .flat_map(|set| set.records_without_rrsigs())
            .collect();
        assert_eq!(soa.len(), 1);
        match &soa[0].data {
            RData::SOA(rdata) => assert_eq!(rdata.serial, zone.serial),
            other => panic!("not an SOA: {other:?}"),
        }
        assert!(delta_record(&stored).is_none(), "nor carried in an IXFR");
    }

    /// A signed zone is signed again only when something it is made from
    /// changed, or its signatures have aged past a quarter of their life.
    #[test]
    fn signed_zones_are_reused_until_they_change_or_age() {
        let store = ZoneStore::open(":memory:").unwrap();
        let settings = AuthoritativeSettings {
            dnssec_enabled: true,
            ..AuthoritativeSettings::default()
        };
        let catalog = AuthorityCatalog::new(store, settings.clone()).unwrap();
        let zone = catalog
            .store()
            .create_zone(&ZoneInput {
                name: "signed.test".into(),
                ..Default::default()
            })
            .unwrap();
        catalog.sign_zone(&zone.id).unwrap();
        let signed_at =
            |catalog: &AuthorityCatalog| catalog.signed_zones.lock().unwrap()[&zone.id].signed_at;
        let first = signed_at(&catalog);
        catalog.reload().unwrap();
        assert_eq!(signed_at(&catalog), first, "nothing changed: reused");

        catalog
            .store()
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: "www".into(),
                    rtype: "A".into(),
                    content: "192.0.2.1".into(),
                    ttl: 300,
                    priority: 0,
                    disabled: false,
                },
            )
            .unwrap();
        catalog.reload().unwrap();
        let edited = signed_at(&catalog);
        assert_ne!(edited, first, "a record changed: signed again");

        // Signatures past a quarter of their validity are renewed.
        let quarter = sig_duration(&settings) / SIGNED_REUSE_DIVISOR;
        catalog
            .signed_zones
            .lock()
            .unwrap()
            .get_mut(&zone.id)
            .unwrap()
            .signed_at = std::time::Instant::now()
            .checked_sub(quarter + Duration::from_secs(1))
            .unwrap();
        catalog.reload().unwrap();
        assert!(signed_at(&catalog).elapsed() < Duration::from_secs(60));

        // Unsigned: nothing kept.
        catalog.unsign_zone(&zone.id, &crate::store::any).unwrap();
        assert!(catalog.signed_zones.lock().unwrap().is_empty());
    }

    /// The catalog zone changing while the task that sends its NOTIFYs is busy
    /// with an earlier one still wakes that task afterwards.
    #[tokio::test]
    async fn a_catalog_zone_change_waits_for_a_busy_listener() {
        let store = ZoneStore::open(":memory:").unwrap();
        let settings = AuthoritativeSettings {
            catalog_zone: "catalog.test".to_string(),
            ..Default::default()
        };
        let catalog = AuthorityCatalog::new(store.clone(), settings).unwrap();
        let changed = catalog.catalog_zone_changed();
        // Leave no wake-up behind from the first build.
        let _ = tokio::time::timeout(Duration::from_millis(10), changed.notified()).await;

        // Nobody is listening at this moment.
        store
            .create_zone(&ZoneInput {
                name: "member.test".to_string(),
                ..Default::default()
            })
            .unwrap();
        catalog.reload().unwrap();
        tokio::time::timeout(Duration::from_secs(5), changed.notified())
            .await
            .expect("the change is still there to be sent");
    }

    #[test]
    fn builds_catalog_with_zones() {
        let catalog = catalog();
        let lower: LowerName = "example.com.".parse().unwrap();
        assert!(catalog.contains(&lower));
        assert!(!catalog.contains(&"other.com.".parse().unwrap()));
    }

    #[test]
    fn failed_split_horizon_read_keeps_the_serving_catalog() {
        let catalog = catalog();
        let store = catalog.store();
        let zone = store.find_zone_by_name("example.com").unwrap().unwrap();
        store
            .set_zone_enabled(&zone.id, false, &crate::store::any)
            .unwrap();
        let rename = |from: &str, to: &str| {
            store
                .with_conn(|db| {
                    db.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))?;
                    Ok(())
                })
                .unwrap();
        };
        let previous = catalog.transfer_sets.load_full();
        let previous_index = catalog.split_horizon();
        rename("split_horizon_entries", "unavailable_entries");
        let lower: LowerName = "example.com.".parse().unwrap();
        assert!(catalog.reload().is_err());
        assert!(catalog.contains(&lower));
        // Unsigned transfers read committed rows directly. Check the live
        // indexes here, including the cached signed transfer sets.
        assert!(Arc::ptr_eq(&previous, &catalog.transfer_sets.load_full()));
        assert!(Arc::ptr_eq(&previous_index, &catalog.split_horizon()));
        rename("unavailable_entries", "split_horizon_entries");
        catalog.reload().unwrap();
        assert!(!catalog.contains(&lower));
    }

    #[test]
    fn reload_keeps_catalog_valid() {
        let catalog = catalog();
        catalog.reload().unwrap();
        let lower: LowerName = "example.com.".parse().unwrap();
        assert!(catalog.contains(&lower));
    }

    #[test]
    fn disabled_zone_is_removed_from_serving_catalog_and_transfers() {
        let catalog = catalog();
        let zone = catalog
            .store()
            .find_zone_by_name("example.com")
            .unwrap()
            .unwrap();
        let lower: LowerName = "example.com.".parse().unwrap();
        assert!(catalog.contains(&lower));
        assert!(catalog.transfer_records("example.com").unwrap().is_some());

        assert!(catalog
            .store()
            .set_zone_enabled(&zone.id, false, &crate::store::any)
            .unwrap()
            .is_some());
        catalog.reload().unwrap();

        assert!(!catalog.contains(&lower));
        assert!(catalog.alias("example.com").is_none());
        assert!(catalog.transfer_records("example.com").unwrap().is_none());
        assert!(catalog
            .local_records("www.example.com", RecordType::A)
            .unwrap()
            .is_empty());

        assert!(catalog
            .store()
            .set_zone_enabled(&zone.id, true, &crate::store::any)
            .unwrap()
            .is_some());
        catalog.reload().unwrap();
        assert!(catalog.contains(&lower));
        assert!(catalog.transfer_records("example.com").unwrap().is_some());
    }
}
