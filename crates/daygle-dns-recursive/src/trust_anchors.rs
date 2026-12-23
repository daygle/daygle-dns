//! Automated updates of the root DNSSEC trust anchors (RFC 5011).
//!
//! The validator starts from the root key-signing keys built into Hickory.
//! When the root zone rolls its KSK, the new key is published in the root
//! DNSKEY RRset, signed by the old one, long before it is used; the old key
//! is then published with the REVOKE bit and dropped. RFC 5011 lets a
//! resolver follow that on its own:
//!
//! - a new KSK in a DNSKEY RRset signed by a trusted key is held as
//!   *AddPend* for the add hold-down (30 days), then trusted (*Valid*);
//! - a trusted key that is no longer published is *Missing* and stays
//!   trusted (it may come back);
//! - a key published with the REVOKE bit and signing the RRset itself is
//!   *Revoked*: no longer trusted, and forgotten after the remove hold-down.
//!
//! The state is kept in a JSON file next to the database, so a restart does
//! not restart the hold-downs. The trusted keys are published process-wide
//! ([`root_trust_anchors`]) and every resolver build uses them; when they
//! change, [`TrustAnchorManager::changed`] wakes whoever rebuilds the
//! resolvers.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use daygle_dns_core::config::{IpVersions, RecursiveSettings};
use hickory_proto::dnssec::rdata::{DNSSECRData, DNSKEY, RRSIG};
use hickory_proto::dnssec::{Algorithm, PublicKey, PublicKeyBuf, TrustAnchors, Verifier};
use hickory_proto::op::{Edns, Message, MessageType, Query};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// How long a new key is watched before it is trusted (RFC 5011 section
/// 2.4.1: 30 days, or the DNSKEY TTL if longer - the root's is 2 days).
pub const ADD_HOLD_DOWN: i64 = 30 * 86400;
/// How long a revoked key is remembered before it is forgotten (RFC 5011
/// section 2.4.2).
pub const REMOVE_HOLD_DOWN: i64 = 30 * 86400;
/// Bounds of the active refresh interval (RFC 5011 section 2.3).
const MIN_REFRESH: i64 = 3600;
const MAX_REFRESH: i64 = 15 * 86400;
/// The wait after a failed refresh (RFC 5011 section 2.3 retry time, at its
/// lower bound).
const RETRY_AFTER: i64 = 3600;
/// The wait for one root server's answer.
const SERVER_TIMEOUT: Duration = Duration::from_secs(5);
/// Root servers asked per refresh before it counts as failed.
const SERVERS_PER_REFRESH: usize = 4;
/// How long refreshes may keep failing before an alert: a server that
/// cannot check the root keys for weeks misses a new key's hold-down and
/// stops validating anything once the root switches to it.
pub const STALE_AFTER: i64 = 7 * 86400;
/// The alert key for refreshes that keep failing.
const STALE_ALERT: &str = "dnssec:root-trust-anchors-stale";
/// The alert key for having no trusted root key left.
const NO_TRUSTED_KEY_ALERT: &str = "dnssec:root-trust-anchors-none";

/// Where a key stands (RFC 5011 section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    /// Seen in a validated DNSKEY RRset, waiting out the add hold-down.
    AddPend,
    /// Trusted.
    Valid,
    /// Trusted, but no longer published.
    Missing,
    /// Revoked by its own signature: not trusted.
    Revoked,
}

impl KeyState {
    fn trusted(self) -> bool {
        matches!(self, KeyState::Valid | KeyState::Missing)
    }
}

/// One root key-signing key and its state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedKey {
    /// DNSSEC algorithm number.
    pub algorithm: u8,
    /// The public key (DNSKEY public key field), base64.
    pub public_key: String,
    /// The key tag as published without the REVOKE bit.
    pub key_tag: u16,
    pub state: KeyState,
    /// When the key entered its current state (Unix seconds).
    pub since: i64,
    /// For a pending key: the trusted keys (base64 public keys) that
    /// authenticated the RRset when its hold-down started. Should they all
    /// be revoked before it ends, the hold-down starts over (RFC 5011
    /// section 2.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<String>,
}

impl ManagedKey {
    fn new(public: &PublicKeyBuf, state: KeyState, now: i64) -> Self {
        let dnskey = DNSKEY::new(true, true, false, public.clone());
        Self {
            algorithm: u8::from(public.algorithm()),
            public_key: data_encoding::BASE64.encode(public.public_bytes()),
            key_tag: dnskey.calculate_key_tag().unwrap_or_default(),
            state,
            since: now,
            signers: Vec::new(),
        }
    }

    fn public(&self) -> Option<PublicKeyBuf> {
        let bytes = data_encoding::BASE64
            .decode(self.public_key.as_bytes())
            .ok()?;
        Some(PublicKeyBuf::new(bytes, Algorithm::from_u8(self.algorithm)))
    }

    fn is(&self, key: &DNSKEY) -> bool {
        self.algorithm == u8::from(key.algorithm())
            && self.public_key == data_encoding::BASE64.encode(key.public_key().public_bytes())
    }
}

/// The managed keys and the refresh history, as saved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorState {
    pub keys: Vec<ManagedKey>,
    /// The last refresh that validated the root DNSKEY RRset.
    #[serde(default)]
    pub last_refresh: Option<i64>,
    /// Why the last refresh failed, cleared by a successful one.
    #[serde(default)]
    pub last_error: Option<String>,
    /// The first failed refresh since the last successful one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_since: Option<i64>,
}

/// A change a refresh made, for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChange {
    pub key_tag: u16,
    pub from: Option<KeyState>,
    /// `None`: the key was forgotten.
    pub to: Option<KeyState>,
}

impl AnchorState {
    /// The state before any refresh: the built-in root keys, trusted.
    pub fn seeded(now: i64) -> Self {
        let builtin = TrustAnchors::default();
        Self {
            keys: (0..builtin.len())
                .filter_map(|i| builtin.get(i))
                .map(|k| ManagedKey::new(k, KeyState::Valid, now))
                .collect(),
            last_refresh: None,
            last_error: None,
            failing_since: None,
        }
    }

    /// The keys the validator may start from.
    pub fn trusted(&self) -> TrustAnchors {
        let mut anchors = TrustAnchors::empty();
        for key in self.keys.iter().filter(|k| k.state.trusted()) {
            if let Some(public) = key.public() {
                anchors.insert(&public);
            }
        }
        anchors
    }

    fn trusted_set(&self) -> Vec<(u8, String)> {
        let mut set: Vec<(u8, String)> = self
            .keys
            .iter()
            .filter(|k| k.state.trusted())
            .map(|k| (k.algorithm, k.public_key.clone()))
            .collect();
        set.sort();
        set
    }

    /// Apply one fetched root DNSKEY response (its DNSKEY and RRSIG
    /// records) at `now`, and return what changed. A trusted key's
    /// self-signed revocation is applied on its own; everything else needs
    /// the RRset signed by a trusted key that is not revoked, or nothing
    /// changes.
    pub fn observe(&mut self, records: &[Record], now: i64) -> Result<Vec<KeyChange>, String> {
        let root = Name::root();
        let dnskey_records: Vec<&Record> = records
            .iter()
            .filter(|r| r.name == root && r.record_type() == RecordType::DNSKEY)
            .collect();
        let dnskeys: Vec<&DNSKEY> = dnskey_records
            .iter()
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::DNSKEY(key)) if key.zone_key() => Some(key),
                _ => None,
            })
            .collect();
        if dnskeys.is_empty() {
            return Err("the answer has no root DNSKEY records".to_string());
        }
        let signatures: Vec<&RRSIG> = records
            .iter()
            .filter(|r| r.name == root)
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(sig))
                    if sig.input().type_covered == RecordType::DNSKEY =>
                {
                    Some(sig)
                }
                _ => None,
            })
            .collect();

        let mut changes = Vec::new();
        let set = |key: &mut ManagedKey, to: KeyState, changes: &mut Vec<KeyChange>| {
            if key.state != to {
                changes.push(KeyChange {
                    key_tag: key.key_tag,
                    from: Some(key.state),
                    to: Some(to),
                });
                key.state = to;
                key.since = now;
            }
        };

        // Revocations (section 2.1): a known key published with the REVOKE
        // bit that signs the RRset itself. That signature proves its own
        // revocation and nothing else. An unknown revoked key is nothing to
        // us.
        for dnskey in dnskeys
            .iter()
            .filter(|k| k.secure_entry_point() && k.revoke())
        {
            let Some(i) = self.keys.iter().position(|k| k.is(dnskey)) else {
                continue;
            };
            if signed_by(&dnskey_records, &signatures, &[dnskey], now) {
                set(&mut self.keys[i], KeyState::Revoked, &mut changes);
            }
        }

        // Section 2.2: anything else needs the RRset signed by a trust
        // anchor that is not revoking itself.
        let authenticators: Vec<&DNSKEY> = dnskeys
            .iter()
            .copied()
            .filter(|key| !key.revoke())
            .filter(|key| self.keys.iter().any(|k| k.state.trusted() && k.is(key)))
            .filter(|key| signed_by(&dnskey_records, &signatures, &[key], now))
            .collect();
        if authenticators.is_empty() {
            if changes.is_empty() {
                return Err("the root DNSKEY RRset is not signed by a trusted key".to_string());
            }
            self.last_error = Some(
                "the root DNSKEY RRset is signed only by keys revoking themselves; \
                 only their revocations were applied"
                    .to_string(),
            );
            self.failing_since.get_or_insert(now);
            return Ok(changes);
        }
        let signers: Vec<String> = authenticators
            .iter()
            .map(|k| data_encoding::BASE64.encode(k.public_key().public_bytes()))
            .collect();

        // Section 2.2: a pending key whose original signers have all been
        // revoked (or forgotten) restarts its hold-down under the keys that
        // vouch for it now.
        let revoked = |keys: &[ManagedKey], public: &String| {
            keys.iter()
                .find(|k| &k.public_key == public)
                .is_none_or(|k| k.state == KeyState::Revoked)
        };
        let restart: Vec<usize> = (0..self.keys.len())
            .filter(|&i| {
                let key = &self.keys[i];
                key.state == KeyState::AddPend
                    && !key.signers.is_empty()
                    && key.signers.iter().all(|s| revoked(&self.keys, s))
            })
            .collect();
        for i in restart {
            let key = &mut self.keys[i];
            key.since = now;
            key.signers = signers.clone();
            changes.push(KeyChange {
                key_tag: key.key_tag,
                from: Some(KeyState::AddPend),
                to: Some(KeyState::AddPend),
            });
        }

        // Published key-signing keys.
        for dnskey in dnskeys
            .iter()
            .filter(|k| k.secure_entry_point() && !k.revoke())
        {
            match self.keys.iter().position(|k| k.is(dnskey)) {
                None => {
                    let mut key = ManagedKey::new(dnskey.public_key(), KeyState::AddPend, now);
                    key.signers = signers.clone();
                    changes.push(KeyChange {
                        key_tag: key.key_tag,
                        from: None,
                        to: Some(KeyState::AddPend),
                    });
                    self.keys.push(key);
                }
                Some(i) => {
                    let key = &mut self.keys[i];
                    match key.state {
                        KeyState::AddPend if now - key.since >= ADD_HOLD_DOWN => {
                            set(key, KeyState::Valid, &mut changes);
                            key.signers.clear();
                        }
                        KeyState::Missing => set(key, KeyState::Valid, &mut changes),
                        _ => {}
                    }
                }
            }
        }

        // Known keys that are no longer published, and revoked keys whose
        // remove hold-down is over.
        let published =
            |key: &ManagedKey| dnskeys.iter().any(|k| k.secure_entry_point() && key.is(k));
        let mut kept = Vec::with_capacity(self.keys.len());
        for mut key in std::mem::take(&mut self.keys) {
            let forget = match key.state {
                // Section 4: a pending key that disappears is forgotten.
                KeyState::AddPend => !published(&key),
                KeyState::Revoked => now - key.since >= REMOVE_HOLD_DOWN,
                KeyState::Valid => {
                    if !published(&key) {
                        set(&mut key, KeyState::Missing, &mut changes);
                    }
                    false
                }
                KeyState::Missing => false,
            };
            if forget {
                changes.push(KeyChange {
                    key_tag: key.key_tag,
                    from: Some(key.state),
                    to: None,
                });
            } else {
                kept.push(key);
            }
        }
        self.keys = kept;
        self.last_refresh = Some(now);
        self.last_error = None;
        self.failing_since = None;
        Ok(changes)
    }
}

/// Whether one of `signatures`, valid at `now`, is by one of `keys` over
/// `rrset`.
fn signed_by(rrset: &[&Record], signatures: &[&RRSIG], keys: &[&DNSKEY], now: i64) -> bool {
    // RRSIG times are 32-bit serial numbers (RFC 4034 section 3.1.5).
    let now = now as u32;
    signatures.iter().any(|sig| {
        let input = sig.input();
        if (now.wrapping_sub(input.sig_inception.get()) as i32) < 0
            || (input.sig_expiration.get().wrapping_sub(now) as i32) < 0
        {
            return false;
        }
        keys.iter().any(|key| {
            key.algorithm() == input.algorithm
                && key.calculate_key_tag().ok() == Some(input.key_tag)
                && key
                    .verify_rrsig(&Name::root(), DNSClass::IN, sig, rrset.iter().copied())
                    .is_ok()
        })
    })
}

/// The next refresh after a successful one (RFC 5011 section 2.3): half the
/// DNSKEY RRset's original TTL or half the time to its signatures' expiry,
/// whichever is shorter, between an hour and 15 days.
fn refresh_interval(records: &[Record], now: i64) -> i64 {
    let mut interval = MAX_REFRESH;
    for record in records {
        if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &record.data {
            let input = sig.input();
            if input.type_covered != RecordType::DNSKEY {
                continue;
            }
            interval = interval.min(i64::from(input.original_ttl) / 2);
            let left = i64::from(input.sig_expiration.get().wrapping_sub(now as u32) as i32);
            if left > 0 {
                interval = interval.min(left / 2);
            }
        }
    }
    interval.clamp(MIN_REFRESH, MAX_REFRESH)
}

/// The trusted root keys every resolver build validates from: `None` while
/// updates are off (the built-in keys).
static ANCHORS: ArcSwapOption<TrustAnchors> = ArcSwapOption::const_empty();
static GENERATION: AtomicU64 = AtomicU64::new(0);
static MANAGER: OnceLock<Arc<TrustAnchorManager>> = OnceLock::new();

/// The root trust anchors for a resolver being built: `None` for Hickory's
/// built-in keys.
pub fn root_trust_anchors() -> Option<Arc<TrustAnchors>> {
    ANCHORS.load_full()
}

/// Bumped whenever [`root_trust_anchors`] changes.
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

/// The process's manager, once [`TrustAnchorManager::install`] ran.
pub fn manager() -> Option<Arc<TrustAnchorManager>> {
    MANAGER.get().cloned()
}

/// What a refresh needs from the settings.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeSettings {
    enabled: bool,
    servers: Vec<SocketAddr>,
}

impl ProbeSettings {
    fn from(settings: &RecursiveSettings) -> Self {
        let port = settings.test_outbound_port.unwrap_or(53);
        let versions: IpVersions = settings.outbound_ip_versions;
        let hints: Vec<IpAddr> = if settings.root_hints.is_empty() {
            crate::recursor::ROOT_HINTS
                .iter()
                .filter_map(|h| h.parse().ok())
                .collect()
        } else {
            settings
                .root_hints
                .iter()
                .filter_map(|h| h.trim().parse().ok())
                .collect()
        };
        Self {
            // Tests point the resolver at a fake, unsigned hierarchy on
            // loopback (`test_outbound_port`): there is no root key to
            // follow, and a refresh would only add queries the tests count.
            enabled: settings.enabled
                && settings.dnssec_validate
                && settings.trust_anchor_updates
                && settings.test_outbound_port.is_none(),
            servers: hints
                .into_iter()
                .filter(|ip| versions.allows(*ip))
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
        }
    }
}

/// One managed key, for the API.
#[derive(Debug, Clone, Serialize)]
pub struct KeyStatus {
    pub key_tag: u16,
    pub algorithm: u8,
    pub state: KeyState,
    pub trusted: bool,
    /// When the key entered its state (RFC 3339).
    pub since: String,
    /// For a pending key: when it becomes trusted, if still published.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_from: Option<String>,
    /// For a revoked key: when it is forgotten.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forgotten_at: Option<String>,
}

/// The trust anchors' state, for the API.
#[derive(Debug, Clone, Serialize)]
pub struct TrustAnchorStatus {
    /// Whether RFC 5011 updates run (`recursive.trust_anchor_updates`, with
    /// DNSSEC validation on). Off, the built-in keys are used.
    pub enabled: bool,
    pub keys: Vec<KeyStatus>,
    pub last_refresh: Option<String>,
    pub last_error: Option<String>,
    /// The first failed refresh since the last successful one (RFC 3339).
    pub failing_since: Option<String>,
    pub next_refresh: Option<String>,
}

fn rfc3339(secs: i64) -> String {
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Keeps the root trust anchors current: loads and saves their state,
/// refreshes it from the root servers, and publishes the trusted keys.
pub struct TrustAnchorManager {
    path: Option<PathBuf>,
    state: parking_lot::Mutex<AnchorState>,
    settings: parking_lot::Mutex<ProbeSettings>,
    /// Unix seconds of the next refresh.
    next_refresh: AtomicU64,
    wake: tokio::sync::Notify,
    changed: tokio::sync::Notify,
    /// Set while a [`Self::run_forever`] loop runs, so a second server in
    /// the same process (tests) does not start another.
    running: std::sync::atomic::AtomicBool,
}

impl TrustAnchorManager {
    /// Load the saved state from `path` (or start from the built-in keys),
    /// publish the trusted keys and make this the process's manager. Call
    /// it before the first resolver is built. A second call returns the
    /// first manager, with `settings` applied.
    pub fn install(path: Option<PathBuf>, settings: &RecursiveSettings) -> Arc<Self> {
        let manager = MANAGER.get_or_init(|| {
            let state = path
                .as_deref()
                .and_then(|p| match std::fs::read(p) {
                    Ok(bytes) => match serde_json::from_slice::<AnchorState>(&bytes) {
                        Ok(state) if !state.keys.is_empty() => Some(state),
                        Ok(_) => None,
                        Err(e) => {
                            warn!(file = %p.display(), "cannot read the trust anchor state, starting from the built-in keys: {e}");
                            None
                        }
                    },
                    Err(_) => None,
                })
                .unwrap_or_else(|| AnchorState::seeded(unix_now()));
            Arc::new(Self {
                path,
                state: parking_lot::Mutex::new(state),
                settings: parking_lot::Mutex::new(ProbeSettings::from(settings)),
                next_refresh: AtomicU64::new(0),
                wake: tokio::sync::Notify::new(),
                changed: tokio::sync::Notify::new(),
                running: std::sync::atomic::AtomicBool::new(false),
            })
        });
        manager.apply(settings);
        manager.publish();
        manager.clone()
    }

    /// Take new settings (a reload). Turning updates on or off republishes
    /// the anchors and wakes the refresh loop. It does not signal
    /// [`Self::changed`]: the settings that do this are recursive settings,
    /// whose change rebuilds the resolver anyway (after this call).
    pub fn apply(&self, settings: &RecursiveSettings) {
        let new = ProbeSettings::from(settings);
        let mut current = self.settings.lock();
        if *current != new {
            *current = new;
            drop(current);
            self.publish();
            self.wake.notify_one();
        }
    }

    /// Refresh now instead of at the next scheduled time.
    pub fn refresh_now(&self) {
        self.next_refresh.store(0, Ordering::Release);
        self.wake.notify_one();
    }

    /// Wait until the published anchors change.
    pub async fn changed(&self) {
        self.changed.notified().await
    }

    pub fn status(&self) -> TrustAnchorStatus {
        let enabled = self.settings.lock().enabled;
        let state = self.state.lock().clone();
        let next = self.next_refresh.load(Ordering::Acquire);
        TrustAnchorStatus {
            enabled,
            keys: state
                .keys
                .iter()
                .map(|k| KeyStatus {
                    key_tag: k.key_tag,
                    algorithm: k.algorithm,
                    state: k.state,
                    trusted: k.state.trusted(),
                    since: rfc3339(k.since),
                    trusted_from: (k.state == KeyState::AddPend)
                        .then(|| rfc3339(k.since + ADD_HOLD_DOWN)),
                    forgotten_at: (k.state == KeyState::Revoked)
                        .then(|| rfc3339(k.since + REMOVE_HOLD_DOWN)),
                })
                .collect(),
            last_refresh: state.last_refresh.map(rfc3339),
            last_error: state.last_error,
            failing_since: state.failing_since.map(rfc3339),
            next_refresh: (enabled && next > 0).then(|| rfc3339(next as i64)),
        }
    }

    /// Publish the trusted keys (or the built-in ones, updates off).
    /// Returns whether they changed.
    fn publish(&self) -> bool {
        let anchors = if self.settings.lock().enabled {
            let state = self.state.lock();
            let trusted = state.trusted();
            if trusted.is_empty() {
                // Every key was revoked with no successor trusted: the
                // validator cannot start from nothing, so keep the built-in
                // keys and say so loudly.
                // The alert is raised by each refresh (see
                // `no_trusted_key_alert`), which runs once alert delivery is
                // installed; this can run at start-up, before it is.
                error!("no root trust anchor is trusted any more; using the built-in root keys");
                None
            } else {
                Some(Arc::new(trusted))
            }
        } else {
            None
        };
        let key = |a: &Option<Arc<TrustAnchors>>| -> Vec<(u8, Vec<u8>)> {
            let mut keys: Vec<(u8, Vec<u8>)> = a
                .as_ref()
                .map(|a| {
                    (0..a.len())
                        .filter_map(|i| a.get(i))
                        .map(|k| (u8::from(k.algorithm()), k.public_bytes().to_vec()))
                        .collect()
                })
                .unwrap_or_default();
            keys.sort();
            keys
        };
        let current = ANCHORS.load_full();
        if key(&current) == key(&anchors) && current.is_some() == anchors.is_some() {
            return false;
        }
        ANCHORS.store(anchors);
        GENERATION.fetch_add(1, Ordering::AcqRel);
        true
    }

    fn save(&self) {
        let Some(path) = &self.path else { return };
        let json = match serde_json::to_vec_pretty(&*self.state.lock()) {
            Ok(json) => json,
            Err(e) => return warn!("cannot encode the trust anchor state: {e}"),
        };
        if let Err(e) = daygle_dns_core::atomic_file::replace(path, &json) {
            warn!(file = %path.display(), "cannot save the trust anchor state: {e}");
        }
    }

    /// One refresh: fetch the root DNSKEY RRset and apply it. Returns the
    /// seconds until the next one.
    async fn refresh(&self) -> i64 {
        let servers = self.settings.lock().servers.clone();
        let now = unix_now();
        let fetched = fetch_root_dnskeys(&servers).await;
        let outcome = fetched.and_then(|records| {
            let mut state = self.state.lock();
            let before = state.trusted_set();
            let changes = state.observe(&records, now)?;
            let trusted_changed = state.trusted_set() != before;
            Ok((changes, trusted_changed, refresh_interval(&records, now)))
        });
        let wait = match outcome {
            Ok((changes, trusted_changed, interval)) => {
                for change in &changes {
                    log_change(change);
                    if let Some((key, title, message)) = change_alert(change) {
                        daygle_dns_core::alerts::raise(
                            daygle_dns_core::alerts::AlertKind::Dnssec,
                            key,
                            title,
                            message,
                        );
                    }
                }
                if trusted_changed && self.publish() {
                    self.changed.notify_one();
                }
                self.save();
                debug!(next_in_secs = interval, "root trust anchors refreshed");
                interval
            }
            Err(e) => {
                let first = {
                    let mut state = self.state.lock();
                    let first = state.last_error.is_none();
                    state.last_error = Some(e.clone());
                    state.failing_since.get_or_insert(now);
                    first
                };
                if first {
                    warn!("cannot refresh the root trust anchors (RFC 5011): {e}");
                } else {
                    debug!("cannot refresh the root trust anchors (RFC 5011): {e}");
                }
                self.save();
                RETRY_AFTER
            }
        };
        if self.state.lock().trusted().is_empty() {
            let (title, message) = no_trusted_key_alert();
            daygle_dns_core::alerts::raise(
                daygle_dns_core::alerts::AlertKind::Dnssec,
                NO_TRUSTED_KEY_ALERT,
                title,
                message,
            );
        } else {
            daygle_dns_core::alerts::resolve(NO_TRUSTED_KEY_ALERT);
        }
        match stale_alert(&self.state.lock(), now) {
            Some((title, message)) => {
                daygle_dns_core::alerts::raise(
                    daygle_dns_core::alerts::AlertKind::Dnssec,
                    STALE_ALERT,
                    title,
                    message,
                );
            }
            None => daygle_dns_core::alerts::resolve(STALE_ALERT),
        }
        wait
    }

    /// Refresh while updates are on, until `shutdown`.
    pub async fn run_forever(self: Arc<Self>, shutdown: CancellationToken) {
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        self.refresh_loop(shutdown).await;
        self.running.store(false, Ordering::Release);
    }

    async fn refresh_loop(&self, shutdown: CancellationToken) {
        loop {
            let enabled = self.settings.lock().enabled;
            let wait = if enabled {
                let next = self.next_refresh.load(Ordering::Acquire) as i64;
                let now = unix_now();
                if next <= now {
                    let interval = self.refresh().await;
                    self.next_refresh
                        .store((unix_now() + interval) as u64, Ordering::Release);
                    Duration::from_secs(interval as u64)
                } else {
                    Duration::from_secs((next - now) as u64)
                }
            } else {
                Duration::from_secs(MAX_REFRESH as u64)
            };
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }
}

/// The alert for having no trusted root key left: title and message.
fn no_trusted_key_alert() -> (&'static str, &'static str) {
    (
        "No root DNSSEC key is trusted any more",
        "Every root key-signing key this server trusted has been revoked and no new one has \
         finished its hold-down, so validation fell back to the root keys built into this \
         release. Check the root keys under GET /api/trust-anchors.",
    )
}

/// The alert for refreshes that have kept failing for [`STALE_AFTER`]:
/// title and message.
fn stale_alert(state: &AnchorState, now: i64) -> Option<(String, String)> {
    let since = state.failing_since?;
    if now - since < STALE_AFTER {
        return None;
    }
    let days = (now - since) / 86400;
    let last = state
        .last_refresh
        .map(rfc3339)
        .unwrap_or_else(|| "never".to_string());
    Some((
        "The root DNSSEC keys cannot be checked".to_string(),
        format!(
            "Checking the root DNSKEY RRset (RFC 5011) has failed for {days} days; the last \
             successful check was {last}. The last error: {}. A server that cannot check misses \
             new root keys, and DNSSEC validation fails for every name once the root signs \
             with one. Make sure this server can reach the root servers over DNS (UDP and TCP \
             port 53).",
            state.last_error.as_deref().unwrap_or("unknown"),
        ),
    ))
}

/// The alert for a key change worth an operator's attention: key, title
/// and message.
fn change_alert(change: &KeyChange) -> Option<(String, String, String)> {
    let tag = change.key_tag;
    let key = |what: &str| format!("dnssec:root-key:{tag}:{what}");
    match (change.from, change.to) {
        (None, Some(KeyState::AddPend)) => Some((
            key("new"),
            format!("New root DNSSEC key {tag} published"),
            format!(
                "The root zone publishes a new key-signing key, {tag}. It is trusted \
                 automatically once it has been published for 30 days (RFC 5011); nothing \
                 needs doing unless you did not expect a root key rollover."
            ),
        )),
        (Some(KeyState::AddPend), Some(KeyState::AddPend)) => Some((
            key("restarted"),
            format!("Root DNSSEC key {tag}: hold-down restarted"),
            format!(
                "Every trusted key that vouched for the pending root key {tag} has been \
                 revoked, so its 30-day hold-down starts over (RFC 5011 section 2.2)."
            ),
        )),
        (_, Some(KeyState::Revoked)) => Some((
            key("revoked"),
            format!("Root DNSSEC key {tag} revoked"),
            format!(
                "The root zone revoked its key-signing key {tag}; this server no longer \
                 trusts it (RFC 5011)."
            ),
        )),
        _ => None,
    }
}

fn log_change(change: &KeyChange) {
    let tag = change.key_tag;
    match (change.from, change.to) {
        (Some(KeyState::AddPend), Some(KeyState::AddPend)) => warn!(
            key_tag = tag,
            "the keys that vouched for a pending root key-signing key were revoked; its 30-day hold-down starts over"
        ),
        (None, Some(KeyState::AddPend)) => info!(
            key_tag = tag,
            "new root key-signing key seen; trusted after the 30-day hold-down if it stays published"
        ),
        (_, Some(KeyState::Valid)) => info!(key_tag = tag, "root key-signing key now trusted"),
        (_, Some(KeyState::Missing)) => warn!(
            key_tag = tag,
            "trusted root key-signing key no longer published; still trusted"
        ),
        (_, Some(KeyState::Revoked)) => {
            warn!(key_tag = tag, "root key-signing key revoked; no longer trusted")
        }
        (from, None) => info!(key_tag = tag, ?from, "root key-signing key forgotten"),
        (from, to) => info!(key_tag = tag, ?from, ?to, "root key-signing key state changed"),
    }
}

/// Ask the root servers for the root DNSKEY RRset with its signatures.
async fn fetch_root_dnskeys(servers: &[SocketAddr]) -> Result<Vec<Record>, String> {
    if servers.is_empty() {
        return Err("no root server address is usable".to_string());
    }
    let start = (unix_now() as usize) % servers.len();
    let mut last = String::new();
    for i in 0..servers.len().min(SERVERS_PER_REFRESH) {
        let server = servers[(start + i) % servers.len()];
        match tokio::time::timeout(SERVER_TIMEOUT, query_dnskey(server)).await {
            Ok(Ok(records)) => return Ok(records),
            Ok(Err(e)) => last = format!("{server}: {e}"),
            Err(_) => last = format!("{server}: no answer"),
        }
    }
    Err(last)
}

fn dnskey_query() -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = false;
    message.add_query(Query::query(Name::root(), RecordType::DNSKEY));
    let mut edns = Edns::new();
    edns.set_max_payload(1232).set_dnssec_ok(true);
    message.set_edns(edns);
    message
}

/// The answer's DNSKEY and RRSIG records, from `answer` to `query`.
fn read_answer(query: &Message, answer: &[u8]) -> Result<Option<Vec<Record>>, String> {
    let response = Message::from_bytes(answer).map_err(|e| format!("bad answer: {e}"))?;
    if response.id != query.id || response.message_type != MessageType::Response {
        return Err("answer does not match the query".to_string());
    }
    if response.truncation {
        return Ok(None);
    }
    if response.response_code != hickory_proto::op::ResponseCode::NoError {
        return Err(format!("answered {}", response.response_code));
    }
    Ok(Some(response.answers))
}

async fn query_dnskey(server: SocketAddr) -> Result<Vec<Record>, String> {
    let query = dnskey_query();
    let bytes = query.to_bytes().map_err(|e| e.to_string())?;
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| e.to_string())?;
    socket.connect(server).await.map_err(|e| e.to_string())?;
    socket.send(&bytes).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = socket.recv(&mut buf).await.map_err(|e| e.to_string())?;
        match read_answer(&query, &buf[..n]) {
            Ok(Some(records)) => return Ok(records),
            Ok(None) => break,
            // A stray datagram: keep waiting for the real answer.
            Err(e) if e == "answer does not match the query" => continue,
            Err(e) => return Err(e),
        }
    }
    // Truncated: ask again over TCP.
    let mut stream = tokio::net::TcpStream::connect(server)
        .await
        .map_err(|e| e.to_string())?;
    let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&bytes);
    stream.write_all(&framed).await.map_err(|e| e.to_string())?;
    let len = stream.read_u16().await.map_err(|e| e.to_string())? as usize;
    let mut answer = vec![0u8; len];
    stream
        .read_exact(&mut answer)
        .await
        .map_err(|e| e.to_string())?;
    read_answer(&query, &answer)?.ok_or_else(|| "truncated over TCP".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::dnssec::crypto::EcdsaSigningKey;
    use hickory_proto::dnssec::rdata::sig::SigInput;
    use hickory_proto::dnssec::{SigningKey, TBS};
    use hickory_proto::op::OpCode;

    const DAY: i64 = 86400;
    const START: i64 = 1_800_000_000;

    struct Key {
        signer: EcdsaSigningKey,
        public: PublicKeyBuf,
    }

    impl Key {
        fn new() -> Self {
            let pkcs8 = EcdsaSigningKey::generate_pkcs8(Algorithm::ECDSAP256SHA256).unwrap();
            let signer = EcdsaSigningKey::from_pkcs8(&pkcs8, Algorithm::ECDSAP256SHA256).unwrap();
            let public = signer.to_public_key().unwrap();
            Self { signer, public }
        }

        fn dnskey(&self, revoked: bool) -> DNSKEY {
            DNSKEY::new(true, true, revoked, self.public.clone())
        }

        fn tag(&self) -> u16 {
            self.dnskey(false).calculate_key_tag().unwrap()
        }
    }

    /// A root DNSKEY answer publishing `published` (key, revoked) and
    /// signed by `signers` (key, as published revoked or not), at `now`.
    fn answer(published: &[(&Key, bool)], signers: &[(&Key, bool)], now: i64) -> Vec<Record> {
        let ttl = 172800;
        let rrset: Vec<Record> = published
            .iter()
            .map(|(k, revoked)| {
                Record::from_rdata(
                    Name::root(),
                    ttl,
                    RData::DNSSEC(DNSSECRData::DNSKEY(k.dnskey(*revoked))),
                )
            })
            .collect();
        let mut records = rrset.clone();
        for (key, revoked) in signers {
            let input = SigInput {
                type_covered: RecordType::DNSKEY,
                algorithm: Algorithm::ECDSAP256SHA256,
                num_labels: 0,
                original_ttl: ttl,
                sig_expiration: ((now + 14 * DAY) as u32).into(),
                sig_inception: ((now - 3600) as u32).into(),
                key_tag: key.dnskey(*revoked).calculate_key_tag().unwrap(),
                signer_name: Name::root(),
            };
            let tbs = TBS::from_input(&Name::root(), DNSClass::IN, &input, rrset.iter()).unwrap();
            let sig = key.signer.sign(&tbs).unwrap();
            records.push(Record::from_rdata(
                Name::root(),
                ttl,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig))),
            ));
        }
        records
    }

    fn state_trusting(key: &Key) -> AnchorState {
        AnchorState {
            keys: vec![ManagedKey::new(&key.public, KeyState::Valid, START)],
            ..Default::default()
        }
    }

    fn manager(
        path: Option<PathBuf>,
        state: AnchorState,
        servers: Vec<SocketAddr>,
    ) -> TrustAnchorManager {
        TrustAnchorManager {
            path,
            state: parking_lot::Mutex::new(state),
            settings: parking_lot::Mutex::new(ProbeSettings {
                enabled: true,
                servers,
            }),
            next_refresh: AtomicU64::new(0),
            wake: tokio::sync::Notify::new(),
            changed: tokio::sync::Notify::new(),
            running: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn state_of(state: &AnchorState, key: &Key) -> Option<KeyState> {
        state
            .keys
            .iter()
            .find(|k| k.key_tag == key.tag())
            .map(|k| k.state)
    }

    #[test]
    fn the_seeded_state_trusts_the_built_in_root_keys() {
        let state = AnchorState::seeded(START);
        assert_eq!(state.keys.len(), TrustAnchors::default().len());
        let tags: Vec<u16> = state.keys.iter().map(|k| k.key_tag).collect();
        assert!(tags.contains(&20326) && tags.contains(&38696), "{tags:?}");
        assert_eq!(state.trusted().len(), 2);
    }

    #[test]
    fn a_new_key_is_trusted_only_after_the_add_hold_down() {
        let (old, new) = (Key::new(), Key::new());
        let mut state = state_trusting(&old);
        let published = [(&old, false), (&new, false)];
        let signed = [(&old, false)];

        let changes = state
            .observe(&answer(&published, &signed, START), START)
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(state_of(&state, &new), Some(KeyState::AddPend));
        assert_eq!(state.trusted().len(), 1);

        let day29 = START + 29 * DAY;
        state
            .observe(&answer(&published, &signed, day29), day29)
            .unwrap();
        assert_eq!(state_of(&state, &new), Some(KeyState::AddPend));

        let day30 = START + 30 * DAY;
        state
            .observe(&answer(&published, &signed, day30), day30)
            .unwrap();
        assert_eq!(state_of(&state, &new), Some(KeyState::Valid));
        assert_eq!(state.trusted().len(), 2);
    }

    #[test]
    fn a_pending_key_that_disappears_is_forgotten() {
        let (old, new) = (Key::new(), Key::new());
        let mut state = state_trusting(&old);
        state
            .observe(
                &answer(&[(&old, false), (&new, false)], &[(&old, false)], START),
                START,
            )
            .unwrap();
        let later = START + 10 * DAY;
        state
            .observe(&answer(&[(&old, false)], &[(&old, false)], later), later)
            .unwrap();
        assert_eq!(state_of(&state, &new), None);
        // Seen again, its hold-down starts over.
        let again = START + 31 * DAY;
        state
            .observe(
                &answer(&[(&old, false), (&new, false)], &[(&old, false)], again),
                again,
            )
            .unwrap();
        assert_eq!(state_of(&state, &new), Some(KeyState::AddPend));
    }

    #[test]
    fn an_rrset_not_signed_by_a_trusted_key_changes_nothing() {
        let (old, rogue) = (Key::new(), Key::new());
        let mut state = state_trusting(&old);
        let before = state.clone();
        let err = state
            .observe(
                &answer(&[(&old, false), (&rogue, false)], &[(&rogue, false)], START),
                START,
            )
            .unwrap_err();
        assert!(err.contains("not signed by a trusted key"), "{err}");
        assert_eq!(state, before);
        // Nor does one whose signature has expired.
        let late = START + 15 * DAY;
        assert!(state
            .observe(&answer(&[(&old, false)], &[(&old, false)], START), late)
            .is_err());
    }

    #[test]
    fn a_self_signed_revocation_untrusts_the_key_then_forgets_it() {
        let (old, new) = (Key::new(), Key::new());
        let mut state = state_trusting(&old);
        state
            .keys
            .push(ManagedKey::new(&new.public, KeyState::Valid, START));

        let now = START + DAY;
        let changes = state
            .observe(
                &answer(
                    &[(&old, true), (&new, false)],
                    &[(&old, true), (&new, false)],
                    now,
                ),
                now,
            )
            .unwrap();
        assert_eq!(changes[0].to, Some(KeyState::Revoked));
        assert_eq!(state_of(&state, &old), Some(KeyState::Revoked));
        assert_eq!(state.trusted().len(), 1);
        assert!(!state.trusted().contains(&old.public));

        let gone = now + REMOVE_HOLD_DOWN;
        state
            .observe(&answer(&[(&new, false)], &[(&new, false)], gone), gone)
            .unwrap();
        assert_eq!(state_of(&state, &old), None);
    }

    #[test]
    fn a_revoke_bit_without_the_keys_own_signature_is_ignored() {
        let (old, new) = (Key::new(), Key::new());
        let mut state = state_trusting(&old);
        state
            .keys
            .push(ManagedKey::new(&new.public, KeyState::Valid, START));
        // `old` published revoked, but only `new` signs: the revocation is
        // not proven, so `old` stays published and trusted.
        state
            .observe(
                &answer(&[(&old, true), (&new, false)], &[(&new, false)], START),
                START,
            )
            .unwrap();
        assert_eq!(state_of(&state, &old), Some(KeyState::Valid));
        assert!(state.trusted().contains(&old.public));
    }

    #[test]
    fn a_self_revoking_signature_proves_only_its_own_revocation() {
        let (old, pending, rogue) = (Key::new(), Key::new(), Key::new());
        let mut state = state_trusting(&old);
        state
            .keys
            .push(ManagedKey::new(&pending.public, KeyState::AddPend, START));
        // Long past the pending key's hold-down, an RRset signed only by
        // `old`, which revokes itself, also lists a new key.
        let now = START + 40 * DAY;
        let changes = state
            .observe(
                &answer(
                    &[(&old, true), (&pending, false), (&rogue, false)],
                    &[(&old, true)],
                    now,
                ),
                now,
            )
            .unwrap();
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert_eq!(state_of(&state, &old), Some(KeyState::Revoked));
        // Neither promoted nor added on that signature alone.
        assert_eq!(state_of(&state, &pending), Some(KeyState::AddPend));
        assert_eq!(state_of(&state, &rogue), None);
        assert!(state.last_error.is_some());
    }

    #[test]
    fn a_pending_key_restarts_its_hold_down_when_its_signers_are_revoked() {
        let (a, b, new) = (Key::new(), Key::new(), Key::new());
        let mut state = state_trusting(&a);
        state
            .keys
            .push(ManagedKey::new(&b.public, KeyState::Valid, START));
        // Day 0: `new` appears, vouched for by `a` alone.
        state
            .observe(
                &answer(
                    &[(&a, false), (&b, false), (&new, false)],
                    &[(&a, false)],
                    START,
                ),
                START,
            )
            .unwrap();
        assert_eq!(state_of(&state, &new), Some(KeyState::AddPend));
        // Day 10: `a` revokes itself; `b` signs.
        let day10 = START + 10 * DAY;
        let changes = state
            .observe(
                &answer(
                    &[(&a, true), (&b, false), (&new, false)],
                    &[(&a, true), (&b, false)],
                    day10,
                ),
                day10,
            )
            .unwrap();
        assert!(changes
            .iter()
            .any(|c| c.from == Some(KeyState::AddPend) && c.to == Some(KeyState::AddPend)));
        // Day 31: 30 days after it appeared, but not after the restart.
        let published = [(&b, false), (&new, false)];
        let day31 = START + 31 * DAY;
        state
            .observe(&answer(&published, &[(&b, false)], day31), day31)
            .unwrap();
        assert_eq!(state_of(&state, &new), Some(KeyState::AddPend));
        let day40 = day10 + ADD_HOLD_DOWN;
        state
            .observe(&answer(&published, &[(&b, false)], day40), day40)
            .unwrap();
        assert_eq!(state_of(&state, &new), Some(KeyState::Valid));
    }

    #[test]
    fn a_pending_key_keeps_its_hold_down_while_a_signer_stands() {
        let (a, b, new) = (Key::new(), Key::new(), Key::new());
        let mut state = state_trusting(&a);
        state
            .keys
            .push(ManagedKey::new(&b.public, KeyState::Valid, START));
        let published = [(&a, false), (&b, false), (&new, false)];
        state
            .observe(
                &answer(&published, &[(&a, false), (&b, false)], START),
                START,
            )
            .unwrap();
        // `a` revokes itself, `b` (an original signer too) still stands.
        let day10 = START + 10 * DAY;
        state
            .observe(
                &answer(
                    &[(&a, true), (&b, false), (&new, false)],
                    &[(&a, true), (&b, false)],
                    day10,
                ),
                day10,
            )
            .unwrap();
        let day30 = START + ADD_HOLD_DOWN;
        state
            .observe(
                &answer(&[(&b, false), (&new, false)], &[(&b, false)], day30),
                day30,
            )
            .unwrap();
        assert_eq!(state_of(&state, &new), Some(KeyState::Valid));
    }

    #[test]
    fn a_trusted_key_no_longer_published_stays_trusted_and_can_return() {
        let (a, b) = (Key::new(), Key::new());
        let mut state = state_trusting(&a);
        state
            .keys
            .push(ManagedKey::new(&b.public, KeyState::Valid, START));
        state
            .observe(&answer(&[(&a, false)], &[(&a, false)], START), START)
            .unwrap();
        assert_eq!(state_of(&state, &b), Some(KeyState::Missing));
        assert_eq!(state.trusted().len(), 2);
        state
            .observe(
                &answer(&[(&a, false), (&b, false)], &[(&a, false)], START),
                START,
            )
            .unwrap();
        assert_eq!(state_of(&state, &b), Some(KeyState::Valid));
    }

    #[test]
    fn failing_refreshes_alert_after_a_week_and_a_success_clears_them() {
        let key = Key::new();
        let mut state = state_trusting(&key);
        state.last_error = Some("no answer".to_string());
        state.failing_since = Some(START);
        assert!(stale_alert(&state, START + 6 * DAY).is_none());
        let (title, message) = stale_alert(&state, START + STALE_AFTER).unwrap();
        assert!(title.contains("cannot be checked"), "{title}");
        assert!(
            message.contains("7 days") && message.contains("no answer"),
            "{message}"
        );
        let now = START + 8 * DAY;
        state
            .observe(&answer(&[(&key, false)], &[(&key, false)], now), now)
            .unwrap();
        assert_eq!(state.failing_since, None);
        assert!(stale_alert(&state, now).is_none());
    }

    #[test]
    fn an_rrset_proving_only_revocations_still_counts_as_failing() {
        let (old, other) = (Key::new(), Key::new());
        let mut state = state_trusting(&old);
        state
            .keys
            .push(ManagedKey::new(&other.public, KeyState::Missing, START));
        state
            .observe(&answer(&[(&old, true)], &[(&old, true)], START), START)
            .unwrap();
        assert_eq!(state.failing_since, Some(START));
    }

    #[test]
    fn new_revoked_and_restarted_keys_alert_and_routine_changes_do_not() {
        let change = |from, to| KeyChange {
            key_tag: 4242,
            from,
            to,
        };
        let (key, title, _) = change_alert(&change(None, Some(KeyState::AddPend))).unwrap();
        assert_eq!(key, "dnssec:root-key:4242:new");
        assert!(title.contains("4242"), "{title}");
        let (key, _, _) =
            change_alert(&change(Some(KeyState::Valid), Some(KeyState::Revoked))).unwrap();
        assert_eq!(key, "dnssec:root-key:4242:revoked");
        let (key, _, _) =
            change_alert(&change(Some(KeyState::AddPend), Some(KeyState::AddPend))).unwrap();
        assert_eq!(key, "dnssec:root-key:4242:restarted");
        assert!(change_alert(&change(Some(KeyState::AddPend), Some(KeyState::Valid))).is_none());
        assert!(change_alert(&change(Some(KeyState::Valid), Some(KeyState::Missing))).is_none());
        assert!(change_alert(&change(Some(KeyState::Revoked), None)).is_none());
    }

    /// One test for every alert a refresh raises: the sender it installs is
    /// process-wide.
    #[tokio::test]
    async fn refreshes_raise_the_stale_and_no_trusted_key_alerts() {
        let raised = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let seen = raised.clone();
        daygle_dns_core::alerts::set_sender(Box::new(move |alert| {
            if alert.key.starts_with("dnssec:root") {
                seen.lock().push(alert.title.clone());
            }
            true
        }));
        // A port nothing listens on: every refresh fails at once.
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = closed.local_addr().unwrap();
        drop(closed);
        let manager = |state| manager(None, state, vec![server]);

        // Failing for over a week.
        let key = Key::new();
        let mut state = state_trusting(&key);
        state.failing_since = Some(unix_now() - STALE_AFTER - DAY);
        let stale = manager(state);
        assert_eq!(stale.refresh().await, RETRY_AFTER);
        assert!(stale.status().failing_since.is_some());
        let titles = std::mem::take(&mut *raised.lock());
        assert_eq!(titles.len(), 1, "{titles:?}");
        assert!(titles[0].contains("cannot be checked"), "{titles:?}");

        // Every key revoked: raised by the refresh, which runs once alert
        // delivery is installed.
        let mut state = state_trusting(&key);
        state.keys[0].state = KeyState::Revoked;
        let none = manager(state);
        none.refresh().await;
        let titles = std::mem::take(&mut *raised.lock());
        assert_eq!(titles.len(), 1, "{titles:?}");
        assert!(titles[0].contains("No root DNSSEC key"), "{titles:?}");
    }

    /// Saving puts a whole new file in place of the old one, which stays
    /// complete for whoever has it open, and touches no other file.
    #[test]
    fn the_state_is_saved_in_one_step() {
        use std::io::Read as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust-anchors.json");
        let other = dir.path().join("trust-anchors.json.tmp");
        std::fs::write(&other, "another file").unwrap();
        let (old, new) = (AnchorState::seeded(START), AnchorState::seeded(START + DAY));
        manager(Some(path.clone()), old.clone(), Vec::new()).save();
        let mut reader = std::fs::File::open(&path).unwrap();
        manager(Some(path.clone()), new.clone(), Vec::new()).save();

        let mut read = String::new();
        reader.read_to_string(&mut read).unwrap();
        assert_eq!(serde_json::from_str::<AnchorState>(&read).unwrap(), old);
        let saved = std::fs::read(&path).unwrap();
        assert_eq!(serde_json::from_slice::<AnchorState>(&saved).unwrap(), new);
        assert_eq!(std::fs::read(&other).unwrap(), b"another file");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn the_state_survives_a_round_trip_through_json() {
        let state = AnchorState::seeded(START);
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<AnchorState>(&json).unwrap(), state);
        assert!(json.contains("\"valid\""), "{json}");
    }

    #[test]
    fn the_refresh_interval_follows_the_ttl_and_signatures() {
        let key = Key::new();
        // TTL 2 days, signatures valid 14 days: half the TTL.
        let records = answer(&[(&key, false)], &[(&key, false)], START);
        assert_eq!(refresh_interval(&records, START), DAY);
        // No signature: the longest interval, and never under an hour.
        assert_eq!(refresh_interval(&[], START), MAX_REFRESH);
        let expiring = START + 14 * DAY - 600;
        assert_eq!(refresh_interval(&records, expiring), MIN_REFRESH);
    }

    /// Against the real root servers: the published DNSKEY RRset validates
    /// from the built-in keys. Needs the network, so run by hand:
    /// `cargo test -p daygle-dns-recursive live_root -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn live_root_dnskeys_validate_from_the_built_in_keys() {
        let servers: Vec<SocketAddr> = crate::recursor::ROOT_HINTS
            .iter()
            .filter_map(|h| h.parse::<IpAddr>().ok())
            .filter(|ip| ip.is_ipv4())
            .map(|ip| SocketAddr::new(ip, 53))
            .collect();
        let records = fetch_root_dnskeys(&servers).await.unwrap();
        let now = unix_now();
        let mut state = AnchorState::seeded(now);
        let changes = state.observe(&records, now).unwrap();
        println!("changes: {changes:?}");
        println!("{}", serde_json::to_string_pretty(&state).unwrap());
        assert!(!state.trusted().is_empty());
        let interval = refresh_interval(&records, now);
        assert!(
            (MIN_REFRESH..=MAX_REFRESH).contains(&interval),
            "{interval}"
        );
    }

    #[tokio::test]
    async fn a_refresh_reads_the_answer_of_a_root_server() {
        let key = Key::new();
        let now = unix_now();
        let records = answer(&[(&key, false)], &[(&key, false)], now);
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let served = records.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let query = Message::from_bytes(&buf[..n]).unwrap();
            assert_eq!(query.queries[0].query_type(), RecordType::DNSKEY);
            assert!(query.edns.as_ref().unwrap().flags().dnssec_ok);
            let mut response = Message::response(query.id, OpCode::Query);
            response.add_query(query.queries[0].clone());
            response.add_answers(served);
            socket
                .send_to(&response.to_bytes().unwrap(), from)
                .await
                .unwrap();
        });
        let fetched = fetch_root_dnskeys(&[server]).await.unwrap();
        assert_eq!(fetched, records);
        let mut state = state_trusting(&key);
        state.observe(&fetched, now).unwrap();
        assert_eq!(state.last_refresh, Some(now));
    }
}
