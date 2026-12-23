//! High availability: the High Availability page's API.
//!
//! - `GET/PUT /api/ha`: this node's `[ha]` settings (per node, never
//!   synced), the keepalived configuration they render to, and warnings.
//! - `GET /api/ha/status`: role, VRRP state, whether this node holds the
//!   floating address, the peer's reachability, the last sync.
//! - Pairing (`/api/ha/pairing-token`, `/api/ha/pair/probe`,
//!   `/api/ha/pair`), promoting a backup (`/api/ha/promote`), the zone
//!   replication setup (`/api/ha/zones`) and the per-certificate "shared
//!   with backup" flag.
//!
//! The floating address itself is keepalived's: saving the settings stages
//! a request in the HA directory (`$DATA_DIR/ha`), which a root `.path` unit
//! watches; its oneshot helper (`ha-apply.sh`) validates the request,
//! renders and checks `keepalived.conf`, and reloads keepalived. The service
//! account never runs anything as root itself.
//!
//! The configuration sync is in [`crate::ha_sync`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use daygle_dns_core::atomic_file::replace;
use daygle_dns_core::config::{DaygleConfig, RuntimeSettings};
use daygle_dns_core::ha::{HaRole, HaSettings, KeepalivedParams};
use serde::{Deserialize, Serialize};

use crate::handlers::{error_response, map_err, run_blocking};
use crate::version::{By, Pair};
use crate::AppState;

/// Stored beside the runtime settings: the HA secrets (never in
/// `GET /api/config`, never synced).
pub(crate) const SECRETS_KEY: &str = "ha_secrets";
/// Primary: the names of the certificates shared with the backup.
pub(crate) const SHARED_CERTS_KEY: &str = "ha_shared_certificates";
/// Backup: the certificates copied from the primary (read-only here).
pub(crate) const SYNCED_CERTS_KEY: &str = "ha_synced_certificates";
/// The HA peer token's prefix (told apart from personal API tokens).
pub const PEER_TOKEN_PREFIX: &str = "dgl_ha_";

/// Where the root helper's `.path` unit looks for requests.
const HA_PATH_UNIT: &str = "/etc/systemd/system/daygle-dns-ha.path";

/// What the HA peer token and the pinned certificate are.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub(crate) struct HaSecrets {
    /// Primary: SHA-256 of the peer token (the token is shown once).
    pub peer_token_hash: String,
    /// Primary: when the token was made (unix seconds).
    pub peer_token_created: i64,
    /// Backup: the token itself (it presents it to the primary).
    pub peer_token: String,
    /// Backup: the primary's console certificate, SHA-256 of its DER, hex.
    pub peer_fingerprint: String,
}

/// A certificate copied from the primary, and the ACME settings it is
/// renewed with there (used only if this node takes it over).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub(crate) struct SyncedCertMeta {
    #[serde(default)]
    pub acme: Option<daygle_dns_authoritative::store::AcmeCertificate>,
    pub synced_at: i64,
}

/// HA state shared by the API and the background tasks.
pub struct HaRuntime {
    /// The supervisor reports binding and fallback errors through this hook.
    pub rebuild: std::sync::OnceLock<Rebuild>,
    pub(crate) pending: parking_lot::Mutex<crate::ha_sync::Pending>,
    pub(crate) runtime_error: parking_lot::Mutex<String>,
    /// AI results copied from the primary (applied by their own plugin).
    pub synced_ai: Arc<daygle_dns_ml::synced::SyncedAi>,
    /// Backup: poll the primary now.
    pub(crate) wake: tokio::sync::Notify,
    /// Primary: something may have changed (check the revision, tell the
    /// backup).
    pub(crate) changed: tokio::sync::Notify,
    /// One multi-page label transfer, shared only by requests for its digest.
    pub(crate) label_transfer: parking_lot::Mutex<Option<Arc<crate::ha_sync::LabelTransfer>>>,
    pub(crate) collision: parking_lot::Mutex<Option<std::time::Instant>>,
    pub(crate) unavailable: parking_lot::Mutex<crate::ha_sync::ScannerOutage>,
    pub(crate) model_job: Arc<tokio::sync::Mutex<Option<std::time::Instant>>>,
    pub(crate) models: parking_lot::Mutex<String>,
    /// Serializes revision bumps.
    pub(crate) revision_lock: tokio::sync::Mutex<()>,
    /// Serializes syncs, pairing and role changes. Take before config_write.
    pub(crate) sync_lock: tokio::sync::Mutex<()>,
    /// Backup: the last sync's outcome, kept in memory too.
    pub(crate) last_error: parking_lot::Mutex<String>,
    /// What this node last knew about the witness (`None`: no witness).
    pub(crate) witness: parking_lot::Mutex<Option<crate::ha_witness::WitnessStatus>>,
    /// Tests: whether this node holds the floating address, in place of
    /// looking at the interfaces.
    #[doc(hidden)]
    pub holds_override: parking_lot::Mutex<Option<bool>>,
}

pub type Rebuild = Box<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>>
        + Send
        + Sync,
>;

impl Default for HaRuntime {
    fn default() -> Self {
        Self {
            rebuild: Default::default(),
            pending: Default::default(),
            runtime_error: Default::default(),
            synced_ai: Arc::new(daygle_dns_ml::synced::SyncedAi::new()),
            wake: tokio::sync::Notify::new(),
            changed: tokio::sync::Notify::new(),
            label_transfer: parking_lot::Mutex::new(None),
            collision: Default::default(),
            unavailable: Default::default(),
            model_job: Default::default(),
            models: Default::default(),
            revision_lock: tokio::sync::Mutex::new(()),
            sync_lock: tokio::sync::Mutex::new(()),
            last_error: parking_lot::Mutex::new(String::new()),
            witness: parking_lot::Mutex::new(None),
            holds_override: parking_lot::Mutex::new(None),
        }
    }
}

impl HaRuntime {
    /// Independent scrapers must use each node's own address. These gauges
    /// reveal no peer names, addresses or credentials.
    pub fn append_metrics(&self, text: &mut String, settings: &HaSettings) {
        use std::fmt::Write;
        // Each lock is taken and dropped here: temporaries in the loop's
        // array would otherwise live for the whole loop.
        let runtime_pending = !self.runtime_error.lock().is_empty();
        let (witness_reachable, witness_lease) = self
            .witness
            .lock()
            .as_ref()
            .map_or((false, false), |w| (w.reachable, w.lease));
        for (name, help, value) in [
            (
                "ha_enabled",
                "High availability enabled on this node.",
                settings.enabled,
            ),
            (
                "ha_vip_owner",
                "This node holds its configured floating address.",
                self.owns_address(settings),
            ),
            (
                "ha_runtime_pending",
                "Committed HA settings have pending runtime changes.",
                runtime_pending,
            ),
            (
                "ha_witness_reachable",
                "The HA witness answered this node's last request (0 without a witness).",
                witness_reachable,
            ),
            (
                "ha_witness_lease",
                "This node holds the HA witness's lease.",
                witness_lease,
            ),
        ] {
            let _ = writeln!(text, "# HELP daygle_dns_{name} {help}");
            let _ = writeln!(text, "# TYPE daygle_dns_{name} gauge");
            let _ = writeln!(text, "daygle_dns_{name} {}", u8::from(value));
        }
    }

    fn owns_address(&self, settings: &HaSettings) -> bool {
        settings.enabled
            && (*self.holds_override.lock()).unwrap_or_else(|| holds_virtual_address(settings))
    }

    /// Load the AI results an earlier sync stored, so a backup restarted
    /// while the primary is down keeps blocking what it blocked.
    pub fn load(&self, store: &daygle_dns_authoritative::ZoneStore, config: &DaygleConfig) {
        if !config.ha.is_backup() {
            return;
        }
        match store.synced_ai_results() {
            Ok(all) => {
                for (kind, results) in all {
                    self.synced_ai.set(kind, &results);
                }
            }
            Err(e) => {
                tracing::warn!("cannot load the AI results synced from the primary: {e}");
                return;
            }
        }
        let state: crate::ha_sync::SyncState = store
            .get_named_setting(crate::ha_sync::SYNC_STATE_KEY)
            .ok()
            .flatten()
            .unwrap_or_default();
        if !state.primary_node.is_empty() {
            self.synced_ai.set_origin(Some(state.primary_node));
        }
    }

    /// Ask the primary-side task to check for changes now.
    pub fn poke(&self) {
        self.changed.notify_one();
    }
}

pub(crate) fn secrets(state: &AppState) -> HaSecrets {
    state
        .catalog
        .store()
        .get_named_setting(SECRETS_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

pub(crate) fn shared_certificates(state: &AppState) -> BTreeSet<String> {
    state
        .catalog
        .store()
        .get_named_setting(SHARED_CERTS_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

pub(crate) fn synced_certificates(state: &AppState) -> BTreeMap<String, SyncedCertMeta> {
    state
        .catalog
        .store()
        .get_named_setting(SYNCED_CERTS_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// The HA directory: from the installed `.path` unit (custom `DATA_DIR`
/// installs), else `ha/` beside the database.
pub fn ha_dir(config: &DaygleConfig) -> PathBuf {
    if let Ok(unit) = std::fs::read_to_string(HA_PATH_UNIT) {
        if let Some(dir) = unit.lines().find_map(|l| {
            l.strip_prefix("PathChanged=")
                .or_else(|| l.strip_prefix("PathModified="))
                .filter(|d| !d.is_empty())
        }) {
            return PathBuf::from(dir);
        }
    }
    Path::new(&config.authoritative.database)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .join("ha")
}

/// The interfaces of this host and their addresses (loopback left out).
pub fn interface_addresses() -> Vec<(String, IpAddr)> {
    #[cfg(target_os = "linux")]
    {
        let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for ifa in addrs {
            let Some(addr) = ifa.address else { continue };
            let ip = if let Some(v4) = addr.as_sockaddr_in() {
                IpAddr::V4(v4.ip())
            } else if let Some(v6) = addr.as_sockaddr_in6() {
                IpAddr::V6(v6.ip())
            } else {
                continue;
            };
            if ip.is_loopback() {
                continue;
            }
            out.push((ifa.interface_name, ip));
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// The first non-loopback interface with an IPv4 address.
pub fn default_interface() -> Option<String> {
    interface_addresses()
        .into_iter()
        .find(|(_, ip)| ip.is_ipv4())
        .map(|(name, _)| name)
}

/// Whether this host has the floating address now.
pub(crate) fn holds_virtual_address(settings: &HaSettings) -> bool {
    let Ok(vip) = daygle_dns_core::ha::parse_virtual_address(&settings.virtual_address) else {
        return false;
    };
    interface_addresses()
        .iter()
        .any(|(_, ip)| *ip == vip.addr())
}

/// Whether this node has the floating address now (HA on).
pub(crate) fn holds_vip(state: &AppState, settings: &HaSettings) -> bool {
    state.ha.owns_address(settings)
}

/// DHCP failover: why this node must not serve DHCP now, or `None`.
/// `synced_failover` is whether the primary turned failover on (as a
/// backup last synced it); a primary goes by its own setting.
pub fn dhcp_standby(settings: &HaSettings, synced_failover: bool, holds: bool) -> Option<String> {
    let failover = match settings.role {
        HaRole::Primary => settings.dhcp_failover,
        HaRole::Backup => synced_failover,
    };
    if !settings.enabled || !failover || holds {
        return None;
    }
    let vip = daygle_dns_core::ha::parse_virtual_address(&settings.virtual_address)
        .map(|n| n.addr().to_string())
        .unwrap_or_default();
    Some(format!("the other node holds the floating address {vip}"))
}

/// SHA-256 of a PEM certificate chain's first certificate, lowercase hex.
pub fn pem_fingerprint(cert_pem: &str) -> Option<String> {
    use rustls_pki_types::pem::PemObject;
    let der = rustls_pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()?
        .ok()?;
    Some(hex(&sha256(der.as_ref())))
}

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A fingerprint as shown: `AB:CD:...`.
pub fn display_fingerprint(hex: &str) -> String {
    hex.as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join(":")
}

/// A fingerprint as typed (`AB:CD:..`, spaces, any case), normalized to
/// lowercase hex; `None` unless it is 32 bytes.
pub fn normalize_fingerprint(text: &str) -> Option<String> {
    let hex: String = text
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect::<String>()
        .to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex)
}

/// This node's console certificate fingerprint (what the backup pins),
/// when the console serves HTTPS.
pub(crate) fn own_fingerprint(state: &AppState) -> Option<String> {
    let config = state.config.load();
    if !config.web.https_enabled {
        return None;
    }
    let name = config.web.https_certificate.clone();
    let cert = state.catalog.store().get_tls_certificate(&name).ok()??;
    pem_fingerprint(&cert.cert_pem)
}

/// Problems with the setup the HA page should show.
fn warnings(config: &DaygleConfig) -> Vec<String> {
    let mut out = Vec::new();
    let ha = &config.ha;
    if !ha.enabled {
        return out;
    }
    if let Ok(vip) = daygle_dns_core::ha::parse_virtual_address(&ha.virtual_address) {
        let vip = vip.addr();
        for (label, enabled, listen, port) in [
            (
                "DNS (UDP/TCP)",
                true,
                &config.server.listen,
                config.server.port,
            ),
            (
                "DoT",
                config.dot.enabled,
                &config.dot.listen,
                config.dot.port,
            ),
            (
                "DoH",
                config.doh.enabled,
                &config.doh.listen,
                config.doh.port,
            ),
            (
                "DoQ",
                config.doq.enabled,
                &config.doq.listen,
                config.doq.port,
            ),
        ] {
            if !enabled {
                continue;
            }
            let Ok(addrs) = daygle_dns_core::config::listen_socket_addrs(listen, port) else {
                continue;
            };
            if addrs
                .iter()
                .any(|a| a.ip().is_unspecified() || a.ip() == vip)
            {
                continue;
            }
            out.push(format!(
                "{label} listens on {listen} only, not on the floating address {vip}: clients of the floating address get no answer from it. Listen on the wildcard address or add {vip}."
            ));
        }
        if let Ok(addrs) =
            daygle_dns_core::config::listen_socket_addrs(&config.server.listen, config.server.port)
        {
            if !addrs.is_empty() && addrs.iter().all(|a| a.ip() == vip) {
                out.push(format!(
                    "DNS listens only on the floating address {vip}: the health check cannot reach this node's own server. Also listen on this node's address or 127.0.0.1."
                ));
            }
        }
    }
    let ipv6 = daygle_dns_core::ha::parse_virtual_address(&ha.virtual_address)
        .is_ok_and(|vip| vip.addr().is_ipv6());
    if ipv6 && !ha.vrrp_password.is_empty() {
        out.push(
            "An IPv6 floating address uses VRRP version 3, which has no authentication: keepalived ignores the VRRP password. Restrict VRRP (protocol 112) to the two nodes with a firewall instead."
                .to_string(),
        );
    } else if ha.vrrp_password.len() > daygle_dns_core::ha::VRRP_PASSWORD_MAX {
        out.push(format!(
            "keepalived uses only the first {} characters of the VRRP password.",
            daygle_dns_core::ha::VRRP_PASSWORD_MAX
        ));
    }
    if ha.role == HaRole::Primary && ha.peer_url.trim().is_empty() {
        out.push(
            "No backup console address: the backup notices changes at its next poll instead of within seconds."
                .to_string(),
        );
    }
    out
}

/// `[ha]` as the console sees it: the VRRP password is never sent back.
fn settings_view(settings: &HaSettings) -> serde_json::Value {
    let mut value = serde_json::to_value(settings).unwrap_or_default();
    if !settings.vrrp_password.is_empty() {
        value["vrrp_password"] = serde_json::json!(crate::handlers::REDACTED_VALUE);
    }
    if !settings.witness_secret.is_empty() {
        value["witness_secret"] = serde_json::json!(crate::handlers::REDACTED_VALUE);
    }
    value
}

/// The command keepalived runs as its health check.
fn check_command(state: &AppState) -> String {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "/usr/local/bin/daygle-dns".to_string());
    let config = state
        .config_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| daygle_dns_core::DEFAULT_CONFIG_PATH.to_string());
    format!(
        "{} ha-check --config {}",
        script_word(&exe),
        script_word(&config)
    )
}

/// One word of the keepalived script line: as is when plain, else in single
/// quotes (keepalived splits the line itself), as `ha-apply.sh` writes it.
fn script_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._+:-".contains(&b));
    if plain {
        word.to_string()
    } else {
        format!("'{word}'")
    }
}

/// The keepalived configuration the settings render to (what the root
/// helper writes, give or take its own paths).
fn preview(state: &AppState, settings: &HaSettings) -> Result<String, String> {
    let params = KeepalivedParams::from_settings(settings, default_interface().as_deref())?;
    Ok(params.render(
        &check_command(state),
        "/usr/local/lib/daygle-dns/ha-notify.sh",
        "daygle-dns",
    ))
}

/// Hand the settings to the root helper: the rendered file (for
/// reference) and the request it rebuilds the file from. `Ok(false)` when
/// the helper is not installed here (no HA directory).
pub(crate) fn stage_keepalived(
    state: &AppState,
    settings: &HaSettings,
    previously_enabled: bool,
) -> Result<bool, String> {
    let config = state.config.load();
    let dir = ha_dir(&config);
    if !dir.is_dir() {
        return Ok(false);
    }
    if !settings.enabled {
        if previously_enabled {
            replace(
                &dir.join("request"),
                daygle_dns_core::ha::DISABLE_REQUEST.as_bytes(),
            )
            .map_err(|e| format!("cannot stage the request: {e}"))?;
        }
        return Ok(true);
    }
    let params = KeepalivedParams::from_settings(settings, default_interface().as_deref())?;
    let rendered = params.render(
        &check_command(state),
        "/usr/local/lib/daygle-dns/ha-notify.sh",
        "daygle-dns",
    );
    // Both hold the VRRP password: `replace` leaves them readable by the
    // service account (and root) only.
    replace(&dir.join("keepalived.conf.staged"), rendered.as_bytes())
        .map_err(|e| format!("cannot stage keepalived.conf: {e}"))?;
    replace(
        &dir.join("request"),
        params.request_file(settings.install_keepalived).as_bytes(),
    )
    .map_err(|e| format!("cannot stage the request: {e}"))?;
    Ok(true)
}

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Ask a peer's `/api/health` (2 s).
async fn peer_reachable(state: &AppState, settings: &HaSettings) -> Option<serde_json::Value> {
    let url = settings.peer_url.trim();
    if url.is_empty() {
        return None;
    }
    let secrets = secrets(state);
    let client = if settings.role == HaRole::Backup && !secrets.peer_fingerprint.is_empty() {
        // A renewal it accepts is pinned by the next sync, not here.
        crate::ha_sync::pinned_client(&secrets.peer_fingerprint, Default::default())
    } else {
        // Health only: nothing secret is sent or read.
        crate::ha_sync::unverified_client()
    };
    let client = match client {
        Ok(c) => c,
        Err(e) => return Some(serde_json::json!({ "reachable": false, "error": e })),
    };
    let result = client
        .get(format!("{}/api/health", url.trim_end_matches('/')))
        .timeout(std::time::Duration::from_secs(2))
        .send()
        .await;
    Some(match result {
        Ok(resp) if resp.status().is_success() => serde_json::json!({ "reachable": true }),
        Ok(resp) => {
            serde_json::json!({ "reachable": false, "error": format!("HTTP {}", resp.status()) })
        }
        Err(e) => {
            serde_json::json!({ "reachable": false, "error": crate::ha_sync::describe_error(&e) })
        }
    })
}

/// The status block (`GET /api/ha/status`, and part of `GET /api/ha`).
pub(crate) async fn status_json(state: &AppState) -> serde_json::Value {
    let config = state.config.load_full();
    let ha = &config.ha;
    let dir = ha_dir(&config);
    let vrrp =
        read_trimmed(&dir.join("state")).and_then(|s| daygle_dns_core::ha::parse_state_file(&s));
    let helper_error = read_trimmed(&dir.join("last-error"));
    let vip = daygle_dns_core::ha::parse_virtual_address(&ha.virtual_address)
        .map(|n| n.addr().to_string())
        .unwrap_or_default();
    let holds = holds_vip(state, ha);
    let peer = if ha.enabled {
        peer_reachable(state, ha).await
    } else {
        None
    };
    let sync = crate::ha_sync::sync_state(state);
    let revision = if ha.is_primary() {
        crate::ha_sync::stored_revision(state).revision
    } else {
        0
    };
    let (threats, labels, exemptions) = state.ha.synced_ai.counts();
    let mut warnings = warnings(&config);
    let runtime_error = state.ha.runtime_error.lock().clone();
    if !runtime_error.is_empty() {
        warnings.push(runtime_error.clone());
    }
    let split_brain = ha.is_backup()
        && holds
        && state
            .ha
            .collision
            .lock()
            .is_some_and(|at| at.elapsed().as_secs() <= 2 * ha.sync_interval_secs + 60);
    if split_brain {
        warnings.push("Both nodes reported holding the floating address at the last successful poll. Check VRRP connectivity and isolate one owner.".into());
    }
    if ha.is_backup() && sync.primary_dhcp_enabled && config.dhcp.enabled && !sync.dhcp_failover {
        warnings.push(
            "DHCP is enabled on both nodes and they do not share leases: turn on DHCP failover on the primary's High Availability page, or turn DHCP off on one of them."
                .to_string(),
        );
    }
    let failover = ha.enabled
        && match ha.role {
            HaRole::Primary => ha.dhcp_failover,
            HaRole::Backup => sync.dhcp_failover,
        };
    if failover && config.dhcp.enabled {
        let own: Vec<&str> = config
            .dhcp
            .scopes
            .iter()
            .filter(|s| s.enabled && s.dns_servers.is_empty())
            .map(|s| s.name.as_str())
            .chain(
                config
                    .dhcp
                    .scopes_v6
                    .iter()
                    .filter(|s| s.enabled && s.dns_servers.is_empty())
                    .map(|s| s.name.as_str()),
            )
            .collect();
        if !own.is_empty() {
            warnings.push(format!(
                "DHCP failover: scope(s) {} list no DNS servers, so each node hands out its own address. List the floating address {vip} so clients keep working whichever node answered.",
                own.join(", ")
            ));
        }
    }
    if ha.is_backup() {
        warnings.extend(crate::ha_sync::certificate_warnings(state, &sync));
    }
    let witness = state.ha.witness.lock().clone();
    if let Some(w) = &witness {
        if !w.local {
            warnings.push("This node's DNS health check is failing, so it does not ask the witness for the lease: if it is cut off from its peer it will not hold the floating address.".to_string());
        }
        if !w.reachable {
            warnings.push(format!(
                "The witness at {} does not answer ({}). While the two nodes reach each other nothing changes; if they are also cut off from each other, neither will hold the floating address.",
                ha.witness_address, w.error
            ));
        }
        if !w.allowed {
            warnings.push("The witness check is failing: this node reaches neither its peer nor the witness's lease, so keepalived keeps it from holding the floating address (FAULT).".to_string());
        }
    } else if ha.uses_witness() {
        warnings.push("A witness is configured but this node has not asked it yet.".to_string());
    }
    if ha.is_primary() {
        if let Ok(signed) = state.catalog.store().orphaned_secondaries() {
            if !signed.is_empty() {
                warnings.push(signed_copies_warning(&signed));
            }
        }
    }
    let node = ha.display_name();
    let badge = if !ha.enabled {
        String::new()
    } else {
        let role = match ha.role {
            HaRole::Primary => "Primary",
            HaRole::Backup => "Backup",
        };
        if holds {
            format!("{role} · Holding {vip}")
        } else {
            format!("{role} · Standby")
        }
    };
    serde_json::json!({
        "enabled": ha.enabled,
        "role": ha.role,
        "node_name": node,
        "badge": badge,
        "virtual_address": vip,
        "holds_virtual_address": holds,
        "vrrp_state": vrrp.as_ref().map(|v| v.state.clone()),
        "vrrp_since": vrrp.as_ref().map(|v| v.since),
        "helper_error": helper_error,
        "helper_installed": dir.is_dir(),
        "peer": {
            "address": ha.peer_address,
            "url": ha.peer_url,
            "health": peer,
        },
        "revision": revision,
        "sync": sync,
        "runtime_error": runtime_error,
        "sync_error": state.ha.last_error.lock().clone(),
        "ai_source": if ha.is_primary() {
            Some(crate::ha_sync::AiSource::current(state, ha.sync_ai))
        } else { sync.ai_source.clone() },
        "synced_ai": {
            "threats": threats,
            "labels": labels,
            "exemptions": exemptions,
            "origin": state.ha.synced_ai.origin(),
        },
        "dhcp": {
            "failover": match ha.role {
                HaRole::Primary => ha.dhcp_failover,
                HaRole::Backup => sync.dhcp_failover,
            },
            "standby": state.dhcp.as_ref().and_then(|d| d.standby()),
        },
        "split_brain": split_brain,
        "witness": witness,
        "ai_standby": state.ai.as_ref().map(|ai| ai.ha_standby()),
        "model_sync": state.ha.models.lock().clone(),
        "warnings": warnings,
    })
}

/// `GET /api/ha/status`
pub async fn get_status(State(state): State<AppState>) -> Response {
    Json(status_json(&state).await).into_response()
}

#[derive(Debug, Deserialize)]
pub struct SyncedAiQuery {
    /// `threat`, `label` or `exempt`.
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// `GET /api/ha/synced-ai`: the AI results this backup copied from the
/// primary, read-only, so the console can show them as "From dns1's AI".
pub async fn get_synced_ai(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<SyncedAiQuery>,
) -> Response {
    use daygle_dns_authoritative::ha_store::SyncedAiKind;
    let kind = match query.kind.as_deref().unwrap_or("threat") {
        "threat" => SyncedAiKind::Threat,
        "label" => SyncedAiKind::Label,
        "exempt" => SyncedAiKind::Exempt,
        other => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("unknown kind {other:?}: use threat, label or exempt"),
            )
        }
    };
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let now = chrono::Utc::now().timestamp();
    let synced = &state.ha.synced_ai;
    let (items, total) = synced.list(kind, query.q.as_deref().unwrap_or(""), limit, now);
    Json(serde_json::json!({
        "origin": synced.origin(),
        "items": items,
        "total": total,
    }))
    .into_response()
}

/// `GET /api/ha`
pub async fn get_settings(State(state): State<AppState>) -> Response {
    let config = state.config.load_full();
    let settings = config.ha.clone();
    let version = ha_version(&state, &config).await;
    let preview = preview(&state, &settings);
    let secrets = run_blocking({
        let state = state.clone();
        move || secrets(&state)
    })
    .await;
    let fingerprint = run_blocking({
        let state = state.clone();
        move || own_fingerprint(&state)
    })
    .await;
    let interfaces: Vec<serde_json::Value> = interface_addresses()
        .into_iter()
        .map(|(name, ip)| serde_json::json!({ "name": name, "address": ip.to_string() }))
        .collect();
    // The page is not for read-only accounts, so these need no hiding.
    let secret_versions: serde_json::Map<String, serde_json::Value> =
        crate::handlers::secret_versions(&config)
            .ok()
            .and_then(|versions| versions.as_object().cloned())
            .into_iter()
            .flatten()
            .filter_map(|(name, version)| Some((name.strip_prefix("ha.")?.to_string(), version)))
            .collect();
    let response = Json(serde_json::json!({
        "settings": settings_view(&settings),
        "secret_versions": secret_versions,
        "node_name": settings.display_name(),
        "detected_interface": default_interface(),
        "interfaces": interfaces,
        "keepalived_preview": preview.as_ref().ok(),
        "keepalived_error": preview.err(),
        "console_fingerprint": fingerprint.as_deref().map(display_fingerprint),
        "console_https": config.web.https_enabled,
        "paired": match settings.role {
            HaRole::Primary => !secrets.peer_token_hash.is_empty(),
            HaRole::Backup => !secrets.peer_token.is_empty(),
        },
        "peer_token_created": (secrets.peer_token_created > 0).then_some(secrets.peer_token_created),
        "pinned_fingerprint": (!secrets.peer_fingerprint.is_empty()).then(|| display_fingerprint(&secrets.peer_fingerprint)),
        "status": status_json(&state).await,
    }))
    .into_response();
    version.tagged(response)
}

/// The version of `GET /api/ha`: the settings, and what pairing, promoting and
/// publishing the zones go by besides them.
async fn ha_version(
    state: &AppState,
    config: &DaygleConfig,
) -> Pair<HaSettings, (HaSecrets, String)> {
    let secrets = run_blocking({
        let state = state.clone();
        move || secrets(&state)
    })
    .await;
    let catalog_zone = config.authoritative.catalog_zone.clone();
    Pair(config.ha.clone(), (secrets, catalog_zone))
}

/// Refuse an action when the page is no longer the version in `If-Match`.
/// Call it with the lock that the action holds.
#[allow(clippy::result_large_err)]
async fn check_page(
    state: &AppState,
    config: &DaygleConfig,
    headers: &HeaderMap,
) -> Result<(), Response> {
    ha_version(state, config).await.check(headers, By::Both)
}

/// Save `[ha]` (persisted with the runtime settings, published live), then
/// stage keepalived for the root helper.
///
/// `If-Match` in `headers` must name the settings being replaced; a change
/// the server makes itself sends none.
async fn save_ha(
    state: &AppState,
    headers: &HeaderMap,
    mut settings: HaSettings,
) -> Result<(), Response> {
    let _write = state.config_write.lock().await;
    let old = (*state.config.load_full()).clone();
    ha_version(state, &old).await.check(headers, By::First)?;
    if settings.vrrp_password == crate::handlers::REDACTED_VALUE {
        settings.vrrp_password = old.ha.vrrp_password.clone();
    }
    if settings.witness_secret == crate::handlers::REDACTED_VALUE {
        settings.witness_secret = old.ha.witness_secret.clone();
    }
    settings.witness_address = settings.witness_address.trim().to_string();
    settings.node_name = settings.node_name.trim().to_string();
    settings.interface = settings.interface.trim().to_string();
    settings.virtual_address = settings.virtual_address.trim().to_string();
    settings.peer_address = settings.peer_address.trim().to_string();
    settings.peer_url = settings.peer_url.trim().trim_end_matches('/').to_string();
    if let Err(msg) = settings.check() {
        return Err(error_response(StatusCode::BAD_REQUEST, msg));
    }
    if settings.enabled {
        if let Err(msg) = KeepalivedParams::from_settings(&settings, default_interface().as_deref())
        {
            return Err(error_response(StatusCode::BAD_REQUEST, msg));
        }
    }
    let mut config = old.clone();
    config.ha = settings.clone();
    let store = state.catalog.store().clone();
    let overlay = RuntimeSettings::capture(&config);
    if let Err(e) = run_blocking(move || store.put_runtime_settings(&overlay)).await {
        return Err(map_err(e));
    }
    state.config.store(Arc::new(config));
    // Changing only AI settings should not reload VRRP.
    let ai_only = old.ha != settings
        && settings
            == HaSettings {
                sync_models: settings.sync_models,
                ai_failover_delay_secs: settings.ai_failover_delay_secs,
                sync_ai: settings.sync_ai,
                ..old.ha.clone()
            };
    let staged = if ai_only {
        Ok(true)
    } else {
        stage_keepalived(state, &settings, old.ha.enabled)
    };
    match staged {
        Ok(true) => {}
        Ok(false) if settings.enabled => state.logs.warn(
            "ha",
            "the High Availability helper is not installed (no HA directory); keepalived was not configured. Re-run install.sh."
                .to_string(),
        ),
        Ok(false) => {}
        Err(e) => {
            // Not staged: put back the settings saved and published above,
            // so what is saved still matches what keepalived runs.
            let store = state.catalog.store().clone();
            let overlay = RuntimeSettings::capture(&old);
            if let Err(err) = run_blocking(move || store.put_runtime_settings(&overlay)).await {
                state.logs.warn(
                    "ha",
                    format!("could not restore the previous High Availability settings: {err}"),
                );
            }
            state.config.store(Arc::new(old));
            return Err(error_response(StatusCode::BAD_REQUEST, e));
        }
    }
    *state.ha.unavailable.lock() = Default::default();
    *state.ha.collision.lock() = None;
    daygle_dns_core::alerts::resolve("ha:dual-owner");
    state.ha.models.lock().clear();
    if let Some(ai) = &state.ai {
        ai.set_ha_standby(settings.is_backup() && settings.ai_failover_delay_secs > 0);
    }
    if !settings.is_backup() {
        // Not (or no longer) a backup: nothing synced blocks here.
        state.ha.synced_ai.clear();
    }
    if !settings.is_primary() || !settings.sync_ai.shares_labels() {
        *state.ha.label_transfer.lock() = None;
    }
    if settings.is_backup() {
        state.ha.wake.notify_one();
    }
    state.logs.info(
        "ha",
        format!(
            "High Availability {} ({}, {})",
            if settings.enabled {
                "saved"
            } else {
                "turned off"
            },
            settings.role.as_str(),
            settings.display_name()
        ),
    );
    Ok(())
}

/// `PUT /api/ha`
pub async fn put_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(settings): Json<HaSettings>,
) -> Response {
    let sync_guard = state.ha.sync_lock.lock().await;
    if let Err(response) = save_ha(&state, &headers, settings).await {
        return response;
    }
    drop(sync_guard);
    get_settings(State(state)).await
}

/// `POST /api/ha/pairing-token` (primary): a new HA peer token, shown
/// once. The backup pastes it; it can only call `/api/ha/sync/*`.
pub async fn new_pairing_token(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let _sync = state.ha.sync_lock.lock().await;
    let config = state.config.load_full();
    if let Err(response) = check_page(&state, &config, &headers).await {
        return response;
    }
    if !config.ha.is_primary() {
        return error_response(
            StatusCode::CONFLICT,
            "turn High Availability on as the primary first",
        );
    }
    let token = format!("{PEER_TOKEN_PREFIX}{}", crate::random_hex::<32>());
    let hash = daygle_dns_core::auth::hash_token(&token);
    let result = run_blocking({
        let state = state.clone();
        move || {
            let mut secrets = secrets(&state);
            secrets.peer_token_hash = hash;
            secrets.peer_token_created = chrono::Utc::now().timestamp();
            state
                .catalog
                .store()
                .put_named_setting(SECRETS_KEY, &secrets)?;
            Ok::<_, daygle_dns_core::DaygleError>(own_fingerprint(&state))
        }
    })
    .await;
    match result {
        Ok(fingerprint) => Json(serde_json::json!({
            "token": token,
            "console_fingerprint": fingerprint.as_deref().map(display_fingerprint),
            "console_https": config.web.https_enabled,
        }))
        .into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeInput {
    pub url: String,
}

/// `POST /api/ha/pair/probe` (backup): the certificate the primary's
/// console presents, to compare with the one its HA page shows.
pub async fn pair_probe(Json(input): Json<ProbeInput>) -> Response {
    let url = input.url.trim().trim_end_matches('/').to_string();
    if let Err(msg) = daygle_dns_core::ha::check_peer_url(&url) {
        return error_response(StatusCode::BAD_REQUEST, msg);
    }
    match crate::ha_sync::probe_fingerprint(&url).await {
        Ok(fp) => {
            Json(serde_json::json!({ "fingerprint": display_fingerprint(&fp) })).into_response()
        }
        Err(e) => error_response(StatusCode::BAD_GATEWAY, e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairInput {
    pub url: String,
    pub token: String,
    pub fingerprint: String,
}

/// `POST /api/ha/pair` (backup): store the token and the pinned
/// certificate, sync everything once, then follow the primary's catalog
/// zone so its zones appear here as secondaries.
pub async fn pair(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<PairInput>,
) -> Response {
    let sync_guard = state.ha.sync_lock.lock().await;
    let config = state.config.load_full();
    if let Err(response) = check_page(&state, &config, &headers).await {
        return response;
    }
    if !config.ha.is_backup() {
        return error_response(
            StatusCode::CONFLICT,
            "turn High Availability on as the backup first",
        );
    }
    let url = input.url.trim().trim_end_matches('/').to_string();
    if let Err(msg) = daygle_dns_core::ha::check_peer_url(&url) {
        return error_response(StatusCode::BAD_REQUEST, msg);
    }
    let token = input.token.trim().to_string();
    if !token.starts_with(PEER_TOKEN_PREFIX) || token.len() < PEER_TOKEN_PREFIX.len() + 32 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "that is not a pairing token (it starts with dgl_ha_)",
        );
    }
    let Some(fingerprint) = normalize_fingerprint(&input.fingerprint) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "the certificate fingerprint must be 32 bytes of hex (AB:CD:...)",
        );
    };
    let previous = run_blocking({
        let state = state.clone();
        move || secrets(&state)
    })
    .await;
    let mut updated = previous.clone();
    updated.peer_token = token;
    updated.peer_fingerprint = fingerprint;
    if let Err(e) = run_blocking({
        let state = state.clone();
        let updated = updated.clone();
        move || {
            state
                .catalog
                .store()
                .put_named_setting(SECRETS_KEY, &updated)
        }
    })
    .await
    {
        return map_err(e);
    }
    // A pairing that cannot be saved or cannot sync is not kept: the old
    // secrets, and the old peer URL when `old_url` is given, stand again.
    let restore = |previous: HaSecrets, old_url: Option<String>| {
        let state = state.clone();
        async move {
            let store = state.catalog.store().clone();
            let _ = run_blocking(move || store.put_named_setting(SECRETS_KEY, &previous)).await;
            if let Some(peer_url) = old_url {
                let ha = HaSettings {
                    peer_url,
                    ..state.config.load().ha.clone()
                };
                let _ = save_ha(&state, &HeaderMap::new(), ha).await;
            }
        }
    };
    let url_changed = config.ha.peer_url != url;
    if url_changed {
        let mut ha = config.ha.clone();
        ha.peer_url = url;
        if let Err(response) = save_ha(&state, &HeaderMap::new(), ha).await {
            restore(previous, None).await;
            return response;
        }
    }
    match crate::ha_sync::sync_locked(&state, true, &sync_guard).await {
        Ok(outcome) => {
            let catalog =
                crate::ha_sync::follow_primary_catalog(&state, &outcome.catalog_zone).await;
            Json(serde_json::json!({
                "revision": outcome.revision,
                "primary": outcome.primary_node,
                "catalog_zone": catalog,
                "status": status_json(&state).await,
            }))
            .into_response()
        }
        Err(e) => {
            restore(previous, url_changed.then(|| config.ha.peer_url.clone())).await;
            error_response(
                StatusCode::BAD_GATEWAY,
                format!("the first sync failed: {e}"),
            )
        }
    }
}

/// `POST /api/ha/sync/now` (backup, admin): pull from the primary now.
pub async fn sync_now(State(state): State<AppState>) -> Response {
    if !state.config.load().ha.is_backup() {
        return error_response(StatusCode::CONFLICT, "only a backup syncs");
    }
    match crate::ha_sync::sync_once(&state, true).await {
        Ok(outcome) => Json(serde_json::json!({
            "revision": outcome.revision,
            "applied": outcome.applied,
            "runtime_error": state.ha.runtime_error.lock().clone(),
            "primary": outcome.primary_node,
        }))
        .into_response(),
        Err(e) => error_response(StatusCode::BAD_GATEWAY, e),
    }
}

/// `POST /api/ha/promote` (backup): the primary is gone for good. This
/// node becomes the primary: it stops pulling, the certificates copied
/// from the old primary become its own (renewed by its own ACME), and the
/// synced AI results are dropped.
pub async fn promote(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let _sync = state.ha.sync_lock.lock().await;
    let config = state.config.load_full();
    if let Err(response) = check_page(&state, &config, &headers).await {
        return response;
    }
    if !config.ha.is_backup() {
        return error_response(StatusCode::CONFLICT, "this node is not a backup");
    }
    let mut ha = config.ha.clone();
    ha.role = HaRole::Primary;
    let sync = crate::ha_sync::sync_state(&state);
    // DHCP failover stays as the old primary had it, so a new backup paired
    // with this node takes the DHCP settings and leases over again.
    ha.dhcp_failover = sync.dhcp_failover;
    if let Some(source) = sync.ai_source {
        ha.sync_ai = source.selection;
    }
    let primary = sync.primary_node;
    // The zones first: if taking them over fails, the node is still a
    // backup and promoting again retries.
    let zones = match take_over_zones(&state, config.ha.peer_ip()).await {
        Ok(zones) => zones,
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("not promoted: the zones copied from the old primary could not be taken over ({e}). Try again."),
            )
        }
    };
    if let Err(response) = save_ha(&state, &HeaderMap::new(), ha).await {
        return response;
    }
    let result = run_blocking({
        let state = state.clone();
        move || -> daygle_dns_core::Result<Vec<String>> {
            let store = state.catalog.store();
            let synced = synced_certificates(&state);
            let mut acme = Vec::new();
            for (name, meta) in &synced {
                if let Some(mut cert) = meta.acme.clone() {
                    cert.name = name.clone();
                    cert.status = "valid".to_string();
                    store.put_acme_certificate(&cert)?;
                    acme.push(name.clone());
                }
            }
            store
                .put_named_setting(SYNCED_CERTS_KEY, &BTreeMap::<String, SyncedCertMeta>::new())?;
            store.clear_synced_ai_results()?;
            let mut secrets = secrets(&state);
            secrets.peer_token.clear();
            secrets.peer_fingerprint.clear();
            store.put_named_setting(SECRETS_KEY, &secrets)?;
            Ok(acme)
        }
    })
    .await;
    match result {
        Ok(acme) => {
            let message = format!(
                "promoted to primary (was the backup of {})",
                if primary.is_empty() {
                    "the old primary"
                } else {
                    &primary
                }
            );
            state.logs.info("ha", message.clone());
            crate::audit::record(
                &state,
                daygle_dns_authoritative::store::AuditEntry {
                    id: 0,
                    ts: chrono::Utc::now().timestamp(),
                    username: "ha".to_string(),
                    via: "ha".to_string(),
                    client: String::new(),
                    action: message,
                    method: "POST".to_string(),
                    path: "/api/ha/promote".to_string(),
                    status: 200,
                },
            );
            if !zones.adopted.is_empty() {
                state.logs.info(
                    "ha",
                    format!(
                        "took over {} zone(s) copied from {}: {}",
                        zones.adopted.len(),
                        if primary.is_empty() {
                            "the old primary"
                        } else {
                            &primary
                        },
                        zones.adopted.join(", ")
                    ),
                );
            }
            if !zones.signed.is_empty() {
                state.logs.warn("ha", signed_copies_warning(&zones.signed));
            }
            Json(serde_json::json!({
                "role": "primary",
                "acme_enabled": acme,
                "zones_adopted": zones.adopted,
                "zones_signed": zones.signed,
            }))
            .into_response()
        }
        Err(e) => map_err(e),
    }
}

/// The warning for signed zones a promoted backup kept as the old primary
/// signed them.
fn signed_copies_warning(zones: &[String]) -> String {
    format!(
        "Signed zone(s) {} were copied from the old primary and are served exactly as it signed them, read-only. This node has no keys to sign them again, so their signatures will expire. For each one: export the zone, delete it, import the exported file, sign it, and give the parent zone the new DS record.",
        zones.join(", ")
    )
}

/// The address of a catalog master (`IP`, `IP:port` or `[IPv6]:port`).
fn master_ip(master: &str) -> Option<IpAddr> {
    let master = master.trim();
    master
        .parse()
        .ok()
        .or_else(|| master.parse::<std::net::SocketAddr>().ok().map(|a| a.ip()))
}

/// A promoted backup takes over the zones it copied from `old_primary`
/// through its catalog zone: unsigned copies become its own (editable, and
/// published to a new backup), signed copies are kept as served. The
/// catalog is then no longer followed, which deletes none of them.
async fn take_over_zones(
    state: &AppState,
    old_primary: Option<IpAddr>,
) -> Result<daygle_dns_authoritative::ha_store::AdoptedZones, String> {
    let mut zones = daygle_dns_authoritative::ha_store::AdoptedZones::default();
    let Some(old_primary) = old_primary else {
        return Ok(zones);
    };
    let _write = state.config_write.lock().await;
    let old = (*state.config.load_full()).clone();
    let (followed, kept): (Vec<_>, Vec<_>) = old
        .authoritative
        .catalog_consumers
        .iter()
        .cloned()
        .partition(|c| {
            c.masters.iter().any(|m| {
                master_ip(m).map(|ip| ip.to_canonical()) == Some(old_primary.to_canonical())
            })
        });
    if followed.is_empty() {
        return Ok(zones);
    }
    let store = state.catalog.store().clone();
    let names: Vec<String> = followed.iter().map(|c| c.name.clone()).collect();
    zones = run_blocking(move || {
        let mut all = daygle_dns_authoritative::ha_store::AdoptedZones::default();
        for name in &names {
            let adopted = store.adopt_catalog_zones(name)?;
            all.adopted.extend(adopted.adopted);
            all.signed.extend(adopted.signed);
        }
        Ok::<_, daygle_dns_core::DaygleError>(all)
    })
    .await
    .map_err(|e| e.to_string())?;
    if let Some(refresher) = &state.secondary_refresher {
        for name in zones.adopted.iter().chain(&zones.signed) {
            refresher.remove_zone(name);
        }
    }
    for name in zones.adopted.iter().chain(&zones.signed) {
        daygle_dns_core::alerts::resolve(&format!("secondary:{name}"));
    }
    let mut config = old.clone();
    config.authoritative.catalog_consumers = kept;
    let store = state.catalog.store().clone();
    let overlay = RuntimeSettings::capture(&config);
    run_blocking(move || store.put_runtime_settings(&overlay))
        .await
        .map_err(|e| e.to_string())?;
    state.config.store(Arc::new(config));
    let catalog = state.catalog.clone();
    run_blocking(move || catalog.reload())
        .await
        .map_err(|e| e.to_string())?;
    Ok(zones)
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ZonesInput {
    /// The catalog zone to publish; empty keeps the current one, or uses
    /// `catalog.ha.invalid`.
    pub catalog_zone: String,
}

/// `POST /api/ha/zones` (primary, after the console asked): publish a
/// catalog zone and let the backup transfer and be notified of every zone,
/// so zones made later appear on the backup too.
pub async fn setup_zones(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<ZonesInput>>,
) -> Response {
    let input = body.map(|Json(i)| i).unwrap_or_default();
    let _write = state.config_write.lock().await;
    let old = (*state.config.load_full()).clone();
    if let Err(response) = check_page(&state, &old, &headers).await {
        return response;
    }
    if !old.ha.is_primary() {
        return error_response(StatusCode::CONFLICT, "only the primary publishes zones");
    }
    let Some(peer) = old.ha.peer_ip() else {
        return error_response(StatusCode::BAD_REQUEST, "set the backup's address first");
    };
    let mut config = old.clone();
    let wanted = daygle_dns_core::config::normalize_zone_name(&input.catalog_zone);
    if !wanted.is_empty() {
        config.authoritative.catalog_zone = wanted;
    } else if config.authoritative.catalog_zone.is_empty() {
        config.authoritative.catalog_zone = "catalog.ha.invalid".to_string();
    }
    let host = match peer {
        IpAddr::V4(_) => format!("{peer}/32"),
        IpAddr::V6(_) => format!("{peer}/128"),
    };
    config.authoritative.axfr_enabled = true;
    if !config
        .authoritative
        .axfr_networks
        .iter()
        .any(|n| daygle_dns_core::config::parse_network(n).is_some_and(|net| net.contains(&peer)))
    {
        config.authoritative.axfr_networks.push(host);
    }
    let notify_was_on = old.authoritative.notify_enabled;
    config.authoritative.notify_enabled = true;
    if !config.authoritative.notify_targets.iter().any(|t| {
        t.trim().split(':').next() == Some(&peer.to_string()) || t.trim() == peer.to_string()
    }) {
        config.authoritative.notify_targets.push(peer.to_string());
    }
    if let Err(e) = config.validate() {
        return error_response(StatusCode::BAD_REQUEST, e.to_string());
    }
    let store = state.catalog.store().clone();
    let overlay = RuntimeSettings::capture(&config);
    if let Err(e) = run_blocking(move || store.put_runtime_settings(&overlay)).await {
        return map_err(e);
    }
    state.config.store(Arc::new(config.clone()));
    let resolved = config.with_networks_resolved();
    state.catalog.update_gate_settings(
        resolved.authoritative.axfr_enabled,
        resolved.authoritative.axfr_networks.clone(),
        resolved.authoritative.allow_dynamic_updates,
        resolved.authoritative.update_networks.clone(),
    );
    let name = config.authoritative.catalog_zone.clone();
    let catalog = state.catalog.clone();
    let published = run_blocking(move || catalog.set_catalog_zone(&name)).await;
    if let Err(e) = published {
        return map_err(e);
    }
    state.ha.poke();
    Json(serde_json::json!({
        "catalog_zone": config.authoritative.catalog_zone,
        "axfr_networks": config.authoritative.axfr_networks,
        "notify_targets": config.authoritative.notify_targets,
        // The NOTIFY sender is built at start-up.
        "restart_needed": !notify_was_on,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedInput {
    pub shared: bool,
}

/// Refuse when the certificate is no longer the version in `If-Match`.
fn check_certificate(
    store: &daygle_dns_authoritative::ZoneStore,
    name: &str,
    headers: &HeaderMap,
) -> daygle_dns_core::Result<()> {
    let found = store.certificate_state(name)?;
    let version = found.as_ref().map(crate::handlers::certificate_version);
    if version.is_none_or(|now| crate::version::matches(headers, &now)) {
        return Ok(());
    }
    Err(daygle_dns_core::DaygleError::Changed(
        "the certificate".to_string(),
    ))
}

/// `PUT /api/ha/certificates/{name}/shared` (primary): share a
/// certificate with the backup (with its private key), or stop.
pub async fn set_certificate_shared(
    State(state): State<AppState>,
    UrlPath(name): UrlPath<String>,
    headers: HeaderMap,
    Json(input): Json<SharedInput>,
) -> Response {
    if state.config.load().ha.is_backup() {
        return error_response(StatusCode::CONFLICT, "only the primary shares certificates");
    }
    let result = run_blocking({
        let state = state.clone();
        let name = name.clone();
        move || -> daygle_dns_core::Result<bool> {
            let store = state.catalog.store();
            if store.get_tls_certificate(&name)?.is_none() {
                return Ok(false);
            }
            check_certificate(store, &name, &headers)?;
            store.update_named_setting(SHARED_CERTS_KEY, |shared: &mut BTreeSet<String>| {
                if input.shared {
                    shared.insert(name);
                } else {
                    shared.remove(&name);
                }
                Ok(())
            })?;
            Ok(true)
        }
    })
    .await;
    match result {
        Ok(true) => {
            state.ha.poke();
            Json(serde_json::json!({ "name": name, "shared": input.shared })).into_response()
        }
        Ok(false) => error_response(
            StatusCode::NOT_FOUND,
            format!("no certificate named '{name}'"),
        ),
        Err(e) => map_err(e),
    }
}

/// `POST /api/ha/certificates/{name}/localize` (backup): make a
/// certificate copied from the primary this node's own, renewed by this
/// node's ACME (for a primary that has been down a long time).
pub async fn localize_certificate(
    State(state): State<AppState>,
    UrlPath(name): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    let _sync = state.ha.sync_lock.lock().await;
    let result = run_blocking({
        let state = state.clone();
        let name = name.clone();
        move || -> daygle_dns_core::Result<Option<bool>> {
            let store = state.catalog.store();
            let mut synced = synced_certificates(&state);
            let Some(meta) = synced.remove(&name) else {
                return Ok(None);
            };
            check_certificate(store, &name, &headers)?;
            let acme = match meta.acme {
                Some(mut cert) => {
                    cert.name = name.clone();
                    cert.status = "valid".to_string();
                    store.put_acme_certificate(&cert)?;
                    true
                }
                None => false,
            };
            store.put_named_setting(SYNCED_CERTS_KEY, &synced)?;
            Ok(Some(acme))
        }
    })
    .await;
    match result {
        Ok(Some(acme)) => {
            state.logs.info(
                "ha",
                format!("certificate '{name}' is now this node's own (no longer synced)"),
            );
            Json(serde_json::json!({ "name": name, "acme": acme })).into_response()
        }
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            format!("'{name}' is not a certificate synced from the primary"),
        ),
        Err(e) => map_err(e),
    }
}

/// The message a write to a synced section gets on the backup.
pub(crate) fn backup_message(config: &DaygleConfig, primary: &str) -> String {
    let primary = if primary.is_empty() {
        "the primary".to_string()
    } else {
        primary.to_string()
    };
    format!(
        "This is the backup ({}). Settings are managed on {primary} and copied here; make this change on {primary}.",
        config.ha.display_name()
    )
}

/// A 409 for a write to synced data on the backup.
pub(crate) fn backup_conflict(state: &AppState) -> Response {
    let config = state.config.load();
    let primary = crate::ha_sync::sync_state(state).primary_node;
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": backup_message(&config, &primary),
            "ha_backup": true,
            "primary": primary,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints() {
        let fp = "AB:cd:".to_string() + &"00:".repeat(29) + "ff";
        let n = normalize_fingerprint(&fp).unwrap();
        assert_eq!(n.len(), 64);
        assert!(display_fingerprint(&n).starts_with("AB:CD:00"));
        assert!(normalize_fingerprint("abc").is_none());
    }

    #[test]
    fn dhcp_serves_only_on_the_vip_holder_with_failover() {
        let mut ha = HaSettings {
            enabled: true,
            virtual_address: "10.0.0.5/24".to_string(),
            ..HaSettings::default()
        };
        // Without failover DHCP is the node's own business.
        assert_eq!(dhcp_standby(&ha, true, false), None);
        ha.dhcp_failover = true;
        assert_eq!(dhcp_standby(&ha, false, true), None);
        assert_eq!(
            dhcp_standby(&ha, false, false).as_deref(),
            Some("the other node holds the floating address 10.0.0.5")
        );
        // A backup goes by the primary's setting, not its own.
        ha.role = HaRole::Backup;
        assert_eq!(dhcp_standby(&ha, false, false), None);
        assert!(dhcp_standby(&ha, true, false).is_some());
        assert_eq!(dhcp_standby(&ha, true, true), None);
        // HA off: always serves.
        ha.enabled = false;
        assert_eq!(dhcp_standby(&ha, true, false), None);
    }

    #[test]
    fn an_ipv6_floating_address_warns_that_the_vrrp_password_is_ignored() {
        let mut config = DaygleConfig::default();
        config.server.listen = "::".to_string();
        config.ha = HaSettings {
            enabled: true,
            virtual_address: "2001:db8::5/64".to_string(),
            peer_address: "2001:db8::7".to_string(),
            peer_url: "https://dns2.example.net:8443".to_string(),
            ..HaSettings::default()
        };
        let ignored = |w: &Vec<String>| w.iter().any(|w| w.contains("no authentication"));
        assert!(!ignored(&warnings(&config)));
        config.ha.vrrp_password = "secret".to_string();
        assert!(ignored(&warnings(&config)));
        config.ha.virtual_address = "192.0.2.5/24".to_string();
        config.ha.peer_address = "192.0.2.7".to_string();
        assert!(!ignored(&warnings(&config)));
    }
}
