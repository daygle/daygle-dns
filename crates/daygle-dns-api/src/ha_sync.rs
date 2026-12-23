//! One-way configuration sync, primary → backup (High Availability).
//!
//! **The primary** serves a versioned snapshot of everything that is
//! synced (`GET /api/ha/sync/snapshot`) and a revision number
//! (`GET /api/ha/sync/revision`). The revision is derived from a digest of
//! the snapshot: whenever the digest differs from the last one stored, the
//! revision goes up by one. No write path can forget to bump it, because
//! none has to. After any change made through the API (and every 30 s, for
//! changes the AI makes) the primary tells the backup
//! (`POST /api/ha/sync/notify`) so it pulls within seconds.
//!
//! **The backup** polls the revision every `ha.sync_interval_secs` (and at
//! once when notified), and when it changed, pulls the snapshot and applies
//! it live. Persist the complete snapshot and revision in one transaction.
//! Only publish changes and rebind affected listeners after commit.
//!
//! **What syncs** is decided in one place: [`synced_settings`] (with
//! [`LOCAL_SECTIONS`]), [`daygle_dns_authoritative::ha_store::SYNC_TABLES`],
//! the certificates marked shared, and the AI's results. Never: `[ha]`,
//! `[ai]`, the web console's listeners, logging, update checks, the
//! zone-replication settings, anything in the TOML file, logs, stats.
//!
//! **Security.** The sync endpoints take only the HA peer token (stored
//! hashed on the primary) and only from the configured `ha.peer_address`,
//! checked against the socket's peer (never a PROXY-protocol or
//! `X-Forwarded-For` address). The backup pulls over HTTPS and pins the
//! primary's certificate by its SHA-256 fingerprint. The notify call
//! carries nothing and only triggers a poll (which is authenticated), so
//! it is checked by address alone.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use daygle_dns_authoritative::ha_store::{SyncRow, SyncedAiKind, SyncedAiResult, USER_TABLES};
use daygle_dns_core::config::{DaygleConfig, RuntimeSettings};
use daygle_dns_core::dhcp::{DhcpLease, DhcpSettings};
use daygle_dns_core::ha::AiSyncSettings;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::ha::{self, SyncedCertMeta};
use crate::handlers::run_blocking;
use crate::AppState;

/// The snapshot format. A backup refuses a snapshot from a newer schema
/// (and says to upgrade it) rather than misread it.
pub const SNAPSHOT_SCHEMA: u32 = 1;
/// Most AI labels a backup keeps (the rest are dropped, with a warning).
pub const MAX_SYNCED_LABELS: usize = 500_000;
/// AI labels per page of `GET /api/ha/sync/ai-labels`.
const LABEL_PAGE: usize = 20_000;
/// How often the primary looks for changes nothing announced (the AI's).
const PRIMARY_CHECK: Duration = Duration::from_secs(30);

pub(crate) const REVISION_KEY: &str = "ha_revision";
pub(crate) const SYNC_STATE_KEY: &str = "ha_sync_state";

/// `RuntimeSettings` sections that stay per node.
pub const LOCAL_SECTIONS: &[&str] = &[
    "ha",      // This node's part in the pair.
    "ai",      // The backup may not run the AI.
    "web",     // Each node's console and certificate.
    "dhcp",    // Copied separately for DHCP failover.
    "updates", // Each node updates itself.
    "logging", // Query log storage holds a local directory.
];

/// `RuntimeSettings` sections the backup copies (some fields of `dot`,
/// `doh`, `doq` and `authoritative` stay local: see [`synced_settings`]).
pub const SYNCED_SECTIONS: &[&str] = &[
    "recursive",
    "dot",
    "doh",
    "doq",
    "policy",
    "authoritative",
    "display",
    "syslog",
    "log_export",
    "telemetry",
    "dnstap",
    "dns64",
    "ecs",
    "networks",
    "alerts",
    "rrl",
    "rpz",
    "block_page",
    "ddr",
    "accounts",
    "reports",
    "server",
    "api",
    "rate_limit",
];

/// The last revision the primary handed out, and the digest it was for.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct RevisionState {
    pub revision: u64,
    pub digest: String,
}

/// The backup's view of the sync.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncState {
    /// The revision last applied.
    pub revision: Option<u64>,
    /// The primary's node name.
    pub primary_node: String,
    /// When the last revision was applied (unix seconds).
    pub synced_at: i64,
    /// When the primary was last asked.
    pub last_attempt: i64,
    /// When the primary last answered.
    pub last_contact: i64,
    pub last_error: String,
    /// The digest of the AI labels held.
    pub labels_digest: String,
    /// Last applied primary selection and model status, absent on older peers.
    pub ai_source: Option<AiSource>,
    /// Whether the snapshot carried the console users.
    pub users_synced: bool,
    pub primary_dhcp_enabled: bool,
    /// The primary turned on DHCP failover: its `[dhcp]` is copied here and
    /// this node serves DHCP only while it holds the floating address.
    pub dhcp_failover: bool,
    /// The snapshot carried the primary's ACME settings (CA, email, DNS
    /// challenge token): they are read-only here.
    pub acme_synced: bool,
}

/// A certificate shared with the backup, private key included.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SharedCertificate {
    pub name: String,
    pub server_name: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub created_at: String,
    /// How the primary renews it (used only if the backup takes it over).
    #[serde(default)]
    pub acme: Option<daygle_dns_authoritative::store::AcmeCertificate>,
}

/// Display-only metadata. Never copy local paths, credentials or model files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AiSource {
    pub selection: AiSyncSettings,
    pub backend: Option<String>,
    pub enforce: bool,
}

impl AiSource {
    pub(crate) fn current(state: &AppState, selection: AiSyncSettings) -> Self {
        let engine = state.ai.as_ref();
        Self {
            selection,
            backend: engine.map(|ai| ai.backend_name()),
            enforce: engine.is_some_and(|ai| {
                ai.settings.load().mode == daygle_dns_core::config::AiMode::Enforce
            }),
        }
    }
}

/// What the primary's AI found (results only, never the AI itself).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AiResults {
    pub source: Option<AiSource>,
    /// Enforced threat blocks are shared by the primary.
    pub enforce: bool,
    /// The primary's block snapshot.
    pub threats: Vec<SyncedAiResult>,
    /// Explicit allow overrides. A correction only withdraws the corresponding threat.
    pub exemptions: Vec<SyncedAiResult>,
    /// The labels are paged separately (`/api/ha/sync/ai-labels`); this
    /// says whether they changed.
    pub labels_digest: String,
    pub labels_count: usize,
}

/// The synced state of the primary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: u32,
    #[serde(default)]
    pub revision: u64,
    pub node_name: String,
    pub settings: RuntimeSettings,
    pub tables: BTreeMap<String, Vec<SyncRow>>,
    /// Whether the user tables are included (`ha.sync_users`).
    pub users: bool,
    pub certificates: Vec<SharedCertificate>,
    pub ai: AiResults,
    /// The catalog zone the primary publishes (the backup follows it).
    pub catalog_zone: String,
    pub dhcp_enabled: bool,
    /// What the primary keeps beside its zones' records (weights, failover
    /// priorities, health checks, aliases): a zone transfer does not carry
    /// them. Absent from an older primary's snapshot.
    #[serde(default)]
    pub zone_extras: Vec<daygle_dns_authoritative::ha_store::ZoneExtra>,
    /// The primary's `ha.dhcp_failover`.
    #[serde(default)]
    pub dhcp_failover: bool,
    /// With DHCP failover, the primary's `[dhcp]` (its test ports left
    /// out: those stay each node's own).
    #[serde(default)]
    pub dhcp: Option<DhcpSettings>,
    /// The primary's ACME settings (CA, email, Cloudflare token), so this
    /// node can renew the shared certificates once it is promoted or makes
    /// one its own, and request its own. `None`: never saved there, or an
    /// older primary; the backup then keeps its own.
    #[serde(default)]
    pub acme: Option<crate::acme::AcmeSettings>,
}

/// `[dhcp]` as the other node gets it.
fn shared_dhcp(settings: &DhcpSettings) -> DhcpSettings {
    DhcpSettings {
        port_v4: 0,
        port_v6: 0,
        ..settings.clone()
    }
}

/// What the backup copies of `config`: [`RuntimeSettings::capture`] minus
/// the per-node sections and fields.
pub fn synced_settings(config: &DaygleConfig, shared: &BTreeSet<String>) -> RuntimeSettings {
    let mut s = RuntimeSettings::capture(config);
    s.ha = None;
    s.ai = None;
    s.web = None;
    s.dhcp = None;
    s.updates = None;
    s.logging = None;
    // Ports and file paths are the TOML file's; a certificate assignment
    // syncs only when it names a shared certificate.
    let keep_cert = |cert: &mut Option<String>| {
        if cert.as_ref().is_some_and(|name| !shared.contains(name)) {
            *cert = None;
        }
    };
    for listener in [s.dot.as_mut(), s.doq.as_mut()].into_iter().flatten() {
        listener.port = None;
        listener.cert_path = None;
        listener.key_path = None;
        keep_cert(&mut listener.certificate);
    }
    if let Some(doh) = s.doh.as_mut() {
        doh.port = None;
        doh.cert_path = None;
        doh.key_path = None;
        keep_cert(&mut doh.certificate);
    }
    // Zone replication runs the other way on each node.
    if let Some(a) = s.authoritative.as_mut() {
        a.catalog_zone = None;
        a.catalog_consumers = None;
        a.notify_enabled = None;
        a.notify_targets = None;
        a.notify_listen_enabled = None;
        a.axfr_enabled = None;
        a.axfr_networks = None;
        a.xot_ca_certs = None;
    }
    s
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn sync_state(state: &AppState) -> SyncState {
    state
        .catalog
        .store()
        .get_named_setting(SYNC_STATE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn put_sync_state(state: &AppState, sync: &SyncState) {
    if let Err(e) = state
        .catalog
        .store()
        .put_named_setting(SYNC_STATE_KEY, sync)
    {
        tracing::warn!("cannot store the HA sync state: {e}");
    }
}

pub(crate) fn stored_revision(state: &AppState) -> RevisionState {
    state
        .catalog
        .store()
        .get_named_setting(REVISION_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

// ---- Primary: building the snapshot -----------------------------------

/// The AI's category labels, sorted (empty with the AI off).
fn ai_labels(state: &AppState) -> Vec<SyncedAiResult> {
    let Some(ai) = &state.ai else {
        return Vec::new();
    };
    let snapshot = ai.category_snapshot();
    let snapshot = snapshot.load();
    let mut labels: Vec<SyncedAiResult> = snapshot
        .iter()
        .map(|(domain, c)| SyncedAiResult {
            domain: domain.clone(),
            category: c.category.clone(),
            expires_at: c.expires_at,
            exact_host: false,
            can_block: c.can_block,
        })
        .collect();
    labels.sort_by(|a, b| a.domain.cmp(&b.domain));
    labels
}

fn digest_of<T: Serialize>(value: &T) -> String {
    // Through `Value`, whose maps are sorted: the same data always digests
    // the same, whatever order a hash map held it in.
    let canonical = serde_json::to_value(value)
        .and_then(|v| serde_json::to_vec(&v))
        .unwrap_or_default();
    ha::hex(&ha::sha256(&canonical))
}

/// Build the snapshot (revision 0) and the AI labels. Blocking.
fn build_snapshot(state: &AppState) -> daygle_dns_core::Result<(Snapshot, Vec<SyncedAiResult>)> {
    let config = state.config.load_full();
    let store = state.catalog.store();
    let shared = ha::shared_certificates(state);
    let mut tables = BTreeMap::new();
    for table in daygle_dns_authoritative::ha_store::SYNC_TABLES {
        if !config.ha.sync_users && USER_TABLES.contains(&table.name) {
            continue;
        }
        tables.insert(table.name.to_string(), store.export_sync_table(table.name)?);
    }
    let mut certificates = Vec::new();
    for name in &shared {
        if let Some(cert) = store.get_tls_certificate(name)? {
            certificates.push(SharedCertificate {
                name: cert.name,
                server_name: cert.server_name,
                cert_pem: cert.cert_pem,
                key_pem: cert.key_pem,
                created_at: cert.created_at,
                acme: store.get_acme_certificate(name)?,
            });
        }
    }
    let selection = config.ha.sync_ai;
    let source = AiSource::current(state, selection);
    let mut ai = AiResults {
        enforce: selection.enabled && selection.threats && source.enforce,
        source: Some(source),
        ..Default::default()
    };
    let labels = if selection.shares_labels() {
        ai_labels(state)
    } else {
        Vec::new()
    };
    if let Some(engine) = &state.ai {
        if ai.enforce {
            let blocks = engine.snapshot();
            let blocks = blocks.load();
            ai.threats = blocks
                .iter()
                .map(|(domain, b)| SyncedAiResult {
                    domain: domain.clone(),
                    category: b.category.clone(),
                    expires_at: b.expires_at,
                    exact_host: b.exact_host,
                    can_block: true,
                })
                .collect();
            ai.threats.sort_by(|a, b| a.domain.cmp(&b.domain));
        }
        if selection.enabled && selection.exemptions {
            let mut exempt: Vec<SyncedAiResult> = engine
                .store
                .allow_overrides()?
                .into_iter()
                .map(|domain| SyncedAiResult {
                    domain,
                    category: String::new(),
                    expires_at: i64::MAX,
                    exact_host: false,
                    can_block: false,
                })
                .collect();
            exempt.sort_by(|a, b| a.domain.cmp(&b.domain));
            ai.exemptions = exempt;
        }
    }
    ai.labels_digest = digest_of(&labels);
    ai.labels_count = labels.len();
    Ok((
        Snapshot {
            schema: SNAPSHOT_SCHEMA,
            revision: 0,
            node_name: config.ha.display_name(),
            settings: synced_settings(&config, &shared),
            tables,
            users: config.ha.sync_users,
            certificates,
            ai,
            catalog_zone: config.authoritative.catalog_zone.clone(),
            dhcp_enabled: config.dhcp.enabled,
            zone_extras: store.export_zone_extras()?,
            dhcp_failover: config.ha.dhcp_failover,
            dhcp: config.ha.dhcp_failover.then(|| shared_dhcp(&config.dhcp)),
            acme: crate::acme::stored_settings(store)?,
        },
        labels,
    ))
}

/// The snapshot with its revision: the revision goes up by one whenever
/// the snapshot's digest is not the one last handed out.
pub(crate) async fn current_snapshot(
    state: &AppState,
) -> daygle_dns_core::Result<(Snapshot, Vec<SyncedAiResult>)> {
    let _lock = state.ha.revision_lock.lock().await;
    let state = state.clone();
    run_blocking(move || {
        let (mut snapshot, labels) = build_snapshot(&state)?;
        let digest = digest_of(&snapshot);
        let mut stored = stored_revision(&state);
        if stored.digest != digest {
            stored.revision += 1;
            stored.digest = digest;
            state
                .catalog
                .store()
                .put_named_setting(REVISION_KEY, &stored)?;
        }
        snapshot.revision = stored.revision;
        Ok((snapshot, labels))
    })
    .await
}

// ---- Primary: endpoints ------------------------------------------------

/// `GET /api/ha/sync/revision`
pub async fn get_revision(State(state): State<AppState>) -> Response {
    match current_snapshot(&state).await {
        Ok((snapshot, _)) => Json(serde_json::json!({
            "holds_virtual_address": ha::holds_vip(&state, &state.config.load().ha),
            "sync_models": state.config.load().ha.sync_models,
            "revision": snapshot.revision,
            "schema": SNAPSHOT_SCHEMA,
            "labels_digest": snapshot.ai.labels_digest,
        }))
        .into_response(),
        Err(e) => crate::handlers::map_err(e),
    }
}

#[derive(Deserialize)]
pub struct SnapshotRequest {
    #[serde(default)]
    ha_alerts: bool,
    /// Digest already loaded by the backup. Absent on older clients.
    labels_digest: Option<String>,
}

/// `GET /api/ha/sync/snapshot`
pub async fn get_snapshot(
    State(state): State<AppState>,
    Query(request): Query<SnapshotRequest>,
) -> Response {
    match current_snapshot(&state).await {
        Ok((snapshot, mut items)) => {
            // Reuse the exact sorted rows hashed for this snapshot, even if
            // the scanner publishes a new generation between page requests.
            if !items.is_empty()
                && request
                    .labels_digest
                    .as_ref()
                    .is_some_and(|d| d != &snapshot.ai.labels_digest)
            {
                let total = items.len();
                items.truncate(MAX_SYNCED_LABELS);
                items.shrink_to_fit();
                *state.ha.label_transfer.lock() = Some(Arc::new(LabelTransfer {
                    digest: snapshot.ai.labels_digest.clone(),
                    total,
                    items,
                    created: std::time::Instant::now(),
                }));
            }
            // Older nodes reject unknown fields inside AlertSettings.
            if !request.ha_alerts {
                let mut value = serde_json::json!(snapshot);
                if let Some(alerts) = value["settings"]["alerts"].as_object_mut() {
                    alerts.remove("high_availability");
                }
                return Json(value).into_response();
            }
            Json(snapshot).into_response()
        }
        Err(e) => crate::handlers::map_err(e),
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct LabelPage {
    pub offset: usize,
    pub digest: Option<String>,
}

/// Retain at most one transfer up to the backup's limit. Older clients
/// without a digest always get the current data.
pub(crate) struct LabelTransfer {
    created: std::time::Instant,
    digest: String,
    total: usize,
    items: Vec<SyncedAiResult>,
}

impl LabelTransfer {
    fn new(items: Vec<SyncedAiResult>) -> Self {
        Self {
            digest: digest_of(&items),
            total: items.len(),
            items,
            created: std::time::Instant::now(),
        }
    }

    fn page(&self, offset: usize) -> serde_json::Value {
        let end = offset.saturating_add(LABEL_PAGE).min(self.items.len());
        serde_json::json!({
            "digest": self.digest,
            "total": self.total,
            "offset": offset,
            "next": (end < self.total).then_some(end),
            "items": &self.items[offset.min(end)..end],
        })
    }
}

/// `GET /api/ha/sync/ai-labels?offset=N`: the AI's category labels, a page
/// at a time.
pub async fn get_ai_labels(
    State(state): State<AppState>,
    Query(page): Query<LabelPage>,
) -> Response {
    run_blocking(move || {
        // A disabled export must also close direct and cached page reads.
        if !state.config.load().ha.sync_ai.shares_labels() {
            return Json(LabelTransfer::new(Vec::new()).page(page.offset)).into_response();
        }
        let cached = {
            let mut cache = state.ha.label_transfer.lock();
            let found = cache
                .as_ref()
                .filter(|t| page.digest.as_ref() == Some(&t.digest) && page.offset < t.items.len())
                .cloned();
            if found
                .as_ref()
                .is_some_and(|t| page.offset.saturating_add(LABEL_PAGE) >= t.items.len())
            {
                *cache = None;
            }
            found
        };
        let transfer = cached.unwrap_or_else(|| Arc::new(LabelTransfer::new(ai_labels(&state))));
        Json(transfer.page(page.offset)).into_response()
    })
    .await
}

/// `GET /api/ha/sync/dhcp-leases`: with DHCP failover, the leases bound
/// now (the backup takes them in on every poll).
pub async fn get_dhcp_leases(State(state): State<AppState>) -> Response {
    let failover = state.config.load().ha.dhcp_failover;
    let (leases, ended) = match (&state.dhcp, failover) {
        (Some(dhcp), true) => (dhcp.bound_leases(), dhcp.ended_leases()),
        _ => (Vec::new(), Vec::new()),
    };
    let ended: Vec<serde_json::Value> = ended
        .into_iter()
        .map(|(address, client_id)| serde_json::json!({ "address": address, "client_id": client_id }))
        .collect();
    Json(serde_json::json!({ "failover": failover, "leases": leases, "ended": ended }))
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct PeerLeases {
    pub leases: Vec<DhcpLease>,
}

/// `POST /api/ha/sync/dhcp-leases`: with DHCP failover, the leases the
/// backup holds (those it handed out while it held the floating address
/// among them); a lease is taken where it runs longer than this node's.
pub async fn post_dhcp_leases(
    State(state): State<AppState>,
    Json(body): Json<PeerLeases>,
) -> Response {
    if !state.config.load().ha.dhcp_failover {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "DHCP failover is off on this node" })),
        )
            .into_response();
    }
    let Some(dhcp) = state.dhcp.clone() else {
        return Json(serde_json::json!({ "merged": 0 })).into_response();
    };
    let (merged, held) = run_blocking(move || {
        let sent: BTreeSet<std::net::IpAddr> = body.leases.iter().map(|l| l.address).collect();
        let merged = dhcp.merge_leases(body.leases);
        // What this node now holds of them, so the backup stops sending
        // them (and does not undo a later release here).
        let held: Vec<DhcpLease> = dhcp
            .bound_leases()
            .into_iter()
            .filter(|l| sent.contains(&l.address))
            .collect();
        (merged, held)
    })
    .await;
    if merged > 0 {
        state.logs.info(
            "ha",
            format!("Took in {merged} DHCP leases from the backup"),
        );
    }
    Json(serde_json::json!({ "merged": merged, "leases": held })).into_response()
}

/// `POST /api/ha/sync/notify` (backup): the primary changed something;
/// poll now.
pub async fn notify(State(state): State<AppState>) -> Response {
    state.ha.wake.notify_one();
    StatusCode::ACCEPTED.into_response()
}

// ---- Authorization ----------------------------------------------------

/// The address the request's TCP connection came from (set before any
/// trusted-proxy rewrite).
fn socket_peer(req: &Request) -> Option<std::net::IpAddr> {
    req.extensions()
        .get::<crate::SocketPeer>()
        .map(|p| p.0.ip().to_canonical())
}

fn is_sync_path(path: &str) -> bool {
    let path = path.strip_prefix("/api").unwrap_or(path);
    path.starts_with("/ha/sync/") && path != "/ha/sync/now"
}

/// The gate for `/api/ha/sync/*`: `None` for every other path. `Some(Ok)`
/// lets the request through without a console session and marks it
/// [`crate::HaPeer`] for the audit log; `Some(Err)` is the refusal.
pub(crate) fn peer_gate(state: &AppState, req: &mut Request) -> Option<Result<(), Response>> {
    let path = req.uri().path();
    if !is_sync_path(path) {
        return None;
    }
    let refuse = |status: StatusCode, msg: &str| {
        Some(Err(
            (status, Json(serde_json::json!({ "error": msg }))).into_response()
        ))
    };
    let config = state.config.load();
    if !config.ha.enabled {
        return refuse(
            StatusCode::NOT_FOUND,
            "High Availability is off on this node",
        );
    }
    let Some(peer) = config.ha.peer_ip() else {
        return refuse(StatusCode::FORBIDDEN, "no HA peer address is configured");
    };
    // The socket's own peer: a PROXY-protocol or forwarded address is
    // never believed here.
    if socket_peer(req) != Some(peer.to_canonical()) {
        return refuse(
            StatusCode::FORBIDDEN,
            "only the configured HA peer may call the sync endpoints",
        );
    }
    let path = path.strip_prefix("/api").unwrap_or(path);
    if path == "/ha/sync/notify" {
        if req.method() != Method::POST {
            return refuse(StatusCode::METHOD_NOT_ALLOWED, "POST only");
        }
        return if config.ha.is_backup() {
            req.extensions_mut().insert(crate::HaPeer);
            Some(Ok(()))
        } else {
            refuse(StatusCode::CONFLICT, "this node is not a backup")
        };
    }
    if !config.ha.is_primary() {
        return refuse(StatusCode::CONFLICT, "this node is not the primary");
    }
    let (token, from_cookie) = crate::presented_token(req.headers());
    if from_cookie || !token.starts_with(ha::PEER_TOKEN_PREFIX) {
        return refuse(StatusCode::UNAUTHORIZED, "the HA peer token is required");
    }
    let secrets = ha::secrets(state);
    let presented = daygle_dns_core::auth::hash_token(&token);
    if secrets.peer_token_hash.is_empty()
        || !daygle_dns_core::auth::constant_time_eq(
            presented.as_bytes(),
            secrets.peer_token_hash.as_bytes(),
        )
    {
        return refuse(StatusCode::UNAUTHORIZED, "wrong HA peer token");
    }
    req.extensions_mut().insert(crate::HaPeer);
    Some(Ok(()))
}

/// Writes on a backup that the sync would overwrite, by path (mutating
/// methods only). `PUT /api/config` is checked by section in its handler.
fn synced_write(path: &str, method: &Method, users_synced: bool) -> bool {
    let path = path.strip_prefix("/api").unwrap_or(path);
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    let under = |prefix: &str| path == prefix || path.starts_with(&format!("{prefix}/"));
    if path == "/policy/blocking/test" {
        return false;
    }
    if under("/accounts")
        || under("/networks")
        || under("/split-horizon")
        || under("/policy/blocking")
        || path == "/devices/name"
        || (path == "/policy/blocklist/sources" && *method == Method::PUT)
    {
        return true;
    }
    users_synced
        && (under("/users")
            || path == "/auth/password"
            || under("/auth/two-factor")
            || under("/auth/tokens"))
}

/// `PUT /api/acme`: the ACME settings, synced when the primary sends them.
fn acme_settings_write(path: &str, method: &Method) -> bool {
    path.strip_prefix("/api").unwrap_or(path) == "/acme" && *method == Method::PUT
}

/// Middleware (inside authorization): on a backup, refuse writes to synced
/// data with 409; on a primary, note that something may have changed.
pub async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let config = state.config.load();
    let backup = config.ha.is_backup();
    let primary = config.ha.is_primary();
    drop(config);
    let mutating = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let path = req.uri().path();
    let local_write = mutating && !is_sync_path(path);
    if backup && local_write {
        let sync = sync_state(&state);
        let synced_cert = path
            .strip_prefix("/api")
            .unwrap_or(path)
            .strip_prefix("/certificates/")
            .map(|rest| rest.trim_end_matches("/renew"))
            .filter(|name| !name.contains('/'))
            .is_some_and(|name| ha::synced_certificates(&state).contains_key(name));
        if synced_write(path, req.method(), sync.users_synced)
            || (sync.acme_synced && acme_settings_write(path, req.method()))
            || synced_cert
        {
            return ha::backup_conflict(&state);
        }
    }
    let response = next.run(req).await;
    // The peer's own calls (lease exchange) change nothing it syncs.
    if primary && local_write && response.status().is_success() {
        state.ha.poke();
    }
    response
}

/// `PUT /api/config` on a backup: only this node's own sections.
pub(crate) async fn refuse_synced_change(
    state: &AppState,
    old: &DaygleConfig,
    new: &DaygleConfig,
) -> Option<Response> {
    if !old.ha.is_backup() {
        return None;
    }
    // The certificates that arrive by sync: an assignment of one of those
    // is the primary's to make; any other is this node's own.
    let synced: BTreeSet<String> = run_blocking({
        let state = state.clone();
        move || ha::synced_certificates(&state).into_keys().collect()
    })
    .await;
    let dhcp_synced =
        sync_state(state).dhcp_failover && shared_dhcp(&old.dhcp) != shared_dhcp(&new.dhcp);
    (dhcp_synced || synced_settings_differ(old, new, &synced)).then(|| ha::backup_conflict(state))
}

/// Whether `new` changes anything a backup takes from its primary.
pub(crate) fn synced_settings_differ(
    old: &DaygleConfig,
    new: &DaygleConfig,
    synced_certificates: &BTreeSet<String>,
) -> bool {
    let before = serde_json::to_value(synced_settings(old, synced_certificates));
    let after = serde_json::to_value(synced_settings(new, synced_certificates));
    match (before, after) {
        (Ok(before), Ok(after)) => before != after,
        // Cannot tell: refuse rather than let a synced change through.
        _ => true,
    }
}

// ---- TLS: the pinned client ------------------------------------------

/// The fingerprint of a renewed primary certificate the pinned client
/// accepted, for the sync to pin once the primary has taken the token.
pub(crate) type Renewed = Arc<parking_lot::Mutex<Option<String>>>;

#[derive(Debug)]
struct PinnedVerifier {
    /// Lowercase hex SHA-256 of the expected end-entity certificate; empty
    /// accepts any certificate (probe and health checks only).
    pin: String,
    /// The fingerprint seen (for the probe).
    seen: Arc<parking_lot::Mutex<Option<String>>>,
    /// When the certificate is not the pinned one: accept it anyway if this
    /// verifier (the public roots) trusts it for the URL's host, so a
    /// primary's renewed Let's Encrypt certificate does not stop the sync.
    /// A self-signed certificate that changes still needs a new pairing.
    renewal: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
    /// Where an accepted renewal's fingerprint goes.
    renewed: Renewed,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        server_name: &rustls_pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let fingerprint = ha::hex(&ha::sha256(end_entity.as_ref()));
        *self.seen.lock() = Some(fingerprint.clone());
        if self.pin.is_empty()
            || daygle_dns_core::auth::constant_time_eq(fingerprint.as_bytes(), self.pin.as_bytes())
        {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        let changed = format!(
            "the primary's certificate changed: it is {} but {} was pinned when pairing",
            ha::display_fingerprint(&fingerprint),
            ha::display_fingerprint(&self.pin)
        );
        let Some(renewal) = &self.renewal else {
            return Err(rustls::Error::General(changed));
        };
        match renewal.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Ok(verified) => {
                *self.renewed.lock() = Some(fingerprint);
                Ok(verified)
            }
            Err(e) => Err(rustls::Error::General(format!(
                "{changed}, and the new one is not publicly trusted for this address ({e}): pair again"
            ))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The public roots (webpki-roots), as a verifier of the URL's host name:
/// what a renewed primary certificate must pass to replace the pin.
fn public_verifier(
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<dyn rustls::client::danger::ServerCertVerifier>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|e| e.to_string())?;
    Ok(verifier)
}

fn client_with(
    pin: &str,
    seen: Arc<parking_lot::Mutex<Option<String>>>,
    renewed: Option<Renewed>,
) -> Result<reqwest::Client, String> {
    // The same provider as the rest of the server's TLS.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let (renewal, renewed) = match renewed {
        Some(renewed) => (Some(public_verifier(&provider)?), renewed),
        None => (None, Arc::default()),
    };
    let verifier = Arc::new(PinnedVerifier {
        pin: pin.to_string(),
        seen,
        renewal,
        renewed,
        provider: provider.clone(),
    });
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())
}

/// A client that only talks to the primary: the server whose certificate
/// has the pinned fingerprint or, once that certificate is renewed, one
/// the public roots trust for the URL's host. An accepted renewal's
/// fingerprint lands in `renewed`, for the caller to pin.
pub(crate) fn pinned_client(
    fingerprint: &str,
    renewed: Renewed,
) -> Result<reqwest::Client, String> {
    if fingerprint.is_empty() {
        return Err("no certificate is pinned: pair with the primary first".to_string());
    }
    client_with(fingerprint, Arc::default(), Some(renewed))
}

/// A client that accepts any certificate: for health checks and the
/// notify call, which send and read nothing secret.
pub(crate) fn unverified_client() -> Result<reqwest::Client, String> {
    client_with("", Arc::default(), None)
}

/// The fingerprint of the certificate `url` presents.
pub(crate) async fn probe_fingerprint(url: &str) -> Result<String, String> {
    let seen = Arc::new(parking_lot::Mutex::new(None));
    let client = client_with("", seen.clone(), None)?;
    let result = client
        .get(format!("{url}/api/health"))
        .timeout(Duration::from_secs(5))
        .send()
        .await;
    if let Some(fp) = seen.lock().clone() {
        return Ok(fp);
    }
    match result {
        Ok(_) => Err("the server did not present a certificate".to_string()),
        Err(e) => Err(describe_error(&e)),
    }
}

/// A reqwest error with its causes (the TLS reason is in the chain).
pub(crate) fn describe_error(e: &reqwest::Error) -> String {
    let mut text = e.to_string();
    let mut source = std::error::Error::source(e);
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.contains(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

// ---- Backup: pulling and applying ------------------------------------

/// The outcome of one sync.
pub struct SyncOutcome {
    pub revision: u64,
    pub applied: bool,
    pub primary_node: String,
    pub catalog_zone: String,
}

async fn get_json(
    client: &reqwest::Client,
    url: &str,
    token: &str,
) -> Result<serde_json::Value, String> {
    let resp = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| describe_error(&e))?;
    read_json(resp).await
}

async fn read_json(resp: reqwest::Response) -> Result<serde_json::Value, String> {
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("bad answer from the primary: {}", describe_error(&e)))?;
    if !status.is_success() {
        return Err(format!(
            "the primary refused: {} ({})",
            body["error"].as_str().unwrap_or("no reason given"),
            status
        ));
    }
    Ok(body)
}

/// Poll the primary once; pull and apply when its revision is new (or
/// `force`).
pub async fn sync_once(state: &AppState, force: bool) -> Result<SyncOutcome, String> {
    let guard = state.ha.sync_lock.lock().await;
    sync_locked(state, force, &guard).await
}

/// Pairing already holds this lock across the temporary credentials and rollback.
pub(crate) async fn sync_locked(
    state: &AppState,
    force: bool,
    _guard: &tokio::sync::MutexGuard<'_, ()>,
) -> Result<SyncOutcome, String> {
    // Applying a new snapshot also retries pending work. Otherwise retry
    // locally even if the peer is offline or its revision is unchanged.
    let result = sync_inner(state, force).await;
    if !result.as_ref().is_ok_and(|o| o.applied) {
        retry_pending(state).await;
    }
    let mut sync = sync_state(state);
    sync.last_attempt = now();
    match &result {
        Ok(_) => {
            sync.last_contact = sync.last_attempt;
            sync.last_error.clear();
            state.ha.last_error.lock().clear();
        }
        Err(e) => {
            sync.last_error = e.clone();
            *state.ha.last_error.lock() = e.clone();
        }
    }
    put_sync_state(state, &sync);
    result
}

async fn sync_inner(state: &AppState, force: bool) -> Result<SyncOutcome, String> {
    let config = state.config.load_full();
    if !config.ha.is_backup() {
        return Err("this node is not a backup".to_string());
    }
    let base = config.ha.peer_url.trim().trim_end_matches('/').to_string();
    daygle_dns_core::ha::check_peer_url(&base)?;
    let secrets = ha::secrets(state);
    if secrets.peer_token.is_empty() {
        return Err("not paired with the primary yet".to_string());
    }
    let renewed = Renewed::default();
    let client = pinned_client(&secrets.peer_fingerprint, renewed.clone())?;
    let previous = sync_state(state);
    let response = client
        .get(format!("{base}/api/ha/sync/revision"))
        .bearer_auth(&secrets.peer_token)
        .send()
        .await;
    // HTTP errors, rejected credentials and certificate failures are not
    // evidence that the primary stopped running.
    let unreachable = response.as_ref().is_err_and(|e| {
        e.is_timeout()
            || std::iter::successors(std::error::Error::source(e), |err| err.source()).any(|err| {
                err.downcast_ref::<std::io::Error>().is_some_and(|io| {
                    matches!(
                        io.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::HostUnreachable
                            | std::io::ErrorKind::NetworkUnreachable
                            | std::io::ErrorKind::TimedOut
                    )
                })
            })
    });
    {
        let mut since = state.ha.unavailable.lock();
        if unreachable
            && previous.revision.is_some()
            && config.ha.ai_failover_delay_secs > 0
            && ha::holds_vip(state, &config.ha)
        {
            since.failed_poll(std::time::Instant::now());
        } else {
            *since = Default::default();
            if config.ha.ai_failover_delay_secs > 0 {
                if let Some(ai) = &state.ai {
                    ai.set_ha_standby(true);
                }
            }
        }
    }
    let revision = read_json(response.map_err(|e| describe_error(&e))?).await?;
    {
        let mut collision = state.ha.collision.lock();
        if revision["holds_virtual_address"] == true && ha::holds_vip(state, &config.ha) {
            if collision.is_none() {
                state.logs.warn(
                    "ha",
                    "Both nodes report holding the floating address".to_string(),
                );
            }
            daygle_dns_core::alerts::raise(daygle_dns_core::alerts::AlertKind::HighAvailability,
                "ha:dual-owner", "Both HA nodes report owning the floating address",
                format!("The backup and primary both report {}. Check VRRP connectivity and isolate one owner.",config.ha.virtual_address));
            *collision = Some(std::time::Instant::now());
        } else {
            if revision["holds_virtual_address"].is_boolean() {
                daygle_dns_core::alerts::resolve("ha:dual-owner");
            }
            *collision = None;
        }
    }
    // The primary renewed its certificate and took the token: pin the new
    // one, so the next sync does not depend on the public roots again.
    let renewal = renewed.lock().take();
    if let Some(fingerprint) = renewal {
        repin(state, secrets.clone(), fingerprint).await?;
    }
    let schema = revision["schema"].as_u64().unwrap_or(0);
    if schema > u64::from(SNAPSHOT_SCHEMA) {
        return Err(format!(
            "the primary sends snapshot schema {schema}, newer than this node understands ({SNAPSHOT_SCHEMA}): upgrade this backup"
        ));
    }
    let rev = revision["revision"]
        .as_u64()
        .filter(|_| schema != 0)
        .ok_or("the primary sent an invalid revision")?;
    if config.ha.sync_models {
        if revision["sync_models"] == true {
            crate::ha_models::schedule(
                state,
                client.clone(),
                base.clone(),
                secrets.peer_token.clone(),
                force,
            );
        } else {
            *state.ha.models.lock() = "Primary is not sharing models".into();
        }
    }
    // Leaving backup mode clears the live maps, but keeps the persisted revision.
    let loaded = state.ha.synced_ai.origin().is_some();
    if !force
        && loaded
        && previous.revision == Some(rev)
        && revision["labels_digest"].as_str() == Some(previous.labels_digest.as_str())
    {
        if previous.dhcp_failover {
            exchange_dhcp_leases(state, &client, &base, &secrets.peer_token).await?;
        }
        return Ok(SyncOutcome {
            revision: rev,
            applied: false,
            primary_node: previous.primary_node,
            catalog_zone: String::new(),
        });
    }
    let known = if loaded
        && previous
            .labels_digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        &previous.labels_digest
    } else {
        ""
    };
    let value = get_json(
        &client,
        &format!("{base}/api/ha/sync/snapshot?labels_digest={known}&ha_alerts=true"),
        &secrets.peer_token,
    )
    .await?;
    let snapshot = parse_snapshot(value)?;
    let labels = if !loaded || snapshot.ai.labels_digest != previous.labels_digest {
        Some(fetch_labels(&client, &base, &secrets.peer_token, &snapshot.ai).await?)
    } else {
        None
    };
    apply_snapshot(state, &snapshot, labels).await?;
    if snapshot.dhcp_failover {
        exchange_dhcp_leases(state, &client, &base, &secrets.peer_token).await?;
    }
    Ok(SyncOutcome {
        revision: snapshot.revision,
        applied: true,
        primary_node: snapshot.node_name.clone(),
        catalog_zone: snapshot.catalog_zone.clone(),
    })
}

/// Pin the primary's renewed certificate, and record it.
async fn repin(
    state: &AppState,
    secrets: ha::HaSecrets,
    fingerprint: String,
) -> Result<(), String> {
    let old = secrets.peer_fingerprint.clone();
    let mut updated = secrets;
    updated.peer_fingerprint = fingerprint.clone();
    run_blocking({
        let state = state.clone();
        move || {
            state
                .catalog
                .store()
                .put_named_setting(ha::SECRETS_KEY, &updated)
        }
    })
    .await
    .map_err(|e| format!("could not pin the primary's renewed certificate: {e}"))?;
    let primary = Some(sync_state(state).primary_node)
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "the primary".to_string());
    let message = format!(
        "Pinned {primary}'s renewed console certificate {} (was {})",
        ha::display_fingerprint(&fingerprint),
        ha::display_fingerprint(&old)
    );
    state.logs.info("ha", message.clone());
    crate::audit::record(
        state,
        daygle_dns_authoritative::store::AuditEntry {
            id: 0,
            ts: now(),
            username: primary.chars().take(64).collect(),
            via: "ha-sync".to_string(),
            client: state.config.load().ha.peer_address.clone(),
            action: message,
            method: "SYNC".to_string(),
            path: "/api/ha/sync/revision".to_string(),
            status: 200,
        },
    );
    Ok(())
}

/// DHCP failover: take in the leases the primary holds, so this node knows
/// them if it takes over, and hand it those this node gave out itself while
/// it held the floating address and the primary does not hold yet, so the
/// primary knows them when it takes the address back. Copies of the
/// primary's own leases never go back (one it released stays released).
async fn exchange_dhcp_leases(
    state: &AppState,
    client: &reqwest::Client,
    base: &str,
    token: &str,
) -> Result<(), String> {
    let Some(dhcp) = &state.dhcp else {
        return Ok(());
    };
    let body = get_json(client, &format!("{base}/api/ha/sync/dhcp-leases"), token).await?;
    let leases: Vec<DhcpLease> = serde_json::from_value(body["leases"].clone())
        .map_err(|e| format!("bad DHCP leases from the primary: {e}"))?;
    // Leases that ended there (released, deleted, ...): absent from an
    // older primary's answer.
    let ended: Vec<(std::net::IpAddr, String)> = body["ended"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|e| {
                    let address = e["address"].as_str()?.parse().ok()?;
                    Some((address, e["client_id"].as_str()?.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    let ours = {
        let dhcp = dhcp.clone();
        run_blocking(move || {
            let changed = dhcp.merge_leases(leases);
            if changed > 0 {
                tracing::debug!("took in {changed} DHCP leases from the primary");
            }
            let ended = dhcp.apply_ended_leases(ended);
            if ended > 0 {
                tracing::debug!("{ended} DHCP leases ended on the primary");
            }
            dhcp.unshared_leases()
        })
        .await
    };
    // Best effort: the leases go back on the next poll, and an older
    // primary does not take them at all.
    if ours.is_empty() {
        return Ok(());
    }
    let sent = client
        .post(format!("{base}/api/ha/sync/dhcp-leases"))
        .bearer_auth(token)
        .json(&serde_json::json!({ "leases": ours }))
        .send()
        .await;
    match sent {
        Ok(resp) if resp.status().is_success() => {
            // The primary holds these now: stop sending them.
            let held: Vec<DhcpLease> = match resp.json::<serde_json::Value>().await {
                Ok(body) => serde_json::from_value(body["leases"].clone()).unwrap_or_default(),
                Err(_) => Vec::new(),
            };
            let dhcp = dhcp.clone();
            run_blocking(move || dhcp.merge_leases(held)).await;
        }
        Ok(resp) => tracing::debug!(
            "the primary did not take this node's DHCP leases: {}",
            resp.status()
        ),
        Err(e) => tracing::warn!(
            "cannot send this node's DHCP leases to the primary: {}",
            describe_error(&e)
        ),
    }
    Ok(())
}

/// Read a snapshot, refusing one from a newer schema before anything else.
pub fn parse_snapshot(value: serde_json::Value) -> Result<Snapshot, String> {
    let schema = value["schema"].as_u64().unwrap_or(0);
    if schema > u64::from(SNAPSHOT_SCHEMA) {
        return Err(format!(
            "the primary sends snapshot schema {schema}, newer than this node understands ({SNAPSHOT_SCHEMA}): upgrade this backup"
        ));
    }
    if schema == 0 {
        return Err("the primary's answer is not a snapshot".to_string());
    }
    serde_json::from_value(value).map_err(|e| format!("cannot read the primary's snapshot: {e}"))
}

#[derive(Deserialize)]
struct LabelBatch {
    digest: String,
    total: usize,
    offset: usize,
    next: Option<usize>,
    items: Vec<SyncedAiResult>,
}

impl LabelBatch {
    fn validate(&self, expected: &AiResults, offset: usize) -> Result<(), String> {
        if self.digest != expected.labels_digest || self.total != expected.labels_count {
            return Err("AI labels changed during sync; retry with a fresh snapshot".into());
        }
        let end = offset
            .checked_add(self.items.len())
            .ok_or("invalid AI label offset")?;
        if self.offset != offset
            || end > self.total
            || (self.items.is_empty() && offset < self.total)
            || self.next != (end < self.total).then_some(end)
        {
            return Err("incomplete or out-of-order AI label page from the primary".into());
        }
        Ok(())
    }
}

async fn fetch_labels(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    expected: &AiResults,
) -> Result<(String, Vec<SyncedAiResult>), String> {
    let digest = &expected.labels_digest;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid AI labels digest from the primary".into());
    }
    let limit = expected.labels_count.min(MAX_SYNCED_LABELS);
    let mut labels = Vec::with_capacity(limit);
    while labels.len() < limit {
        let offset = labels.len();
        let value = get_json(
            client,
            &format!("{base}/api/ha/sync/ai-labels?offset={offset}&digest={digest}"),
            token,
        )
        .await?;
        let page: LabelBatch = serde_json::from_value(value)
            .map_err(|e| format!("bad AI labels from the primary: {e}"))?;
        page.validate(expected, offset)?;
        labels.extend(page.items.into_iter().take(limit - offset));
    }
    if expected.labels_count > limit {
        tracing::warn!("the primary has more AI labels than this backup keeps ({MAX_SYNCED_LABELS}); the rest are left out");
    }
    Ok((digest.clone(), labels))
}

/// Validate before opening the transaction. Never publish a partial snapshot.
pub async fn apply_snapshot(
    state: &AppState,
    snapshot: &Snapshot,
    labels: Option<(String, Vec<SyncedAiResult>)>,
) -> Result<(), String> {
    if snapshot.schema == 0 || snapshot.schema > SNAPSHOT_SCHEMA {
        return Err("unsupported snapshot schema: upgrade this backup".into());
    }
    let _write = state.config_write.lock().await;
    let _credentials = if snapshot.users {
        Some(state.sessions.credential_write.lock().await)
    } else {
        None
    };
    let old = state.config.load_full();
    let mut new = (*old).clone();
    let overlay = &snapshot.settings;
    let mut overlay = overlay.clone();
    // Whatever a snapshot says, these never come from it.
    overlay.ha = None;
    overlay.ai = None;
    overlay.web = None;
    overlay.dhcp = None;
    overlay.updates = None;
    overlay.logging = None;
    overlay.apply_to(&mut new);

    let mut sync = state
        .catalog
        .store()
        .get_named_setting::<SyncState>(SYNC_STATE_KEY)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    if snapshot.dhcp_failover {
        let dhcp = snapshot
            .dhcp
            .as_ref()
            .ok_or("missing DHCP failover settings")?;
        new.dhcp = DhcpSettings {
            port_v4: old.dhcp.port_v4,
            port_v6: old.dhcp.port_v6,
            ..dhcp.clone()
        };
        new.dhcp.check()?;
    } else if sync.dhcp_failover {
        new.dhcp.enabled = false;
    }
    let settings_changed = new != *old;
    if settings_changed {
        if let Err(e) = new.validate() {
            if old.validate().err().as_ref().map(ToString::to_string) != Some(e.to_string()) {
                return Err(format!("the primary's settings do not validate here: {e}"));
            }
        }
    }
    if let Some(acme) = &snapshot.acme {
        acme.check()?;
    }
    let digest = labels.as_ref().map(|(d, _)| d.clone());
    if let Some(digest) = digest {
        sync.labels_digest = digest;
    }
    sync.revision = Some(snapshot.revision);
    sync.primary_node = snapshot.node_name.clone();
    sync.synced_at = now();
    sync.ai_source.clone_from(&snapshot.ai.source);
    sync.users_synced = snapshot.users;
    sync.primary_dhcp_enabled = snapshot.dhcp_enabled;
    sync.dhcp_failover = snapshot.dhcp_failover;
    sync.acme_synced = snapshot.acme.is_some();

    let st = state.clone();
    let incoming = snapshot.clone();
    let config = new.clone();
    let (changed, revoke, changed_certs, extras_changed) = run_blocking(move || {
        for cert in &incoming.certificates {
            crate::handlers::validate_certificate_name(&cert.name)
                .map_err(|_| format!("invalid shared certificate name '{}'", cert.name))?;
            daygle_dns_dot::validate_pem_pair(&cert.cert_pem, &cert.key_pem)
                .map_err(|e| format!("invalid shared certificate '{}': {e}", cert.name))?;
        }
        let mut changes = vec![
            (
                SyncedAiKind::Threat,
                if incoming.ai.enforce {
                    incoming.ai.threats.as_slice()
                } else {
                    &[]
                },
            ),
            (SyncedAiKind::Exempt, incoming.ai.exemptions.as_slice()),
        ];
        if let Some((_, labels)) = &labels {
            changes.push((SyncedAiKind::Label, labels.as_slice()));
        }
        let result = st
            .catalog
            .store()
            .ha_transaction(|store| {
                let changed_certs =
                    write_certificates(&st, store, &config, &incoming.certificates)?;
                for name in [
                    &config.dot.certificate,
                    &config.doh.certificate,
                    &config.doq.certificate,
                ] {
                    if !name.is_empty() && store.get_tls_certificate(name)?.is_none() {
                        return Err(daygle_dns_core::DaygleError::Config(format!(
                            "missing shared certificate '{name}'"
                        )));
                    }
                }
                let (changed, revoke) = write_tables(store, incoming.tables, incoming.users)?;
                if settings_changed {
                    store.put_runtime_settings(&RuntimeSettings::capture(&config))?;
                }
                let extras_changed = store.synced_zone_extras()? != incoming.zone_extras;
                if extras_changed {
                    store.replace_synced_zone_extras(&incoming.zone_extras)?;
                }
                if let Some(acme) = &incoming.acme {
                    store.put_named_setting(crate::acme::SETTINGS_KEY, acme)?;
                }
                store.replace_synced_ai_batch(&changes)?;
                store.put_named_setting(SYNC_STATE_KEY, &sync)?;
                Ok((changed, revoke, changed_certs, extras_changed))
            })
            .map_err(|e| e.to_string())?;
        for (kind, results) in changes {
            st.ha.synced_ai.set(kind, results);
        }
        st.ha.synced_ai.set_origin(Some(incoming.node_name));
        Ok::<_, String>(result)
    })
    .await?;
    if !revoke.is_empty() {
        state.sessions.invalidate_login_attempts();
        for name in &revoke {
            let _ = state.sessions.revoke_user(name);
        }
    }
    let has = |t: &str| changed.iter().any(|c| c == t);
    if has("dns_accounts") {
        crate::accounts::load(state.catalog.store(), &state.accounts);
    }
    if has("dns_accounts") || has("blocking_groups") {
        crate::handlers::rebuild_advanced_blocking(state);
    }

    drop(_credentials);
    if settings_changed {
        state.config.store(Arc::new(new.clone()));
        publish_settings(state, &old, &new);
    }
    if old.dhcp != new.dhcp {
        if let Some(dhcp) = &state.dhcp {
            // On standby first (unless this node holds the floating address),
            // so the new scopes are not served for a moment by both nodes.
            let holds = ha::holds_vip(state, &new.ha);
            let standby = ha::dhcp_standby(&new.ha, snapshot.dhcp_failover, holds);
            let (dhcp, settings) = (dhcp.clone(), new.dhcp.clone());
            run_blocking(move || {
                dhcp.set_standby(standby);
                dhcp.apply(&settings);
            })
            .await;
        }
    }
    let reload = extras_changed || has("split_horizon_networks") || has("split_horizon_entries");
    let rebind = [
        &new.dot.certificate,
        &new.doh.certificate,
        &new.doq.certificate,
    ]
    .iter()
    .any(|name| changed_certs.contains(*name));
    reconcile(state, &old, &new, reload, rebind).await;
    let message = format!(
        "Synced revision {} from {}",
        snapshot.revision, snapshot.node_name
    );
    state.logs.info(
        "ha",
        if settings_changed {
            format!("{message} (settings changed)")
        } else {
            message.clone()
        },
    );
    crate::audit::record(
        state,
        daygle_dns_authoritative::store::AuditEntry {
            id: 0,
            ts: now(),
            username: snapshot.node_name.chars().take(64).collect(),
            via: "ha-sync".to_string(),
            client: state.config.load().ha.peer_address.clone(),
            action: message,
            method: "SYNC".to_string(),
            path: "/api/ha/sync/snapshot".to_string(),
            status: 200,
        },
    );
    Ok(())
}

fn write_certificates(
    state: &AppState,
    store: &daygle_dns_authoritative::ha_store::HaWrite<'_>,
    config: &DaygleConfig,
    certs: &[SharedCertificate],
) -> daygle_dns_core::Result<BTreeSet<String>> {
    let mut synced: BTreeMap<String, SyncedCertMeta> = store
        .get_named_setting(ha::SYNCED_CERTS_KEY)?
        .unwrap_or_default();
    let mut changed = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for cert in certs {
        let existing = store.get_tls_certificate(&cert.name)?;
        if existing.is_some() && !synced.contains_key(&cert.name) {
            // This node's own certificate of the same name wins.
            state.logs.warn(
                    "ha",
                    format!(
                        "this node has its own certificate named '{}'; the primary's shared one is not copied",
                        cert.name
                    ),
                );
            continue;
        }
        seen.insert(cert.name.clone());
        let same = existing
            .as_ref()
            .is_some_and(|e| e.cert_pem == cert.cert_pem && e.key_pem == cert.key_pem);
        if !same {
            store.put_tls_certificate(&daygle_dns_authoritative::TlsCertificate {
                name: cert.name.clone(),
                server_name: cert.server_name.clone(),
                cert_pem: cert.cert_pem.clone(),
                key_pem: cert.key_pem.clone(),
                created_at: cert.created_at.clone(),
            })?;
            changed.insert(cert.name.clone());
        }
        synced.insert(
            cert.name.clone(),
            SyncedCertMeta {
                acme: cert.acme.clone(),
                synced_at: now(),
            },
        );
    }
    // No longer shared: drop it, unless a listener here still uses it.

    let in_use: BTreeSet<&String> = [
        &config.dot.certificate,
        &config.doh.certificate,
        &config.doq.certificate,
        &config.web.https_certificate,
    ]
    .into_iter()
    .collect();
    let gone: Vec<String> = synced
        .keys()
        .filter(|n| !seen.contains(*n))
        .cloned()
        .collect();
    for name in gone {
        if in_use.contains(&name) {
            state.logs.warn(
                "ha",
                format!(
                    "the primary stopped sharing '{name}', which a listener here still uses; kept"
                ),
            );
            continue;
        }
        store.delete_tls_certificate(&name)?;
        synced.remove(&name);
    }
    store.put_named_setting(ha::SYNCED_CERTS_KEY, &synced)?;

    Ok(changed)
}

fn write_tables(
    store: &daygle_dns_authoritative::ha_store::HaWrite<'_>,
    tables: BTreeMap<String, Vec<SyncRow>>,
    users: bool,
) -> daygle_dns_core::Result<(Vec<String>, Vec<String>)> {
    let tables: Vec<_> = tables
        .into_iter()
        .filter(|(name, _)| users || !USER_TABLES.contains(&name.as_str()))
        .collect();

    if !users {
        return Ok((store.import_sync_tables(&tables)?, Vec::new()));
    }
    let before: BTreeMap<String, (String, daygle_dns_core::config::Role, bool)> = store
        .list_console_users()?
        .into_iter()
        .map(|u| (u.username, (u.password_hash, u.role, u.enabled)))
        .collect();
    let changed = store.import_sync_tables(&tables)?;
    let after: BTreeMap<String, (String, daygle_dns_core::config::Role, bool)> = store
        .list_console_users()?
        .into_iter()
        .map(|u| (u.username, (u.password_hash, u.role, u.enabled)))
        .collect();
    let revoke = before
        .iter()
        .filter(|(name, old)| after.get(*name) != Some(*old))
        .map(|(name, _)| name.clone())
        .collect();

    Ok((changed, revoke))
}

/// Runtime work is serialized by config_write. Retain only the failed
/// operations, never stale snapshots, keys or settings. Startup builds all
/// components from the committed configuration.
#[derive(Clone, Default)]
pub(crate) struct Pending {
    pub(crate) policy: bool,
    pub(crate) resolver: bool,
    pub(crate) listeners: bool,
    pub(crate) errors: Vec<String>,
    networks: bool,
    catalog: bool,
    ixfr: bool,
}

async fn retry_pending(state: &AppState) {
    if state.ha.runtime_error.lock().is_empty() {
        return;
    }
    let _write = state.config_write.lock().await;
    let current = state.config.load_full();
    reconcile(state, &current, &current, false, false).await;
}

async fn reconcile(
    state: &AppState,
    old: &DaygleConfig,
    new: &DaygleConfig,
    reload: bool,
    rebind: bool,
) {
    let mut work = state.ha.pending.lock().clone();
    let changed = old != new;
    if changed || work.networks {
        work.networks = false;
        if let Err(e) = state.catalog.set_networks(new.all_networks()) {
            work.networks = true;
            work.errors.push(format!("Network index failed ({e})"));
        }
    }
    if changed || work.policy || work.resolver {
        crate::networks::apply_resolved_changes(state, old, new, &mut work).await;
    }
    work.catalog |= reload;
    work.ixfr |= old.authoritative.ixfr_journal_depth != new.authoritative.ixfr_journal_depth
        || old.authoritative.ixfr_max_records != new.authoritative.ixfr_max_records;
    if work.catalog || work.ixfr || old.authoritative != new.authoritative {
        let catalog = state.catalog.clone();
        let auth = new.authoritative.clone();
        work = run_blocking(move || {
            work.catalog |= catalog.update_dnssec_settings(&auth);
            if work.catalog {
                match catalog.reload() {
                    Ok(()) => work.catalog = false,
                    Err(e) => work.errors.push(format!("Zone reload failed ({e})")),
                }
            }
            if work.ixfr {
                match catalog.update_ixfr_settings(auth.ixfr_journal_depth, auth.ixfr_max_records) {
                    Ok(()) => work.ixfr = false,
                    Err(e) => work.errors.push(format!("IXFR update failed ({e})")),
                }
            }
            work
        })
        .await;
    }
    work.listeners |= rebind || old.dot != new.dot || old.doh != new.doh || old.doq != new.doq;
    if work.listeners {
        work.listeners = false;
        if let Some(rebuild) = state.ha.rebuild.get() {
            if let Err(e) = rebuild().await {
                work.listeners = true;
                work.errors.push(e);
            }
        } else if let Some(rebuild) = &state.request_dns_rebuild {
            rebuild();
        }
    }
    let mut error = state.ha.runtime_error.lock();
    if work.errors.is_empty() {
        if !error.is_empty() {
            state
                .logs
                .info("ha", "Pending runtime changes applied".to_string());
            daygle_dns_core::alerts::resolve("ha:runtime");
            error.clear();
        }
    } else {
        let message = format!(
            "Snapshot saved. Runtime changes pending retry on the next poll. {}",
            work.errors.join(". ")
        );
        if *error != message {
            state.logs.warn("ha", message.clone());
        }
        daygle_dns_core::alerts::raise(
            daygle_dns_core::alerts::AlertKind::HighAvailability,
            "ha:runtime",
            "HA runtime changes pending",
            &message,
        );
        *error = message;
        work.errors.clear();
    }
    *state.ha.pending.lock() = work;
}

fn publish_settings(state: &AppState, old: &DaygleConfig, new: &DaygleConfig) {
    daygle_dns_core::schedule::set_time_zone(&new.display.time_zone);
    state
        .local_root
        .set_settings(new.recursive.local_root_in_effect());
    if old.policy.blocklist_sources != new.policy.blocklist_sources {
        if let Some(manager) = &state.blocklist_sources {
            // Each node downloads the lists itself, on the synced schedule.
            manager.set_sources(new.policy.blocklist_sources.clone());
            if !new.policy.blocklist_sources.iter().any(|s| s.enabled) {
                daygle_dns_policy::publish_source_lists(&state.policy, None, None);
            }
        }
    }
    if old.accounts != new.accounts {
        crate::accounts::load(state.catalog.store(), &state.accounts);
    }
}

/// Follow the primary's catalog zone (its zones become secondaries here),
/// with the primary's own address as master. A catalog already followed only
/// gains that address, first: the primary may have moved since the last
/// pairing. Returns the catalog followed.
pub(crate) async fn follow_primary_catalog(state: &AppState, catalog: &str) -> Option<String> {
    let catalog = daygle_dns_core::config::normalize_zone_name(catalog);
    if catalog.is_empty() {
        return None;
    }
    let _write = state.config_write.lock().await;
    let old = (*state.config.load_full()).clone();
    let master = old.ha.peer_ip()?.to_string();
    let mut config = old;
    let consumers = &mut config.authoritative.catalog_consumers;
    let existing = consumers
        .iter_mut()
        .find(|c| daygle_dns_core::config::normalize_zone_name(&c.name) == catalog);
    match existing {
        Some(consumer) if has_master(&consumer.masters, &master) => return Some(catalog),
        Some(consumer) => consumer.masters.insert(0, master),
        None => consumers.push(daygle_dns_core::config::CatalogConsumerConfig {
            name: catalog.clone(),
            masters: vec![master],
            refresh_secs: 300,
            enabled: true,
        }),
    }
    config.authoritative.notify_listen_enabled = true;
    let store = state.catalog.store().clone();
    let captured = RuntimeSettings::capture(&config);
    if let Err(e) = run_blocking(move || store.put_runtime_settings(&captured)).await {
        state.logs.warn(
            "ha",
            format!("cannot follow the primary's catalog zone: {e}"),
        );
        return None;
    }
    state.config.store(Arc::new(config));
    state.logs.info(
        "ha",
        format!(
            "following the primary's catalog zone {catalog}: its zones appear here as secondaries"
        ),
    );
    Some(catalog)
}

/// Whether `masters` (addresses, with or without a port) names the address
/// `ip`.
fn has_master(masters: &[String], ip: &str) -> bool {
    let ip: Option<std::net::IpAddr> = ip.parse().ok();
    masters.iter().any(|m| {
        daygle_dns_core::config::parse_master_addr(m).is_ok_and(|addr| Some(addr.ip()) == ip)
    })
}

/// Shared certificates near expiry while the primary has been silent a
/// long time.
pub(crate) fn certificate_warnings(state: &AppState, sync: &SyncState) -> Vec<String> {
    let silent = now() - sync.last_contact.max(sync.synced_at) > 24 * 3600;
    if !silent || sync.synced_at == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for name in ha::synced_certificates(state).keys() {
        let Ok(Some(cert)) = state.catalog.store().get_tls_certificate(name) else {
            continue;
        };
        let Ok(details) = daygle_dns_dot::describe_certificate(&cert.cert_pem) else {
            continue;
        };
        let days = (details.not_after - now()) / 86_400;
        if days < 14 {
            out.push(format!(
                "Certificate '{name}' (shared by the primary) expires in {days} days and the primary has not synced for over a day. Give this node its own ACME for it (High Availability → Certificates)."
            ));
        }
    }
    out
}

// ---- Background tasks ------------------------------------------------

/// Backup: poll the primary every `ha.sync_interval_secs`, or at once
/// when notified. Primary: tell the backup when the revision changes.
pub async fn run(state: AppState, shutdown: CancellationToken) {
    let mut last_notified: Option<u64> = None;
    loop {
        let config = state.config.load_full();
        let wait = if config.ha.is_backup() {
            Duration::from_secs(config.ha.sync_interval_secs.max(10))
        } else {
            PRIMARY_CHECK
        };
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = state.ha.wake.notified() => {}
            _ = state.ha.changed.notified() => {
                // Let a burst of edits settle into one notify.
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            _ = tokio::time::sleep(wait) => {}
        }
        let config = state.config.load_full();
        if config.ha.is_backup() && !ha::secrets(&state).peer_token.is_empty() {
            if let Err(e) = sync_once(&state, false).await {
                tracing::warn!("HA sync from the primary failed: {e}");
            }
        } else {
            // Promotion or unpairing does not discard unfinished local work.
            retry_pending(&state).await;
        }
        if config.ha.is_primary() {
            // Discard abandoned transfers even if the backup never reconnects.
            state
                .ha
                .label_transfer
                .lock()
                .take_if(|t| t.created.elapsed() > Duration::from_secs(300));
            let url = config.ha.peer_url.trim().trim_end_matches('/').to_string();
            match current_snapshot(&state).await {
                Ok((snapshot, _)) => {
                    if !url.is_empty()
                        && last_notified != Some(snapshot.revision)
                        && notify_backup(&url).await
                    {
                        last_notified = Some(snapshot.revision);
                    }
                }
                Err(e) => tracing::warn!("cannot compute the HA revision: {e}"),
            }
        }
    }
}

/// How often the DHCP standby gate looks at the floating address.
const DHCP_GATE: Duration = Duration::from_secs(2);

/// Why DHCP must not serve here at startup, before the gate first runs.
pub fn initial_dhcp_standby(
    store: &daygle_dns_authoritative::ZoneStore,
    config: &DaygleConfig,
) -> Option<String> {
    let synced: SyncState = store
        .get_named_setting(SYNC_STATE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    let holds = config.ha.enabled && ha::holds_virtual_address(&config.ha);
    ha::dhcp_standby(&config.ha, synced.dhcp_failover, holds)
}

/// Confirm the grace period with a second failed poll. A single missed poll
/// followed by a long sleep must not start the scanner.
#[derive(Default)]
pub(crate) struct ScannerOutage {
    first: Option<std::time::Instant>,
    duration: Duration,
}

impl ScannerOutage {
    fn failed_poll(&mut self, now: std::time::Instant) {
        self.duration = now.duration_since(*self.first.get_or_insert(now));
    }

    fn confirmed(&self, delay: u64) -> bool {
        delay > 0 && self.duration.as_secs() >= delay
    }
}

/// Release local scans only after a continuous outage with local VIP ownership.
pub async fn run_ai_gate(state: AppState, shutdown: CancellationToken) {
    let Some(ai) = &state.ai else { return };
    loop {
        {
            let mut since = state.ha.unavailable.lock();
            let config = state.config.load();
            let delay = config.ha.ai_failover_delay_secs;
            let managed = config.ha.is_backup() && delay > 0;
            if !managed || !ha::holds_vip(&state, &config.ha) {
                *since = Default::default();
            }
            ai.set_ha_standby(managed && !since.confirmed(delay));
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(DHCP_GATE) => {}
        }
    }
}

/// DHCP failover: serve DHCP only while this node holds the floating
/// address.
pub async fn run_dhcp_gate(state: AppState, shutdown: CancellationToken) {
    let Some(dhcp) = state.dhcp.clone() else {
        return;
    };
    loop {
        let config = state.config.load_full();
        let synced = config.ha.is_backup() && {
            let state = state.clone();
            run_blocking(move || sync_state(&state).dhcp_failover).await
        };
        let holds = ha::holds_vip(&state, &config.ha);
        let standby = ha::dhcp_standby(&config.ha, synced, holds);
        let dhcp = dhcp.clone();
        run_blocking(move || dhcp.set_standby(standby)).await;
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(DHCP_GATE) => {}
        }
    }
}

/// Best-effort: tell the backup to pull now.
async fn notify_backup(url: &str) -> bool {
    let Ok(client) = unverified_client() else {
        return false;
    };
    match client
        .post(format!("{url}/api/ha/sync/notify"))
        .timeout(Duration::from_secs(3))
        .send()
        .await
    {
        Ok(resp) => resp.status().is_success(),
        Err(e) => {
            tracing::debug!("HA notify to {url} failed: {}", describe_error(&e));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_master_is_matched_by_address() {
        let masters = ["192.0.2.1:5353".to_string(), "2001:db8::1".to_string()];
        assert!(super::has_master(&masters, "192.0.2.1"));
        assert!(super::has_master(&masters, "2001:db8:0::1"));
        assert!(!super::has_master(&masters, "192.0.2.10"));
        assert!(!super::has_master(&masters, "primary.example"));
    }

    #[test]
    fn takeover_requires_a_confirmed_continuous_outage() {
        let mut outage = ScannerOutage::default();
        let start = std::time::Instant::now();
        outage.failed_poll(start);
        assert!(!outage.confirmed(30));
        outage.failed_poll(start + Duration::from_secs(29));
        assert!(!outage.confirmed(30));
        outage.failed_poll(start + Duration::from_secs(30));
        assert!(outage.confirmed(30));
        assert!(!outage.confirmed(0));
        outage = ScannerOutage::default();
        outage.failed_poll(start + Duration::from_secs(60));
        assert!(!outage.confirmed(30));
    }

    #[test]
    fn label_pages_must_cover_one_consistent_snapshot() {
        let expected = AiResults {
            labels_digest: "abc".into(),
            labels_count: 2,
            ..Default::default()
        };
        let mut batch: LabelBatch = serde_json::from_value(serde_json::json!({
            "digest":"abc", "total":2, "offset":0, "next":1,
            "items":[{"domain":"one.test","expires_at":123}]
        }))
        .unwrap();
        assert!(batch.validate(&expected, 0).is_ok());
        assert!(batch.validate(&expected, 1).is_err());
        batch.next = None;
        assert!(batch.validate(&expected, 0).is_err());
        batch.offset = 1;
        assert!(batch.validate(&expected, 1).is_ok());
        batch.digest = "changed".into();
        assert!(batch.validate(&expected, 1).is_err());
        batch.digest = "abc".into();
        batch.items.clear();
        batch.next = Some(1);
        assert!(batch.validate(&expected, 1).is_err());
    }

    // ---- The pinned verifier and certificate renewal ----

    use rustls::client::danger::ServerCertVerifier;

    struct TestCa {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        der: rustls_pki_types::CertificateDer<'static>,
    }

    fn test_ca() -> TestCa {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().clone();
        TestCa { params, key, der }
    }

    fn leaf(ca: &TestCa, host: &str) -> rustls_pki_types::CertificateDer<'static> {
        let params = rcgen::CertificateParams::new(vec![host.to_string()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::Issuer::new(ca.params.clone(), &ca.key);
        params.signed_by(&key, &issuer).unwrap().der().clone()
    }

    fn self_signed(host: &str) -> rustls_pki_types::CertificateDer<'static> {
        let params = rcgen::CertificateParams::new(vec![host.to_string()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().clone()
    }

    /// A verifier pinned to `pin` whose "public roots" are `ca` alone
    /// (`None`: no renewal accepted).
    fn verifier(pin: &str, ca: Option<&TestCa>) -> (PinnedVerifier, Renewed) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let renewed = Renewed::default();
        let renewal = ca.map(|ca| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.der.clone()).unwrap();
            let v: Arc<dyn ServerCertVerifier> =
                rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider.clone(),
                )
                .build()
                .unwrap();
            v
        });
        let verifier = PinnedVerifier {
            pin: pin.to_string(),
            seen: Arc::default(),
            renewal,
            renewed: renewed.clone(),
            provider,
        };
        (verifier, renewed)
    }

    fn check(
        verifier: &PinnedVerifier,
        cert: &rustls_pki_types::CertificateDer<'static>,
        host: &str,
    ) -> Result<(), String> {
        let name = rustls_pki_types::ServerName::try_from(host.to_string()).unwrap();
        verifier
            .verify_server_cert(cert, &[], &name, &[], rustls_pki_types::UnixTime::now())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn fingerprint(cert: &rustls_pki_types::CertificateDer<'_>) -> String {
        ha::hex(&ha::sha256(cert.as_ref()))
    }

    #[test]
    fn pinned_certificate_passes_without_a_renewal() {
        let ca = test_ca();
        let cert = leaf(&ca, "dns.lan.example.net");
        let (v, renewed) = verifier(&fingerprint(&cert), Some(&ca));
        assert_eq!(check(&v, &cert, "dns.lan.example.net"), Ok(()));
        assert_eq!(*renewed.lock(), None);
    }

    #[test]
    fn renewed_publicly_trusted_certificate_is_accepted_and_reported() {
        let ca = test_ca();
        let old = leaf(&ca, "dns.lan.example.net");
        let new = leaf(&ca, "dns.lan.example.net");
        let (v, renewed) = verifier(&fingerprint(&old), Some(&ca));
        assert_eq!(check(&v, &new, "dns.lan.example.net"), Ok(()));
        assert_eq!(*renewed.lock(), Some(fingerprint(&new)));
    }

    #[test]
    fn renewed_certificate_for_another_host_is_refused() {
        let ca = test_ca();
        let old = leaf(&ca, "dns.lan.example.net");
        let other = leaf(&ca, "elsewhere.example.net");
        let (v, renewed) = verifier(&fingerprint(&old), Some(&ca));
        let err = check(&v, &other, "dns.lan.example.net").unwrap_err();
        assert!(err.contains("certificate changed"), "{err}");
        assert!(err.contains("not publicly trusted"), "{err}");
        assert!(err.contains("pair again"), "{err}");
        assert_eq!(*renewed.lock(), None);
    }

    #[test]
    fn changed_self_signed_certificate_still_needs_pairing() {
        let ca = test_ca();
        let old = self_signed("dns.lan.example.net");
        let new = self_signed("dns.lan.example.net");
        let (v, renewed) = verifier(&fingerprint(&old), Some(&ca));
        let err = check(&v, &new, "dns.lan.example.net").unwrap_err();
        assert!(err.contains("not publicly trusted"), "{err}");
        assert_eq!(*renewed.lock(), None);
    }

    #[test]
    fn without_renewal_a_changed_certificate_is_refused() {
        let ca = test_ca();
        let old = leaf(&ca, "dns.lan.example.net");
        let new = leaf(&ca, "dns.lan.example.net");
        let (v, renewed) = verifier(&fingerprint(&old), None);
        let err = check(&v, &new, "dns.lan.example.net").unwrap_err();
        assert!(err.contains("certificate changed"), "{err}");
        assert_eq!(*renewed.lock(), None);
    }

    #[test]
    fn public_roots_build() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        assert!(public_verifier(&provider).is_ok());
    }

    /// Every section of the runtime settings is either synced or local: a
    /// new section (a new settings write path) fails here until it is put
    /// in one of the two lists.
    #[test]
    fn every_runtime_section_is_classified() {
        let captured =
            serde_json::to_value(RuntimeSettings::capture(&DaygleConfig::default())).unwrap();
        let keys: Vec<&String> = captured.as_object().unwrap().keys().collect();
        for key in &keys {
            assert!(
                SYNCED_SECTIONS.contains(&key.as_str()) ^ LOCAL_SECTIONS.contains(&key.as_str()),
                "runtime settings section '{key}' must be in exactly one of SYNCED_SECTIONS / LOCAL_SECTIONS"
            );
        }
        for listed in SYNCED_SECTIONS.iter().chain(LOCAL_SECTIONS) {
            assert!(
                keys.iter().any(|k| k == listed),
                "'{listed}' is not a section"
            );
        }
    }

    #[test]
    fn local_sections_never_leave() {
        let mut config = DaygleConfig::default();
        config.ha.enabled = true;
        config.ai.enabled = true;
        config.dot.certificate = "node-own".into();
        config.doh.certificate = "service".into();
        config.authoritative.catalog_zone = "catalog.ha.invalid".into();
        let shared: BTreeSet<String> = ["service".to_string()].into();
        let s = synced_settings(&config, &shared);
        let v = serde_json::to_value(&s).unwrap();
        for section in LOCAL_SECTIONS {
            assert!(
                v.get(*section).is_none_or(serde_json::Value::is_null),
                "{section} leaked"
            );
        }
        assert_eq!(s.dot.as_ref().unwrap().certificate, None);
        assert_eq!(
            s.doh.as_ref().unwrap().certificate.as_deref(),
            Some("service")
        );
        assert_eq!(s.dot.as_ref().unwrap().port, None);
        assert_eq!(s.authoritative.as_ref().unwrap().catalog_zone, None);
    }

    #[test]
    fn snapshot_schema_round_trip_and_newer_is_refused() {
        let snapshot = Snapshot {
            schema: SNAPSHOT_SCHEMA,
            revision: 7,
            node_name: "dns1".into(),
            settings: synced_settings(&DaygleConfig::default(), &BTreeSet::new()),
            tables: BTreeMap::new(),
            users: true,
            certificates: vec![],
            ai: AiResults::default(),
            catalog_zone: String::new(),
            dhcp_enabled: false,
            zone_extras: Vec::new(),
            dhcp_failover: false,
            dhcp: None,
            acme: Some(crate::acme::AcmeSettings {
                email: "ops@example.net".into(),
                cloudflare_api_token: "cf-token".into(),
                agree_terms: true,
                ..Default::default()
            }),
        };
        let value = serde_json::to_value(&snapshot).unwrap();
        let back = parse_snapshot(value.clone()).unwrap();
        assert_eq!(back.revision, 7);
        assert_eq!(back.acme, snapshot.acme);
        assert_eq!(digest_of(&back), digest_of(&snapshot));
        // An older primary sends no ACME settings: the backup keeps its own.
        let mut older = value.clone();
        older.as_object_mut().unwrap().remove("acme");
        assert_eq!(parse_snapshot(older).unwrap().acme, None);
        let mut newer = value;
        newer["schema"] = serde_json::json!(SNAPSHOT_SCHEMA + 1);
        assert!(parse_snapshot(newer)
            .unwrap_err()
            .contains("upgrade this backup"));
    }

    #[test]
    fn a_backup_may_change_only_its_own_values() {
        let mut old = DaygleConfig::default();
        old.ha.enabled = true;
        old.ha.role = daygle_dns_core::ha::HaRole::Backup;
        let synced: BTreeSet<String> = ["service".to_string()].into();
        let differ = |change: &dyn Fn(&mut DaygleConfig)| {
            let mut new = old.clone();
            change(&mut new);
            synced_settings_differ(&old, &new, &synced)
        };
        // Saving everything unchanged is not a change.
        assert!(!differ(&|_| {}));
        // Its own sections and per-node values.
        assert!(!differ(&|c| c.web.https_enabled = true));
        assert!(!differ(&|c| c.logging.query_db_retention_days = 3));
        assert!(!differ(&|c| c.ai.enabled = !c.ai.enabled));
        assert!(!differ(&|c| c.dot.port = 8853));
        assert!(!differ(&|c| c.dot.certificate = "node-own".into()));
        // What the primary decides.
        assert!(differ(&|c| c.display.time_zone = "Europe/London".into()));
        assert!(differ(&|c| c.recursive.enabled = !c.recursive.enabled));
        assert!(differ(&|c| c.doh.certificate = "service".into()));
    }

    #[test]
    fn acme_settings_writes() {
        assert!(acme_settings_write("/api/acme", &Method::PUT));
        assert!(acme_settings_write("/acme", &Method::PUT));
        assert!(!acme_settings_write("/api/acme", &Method::GET));
        // Requesting or renewing a certificate stays this node's own.
        assert!(!acme_settings_write(
            "/api/certificates/acme",
            &Method::POST
        ));
    }

    #[test]
    fn backup_write_paths() {
        assert!(synced_write("/api/accounts", &Method::POST, false));
        assert!(synced_write("/policy/blocking/abc", &Method::DELETE, false));
        assert!(!synced_write("/policy/blocking/test", &Method::POST, false));
        assert!(!synced_write("/api/accounts", &Method::GET, false));
        assert!(!synced_write("/cache/clear", &Method::POST, false));
        assert!(synced_write("/users/bob", &Method::PATCH, true));
        assert!(!synced_write("/users/bob", &Method::PATCH, false));
        assert!(!synced_write(
            "/policy/blocklist/sources",
            &Method::POST,
            false
        ));
        assert!(synced_write(
            "/policy/blocklist/sources",
            &Method::PUT,
            false
        ));
    }
}
