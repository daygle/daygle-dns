//! # daygle-dns-api
//!
//! HTTP REST API and embedded GUI serving for Daygle DNS, built on
//! [`axum`]/[`tower`].
//!
//! Endpoints:
//!
//! | Method   | Path                              | Purpose |
//! |----------|-----------------------------------|---------|
//! | `GET`    | `/api/health`                     | unauthenticated liveness (used by the in-place updater) |
//! | `GET`    | `/api/status`                     | server status |
//! | `GET`    | `/api/host-stats`                 | host CPU / load / memory / disk usage (admin role or static token) |
//! | `GET`    | `/api/metrics`                    | runtime metrics |
//! | `GET`    | `/api/logs?limit=N`               | recent log entries |
//! | `GET`    | `/api/config`                     | effective configuration |
//! | `GET`    | `/api/config/defaults`            | built-in default configuration |
//! | `POST`   | `/api/config`                     | re-read the config file (live reload) |
//! | `GET`    | `/api/zones`                      | list zones |
//! | `POST`   | `/api/zones`                      | create a primary or secondary zone |
//! | `GET`    | `/api/zones/defaults`             | SOA defaults a new zone would get |
//! | `DELETE` | `/api/zones/:id`                  | delete a zone |
//! | `PUT`    | `/api/zones/:id/soa`              | edit a primary zone's SOA metadata |
//! | `GET`    | `/api/zones/:id/records`          | list records |
//! | `PUT`    | `/api/zones/:id/records`          | upsert a record |
//! | `PUT`    | `/api/zones/:id/records/:rid`     | replace a record in place |
//! | `DELETE` | `/api/zones/:id/records/:rid`     | delete a record |
//! | `POST`   | `/api/auth/password`              | signed-in user rotates their own password |
//! | `PUT`    | `/api/auth/preferences`           | signed-in user sets their own date/time display |
//! | `GET`    | `/api/auth/columns`               | signed-in user's hidden table columns |
//! | `PUT`    | `/api/auth/columns`               | signed-in user hides columns of a table |
//! | `GET`    | `/api/users`                      | list console accounts (hashes redacted) |
//! | `POST`   | `/api/users`                      | create a console account |
//! | `PATCH`  | `/api/users/:username`            | reset password / change role / enable-disable |
//! | `DELETE` | `/api/users/:username`            | delete a console account |
//! | `POST`   | `/api/zones/:id/sign`             | DNSSEC-sign a zone |
//! | `POST`   | `/api/zones/:id/unsign`           | remove DNSSEC signing |
//! | `POST`   | `/api/zones/import`               | import a BIND zone file |
//! |          |                                  | `POST /api/zones` accepts SOA/import/master options for the GUI |
//! | `GET`    | `/api/networks`                   | list named networks and what uses each |
//! | `POST`   | `/api/networks`                   | add, change or rename a named network |
//! | `DELETE` | `/api/networks/:name`             | delete an unused named network |
//! | `GET`    | `/api/split-horizon`              | list the named networks and split-horizon entries |
//! | `POST`   | `/api/split-horizon/networks`     | add or change a named network (older form of `/api/networks`) |
//! | `DELETE` | `/api/split-horizon/networks/:name` | delete an unused named network |
//! | `POST`   | `/api/split-horizon/entries`      | create a split-horizon entry |
//! | `PUT`    | `/api/split-horizon/entries/:id`  | update a split-horizon entry |
//! | `POST`   | `/api/split-horizon/entries/:id/move` | move an entry up/down in its domain's order |
//! | `DELETE` | `/api/split-horizon/entries/:id`  | delete a split-horizon entry |
//! | `GET`    | `/api/cache`                      | recursive cache status |
//! | `POST`   | `/api/cache/clear`                | flush the recursive cache |
//! | `POST`   | `/api/cache/flush`                | flush one name from the cache |
//! | `GET`    | `/api/local-root`                 | local root zone (RFC 8806) status |
//! | `GET`    | `/api/resolver`                   | resolver dashboard counters |
//! | `POST`   | `/api/local-root/refresh`         | check for a newer root zone now |
//! | `GET`    | `/api/policy/blocklist/sources`   | list remote blocklist sources and their status |
//! | `POST`   | `/api/policy/blocklist/sources`   | force an immediate refresh of every source |
//! | `PUT`    | `/api/policy/blocklist/sources`   | replace the configured sources (console CRUD) |
//! | `GET`    | `/api/policy/blocklist/sources/validate` | probe a URL and validate / auto-detect its format |
//! | `GET`    | `/api/ai/status`                  | AI scanner configuration and per-status counts |
//! | `GET`    | `/api/ai/verdicts`                | paginated per-domain AI verdicts |
//! | `GET`    | `/api/ai/threats`                 | paginated AI-detected threat domains |
//! | `GET`    | `/api/ai/threats/export`          | the active threat list as a CSV or plain domain list |
//! | `GET`    | `/api/ai/explain`                 | why one domain is or is not blocked |
//! | `GET`    | `/api/ai/corrections`             | operator corrections, as training data |
//! | `POST`   | `/api/ai/retrain`                 | retrain the classifier from its own verdicts and corrections |
//! | `POST`   | `/api/ai/rollback`                | restore the classifier the last retrain replaced |
//! | `POST`   | `/api/ai/detector/retrain`        | retrain the binary threat detector |
//! | `POST`   | `/api/ai/detector/rollback`       | restore the threat detector the last retrain replaced |
//! | `POST`   | `/api/ai/override`                | allow-exempt or clear overrides for a domain |
//! | `POST`   | `/api/ai/rescan`                  | wake the scanner for an immediate cycle |
//! | `POST`   | `/api/ai/threat-feeds/update`     | download every AI threat feed now |
//! | `GET`    | `/api/ai/model-status`            | installed AI model files (size, sha256) + update-run state |
//! | `GET`    | `/api/ai/model-health`            | loaded threat model scored on held-out threat names |
//! | `POST`   | `/api/ai/model-health`            | score the same pinned sample after a model change |
//! | `POST`   | `/api/ai/update-models`           | begin a models-only update from the latest release |
//! | `GET`    | `/api/ai/llm`                     | the language-model reader: settings, Ollama server, models, downloads |
//! | `POST`   | `/api/ai/llm/test`                | ask the language model about a sample page |
//! | `POST`   | `/api/ai/llm/pull`                | download or update a model on the Ollama server |
//! | `POST`   | `/api/ai/llm/delete`              | delete a model from the Ollama server |
//! | `POST`   | `/api/ai/llm/service`             | install, update or remove a local Ollama (root update service) |
//!
//! Auth endpoints: `POST /api/auth/login`, `POST /api/auth/logout`,
//! `GET /api/auth/me`, plus the one-time first-run setup
//! (`GET/POST /api/auth/setup`). Console authentication is on by default
//! (`api.auth_required = true`): every endpoint requires a session token
//! (or the legacy static `api_token`); see `require_auth` below.
//!
//! The [`AppState`] holds the effective configuration and the recursive
//! resolver in `ArcSwap` containers so the live-reload machinery can publish
//! new values without locking or restarting.
// The OpenAPI document (openapi.rs) is one large `json!` literal, whose
// expansion is deeper than the default recursion limit allows.
#![recursion_limit = "512"]

pub mod accounts;
pub mod acme;
#[cfg(test)]
mod ai_tests;
pub mod alerts;
mod audit;
pub mod cloudflare;
pub mod devices;
pub mod dnstap;
pub mod ha;
mod ha_models;
pub mod ha_sync;
pub mod ha_witness;
mod handlers;
pub use handlers::prometheus_text;
pub mod host_stats;
pub mod log_export;
mod networks;
pub mod openapi;
pub mod otel;
pub mod reports;
pub mod reverse;
mod update;
mod version;
pub use version::use_kept_key;

// The release-cache warmer is spawned by the binary next to the ACME
// renewals; `update` itself stays internal.
pub use update::{
    auto_install_forever, record_running_version, refresh_release_forever, report_installed_update,
};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use arc_swap::{ArcSwap, ArcSwapOption};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::Router;
use daygle_dns_authoritative::AuthorityCatalog;
use daygle_dns_authoritative::SecondaryRefresher;
use daygle_dns_core::config::DaygleConfig;
use daygle_dns_core::{LogStore, Metrics};
use daygle_dns_policy::BlocklistSourceManager;
use daygle_dns_recursive::RecursiveResolver;
use parking_lot::Mutex;

/// Who a request is from: a login session, or a personal API token.
#[derive(Debug, Clone)]
pub struct Session {
    pub username: String,
    pub role: daygle_dns_core::config::Role,
    pub expires_at: SystemTime,
    /// The API token's id, when the request used one rather than a login.
    pub api_token: Option<String>,
}

/// Login sessions, kept in memory and (when given a store) in the
/// database, so signing in survives a restart. Only token hashes are kept.
/// Also recognises personal API tokens ([`SessionStore::authenticate`]).
#[derive(Default)]
pub struct SessionStore {
    sessions: Mutex<HashMap<String, Session>>,
    /// Serializes credential changes with the final stage of session issuance.
    credential_write: Arc<tokio::sync::Mutex<()>>,
    credential_revision: std::sync::atomic::AtomicU64,
    store: Option<daygle_dns_authoritative::ZoneStore>,
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn from_unix(secs: i64) -> SystemTime {
    std::time::UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64)
}

impl SessionStore {
    /// Invalidate password checks started before a credential mutation.
    /// The caller holds `credential_write` until the mutation is complete.
    fn invalidate_login_attempts(&self) {
        self.credential_revision
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Revalidate the account after password verification while holding
    /// `credential_write`, before checking two-factor and issuing a session.
    fn login_snapshot_valid(
        &self,
        revision: u64,
        user: &daygle_dns_authoritative::store::ConsoleUser,
        store: &daygle_dns_authoritative::ZoneStore,
    ) -> daygle_dns_core::Result<bool> {
        if revision
            != self
                .credential_revision
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(false);
        }
        Ok(store
            .get_console_user(&user.username)?
            .is_some_and(|current| {
                current.enabled
                    && current.password_hash == user.password_hash
                    && current.role == user.role
                    && current.created_at == user.created_at
            }))
    }

    /// A store whose sessions live in the database too: the unexpired ones
    /// saved by an earlier run are loaded.
    pub fn with_store(store: daygle_dns_authoritative::ZoneStore) -> Self {
        let loaded = store
            .load_sessions(unix(SystemTime::now()))
            .unwrap_or_else(|e| {
                tracing::warn!("cannot load saved login sessions: {e}");
                Vec::new()
            });
        let sessions = loaded
            .into_iter()
            .map(|s| {
                (
                    s.token_hash,
                    Session {
                        username: s.username,
                        role: s.role,
                        expires_at: from_unix(s.expires_at),
                        api_token: None,
                    },
                )
            })
            .collect();
        Self {
            sessions: Mutex::new(sessions),
            credential_write: Arc::new(tokio::sync::Mutex::new(())),
            credential_revision: std::sync::atomic::AtomicU64::new(0),
            store: Some(store),
        }
    }

    fn persist(
        &self,
        what: &str,
        f: impl FnOnce(&daygle_dns_authoritative::ZoneStore) -> daygle_dns_core::Result<()>,
    ) {
        if let Some(store) = &self.store {
            if let Err(e) = f(store) {
                tracing::warn!("cannot {what} a login session in the database: {e}");
            }
        }
    }

    /// Insert a fresh session for `username`, valid for `ttl`.
    pub fn create(
        &self,
        username: &str,
        role: daygle_dns_core::config::Role,
        ttl: Duration,
    ) -> String {
        let token = new_token();
        let hash = daygle_dns_core::auth::hash_token(&token);
        let session = Session {
            username: username.to_string(),
            role,
            expires_at: SystemTime::now() + ttl,
            api_token: None,
        };
        self.persist("save", |store| {
            store.put_session(&daygle_dns_authoritative::store::StoredSession {
                token_hash: hash.clone(),
                username: username.to_string(),
                role,
                expires_at: unix(session.expires_at),
            })
        });
        let mut sessions = self.sessions.lock();
        prune_expired(&mut sessions);
        sessions.insert(hash, session);
        token
    }

    /// Return the login session for a token if it exists and is unexpired.
    /// An expired session found here is dropped; the rest are pruned when a
    /// new one is created, so this per-request lookup stays O(1) instead of
    /// scanning every session on every authenticated request.
    pub fn verify(&self, token: &str) -> Option<Session> {
        if token.is_empty() {
            return None;
        }
        let hash = daygle_dns_core::auth::hash_token(token);
        let mut sessions = self.sessions.lock();
        match sessions.get(&hash) {
            Some(session) if session.expires_at > SystemTime::now() => Some(session.clone()),
            Some(_) => {
                sessions.remove(&hash);
                None
            }
            None => None,
        }
    }

    /// Who presents `token`: a login session, or else a personal API token
    /// of an enabled account (read-only tokens act as viewers).
    pub fn authenticate(&self, token: &str) -> Option<Session> {
        if let Some(session) = self.verify(token) {
            return Some(session);
        }
        let store = self.store.as_ref()?;
        if !token.starts_with(API_TOKEN_PREFIX) {
            return None;
        }
        let found = store
            .find_api_token(&daygle_dns_core::auth::hash_token(token))
            .ok()
            .flatten()?;
        let now = unix(SystemTime::now());
        if found.expires_at != 0 && found.expires_at <= now {
            return None;
        }
        let user = store.get_console_user(&found.username).ok().flatten()?;
        if !user.enabled {
            return None;
        }
        // The store writes this at most once a minute: do not wait for its
        // writer on the requests in between.
        if found.last_used_at < now - 60 {
            let _ = store.touch_api_token(&found.id, now);
        }
        Some(Session {
            username: user.username,
            role: if found.read_only {
                daygle_dns_core::config::Role::Viewer
            } else {
                user.role
            },
            expires_at: if found.expires_at == 0 {
                SystemTime::now() + Duration::from_secs(3600)
            } else {
                from_unix(found.expires_at)
            },
            api_token: Some(found.id),
        })
    }

    /// Remove a session (logout). Returns whether it existed.
    pub fn revoke(&self, token: &str) -> daygle_dns_core::Result<bool> {
        let hash = daygle_dns_core::auth::hash_token(token);
        if let Some(store) = &self.store {
            store.delete_session(&hash)?;
        }
        Ok(self.sessions.lock().remove(&hash).is_some())
    }

    /// Drop every session belonging to `username` (used when an account is
    /// disabled, deleted, or its password/role changes).
    pub fn revoke_user(&self, username: &str) -> daygle_dns_core::Result<()> {
        if let Some(store) = &self.store {
            store.delete_user_sessions(username, None)?;
        }
        self.sessions.lock().retain(|_, s| s.username != username);
        Ok(())
    }

    /// Like [`revoke_user`], but keeps `keep_token` alive - used by the
    /// self-service password change so the current device stays signed in
    /// while every other session is signed out.
    pub fn revoke_user_except(
        &self,
        username: &str,
        keep_token: &str,
    ) -> daygle_dns_core::Result<()> {
        let keep = daygle_dns_core::auth::hash_token(keep_token);
        if let Some(store) = &self.store {
            store.delete_user_sessions(username, Some(&keep))?;
        }
        self.sessions
            .lock()
            .retain(|hash, s| s.username != username || *hash == keep);
        Ok(())
    }
}

/// Personal API tokens start with this, so they are told apart from login
/// sessions (and recognisable if leaked).
pub const API_TOKEN_PREFIX: &str = "dgl_";

/// The cookie the console keeps its login session in. It is `HttpOnly`, so
/// script injected into the page cannot read the token, and
/// `SameSite=Strict`, so other sites cannot make the browser send it.
pub const SESSION_COOKIE: &str = "daygle_session";

/// Header the console sends on every request. A change (any method but
/// `GET`/`HEAD`) authenticated by the session cookie must carry it: a page
/// on another site cannot add a custom header without a CORS preflight,
/// which the API never grants it, so this stops cross-site request forgery
/// even in a browser that ignores `SameSite`.
pub const CONSOLE_HEADER: &str = "x-daygle-console";

/// The address a request's TCP connection came from, recorded before any
/// trusted-proxy rewrite of `ConnectInfo`: the HA sync endpoints check
/// their peer against this, never against a forwarded address.
#[derive(Debug, Clone, Copy)]
pub struct SocketPeer(pub std::net::SocketAddr);

/// Marks a request that reached the console over HTTPS (directly, or via a
/// trusted proxy that says so), so the session cookie is made `Secure`.
#[derive(Debug, Clone, Copy)]
pub struct SecureTransport;

/// Marks a request the HA peer authenticated at [`ha_sync::peer_gate`], so
/// the audit log names the peer rather than an anonymous open request.
#[derive(Debug, Clone, Copy)]
pub struct HaPeer;

/// The token of an `Authorization: Bearer` header. The scheme is
/// case-insensitive (RFC 9110 §11.1); the token itself is not touched.
pub fn bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let mut parts = value.split_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    if !scheme.eq_ignore_ascii_case("bearer") || parts.next().is_some() {
        return None;
    }
    Some(token)
}

/// The credential a request presents: an `Authorization: Bearer` token,
/// else the console's session cookie. The flag says it came from the
/// cookie. Empty when there is neither.
pub fn presented_token(headers: &axum::http::HeaderMap) -> (String, bool) {
    if let Some(bearer) = bearer_token(headers) {
        return (bearer.to_string(), false);
    }
    let cookie = headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name == SESSION_COOKIE).then(|| value.to_string())
        });
    match cookie {
        Some(token) => (token, true),
        None => (String::new(), false),
    }
}

/// `Set-Cookie` for a login session (`token`), or one that clears it when
/// `token` is `None`.
pub fn session_cookie(token: Option<&str>, max_age_secs: u64, secure: bool) -> String {
    let (value, max_age) = match token {
        Some(token) => (token, max_age_secs),
        None => ("", 0),
    };
    format!(
        "{SESSION_COOKIE}={value}; Path=/api; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        if secure { "; Secure" } else { "" }
    )
}

/// A new personal API token (256 random bits).
pub fn new_api_token() -> String {
    format!("{API_TOKEN_PREFIX}{}", random_hex::<32>())
}

/// `N` random bytes (rand's thread-local CSPRNG, seeded from the OS) as
/// lowercase hex.
pub(crate) fn random_hex<const N: usize>() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes: [u8; N] = rand::random();
    let mut out = String::with_capacity(N * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn prune_expired(sessions: &mut HashMap<String, Session>) {
    let now = SystemTime::now();
    sessions.retain(|_, s| s.expires_at > now);
}

/// Failed-login throttle keyed by client address: after
/// [`LoginThrottle::MAX_FAILURES`] failures inside [`LoginThrottle::WINDOW`],
/// further attempts from that address are refused until the window lapses.
/// Keyed by address rather than username so a guesser cannot lock a real
/// admin out of their own account. IPv6 clients are counted per `/64`
/// ([`LoginThrottle::IPV6_PREFIX`]): one site is routed a whole `/64`, so a
/// per-address count would let a guesser rotate through 2^64 addresses and
/// never be throttled.
#[derive(Default)]
pub struct LoginThrottle {
    failures: Mutex<HashMap<std::net::IpAddr, (u32, Instant)>>,
}

impl LoginThrottle {
    pub const MAX_FAILURES: u32 = 10;
    pub const WINDOW: Duration = Duration::from_secs(300);
    /// Bound on tracked addresses: past it, expired entries are dropped,
    /// and if none have expired the oldest one makes room.
    const MAX_TRACKED: usize = 10_000;
    /// IPv6 addresses are counted by this prefix (the usual size of one
    /// site's network).
    pub const IPV6_PREFIX: u8 = 64;

    /// The address `ip`'s failures are counted under: IPv4 (and IPv4-mapped
    /// IPv6) as is, IPv6 by its [`Self::IPV6_PREFIX`] network.
    fn key(ip: std::net::IpAddr) -> std::net::IpAddr {
        match ip.to_canonical() {
            std::net::IpAddr::V6(v6) => {
                let mask = u128::MAX << (128 - u32::from(Self::IPV6_PREFIX));
                std::net::IpAddr::V6((u128::from(v6) & mask).into())
            }
            v4 => v4,
        }
    }

    /// Seconds until `ip` may try again, or `None` when it is not throttled.
    pub fn retry_after(&self, ip: std::net::IpAddr) -> Option<u64> {
        let ip = Self::key(ip);
        let failures = self.failures.lock();
        let (count, since) = failures.get(&ip)?;
        let elapsed = since.elapsed();
        (*count >= Self::MAX_FAILURES && elapsed < Self::WINDOW)
            .then(|| (Self::WINDOW - elapsed).as_secs().max(1))
    }

    /// Record a failed attempt from `ip`.
    pub fn record_failure(&self, ip: std::net::IpAddr) {
        let ip = Self::key(ip);
        let mut failures = self.failures.lock();
        if failures.len() >= Self::MAX_TRACKED && !failures.contains_key(&ip) {
            failures.retain(|_, (_, since)| since.elapsed() < Self::WINDOW);
            // Still full (a guess spread over more live addresses than the
            // cap): evict the entry whose window started first rather than
            // growing without bound. New addresses keep being counted; the
            // evicted one is the closest to lapsing anyway.
            if failures.len() >= Self::MAX_TRACKED {
                if let Some(oldest) = failures
                    .iter()
                    .min_by_key(|(_, (_, since))| *since)
                    .map(|(ip, _)| *ip)
                {
                    failures.remove(&oldest);
                }
            }
        }
        let entry = failures.entry(ip).or_insert_with(|| (0, Instant::now()));
        if entry.1.elapsed() >= Self::WINDOW {
            *entry = (0, Instant::now());
        }
        entry.0 += 1;
    }

    /// Forget `ip`'s failures (after a successful login).
    pub fn clear(&self, ip: std::net::IpAddr) {
        self.failures.lock().remove(&Self::key(ip));
    }
}

/// A new login-session token: 256 random bits as hex, matching the
/// strength `daygle_dns_core::auth::hash_token` documents for the tokens it
/// stores (sessions were 128 bits before; both lengths verify the same way).
fn new_token() -> String {
    random_hex::<32>()
}

/// Callback that applies a saved configuration to server-side state.
pub type ApplyRuntime = Arc<dyn Fn(&DaygleConfig) + Send + Sync>;

/// Shared state for the API and the DNS dispatcher.
///
/// `config` and `resolver` are atomic-swap containers so the live-reload
/// machinery can publish updates that every in-flight request observes.
#[derive(Clone)]
pub struct AppState {
    pub catalog: Arc<AuthorityCatalog>,
    pub resolver: Arc<ArcSwapOption<RecursiveResolver>>,
    pub metrics: Arc<Metrics>,
    pub logs: Arc<LogStore>,
    pub config: Arc<ArcSwap<DaygleConfig>>,
    pub policy: Arc<ArcSwap<daygle_dns_policy::PolicyEngine>>,
    /// Advanced Blocking groups (per-client allow/block policies). Shared with
    /// the dispatcher; rebuilt and swapped in place when a group changes.
    pub advanced_blocking: Arc<ArcSwap<daygle_dns_policy::AdvancedBlocking>>,
    /// Runtime secondary-zone refresher, used by the zone form to apply master
    /// changes without requiring a process restart.
    pub secondary_refresher: Option<Arc<SecondaryRefresher>>,
    /// Health checks on failover records.
    pub health: Option<Arc<daygle_dns_authoritative::HealthMonitor>>,
    /// The local root zone (RFC 8806): settings changes, status and
    /// on-demand refresh.
    pub local_root: Arc<daygle_dns_authoritative::LocalRoot>,
    /// Remote blocklist source manager; `None` when no sources are configured.
    pub blocklist_sources: Option<Arc<BlocklistSourceManager>>,
    pub started_at: Instant,
    /// Path of the config file to re-read on `POST /api/config`.
    pub config_path: Option<Arc<PathBuf>>,
    /// Notify handle that wakes the config-file watcher for an immediate
    /// reload; `None` when live reload is unavailable.
    pub reload_notify: Option<Arc<tokio::sync::Notify>>,
    /// Login sessions (only meaningful when `api.users` is configured).
    pub sessions: Arc<SessionStore>,
    /// Per-client failed-login counter backing the login brute-force guard.
    pub login_throttle: Arc<LoginThrottle>,
    /// Hook that rebinds DNS listeners after a settings change; `None` when
    /// the caller does not support live listener rebinding.
    pub request_dns_rebuild: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Held while a handler reads, changes and publishes the configuration
    /// (shared with the config-file reload), so two saves landing together
    /// cannot silently overwrite each other's change.
    pub config_write: Arc<tokio::sync::Mutex<()>>,
    /// Applies a saved configuration to the server-side parts the API cannot
    /// reach itself (the recursive lookup admission limit); `None` in
    /// API-only setups.
    pub apply_runtime: Option<ApplyRuntime>,
    /// Reconfigure the web console's HTTP/HTTPS listeners (Settings ->
    /// General). `None` when the API runs without a server (tests).
    pub web_apply: Option<WebApplyFn>,
    /// Dashboard time-series + top-N tables.
    pub stats: Arc<daygle_dns_core::stats::QueryStats>,
    /// AI subsystem (verdict store, scanner handles); `None` when the
    /// `[ai]` section is disabled. All `/api/ai/...` endpoints read through
    /// this handle.
    pub ai: Option<Arc<daygle_dns_ml::AiEngine>>,
    /// Certificates from an ACME CA: HTTP-01 answers and issues running.
    pub acme: Arc<acme::Acme>,
    /// Response policy zones; `None` when the API runs without a server.
    pub rpz: Option<Arc<daygle_dns_authoritative::rpz::RpzManager>>,
    /// The DHCP server; `None` when the API runs without a server.
    pub dhcp: Option<Arc<daygle_dns_dhcp::DhcpService>>,
    /// Device names (remembered reverse DNS answers).
    pub devices: Arc<devices::DeviceNames>,
    /// Query export to an HTTP endpoint; `None` when the API runs without a
    /// server.
    pub log_export: Option<Arc<log_export::LogExporter>>,
    /// OpenTelemetry export; `None` when the API runs without a server.
    pub otel: Option<Arc<otel::OtelExporter>>,
    /// DNS accounts the encrypted listeners recognise (shared with them).
    pub accounts: Arc<daygle_dns_policy::identity::AccountDirectory>,
    /// High Availability: sync state and the AI results synced from the
    /// primary.
    pub ha: Arc<ha::HaRuntime>,
}

#[cfg(test)]
impl AppState {
    /// The smallest state the router accepts, for endpoint tests: an
    /// in-memory catalog, no listeners, no web server, no runtime hooks, and
    /// an optional AI engine on a scratch database. `api.auth_required` is
    /// off, so requests go through the real middleware without a token.
    pub(crate) fn for_tests(ai: Option<Arc<daygle_dns_ml::AiEngine>>) -> AppState {
        let store = daygle_dns_authoritative::ZoneStore::open(":memory:").unwrap();
        let catalog = Arc::new(AuthorityCatalog::new(store.clone(), Default::default()).unwrap());
        let mut config = DaygleConfig::default();
        config.api.auth_required = false;
        config.api.api_token = String::new();
        let config = Arc::new(ArcSwap::from_pointee(config));
        AppState {
            catalog,
            resolver: Arc::new(ArcSwapOption::empty()),
            metrics: Arc::default(),
            logs: Arc::new(LogStore::new(200)),
            config: config.clone(),
            policy: Arc::new(ArcSwap::from_pointee(daygle_dns_policy::PolicyEngine::new(
                false,
            ))),
            advanced_blocking: Arc::new(ArcSwap::from_pointee(Default::default())),
            secondary_refresher: None,
            health: None,
            local_root: Arc::new(daygle_dns_authoritative::LocalRoot::new(
                Default::default(),
                None,
            )),
            blocklist_sources: None,
            started_at: Instant::now(),
            config_path: None,
            reload_notify: None,
            sessions: Arc::new(SessionStore::with_store(store.clone())),
            login_throttle: Arc::default(),
            request_dns_rebuild: None,
            config_write: Arc::default(),
            apply_runtime: None,
            web_apply: None,
            stats: Arc::default(),
            ai,
            acme: Arc::default(),
            rpz: None,
            dhcp: None,
            devices: Arc::default(),
            log_export: None,
            otel: None,
            accounts: Arc::new(daygle_dns_policy::identity::AccountDirectory::with_config(
                config,
            )),
            ha: Arc::default(),
        }
    }
}

/// Moves the web console's listeners to new [`WebSettings`]: binds new
/// ports and loads the certificate first, and on any failure changes
/// nothing and returns the reason.
///
/// [`WebSettings`]: daygle_dns_core::config::WebSettings
pub type WebApplyFn = Arc<
    dyn Fn(
            daygle_dns_core::config::WebSettings,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>>
        + Send
        + Sync,
>;

/// Build the API router (REST endpoints plus the embedded GUI).
pub fn router(state: AppState) -> Router {
    // Written at start, so the update step can read it after a restart.
    let _ = update::model_probe_token();
    let api = Router::new()
        .route("/status", get(handlers::status))
        // The published schema for this router; the table it is built from is
        // checked against these `.route(...)` calls by tests in that module.
        .route("/openapi.json", get(openapi::serve))
        .route("/health", get(handlers::health))
        .route("/host-stats", get(handlers::host_stats))
        .route("/metrics", get(handlers::metrics))
        .route("/metrics/prometheus", get(handlers::metrics_prometheus))
        .route("/stats", get(handlers::stats))
        .route("/logs", get(handlers::logs))
        .route(
            "/querylogs",
            get(handlers::query_logs).delete(handlers::clear_query_logs),
        )
        .route("/querylogs/stats", get(handlers::query_log_stats))
        .route("/ai/status", get(handlers::ai_status))
        .route("/ai/verdicts", get(handlers::ai_verdicts))
        .route("/ai/threats", get(handlers::ai_threats))
        .route("/ai/threats/export", get(handlers::ai_threats_export))
        .route("/ai/explain", get(handlers::ai_explain))
        .route("/ai/signals", get(handlers::ai_signals))
        .route("/ai/calibration", get(handlers::ai_calibration))
        .route("/ai/calibration/fit", post(handlers::ai_calibration_fit))
        .route(
            "/ai/calibration/apply",
            post(handlers::ai_calibration_apply),
        )
        .route(
            "/ai/calibration/disable",
            post(handlers::ai_calibration_disable),
        )
        .route("/ai/candidates", get(handlers::ai_candidates))
        .route(
            "/ai/candidates/snapshot",
            post(handlers::ai_candidates_snapshot),
        )
        .route(
            "/ai/candidates/promote",
            post(handlers::ai_candidates_promote),
        )
        .route(
            "/ai/candidates/rollback",
            post(handlers::ai_candidates_rollback),
        )
        .route("/ai/authority", get(handlers::ai_authority))
        .route("/ai/corrections", get(handlers::ai_corrections))
        .route("/ai/retrain", post(handlers::ai_retrain))
        .route("/ai/threshold", get(handlers::ai_threshold))
        .route(
            "/ai/threshold/evidence",
            post(handlers::ai_threshold_add_evidence),
        )
        .route(
            "/ai/threshold/evidence/{domain}",
            axum::routing::delete(handlers::ai_threshold_remove_evidence),
        )
        .route("/ai/threshold/trial", post(handlers::ai_threshold_trial))
        .route(
            "/ai/threshold/trials",
            axum::routing::delete(handlers::ai_threshold_delete_unsuccessful_trials),
        )
        .route(
            "/ai/threshold/trials/{id}",
            axum::routing::delete(handlers::ai_threshold_delete_trial),
        )
        .route("/ai/threshold/apply", post(handlers::ai_threshold_apply))
        .route(
            "/ai/threshold/rollback",
            post(handlers::ai_threshold_rollback),
        )
        .route("/ai/rollback", post(handlers::ai_rollback))
        .route("/ai/detector/retrain", post(handlers::ai_detector_retrain))
        .route(
            "/ai/detector/rollback",
            post(handlers::ai_detector_rollback),
        )
        .route("/ai/override", post(handlers::ai_override))
        .route("/ai/overrides", get(handlers::ai_overrides))
        .route("/ai/overrides/{domain}", get(handlers::ai_domain_override))
        .route("/ai/rescan", post(handlers::ai_rescan))
        .route(
            "/ai/threat-feeds/update",
            post(handlers::ai_update_threat_feeds),
        )
        .route("/ai/model-status", get(handlers::ai_model_status))
        .route(
            "/ai/model-health",
            get(handlers::ai_model_health).post(handlers::ai_model_health_probe),
        )
        .route("/ai/update-models", post(handlers::ai_update_models))
        .route("/ai/llm", get(handlers::ai_llm_status))
        .route("/ai/llm/test", post(handlers::ai_llm_test))
        .route("/ai/llm/pull", post(handlers::ai_llm_pull))
        .route("/ai/llm/delete", post(handlers::ai_llm_delete))
        .route("/ai/llm/service", post(handlers::ai_llm_service))
        .route(
            "/config",
            get(handlers::config)
                .put(handlers::update_settings)
                .post(handlers::reload_config),
        )
        .route("/config/defaults", get(handlers::config_defaults))
        .route("/auth/login", post(handlers::auth_login))
        .route("/auth/logout", post(handlers::auth_logout))
        .route("/auth/me", get(handlers::auth_me))
        .route(
            "/auth/preferences",
            get(handlers::auth_preferences).put(handlers::auth_set_preferences),
        )
        .route(
            "/auth/columns",
            get(handlers::auth_columns).put(handlers::auth_set_columns),
        )
        .route("/auth/password", post(handlers::auth_change_password))
        .route(
            "/auth/tokens",
            get(handlers::list_api_tokens).post(handlers::create_api_token),
        )
        .route("/auth/tokens/{id}", delete(handlers::delete_api_token))
        .route("/auth/two-factor", get(handlers::two_factor_status))
        .route("/auth/two-factor/setup", post(handlers::two_factor_setup))
        .route("/auth/two-factor/enable", post(handlers::two_factor_enable))
        .route(
            "/auth/two-factor/recovery-codes",
            post(handlers::two_factor_new_recovery_codes),
        )
        .route(
            "/auth/two-factor/disable",
            post(handlers::two_factor_disable),
        )
        .route(
            "/auth/setup",
            get(handlers::auth_setup_status).post(handlers::auth_setup),
        )
        .route(
            "/users",
            get(handlers::list_users).post(handlers::create_user),
        )
        .route(
            "/users/{username}",
            get(handlers::get_user)
                .patch(handlers::update_user)
                .delete(handlers::delete_user),
        )
        .route(
            "/users/{username}/two-factor",
            delete(handlers::reset_user_two_factor),
        )
        .route(
            "/certificates",
            get(handlers::list_certificates).post(handlers::create_certificate),
        )
        .route(
            "/certificates/{name}",
            get(handlers::get_certificate).delete(handlers::delete_certificate),
        )
        .route(
            "/certificates/acme",
            post(handlers::request_acme_certificate),
        )
        .route(
            "/certificates/{name}/renew",
            post(handlers::renew_acme_certificate),
        )
        .route(
            "/acme",
            get(handlers::get_acme_settings).put(handlers::put_acme_settings),
        )
        .route(
            "/zones",
            get(handlers::list_zones).post(handlers::create_zone),
        )
        .route("/zones/import", post(handlers::import_zone))
        .route("/zones/defaults", get(handlers::zone_defaults_handler))
        .route(
            "/zones/{id}",
            get(handlers::get_zone).delete(handlers::delete_zone),
        )
        .route("/zones/{id}/enabled", put(handlers::set_zone_enabled))
        .route("/zones/{id}/soa", put(handlers::update_zone_soa))
        .route(
            "/zones/{id}/records",
            get(handlers::list_records).put(handlers::upsert_record),
        )
        .route(
            "/zones/{id}/records/{rid}/disabled",
            put(handlers::set_record_disabled),
        )
        .route(
            "/zones/{id}/records/{rid}/health",
            put(handlers::set_health_check).delete(handlers::delete_health_check),
        )
        .route("/health-checks", get(handlers::list_health_checks))
        .route(
            "/zones/{id}/records/{rid}/weight",
            put(handlers::set_record_weight),
        )
        .route("/record-weights", get(handlers::list_record_weights))
        .route("/zones/{id}/aliases", put(handlers::set_zone_aliases))
        .route("/zone-aliases", get(handlers::list_zone_aliases))
        .route("/zones/{id}/export", get(handlers::export_zone))
        .route(
            "/zones/{id}/records/{rid}",
            get(handlers::get_record)
                .put(handlers::replace_record)
                .delete(handlers::delete_record),
        )
        .route("/zones/{id}/sign", post(handlers::sign_zone))
        .route("/zones/{id}/unsign", post(handlers::unsign_zone))
        .route("/cache", get(handlers::cache_status))
        .route("/cache/clear", post(handlers::clear_cache))
        .route("/cache/flush", post(handlers::flush_cache_name))
        .route("/local-root", get(handlers::local_root_status))
        .route("/resolver", get(handlers::resolver_stats))
        .route("/resolver/lookup", post(handlers::resolver_lookup))
        .route("/local-root/refresh", post(handlers::local_root_refresh))
        .route("/trust-anchors", get(handlers::trust_anchors_status))
        .route(
            "/trust-anchors/refresh",
            post(handlers::trust_anchors_refresh),
        )
        .route(
            "/networks",
            get(networks::list_networks).post(networks::save_network),
        )
        .route(
            "/networks/{name}",
            get(networks::get_network).delete(networks::delete_network),
        )
        .route("/split-horizon", get(handlers::get_split_horizon))
        .route(
            "/split-horizon/networks",
            post(handlers::upsert_split_horizon_network),
        )
        .route(
            "/split-horizon/networks/{name}",
            delete(handlers::delete_split_horizon_network),
        )
        .route(
            "/split-horizon/entries",
            post(handlers::create_split_horizon_entry),
        )
        .route(
            "/split-horizon/entries/{id}",
            get(handlers::get_split_horizon_entry)
                .put(handlers::update_split_horizon_entry)
                .delete(handlers::delete_split_horizon_entry),
        )
        .route(
            "/split-horizon/entries/{id}/move",
            post(handlers::move_split_horizon_entry),
        )
        .route(
            "/policy/blocklist/sources",
            get(handlers::blocklist_sources)
                .post(handlers::refresh_blocklist_sources)
                .put(handlers::replace_blocklist_sources),
        )
        .route(
            "/policy/blocklist/sources/validate",
            get(handlers::validate_blocklist_source),
        )
        .route("/policy/blocking/test", post(handlers::test_blocking))
        .route("/policy/explain", get(handlers::explain_blocking))
        .route("/alerts/test", post(handlers::test_alert))
        .route("/log-export", get(handlers::log_export_status))
        .route("/log-export/test", post(handlers::test_log_export))
        .route("/telemetry", get(handlers::telemetry_status))
        .route("/dnstap/test", post(handlers::test_dnstap))
        .route("/reports", get(handlers::report))
        .route("/reports/send", post(handlers::send_report))
        .route("/policy/services", get(handlers::blockable_services))
        .route("/policy/security", get(handlers::security_categories))
        .route(
            "/rpz",
            get(handlers::rpz_status).post(handlers::rpz_refresh),
        )
        .route("/rpz/test", post(handlers::rpz_test))
        .route("/accounts", get(accounts::list).post(accounts::create))
        .route(
            "/accounts/{id}",
            get(accounts::get)
                .put(accounts::update)
                .delete(accounts::delete),
        )
        .route("/accounts/{id}/new-id", post(accounts::new_client_id))
        .route("/devices", get(handlers::list_devices))
        .route(
            "/devices/name",
            get(handlers::get_device_name).put(handlers::set_device_name),
        )
        .route("/dhcp", get(handlers::dhcp_status))
        .route(
            "/dhcp/leases/{address}",
            get(handlers::get_dhcp_lease).delete(handlers::delete_dhcp_lease),
        )
        .route(
            "/policy/blocking",
            get(handlers::list_blocking_groups).post(handlers::upsert_blocking_group),
        )
        .route(
            "/policy/blocking/{id}",
            get(handlers::get_blocking_group).delete(handlers::delete_blocking_group),
        )
        .route(
            "/policy/blocking/{id}/move",
            post(handlers::move_blocking_group),
        )
        .route(
            "/policy/blocking/{id}/allow",
            post(handlers::allow_in_blocking_group),
        )
        .route("/backup", get(handlers::download_backup))
        .route(
            "/backup/restore",
            get(handlers::pending_restore)
                .post(handlers::stage_restore)
                .delete(handlers::cancel_restore)
                // Backups with query logs can be large.
                .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024 * 1024)),
        )
        .route("/update", get(handlers::update_info))
        .route("/update/status", get(handlers::update_status))
        .route("/update/start", post(handlers::update_start))
        .route("/update/check", post(handlers::update_check))
        .route("/update/dismiss", post(handlers::update_dismiss))
        .route("/update/preflight", get(handlers::update_preflight))
        .route("/audit", get(handlers::audit_log))
        .route("/ha", get(ha::get_settings).put(ha::put_settings))
        .route("/ha/status", get(ha::get_status))
        .route("/ha/synced-ai", get(ha::get_synced_ai))
        .route("/ha/pairing-token", post(ha::new_pairing_token))
        .route("/ha/pair/probe", post(ha::pair_probe))
        .route("/ha/pair", post(ha::pair))
        .route("/ha/promote", post(ha::promote))
        .route("/ha/zones", post(ha::setup_zones))
        .route(
            "/ha/certificates/{name}/shared",
            put(ha::set_certificate_shared),
        )
        .route(
            "/ha/certificates/{name}/localize",
            post(ha::localize_certificate),
        )
        .route("/ha/sync/now", post(ha::sync_now))
        .route("/ha/sync/revision", get(ha_sync::get_revision))
        .route("/ha/sync/snapshot", get(ha_sync::get_snapshot))
        .route("/ha/sync/ai-labels", get(ha_sync::get_ai_labels))
        .route("/ha/sync/models", get(ha_models::get_model))
        .route(
            "/ha/sync/dhcp-leases",
            get(ha_sync::get_dhcp_leases).post(ha_sync::post_dhcp_leases),
        )
        .route("/ha/sync/notify", post(ha_sync::notify))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            version::required,
        ))
        // Inside the authorization layer: refused requests are not recorded.
        .layer(middleware::from_fn_with_state(state.clone(), audit::audit))
        // A backup refuses writes to synced data; a primary notes changes.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            ha_sync::guard,
        ))
        .layer(middleware::from_fn_with_state(state.clone(), require_auth))
        .layer(middleware::map_response(api_no_store))
        .with_state(state.clone());

    // ACME HTTP-01 challenge answers: open, outside the API, on every
    // listener (the CA connects over plain HTTP on port 80).
    let mut app = Router::new()
        .route(
            "/.well-known/acme-challenge/{token}",
            get(handlers::acme_http_challenge),
        )
        .with_state(state.clone())
        .nest("/api", api);

    if state.config.load().api.gui_enabled {
        app = app
            .route("/", get(handlers::gui_index))
            .route("/{*path}", get(handlers::gui_asset));
    }

    app.layer(middleware::from_fn_with_state(
        state.clone(),
        forwarded_client,
    ))
    .layer(cors_layer(state.config))
    .layer(middleware::map_response(security_headers))
}

/// Behind a trusted reverse proxy (`api.trusted_proxies`), attribute the
/// request to the client the proxy names in `X-Forwarded-For`, so the
/// failed-login throttle and the audit log see real clients rather than
/// one shared proxy address; `X-Forwarded-Proto: https` from one marks the
/// request [`SecureTransport`]. Runs before everything that reads the peer.
async fn forwarded_client(
    axum::extract::State(state): axum::extract::State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    use axum::extract::ConnectInfo;
    let peer = req
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0);
    if let Some(peer) = peer {
        req.extensions_mut().insert(SocketPeer(peer));
        let config = state.config.load();
        if !config.api.trusted_proxies.is_empty() {
            let trusted: Vec<_> = config
                .api
                .trusted_proxies
                .iter()
                .filter_map(|t| daygle_dns_core::config::parse_network(t))
                .collect();
            let is_trusted = |ip: &std::net::IpAddr| trusted.iter().any(|n| n.contains(ip));
            if is_trusted(&peer.ip().to_canonical()) {
                let https = req
                    .headers()
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"));
                if https {
                    req.extensions_mut().insert(SecureTransport);
                }
            }
            if let Some(client) = forwarded_client_ip(peer.ip(), req.headers(), is_trusted) {
                req.extensions_mut()
                    .insert(ConnectInfo(std::net::SocketAddr::new(client, peer.port())));
            }
        }
    }
    next.run(req).await
}

/// The client behind `peer` when `peer` is a trusted proxy: the rightmost
/// `X-Forwarded-For` address that is not itself trusted. Entries further
/// left are written by the client: they are never believed, nor even read,
/// so junk there cannot hide the client behind the proxy's address. `None`
/// keeps the peer: it is not trusted, sent no header, or passed on an
/// address that does not parse.
fn forwarded_client_ip(
    peer: std::net::IpAddr,
    headers: &axum::http::HeaderMap,
    is_trusted: impl Fn(&std::net::IpAddr) -> bool,
) -> Option<std::net::IpAddr> {
    if !is_trusted(&peer.to_canonical()) {
        return None;
    }
    for value in headers.get_all("x-forwarded-for").iter().rev() {
        for hop in value.as_bytes().rsplit(|b| *b == b',') {
            let hop = std::str::from_utf8(hop).ok()?.trim();
            let ip = hop.parse::<std::net::IpAddr>().ok()?.to_canonical();
            if !is_trusted(&ip) {
                return Some(ip);
            }
        }
    }
    None
}

/// CORS for `api.cors_origins`. The allow-list is read from the live config
/// on every request, so a console edit applies without a restart; an empty
/// list (the default) emits no CORS headers, i.e. same-origin only. `*`
/// allows any origin. The layer sets no `Access-Control-Allow-Credentials`,
/// so a cross-origin page cannot *read* the response to a credentialed
/// request, and a listed origin must send its credential as a bearer header.
/// That governs response exposure only, not whether the browser sends the
/// cookie: `SameSite=Strict` keeps the session cookie off cross-site
/// requests, but a same-site origin (e.g. another port on the same host) can
/// still send it with `credentials: 'include'`. This layer is not a CSRF
/// defence; state-changing routes must not rely on it.
fn cors_layer(config: Arc<ArcSwap<DaygleConfig>>) -> tower_http::cors::CorsLayer {
    use tower_http::cors::{AllowOrigin, CorsLayer};
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _| {
            let Ok(origin) = origin.to_str() else {
                return false;
            };
            config
                .load()
                .api
                .cors_origins
                .iter()
                .any(|allowed| allowed == "*" || allowed.trim_end_matches('/') == origin)
        }))
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::PATCH,
            axum::http::Method::DELETE,
        ])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
            axum::http::header::IF_MATCH,
            axum::http::header::IF_NONE_MATCH,
        ])
        // The version that `If-Match` sends back.
        .expose_headers([axum::http::header::ETAG])
}

/// Content Security Policy for the console: everything from this origin
/// only. The session token is in an `HttpOnly` cookie, so injected script
/// cannot read it, but such a script could still act as the signed-in user;
/// this keeps injected markup from loading or running script from anywhere
/// else. Inline styles stay allowed (the Svelte bundle sets `style`
/// attributes).
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; \
    style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; \
    object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

/// API responses can contain credentials or private configuration, including
/// errors and unauthenticated login responses. Do not allow caches to retain them.
async fn api_no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

/// Baseline hardening headers for the console and API: forbid framing
/// (clickjacking) and MIME sniffing, keep URLs out of cross-site referrers,
/// and restrict where the console may load code from.
async fn security_headers(mut response: Response) -> Response {
    use axum::http::{header, HeaderValue};
    let headers = response.headers_mut();
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(CONTENT_SECURITY_POLICY));
    headers
        .entry(header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("same-origin"));
    response
}

/// `GET` endpoints that still need the admin role: they make the server
/// reach out (fetch an arbitrary URL, probe GitHub, write a probe file),
/// expose host resource usage a read-only account has no business seeing, or
/// hand back a credential or every account's profile (a DNS account's client
/// ID *is* the device's identity, and the console user list names every
/// administrator), so readers - and the legacy open-GET token mode - must not
/// get them. Matched on both the full and nested path forms.
fn is_privileged_read(path: &str) -> bool {
    let path = path.strip_prefix("/api").unwrap_or(path);
    path.starts_with("/users/")
        || path.starts_with("/accounts/")
        || matches!(
            path,
            "/policy/blocklist/sources/validate"
                | "/update/preflight"
                | "/accounts"
                | "/users"
                | "/host-stats"
                | "/backup"
                | "/backup/restore"
                | "/audit"
                | "/ai/llm"
                | "/ha"
                | "/ha/status"
        )
}

/// Authorization for API calls.
///
/// - `POST /api/auth/login` and the one-time `POST /api/auth/setup` are
///   always open (they *are* the login).
/// - `GET /api/health` is always open: the in-place updater probes it after a
///   restart to confirm the service is serving HTTP, with no credentials.
/// - Console auth is **on by default**: every endpoint requires a valid
///   session token (from login) or the static `api_token`. With no `users`
///   configured yet, `/api/auth/setup` reports that first-run setup is
///   pending and `POST /api/auth/setup` creates the first admin account.
/// - `api.auth_required = false` restores the fully-open development mode.
/// - A static `api_token` alone keeps its legacy GETs-open/mutations-tokened
///   behavior.
/// - A few `GET`s are privileged (see [`is_privileged_read`]) and are
///   treated like mutations: admin role or the static token.
async fn require_auth(
    axum::extract::State(state): axum::extract::State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    // Within the nested router axum strips the `/api` prefix, so match both
    // the full and stripped forms of the login paths.
    // Owned: the peer gate below marks the request (a mutable borrow of it),
    // and the path is still needed afterwards.
    let path = req.uri().path().to_string();
    // The root update step scores models before and after a bundle install
    // without a console login: it presents the per-start token the service
    // wrote to its updates staging directory, which only that account and
    // root can read. Nothing else - not even a loopback peer - is let in.
    let local_model_probe = (path == "/api/ai/model-health" || path == "/ai/model-health")
        && req
            .headers()
            .get("x-daygle-model-probe")
            .and_then(|value| value.to_str().ok())
            .zip(update::model_probe_token())
            .is_some_and(|(presented, token)| {
                daygle_dns_core::auth::constant_time_eq(
                    presented.trim().as_bytes(),
                    token.as_bytes(),
                )
            });
    let is_auth_path = path == "/api/auth/login"
        || path == "/auth/login"
        || path == "/api/auth/setup"
        || path == "/auth/setup"
        || path == "/api/health"
        || path == "/health";
    if is_auth_path || local_model_probe || req.method() == axum::http::Method::OPTIONS {
        return next.run(req).await;
    }
    // The HA sync endpoints take the HA peer token from the HA peer only,
    // never a console session.
    match ha_sync::peer_gate(&state, &mut req) {
        Some(Ok(())) => return next.run(req).await,
        Some(Err(refused)) => return refused,
        None => {}
    }

    let config = state.config.load();
    let static_token = config.api.api_token.trim().to_string();
    let auth_required = config.api.auth_required;
    drop(config);

    let (bearer, from_cookie) = presented_token(req.headers());
    // A static api_token always authorizes (backwards compatible). It is
    // a bearer credential only, never a cookie.
    let static_token_ok = !from_cookie
        && !static_token.is_empty()
        && daygle_dns_core::auth::constant_time_eq(bearer.as_bytes(), static_token.as_bytes());

    // Console accounts live in the database; config-file `[[api.users]]`
    // entries are only a seed imported at startup. Counting them, and
    // resolving a personal API token (database reads plus a write), are
    // blocking SQLite calls behind the store's shared connection lock, so
    // they run on the blocking pool rather than stalling an async worker -
    // every API request passes through here. A failed read (or a panicked
    // task) counts as "configured" with no session, so a database error can
    // never open the API.
    let (users_configured, session) = {
        let store = state.catalog.store().clone();
        let sessions = state.sessions.clone();
        tokio::task::spawn_blocking(move || {
            let users_configured = store.count_console_users().map_or(true, |n| n > 0);
            let session = (users_configured && !static_token_ok)
                .then(|| sessions.authenticate(&bearer))
                .flatten();
            (users_configured, session)
        })
        .await
        .unwrap_or((true, None))
    };

    let open = !users_configured && static_token.is_empty() && !auth_required;
    if open || static_token_ok {
        // These callers may edit settings without a console session.
        req.extensions_mut().insert(handlers::ConfigEditor);
        return next.run(req).await;
    }
    let privileged_read = is_privileged_read(&path);

    // When users are configured, a valid login session is required for every
    // method. In legacy token-only mode, GETs stay open.
    if users_configured {
        if let Some(session) = session {
            // A change sent with only the session cookie must come from the
            // console itself (see [`CONSOLE_HEADER`]).
            let changes = !matches!(
                *req.method(),
                axum::http::Method::GET | axum::http::Method::HEAD
            );
            if from_cookie && changes && !req.headers().contains_key(CONSOLE_HEADER) {
                return (
                    StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({
                        "error": "cross-site request refused: missing the console's request header",
                    })),
                )
                    .into_response();
            }
            // `viewer` accounts are read-only: any state-changing method is
            // rejected with 403 even though the session itself is valid.
            let mutating = privileged_read
                || !matches!(
                    *req.method(),
                    axum::http::Method::GET | axum::http::Method::HEAD
                );
            // Read-only accounts can end their own session and manage
            // their own credentials, display preferences and table columns.
            let own_path = path.strip_prefix("/api").unwrap_or(&path);
            let is_own_account_change = matches!(
                own_path,
                "/auth/logout" | "/auth/password" | "/auth/preferences" | "/auth/columns"
            ) || own_path.starts_with("/auth/two-factor")
                || own_path.starts_with("/auth/tokens");
            if mutating
                && session.role == daygle_dns_core::config::Role::Viewer
                && !is_own_account_change
            {
                return (
                    StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({
                        "error": "read-only account: mutations require the admin role",
                    })),
                )
                    .into_response();
            }
            // Handed on so the audit layer need not authenticate again (a
            // personal API token costs database reads and a write).
            req.extensions_mut().insert(session);
            return next.run(req).await;
        }
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({
                "error": "authentication required",
                "login": true,
            })),
        )
            .into_response();
    }

    // First-run mode: auth is required but no accounts exist yet. Only
    // `/api/auth/setup` (open above) can bootstrap the console; everything
    // else is 401 with `setup: true` so the GUI shows the setup screen.
    if auth_required {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({
                "error": "initial setup required",
                "login": true,
                "setup": true,
            })),
        )
            .into_response();
    }

    if req.method() == axum::http::Method::GET && !privileged_read {
        return next.run(req).await;
    }

    (StatusCode::UNAUTHORIZED, "missing or invalid bearer token").into_response()
}

#[cfg(test)]
mod credential_tests {
    use super::*;
    use daygle_dns_authoritative::ConsoleUserInput;
    use daygle_dns_core::config::Role;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn credential_change_invalidates_in_flight_login_snapshot() {
        let db = daygle_dns_authoritative::ZoneStore::open(":memory:").unwrap();
        db.create_console_user(
            "alice",
            &ConsoleUserInput {
                password_hash: "hash".into(),
                role: Role::Viewer,
                enabled: true,
                ..ConsoleUserInput::default()
            },
        )
        .unwrap();
        let sessions = Arc::new(SessionStore::with_store(db.clone()));
        let user = db.get_console_user("alice").unwrap().unwrap();
        let revision = sessions.credential_revision.load(Ordering::SeqCst);
        let token = sessions.create("alice", Role::Viewer, Duration::from_secs(60));
        assert!(sessions.login_snapshot_valid(revision, &user, &db).unwrap());

        // A login has verified its password and is waiting for a concurrent
        // mutation to finish. Even a reverted change invalidates its snapshot.
        let guard = sessions.credential_write.lock().await;
        let waiter = tokio::spawn({
            let sessions = Arc::clone(&sessions);
            let user = user.clone();
            let db = db.clone();
            async move {
                let _guard = sessions.credential_write.lock().await;
                sessions.login_snapshot_valid(revision, &user, &db).unwrap()
            }
        });
        sessions.invalidate_login_attempts();
        db.update_console_user("alice", None, None, Some(false), None, None, None)
            .unwrap();
        sessions.revoke_user("alice").unwrap();
        db.update_console_user("alice", None, None, Some(true), None, None, None)
            .unwrap();
        drop(guard);
        assert!(!waiter.await.unwrap());
        assert!(sessions.verify(&token).is_none());
        assert!(SessionStore::with_store(db).verify(&token).is_none());
    }
}

#[cfg(test)]
mod forwarded_tests {
    use super::forwarded_client_ip;
    use axum::http::{HeaderMap, HeaderValue};
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn headers(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(
                "x-forwarded-for",
                HeaderValue::from_bytes(v.as_bytes()).unwrap(),
            );
        }
        h
    }

    /// 10.0.0.0/8 plays the trusted proxies.
    fn trusted(ip: &IpAddr) -> bool {
        matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 10)
    }

    #[test]
    fn only_trusted_peers_are_believed() {
        let h = headers(&["198.51.100.7"]);
        assert_eq!(
            forwarded_client_ip(ip("10.0.0.1"), &h, trusted),
            Some(ip("198.51.100.7"))
        );
        // A client that is not a proxy cannot claim another address.
        assert_eq!(forwarded_client_ip(ip("203.0.113.9"), &h, trusted), None);
        // An IPv4-mapped peer address counts as its IPv4 form.
        assert_eq!(
            forwarded_client_ip(ip("::ffff:10.0.0.1"), &h, trusted),
            Some(ip("198.51.100.7"))
        );
    }

    #[test]
    fn the_rightmost_untrusted_hop_is_the_client() {
        // The client forged the first entry; proxies appended the rest.
        let h = headers(&["192.0.2.66, 198.51.100.7", "10.0.0.2"]);
        assert_eq!(
            forwarded_client_ip(ip("10.0.0.1"), &h, trusted),
            Some(ip("198.51.100.7"))
        );
    }

    #[test]
    fn missing_or_garbled_headers_keep_the_peer() {
        assert_eq!(
            forwarded_client_ip(ip("10.0.0.1"), &headers(&[]), trusted),
            None
        );
        let bad = headers(&["198.51.100.7, unknown"]);
        assert_eq!(forwarded_client_ip(ip("10.0.0.1"), &bad, trusted), None);
        // Junk a client put in front does not hide the address the proxy
        // saw it at.
        for junk in ["garbage, 198.51.100.7", "\u{e9}, 198.51.100.7, 10.0.0.2"] {
            assert_eq!(
                forwarded_client_ip(ip("10.0.0.1"), &headers(&[junk]), trusted),
                Some(ip("198.51.100.7")),
                "{junk}"
            );
        }
        let only_proxies = headers(&["10.0.0.3"]);
        assert_eq!(
            forwarded_client_ip(ip("10.0.0.1"), &only_proxies, trusted),
            None
        );
    }
}

#[cfg(test)]
mod throttle_tests {
    use super::LoginThrottle;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn the_tracked_set_stays_bounded_and_keeps_counting_new_addresses() {
        let throttle = LoginThrottle::default();
        let addr = |i: u32| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
        let over = LoginThrottle::MAX_TRACKED as u32 + 50;
        for i in 0..over {
            throttle.record_failure(addr(i));
        }
        assert_eq!(throttle.failures.lock().len(), LoginThrottle::MAX_TRACKED);
        // The newest address is still tracked and still throttled once it
        // reaches the limit.
        let newest = addr(over - 1);
        for _ in 1..LoginThrottle::MAX_FAILURES {
            throttle.record_failure(newest);
        }
        assert!(throttle.retry_after(newest).is_some());
    }

    /// Rotating through the addresses of one IPv6 `/64` does not reset the
    /// count; another `/64` is counted on its own.
    #[test]
    fn ipv6_failures_are_counted_per_64() {
        let throttle = LoginThrottle::default();
        let host = |i: u16| -> IpAddr { Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, i).into() };
        for i in 0..LoginThrottle::MAX_FAILURES {
            throttle.record_failure(host(u16::try_from(i).unwrap()));
        }
        assert!(throttle.retry_after(host(0xffff)).is_some());
        let other: IpAddr = Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 1).into();
        assert!(throttle.retry_after(other).is_none());
        // A success from any address in the /64 clears it.
        throttle.clear(host(7));
        assert!(throttle.retry_after(host(0)).is_none());
        // IPv4-mapped addresses are counted as the IPv4 address.
        let v4: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        for _ in 0..LoginThrottle::MAX_FAILURES {
            throttle.record_failure(v4);
        }
        assert!(throttle
            .retry_after(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().into())
            .is_some());
    }
}
