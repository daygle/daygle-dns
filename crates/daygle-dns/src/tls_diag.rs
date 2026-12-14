//! Encrypted-DNS session diagnostics: DoT, DoH and DoQ.
//!
//! Three things the operator needs before a client notices a problem:
//!
//! - **Certificate lifecycle** ([`report_certificate`]): every listener start
//!   or reload logs the certificate's name, subject and expiry, and warns
//!   when it is already expired or inside the ACME renewal window - the
//!   failure that takes an encrypted listener down before anyone reports it.
//! - **Session failures** ([`SessionLog`]): failed handshakes and dropped
//!   connections at `warn`, with the client address, a protocol tag and the
//!   reason. Repeats from the same client are coalesced - the first failure
//!   per (protocol, client) per interval is logged, later ones are counted
//!   and summarised - so a loop of failing handshakes cannot flood the log.
//!   Across clients, at most [`LINES_PER_INTERVAL`] lines per protocol are
//!   written per interval; the rest (an internet scan of a public DoT port
//!   comes from many addresses) are counted and reported in one line.
//!   Handshakes the client could never have completed (only old TLS
//!   versions, unknown ciphers or ALPN, or not TLS at all - what scanners
//!   send) stay at `debug` and are not written to the Server Log.
//!   Entries carry the same protocol values the query log records (`tls`,
//!   `https`, `quic`) as their console Server Log component, so the two logs
//!   correlate, and they feed syslog when it is enabled.
//!   The DoT and DoQ listeners (`dot`, `doq`) record their
//!   failures here directly, with the client address.
//! - **Hickory bridge** ([`hickory_bridge`]): Hickory's DoH listener logs
//!   handshake failures at `debug` and request rejections at `warn`, but
//!   never into the console's Server Log. This layer re-emits the actionable
//!   events through the [`SessionLog`] - tagged, coalesced and visible in
//!   the console.
//! - **Public DoT readiness** ([`report_dot_readiness`]): what would stop
//!   DoT serving public clients such as Android Private DNS.
//!
//! Documented limitation: Hickory's DoH handshake-timeout warnings carry no
//! client address (its TLS acceptor logs the timeout without the peer), so
//! those entries are logged with an unknown client; everything else is
//! attributed.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use daygle_dns_core::{LogLevel, LogStore};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::LookupSpan;

/// The protocol tags used for session diagnostics - exactly the values the
/// query log records, so failures and served queries correlate. (Plain TCP
/// shares the DoT listener, so its refusals are recorded the same way.)
pub const TCP: &str = "tcp";
pub const TLS: &str = "tls";
pub const HTTPS: &str = "https";
pub const QUIC: &str = "quic";

/// How long one client stays quiet after its failures were reported.
const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);
/// Upper bound on tracked clients. A spoofed-source flood evicts old
/// windows (and clears the map as a last resort) instead of growing it
/// without limit; coalescing still holds at most one line per clear.
const MAX_TRACKED: usize = 4096;
/// Lines written per protocol per interval, across all clients.
pub const LINES_PER_INTERVAL: u32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    protocol: &'static str,
    client: Option<IpAddr>,
}

/// One (protocol, client) failure window.
#[derive(Debug)]
struct Window {
    since: Instant,
    count: u64,
}

/// Coalescing warn-logger for encrypted-DNS session failures.
///
/// The first failure per (protocol, client) within the interval is logged at
/// `warn` with the client address, the protocol tag and the reason; repeats
/// are counted silently and, when the window rolls over, reported as one
/// summary line. A client looping failed handshakes therefore produces at
/// most one line per protocol per interval.
///
/// Every emission goes to `tracing` and to the console's Server Log
/// ([`LogStore`], which also feeds syslog), tagged with the protocol values
/// the query log uses.
#[derive(Debug)]
pub struct SessionLog {
    logs: Arc<LogStore>,
    interval: Duration,
    inner: Mutex<HashMap<Key, Window>>,
    budgets: Mutex<HashMap<&'static str, Budget>>,
}

/// What one protocol has written in the current interval.
#[derive(Debug)]
struct Budget {
    since: Instant,
    lines: u32,
    held_back: u64,
    /// The clients held back (bounded: only counted).
    clients: std::collections::HashSet<Option<IpAddr>>,
}

impl SessionLog {
    pub fn new(logs: Arc<LogStore>) -> Self {
        Self::with_interval(logs, DEFAULT_INTERVAL)
    }

    /// A logger with a custom window (tests).
    fn with_interval(logs: Arc<LogStore>, interval: Duration) -> Self {
        Self {
            logs,
            interval,
            inner: Mutex::new(HashMap::new()),
            budgets: Mutex::new(HashMap::new()),
        }
    }

    /// The Server Log this logger writes to.
    pub fn logs(&self) -> &Arc<LogStore> {
        &self.logs
    }

    /// Record one session failure. `client` is `None` when the transport
    /// could not attribute one (Hickory's DoH handshake timeouts log no
    /// peer).
    pub fn record(&self, protocol: &'static str, client: Option<IpAddr>, reason: &str) {
        if offered_nothing_acceptable(reason) {
            tracing::debug!(protocol, client = ?client, reason, "encrypted DNS client rejected");
            return;
        }
        let now = Instant::now();
        let (message, failures) = {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            // Bound the map: stale windows go first, a full map is cleared
            // outright (a flood then yields at most one line per clear).
            if map.len() >= MAX_TRACKED {
                map.retain(|_, w| now.duration_since(w.since) < self.interval.saturating_mul(2));
                if map.len() >= MAX_TRACKED {
                    map.clear();
                }
            }
            let key = Key { protocol, client };
            match map.get_mut(&key) {
                None => {
                    map.insert(
                        key,
                        Window {
                            since: now,
                            count: 1,
                        },
                    );
                    (first_message(protocol, client, reason), 1)
                }
                Some(window) if now.duration_since(window.since) >= self.interval => {
                    let earlier = window.count;
                    window.since = now;
                    window.count = 1;
                    if earlier > 1 {
                        (
                            summary_message(protocol, client, reason, earlier, self.interval),
                            earlier,
                        )
                    } else {
                        (first_message(protocol, client, reason), 1)
                    }
                }
                // Inside the window: count it and stay quiet.
                Some(window) => {
                    window.count += 1;
                    return;
                }
            }
        };
        let (allowed, held) = self.spend(protocol, client, now);
        if let Some(held) = held {
            tracing::warn!(protocol, "{held}");
            self.logs.warn(protocol, held);
        }
        if !allowed {
            return;
        }
        tracing::warn!(protocol, client = ?client, reason, failures, "{message}");
        self.logs.warn(protocol, message);
    }

    /// Take one line from `protocol`'s budget: whether it may be written,
    /// and the summary of what the last interval held back, if anything.
    fn spend(
        &self,
        protocol: &'static str,
        client: Option<IpAddr>,
        now: Instant,
    ) -> (bool, Option<String>) {
        let mut budgets = self.budgets.lock().unwrap_or_else(|e| e.into_inner());
        let budget = budgets.entry(protocol).or_insert_with(|| Budget {
            since: now,
            lines: 0,
            held_back: 0,
            clients: Default::default(),
        });
        let mut held = None;
        if now.duration_since(budget.since) >= self.interval {
            if budget.held_back > 0 {
                held = Some(format!(
                    "{} more {protocol} session failures from {} clients in the last {:?} \
                     were not logged one by one",
                    budget.held_back,
                    budget.clients.len(),
                    self.interval,
                ));
            }
            *budget = Budget {
                since: now,
                lines: 0,
                held_back: 0,
                clients: Default::default(),
            };
        }
        if budget.lines < LINES_PER_INTERVAL {
            budget.lines += 1;
            (true, held)
        } else {
            budget.held_back += 1;
            if budget.clients.len() < MAX_TRACKED {
                budget.clients.insert(client);
            }
            (false, held)
        }
    }

    /// Record one session event for the accepted peer `peer`.
    pub fn record_peer(&self, protocol: &'static str, peer: Option<SocketAddr>, reason: &str) {
        self.record(protocol, peer.map(|addr| addr.ip()), reason);
    }
}

/// Whether `reason` is a handshake the client could never have completed:
/// it offered only protocol versions, cipher suites or ALPN protocols the
/// server does not accept, or sent bytes that are not TLS at all. Internet
/// scanners probing a public port do this constantly; real DoT, DoH and DoQ
/// clients never do. Those stay at `debug` so the warnings that remain -
/// certificate alerts, timeouts, dropped connections - are the actionable
/// ones. Matches rustls' error text, which DoQ (quinn) and DoH (Hickory)
/// carry inside their own messages.
fn offered_nothing_acceptable(reason: &str) -> bool {
    [
        "peer is incompatible:",
        "peer doesn't support any known protocol",
        "received corrupt message",
    ]
    .iter()
    .any(|needle| reason.contains(needle))
}

/// Whether a DoT certificate can serve public clients such as Android's
/// Private DNS, which accept only a CA-issued certificate presented with its
/// intermediates (they do not fetch missing ones).
#[derive(Debug, PartialEq, Eq)]
pub enum PublicCertProblem {
    SelfSigned,
    MissingChain,
}

/// The [`PublicCertProblem`] with the PEM chain `pem`, if any.
pub fn public_cert_problem(pem: &str) -> Option<PublicCertProblem> {
    let info = daygle_dns_dot::describe_certificate(pem).ok()?;
    if info.self_signed {
        return Some(PublicCertProblem::SelfSigned);
    }
    let certificates = pem.matches("-----BEGIN CERTIFICATE-----").count();
    (certificates < 2).then_some(PublicCertProblem::MissingChain)
}

/// Explain at listener start what would stop DoT from serving as a public
/// resolver (Android Private DNS and the like): recursion that public
/// clients are refused, and a certificate they will not accept.
pub fn report_dot_readiness(config: &daygle_dns_core::config::DaygleConfig, session: &SessionLog) {
    use daygle_dns_core::config::RecursionAccess;
    let allowed = config.with_networks_resolved().dot.allowed_networks;
    let public = allowed.iter().any(|entry| {
        daygle_dns_core::config::parse_network(entry).is_some_and(|net| net.prefix_len() == 0)
    });
    let recursion_restricted =
        config.recursive.enabled && config.recursive.recursion_access != RecursionAccess::Allow;
    if allowed.is_empty() && recursion_restricted {
        let message = "DoT answers every client, but recursion only for clients recursion_access \
             allows: others get REFUSED for names this server does not host (Android Private \
             DNS then reports the server as unreachable). To offer DoT as a public resolver, \
             list its clients in dot.allowed_networks (0.0.0.0/0 and ::/0 for everyone).";
        // Both sinks, like every other encrypted-DNS diagnostic: the Server
        // Log (and syslog) for the console, tracing for a headless start.
        tracing::info!("{message}");
        session.logs().info(TLS, message.to_string());
    }
    // Public resolver: every client listed, or none listed while recursion
    // is open to all.
    let open_recursion =
        config.recursive.enabled && config.recursive.recursion_access == RecursionAccess::Allow;
    if !(public || (allowed.is_empty() && open_recursion)) {
        return;
    }
    let Ok(pem) = std::fs::read_to_string(&config.dot.cert_path) else {
        return;
    };
    let problem = match public_cert_problem(&pem) {
        Some(PublicCertProblem::SelfSigned) => {
            "is self-signed: Android Private DNS and other strict clients refuse it. Issue a \
             certificate for the resolver's host name on the Certificates page (ACME) and use it \
             for DoT"
        }
        Some(PublicCertProblem::MissingChain) => {
            "holds no intermediate certificates: clients such as Android Private DNS do not \
             fetch them and fail to verify it. Use the full chain (leaf first, then \
             intermediates)"
        }
        None => return,
    };
    let message = format!("DoT serves public clients, but its certificate {problem}");
    tracing::warn!("{message}");
    session.logs().warn(TLS, message);
}

/// Whether a certificate with subject alternative names `names` verifies
/// for account host names (`<client id>.<domain>`): it needs the wildcard
/// `*.<domain>` (`domain` lowercase). A wildcard covers exactly one label,
/// so `*.example.com` does not cover `id.dns.example.com`.
fn covers_account_names(names: &[String], domain: &str) -> bool {
    let wanted = format!("*.{domain}");
    names.iter().any(|name| {
        name.trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&wanted)
    })
}

/// Warn at listener start when DNS accounts are on but the certificate of
/// a listener that recognises them by TLS server name (DoT, DoQ) does not
/// cover `*.<accounts.domain>`: every device set up with its account host
/// name would fail certificate verification, while the bare server name
/// keeps working - an easy failure to misread. (DoH reads the client ID
/// from the URL path, so needs no wildcard.)
pub fn report_account_coverage(
    config: &daygle_dns_core::config::DaygleConfig,
    protocol: &'static str,
    label: &str,
    cert_path: &str,
    session: &SessionLog,
) {
    let domain = config.accounts.normalized_domain();
    if domain.is_empty() {
        return;
    }
    let Ok(pem) = std::fs::read_to_string(cert_path) else {
        return;
    };
    let Ok(info) = daygle_dns_dot::describe_certificate(&pem) else {
        return;
    };
    if covers_account_names(&info.names, &domain) {
        return;
    }
    let message = format!(
        "DNS accounts connect as <client id>.{domain}, but the {label} certificate does not \
         cover *.{domain}: devices using an account host name will fail certificate \
         verification. Issue a certificate for *.{domain} on the Certificates page (ACME with \
         a DNS challenge) and use it for {label}"
    );
    tracing::warn!("{message}");
    session.logs().warn(protocol, message);
}

/// Whether a certificate's subject alternative names include an IP address.
fn names_an_address(names: &[String]) -> bool {
    names.iter().any(|name| name.parse::<IpAddr>().is_ok())
}

/// Whether a certificate with subject alternative names `names` is valid
/// for the host name `host` (lowercase): listed as is, or under a wildcard,
/// which stands for exactly one label.
pub(crate) fn certificate_covers(names: &[String], host: &str) -> bool {
    names.iter().any(|name| {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        match name.strip_prefix("*.") {
            Some(base) => host
                .split_once('.')
                .is_some_and(|(label, rest)| !label.is_empty() && rest == base),
            None => name == host,
        }
    })
}

/// The host name DDR advertises for a listener, when `ddr.name` is not set:
/// the stored certificate's server name, else the first host name the
/// certificate lists, else the listener's configured server name - the
/// first that is a concrete host name (not a wildcard, an address or
/// `localhost`) the certificate covers. A device must connect to that name
/// and verify the certificate for it, so `None` (nothing qualifies, as with
/// a wildcard-only certificate) means the listener is not advertised.
/// With the certificate unreadable (`names` empty) the names are not
/// checked against it.
pub(crate) fn ddr_target_name(
    stored: Option<&str>,
    names: &[String],
    configured: &str,
) -> Option<String> {
    let usable = |name: &str| -> Option<String> {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let concrete = !name.is_empty()
            && !name.contains('*')
            && name != "localhost"
            && name.parse::<IpAddr>().is_err();
        (concrete && (names.is_empty() || certificate_covers(names, &name))).then_some(name)
    };
    stored
        .and_then(usable)
        .or_else(|| names.iter().find_map(|name| usable(name)))
        .or_else(|| usable(configured))
}

/// Explain at listener start why Automatic Discovery (DDR, RFC 9462) may do
/// nothing for some devices, when it is on:
///
/// - with `accounts.require` nothing is advertised (a device that switched
///   over would carry no account and be refused);
/// - Windows and Apple devices switch only by *verified* discovery
///   (RFC 9462 §4.2), which needs the listener's certificate to name the IP
///   address they use for plain DNS. A certificate for a host name alone
///   (what an ACME CA usually issues) is only good for Android's
///   opportunistic discovery on a private network.
pub fn report_ddr_readiness(
    config: &daygle_dns_core::config::DaygleConfig,
    store: &daygle_dns_authoritative::ZoneStore,
    session: &SessionLog,
) {
    if !config.ddr.enabled {
        return;
    }
    let listeners = [
        ("DoH", config.doh.enabled, &config.doh.cert_path),
        ("DoT", config.dot.enabled, &config.dot.cert_path),
        ("DoQ", config.doq.enabled, &config.doq.cert_path),
    ];
    if !listeners.iter().any(|(_, enabled, _)| *enabled) {
        return;
    }
    let emit = |message: String| {
        tracing::info!("{message}");
        session.logs().info(TLS, message);
    };
    if config.accounts.require
        && !config.accounts.normalized_domain().is_empty()
        && !config.accounts.exempt_networks.is_empty()
    {
        emit(
            "Automatic Discovery (DDR) advertises the encrypted listeners only to clients in the \
             DNS account exemption networks while DNS accounts are required: any other device \
             that switched over by itself would carry no account and be refused."
                .to_string(),
        );
    } else if config.accounts.require && !config.accounts.normalized_domain().is_empty() {
        emit(
            "Automatic Discovery (DDR) advertises no encrypted listener while DNS accounts are \
             required: a device that switched over by itself would carry no account and be \
             refused. Set devices up with their account host name instead."
                .to_string(),
        );
        return;
    }
    // Without `ddr.name`, each listener is advertised by a name its
    // certificate covers; one with none (a wildcard-only certificate, say)
    // is left out.
    if config.ddr.name.trim().is_empty() {
        let unnamed: Vec<&str> = [
            (
                "DoH",
                config.doh.enabled,
                &config.doh.certificate,
                &config.doh.cert_path,
                &config.doh.server_name,
            ),
            (
                "DoT",
                config.dot.enabled,
                &config.dot.certificate,
                &config.dot.cert_path,
                &config.dot.server_name,
            ),
            (
                "DoQ",
                config.doq.enabled,
                &config.doq.certificate,
                &config.doq.cert_path,
                &config.doq.server_name,
            ),
        ]
        .into_iter()
        .filter(|(_, enabled, _, _, _)| *enabled)
        .filter(|(_, _, certificate, cert_path, server_name)| {
            let stored = (!certificate.trim().is_empty())
                .then(|| store.get_tls_certificate(certificate.trim()).ok().flatten())
                .flatten()
                .map(|cert| cert.server_name);
            let names = std::fs::read_to_string(cert_path)
                .ok()
                .and_then(|pem| daygle_dns_dot::describe_certificate(&pem).ok())
                .map(|info| info.names)
                .unwrap_or_default();
            ddr_target_name(stored.as_deref(), &names, server_name).is_none()
        })
        .map(|(label, ..)| label)
        .collect();
        if !unnamed.is_empty() {
            emit(format!(
                "Automatic Discovery (DDR) does not advertise {}: its certificate covers no \
                 single host name to give devices (a wildcard certificate covers names under \
                 it, not one in particular). Set the DDR server name to a name the certificate \
                 covers and that resolves to this server.",
                unnamed.join(", ")
            ));
        }
    }
    // The certificate each listener presents: the managed one it names (an
    // ACME certificate is stored the same way), else its certificate file.
    let presented = |certificate: &str, cert_path: &str| {
        let pem = if certificate.trim().is_empty() {
            std::fs::read_to_string(cert_path).ok()
        } else {
            store
                .get_tls_certificate(certificate.trim())
                .ok()
                .flatten()
                .map(|cert| cert.cert_pem)
        };
        pem.and_then(|pem| daygle_dns_dot::describe_certificate(&pem).ok())
    };
    let mut self_signed = Vec::new();
    let mut ca_issued = Vec::new();
    for (label, enabled, certificate, cert_path) in [
        (
            "DoH",
            config.doh.enabled,
            &config.doh.certificate,
            &config.doh.cert_path,
        ),
        (
            "DoT",
            config.dot.enabled,
            &config.dot.certificate,
            &config.dot.cert_path,
        ),
        (
            "DoQ",
            config.doq.enabled,
            &config.doq.certificate,
            &config.doq.cert_path,
        ),
    ] {
        if !enabled {
            continue;
        }
        match presented(certificate, cert_path) {
            Some(info) if !names_an_address(&info.names) => {
                if info.self_signed {
                    self_signed.push(label);
                } else {
                    ca_issued.push(label);
                }
            }
            _ => {}
        }
    }
    const WHY: &str = "so Windows and Apple devices will not switch to encrypted DNS by \
         themselves - they only switch when the certificate also names the address they \
         already use for plain DNS (RFC 9462). Android can still switch on a private network. \
         This is informational: encrypted DNS still works for devices you set up by hand.";
    if let Some((listeners, certificates, names)) = listing(&ca_issued) {
        let host = config.ddr.name.trim();
        let host = if host.is_empty() {
            "this server's name".to_string()
        } else {
            host.to_string()
        };
        emit(format!(
            "Automatic Discovery (DDR): the {listeners} {certificates} {names} no IP address, \
             {WHY} A certificate from a public authority such as Let's Encrypt cannot name a \
             private address, so on a private network keep it and set Windows and Apple \
             devices up by hand to use {host}."
        ));
    }
    if let Some((listeners, certificates, names)) = listing(&self_signed) {
        emit(format!(
            "Automatic Discovery (DDR): the {listeners} {certificates} {names} no IP address, \
             {WHY} To cover Windows and Apple too, use a certificate that includes this \
             server's IP address (the Certificates page can generate one that does; devices \
             must then trust it)."
        ));
    }
}

/// `["DoT", "DoQ"]` as "DoT and DoQ" with the matching noun and verb, or
/// `None` for no listeners.
fn listing(labels: &[&str]) -> Option<(String, &'static str, &'static str)> {
    match labels {
        [] => None,
        [one] => Some((one.to_string(), "certificate", "names")),
        [rest @ .., last] => Some((
            format!("{} and {last}", rest.join(", ")),
            "certificates",
            "name",
        )),
    }
}

fn who(client: Option<IpAddr>) -> String {
    client.map_or_else(|| "unknown client".to_string(), |c| c.to_string())
}

fn first_message(protocol: &str, client: Option<IpAddr>, reason: &str) -> String {
    format!("{} {protocol} session failure: {reason}", who(client))
}

fn summary_message(
    protocol: &str,
    client: Option<IpAddr>,
    reason: &str,
    earlier: u64,
    interval: Duration,
) -> String {
    format!(
        "{} {protocol} session failure: {reason} ({earlier} earlier failures in the last {interval:?})",
        who(client)
    )
}

/// The session log the hickory bridge forwards into; set by `bind` before
/// any listener starts. The last server bound wins (one server per process
/// in production; tests bind one at a time).
static CURRENT: RwLock<Option<Arc<SessionLog>>> = RwLock::new(None);

/// Point [`hickory_bridge`] at this server's session log.
pub fn set_current(session: Arc<SessionLog>) {
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(session);
}

fn current() -> Option<Arc<SessionLog>> {
    CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone()
}

// ---- Certificate lifecycle -------------------------------------------------

/// How a certificate's validity relates to the renewal window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertHealth {
    /// Already past `not_after`.
    Expired { days_ago: u64 },
    /// Still valid but inside the renewal window.
    RenewSoon { days_left: u64 },
    /// Valid for longer than the renewal window.
    Valid,
}

/// Classify a certificate against its renewal time (whole days, floored):
/// see [`daygle_dns_dot::renewal_due_at`], which ACME renewal uses too.
pub fn cert_health(not_before: i64, not_after: i64, now: i64, renew_days: u32) -> CertHealth {
    let remaining = not_after - now;
    if remaining < 0 {
        CertHealth::Expired {
            days_ago: remaining.unsigned_abs() / 86_400,
        }
    } else if now >= daygle_dns_dot::renewal_due_at(not_before, not_after, renew_days) {
        CertHealth::RenewSoon {
            days_left: (remaining / 86_400) as u64,
        }
    } else {
        CertHealth::Valid
    }
}

fn humanize_days(days: u64) -> String {
    match days {
        0 => "under a day".to_string(),
        1 => "1 day".to_string(),
        n => format!("{n} days"),
    }
}

/// Report one encrypted listener's certificate on every listener start or
/// reload: subject and validity at `info`, a `warn` when it is already
/// expired or inside the renewal window (see
/// [`daygle_dns_api::acme::renewal_window_days`]) - the failure that takes
/// a listener down before any client reports it.
///
/// Never fails: a certificate the TLS config cannot use is already reported
/// by the config build, which runs first.
pub fn report_certificate(
    protocol: &'static str,
    label: &str,
    name: &str,
    cert_path: &str,
    renew_days: u32,
    session: &SessionLog,
) {
    let emit = |level: LogLevel, message: String| {
        match level {
            LogLevel::Info => tracing::info!("{message}"),
            LogLevel::Warn => tracing::warn!("{message}"),
            LogLevel::Error => tracing::error!("{message}"),
            LogLevel::Debug => tracing::debug!("{message}"),
        }
        session.logs().push(level, protocol, message);
    };

    let pem = match std::fs::read_to_string(cert_path) {
        Ok(pem) => pem,
        Err(e) => {
            emit(
                LogLevel::Warn,
                format!("{label} certificate '{name}' cannot be read from '{cert_path}': {e}"),
            );
            return;
        }
    };
    let info = match daygle_dns_dot::describe_certificate(&pem) {
        Ok(info) => info,
        Err(e) => {
            emit(
                LogLevel::Warn,
                format!("{label} certificate '{name}' in '{cert_path}' cannot be parsed: {e}"),
            );
            return;
        }
    };

    let now = chrono::Utc::now().timestamp();
    let until = chrono::DateTime::from_timestamp(info.not_after, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| format!("unix timestamp {}", info.not_after));
    let subject = if info.names.is_empty() {
        format!("subject '{}'", info.subject)
    } else {
        format!("subject '{}' ({})", info.subject, info.names.join(", "))
    };
    let health = cert_health(info.not_before, info.not_after, now, renew_days);
    let (level, message) = match health {
        CertHealth::Valid => (
            LogLevel::Info,
            format!("{label} certificate '{name}': {subject}, valid until {until}"),
        ),
        CertHealth::RenewSoon { days_left } => (
            LogLevel::Warn,
            format!(
                "{label} certificate '{name}': {subject}, expires {until} ({} left), \
                 inside the {renew_days}-day renewal window",
                humanize_days(days_left)
            ),
        ),
        CertHealth::Expired { days_ago } => (
            LogLevel::Warn,
            format!(
                "{label} certificate '{name}': {subject}, expired {until} ({} ago); \
                 encrypted clients cannot connect",
                humanize_days(days_ago)
            ),
        ),
    };
    emit(level, message);
    if let Some(message) = p256_ca_warning(label, name, &info) {
        emit(LogLevel::Warn, message);
    }
}

/// The warning for a certificate whose chain has a certificate authority
/// key on ECDSA P-256 (see [`daygle_dns_dot::CertificateInfo::p256_ca`]).
pub fn p256_ca_warning(
    label: &str,
    name: &str,
    info: &daygle_dns_dot::CertificateInfo,
) -> Option<String> {
    let ca = info.p256_ca.as_deref()?;
    let distrust = daygle_dns_dot::P256_CA_DISTRUST;
    Some(if info.self_signed {
        format!(
            "{label} certificate '{name}' is self-signed with an ECDSA P-256 key, so it is a \
             P-256 certificate authority: {distrust}. Replace it with a new self-signed \
             certificate (daygle-dns now creates P-384 ones) and have clients trust the new one"
        )
    } else {
        format!(
            "{label} certificate '{name}' chains to '{ca}', a certificate authority with an \
             ECDSA P-256 key: {distrust}. Get a certificate from a CA whose chain does not use \
             P-256 (Let's Encrypt's ECDSA chain is P-384)"
        )
    })
}

// ---- Hickory bridge --------------------------------------------------------

/// Which hickory event a line is, and how to pull the client out of it.
#[derive(Debug)]
enum Shape {
    /// `"<prefix><addr>: <reason>"` inside the rendered message.
    Prefixed(&'static str),
    /// `"https handshake src: <addr> error: <reason>"`.
    Handshake,
    /// No address (Hickory's handshake timeouts log none).
    NoAddress(&'static str),
}

/// How much of a message the classification pass renders. Tracing exposes
/// no event format template (the callsite name is `"event <file>:<line>"`),
/// so the message must be rendered to recognise it - bounded so routine
/// events like `"Received request: {:#?}"` never pay for their full dump.
const PEEK_LIMIT: usize = 128;

fn render_limited(value: &dyn std::fmt::Debug, limit: usize) -> String {
    struct Truncated {
        buf: String,
        limit: usize,
    }
    impl std::fmt::Write for Truncated {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            if self.buf.len() >= self.limit {
                return Ok(()); // keep formatting, drop the output
            }
            let mut end = (self.limit - self.buf.len()).min(s.len());
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            self.buf.push_str(&s[..end]);
            Ok(())
        }
    }
    use std::fmt::Write as _;
    let mut out = Truncated {
        buf: String::new(),
        limit,
    };
    let _ = write!(out, "{value:?}");
    out.buf
}

/// First pass: the (bounded) rendered message, enough to classify.
#[derive(Debug, Default)]
struct Peek {
    message: Option<String>,
}

impl Peek {
    fn store(&mut self, name: &str, text: String) {
        if name == "message" && self.message.is_none() {
            self.message = Some(text);
        }
    }
}

impl tracing::field::Visit for Peek {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" && self.message.is_none() {
            self.message = Some(render_limited(value, PEEK_LIMIT));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.store(field.name(), value.to_string());
    }
}

/// Map a Hickory event's rendered message to the protocol tag and the shape
/// of its payload. Only actionable events are classified: handshake
/// failures, connection drops and rejected requests - not routine
/// per-request logs.
fn classify(rendered: &str) -> Option<(&'static str, Shape)> {
    Some(match rendered {
        "https timeout expired during handshake" => (
            HTTPS,
            Shape::NoAddress("handshake timeout (client address unavailable)"),
        ),
        m if m.starts_with("https handshake src: ") => (HTTPS, Shape::Handshake),
        m if m.starts_with("handshake error from ") => {
            (HTTPS, Shape::Prefixed("handshake error from "))
        }
        m if m.starts_with("error while handling request from ") => {
            (HTTPS, Shape::Prefixed("error while handling request from "))
        }
        m if m.starts_with("error accepting request ") => {
            (HTTPS, Shape::Prefixed("error accepting request "))
        }
        _ => return None,
    })
}

/// An event's rendered message and named fields.
#[derive(Debug, Default)]
struct Rendered {
    message: Option<String>,
    fields: HashMap<String, String>,
}

impl Rendered {
    fn store(&mut self, name: &str, text: String) {
        if name == "message" && self.message.is_none() {
            self.message = Some(text);
        } else {
            self.fields.insert(name.to_string(), text);
        }
    }
}

impl tracing::field::Visit for Rendered {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        // `fmt::Arguments` renders through `Debug` exactly as through
        // `Display`, so format-argument messages arrive fully rendered here.
        self.store(field.name(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.store(field.name(), value.to_string());
    }
}

/// Parse `"127.0.0.1:54321"` / `"[::1]:54321"` (possibly debug-quoted) to a
/// socket address; a bare IP is kept with port 0 (it cannot be translated
/// through the admission bridge, but still names the client).
fn parse_peer(text: &str) -> Option<SocketAddr> {
    let text = text.trim().trim_matches('"');
    text.parse::<SocketAddr>()
        .ok()
        .or_else(|| text.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 0)))
}

fn extract(shape: &Shape, rendered: &Rendered) -> (Option<SocketAddr>, String) {
    let message = rendered.message.clone().unwrap_or_default();
    match shape {
        Shape::Prefixed(prefix) => {
            let rest = message.strip_prefix(prefix).unwrap_or(&message);
            match rest.split_once(": ") {
                Some((addr, reason)) => match parse_peer(addr) {
                    Some(peer) => (Some(peer), reason.to_string()),
                    None => (None, message.clone()),
                },
                None => (None, message.clone()),
            }
        }
        Shape::Handshake => {
            let rest = message
                .strip_prefix("https handshake src: ")
                .unwrap_or(&message);
            match rest.split_once(" error: ") {
                Some((addr, reason)) => (parse_peer(addr), reason.to_string()),
                None => (None, message.clone()),
            }
        }
        Shape::NoAddress(reason) => (None, reason.to_string()),
    }
}

/// The [`tracing`] layer that surfaces Hickory's DoH failures in the
/// console's Server Log. Install it with its own target filter so Hickory's
/// `debug` events reach it while the console-facing fmt layer keeps the
/// configured level:
///
/// ```ignore
/// registry()
///     .with(fmt::layer().with_filter(env_filter))
///     .with(tls_diag::hickory_bridge().with_filter(
///         Targets::new().with_target("hickory_server", Level::DEBUG),
///     ))
///     .init();
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct HickoryBridge;

/// Build the bridge layer (see [`HickoryBridge`]).
pub fn hickory_bridge() -> HickoryBridge {
    HickoryBridge
}

impl<S> Layer<S> for HickoryBridge
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if !meta.target().starts_with("hickory_server") {
            return;
        }
        let mut peek = Peek::default();
        event.record(&mut peek);
        let Some(rendered) = peek.message.as_deref() else {
            return;
        };
        let Some((protocol, shape)) = classify(rendered) else {
            return;
        };
        let Some(session) = current() else {
            return;
        };
        // Matched (rare: real failures): render in full to extract the
        // client address and the actionable reason.
        let mut full = Rendered::default();
        event.record(&mut full);
        let (peer, reason) = extract(&shape, &full);
        session.record_peer(protocol, peer, &reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn store() -> Arc<LogStore> {
        Arc::new(LogStore::new(64))
    }

    fn warns(logs: &LogStore, component: &str) -> Vec<String> {
        logs.entries()
            .into_iter()
            .filter(|e| e.level == LogLevel::Warn && e.component == component)
            .map(|e| e.message)
            .collect()
    }

    #[test]
    fn clients_offering_nothing_acceptable_stay_out_of_the_log() {
        let logs = store();
        let session = SessionLog::new(logs.clone());
        let client = Some(IpAddr::from(Ipv4Addr::new(192, 0, 2, 20)));

        for reason in [
            "TLS handshake failed: peer doesn't support any known protocol",
            "TLS handshake failed: peer is incompatible: NoCipherSuitesInCommon",
            "TLS handshake failed: peer is incompatible: Tls12NotOffered",
            "TLS handshake failed: peer is incompatible: SignatureAlgorithmsExtensionRequired",
            "TLS handshake failed: received corrupt message of type InvalidContentType",
        ] {
            session.record(TLS, client, reason);
        }
        session.record(
            QUIC,
            client,
            "handshake failed: the cryptographic handshake failed: error 40: \
             peer is incompatible: NoCipherSuitesInCommon",
        );
        assert!(logs.entries().is_empty(), "{:?}", logs.entries());

        // A client rejecting the certificate is still worth a warning.
        session.record(
            TLS,
            client,
            "TLS handshake failed: received fatal alert: UnknownCA",
        );
        assert_eq!(warns(&logs, TLS).len(), 1);
    }

    #[test]
    fn coalesces_repeats_and_summarizes_after_the_interval() {
        let logs = store();
        let session = SessionLog::with_interval(logs.clone(), Duration::from_millis(20));
        let client = Some(IpAddr::from(Ipv4Addr::new(192, 0, 2, 10)));

        session.record(QUIC, client, "handshake failed: boom");
        session.record(QUIC, client, "handshake failed: boom");
        session.record(QUIC, client, "handshake failed: boom");
        let first = warns(&logs, QUIC);
        assert_eq!(first.len(), 1, "{first:?}");
        assert!(first[0].contains("192.0.2.10"), "{:?}", first[0]);
        assert!(first[0].contains("boom"), "{:?}", first[0]);

        std::thread::sleep(Duration::from_millis(60));
        session.record(QUIC, client, "handshake failed: again");
        let after = warns(&logs, QUIC);
        assert_eq!(after.len(), 2, "{after:?}");
        assert!(after[1].contains("3 earlier failures"), "{:?}", after[1]);
        assert!(after[1].contains("in the last 20ms"), "{:?}", after[1]);

        // Protocols keep independent windows.
        session.record(TLS, client, "tls reason");
        assert_eq!(warns(&logs, QUIC).len(), 2);
        assert_eq!(warns(&logs, TLS).len(), 1);
        assert!(warns(&logs, TLS)[0].contains("tls reason"));
    }

    #[test]
    fn many_clients_cannot_flood_the_log() {
        let logs = store();
        let session = SessionLog::with_interval(logs.clone(), Duration::from_millis(30));
        for i in 0..50u8 {
            let client = Some(IpAddr::from(Ipv4Addr::new(198, 51, 100, i)));
            session.record(TLS, client, "TLS handshake timed out");
        }
        assert_eq!(warns(&logs, TLS).len(), LINES_PER_INTERVAL as usize);
        // Another protocol has its own budget.
        session.record(QUIC, Some(IpAddr::from(Ipv4Addr::new(192, 0, 2, 1))), "x");
        assert_eq!(warns(&logs, QUIC).len(), 1);

        std::thread::sleep(Duration::from_millis(60));
        session.record(TLS, Some(IpAddr::from(Ipv4Addr::new(192, 0, 2, 7))), "y");
        let all = warns(&logs, TLS);
        assert_eq!(all.len(), LINES_PER_INTERVAL as usize + 2, "{all:?}");
        assert!(
            all[LINES_PER_INTERVAL as usize]
                .contains("40 more tls session failures from 40 clients"),
            "{all:?}"
        );
    }

    #[test]
    fn reports_failures_without_a_client_address() {
        let logs = store();
        let session = SessionLog::with_interval(logs.clone(), Duration::from_secs(60));
        session.record(TLS, None, "handshake timeout (client address unavailable)");
        let entries = warns(&logs, TLS);
        assert_eq!(entries.len(), 1);
        // The Server Log sentence-cases every message on push.
        assert!(entries[0].contains("Unknown client"), "{:?}", entries[0]);
    }

    #[test]
    fn spots_certificates_public_clients_reject() {
        use rcgen::{CertificateParams, DistinguishedName, DnType, Issuer, KeyPair};

        let (self_signed, _) = daygle_dns_dot::generate_self_signed_pem("dns.example").unwrap();
        assert_eq!(
            public_cert_problem(&self_signed),
            Some(PublicCertProblem::SelfSigned)
        );

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut ca_name = DistinguishedName::new();
        ca_name.push(DnType::CommonName, "Test CA");
        ca_params.distinguished_name = ca_name;
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(vec!["dns.example".to_string()]).unwrap();
        let mut leaf_name = DistinguishedName::new();
        leaf_name.push(DnType::CommonName, "dns.example");
        leaf_params.distinguished_name = leaf_name;
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        assert_eq!(
            public_cert_problem(&leaf.pem()),
            Some(PublicCertProblem::MissingChain)
        );
        let chain = format!("{}{}", leaf.pem(), ca_cert.pem());
        assert_eq!(public_cert_problem(&chain), None);
    }

    #[test]
    fn bounds_the_number_of_tracked_clients() {
        let logs = store();
        let session = SessionLog::with_interval(logs.clone(), Duration::from_secs(60));
        for i in 0..(MAX_TRACKED + 5) {
            let ip = IpAddr::from(Ipv4Addr::from(0x0b00_0000u32 + u32::try_from(i).unwrap()));
            session.record(TLS, Some(ip), "reason");
        }
        let tracked = session.inner.lock().unwrap().len();
        assert!(tracked <= 6, "tracked {tracked} clients");
    }

    #[test]
    fn account_host_names_need_the_exact_wildcard() {
        let names = |list: &[&str]| list.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let domain = "dns.example.com";
        assert!(covers_account_names(
            &names(&["dns.example.com", "*.dns.example.com"]),
            domain
        ));
        assert!(covers_account_names(
            &names(&["*.DNS.Example.com."]),
            domain
        ));
        // The bare name, or a wildcard one level up, does not cover them.
        assert!(!covers_account_names(&names(&["dns.example.com"]), domain));
        assert!(!covers_account_names(&names(&["*.example.com"]), domain));
        assert!(!covers_account_names(&names(&[]), domain));
    }

    #[test]
    fn warns_when_the_certificate_misses_account_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.crt");
        let (cert, _) = daygle_dns_dot::generate_self_signed_pem("dns.example.com").unwrap();
        std::fs::write(&path, cert).unwrap();
        let path = path.to_string_lossy().to_string();
        let mut config = daygle_dns_core::config::DaygleConfig::default();

        // Accounts off: nothing to say.
        let logs = store();
        let session = SessionLog::new(logs.clone());
        report_account_coverage(&config, TLS, "DoT", &path, &session);
        assert!(warns(&logs, TLS).is_empty());

        config.accounts.domain = "DNS.example.com".to_string();
        report_account_coverage(&config, TLS, "DoT", &path, &session);
        let entries = warns(&logs, TLS);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].contains("*.dns.example.com"), "{entries:?}");
    }

    #[test]
    fn warns_when_a_certificate_authority_in_the_chain_is_p256() {
        use rcgen::{CertificateParams, DnType, Issuer, KeyPair};
        let dir = tempfile::tempdir().unwrap();
        let report = |name: &str, pem: &str| {
            let path = dir.path().join(format!("{name}.crt"));
            std::fs::write(&path, pem).unwrap();
            let logs = store();
            let session = SessionLog::new(logs.clone());
            report_certificate(TLS, "DoT", name, &path.to_string_lossy(), 30, &session);
            warns(&logs, TLS)
        };

        // What daygle-dns generates now: nothing to say.
        let (fresh, _) = daygle_dns_dot::generate_self_signed_pem("dns.example.com").unwrap();
        assert!(report("fresh", &fresh).is_empty());

        // An older self-signed P-256 certificate is its own P-256 CA.
        let p256 = || KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let old_key = p256();
        let old = CertificateParams::new(vec!["dns.example.com".to_string()])
            .unwrap()
            .self_signed(&old_key)
            .unwrap()
            .pem();
        let entries = report("old", &old);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(
            entries[0].contains("self-signed with an ECDSA P-256 key"),
            "{entries:?}"
        );
        assert!(entries[0].contains("March 15, 2027"), "{entries:?}");

        // A CA-issued leaf under a P-256 intermediate names the intermediate.
        let ca_key = p256();
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Example P-256 CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_pem = ca_params.clone().self_signed(&ca_key).unwrap().pem();
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf = CertificateParams::new(vec!["dns.example.com".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &Issuer::new(ca_params, &ca_key))
            .unwrap()
            .pem();
        let entries = report("chained", &format!("{leaf}{ca_pem}"));
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(
            entries[0].contains("chains to 'Example P-256 CA'"),
            "{entries:?}"
        );
    }

    #[test]
    fn ddr_targets_are_names_the_certificate_covers() {
        let names = |list: &[&str]| list.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let wildcard = names(&["*.dns.example.com"]);
        assert!(certificate_covers(&wildcard, "a.dns.example.com"));
        assert!(!certificate_covers(&wildcard, "dns.example.com"));
        assert!(!certificate_covers(&wildcard, "a.b.dns.example.com"));

        // The stored name first, when the certificate covers it.
        let both = names(&["dns.example.com", "*.dns.example.com"]);
        assert_eq!(
            ddr_target_name(Some("DoT.Dns.Example.com."), &both, "x"),
            Some("dot.dns.example.com".into())
        );
        // A wildcard or empty stored name: the certificate's first host name.
        for stored in ["*.dns.example.com", "", " "] {
            assert_eq!(
                ddr_target_name(Some(stored), &both, "daygle.local"),
                Some("dns.example.com".into()),
                "{stored:?}"
            );
        }
        // A wildcard-only certificate covers no particular name: the
        // configured name only if it is under the wildcard, else nothing.
        assert_eq!(
            ddr_target_name(Some("*.dns.example.com"), &wildcard, "dns.example.com"),
            None
        );
        assert_eq!(
            ddr_target_name(None, &wildcard, "ddr.dns.example.com"),
            Some("ddr.dns.example.com".into())
        );
        // Addresses and localhost are never advertised.
        let self_signed = names(&["192.0.2.53", "localhost"]);
        assert_eq!(ddr_target_name(None, &self_signed, "localhost"), None);
        // An unreadable certificate: the stored or configured name as is.
        assert_eq!(
            ddr_target_name(None, &[], "dns.example.com"),
            Some("dns.example.com".into())
        );
    }

    #[test]
    fn ddr_readiness_names_listeners_whose_certificate_has_no_address() {
        assert!(names_an_address(&[
            "dns.example.com".into(),
            "192.0.2.53".into()
        ]));
        assert!(names_an_address(&["2001:db8::53".into()]));
        assert!(!names_an_address(&[
            "dns.example.com".into(),
            "localhost".into()
        ]));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.crt");
        let (cert, _) = daygle_dns_dot::generate_self_signed_pem("dns.example.com").unwrap();
        std::fs::write(&path, cert).unwrap();
        let mut config = daygle_dns_core::config::DaygleConfig::default();
        config.dot.enabled = true;
        config.dot.cert_path = path.to_string_lossy().to_string();
        let db = daygle_dns_authoritative::ZoneStore::open(":memory:").unwrap();

        let infos = |logs: &LogStore| -> Vec<String> {
            logs.entries()
                .into_iter()
                .filter(|e| e.level == LogLevel::Info && e.component == TLS)
                .map(|e| e.message)
                .collect()
        };
        let logs = store();
        report_ddr_readiness(&config, &db, &SessionLog::new(logs.clone()));
        let lines = infos(&logs);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("the DoT certificate names no IP address"),
            "{lines:?}"
        );

        // Two listeners: named together, in the plural.
        config.doq.enabled = true;
        config.doq.cert_path = config.dot.cert_path.clone();
        let logs = store();
        report_ddr_readiness(&config, &db, &SessionLog::new(logs.clone()));
        let lines = infos(&logs);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("the DoT and DoQ certificates name no IP address")),
            "{lines:?}"
        );
        config.doq.enabled = false;

        // A certificate that names an address: nothing to say about it.
        let (cert, _) = daygle_dns_dot::generate_self_signed_pem_with_addresses(
            "dns.example.com",
            &["192.0.2.53".parse().unwrap()],
        )
        .unwrap();
        std::fs::write(&path, cert).unwrap();
        let logs = store();
        report_ddr_readiness(&config, &db, &SessionLog::new(logs.clone()));
        assert!(
            !infos(&logs).iter().any(|l| l.contains("no IP address")),
            "{:?}",
            infos(&logs)
        );
        let (cert, _) = daygle_dns_dot::generate_self_signed_pem("dns.example.com").unwrap();
        std::fs::write(&path, cert).unwrap();

        // A CA-issued certificate chosen on the Certificates page (where an
        // ACME one is kept) is the one judged, not the file left at
        // cert_path; a public CA cannot name a private address, so the
        // advice is to set devices up by hand, not to change certificates.
        {
            use rcgen::{CertificateParams, DistinguishedName, DnType, Issuer, KeyPair};
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
            let mut ca_name = DistinguishedName::new();
            ca_name.push(DnType::CommonName, "Test CA");
            ca_params.distinguished_name = ca_name;
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let issuer = Issuer::new(ca_params, ca_key);
            let leaf_key = KeyPair::generate().unwrap();
            let leaf = CertificateParams::new(vec!["dns.example.com".to_string()])
                .unwrap()
                .signed_by(&leaf_key, &issuer)
                .unwrap();
            db.put_tls_certificate(&daygle_dns_authoritative::TlsCertificate {
                name: "public".to_string(),
                server_name: "dns.example.com".to_string(),
                cert_pem: leaf.pem(),
                key_pem: leaf_key.serialize_pem(),
                created_at: String::new(),
            })
            .unwrap();
            config.dot.certificate = "public".to_string();
            config.ddr.name = "dns.example.com".to_string();
            let logs = store();
            report_ddr_readiness(&config, &db, &SessionLog::new(logs.clone()));
            let lines = infos(&logs);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].contains("cannot name a private address")
                    && lines[0].contains("by hand to use dns.example.com")
                    && !lines[0].contains("Certificates page"),
                "{lines:?}"
            );
            config.dot.certificate = String::new();
            config.ddr.name = String::new();
        }

        // Accounts required: the one thing to say is that nothing is
        // advertised.
        config.accounts.domain = "dns.example.com".to_string();
        config.accounts.require = true;
        let logs = store();
        report_ddr_readiness(&config, &db, &SessionLog::new(logs.clone()));
        let lines = infos(&logs);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("accounts are"), "{lines:?}");

        // DDR off: nothing.
        config.ddr.enabled = false;
        let logs = store();
        report_ddr_readiness(&config, &db, &SessionLog::new(logs.clone()));
        assert!(infos(&logs).is_empty());
    }

    #[test]
    fn classifies_certificate_expiry() {
        let now = 1_700_000_000;
        assert_eq!(
            cert_health(now - 86_400, now + 90 * 86_400, now, 30),
            CertHealth::Valid
        );
        assert_eq!(
            cert_health(now - 80 * 86_400, now + 10 * 86_400, now, 30),
            CertHealth::RenewSoon { days_left: 10 }
        );
        // A day-long certificate issued an hour ago is not due yet (a
        // fixed 30-day window would flag it for its whole life)...
        assert_eq!(
            cert_health(now - 3_600, now + 23 * 3_600, now, 30),
            CertHealth::Valid
        );
        // ...until two thirds of the way through.
        assert_eq!(
            cert_health(now - 17 * 3_600, now + 7 * 3_600, now, 30),
            CertHealth::RenewSoon { days_left: 0 }
        );
        assert_eq!(
            cert_health(now - 93 * 86_400, now - 3 * 86_400 - 1, now, 30),
            CertHealth::Expired { days_ago: 3 }
        );
        assert_eq!(
            cert_health(now - 93 * 86_400, now - 3 * 86_400 - 90_000, now, 30),
            CertHealth::Expired { days_ago: 4 }
        );
    }

    #[test]
    fn classifies_hickory_event_messages() {
        // The DoT listener reports its own failures; Hickory's are no
        // longer classified.
        assert!(classify("tls handshake error").is_none());
        assert!(classify("https timeout expired during handshake").is_some());
        assert!(classify("https handshake src: 127.0.0.1:443 error: bad").is_some());
        assert!(classify("handshake error from 127.0.0.1:443: bad").is_some());
        assert!(classify("error while handling request from 127.0.0.1:1: bad path: /x").is_some());
        assert!(classify("error accepting request 127.0.0.1:1: broken").is_some());
        // Routine events stay out of the log.
        assert!(classify("Received request: Request {").is_none());
        assert!(classify("starting TLS request").is_none());
        assert!(classify("accepted TCP request").is_none());
    }

    #[test]
    fn peeks_at_messages_within_the_render_limit() {
        let heavy = format!("Received request: {:#?}", vec!["large"; 50]);
        let peeked = render_limited(&heavy, PEEK_LIMIT);
        assert!(peeked.len() <= PEEK_LIMIT, "{} bytes", peeked.len());
        assert!(classify(&peeked).is_none());
    }

    #[test]
    fn pulls_client_and_reason_out_of_hickory_events() {
        // DoH request rejection: address and actionable reason in the text.
        let mut rendered = Rendered::default();
        rendered.store(
            "message",
            "error while handling request from 127.0.0.1:51000: bad path: /x, expected: /dns-query"
                .to_string(),
        );
        let (protocol, shape) = classify(
            "error while handling request from 127.0.0.1:51000: bad path: /x, expected: /dns-query",
        )
        .unwrap();
        let (client, reason) = extract(&shape, &rendered);
        assert_eq!(protocol, HTTPS);
        assert_eq!(client, Some("127.0.0.1:51000".parse().unwrap()));
        assert!(reason.starts_with("bad path: /x"), "{reason}");

        // DoH handshake failure: address embedded before " error: ".
        let mut rendered = Rendered::default();
        rendered.store(
            "message",
            "https handshake src: 127.0.0.1:443 error: invalid certificate".to_string(),
        );
        let (protocol, shape) =
            classify("https handshake src: 127.0.0.1:443 error: invalid certificate").unwrap();
        let (client, reason) = extract(&shape, &rendered);
        assert_eq!(protocol, HTTPS);
        assert_eq!(client, Some("127.0.0.1:443".parse().unwrap()));
        assert_eq!(reason, "invalid certificate");

        // Handshake timeout: no address, but the reason still says why.
        let (protocol, shape) = classify("https timeout expired during handshake").unwrap();
        let (client, reason) = extract(&shape, &Rendered::default());
        assert_eq!(protocol, HTTPS);
        assert!(client.is_none());
        assert!(reason.contains("timeout"), "{reason}");
    }
}
