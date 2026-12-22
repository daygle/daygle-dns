//! # daygle-recursive
//!
//! Recursive resolution built on [`hickory_resolver`] (the continuation of
//! trust-dns-resolver).
//!
//! [`RecursiveResolver`] wraps a `ForwardResolver` and configures:
//!
//! - Two resolution modes for everything not covered below: **recursive**
//!   (root → TLD → authoritative iteration from the root servers, see
//!   [`recursor`]) and **forwarding** (to the configured upstreams, or the
//!   system resolver configuration when none are set).
//! - **Positive caching** with a bounded LRU (`cache_size`).
//! - **Negative caching** of NXDOMAIN/NODATA answers, bounded by
//!   `negative_cache_ttl` (Hickory derives the per-zone value from the SOA
//!   record and clamps it to our configured bounds).
//! - **Retry logic** (`attempts` per nameserver) and **timeouts**
//!   (`timeout` per nameserver).
//! - **DNSSEC validation** via the `dnssec-ring` backend.
//! - **Conditional forwarding**: queries inside a configured conditional zone
//!   are resolved by that zone's dedicated upstreams instead of the default
//!   ones (longest-suffix match wins).
//! - **Stub zones**: queries inside a configured stub zone are sent directly
//!   to the zone's own nameservers (bare-IP NS entries; hostname NSs are
//!   resolved through the system resolver once at build time).

mod aggressive;
mod cache_assist;
mod cache_persist;
pub mod diagnose;
pub mod error_reporting;
mod name_text;
pub mod recursor;
pub mod trust_anchors;
mod upstream;

/// Snapshot-file access for integration tests and diagnostics: the same
/// codec the resolver itself uses (see [`cache_persist`]).
#[doc(hidden)]
pub mod persistence {
    pub use crate::cache_persist::{read_snapshot, DecodeError};
}

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cache_assist::{cache_key, CacheAssistant, PrefetchConfig};
use daygle_dns_core::config::{
    parse_network, ClientPolicyAction, ConditionalZoneConfig, RecursionAccess, RecursiveSettings,
    ResolutionMode, StubZoneConfig, PRIVATE_NETWORKS,
};
use daygle_dns_core::error::{DaygleError, Result};
use daygle_dns_core::{LocalRootView, Metrics};
use hickory_proto::op::{Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::Resolver;
use name_text::parse_name;
use tracing::{debug, info, warn};

pub use recursor::{current_trace, with_client_subnet, with_trace, EcsSubnet};
pub use upstream::{parse_upstreams, parse_upstreams_for};

/// A response code as written in logs and traces: `NOERROR`, `NXDOMAIN`,
/// `SERVFAIL`...
pub fn rcode_label(code: ResponseCode) -> String {
    match code {
        ResponseCode::NoError => "NOERROR".to_string(),
        ResponseCode::NXDomain => "NXDOMAIN".to_string(),
        ResponseCode::ServFail => "SERVFAIL".to_string(),
        ResponseCode::Refused => "REFUSED".to_string(),
        ResponseCode::FormErr => "FORMERR".to_string(),
        ResponseCode::NotImp => "NOTIMP".to_string(),
        other => format!("{other:?}").to_uppercase(),
    }
}

tokio::task_local! {
    /// Set when the lookup running in this task was answered from the
    /// serve-stale snapshot.
    static SERVED_STALE: std::cell::Cell<bool>;
}

tokio::task_local! {
    /// The SOA of the negative answer (NXDOMAIN or NODATA) the lookup
    /// running in this task came back with, if the upstream sent one.
    static NEGATIVE_SOA: std::cell::RefCell<Option<hickory_proto::rr::Record>>;
}

tokio::task_local! {
    /// The NSEC proofs of a denial synthesized from cached proofs
    /// (RFC 8198), for the authority section of the answer: a stub that
    /// validates needs them, and they are what makes it authenticated.
    static NEGATIVE_PROOFS: std::cell::RefCell<Vec<hickory_proto::rr::Record>>;
}

tokio::task_local! {
    /// Whether the current lookup's denial came from a still-live validated
    /// NSEC proof (RFC 8198), rather than an error worth putting in the
    /// separate failure cache.
    static AGGRESSIVE_SYNTHESIZED: std::cell::Cell<bool>;
}

/// Mark the current lookup's denial as a synthesized, proof-lifetime-bound
/// answer; never extend it with the separate failure-cache timeout.
pub(crate) fn note_aggressive_synthesis() {
    let _ = AGGRESSIVE_SYNTHESIZED.try_with(|synthesized| synthesized.set(true));
}

/// Run a lookup and report whether it was answered from aggressive NSEC
/// proof synthesis.
async fn track_aggressive_synthesis<F: std::future::Future>(lookup: F) -> (F::Output, bool) {
    AGGRESSIVE_SYNTHESIZED
        .scope(std::cell::Cell::new(false), async {
            let output = lookup.await;
            (output, AGGRESSIVE_SYNTHESIZED.with(std::cell::Cell::get))
        })
        .await
}

/// The authority section of a negative answer: the zone's SOA, plus the
/// NSEC proofs when the denial was synthesized from cached proofs.
pub struct NegativeAnswer {
    /// The SOA, whose (reduced) TTL bounds how long the client may cache
    /// the denial (RFC 2308).
    pub soa: hickory_proto::rr::Record,
    /// The validated NSEC records proving the denial, when there are any.
    pub proofs: Vec<hickory_proto::rr::Record>,
}

/// Run a lookup and report the authority section of its negative answer, if
/// it was one, so the response can carry it: without the SOA a client
/// cannot cache the negative answer (RFC 2308) and asks again, and without
/// the proofs a validating stub cannot authenticate it (RFC 8198).
pub async fn track_negative_soa<F: std::future::Future>(
    lookup: F,
) -> (F::Output, Option<NegativeAnswer>) {
    NEGATIVE_PROOFS
        .scope(std::cell::RefCell::new(Vec::new()), async {
            NEGATIVE_SOA
                .scope(std::cell::RefCell::new(None), async {
                    let output = lookup.await;
                    let soa = NEGATIVE_SOA.with(|soa| soa.borrow_mut().take());
                    let proofs =
                        NEGATIVE_PROOFS.with(|proofs| std::mem::take(&mut *proofs.borrow_mut()));
                    let answer = soa.map(|soa| NegativeAnswer { soa, proofs });
                    (output, answer)
                })
                .await
        })
        .await
}

/// Record the NSEC proofs of a synthesized negative answer for
/// [`track_negative_soa`].
pub(crate) fn note_negative_proofs(proofs: Vec<hickory_proto::rr::Record>) {
    let _ = NEGATIVE_PROOFS.try_with(|slot| {
        slot.borrow_mut().extend(proofs);
    });
}

/// Record the SOA of a negative answer for [`track_negative_soa`]. Its TTL
/// becomes the negative-caching TTL, the smaller of the record's own and
/// its MINIMUM field (RFC 2308 section 5).
pub(crate) fn note_negative_soa(soa: Option<hickory_proto::rr::Record>) {
    let Some(mut soa) = soa else {
        return;
    };
    if let hickory_proto::rr::RData::SOA(data) = &soa.data {
        soa.ttl = soa.ttl.min(data.minimum);
    } else {
        return;
    }
    let _ = NEGATIVE_SOA.try_with(|slot| *slot.borrow_mut() = Some(soa));
}

/// The SOA noted for the lookup running in this task, if any.
fn noted_negative_soa() -> Option<hickory_proto::rr::Record> {
    NEGATIVE_SOA
        .try_with(|slot| slot.borrow().clone())
        .ok()
        .flatten()
}

/// Run a lookup and report whether its answer was served stale (the
/// upstream failed and an expired answer was used instead).
pub async fn track_stale<F: std::future::Future>(lookup: F) -> (F::Output, bool) {
    SERVED_STALE
        .scope(std::cell::Cell::new(false), async {
            let output = lookup.await;
            (output, SERVED_STALE.with(|stale| stale.get()))
        })
        .await
}

/// A thread-safe recursive resolver.
///
/// Queries are routed by name: the most specific configured conditional zone
/// (longest suffix match) is resolved by its dedicated upstreams, everything
/// else by the default upstreams. When `prefetch_enabled` is set, popular
/// names are refreshed in the background as their TTLs run low; when
/// `serve_stale_secs` is set, previously-good answers are served during
/// upstream outages.
#[derive(Clone)]
pub struct RecursiveResolver {
    inner: Arc<Inner>,
}

struct Inner {
    /// Resolves everything outside the conditional and stub zones (and the
    /// client policies).
    default: DefaultBackend,
    /// The recursor, built when the default mode or a client policy
    /// resolves from the root servers. Swappable so a cache flush can
    /// rebuild it (the recursor has no clear call).
    recursor: Option<recursor::SharedRecursor>,
    /// Client resolution policies, in match order.
    policies: Vec<ClientPolicy>,
    /// Conditional forwarding zones: `zone suffix` -> dedicated resolver.
    conditional: Vec<ConditionalResolver>,
    /// Stub zones: like conditional zones, but the upstreams are the zone's
    /// own nameservers, so the query goes straight to the authoritative
    /// server instead of walking root -> TLD -> authoritative.
    stubs: Vec<ConditionalResolver>,
    settings: RecursiveSettings,
    metrics: Arc<Metrics>,
    cache_assist: Arc<CacheAssistant>,
    /// Client networks allowed to use recursion; `None` allows everyone.
    allowed_clients: Option<Vec<ipnet::IpNet>>,
    /// The local root zone (RFC 8806), when `local_root.enabled`.
    local_root: Option<Arc<dyn LocalRootView>>,
    /// Serializes recursor rebuilds when the local root zone comes or goes.
    rebuild: std::sync::Mutex<()>,
    /// Negative trust anchors (RFC 7646): normalized domain and expiry
    /// (Unix seconds, `None` for none).
    negative_trust_anchors: Vec<(String, Option<i64>)>,
}

/// A forwarding resolver (upstreams, conditional and stub zones, client
/// policies) on the shared upstream connection provider.
type ForwardResolver = Resolver<recursor::UpstreamConnections>;

/// A forwarding route's resolver, and an uncached twin on the same
/// upstreams for lookups that send the client's own network as their EDNS
/// Client Subnet: such an answer is for that network alone (RFC 7871
/// section 7.3), so it must not be cached where other clients would get it.
/// Dereferences to the shared resolver.
#[derive(Clone)]
struct Forwarder {
    shared: ForwardResolver,
    per_client: ForwardResolver,
}

impl Forwarder {
    fn build(
        config: ResolverConfig,
        opts: ResolverOpts,
        metrics: &Arc<Metrics>,
    ) -> std::result::Result<Self, String> {
        let build = |config: ResolverConfig, opts: ResolverOpts| {
            let mut builder = ForwardResolver::builder_with_config(
                config,
                recursor::UpstreamConnections::forwarding(metrics.clone()),
            )
            .with_options(opts);
            // The root keys kept current by RFC 5011 updates, when they run.
            if let Some(anchors) = trust_anchors::root_trust_anchors() {
                builder = builder.with_trust_anchor(anchors);
            }
            builder.build().map_err(|e| e.to_string())
        };
        let mut uncached = opts.clone();
        uncached.cache_size = 0;
        Ok(Self {
            shared: build(config.clone(), opts)?,
            per_client: build(config, uncached)?,
        })
    }

    /// The resolver for a lookup: the uncached twin when it sends the
    /// client's own network.
    fn pick(&self, per_client: bool) -> ForwardResolver {
        if per_client {
            self.per_client.clone()
        } else {
            self.shared.clone()
        }
    }
}

impl std::ops::Deref for Forwarder {
    type Target = ForwardResolver;

    fn deref(&self) -> &ForwardResolver {
        &self.shared
    }
}

/// The resolver for names outside conditional and stub zones.
enum DefaultBackend {
    /// Forwarding mode: upstreams or the system resolver.
    Forward(Box<Forwarder>),
    /// Recursive mode: iteration from the root servers ([`Inner::recursor`]).
    Recursive,
}

/// One client resolution policy, ready to route.
struct ClientPolicy {
    networks: Vec<ipnet::IpNet>,
    backend: PolicyBackend,
}

enum PolicyBackend {
    /// The policy's own upstreams.
    Forward(Box<Forwarder>),
    /// Iteration from the root servers ([`Inner::recursor`]).
    Recursive,
    /// No recursion for these clients.
    Refuse,
}

/// Which way a lookup went, for the resolver dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteKind {
    Recursive,
    Forwarding,
    Conditional,
    Stub,
    ClientPolicy,
    LocalRoot,
}

/// Record types flushed by [`RecursiveResolver::flush_name`] when no type
/// is given.
const FLUSH_TYPES: &[RecordType] = &[
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::MX,
    RecordType::TXT,
    RecordType::NS,
    RecordType::SOA,
    RecordType::PTR,
    RecordType::SRV,
    RecordType::CAA,
    RecordType::HTTPS,
    RecordType::SVCB,
    RecordType::DS,
    RecordType::DNSKEY,
    RecordType::TLSA,
    RecordType::NAPTR,
];

/// Cache-assistant scope of lookups on the default backend (and of the
/// conditional and stub zones, which route by name only).
const SCOPE_DEFAULT: u16 = 0;
/// Scope of recursive client policies when the default mode forwards.
const SCOPE_RECURSOR: u16 = 1;
/// Forwarding client policy `i` uses scope `SCOPE_POLICY + i`.
const SCOPE_POLICY: u16 = 2;

/// A resolver chosen for one query, cloned out of [`Inner`] so no borrow is
/// held across the lookup.
enum Route {
    Forward(Box<ForwardResolver>),
    Recursive(Arc<recursor::RecursorSlot>),
    /// Forwarding mode with a local root zone: the top-level domain does
    /// not exist, so the name cannot either.
    NoSuchTld,
    /// A recursive route without a recursor (cannot happen: one is built
    /// whenever a route can need it).
    NoRecursor,
}

impl Route {
    /// Drop the cached `record_type` answers for `names` from this route's
    /// resolver, so the next lookup asks upstream (a prefetch refresh: the
    /// resolver would otherwise hand back the entry being refreshed).
    fn forget(&self, names: &[Name], record_type: RecordType) {
        match self {
            Route::Forward(resolver) => {
                for name in names {
                    resolver.clear_lookup_cache(name.clone(), record_type);
                }
            }
            Route::Recursive(slot) => {
                for name in names {
                    slot.recursor
                        .clear_query_cache(&Query::query(name.clone(), record_type));
                }
            }
            Route::NoSuchTld | Route::NoRecursor => {}
        }
    }

    /// Resolve through this route. Negative answers come back as
    /// [`DaygleError::Resolution`] with their response code (NODATA as
    /// `NoError`); transport failures carry none.
    ///
    /// `anchored`: the name is under a negative trust anchor (see
    /// [`recursor::lookup_anchored`]).
    async fn lookup(self, name: Name, record_type: RecordType, anchored: bool) -> Result<Lookup> {
        match self {
            Route::Forward(resolver) => resolver.lookup(name, record_type).await.map_err(|e| {
                note_negative_soa(negative_soa(&e));
                DaygleError::Resolution {
                    message: e.to_string(),
                    response_code: negative_response_code(&e),
                }
            }),
            Route::Recursive(slot) => {
                recursor::lookup_anchored(&slot, name, record_type, anchored).await
            }
            Route::NoSuchTld => Err(DaygleError::Resolution {
                message: "top-level domain not in the root zone".to_string(),
                response_code: Some(hickory_proto::op::ResponseCode::NXDomain.into()),
            }),
            Route::NoRecursor => Err(DaygleError::Resolution {
                message: "no recursive resolver is configured".to_string(),
                response_code: Some(hickory_proto::op::ResponseCode::ServFail.into()),
            }),
        }
    }
}

/// One conditional forwarding zone: the zone's FQDN suffix (lowercased,
/// trailing dot stripped) and its own resolver.
struct ConditionalResolver {
    zone: String,
    resolver: Forwarder,
}

impl std::fmt::Debug for RecursiveResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecursiveResolver")
            .field("cache_size", &self.inner.settings.cache_size)
            .field("attempts", &self.inner.settings.attempts)
            .field("dnssec", &self.inner.settings.dnssec_validate)
            .field("prefetch", &self.inner.settings.prefetch_enabled)
            .field("serve_stale_secs", &self.inner.settings.serve_stale_secs)
            .finish_non_exhaustive()
    }
}

impl RecursiveResolver {
    /// Build a resolver from settings.
    ///
    /// In recursive mode, names outside conditional and stub zones are
    /// resolved from the root servers. In forwarding mode they go to the
    /// upstreams, or the operating system's resolver configuration
    /// (`/etc/resolv.conf` on Unix) when `upstreams` is empty or
    /// `use_system_config` is set.
    ///
    /// `local_root` is the local root zone (RFC 8806); it is used while
    /// `settings.local_root.enabled` is set and it has a verified copy.
    pub fn build(
        settings: &RecursiveSettings,
        metrics: Arc<Metrics>,
        stub_zones: &[StubZoneConfig],
        local_root: Option<Arc<dyn LocalRootView>>,
    ) -> Result<Self> {
        let mode = settings.effective_mode();
        let local_root = local_root.filter(|_| settings.local_root.enabled);
        let policies = build_policies(settings, &metrics)?;
        let needs_recursor = mode == ResolutionMode::Recursive
            || policies
                .iter()
                .any(|p| matches!(p.backend, PolicyBackend::Recursive));
        let recursor = if needs_recursor {
            let addr = local_root.as_ref().and_then(|v| v.serving_addr());
            Some(Arc::new(arc_swap::ArcSwap::from_pointee(
                recursor::RecursorSlot::new(
                    recursor::build(settings, addr, metrics.clone())?,
                    addr,
                    settings,
                ),
            )))
        } else {
            None
        };
        let default = match mode {
            ResolutionMode::Recursive => DefaultBackend::Recursive,
            ResolutionMode::Forwarding => {
                let (config, opts) = build_config(settings)?;
                DefaultBackend::Forward(Box::new(
                    Forwarder::build(config, opts, &metrics)
                        .map_err(|e| DaygleError::Config(format!("cannot build resolver: {e}")))?,
                ))
            }
        };

        let mut conditional = Vec::with_capacity(settings.conditional_zones.len());
        for zone in &settings.conditional_zones {
            let zone_name = routed_zone(&zone.name);
            let (zconfig, zopts) = build_zone_config(zone, settings)?;
            let resolver = Forwarder::build(zconfig, zopts, &metrics).map_err(|e| {
                DaygleError::Config(format!(
                    "cannot build conditional resolver for '{}': {e}",
                    zone.name
                ))
            })?;
            info!(
                zone = %zone_name,
                upstreams = zone.upstreams.len(),
                "conditional forwarding zone ready"
            );
            conditional.push(ConditionalResolver {
                zone: zone_name,
                resolver,
            });
        }

        let mut stubs = Vec::new();
        for stub in stub_zones {
            if !stub.enabled || stub.nss.is_empty() {
                continue;
            }
            let zone_name = routed_zone(&stub.name);
            let nss = upstream::parse_stub_nss(&stub.nss, settings.outbound_ip_versions);
            if nss.is_empty() {
                warn!(
                    zone = %zone_name,
                    "stub zone skipped: no nameserver could be resolved"
                );
                continue;
            }
            let mut opts = resolver_opts(settings);
            // Direct answers from a zone's own nameservers cannot be
            // DNSSEC-validated without walking the delegation chain, so
            // stub zones skip validation (conditional forwarding keeps it).
            opts.validate = false;
            let zconfig = ResolverConfig::from_parts(None, vec![], nss);
            let resolver = Forwarder::build(zconfig, opts, &metrics).map_err(|e| {
                DaygleError::Config(format!(
                    "cannot build stub resolver for '{}': {e}",
                    stub.name
                ))
            })?;
            info!(
                zone = %zone_name,
                nameservers = stub.nss.len(),
                "stub zone ready"
            );
            stubs.push(ConditionalResolver {
                zone: zone_name,
                resolver,
            });
        }

        info!(
            mode = ?mode,
            cache_size = settings.cache_size,
            attempts = settings.attempts,
            timeout_secs = settings.timeout_secs,
            dnssec = settings.dnssec_validate,
            prefetch = settings.prefetch_enabled,
            serve_stale_secs = settings.serve_stale_secs,
            conditional_zones = conditional.len(),
            stub_zones = stubs.len(),
            local_root = local_root.is_some(),
            client_policies = policies.len(),
            opportunistic_encryption = settings.opportunistic_encryption,
            "recursive resolver ready"
        );

        let cache_assist = Arc::new(CacheAssistant::new(PrefetchConfig {
            enabled: settings.prefetch_enabled,
            ttl_fraction_pct: settings.prefetch_ttl_fraction_pct,
            min_queries: settings.prefetch_min_queries,
            window: Duration::from_secs(settings.prefetch_window_secs),
            serve_stale_secs: settings.serve_stale_secs,
            max_cache_ttl: settings.max_cache_ttl,
            failure_cache_ttl: settings.failure_cache_ttl,
        }));
        error_reporting::set_enabled(settings.error_reporting);
        Ok(Self {
            inner: Arc::new(Inner {
                allowed_clients: allowed_clients(settings),
                local_root,
                rebuild: std::sync::Mutex::new(()),
                negative_trust_anchors: settings
                    .negative_trust_anchors
                    .iter()
                    .map(|a| (a.normalized_domain(), a.expires_at()))
                    .filter(|(domain, _)| !domain.is_empty())
                    .collect(),
                default,
                recursor,
                policies,
                conditional,
                stubs,
                settings: settings.clone(),
                metrics,
                cache_assist,
            }),
        })
    }

    /// Whether `name` is under a negative trust anchor in effect now (RFC
    /// 7646): its answers must not be marked authenticated (AD), whatever
    /// the upstream or the validator said.
    pub fn negative_trust_anchor(&self, name: &str) -> bool {
        parse_name(name).is_ok_and(|name| self.inner.under_negative_trust_anchor(&name))
    }

    /// Resolve `name` for `record_type`, returning the full lookup.
    ///
    /// Queries inside a configured conditional zone are answered by that
    /// zone's dedicated resolver; everything else uses the default upstreams.
    /// On upstream failure, a previously-good answer within the serve-stale
    /// window is served with a short TTL when `serve_stale_secs` is set.
    pub async fn lookup(&self, name: &str, record_type: RecordType) -> Result<Lookup> {
        Arc::clone(&self.inner)
            .lookup_owned(name, record_type, None)
            .await
    }

    /// Report a failed client lookup of `name`/`record_type` with the
    /// Extended DNS Error `code` to the error-reporting agent its zone
    /// advertised (RFC 9567), when `error_reporting` is on. The report is a
    /// TXT lookup sent in the background; its answer does not matter.
    pub fn report_error(&self, name: &Name, record_type: RecordType, code: u16) {
        if !self.inner.settings.error_reporting {
            return;
        }
        let Some(report) = error_reporting::report_for(name, record_type, code) else {
            return;
        };
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            let report = report.to_ascii();
            debug!(%report, "reporting a lookup failure (RFC 9567)");
            if let Err(e) = Box::pin(inner.lookup_owned(&report, RecordType::TXT, None)).await {
                debug!(%report, error = %e, "error report not answered");
            }
        });
    }

    /// Like [`Self::lookup`], applying the client resolution policy that
    /// matches `client` (if any).
    pub async fn lookup_for_client(
        &self,
        client: IpAddr,
        name: &str,
        record_type: RecordType,
    ) -> Result<Lookup> {
        let policy = self.inner.policy_for(client);
        // Keep Hickory's large lookup state out of the future the dispatcher
        // passes to tokio::spawn, where building the task can exhaust the stack.
        Box::pin(Arc::clone(&self.inner).lookup_owned(name, record_type, policy)).await
    }

    /// Whether `name` is answered by a conditional forwarder or stub zone
    /// (the operator's own infrastructure, whose private addresses are
    /// expected) rather than by the default upstreams or the recursor.
    pub fn is_zone_routed(&self, name: &str) -> bool {
        parse_name(name).is_ok_and(|name| {
            zone_resolver(&self.inner.conditional, &self.inner.stubs, &name).is_some()
        })
    }

    /// The serve-stale answer `client` would be given for `name`/
    /// `record_type`, if one expired less than `serve_stale_secs` ago. For
    /// when the client timeout runs out before the lookup finishes (RFC 8767
    /// client response timer): the client gets the last good answer, and the
    /// lookup carries on to refresh the cache.
    pub fn stale_answer_for_client(
        &self,
        client: IpAddr,
        name: &str,
        record_type: RecordType,
    ) -> Option<Lookup> {
        let name = parse_name(name).ok()?;
        let policy = self.inner.policy_for(client);
        let (_, _, scope) = self.inner.route(&name, policy, false);
        let key = cache_key(&name, record_type).scoped(scope);
        let stale = self.inner.cache_assist.stale_answer(&key)?;
        self.inner
            .metrics
            .inc(&self.inner.metrics.resolver.stale_served);
        Some(stale)
    }

    /// Flush the response cache.
    pub fn clear_cache(&self) {
        if let DefaultBackend::Forward(resolver) = &self.inner.default {
            resolver.clear_cache();
        }
        if let Some(shared) = &self.inner.recursor {
            if let Err(e) = self.inner.rebuild_recursor(shared) {
                warn!("cannot rebuild the recursive resolver to clear its cache: {e}");
            }
        }
        for policy in &self.inner.policies {
            if let PolicyBackend::Forward(resolver) = &policy.backend {
                resolver.clear_cache();
            }
        }
        for zone in &self.inner.conditional {
            zone.resolver.clear_cache();
        }
        for zone in &self.inner.stubs {
            zone.resolver.clear_cache();
        }
        self.inner.cache_assist.clear();
        info!("recursive resolver cache cleared");
    }

    /// Flush `name` (one record type such as `"AAAA"`, or the common ones)
    /// from the caches.
    ///
    /// Returns whether the flush was complete: the recursor has no per-entry
    /// removal, so a name it resolves keeps its cached answer there until it
    /// expires or the whole cache is flushed (`false`). Forwarding resolvers
    /// (default upstreams, conditional and stub zones, client policies) and
    /// the serve-stale/failure caches are always flushed.
    pub fn flush_name(&self, name: &str, record_type: Option<&str>) -> Result<bool> {
        let mut name = parse_name(name.trim())
            .map_err(|e| DaygleError::InvalidRecord(format!("invalid name '{name}': {e}")))?;
        name.set_fqdn(true);
        let record_type = record_type
            .map(|t| {
                t.to_ascii_uppercase()
                    .parse::<RecordType>()
                    .map_err(|_| DaygleError::InvalidRecord(format!("unknown record type '{t}'")))
            })
            .transpose()?;
        let types: Vec<RecordType> = match record_type {
            Some(t) => vec![t],
            None => FLUSH_TYPES.to_vec(),
        };
        let inner = &self.inner;
        let mut forwarders: Vec<&ForwardResolver> = Vec::new();
        if let DefaultBackend::Forward(resolver) = &inner.default {
            forwarders.push(&resolver.shared);
        }
        forwarders.extend(inner.conditional.iter().map(|z| &z.resolver.shared));
        forwarders.extend(inner.stubs.iter().map(|z| &z.resolver.shared));
        forwarders.extend(inner.policies.iter().filter_map(|p| match &p.backend {
            PolicyBackend::Forward(resolver) => Some(&resolver.shared),
            _ => None,
        }));
        for resolver in forwarders {
            for rtype in &types {
                resolver.clear_lookup_cache(name.clone(), *rtype);
            }
        }
        let key = cache_key(&name, RecordType::A).name;
        inner.cache_assist.forget(&key, record_type.map(u16::from));
        let complete = inner.recursor.is_none()
            || zone_resolver(&inner.conditional, &inner.stubs, &name).is_some();
        info!(name = %name, rtype = ?record_type, complete, "flushed name from the cache");
        Ok(complete)
    }

    /// The configured cache capacity.
    pub fn cache_size(&self) -> usize {
        self.inner.settings.cache_size
    }

    pub fn dnssec_enabled(&self) -> bool {
        self.inner.settings.dnssec_validate
    }

    /// Whether `client` may use recursion under `recursion_access` and is
    /// not refused by a client policy. Authoritative zones are answered for
    /// every client regardless; this only gates queries that would be
    /// resolved here.
    pub fn allows_client(&self, client: IpAddr) -> bool {
        self.allows_client_with_listener(client, false)
    }

    /// [`Self::allows_client`], where `listener_allowed` marks a client
    /// listed on the encrypted listener the query arrived on
    /// (`dot`/`doh`/`doq.allowed_networks`): such a client is treated as
    /// network-permitted for recursion on that listener alone, so an
    /// access list can serve remote encrypted clients without opening
    /// plain-DNS recursion. A client policy of `refuse` still wins.
    pub fn allows_client_with_listener(&self, client: IpAddr, listener_allowed: bool) -> bool {
        let allowed = listener_allowed
            || match &self.inner.allowed_clients {
                None => true,
                Some(networks) => {
                    let client = unmap(client);
                    networks.iter().any(|n| n.contains(&client))
                        // "Private networks" also means this host's own global
                        // IPv6 networks: LANs mostly number IPv6 devices from
                        // the ISP's prefix, not ULA.
                        || (client.is_ipv6()
                            && self.inner.settings.recursion_access
                                == RecursionAccess::PrivateNetworks
                            && daygle_dns_core::config::on_link_ipv6_networks()
                                .iter()
                                .any(|n| n.contains(&client)))
                }
            };
        allowed
            && !self
                .inner
                .policy_for(client)
                .is_some_and(|i| matches!(self.inner.policies[i].backend, PolicyBackend::Refuse))
    }

    /// Whether opportunistic encryption (RFC 9539) is in use.
    pub fn opportunistic_encryption(&self) -> bool {
        self.inner.settings.opportunistic_encryption && self.inner.recursor.is_some()
    }

    /// The resolution mode this resolver was built with.
    pub fn mode(&self) -> ResolutionMode {
        self.inner.settings.effective_mode()
    }

    pub fn metrics(&self) -> &Metrics {
        &self.inner.metrics
    }

    /// The configured conditional forwarding zones (for status/metrics).
    pub fn conditional_zones(&self) -> Vec<String> {
        self.inner
            .conditional
            .iter()
            .map(|c| c.zone.clone())
            .collect()
    }

    /// The configured stub zones (for status/metrics).
    pub fn stub_zones(&self) -> Vec<String> {
        self.inner.stubs.iter().map(|c| c.zone.clone()).collect()
    }

    /// Number of names tracked for prefetch/serve-stale decisions.
    pub fn tracked_names(&self) -> usize {
        self.inner.cache_assist.tracked_names()
    }

    /// Restore cache entries from `path` (a snapshot written by
    /// [`Self::persist_cache`]). A missing snapshot is normal (first boot);
    /// a damaged one is logged and skipped: a snapshot is an optimization,
    /// never a requirement. No-op when `persist_cache` is off.
    pub fn load_cache(&self, path: &Path) {
        if !self.inner.settings.persist_cache {
            return;
        }
        cache_persist::load_cache_assistant(&self.inner.cache_assist, path);
    }

    /// Write the cache snapshot the next startup will load, and report how
    /// many entries it holds. No-op when `persist_cache` is off.
    pub fn persist_cache(&self, path: &Path) -> Result<usize> {
        if !self.inner.settings.persist_cache {
            return Ok(0);
        }
        let entries = self.inner.cache_assist.export_persisted();
        cache_persist::write_snapshot(path, &entries)
            .map_err(|e| DaygleError::Internal(format!("cannot write the cache snapshot: {e}")))
    }
}

impl Inner {
    /// The first enabled client policy covering `client`.
    fn policy_for(&self, client: IpAddr) -> Option<usize> {
        if self.policies.is_empty() {
            return None;
        }
        let client = unmap(client);
        self.policies
            .iter()
            .position(|p| p.networks.iter().any(|n| n.contains(&client)))
    }

    /// The policy a cache scope belongs to (for prefetch refreshes, which
    /// only have the scoped cache key).
    fn policy_for_scope(&self, scope: u16) -> Option<usize> {
        match scope {
            SCOPE_DEFAULT => None,
            SCOPE_RECURSOR => self
                .policies
                .iter()
                .position(|p| matches!(p.backend, PolicyBackend::Recursive)),
            _ => Some(usize::from(scope - SCOPE_POLICY)),
        }
    }

    /// Pick the resolver for `name` asked under `policy`: conditional and
    /// stub zones first (see [`zone_resolver`]), then the client policy,
    /// then the default backend. Returns the route, its kind, and the
    /// cache-assistant scope its answers belong to.
    ///
    /// The local root zone applies here: the recursor is rebuilt when the
    /// zone starts or stops being served, and a forwarded name under a
    /// top-level domain the root zone does not have is answered NXDOMAIN.
    /// `per_client`: the lookup sends the client's own network as its EDNS
    /// Client Subnet, so a forwarding route takes the uncached resolver.
    fn route(
        &self,
        name: &Name,
        policy: Option<usize>,
        per_client: bool,
    ) -> (Route, RouteKind, u16) {
        if let Some((resolver, kind)) = zone_resolver(&self.conditional, &self.stubs, name) {
            return (
                Route::Forward(Box::new(resolver.pick(per_client))),
                kind,
                SCOPE_DEFAULT,
            );
        }
        let policy = policy.and_then(|i| self.policies.get(i).map(|p| (i, p)));
        match (policy, &self.default) {
            (Some((i, p)), _) => match &p.backend {
                PolicyBackend::Forward(resolver) => {
                    if self.tld_missing(name) {
                        return (Route::NoSuchTld, RouteKind::LocalRoot, SCOPE_DEFAULT);
                    }
                    let scope = SCOPE_POLICY + i as u16;
                    (
                        Route::Forward(Box::new(resolver.pick(per_client))),
                        RouteKind::ClientPolicy,
                        scope,
                    )
                }
                // Refused clients never get here (see `allows_client`).
                PolicyBackend::Recursive | PolicyBackend::Refuse => {
                    let scope = match self.default {
                        DefaultBackend::Recursive => SCOPE_DEFAULT,
                        DefaultBackend::Forward(_) => SCOPE_RECURSOR,
                    };
                    (self.recursive_route(), RouteKind::ClientPolicy, scope)
                }
            },
            (None, DefaultBackend::Recursive) => {
                (self.recursive_route(), RouteKind::Recursive, SCOPE_DEFAULT)
            }
            (None, DefaultBackend::Forward(resolver)) => {
                if self.tld_missing(name) {
                    return (Route::NoSuchTld, RouteKind::LocalRoot, SCOPE_DEFAULT);
                }
                (
                    Route::Forward(Box::new(resolver.pick(per_client))),
                    RouteKind::Forwarding,
                    SCOPE_DEFAULT,
                )
            }
        }
    }

    /// Whether the local root zone says `name`'s top-level domain does not
    /// exist (never true without a served local root zone).
    fn tld_missing(&self, name: &Name) -> bool {
        let Some(view) = &self.local_root else {
            return false;
        };
        name.iter()
            .next_back()
            .and_then(|tld| view.tld_exists(&String::from_utf8_lossy(tld)))
            == Some(false)
    }

    /// The current recursor, rebuilt first when the local root zone started
    /// or stopped being served since it was built.
    fn recursive_route(&self) -> Route {
        let Some(shared) = &self.recursor else {
            // Built whenever a route can lead here.
            return Route::NoRecursor;
        };
        let wanted = self.local_root.as_ref().and_then(|v| v.serving_addr());
        if shared.load().local_root != wanted {
            // Another query may already be rebuilding: use the current
            // recursor rather than wait.
            if let Ok(_guard) = self.rebuild.try_lock() {
                if shared.load().local_root != wanted {
                    match self.rebuild_recursor(shared) {
                        Ok(()) => info!(
                            local_root = wanted.is_some(),
                            "recursive resolver switched root servers"
                        ),
                        Err(e) => warn!("cannot rebuild the recursive resolver: {e}"),
                    }
                }
            }
        }
        Route::Recursive(shared.load_full())
    }

    /// Build a fresh recursor (empty caches) for the current local root
    /// zone state.
    fn rebuild_recursor(&self, shared: &recursor::SharedRecursor) -> Result<()> {
        let addr = self.local_root.as_ref().and_then(|v| v.serving_addr());
        let recursor = recursor::build(&self.settings, addr, self.metrics.clone())?;
        shared.store(Arc::new(recursor::RecursorSlot::new(
            recursor,
            addr,
            &self.settings,
        )));
        Ok(())
    }

    /// Core lookup path used by client queries: records the result in the
    /// cache assistant and may spawn a prefetch refresh for popular names.
    /// (The spawned task uses [`Self::refresh`], which never spawns again -
    /// keeping both futures provably `Send` without recursion.)
    pub async fn lookup_owned(
        self: Arc<Self>,
        name: &str,
        record_type: RecordType,
        policy: Option<usize>,
    ) -> Result<Lookup> {
        let inner = self;
        let name = parse_name(name).map_err(|e| DaygleError::Resolution {
            message: format!("invalid name '{name}': {e}"),
            response_code: None,
        })?;
        // Answers are kept per route so one policy's answers (say, a
        // filtering upstream's) are never replayed to another's clients.
        let (route, kind, scope) = inner.route(&name, policy, recursor::per_client_subnet());
        let key = cache_key(&name, record_type).scoped(scope);
        // A forwarded lookup sending the client's own network: its answer
        // is for that network alone, so it skips Hickory's cache and the
        // failure cache, and is not kept for serve-stale or prefetch. (A
        // shared stale answer, fetched without a subnet, may still cover an
        // outage.) The recursor never sends a client subnet.
        let shared = !(recursor::per_client_subnet() && matches!(route, Route::Forward(_)));

        // Replay a fresh cached failure before any upstream round trip, so a
        // broken or refusing upstream is not hammered on every client query.
        // The code is replayed as a Resolution error so the dispatcher surfaces
        // the right RCODE (an empty Lookup would wrongly read as NoError).
        if let Some(code) = inner
            .cache_assist
            .cached_failure_code(&key)
            .filter(|_| shared)
        {
            inner.metrics.inc(&inner.metrics.cache_hits);
            if let Some(stale) = inner.stale_after_resolution_failure(&key, Some(code)) {
                return Ok(stale);
            }
            note_negative_soa(inner.cache_assist.cached_failure_soa(&key));
            debug!(
                name = %key.name,
                code,
                "serving cached failure response"
            );
            inner.metrics.inc(&inner.metrics.resolver.failures_replayed);
            return Err(DaygleError::Resolution {
                message: "cached failure response".to_string(),
                response_code: Some(code),
            });
        }

        // An entry restored from the previous run's snapshot file lives
        // only in the cache assistant (Hickory's cache starts empty after a
        // restart), so it is served straight from there, carrying the same
        // bookkeeping as a fresh resolution: it answers without an upstream
        // round trip until it expires, then serve-stale takes over.
        if shared {
            if let Some(restored) = inner.cache_assist.fresh_answer(&key) {
                inner.metrics.inc(&inner.metrics.cache_hits);
                if inner.cache_assist.on_success(&key, &restored)
                    && inner.cache_assist.try_begin_prefetch(&key)
                {
                    let task_inner = Arc::clone(&inner);
                    tokio::spawn(task_inner.refresh(key.clone(), record_type));
                }
                return Ok(restored);
            }
        }

        let (result, aggressive_synthesized) = Self::resolve(
            Arc::clone(&inner),
            route,
            kind,
            key.clone(),
            name,
            record_type,
            shared,
        )
        .await;
        match result {
            Ok(lookup) => Ok(lookup),
            Err(e @ DaygleError::Resolution { response_code, .. }) => {
                if let Some(code) = response_code.filter(|_| shared) {
                    // RFC 8198 denials are bounded by their remaining proof
                    // TTL. They still supersede an old positive answer.
                    if !aggressive_synthesized && inner.cache_assist.failure_cache_ttl() > 0 {
                        let until = Instant::now()
                            + Duration::from_secs(inner.cache_assist.failure_cache_ttl() as u64);
                        let query = Query::query(
                            parse_name(&key.name).unwrap_or_default(),
                            RecordType::from(key.rtype),
                        );
                        inner.cache_assist.record_failure(&key, &query, code, until);
                        if let Some(soa) = noted_negative_soa() {
                            inner.cache_assist.set_failure_soa(&key, soa);
                        }
                    } else if matches!(
                        <ResponseCode as From<u16>>::from(code),
                        ResponseCode::NoError | ResponseCode::NXDomain
                    ) {
                        inner.cache_assist.discard_answer(&key);
                    }
                }
                if let Some(stale) = inner.stale_after_resolution_failure(&key, response_code) {
                    warn!(name = %key.name, error = %e, "upstream failed; serving stale answer");
                    return Ok(stale);
                }
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    fn stale_after_resolution_failure(
        &self,
        key: &cache_assist::CacheKey,
        response_code: Option<u16>,
    ) -> Option<Lookup> {
        // A server reporting SERVFAIL did not refresh the data. Keep the
        // same stale fallback as for transport failure. Preserve negative
        // answers and explicit refusals, which can represent upstream policy.
        if response_code.is_some_and(|code| code != u16::from(ResponseCode::ServFail)) {
            return None;
        }
        let stale = self.cache_assist.stale_answer(key)?;
        debug!(name = %key.name, ?response_code, "resolution failed; serving stale answer");
        self.metrics.inc(&self.metrics.resolver.stale_served);
        let _ = SERVED_STALE.try_with(|stale| stale.set(true));
        Some(stale)
    }

    /// Whether `name` is covered by a negative trust anchor in effect now.
    fn under_negative_trust_anchor(&self, name: &Name) -> bool {
        !self.negative_trust_anchors.is_empty()
            && negative_trust_anchor_covers(
                &self.negative_trust_anchors,
                // ASCII (punycode), as anchors are stored: `Name`'s display
                // form turns punycode labels into Unicode.
                &normalize_zone(&name.to_ascii()),
                unix_now(),
            )
    }

    /// Prefetch refresh: re-resolve a popular name in the background so the
    /// next client query is answered from cache. Never spawns another task
    /// (no recursion), and failures are swallowed.
    pub async fn refresh(self: Arc<Self>, key: cache_assist::CacheKey, record_type: RecordType) {
        let name = match parse_name(&key.name) {
            Ok(n) => n,
            Err(_) => {
                self.cache_assist.end_prefetch(&key);
                return;
            }
        };
        // Clone the routed resolver out of `inner` before awaiting so no
        // borrow of `Inner` is held across the lookup, and never spawn
        // again here (acyclic => provably `Send`).
        // Refreshes send no client subnet: they keep the shared cache.
        let (route, _, _) = self.route(&name, self.policy_for_scope(key.scope), false);
        // The resolver still holds the entry being refreshed: drop it (and,
        // for a CNAME chain, each name along it) so the lookup goes upstream.
        // Until the refresh succeeds, the cache assistant answers instead.
        self.cache_assist.serve_during_refresh(&key);
        let mut names = self.cache_assist.answer_owners(&key);
        if !names.contains(&name) {
            names.push(name.clone());
        }
        route.forget(&names, record_type);
        let nta = self.under_negative_trust_anchor(&name);
        match reject_bogus(
            &self.settings,
            nta,
            route.lookup(name, record_type, nta).await,
        ) {
            Ok(lookup) => {
                self.cache_assist.on_refreshed(&key, &lookup);
            }
            Err(e) => {
                debug!(name = %key.name, error = %e, "prefetch refresh failed");
                // A completed negative answer supersedes the kept positive
                // one: stop serving it, so the next query reaches the
                // resolver, which holds the new NXDOMAIN or NODATA. A
                // transport failure keeps it served until it expires.
                if let DaygleError::Resolution {
                    response_code: Some(code),
                    ..
                } = e
                {
                    if matches!(
                        <ResponseCode as From<u16>>::from(code),
                        ResponseCode::NoError | ResponseCode::NXDomain
                    ) {
                        self.cache_assist.discard_answer(&key);
                    }
                }
            }
        }
        self.cache_assist.end_prefetch(&key);
    }

    /// Shared resolution core: route to the conditional or default resolver,
    /// record metrics and, when `shared` (no per-client subnet), the
    /// cache-assistant state, which may trigger a prefetch spawn.
    ///
    /// The chosen `ForwardResolver` is cloned out of `inner` **before** the
    /// await so no borrow of `Inner` is held across it (this keeps the
    /// future `Send` despite the generic Hickory lookup future).
    async fn resolve(
        inner: Arc<Self>,
        route: Route,
        kind: RouteKind,
        key: cache_assist::CacheKey,
        name: Name,
        record_type: RecordType,
        shared: bool,
    ) -> (Result<Lookup>, bool) {
        debug!(query = %name, rtype = ?record_type, route = ?kind, "lookup routing");
        let nta = inner.under_negative_trust_anchor(&name);
        let r = &inner.metrics.resolver;
        inner.metrics.inc(match kind {
            RouteKind::Recursive => &r.route_recursive,
            RouteKind::Forwarding => &r.route_forwarding,
            RouteKind::Conditional => &r.route_conditional,
            RouteKind::Stub => &r.route_stub,
            RouteKind::ClientPolicy => &r.route_client_policy,
            RouteKind::LocalRoot => &r.route_local_root,
        });
        let started = Instant::now();
        let ((result, sent_upstream), aggressive_synthesized) = track_aggressive_synthesis(
            recursor::track_upstream(route.lookup(name, record_type, nta)),
        )
        .await;
        let result = reject_bogus(&inner.settings, nta, result);
        if kind != RouteKind::LocalRoot {
            r.observe_latency(started.elapsed());
            // Answered without a query leaving the server: a cache hit
            // (negative answers included); otherwise a miss.
            inner.metrics.inc(if sent_upstream {
                &inner.metrics.cache_misses
            } else {
                &inner.metrics.cache_hits
            });
        }
        match &result {
            Ok(_) => r.observe_outcome(Some(0), false),
            Err(DaygleError::Resolution { response_code, .. }) => {
                r.observe_outcome(*response_code, *response_code == Some(0))
            }
            Err(_) => r.observe_outcome(None, false),
        }

        match result {
            Ok(lookup) => {
                // An answer for one client's own network is not kept for
                // serve-stale or prefetch, which would hand it to others.
                if shared
                    && inner.cache_assist.on_success(&key, &lookup)
                    && inner.cache_assist.try_begin_prefetch(&key)
                {
                    let task_inner = Arc::clone(&inner);
                    tokio::spawn(task_inner.refresh(key.clone(), record_type));
                }
                debug!(
                    query = %lookup.query().name(),
                    rtype = ?record_type,
                    route = ?kind,
                    "resolved"
                );
                (Ok(lookup), aggressive_synthesized)
            }
            // Not counted in `metrics.errors` here: the dispatcher owns that
            // counter for client-visible failures (this path also runs for
            // prefetch refreshes and serve-stale fallbacks, which are not
            // client query errors), so counting in both places would
            // double-count every failed lookup.
            Err(e) => (Err(e), aggressive_synthesized),
        }
    }
}

/// Turn an answer that failed DNSSEC validation into an error
/// (`dnssec_validate` with `dnssec_reject_bogus`), so it is neither served
/// nor kept for serve-stale and prefetch. The validator marks such records
/// and hands them back; refusing them is left to the server (RFC 4035
/// section 5.5).
///
/// `nta` is set for a name under a negative trust anchor (RFC 7646): its
/// answer is served whatever the validator found, and the NSEC proofs of a
/// negative answer are dropped so it is not marked authenticated either.
fn reject_bogus(settings: &RecursiveSettings, nta: bool, result: Result<Lookup>) -> Result<Lookup> {
    if nta {
        let _ = NEGATIVE_PROOFS.try_with(|proofs| proofs.borrow_mut().clear());
        return result;
    }
    if !(settings.dnssec_validate && settings.dnssec_reject_bogus) {
        return result;
    }
    let lookup = result?;
    let bogus = lookup
        .answers()
        .iter()
        .find(|r| r.proof == hickory_proto::dnssec::Proof::Bogus);
    match bogus {
        Some(record) => Err(DaygleError::Dnssec(format!(
            "{} {} is not validly signed",
            record.name,
            record.record_type()
        ))),
        None => Ok(lookup),
    }
}

/// Whether `qname` (normalized) is, or is below, a negative trust anchor
/// that is in effect at Unix time `now`.
fn negative_trust_anchor_covers(anchors: &[(String, Option<i64>)], qname: &str, now: i64) -> bool {
    anchors.iter().any(|(domain, expires)| {
        expires.is_none_or(|end| now < end) && is_label_aligned_suffix(qname, domain)
    })
}

/// The current Unix time, in seconds.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The client networks allowed by `recursion_access` (`None` = everyone).
fn allowed_clients(settings: &RecursiveSettings) -> Option<Vec<ipnet::IpNet>> {
    let parse = |items: &[&str]| items.iter().filter_map(|n| parse_network(n)).collect();
    match settings.recursion_access {
        RecursionAccess::Allow => None,
        RecursionAccess::PrivateNetworks => Some(parse(PRIVATE_NETWORKS)),
        RecursionAccess::Custom => {
            let custom: Vec<&str> = settings
                .recursion_networks
                .iter()
                .map(String::as_str)
                .collect();
            Some(parse(&custom))
        }
        RecursionAccess::Deny => Some(vec![]),
    }
}

/// The SOA a negative answer from Hickory's resolver came with.
pub(crate) fn negative_soa(
    e: &hickory_resolver::net::NetError,
) -> Option<hickory_proto::rr::Record> {
    match e {
        hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(
            no_records,
        )) => no_records
            .soa
            .as_ref()
            .map(|soa| soa.as_ref().clone().into_record_of_rdata()),
        _ => None,
    }
}

/// Extract the DNS response code for a negative-answer error from Hickory's
/// resolver: a no-records answer keeps its own code (`NXDomain` when the name
/// does not exist, `NoError` for NODATA - the name exists without records of
/// the asked type), explicit upstream error codes are passed through, and
/// everything else (timeouts, transport failures) has no code.
fn negative_response_code(e: &hickory_resolver::net::NetError) -> Option<u16> {
    match e {
        hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(
            no_records,
        )) => Some(no_records.response_code.into()),
        hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::ResponseCode(
            code,
        )) => Some((*code).into()),
        _ => None,
    }
}

/// Normalize a zone name for suffix matching: lowercase, trailing dot
/// stripped, no leading dot.
fn normalize_zone(name: &str) -> String {
    name.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// A configured conditional or stub zone's name, normalized and in the
/// ASCII (punycode) form query names are matched in, however it was typed.
fn routed_zone(name: &str) -> String {
    let zone = normalize_zone(name);
    match Name::from_utf8(&zone) {
        Ok(name) => normalize_zone(&name.to_ascii()),
        Err(_) => zone,
    }
}

/// Pick the conditional zone whose normalized suffix matches the query name
/// (label-aligned). The most specific (deepest) match wins; returns the index
/// into `conditional`, or `None` to fall through to the default resolver.
fn match_conditional_zones(conditional: &[ConditionalResolver], name: &Name) -> Option<usize> {
    match_conditional_zones_by_name(conditional.iter().map(|c| c.zone.as_str()), name)
}

/// Pure matching core: the index of the longest zone suffix that is a
/// label-aligned suffix of `name` (tested directly; see tests).
fn match_conditional_zones_by_name<'a, I>(zones: I, name: &Name) -> Option<usize>
where
    I: IntoIterator<Item = &'a str>,
{
    // ASCII (punycode), as the zones are: `Name`'s display form turns
    // punycode labels into Unicode.
    let qname = normalize_zone(&name.to_ascii());
    zones
        .into_iter()
        .enumerate()
        // An empty zone string is the root zone and matches every name.
        .filter(|(_, z)| z.is_empty() || is_label_aligned_suffix(&qname, z))
        .max_by_key(|(_, z)| z.len())
        .map(|(idx, _)| idx)
}

/// The most specific conditional or stub zone resolver for `name`, if any.
/// A stub zone wins only when it is strictly deeper than the best
/// conditional match (a depth tie falls back to conditional forwarding).
fn zone_resolver(
    conditional: &[ConditionalResolver],
    stubs: &[ConditionalResolver],
    name: &Name,
) -> Option<(Forwarder, RouteKind)> {
    let conditional_match = match_conditional_zones(conditional, name);
    let stub_match = match_conditional_zones(stubs, name);
    let (zone, kind) = match (conditional_match, stub_match) {
        (None, None) => return None,
        (None, Some(j)) => (&stubs[j], RouteKind::Stub),
        (Some(i), None) => (&conditional[i], RouteKind::Conditional),
        (Some(i), Some(j)) => {
            if stubs[j].zone.len() > conditional[i].zone.len() {
                (&stubs[j], RouteKind::Stub)
            } else {
                (&conditional[i], RouteKind::Conditional)
            }
        }
    };
    Some((zone.resolver.clone(), kind))
}

/// Build the client policies (forwarding ones get their own resolver).
fn build_policies(
    settings: &RecursiveSettings,
    metrics: &Arc<Metrics>,
) -> Result<Vec<ClientPolicy>> {
    let mut policies = Vec::new();
    for policy in settings.client_policies.iter().filter(|p| p.enabled) {
        let networks = policy
            .clients
            .iter()
            .filter_map(|n| parse_network(n))
            .collect();
        let backend = match policy.action {
            ClientPolicyAction::Forward => {
                let upstreams =
                    parse_upstreams_for(&policy.upstreams, settings.outbound_ip_versions).map_err(
                        |e| DaygleError::Config(format!("client policy '{}': {e}", policy.name)),
                    )?;
                let config = ResolverConfig::from_parts(None, vec![], upstreams);
                let resolver =
                    Forwarder::build(config, resolver_opts(settings), metrics).map_err(|e| {
                        DaygleError::Config(format!(
                            "cannot build the resolver for client policy '{}': {e}",
                            policy.name
                        ))
                    })?;
                PolicyBackend::Forward(Box::new(resolver))
            }
            ClientPolicyAction::Recursive => PolicyBackend::Recursive,
            ClientPolicyAction::Refuse => PolicyBackend::Refuse,
        };
        policies.push(ClientPolicy { networks, backend });
    }
    Ok(policies)
}

/// IPv4-mapped IPv6 clients (dual-stack sockets) match IPv4 networks.
fn unmap(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(client),
        v4 => v4,
    }
}

/// Allocation-free label-aligned suffix test for two normalized names:
/// `qname == zone` or `qname` ends with `.zone`. Runs once per configured
/// zone on every recursive query, so it must not build the ".zone" string.
fn is_label_aligned_suffix(qname: &str, zone: &str) -> bool {
    if qname.len() == zone.len() {
        return qname == zone;
    }
    qname.len() > zone.len()
        && qname.ends_with(zone)
        && qname.as_bytes()[qname.len() - zone.len() - 1] == b'.'
}

/// Build a [`ResolverConfig`] + [`ResolverOpts`] for one conditional zone:
/// the zone's own upstreams with the global resolution options.
fn build_zone_config(
    zone: &ConditionalZoneConfig,
    settings: &RecursiveSettings,
) -> Result<(ResolverConfig, ResolverOpts)> {
    let name_servers = parse_upstreams_for(&zone.upstreams, settings.outbound_ip_versions)
        .map_err(|e| DaygleError::Config(format!("conditional forwarder '{}': {e}", zone.name)))?;
    let config = ResolverConfig::from_parts(None, vec![], name_servers);
    let opts = resolver_opts(settings);
    Ok((config, opts))
}

/// Translate settings into a Hickory [`ResolverConfig`] + [`ResolverOpts`].
fn build_config(settings: &RecursiveSettings) -> Result<(ResolverConfig, ResolverOpts)> {
    let config = if settings.use_system_config || settings.upstreams.is_empty() {
        info!("using system resolver configuration (resolv.conf)");
        // `ForwardResolver::builder` would load system config, but we need the
        // opts; instead read it here via hickory's system_conf helpers.
        let (cfg, _opts) = hickory_resolver::system_conf::read_system_conf()
            .map_err(|e| DaygleError::Config(format!("cannot read system config: {e}")))?;
        let versions = settings.outbound_ip_versions;
        let allowed: Vec<_> = cfg
            .name_servers()
            .iter()
            .filter(|ns| versions.allows(ns.ip))
            .cloned()
            .collect();
        if allowed.is_empty() {
            // resolv.conf can change under us, so this is not refused at
            // save time: keep resolving rather than fail.
            warn!(
                "no system resolver uses {}, the only IP version Outbound IP Versions allows: using them all",
                versions.label()
            );
            cfg
        } else {
            ResolverConfig::from_parts(cfg.domain().cloned(), cfg.search().to_vec(), allowed)
        }
    } else {
        let name_servers = parse_upstreams_for(&settings.upstreams, settings.outbound_ip_versions)?;
        ResolverConfig::from_parts(None, vec![], name_servers)
    };

    Ok((config, resolver_opts(settings)))
}

/// Shared [`ResolverOpts`] for the default and conditional-zone resolvers.
fn resolver_opts(settings: &RecursiveSettings) -> ResolverOpts {
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(settings.timeout_secs);
    opts.attempts = settings.attempts;
    opts.cache_size = settings.cache_size as u64;
    opts.validate = settings.dnssec_validate;
    opts.positive_min_ttl = Some(Duration::from_secs(settings.min_cache_ttl as u64));
    opts.negative_max_ttl = Some(Duration::from_secs(settings.negative_cache_ttl as u64));
    opts.preserve_intermediates = true;
    opts.try_tcp_on_error = true;
    opts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_upstreams() {
        let ns = parse_upstreams(&["8.8.8.8".to_string(), "1.1.1.1:5353".to_string()]).unwrap();
        assert_eq!(ns.len(), 2);
        assert_eq!(ns[0].ip, "8.8.8.8".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(ns[1].ip, "1.1.1.1".parse::<std::net::IpAddr>().unwrap());
    }

    #[test]
    fn parses_tls_upstream() {
        let ns = parse_upstreams(&["tls://1.1.1.1:853@cloudflare-dns.com".to_string()]).unwrap();
        assert_eq!(ns.len(), 1);
        assert_eq!(ns[0].ip, "1.1.1.1".parse::<std::net::IpAddr>().unwrap());
    }

    /// An A answer for `signed.example.`, marked as the validator leaves it.
    fn answer_with(proof: hickory_proto::dnssec::Proof) -> Result<Lookup> {
        let name = Name::from_ascii("signed.example.").unwrap();
        let mut record = hickory_proto::rr::Record::from_rdata(
            name.clone(),
            300,
            hickory_proto::rr::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1).into()),
        );
        record.proof = proof;
        Ok(Lookup::new_with_deadline(
            Query::query(name, RecordType::A),
            [record],
            Instant::now() + Duration::from_secs(300),
        ))
    }

    #[test]
    fn an_answer_that_failed_validation_is_refused() {
        use hickory_proto::dnssec::Proof;
        let settings = RecursiveSettings {
            dnssec_reject_bogus: true,
            ..RecursiveSettings::default()
        };
        assert!(settings.dnssec_validate);

        let refused = reject_bogus(&settings, false, answer_with(Proof::Bogus)).unwrap_err();
        assert!(matches!(refused, DaygleError::Dnssec(_)), "{refused}");
        assert!(
            refused.to_string().contains("signed.example. A"),
            "{refused}"
        );
        // Signed and valid, unsigned, and not checked all pass.
        for proof in [Proof::Secure, Proof::Insecure, Proof::Indeterminate] {
            assert!(
                reject_bogus(&settings, false, answer_with(proof)).is_ok(),
                "{proof}"
            );
        }
    }

    #[test]
    fn rejecting_can_be_turned_off_and_follows_validation() {
        use hickory_proto::dnssec::Proof;
        // Off unless asked for.
        let lenient = RecursiveSettings::default();
        assert!(!lenient.dnssec_reject_bogus);
        assert!(reject_bogus(&lenient, false, answer_with(Proof::Bogus)).is_ok());
        let unvalidated = RecursiveSettings {
            dnssec_validate: false,
            dnssec_reject_bogus: true,
            ..RecursiveSettings::default()
        };
        assert!(reject_bogus(&unvalidated, false, answer_with(Proof::Bogus)).is_ok());
    }

    #[test]
    fn rejects_bad_upstream() {
        assert!(parse_upstreams(&["not an upstream".to_string()]).is_err());
    }

    #[test]
    fn a_negative_trust_anchor_serves_a_bogus_answer() {
        use hickory_proto::dnssec::Proof;
        let settings = RecursiveSettings {
            dnssec_reject_bogus: true,
            ..RecursiveSettings::default()
        };
        assert!(reject_bogus(&settings, false, answer_with(Proof::Bogus)).is_err());
        let served = reject_bogus(&settings, true, answer_with(Proof::Bogus)).unwrap();
        assert_eq!(served.answers().len(), 1);
    }

    #[test]
    fn negative_trust_anchors_cover_the_names_below_them_until_they_expire() {
        let anchors = vec![
            ("broken.example".to_string(), None),
            ("lapsed.example".to_string(), Some(1_000)),
        ];
        let covers = |name: &str, now| negative_trust_anchor_covers(&anchors, name, now);
        assert!(covers("broken.example", 5_000));
        assert!(covers("www.broken.example", 5_000));
        assert!(!covers("notbroken.example", 5_000), "label-aligned only");
        assert!(!covers("example", 5_000), "not the parent");
        assert!(covers("a.lapsed.example", 999));
        assert!(!covers("a.lapsed.example", 1_000), "expired");
    }

    #[tokio::test]
    async fn the_resolver_reports_names_under_an_active_anchor() {
        let settings = RecursiveSettings {
            upstreams: vec!["192.0.2.1".to_string()],
            negative_trust_anchors: vec![
                daygle_dns_core::config::NegativeTrustAnchor {
                    domain: "Broken.Example.".to_string(),
                    expires: None,
                    reason: String::new(),
                },
                daygle_dns_core::config::NegativeTrustAnchor {
                    domain: "old.example".to_string(),
                    expires: Some("2001-01-01T00:00:00Z".to_string()),
                    reason: String::new(),
                },
            ],
            ..RecursiveSettings::default()
        };
        let resolver =
            RecursiveResolver::build(&settings, Arc::new(Metrics::default()), &[], None).unwrap();
        assert!(resolver.negative_trust_anchor("www.broken.example"));
        assert!(resolver.negative_trust_anchor("broken.example."));
        assert!(
            !resolver.negative_trust_anchor("www.old.example"),
            "expired"
        );
        assert!(!resolver.negative_trust_anchor("example.org"));
    }

    #[tokio::test]
    async fn an_internationalized_anchor_matches_its_punycode_queries() {
        let settings = RecursiveSettings {
            upstreams: vec!["192.0.2.1".to_string()],
            negative_trust_anchors: vec![daygle_dns_core::config::NegativeTrustAnchor {
                domain: "bücher.de".to_string(),
                expires: None,
                reason: String::new(),
            }],
            ..RecursiveSettings::default()
        };
        let resolver =
            RecursiveResolver::build(&settings, Arc::new(Metrics::default()), &[], None).unwrap();
        assert!(resolver.negative_trust_anchor("www.xn--bcher-kva.de"));
        let name = Name::from_ascii("www.xn--bcher-kva.de.").unwrap();
        assert!(resolver.inner.under_negative_trust_anchor(&name));
    }

    #[test]
    fn normalize_zone_formats() {
        assert_eq!(normalize_zone("corp.internal."), "corp.internal");
        assert_eq!(normalize_zone(".CORP.Internal"), "corp.internal");
        assert_eq!(normalize_zone(" example.com "), "example.com");
    }

    #[test]
    fn matches_longest_conditional_suffix() {
        let zones = ["corp.internal", "internal", "example.com"];
        let q = |n: &str| Name::from_utf8(n).unwrap();
        let m = |name: &str| match_conditional_zones_by_name(zones.iter().copied(), &q(name));
        // Exact zone apex matches itself.
        assert_eq!(m("corp.internal."), Some(0));
        // Subdomains match the deepest enclosing zone.
        assert_eq!(m("www.corp.internal."), Some(0));
        assert_eq!(m("a.b.internal."), Some(1));
        // Case-insensitive.
        assert_eq!(m("WWW.CORP.INTERNAL."), Some(0));
        // No match falls through to the default resolver.
        assert_eq!(m("example.org."), None);
        // Label-aligned: "notcorp.internal" is not inside "corp.internal".
        assert_eq!(m("notcorp.internal."), Some(1));
        // The root zone matches everything.
        assert_eq!(
            match_conditional_zones_by_name(
                ["".to_string()].iter().map(String::as_str),
                &q("anything.example.")
            ),
            Some(0)
        );
    }

    /// International names: a query name arrives in punycode, and a zone may
    /// be configured in either form.
    #[test]
    fn matches_international_zones() {
        let zones = [
            routed_zone("xn--bcher-kva.example"),
            routed_zone("m\u{fc}nchen.example."),
        ];
        let m = |name: &str| {
            match_conditional_zones_by_name(
                zones.iter().map(String::as_str),
                &parse_name(name).unwrap(),
            )
        };
        assert_eq!(m("www.xn--bcher-kva.example."), Some(0));
        assert_eq!(m("xn--mnchen-3ya.example."), Some(1));
        assert_eq!(m("xn--other-kva.example."), None);
    }
}
