//! Live configuration reload.
//!
//! Daygle watches its TOML configuration file and applies changes without a
//! restart:
//!
//! - **policy** - the [`PolicyEngine`] is rebuilt and swapped atomically.
//! - **upstreams / recursion** - the [`RecursiveResolver`] is rebuilt when the
//!   `recursive` section changes.
//! - **listeners** - UDP/TCP/DoT/DoH/DoQ listeners are gracefully rebound when
//!   the `server`, `dot`, `doh` or `doq` sections change.
//!
//! Everything is published through [`arc_swap`] containers so the dispatcher
//! and the REST API observe a consistent snapshot per query without locks.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use daygle_dns_authoritative::AuthorityCatalog;
use daygle_dns_core::config::DaygleConfig;
use daygle_dns_core::error::Result;
use daygle_dns_core::{LogStore, Metrics, RateLimiter};
use daygle_dns_policy::{AdvancedBlocking, BlocklistSourceManager, PolicyEngine};
use daygle_dns_recursive::RecursiveResolver;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Mutable runtime state shared by the dispatcher, the REST API and the
/// reload machinery.
pub struct Shared {
    pub catalog: Arc<AuthorityCatalog>,
    pub policy: Arc<ArcSwap<PolicyEngine>>,
    /// Advanced Blocking groups (built from the store, swapped on CRUD).
    pub advanced_blocking: Arc<ArcSwap<AdvancedBlocking>>,
    /// The AI scanner; `None` when `[ai]` was disabled at startup.
    pub ai: Option<Arc<daygle_dns_ml::AiEngine>>,
    /// Persistent query logger; `None` unless `logging.query_log_enabled`.
    pub query_logger: Option<Arc<daygle_dns_core::QueryLogger>>,
    /// SQLite query-log sink feeding the console's Query Logs view; it skips
    /// entries while `logging.query_db_enabled` is off.
    pub query_db_logger: Option<Arc<crate::query_db_log::QueryDbLogger>>,
    pub resolver: Arc<ArcSwapOption<RecursiveResolver>>,
    pub recursive_admission: Arc<crate::dispatcher::RecursiveAdmission>,
    pub config: Arc<ArcSwap<DaygleConfig>>,
    pub rate_limiter: Arc<RateLimiter>,
    /// Recent block-page answers (the page reads them).
    pub block_log: Arc<daygle_dns_core::block_log::BlockLog>,
    /// The block page's web server; `None` in tests.
    pub block_page: Option<Arc<crate::block_page::BlockPageServer>>,
    /// The DHCP server; `None` in tests.
    pub dhcp: Option<Arc<daygle_dns_dhcp::DhcpService>>,
    /// Response policy zones; `None` in tests.
    pub rpz: Option<Arc<daygle_dns_authoritative::rpz::RpzManager>>,
    /// Response rate limiting (`[rrl]`), shared by every listener.
    pub rrl: Arc<daygle_dns_core::rrl::ResponseRateLimiter>,
    pub metrics: Arc<Metrics>,
    pub logs: Arc<LogStore>,
    /// Coalescing session-failure logger for DoT/DoH/DoQ: certificate
    /// lifecycle reports and handshake/connection failures (tagged `tls`,
    /// `https`, `quic` like the query log).
    pub session: Arc<crate::tls_diag::SessionLog>,
    /// Dashboard time-series + top-N tables.
    pub stats: Arc<daygle_dns_core::stats::QueryStats>,
    /// NOTIFY hooks (RFC 1996): outbound sender + inbound handler, built once
    /// at startup and reused verbatim by every listener rebuild so secondary
    /// replication and NOTIFY-triggered refreshes survive live reloads.
    pub notify_hooks: daygle_dns_authoritative::notify::NotifyHooks,
    /// TSIG key ring (RFC 8945) for transfer/update authentication, built
    /// once at startup and reused verbatim by every listener rebuild.
    pub tsig_keys: Arc<daygle_dns_authoritative::tsig::TsigKeyRing>,
    /// Secondary-zone refresher: shared so the XoT trust anchors can be
    /// reloaded without a restart. `None` in tests.
    pub secondary_refresher: Option<Arc<daygle_dns_authoritative::SecondaryRefresher>>,
    /// The local root zone (RFC 8806), handed to every resolver rebuild.
    pub local_root: Arc<daygle_dns_authoritative::LocalRoot>,
    /// Remote logging (syslog); `None` in tests.
    pub syslog: Option<Arc<crate::syslog::SyslogSender>>,
    /// Query export to an HTTP endpoint; `None` in tests.
    pub log_export: Option<Arc<daygle_dns_api::log_export::LogExporter>>,
    /// dnstap events to a collector; `None` in tests.
    pub dnstap: Option<Arc<daygle_dns_api::dnstap::DnstapSender>>,
    /// Held while the configuration is read, changed and published (console
    /// saves and config-file reloads), so two changes landing together
    /// cannot overwrite each other.
    pub config_write: Arc<tokio::sync::Mutex<()>>,
    /// DNS accounts the encrypted listeners recognise (`[accounts]`).
    pub accounts: Arc<daygle_dns_policy::identity::AccountDirectory>,
    /// The Google Safe Browsing lists, one copy for every listener rebuild
    /// and the AI; `None` in tests (each dispatcher then keeps its own).
    pub safe_browsing: Option<Arc<daygle_dns_policy::safe_browsing::SafeBrowsing>>,
}

impl Shared {
    /// Reload the XoT trust anchors from `config`. A file that does not load
    /// is logged and the previous anchors stay in use.
    pub fn apply_xot_ca_certs(&self, config: &DaygleConfig) {
        let Some(refresher) = &self.secondary_refresher else {
            return;
        };
        if let Err(e) = refresher.set_xot_ca_certs(&config.authoritative.xot_ca_certs) {
            warn!(
                error = %e,
                "cannot load the XoT CA certificates; XoT masters keep the previous trust anchors"
            );
        }
    }
}

/// Build a new recursive resolver from `config` (with its networks
/// resolved) and swap it in, re-warming it from the current one's cache. A
/// build that fails is logged and the current resolver stays.
pub fn rebuild_resolver(shared: &Shared, config: &DaygleConfig) {
    // Snapshot the current cache before it is replaced so the new
    // resolver re-warms from it (entries keep their remaining TTLs).
    let snapshot = crate::cache_snapshot_path(&config.authoritative.database);
    if let Some(path) = &snapshot {
        if let Some(old) = shared.resolver.load_full() {
            if let Err(e) = old.persist_cache(path) {
                warn!("cannot snapshot the previous cache: {e}");
            }
        }
    }
    let mut recursive = config.recursive.clone();
    recursive.client_timeout_ms = config.server.client_timeout_ms;
    match RecursiveResolver::build(
        &recursive,
        shared.metrics.clone(),
        &config.authoritative.stub_zones,
        Some(shared.local_root.clone()),
    ) {
        Ok(resolver) => {
            if let Some(path) = &snapshot {
                resolver.load_cache(path);
            }
            shared.resolver.store(Some(Arc::new(resolver)));
            info!("recursive resolver reloaded");
        }
        Err(e) => warn!("recursive resolver reload failed, keeping previous: {e}"),
    }
}

/// Rebuild the resolver whenever the RFC 5011 updates change the trusted
/// root keys, so validation starts from the new ones, and check the local
/// root zone copy against them again.
pub async fn rebuild_on_trust_anchor_change(
    shared: Arc<Shared>,
    manager: Arc<daygle_dns_recursive::trust_anchors::TrustAnchorManager>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = manager.changed() => {}
        }
        shared.local_root.anchors_changed();
        let _write = shared.config_write.lock().await;
        let config = shared.config.load_full().with_networks_resolved();
        if config.recursive.enabled {
            info!("root trust anchors changed; rebuilding the resolver");
            rebuild_resolver(&shared, &config);
        }
    }
}

/// The currently bound DNS listener addresses.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListenerAddrs {
    pub udp: Option<std::net::SocketAddr>,
    pub tcp: Option<std::net::SocketAddr>,
    pub dot: Option<std::net::SocketAddr>,
    pub doh: Option<std::net::SocketAddr>,
    pub doq: Option<std::net::SocketAddr>,
    /// DoH over HTTP/3 (UDP).
    pub doh3: Option<std::net::SocketAddr>,
}

/// Commands sent to the DNS listener supervisor.
pub enum ReloadCommand {
    /// Rebind listeners from the configuration currently stored in `Shared`.
    Rebuild {
        /// Acknowledges completion (used by the synchronous `reload()` API).
        ack: Option<oneshot::Sender<Result<()>>>,
    },
}

/// Apply a freshly parsed configuration to the shared state.
///
/// Returns `true` when the `server`/`dot` listener settings changed and the
/// caller must ask the supervisor to rebind the sockets.
pub fn apply_config(shared: &Shared, new: Arc<DaygleConfig>) -> bool {
    let old = shared.config.load_full();
    // Compare and build from the network names resolved to addresses, so a
    // change to a named network reaches every setting that names it.
    let old_r = old.with_networks_resolved();
    let new_r = new.with_networks_resolved();

    let listeners_changed = old_r.server != new_r.server
        || old_r.dot != new_r.dot
        || old_r.doh != new_r.doh
        || old_r.doq != new_r.doq;

    // Publish the new configuration first so the API token, `/api/config` and
    // the listener supervisor all observe the requested state immediately.
    shared.config.store(Arc::clone(&new));
    daygle_dns_core::schedule::set_time_zone(&new.display.time_zone);
    shared
        .recursive_admission
        .set_limit(new.recursive.max_concurrent_lookups);

    // Policy engine.
    if old_r.policy != new_r.policy {
        match daygle_dns_policy::build_engine(&new_r.policy) {
            Ok(engine) => {
                // Rebuilding the engine must not discard domain sets the
                // source refresher owns (remote sources, and the DoT-scoped
                // listener set): the live engine's are kept.
                daygle_dns_policy::publish_rebuilt(&shared.policy, engine);
                info!("policy engine reloaded");
            }
            Err(e) => warn!("policy reload failed, keeping previous engine: {e}"),
        }
    }

    // Named networks (split horizon resolves them in its index, and the
    // filtering groups' client lists may name them).
    if old.networks != new.networks {
        match shared.catalog.set_networks(new.all_networks()) {
            Ok(()) => info!("networks reloaded"),
            Err(e) => warn!("cannot apply the networks: {e}"),
        }
        let rebuilt = daygle_dns_policy::rebuild_groups(&shared.advanced_blocking, || {
            Ok::<_, daygle_dns_core::error::DaygleError>(
                new.resolve_blocking_groups(shared.catalog.store().list_blocking_groups()?),
            )
        });
        if let Err(e) = rebuilt {
            warn!("cannot rebuild the filtering groups: {e}");
        }
    }

    // AI settings (mode, thresholds, categories, TTLs) apply live, as they
    // do from the console; models and the database load at startup.
    if old.ai != new.ai {
        if let Some(ai) = &shared.ai {
            if ai.apply_settings(&new.ai) {
                warn!("AI model, verifier or database settings changed; restart to load them");
            }
            info!("AI settings reloaded");
        }
    }

    // XoT trust anchors for secondary transfers from TLS masters.
    if old_r.authoritative.xot_ca_certs != new_r.authoritative.xot_ca_certs {
        shared.apply_xot_ca_certs(&new_r);
    }

    // The published catalog zone (consumed catalogs are read live).
    if old.authoritative.catalog_zone != new.authoritative.catalog_zone {
        match shared
            .catalog
            .set_catalog_zone(&new.authoritative.catalog_zone)
        {
            Ok(()) => info!("catalog zone setting reloaded"),
            Err(e) => warn!("cannot publish the catalog zone: {e}"),
        }
    }

    // Recursive resolver / upstreams / stub zones. The resolver owns the stub
    // zones (see StubZoneConfig), so a change to them rebuilds it together
    // with the recursive settings.
    shared
        .local_root
        .set_settings(new.recursive.local_root_in_effect());
    // RFC 5011 updates: a change that turns them on or off republishes the
    // root keys, and the rebuild below (or the anchor watcher) uses them.
    if let Some(manager) = daygle_dns_recursive::trust_anchors::manager() {
        manager.apply(&new_r.recursive);
    }
    // The recursor sizes its per-name-server wait from the Client Timeout
    // when it is built, so a change to it rebuilds it too whenever the
    // recursor runs (recursive mode, or a recursive client policy).
    if old_r.recursive != new_r.recursive
        || old_r.authoritative.stub_zones != new_r.authoritative.stub_zones
        || (new_r.recursive.runs_recursor()
            && old_r.server.client_timeout_ms != new_r.server.client_timeout_ms)
    {
        if new_r.recursive.enabled {
            rebuild_resolver(shared, &new_r);
        } else {
            shared.resolver.store(None);
            info!("recursion disabled by reload");
        }
    }

    // IXFR history and transfer thresholds can be updated without rebuilding
    // the catalog.
    let (old_gates, new_gates) = (&old_r.authoritative, &new_r.authoritative);
    if old_gates.ixfr_journal_depth != new_gates.ixfr_journal_depth
        || old_gates.ixfr_max_records != new_gates.ixfr_max_records
    {
        if let Err(e) = shared
            .catalog
            .update_ixfr_settings(new_gates.ixfr_journal_depth, new_gates.ixfr_max_records)
        {
            warn!(error = %e, "cannot apply IXFR journal settings");
        }
    }

    // Zone-transfer and dynamic-update gates: read per request, so a changed
    // list (or a changed network it names) applies at once.
    if old_gates.axfr_enabled != new_gates.axfr_enabled
        || old_gates.axfr_networks != new_gates.axfr_networks
        || old_gates.allow_dynamic_updates != new_gates.allow_dynamic_updates
        || old_gates.update_networks != new_gates.update_networks
    {
        shared.catalog.update_gate_settings(
            new_gates.axfr_enabled,
            new_gates.axfr_networks.clone(),
            new_gates.allow_dynamic_updates,
            new_gates.update_networks.clone(),
        );
        info!("zone transfer and dynamic update settings reloaded");
    }

    if old.block_page != new.block_page {
        if let Some(page) = &shared.block_page {
            page.apply(&new.block_page);
        }
    }
    if old.dhcp != new.dhcp {
        if let Some(dhcp) = &shared.dhcp {
            dhcp.apply(&new.dhcp);
            info!("DHCP settings reloaded");
        }
    }
    if old.rpz != new.rpz {
        if let Some(rpz) = &shared.rpz {
            rpz.set_zones(&new.rpz);
            info!("response policy zones reloaded");
        }
    }
    if old.rrl != new.rrl || old.networks != new.networks {
        apply_rrl(shared, &new);
    }
    if shared.catalog.update_dnssec_settings(&new.authoritative) {
        match shared.catalog.reload() {
            Ok(()) => info!("zones re-signed after a DNSSEC settings change"),
            Err(e) => warn!(error = %e, "cannot re-sign zones after a DNSSEC settings change"),
        }
    }
    // Rate limiting. The shared limiter holds its own settings snapshot and
    // keeps its buckets, so a reload applies new limits (or disables the
    // limiter) without dropping in-flight window state.
    if old.rate_limit != new.rate_limit {
        shared.rate_limiter.set_settings(&new.rate_limit);
        if new.rate_limit.enabled {
            info!("rate limiting reloaded");
        } else {
            info!("rate limiting disabled by reload");
        }
    }

    listeners_changed
}

/// Spawn the background configuration-file watcher.
///
/// Polls `path` for mtime changes every `interval` and additionally wakes
/// immediately when `notify` fires (the `POST /api/config` endpoint), which
/// reads the file again even when its mtime has not changed.
pub fn spawn_watcher(
    path: Arc<std::path::PathBuf>,
    shared: Arc<Shared>,
    reload_tx: mpsc::Sender<ReloadCommand>,
    notify: Option<Arc<tokio::sync::Notify>>,
    interval: Duration,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_mtime = last_modified(&path);
        // The TLS files of the enabled encrypted listeners, as the initial
        // bind left them (the watcher starts after that bind).
        let mut last_tls = tls_file_signature(&shared.config.load_full());
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The stored settings could not be read: the reload is still to do.
        let mut unfinished = false;

        loop {
            let requested = tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => false,
                _ = notified(notify.as_deref()) => true,
            };

            // A certificate renewed in place (certbot, acme.sh, or a
            // deployment tool writing the configured paths) changes here
            // without any configuration change: rebind so the running
            // listeners present the new pair instead of the old one until
            // the next restart.
            //
            // The new files are checked first. A rebind stops every listener,
            // plain DNS included, and a pair that does not load (a key that
            // does not match, a half-written file, a missing half) would fail
            // the restore of the previous listeners too, since those read the
            // same paths: DNS would stay down until the files changed again.
            // A pair that does not load is reported and the running
            // listeners keep the material they have; the next change to the
            // files is checked again.
            let config = shared.config.load_full();
            let tls = tls_file_signature(&config);
            if tls != last_tls {
                last_tls = tls;
                match tls_files_usable(&config) {
                    Ok(()) => {
                        info!("certificate files changed; rebinding the encrypted listeners");
                        shared.logs.info(
                            "tls",
                            "certificate files changed on disk: reloading the DoT/DoH/DoQ listeners",
                        );
                        if reload_tx
                            .send(ReloadCommand::Rebuild { ack: None })
                            .await
                            .is_err()
                        {
                            warn!("DNS supervisor is gone; cannot apply the certificate change");
                        }
                    }
                    Err(e) => {
                        warn!(
                            error = %e,
                            "certificate files changed but do not load; keeping the listeners as they are"
                        );
                        shared.logs.warn(
                            "tls",
                            format!(
                                "certificate files changed on disk but do not load ({e}); the \
                                 listeners keep the previous certificate until the files are fixed"
                            ),
                        );
                    }
                }
            }

            let mtime = last_modified(&path);
            if mtime == last_mtime && !requested && !unfinished {
                continue;
            }
            last_mtime = mtime;

            // Serialized with console saves: the overlay read below and the
            // publish must not interleave with one.
            let _config_write = shared.config_write.lock().await;
            let new = match DaygleConfig::load(path.as_ref()) {
                Ok(mut cfg) => {
                    // The database overlay owns the console-managed runtime
                    // settings: re-apply it so an external file edit cannot
                    // silently revert GUI-made changes. Without it the file
                    // alone would do just that, so a failed read is retried.
                    let overlay = shared
                        .catalog
                        .store()
                        .get_runtime_settings::<daygle_dns_core::config::RuntimeSettings>();
                    match overlay {
                        Ok(Some(overlay)) => {
                            unfinished = false;
                            overlay.apply_to(&mut cfg);
                            if let Err(e) = cfg.validate() {
                                warn!(
                                    "config reload produced an invalid configuration, keeping previous: {e}"
                                );
                                continue;
                            }
                        }
                        Ok(None) => unfinished = false,
                        Err(e) => {
                            if !unfinished {
                                warn!(
                                    "config reload cannot read the stored settings, keeping previous configuration and retrying: {e}"
                                );
                            }
                            unfinished = true;
                            continue;
                        }
                    }
                    cfg
                }
                Err(e) => {
                    warn!("config reload failed, keeping previous configuration: {e}");
                    continue;
                }
            };

            let changed = apply_config(&shared, Arc::new(new));
            // The new configuration may name other certificate files.
            last_tls = tls_file_signature(&shared.config.load_full());
            if changed
                && reload_tx
                    .send(ReloadCommand::Rebuild { ack: None })
                    .await
                    .is_err()
            {
                warn!("DNS supervisor is gone; cannot apply listener changes");
            }
        }
    })
}

/// A future that completes when `notify` fires, or never when it is `None`.
async fn notified(notify: Option<&tokio::sync::Notify>) {
    match notify {
        Some(n) => {
            n.notified().await;
        }
        None => std::future::pending::<()>().await,
    }
}

fn last_modified(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Size and modification time of each enabled encrypted listener's
/// certificate and key, keyed by path. The watcher rebinds when this changes,
/// which is how an in-place certificate renewal reaches DoT, DoH and DoQ.
type TlsFileStamp = (u64, Option<std::time::SystemTime>);
type TlsFileSignature = Vec<(String, Option<TlsFileStamp>)>;

/// The certificate and key files the enabled encrypted listeners read, with
/// whether each may generate a self-signed pair. A listener that names a
/// stored certificate (`certificate`) is left out: that pair is written
/// out from the database at bind time, so its configured paths are not
/// what it serves, and changing a stored certificate rebinds by itself.
fn tls_files(config: &DaygleConfig) -> Vec<(&str, &str, bool)> {
    [
        (
            config.dot.enabled,
            &config.dot.certificate,
            &config.dot.cert_path,
            &config.dot.key_path,
            config.dot.self_signed,
        ),
        (
            config.doh.enabled,
            &config.doh.certificate,
            &config.doh.cert_path,
            &config.doh.key_path,
            config.doh.self_signed,
        ),
        (
            config.doq.enabled,
            &config.doq.certificate,
            &config.doq.cert_path,
            &config.doq.key_path,
            config.doq.self_signed,
        ),
    ]
    .into_iter()
    .filter(|(enabled, certificate, ..)| *enabled && certificate.trim().is_empty())
    .map(|(_, _, cert, key, self_signed)| (cert.as_str(), key.as_str(), self_signed))
    .collect()
}

/// Whether a rebind would load every enabled listener's certificate and key:
/// both files present and a matching pair, or both absent where a
/// self-signed pair will be generated.
fn tls_files_usable(config: &DaygleConfig) -> std::result::Result<(), String> {
    for (cert, key, self_signed) in tls_files(config) {
        let present = (Path::new(cert).exists(), Path::new(key).exists());
        match present {
            (false, false) if self_signed => continue,
            (true, true) => {
                daygle_dns_dot::load_tls_config(cert, key, daygle_dns_dot::DOT_ALPN)
                    .map_err(|e| format!("'{cert}' / '{key}': {e}"))?;
            }
            (false, _) => return Err(format!("certificate '{cert}' is missing")),
            (true, false) => return Err(format!("key '{key}' is missing")),
        }
    }
    Ok(())
}

fn tls_file_signature(config: &DaygleConfig) -> TlsFileSignature {
    let mut files = Vec::new();
    for (cert_path, key_path, _) in tls_files(config) {
        for path in [cert_path, key_path] {
            let stamp = std::fs::metadata(path)
                .ok()
                .map(|meta| (meta.len(), meta.modified().ok()));
            files.push((path.to_string(), stamp));
        }
    }
    files
}

/// Spawn the remote blocklist source refresher.
///
/// Wakes when the next source is due (or a failed one is to be retried, see
/// [`BlocklistSourceManager::next_refresh_in`]) and swaps the merged remote
/// blocklist into the shared policy engine without touching the static
/// (config + files) blocklist.
///
/// Returns the [`BlocklistSourceManager`] so the API can expose source status
/// and trigger manual refreshes.
pub fn spawn_blocklist_refresh(
    shared: Arc<Shared>,
    sources: Vec<daygle_dns_core::config::BlocklistSourceConfig>,
    group_lists: Arc<daygle_dns_policy::GroupBlocklists>,
    shutdown: CancellationToken,
) -> Option<Arc<BlocklistSourceManager>> {
    let manager = match BlocklistSourceManager::new(sources, group_lists) {
        Ok(m) => m,
        Err(e) => {
            warn!("blocklist sources disabled: {e}");
            return None;
        }
    };

    // The loop runs even with an empty source list (sleeping 24 h, doing
    // nothing), so sources added later at runtime - a fresh install that
    // gains its first source through the console - are still auto-refreshed
    // on their own schedule without a restart.
    let manager = Arc::new(manager);
    let refresh_manager = Arc::clone(&manager);
    tokio::spawn(async move {
        loop {
            // First cycle runs immediately (fetch on startup). Afterwards the
            // loop sleeps until the next source is due - or a failed one is
            // retried - but wakes immediately when the console replaces the
            // source list, so a changed schedule applies at once.
            // The notify future is armed before the snapshot so a change
            // landing anywhere in the cycle is either seen by the snapshot
            // or completes this future.
            let changed = refresh_manager.changed_notify().notified();
            let expected = refresh_manager.sources();
            match refresh_manager.refresh_due().await {
                Ok(list) => {
                    // Publish both source-owned sets together, and only when
                    // they differ from the live ones. A DoT-scoped set that
                    // is gone (its last source removed or disabled) clears
                    // the engine's: before, it kept blocking until restart.
                    let domains = list.len();
                    let dot = refresh_manager.dot_blocklist();
                    let dot_domains = dot.as_ref().map_or(0, |d| d.len());
                    if daygle_dns_policy::publish_source_lists(&shared.policy, Some(list), dot) {
                        info!(domains, dot_domains, "remote blocklists refreshed");
                    }
                }
                Err(e) => warn!("blocklist refresh failed: {e}"),
            }
            // The source list changed while the cycle was running (e.g. a
            // console save): loop again right away instead of resting.
            // `take_change` is the sticky flag set by `set_sources`, which
            // catches changes whose `Notify` wake was consumed before the
            // select below re-armed it (rapid back-to-back edits).
            if refresh_manager.sources() != expected || refresh_manager.take_change() {
                continue;
            }
            let period = refresh_manager.next_refresh_in();
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = changed => {}
                _ = tokio::time::sleep(period) => {}
            }
        }
    });
    Some(manager)
}

/// Apply `config.rrl` to the shared response rate limiter.
pub fn apply_rrl(shared: &Shared, config: &DaygleConfig) {
    // Exemptions name networks; an unknown name was rejected when saved.
    let exempt = config
        .resolve_networks(&config.rrl.exempt)
        .unwrap_or_default();
    shared.rrl.set_settings(&config.rrl, exempt);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> DaygleConfig {
        let mut cfg = DaygleConfig::default();
        cfg.recursive.enabled = false;
        cfg.authoritative.database = ":memory:".to_string();
        cfg
    }

    fn shared(cfg: DaygleConfig) -> Shared {
        let store = daygle_dns_authoritative::ZoneStore::open(":memory:").unwrap();
        let catalog = Arc::new(AuthorityCatalog::new(store, cfg.authoritative.clone()).unwrap());
        Shared {
            catalog,
            policy: Arc::new(ArcSwap::from_pointee(PolicyEngine::new(false))),
            advanced_blocking: Arc::new(ArcSwap::from_pointee(AdvancedBlocking::default())),
            ai: None,
            query_logger: None,
            query_db_logger: None,
            resolver: Arc::new(ArcSwapOption::empty()),
            recursive_admission: Arc::new(crate::dispatcher::RecursiveAdmission::new(
                cfg.recursive.max_concurrent_lookups,
            )),
            config: Arc::new(ArcSwap::from(Arc::new(cfg))),
            rate_limiter: Arc::new(RateLimiter::default()),
            rrl: Arc::default(),
            rpz: None,
            block_log: Arc::default(),
            block_page: None,
            dhcp: None,
            metrics: Arc::new(Metrics::default()),
            logs: Arc::new(LogStore::new(16)),
            session: Arc::new(crate::tls_diag::SessionLog::new(Arc::new(LogStore::new(
                16,
            )))),
            stats: Arc::new(daygle_dns_core::stats::QueryStats::new()),
            notify_hooks: Default::default(),
            tsig_keys: Arc::new(Default::default()),
            secondary_refresher: None,
            local_root: Arc::new(daygle_dns_authoritative::LocalRoot::new(
                Default::default(),
                None,
            )),
            syslog: None,
            log_export: None,
            dnstap: None,
            config_write: Arc::default(),
            accounts: Arc::default(),
            safe_browsing: None,
        }
    }

    #[test]
    fn detects_listener_changes() {
        let s = shared(base());
        let mut next = base();
        next.server.port = 5353;
        assert!(apply_config(&s, Arc::new(next)));
        assert_eq!(s.config.load_full().server.port, 5353);
    }

    #[test]
    fn policy_only_change_does_not_rebind() {
        let s = shared(base());
        let mut next = base();
        next.policy.blocklist = vec!["ads.example".to_string()];
        assert!(!apply_config(&s, Arc::new(next)));
        assert_eq!(
            s.config.load_full().policy.blocklist,
            vec!["ads.example".to_string()]
        );
    }

    /// A filtering group that names a network follows that network's
    /// addresses when the configuration is reloaded (not only when the
    /// network is edited through the console).
    #[test]
    fn network_changes_reach_filtering_groups() {
        use daygle_dns_core::blocking::BlockingGroup;
        use daygle_dns_core::config::NamedNetwork;
        let network = |cidr: &str| NamedNetwork {
            name: "Kids".to_string(),
            cidrs: vec![cidr.to_string()],
            description: String::new(),
        };
        let mut cfg = base();
        cfg.networks = vec![network("10.1.0.0/16")];
        let s = shared(cfg.clone());
        let group = BlockingGroup {
            clients: vec!["Kids".to_string()],
            block: vec!["games.test".to_string()],
            ..s.catalog
                .store()
                .upsert_blocking_group(&daygle_dns_core::blocking::BlockingGroupInput {
                    id: None,
                    name: "kids".to_string(),
                    enabled: true,
                    clients: vec![],
                    allow: vec![],
                    block: vec![],
                    allow_regex: vec![],
                    block_regex: vec![],
                    blocklists: vec![],
                    response: Default::default(),
                    ai_mode: None,
                    safe_search: false,
                    youtube_restricted: false,
                    schedule: vec![],
                    blocked_services: vec![],
                    blocked_categories: vec![],
                    blocked_security: vec![],
                    blocked_tlds: vec![],
                    block_local_addresses: false,
                    limit_payloads: false,
                    sections: None,
                })
                .unwrap()
        };
        s.catalog
            .store()
            .upsert_blocking_group(&group.to_input())
            .unwrap();
        let blocked = |ip: &str| {
            s.advanced_blocking
                .load()
                .evaluate(ip.parse().unwrap(), "games.test", None)
                .is_some()
        };
        let mut next = cfg.clone();
        next.networks = vec![network("10.2.0.0/16")];
        apply_config(&s, Arc::new(next));
        assert!(blocked("10.2.0.5"));
        assert!(!blocked("10.1.0.5"));
    }

    #[test]
    fn identical_config_is_a_noop() {
        let s = shared(base());
        assert!(!apply_config(&s, Arc::new(base())));
    }

    /// The watcher rebinds when this signature changes, which is how an
    /// in-place certificate renewal reaches the encrypted listeners.
    #[test]
    fn certificate_signature_follows_the_enabled_listeners() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("a.crt");
        let key = dir.path().join("a.key");
        std::fs::write(&cert, b"one").unwrap();
        std::fs::write(&key, b"two").unwrap();

        let mut config = base();
        // No encrypted listener enabled: nothing is watched.
        assert!(tls_file_signature(&config).is_empty());

        config.dot.enabled = true;
        config.dot.cert_path = cert.to_string_lossy().into_owned();
        config.dot.key_path = key.to_string_lossy().into_owned();
        let before = tls_file_signature(&config);
        assert_eq!(before.len(), 2);
        assert!(before.iter().any(|(path, _)| path == &config.dot.cert_path));
        assert_eq!(
            before,
            tls_file_signature(&config),
            "stable while the files are"
        );

        // A renewal rewrites the certificate: the signature must change so
        // the listeners are rebound onto the new pair.
        std::fs::write(&cert, b"renewed certificate, a little longer").unwrap();
        assert_ne!(before, tls_file_signature(&config));

        config.dot.enabled = false;
        assert!(tls_file_signature(&config).is_empty());
    }

    /// A rebind is only asked for when the new files would load: a pair
    /// that does not would take every listener down, plain DNS included.
    #[test]
    fn certificate_files_are_checked_before_a_rebind() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        daygle_dns_dot::generate_self_signed(&path("a.crt"), &path("a.key"), "a.test").unwrap();
        daygle_dns_dot::generate_self_signed(&path("b.crt"), &path("b.key"), "b.test").unwrap();

        let mut config = base();
        config.dot.enabled = true;
        config.dot.self_signed = true;
        config.dot.cert_path = path("a.crt");
        config.dot.key_path = path("a.key");
        assert_eq!(tls_files_usable(&config), Ok(()));

        // Another certificate's key: the pair does not match.
        config.dot.key_path = path("b.key");
        assert!(tls_files_usable(&config).is_err());

        // Half a pair is never usable, even with self-signed generation on.
        config.dot.key_path = path("missing.key");
        assert!(tls_files_usable(&config).is_err());

        // Both halves missing: a self-signed pair will be generated...
        config.dot.cert_path = path("missing.crt");
        assert_eq!(tls_files_usable(&config), Ok(()));
        // ...but not without self-signed generation.
        config.dot.self_signed = false;
        assert!(tls_files_usable(&config).is_err());

        // A listener serving a stored certificate is neither watched nor
        // checked: its configured paths are not what it serves.
        config.dot.certificate = "stored".to_string();
        assert_eq!(tls_files_usable(&config), Ok(()));
        assert!(tls_file_signature(&config).is_empty());
    }
}
