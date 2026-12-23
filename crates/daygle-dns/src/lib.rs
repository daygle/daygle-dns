//! # daygle_dns
//!
//! Library surface of the Daygle DNS server binary: the combined
//! [`DnsDispatcher`] and a [`bind`] helper that wires every subsystem into a
//! runnable server. The `daygle-dns` binary is a thin CLI wrapper around this.

mod block_page;
pub mod cookies;
pub mod dispatcher;
mod doh;
mod doq;
mod dot;
mod h3_padding;
pub mod ha_check;
mod minimal_any;
mod net;
pub mod proxy_protocol;
pub mod query_db_log;
pub mod reload;
mod response_filter;
pub mod rrl;
pub mod syslog;
pub mod tls_diag;
#[cfg(target_os = "linux")]
mod udp;
pub mod web;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use daygle_dns_api::{router, AppState};
use daygle_dns_authoritative::AuthorityCatalog;
use daygle_dns_core::config::DaygleConfig;
use daygle_dns_core::error::{DaygleError, Result};
use daygle_dns_core::{LogLevel, LogStore, Metrics, RateLimiter};
use daygle_dns_policy::BlocklistSourceManager;
use daygle_dns_recursive::RecursiveResolver;
use dispatcher::DnsDispatcher;
use hickory_server::server::Server;
use reload::{
    apply_config, spawn_blocklist_refresh, spawn_watcher, ListenerAddrs, ReloadCommand, Shared,
};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// The `tracing` filter for `logging.level`. Hickory's server logs two
/// `info` lines for every query it answers (the client address and the
/// name asked), which would flood the system journal and record queries
/// even with the query log off; they are kept to warnings unless the
/// filter names `hickory_server` itself.
pub fn tracing_filter(level: &str) -> String {
    let level = level.trim();
    if level.contains("hickory_server") {
        return level.to_string();
    }
    let quiet = match level.to_ascii_lowercase().as_str() {
        "error" => "error",
        "off" => "off",
        _ => "warn",
    };
    if level.is_empty() {
        format!("info,hickory_server::server={quiet}")
    } else {
        format!("{level},hickory_server::server={quiet}")
    }
}

use tracing::{info, warn};

pub use dispatcher::DnsDispatcher as CombinedHandler;

/// A fully-bound Daygle server, ready to run.
pub struct BoundServer {
    /// The initially bound plaintext UDP address, if UDP is enabled.
    pub udp_addr: Option<std::net::SocketAddr>,
    /// The initially bound plaintext TCP address, if TCP is enabled.
    pub tcp_addr: Option<std::net::SocketAddr>,
    /// The initially bound DNS-over-TLS address, if DoT is enabled.
    pub dot_addr: Option<std::net::SocketAddr>,
    /// The initially bound DNS-over-HTTPS address, if DoH is enabled.
    pub doh_addr: Option<std::net::SocketAddr>,
    /// The initially bound DNS-over-QUIC address, if DoQ is enabled.
    pub doq_addr: Option<std::net::SocketAddr>,
    /// The initially bound DoH over HTTP/3 (UDP) address, if enabled.
    pub doh3_addr: Option<std::net::SocketAddr>,
    /// The REST API + GUI address as bound at startup: the HTTP listener,
    /// or HTTPS when HTTP is off (see [`BoundServer::web_addrs`]).
    pub api_addr: std::net::SocketAddr,
    /// Shared runtime metrics.
    pub metrics: Arc<Metrics>,
    /// In-memory log ring buffer.
    pub logs: Arc<LogStore>,
    /// The authoritative zone catalog.
    pub catalog: Arc<AuthorityCatalog>,
    /// The recursive resolver as built at startup (superseded on reload; see
    /// [`BoundServer::reload`]).
    pub resolver: Option<Arc<RecursiveResolver>>,
    /// Remote blocklist source manager (fetches and status; `None` when no
    /// sources are configured).
    pub blocklist_sources: Option<Arc<BlocklistSourceManager>>,

    shared: Arc<Shared>,
    addrs: Arc<ArcSwap<ListenerAddrs>>,
    shutdown: CancellationToken,
    query_writer: tokio::task::JoinHandle<()>,
    dns_task: Option<tokio::task::JoinHandle<Result<()>>>,
    web: Arc<web::WebServer>,
    reload_task: Option<tokio::task::JoinHandle<()>>,
    reload_tx: mpsc::Sender<ReloadCommand>,
    config_path: Option<PathBuf>,
    ha: Arc<daygle_dns_api::ha::HaRuntime>,
}

impl BoundServer {
    /// Tests: say whether this node holds the HA floating address (`None`:
    /// look at the interfaces again).
    #[doc(hidden)]
    pub fn set_holds_virtual_address(&self, holds: Option<bool>) {
        *self.ha.holds_override.lock() = holds;
    }

    /// Clone the cancellation token used to shut every subsystem down.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Where the web console is listening now (reflecting Settings changes).
    pub async fn web_addrs(&self) -> web::WebAddrs {
        self.web.addrs().await
    }

    /// The currently bound DNS listener addresses (reflecting any reloads).
    pub fn addrs(&self) -> ListenerAddrs {
        *self.addrs.load_full()
    }

    /// Re-read the configuration file and apply policy/upstream/listener
    /// changes immediately, without waiting for the poll interval.
    ///
    /// Awaits completion of any listener rebinding before returning.
    pub async fn reload(&self) -> Result<()> {
        let Some(path) = self.config_path.clone() else {
            return Err(DaygleError::Config(
                "live reload is unavailable: no config file path".to_string(),
            ));
        };
        // Serialized with console saves, which also read-modify-write it.
        let config_write = self.shared.config_write.clone();
        let _config_write = config_write.lock().await;
        let mut new = DaygleConfig::load(&path)?;
        // The DB overlay owns the console-managed runtime settings: re-apply
        // it so a file edit cannot silently revert GUI-made changes.
        if let Ok(Some(overlay)) =
            self.shared
                .catalog
                .store()
                .get_runtime_settings::<daygle_dns_core::config::RuntimeSettings>()
        {
            overlay.apply_to(&mut new);
            new.validate()?;
        }
        let changed = apply_config(&self.shared, Arc::new(new));

        if changed {
            let (ack_tx, ack_rx) = oneshot::channel();
            self.reload_tx
                .send(ReloadCommand::Rebuild { ack: Some(ack_tx) })
                .await
                .map_err(|_| DaygleError::Internal("DNS supervisor is gone".to_string()))?;
            ack_rx.await.map_err(|_| {
                DaygleError::Internal("DNS supervisor did not ack reload".to_string())
            })??;
        }
        Ok(())
    }

    /// Stop every subsystem and wait for the DNS listeners to finish, so the
    /// database is released before this returns (a restart can then replace
    /// it).
    pub async fn stop(mut self) -> Result<()> {
        self.shutdown.cancel();
        if let Some(task) = self.reload_task.take() {
            task.abort();
        }
        self.finish().await
    }

    /// Write the forward-cache snapshot for the next startup (when
    /// `recursive.persist_cache` is on; see [`cache_snapshot_path`]).
    /// Called on every shutdown path; failures are logged and continue:
    /// the snapshot is an optimization, never a requirement.
    fn persist_cache_snapshot(&self) {
        let config = self.shared.config.load_full();
        let Some(path) = cache_snapshot_path(&config.authoritative.database) else {
            return;
        };
        let Some(resolver) = self.shared.resolver.load_full() else {
            return;
        };
        match resolver.persist_cache(&path) {
            Ok(0) => {}
            Ok(entries) => info!(
                path = %path.display(),
                entries,
                "cache snapshot written"
            ),
            Err(e) => warn!("{e}"),
        }
    }

    /// Run until the server is shut down (or a listener fails fatally).
    pub async fn run(mut self) -> Result<()> {
        self.finish().await
    }

    async fn finish(&mut self) -> Result<()> {
        let dns = match self.dns_task.take() {
            Some(task) => match task.await {
                Ok(result) => result,
                Err(e) => Err(DaygleError::Internal(format!(
                    "DNS supervisor panicked: {e}"
                ))),
            },
            None => Ok(()),
        };

        // Shut down the remaining background tasks now that DNS has stopped.
        self.shutdown.cancel();
        if let Some(task) = self.reload_task.take() {
            task.abort();
        }
        if let Err(e) = (&mut self.query_writer).await {
            warn!("query log writer stopped unexpectedly: {e}");
        }
        self.persist_cache_snapshot();

        dns
    }
}

/// Build every subsystem and bind the DNS + API listeners.
///
/// A port of `0` in the configuration selects an ephemeral port; the actual
/// bound address is reported back through [`BoundServer`].
pub async fn bind(config: Arc<DaygleConfig>) -> Result<BoundServer> {
    bind_with(config, None).await
}

/// Like [`bind`], but also watches `config_path` for changes and applies them
/// live when `server.reload_enabled` is set.
pub async fn bind_with(
    config: Arc<DaygleConfig>,
    config_path: Option<PathBuf>,
) -> Result<BoundServer> {
    let metrics = Arc::new(Metrics::default());
    let logs = Arc::new(LogStore::new(config.logging.ring_buffer));
    let stats = Arc::new(daygle_dns_core::stats::QueryStats::new());
    let started_at = std::time::Instant::now();
    let shutdown = CancellationToken::new();
    warn_if_no_host_resolver(&logs);

    // A restore staged from the console or `daygle-dns restore` replaces
    // the database before it is opened.
    let restored = match daygle_dns_authoritative::backup::apply_pending_restore(
        &config.authoritative.database,
    ) {
        Ok(aside) => aside,
        Err(e) => {
            warn!("{e}");
            logs.push(daygle_dns_core::LogLevel::Error, "backup", e.to_string());
            None
        }
    };

    // Authoritative.
    let store = daygle_dns_authoritative::ZoneStore::open(&config.authoritative.database)?;
    if let Err(e) = daygle_dns_api::use_kept_key(&store) {
        warn!("versions of settings will not outlive a restart: {e}");
    }

    // DB-backed runtime settings: the TOML file supplies bootstrap values
    // (listeners, addresses, ports, paths); everything the console edits
    // lives in the database and wins over the file on every boot. On first
    // boot (nothing stored yet) the file's values are seeded into the DB so
    // file-based installs transition seamlessly.
    //
    // This must come before anything is built from the config: the
    // resolver, policy engine, client groups and catalog below would
    // otherwise start with the file's values while the console showed the
    // saved ones, until the next save rebuilt them.
    let mut config = Arc::unwrap_or_clone(config);
    let overlay = store.get_runtime_settings::<daygle_dns_core::config::RuntimeSettings>()?;
    // Stored settings from before networks were shared hold none yet.
    let adopt_split_horizon_networks = overlay.as_ref().is_none_or(|o| o.networks.is_none());
    match overlay {
        Some(overlay) => {
            // No `validate()` here: `bind` accepts pre-validated configs and
            // test setups legitimately keep ephemeral port 0. The overlay was
            // validated when it was captured (console saves run validate).
            overlay.apply_to(&mut config);
            // The trusted PROXY-protocol load balancers decide who may name
            // a client, so a stored entry that no longer means a network is
            // reported rather than dropped without a word (the listeners
            // skip it).
            let resolved = config.with_networks_resolved();
            for entry in &resolved.server.proxy_protocol {
                if daygle_dns_core::config::parse_network(entry).is_none() {
                    let msg = format!(
                        "server.proxy_protocol: '{entry}' is not a network or address; ignored"
                    );
                    warn!("{msg}");
                    logs.push(daygle_dns_core::LogLevel::Error, "config", msg);
                }
            }
        }
        None => {
            store.put_runtime_settings(&daygle_dns_core::config::RuntimeSettings::capture(
                &config,
            ))?;
            logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                "runtime settings seeded into the database from the config file".to_string(),
            );
        }
    }
    if adopt_split_horizon_networks && config.networks.is_empty() {
        adopt_legacy_networks(&store, &mut config, &logs)?;
    }
    let config = Arc::new(config);

    // Runtime components take the network names resolved to addresses; the
    // stored config keeps the names.
    let resolved = config.with_networks_resolved();
    let catalog = Arc::new(AuthorityCatalog::new(
        store.clone(),
        resolved.authoritative.clone(),
    )?);
    catalog.reload()?;
    import_zone_files(&catalog, &config, &logs)?;

    catalog.set_networks(config.all_networks())?;
    // Valid settings that cannot all take effect together: say so now, not
    // only when a client's update is refused.
    for warning in config.warnings() {
        logs.warn("config", warning);
    }
    // GSS-TSIG needs the system GSS-API library and a readable keytab:
    // say now if it cannot work, not at the first client's TKEY.
    if !config.authoritative.gss_tsig_keytab.trim().is_empty() {
        match catalog.gss_tsig().check(&config.authoritative) {
            Ok(()) => logs.info("dns", "GSS-TSIG dynamic updates are ready".to_string()),
            Err(e) => logs.warn("dns", format!("GSS-TSIG dynamic updates cannot work: {e}")),
        }
        let mismatches =
            daygle_dns_authoritative::gss_tsig::primary_mismatches(&config.authoritative, |zone| {
                store
                    .find_zone_by_name(zone)
                    .ok()
                    .flatten()
                    .map(|z| z.primary_ns)
            });
        for (zone, primary) in mismatches {
            logs.warn(
                "dns",
                format!(
                    "GSS-TSIG updates to {zone} will fail: clients ask for a ticket to DNS/{} \
                     (the zone's SOA primary), but gss_tsig_principal is {}",
                    primary.trim_end_matches('.'),
                    config.authoritative.gss_tsig_principal.trim()
                ),
            );
        }
    }
    // Shared, atomically-swappable runtime config.
    let config_swap = Arc::new(ArcSwap::from(config.clone()));

    // Console accounts live in the database (the GUI manages them at
    // runtime). `[[api.users]]` entries in the config file are a seed source:
    // they are imported on startup unless the same username already exists in
    // the database, so config-managed accounts keep working while DB-created
    // accounts survive config rewrites.
    {
        let mut seeded = 0usize;
        for user in &config.api.users {
            if store.get_console_user(&user.username)?.is_none() {
                store.create_console_user(
                    &user.username,
                    &daygle_dns_authoritative::ConsoleUserInput {
                        password_hash: user.password_hash.clone(),
                        role: user.role,
                        enabled: true,
                        first_name: String::new(),
                        last_name: String::new(),
                        email: String::new(),
                    },
                )?;
                seeded += 1;
            }
        }
        if seeded > 0 {
            logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                format!("imported {seeded} console account(s) from the config file"),
            );
        }
    }

    // DNSSEC maintenance: renews RRSIGs before they expire and rolls keys
    // on schedule, so signed zones never go bogus. It follows the catalog's
    // live settings (idle while signing is off), so a console change to
    // signing or its timing applies without a restart.
    {
        let maintenance =
            daygle_dns_authoritative::DnssecMaintenance::live(store.clone(), catalog.clone());
        tokio::spawn({
            let shutdown = shutdown.clone();
            async move {
                maintenance.run_forever(shutdown).await;
            }
        });
    }

    // Secondary zone refreshers (AXFR/IXFR from configured masters). The
    // refresher is shared with the NOTIFY listener so inbound NOTIFYs can
    // trigger immediate refreshes (RFC 1996).
    let refresher = {
        let client = daygle_dns_authoritative::XfrClient::default();
        if let Err(e) = client.set_xot_ca_certs(&config.authoritative.xot_ca_certs) {
            warn!(
                error = %e,
                "cannot load the XoT CA certificates; XoT masters trust the public roots only"
            );
        }
        let refresher = Arc::new(daygle_dns_authoritative::SecondaryRefresher::new(
            store.clone(),
            catalog.clone(),
            config.authoritative.secondary_zones.clone(),
            client,
        ));
        tokio::spawn({
            let refresher = refresher.clone();
            let shutdown = shutdown.clone();
            async move {
                refresher.run_forever(shutdown).await;
            }
        });
        Some(refresher)
    };

    // Health checks on failover records.
    let health = Arc::new(daygle_dns_authoritative::HealthMonitor::new(
        catalog.clone(),
    ));
    tokio::spawn(health.clone().run_forever(shutdown.clone()));

    // Consumed catalog zones (RFC 9432): their member zones become
    // secondary zones, refreshed by the refresher above.
    let catalog_consumer = refresher.clone().map(|refresher| {
        let consumer = Arc::new(daygle_dns_authoritative::CatalogConsumer::new(
            store.clone(),
            catalog.clone(),
            refresher,
            daygle_dns_authoritative::XfrClient::default(),
            config_swap.clone(),
        ));
        tokio::spawn({
            let consumer = consumer.clone();
            let shutdown = shutdown.clone();
            async move { consumer.run_forever(shutdown).await }
        });
        consumer
    });

    // Outbound NOTIFY: sent to secondaries when a primary zone changes.
    let notify_sender = if config.authoritative.notify_enabled {
        match daygle_dns_authoritative::NotifySender::new(&config.authoritative.notify_targets) {
            Ok(sender) => Some(Arc::new(sender)),
            Err(e) => {
                warn!(error = %e, "disabling outbound NOTIFY");
                None
            }
        }
    } else {
        None
    };

    // Inbound NOTIFY: masters trigger an immediate secondary-zone refresh.
    // Handled on the regular DNS listeners (OpCode::Notify interception), so
    // no extra socket is bound.
    let notify_inbound = match (
        config.authoritative.notify_listen_enabled,
        refresher.clone(),
    ) {
        (true, Some(refresher)) => {
            let inbound = daygle_dns_authoritative::notify::NotifyInbound::new(
                config.authoritative.secondary_zones.clone(),
                refresher,
            );
            Some(Arc::new(match &catalog_consumer {
                Some(consumer) => inbound.with_catalogs(consumer.clone()),
                None => inbound,
            }))
        }
        (true, None) => {
            warn!(
                "notify_listen_enabled is set but no secondary zones are configured; \
                 inbound NOTIFY disabled"
            );
            None
        }
        _ => None,
    };
    // The published catalog zone: NOTIFY its secondaries when its member
    // list changes (the catalog's name is read live, as it can change).
    if let Some(sender) = notify_sender.clone() {
        let changed = catalog.catalog_zone_changed();
        let catalog = catalog.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = changed.notified() => {}
                }
                let name = catalog.settings().catalog_zone.clone();
                if !name.is_empty() {
                    sender.notify_zone(&name).await;
                }
            }
        });
    }
    // Primary zones: NOTIFY their secondaries whenever a zone is served
    // with a new serial, whatever changed it (console, import, dynamic
    // update, DNSSEC re-sign).
    if let Some(sender) = notify_sender.clone() {
        let changed = catalog.zones_changed();
        let catalog = catalog.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = changed.notified() => {}
                }
                for zone in catalog.take_changed_zones() {
                    sender.notify_zone(&zone).await;
                }
            }
        });
    }
    let notify_hooks = daygle_dns_authoritative::notify::NotifyHooks {
        sender: notify_sender,
        inbound: notify_inbound,
    };

    // Local root zone (RFC 8806): transferred, ZONEMD-verified and served
    // to the resolver on loopback while `recursive.local_root.enabled`. The
    // verified copy is cached next to the database across restarts.
    let local_root = Arc::new(daygle_dns_authoritative::LocalRoot::new(
        config.recursive.local_root_in_effect(),
        local_root_cache_path(&config.authoritative.database),
    ));
    tokio::spawn(local_root.clone().run_forever(shutdown.clone()));

    // Response policy zones (RPZ): rules typed in the console, fetched over
    // HTTP(S) or transferred from a feed, kept loaded in the background and
    // published to the dispatcher.
    let rpz_manager = daygle_dns_authoritative::rpz::RpzManager::new(
        Arc::new(ArcSwap::from_pointee(
            daygle_dns_authoritative::rpz::RpzSet::default(),
        )),
        catalog.clone(),
    );
    rpz_manager.set_zones(&config.rpz);
    tokio::spawn(rpz_manager.clone().run_forever(shutdown.clone()));

    // The block page: blocked names can point here, and its web server says
    // what was blocked and why.
    let block_log = Arc::new(daygle_dns_core::block_log::BlockLog::default());
    let block_page =
        block_page::BlockPageServer::new(block_log.clone(), logs.clone(), shutdown.clone());
    block_page.apply(&config.block_page);
    // DHCP (DNS -> DHCP): leases come from the zone database.
    let dhcp = daygle_dns_dhcp::DhcpService::new(catalog.clone(), logs.clone());
    dhcp.start(shutdown.clone());
    // High Availability with DHCP failover: only the node holding the
    // floating address serves (the gate task keeps this current).
    dhcp.set_standby(daygle_dns_api::ha_sync::initial_dhcp_standby(
        &store, &config,
    ));
    dhcp.apply(&config.dhcp);

    // Root trust anchors kept current by RFC 5011 updates: loaded before the
    // first resolver is built, which validates from them.
    let trust_anchors = daygle_dns_recursive::trust_anchors::TrustAnchorManager::install(
        trust_anchor_state_path(&config.authoritative.database),
        &resolved.recursive,
    );
    // The local root zone is accepted only when signed by one of them.
    local_root.set_anchor_source(Arc::new(
        daygle_dns_recursive::trust_anchors::root_trust_anchors,
    ));

    // Recursive.
    let resolver = if config.recursive.enabled {
        // The recursor decides how long to wait for one name server before
        // trying the zone's next one from the client's answer budget.
        let mut recursive = resolved.recursive.clone();
        recursive.client_timeout_ms = resolved.server.client_timeout_ms;
        let resolver = RecursiveResolver::build(
            &recursive,
            metrics.clone(),
            &resolved.authoritative.stub_zones,
            Some(local_root.clone()),
        )?;
        // Warm the cache from the snapshot the previous run left behind
        // (when `recursive.persist_cache` is on), so answers that are still
        // inside their TTL serve without an upstream round trip.
        if let Some(path) = cache_snapshot_path(&config.authoritative.database) {
            resolver.load_cache(&path);
        }
        Some(Arc::new(resolver))
    } else {
        warn!("recursion is disabled");
        None
    };

    // Policy.
    let mut policy = daygle_dns_policy::build_engine(&resolved.policy)?;
    // High Availability: on a backup, what the primary's AI found blocks
    // here too (without a model). Installed before this node's own AI
    // plugin, so the primary's exemptions also hold against it. Empty (and
    // free) anywhere else.
    let ha = Arc::new(daygle_dns_api::ha::HaRuntime::default());
    ha.load(&store, &config);
    policy.add_plugin(ha.synced_ai.plugin());

    // Finish a restore: the backup's AI overrides go into the AI database
    // (whose path may come from the restored settings).
    if let Some(aside) = &restored {
        let ai_database = daygle_dns_ml::database_path(&config.ai, &config.authoritative.database);
        if let Err(e) = store.finish_restore(&ai_database) {
            warn!("restore: {e}");
            logs.push(
                daygle_dns_core::LogLevel::Error,
                "backup",
                format!("restore: {e}"),
            );
        }
        // The backup remembers the version it was made on; that is not an
        // update of this server.
        if let Err(e) = daygle_dns_api::record_running_version(&store) {
            warn!("restore: {e}");
        }
        let message = format!(
            "restored from a backup; the previous database was kept as {}",
            aside.display()
        );
        info!("{message}");
        logs.push(daygle_dns_core::LogLevel::Info, "backup", message);
    }

    // AI subsystem (daygle-dns-ml): a CPU-only background classifier over
    // domains observed in the query log. Opt-in via `[ai] enabled = true`.
    // The scanner runs on its own cadence - never on the DNS hot path - and
    // the policy plugin defers in train mode, blocks in enforce mode. The
    // user allowlist and operator blocklists still run before plugins, so
    // operator decisions always supersede AI verdicts.
    let ai_engine = daygle_dns_ml::build_ai_engine(
        &config.ai,
        &config.authoritative.database,
        Arc::new(store.clone()),
        logs.clone(),
    );
    // One copy of the Google Safe Browsing lists for every listener and the
    // AI. The key and URL are read from the live config each time, so a key
    // saved in the console applies without a restart.
    let safe_browsing = Arc::new(daygle_dns_policy::safe_browsing::SafeBrowsing::new({
        let config = config_swap.clone();
        Arc::new(move || {
            let config = config.load();
            (
                config.policy.safe_browsing_key.clone(),
                config.policy.safe_browsing_url.clone(),
            )
        })
    }));
    if let Some(ai) = &ai_engine {
        ai.set_rdap_bootstrap(&config.policy.rdap_bootstrap);
        ai.set_safe_browsing(safe_browsing.clone());
        ai.set_configured_hosts({
            let config = config_swap.clone();
            Arc::new(move || {
                let config = config.load();
                (config.served_names(), config.outbound_urls())
            })
        });
        ai.set_ha_standby(config.ha.is_backup() && config.ha.ai_failover_delay_secs > 0);
        policy.add_plugin(ai.block_plugin());
        tokio::spawn({
            let ai = ai.clone();
            let shutdown = shutdown.clone();
            async move {
                ai.run_forever(shutdown).await;
            }
        });
        // The maintained threat feeds the AI uses as outside labels
        // (`ai.threat_feeds`), through `policy.feed_mirror` when one is set.
        tokio::spawn({
            let ai = ai.clone();
            let shutdown = shutdown.clone();
            let config = config_swap.clone();
            async move {
                ai.run_threat_feeds(move || config.load().policy.feed_mirror.clone(), shutdown)
                    .await;
            }
        });
        info!(
            mode = ?config.ai.mode,
            "AI scanner enabled"
        );
    }

    // Advanced Blocking groups (per-client allow/block policies) built from
    // the store; swapped atomically when the groups change via the API. The
    // blocklist sources scoped to groups are filled in by the refresher.
    // Their schedules are read in the display time zone.
    daygle_dns_core::schedule::set_time_zone(&config.display.time_zone);
    let group_blocklists = Arc::new(daygle_dns_policy::GroupBlocklists::default());
    // Blocks from the merged blocklist sources name the source that listed
    // the domain (the refresher keeps each source's entries there).
    policy.set_source_attribution(group_blocklists.clone());
    let advanced_blocking = Arc::new(ArcSwap::from_pointee(
        daygle_dns_policy::AdvancedBlocking::build(
            &resolved.resolve_blocking_groups(catalog.store().list_blocking_groups()?),
            group_blocklists.clone(),
        ),
    ));
    if let Some(ai) = &ai_engine {
        ai.set_client_groups(advanced_blocking.clone());
    }
    ha.synced_ai.set_client_groups(advanced_blocking.clone());

    // The security and privacy categories' maintained lists, downloaded for
    // the categories some group uses and refreshed in the background.
    {
        let groups = advanced_blocking.clone();
        let config = config_swap.clone();
        tokio::spawn(daygle_dns_policy::feeds::run(
            group_blocklists.feeds().clone(),
            move || groups.load().feed_categories(),
            move || config.load().policy.feed_mirror.clone(),
        ));
    }

    // Persistent query logging (daily JSON-lines files), when enabled.
    let query_logger = if config.logging.query_log_enabled {
        Some(Arc::new(daygle_dns_core::QueryLogger::new(
            std::path::Path::new(&config.logging.query_log_dir),
            config.logging.query_log_retention_days,
        )))
    } else {
        None
    };

    // SQLite-backed query log for the console's Query Logs view (search,
    // filter, paginate, export). The sink batches writes off the query path.
    // Always started: it reads `[logging]` live, so the console can turn it
    // on or off and change its retention without a restart.
    let (query_db_logger, query_writer) = crate::query_db_log::QueryDbLogger::spawn_tracked(
        store.clone(),
        config_swap.clone(),
        shutdown.clone(),
    );
    let query_db_logger = Some(Arc::new(query_db_logger));

    // Rate limiting (per client + per domain).
    let rate_limiter = Arc::new(RateLimiter::new(&config.rate_limit));

    // TSIG keys (RFC 8945) for transfer/update authentication. Key
    // construction errors are configuration errors: fail fast at startup.
    // Stored in `Shared` so every listener rebuild reuses the same ring.
    let tsig_keys = Arc::new(
        daygle_dns_authoritative::tsig::TsigKeyRing::from_configs(&config.authoritative.tsig_keys)
            .map_err(DaygleError::Config)?,
    );

    // Remote logging: the server log goes to syslog when `[syslog]` is on
    // (settings are read per line, so console changes apply at once).
    let syslog = syslog::SyslogSender::start(config_swap.clone(), shutdown.clone());
    logs.set_forwarder({
        let syslog = syslog.clone();
        Arc::new(move |entry| syslog.log_entry(entry))
    });
    // Query export (Settings -> Logging): every query, as JSON, to an HTTP
    // endpoint when `[log_export]` is on.
    let log_export = daygle_dns_api::log_export::LogExporter::start(
        config_swap.clone(),
        logs.clone(),
        shutdown.clone(),
    );
    // dnstap: every query and its answer, streamed to a collector when
    // `[dnstap]` is on (settings are read per event, so a console change
    // applies at once).
    let dnstap = daygle_dns_api::dnstap::DnstapSender::start(config_swap.clone(), shutdown.clone());
    // Encrypted-DNS session diagnostics: certificate lifecycle reports and
    // coalesced handshake/connection failure warnings for DoT/DoH/DoQ.
    // Registered before any listener binds, so the hickory bridge in the
    // server binary's tracing setup forwards into this Server Log.
    let session = Arc::new(tls_diag::SessionLog::new(logs.clone()));
    tls_diag::set_current(session.clone());
    // DNS accounts: settings from the live config, accounts from the store.
    let accounts = Arc::new(daygle_dns_policy::identity::AccountDirectory::with_config(
        config_swap.clone(),
    ));
    daygle_dns_api::accounts::load(&store, &accounts);
    let shared = Arc::new(Shared {
        catalog: catalog.clone(),
        policy: Arc::new(ArcSwap::from_pointee(policy)),
        advanced_blocking: advanced_blocking.clone(),
        ai: ai_engine.clone(),
        query_logger: query_logger.clone(),
        query_db_logger: query_db_logger.clone(),
        resolver: Arc::new(arc_swap::ArcSwapOption::from(resolver.clone())),
        recursive_admission: Arc::new(dispatcher::RecursiveAdmission::new(
            config.recursive.max_concurrent_lookups,
        )),
        config: config_swap,
        rate_limiter: rate_limiter.clone(),
        rpz: Some(rpz_manager.clone()),
        block_log: block_log.clone(),
        block_page: Some(block_page.clone()),
        dhcp: Some(dhcp.clone()),
        rrl: Arc::new(daygle_dns_core::rrl::ResponseRateLimiter::new(
            &config.rrl,
            config
                .resolve_networks(&config.rrl.exempt)
                .unwrap_or_default(),
        )),
        metrics: metrics.clone(),
        logs: logs.clone(),
        session: session.clone(),
        stats: stats.clone(),
        notify_hooks: notify_hooks.clone(),
        tsig_keys: tsig_keys.clone(),
        secondary_refresher: refresher.clone(),
        local_root: local_root.clone(),
        syslog: Some(syslog),
        log_export: Some(log_export),
        dnstap: Some(dnstap),
        config_write: Arc::default(),
        accounts: accounts.clone(),
        safe_browsing: Some(safe_browsing),
    });

    tokio::spawn(reload::rebuild_on_trust_anchor_change(
        shared.clone(),
        trust_anchors.clone(),
        shutdown.clone(),
    ));

    // DNS listeners (bound immediately so the server serves right away).
    let dispatcher = build_dispatcher(&shared, &config);
    let mut server = Server::new(dispatcher.clone());
    let mut initial_addrs = ListenerAddrs::default();
    let initial_native = bind_listeners(
        &config,
        &session,
        &store,
        &dispatcher,
        &mut server,
        &mut initial_addrs,
    )
    .await?;
    let addrs = Arc::new(ArcSwap::from_pointee(initial_addrs));

    // DNS supervisor: owns the listeners and rebinds them on command.
    let (reload_tx, reload_rx) = mpsc::channel(16);
    let dns_task = tokio::spawn(run_dns_supervisor(
        shared.clone(),
        addrs.clone(),
        shutdown.clone(),
        reload_rx,
        server,
        initial_native,
        config.clone(),
    ));

    // Config-file watcher.
    let reload_notify = if config.server.reload_enabled && config_path.is_some() {
        Some(Arc::new(tokio::sync::Notify::new()))
    } else {
        None
    };
    let reload_task = match (config_path.clone(), reload_notify.clone()) {
        (Some(path), Some(notify)) if config.server.reload_enabled => Some(spawn_watcher(
            Arc::new(path),
            shared.clone(),
            reload_tx.clone(),
            Some(notify),
            Duration::from_millis(config.server.reload_interval_ms),
            shutdown.clone(),
        )),
        _ => None,
    };

    // Remote blocklist sources: fetch on schedule, expose status via the API.
    let blocklist_sources = spawn_blocklist_refresh(
        shared.clone(),
        config.policy.blocklist_sources.clone(),
        group_blocklists,
        shutdown.clone(),
    );

    // REST API and web console, over HTTP and/or HTTPS (Settings ->
    // General); the listeners are bound once the router exists below.
    // The API can request a DNS listener rebuild after settings changes.
    let ha_tx = reload_tx.clone();
    let _ = ha.rebuild.set(Box::new(move || {
        let tx = ha_tx.clone();
        Box::pin(async move {
            let (ack, result) = oneshot::channel();
            tx.send(ReloadCommand::Rebuild { ack: Some(ack) })
                .await
                .map_err(|_| "DNS supervisor stopped")?;
            result
                .await
                .map_err(|_| "DNS supervisor dropped the reload acknowledgement")?
                .map_err(|e| e.to_string())
        })
    }));
    let rebuild_tx = reload_tx.clone();
    let request_dns_rebuild: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let _ = rebuild_tx.try_send(ReloadCommand::Rebuild { ack: None });
    });
    // The web server needs the router, and the router's settings handler
    // needs the web server: the handle is filled in right after.
    // Weak: the router's state holds this closure, so a strong reference here
    // would keep the web server (and with it the database) alive forever.
    let web_cell: Arc<std::sync::OnceLock<std::sync::Weak<web::WebServer>>> =
        Arc::new(std::sync::OnceLock::new());
    let web_apply: daygle_dns_api::WebApplyFn = {
        let cell = web_cell.clone();
        Arc::new(move |settings| {
            let cell = cell.clone();
            Box::pin(async move {
                match cell.get().and_then(|web| web.upgrade()) {
                    Some(web) => web.apply(settings).await.map(|_| ()),
                    None => Err("the web console is still starting".to_string()),
                }
            })
        })
    };
    // Alerts (Settings -> Notifications): deliver what the rest of the server raises.
    daygle_dns_api::alerts::install(shared.config.clone(), logs.clone());
    // Root key checks start only now: a key change the first check finds
    // is saved, so an alert raised before delivery was installed would be
    // lost for good.
    tokio::spawn(trust_anchors.run_forever(shutdown.clone()));
    // OpenTelemetry (Settings -> Logging): sampled query traces and the
    // metrics, to an OTLP collector when `[telemetry]` is on.
    let otel = daygle_dns_api::otel::OtelExporter::start(
        shared.config.clone(),
        {
            let (catalog, metrics) = (catalog.clone(), metrics.clone());
            let (ha, config) = (ha.clone(), shared.config.clone());
            Arc::new(move || {
                let mut text = daygle_dns_api::prometheus_text(&catalog, &metrics, started_at);
                ha.append_metrics(&mut text, &config.load().ha);
                text
            })
        },
        logs.clone(),
        shutdown.clone(),
    );
    let app_state = AppState {
        catalog: catalog.clone(),
        resolver: shared.resolver.clone(),
        metrics: metrics.clone(),
        logs: logs.clone(),
        config: shared.config.clone(),
        policy: shared.policy.clone(),
        advanced_blocking: shared.advanced_blocking.clone(),
        secondary_refresher: refresher.clone(),
        health: Some(health.clone()),
        local_root: local_root.clone(),
        blocklist_sources: blocklist_sources.clone(),
        started_at,
        config_path: config_path.clone().map(Arc::new),
        reload_notify,
        sessions: Arc::new(daygle_dns_api::SessionStore::with_store(store.clone())),
        login_throttle: Arc::new(daygle_dns_api::LoginThrottle::default()),
        request_dns_rebuild: Some(request_dns_rebuild),
        config_write: shared.config_write.clone(),
        apply_runtime: Some({
            let shared = shared.clone();
            Arc::new(move |config: &DaygleConfig| {
                shared
                    .recursive_admission
                    .set_limit(config.recursive.max_concurrent_lookups);
                shared.rate_limiter.set_settings(&config.rate_limit);
                reload::apply_rrl(&shared, config);
                if let Some(rpz) = &shared.rpz {
                    rpz.set_zones(&config.rpz);
                }
                if let Some(dhcp) = &shared.dhcp {
                    dhcp.apply(&config.dhcp);
                }
                if let Some(page) = &shared.block_page {
                    page.apply(&config.block_page);
                }
                shared.apply_xot_ca_certs(config);
            })
        }),
        web_apply: Some(web_apply),
        stats: stats.clone(),
        ai: ai_engine.clone(),
        acme: Arc::new(daygle_dns_api::acme::Acme::default()),
        rpz: Some(rpz_manager.clone()),
        dhcp: Some(dhcp.clone()),
        devices: Arc::default(),
        log_export: shared.log_export.clone(),
        otel: Some(otel),
        accounts: accounts.clone(),
        ha: ha.clone(),
    };
    // Scheduled reports (Settings -> Notifications).
    tokio::spawn(daygle_dns_api::reports::run_reports(
        app_state.clone(),
        shutdown.clone(),
    ));
    // High Availability: the backup pulls the primary's configuration; the
    // primary tells the backup when it changed.
    tokio::spawn(daygle_dns_api::ha_sync::run(
        app_state.clone(),
        shutdown.clone(),
    ));
    // HA witness: keep the status file keepalived's witness check reads.
    // A node whose own DNS fails its health check gives the lease up.
    let local_health: daygle_dns_api::ha_witness::LocalHealth = std::sync::Arc::new(|config| {
        Box::pin(async move {
            ha_check::check(&config, std::time::Duration::from_millis(400))
                .await
                .is_ok()
        })
    });
    tokio::spawn(daygle_dns_api::ha_witness::run(
        app_state.clone(),
        shutdown.clone(),
        local_health,
    ));
    tokio::spawn(daygle_dns_api::ha_sync::run_ai_gate(
        app_state.clone(),
        shutdown.clone(),
    ));
    // DHCP failover: serve DHCP only while holding the floating address.
    tokio::spawn(daygle_dns_api::ha_sync::run_dhcp_gate(
        app_state.clone(),
        shutdown.clone(),
    ));
    // Issue and renew ACME (Let's Encrypt) certificates in the background.
    tokio::spawn(daygle_dns_api::acme::run_renewals(
        app_state.clone(),
        shutdown.clone(),
    ));
    // Check for a newer release in the background at the [updates] interval
    // (Update page: "Update Checks"), so /api/status - polled by the
    // dashboard every 10 s - can report availability off a warm cache
    // without ever waiting on GitHub. No-op on hosts that cannot
    // self-update, and skipped while checks are disabled.
    tokio::spawn(daygle_dns_api::refresh_release_forever(
        shared.config.clone(),
        shutdown.clone(),
    ));
    // Tell the operator when this start is the first on a newer release.
    tokio::spawn(daygle_dns_api::report_installed_update(
        shared.config.clone(),
        catalog.store_handle(),
        logs.clone(),
        shutdown.clone(),
    ));
    // Install stable releases at the configured local hour when opted in.
    tokio::spawn(daygle_dns_api::auto_install_forever(
        shared.config.clone(),
        catalog.store_handle(),
        shutdown.clone(),
    ));
    let app = router(app_state);
    let web = Arc::new(web::WebServer::new(
        app,
        catalog.clone(),
        config.api.listen.clone(),
        config.server.ipv6_only,
        config.api.port,
        shutdown.clone(),
    ));
    let _ = web_cell.set(Arc::downgrade(&web));
    let web_addrs = match web.apply(config.web.clone()).await {
        Ok(addrs) => addrs,
        // The saved web settings cannot start (a port taken, a certificate
        // gone): fall back to plain HTTP on the config file's port so the
        // console stays reachable to fix them.
        Err(e) if config.web != daygle_dns_core::config::WebSettings::default() => {
            warn!("web console settings cannot be applied ({e}); serving plain HTTP on api.port");
            logs.push(
                daygle_dns_core::LogLevel::Error,
                "api",
                format!("web console settings cannot be applied ({e}); serving plain HTTP on port {} instead", config.api.port),
            );
            let mut fallback = shared.config.load_full().as_ref().clone();
            fallback.web = daygle_dns_core::config::WebSettings::default();
            shared.config.store(Arc::new(fallback));
            web.apply(daygle_dns_core::config::WebSettings::default())
                .await
                .map_err(DaygleError::Config)?
        }
        Err(e) => return Err(DaygleError::Config(e)),
    };
    let api_addr = web_addrs
        .http
        .or(web_addrs.https)
        .ok_or_else(|| DaygleError::Config("the web console has no listener".into()))?;

    Ok(BoundServer {
        udp_addr: initial_addrs.udp,
        tcp_addr: initial_addrs.tcp,
        dot_addr: initial_addrs.dot,
        doh_addr: initial_addrs.doh,
        doq_addr: initial_addrs.doq,
        doh3_addr: initial_addrs.doh3,
        api_addr,
        metrics,
        logs,
        catalog,
        resolver,
        blocklist_sources,
        shared,
        addrs,
        shutdown,
        query_writer,
        dns_task: Some(dns_task),
        web,
        reload_task,
        reload_tx,
        config_path,
        ha,
    })
}

/// A single generation of bound DNS listeners.
struct ListenerGen {
    /// Cancels the serving tasks when this generation is stopped.
    token: CancellationToken,
    /// The serving task (`Server::block_until_done`).
    task: tokio::task::JoinHandle<std::result::Result<(), hickory_server::net::NetError>>,
    /// The DoT and DoQ serving task; `None` when both are disabled. It is
    /// separate because those listeners (see `dot` and `doq`) live outside
    /// Hickory's `Server`.
    native: Option<tokio::task::JoinHandle<()>>,
}

/// Spawn a listener generation and return its handle.
fn spawn_listeners(
    server: Server<DnsDispatcher>,
    native: Option<tokio::task::JoinHandle<()>>,
) -> ListenerGen {
    let token = server.shutdown_token().clone();
    let task = tokio::spawn(async move {
        let mut server = server;
        server.block_until_done().await
    });
    ListenerGen {
        token,
        task,
        native,
    }
}

/// Gracefully stop a listener generation, awaiting completion.
async fn stop_listeners(listeners: &mut Option<ListenerGen>) {
    let Some(gen) = listeners.take() else {
        return;
    };
    gen.token.cancel();
    if let Some(native) = gen.native {
        let _ = native.await;
    }
    match gen.task.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!("listener task ended with error: {e}"),
        Err(e) => warn!("listener task panicked: {e}"),
    }
}

/// Bind the listeners described by `shared`'s current config, publishing the
/// new addresses to `addrs`.
async fn start_listeners(
    shared: &Shared,
    addrs: &Arc<ArcSwap<ListenerAddrs>>,
) -> Result<ListenerGen> {
    let config = shared.config.load_full();
    start_listeners_with(shared, addrs, &config).await
}

/// Supervisor loop: keep the listeners running, rebinding them on command.
///
/// `last_good` remembers the last configuration that bound successfully so a
/// failing reload can restore the previous listeners.
async fn run_dns_supervisor(
    shared: Arc<Shared>,
    addrs: Arc<ArcSwap<ListenerAddrs>>,
    shutdown: CancellationToken,
    mut cmd_rx: mpsc::Receiver<ReloadCommand>,
    initial: Server<DnsDispatcher>,
    initial_native: Option<tokio::task::JoinHandle<()>>,
    initial_config: Arc<DaygleConfig>,
) -> Result<()> {
    let mut listeners = Some(spawn_listeners(initial, initial_native));
    let mut last_good = initial_config;

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                stop_listeners(&mut listeners).await;
                return Ok(());
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(ReloadCommand::Rebuild { ack }) => {
                        let requested = shared.config.load_full();
                        let encrypted = requested.dot.enabled
                            || requested.doh.enabled
                            || requested.doq.enabled;
                        stop_listeners(&mut listeners).await;

                        let outcome = match start_listeners(&shared, &addrs).await {
                            Ok(gen) => {
                                listeners = Some(gen);
                                last_good = requested;
                                info!("DNS listeners rebound");
                                // State change worth seeing in the console's
                                // Server Log, not just tracing: encrypted
                                // listeners now serve the new TLS material.
                                if encrypted {
                                    shared.logs.info(
                                        "tls",
                                        "TLS configuration reloaded (listeners rebound)",
                                    );
                                }
                                Ok(())
                            }
                            Err(e) => {
                                warn!("listener reload failed ({e}); restoring previous listeners");
                                // Self-heal: restore the last good listeners.
                                match start_listeners_with(&shared, &addrs, &last_good).await {
                                    Ok(gen) => {
                                        listeners = Some(gen);
                                        Err(DaygleError::Config(format!(
                                            "listener reload failed ({e}); previous listeners restored"
                                        )))
                                    }
                                    Err(restore) => Err(DaygleError::Config(format!(
                                        "listener reload failed ({e}) and restore failed ({restore})"
                                    ))),
                                }
                            }
                        };

                        match (ack, outcome) {
                            (Some(ack), outcome) => {
                                let _ = ack.send(outcome);
                            }
                            // Nobody waits for the answer: the server log is
                            // where the operator can see it.
                            (None, Err(e)) => shared.logs.error("dns", e.to_string()),
                            (None, Ok(())) => {}
                        }
                    }
                    None => {
                        stop_listeners(&mut listeners).await;
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Build the request handler shared by every listener of one generation.
///
/// The NOTIFY hooks and TSIG keys built at startup are reused: rebuilding them
/// here (or worse, substituting defaults) would silently drop secondary
/// replication and transfer/update authentication after any live reload.
fn build_dispatcher(shared: &Shared, config: &DaygleConfig) -> DnsDispatcher {
    let dispatcher = DnsDispatcher::with_stats(
        shared.catalog.clone(),
        shared.resolver.clone(),
        shared.policy.clone(),
        shared.rate_limiter.clone(),
        shared.metrics.clone(),
        shared.logs.clone(),
        shared.notify_hooks.clone(),
        shared.tsig_keys.clone(),
        shared.stats.clone(),
    )
    .with_client_timeout(Duration::from_millis(config.server.client_timeout_ms))
    .with_recursive_admission(shared.recursive_admission.clone())
    .with_cookies(config.server.dns_cookies)
    .with_minimal_any(config.server.minimal_any)
    .with_config(shared.config.clone())
    .with_syslog(shared.syslog.clone())
    .with_log_export(shared.log_export.clone())
    .with_dnstap(shared.dnstap.clone())
    .with_advanced_blocking(shared.advanced_blocking.clone())
    .with_query_logger(shared.query_logger.clone())
    .with_query_db_logger(shared.query_db_logger.clone())
    .with_rrl(shared.rrl.clone())
    .with_block_log(shared.block_log.clone())
    .with_rpz(shared.rpz.as_ref().map(|rpz| rpz.set()).unwrap_or_default())
    .with_accounts(shared.accounts.clone());
    match &shared.safe_browsing {
        Some(safe_browsing) => dispatcher.with_safe_browsing(safe_browsing.clone()),
        None => dispatcher,
    }
}

/// Bind listeners for a specific configuration snapshot (the current one, or
/// the last good one when restoring after a failed reload).
async fn start_listeners_with(
    shared: &Shared,
    addrs: &Arc<ArcSwap<ListenerAddrs>>,
    config: &DaygleConfig,
) -> Result<ListenerGen> {
    let dispatcher = build_dispatcher(shared, config);
    let mut server = Server::new(dispatcher.clone());
    let mut snapshot = ListenerAddrs::default();
    let native = bind_listeners(
        config,
        &shared.session,
        shared.catalog.store(),
        &dispatcher,
        &mut server,
        &mut snapshot,
    )
    .await?;
    addrs.store(Arc::new(snapshot));
    Ok(spawn_listeners(server, native))
}

/// Materialize the console-managed certificates (stored PEM in the database)
/// that the DoT/DoH/DoQ listeners reference by name. Each is written next to
/// the zone database under `<db-dir>/tls/<name>.crt|key`, and the listener's
/// `cert_path`/`key_path` are pointed at those files (self-signed generation
/// is disabled for such listeners). Idempotent: files are only rewritten when
/// their content changed.
fn materialize_stored_certs(
    config: &mut DaygleConfig,
    store: &daygle_dns_authoritative::ZoneStore,
) -> Result<()> {
    let db = std::path::Path::new(&config.authoritative.database);
    let dir = match db.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    }
    .join("tls");

    materialize_one(
        store,
        &dir,
        &config.dot.certificate,
        "DoT",
        &mut config.dot.cert_path,
        &mut config.dot.key_path,
        &mut config.dot.self_signed,
    )?;
    materialize_one(
        store,
        &dir,
        &config.doh.certificate,
        "DoH",
        &mut config.doh.cert_path,
        &mut config.doh.key_path,
        &mut config.doh.self_signed,
    )?;
    materialize_one(
        store,
        &dir,
        &config.doq.certificate,
        "DoQ",
        &mut config.doq.cert_path,
        &mut config.doq.key_path,
        &mut config.doq.self_signed,
    )?;
    Ok(())
}

/// Materialize a single listener's referenced certificate (no-op when
/// `certificate` is empty, i.e. the listener uses file paths or self-signed).
fn materialize_one(
    store: &daygle_dns_authoritative::ZoneStore,
    dir: &std::path::Path,
    certificate: &str,
    label: &str,
    cert_path: &mut String,
    key_path: &mut String,
    self_signed: &mut bool,
) -> Result<()> {
    if certificate.is_empty() {
        return Ok(());
    }
    let cert = store.get_tls_certificate(certificate)?.ok_or_else(|| {
        DaygleError::Config(format!(
            "{label} references an unknown managed certificate '{certificate}'"
        ))
    })?;
    let crt = dir.join(format!("{certificate}.crt"));
    let key = dir.join(format!("{certificate}.key"));
    write_if_changed(&crt, cert.cert_pem.as_bytes())?;
    write_if_changed(&key, cert.key_pem.as_bytes())?;
    *cert_path = crt.to_string_lossy().into_owned();
    *key_path = key.to_string_lossy().into_owned();
    *self_signed = false;
    Ok(())
}

/// Write `bytes` to `path` unless the file already holds the same content.
///
/// On Unix the file is created with mode `0600` so a managed private key is
/// never world-readable. Writes go through a sibling `.tmp` file and are
/// atomically renamed into place so a crash between cert and key writes
/// cannot leave the listener with a mismatched pair.
fn write_if_changed(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    if std::fs::read(path).map(|b| b == bytes).unwrap_or(false) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(DaygleError::Io)?;
        // Refuse to follow a symlinked directory for TLS material - an
        // attacker who controls a symlink there could redirect our write.
        let meta = std::fs::symlink_metadata(parent).map_err(DaygleError::Io)?;
        if meta.file_type().is_symlink() {
            return Err(DaygleError::Config(format!(
                "refusing to write TLS material under symlinked {}",
                parent.display()
            )));
        }
    }
    let tmp = path.with_extension("tmp");
    // A leftover temp file (e.g. from a crash) may carry looser permissions
    // or be a planted symlink; `mode` only applies on creation, so remove it
    // and create a fresh file exclusively.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(DaygleError::Io(e)),
    }
    {
        use std::io::Write as _;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(DaygleError::Io)?;
        file.write_all(bytes).map_err(DaygleError::Io)?;
        file.sync_all().map_err(DaygleError::Io)?;
    }
    // `rename` is atomic on POSIX for files on the same filesystem and best-
    // effort on Windows (replaces if the destination exists).
    std::fs::rename(&tmp, path).map_err(DaygleError::Io)
}

/// The certificate's display name in diagnostics: the console-managed name
/// when set, otherwise the file path.
fn cert_name<'a>(certificate: &'a str, cert_path: &'a str) -> &'a str {
    if certificate.is_empty() {
        cert_path
    } else {
        certificate
    }
}

/// `[section].listen` and a port as socket addresses (one or several, IPv4
/// or IPv6), each with whether it is bound IPv6-only (see
/// [`net::v6_only`]).
fn listen_addrs(
    section: &str,
    listen: &str,
    port: u16,
    ipv6_only: bool,
) -> Result<Vec<(std::net::SocketAddr, bool)>> {
    let addrs = daygle_dns_core::config::listen_socket_addrs(listen, port)
        .map_err(|e| DaygleError::Config(format!("{section}.listen: {e}")))?;
    let v6_only = net::v6_only(&addrs, ipv6_only);
    Ok(addrs.into_iter().map(|a| (a, v6_only)).collect())
}

/// Bind every listener `config` enables onto `server`, plus the DoT/DoQ
/// listeners that run beside it (their task is returned). On error nothing
/// keeps running: the native listeners already started are stopped through
/// the generation's token, so they free their ports for the restore that
/// follows a failed reload.
async fn bind_listeners(
    config: &DaygleConfig,
    session: &Arc<tls_diag::SessionLog>,
    store: &daygle_dns_authoritative::ZoneStore,
    dispatcher: &DnsDispatcher,
    server: &mut Server<DnsDispatcher>,
    addrs: &mut ListenerAddrs,
) -> Result<Option<tokio::task::JoinHandle<()>>> {
    let token = server.shutdown_token().clone();
    let mut native_tasks = Vec::new();
    let bound = bind_listeners_inner(
        config,
        session,
        store,
        dispatcher,
        server,
        addrs,
        &mut native_tasks,
    )
    .await;
    if let Err(e) = bound {
        token.cancel();
        // Wait for them to close their sockets before anything rebinds.
        for task in native_tasks {
            let _ = task.await;
        }
        return Err(e);
    }
    Ok((!native_tasks.is_empty()).then(|| {
        tokio::spawn(async move {
            for task in native_tasks {
                let _ = task.await;
            }
        })
    }))
}

async fn bind_listeners_inner(
    config: &DaygleConfig,
    session: &Arc<tls_diag::SessionLog>,
    store: &daygle_dns_authoritative::ZoneStore,
    dispatcher: &DnsDispatcher,
    server: &mut Server<DnsDispatcher>,
    addrs: &mut ListenerAddrs,
    native_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) -> Result<()> {
    // Console-managed certificates referenced by name are materialized next
    // to the zone database so the file-based TLS loaders can read them.
    let mut config = config.clone();
    materialize_stored_certs(&mut config, store)?;
    // The renewal window in force (ACME settings; 30 days by default), for
    // the certificate lifecycle reports on each encrypted listener below.
    let renew_days = daygle_dns_api::acme::renewal_window_days(store);
    let ipv6_only = config.server.ipv6_only;
    let listen = listen_addrs(
        "server",
        &config.server.listen,
        config.server.port,
        ipv6_only,
    )?;

    // PROXY protocol: the TCP, DoT and DoH listeners read a trusted load
    // balancer's header themselves (see `proxy_protocol`).
    let proxy_protocol = config.with_networks_resolved().server.proxy_protocol;
    let proxy_trusted: Option<Arc<Vec<ipnet::IpNet>>> = (!proxy_protocol.is_empty()).then(|| {
        Arc::new(
            proxy_protocol
                .iter()
                .filter_map(|n| daygle_dns_core::config::parse_network(n))
                .collect(),
        )
    });

    // `addrs` records the first address of each listener.
    if config.server.udp_enabled {
        let buffer_bytes = |kb: u32| {
            (kb as usize)
                .checked_mul(1024)
                .ok_or_else(|| DaygleError::Config("udp buffer size is too large".to_string()))
        };
        let sockets = config.server.udp_socket_count();
        for &(addr, v6_only) in &listen {
            // Several sockets share the address with SO_REUSEPORT (Linux),
            // each with its own receive loop: the kernel spreads clients
            // across them by address and port, so one client's queries stay
            // on one socket and the work is received on several cores.
            let mut bind_to = addr;
            for index in 0..sockets {
                // Bind through a std socket so the kernel send/receive
                // buffers can be sized before the socket is wrapped for Tokio
                // (the buffer sizes must be set before Windows picks them up
                // on the first connect). These knobs use `socket2` because
                // std::net::UdpSocket no longer exposes SO_SNDBUF/SO_RCVBUF
                // setters.
                let std_socket = net::bind_udp_std_shared(bind_to, v6_only, sockets > 1)?;
                socket2::SockRef::from(&std_socket)
                    .set_send_buffer_size(buffer_bytes(config.server.udp_send_buffer_kb)?)?;
                socket2::SockRef::from(&std_socket)
                    .set_recv_buffer_size(buffer_bytes(config.server.udp_recv_buffer_kb)?)?;
                std_socket.set_nonblocking(true)?;
                let socket = tokio::net::UdpSocket::from_std(std_socket)?;
                let bound = socket.local_addr()?;
                // Port 0 (tests) picks a port with the first socket: the
                // others join that one.
                bind_to = bound;
                addrs.udp.get_or_insert(bound);
                // Linux: answered by our own listener, from the address each
                // query was sent to (see `udp`). Elsewhere, by Hickory's.
                #[cfg(target_os = "linux")]
                {
                    udp::enable_destination_info(&socket)?;
                    native_tasks.push(tokio::spawn(udp::serve_udp(
                        socket,
                        dispatcher.clone(),
                        server.shutdown_token().clone(),
                    )));
                }
                #[cfg(not(target_os = "linux"))]
                server.register_socket(socket);
                if index == 0 {
                    info!(
                        addr = %bound,
                        sockets,
                        send_buffer_kb = config.server.udp_send_buffer_kb,
                        recv_buffer_kb = config.server.udp_recv_buffer_kb,
                        "plaintext UDP DNS listening"
                    );
                }
            }
        }
    }
    if config.server.tcp_enabled {
        for &(addr, v6_only) in &listen {
            let listener = net::bind_tcp(addr, v6_only)?;
            let bound = listener.local_addr()?;
            addrs.tcp.get_or_insert(bound);
            // Served like DoT, without TLS: queries of one connection are
            // answered concurrently, and connections are admitted up to
            // `server.tcp_max_connections`.
            native_tasks.push(tokio::spawn(crate::dot::serve_tcp(
                listener,
                dispatcher.clone(),
                session.clone(),
                server.shutdown_token().clone(),
                crate::dot::DotOptions {
                    max_connections: config.server.tcp_max_connections,
                    timeout: Duration::ZERO,
                    idle: Duration::from_millis(config.server.tcp_timeout_ms),
                    proxy_trusted: proxy_trusted.clone(),
                },
            )));
            info!(
                addr = %bound,
                max_connections = config.server.tcp_max_connections,
                "plaintext TCP DNS listening"
            );
        }
    }

    if config.dot.enabled {
        let tls_config = daygle_dns_dot::build_tls_config(&config.dot)?;
        tls_diag::report_certificate(
            tls_diag::TLS,
            "DoT",
            cert_name(&config.dot.certificate, &config.dot.cert_path),
            &config.dot.cert_path,
            renew_days,
            session,
        );
        let options = crate::dot::DotOptions {
            max_connections: config.dot.max_connections,
            timeout: Duration::from_secs(config.dot.handshake_timeout_secs),
            idle: Duration::from_secs(config.dot.idle_timeout_secs),
            proxy_trusted: proxy_trusted.clone(),
        };
        for (addr, v6_only) in listen_addrs("dot", &config.dot.listen, config.dot.port, ipv6_only)?
        {
            let listener = net::bind_tcp(addr, v6_only)?;
            let bound = listener.local_addr()?;
            addrs.dot.get_or_insert(bound);
            native_tasks.push(tokio::spawn(crate::dot::serve_dot(
                listener,
                tls_config.clone(),
                dispatcher.clone(),
                session.clone(),
                server.shutdown_token().clone(),
                options.clone(),
            )));
            info!(
                addr = %bound,
                max_connections = config.dot.max_connections,
                handshake_timeout_s = config.dot.handshake_timeout_secs,
                idle_timeout_s = config.dot.idle_timeout_secs,
                "DNS over TLS listening"
            );
        }
        tls_diag::report_dot_readiness(&config, session);
        tls_diag::report_account_coverage(
            &config,
            tls_diag::TLS,
            "DoT",
            &config.dot.cert_path,
            session,
        );
    }

    if config.doh.enabled {
        let tls_config = daygle_dns_dot::build_doh_tls_config(&config.doh)?;
        // The same service over HTTP/3 (QUIC): UDP on each address, on the
        // port the TCP listener got.
        let h3_tls_config = if config.doh.http3 {
            Some(daygle_dns_dot::build_doh3_tls_config(&config.doh)?)
        } else {
            None
        };
        tls_diag::report_certificate(
            tls_diag::HTTPS,
            "DoH",
            cert_name(&config.doh.certificate, &config.doh.cert_path),
            &config.doh.cert_path,
            renew_days,
            session,
        );
        for (addr, v6_only) in listen_addrs("doh", &config.doh.listen, config.doh.port, ipv6_only)?
        {
            let public = net::bind_tcp(addr, v6_only)?;
            let bound = public.local_addr()?;
            addrs.doh.get_or_insert(bound);
            // Our own HTTPS front rather than Hickory's, so DoH gets the
            // same admission limits and PROXY header handling as DoT.
            let options = crate::doh::DohOptions {
                max_connections: config.doh.max_connections,
                timeout: Duration::from_secs(config.doh.handshake_timeout_secs),
                proxy_trusted: proxy_trusted.clone(),
                endpoint: config.doh.endpoint.clone(),
            };
            native_tasks.push(tokio::spawn(crate::doh::serve_doh(
                public,
                tls_config.clone(),
                dispatcher.clone(),
                session.clone(),
                server.shutdown_token().clone(),
                options,
            )));
            info!(addr = %bound, endpoint = %config.doh.endpoint, "DNS over HTTPS listening");
            if let Some(h3_tls_config) = &h3_tls_config {
                let socket =
                    net::bind_udp(std::net::SocketAddr::new(addr.ip(), bound.port()), v6_only)?;
                let bound = socket.local_addr()?;
                addrs.doh3.get_or_insert(bound);
                daygle_dns_dot::register_doh3(
                    server,
                    socket,
                    h3_tls_config.clone(),
                    Duration::from_secs(config.doh.handshake_timeout_secs.max(30)),
                )?;
                info!(addr = %bound, "DNS over HTTPS (HTTP/3) listening");
            }
        }
    }

    if config.doq.enabled {
        let tls_config = daygle_dns_dot::build_doq_tls_config(&config.doq)?;
        tls_diag::report_certificate(
            tls_diag::QUIC,
            "DoQ",
            cert_name(&config.doq.certificate, &config.doq.cert_path),
            &config.doq.cert_path,
            renew_days,
            session,
        );
        tls_diag::report_account_coverage(
            &config,
            tls_diag::QUIC,
            "DoQ",
            &config.doq.cert_path,
            session,
        );
        for (addr, v6_only) in listen_addrs("doq", &config.doq.listen, config.doq.port, ipv6_only)?
        {
            let socket = net::bind_udp(addr, v6_only)?;
            let endpoint = crate::doq::build_doq_endpoint(
                socket,
                tls_config.clone(),
                Duration::from_secs(config.doq.idle_timeout_secs),
                config.doq.max_concurrent_streams,
                config.doq.max_connections,
            )
            .map_err(|e| DaygleError::Config(format!("cannot build DoQ listener: {e}")))?;
            let bound = endpoint.local_addr().map_err(DaygleError::Io)?;
            addrs.doq.get_or_insert(bound);
            let token = server.shutdown_token().clone();
            native_tasks.push(tokio::spawn(crate::doq::serve_doq(
                endpoint,
                dispatcher.clone(),
                session.clone(),
                token,
                config.doq.max_connections,
                config.doq.max_concurrent_streams,
            )));
            info!(
                addr = %bound,
                idle_timeout_s = config.doq.idle_timeout_secs,
                "DNS over QUIC (RFC 9250) listening"
            );
        }
    }
    tls_diag::report_ddr_readiness(&config, store, session);

    Ok(())
}

/// Split horizon kept its own named networks before networks were shared
/// (Settings -> Networks): adopt them as the server's networks, once. A name
/// taken by a built-in network is renamed, along with what refers to it.
fn adopt_legacy_networks(
    store: &daygle_dns_authoritative::ZoneStore,
    config: &mut DaygleConfig,
    logs: &LogStore,
) -> Result<()> {
    let legacy = store.list_split_horizon_networks()?;
    if legacy.is_empty() {
        return Ok(());
    }
    for network in legacy {
        let mut name = network.name.trim().to_string();
        if daygle_dns_core::config::builtin_networks()
            .iter()
            .any(|b| b.name.eq_ignore_ascii_case(&name))
        {
            let renamed = format!("{name} (Split Horizon)");
            store.rename_network_refs(&name, &renamed)?;
            name = renamed;
        }
        config.networks.push(daygle_dns_core::config::NamedNetwork {
            name,
            cidrs: network.cidrs,
            description: String::new(),
        });
    }
    store.put_runtime_settings(&daygle_dns_core::config::RuntimeSettings::capture(config))?;
    logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        format!(
            "split horizon networks are now shared networks (Settings -> Networks): {}",
            config
                .networks
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    Ok(())
}

/// Import BIND zone files from `authoritative.zones_dir` (if configured).
fn import_zone_files(
    catalog: &AuthorityCatalog,
    config: &DaygleConfig,
    logs: &LogStore,
) -> Result<()> {
    let Some(dir) = &config.authoritative.zones_dir else {
        return Ok(());
    };
    let entries = std::fs::read_dir(dir)
        .map_err(|e| DaygleError::Config(format!("cannot read zones_dir '{dir}': {e}")))?;

    for entry in entries.flatten() {
        let path = entry.path();
        let is_zone = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "zone" | "db" | "txt"));
        if !is_zone {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("imported");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| DaygleError::Config(format!("cannot read zone file: {e}")))?;
        let records = daygle_dns_authoritative::parse::parse_zone_file(&text)?;

        let zone = match catalog.store().find_zone_by_name(name) {
            Ok(Some(z)) => z,
            Ok(None) => {
                catalog
                    .store()
                    .create_zone(&daygle_dns_authoritative::model::ZoneInput {
                        name: name.to_string(),
                        ..Default::default()
                    })?
            }
            Err(e) => return Err(e),
        };
        // A changed file must change the serial (and the IXFR journal), or
        // secondaries would never pick the new records up.
        let changed = catalog
            .store()
            .replace_records_bumping_serial(&zone.id, &records)?;
        logs.push(
            LogLevel::Info,
            "authoritative",
            format!(
                "imported zone '{}' ({} records{})",
                zone.name,
                records.len(),
                if changed {
                    ", serial bumped"
                } else {
                    ", unchanged"
                }
            ),
        );
    }
    catalog.reload()
}

/// Where the RFC 5011 state of the root trust anchors is kept: next to the
/// database (none for an in-memory database, which starts from the built-in
/// keys every time).
fn trust_anchor_state_path(database: &str) -> Option<std::path::PathBuf> {
    if database.is_empty() || database == ":memory:" {
        return None;
    }
    Some(std::path::Path::new(database).with_file_name("root-trust-anchors.json"))
}

/// Where the verified local root zone is cached: next to the database (none
/// for an in-memory database).
fn local_root_cache_path(database: &str) -> Option<std::path::PathBuf> {
    if database.is_empty() || database == ":memory:" {
        return None;
    }
    Some(std::path::Path::new(database).with_file_name("local-root.zone"))
}

/// Where the recursive resolver's forwarding cache is snapshotted: next to
/// the database, like the local root zone's copy (none for an in-memory
/// database).
fn cache_snapshot_path(database: &str) -> Option<std::path::PathBuf> {
    if database.is_empty() || database == ":memory:" {
        return None;
    }
    Some(std::path::Path::new(database).with_file_name("resolver-cache.bin"))
}

/// Whether a resolv.conf names a DNS server.
fn names_a_nameserver(resolv_conf: &str) -> bool {
    resolv_conf.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("nameserver") && words.next().is_some()
    })
}

/// Say so, in the console log, when this host has no DNS server of its own.
/// With none, the C library asks 127.0.0.1 - this server - so the host's own
/// lookups (threat feeds, blocklists, model and software updates) fail
/// while this server starts or restarts, with errors that do not point here.
fn warn_if_no_host_resolver(logs: &LogStore) {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return;
    };
    if names_a_nameserver(&text) {
        return;
    }
    let message = "/etc/resolv.conf names no DNS server, so this host's own lookups \
        (feeds, blocklists, updates) go to this server and fail while it restarts. \
        Add nameserver lines (this server first, then your router) and stop dhcpcd, \
        or whatever else rewrites the file, from emptying it";
    warn!("{message}");
    logs.push(LogLevel::Warn, "server", message.to_string());
}

#[cfg(test)]
mod filter_tests {
    #[test]
    fn resolv_conf_without_a_nameserver_is_noticed() {
        use super::names_a_nameserver;
        let empty = "# Generated by dhcpcd\n# /etc/resolv.conf.head can replace this line\n";
        assert!(!names_a_nameserver(empty));
        assert!(!names_a_nameserver(""));
        assert!(!names_a_nameserver("nameserver\n# nameserver 1.1.1.1\n"));
        assert!(names_a_nameserver("search lan\nnameserver 127.0.0.1\n"));
        assert!(names_a_nameserver("  nameserver\t192.168.20.1\n"));
    }

    #[test]
    fn hickory_per_query_lines_stay_quiet() {
        use super::tracing_filter;
        assert_eq!(tracing_filter("info"), "info,hickory_server::server=warn");
        assert_eq!(tracing_filter("debug"), "debug,hickory_server::server=warn");
        assert_eq!(
            tracing_filter("error"),
            "error,hickory_server::server=error"
        );
        assert_eq!(tracing_filter(""), "info,hickory_server::server=warn");
        assert_eq!(
            tracing_filter("info,hickory_server=info"),
            "info,hickory_server=info"
        );
        // Every result parses.
        for level in ["info", "warn", "info,daygle_dns=debug", "off"] {
            tracing_subscriber::EnvFilter::try_new(tracing_filter(level)).unwrap();
        }
    }
}
