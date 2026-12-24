//! The DHCP service: listeners for DHCPv4 and DHCPv6, the lease table and
//! a background worker that saves leases and keeps their DNS names in step.

use std::collections::HashSet;
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use daygle_dns_authoritative::catalog::AuthorityCatalog;
use daygle_dns_authoritative::store::Check;
use daygle_dns_core::dhcp::{DhcpLease, DhcpSettings};
use daygle_dns_core::error::{DaygleError, Result};
use daygle_dns_core::logs::LogStore;
#[cfg(target_os = "linux")]
use dhcproto::{Decodable, Encodable};
use parking_lot::Mutex;
use serde::Serialize;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::leases::{self, Leases};
#[cfg(target_os = "linux")]
use crate::v4;
use crate::{ddns, net, v6};

/// The named setting holding this server's DHCPv6 DUID (hex).
const DUID_SETTING: &str = "dhcp_server_duid";
const LOG: &str = "dhcp";

/// How the listeners are doing, for the console.
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct DhcpStatus {
    /// Whether this platform can serve DHCP.
    pub supported: bool,
    /// "Off", "Listening on UDP port 67", or why it is not listening.
    pub v4: String,
    pub v6: String,
    /// This server's DHCPv6 DUID, hex.
    pub server_duid: String,
}

struct State {
    settings: DhcpSettings,
    leases: Leases,
    /// Answers DHCPv6, which is only served on Linux.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    duid: Vec<u8>,
}

/// What the listeners were started with.
#[derive(Clone, PartialEq, Eq)]
struct Listening {
    v4: Option<u16>,
    v6: Option<u16>,
}

struct Running {
    listening: Listening,
    token: CancellationToken,
}

pub struct DhcpService {
    catalog: Arc<AuthorityCatalog>,
    logs: Arc<LogStore>,
    state: Mutex<State>,
    running: Mutex<Option<Running>>,
    status: Mutex<DhcpStatus>,
    /// Wakes the worker when leases changed.
    dirty: Notify,
    /// High availability with DHCP failover: why this node does not serve
    /// now (the other node holds the floating address), or `None`.
    standby: Mutex<Option<String>>,
    /// After taking over from the other node, until when an address is
    /// pinged before it is offered: a device may hold one the other node
    /// handed out after the last lease sync.
    probe_until: Mutex<Option<std::time::Instant>>,
    /// Tests: answers "is this address in use?" in place of a ping.
    probe_override: Mutex<Option<ProbeOverride>>,
}

/// A stand-in for the ping, for tests.
pub type ProbeOverride = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// How long after a takeover addresses are pinged before they are offered.
pub const TAKEOVER_PROBE: Duration = Duration::from_secs(30 * 60);

impl DhcpService {
    /// The service, with the leases saved in the store. Nothing listens
    /// until [`DhcpService::apply`].
    pub fn new(catalog: Arc<AuthorityCatalog>, logs: Arc<LogStore>) -> Arc<Self> {
        let store = catalog.store();
        let saved = store.list_dhcp_leases().unwrap_or_else(|e| {
            logs.warn(LOG, format!("the saved leases could not be read: {e}"));
            Vec::new()
        });
        let duid = store
            .get_named_setting::<String>(DUID_SETTING)
            .ok()
            .flatten()
            .and_then(|hex| decode_hex(&hex))
            .unwrap_or_else(|| {
                let duid = v6::new_server_duid();
                let _ = store.put_named_setting(DUID_SETTING, &leases::hex(&duid));
                duid
            });
        Arc::new(Self {
            status: Mutex::new(DhcpStatus {
                supported: net::SUPPORTED,
                v4: "Off".to_string(),
                v6: "Off".to_string(),
                server_duid: leases::hex(&duid),
            }),
            catalog,
            logs,
            state: Mutex::new(State {
                settings: DhcpSettings::default(),
                leases: Leases::new(saved),
                duid,
            }),
            running: Mutex::new(None),
            dirty: Notify::new(),
            standby: Mutex::new(None),
            probe_until: Mutex::new(None),
            probe_override: Mutex::new(None),
        })
    }

    /// DHCP failover: `Some(why)` stops serving (the other node holds the
    /// floating address), `None` serves. Taking over starts a time of
    /// pinging addresses before offering them ([`TAKEOVER_PROBE`]).
    pub fn set_standby(self: &Arc<Self>, standby: Option<String>) {
        {
            let mut current = self.standby.lock();
            if *current == standby {
                return;
            }
            let taking_over = current.is_some() && standby.is_none();
            match (&standby, taking_over) {
                (Some(why), _) => self.logs.info(LOG, format!("DHCP on standby: {why}")),
                (None, true) => {
                    *self.probe_until.lock() = Some(std::time::Instant::now() + TAKEOVER_PROBE);
                    self.logs.info(
                        LOG,
                        "DHCP taking over: this node holds the floating address now; addresses are pinged before they are offered for a while",
                    );
                }
                (None, false) => {}
            }
            *current = standby;
        }
        let settings = self.state.lock().settings.clone();
        // Starts or stops the listeners for the new state.
        self.apply(&settings);
        self.show_standby(&settings);
    }

    /// The status says why a configured server is not listening.
    fn show_standby(&self, settings: &DhcpSettings) {
        let Some(why) = self.standby.lock().clone() else {
            return;
        };
        let mut status = self.status.lock();
        if settings.enabled && settings.scopes.iter().any(|s| s.enabled) {
            status.v4 = format!("Standby: {why}");
        }
        if settings.enabled && settings.scopes_v6.iter().any(|s| s.enabled) {
            status.v6 = format!("Standby: {why}");
        }
    }

    /// Why this node does not serve DHCP now, if it does not.
    pub fn standby(&self) -> Option<String> {
        self.standby.lock().clone()
    }

    /// Tests: decide "in use" with `probe` instead of pinging.
    #[doc(hidden)]
    pub fn set_probe_override(&self, probe: Option<ProbeOverride>) {
        *self.probe_override.lock() = probe;
    }

    /// Whether something answers on `address` (a ping, or the test
    /// stand-in). Only the Linux listener asks.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    async fn in_use(&self, address: IpAddr) -> bool {
        let probe = self.probe_override.lock().clone();
        if let Some(probe) = probe {
            return probe(address);
        }
        match address {
            IpAddr::V4(ip) => crate::probe::in_use(ip, crate::probe::PROBE_TIMEOUT).await,
            IpAddr::V6(ip) => crate::probe::in_use_v6(ip, crate::probe::PROBE_TIMEOUT).await,
        }
    }

    /// Whether addresses are pinged before they are offered (just after a
    /// takeover).
    pub fn probing(&self) -> bool {
        self.probe_until
            .lock()
            .is_some_and(|until| std::time::Instant::now() < until)
    }

    /// DHCP failover: take in the leases the other node holds. A lease
    /// replaces this node's record of the same address unless this node's
    /// runs longer. Returns how many changed.
    pub fn merge_leases(&self, incoming: Vec<DhcpLease>) -> usize {
        let now = chrono::Utc::now().timestamp();
        let mut state = self.state.lock();
        let changed = state.leases.merge(incoming, now);
        drop(state);
        if changed > 0 {
            self.dirty.notify_one();
        }
        changed
    }

    /// DHCP failover: the bound leases that ended here in the last day
    /// (released, declined, expired or deleted), as (address, client).
    pub fn ended_leases(&self) -> Vec<(IpAddr, String)> {
        self.state.lock().leases.ended()
    }

    /// DHCP failover: end this node's copies of the other node's ended
    /// leases. Returns how many ended.
    pub fn apply_ended_leases(&self, ended: Vec<(IpAddr, String)>) -> usize {
        let count = self.state.lock().leases.apply_ended(ended);
        if count > 0 {
            self.dirty.notify_one();
        }
        count
    }

    /// DHCP failover: the bound leases this node gave out itself that the
    /// other node has not been seen to hold (never copies of its own).
    pub fn unshared_leases(&self) -> Vec<DhcpLease> {
        let now = chrono::Utc::now().timestamp();
        self.state
            .lock()
            .leases
            .unshared(now)
            .into_iter()
            .map(|l| DhcpLease {
                dns_name: String::new(),
                dns_records: Vec::new(),
                ..l
            })
            .collect()
    }

    /// The leases bound to a device now, for the other node.
    pub fn bound_leases(&self) -> Vec<DhcpLease> {
        let now = chrono::Utc::now().timestamp();
        self.state
            .lock()
            .leases
            .all()
            .filter(|l| l.state == leases::BOUND && l.expires > now)
            .map(|l| DhcpLease {
                dns_name: String::new(),
                dns_records: Vec::new(),
                ..l.clone()
            })
            .collect()
    }

    /// Start the background worker; it stops with `shutdown`, as do the
    /// listeners.
    pub fn start(self: &Arc<Self>, shutdown: CancellationToken) {
        let service = self.clone();
        tokio::spawn(async move {
            loop {
                let loud = tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = service.dirty.notified() => {
                        // Let a burst of changes settle.
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        true
                    }
                    _ = tokio::time::sleep(Duration::from_secs(30)) => false,
                };
                // Database writes and a zone reload (which may re-sign) do
                // not belong on an async worker.
                let sweeping = service.clone();
                let swept = tokio::task::spawn_blocking(move || sweeping.sweep(loud)).await;
                if let Err(e) = swept {
                    service
                        .logs
                        .error(LOG, format!("the lease clean-up failed: {e}"));
                }
            }
            if let Some(running) = service.running.lock().take() {
                running.token.cancel();
            }
        });
    }

    /// Use `settings`: scopes take effect at once, listeners are
    /// (re)started or stopped as needed.
    pub fn apply(self: &Arc<Self>, settings: &DhcpSettings) {
        {
            let mut state = self.state.lock();
            if state.settings.dns_zone.trim() != settings.dns_zone.trim() {
                state.leases.touch_all();
                self.dirty.notify_one();
            }
            state.settings = settings.clone();
        }
        let port = |p: u16, standard: u16| if p == 0 { standard } else { p };
        let serving = self.standby.lock().is_none();
        let wanted = Listening {
            v4: (serving && settings.enabled && settings.scopes.iter().any(|s| s.enabled))
                .then(|| port(settings.port_v4, 67)),
            v6: (serving && settings.enabled && settings.scopes_v6.iter().any(|s| s.enabled))
                .then(|| port(settings.port_v6, 547)),
        };
        let mut running = self.running.lock();
        if running.as_ref().map(|r| &r.listening) == Some(&wanted) {
            if !serving {
                // Nothing listens either way, but the scopes may have changed.
                let mut status = self.status.lock();
                status.v4 = "Off".to_string();
                status.v6 = "Off".to_string();
                drop(status);
                self.show_standby(settings);
            }
            return;
        }
        if let Some(old) = running.take() {
            old.token.cancel();
        }
        let token = CancellationToken::new();
        {
            let mut status = self.status.lock();
            status.v4 = self.listen_v4(wanted.v4, &token);
            status.v6 = self.listen_v6(wanted.v6, &token);
        }
        self.show_standby(settings);
        *running = Some(Running {
            listening: wanted,
            token,
        });
    }

    pub fn status(&self) -> DhcpStatus {
        self.status.lock().clone()
    }

    /// The leases, offers and declines, by address.
    pub fn leases(&self) -> Vec<DhcpLease> {
        self.state.lock().leases.all().cloned().collect()
    }

    pub fn lease(&self, address: &IpAddr) -> Option<DhcpLease> {
        self.state.lock().leases.get(address).cloned()
    }

    /// Forget the lease on `address`, if it passes `check`, and remove its
    /// DNS names. The device asks again when it next renews. Returns whether
    /// there was one.
    pub fn delete_lease(&self, address: &IpAddr, check: Check<'_, DhcpLease>) -> Result<bool> {
        let removed = {
            let mut state = self.state.lock();
            if state.leases.get(address).is_some_and(|now| !check(now)) {
                return Err(DaygleError::Changed("the lease".to_string()));
            }
            state.leases.remove(address)
        };
        let Some(mut lease) = removed else {
            return Ok(false);
        };
        let store = self.catalog.store();
        if ddns::unregister(store, &mut lease) {
            self.reload_zones();
        }
        store.delete_dhcp_lease(address)?;
        let mut state = self.state.lock();
        if state.leases.get(address).is_none() {
            // The removal is written out; nothing is left for the worker.
            state.leases.forget_change(address);
        } else {
            // A device took the address meanwhile, and the delete above may
            // have dropped its lease from the database: write it (again).
            state.leases.mark_changed(address);
            drop(state);
            self.dirty.notify_one();
        }
        Ok(true)
    }

    fn reload_zones(&self) {
        if let Err(e) = self.catalog.reload() {
            self.logs
                .warn(LOG, format!("zones could not be reloaded: {e}"));
        }
    }

    /// Expire leases, save changes and bring DNS names in line. `loud`
    /// logs registration problems (they are retried quietly later).
    fn sweep(&self, loud: bool) {
        let store = self.catalog.store();
        let now = chrono::Utc::now().timestamp();
        let mut state = self.state.lock();
        state.leases.expire(now);
        for address in state.leases.take_granted() {
            if let Some(lease) = state.leases.get(&address) {
                let who = match (lease.hw_address.as_str(), lease.hostname.as_str()) {
                    ("", "") => String::new(),
                    (hw, "") => format!(" to {hw}"),
                    ("", name) => format!(" to {name}"),
                    (hw, name) => format!(" to {name} ({hw})"),
                };
                self.logs.info(
                    LOG,
                    format!("{address} leased{who} in scope {}", lease.scope),
                );
            }
        }
        let changes: HashSet<IpAddr> = state.leases.take_changes().into_iter().collect();
        if self.standby.lock().is_some() {
            // The serving node registers the names (and its zone copies
            // here); only keep the leases.
            for address in changes {
                let result = match state.leases.get(&address) {
                    Some(lease) => store.put_dhcp_lease(lease),
                    None => store.delete_dhcp_lease(&address).map(|_| ()),
                };
                if let Err(e) = result {
                    self.logs
                        .warn(LOG, format!("lease {address} could not be saved: {e}"));
                }
            }
            return;
        }
        let zone = state.settings.dns_zone.trim().to_string();
        let mut ours: HashSet<String> = state
            .leases
            .all()
            .flat_map(|l| l.dns_records.iter().cloned())
            .collect();
        // Changed leases, bound ones still waiting for their name, and ended
        // ones whose name is still registered (e.g. kept while on standby).
        let mut look_at: Vec<IpAddr> = changes.iter().copied().collect();
        look_at.extend(
            state
                .leases
                .all()
                .filter(|l| !changes.contains(&l.address))
                .filter(|l| ddns::wanted_name(l, &zone).unwrap_or_default() != l.dns_name)
                .map(|l| l.address),
        );
        let mut zones_changed = false;
        for address in look_at {
            let Some(mut lease) = state.leases.get(&address).cloned() else {
                if let Err(e) = store.delete_dhcp_lease(&address) {
                    self.logs
                        .warn(LOG, format!("lease {address} could not be removed: {e}"));
                }
                continue;
            };
            let wanted = ddns::wanted_name(&lease, &zone);
            let in_place = wanted.as_deref() == Some(lease.dns_name.as_str())
                && ddns::registered(store, &lease);
            let mut modified = false;
            if !in_place {
                for id in &lease.dns_records {
                    ours.remove(id);
                }
                modified |= ddns::unregister(store, &mut lease);
                if let Some(name) = wanted {
                    match ddns::register(store, &zone, &name, &mut lease, &ours) {
                        Ok(()) => {
                            modified = true;
                            ours.extend(lease.dns_records.iter().cloned());
                        }
                        Err(e) if loud || changes.contains(&address) => self
                            .logs
                            .info(LOG, format!("{} gets no DNS name: {e}", lease.address)),
                        Err(_) => {}
                    }
                }
                zones_changed |= modified;
            }
            if modified || changes.contains(&address) {
                if let Err(e) = store.put_dhcp_lease(&lease) {
                    self.logs
                        .warn(LOG, format!("lease {address} could not be saved: {e}"));
                }
                state.leases.restore(lease);
            }
        }
        drop(state);
        if zones_changed {
            self.reload_zones();
        }
    }
}

/// Decode a hex string. Works on bytes, so a stored value with a stray
/// multi-byte character is rejected instead of panicking on a `str` slice
/// that splits it.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let digit = |b: u8| char::from(b).to_digit(16);
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| Some((digit(hi)? * 16 + digit(lo)?) as u8))
        .collect()
}

#[cfg(target_os = "linux")]
impl DhcpService {
    /// Note a handled request: wake the worker when leases changed.
    fn handled(&self, state: &State) {
        if state.leases.has_changes() {
            self.dirty.notify_one();
        }
    }

    /// The address to ping before sending `reply`: an offer, while probing,
    /// of an address that is not already this client's own lease.
    fn probe_target(
        &self,
        request: &dhcproto::v4::Message,
        reply: &dhcproto::v4::Message,
    ) -> Option<Ipv4Addr> {
        if !self.probing() || !reply.opts().has_msg_type(dhcproto::v4::MessageType::Offer) {
            return None;
        }
        let ip = reply.yiaddr();
        let id = v4::client_id(request);
        let now = chrono::Utc::now().timestamp();
        let own = self
            .state
            .lock()
            .leases
            .get(&IpAddr::V4(ip))
            .is_some_and(|l| l.client_id == id && l.state == leases::BOUND && l.expires > now);
        (!own).then_some(ip)
    }

    /// The addresses to ping before sending a DHCPv6 `reply`: those an
    /// Advertise offers, while probing, that are not already the client's.
    fn probe_targets_v6(
        &self,
        request: &dhcproto::v6::Message,
        reply: &dhcproto::v6::Message,
    ) -> Vec<std::net::Ipv6Addr> {
        if !self.probing() {
            return Vec::new();
        }
        let ids = v6::client_ids(request);
        let now = chrono::Utc::now().timestamp();
        let state = self.state.lock();
        v6::advertised(reply)
            .into_iter()
            .filter(|ip| {
                !state.leases.get(&IpAddr::V6(*ip)).is_some_and(|l| {
                    ids.contains(&l.client_id) && l.state == leases::BOUND && l.expires > now
                })
            })
            .collect()
    }

    /// Something answered on `address`: skip it for a while, as for a
    /// client's DHCPDECLINE.
    fn mark_in_use(&self, address: IpAddr) {
        let now = chrono::Utc::now().timestamp();
        let mut state = self.state.lock();
        let scope = state
            .leases
            .get(&address)
            .map(|l| l.scope.clone())
            .unwrap_or_default();
        state.leases.put(leases::lease(
            address,
            &scope,
            "in-use",
            "",
            "",
            leases::DECLINED,
            now + leases::DECLINE_SECS,
        ));
        drop(state);
        self.logs.warn(
            LOG,
            format!(
                "{address} answers pings though no lease here holds it: not offered for an hour"
            ),
        );
        self.dirty.notify_one();
    }

    fn listen_v4(self: &Arc<Self>, port: Option<u16>, token: &CancellationToken) -> String {
        let Some(port) = port else {
            return "Off".to_string();
        };
        let socket = match net::PktSocket::v4(port) {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("Cannot listen on UDP port {port}: {e}");
                self.logs.error(LOG, format!("DHCPv4: {msg}"));
                return msg;
            }
        };
        let service = self.clone();
        let token = token.clone();
        // Clients listen one port above the server (68 for 67); saturate so
        // a server on 65535 cannot overflow (a panic in debug builds, port 0
        // in release).
        let client_port = port.saturating_add(1);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let r = tokio::select! {
                    _ = token.cancelled() => return,
                    r = socket.recv_v4(&mut buf) => r,
                };
                let Ok(request) = dhcproto::v4::Message::from_bytes(&buf[..r.len]) else {
                    continue;
                };
                let mut answer = service.answer_v4(&request, &r);
                // Just after a takeover: an offered address someone answers
                // pings on is taken (the other node handed it out after the
                // last lease sync). Mark it and offer another.
                for _ in 0..3 {
                    let Some(ip) = answer
                        .as_ref()
                        .and_then(|(m, _, _)| service.probe_target(&request, m))
                    else {
                        break;
                    };
                    if !service.in_use(IpAddr::V4(ip)).await {
                        break;
                    }
                    service.mark_in_use(IpAddr::V4(ip));
                    answer = service.answer_v4(&request, &r);
                }
                let Some((reply, ifindex, source)) = answer else {
                    continue;
                };
                let Ok(bytes) = reply.to_vec() else { continue };
                let (to, ifindex) = match v4::destination(&request, &reply) {
                    v4::Destination::Relay(relay) => (SocketAddrV4::new(relay, r.from.port()), 0),
                    v4::Destination::Unicast(ip) => (SocketAddrV4::new(ip, client_port), 0),
                    v4::Destination::Broadcast => {
                        (SocketAddrV4::new(Ipv4Addr::BROADCAST, client_port), ifindex)
                    }
                };
                if let Err(e) = socket.send_v4(&bytes, to, ifindex, source).await {
                    tracing::debug!(error = %e, %to, "DHCPv4 reply not sent");
                }
            }
        });
        format!("Listening on UDP port {port}")
    }

    /// The reply to a DHCPv4 request, the interface and the source address
    /// to send it from.
    fn answer_v4(
        &self,
        request: &dhcproto::v4::Message,
        r: &net::Received<SocketAddrV4>,
    ) -> Option<(dhcproto::v4::Message, u32, Ipv4Addr)> {
        let IpAddr::V4(local) = r.local else {
            return None;
        };
        let interfaces = net::interfaces();
        let iface = interfaces.iter().find(|i| i.index == r.ifindex);
        let mut state = self.state.lock();
        let giaddr = request.giaddr();
        let (scope, server_ip) = state
            .settings
            .scopes
            .iter()
            .filter(|s| s.enabled)
            .find_map(|s| {
                let net = s.net()?;
                if !giaddr.is_unspecified() {
                    return net.contains(&giaddr).then_some((s.clone(), local));
                }
                let iface = iface?;
                let on_iface = if s.interface.trim().is_empty() {
                    iface.v4_in(&net).is_some()
                } else {
                    s.interface.trim() == iface.name
                };
                on_iface.then(|| (s.clone(), iface.v4_in(&net).unwrap_or(local)))
            })?;
        let ctx = v4::Context {
            net: scope.net()?,
            scope: &scope,
            server_ip,
            now: chrono::Utc::now().timestamp(),
        };
        let reply = v4::handle(&ctx, request, &mut state.leases);
        self.handled(&state);
        reply.map(|m| (m, r.ifindex, server_ip))
    }

    fn listen_v6(self: &Arc<Self>, port: Option<u16>, token: &CancellationToken) -> String {
        let Some(port) = port else {
            return "Off".to_string();
        };
        let socket = match net::PktSocket::v6(port) {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("Cannot listen on UDP port {port}: {e}");
                self.logs.error(LOG, format!("DHCPv6: {msg}"));
                return msg;
            }
        };
        let service = self.clone();
        let token = token.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let r = tokio::select! {
                    _ = token.cancelled() => return,
                    r = socket.recv_v6(&mut buf) => r,
                };
                // Relayed messages (Relay-forw, 12) are not served.
                if r.len == 0 || buf[0] == 12 {
                    continue;
                }
                let Ok(request) = dhcproto::v6::Message::from_bytes(&buf[..r.len]) else {
                    continue;
                };
                let mut answer = service.answer_v6(&request, r.ifindex);
                // Just after a takeover, as for DHCPv4: an advertised
                // address that answers pings is taken; mark it, advertise
                // another.
                for _ in 0..3 {
                    let targets = answer
                        .as_ref()
                        .map(|m| service.probe_targets_v6(&request, m))
                        .unwrap_or_default();
                    let mut taken = false;
                    for ip in targets {
                        if service.in_use(IpAddr::V6(ip)).await {
                            service.mark_in_use(IpAddr::V6(ip));
                            taken = true;
                        }
                    }
                    if !taken {
                        break;
                    }
                    answer = service.answer_v6(&request, r.ifindex);
                }
                let Some(reply) = answer else {
                    continue;
                };
                let Ok(bytes) = reply.to_vec() else { continue };
                if let Err(e) = socket.send_v6(&bytes, r.from).await {
                    tracing::debug!(error = %e, to = %r.from, "DHCPv6 reply not sent");
                }
            }
        });
        format!("Listening on UDP port {port}")
    }

    fn answer_v6(
        &self,
        request: &dhcproto::v6::Message,
        ifindex: u32,
    ) -> Option<dhcproto::v6::Message> {
        let interfaces = net::interfaces();
        let iface = interfaces.iter().find(|i| i.index == ifindex)?;
        let mut state = self.state.lock();
        let scope = state
            .settings
            .scopes_v6
            .iter()
            .filter(|s| s.enabled)
            .find(|s| {
                let Some(net) = s.net() else { return false };
                if s.interface.trim().is_empty() {
                    iface.v6_in(&net).is_some()
                } else {
                    s.interface.trim() == iface.name
                }
            })?
            .clone();
        let net = scope.net()?;
        let duid = state.duid.clone();
        let ctx = v6::Context {
            scope: &scope,
            net,
            server_duid: &duid,
            dns_default: iface.v6_in(&net),
            now: chrono::Utc::now().timestamp(),
        };
        let reply = v6::handle(&ctx, request, &mut state.leases);
        self.handled(&state);
        reply
    }
}

#[cfg(not(target_os = "linux"))]
impl DhcpService {
    fn listen_v4(self: &Arc<Self>, port: Option<u16>, _token: &CancellationToken) -> String {
        port.map_or("Off", |_| "Not supported on this platform")
            .to_string()
    }

    fn listen_v6(self: &Arc<Self>, port: Option<u16>, _token: &CancellationToken) -> String {
        port.map_or("Off", |_| "Not supported on this platform")
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::decode_hex;

    #[test]
    fn decode_hex_round_trips_and_rejects_bad_input() {
        assert_eq!(decode_hex("00ff1A"), Some(vec![0x00, 0xff, 0x1a]));
        assert_eq!(decode_hex(""), None);
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex("zz"), None);
        // A multi-byte character straddling a pair used to panic.
        assert_eq!(decode_hex("aé1"), None);
        assert_eq!(decode_hex("éé"), None);
    }
}
