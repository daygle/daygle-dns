//! The HA witness over the network: the witness's own loop
//! (`daygle-dns witness`) and each node's client.
//!
//! The rules are in [`daygle_dns_core::ha::witness`]. Every half second a
//! node that uses a witness:
//!
//! 1. asks its peer's DNS server a question (any answer means the peer is
//!    there);
//! 2. runs its own DNS health check (the one `daygle-dns ha-check` runs);
//! 3. asks the witness for the lease while it holds the floating address or
//!    has not heard from its peer for [`PEER_ASK_SECS`], and gives the lease
//!    up otherwise. A node whose own DNS fails [`LOCAL_FAILURES`] checks in a
//!    row gives the lease up too, so a healthy peer can take it and the
//!    floating address;
//! 4. writes what it knows to `<ha dir>/witness`, which keepalived's
//!    `daygle-dns ha-check --witness` reads to decide whether this node may
//!    hold the address.
//!
//! If this server stops, the file goes stale and the check fails, so a node
//! whose server is gone cannot keep the address on an old lease.

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use daygle_dns_core::config::DaygleConfig;

use daygle_dns_core::ha::witness::{
    self, Action, GateState, Request, Response, WitnessState, LEASE_SECS, NODE_MARGIN_SECS,
    PEER_ASK_SECS,
};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use crate::AppState;

/// How often a node checks its peer and the witness.
const TICK: Duration = Duration::from_millis(500);
/// How long one question to the peer or the witness may take.
const ASK_TIMEOUT: Duration = Duration::from_millis(400);
/// How long the witness may be out of reach before an alert.
const ALERT_AFTER: Duration = Duration::from_secs(30);

/// How many local DNS checks in a row must fail before a node gives up the
/// lease: one lost answer is not a failure of the server.
pub const LOCAL_FAILURES: u32 = 2;

/// The node's own DNS health check: whether this server answers.
pub type LocalHealth =
    Arc<dyn Fn(Arc<DaygleConfig>) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// The identity a node gives the witness: `name/peer`. Two nodes may share
/// a name (a cloned host name, the same `node_name`), so it also names the
/// peer address: each node's peer is the other node, so the two differ.
/// The name keeps only the characters the witness accepts and is cut short
/// to leave room for the address.
fn identity(name: &str, peer: std::net::IpAddr) -> String {
    let peer = peer.to_string();
    let room = 64 - 1 - peer.len();
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .take(room)
        .collect();
    let name = if name.is_empty() {
        "node".to_string()
    } else {
        name
    };
    format!("{name}/{peer}")
}

/// The node name in an identity from [`identity`].
fn identity_name(identity: &str) -> &str {
    identity.rsplit_once('/').map_or(identity, |(name, _)| name)
}

/// The name of the status file in the HA directory.
pub const STATUS_FILE: &str = "witness";

/// The witness: answer lease requests on `socket` until `shutdown`.
pub async fn serve(socket: UdpSocket, secret: String, shutdown: CancellationToken) {
    let mut state = WitnessState::new(Instant::now());
    let mut buf = vec![0u8; 2048];
    loop {
        let (len, from) = tokio::select! {
            _ = shutdown.cancelled() => return,
            received = socket.recv_from(&mut buf) => match received {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!("witness: receive failed: {e}");
                    continue;
                }
            },
        };
        let request = match witness::open_request(&secret, &buf[..len]) {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!("witness: ignored a datagram from {from}: {e}");
                continue;
            }
        };
        let unix_now = chrono::Utc::now().timestamp();
        let Some(response) = state.handle(&request, Instant::now(), unix_now) else {
            tracing::debug!("witness: ignored a stale or repeated request from {from}");
            continue;
        };
        if response.granted {
            tracing::debug!(group = %request.group, node = %request.node, "lease granted");
        }
        if let Err(e) = socket
            .send_to(&witness::seal_response(&secret, &response), from)
            .await
        {
            tracing::debug!("witness: cannot answer {from}: {e}");
        }
    }
}

/// Ask the witness at `addr` once.
pub async fn ask(
    addr: SocketAddr,
    secret: &str,
    group: &str,
    node: &str,
    action: Action,
) -> Result<Response, String> {
    let request = Request {
        group: group.to_string(),
        node: node.to_string(),
        action,
        ts: chrono::Utc::now().timestamp(),
        nonce: witness::nonce(),
    };
    let socket = bound_for(addr).await?;
    socket.connect(addr).await.map_err(|e| e.to_string())?;
    socket
        .send(&witness::seal_request(secret, &request))
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 2048];
    let deadline = tokio::time::Instant::now() + ASK_TIMEOUT;
    loop {
        let len = tokio::time::timeout_at(deadline, socket.recv(&mut buf))
            .await
            .map_err(|_| format!("no answer from the witness at {addr}"))?
            .map_err(|e| format!("the witness at {addr}: {e}"))?;
        // Anything that is not the answer to this request is ignored.
        if let Ok(response) = witness::open_response(secret, &buf[..len], &request.nonce) {
            return Ok(response);
        }
    }
}

async fn bound_for(addr: SocketAddr) -> Result<UdpSocket, String> {
    let any: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().expect("literal")
    } else {
        "[::]:0".parse().expect("literal")
    };
    UdpSocket::bind(any).await.map_err(|e| e.to_string())
}

/// Whether the peer's DNS server at `addr` answers (any answer to this
/// question: the peer is there).
pub async fn peer_answers(addr: SocketAddr) -> bool {
    let id: u16 = rand::random();
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.add_query(Query::query(Name::root(), RecordType::SOA));
    let Ok(bytes) = msg.to_vec() else {
        return false;
    };
    let Ok(socket) = bound_for(addr).await else {
        return false;
    };
    if socket.connect(addr).await.is_err() || socket.send(&bytes).await.is_err() {
        return false;
    }
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + ASK_TIMEOUT;
    loop {
        match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
            Ok(Ok(len)) => {
                if Message::from_vec(&buf[..len]).is_ok_and(|reply| {
                    reply.metadata.id == id && reply.metadata.message_type == MessageType::Response
                }) {
                    return true;
                }
            }
            _ => return false,
        }
    }
}

/// What the HA page shows about the witness.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct WitnessStatus {
    /// The witness answered the last request.
    pub reachable: bool,
    /// Who holds the lease, as the witness last said.
    pub holder: Option<String>,
    /// This node holds the lease now.
    pub lease: bool,
    /// The peer answered recently.
    pub peer: bool,
    /// Whether this node may hold the floating address now.
    pub allowed: bool,
    /// This node's own DNS health check passes (a node that fails it gives
    /// the lease up).
    pub local: bool,
    /// The last problem reaching the witness.
    pub error: String,
}

/// The pair's name at the witness: the floating address, the same on both
/// nodes.
fn group(settings: &daygle_dns_core::ha::HaSettings) -> Option<String> {
    daygle_dns_core::ha::parse_virtual_address(&settings.virtual_address)
        .ok()
        .map(|net| net.to_string())
}

fn write_status(dir: &Path, gate: GateState) {
    let Some(boot) = witness::boot_id() else {
        return;
    };
    if !dir.is_dir() {
        return;
    }
    let path = dir.join(STATUS_FILE);
    let tmp = dir.join(".witness.tmp");
    if std::fs::write(&tmp, gate.to_file(&boot)).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

/// A node: keep the witness status file current while HA uses a witness.
pub async fn run(state: AppState, shutdown: CancellationToken, local_health: LocalHealth) {
    let mut gate = GateState::default();
    let mut local_failures = 0u32;
    let mut unreachable_since: Option<Instant> = None;
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = ticker.tick() => {}
        }
        let config = state.config.load_full();
        let ha = &config.ha;
        let dir = crate::ha::ha_dir(&config);
        let (Some(addr), Some(group), Some(peer), true) =
            (ha.witness_addr(), group(ha), ha.peer_ip(), ha.enabled)
        else {
            if state.ha.witness.lock().take().is_some() {
                let _ = std::fs::remove_file(dir.join(STATUS_FILE));
                daygle_dns_core::alerts::resolve("ha:witness");
            }
            gate = GateState::default();
            local_failures = 0;
            unreachable_since = None;
            continue;
        };
        let Some(now) = witness::boot_secs() else {
            continue;
        };
        let node = identity(&ha.display_name(), peer);
        let holds = crate::ha::holds_vip(&state, ha);
        let peer_addr = SocketAddr::new(peer, config.server.port);
        // Whether the lease is needed is decided on what was known before
        // this tick's answers, so both questions go out together.
        let local_ok = local_failures < LOCAL_FAILURES;
        let need = local_ok && (holds || now - gate.peer_seen >= PEER_ASK_SECS);
        if !local_ok {
            // This node's server does not answer: it claims no lease, so
            // the address goes to the peer, which does.
            gate.lease_until = 0.0;
        }
        let action = if need {
            Action::Acquire
        } else {
            Action::Release
        };
        let sent = now;
        let (peer_ok, answer, local) = tokio::join!(
            peer_answers(peer_addr),
            ask(addr, &ha.witness_secret, &group, &node, action),
            local_health(config.clone())
        );
        local_failures = if local {
            0
        } else {
            local_failures.saturating_add(1)
        };
        if peer_ok {
            gate.peer_seen = witness::boot_secs().unwrap_or(now);
        }
        let mut status = state.ha.witness.lock().clone().unwrap_or_default();
        match answer {
            Ok(response) => {
                gate.lease_until = if response.granted && need {
                    sent + (LEASE_SECS - NODE_MARGIN_SECS) as f64
                } else {
                    0.0
                };
                status.reachable = true;
                status.holder = response.holder.map(|h| identity_name(&h).to_string());
                status.error.clear();
                if unreachable_since.take().is_some() {
                    daygle_dns_core::alerts::resolve("ha:witness");
                }
            }
            Err(e) => {
                // An unanswered request changes nothing: a lease this node
                // holds runs out on its own.
                status.reachable = false;
                status.error = e;
                let since = *unreachable_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= ALERT_AFTER {
                    daygle_dns_core::alerts::raise(
                        daygle_dns_core::alerts::AlertKind::HighAvailability,
                        "ha:witness",
                        "The HA witness does not answer",
                        format!(
                            "{node} has had no answer from the witness at {addr} for over {} seconds. While the two nodes reach each other nothing changes, but if they are also cut off from each other neither will hold the floating address.",
                            ALERT_AFTER.as_secs()
                        ),
                    );
                }
            }
        }
        write_status(&dir, gate);
        let after = witness::boot_secs().unwrap_or(now);
        status.lease = gate.lease_until > after;
        status.peer = after - gate.peer_seen < witness::PEER_FRESH_SECS && gate.peer_seen > 0.0;
        status.allowed = gate.allows(after).is_ok();
        status.local = local_failures < LOCAL_FAILURES;
        *state.ha.witness.lock() = Some(status);
    }
}

/// `daygle-dns ha-check --witness`: whether this node may hold the floating
/// address, from the status file the server keeps.
pub fn gate(config: &daygle_dns_core::config::DaygleConfig) -> Result<&'static str, String> {
    let path = crate::ha::ha_dir(config).join(STATUS_FILE);
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "no witness status at {} ({e}): is the server running?",
            path.display()
        )
    })?;
    let boot = witness::boot_id().ok_or("cannot read this boot's identity")?;
    let gate = GateState::parse(&text, &boot)
        .ok_or("the witness status file is unreadable or from an earlier boot")?;
    let now = witness::boot_secs().ok_or("cannot read the time since boot")?;
    gate.allows(now).map_err(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "a-shared-secret-of-some-length";

    #[tokio::test]
    async fn a_node_asks_the_witness_over_udp() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        tokio::spawn(serve(socket, SECRET.to_string(), shutdown.clone()));
        // Just started: it grants nothing yet, but it answers.
        let r = ask(addr, SECRET, "192.0.2.5/24", "dns1", Action::Acquire)
            .await
            .unwrap();
        assert!(!r.granted);
        // A wrong secret gets no answer at all.
        assert!(ask(
            addr,
            "not-the-shared-secret!",
            "192.0.2.5/24",
            "dns1",
            Action::Acquire
        )
        .await
        .is_err());
        shutdown.cancel();
    }

    #[tokio::test]
    async fn the_peer_probe_needs_a_dns_answer() {
        // Nothing listening: no answer.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(!peer_answers(silent.local_addr().unwrap()).await);
    }

    #[test]
    fn two_nodes_with_one_name_are_still_two_identities() {
        let a = identity("dns", "192.0.2.2".parse().unwrap());
        let b = identity("dns", "192.0.2.1".parse().unwrap());
        assert_ne!(a, b);
        assert_eq!(identity_name(&a), "dns");
        assert_eq!(identity_name("old-style"), "old-style");
        // Any name and address make an identity the witness accepts.
        let long = identity(
            &"name with spaces (and more) ".repeat(4),
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
        );
        for node in [&a, &long, &identity("", "192.0.2.1".parse().unwrap())] {
            let req = Request {
                group: "192.0.2.5/24".into(),
                node: node.clone(),
                action: Action::Acquire,
                ts: 1000,
                nonce: witness::nonce(),
            };
            let wire = witness::seal_request(SECRET, &req);
            assert_eq!(witness::open_request(SECRET, &wire).unwrap(), req, "{node}");
        }
        // The witness grants the lease to one of them only.
        let mut w = WitnessState::new(Instant::now() - Duration::from_secs(60));
        let ask = |node: &str| Request {
            group: "192.0.2.5/24".into(),
            node: node.into(),
            action: Action::Acquire,
            ts: 1000,
            nonce: witness::nonce(),
        };
        assert!(w.handle(&ask(&a), Instant::now(), 1000).unwrap().granted);
        assert!(!w.handle(&ask(&b), Instant::now(), 1000).unwrap().granted);
    }
}
