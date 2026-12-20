//! The HA witness: a third party that settles which node may hold the
//! floating address when the two nodes cannot see each other.
//!
//! VRRP alone cannot: a node that hears no adverts takes the address, so a
//! partition leaves both nodes holding it. With a witness, a node may keep
//! or take the address only while it can reach its peer, or while it holds
//! the witness's **lease**, which one node holds at a time. A node that has
//! neither is put into keepalived's FAULT state, which releases the address.
//!
//! - The witness (`daygle-dns witness`) keeps one lease per pair, for
//!   [`LEASE_SECS`] plus [`GRACE_SECS`] after the request that took or
//!   renewed it. After a restart it grants nothing for that long, so a lease
//!   it forgot cannot be granted twice.
//! - A node counts its lease from when it **sent** the request, for
//!   [`LEASE_SECS`] less [`NODE_MARGIN_SECS`]: it stops relying on a lease
//!   before the witness could give it to the other node, however late the
//!   request arrived.
//! - Requests and responses are one UDP datagram each, signed with
//!   HMAC-SHA256 under a secret both nodes and the witness share. A
//!   response is bound to its request's nonce, and the witness refuses a
//!   nonce it has seen or a timestamp more than [`WINDOW_SECS`] away, so
//!   neither can be forged or replayed.
//!
//! This module is the protocol and the rules only; the sockets are in
//! `daygle-dns-api` (`ha_witness`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// How long a granted lease lasts, from the request.
pub const LEASE_SECS: u64 = 5;
/// The witness's extra wait before an unrenewed lease goes to another node:
/// covers the holder's health check noticing and keepalived releasing the
/// address.
pub const GRACE_SECS: u64 = 2;
/// How much sooner a node stops relying on its lease than the witness lets
/// it lapse.
pub const NODE_MARGIN_SECS: u64 = 1;
/// How recent the last answer from the peer must be for a node to keep the
/// address without the lease. The peer is asked every half second, so a
/// few lost packets do not count; and this plus the health check's
/// one-second interval stays below keepalived's master-down time (3 adverts
/// plus skew, about 3.6 s), so a node cut off from its peer is in FAULT
/// before it would take the address over.
pub const PEER_FRESH_SECS: f64 = 2.0;
/// How stale the peer's last answer may get before a node asks for the
/// lease (sooner than [`PEER_FRESH_SECS`], so it has the answer in time).
pub const PEER_ASK_SECS: f64 = 1.0;
/// How far a request's timestamp may be from the witness's clock.
pub const WINDOW_SECS: i64 = 30;
/// The witness's default UDP port.
pub const DEFAULT_PORT: u16 = 5399;
/// The shortest shared secret accepted.
pub const SECRET_MIN: usize = 16;

const REQUEST_CONTEXT: &[u8] = b"daygle-dns ha witness request\0";
const RESPONSE_CONTEXT: &[u8] = b"daygle-dns ha witness response\0";

/// What a node asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Take the lease, or renew it.
    Acquire,
    /// Give the lease up (the node no longer needs it).
    Release,
}

/// A node's request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The pair: both nodes send the same (their floating address).
    pub group: String,
    /// The node asking.
    pub node: String,
    pub action: Action,
    /// Unix seconds when sent.
    pub ts: i64,
    /// 32 hex digits, fresh for each request.
    pub nonce: String,
}

/// The witness's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    /// The request's nonce.
    pub nonce: String,
    /// Whether the asking node holds the lease now.
    pub granted: bool,
    /// Who holds it (when anyone does).
    #[serde(default)]
    pub holder: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    body: String,
    mac: String,
}

fn mac(secret: &str, context: &[u8], body: &str) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key length");
    mac.update(context);
    mac.update(body.as_bytes());
    mac
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn seal<T: Serialize>(secret: &str, context: &[u8], value: &T) -> Vec<u8> {
    let body = serde_json::to_string(value).expect("plain structs serialize");
    let tag = mac(secret, context, &body).finalize().into_bytes();
    serde_json::to_vec(&Envelope {
        body,
        mac: hex(&tag),
    })
    .expect("plain structs serialize")
}

fn open<T: for<'de> Deserialize<'de>>(
    secret: &str,
    context: &[u8],
    datagram: &[u8],
) -> Result<T, String> {
    let envelope: Envelope =
        serde_json::from_slice(datagram).map_err(|_| "not a witness message".to_string())?;
    let tag = unhex(&envelope.mac).ok_or("bad signature")?;
    mac(secret, context, &envelope.body)
        .verify_slice(&tag)
        .map_err(|_| "bad signature (is the shared secret the same?)".to_string())?;
    serde_json::from_str(&envelope.body).map_err(|e| format!("bad witness message: {e}"))
}

/// A fresh nonce.
pub fn nonce() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the OS random source works");
    hex(&bytes)
}

/// The signed datagram for `request`.
pub fn seal_request(secret: &str, request: &Request) -> Vec<u8> {
    seal(secret, REQUEST_CONTEXT, request)
}

/// The signed datagram for `response`.
pub fn seal_response(secret: &str, response: &Response) -> Vec<u8> {
    seal(secret, RESPONSE_CONTEXT, response)
}

/// Check and read a request (the witness side).
pub fn open_request(secret: &str, datagram: &[u8]) -> Result<Request, String> {
    let request: Request = open(secret, REQUEST_CONTEXT, datagram)?;
    if !valid_name(&request.group) || !valid_name(&request.node) {
        return Err("bad group or node name".into());
    }
    if request.nonce.len() != 32 || !request.nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad nonce".into());
    }
    Ok(request)
}

/// Check and read the response to the request with `nonce` (the node side).
pub fn open_response(secret: &str, datagram: &[u8], nonce: &str) -> Result<Response, String> {
    let response: Response = open(secret, RESPONSE_CONTEXT, datagram)?;
    if response.nonce != nonce {
        return Err("the response is for another request".into());
    }
    Ok(response)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:/[]".contains(&b))
}

/// A shared secret: at least [`SECRET_MIN`] printable characters, no spaces.
pub fn valid_secret(secret: &str) -> bool {
    secret.len() >= SECRET_MIN
        && secret.len() <= 256
        && secret.bytes().all(|b| b.is_ascii_graphic())
}

struct Lease {
    holder: String,
    until: Instant,
}

/// The witness's leases, one per pair.
pub struct WitnessState {
    started: Instant,
    leases: HashMap<String, Lease>,
    nonces: HashMap<String, Instant>,
}

impl WitnessState {
    pub fn new(now: Instant) -> Self {
        Self {
            started: now,
            leases: HashMap::new(),
            nonces: HashMap::new(),
        }
    }

    /// Answer `request`, received at `now` (and `unix_now` by the wall
    /// clock). `None`: drop it unanswered (stale, or a replay).
    pub fn handle(&mut self, request: &Request, now: Instant, unix_now: i64) -> Option<Response> {
        if (request.ts - unix_now).abs() > WINDOW_SECS {
            return None;
        }
        let window = Duration::from_secs(2 * WINDOW_SECS as u64 + 1);
        self.nonces
            .retain(|_, seen| now.duration_since(*seen) <= window);
        if self.nonces.insert(request.nonce.clone(), now).is_some() {
            return None;
        }
        let hold = Duration::from_secs(LEASE_SECS + GRACE_SECS);
        let lease = self.leases.get(&request.group);
        let live = lease.filter(|l| now < l.until);
        let granted = match request.action {
            Action::Acquire => {
                // After a restart, wait out any lease granted before it.
                let settled = now.duration_since(self.started) >= hold;
                let free = live.is_none_or(|l| l.holder == request.node);
                if settled && free {
                    self.leases.insert(
                        request.group.clone(),
                        Lease {
                            holder: request.node.clone(),
                            until: now + hold,
                        },
                    );
                    true
                } else {
                    false
                }
            }
            Action::Release => {
                if live.is_some_and(|l| l.holder == request.node) {
                    self.leases.remove(&request.group);
                }
                false
            }
        };
        let holder = self
            .leases
            .get(&request.group)
            .filter(|l| now < l.until)
            .map(|l| l.holder.clone());
        Some(Response {
            nonce: request.nonce.clone(),
            granted,
            holder,
        })
    }
}

/// Seconds since boot (`CLOCK_BOOTTIME`, from `/proc/uptime`): steady
/// across wall-clock changes and suspend, and the same for every process on
/// the host, so the server and `ha-check` compare times through a file.
pub fn boot_secs() -> Option<f64> {
    std::fs::read_to_string("/proc/uptime")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// This boot's identity (`/proc/sys/kernel/random/boot_id`). Boot seconds
/// start again at each boot, so the status file names the boot it was
/// written in and a file from an earlier boot is never read as current.
pub fn boot_id() -> Option<String> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let id = id.trim();
    (!id.is_empty() && !id.contains(char::is_whitespace)).then(|| id.to_string())
}

/// What the node's witness client last knew, as boot seconds.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GateState {
    /// Until when this node holds the lease (0: it does not).
    pub lease_until: f64,
    /// When the peer last answered (0: never).
    pub peer_seen: f64,
}

impl GateState {
    /// The status file's text, for the boot `boot`.
    pub fn to_file(self, boot: &str) -> String {
        format!("{boot} {:.3} {:.3}\n", self.lease_until, self.peer_seen)
    }

    /// Reads a status file written in the boot `boot`; `None` for a file
    /// from another boot or one that cannot be read.
    pub fn parse(text: &str, boot: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        if parts.next()? != boot {
            return None;
        }
        let lease_until: f64 = parts.next()?.parse().ok()?;
        let peer_seen: f64 = parts.next()?.parse().ok()?;
        (lease_until.is_finite() && peer_seen.is_finite()).then_some(Self {
            lease_until,
            peer_seen,
        })
    }

    /// Whether this node may hold the floating address at `now`: it holds
    /// the lease, or its peer answered recently. A time later than any the
    /// client can write (a lease beyond its length, an answer in the
    /// future) allows nothing.
    pub fn allows(self, now: f64) -> Result<&'static str, &'static str> {
        if self.lease_until > now + LEASE_SECS as f64 || self.peer_seen > now {
            Err("the witness status file holds times later than now")
        } else if self.lease_until > now {
            Ok("this node holds the witness lease")
        } else if now - self.peer_seen < PEER_FRESH_SECS && self.peer_seen > 0.0 {
            Ok("the peer answers")
        } else {
            Err("the peer does not answer and the witness lease is held elsewhere or out of reach")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "a-shared-secret-of-some-length";

    fn request(node: &str, action: Action, ts: i64) -> Request {
        Request {
            group: "192.0.2.5/24".into(),
            node: node.into(),
            action,
            ts,
            nonce: nonce(),
        }
    }

    #[test]
    fn messages_are_signed_and_bound_to_their_request() {
        let req = request("dns1", Action::Acquire, 100);
        let wire = seal_request(SECRET, &req);
        assert_eq!(open_request(SECRET, &wire).unwrap(), req);
        assert!(open_request("another-secret-entirely", &wire).is_err());
        // A tampered body fails the signature.
        let tampered = String::from_utf8(wire.clone())
            .unwrap()
            .replace("dns1", "dns2");
        assert!(open_request(SECRET, tampered.as_bytes()).is_err());
        // A response signs differently from a request: one cannot pose as
        // the other.
        assert!(open_response(SECRET, &wire, &req.nonce).is_err());
        let resp = Response {
            nonce: req.nonce.clone(),
            granted: true,
            holder: Some("dns1".into()),
        };
        let wire = seal_response(SECRET, &resp);
        assert_eq!(open_response(SECRET, &wire, &req.nonce).unwrap(), resp);
        assert!(open_response(SECRET, &wire, &nonce()).is_err());
        assert!(open_request(SECRET, &wire).is_err());
    }

    #[test]
    fn one_node_holds_the_lease_until_it_lapses_or_is_released() {
        let t0 = Instant::now();
        let mut w = WitnessState::new(t0);
        let settle = Duration::from_secs(LEASE_SECS + GRACE_SECS);
        // Just restarted: nothing is granted until earlier leases lapsed.
        let r = w
            .handle(&request("dns1", Action::Acquire, 0), t0, 0)
            .unwrap();
        assert!(!r.granted);
        let t = t0 + settle;
        let r = w
            .handle(&request("dns1", Action::Acquire, 0), t, 0)
            .unwrap();
        assert!(r.granted);
        // The other node is refused while it lasts, and told who holds it.
        let r = w
            .handle(&request("dns2", Action::Acquire, 0), t, 0)
            .unwrap();
        assert_eq!((r.granted, r.holder.as_deref()), (false, Some("dns1")));
        // Renewed by its holder.
        let t = t + Duration::from_secs(3);
        assert!(
            w.handle(&request("dns1", Action::Acquire, 0), t, 0)
                .unwrap()
                .granted
        );
        let renewed = t;
        // Not yet lapsed: the grace still counts.
        let t = renewed + Duration::from_secs(LEASE_SECS + GRACE_SECS) - Duration::from_millis(1);
        assert!(
            !w.handle(&request("dns2", Action::Acquire, 0), t, 0)
                .unwrap()
                .granted
        );
        // Lapsed: the other node takes it.
        let t = renewed + Duration::from_secs(LEASE_SECS + GRACE_SECS);
        assert!(
            w.handle(&request("dns2", Action::Acquire, 0), t, 0)
                .unwrap()
                .granted
        );
        // Only the holder can release it.
        w.handle(&request("dns1", Action::Release, 0), t, 0)
            .unwrap();
        assert!(
            !w.handle(&request("dns1", Action::Acquire, 0), t, 0)
                .unwrap()
                .granted
        );
        let r = w
            .handle(&request("dns2", Action::Release, 0), t, 0)
            .unwrap();
        assert_eq!(r.holder, None);
        assert!(
            w.handle(&request("dns1", Action::Acquire, 0), t, 0)
                .unwrap()
                .granted
        );
        // Another pair has its own lease.
        let mut other = request("dns2", Action::Acquire, 0);
        other.group = "198.51.100.5/24".into();
        assert!(w.handle(&other, t, 0).unwrap().granted);
    }

    #[test]
    fn stale_and_replayed_requests_go_unanswered() {
        let t0 = Instant::now();
        let mut w = WitnessState::new(t0);
        let t = t0 + Duration::from_secs(LEASE_SECS + GRACE_SECS);
        assert!(w
            .handle(
                &request("dns1", Action::Acquire, 1000 - WINDOW_SECS - 1),
                t,
                1000
            )
            .is_none());
        let req = request("dns1", Action::Acquire, 1000);
        assert!(w.handle(&req, t, 1000).is_some());
        assert!(w.handle(&req, t, 1000).is_none(), "a replay is dropped");
    }

    #[test]
    fn the_gate_needs_the_lease_or_a_recent_answer_from_the_peer() {
        let gate = |lease_until, peer_seen| GateState {
            lease_until,
            peer_seen,
        };
        assert!(gate(0.0, 0.0).allows(100.0).is_err());
        assert!(gate(100.5, 0.0).allows(100.0).is_ok());
        assert!(gate(99.0, 99.0).allows(100.0).is_ok());
        assert!(gate(99.0, 100.0 - PEER_FRESH_SECS).allows(100.0).is_err());
        // Times later than the client could write allow nothing: a lease
        // beyond its length, or an answer from the future.
        assert!(gate(100.0 + LEASE_SECS as f64 + 1.0, 0.0)
            .allows(100.0)
            .is_err());
        assert!(gate(0.0, 150.0).allows(100.0).is_err());
        let state = gate(12.5, 7.25);
        assert_eq!(
            GateState::parse(&state.to_file("boot-a"), "boot-a"),
            Some(state)
        );
        // A file from an earlier boot is not read: its times count from
        // that boot's start.
        assert_eq!(GateState::parse(&state.to_file("boot-a"), "boot-b"), None);
        assert_eq!(GateState::parse("junk", "boot-a"), None);
        assert_eq!(GateState::parse("boot-a NaN 1", "boot-a"), None);
    }

    #[test]
    fn secrets() {
        assert!(!valid_secret("short"));
        assert!(!valid_secret("has a space in it somewhere"));
        assert!(valid_secret(SECRET));
    }
}
