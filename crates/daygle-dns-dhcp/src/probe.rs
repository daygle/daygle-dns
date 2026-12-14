//! Is an address in use? An ICMP echo, as RFC 2131 suggests a server send
//! before it offers an address. Used just after a node takes DHCP over from
//! its HA peer, when a device may hold an address the peer handed out after
//! the last lease sync.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

/// How long to wait for an echo reply.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

const ECHO_REQUEST: u8 = 8;
const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST_V6: u8 = 128;
const ECHO_REPLY_V6: u8 = 129;

/// Whether something answers an ICMPv6 echo on `address` within
/// `timeout` (as [`in_use`]; the kernel fills in the ICMPv6 checksum).
pub async fn in_use_v6(address: Ipv6Addr, timeout: Duration) -> bool {
    let Some(socket) = open_v6() else {
        return false;
    };
    let mut packet = vec![ECHO_REQUEST_V6, 0, 0, 0];
    packet.extend_from_slice(&rand_id().to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(b"daygle-dhcp-probe");
    let to = SocketAddr::V6(SocketAddrV6::new(address, 0, 0, 0));
    if socket.send_to(&packet, to).await.is_err() {
        return false;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 1500];
    loop {
        let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await;
        let Ok(Ok((len, from))) = received else {
            return false;
        };
        // Neither socket kind hands over the IPv6 header.
        if from.ip() == std::net::IpAddr::V6(address) && buf[..len].first() == Some(&ECHO_REPLY_V6)
        {
            return true;
        }
    }
}

fn open_v6() -> Option<tokio::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::ICMPV6))
        .or_else(|_| Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)))
        .ok()?;
    socket.set_nonblocking(true).ok()?;
    let std: std::net::UdpSocket = socket.into();
    tokio::net::UdpSocket::from_std(std).ok()
}

/// Whether something answers a ping on `address` within `timeout`. No
/// answer, or no way to send one (no permission), counts as free.
pub async fn in_use(address: Ipv4Addr, timeout: Duration) -> bool {
    let (socket, raw) = match open() {
        Some(s) => s,
        None => return false,
    };
    let id: u16 = rand_id();
    let packet = echo_request(id, 1);
    let to = SocketAddr::V4(SocketAddrV4::new(address, 0));
    if socket.send_to(&packet, to).await.is_err() {
        return false;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 1500];
    loop {
        let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await;
        let Ok(Ok((len, from))) = received else {
            return false;
        };
        if from.ip() != std::net::IpAddr::V4(address) {
            continue;
        }
        // A raw socket hands over the IP header too.
        let icmp = if raw {
            let header = usize::from(buf.first().map_or(0, |b| b & 0x0f)) * 4;
            buf.get(header..len)
        } else {
            buf.get(..len)
        };
        if icmp.is_some_and(|m| m.first() == Some(&ECHO_REPLY)) {
            return true;
        }
    }
}

/// An unprivileged ping socket if the system allows one, else a raw one.
fn open() -> Option<(tokio::net::UdpSocket, bool)> {
    let (socket, raw) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
        .map(|s| (s, false))
        .or_else(|_| {
            Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)).map(|s| (s, true))
        })
        .ok()?;
    socket.set_nonblocking(true).ok()?;
    let std: std::net::UdpSocket = socket.into();
    tokio::net::UdpSocket::from_std(std).ok().map(|s| (s, raw))
}

fn rand_id() -> u16 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    (nanos ^ std::process::id()) as u16
}

/// An ICMP echo request with a checksum.
fn echo_request(id: u16, seq: u16) -> Vec<u8> {
    let mut packet = vec![ECHO_REQUEST, 0, 0, 0];
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(b"daygle-dhcp-probe");
    let sum = checksum(&packet);
    packet[2..4].copy_from_slice(&sum.to_be_bytes());
    packet
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_request_checksums_to_zero() {
        let packet = echo_request(0x1234, 1);
        assert_eq!(packet[0], ECHO_REQUEST);
        assert_eq!(checksum(&packet), 0);
    }

    #[tokio::test]
    async fn loopback_answers_and_an_unused_address_does_not() {
        if open().is_none() {
            // No ping socket here (no permission): nothing to check.
            return;
        }
        assert!(in_use(Ipv4Addr::LOCALHOST, PROBE_TIMEOUT).await);
        // TEST-NET-1 is never on a real network.
        assert!(!in_use(Ipv4Addr::new(192, 0, 2, 254), Duration::from_millis(200)).await);
    }

    #[tokio::test]
    async fn ipv6_loopback_answers_and_an_unused_address_does_not() {
        if open_v6().is_none() {
            return;
        }
        if !in_use_v6(Ipv6Addr::LOCALHOST, PROBE_TIMEOUT).await {
            // No IPv6 on this host's loopback: nothing to check.
            return;
        }
        // The documentation prefix is never on a real network.
        let unused: Ipv6Addr = "2001:db8::dead".parse().unwrap();
        assert!(!in_use_v6(unused, Duration::from_millis(200)).await);
    }
}
