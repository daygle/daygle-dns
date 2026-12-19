//! `daygle-dns ha-check`: does this node actually answer DNS?
//!
//! keepalived runs it every two seconds (`vrrp_script`); a failure lowers the
//! node's VRRP priority so the other node takes the floating address. It
//! reads the listener configuration and, read-only, the saved floating
//! address and local zone from the database. No API or token is needed.
//!
//! The question is the SOA of the first local primary zone (on a backup,
//! of a replicated zone that has been transferred), which needs nothing
//! beyond this server. With no such zone it asks for the root's NS with
//! recursion desired. A response with a non-error RCODE (NOERROR or
//! NXDOMAIN) within the timeout passes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use daygle_dns_core::config::DaygleConfig;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};

/// How long one check waits for the answer.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(1);

/// Where the check sends its query: loopback when the server listens on a
/// wildcard (or on loopback itself), else the first configured address.
///
/// Never the floating address: on the node that does not hold it, that
/// address belongs to the peer, so the check would test the peer's server
/// and a stopped local server could still pass and take the address over.
pub fn target(config: &DaygleConfig) -> Result<SocketAddr, String> {
    let saved =
        daygle_dns_authoritative::ha_store::health_check_inputs(&config.authoritative.database)
            .unwrap_or_default();
    probe_target(config, saved.virtual_address.as_deref())
}

fn probe_target(config: &DaygleConfig, saved: Option<&str>) -> Result<SocketAddr, String> {
    let floating =
        daygle_dns_core::ha::parse_virtual_address(saved.unwrap_or(&config.ha.virtual_address))
            .ok()
            .map(|net| net.addr());
    let addrs: Vec<SocketAddr> =
        daygle_dns_core::config::listen_socket_addrs(&config.server.listen, config.server.port)?
            .into_iter()
            .filter(|a| Some(a.ip()) != floating)
            .collect();
    let first = addrs.first().ok_or(
        "server.listen names only the floating address: also listen on this node's own address (or loopback) so the health check reaches this node's server",
    )?;
    let ip = match first.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => {
            if config.server.ipv6_only {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            }
        }
        ip => addrs
            .iter()
            .map(|a| a.ip())
            .find(|ip| ip.is_loopback())
            .unwrap_or(ip),
    };
    Ok(SocketAddr::new(ip, first.port()))
}

/// The question to ask: `(name, type, recursion desired)`.
pub fn question(config: &DaygleConfig) -> (String, RecordType, bool) {
    probe_question(
        daygle_dns_authoritative::ha_store::health_check_zone(&config.authoritative.database)
            .ok()
            .flatten(),
    )
}

fn probe_question(zone: Option<String>) -> (String, RecordType, bool) {
    match zone {
        Some(zone) => (zone, RecordType::SOA, false),
        _ => (".".to_string(), RecordType::NS, true),
    }
}

/// Run one check. `Ok` carries a short description of the answer.
pub async fn check(config: &DaygleConfig, timeout: Duration) -> Result<String, String> {
    let saved =
        daygle_dns_authoritative::ha_store::health_check_inputs(&config.authoritative.database)
            .unwrap_or_default();
    let addr = probe_target(config, saved.virtual_address.as_deref())?;
    let (name, rtype, recursion) = probe_question(saved.zone);
    let mut msg = Message::new(rand_id(), MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = recursion;
    let mut qname = Name::from_ascii(&name).map_err(|e| format!("{name}: {e}"))?;
    // Stored zone names omit the trailing dot. Wire questions are absolute.
    qname.set_fqdn(true);
    msg.add_query(Query::query(qname, rtype));
    let bytes = msg.to_vec().map_err(|e| e.to_string())?;
    let response = tokio::time::timeout(timeout, async {
        if config.server.udp_enabled {
            send_udp(addr, &bytes).await
        } else {
            send_tcp(addr, &bytes).await
        }
    })
    .await
    .map_err(|_| format!("no answer from {addr} within {} ms", timeout.as_millis()))??;
    let response = Message::from_vec(&response).map_err(|e| format!("bad answer: {e}"))?;
    validate_answer(&msg, &response)?;
    let rcode = response.metadata.response_code;
    Ok(format!("{addr} answered {name} {rtype}: {rcode}"))
}

fn validate_answer(msg: &Message, response: &Message) -> Result<(), String> {
    if response.metadata.id != msg.metadata.id
        || response.metadata.message_type != MessageType::Response
        || response.metadata.op_code != msg.metadata.op_code
        || response.queries != msg.queries
    {
        return Err("answer for another query".to_string());
    }
    let rcode = response.metadata.response_code;
    if matches!(rcode, ResponseCode::NoError | ResponseCode::NXDomain) {
        Ok(())
    } else {
        Err(format!("DNS health check returned {rcode}"))
    }
}

fn rand_id() -> u16 {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    u16::from_be_bytes(b)
}

async fn send_udp(addr: SocketAddr, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let bind: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| e.to_string())?;
    socket.connect(addr).await.map_err(|e| e.to_string())?;
    socket.send(bytes).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let n = socket
        .recv(&mut buf)
        .await
        .map_err(|e| format!("{addr}: {e}"))?;
    buf.truncate(n);
    Ok(buf)
}

async fn send_tcp(addr: SocketAddr, bytes: &[u8]) -> Result<Vec<u8>, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("{addr}: {e}"))?;
    let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(bytes);
    stream.write_all(&framed).await.map_err(|e| e.to_string())?;
    let mut len = [0u8; 2];
    stream
        .read_exact(&mut len)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| e.to_string())?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_check_requires_a_matching_dns_response() {
        let mut query = Message::new(17, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(Name::root(), RecordType::NS));
        let mut reply = query.clone();
        assert!(validate_answer(&query, &reply).is_err());
        reply.metadata.message_type = MessageType::Response;
        assert!(validate_answer(&query, &reply).is_ok());
        reply.metadata.response_code = ResponseCode::NXDomain;
        assert!(validate_answer(&query, &reply).is_ok());
        reply.metadata.response_code = ResponseCode::ServFail;
        assert!(validate_answer(&query, &reply).is_err());
        reply.metadata.response_code = ResponseCode::NoError;
        reply.queries.clear();
        assert!(validate_answer(&query, &reply).is_err());
    }

    #[test]
    fn wildcards_are_asked_on_loopback() {
        let mut c = DaygleConfig::default();
        c.server.listen = "0.0.0.0".into();
        c.server.port = 53;
        assert_eq!(target(&c).unwrap(), "127.0.0.1:53".parse().unwrap());
        c.server.listen = "192.168.20.6, 127.0.0.1".into();
        assert_eq!(target(&c).unwrap(), "127.0.0.1:53".parse().unwrap());
        c.server.listen = "192.168.20.6".into();
        assert_eq!(target(&c).unwrap(), "192.168.20.6:53".parse().unwrap());
    }

    #[test]
    fn saved_floating_address_overrides_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = DaygleConfig::default();
        config.authoritative.database = dir.path().join("ha.db").to_string_lossy().into_owned();
        config.server.listen = "192.168.20.5, 192.168.20.6".into();
        config.ha.virtual_address = "192.168.20.6/24".into();
        let store =
            daygle_dns_authoritative::ZoneStore::open(&config.authoritative.database).unwrap();
        store
            .put_runtime_settings(&serde_json::json!({"ha":{"virtual_address":"192.168.20.5/24"}}))
            .unwrap();
        assert_eq!(
            target(&config).unwrap().ip(),
            Ipv4Addr::new(192, 168, 20, 6)
        );
    }

    #[test]
    fn the_floating_address_is_never_probed() {
        let mut c = DaygleConfig::default();
        c.server.port = 53;
        c.ha.virtual_address = "192.168.20.5/24".into();
        c.server.listen = "192.168.20.5, 192.168.20.6".into();
        assert_eq!(target(&c).unwrap(), "192.168.20.6:53".parse().unwrap());
        c.server.listen = "192.168.20.5".into();
        assert!(target(&c)
            .unwrap_err()
            .contains("only the floating address"));
    }
}
