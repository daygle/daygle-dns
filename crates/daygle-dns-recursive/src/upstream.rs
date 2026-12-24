//! Parsing of upstream resolver addresses into Hickory [`NameServerConfig`]s.

use std::net::IpAddr;
use std::sync::Arc;

use daygle_dns_core::config::IpVersions;
use daygle_dns_core::error::{DaygleError, Result};
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ProtocolConfig};

/// Parse upstream entries into name server configs.
///
/// Supported forms:
/// - `8.8.8.8` or `8.8.8.8:5353` (UDP + TCP)
/// - `udp://8.8.8.8` (UDP only)
/// - `tcp://8.8.8.8:5353` (TCP only)
/// - `tls://1.1.1.1:853@cloudflare-dns.com` (DNS over TLS)
/// - `https://cloudflare-dns.com/dns-query` or `https://1.1.1.1/dns-query`
///   (DNS over HTTPS, RFC 8484; the host may be an IP literal or a name)
/// - `quic://1.1.1.1:853@dns.adguard-dns.com` (DNS over QUIC, RFC 9250)
pub fn parse_upstreams(entries: &[String]) -> Result<Vec<NameServerConfig>> {
    parse_upstreams_for(entries, IpVersions::Both)
}

/// [`parse_upstreams`], keeping only the servers `versions` allows (a
/// `https://` host name is resolved to an address of an allowed version).
/// A list that names servers but keeps none is an error, so the resolver
/// is never left with nobody to ask.
pub fn parse_upstreams_for(
    entries: &[String],
    versions: IpVersions,
) -> Result<Vec<NameServerConfig>> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let config = parse_upstream(entry, versions)?;
        if versions.allows(config.ip) {
            out.push(config);
        }
    }
    if out.is_empty() && !entries.is_empty() {
        return Err(DaygleError::Config(format!(
            "none of the upstream servers ({}) can be reached over {}, the only IP version Outbound IP Versions allows",
            entries.join(", "),
            versions.label()
        )));
    }
    Ok(out)
}

/// Parse stub-zone nameserver entries into name server configs, one at a
/// time so a bad entry does not disable the whole zone.
///
/// Supported forms are the plain upstream forms (`IP`, `IP:port`,
/// `[IPv6]:port`, `udp://...`, `tcp://...`) plus plain DNS hostnames, which are
/// resolved here through the system resolver (port 53). Entries that cannot
/// be used are skipped; the caller decides whether the zone remains usable.
pub fn parse_stub_nss(entries: &[String], versions: IpVersions) -> Vec<NameServerConfig> {
    let mut out = Vec::new();
    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(config) = parse_upstream(trimmed, versions) {
            if versions.allows(config.ip) {
                out.push(config);
            }
            continue;
        }
        // A DNS hostname rather than an IP literal: resolve it once here.
        use std::net::ToSocketAddrs;
        if let Ok(mut addrs) = (trimmed.trim_end_matches('.'), 53u16).to_socket_addrs() {
            if let Some(addr) = addrs.find(|a| versions.allows(a.ip())) {
                out.push(
                    parse_plain(&addr.to_string(), true, true)
                        .expect("a resolved socket address always parses"),
                );
            }
        }
    }
    out
}

fn parse_upstream(entry: &str, versions: IpVersions) -> Result<NameServerConfig> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Err(DaygleError::Config("empty upstream entry".to_string()));
    }

    if let Some(rest) = trimmed.strip_prefix("tls://") {
        return parse_tls(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("udp://") {
        return parse_plain(rest, true, false);
    }
    if let Some(rest) = trimmed.strip_prefix("tcp://") {
        return parse_plain(rest, false, true);
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        return parse_https(rest, versions);
    }
    if let Some(rest) = trimmed.strip_prefix("quic://") {
        return parse_quic(rest);
    }
    if trimmed.starts_with("h3://") {
        return Err(DaygleError::Config(format!(
            "upstream protocol not enabled in this build: '{trimmed}' (use https://)"
        )));
    }
    parse_plain(trimmed, true, true)
}

/// `https://HOST[:port][/path]` - HOST may be an IP literal or a hostname
/// (resolved by the system when the connection is made). The path defaults
/// to `/dns-query`.
fn parse_https(rest: &str, versions: IpVersions) -> Result<NameServerConfig> {
    let (authority, path) = match rest.split_once('/') {
        Some((authority, tail)) => (authority, format!("/{tail}")),
        None => (rest, "/dns-query".to_string()),
    };
    let (host, port) = split_authority(authority)?;
    let mut conn = ConnectionConfig::new(ProtocolConfig::Https {
        server_name: Arc::from(host.as_str()),
        path: Arc::from(path.as_str()),
    });
    conn.port = port;
    // For hostname-based DoH the connection IP is resolved by hickory's
    // internal bootstrap only when the config carries an IP; with a name we
    // must resolve it here via the system resolver (std, blocking, once at
    // config time - acceptable for static upstream lists).
    let ip = resolve_host(&host, versions)?;
    Ok(NameServerConfig::new(ip, true, vec![conn]))
}

/// `quic://IP[:port]@server-name` - like tls:// but over QUIC (RFC 9250).
fn parse_quic(rest: &str) -> Result<NameServerConfig> {
    let (addr, server_name) = match rest.split_once('@') {
        Some((addr, name)) => (addr, name),
        None => {
            return Err(DaygleError::Config(format!(
                "quic upstream '{rest}' must be quic://IP:port@hostname"
            )))
        }
    };
    let (ip, port) = split_host_port(addr, 853)?;
    let mut conn = ConnectionConfig::new(ProtocolConfig::Quic {
        server_name: Arc::from(server_name.trim()),
    });
    conn.port = port;
    Ok(NameServerConfig::new(ip, true, vec![conn]))
}

/// Resolve a hostname to its first address of an allowed IP version via
/// the system resolver. Used only for `https://` upstreams whose host is a
/// name (hickory needs the literal IP in `NameServerConfig`).
fn resolve_host(host: &str, versions: IpVersions) -> Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    use std::net::ToSocketAddrs;
    let resolved = (host, 443u16)
        .to_socket_addrs()
        .map_err(|e| DaygleError::Config(format!("cannot resolve DoH host '{host}': {e}")))?
        .find(|a| versions.allows(a.ip()))
        .ok_or_else(|| {
            DaygleError::Config(format!(
                "DoH host '{host}' resolved to no {} addresses",
                versions.label()
            ))
        })?;
    Ok(resolved.ip())
}

/// Split `host`, `host:port`, or bracketed `[IPv6]:port`, defaulting to the
/// protocol's default port. Unlike [`split_host_port`], the host may be a
/// DNS name.
fn split_authority(authority: &str) -> Result<(String, u16)> {
    let authority = authority.trim();
    if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| DaygleError::Config(format!("unbalanced '[' in '{authority}'")))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| DaygleError::Config(format!("bad port in '{authority}'")))?,
            None => 443,
        };
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            let port = port
                .parse::<u16>()
                .map_err(|_| DaygleError::Config(format!("bad port in '{authority}'")))?;
            Ok((host.to_string(), port))
        }
        _ => Ok((authority.to_string(), 443)),
    }
}

fn parse_tls(rest: &str) -> Result<NameServerConfig> {
    // tls://1.1.1.1:853@cloudflare-dns.com
    let (addr, server_name) = match rest.split_once('@') {
        Some((addr, name)) => (addr, name),
        None => {
            return Err(DaygleError::Config(format!(
                "tls upstream '{rest}' must be tls://IP:port@hostname"
            )))
        }
    };
    let (ip, port) = split_host_port(addr, 853)?;
    let mut conn = ConnectionConfig::new(ProtocolConfig::Tls {
        server_name: Arc::from(server_name.trim()),
    });
    conn.port = port;
    Ok(NameServerConfig::new(ip, true, vec![conn]))
}

fn parse_plain(rest: &str, udp: bool, tcp: bool) -> Result<NameServerConfig> {
    let (ip, port) = split_host_port(rest, 53)?;
    let mut connections = Vec::with_capacity(2);
    if udp {
        let mut conn = ConnectionConfig::new(ProtocolConfig::Udp);
        conn.port = port;
        connections.push(conn);
    }
    if tcp {
        let mut conn = ConnectionConfig::new(ProtocolConfig::Tcp);
        conn.port = port;
        connections.push(conn);
    }
    Ok(NameServerConfig::new(ip, true, connections))
}

/// Split `IP`, `IP:port`, `[IPv6]:port`, or `[IPv6]`; without a port it is
/// `default_port` (53 for plain DNS, 853 for DNS over TLS and QUIC).
fn split_host_port(rest: &str, default_port: u16) -> Result<(IpAddr, u16)> {
    let rest = rest.trim();

    // Bracketed IPv6: `[::1]:53` or `[::1]`.
    if let Some(stripped) = rest.strip_prefix('[') {
        let (host, port) = match stripped.split_once(']') {
            Some((host, tail)) => {
                let port = if let Some(tail) = tail.strip_prefix(':') {
                    tail.parse::<u16>().map_err(|_| {
                        DaygleError::Config(format!("bad port in upstream '{rest}'"))
                    })?
                } else {
                    default_port
                };
                (host, port)
            }
            None => {
                return Err(DaygleError::Config(format!(
                    "unbalanced '[' in upstream '{rest}'"
                )))
            }
        };
        let ip: IpAddr = host
            .parse()
            .map_err(|_| DaygleError::Config(format!("upstream '{rest}' is not an IP literal")))?;
        return Ok((ip, port));
    }

    let (host, port) = if let Some((host, port)) = rest.rsplit_once(':') {
        // Guard against bare IPv6 literals which contain colons.
        if host.contains(':') {
            (rest, default_port)
        } else {
            let port = port
                .parse::<u16>()
                .map_err(|_| DaygleError::Config(format!("bad port in upstream '{rest}'")))?;
            (host, port)
        }
    } else {
        (rest, default_port)
    };

    let ip: IpAddr = host
        .trim()
        .parse()
        .map_err(|_| DaygleError::Config(format!("upstream '{rest}' is not an IP literal")))?;
    Ok((ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_upstreams_default_to_port_853() {
        for (entry, port) in [
            ("tls://1.1.1.1@cloudflare-dns.com", 853),
            ("tls://[2606:4700::1111]@cloudflare-dns.com", 853),
            ("tls://2606:4700::1111@cloudflare-dns.com", 853),
            ("quic://94.140.14.14@dns.adguard-dns.com", 853),
            ("tls://1.1.1.1:8853@cloudflare-dns.com", 8853),
            ("tcp://1.1.1.1", 53),
        ] {
            let parsed = parse_upstreams(&[entry.to_string()]).unwrap();
            assert_eq!(parsed[0].connections[0].port, port, "{entry}");
        }
    }

    #[test]
    fn stub_ns_literals_parse_and_keep_port() {
        let ns = parse_stub_nss(
            &[
                "192.0.2.1".to_string(),
                "192.0.2.2:5353".to_string(),
                "".to_string(),
                "   ".to_string(),
            ],
            IpVersions::Both,
        );
        assert_eq!(ns.len(), 2);
        assert_eq!(ns[0].connections[0].port, 53);
        assert_eq!(ns[1].connections[0].port, 5353);
    }

    #[test]
    fn outbound_ip_versions_filter_servers() {
        let mixed = vec![
            "192.0.2.1".to_string(),
            "tls://[2001:db8::1]:853@dns.example".to_string(),
            "https://198.51.100.1/dns-query".to_string(),
        ];
        let ips = |versions| -> Vec<IpAddr> {
            parse_upstreams_for(&mixed, versions)
                .unwrap()
                .iter()
                .map(|ns| ns.ip)
                .collect()
        };
        assert_eq!(ips(IpVersions::Both).len(), 3);
        assert_eq!(
            ips(IpVersions::Ipv4),
            ["192.0.2.1", "198.51.100.1"].map(|a| a.parse::<IpAddr>().unwrap())
        );
        assert_eq!(
            ips(IpVersions::Ipv6),
            ["2001:db8::1".parse::<IpAddr>().unwrap()]
        );
        // A list left with nobody to ask is refused, naming the version.
        let v6 = vec!["2001:db8::53".to_string()];
        let err = parse_upstreams_for(&v6, IpVersions::Ipv4)
            .unwrap_err()
            .to_string();
        assert!(err.contains("IPv4"), "{err}");
        // An empty list stays empty (the system resolver is used).
        assert!(parse_upstreams_for(&[], IpVersions::Ipv4)
            .unwrap()
            .is_empty());
        // Syntax errors are still reported.
        assert!(parse_upstreams_for(&["bogus".to_string()], IpVersions::Ipv4).is_err());
        assert_eq!(
            parse_stub_nss(
                &["192.0.2.1".to_string(), "2001:db8::1".to_string()],
                IpVersions::Ipv6
            )
            .len(),
            1
        );
    }

    #[test]
    fn plain_default_port() {
        let (ip, port) = split_host_port("8.8.8.8", 53).unwrap();
        assert_eq!(ip, "8.8.8.8".parse::<IpAddr>().unwrap());
        assert_eq!(port, 53);
    }

    #[test]
    fn plain_custom_port() {
        let (_ip, port) = split_host_port("8.8.8.8:5353", 53).unwrap();
        assert_eq!(port, 5353);
    }

    #[test]
    fn ipv6_literal() {
        let (ip, port) = split_host_port("2001:4860:4860::8888", 53).unwrap();
        assert!(ip.is_ipv6());
        assert_eq!(port, 53);
    }

    #[test]
    fn ipv6_with_port() {
        let (ip, port) = split_host_port("[2001:4860:4860::8888]:53", 53).unwrap();
        assert!(ip.is_ipv6());
        assert_eq!(port, 53);
    }

    #[test]
    fn parses_quic_upstream() {
        let ns = parse_upstreams(&["quic://1.1.1.1:853@dns.adguard-dns.com".to_string()]).unwrap();
        assert_eq!(ns.len(), 1);
        assert_eq!(ns[0].ip, "1.1.1.1".parse::<IpAddr>().unwrap());
        match &ns[0].connections[0].protocol {
            ProtocolConfig::Quic { server_name } => {
                assert_eq!(&**server_name, "dns.adguard-dns.com");
            }
            other => panic!("expected quic protocol, got {other:?}"),
        }
        assert_eq!(ns[0].connections[0].port, 853);
    }

    #[test]
    fn parses_https_upstream_by_ip() {
        let ns = parse_upstreams(&["https://1.1.1.1/dns-query".to_string()]).unwrap();
        assert_eq!(ns[0].ip, "1.1.1.1".parse::<IpAddr>().unwrap());
        match &ns[0].connections[0].protocol {
            ProtocolConfig::Https { server_name, path } => {
                assert_eq!(&**server_name, "1.1.1.1");
                assert_eq!(&**path, "/dns-query");
            }
            other => panic!("expected https protocol, got {other:?}"),
        }
        assert_eq!(ns[0].connections[0].port, 443);
    }

    #[test]
    fn https_defaults_path_and_port() {
        let ns = parse_upstreams(&["https://8.8.8.8".to_string()]).unwrap();
        match &ns[0].connections[0].protocol {
            ProtocolConfig::Https { path, .. } => assert_eq!(&**path, "/dns-query"),
            other => panic!("expected https protocol, got {other:?}"),
        }
        assert_eq!(ns[0].connections[0].port, 443);
    }

    #[test]
    fn https_custom_port_and_path() {
        let ns =
            parse_upstreams(&["https://[2606:4700:4700::1111]:8443/custom".to_string()]).unwrap();
        assert!(ns[0].ip.is_ipv6());
        assert_eq!(ns[0].connections[0].port, 8443);
        match &ns[0].connections[0].protocol {
            ProtocolConfig::Https { path, .. } => assert_eq!(&**path, "/custom"),
            other => panic!("expected https protocol, got {other:?}"),
        }
    }

    #[test]
    fn rejects_bad_quic_upstream() {
        assert!(parse_upstreams(&["quic://1.1.1.1".to_string()]).is_err());
    }
}
