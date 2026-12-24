//! The DHCP service end to end over loopback: DHCPv4 through the relay
//! path (a client on loopback cannot be broadcast to), DHCPv6 by unicast,
//! and the DNS names registered for the leases.

#![cfg(target_os = "linux")]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use daygle_dns_authoritative::catalog::AuthorityCatalog;
use daygle_dns_authoritative::model::ZoneInput;
use daygle_dns_authoritative::store::{any, ZoneStore};
use daygle_dns_core::config::AuthoritativeSettings;
use daygle_dns_core::dhcp::{Dhcp6Scope, DhcpScope, DhcpSettings};
use daygle_dns_core::logs::LogStore;
use daygle_dns_dhcp::DhcpService;
use dhcproto::{v4, v6, Decodable, Encodable};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

fn free_port(addr: &str) -> u16 {
    std::net::UdpSocket::bind(addr)
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn service(dir: &tempfile::TempDir) -> (Arc<DhcpService>, Arc<AuthorityCatalog>) {
    let store = ZoneStore::open(dir.path().join("zones.db").to_str().unwrap()).unwrap();
    for name in ["home.arpa", "127.in-addr.arpa"] {
        store
            .create_zone(&ZoneInput {
                name: name.to_string(),
                ..Default::default()
            })
            .unwrap();
    }
    let settings = AuthoritativeSettings {
        dnssec_enabled: false,
        ..Default::default()
    };
    let catalog = Arc::new(AuthorityCatalog::new(store, settings).unwrap());
    let service = DhcpService::new(catalog.clone(), Arc::new(LogStore::new(100)));
    (service, catalog)
}

async fn exchange(sock: &UdpSocket, to: std::net::SocketAddr, msg: &[u8]) -> Vec<u8> {
    sock.send_to(msg, to).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .expect("a reply")
        .unwrap();
    buf.truncate(n);
    buf
}

/// Wait until `check` holds (the worker writes leases out shortly after).
async fn eventually(mut check: impl FnMut() -> bool) {
    for _ in 0..50 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("condition not met in time");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_listens_until_turned_on() {
    let dir = tempfile::tempdir().unwrap();
    let (service, _catalog) = service(&dir);
    let shutdown = CancellationToken::new();
    service.start(shutdown.clone());
    service.apply(&DhcpSettings::default());
    let status = service.status();
    assert_eq!((status.v4.as_str(), status.v6.as_str()), ("Off", "Off"));

    // Scopes alone do not start it: the server must be turned on.
    let port = free_port("127.0.0.1:0");
    service.apply(&DhcpSettings {
        port_v4: port,
        scopes: vec![DhcpScope {
            name: "lo".to_string(),
            subnet: "127.0.0.0/24".to_string(),
            range_start: "127.0.0.100".to_string(),
            range_end: "127.0.0.200".to_string(),
            ..DhcpScope::default()
        }],
        scopes_v6: vec![Dhcp6Scope {
            name: "lo6".to_string(),
            prefix: "fd00:99::/64".to_string(),
            ..Dhcp6Scope::default()
        }],
        ..DhcpSettings::default()
    });
    let status = service.status();
    assert_eq!((status.v4.as_str(), status.v6.as_str()), ("Off", "Off"));
    // The port is free: nothing bound it.
    assert!(std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok());
    shutdown.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn dhcpv4_through_a_relay_registers_the_name() {
    let dir = tempfile::tempdir().unwrap();
    let (service, catalog) = service(&dir);
    let shutdown = CancellationToken::new();
    service.start(shutdown.clone());
    let port = free_port("127.0.0.1:0");
    service.apply(&DhcpSettings {
        enabled: true,
        dns_zone: "home.arpa".to_string(),
        port_v4: port,
        scopes: vec![DhcpScope {
            name: "lo".to_string(),
            subnet: "127.0.0.0/24".to_string(),
            range_start: "127.0.0.100".to_string(),
            range_end: "127.0.0.200".to_string(),
            ..DhcpScope::default()
        }],
        ..DhcpSettings::default()
    });
    assert!(
        service.status().v4.starts_with("Listening"),
        "{:?}",
        service.status()
    );

    // The "relay" is a socket on loopback; it forwards for the client.
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = format!("127.0.0.1:{port}").parse().unwrap();
    let mac = [2, 0, 0, 0, 0, 7];
    let request = |kind: v4::MessageType, requested: Option<Ipv4Addr>| {
        let mut msg = v4::Message::new(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            &mac,
        );
        msg.opts_mut().insert(v4::DhcpOption::MessageType(kind));
        msg.opts_mut()
            .insert(v4::DhcpOption::Hostname("Laptop".to_string()));
        if let Some(ip) = requested {
            msg.opts_mut()
                .insert(v4::DhcpOption::RequestedIpAddress(ip));
            msg.opts_mut()
                .insert(v4::DhcpOption::ServerIdentifier(Ipv4Addr::LOCALHOST));
        }
        msg.to_vec().unwrap()
    };
    let offer = v4::Message::from_bytes(
        &exchange(&relay, server, &request(v4::MessageType::Discover, None)).await,
    )
    .unwrap();
    assert!(offer.opts().has_msg_type(v4::MessageType::Offer));
    let ip = offer.yiaddr();
    assert_eq!(ip, Ipv4Addr::new(127, 0, 0, 100));

    let ack = v4::Message::from_bytes(
        &exchange(&relay, server, &request(v4::MessageType::Request, Some(ip))).await,
    )
    .unwrap();
    assert!(ack.opts().has_msg_type(v4::MessageType::Ack));
    assert_eq!(ack.yiaddr(), ip);

    // The lease is saved and its names are served.
    let store = catalog.store_handle();
    eventually(|| {
        store
            .list_dhcp_leases()
            .unwrap()
            .iter()
            .any(|l| l.dns_records.len() == 2)
    })
    .await;
    let a = catalog
        .local_records("laptop.home.arpa", hickory_proto::rr::RecordType::A)
        .unwrap();
    assert_eq!(a.len(), 1);
    let ptr = catalog
        .local_records(
            "100.0.0.127.in-addr.arpa",
            hickory_proto::rr::RecordType::PTR,
        )
        .unwrap();
    assert_eq!(ptr.len(), 1);

    // Deleting the lease removes the names.
    // Only while it is still the lease that was looked at.
    let ip_address = IpAddr::V4(ip);
    let refused = service.delete_lease(&ip_address, &|lease| lease.client_id == "other");
    assert!(refused.unwrap_err().to_string().contains("was changed"));
    assert!(service.lease(&ip_address).is_some());
    assert!(service.delete_lease(&ip_address, &any).unwrap());
    assert!(catalog
        .local_records("laptop.home.arpa", hickory_proto::rr::RecordType::A)
        .unwrap()
        .is_empty());
    assert!(store.list_dhcp_leases().unwrap().is_empty());
    shutdown.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn dhcpv6_hands_out_an_address() {
    // Skipped where loopback has no IPv6.
    let Ok(client) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (service, _catalog) = service(&dir);
    let shutdown = CancellationToken::new();
    service.start(shutdown.clone());
    let port = free_port("[::1]:0");
    service.apply(&DhcpSettings {
        enabled: true,
        port_v6: port,
        scopes_v6: vec![Dhcp6Scope {
            name: "lo6".to_string(),
            interface: "lo".to_string(),
            prefix: "fd00:99::/64".to_string(),
            range_start: "fd00:99::10".to_string(),
            range_end: "fd00:99::20".to_string(),
            ..Dhcp6Scope::default()
        }],
        ..DhcpSettings::default()
    });
    assert!(
        service.status().v6.starts_with("Listening"),
        "{:?}",
        service.status()
    );

    let server = format!("[::1]:{port}").parse().unwrap();
    let mut solicit = v6::Message::new(v6::MessageType::Solicit);
    solicit
        .opts_mut()
        .insert(v6::DhcpOption::ClientId(vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 8]));
    solicit.opts_mut().insert(v6::DhcpOption::RapidCommit);
    solicit.opts_mut().insert(v6::DhcpOption::IANA(v6::IANA {
        id: 1,
        t1: 0,
        t2: 0,
        opts: v6::DhcpOptions::new(),
    }));
    let reply =
        v6::Message::from_bytes(&exchange(&client, server, &solicit.to_vec().unwrap()).await)
            .unwrap();
    assert_eq!(reply.msg_type(), v6::MessageType::Reply);
    let Some(v6::DhcpOption::IANA(ia)) = reply.opts().get(v6::OptionCode::IANA) else {
        panic!("no address: {reply:?}");
    };
    let Some(v6::DhcpOption::IAAddr(addr)) = ia.opts.get(v6::OptionCode::IAAddr) else {
        panic!("no address: {reply:?}");
    };
    let range = 0xfd00_0099_u128 << 96;
    assert!((range + 0x10..=range + 0x20).contains(&u128::from(addr.addr)));
    assert!(service
        .leases()
        .iter()
        .any(|l| l.address == IpAddr::V6(addr.addr) && l.state == "bound"));
    shutdown.cancel();
}

/// A DISCOVER through the loopback "relay" for `mac`.
fn discover(mac: &[u8; 6]) -> Vec<u8> {
    let mut msg = v4::Message::new(
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::LOCALHOST,
        mac,
    );
    msg.opts_mut()
        .insert(v4::DhcpOption::MessageType(v4::MessageType::Discover));
    msg.to_vec().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn standby_stops_serving_and_a_takeover_skips_addresses_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let (service, _catalog) = service(&dir);
    let shutdown = CancellationToken::new();
    service.start(shutdown.clone());
    let port = free_port("127.0.0.1:0");
    let settings = DhcpSettings {
        enabled: true,
        port_v4: port,
        scopes: vec![DhcpScope {
            name: "lo".to_string(),
            subnet: "127.0.0.0/24".to_string(),
            range_start: "127.0.0.100".to_string(),
            range_end: "127.0.0.200".to_string(),
            ..DhcpScope::default()
        }],
        ..DhcpSettings::default()
    };

    // On standby (the other node holds the floating address): configured,
    // but nothing listens, and the status says why.
    service.set_standby(Some("the other node holds 10.0.0.5".to_string()));
    service.apply(&settings);
    assert_eq!(
        service.status().v4,
        "Standby: the other node holds 10.0.0.5"
    );
    assert!(std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok());

    // The other node's leases are kept meanwhile.
    let now = chrono::Utc::now().timestamp();
    let theirs = daygle_dns_core::dhcp::DhcpLease {
        address: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 150)),
        scope: "lo".to_string(),
        client_id: "02:00:00:00:00:99".to_string(),
        hw_address: "02:00:00:00:00:99".to_string(),
        hostname: "phone".to_string(),
        state: "bound".to_string(),
        expires: now + 3600,
        dns_name: String::new(),
        dns_records: Vec::new(),
        updated_at: String::new(),
    };
    assert_eq!(service.merge_leases(vec![theirs.clone()]), 1);
    assert_eq!(service.merge_leases(vec![theirs]), 0);
    assert!(service
        .leases()
        .iter()
        .any(|l| l.address == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 150))));

    // Taking over: it listens, and pings an address before offering it.
    service.set_standby(None);
    assert!(
        service.status().v4.starts_with("Listening"),
        "{:?}",
        service.status()
    );
    assert!(service.probing());
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = format!("127.0.0.1:{port}").parse().unwrap();
    let offer =
        v4::Message::from_bytes(&exchange(&relay, server, &discover(&[2, 0, 0, 0, 0, 8])).await)
            .unwrap();
    assert!(offer.opts().has_msg_type(v4::MessageType::Offer));
    let in_use: Vec<IpAddr> = service
        .leases()
        .iter()
        .filter(|l| l.state == "declined")
        .map(|l| l.address)
        .collect();
    if daygle_dns_dhcp::probe::in_use(Ipv4Addr::LOCALHOST, daygle_dns_dhcp::probe::PROBE_TIMEOUT)
        .await
    {
        // Every loopback address answers: three are found in use and
        // skipped, then the next is offered.
        assert_eq!(in_use.len(), 3, "{in_use:?}");
        assert_eq!(offer.yiaddr(), Ipv4Addr::new(127, 0, 0, 103));
    } else {
        // No ping socket on this host: offered unprobed.
        assert!(in_use.is_empty());
        assert_eq!(offer.yiaddr(), Ipv4Addr::new(127, 0, 0, 100));
    }
    shutdown.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dhcpv6_takeover_skips_addresses_in_use() {
    // Skipped where loopback has no IPv6.
    let Ok(client) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (service, _catalog) = service(&dir);
    let shutdown = CancellationToken::new();
    service.start(shutdown.clone());
    let port = free_port("[::1]:0");
    // Loopback has no address in the range that answers pings (::1 is the
    // server's own, never offered), so a stand-in says ::5 is in use.
    let taken: std::net::Ipv6Addr = "::5".parse().unwrap();
    service.set_probe_override(Some(Arc::new(move |ip| ip == IpAddr::V6(taken))));
    service.set_standby(Some("the other node holds fd00::5".to_string()));
    service.apply(&DhcpSettings {
        enabled: true,
        port_v6: port,
        scopes_v6: vec![Dhcp6Scope {
            name: "lo6".to_string(),
            interface: "lo".to_string(),
            prefix: "::/120".to_string(),
            range_start: "::2".to_string(),
            range_end: "::20".to_string(),
            ..Dhcp6Scope::default()
        }],
        ..DhcpSettings::default()
    });
    assert!(
        service.status().v6.starts_with("Standby"),
        "{:?}",
        service.status()
    );
    service.set_standby(None);
    assert!(service.probing());
    assert!(
        service.status().v6.starts_with("Listening"),
        "{:?}",
        service.status()
    );

    let server = format!("[::1]:{port}").parse().unwrap();
    let mut solicit = v6::Message::new(v6::MessageType::Solicit);
    solicit
        .opts_mut()
        .insert(v6::DhcpOption::ClientId(vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 9]));
    // It asks for ::5, so that is what is offered first.
    let mut hint = v6::DhcpOptions::new();
    hint.insert(v6::DhcpOption::IAAddr(v6::IAAddr {
        addr: taken,
        preferred_life: 0,
        valid_life: 0,
        opts: v6::DhcpOptions::new(),
    }));
    solicit.opts_mut().insert(v6::DhcpOption::IANA(v6::IANA {
        id: 1,
        t1: 0,
        t2: 0,
        opts: hint,
    }));
    let advertise =
        v6::Message::from_bytes(&exchange(&client, server, &solicit.to_vec().unwrap()).await)
            .unwrap();
    assert_eq!(advertise.msg_type(), v6::MessageType::Advertise);
    // ::5 answered: held back, and another address offered.
    let offered = daygle_dns_dhcp::v6::advertised(&advertise);
    assert_eq!(offered.len(), 1, "{advertise:?}");
    assert_ne!(offered[0], taken);
    assert!(service
        .leases()
        .iter()
        .any(|l| l.address == IpAddr::V6(taken) && l.state == "declined"));
    shutdown.cancel();
}

/// An address released and given to another device before the worker has
/// tidied up: the first device's name goes, instead of pointing at the
/// second one for good.
#[tokio::test(flavor = "multi_thread")]
async fn a_reassigned_address_drops_the_old_name() {
    let dir = tempfile::tempdir().unwrap();
    let (service, catalog) = service(&dir);
    let shutdown = CancellationToken::new();
    service.start(shutdown.clone());
    let port = free_port("127.0.0.1:0");
    service.apply(&DhcpSettings {
        enabled: true,
        dns_zone: "home.arpa".to_string(),
        port_v4: port,
        scopes: vec![DhcpScope {
            name: "lo".to_string(),
            subnet: "127.0.0.0/24".to_string(),
            // One address, so the second device gets the first one's.
            range_start: "127.0.0.100".to_string(),
            range_end: "127.0.0.100".to_string(),
            ..DhcpScope::default()
        }],
        ..DhcpSettings::default()
    });
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let ip = Ipv4Addr::new(127, 0, 0, 100);
    let message = |mac: &[u8; 6], name: &str, kind: v4::MessageType| {
        let client = if kind == v4::MessageType::Release {
            ip
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        let mut msg = v4::Message::new(
            client,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            mac,
        );
        msg.opts_mut().insert(v4::DhcpOption::MessageType(kind));
        msg.opts_mut()
            .insert(v4::DhcpOption::Hostname(name.to_string()));
        if kind != v4::MessageType::Discover {
            msg.opts_mut()
                .insert(v4::DhcpOption::ServerIdentifier(Ipv4Addr::LOCALHOST));
        }
        if kind == v4::MessageType::Request {
            msg.opts_mut()
                .insert(v4::DhcpOption::RequestedIpAddress(ip));
        }
        msg.to_vec().unwrap()
    };
    let addresses = |name: &str| {
        catalog
            .local_records(name, hickory_proto::rr::RecordType::A)
            .unwrap()
            .len()
    };
    let (laptop, tv) = ([2, 0, 0, 0, 0, 7], [2, 0, 0, 0, 0, 8]);

    for kind in [v4::MessageType::Discover, v4::MessageType::Request] {
        exchange(&relay, server, &message(&laptop, "laptop", kind)).await;
    }
    eventually(|| addresses("laptop.home.arpa") == 1).await;

    let release = message(&laptop, "laptop", v4::MessageType::Release);
    relay.send_to(&release, server).await.unwrap();
    for kind in [v4::MessageType::Discover, v4::MessageType::Request] {
        let reply = exchange(&relay, server, &message(&tv, "tv", kind)).await;
        assert_eq!(v4::Message::from_bytes(&reply).unwrap().yiaddr(), ip);
    }
    eventually(|| addresses("tv.home.arpa") == 1).await;
    assert_eq!(addresses("laptop.home.arpa"), 0);
    shutdown.cancel();
}
