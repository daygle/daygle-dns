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

/// A failed receive is waited out, so an error that keeps coming back does not
/// spin, and the witness goes on answering.
#[tokio::test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "goes by how Linux reports socket errors"
)]
async fn the_witness_waits_after_a_failed_receive() {
    let node = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    // What was sent to a closed port comes back as an error on the next
    // receive.
    let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(closed.local_addr().unwrap()).await.unwrap();
    drop(closed);
    socket.send(b"x").await.unwrap();
    socket.connect(node.local_addr().unwrap()).await.unwrap();

    let request = Request {
        group: "192.0.2.5/24".to_string(),
        node: "dns1".to_string(),
        action: Action::Acquire,
        ts: chrono::Utc::now().timestamp(),
        nonce: witness::nonce(),
    };
    let asked = witness::seal_request(SECRET, &request);
    node.send_to(&asked, addr).await.unwrap();
    let shutdown = CancellationToken::new();
    let started = Instant::now();
    tokio::spawn(serve(socket, SECRET.to_string(), shutdown.clone()));
    let mut buf = vec![0u8; 2048];
    tokio::time::timeout(Duration::from_secs(5), node.recv_from(&mut buf))
        .await
        .expect("answered after the error")
        .unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(100),
        "no wait after the error: {:?}",
        started.elapsed()
    );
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
