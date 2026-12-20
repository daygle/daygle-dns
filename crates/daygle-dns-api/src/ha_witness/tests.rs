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
