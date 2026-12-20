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
