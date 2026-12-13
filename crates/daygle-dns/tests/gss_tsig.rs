//! Integration test: GSS-TSIG (RFC 3645) dynamic updates against a real
//! MIT Kerberos KDC started for the test.
//!
//! Needs the MIT KDC tools (`krb5kdc`, `kdb5_util`, `kadmin.local`,
//! `kinit`; on Debian and Ubuntu the krb5-kdc, krb5-admin-server and
//! krb5-user packages). Without them the test says so and passes, unless
//! `DAYGLE_REQUIRE_KDC` is set (as in CI), when it fails.

mod common;

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use daygle_dns_authoritative::gss::Context;
use daygle_dns_authoritative::gss_tsig::{Tkey, TKEY};
use daygle_dns_authoritative::model::{RecordInput, ZoneInput};
use hickory_proto::op::update_message::UpdateMessage;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::tsig::{
    make_tsig_record, message_tbs, signed_bitmessage_to_buf, TsigAlgorithm, TSIG,
};
use hickory_proto::rr::rdata::{A, PTR};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const REALM: &str = "TEST.REALM";
const SERVICE: &str = "DNS/ns.test@TEST.REALM";

/// A KDC for the test's realm, stopped on drop.
struct Kdc {
    child: Child,
}

impl Drop for Kdc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn have(tool: &str) -> bool {
    [
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
        "/usr/local/sbin",
        "/usr/local/bin",
    ]
    .iter()
    .any(|dir| Path::new(dir).join(tool).exists())
}

fn run(command: &mut Command) {
    let output = command.output().expect("run a Kerberos tool");
    assert!(
        output.status.success(),
        "{command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Make a realm in `dir` with this server's key (in `dns.keytab`) and the
/// user alice, start its KDC, and log alice in. Points this process's
/// Kerberos library at the realm.
fn realm(dir: &Path) -> Kdc {
    let port = free_port();
    let krb5_conf = dir.join("krb5.conf");
    std::fs::write(
        &krb5_conf,
        format!(
            "[libdefaults]\n default_realm = {REALM}\n dns_lookup_kdc = false\n \
             dns_lookup_realm = false\n rdns = false\n dns_canonicalize_hostname = false\n\
             [realms]\n {REALM} = {{\n  kdc = 127.0.0.1:{port}\n }}\n"
        ),
    )
    .unwrap();
    let kdc_conf = dir.join("kdc.conf");
    std::fs::write(
        &kdc_conf,
        format!(
            "[kdcdefaults]\n kdc_ports = {port}\n kdc_tcp_ports = {port}\n\
             [realms]\n {REALM} = {{\n  database_name = {db}\n  key_stash_file = {stash}\n  acl_file = {acl}\n }}\n",
            db = dir.join("principal").display(),
            stash = dir.join("stash").display(),
            acl = dir.join("kadm5.acl").display(),
        ),
    )
    .unwrap();
    // The test process is the only user of these, and sets them before
    // using Kerberos.
    std::env::set_var("KRB5_CONFIG", &krb5_conf);
    std::env::set_var("KRB5_KDC_PROFILE", &kdc_conf);
    std::env::set_var(
        "KRB5CCNAME",
        format!("FILE:{}", dir.join("ccache").display()),
    );
    run(Command::new("kdb5_util").args(["create", "-s", "-r", REALM, "-P", "master-password"]));
    let keytab = dir.join("dns.keytab");
    for query in [
        format!("addprinc -randkey {SERVICE}"),
        format!("ktadd -k {} {SERVICE}", keytab.display()),
        format!("addprinc -pw alice-password alice@{REALM}"),
        format!("addprinc -pw ws01-password WS01$@{REALM}"),
    ] {
        run(Command::new("kadmin.local").args(["-q", &query]));
    }
    let child = Command::new("krb5kdc")
        .args(["-n", "-P"])
        .arg(dir.join("kdc.pid"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start krb5kdc");
    let kdc = Kdc { child };
    // kinit retries until the KDC is up.
    kinit(
        &format!("alice@{REALM}"),
        "alice-password",
        &dir.join("ccache"),
    );
    kdc
}

/// Log `principal` in, into the ticket cache `ccache`.
fn kinit(principal: &str, password: &str, ccache: &Path) {
    for attempt in 0.. {
        let mut kinit = Command::new("kinit")
            .arg(principal)
            .env("KRB5CCNAME", format!("FILE:{}", ccache.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run kinit");
        kinit
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{password}\n").as_bytes())
            .unwrap();
        let output = kinit.wait_with_output().unwrap();
        if output.status.success() {
            return;
        }
        assert!(
            attempt < 50,
            "kinit failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Send `wire` over TCP and return the reply, raw.
async fn tcp_exchange(addr: SocketAddr, wire: &[u8]) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(&(wire.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(wire).await.unwrap();
    let mut len = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len))
        .await
        .expect("a reply in time")
        .unwrap();
    let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut reply).await.unwrap();
    reply
}

fn tkey_query(id: u16, key_name: &Name, mode: u16, token: Vec<u8>) -> Message {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    let mut query = Query::query(key_name.clone(), TKEY);
    query.set_query_class(DNSClass::ANY);
    message.add_query(query);
    let tkey = Tkey {
        algorithm: Name::from_ascii("gss-tsig.").unwrap(),
        inception: now() as u32,
        expiration: now() as u32 + 3600,
        mode,
        error: 0,
        key: token,
        other: Vec::new(),
    };
    message.add_additional(tkey.record(key_name.clone()));
    message
}

/// The TKEY in a reply.
fn reply_tkey(reply: &Message) -> Tkey {
    reply
        .answers
        .iter()
        .find(|r| r.record_type() == TKEY)
        .and_then(|r| match &r.data {
            RData::Unknown { rdata, .. } => Tkey::parse(&rdata.anything),
            _ => None,
        })
        .expect("a TKEY answer")
}

/// Sign `message` with the context; the wire form and its MAC.
fn sign(message: &Message, context: &mut Context, key_name: &Name) -> (Vec<u8>, Vec<u8>) {
    let tsig = TSIG::new(
        TsigAlgorithm::Gss,
        now(),
        300,
        Vec::new(),
        message.metadata.id,
        None,
        Vec::new(),
    );
    let tbs = message_tbs(message, &tsig, key_name).unwrap();
    let mac = context.sign(&tbs).unwrap();
    let mut signed = message.clone();
    signed.set_signature(Box::new(make_tsig_record(
        key_name.clone(),
        tsig.set_mac(mac.clone()),
    )));
    (signed.to_vec().unwrap(), mac)
}

/// Check the reply's TSIG with the context (chained from `request_mac`).
fn verify_reply(raw: &[u8], context: &mut Context, request_mac: Option<&[u8]>) {
    let (tbs, record) = signed_bitmessage_to_buf(raw, request_mac, true).expect("a signed reply");
    assert!(daygle_dns_authoritative::gss_tsig::is_gss_algorithm(
        &record.data.algorithm
    ));
    context
        .verify(&tbs, &record.data.mac)
        .expect("the reply's GSS-TSIG verifies");
}

fn update(zone: &str, id: u16, name: &str, ip: [u8; 4]) -> Message {
    let mut message = Message::new(id, MessageType::Query, OpCode::Update);
    message.add_zone(Query::query(
        Name::from_ascii(zone).unwrap(),
        RecordType::SOA,
    ));
    message.add_update(Record::from_rdata(
        Name::from_ascii(name).unwrap(),
        60,
        RData::A(A(ip.into())),
    ));
    message
}

/// Establish a context named `key_name` with the server.
async fn negotiate(tcp: SocketAddr, key_name: &Name) -> Context {
    let mut context = Context::new();
    let first = context
        .initiate(SERVICE, &[])
        .expect("a Kerberos token for the server");
    assert!(
        !first.complete,
        "mutual authentication needs the server's reply"
    );
    let raw = tcp_exchange(
        tcp,
        &tkey_query(7, key_name, 3, first.token).to_vec().unwrap(),
    )
    .await;
    let reply = Message::from_vec(&raw).unwrap();
    assert_eq!(reply.response_code, ResponseCode::NoError);
    let tkey = reply_tkey(&reply);
    assert_eq!(tkey.error, 0, "TKEY error");
    let step = context
        .initiate(SERVICE, &tkey.key)
        .expect("the server's token");
    assert!(step.complete);
    // The reply that completed the context is signed with it.
    verify_reply(&raw, &mut context, None);
    context
}

#[tokio::test]
async fn gss_tsig_updates_from_kerberos_principals() {
    let tools = ["krb5kdc", "kdb5_util", "kadmin.local", "kinit"];
    if let Some(missing) = tools.iter().find(|t| !have(t)) {
        assert!(
            std::env::var_os("DAYGLE_REQUIRE_KDC").is_none(),
            "{missing} is not installed"
        );
        eprintln!("skipping: {missing} is not installed (MIT Kerberos KDC tools)");
        return;
    }
    if let Err(e) = daygle_dns_authoritative::gss::load() {
        panic!("the KDC tools are installed but the GSS-API library is not: {e}");
    }
    let dir = tempfile::tempdir().unwrap();
    let _kdc = realm(dir.path());

    let mut config = base_config(&dir.path().join("daygle-dns.db"));
    config.authoritative.allow_dynamic_updates = true;
    config.authoritative.gss_tsig_keytab = dir.path().join("dns.keytab").display().to_string();
    // both.test is bound to a TSIG key as well: its TSIG key wins over its
    // GSS-TSIG entry below.
    config.authoritative.tsig_keys = vec![daygle_dns_core::config::TsigKeyConfig {
        name: "update-key".into(),
        algorithm: "hmac-sha256".into(),
        secret: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".into(),
    }];
    config.authoritative.tsig_update_zones = vec!["both.test=update-key".into()];
    config.authoritative.gss_tsig_update_zones = vec![
        format!("gss.test=alice@{REALM}"),
        format!("other.test=bob@{REALM}"),
        format!("self.test=self:*$@{REALM}"),
        format!("2.0.192.in-addr.arpa=self:*$@{REALM}"),
        format!("both.test=alice@{REALM}"),
    ];
    assert!(
        config.warnings().iter().any(|w| w.contains("both.test")),
        "the overlap is reported: {:?}",
        config.warnings()
    );
    let server = spawn(config).await;
    for zone in [
        "gss.test",
        "other.test",
        "self.test",
        "2.0.192.in-addr.arpa",
        "both.test",
    ] {
        let created = server
            .catalog
            .store()
            .create_zone(&ZoneInput {
                name: zone.to_string(),
                ..Default::default()
            })
            .unwrap();
        if zone == "2.0.192.in-addr.arpa" {
            // Another machine's PTR, which WS01 must not touch.
            server
                .catalog
                .store()
                .upsert_record(
                    &created.id,
                    &RecordInput {
                        name: "22".into(),
                        rtype: "PTR".into(),
                        content: "ws02.self.test.".into(),
                        ttl: 60,
                        priority: 0,
                        disabled: false,
                    },
                )
                .unwrap();
        }
    }
    server.catalog.reload().unwrap();
    let tcp = server.tcp_addr.unwrap();
    let udp = server.udp_addr.unwrap();

    let key_name = Name::from_ascii("1234.sig-ns.test.").unwrap();
    let mut context = negotiate(tcp, &key_name).await;

    // A signed update from alice applies, and the reply is signed.
    let message = update("gss.test.", 0x101, "host.gss.test.", [192, 0, 2, 7]);
    let (wire, mac) = sign(&message, &mut context, &key_name);
    let raw = tcp_exchange(tcp, &wire).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::NoError
    );
    verify_reply(&raw, &mut context, Some(&mac));
    let answer = udp_query(udp, "host.gss.test.", RecordType::A).await;
    assert_eq!(answer.answers.len(), 1, "the update is live");

    // The same request again is a replay: refused.
    let raw = tcp_exchange(tcp, &wire).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );

    // alice may not update other.test (only bob may).
    let message = update("other.test.", 0x102, "host.other.test.", [192, 0, 2, 8]);
    let (wire, mac) = sign(&message, &mut context, &key_name);
    let raw = tcp_exchange(tcp, &wire).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );
    verify_reply(&raw, &mut context, Some(&mac));
    let answer = udp_query(udp, "host.other.test.", RecordType::A).await;
    assert!(answer.answers.is_empty());

    // A zone named in both tsig_update_zones and gss_tsig_update_zones takes
    // TSIG-signed updates only, so alice's GSS-TSIG entry there has no
    // effect: her update is refused and nothing is applied.
    let message = update("both.test.", 0x106, "host.both.test.", [192, 0, 2, 12]);
    let (wire, _) = sign(&message, &mut context, &key_name);
    let raw = tcp_exchange(tcp, &wire).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );
    assert!(udp_query(udp, "host.both.test.", RecordType::A)
        .await
        .answers
        .is_empty());

    // Unsigned, or with a broken signature: refused.
    let message = update("gss.test.", 0x103, "unsigned.gss.test.", [192, 0, 2, 9]);
    let raw = tcp_exchange(tcp, &message.to_vec().unwrap()).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );
    let message = update("gss.test.", 0x104, "forged.gss.test.", [192, 0, 2, 10]);
    let (mut wire, _) = sign(&message, &mut context, &key_name);
    let last = wire.len() - 10;
    wire[last] ^= 1;
    let raw = tcp_exchange(tcp, &wire).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );
    let answer = udp_query(udp, "forged.gss.test.", RecordType::A).await;
    assert!(answer.answers.is_empty());

    // A context name in use cannot be negotiated again.
    let mut other = Context::new();
    let token = other.initiate(SERVICE, &[]).unwrap().token;
    let raw = tcp_exchange(tcp, &tkey_query(8, &key_name, 3, token).to_vec().unwrap()).await;
    assert_eq!(reply_tkey(&Message::from_vec(&raw).unwrap()).error, 20);

    // Garbage instead of a Kerberos token: BADKEY.
    let fresh = Name::from_ascii("5678.sig-ns.test.").unwrap();
    let raw = tcp_exchange(
        tcp,
        &tkey_query(9, &fresh, 3, vec![0x60, 1, 0]).to_vec().unwrap(),
    )
    .await;
    assert_eq!(reply_tkey(&Message::from_vec(&raw).unwrap()).error, 17);

    // Deleting the context (signed with it) ends it.
    let delete = tkey_query(10, &key_name, 5, Vec::new());
    let (wire, mac) = sign(&delete, &mut context, &key_name);
    let raw = tcp_exchange(tcp, &wire).await;
    let reply = Message::from_vec(&raw).unwrap();
    assert_eq!(reply.response_code, ResponseCode::NoError);
    assert_eq!(reply_tkey(&reply).error, 0);
    verify_reply(&raw, &mut context, Some(&mac));
    let message = update("gss.test.", 0x105, "late.gss.test.", [192, 0, 2, 11]);
    let (wire, _) = sign(&message, &mut context, &key_name);
    let raw = tcp_exchange(tcp, &wire).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );

    // A Windows-style machine account under a `self:` entry may update its
    // own name only.
    kinit(
        &format!("WS01$@{REALM}"),
        "ws01-password",
        &dir.path().join("ccache2"),
    );
    std::env::set_var(
        "KRB5CCNAME",
        format!("FILE:{}", dir.path().join("ccache2").display()),
    );
    let machine_key = Name::from_ascii("4321.sig-ns.test.").unwrap();
    let mut machine = negotiate(tcp, &machine_key).await;
    let message = update("self.test.", 0x201, "ws01.self.test.", [192, 0, 2, 21]);
    let (wire, mac) = sign(&message, &mut machine, &machine_key);
    let raw = tcp_exchange(tcp, &wire).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::NoError
    );
    verify_reply(&raw, &mut machine, Some(&mac));
    assert_eq!(
        udp_query(udp, "ws01.self.test.", RecordType::A)
            .await
            .answers
            .len(),
        1
    );
    // Another machine's name, alone or alongside its own: refused, and
    // nothing is applied.
    let message = update("self.test.", 0x202, "ws02.self.test.", [192, 0, 2, 22]);
    let (wire, _) = sign(&message, &mut machine, &machine_key);
    let raw = tcp_exchange(tcp, &wire).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );
    let mut message = update("self.test.", 0x203, "ws01.self.test.", [192, 0, 2, 23]);
    message.add_update(Record::from_rdata(
        Name::from_ascii("ws02.self.test.").unwrap(),
        60,
        RData::A(A([192, 0, 2, 24].into())),
    ));
    let (wire, _) = sign(&message, &mut machine, &machine_key);
    let raw = tcp_exchange(tcp, &wire).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );
    assert!(udp_query(udp, "ws02.self.test.", RecordType::A)
        .await
        .answers
        .is_empty());
    assert_eq!(
        udp_query(udp, "ws01.self.test.", RecordType::A)
            .await
            .answers
            .len(),
        1
    );
    // The zone's other names, its apex included, are out of reach too.
    let message = update("self.test.", 0x204, "self.test.", [192, 0, 2, 25]);
    let (wire, _) = sign(&message, &mut machine, &machine_key);
    let raw = tcp_exchange(tcp, &wire).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );

    // In a reverse zone, a `self:` entry lets the machine manage the PTR
    // records that point at its own name, and nothing else.
    let reverse = "2.0.192.in-addr.arpa.";
    let ptr = |address: &str, target: &str| {
        Record::from_rdata(
            Name::from_ascii(address).unwrap(),
            60,
            RData::PTR(PTR(Name::from_ascii(target).unwrap())),
        )
    };
    let send = |message: Message, context: &mut Context| {
        let (wire, _) = sign(&message, context, &machine_key);
        wire
    };
    let mut message = Message::new(0x301, MessageType::Query, OpCode::Update);
    message.add_zone(Query::query(
        Name::from_ascii(reverse).unwrap(),
        RecordType::SOA,
    ));
    message.add_update(ptr("21.2.0.192.in-addr.arpa.", "ws01.self.test."));
    let raw = tcp_exchange(tcp, &send(message, &mut machine)).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::NoError
    );
    let answer = udp_query(udp, "21.2.0.192.in-addr.arpa.", RecordType::PTR).await;
    assert_eq!(answer.answers.len(), 1, "its own PTR is added");
    // A PTR to another machine's name, or another type at an address:
    // refused.
    let mut message = Message::new(0x302, MessageType::Query, OpCode::Update);
    message.add_zone(Query::query(
        Name::from_ascii(reverse).unwrap(),
        RecordType::SOA,
    ));
    message.add_update(ptr("23.2.0.192.in-addr.arpa.", "ws02.self.test."));
    let raw = tcp_exchange(tcp, &send(message, &mut machine)).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );
    let mut message = Message::new(0x303, MessageType::Query, OpCode::Update);
    message.add_zone(Query::query(
        Name::from_ascii(reverse).unwrap(),
        RecordType::SOA,
    ));
    message.add_update(Record::from_rdata(
        Name::from_ascii("24.2.0.192.in-addr.arpa.").unwrap(),
        60,
        RData::A(A([192, 0, 2, 24].into())),
    ));
    let raw = tcp_exchange(tcp, &send(message, &mut machine)).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );
    // Clearing the address that holds another machine's PTR: refused, and
    // the PTR stays.
    let mut message = Message::new(0x304, MessageType::Query, OpCode::Update);
    message.add_zone(Query::query(
        Name::from_ascii(reverse).unwrap(),
        RecordType::SOA,
    ));
    let mut clear = Record::from_rdata(
        Name::from_ascii("22.2.0.192.in-addr.arpa.").unwrap(),
        0,
        RData::Update0(RecordType::PTR),
    );
    clear.dns_class = DNSClass::ANY;
    message.add_update(clear);
    let raw = tcp_exchange(tcp, &send(message, &mut machine)).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::Refused
    );
    let answer = udp_query(udp, "22.2.0.192.in-addr.arpa.", RecordType::PTR).await;
    assert_eq!(answer.answers.len(), 1, "the other machine's PTR stays");
    // Clearing its own address, as Windows does before re-registering:
    // allowed.
    let mut message = Message::new(0x305, MessageType::Query, OpCode::Update);
    message.add_zone(Query::query(
        Name::from_ascii(reverse).unwrap(),
        RecordType::SOA,
    ));
    let mut clear = Record::from_rdata(
        Name::from_ascii("21.2.0.192.in-addr.arpa.").unwrap(),
        0,
        RData::Update0(RecordType::PTR),
    );
    clear.dns_class = DNSClass::ANY;
    message.add_update(clear);
    let raw = tcp_exchange(tcp, &send(message, &mut machine)).await;
    assert_eq!(
        Message::from_vec(&raw).unwrap().response_code,
        ResponseCode::NoError
    );
    let answer = udp_query(udp, "21.2.0.192.in-addr.arpa.", RecordType::PTR).await;
    assert!(answer.answers.is_empty(), "its own PTR is removed");
}
