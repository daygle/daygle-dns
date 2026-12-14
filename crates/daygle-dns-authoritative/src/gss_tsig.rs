//! GSS-TSIG (RFC 3645): dynamic updates signed with Kerberos.
//!
//! Instead of a shared TSIG secret, a client (Windows and Samba domain
//! members, `nsupdate -g`) proves who it is with a Kerberos ticket for this
//! server's `DNS/<host>` principal:
//!
//! 1. It sends a TKEY query (RFC 2930, mode 3) whose key data is a GSS-API
//!    token; the server accepts it with the keys in its keytab and answers
//!    with its own token, until the security context is established. The
//!    TKEY's owner name names the context.
//! 2. Its UPDATEs are then TSIG-signed with algorithm `gss-tsig`, the MAC
//!    being a GSS-API MIC made with that context. The server checks the MIC,
//!    then whether the client's principal may update the zone
//!    (`gss_tsig_update_zones`), and signs its reply with the same context.
//!
//! Contexts live in memory only (a restart makes clients negotiate again,
//! which they do on their own), bounded in number and lifetime.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Edns, Message, MessageType, Metadata, OpCode, ResponseCode};
use hickory_proto::rr::rdata::tsig::{
    make_tsig_record, signed_bitmessage_to_buf, TsigAlgorithm, TSIG,
};
use hickory_proto::rr::rdata::NULL;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder};
use hickory_server::server::{Request, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use tracing::{debug, info, warn};

use daygle_dns_core::config::AuthoritativeSettings;

use crate::gss;
use crate::model::Record as ZoneRecord;
use crate::tsig::TsigFailure;

/// The TKEY record type (RFC 2930), which hickory does not model.
pub const TKEY: RecordType = RecordType::Unknown(249);

/// TKEY mode: GSS-API negotiation (RFC 3645).
const MODE_GSSAPI: u16 = 3;
/// TKEY mode: delete the key (RFC 2930 §4.2).
const MODE_DELETE: u16 = 5;

/// TKEY error codes (RFC 2930 §2.6, RFC 8945).
const BADKEY: u16 = 17;
const BADMODE: u16 = 19;
const BADNAME: u16 = 20;
const BADALG: u16 = 21;

/// How many contexts are kept (being established or ready).
const MAX_CONTEXTS: usize = 1024;
/// How long a context may take to establish.
const PENDING_LIFETIME: Duration = Duration::from_secs(60);
/// The longest a context is kept, whatever its ticket allows.
const MAX_LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// Accepted clock difference for signed messages, in seconds.
const FUDGE: u16 = 300;

/// The algorithm names GSS-TSIG is used with: `gss-tsig`, and the name
/// older Windows clients use.
pub fn is_gss_algorithm(algorithm: &TsigAlgorithm) -> bool {
    // A decoded name is fully qualified ("gss-tsig."), which hickory does
    // not map to `Gss`.
    let name = algorithm.to_name().to_ascii();
    let name = name.trim_end_matches('.');
    name.eq_ignore_ascii_case("gss-tsig") || name.eq_ignore_ascii_case("gss.microsoft.com")
}

/// Whether `raw` (a wire message) ends with a GSS-TSIG signature.
pub fn is_gss_signed(raw: &[u8]) -> bool {
    Message::from_vec(raw)
        .ok()
        .and_then(|m| {
            m.signature()
                .map(|tsig| is_gss_algorithm(&tsig.data.algorithm))
        })
        .unwrap_or(false)
}

/// A context being established, or ready to sign with.
struct Session {
    context: gss::Context,
    /// The client's principal, once established.
    peer: Option<String>,
    expires: Instant,
}

/// GSS-TSIG state: the acceptor credentials and the contexts clients made.
#[derive(Default)]
pub struct GssTsig {
    /// The credentials, with the keytab and principal they were made from.
    acceptor: Mutex<Option<(String, String, Arc<gss::Acceptor>)>>,
    sessions: Mutex<HashMap<String, Arc<Mutex<Session>>>>,
}

/// A verified GSS-TSIG request: who signed it, and how to sign the reply.
pub struct Verified {
    /// The client's Kerberos principal.
    pub principal: String,
    /// Signs the reply.
    pub signer: GssResponseSigner,
}

/// Signs a reply with the context its request was signed with.
pub struct GssResponseSigner {
    session: Arc<Mutex<Session>>,
    key_name: Name,
    algorithm: TsigAlgorithm,
    request_mac: Option<Vec<u8>>,
    original_id: u16,
}

impl GssResponseSigner {
    /// The TSIG record for `response`, the reply as encoded without it.
    pub fn sign(self, response: &[u8]) -> Result<Box<Record<TSIG>>, String> {
        let tsig = TSIG::new(
            self.algorithm,
            now(),
            FUDGE,
            Vec::new(),
            self.original_id,
            None,
            Vec::new(),
        );
        let mut tbs = Vec::with_capacity(response.len() + 128);
        let mut encoder = BinEncoder::new(&mut tbs);
        let encoded: Result<(), hickory_proto::ProtoError> = (|| {
            if let Some(mac) = &self.request_mac {
                encoder.emit_u16(mac.len() as u16)?;
                encoder.emit_vec(mac)?;
            }
            encoder.emit_vec(response)?;
            tsig.emit_tsig_for_mac(&mut encoder, &self.key_name)?;
            Ok(())
        })();
        encoded.map_err(|e| format!("cannot encode the GSS-TSIG signed data: {e}"))?;
        let mic = lock(&self.session).context.sign(&tbs)?;
        Ok(Box::new(make_tsig_record(self.key_name, tsig.set_mac(mic))))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn key_of(name: &Name) -> String {
    name.to_ascii().to_ascii_lowercase()
}

impl GssTsig {
    /// The acceptor credentials for the current settings, made (and kept)
    /// when first needed.
    fn acceptor(&self, settings: &AuthoritativeSettings) -> Result<Arc<gss::Acceptor>, String> {
        let keytab = settings.gss_tsig_keytab.trim();
        if keytab.is_empty() {
            return Err("GSS-TSIG is off (no authoritative.gss_tsig_keytab)".to_string());
        }
        let principal = settings.gss_tsig_principal.trim();
        let mut current = lock(&self.acceptor);
        if let Some((k, p, acceptor)) = current.as_ref() {
            if k == keytab && p == principal {
                return Ok(acceptor.clone());
            }
        }
        let acceptor = Arc::new(gss::Acceptor::new(
            keytab,
            (!principal.is_empty()).then_some(principal),
        )?);
        *current = Some((keytab.to_string(), principal.to_string(), acceptor.clone()));
        Ok(acceptor)
    }

    /// Whether contexts can be accepted with the current settings; why not
    /// when they cannot.
    pub fn check(&self, settings: &AuthoritativeSettings) -> Result<(), String> {
        self.acceptor(settings).map(|_| ())
    }

    /// A ready context named `key_name`.
    fn session(&self, key_name: &Name) -> Option<Arc<Mutex<Session>>> {
        let session = lock(&self.sessions).get(&key_of(key_name)).cloned()?;
        let ready = {
            let s = lock(&session);
            s.peer.is_some() && s.expires > Instant::now()
        };
        ready.then_some(session)
    }

    /// Keep `session` as `key`, dropping expired ones, and the oldest when
    /// full.
    fn insert(&self, key: String, session: Arc<Mutex<Session>>) {
        let mut sessions = lock(&self.sessions);
        let now = Instant::now();
        sessions.retain(|_, s| lock(s).expires > now);
        if sessions.len() >= MAX_CONTEXTS && !sessions.contains_key(&key) {
            let oldest = sessions
                .iter()
                .min_by_key(|(_, s)| lock(s).expires)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                sessions.remove(&oldest);
            }
        }
        sessions.insert(key, session);
    }

    /// The unexpired context kept as `key`; an expired one is dropped, so
    /// its name can be negotiated again.
    fn live(&self, key: &str) -> Option<Arc<Mutex<Session>>> {
        let mut sessions = lock(&self.sessions);
        let session = sessions.get(key)?.clone();
        if lock(&session).expires <= Instant::now() {
            sessions.remove(key);
            return None;
        }
        Some(session)
    }

    /// How many contexts are kept.
    pub fn contexts(&self) -> usize {
        lock(&self.sessions).len()
    }

    /// Check the GSS-TSIG signature `raw` (a wire message, as received)
    /// ends with.
    pub fn verify_request(&self, raw: &[u8], request_id: u16) -> Result<Verified, TsigFailure> {
        let (tbs, record) =
            signed_bitmessage_to_buf(raw, None, true).map_err(|_| TsigFailure::Malformed)?;
        let tsig = &record.data;
        if !is_gss_algorithm(&tsig.algorithm) {
            return Err(TsigFailure::UnknownKey);
        }
        let session = self.session(&record.name).ok_or(TsigFailure::UnknownKey)?;
        let principal = {
            let mut s = lock(&session);
            s.context.verify(&tbs, &tsig.mac).map_err(|e| {
                debug!(key = %record.name, "GSS-TSIG signature does not verify: {e}");
                TsigFailure::BadSignature
            })?;
            s.peer.clone().unwrap_or_default()
        };
        if now().abs_diff(tsig.time) > u64::from(tsig.fudge) {
            return Err(TsigFailure::BadTime);
        }
        Ok(Verified {
            principal,
            signer: GssResponseSigner {
                session,
                key_name: record.name.clone(),
                algorithm: tsig.algorithm.clone(),
                request_mac: Some(tsig.mac.clone()),
                original_id: request_id,
            },
        })
    }

    /// Answer a TKEY query (RFC 2930 / RFC 3645).
    pub async fn handle_tkey<R: ResponseHandler>(
        &self,
        settings: &AuthoritativeSettings,
        request: &Request,
        response_edns: Option<&Edns>,
        response_handle: R,
    ) -> ResponseInfo {
        let reply = self.negotiate(settings, request);
        send(request, response_edns, response_handle, reply).await
    }

    fn negotiate(&self, settings: &AuthoritativeSettings, request: &Request) -> Reply {
        let id = request.metadata.id;
        let raw = request.as_slice();
        let Ok(message) = Message::from_vec(raw) else {
            return Reply::code(id, ResponseCode::FormErr);
        };
        let Some(query) = message.queries.first() else {
            return Reply::code(id, ResponseCode::FormErr);
        };
        let key_name = query.name().clone();
        // The TKEY goes in the additional section (RFC 3645 §3.1.1); some
        // clients put it in the answer section.
        let tkey = message
            .additionals
            .iter()
            .chain(message.answers.iter())
            .filter(|r| r.record_type() == TKEY && r.name == key_name)
            .find_map(|r| match &r.data {
                RData::Unknown { rdata, .. } => Tkey::parse(&rdata.anything),
                _ => None,
            });
        let Some(tkey) = tkey else {
            return Reply::code(id, ResponseCode::FormErr);
        };
        let acceptor = match self.acceptor(settings) {
            Ok(acceptor) => acceptor,
            Err(e) => {
                debug!("TKEY refused: {e}");
                return Reply::code(id, ResponseCode::Refused);
            }
        };
        let mut answer = Tkey {
            algorithm: tkey.algorithm.clone(),
            inception: tkey.inception,
            expiration: tkey.expiration,
            mode: tkey.mode,
            error: 0,
            key: Vec::new(),
            other: Vec::new(),
        };
        let algorithm = TsigAlgorithm::from_name(tkey.algorithm.clone());
        if !is_gss_algorithm(&algorithm) {
            answer.error = BADALG;
            return Reply::tkey(id, key_name, answer, None);
        }
        match tkey.mode {
            MODE_GSSAPI => self.accept(acceptor.as_ref(), id, key_name, algorithm, tkey, answer),
            MODE_DELETE => {
                // Only the context's own holder may delete it: the request
                // is signed with it (RFC 2930 §4.2).
                let verified = match self.verify_request(raw, id) {
                    Ok(verified) if verified.signer.key_name == key_name => verified,
                    _ => return Reply::code(id, ResponseCode::Refused),
                };
                lock(&self.sessions).remove(&key_of(&key_name));
                debug!(key = %key_name, principal = %verified.principal, "GSS-TSIG context deleted");
                Reply::tkey(id, key_name, answer, Some(verified.signer))
            }
            _ => {
                answer.error = BADMODE;
                Reply::tkey(id, key_name, answer, None)
            }
        }
    }

    /// Take the client's next token for the context `key_name`.
    fn accept(
        &self,
        acceptor: &gss::Acceptor,
        id: u16,
        key_name: Name,
        algorithm: TsigAlgorithm,
        tkey: Tkey,
        mut answer: Tkey,
    ) -> Reply {
        let key = key_of(&key_name);
        let existing = self.live(&key);
        let session = match existing {
            // A name already in use for a ready context is not reused.
            Some(session) if lock(&session).peer.is_some() => {
                answer.error = BADNAME;
                return Reply::tkey(id, key_name, answer, None);
            }
            Some(session) => session,
            None => Arc::new(Mutex::new(Session {
                context: gss::Context::new(),
                peer: None,
                expires: Instant::now() + PENDING_LIFETIME,
            })),
        };
        let step = lock(&session).context.accept(acceptor, &tkey.key);
        let step = match step {
            Ok(step) => step,
            Err(e) => {
                info!(
                    key = %key_name,
                    "GSS-TSIG negotiation failed: {e} (clients ask for a ticket to \
                     DNS/<the zone's SOA primary>, which the keytab must hold)"
                );
                lock(&self.sessions).remove(&key);
                answer.error = BADKEY;
                return Reply::tkey(id, key_name, answer, None);
            }
        };
        answer.key = step.token;
        if !step.complete {
            self.insert(key, session);
            return Reply::tkey(id, key_name, answer, None);
        }
        let lifetime = Duration::from_secs(u64::from(step.lifetime.unwrap_or(0))).min(MAX_LIFETIME);
        let peer = step.peer.unwrap_or_default();
        {
            let mut s = lock(&session);
            s.peer = Some(peer.clone());
            s.expires = Instant::now() + lifetime;
        }
        let inception = now();
        answer.inception = inception as u32;
        answer.expiration = (inception + lifetime.as_secs()) as u32;
        self.insert(key, session.clone());
        info!(key = %key_name, principal = %peer, "GSS-TSIG context established");
        // The reply that completes the context is signed with it (RFC
        // 3645 §4.1.3); the query was unsigned, so no request MAC.
        let signer = GssResponseSigner {
            session,
            key_name: key_name.clone(),
            algorithm,
            request_mac: None,
            original_id: id,
        };
        Reply::tkey(id, key_name, answer, Some(signer))
    }
}

/// TKEY record data (RFC 2930 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tkey {
    /// The key's algorithm (`gss-tsig`).
    pub algorithm: Name,
    /// Start of the key's validity, seconds since the epoch.
    pub inception: u32,
    /// End of the key's validity.
    pub expiration: u32,
    /// How the key is agreed.
    pub mode: u16,
    /// An RFC 2930 / RFC 8945 error code.
    pub error: u16,
    /// The key data (for GSS-API, a token).
    pub key: Vec<u8>,
    /// Other data (unused).
    pub other: Vec<u8>,
}

impl Tkey {
    /// Decode TKEY record data.
    pub fn parse(data: &[u8]) -> Option<Self> {
        let mut decoder = BinDecoder::new(data);
        let algorithm = Name::read(&mut decoder).ok()?;
        let inception = decoder.read_u32().ok()?.unverified();
        let expiration = decoder.read_u32().ok()?.unverified();
        let mode = decoder.read_u16().ok()?.unverified();
        let error = decoder.read_u16().ok()?.unverified();
        let key_len = decoder.read_u16().ok()?.unverified() as usize;
        let key = decoder.read_vec(key_len).ok()?.unverified();
        let other_len = decoder.read_u16().ok()?.unverified() as usize;
        let other = decoder.read_vec(other_len).ok()?.unverified();
        decoder.is_empty().then_some(Self {
            algorithm,
            inception,
            expiration,
            mode,
            error,
            key,
            other,
        })
    }

    /// Encode TKEY record data.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.key.len() + 64);
        let mut encoder = BinEncoder::new(&mut out);
        // Names in TKEY data are never compressed (RFC 2930 §2.1): this
        // encoder holds no earlier name to point at.
        let _ = self.algorithm.to_lowercase().emit(&mut encoder);
        drop(encoder);
        out.extend_from_slice(&self.inception.to_be_bytes());
        out.extend_from_slice(&self.expiration.to_be_bytes());
        out.extend_from_slice(&self.mode.to_be_bytes());
        out.extend_from_slice(&self.error.to_be_bytes());
        out.extend_from_slice(&(self.key.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&(self.other.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.other);
        out
    }

    /// The TKEY record for `name` with this data.
    pub fn record(&self, name: Name) -> Record {
        let mut record = Record::from_rdata(
            name,
            0,
            RData::Unknown {
                code: TKEY,
                rdata: NULL::with(self.to_bytes()),
            },
        );
        record.dns_class = DNSClass::ANY;
        record
    }
}

/// What to answer a TKEY query with.
struct Reply {
    id: u16,
    code: ResponseCode,
    answer: Option<Record>,
    signer: Option<GssResponseSigner>,
}

impl Reply {
    fn code(id: u16, code: ResponseCode) -> Self {
        Self {
            id,
            code,
            answer: None,
            signer: None,
        }
    }

    fn tkey(id: u16, name: Name, tkey: Tkey, signer: Option<GssResponseSigner>) -> Self {
        Self {
            id,
            code: ResponseCode::NoError,
            answer: Some(tkey.record(name)),
            signer,
        }
    }
}

async fn send<R: ResponseHandler>(
    request: &Request,
    response_edns: Option<&Edns>,
    mut response_handle: R,
    reply: Reply,
) -> ResponseInfo {
    let mut metadata = Metadata::new(reply.id, MessageType::Response, OpCode::Query);
    metadata.response_code = reply.code;
    metadata.recursion_desired = request.metadata.recursion_desired;
    metadata.authoritative = reply.answer.is_some();
    let answers: Vec<Record> = reply.answer.into_iter().collect();
    let mut response = MessageResponseBuilder::new(&request.queries, response_edns).build(
        metadata,
        answers.iter(),
        std::iter::empty(),
        std::iter::empty(),
        std::iter::empty(),
    );
    if let Some(signer) = reply.signer {
        let mut bytes = Vec::new();
        let unsigned = MessageResponseBuilder::new(&request.queries, response_edns).build(
            metadata,
            answers.iter(),
            std::iter::empty(),
            std::iter::empty(),
            std::iter::empty(),
        );
        let signed = unsigned
            .destructive_emit(&mut BinEncoder::new(&mut bytes))
            .map_err(|e| e.to_string())
            .and_then(|_| signer.sign(&bytes));
        match signed {
            Ok(signature) => response.set_signature(signature),
            Err(e) => warn!("cannot sign the TKEY reply: {e}"),
        }
    }
    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(e) => {
            warn!("failed to send the TKEY reply: {e}");
            ResponseInfo::from(hickory_proto::op::Header {
                metadata,
                counts: hickory_proto::op::HeaderCounts::default(),
            })
        }
    }
}

/// Whether `principal` matches `pattern`: exact, or with `*` standing for
/// any run of characters (e.g. `*@EXAMPLE.COM`, `host/*@EXAMPLE.COM`).
/// Principals are compared case-sensitively, as Kerberos does.
pub fn principal_matches(pattern: &str, principal: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == principal;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if principal.len() < first.len() + last.len()
        || !principal.starts_with(first)
        || !principal.ends_with(last)
    {
        return false;
    }
    let mut rest = &principal[first.len()..principal.len() - last.len()];
    for part in &parts[1..parts.len() - 1] {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    true
}

/// What a client may change in a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Grant {
    /// Any record.
    Zone,
    /// Only records at these names (lowercase ASCII, no trailing dot).
    Names(Vec<String>),
    /// In a reverse zone: only PTR records pointing at these names (the
    /// principal's own forward names, lowercase ASCII, no trailing dot).
    Pointers(Vec<String>),
}

impl Grant {
    /// Whether the grant covers records at `name` (lowercase ASCII, no
    /// trailing dot), whatever their data.
    pub fn covers(&self, name: &str) -> bool {
        match self {
            Self::Zone => true,
            Self::Names(names) => names.iter().any(|n| n == name),
            Self::Pointers(_) => false,
        }
    }

    /// Whether the grant allows `change`, one record of an update's update
    /// section at `name` (lowercase ASCII, no trailing dot). `existing`
    /// holds the zone's records: deleting a whole RRset, or everything at a
    /// name, is allowed under [`Grant::Pointers`] only when all it would
    /// remove are PTRs to the principal's own names.
    pub fn allows(&self, name: &str, change: &Record, existing: &[ZoneRecord]) -> bool {
        let Self::Pointers(targets) = self else {
            return self.covers(name);
        };
        let own = |target: &str| {
            let target = target.trim_end_matches('.').to_ascii_lowercase();
            targets.contains(&target)
        };
        match change.dns_class {
            // Add, or delete one record: a PTR to an own name.
            DNSClass::IN | DNSClass::NONE => match &change.data {
                RData::PTR(ptr) => own(&ptr.0.to_ascii()),
                _ => false,
            },
            // Delete the PTR RRset, or everything at the name.
            DNSClass::ANY if matches!(change.record_type(), RecordType::PTR | RecordType::ANY) => {
                existing
                    .iter()
                    .filter(|r| r.name.trim_end_matches('.').eq_ignore_ascii_case(name))
                    .all(|r| r.rtype.eq_ignore_ascii_case("PTR") && own(r.content.trim()))
            }
            _ => false,
        }
    }
}

/// Whether `zone` is a reverse-mapping zone (under `in-addr.arpa` or
/// `ip6.arpa`).
pub fn is_reverse_zone(zone: &str) -> bool {
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    ["in-addr.arpa", "ip6.arpa"]
        .iter()
        .any(|arpa| zone == *arpa || zone.ends_with(&format!(".{arpa}")))
}

/// The forward names `principal` owns, for its PTR records: `<fqdn>` for
/// `host/<fqdn>@REALM`; for a Windows machine account `NAME$@REALM`,
/// `name.<realm>` (an Active Directory domain is named after its realm),
/// and `name.<zone>` for each forward zone a `self:` entry lets it update.
fn forward_names(settings: &AuthoritativeSettings, principal: &str) -> Vec<String> {
    let Some((primary, realm)) = principal.rsplit_once('@') else {
        return Vec::new();
    };
    let mut names = Vec::new();
    if primary.ends_with('$') {
        if let Some(name) = owned_name(principal, &realm.to_ascii_lowercase()) {
            names.push(name);
        }
    } else if let Some(name) = primary
        .split_once('/')
        .and_then(|(_, host)| owned_name(principal, host.split_once('.')?.1))
    {
        names.push(name);
    }
    for binding in &settings.gss_tsig_update_zones {
        let Some((zone, pattern)) = binding.split_once('=') else {
            continue;
        };
        let Some(pattern) = pattern.trim().strip_prefix(SELF_PREFIX) else {
            continue;
        };
        if is_reverse_zone(zone) || !principal_matches(pattern.trim(), principal) {
            continue;
        }
        if let Some(name) = owned_name(principal, zone.trim()) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// The prefix of a `gss_tsig_update_zones` entry that limits the
/// principal to its own name.
const SELF_PREFIX: &str = "self:";

/// The name a principal owns in `zone` (lowercase ASCII, no trailing dot):
/// a Windows machine account `NAME$@REALM` owns `name.<zone>`, and a host
/// principal `host/<fqdn>@REALM` owns `<fqdn>` when it is in the zone. Other
/// principals (people, services) own none.
pub fn owned_name(principal: &str, zone: &str) -> Option<String> {
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    let (primary, _realm) = principal.rsplit_once('@')?;
    let name = if let Some(machine) = primary.strip_suffix('$') {
        if machine.is_empty() || machine.contains(['/', '.']) {
            return None;
        }
        format!("{}.{zone}", machine.to_ascii_lowercase())
    } else {
        let (service, host) = primary.split_once('/')?;
        if !service.eq_ignore_ascii_case("host") || host.contains('/') {
            return None;
        }
        host.trim_end_matches('.').to_ascii_lowercase()
    };
    (name.ends_with(&format!(".{zone}")) && !name.starts_with('.')).then_some(name)
}

/// What `principal` may change in `zone_name` under the zone's
/// `gss_tsig_update_zones` entries; `None` when nothing. A plain entry
/// grants the whole zone; a `self:` entry only the principal's own name,
/// or in a reverse zone only PTR records pointing at it.
pub fn grant(settings: &AuthoritativeSettings, zone_name: &str, principal: &str) -> Option<Grant> {
    let mut names = Vec::new();
    for pattern in update_patterns(settings, zone_name) {
        match pattern.strip_prefix(SELF_PREFIX) {
            None if principal_matches(&pattern, principal) => return Some(Grant::Zone),
            Some(pattern) if principal_matches(pattern.trim(), principal) => {
                if is_reverse_zone(zone_name) {
                    let targets = forward_names(settings, principal);
                    return (!targets.is_empty()).then_some(Grant::Pointers(targets));
                }
                if let Some(name) = owned_name(principal, zone_name) {
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
            }
            _ => {}
        }
    }
    (!names.is_empty()).then_some(Grant::Names(names))
}

/// The zones in `gss_tsig_update_zones` whose SOA primary is not the host
/// of `gss_tsig_principal` (`DNS/<host>@REALM`), each with that primary.
/// Clients ask for a ticket to `DNS/<SOA primary>`, which only that
/// principal's key can accept, so updates to these zones would fail. Empty
/// when no principal is set (any key in the keytab may then match).
pub fn primary_mismatches(
    settings: &AuthoritativeSettings,
    primary_of: impl Fn(&str) -> Option<String>,
) -> Vec<(String, String)> {
    let principal = settings.gss_tsig_principal.trim();
    let primary = principal
        .rsplit_once('@')
        .map_or(principal, |(primary, _)| primary);
    let Some((_, host)) = primary.split_once('/') else {
        return Vec::new();
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let mut zones: Vec<String> = settings
        .gss_tsig_update_zones
        .iter()
        .filter_map(|binding| binding.split_once('='))
        .map(|(zone, _)| zone.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    zones.sort();
    zones.dedup();
    zones
        .into_iter()
        .filter_map(|zone| {
            let primary = primary_of(&zone)?;
            let short = primary.trim_end_matches('.').to_ascii_lowercase();
            (short != host).then_some((zone, primary))
        })
        .collect()
}

/// The principal patterns allowed to update `zone_name`
/// (`gss_tsig_update_zones`), `self:` prefix included.
pub fn update_patterns(settings: &AuthoritativeSettings, zone_name: &str) -> Vec<String> {
    settings
        .gss_tsig_update_zones
        .iter()
        .filter_map(|binding| binding.split_once('='))
        .filter(|(zone, _)| {
            zone.trim()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(zone_name.trim_end_matches('.'))
        })
        .map(|(_, pattern)| pattern.trim().to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tkey_data_round_trips() {
        let tkey = Tkey {
            algorithm: Name::from_ascii("gss-tsig.").unwrap(),
            inception: 1_700_000_000,
            expiration: 1_700_086_400,
            mode: MODE_GSSAPI,
            error: 0,
            key: vec![0x60, 0x82, 1, 2, 3],
            other: Vec::new(),
        };
        let bytes = tkey.to_bytes();
        assert_eq!(&bytes[..10], b"\x08gss-tsig\x00");
        assert_eq!(Tkey::parse(&bytes), Some(tkey));
        assert_eq!(Tkey::parse(&bytes[..bytes.len() - 1]), None);
    }

    #[test]
    fn an_expired_context_frees_its_name() {
        let gss = GssTsig::default();
        let session = |peer: Option<&str>, expires: Instant| {
            Arc::new(Mutex::new(Session {
                context: gss::Context::new(),
                peer: peer.map(str::to_string),
                expires,
            }))
        };
        let past = Instant::now() - Duration::from_secs(1);
        let future = Instant::now() + Duration::from_secs(3600);
        lock(&gss.sessions).insert("old.".into(), session(Some("alice@TEST"), past));
        lock(&gss.sessions).insert("new.".into(), session(Some("alice@TEST"), future));
        assert!(gss.live("old.").is_none());
        assert_eq!(gss.contexts(), 1, "the expired context is dropped");
        assert!(gss.live("new.").is_some());
        assert!(gss.live("missing.").is_none());
    }

    #[test]
    fn self_entries_grant_only_the_principals_own_name() {
        let settings = AuthoritativeSettings {
            gss_tsig_update_zones: vec![
                "corp.test=self:*$@CORP.TEST".into(),
                "corp.test=self:host/*@CORP.TEST".into(),
                "corp.test=admin@CORP.TEST".into(),
            ],
            ..Default::default()
        };
        assert_eq!(
            grant(&settings, "corp.test", "admin@CORP.TEST"),
            Some(Grant::Zone)
        );
        let ws = grant(&settings, "corp.test", "WS01$@CORP.TEST").unwrap();
        assert_eq!(ws, Grant::Names(vec!["ws01.corp.test".into()]));
        assert!(ws.covers("ws01.corp.test"));
        assert!(!ws.covers("ws02.corp.test"));
        assert!(!ws.covers("corp.test"));
        assert_eq!(
            grant(&settings, "corp.test.", "host/Srv.Corp.Test@CORP.TEST"),
            Some(Grant::Names(vec!["srv.corp.test".into()]))
        );
        // A host outside the zone, a person, another realm: nothing.
        assert_eq!(
            grant(&settings, "corp.test", "host/srv.other.test@CORP.TEST"),
            None
        );
        assert_eq!(grant(&settings, "corp.test", "bob@CORP.TEST"), None);
        assert_eq!(grant(&settings, "corp.test", "WS01$@EVIL.TEST"), None);
        assert_eq!(grant(&settings, "other.test", "admin@CORP.TEST"), None);
    }

    #[test]
    fn primaries_that_do_not_match_the_principal() {
        let mut settings = AuthoritativeSettings {
            gss_tsig_update_zones: vec![
                "a.test=admin@TEST".into(),
                "b.test=admin@TEST".into(),
                "B.test.=self:*$@TEST".into(),
                "c.test=admin@TEST".into(),
            ],
            ..Default::default()
        };
        let primary = |zone: &str| match zone {
            "a.test" => Some("NS1.test.".to_string()),
            "b.test" => Some("vm.".to_string()),
            _ => None,
        };
        assert!(
            primary_mismatches(&settings, primary).is_empty(),
            "no principal set"
        );
        settings.gss_tsig_principal = "DNS/ns1.test@TEST".into();
        assert_eq!(
            primary_mismatches(&settings, primary),
            vec![("b.test".to_string(), "vm.".to_string())]
        );
    }

    fn ptr(name: &str, target: &str, class: DNSClass) -> Record {
        let mut record = Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            60,
            RData::PTR(hickory_proto::rr::rdata::PTR(
                Name::from_ascii(target).unwrap(),
            )),
        );
        record.dns_class = class;
        record
    }

    fn delete(name: &str, rtype: RecordType) -> Record {
        let mut record =
            Record::from_rdata(Name::from_ascii(name).unwrap(), 0, RData::Update0(rtype));
        record.dns_class = DNSClass::ANY;
        record
    }

    fn stored(name: &str, rtype: &str, content: &str) -> ZoneRecord {
        ZoneRecord {
            id: String::new(),
            zone_id: String::new(),
            name: name.into(),
            rtype: rtype.into(),
            content: content.into(),
            ttl: 60,
            priority: 0,
            disabled: false,
            last_modified_at: String::new(),
            last_used_at: None,
        }
    }

    #[test]
    fn reverse_zones() {
        assert!(is_reverse_zone("2.0.192.in-addr.arpa."));
        assert!(is_reverse_zone("8.b.d.0.1.0.0.2.IP6.ARPA"));
        assert!(!is_reverse_zone("corp.test"));
        assert!(!is_reverse_zone("notin-addr.arpa"));
    }

    #[test]
    fn self_entries_in_reverse_zones_grant_ptrs_to_own_names() {
        let settings = AuthoritativeSettings {
            gss_tsig_update_zones: vec![
                "corp.test=self:*$@CORP.TEST".into(),
                "lab.test=self:*$@CORP.TEST".into(),
                "2.0.192.in-addr.arpa=self:*$@CORP.TEST".into(),
                "2.0.192.in-addr.arpa=self:host/*@CORP.TEST".into(),
            ],
            ..Default::default()
        };
        let zone = "2.0.192.in-addr.arpa";
        // The realm's domain and each forward zone it may update itself in.
        assert_eq!(
            grant(&settings, zone, "WS01$@CORP.TEST"),
            Some(Grant::Pointers(vec![
                "ws01.corp.test".into(),
                "ws01.lab.test".into()
            ]))
        );
        assert_eq!(
            grant(&settings, zone, "host/srv.corp.test@CORP.TEST"),
            Some(Grant::Pointers(vec!["srv.corp.test".into()]))
        );
        assert_eq!(grant(&settings, zone, "bob@CORP.TEST"), None);

        let ws01 = grant(&settings, zone, "WS01$@CORP.TEST").unwrap();
        let at = "21.2.0.192.in-addr.arpa";
        let other = "22.2.0.192.in-addr.arpa";
        let existing = vec![
            stored(at, "PTR", "ws01.corp.test."),
            stored(other, "PTR", "ws02.corp.test."),
        ];
        // Adding or deleting a PTR to its own name, at any address.
        assert!(ws01.allows(
            at,
            &ptr("21.2.0.192.in-addr.arpa.", "ws01.corp.test.", DNSClass::IN),
            &existing
        ));
        assert!(ws01.allows(
            at,
            &ptr("21.2.0.192.in-addr.arpa.", "WS01.Lab.Test.", DNSClass::IN),
            &existing
        ));
        assert!(ws01.allows(
            other,
            &ptr(
                "22.2.0.192.in-addr.arpa.",
                "ws01.corp.test.",
                DNSClass::NONE
            ),
            &existing
        ));
        // A PTR to another name, or another type: no.
        assert!(!ws01.allows(
            at,
            &ptr("21.2.0.192.in-addr.arpa.", "ws02.corp.test.", DNSClass::IN),
            &existing
        ));
        assert!(!ws01.allows(
            other,
            &ptr(
                "22.2.0.192.in-addr.arpa.",
                "ws02.corp.test.",
                DNSClass::NONE
            ),
            &existing
        ));
        let a = Record::from_rdata(
            Name::from_ascii("21.2.0.192.in-addr.arpa.").unwrap(),
            60,
            RData::A(hickory_proto::rr::rdata::A([192, 0, 2, 21].into())),
        );
        assert!(!ws01.allows(at, &a, &existing));
        // Clearing a name: only when all it holds are its own PTRs.
        assert!(ws01.allows(
            at,
            &delete("21.2.0.192.in-addr.arpa.", RecordType::PTR),
            &existing
        ));
        assert!(ws01.allows(
            at,
            &delete("21.2.0.192.in-addr.arpa.", RecordType::ANY),
            &existing
        ));
        assert!(!ws01.allows(
            other,
            &delete("22.2.0.192.in-addr.arpa.", RecordType::PTR),
            &existing
        ));
        assert!(!ws01.allows(
            at,
            &delete("21.2.0.192.in-addr.arpa.", RecordType::TXT),
            &existing
        ));
        let mixed = vec![
            stored(at, "PTR", "ws01.corp.test."),
            stored(at, "TXT", "\"x\""),
        ];
        assert!(!ws01.allows(
            at,
            &delete("21.2.0.192.in-addr.arpa.", RecordType::ANY),
            &mixed
        ));
        assert!(ws01.allows(
            "23.2.0.192.in-addr.arpa",
            &delete("23.2.0.192.in-addr.arpa.", RecordType::PTR),
            &existing
        ));
    }

    #[test]
    fn owned_names() {
        assert_eq!(
            owned_name("WS01$@CORP.TEST", "corp.test."),
            Some("ws01.corp.test".into())
        );
        assert_eq!(owned_name("$@CORP.TEST", "corp.test"), None);
        assert_eq!(owned_name("a.b$@CORP.TEST", "corp.test"), None);
        assert_eq!(
            owned_name("host/corp.test@CORP.TEST", "corp.test"),
            None,
            "not the apex"
        );
        assert_eq!(owned_name("DNS/ns.corp.test@CORP.TEST", "corp.test"), None);
        assert_eq!(owned_name("host/a/b@CORP.TEST", "corp.test"), None);
        assert_eq!(owned_name("alice", "corp.test"), None);
    }

    #[test]
    fn principal_patterns() {
        assert!(principal_matches("admin@EXAMPLE.COM", "admin@EXAMPLE.COM"));
        assert!(!principal_matches("admin@EXAMPLE.COM", "admin@example.com"));
        assert!(principal_matches("*@EXAMPLE.COM", "WS01$@EXAMPLE.COM"));
        assert!(!principal_matches("*@EXAMPLE.COM", "WS01$@EVIL.COM"));
        assert!(principal_matches(
            "host/*@EXAMPLE.COM",
            "host/a.example.com@EXAMPLE.COM"
        ));
        assert!(!principal_matches(
            "host/*@EXAMPLE.COM",
            "admin@EXAMPLE.COM"
        ));
        assert!(principal_matches("*", "anyone@ANYWHERE"));
        assert!(principal_matches("a*b*c", "a-b-c"));
        assert!(!principal_matches("a*b*c", "a-c"));
        assert!(!principal_matches("ab*ba", "aba"));
    }

    #[test]
    fn gss_algorithm_names() {
        assert!(is_gss_algorithm(&TsigAlgorithm::Gss));
        assert!(is_gss_algorithm(&TsigAlgorithm::from_name(
            Name::from_ascii("GSS.Microsoft.com.").unwrap()
        )));
        assert!(!is_gss_algorithm(&TsigAlgorithm::HmacSha256));
    }
}
