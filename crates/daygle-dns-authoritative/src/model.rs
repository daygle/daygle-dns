//! Serializable zone and record data structures.

use serde::{Deserialize, Serialize};

/// A DNS zone, persisted in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Zone {
    /// Primary key (UUID).
    pub id: String,
    /// Zone apex, e.g. `example.com` (no trailing dot).
    pub name: String,
    /// SOA primary nameserver, e.g. `ns1.example.com.`.
    pub primary_ns: String,
    /// SOA administrator mailbox, e.g. `admin.example.com.`.
    pub admin_mailbox: String,
    /// SOA serial number.
    pub serial: u32,
    /// Whether this zone is currently served.
    #[serde(default = "default_zone_enabled")]
    pub enabled: bool,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// RFC 3339 timestamp of the most recent zone change.
    #[serde(default)]
    pub last_modified_at: String,
}

fn default_zone_enabled() -> bool {
    true
}

/// Payload used to create a zone.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ZoneInput {
    pub name: String,
    #[serde(default)]
    pub primary_ns: Option<String>,
    #[serde(default)]
    pub admin_mailbox: Option<String>,
    #[serde(default)]
    pub serial: Option<u32>,
    #[serde(default)]
    pub refresh: Option<u32>,
    #[serde(default)]
    pub retry: Option<u32>,
    #[serde(default)]
    pub expire: Option<u32>,
    #[serde(default)]
    pub minimum: Option<u32>,
}

/// A DNSSEC signing key for a zone, persisted in SQLite.
///
/// A zone normally has one `active` key; during an automatic rollover it has
/// two `active` keys (double-signing) and/or a `retired` key that is still
/// published (its DNSKEY stays in the zone) but no longer signs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SigningKeyRecord {
    pub id: String,
    /// Owning zone id.
    pub zone_id: String,
    /// DNSSEC algorithm number (e.g. 13 = ECDSAP256SHA256).
    pub algorithm: u8,
    /// PKCS#8 DER private key bytes.
    pub key_der: Vec<u8>,
    /// `active` (signs the zone) or `retired` (published but not signing).
    pub state: String,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// RFC 3339 time the key was retired (stopped signing), if it has been.
    #[serde(default)]
    pub retired_at: Option<String>,
}

impl SigningKeyRecord {
    /// True when the key is in the `active` state.
    pub fn is_active(&self) -> bool {
        self.state == "active"
    }

    /// True when the key is in the `retired` state.
    pub fn is_retired(&self) -> bool {
        self.state == "retired"
    }
}

/// A DNS resource record, persisted in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Record {
    pub id: String,
    /// Owning zone id.
    pub zone_id: String,
    /// Owner name. Fully qualified, no trailing dot, e.g. `www.example.com`.
    pub name: String,
    /// Record type: `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SRV`, `PTR`, `CAA`.
    pub rtype: String,
    /// Full RDATA string as it would appear in a zone file, e.g. an MX
    /// stores `10 mail.example.com.` and a TXT stores `"hello world"`.
    pub content: String,
    pub ttl: u32,
    /// Priority for MX/SRV records (informational; the value is embedded in
    /// `content`).
    pub priority: u16,
    pub disabled: bool,
    /// RFC 3339 timestamp of the most recent content or state change.
    #[serde(default)]
    pub last_modified_at: String,
    /// RFC 3339 timestamp of the latest successful DNS answer using this record.
    #[serde(default)]
    pub last_used_at: Option<String>,
}

/// A record with what is kept beside it.
#[derive(Debug, Clone, Serialize)]
pub struct RecordState {
    #[serde(flatten)]
    pub record: Record,
    /// Load-balancing weight; 0 when it has none.
    pub weight: u32,
    pub health_check: Option<HealthCheck>,
}

/// Payload used to upsert a record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordInput {
    /// Owner name. Relative (`www`) or fully qualified (`www.example.com.`).
    pub name: String,
    pub rtype: String,
    pub content: String,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    #[serde(default)]
    pub priority: u16,
    #[serde(default)]
    pub disabled: bool,
}

fn default_ttl() -> u32 {
    3600
}

/// The stored (presentation) form of `rdata`, which `RData::try_from_str`
/// accepts back. TXT is written one quoted character-string at a time:
/// hickory's `Display` joins them with no separator, so a value of
/// `["v=spf1", "-all"]` would be stored (and served) as the single string
/// `v=spf1-all`.
pub fn rdata_to_content(rdata: &hickory_proto::rr::RData) -> String {
    let hickory_proto::rr::RData::TXT(txt) = rdata else {
        return rdata.to_string();
    };
    let mut out = String::new();
    for (i, part) in txt.txt_data.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push('"');
        for ch in String::from_utf8_lossy(part).chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                other => out.push(other),
            }
        }
        out.push('"');
    }
    if txt.txt_data.is_empty() {
        out.push_str("\"\"");
    }
    out
}

/// The set of record types Daygle understands.
pub const KNOWN_RECORD_TYPES: &[&str] = &[
    "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "SRV", "PTR", "CAA", "HTTPS", "SVCB", "DS",
    "TLSA", "SSHFP", "NAPTR", "ALIAS", "AUTOPTR",
];

/// The largest a single record may be once encoded for the wire.
///
/// A DNS message is at most 65,535 bytes, and its header, question section and
/// (on a signed transfer) TSIG signature share that with the record. A record
/// above this could never travel in any response, so storing one would only
/// break the transfers and lookups that reached it later.
pub const MAX_RECORD_WIRE_BYTES: usize = 64_000;

/// Whether `record` can be encoded as part of one DNS message.
///
/// A record left in the database by a build that did not check could never
/// travel in any response: serving it makes the whole answer unencodable,
/// so the query gets nothing back. Callers skip such a record and report it.
pub fn record_fits_a_message(record: &hickory_proto::rr::Record) -> bool {
    use hickory_proto::serialize::binary::BinEncodable;

    // The encoder itself refuses anything past 65,535 bytes, so a refused
    // encode and an oversized encoding are both "does not fit".
    record
        .to_bytes()
        .is_ok_and(|bytes| bytes.len() <= MAX_RECORD_WIRE_BYTES)
}

/// Whether a record's stored content alone is larger than one DNS message, so
/// no record parsed from it could be served.
///
/// hickory-proto refuses to parse rdata larger than a whole message (TXT data
/// over 65,535 octets), before its encoded size can be measured. Stored
/// presentation-format text is at least as long as the rdata it encodes to, so
/// this finds the rows that fail to parse for being too large, and the content
/// that would not be accepted even if it did.
pub fn content_cannot_fit(content: &str) -> bool {
    content.len() > MAX_RECORD_WIRE_BYTES
}

/// Refuse a record that does not fit in one DNS message.
///
/// Zone transfers answer with what they are given, so a record that cannot be
/// encoded into a message fails the whole transfer when it is reached. This
/// runs when a record is written, where it is still a `400` naming the record
/// rather than a SERVFAIL on an unrelated transfer.
pub fn check_record_fits_a_message(
    name: &str,
    ttl: u32,
    rdata: &hickory_proto::rr::RData,
) -> std::result::Result<(), String> {
    use hickory_proto::rr::{Name, Record};
    use hickory_proto::serialize::binary::BinEncodable;

    let owner = Name::from_utf8(format!("{}.", name.trim().trim_end_matches('.')))
        .map_err(|e| format!("name '{name}': {e}"))?;
    let record = Record::from_rdata(owner, ttl, rdata.clone());
    // The encoder itself refuses anything past 65,535 bytes, so both a refused
    // encode and an oversized encoding are the same problem to the caller.
    let len = record
        .to_bytes()
        .map_err(|e| format!("the record cannot be encoded into one DNS message: {e}"))?
        .len();
    if len > MAX_RECORD_WIRE_BYTES {
        return Err(format!(
            "the record is {len} bytes on the wire, and only {MAX_RECORD_WIRE_BYTES} fit in one DNS message"
        ));
    }
    Ok(())
}

/// Another name a zone is served under: every query for a name in `name`
/// is answered from the zone's records, as if asked for the same name in
/// the zone (`www.example.net` answers like `www.example.com`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ZoneAlias {
    /// The alias, e.g. `example.net` (lowercase, no trailing dot).
    pub name: String,
    /// The zone it serves.
    pub zone_id: String,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
}

/// A zone with the names it is also served under.
#[derive(Debug, Clone, Serialize)]
pub struct ZoneState {
    #[serde(flatten)]
    pub zone: Zone,
    pub aliases: Vec<ZoneAlias>,
    /// Whether it is signed, and if so with NSEC3 rather than NSEC.
    pub dnssec: bool,
    pub nsec3: bool,
    /// The ids of its signing keys, each with the key's state.
    #[serde(skip)]
    pub keys: Vec<(String, String)>,
}

/// A change to a primary zone's SOA; what is `None` stays as it is.
#[derive(Debug, Clone, Default)]
pub struct SoaEdit {
    pub primary_ns: Option<String>,
    pub admin_mailbox: Option<String>,
    pub serial: Option<u32>,
    /// Advance the serial by one instead of setting it.
    pub bump_serial: bool,
    pub refresh: Option<u32>,
    pub retry: Option<u32>,
    pub expire: Option<u32>,
    pub minimum: Option<u32>,
}

/// One deletion in an RFC 2136 dynamic update: an RRset (name + type), a
/// single RR (name + type + content), or everything at a name (type `None`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeleteSpec {
    /// Fully qualified owner name, no trailing dot.
    pub name: String,
    /// Record type to delete; `None` deletes every type at `name`.
    pub rtype: Option<String>,
    /// Exact RDATA (canonical content string) to delete; `None` deletes the
    /// whole RRset.
    pub content: Option<String>,
}

/// A new SOA to write when a dynamic update explicitly sets one.
#[derive(Debug, Clone, PartialEq)]
pub struct SoaUpdate {
    pub primary_ns: String,
    pub admin_mailbox: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

/// The parsed contents of an RFC 2136 UPDATE message, ready to be applied to
/// a zone in a single transaction.
#[derive(Debug, Clone, Default)]
pub struct DynamicUpdate {
    /// Records to add (class IN), with absolute owner names.
    pub adds: Vec<RecordInput>,
    /// Records/RRsets to delete.
    pub deletes: Vec<DeleteSpec>,
    /// Explicit SOA rewrite for the zone apex, if the update carried one.
    pub soa: Option<SoaUpdate>,
}

/// Secondary-zone metadata: which masters a zone replicates from and when the
/// last successful transfer happened.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecondaryZone {
    /// Owning zone id.
    pub zone_id: String,
    /// Master addresses as configured (`IP`, `IP:port`, or `[IPv6]:port`).
    pub masters: Vec<String>,
    /// Refresh interval in seconds.
    pub refresh_secs: u64,
    /// RFC 3339 timestamp of the last successful transfer, if any.
    pub last_transfer: Option<String>,
}

/// A named client network group used by split-horizon views, e.g.
/// `LAN = ["192.168.20.0/24"]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SplitHorizonNetwork {
    /// Primary key (UUID).
    pub id: String,
    /// Human-readable network name, e.g. `LAN`.
    pub name: String,
    /// CIDR ranges belonging to this network, e.g. `192.168.20.0/24`.
    pub cidrs: Vec<String>,
}

/// Payload to create or update a split-horizon network.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SplitHorizonNetworkInput {
    pub name: String,
    pub cidrs: Vec<String>,
}

/// One typed answer value for a split-horizon entry, in zone-file
/// presentation format: `A` → `10.0.0.5`, `AAAA` → `fd00::1`, `MX` →
/// `10 mail.example.com.`, `TXT` → `"hello world"` (quoted),
/// `CNAME` → `target.example.com.`, `SRV` → `0 5 5060 sip.example.com.`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SplitHorizonRecord {
    pub rtype: String,
    pub content: String,
}

/// Record types a split-horizon entry can synthesize.
pub const SPLIT_HORIZON_RECORD_TYPES: &[&str] = &["A", "AAAA", "MX", "TXT", "CNAME", "SRV"];

/// One split-horizon view rule: clients in `networks` receive `records` for
/// `domain` instead of the normal answer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SplitHorizonEntry {
    /// Primary key (UUID).
    pub id: String,
    /// Fully qualified domain name, no trailing dot, e.g. `www.example.com`.
    pub domain: String,
    /// Network names and/or literal CIDRs (e.g. `["LAN", "10.0.0.0/8"]`);
    /// empty means every client.
    pub networks: Vec<String>,
    /// IPv4/IPv6 addresses returned to matching clients. Kept for backward
    /// compatibility: it is always the A/AAAA subset of `records`.
    pub ips: Vec<String>,
    /// Typed answers (A, AAAA, MX, TXT, CNAME, SRV) served to matching
    /// clients for queries of the matching type.
    #[serde(default)]
    pub records: Vec<SplitHorizonRecord>,
    /// TTL of synthesized answers.
    pub ttl: u32,
    /// When true the entry is skipped (kept for later use).
    pub disabled: bool,
    /// Ordering for entries of the same domain (first match wins on ties).
    pub position: i64,
    /// When the entry was created or last edited (RFC 3339). `None` for
    /// entries last written before timestamps were tracked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified_at: Option<String>,
    /// When a split-horizon answer last served this entry (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

/// Payload to create or update a split-horizon entry.
///
/// `records` is the canonical form. For compatibility, `ips` alone still
/// works and is converted to A/AAAA records; when both are present `records`
/// wins.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SplitHorizonEntryInput {
    pub domain: String,
    pub networks: Vec<String>,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub records: Vec<SplitHorizonRecord>,
    #[serde(default = "default_split_horizon_ttl")]
    pub ttl: u32,
    #[serde(default)]
    pub disabled: bool,
}

fn default_split_horizon_ttl() -> u32 {
    60
}

/// Direction to move a split-horizon entry within its domain's ordering.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MoveDirection {
    /// Move earlier (higher precedence).
    #[serde(alias = "Up")]
    Up,
    /// Move later (lower precedence).
    #[serde(alias = "Down")]
    Down,
}

/// A health check on an A or AAAA record: while it fails, the record is
/// left out of answers in favour of its healthy siblings (see
/// [`crate::catalog`]).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthCheck {
    pub record_id: String,
    /// `tcp` (a connection opens), `http` or `https` (a GET answers with a
    /// status below 400).
    pub kind: String,
    pub port: u16,
    /// Request path for HTTP(S) checks, e.g. `/health`.
    #[serde(default)]
    pub path: String,
    /// Host name sent (Host header, and SNI for HTTPS); empty: the
    /// record's own name.
    #[serde(default)]
    pub host: String,
    /// Seconds between checks.
    pub interval_secs: u32,
}

impl HealthCheck {
    /// Check the fields, normalizing the path.
    pub fn validate(&mut self) -> std::result::Result<(), String> {
        self.kind = self.kind.trim().to_ascii_lowercase();
        if !matches!(self.kind.as_str(), "tcp" | "http" | "https") {
            return Err("kind must be tcp, http or https".to_string());
        }
        if self.port == 0 {
            return Err("port must be 1 to 65535".to_string());
        }
        if !(5..=86_400).contains(&self.interval_secs) {
            return Err("interval_secs must be 5 to 86400".to_string());
        }
        self.path = self.path.trim().to_string();
        if self.kind == "tcp" {
            self.path.clear();
        } else if !self.path.starts_with('/') {
            self.path.insert(0, '/');
        }
        self.host = self.host.trim().trim_end_matches('.').to_string();
        if self.host.chars().any(|c| c.is_whitespace() || c == '/') {
            return Err("host must be a host name".to_string());
        }
        Ok(())
    }
}
