//! High availability: two Daygle DNS servers sharing a floating address.
//!
//! The floating address itself is held by keepalived (VRRP); Daygle only
//! renders its configuration from [`HaSettings`] and hands it to a root
//! helper (`ha-apply.sh`) through a staged request file. Configuration is
//! copied one way, from the primary to the backup, over the API (the sync
//! itself lives in `daygle-dns-api`).
//!
//! Everything a root helper acts on is validated here, and validated again
//! by the helper: the staged request is written by the unprivileged service
//! account, so the helper never trusts it as text.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// The first line of every keepalived configuration Daygle writes. The root
/// helper only ever replaces or removes a `/etc/keepalived/keepalived.conf`
/// that starts with it, so a hand-written configuration is never touched.
pub const KEEPALIVED_HEADER: &str =
    "# Managed by Daygle DNS (High Availability). Remove this line to manage the file by hand.";

/// keepalived's VRRP priority for each role. The health check's weight
/// ([`HEALTH_CHECK_WEIGHT`]) takes a failing primary below a healthy backup.
pub const PRIMARY_PRIORITY: u8 = 150;
pub const BACKUP_PRIORITY: u8 = 100;
/// Subtracted from a node's priority while `daygle-dns ha-check` fails.
pub const HEALTH_CHECK_WEIGHT: i32 = -60;
/// keepalived truncates VRRP PASS authentication to this many characters.
pub const VRRP_PASSWORD_MAX: usize = 8;
/// Longest `preempt_delay` keepalived accepts.
pub const PREEMPT_DELAY_MAX: u32 = 1000;

/// Which side of the pair this node is.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum HaRole {
    /// Where changes are made; normally holds the floating address.
    #[default]
    Primary,
    /// Pulls the primary's configuration and takes over the floating address
    /// while the primary is down. Internally a "replica": nothing here
    /// assumes there is only one.
    Backup,
}

impl HaRole {
    pub fn as_str(self) -> &'static str {
        match self {
            HaRole::Primary => "primary",
            HaRole::Backup => "backup",
        }
    }

    /// keepalived priority for the role.
    pub fn priority(self) -> u8 {
        match self {
            HaRole::Primary => PRIMARY_PRIORITY,
            HaRole::Backup => BACKUP_PRIORITY,
        }
    }
}

/// The `[ha]` section. Per node: stored in the database, edited on the High
/// Availability page, and **never** synced to the other node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct HaSettings {
    /// High availability is on for this node.
    pub enabled: bool,
    /// `primary` or `backup`.
    pub role: HaRole,
    /// This node's name in the console and logs (e.g. `dns1`); empty means
    /// the host name.
    pub node_name: String,
    /// The network interface that carries the floating address; empty means
    /// the first non-loopback interface with an IPv4 address.
    pub interface: String,
    /// The floating address with its prefix length, e.g. `192.168.20.5/24`.
    pub virtual_address: String,
    /// VRRP virtual router id (1-255): the same on both nodes, unique on the
    /// LAN.
    pub virtual_router_id: u8,
    /// The other node's own address. VRRP is sent to it by unicast (no
    /// multicast needed), and the sync endpoints only accept requests from
    /// it.
    pub peer_address: String,
    /// Optional VRRP authentication; keepalived uses only the first 8
    /// characters.
    pub vrrp_password: String,
    /// After the primary comes back, how long it waits before taking the
    /// floating address back (seconds, at most 1000).
    pub preempt_delay_secs: u32,
    /// The other node's console address, `https://host:port`. Required on
    /// the backup (where it pulls from); optional on the primary (where it
    /// sends "something changed" so the backup pulls at once).
    pub peer_url: String,
    /// Backup: how often the primary is asked for a new revision (seconds).
    pub sync_interval_secs: u64,
    /// Copy console users (with password hashes, two-factor and API token
    /// hashes) to the backup, so the same logins work on both.
    pub sync_users: bool,
    /// Ask the root helper to install keepalived when it is missing.
    pub install_keepalived: bool,
}

impl Default for HaSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            role: HaRole::Primary,
            node_name: String::new(),
            interface: String::new(),
            virtual_address: String::new(),
            virtual_router_id: 53,
            peer_address: String::new(),
            vrrp_password: String::new(),
            preempt_delay_secs: 60,
            peer_url: String::new(),
            sync_interval_secs: 60,
            sync_users: true,
            install_keepalived: true,
        }
    }
}

impl HaSettings {
    /// Whether this node is an enabled backup (pulls from the primary, and
    /// refuses edits to synced settings).
    pub fn is_backup(&self) -> bool {
        self.enabled && self.role == HaRole::Backup
    }

    /// Whether this node is an enabled primary.
    pub fn is_primary(&self) -> bool {
        self.enabled && self.role == HaRole::Primary
    }

    /// The node name to show: the configured one, else the host name.
    pub fn display_name(&self) -> String {
        let name = self.node_name.trim();
        if !name.is_empty() {
            return name.to_string();
        }
        host_name().unwrap_or_else(|| "this node".to_string())
    }

    /// The peer's address, parsed.
    pub fn peer_ip(&self) -> Option<IpAddr> {
        self.peer_address.trim().parse().ok()
    }

    /// Check the settings. A disabled section is only checked for what it
    /// does hold, so a half-filled form can still be saved switched off.
    pub fn check(&self) -> Result<(), String> {
        let name = self.node_name.trim();
        if !name.is_empty() && !valid_node_name(name) {
            return Err("ha.node_name: use 1-63 letters, digits, '.', '_' or '-'".to_string());
        }
        if self.sync_interval_secs < 10 || self.sync_interval_secs > 86_400 {
            return Err("ha.sync_interval_secs must be between 10 and 86400".to_string());
        }
        if self.preempt_delay_secs > PREEMPT_DELAY_MAX {
            return Err(format!(
                "ha.preempt_delay_secs must be at most {PREEMPT_DELAY_MAX} (keepalived's limit)"
            ));
        }
        if self.virtual_router_id == 0 {
            return Err("ha.virtual_router_id must be between 1 and 255".to_string());
        }
        if !valid_vrrp_password(&self.vrrp_password) {
            return Err(
                "ha.vrrp_password: letters, digits and . _ - + = @ % ! only (keepalived uses the first 8)"
                    .to_string(),
            );
        }
        let iface = self.interface.trim();
        if !iface.is_empty() && !valid_interface_name(iface) {
            return Err(format!("ha.interface: '{iface}' is not an interface name"));
        }
        if !self.virtual_address.trim().is_empty() {
            parse_virtual_address(&self.virtual_address)?;
        }
        if !self.peer_address.trim().is_empty() && self.peer_ip().is_none() {
            return Err(format!(
                "ha.peer_address: '{}' is not an IP address",
                self.peer_address.trim()
            ));
        }
        let url = self.peer_url.trim();
        if !url.is_empty() {
            check_peer_url(url)?;
        }
        if !self.enabled {
            return Ok(());
        }
        if self.virtual_address.trim().is_empty() {
            return Err("ha.virtual_address is required".to_string());
        }
        let Some(peer) = self.peer_ip() else {
            return Err("ha.peer_address is required".to_string());
        };
        let vip = parse_virtual_address(&self.virtual_address)?;
        if vip.addr().is_ipv4() != peer.is_ipv4() {
            return Err(
                "ha.peer_address and ha.virtual_address must be the same IP version".to_string(),
            );
        }
        if vip.addr() == peer {
            return Err(
                "ha.peer_address must be the other node's own address, not the floating one"
                    .to_string(),
            );
        }
        if self.role == HaRole::Backup && url.is_empty() {
            return Err(
                "ha.peer_url (the primary's console address) is required on the backup".to_string(),
            );
        }
        Ok(())
    }
}

/// `https://host[:port]` only: the snapshot carries private keys and
/// password hashes, so the sync never runs over plain HTTP.
pub fn check_peer_url(url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("ha.peer_url: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("ha.peer_url must start with https:// (the sync carries private keys and password hashes)".to_string());
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("ha.peer_url has no host".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("ha.peer_url must not carry credentials".to_string());
    }
    Ok(())
}

/// A floating address with its prefix: `192.168.20.5/24`.
pub fn parse_virtual_address(text: &str) -> Result<ipnet::IpNet, String> {
    let text = text.trim();
    if !text.contains('/') {
        return Err(format!(
            "ha.virtual_address: '{text}' needs a prefix length, e.g. 192.168.20.5/24"
        ));
    }
    let net: ipnet::IpNet = text
        .parse()
        .map_err(|_| format!("ha.virtual_address: '{text}' is not an address/prefix"))?;
    let ip = net.addr();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return Err(format!(
            "ha.virtual_address: '{text}' cannot be a floating address"
        ));
    }
    if net.prefix_len() == 0 {
        return Err("ha.virtual_address: the prefix length cannot be 0".to_string());
    }
    Ok(net)
}

/// A Linux interface name: at most 15 bytes, starting with a letter or
/// digit, then letters, digits, `.`, `_` or `-` (no spaces, slashes or
/// anything keepalived's parser could read as syntax).
pub fn valid_interface_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 15
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A node name: 1-63 letters, digits, `.`, `_` or `-`.
pub fn valid_node_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A VRRP password: empty, or up to 64 characters from a set that cannot
/// break out of keepalived's syntax (no spaces, quotes, braces or `#`).
pub fn valid_vrrp_password(password: &str) -> bool {
    password.len() <= 64
        && password.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'-' | b'+' | b'=' | b'@' | b'%' | b'!')
        })
}

/// The host name, from the kernel.
pub fn host_name() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Everything the keepalived configuration is rendered from, validated.
/// The root helper receives exactly these fields (see
/// [`KeepalivedParams::request_file`]) and renders the same file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepalivedParams {
    pub interface: String,
    pub virtual_address: ipnet::IpNet,
    pub virtual_router_id: u8,
    pub priority: u8,
    pub peer_address: IpAddr,
    /// At most [`VRRP_PASSWORD_MAX`] characters (truncated here).
    pub vrrp_password: String,
    pub preempt_delay_secs: u32,
}

impl KeepalivedParams {
    /// Validate `settings` into render parameters. `default_interface`
    /// stands in for an empty `interface`.
    pub fn from_settings(
        settings: &HaSettings,
        default_interface: Option<&str>,
    ) -> Result<Self, String> {
        let mut checked = settings.clone();
        checked.enabled = true;
        // The primary URL is a sync concern, not keepalived's.
        if checked.role == HaRole::Backup && checked.peer_url.trim().is_empty() {
            checked.peer_url = "https://primary.invalid".to_string();
        }
        checked.check()?;
        let interface = match settings.interface.trim() {
            "" => default_interface
                .map(str::to_string)
                .ok_or_else(|| "ha.interface: no interface given and none detected".to_string())?,
            name => name.to_string(),
        };
        if !valid_interface_name(&interface) {
            return Err(format!(
                "ha.interface: '{interface}' is not an interface name"
            ));
        }
        Ok(Self {
            interface,
            virtual_address: parse_virtual_address(&settings.virtual_address)?,
            virtual_router_id: settings.virtual_router_id,
            priority: settings.role.priority(),
            peer_address: settings.peer_ip().ok_or("ha.peer_address is required")?,
            vrrp_password: settings
                .vrrp_password
                .chars()
                .take(VRRP_PASSWORD_MAX)
                .collect(),
            preempt_delay_secs: settings.preempt_delay_secs,
        })
    }

    /// The staged request the root helper reads: one `key=value` per line,
    /// values already validated (the helper validates them again).
    pub fn request_file(&self, install_keepalived: bool) -> String {
        format!(
            "action=apply\ninstall={}\ninterface={}\nvirtual_address={}\nvirtual_router_id={}\npriority={}\npeer_address={}\nvrrp_password={}\npreempt_delay={}\n",
            u8::from(install_keepalived),
            self.interface,
            self.virtual_address,
            self.virtual_router_id,
            self.priority,
            self.peer_address,
            self.vrrp_password,
            self.preempt_delay_secs,
        )
    }

    /// Render `keepalived.conf`. `check_command` is the health check
    /// (`daygle-dns ha-check --config ...`), `notify_script` the root-owned
    /// state recorder, `script_user` the account both run as.
    pub fn render(&self, check_command: &str, notify_script: &str, script_user: &str) -> String {
        let mut out = String::new();
        out.push_str(KEEPALIVED_HEADER);
        out.push('\n');
        out.push_str(&format!(
            "global_defs {{\n    enable_script_security\n    script_user {script_user}\n}}\n\n"
        ));
        out.push_str(&format!(
            "vrrp_script daygle_dns_check {{\n    script \"{check_command}\"\n    interval 2\n    timeout 2\n    fall 2\n    rise 2\n    weight {HEALTH_CHECK_WEIGHT}\n}}\n\n"
        ));
        out.push_str("vrrp_instance DAYGLE_DNS {\n");
        // Both nodes start as BACKUP and the priorities decide: only then
        // does keepalived honour preempt_delay when the primary returns.
        out.push_str("    state BACKUP\n");
        out.push_str(&format!("    interface {}\n", self.interface));
        out.push_str(&format!(
            "    virtual_router_id {}\n",
            self.virtual_router_id
        ));
        out.push_str(&format!("    priority {}\n", self.priority));
        out.push_str("    advert_int 1\n");
        out.push_str(&format!("    preempt_delay {}\n", self.preempt_delay_secs));
        out.push_str(&format!(
            "    unicast_peer {{\n        {}\n    }}\n",
            self.peer_address
        ));
        if !self.vrrp_password.is_empty() {
            out.push_str(&format!(
                "    authentication {{\n        auth_type PASS\n        auth_pass {}\n    }}\n",
                self.vrrp_password
            ));
        }
        out.push_str(&format!(
            "    virtual_ipaddress {{\n        {} dev {}\n    }}\n",
            self.virtual_address, self.interface
        ));
        out.push_str("    track_script {\n        daygle_dns_check\n    }\n");
        out.push_str(&format!("    notify \"{notify_script}\"\n"));
        out.push_str("}\n");
        out
    }
}

/// The request that asks the root helper to stop keepalived and remove
/// Daygle's configuration.
pub const DISABLE_REQUEST: &str = "action=disable\n";

/// What the notify script last recorded: `MASTER`, `BACKUP` or `FAULT`
/// and when (unix seconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VrrpState {
    pub state: String,
    pub since: i64,
}

/// Parse the state file the notify script writes: `STATE TIMESTAMP`.
pub fn parse_state_file(text: &str) -> Option<VrrpState> {
    let mut parts = text.split_whitespace();
    let state = parts.next()?.to_ascii_uppercase();
    if !matches!(state.as_str(), "MASTER" | "BACKUP" | "FAULT" | "STOP") {
        return None;
    }
    let since = parts.next().and_then(|t| t.parse().ok()).unwrap_or(0);
    Some(VrrpState { state, since })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> HaSettings {
        HaSettings {
            enabled: true,
            role: HaRole::Primary,
            node_name: "dns1".into(),
            interface: "eth0".into(),
            virtual_address: "192.168.20.5/24".into(),
            virtual_router_id: 53,
            peer_address: "192.168.20.7".into(),
            vrrp_password: "s3cret-password".into(),
            preempt_delay_secs: 60,
            ..HaSettings::default()
        }
    }

    #[test]
    fn renders_the_reference_primary() {
        let params = KeepalivedParams::from_settings(&settings(), None).unwrap();
        let conf = params.render(
            "/usr/local/bin/daygle-dns ha-check --config /etc/daygle-dns/daygle-dns.toml",
            "/usr/local/lib/daygle-dns/ha-notify.sh",
            "daygle-dns",
        );
        assert!(conf.starts_with(KEEPALIVED_HEADER));
        assert!(conf.contains("priority 150\n"));
        assert!(conf.contains("virtual_router_id 53\n"));
        assert!(conf.contains("unicast_peer {\n        192.168.20.7\n    }"));
        assert!(conf.contains("192.168.20.5/24 dev eth0"));
        assert!(conf.contains("weight -60"));
        assert!(conf.contains("fall 2") && conf.contains("rise 2") && conf.contains("interval 2"));
        assert!(conf.contains("preempt_delay 60"));
        // keepalived only reads 8 characters: render exactly those.
        assert!(conf.contains("auth_pass s3cret-p\n"));
        assert!(conf.contains("script_user daygle-dns"));
        // A failing primary drops below a healthy backup.
        assert!(i32::from(PRIMARY_PRIORITY) + HEALTH_CHECK_WEIGHT < i32::from(BACKUP_PRIORITY));
    }

    #[test]
    fn backup_priority_and_request_file() {
        let mut s = settings();
        s.role = HaRole::Backup;
        s.vrrp_password.clear();
        let params = KeepalivedParams::from_settings(&s, None).unwrap();
        assert_eq!(params.priority, 100);
        let conf = params.render("x", "y", "z");
        assert!(!conf.contains("authentication"));
        let req = params.request_file(true);
        assert!(req.contains("priority=100\n"));
        assert!(req.contains("virtual_address=192.168.20.5/24\n"));
        assert!(req.starts_with("action=apply\ninstall=1\n"));
    }

    #[test]
    fn bad_values_are_rejected() {
        for bad in [
            "eth 0",
            "eth0;rm",
            "a/b",
            "-eth0",
            "averyveryverylongname",
            "eth0\nx",
            "e\"x",
        ] {
            let mut s = settings();
            s.interface = bad.into();
            assert!(
                KeepalivedParams::from_settings(&s, None).is_err(),
                "{bad:?}"
            );
        }
        for bad in [
            "192.168.20.5",
            "not-an-ip/24",
            "0.0.0.0/24",
            "127.0.0.5/8",
            "192.168.20.5/40",
        ] {
            let mut s = settings();
            s.virtual_address = bad.into();
            assert!(
                KeepalivedParams::from_settings(&s, None).is_err(),
                "{bad:?}"
            );
        }
        for bad in ["", "192.168.20.5", "fd00::7", "host.example"] {
            let mut s = settings();
            s.peer_address = bad.into();
            assert!(
                KeepalivedParams::from_settings(&s, None).is_err(),
                "{bad:?}"
            );
        }
        for bad in ["has space", "q\"uote", "br{ace", "hash#"] {
            let mut s = settings();
            s.vrrp_password = bad.into();
            assert!(
                KeepalivedParams::from_settings(&s, None).is_err(),
                "{bad:?}"
            );
        }
        let mut s = settings();
        s.virtual_router_id = 0;
        assert!(s.check().is_err());
        let mut s = settings();
        s.preempt_delay_secs = 5000;
        assert!(s.check().is_err());
    }

    #[test]
    fn empty_interface_uses_the_detected_one() {
        let mut s = settings();
        s.interface.clear();
        assert!(KeepalivedParams::from_settings(&s, None).is_err());
        let p = KeepalivedParams::from_settings(&s, Some("ens18")).unwrap();
        assert_eq!(p.interface, "ens18");
    }

    #[test]
    fn backup_needs_an_https_primary() {
        let mut s = settings();
        s.role = HaRole::Backup;
        assert!(s.check().is_err());
        s.peer_url = "http://192.168.20.6:5380".into();
        assert!(s.check().is_err());
        s.peer_url = "https://192.168.20.6:5443".into();
        assert!(s.check().is_ok());
        // Disabled: an incomplete form still saves.
        let partial = HaSettings {
            peer_address: "192.168.20.7".into(),
            ..HaSettings::default()
        };
        assert!(partial.check().is_ok());
    }

    #[test]
    fn state_file() {
        assert_eq!(
            parse_state_file("MASTER 1700000000\n"),
            Some(VrrpState {
                state: "MASTER".into(),
                since: 1_700_000_000
            })
        );
        assert_eq!(parse_state_file("garbage"), None);
        assert_eq!(parse_state_file(""), None);
    }
}
