//! Unit tests for [`super`] (settings checks and keepalived rendering).
//!
//! In their own file so CodeQL skips them (`crates/**/tests.rs` in
//! .github/codeql/codeql-config.yml): they use dummy VRRP passwords.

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

#[test]
fn peer_url_allows_a_base_path_but_not_query_or_fragment() {
    assert!(check_peer_url("https://dns.example/console").is_ok());
    assert!(check_peer_url("https://dns.example/?q=1").is_err());
    assert!(check_peer_url("https://dns.example/#admin").is_err());
}

#[test]
fn existing_ha_settings_continue_to_share_all_ai_results() {
    let old: HaSettings = serde_json::from_str("{}").unwrap();
    let ai = old.sync_ai;
    assert!(ai.enabled && ai.threats && ai.labels && ai.exemptions);
    let partial: HaSettings = serde_json::from_str(r#"{"sync_ai":{"enabled":false}}"#).unwrap();
    assert!(!partial.sync_ai.shares_labels());
    assert!(partial.sync_ai.labels);
}

#[test]
fn a_witness_needs_an_address_and_a_shared_secret() {
    let mut s = HaSettings {
        enabled: true,
        virtual_address: "192.168.20.5/24".into(),
        peer_address: "192.168.20.7".into(),
        ..Default::default()
    };
    assert!(!s.uses_witness());
    s.witness_address = "192.168.30.9".into();
    assert!(s.check().unwrap_err().contains("witness_secret"));
    s.witness_secret = "short".into();
    assert!(s.check().is_err());
    s.witness_secret = "a-shared-witness-secret".into();
    s.check().unwrap();
    assert!(s.uses_witness());
    assert_eq!(
        s.witness_addr(),
        Some(
            format!("192.168.30.9:{}", witness::DEFAULT_PORT)
                .parse()
                .unwrap()
        )
    );
    s.witness_address = "[fd00::9]:6000".into();
    assert_eq!(s.witness_addr(), Some("[fd00::9]:6000".parse().unwrap()));
    for bad in ["witness.example", "0.0.0.0", "192.168.30.9:0", "224.0.0.1"] {
        s.witness_address = bad.into();
        assert!(s.check().is_err(), "{bad}");
    }
    // Off when HA is off.
    s.witness_address = "192.168.30.9".into();
    s.enabled = false;
    assert!(!s.uses_witness());
    // The rendering gates on it only when one is set.
    s.enabled = true;
    let params = KeepalivedParams::from_settings(&s, Some("eth0")).unwrap();
    let conf = params.render("/bin/check", "/bin/notify", "daygle-dns");
    assert!(conf.contains("script \"/bin/check --witness\""), "{conf}");
    s.witness_address.clear();
    let params = KeepalivedParams::from_settings(&s, Some("eth0")).unwrap();
    assert!(!params
        .render("/bin/check", "/bin/notify", "daygle-dns")
        .contains("witness"));
}
