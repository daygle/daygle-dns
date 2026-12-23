//! Run `ha-apply.sh` (the root half of High Availability) without root,
//! systemd or keepalived: stubs on PATH record what it asks for.
//!
//! The helper must render keepalived.conf from validated fields only, refuse
//! anything else, report problems in `last-error`, and on disable remove only
//! a configuration Daygle wrote.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

const HEADER: &str = daygle_dns_core::ha::KEEPALIVED_HEADER;

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    let mut mode = fs::metadata(path).unwrap().permissions();
    mode.set_mode(0o755);
    fs::set_permissions(path, mode).unwrap();
}

fn current_user() -> String {
    let output = Command::new("id").arg("-un").output().unwrap();
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

struct Host {
    _dir: TempDir,
    root: PathBuf,
    ha: PathBuf,
    keepalived: PathBuf,
    sysctl: PathBuf,
    bin: PathBuf,
    /// Run the real keepalived (from /usr/sbin) instead of a stub. Its
    /// script security needs the check and notify scripts to exist, so
    /// those become /bin/true.
    real: bool,
}

impl Host {
    /// A fake host. `keepalived` is the stub's body (None: not installed).
    fn new(keepalived: Option<&str>) -> Host {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let ha = root.join("ha");
        let bin = root.join("bin");
        fs::create_dir_all(&ha).unwrap();
        fs::create_dir_all(&bin).unwrap();
        let log = |name: &str| {
            format!(
                "#!/bin/sh\necho \"$@\" >> '{}'\nexit 0\n",
                root.join(format!("{name}.log")).display()
            )
        };
        write_exec(&bin.join("systemctl"), &log("systemctl"));
        write_exec(&bin.join("sysctl"), &log("sysctl"));
        for blocked in ["apt-get", "dnf", "yum"] {
            write_exec(&bin.join(blocked), &log(blocked));
        }
        if let Some(body) = keepalived {
            write_exec(&bin.join("keepalived"), body);
        }
        Host {
            keepalived: root.join("etc-keepalived"),
            sysctl: root.join("sysctl.d/90-daygle-dns-ha.conf"),
            _dir: dir,
            root,
            ha,
            bin,
            real: false,
        }
    }

    /// A host whose keepalived is the real one, or None when it is not
    /// installed. Set DAYGLE_DNS_TEST_KEEPALIVED=1 (CI does) to make a
    /// missing keepalived a failure instead.
    fn with_real_keepalived() -> Option<Host> {
        let installed = Path::new("/usr/sbin/keepalived").exists();
        if !installed {
            assert!(
                std::env::var_os("DAYGLE_DNS_TEST_KEEPALIVED").is_none(),
                "DAYGLE_DNS_TEST_KEEPALIVED is set but /usr/sbin/keepalived is missing"
            );
            eprintln!("keepalived is not installed: real-keepalived checks not run");
            return None;
        }
        let mut host = Host::new(None);
        host.real = true;
        Some(host)
    }

    fn run(&self, request: &str) -> bool {
        fs::write(self.ha.join("request"), request).unwrap();
        let script =
            fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ha-apply.sh"))
                .unwrap()
                .replace(
                    "__DAYGLE_DNS_EXE__",
                    if self.real {
                        "/bin/true"
                    } else {
                        "/usr/local/bin/daygle-dns"
                    },
                )
                .replace("__DAYGLE_DNS_CONFIG__", "/etc/daygle-dns/daygle-dns.toml")
                .replace("__DAYGLE_DNS_HA_DIR__", &self.ha.display().to_string())
                .replace(
                    "__DAYGLE_DNS_NOTIFY__",
                    if self.real {
                        "/bin/true"
                    } else {
                        "/usr/local/lib/daygle-dns/ha-notify.sh"
                    },
                )
                .replace("__DAYGLE_DNS_USER__", &current_user());
        fs::write(self.root.join("ha-apply.sh"), script).unwrap();
        // Keep only the stubs and the basic tools: the package managers on
        // the real PATH must never be reached.
        let path = if self.real {
            format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.bin.display())
        } else {
            format!("{}:/usr/bin:/bin", self.bin.display())
        };
        let output = Command::new("sh")
            .arg(self.root.join("ha-apply.sh"))
            .env("PATH", path)
            .env("DAYGLE_DNS_KEEPALIVED_DIR", &self.keepalived)
            .env("DAYGLE_DNS_HA_SYSCTL_FILE", &self.sysctl)
            .output()
            .unwrap();
        output.status.success()
    }

    fn conf(&self) -> Option<String> {
        fs::read_to_string(self.keepalived.join("keepalived.conf")).ok()
    }

    fn last_error(&self) -> Option<String> {
        fs::read_to_string(self.ha.join("last-error")).ok()
    }

    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.root.join(format!("{name}.log"))).unwrap_or_default()
    }
}

const OK_KEEPALIVED: &str = "#!/bin/sh\nexit 0\n";

fn request(overrides: &[(&str, &str)]) -> String {
    let mut fields = vec![
        ("action", "apply"),
        ("install", "1"),
        ("interface", "eth0"),
        ("virtual_address", "192.168.20.5/24"),
        ("virtual_router_id", "53"),
        ("priority", "150"),
        ("peer_address", "192.168.20.7"),
        ("vrrp_password", "s3cret-p"),
        ("preempt_delay", "60"),
        ("witness", "0"),
    ];
    for (key, value) in overrides {
        match fields.iter_mut().find(|(k, _)| k == key) {
            Some(field) => field.1 = value,
            None => fields.push((key, value)),
        }
    }
    fields.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}

#[test]
fn a_save_during_the_read_survives_cleanup() {
    let host = Host::new(Some(OK_KEEPALIVED));
    write_exec(
        &host.bin.join("head"),
        &format!(
            "#!/bin/sh\n/usr/bin/head \"$@\"\nprintf 'action=disable\\n' > '{}/request'\n",
            host.ha.display()
        ),
    );
    assert!(host.run(&request(&[])), "{:?}", host.last_error());
    assert_eq!(
        fs::read_to_string(host.ha.join("request")).unwrap(),
        "action=disable\n"
    );
}

#[test]
fn an_oversized_request_cannot_apply_a_truncated_prefix() {
    let host = Host::new(Some(OK_KEEPALIVED));
    let oversized = request(&[]) + &"\n".repeat(4096) + "action=disable\n";
    assert!(!host.run(&oversized));
    assert!(host.last_error().unwrap().contains("too large"));
    assert!(host.conf().is_none());
}

#[test]
fn a_valid_request_installs_the_configuration() {
    let host = Host::new(Some(OK_KEEPALIVED));
    assert!(host.run(&request(&[])), "{:?}", host.last_error());
    let conf = host.conf().unwrap();
    assert!(conf.starts_with(HEADER), "{conf}");
    assert!(conf.contains("priority 150\n"));
    assert!(conf.contains("interface eth0\n"));
    assert!(conf.contains("192.168.20.5/24 dev eth0"));
    assert!(conf.contains("unicast_peer {\n        192.168.20.7\n    }"));
    assert!(conf.contains("auth_pass s3cret-p\n"));
    assert!(conf.contains("preempt_delay 60\n"));
    assert!(conf.contains(
        "script \"/usr/local/bin/daygle-dns ha-check --config /etc/daygle-dns/daygle-dns.toml\""
    ));
    assert!(conf.contains("notify \"/usr/local/lib/daygle-dns/ha-notify.sh\""));
    assert!(conf.contains("weight -60"));
    // It holds the VRRP password.
    use std::os::unix::fs::PermissionsExt;
    let file = fs::metadata(host.keepalived.join("keepalived.conf")).unwrap();
    assert_eq!(file.permissions().mode() & 0o777, 0o600);
    // The request is consumed and no error is left behind.
    assert!(!host.ha.join("request").exists());
    assert!(host.last_error().is_none());
    let sysctl = fs::read_to_string(&host.sysctl).unwrap();
    assert!(sysctl.contains("net.ipv4.ip_nonlocal_bind = 1"));
    assert!(host.log("systemctl").contains("enable --quiet keepalived"));
    // Nothing needed installing.
    assert!(host.log("apt-get").is_empty());
}

#[test]
fn the_rendering_matches_the_consoles_preview() {
    // The console's preview (core ha.rs) and the helper must agree, or the
    // file people read would not be the one that runs.
    let host = Host::new(Some(OK_KEEPALIVED));
    assert!(host.run(&request(&[("priority", "100")])));
    let settings = daygle_dns_core::ha::HaSettings {
        enabled: true,
        role: daygle_dns_core::ha::HaRole::Backup,
        interface: "eth0".into(),
        virtual_address: "192.168.20.5/24".into(),
        peer_address: "192.168.20.7".into(),
        vrrp_password: "s3cret-p".into(),
        peer_url: "https://192.168.20.7:8080".into(),
        ..Default::default()
    };
    let params = daygle_dns_core::ha::KeepalivedParams::from_settings(&settings, None).unwrap();
    let preview = params.render(
        "/usr/local/bin/daygle-dns ha-check --config /etc/daygle-dns/daygle-dns.toml",
        "/usr/local/lib/daygle-dns/ha-notify.sh",
        &current_user(),
    );
    assert_eq!(host.conf().unwrap(), preview);
}

#[test]
fn a_witness_puts_the_instance_in_fault_while_its_check_fails() {
    let host = Host::new(Some(OK_KEEPALIVED));
    assert!(
        host.run(&request(&[("witness", "1")])),
        "{:?}",
        host.last_error()
    );
    let conf = host.conf().unwrap();
    assert!(conf.contains(
        "vrrp_script daygle_dns_witness {\n    script \"/usr/local/bin/daygle-dns ha-check --config /etc/daygle-dns/daygle-dns.toml --witness\"\n    interval 1\n    timeout 1\n    fall 1\n    rise 1\n}"
    ), "{conf}");
    assert!(conf
        .contains("track_script {\n        daygle_dns_check\n        daygle_dns_witness\n    }"));
    // The console's preview is the same file.
    let settings = daygle_dns_core::ha::HaSettings {
        enabled: true,
        interface: "eth0".into(),
        virtual_address: "192.168.20.5/24".into(),
        peer_address: "192.168.20.7".into(),
        vrrp_password: "s3cret-p".into(),
        witness_address: "192.168.20.9".into(),
        witness_secret: "a-shared-witness-secret".into(),
        ..Default::default()
    };
    let params = daygle_dns_core::ha::KeepalivedParams::from_settings(&settings, None).unwrap();
    assert!(params.request_file(true).contains("witness=1\n"));
    let preview = params.render(
        "/usr/local/bin/daygle-dns ha-check --config /etc/daygle-dns/daygle-dns.toml",
        "/usr/local/lib/daygle-dns/ha-notify.sh",
        &current_user(),
    );
    assert_eq!(conf, preview);
    // Without the field (an older console), no witness.
    let host = Host::new(Some(OK_KEEPALIVED));
    let without: String = request(&[])
        .lines()
        .filter(|l| !l.starts_with("witness="))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(host.run(&without), "{:?}", host.last_error());
    assert!(!host.conf().unwrap().contains("daygle_dns_witness"));
    let host = Host::new(Some(OK_KEEPALIVED));
    assert!(!host.run(&request(&[("witness", "yes")])));
    assert!(host.last_error().unwrap().contains("witness"));
}

#[test]
fn bad_fields_are_refused_and_reported() {
    for bad in [
        request(&[("interface", "eth0;reboot")]),
        request(&[("interface", "-eth0")]),
        request(&[("virtual_address", "192.168.20.5")]),
        request(&[("virtual_address", "300.1.1.1/24")]),
        request(&[("virtual_address", "127.0.0.5/8")]),
        request(&[("priority", "255")]),
        request(&[("peer_address", "dns2.example")]),
        request(&[("vrrp_password", "a b")]),
        request(&[("vrrp_password", "ninechars")]),
        request(&[("virtual_router_id", "0")]),
        request(&[("preempt_delay", "99999")]),
        // A directive smuggled as its own field.
        request(&[("notify", "/tmp/evil")]),
        format!("{}interface=eth1\n", request(&[])),
        request(&[("action", "run")]),
    ] {
        let host = Host::new(Some(OK_KEEPALIVED));
        assert!(!host.run(&bad), "accepted {bad:?}");
        assert!(host.conf().is_none(), "wrote a config for {bad:?}");
        assert!(
            host.last_error()
                .unwrap()
                .starts_with("Refused the HA request"),
            "{bad:?}"
        );
    }
}

#[test]
fn ipv6_addresses_are_accepted() {
    let host = Host::new(Some(OK_KEEPALIVED));
    assert!(
        host.run(&request(&[
            ("virtual_address", "fd00::53/64"),
            ("peer_address", "fd00::7"),
            ("vrrp_password", ""),
        ])),
        "{:?}",
        host.last_error()
    );
    let conf = host.conf().unwrap();
    assert!(conf.contains("fd00::53/64 dev eth0"));
    assert!(!conf.contains("authentication"));
}

#[test]
fn a_configuration_keepalived_rejects_is_not_installed() {
    let host = Host::new(Some(
        "#!/bin/sh\necho 'Unknown interface eth0' >&2\nexit 1\n",
    ));
    assert!(!host.run(&request(&[])));
    assert!(host.conf().is_none());
    let error = host.last_error().unwrap();
    assert!(error.contains("keepalived rejected"), "{error}");
    assert!(error.contains("Unknown interface eth0"), "{error}");
    // A later good apply clears the error.
    let good = Host::new(Some(OK_KEEPALIVED));
    fs::write(good.ha.join("last-error"), "old").unwrap();
    assert!(good.run(&request(&[])));
    assert!(good.last_error().is_none());
}

#[test]
fn missing_keepalived_is_installed_only_when_allowed() {
    let host = Host::new(None);
    assert!(!host.run(&request(&[("install", "0")])));
    assert!(host.last_error().unwrap().contains("not installed"));
    assert!(host.log("apt-get").is_empty());

    // Allowed: the package manager is asked (the stub installs nothing, so
    // the helper still reports keepalived missing afterwards).
    let host = Host::new(None);
    assert!(!host.run(&request(&[])));
    assert!(host
        .log("apt-get")
        .contains("install -y --no-install-recommends keepalived"));
}

#[test]
fn disable_removes_only_daygles_configuration() {
    let host = Host::new(Some(OK_KEEPALIVED));
    assert!(host.run(&request(&[])));
    fs::write(host.ha.join("state"), "MASTER 1\n").unwrap();
    assert!(host.run("action=disable\n"));
    assert!(host.conf().is_none());
    assert!(!host.sysctl.exists());
    assert!(!host.ha.join("state").exists());
    assert!(host
        .log("systemctl")
        .contains("disable --now --quiet keepalived"));

    // A keepalived.conf someone wrote by hand is never removed...
    let host = Host::new(Some(OK_KEEPALIVED));
    fs::create_dir_all(&host.keepalived).unwrap();
    fs::write(host.keepalived.join("keepalived.conf"), "# mine\n").unwrap();
    assert!(host.run("action=disable\n"));
    assert_eq!(host.conf().unwrap(), "# mine\n");

    // ...and when Daygle replaces one, disabling puts it back.
    assert!(host.run(&request(&[])));
    assert!(host.conf().unwrap().starts_with(HEADER));
    assert!(host.run("action=disable\n"));
    assert_eq!(host.conf().unwrap(), "# mine\n");
}

/// The interface the default route uses (keepalived refuses loopback).
fn default_interface() -> String {
    fs::read_to_string("/proc/net/route")
        .unwrap()
        .lines()
        .skip(1)
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?;
            (fields.next()? == "00000000").then(|| name.to_string())
        })
        .expect("a default route")
}

#[test]
fn real_keepalived_accepts_the_rendering() {
    let Some(host) = Host::with_real_keepalived() else {
        return;
    };
    let iface = default_interface();
    assert!(
        host.run(&request(&[("interface", iface.as_str())])),
        "{:?}",
        host.last_error()
    );
    assert!(host.conf().unwrap().starts_with(HEADER));

    let Some(host) = Host::with_real_keepalived() else {
        return;
    };
    assert!(
        host.run(&request(&[("interface", iface.as_str()), ("witness", "1")])),
        "{:?}",
        host.last_error()
    );
    assert!(host.conf().unwrap().contains("daygle_dns_witness"));

    let Some(host) = Host::with_real_keepalived() else {
        return;
    };
    assert!(
        host.run(&request(&[
            ("interface", iface.as_str()),
            ("virtual_address", "fd00::53/64"),
            ("peer_address", "fd00::7"),
            ("vrrp_password", ""),
        ])),
        "{:?}",
        host.last_error()
    );
}

#[test]
fn real_keepalived_rejection_keeps_the_old_configuration() {
    let Some(host) = Host::with_real_keepalived() else {
        return;
    };
    let iface = default_interface();
    assert!(host.run(&request(&[("interface", iface.as_str())])));
    let good = host.conf().unwrap();
    // A valid name for an interface this host does not have.
    assert!(!host.run(&request(&[("interface", "daygle-nosuch")])));
    assert_eq!(host.conf().unwrap(), good, "the old configuration stays");
    let error = host.last_error().unwrap();
    assert!(error.contains("keepalived rejected"), "{error}");
    assert!(error.contains("daygle-nosuch"), "{error}");
}
