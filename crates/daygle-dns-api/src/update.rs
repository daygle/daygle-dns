//! Web-console self-update.
//!
//! Two request kinds can be staged (both by the embedded `sh` helper, both
//! applied by the root oneshot `update-apply.sh`):
//!
//! 1. **Full installer run** (default): stage the canonical installer - the
//!    same one-line `curl -fsSL .../install.sh | sudo sh` an operator would run
//!    by hand - and let the root apply service execute it. The installer
//!    resolves the latest release, builds daygle-dns from source with that
//!    version stamped, installs the binary, re-provisions the systemd units
//!    and seeds AI settings, while leaving the deployment's own config file
//!    ([api] listener, console accounts, zones, certificates, database)
//!    untouched (`DAYGLE_DNS_GUI_UPDATE=1`). Everything the manual command
//!    does, one click from the console.
//! 2. **Models-only** (`--models`): download the `daygle-dns-models.tar.gz`
//!    bundle from the latest release and hand it to the same apply service
//!    (AI model files only; the binary is never touched).
//!
//! Progress is written to `<temp>/daygle-dns-update/state.json` and full
//! output to `update.log`. The helper is spawned with its own process group
//! so it keeps running after the server is restarted by the updater itself.
//!
//! Privilege is deliberately narrow and does **not** use sudo or any setuid
//! helper (a hardened service's `CapabilityBoundingSet` can break sudo's core
//! audit write, which aborted every update). Instead, the helper - running as
//! the unprivileged service account - downloads, verifies and stages the
//! request under `<data>/updates/staging`, then drops a `request` marker into
//! `<data>/updates`. A root-owned systemd path unit
//! (`daygle-dns-update.path`) watches that directory and starts
//! `daygle-dns-update.service`, a short root oneshot (embedded as
//! `update-apply.sh`) that applies it, restarts the unit, health-checks and
//! rolls back on failure. The staged files are only a request: the root step
//! re-fetches the installer itself and checks a models bundle against the
//! checksum published with its release, so a compromised service account
//! cannot get its own content run or installed as root. `install.sh`
//! provisions both units. Self-update
//! is opt-in by environment: only Linux hosts that look like a real install
//! (systemd unit, `/usr/local/bin` binary, or a config under `/etc/`).
//! Dev/test builds and the Windows/macOS console expose guidance-only mode.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The embedded POSIX `sh` helper that performs the update.
const UPDATE_SCRIPT: &str = include_str!("update.sh");

/// Directory, under the OS temp dir, that holds `update.sh`, `state.json` and
/// `update.log`. Writable by the service user without elevated privileges.
pub fn workspace_dir() -> PathBuf {
    std::env::temp_dir().join("daygle-dns-update")
}

/// The updater operation, independent of its user-facing progress text.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateKind {
    Install,
    Models,
    Ollama,
    #[default]
    #[serde(other)]
    Unknown,
}

/// Progress snapshot written by the updater helper.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct UpdateState {
    #[serde(default)]
    pub kind: UpdateKind,
    /// One of `""` (idle), `preparing`, `downloading`, `cloning`,
    /// `building`, `installing`, `applying`, `restarting`, `rolling_back`,
    /// `done` or `error`.
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub pid: i64,
    #[serde(default)]
    pub started_at: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub exit_code: i64,
    /// True only for an opt-in scheduled stable-release installation.
    #[serde(default)]
    pub automatic: bool,
}

impl UpdateState {
    /// Whether the helper is currently doing work (as opposed to idle, done,
    /// or failed).
    pub fn is_running(&self) -> bool {
        matches!(
            self.phase.as_str(),
            "preparing"
                | "downloading"
                | "cloning"
                | "building"
                | "installing"
                | "applying"
                | "restarting"
                | "rolling_back"
        )
    }

    #[cfg(test)]
    pub fn is_terminal(&self) -> bool {
        matches!(self.phase.as_str(), "done" | "error")
    }
}

/// Grace period for a primed `preparing` state whose helper has not yet
/// recorded its pid. Beyond it the run is reported as failed instead of
/// wedging the pipeline in a forever-"running" shape.
const START_GRACE_SECS: u64 = 60;

/// Read the current state; a missing or unreadable file reads as idle.
///
/// A run-shaped state whose helper is provably gone (dead pid, or a primed
/// pid-less state older than the start grace period) is reported as `error`
/// so both the API and the console stop treating a dead run as in progress.
pub fn read_state() -> UpdateState {
    read_state_with(pid_alive)
}

/// Test seam for [`read_state`]: the same logic with an injectable
/// pid-liveness predicate (the real one only accepts updater helper
/// processes, which a test binary cannot impersonate). Private helper,
/// shared by [`read_state`] and its tests.
fn read_state_with(alive: impl Fn(i64) -> bool) -> UpdateState {
    let path = workspace_dir().join("state.json");
    let Ok(bytes) = std::fs::read(&path) else {
        return UpdateState::default();
    };
    let st = parse_state(&bytes);
    let age = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok());
    normalize_stale(st, age, alive)
}

/// Parse a state snapshot written by the shell helpers, which build the JSON
/// by hand. Their message is the installer's latest log line, which once
/// carried terminal colour codes and characters cut in half: that made the
/// file unreadable, a running update read as idle and the console stopped
/// following it. Invalid UTF-8 is replaced, and colour codes and other
/// control characters are dropped, before parsing.
fn parse_state(bytes: &[u8]) -> UpdateState {
    let text = String::from_utf8_lossy(bytes);
    if let Ok(st) = serde_json::from_str(&text) {
        return st;
    }
    let mut clean = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // A CSI sequence: ESC [ parameters, then a final letter.
            if chars.peek() == Some(&'[') {
                chars.next();
                for f in chars.by_ref() {
                    if ('@'..='~').contains(&f) {
                        break;
                    }
                }
            }
        } else if !c.is_control() {
            clean.push(c);
        }
    }
    serde_json::from_str(&clean).unwrap_or_default()
}

/// Map a stale "running" snapshot to a terminal `error` one.
///
/// The helper can die mid-run (killed alongside the service, OOM, crash) and
/// leave `cloning`/`building`/`installing` behind forever; without this, the
/// console would poll forever and `start` would refuse every new run with
/// "already in progress". `state_age` is the age of the state file itself and
/// only applies to pid-less (primed) states.
fn normalize_stale(
    st: UpdateState,
    state_age: Option<std::time::Duration>,
    alive: impl Fn(i64) -> bool,
) -> UpdateState {
    if !st.is_running() {
        return st;
    }
    let stale = if st.pid > 0 {
        !alive(st.pid)
    } else {
        matches!(state_age, Some(age) if age.as_secs() > START_GRACE_SECS)
    };
    if !stale {
        return st;
    }
    UpdateState {
        phase: "error".to_string(),
        pid: st.pid,
        started_at: st.started_at,
        message: "the updater helper is no longer running (the server may have restarted mid-run); it is safe to start a new update".to_string(),
        exit_code: 1,
        kind: st.kind,
        automatic: st.automatic,
    }
}

/// Write a state snapshot atomically (temp file + rename) so a concurrent
/// status poll never observes a truncated file - which previously read as
/// "idle" and could admit a second concurrent update run.
fn write_state_atomic(path: &Path, st: &UpdateState) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(st).unwrap_or_default())?;
    std::fs::rename(&tmp, path)
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

/// Log written by the root apply step (`update-apply.sh`). It is published
/// separately from `update.log` because the root step never opens a file in
/// the service-writable workspace (it only renames finished files into it).
const APPLY_LOG: &str = "apply.log";

/// Last `max` bytes of the updater's combined output: the service-side
/// helper's log followed by the root apply step's log. Reads only the tails
/// from disk: the log accumulates a full release build's output, so reading
/// the whole file on every status poll would be wasteful.
pub fn log_tail(max: usize) -> String {
    let dir = workspace_dir();
    let apply = file_tail(&dir.join(APPLY_LOG), max);
    let helper = file_tail(&dir.join("update.log"), max.saturating_sub(apply.len()));
    match (helper.is_empty(), apply.is_empty()) {
        (_, true) => helper,
        (true, false) => apply,
        (false, false) if helper.ends_with('\n') => helper + &apply,
        (false, false) => helper + "\n" + &apply,
    }
}

/// Last `max` bytes of `path` (lossy UTF-8); empty when unreadable.
fn file_tail(path: &Path, max: usize) -> String {
    use std::io::{Read, Seek, SeekFrom};
    if max == 0 {
        return String::new();
    }
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return String::new(),
    };
    let len = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => return String::new(),
    };
    if len == 0 {
        return String::new();
    }
    let start = len.saturating_sub(max as u64);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity((len - start) as usize);
    match file.read_to_end(&mut buf) {
        Ok(_) => String::from_utf8_lossy(&buf).to_string(),
        Err(_) => String::new(),
    }
}

/// The detached helper runs under sh. Release readiness is checked
/// with curl before the helper starts, even when git can fetch install.sh.
fn tools_present(path: Option<&std::ffi::OsStr>) -> bool {
    on_path("sh", path) && on_path("curl", path)
}

/// Whether an executable file named `tool` is in one of `path`'s
/// directories. Searched directly rather than through `sh -c "command -v
/// ..."`: no shell, so no command string is ever built from a name (and
/// checking for `sh` no longer needs `sh` itself).
fn on_path(tool: &str, path: Option<&std::ffi::OsStr>) -> bool {
    let Some(path) = path else {
        return false;
    };
    std::env::split_paths(path).any(|dir| {
        let candidate = dir.join(tool);
        let Ok(meta) = std::fs::metadata(&candidate) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            meta.is_file() && meta.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            meta.is_file()
        }
    })
}

/// Whether the updater helper process `pid` is still alive.
///
/// Existence is checked via `/proc/<pid>` rather than `kill -0`: the helper
/// can run under a different uid (the root apply step), where the service
/// account's `kill -0` fails with EPERM even though the process is alive -
/// which would mark healthy runs as stale. The cmdline is matched against
/// both helpers so a recycled PID is not mistaken for a live one.
#[cfg(unix)]
fn pid_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    if !proc_dir.is_dir() {
        return false;
    }
    match std::fs::read_to_string(proc_dir.join("cmdline")) {
        // The service-side helper is `update.sh` under the `daygle-dns-update`
        // workspace; the root apply step is `update-apply.sh`. Both carry one
        // of these substrings, so a recycled PID is not mistaken for a live
        // helper (the former does not run under sudo anymore, so readback is
        // allowed for both).
        Ok(cmdline) => cmdline.contains("daygle-dns-update") || cmdline.contains("update-apply"),
        // Exists but unreadable: assume it is still the helper.
        Err(_) => true,
    }
}

#[cfg(not(unix))]
fn pid_alive(_pid: i64) -> bool {
    false
}

/// Whether a self-update is possible for this host.
///
/// Only real install-managed Linux hosts qualify: systemd unit present, the
/// binary at `/usr/local/bin/daygle-dns`, or the config under `/etc/`. A
/// dev/test binary is never updated in place. Tool availability is reported
/// separately by [`gates`], not as a hard gate: the primary update path
/// needs only a downloader, and privilege is handled at apply time by the
/// installer-provisioned systemd path service.
pub fn can_update(config_dir: Option<&Path>) -> bool {
    std::env::consts::OS == "linux" && has_install_evidence(config_dir)
}

/// Install evidence markers, in order: systemd unit, the conventional binary
/// location, or the config living under `/etc/`.
fn has_install_evidence(config_dir: Option<&Path>) -> bool {
    if Path::new("/etc/systemd/system/daygle-dns.service").is_file() {
        return true;
    }
    if std::env::current_exe()
        .map(|exe| exe.as_path() == Path::new("/usr/local/bin/daygle-dns"))
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(dir) = config_dir {
        if dir.to_string_lossy().starts_with("/etc/") {
            return true;
        }
    }
    false
}

/// Human-readable reasons an in-place update is unavailable on this host, for
/// the console's "Current Installation" card.
pub fn gates(config_dir: Option<&Path>) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if std::env::consts::OS != "linux" {
        missing.push("host OS is not Linux");
    }
    if !tools_present(std::env::var_os("PATH").as_deref()) {
        missing.push("sh or curl not found on this account's PATH");
    }
    if !has_install_evidence(config_dir) {
        missing.push(
            "no install evidence (systemd unit, /usr/local/bin/daygle-dns binary, or config under /etc)",
        );
    }
    missing
}

/// Pre-flight health check result for a single check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightCheck {
    /// Check name (e.g., "update_service", "disk_space", "network").
    pub name: String,
    /// Whether the check passed.
    pub ok: bool,
    /// Human-readable message explaining the result.
    pub message: String,
    /// For failed checks: specific fix instructions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// For failed checks: shell commands to run as root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_commands: Option<Vec<String>>,
}

/// Complete pre-flight health check result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightResult {
    /// Whether all checks passed and an update can proceed.
    pub ready: bool,
    /// Individual check results.
    pub checks: Vec<PreflightCheck>,
}

/// Run pre-flight health checks to detect issues before starting an update.
/// Returns structured results with specific fix instructions for each failure.
pub fn preflight(config_dir: Option<&Path>) -> PreflightResult {
    let mut checks = Vec::new();

    // Check 1: Platform and install evidence
    let gates = gates(config_dir);
    checks.push(PreflightCheck {
        name: "platform".to_string(),
        ok: gates.is_empty(),
        message: if gates.is_empty() {
            "Host qualifies for in-place updates".to_string()
        } else {
            format!("Missing requirements: {}", gates.join(", "))
        },
        fix: if gates.is_empty() {
            None
        } else {
            Some("Run the installer on the host to set up update prerequisites.".to_string())
        },
        fix_commands: None,
    });

    // Check 2: the installer-provisioned update pipeline (path unit + staging)
    if let Some(update_service_check) = check_update_service() {
        checks.push(update_service_check);
    }

    // Check 3: Disk space in the download/working directory
    if let Some(disk_check) = check_disk_space() {
        checks.push(disk_check);
    }

    // Check 4: Network connectivity to GitHub
    if let Some(network_check) = check_github_connectivity() {
        checks.push(network_check);
    }

    let ready = checks.iter().all(|c| c.ok);
    PreflightResult { ready, checks }
}

/// Check the installer-provisioned update pipeline that performs the
/// privileged half of an update: the `daygle-dns-update.path` watcher plus
/// its `daygle-dns-update.service` (root oneshot). Also verifies the service
/// account can actually stage into the updates directory. Returns `None` on
/// non-Linux, where the update machinery is irrelevant.
fn check_update_service() -> Option<PreflightCheck> {
    if std::env::consts::OS != "linux" {
        return None;
    }
    let path_unit = Path::new("/etc/systemd/system/daygle-dns-update.path");
    let update_dir = resolved_updates_dir().unwrap_or_else(|| "/var/lib/daygle-dns/updates".into());
    let staging = update_dir.join("staging");
    let install_command =
        "curl -fsSL https://raw.githubusercontent.com/daygle/daygle-dns/main/install.sh | sudo sh"
            .to_string();

    if !path_unit.is_file() {
        return Some(PreflightCheck {
            name: "update_service".to_string(),
            ok: false,
            message: "The systemd update service is not provisioned (daygle-dns-update.path is missing).".to_string(),
            fix: Some("Run the installer - it provisions the systemd path unit whose root oneshot performs the privileged apply step (no sudo required).".to_string()),
            fix_commands: Some(vec![install_command]),
        });
    }

    // Probe writability of the staging subdir with a scratch file; the
    // subdir is NOT watched by the path unit, so this cannot trigger an apply.
    let writable = std::fs::create_dir_all(&staging)
        .and_then(|_| {
            let probe = staging.join(".preflight-probe");
            std::fs::write(&probe, b"probe")?;
            std::fs::remove_file(&probe)
        })
        .is_ok();

    if !writable {
        return Some(PreflightCheck {
            name: "update_service".to_string(),
            ok: false,
            message: format!(
                "The update staging directory {} is not writable by this account.",
                staging.display()
            ),
            fix: Some(
                "Re-run the installer to repair the updates directory ownership/permissions."
                    .to_string(),
            ),
            fix_commands: Some(vec![install_command]),
        });
    }

    Some(PreflightCheck {
        name: "update_service".to_string(),
        ok: true,
        message: "The systemd update service is provisioned and the staging area is writable"
            .to_string(),
        fix: None,
        fix_commands: None,
    })
}

/// The file, in the updates staging directory, holding the token the root
/// apply step presents to `/api/ai/model-health`. The directory belongs to the
/// service account and the file is mode 0600, so only that account and root
/// can read it. Written only where the update machinery is installed (Unix),
/// so the name is gated with the writer rather than left dead elsewhere.
#[cfg(unix)]
pub const MODEL_PROBE_TOKEN_FILE: &str = "model-probe.token";

static MODEL_PROBE_TOKEN: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// The token that lets the root update step score models without a console
/// login, created once per start. `None` where the update machinery is not
/// installed: there is then nothing that needs it, and no request can use it.
pub fn model_probe_token() -> Option<&'static str> {
    MODEL_PROBE_TOKEN
        .get_or_init(write_model_probe_token)
        .as_deref()
}

#[cfg(unix)]
fn write_model_probe_token() -> Option<String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if std::env::consts::OS != "linux" {
        return None;
    }
    let staging = resolved_updates_dir()?.join("staging");
    std::fs::create_dir_all(&staging).ok()?;
    let token = crate::random_hex::<32>();
    let target = staging.join(MODEL_PROBE_TOKEN_FILE);
    let temp = staging.join(format!(".{MODEL_PROBE_TOKEN_FILE}.tmp"));
    let _ = std::fs::remove_file(&temp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .ok()?;
    file.write_all(token.as_bytes()).ok()?;
    file.sync_all().ok()?;
    std::fs::rename(&temp, &target).ok()?;
    Some(token)
}

#[cfg(not(unix))]
fn write_model_probe_token() -> Option<String> {
    None
}

/// The updates directory the `daygle-dns-update.path` watcher monitors,
/// resolved from the installed path unit so custom `DATA_DIR` installs line
/// up; falls back to the installer default.
fn resolved_updates_dir() -> Option<PathBuf> {
    let unit = std::fs::read_to_string("/etc/systemd/system/daygle-dns-update.path").ok()?;
    unit.lines().find_map(|l| {
        l.strip_prefix("PathChanged=")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
    })
}

/// Where an update's source checkout and release build happen: `/var/tmp`
/// (the update scripts put them there, as /tmp is often a small tmpfs), or
/// the temp dir on hosts without it.
#[cfg(unix)]
fn build_dir() -> PathBuf {
    let var_tmp = Path::new("/var/tmp");
    if var_tmp.is_dir() {
        var_tmp.to_path_buf()
    } else {
        std::env::temp_dir()
    }
}

/// Space an update needs where it builds: a release build of the workspace
/// from a fresh checkout (sources, models, dependencies and target dir).
#[cfg(unix)]
const BUILD_SPACE_MB: u64 = 3072;

/// Check available disk space where the update builds.
fn check_disk_space() -> Option<PreflightCheck> {
    #[cfg(unix)]
    {
        let temp_dir = build_dir();
        let output = std::process::Command::new("df")
            .arg("--output=avail")
            .arg(&temp_dir)
            .stdout(std::process::Stdio::piped())
            .output()
            .ok()?;

        if !output.status.success() {
            return None;
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let avail_kb: u64 = stdout
            .lines()
            .nth(1)
            .and_then(|line| line.trim().parse().ok())
            .unwrap_or(0);

        let min_required_mb = BUILD_SPACE_MB;
        let avail_mb = avail_kb / 1024;

        if avail_mb >= min_required_mb {
            Some(PreflightCheck {
                name: "disk_space".to_string(),
                ok: true,
                message: format!("{} MB available in {}", avail_mb, temp_dir.display()),
                fix: None,
                fix_commands: None,
            })
        } else {
            Some(PreflightCheck {
                name: "disk_space".to_string(),
                ok: false,
                message: format!(
                    "Only {} MB available in {} (need at least {} MB)",
                    avail_mb,
                    temp_dir.display(),
                    min_required_mb
                ),
                fix: Some(format!(
                    "The update builds the release from source in {}: free up space there before updating.",
                    temp_dir.display()
                )),
                fix_commands: None,
            })
        }
    }

    #[cfg(not(unix))]
    None
}

/// Check network connectivity to GitHub releases.
fn check_github_connectivity() -> Option<PreflightCheck> {
    // First gate: a background release check that reached GitHub recently
    // proves connectivity without costing this probe a request off GitHub's
    // unauthenticated budget (60/hour per address, shared). The warmer
    // refreshes at the configured interval (floor 10 minutes), so a cache
    // fetched within that window is trustworthy evidence.
    if let Some(at) = latest_release_fetched_at() {
        let cache_has_value = LATEST_RELEASE.lock().ok().and_then(|g| g.clone()).is_some();
        if cache_has_value
            && at.elapsed()
                < std::time::Duration::from_secs(
                    daygle_dns_core::config::MIN_UPDATE_CHECK_INTERVAL_SECS,
                )
        {
            return Some(PreflightCheck {
                name: "network".to_string(),
                ok: true,
                message: "GitHub releases were accessible at the last background check".to_string(),
                fix: None,
                fix_commands: None,
            });
        }
    }
    // Second gate: repeated live probes are throttled to one per minute; a
    // rerun inside the window reuses the previous result verbatim. Without
    // this, clicking "Run preflight" several times in a row (or a busy
    // polling loop) would burn the same shared budget a click at a time.
    if let Some((at, result)) = LAST_CONNECTIVITY_PROBE.lock().ok().and_then(|g| g.clone()) {
        if at.elapsed() < CONNECTIVITY_PROBE_MIN_INTERVAL {
            return Some(result);
        }
    }
    let output = std::process::Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "5",
            "--connect-timeout",
            "2",
            "-o",
            "/dev/null",
            "https://api.github.com/repos/daygle/daygle-dns/releases?per_page=20",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .ok()?;

    let result = if output.status.success() {
        Some(PreflightCheck {
            name: "network".to_string(),
            ok: true,
            message: "GitHub releases are accessible".to_string(),
            fix: None,
            fix_commands: None,
        })
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Some(PreflightCheck {
            name: "network".to_string(),
            ok: false,
            message: format!("Cannot reach GitHub releases: {}", stderr.trim()),
            fix: Some("Check network connectivity and firewall rules. The update requires access to github.com.".to_string()),
            fix_commands: None,
        })
    };
    if let Ok(mut guard) = LAST_CONNECTIVITY_PROBE.lock() {
        *guard = Some((std::time::Instant::now(), result.clone().unwrap()));
    }
    result
}

/// When the background warmer last fetched the release cache successfully
/// (for the preflight connectivity gate) and the previous live connectivity
/// probe and its result (for the throttle). `std::sync::Mutex::new` is
/// `const` stable here, matching `LATEST_RELEASE` below.
static LATEST_RELEASE_FETCHED_AT: std::sync::Mutex<Option<std::time::Instant>> =
    std::sync::Mutex::new(None);
static LAST_CONNECTIVITY_PROBE: std::sync::Mutex<Option<(std::time::Instant, PreflightCheck)>> =
    std::sync::Mutex::new(None);

/// Serializes the tests that set and read the release-cache statics above:
/// the test harness runs tests in parallel, and one test's fresh cache
/// changed what another observed.
#[cfg(test)]
fn release_cache_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Minimum spacing between live connectivity probes: repeated preflight
/// runs inside this window reuse the previous result instead of re-hitting
/// GitHub.
const CONNECTIVITY_PROBE_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// When the cached latest release was last fetched from GitHub, if ever.
fn latest_release_fetched_at() -> Option<std::time::Instant> {
    LATEST_RELEASE_FETCHED_AT.lock().ok().and_then(|g| *g)
}

#[cfg(test)]
mod connectivity_tests {
    use super::*;

    /// Two preflight calls inside the throttle window produce two identical
    /// network checks without a second GitHub request: one result written
    /// by the (test-local stubbed) probe, replayed verbatim on the second.
    #[test]
    fn repeated_probes_inside_the_window_reuse_the_previous_result() {
        let _serial = release_cache_test_lock();
        // A fresh release cache would answer before the throttle replay.
        *LATEST_RELEASE_FETCHED_AT.lock().unwrap() = None;
        let sample = PreflightCheck {
            name: "network".to_string(),
            ok: false,
            message: "stub failure".to_string(),
            fix: None,
            fix_commands: None,
        };
        *LAST_CONNECTIVITY_PROBE.lock().unwrap() =
            Some((std::time::Instant::now(), sample.clone()));

        let first = check_github_connectivity().unwrap();
        assert_eq!(first.message, "stub failure");
        assert!(!first.ok);

        // The replay must not have replaced the stored probe (a new live
        // probe would), and a second call is still the stored result.
        let second = check_github_connectivity().unwrap();
        assert_eq!(second.message, first.message);
        assert_eq!(second.ok, first.ok);
    }

    /// A recently-refreshed release cache short-circuits before any live
    /// probe or throttle replay: the result names the background check.
    #[test]
    fn fresh_release_cache_replaces_a_live_probe() {
        let _serial = release_cache_test_lock();
        *LAST_CONNECTIVITY_PROBE.lock().unwrap() = None;
        *LATEST_RELEASE.lock().unwrap() = Some("1.0.0".to_string());
        *LATEST_RELEASE_FETCHED_AT.lock().unwrap() = Some(std::time::Instant::now());

        let check = check_github_connectivity().unwrap();
        assert!(check.ok);
        assert_eq!(
            check.message,
            "GitHub releases were accessible at the last background check"
        );

        // Clean up so tests running after this one are not affected.
        *LAST_CONNECTIVITY_PROBE.lock().unwrap() = None;
        *LATEST_RELEASE.lock().unwrap() = None;
        *LATEST_RELEASE_FETCHED_AT.lock().unwrap() = None;
    }
}

#[cfg(test)]
mod manual_check_tests {
    use super::*;

    fn stub_fetch(as_recorded: bool) -> bool {
        if as_recorded {
            *LATEST_RELEASE.lock().unwrap() = Some("9.9.9".to_string());
            *LATEST_RELEASE_FETCHED_AT.lock().unwrap() = Some(std::time::Instant::now());
        }
        as_recorded
    }

    fn cleanup() {
        *LAST_MANUAL_CHECK.lock().unwrap() = None;
        *LATEST_RELEASE.lock().unwrap() = None;
        *LATEST_RELEASE_FETCHED_AT.lock().unwrap() = None;
    }

    /// A request inside the throttle window is answered from the cache and
    /// never calls the fetch stub.
    #[test]
    fn a_check_inside_the_window_is_throttled() {
        let _serial = release_cache_test_lock();
        cleanup();
        *LAST_MANUAL_CHECK.lock().unwrap() = Some(std::time::Instant::now());
        *LATEST_RELEASE.lock().unwrap() = Some("1.2.3".to_string());

        let check = manual_release_check_with(|| panic!("fetch must not run inside the window"));

        assert!(!check.checked_now);
        assert!(!check.fetched_now);
        assert_eq!(check.latest.as_deref(), Some("1.2.3"));
        assert!(check.retry_after_secs.unwrap() < 60);
        cleanup();
    }

    /// Outside the window the fetch runs, and its result fills the cache.
    #[test]
    fn a_stale_window_runs_the_fetch_and_records_the_attempt() {
        let _serial = release_cache_test_lock();
        cleanup();
        *LAST_MANUAL_CHECK.lock().unwrap() =
            Some(std::time::Instant::now() - MANUAL_CHECK_MIN_INTERVAL);

        let check = manual_release_check_with(|| stub_fetch(true));

        assert!(check.checked_now);
        assert!(check.fetched_now);
        assert_eq!(check.latest.as_deref(), Some("9.9.9"));
        assert!(check.retry_after_secs.is_none());
        // The attempt is recorded, so a second immediate request throttles.
        let second =
            manual_release_check_with(|| panic!("immediately repeated attempt must throttle"));
        assert!(!second.checked_now);
        cleanup();
    }

    /// A failed attempt also counts as an attempt: retry storms against an
    /// unreachable GitHub stay bounded.
    #[test]
    fn a_failed_attempt_is_throttled_too() {
        let _serial = release_cache_test_lock();
        cleanup();
        *LAST_MANUAL_CHECK.lock().unwrap() =
            Some(std::time::Instant::now() - MANUAL_CHECK_MIN_INTERVAL);

        let check = manual_release_check_with(|| stub_fetch(false));

        assert!(check.checked_now);
        assert!(!check.fetched_now);
        assert!(check.latest.is_none());
        cleanup();
    }

    /// The cache age comes off the success timestamp only: before any
    /// successful fetch it is unknown, after one it counts up.
    #[test]
    fn cache_age_tracks_the_last_successful_fetch() {
        let _serial = release_cache_test_lock();
        cleanup();
        assert!(latest_release_age_secs().is_none());
        *LATEST_RELEASE_FETCHED_AT.lock().unwrap() =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(42));
        assert_eq!(latest_release_age_secs().unwrap(), 42);
        cleanup();
    }
}

/// The latest published release version read off the server, cached across
/// the console's status polls. Only the background warmer writes it (at the
/// configured `[updates].check_interval_secs` cadence (plus the scheduled
/// auto-install check when enabled), so the console's frequent reads never
/// count against GitHub's unauthenticated API budget
/// (60 requests per hour per client IP, shared with everything else using
/// that address).
static LATEST_RELEASE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// The cached latest published release version (e.g. `"1.0.2"`), or `None`
/// until the first successful check. Pure cache read: no network.
pub fn latest_release_cached() -> Option<String> {
    LATEST_RELEASE.lock().ok().and_then(|g| g.clone())
}

/// Refresh the cached latest release. Blocking (curl with multi-second
/// timeouts); called only by the background warmer. On an unreachable or
/// rate-limited GitHub the previous value stays, so the console keeps
/// showing the last known release instead of "unknown".
fn refresh_latest_release_cache() -> bool {
    let Some(version) = fetch_latest_release_uncached() else {
        return false;
    };
    if let Ok(mut guard) = LATEST_RELEASE.lock() {
        *guard = Some(version);
    }
    if let Ok(mut guard) = LATEST_RELEASE_FETCHED_AT.lock() {
        *guard = Some(std::time::Instant::now());
    }
    true
}

/// Minimum spacing between operator-triggered release checks ("Check Now"
/// on the Update page). Each attempt is one request off the same shared
/// unauthenticated GitHub budget the periodic warmer uses, so a
/// double-click, an impatient retry or several operators at once cannot
/// burn it; a request inside this window is answered from the cache with a
/// retry hint. The periodic warmer's own spacing is governed separately
/// (`MIN_UPDATE_CHECK_INTERVAL_SECS` plus config validation).
const MANUAL_CHECK_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// When the operator last triggered a release check (an attempt - a failed
/// fetch also counts, so retry storms against an unreachable GitHub stay
/// bounded too).
static LAST_MANUAL_CHECK: std::sync::Mutex<Option<std::time::Instant>> =
    std::sync::Mutex::new(None);

/// The result of a manual release check for `POST /api/update/check`.
#[derive(Debug, Clone)]
pub struct ManualReleaseCheck {
    /// `true` when a live check ran now; `false` when the request arrived
    /// inside the throttle window and was answered from the cache.
    pub checked_now: bool,
    /// Whether this attempt obtained a value from GitHub (`false` when the
    /// host was unreachable or rate-limited; the cache then still holds the
    /// last-known value).
    pub fetched_now: bool,
    /// Latest known release after the attempt (`None` = never fetched
    /// successfully).
    pub latest: Option<String>,
    /// Seconds until the throttle window lifts; set only when throttled.
    pub retry_after_secs: Option<u64>,
}

/// Run one release check on behalf of the operator (Update page "Check
/// Now"). Throttled to one attempt per [`MANUAL_CHECK_MIN_INTERVAL`]: a
/// request inside the window replays the cache and reports
/// `retry_after_secs` instead of re-hitting GitHub. The caller must have
/// verified the host can self-update first (`can_update`), matching
/// [`release_comparison`] - checks make no sense where updates are
/// impossible anyway.
pub fn manual_release_check() -> ManualReleaseCheck {
    manual_release_check_with(refresh_latest_release_cache)
}

fn manual_release_check_with(fetch: fn() -> bool) -> ManualReleaseCheck {
    if let Some(at) = LAST_MANUAL_CHECK.lock().ok().and_then(|guard| *guard) {
        let elapsed = at.elapsed();
        if elapsed < MANUAL_CHECK_MIN_INTERVAL {
            return ManualReleaseCheck {
                checked_now: false,
                fetched_now: false,
                latest: latest_release_cached(),
                retry_after_secs: Some((MANUAL_CHECK_MIN_INTERVAL - elapsed).as_secs()),
            };
        }
    }
    let fetched_now = fetch();
    if let Ok(mut guard) = LAST_MANUAL_CHECK.lock() {
        *guard = Some(std::time::Instant::now());
    }
    ManualReleaseCheck {
        checked_now: true,
        fetched_now,
        latest: latest_release_cached(),
        retry_after_secs: None,
    }
}

/// Seconds since the release cache was last fetched from GitHub, if ever.
/// Only successful fetches are timestamped (`None` until the first one).
pub fn latest_release_age_secs() -> Option<u64> {
    latest_release_fetched_at().map(|at| at.elapsed().as_secs())
}

fn fetch_latest_release_uncached() -> Option<String> {
    let out = std::process::Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "10",
            "--connect-timeout",
            "3",
            "https://api.github.com/repos/daygle/daygle-dns/releases?per_page=20",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    ready_release(&serde_json::from_slice(&out.stdout).ok()?)
}

const REQUIRED_ASSETS: &[&str] = &[
    "daygle-dns-linux-x86_64",
    "daygle-dns-linux-x86_64.sha256",
    "daygle-dns-models.tar.gz",
    "daygle-dns-models.tar.gz.sha256",
    "manifest.json",
];

/// GitHub can expose a release before its uploads finish. Keep this policy
/// in sync with ready_release in install.sh. Never infer readiness from HTML.
fn ready_release(releases: &serde_json::Value) -> Option<String> {
    releases
        .as_array()?
        .iter()
        .filter_map(|release| {
            if release["draft"] != false || release["prerelease"] != false {
                return None;
            }
            let version = release["tag_name"].as_str()?.strip_prefix('v')?;
            let mut parts = version.split('.');
            let mut key = [0_u64; 3];
            for number in &mut key {
                let part = parts.next()?;
                *number = part.parse().ok()?;
                if part != number.to_string() {
                    return None;
                }
            }
            if parts.next().is_some() {
                return None;
            }
            let assets = release["assets"].as_array()?;
            let uploaded = |name: &str| {
                assets.iter().any(|asset| {
                    asset["name"] == name
                        && asset["state"] == "uploaded"
                        && asset["size"].as_u64().is_some_and(|size| size > 0)
                })
            };
            if !REQUIRED_ASSETS
                .iter()
                .chain(MODEL_FILES)
                .all(|n| uploaded(n))
                || (key > [1, 0, 132] && !uploaded("release-ready.sha256"))
            {
                return None;
            }
            Some((key, version))
        })
        .max_by_key(|(key, _)| *key)
        .map(|(_, version)| version.to_owned())
}

/// The version of the updater logic this binary embeds. The release-download
/// path (and the fixed privilege/swap handling) is available from the first
/// release, so any v1.0.0+ binary can self-update without re-running the
/// installer.
fn updater_min_version() -> &'static str {
    "1.0.0"
}

/// How the installed binary compares to the latest published release, for
/// the console's update page.
pub struct ReleaseComparison {
    /// Latest published release version, e.g. `"1.0.2"`.
    pub latest: String,
    /// Whether the running binary is older than the latest release.
    pub outdated: bool,
    /// Whether the installed updater is too old to self-update reliably
    /// (it predates the in-place updater): the console then shows a
    /// one-time installer bootstrap hint instead of a run button.
    pub bootstrap_required: bool,
}

/// Compare the running binary with the latest published release. A pure
/// cache read (the background warmer keeps it fresh), so the console's
/// frequent status polls never touch GitHub; nothing on a host that cannot
/// self-update (dev, non-Linux).
pub fn release_comparison() -> Option<ReleaseComparison> {
    if !can_update(config_dir_hint()) {
        return None;
    }
    let latest = latest_release_cached()?;
    let installed = daygle_dns_core::VERSION.to_string();
    let outdated = version_lt(&installed, &latest);
    let bootstrap_required = version_lt(&installed, updater_min_version());
    Some(ReleaseComparison {
        latest,
        outdated,
        bootstrap_required,
    })
}

/// The config-dir hint `can_update` needs, resolved the same way the HTTP
/// handlers do (config file under `/etc/` counts as install evidence).
fn config_dir_hint() -> Option<&'static Path> {
    if Path::new("/etc/daygle-dns").is_dir() {
        Some(Path::new("/etc/daygle-dns"))
    } else {
        None
    }
}

/// First retry delay after a failed background release check; it doubles
/// on each further failure, capped at the configured check interval. Failed
/// DNS lookups cost nothing off GitHub's unauthenticated budget, and a
/// rate-limited GitHub sees at most a handful of extra requests before the
/// back-off reaches the normal interval.
const RELEASE_RETRY_INITIAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Check for a newer release in the background at the cadence configured
/// under `[updates]` (Update page: "Update Checks").
///
/// Every console page polls `/api/status` every few seconds, and the
/// dashboard flags an available release off that endpoint - so all of its
/// reads are pure cache hits and only this task talks to GitHub, once per
/// interval (default hourly, floor 10 minutes per
/// `MIN_UPDATE_CHECK_INTERVAL_SECS`, enforced for the setting in
/// `DaygleConfig::validate` and again here for safety). Immediately returns
/// on hosts that cannot self-update (dev, non-Linux): no probes happen there
/// at all. The loop re-reads the setting every cycle, so checks can be
/// re-timed or disabled from the console without a restart.
pub async fn refresh_release_forever(
    config: std::sync::Arc<arc_swap::ArcSwap<daygle_dns_core::config::DaygleConfig>>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    // The install-evidence checks are filesystem-only and static for the
    // process lifetime; decide once whether probing GitHub is worthwhile.
    if !can_update(config_dir_hint()) {
        return;
    }
    // Refresh right away so an operator opening the console just after a
    // start sees the availability banner without waiting for a first cycle.
    let mut wait = std::time::Duration::ZERO;
    // Back-off for failed fetches. A check that fails right after a start is
    // common - after an update or restart this host's own resolver may still
    // be coming up, so api.github.com does not resolve yet - and waiting a
    // whole interval after it left the Update page showing "Unknown" for up
    // to an hour. Retry sooner instead, doubling each time and never more
    // often than the interval itself would.
    let mut retry = RELEASE_RETRY_INITIAL;
    // Whether a models check is owed: at the start and after every full
    // interval. A check that could not be made (an update still applying, no
    // release known yet, the manifest unreachable) stays owed and is retried
    // on its own back-off. Right after a server update the service starts
    // while the update is still being applied, so the start's check was
    // skipped and the release's new models waited a whole interval.
    let mut models_owed = true;
    let mut models_retry = MODELS_RETRY_INITIAL;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        let (enabled, interval, auto_models) = {
            let cfg = config.load();
            (
                cfg.updates.enabled,
                cfg.updates
                    .check_interval_secs
                    .max(daygle_dns_core::config::MIN_UPDATE_CHECK_INTERVAL_SECS),
                cfg.updates.auto_refresh_models,
            )
        };
        if enabled {
            // curl with a 10 s timeout: keep it off the async workers.
            // A failure leaves the last-known value and schedules a retry.
            let fetched = tokio::task::spawn_blocking(refresh_latest_release_cache)
                .await
                .unwrap_or(false);
            if let Some(latest) = latest_release_cached() {
                if version_lt(daygle_dns_core::VERSION, &latest) {
                    daygle_dns_core::alerts::raise(
                        daygle_dns_core::alerts::AlertKind::UpdateAvailable,
                        format!("update:{latest}"),
                        format!("Daygle DNS {latest} is available"),
                        format!(
                            "A newer release ({latest}) is available; this server runs {}. \
                             Install it from the Update page.",
                            daygle_dns_core::VERSION
                        ),
                    );
                }
            }
            // Opt-in: install a changed AI models bundle automatically, at
            // the same cadence and through the same verified, rollback-
            // protected apply path as the console button (see
            // `auto_models_tick`).
            if auto_models && models_owed {
                let outcome = tokio::task::spawn_blocking(auto_models_tick)
                    .await
                    .unwrap_or(ModelsTick::Deferred);
                models_owed = outcome == ModelsTick::Deferred;
            }
            // Refresh just ahead of the interval so a status read at the
            // boundary still sees a fresh value.
            let full = std::time::Duration::from_secs(interval.saturating_sub(15));
            if fetched {
                retry = RELEASE_RETRY_INITIAL;
                wait = full;
            } else {
                wait = retry.min(full);
                retry = retry.saturating_mul(2);
            }
            if auto_models && models_owed {
                wait = wait.min(models_retry);
                models_retry = models_retry.saturating_mul(2);
            } else {
                models_retry = MODELS_RETRY_INITIAL;
            }
            // A full interval owes the next models check.
            models_owed |= wait == full;
        } else {
            retry = RELEASE_RETRY_INITIAL;
            models_owed = true;
            models_retry = MODELS_RETRY_INITIAL;
            // Disabled: poll the setting periodically so checks can be
            // re-enabled from the console without a restart.
            wait = std::time::Duration::from_secs(30);
        }
    }
}

/// Persistent date marker for the last scheduled binary auto-install
/// attempt. The marker is written before starting, so a service restart or
/// failed update cannot launch another attempt on the same local calendar day.
const AUTO_INSTALL_LAST_DATE: &str = "updates_last_auto_install";
const AUTO_INSTALL_FAILURE_REPORTED: &str = "updates_auto_install_failure_reported";

/// Deliver a failed automatic update once per terminal run. The run's start
/// time and helper pid distinguish repeated failures of the same release;
/// the SQLite marker survives service restarts. If alerts are disabled or the
/// alert is not accepted, a later tick retries it.
fn report_auto_install_failure(
    store: &daygle_dns_authoritative::store::ZoneStore,
    state: &UpdateState,
) {
    if !state.automatic || state.phase != "error" {
        return;
    }
    let key = format!("auto-update-failure:{}:{}", state.started_at, state.pid);
    let previous = match store.get_named_setting::<String>(AUTO_INSTALL_FAILURE_REPORTED) {
        Ok(previous) => previous,
        Err(error) => {
            tracing::warn!("cannot read scheduled auto-update alert marker: {error}");
            return;
        }
    };
    if previous.as_deref() == Some(key.as_str()) {
        return;
    }
    let accepted = daygle_dns_core::alerts::raise(
        daygle_dns_core::alerts::AlertKind::UpdateFailure,
        key.clone(),
        "Scheduled Daygle DNS update failed",
        format!(
            "{} (updater log: {})",
            state.message,
            workspace_dir().join(APPLY_LOG).display()
        ),
    );
    // `raise` returns false when alerts are disabled or no sender accepts the
    // alert, so a later tick retries. Accepted attempts are recorded durably
    // to prevent repeats after a service restart; delivery errors are logged
    // by the existing alert dispatcher.
    if accepted {
        if let Err(error) = store.put_named_setting(AUTO_INSTALL_FAILURE_REPORTED, &key) {
            tracing::warn!("cannot persist scheduled auto-update alert marker: {error}");
        }
    }
}

/// The release this server last ran, to notice an update on the next start.
const LAST_VERSION: &str = "updates_last_version";

/// The release whose installation is being reported and the destinations
/// that already have the report, so a restart between retries does not send
/// it to them again. `None` once the report is settled.
const INSTALLED_PROGRESS: &str = "updates_installed_progress";

/// How long a new release must have been running before its installation is
/// reported: an installer run by hand still checks the service meanwhile.
const INSTALLED_SETTLE: std::time::Duration = std::time::Duration::from_secs(60);

/// Waits between attempts to report an installed update. Right after the
/// restart the resolver may not reach the mail server yet.
const INSTALLED_RETRIES: [std::time::Duration; 4] = [
    std::time::Duration::from_secs(60),
    std::time::Duration::from_secs(5 * 60),
    std::time::Duration::from_secs(15 * 60),
    std::time::Duration::from_secs(60 * 60),
];

/// Remember the running release as the last one, so it is not reported as
/// an update.
pub fn record_running_version(
    store: &daygle_dns_authoritative::store::ZoneStore,
) -> daygle_dns_core::Result<()> {
    store.put_named_setting(LAST_VERSION, &daygle_dns_core::VERSION)
}

/// The older release this server ran before `running`, if it was updated.
/// `None` on a first start, the same release or a downgrade.
fn updated_from<'a>(last: Option<&'a str>, running: &str) -> Option<&'a str> {
    last.filter(|last| version_lt(last, running))
}

/// The destinations that already have the report about `running`.
fn installed_progress(
    store: &daygle_dns_authoritative::store::ZoneStore,
    running: &str,
) -> crate::alerts::Delivered {
    match store.get_named_setting::<Option<(String, crate::alerts::Delivered)>>(INSTALLED_PROGRESS)
    {
        Ok(Some(Some((release, delivered)))) if release == running => delivered,
        Ok(_) => Default::default(),
        Err(error) => {
            tracing::warn!("cannot read the update report's progress: {error}");
            Default::default()
        }
    }
}

/// One attempt to report `running` to the destinations that do not have the
/// report yet, remembering those it reached if another one failed.
async fn deliver_installed(
    store: &daygle_dns_authoritative::store::ZoneStore,
    settings: &daygle_dns_core::config::AlertSettings,
    alert: &daygle_dns_core::alerts::Alert,
    running: &str,
    delivered: &mut crate::alerts::Delivered,
) -> Result<(), String> {
    let before = delivered.clone();
    let result = crate::alerts::deliver_remaining(settings, alert, delivered).await;
    if result.is_err() && *delivered != before {
        if let Err(error) = store.put_named_setting(INSTALLED_PROGRESS, &(running, &*delivered)) {
            tracing::warn!("cannot record the update report's progress: {error}");
        }
    }
    result
}

fn installed_alert(previous: &str, running: &str) -> daygle_dns_core::alerts::Alert {
    daygle_dns_core::alerts::Alert {
        kind: daygle_dns_core::alerts::AlertKind::UpdateInstalled,
        key: format!("update-installed:{running}"),
        title: format!("Daygle DNS was updated to {running}"),
        message: format!(
            "This server was updated from {previous} to {running} and is running the new \
             release. Release notes: https://github.com/daygle/daygle-dns/releases/tag/v{running}"
        ),
    }
}

/// Report (once) that this start is the first on a newer release, however
/// it was installed: from the console, on schedule or by hand. The previous
/// release is kept in the database, and only replaced once the report is
/// settled, so a restart in between does not lose it. A release that is
/// rolled back is never reported: the updater is still running until its
/// health checks pass, and the wait for it ends with the process.
pub async fn report_installed_update(
    config: std::sync::Arc<arc_swap::ArcSwap<daygle_dns_core::config::DaygleConfig>>,
    store: daygle_dns_authoritative::store::ZoneStore,
    logs: std::sync::Arc<daygle_dns_core::LogStore>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let running = daygle_dns_core::VERSION;
    let last = match store.get_named_setting::<String>(LAST_VERSION) {
        Ok(last) => last,
        Err(error) => {
            tracing::warn!("cannot read the last running version: {error}");
            None
        }
    };
    if let Some(previous) = updated_from(last.as_deref(), running) {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(INSTALLED_SETTLE) => {}
            }
            let busy = tokio::task::spawn_blocking(update_in_progress).await;
            if !busy.unwrap_or(false) {
                break;
            }
        }
        let alert = installed_alert(previous, running);
        let mut delivered = installed_progress(&store, running);
        let mut retries = INSTALLED_RETRIES.iter();
        loop {
            let settings = config.load().alerts.clone();
            // Not wanted: drop it, rather than send it whenever alerts are
            // next switched on.
            if !settings.enabled || !settings.wants(alert.kind) {
                break;
            }
            match deliver_installed(&store, &settings, &alert, running, &mut delivered).await {
                Ok(()) => {
                    logs.info("alerts", format!("alert sent: {}", alert.title));
                    break;
                }
                Err(e) => logs.warn(
                    "alerts",
                    format!("cannot send the alert '{}': {e}", alert.title),
                ),
            }
            let Some(wait) = retries.next() else { break };
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(*wait) => {}
            }
        }
    }
    if last.as_deref() != Some(running) {
        if let Err(error) = record_running_version(&store) {
            tracing::warn!("cannot record the running version: {error}");
            // Still pending: keep the progress for the next start.
            return;
        }
        // Settled: installing this release again later is reported anew.
        if let Err(error) = store.put_named_setting(INSTALLED_PROGRESS, &()) {
            tracing::warn!("cannot clear the update report's progress: {error}");
        }
    }
}

/// Run the scheduled stable-release installer independently of the release
/// check cadence. This polls the configured local hour once per minute, while
/// the release itself is fetched only when the scheduled attempt is due.
pub async fn auto_install_forever(
    config: std::sync::Arc<arc_swap::ArcSwap<daygle_dns_core::config::DaygleConfig>>,
    store: daygle_dns_authoritative::store::ZoneStore,
    shutdown: tokio_util::sync::CancellationToken,
) {
    if !can_update(config_dir_hint()) {
        return;
    }
    let mut wait = std::time::Duration::ZERO;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        wait = std::time::Duration::from_secs(60);
        let state = read_state();
        if state.automatic && state.phase == "error" {
            report_auto_install_failure(&store, &state);
        }
        let settings = config.load().updates.clone();
        if !settings.enabled || !settings.auto_install {
            continue;
        }
        let store = store.clone();
        let _ = tokio::task::spawn_blocking(move || {
            auto_install_tick(&store, settings.auto_install_hour)
        })
        .await;
    }
}

/// One scheduled auto-install check. Any run that passes all gates uses the
/// same staged, privileged, checksum/re-fetch and rollback-protected updater
/// as the console's Update Now action.
fn auto_install_tick(store: &daygle_dns_authoritative::store::ZoneStore, hour: u8) {
    if update_in_progress() || !can_update(config_dir_hint()) {
        return;
    }
    let (now, date) = daygle_dns_core::schedule::now_and_today();
    let today = date.format("%Y-%m-%d").to_string();
    let last_date = match store.get_named_setting::<String>(AUTO_INSTALL_LAST_DATE) {
        Ok(last_date) => last_date,
        Err(error) => {
            tracing::warn!("cannot read the scheduled auto-update marker: {error}");
            return;
        }
    };
    if !auto_install_due(now, &today, hour, last_date.as_deref()) {
        return;
    }

    // Persist the day's scheduled check before network or install work, so a
    // restart or failed check cannot repeat it during the same local date.
    if let Err(error) = store.put_named_setting(AUTO_INSTALL_LAST_DATE, &today) {
        tracing::warn!("cannot persist the scheduled auto-update marker: {error}");
        return;
    }
    // Fetch a fresh release in this scheduled hour; a release published
    // since the normal check should not have to wait for tomorrow.
    if !refresh_latest_release_cache() {
        return;
    }
    let Some(latest) = latest_release_cached() else {
        return;
    };
    if !is_stable_release(&latest) || !version_lt(daygle_dns_core::VERSION, &latest) {
        return;
    }
    if version_lt(daygle_dns_core::VERSION, updater_min_version()) {
        tracing::warn!(
            "cannot automatically install Daygle DNS {latest}: this installation needs one manual updater bootstrap first"
        );
        return;
    }

    let readiness = preflight(config_dir_hint());
    if !readiness.ready {
        let failed: Vec<_> = readiness
            .checks
            .iter()
            .filter(|check| !check.ok)
            .map(|check| check.message.as_str())
            .collect();
        tracing::warn!(
            "scheduled auto-update skipped after failed preflight: {}",
            failed.join("; ")
        );
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        tracing::warn!("cannot automatically update: cannot locate the running binary");
        return;
    };
    match start_auto_install(&exe, config_dir_hint()) {
        Ok(pid) => {
            tracing::info!("started scheduled update to Daygle DNS {latest} (updater pid {pid})")
        }
        Err(StartError::AlreadyRunning) => {
            tracing::info!(
                "skipping scheduled update to Daygle DNS {latest}: another update run started first"
            );
        }
        Err(error) => {
            tracing::warn!("could not start scheduled update to Daygle DNS {latest}: {error}");
            let failed = UpdateState {
                phase: "error".to_string(),
                pid: 0,
                started_at: now_rfc3339(),
                message: format!(
                    "could not start automatic installation of Daygle DNS {latest}: {error}"
                ),
                exit_code: 1,
                kind: UpdateKind::Install,
                automatic: true,
            };
            if let Err(write_error) =
                write_state_atomic(&workspace_dir().join("state.json"), &failed)
            {
                tracing::warn!("cannot record scheduled auto-update start failure: {write_error}");
            } else {
                report_auto_install_failure(store, &failed);
            }
        }
    }
}

/// True only during the configured local hour and before the local date has
/// been attempted. The date marker survives service restarts.
fn auto_install_due(
    now: daygle_dns_core::schedule::WeekTime,
    today: &str,
    hour: u8,
    last_date: Option<&str>,
) -> bool {
    hour <= 23 && now.minute / 60 == u32::from(hour) && last_date != Some(today)
}

/// Additional guard for automatic installation.
fn is_stable_release(version: &str) -> bool {
    !version.split('+').next().unwrap_or(version).contains('-')
}

/// The AI model files managed by the models-bundle update flow (flat names
/// inside `$CONFIG_DIR/models`). The bundle manifest may only ever select
/// these names - the apply side re-validates.
pub const MODEL_FILES: &[&str] = &[
    "daygle-starter.bin",
    // The corpus the starter model was trained from: a retrain includes it,
    // so it must travel with the model it matches.
    "starter-training.txt",
    "all-MiniLM-L6-v2-int8.onnx",
    "minilm-tokenizer.json",
    "minilm-centroids.json",
];

/// Flat marker in the models directory naming the release whose models
/// bundle is installed. Written by `install.sh` on a fresh install and by
/// the root apply step once a models update passes its health check, so a
/// rolled-back run keeps the previous value. Neither the fastText `.bin`
/// nor the ONNX files store a version of their own, so this marker is the
/// only way to tell which release the installed files came from.
pub const MODEL_VERSION_FILE: &str = "bundle-version";

/// Where the installed models live: `<config dir>/models`. The install
/// convention is `/etc/daygle-dns`.
pub fn models_dir(config_dir: Option<&Path>) -> Option<std::path::PathBuf> {
    if let Some(dir) = config_dir {
        if dir.join("models").is_dir() {
            return Some(dir.join("models"));
        }
    }
    if Path::new("/etc/daygle-dns/models").is_dir() {
        return Some(std::path::PathBuf::from("/etc/daygle-dns/models"));
    }
    None
}

/// One installed AI model file for `GET /api/ai/model-status`.
#[derive(Debug, Clone, Serialize)]
pub struct ModelFileInfo {
    pub file: String,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// The file's SHA-256 in hex, or `None` when it cannot be read to the end.
fn file_sha256(path: &Path) -> Option<String> {
    use sha2::Digest;
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = sha2::Sha256::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => hasher.update(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// Inspect the installed AI model files (present/size/sha256), so the
/// console can show what ships and what an update would replace.
pub fn model_status(config_dir: Option<&Path>) -> (Option<std::path::PathBuf>, Vec<ModelFileInfo>) {
    let dir = models_dir(config_dir);
    let files = MODEL_FILES
        .iter()
        .map(|name| {
            let path: Option<std::path::PathBuf> = dir.as_ref().map(|d| d.join(name));
            match path.as_ref().and_then(|p| std::fs::metadata(p).ok()) {
                Some(meta) => {
                    let sha256 = path.as_ref().and_then(|p| file_sha256(p));
                    ModelFileInfo {
                        file: (*name).to_string(),
                        present: true,
                        size: Some(meta.len()),
                        sha256,
                    }
                }
                None => ModelFileInfo {
                    file: (*name).to_string(),
                    present: false,
                    size: None,
                    sha256: None,
                },
            }
        })
        .collect();
    (dir, files)
}

/// Which release's models bundle is installed, for `GET /api/ai/model-status`.
#[derive(Debug, Clone, Serialize)]
pub struct ModelBundleInfo {
    /// Release version, e.g. `"1.0.4"` (no `v` prefix).
    pub version: String,
    /// When the marker was written, i.e. when those files were installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_at: Option<String>,
}

/// Read the installed models bundle's provenance marker. `None` when the
/// models directory or marker is absent, or the marker holds something that
/// is not a plain version: installs that predate the marker report no
/// version rather than a guess.
pub fn model_bundle_info(config_dir: Option<&Path>) -> Option<ModelBundleInfo> {
    let path = models_dir(config_dir)?.join(MODEL_VERSION_FILE);
    let version = parse_bundle_version(&std::fs::read_to_string(path.as_path()).ok()?)?;
    let installed_at = std::fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .ok()
        .map(|time| chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339());
    Some(ModelBundleInfo {
        version,
        installed_at,
    })
}

/// Accept only a plain release version (`1.0.4`, `1.0.4-rc1`, `1.0.4+abc`):
/// digits first, then alphanumerics, dots, hyphens and build metadata. The
/// marker is a one-line text file written by shell and the console renders
/// what it holds, so an empty, oversized or free-form marker is ignored.
fn parse_bundle_version(text: &str) -> Option<String> {
    let version = text.trim();
    if version.is_empty() || version.len() > 32 {
        return None;
    }
    let mut chars = version.chars();
    chars.next()?.is_ascii_digit().then_some(())?;
    version
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+')
        .then(|| version.to_string())
}

// ---- AI models auto-refresh (opt-in) ------------------------------------

/// Release asset that drives the models-bundle auto-refresh check: the
/// bundle's internal `manifest.json` (file name -> sha256) is published
/// beside the bundle by the same release workflow. Release assets are
/// served from the plain `github.com` download redirect, not the
/// rate-limited API, so the check costs one small download per cycle.
const MODELS_MANIFEST_URL: &str = "https://github.com/daygle/daygle-dns/releases/download";

#[derive(Deserialize)]
struct ModelsManifestFile {
    #[serde(default)]
    files: Vec<ModelsManifestEntry>,
}

#[derive(Deserialize)]
struct ModelsManifestEntry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    sha256: String,
}

/// Download and parse the AI models manifest of release `tag` (the cached,
/// `v`-normalized version string). Tries the `v`-prefixed tag first (how
/// the release workflow names them) and the bare number as a fallback.
/// `None` on any network failure, unknown release (no such asset) or
/// manifest without whitelisted entries: the caller then simply does
/// nothing this cycle; the next one re-checks.
fn fetch_models_manifest(tag: &str) -> Option<Vec<(String, String)>> {
    let get = |url: &str| -> Option<String> {
        let out = std::process::Command::new("curl")
            .args(["-fsSL", "--max-time", "15", "--connect-timeout", "5", url])
            .output()
            .ok()
            .filter(|o| o.status.success())?;
        String::from_utf8_lossy(&out.stdout).into_owned().into()
    };
    let mut candidates = vec![format!("v{tag}")];
    if !tag.starts_with('v') {
        candidates.push(tag.to_string());
    }
    let mut body = None;
    for candidate in candidates {
        if let Some(text) = get(&format!("{MODELS_MANIFEST_URL}/{candidate}/manifest.json")) {
            body = Some(text);
            break;
        }
    }
    parse_models_manifest(&body?)
}

/// Parse a models manifest JSON into the entries worth comparing: whitelisted
/// file names with well-formed 64-hex checksums (lowercased). Everything else
/// is dropped - the root-side apply re-validates every file it installs
/// anyway. `None` when nothing recognizable remains (a release without this
/// asset yields garbage or a 404 body).
fn parse_models_manifest(body: &str) -> Option<Vec<(String, String)>> {
    let parsed: ModelsManifestFile = serde_json::from_str(body).ok()?;
    let files: Vec<(String, String)> = parsed
        .files
        .into_iter()
        .filter(|e| {
            MODEL_FILES.contains(&e.name.as_str())
                && e.sha256.len() == 64
                && e.sha256.chars().all(|c| c.is_ascii_hexdigit())
        })
        .map(|e| (e.name, e.sha256.to_ascii_lowercase()))
        .collect();
    (!files.is_empty()).then_some(files)
}

/// Whether the installed AI model files differ from a release's manifest:
/// any manifest entry absent on disk or present with a different checksum
/// is exactly what a models-run installs. Files on disk that the manifest
/// does not mention are ignored, so the check cannot loop on unknown
/// leftovers.
fn models_bundle_differs(installed: &[ModelFileInfo], manifest: &[(String, String)]) -> bool {
    manifest.iter().any(|(name, want)| {
        !installed
            .iter()
            .any(|f| &f.file == name && f.sha256.as_ref() == Some(want))
    })
}

/// Whether the latest release's models should be installed: its files
/// differ from those on disk, or the installed bundle records an older
/// release (or none). The second covers a release that ships the same files
/// as the one before: the run then verifies them and records the new
/// version without a restart (see update-apply.sh), so the AI page names
/// the release the server is on rather than the one that last changed them.
fn models_update_due(
    installed: &[ModelFileInfo],
    recorded: Option<&str>,
    latest: &str,
    manifest: &[(String, String)],
) -> bool {
    models_bundle_differs(installed, manifest)
        || recorded.is_none_or(|version| version_lt(version, latest))
}

/// The latest release's models manifest as last fetched by the models
/// auto-refresh check: the release version and its `(file, sha256)` list.
/// A release often ships the same model files as the one before (only the
/// version in its manifest changes), and the auto-refresh then rightly
/// installs nothing - so the installed bundle keeps the older release's
/// version. This lets the AI page say those files are still the latest.
type ModelsManifest = (String, Vec<(String, String)>);
static LATEST_MODELS_MANIFEST: std::sync::Mutex<Option<ModelsManifest>> =
    std::sync::Mutex::new(None);

/// The latest release (e.g. `"1.0.100"`) whose models manifest matches the
/// installed files, from the last auto-refresh check; `None` when no check
/// has fetched a manifest yet or the files differ from it. A pure cache
/// read: no network.
pub fn models_current_with(installed: &[ModelFileInfo]) -> Option<String> {
    let guard = LATEST_MODELS_MANIFEST.lock().ok()?;
    let (version, manifest) = guard.as_ref()?;
    if manifest.is_empty() || models_bundle_differs(installed, manifest) {
        return None;
    }
    Some(version.clone())
}

/// One warmer-cycle models auto-refresh check. Runs only when
/// `[updates].auto_refresh_models` is on (plus the usual self-update host
/// gate around the whole warmer); triggered when no run is active, a models
/// directory exists and the installed files differ from the latest
/// release's models manifest or record an older release. It then starts
/// exactly the run the console's "Update AI Models" button starts:
/// checksum-verified bundle, root-side apply, rollback + health check on
/// failure. Anything unknown (no tag yet,
/// unreachable GitHub, unsupported manifest) skips this cycle; the next one
/// re-checks. A failed apply stays visible in the AI page's run state and
/// the content difference keeps triggering retries, spaced by the check
/// interval.
fn auto_models_tick() -> ModelsTick {
    if update_in_progress() {
        return ModelsTick::Deferred;
    }
    let config_dir = config_dir_hint();
    if models_dir(config_dir).is_none() {
        return ModelsTick::Done;
    }
    let Some(latest) = latest_release_cached() else {
        return ModelsTick::Deferred;
    };
    let Some(manifest) = fetch_models_manifest(&latest) else {
        return ModelsTick::Deferred;
    };
    if let Ok(mut guard) = LATEST_MODELS_MANIFEST.lock() {
        *guard = Some((latest.clone(), manifest.clone()));
    }
    let (_, installed) = model_status(config_dir);
    let recorded = model_bundle_info(config_dir).map(|info| info.version);
    if !models_update_due(&installed, recorded.as_deref(), &latest, &manifest) {
        return ModelsTick::Done;
    }
    if let Ok(exe) = std::env::current_exe() {
        let _ = start_models(&exe, config_dir);
    }
    ModelsTick::Done
}

/// What one models check came to: `Done` when it checked (installed or
/// found nothing to install), `Deferred` when it could not check yet and
/// should be retried soon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModelsTick {
    Done,
    Deferred,
}

/// First retry of a deferred models check; it doubles each time, never past
/// the update-check interval.
const MODELS_RETRY_INITIAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Numeric semver-ish comparison: true when `a` < `b`. Tolerates prefixes
/// and extra segments (`"1.0.2-rc1"`), comparing only leading numeric parts.
fn version_lt(a: &str, b: &str) -> bool {
    // Build metadata (`+...`) never orders versions (SemVer 2.0 §10); left
    // in, `1.0.3+abc` read as 1.0 and looked older than 1.0.3.
    let nums = |s: &str| -> Vec<u64> {
        let s = s.split('+').next().unwrap_or(s);
        s.trim_start_matches('v')
            .split(['.', '-'])
            .map_while(|p| p.parse::<u64>().ok())
            .collect()
    };
    let (va, vb) = (nums(a), nums(b));
    for i in 0..va.len().max(vb.len()) {
        let (x, y) = (
            va.get(i).copied().unwrap_or(0),
            vb.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x < y;
        }
    }
    false
}

/// Whether an update run is currently active. `read_state` normalizes stale
/// run-shaped snapshots (dead helper, expired primed state) to `error`, so a
/// plain phase check is sufficient here.
fn update_in_progress() -> bool {
    read_state().is_running()
}

/// Reasons `start` can refuse to begin an update.
#[derive(Debug)]
pub enum StartError {
    /// This host cannot self-update (see [`can_update`]).
    NotUpdateable,
    /// A prior run has not finished yet.
    AlreadyRunning,
    Io(std::io::Error),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartError::NotUpdateable => write!(f, "self-update is not available on this host"),
            StartError::AlreadyRunning => write!(f, "an update is already in progress"),
            StartError::Io(e) => write!(f, "failed to start the update: {e}"),
        }
    }
}

/// Begin an update run. Resets the state file, writes the embedded helper and
/// spawns it detached; returns the helper's pid.
pub fn start(exe: &Path, config_dir: Option<&Path>) -> Result<u32, StartError> {
    launch_run(None, exe, config_dir, "Preparing update...", false)
}

/// Begin a scheduled stable-release update; its terminal failure remains
/// tagged across the privileged handoff and the service restart.
fn start_auto_install(exe: &Path, config_dir: Option<&Path>) -> Result<u32, StartError> {
    launch_run(None, exe, config_dir, "Preparing scheduled update...", true)
}

/// Begin a **model-only** update run: download the `daygle-dns-models.tar.gz`
/// bundle from the latest release and hand it to the same privileged apply
/// service, which installs the AI model files and restarts. The binary is
/// never touched.
pub fn start_models(exe: &Path, config_dir: Option<&Path>) -> Result<u32, StartError> {
    if can_update(config_dir) && models_dir(config_dir).is_none() {
        return Err(StartError::Io(std::io::Error::other(
            "no AI model directory (config_dir/models) found",
        )));
    }
    launch_run(
        Some("--models"),
        exe,
        config_dir,
        "Preparing AI model update...",
        false,
    )
}

/// Held while a run is started. The "already running?" check and the primed
/// state that answers it must be one step: two concurrent starts (a double
/// click, the console and the AI page) both passed the check and launched two
/// helpers that staged over each other. One lock for updates and Ollama work,
/// which never overlap either.
static LAUNCH: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Common launcher for both run kinds (installer run / models bundle):
/// writes the embedded helper and spawns it detached; returns the pid.
fn launch_run(
    mode: Option<&str>,
    exe: &Path,
    config_dir: Option<&Path>,
    preparing_message: &str,
    automatic: bool,
) -> Result<u32, StartError> {
    if !can_update(config_dir) {
        return Err(StartError::NotUpdateable);
    }
    let _launching = LAUNCH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if update_in_progress() {
        return Err(StartError::AlreadyRunning);
    }
    let dir = workspace_dir();
    let written = secure_workspace(&dir)
        .and_then(|()| replace_file(&dir.join("update.sh"), UPDATE_SCRIPT.as_bytes()));
    if let Err(e) = written {
        // A stale workspace left behind by the old sudo-era updater (or a
        // manual root diagnostic) can be root-owned and unwritable by the
        // service account. Its contents - the helper script, the log, and the
        // state snapshot - are regenerated every run, so drop it and start
        // fresh rather than failing the whole update.
        if dir.is_dir() {
            let _ = std::fs::remove_dir_all(&dir);
            secure_workspace(&dir).map_err(StartError::Io)?;
            replace_file(&dir.join("update.sh"), UPDATE_SCRIPT.as_bytes())
                .map_err(StartError::Io)?;
        } else {
            return Err(StartError::Io(e));
        }
    }
    // Each run starts a fresh log so output cannot grow without bound across
    // repeated updates; the root apply step's log is regenerated as well.
    let _ = replace_file(&dir.join("update.log"), b"");
    let _ = std::fs::remove_file(dir.join(APPLY_LOG));
    // Prime the state so the console shows activity the moment the request
    // returns; the helper overwrites it with its own pid/message immediately.
    let kind = if mode == Some("--models") {
        UpdateKind::Models
    } else {
        UpdateKind::Install
    };
    let primed = UpdateState {
        kind,
        phase: "preparing".to_string(),
        pid: 0,
        started_at: now_rfc3339(),
        message: preparing_message.to_string(),
        exit_code: 0,
        automatic,
    };
    let state_path = dir.join("state.json");
    write_state_atomic(&state_path, &primed).map_err(StartError::Io)?;
    match spawn(script_path(&dir), exe, &dir, mode, automatic) {
        Ok(pid) => Ok(pid),
        Err(e) => {
            // Never leave the primed "preparing" snapshot behind: nothing
            // would overwrite it and every future start would be refused
            // with "already in progress".
            let failed = UpdateState {
                phase: "error".to_string(),
                pid: 0,
                started_at: now_rfc3339(),
                kind,
                message: format!("failed to launch the updater helper: {e}"),
                exit_code: 1,
                automatic,
            };
            let _ = write_state_atomic(&state_path, &failed);
            Err(StartError::Io(e))
        }
    }
}

/// What the console can ask the root update service to do with a local
/// Ollama server.
pub const OLLAMA_ACTIONS: [&str; 3] = ["install", "update", "remove"];

/// Hand an Ollama `action` (install, update or remove) to the root update
/// service, the same way a server update is: the request names only the
/// action, which the root step checks against its own fixed list and runs
/// with the `ollama-setup.sh` the installer put beside it. Nothing the
/// service account writes selects a path, a URL or a command. Progress is
/// the update state ([`read_state`]); Ollama work and updates never overlap.
pub fn start_ollama(action: &str, config_dir: Option<&Path>) -> Result<(), StartError> {
    use sha2::Digest as _;
    if !OLLAMA_ACTIONS.contains(&action) {
        return Err(StartError::Io(std::io::Error::other(format!(
            "unknown Ollama action '{action}'"
        ))));
    }
    if !can_update(config_dir) {
        return Err(StartError::NotUpdateable);
    }
    let _launching = LAUNCH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(updates) = resolved_updates_dir() else {
        return Err(StartError::NotUpdateable);
    };
    if update_in_progress() {
        return Err(StartError::AlreadyRunning);
    }
    let dir = workspace_dir();
    secure_workspace(&dir).map_err(StartError::Io)?;
    let _ = replace_file(&dir.join("update.log"), b"");
    let _ = std::fs::remove_file(dir.join(APPLY_LOG));
    let state_path = dir.join("state.json");
    let what = match action {
        "install" => "Installing Ollama",
        "update" => "Updating Ollama",
        _ => "Removing Ollama",
    };
    write_state_atomic(
        &state_path,
        &UpdateState {
            phase: "preparing".to_string(),
            pid: 0,
            started_at: now_rfc3339(),
            kind: UpdateKind::Ollama,
            message: format!("{what}: handing off to the update service..."),
            exit_code: 0,
            automatic: false,
        },
    )
    .map_err(StartError::Io)?;
    let staging = updates.join("staging");
    let staged = (|| -> std::io::Result<()> {
        for stale in [
            staging.join("apply.bin"),
            staging.join("apply.json"),
            updates.join("request"),
            updates.join("request.processing"),
        ] {
            let _ = std::fs::remove_file(stale);
        }
        replace_file(&staging.join("apply.bin"), action.as_bytes())?;
        let sha: String = sha2::Sha256::digest(action.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let manifest = serde_json::json!({ "kind": "ollama", "version": "0", "sha256": sha });
        replace_file(&staging.join("apply.json"), manifest.to_string().as_bytes())?;
        replace_file(&updates.join("request"), b"")
    })();
    if let Err(e) = staged {
        let _ = write_state_atomic(
            &state_path,
            &UpdateState {
                phase: "error".to_string(),
                pid: 0,
                started_at: now_rfc3339(),
                kind: UpdateKind::Ollama,
                message: format!("{what} could not be handed to the update service: {e}"),
                exit_code: 1,
                automatic: false,
            },
        );
        return Err(StartError::Io(e));
    }
    Ok(())
}

/// Whether a local Ollama looks installed (its binary or systemd unit).
pub fn ollama_installed() -> bool {
    [
        "/usr/local/bin/ollama",
        "/usr/bin/ollama",
        "/etc/systemd/system/ollama.service",
    ]
    .iter()
    .any(|p| Path::new(p).exists())
}

/// Create the workspace (mode `0700`) or verify an existing one.
///
/// The workspace lives in the shared temp dir under a fixed name, so another
/// local account could create it first and then swap `update.sh` between
/// our write and its execution. Refuse any workspace that is not a real
/// directory owned by this account, and never leave it group/world-writable.
#[cfg(unix)]
fn secure_workspace(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    extern "C" {
        fn geteuid() -> u32;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() {
        return Err(std::io::Error::other(format!(
            "update workspace {} is not a directory",
            dir.display()
        )));
    }
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    if meta.uid() != unsafe { geteuid() } {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "update workspace {} is owned by another account",
                dir.display()
            ),
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn secure_workspace(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Replace `path` with `bytes` without following a symlink planted at
/// `path` (write a sibling temp file, then rename over the entry).
fn replace_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp-write");
    let _ = std::fs::remove_file(&tmp);
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
    }
    std::fs::rename(&tmp, path)
}

fn script_path(dir: &Path) -> PathBuf {
    dir.join("update.sh")
}

/// Reset the recorded run state so a terminal `done`/`error` snapshot stops
/// being shown. Intentionally refuses while a run is in progress: the helper
/// would immediately overwrite the file anyway, and the console relies on the
/// run-shaped state to keep polling.
pub fn clear_state() -> Result<(), StartError> {
    clear_state_for(read_state())
}

/// Test seam for [`clear_state`]: the same refusal + removal logic against an
/// explicit state snapshot instead of re-reading the workspace file. Private
/// helper, shared by [`clear_state`] and its tests.
fn clear_state_for(st: UpdateState) -> Result<(), StartError> {
    if st.is_running() {
        return Err(StartError::AlreadyRunning);
    }
    let path = workspace_dir().join("state.json");
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        // No state file is already "dismissed".
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StartError::Io(e)),
    }
}

/// Spawn the helper detached. On Unix the child gets its own process group so
/// a service restart (which only signals the service's cgroup) cannot take it
/// down mid-step; the helper exits at the hand-off, before the restart.
/// `mode`: `None` for a release-binary update, `Some("--models")` for an
/// AI-models bundle update (the helper reads it as its first argument).
#[cfg(unix)]
fn spawn(
    script: PathBuf,
    exe: &Path,
    dir: &Path,
    mode: Option<&str>,
    automatic: bool,
) -> std::io::Result<u32> {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("sh");
    // Recheck before staging even for manual requests and model-only runs.
    let version = fetch_latest_release_uncached()
        .ok_or_else(|| std::io::Error::other("no complete GitHub release available"))?;
    if mode.is_none() && version_lt(&version, daygle_dns_core::VERSION) {
        return Err(std::io::Error::other("refusing to downgrade the server"));
    }
    cmd.env("DAYGLE_DNS_READY_TAG", format!("v{version}"));
    cmd.arg(&script);
    if let Some(m) = mode {
        cmd.arg(m);
    }
    if automatic {
        cmd.arg("--automatic");
    }
    cmd.arg(exe)
        .arg(dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // `process_group(0)` makes the child a session/group leader. Combined with
    // a null controlling terminal this detaches it from the server process.
    cmd.process_group(0);
    let mut child = cmd.spawn()?;
    let pid = child.id();
    // Reap the helper when it exits (it hands off to the root step and quits
    // before the restart). Unwaited, every run - failed ones included, which
    // do not restart the server - left a zombie until the server exited.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

#[cfg(not(unix))]
fn spawn(
    _script: PathBuf,
    _exe: &Path,
    _dir: &Path,
    _mode: Option<&str>,
    _automatic: bool,
) -> std::io::Result<u32> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "self-update is only supported on Linux",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn a_file_that_cannot_be_read_has_no_checksum() {
        let dir = std::env::temp_dir().join(format!("daygle-sha-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("model.bin");
        std::fs::write(&file, b"abc").unwrap();
        assert_eq!(
            file_sha256(&file).as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(file_sha256(&dir.join("missing.bin")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_version_marker_parses() {
        // Written by install.sh and update-apply.sh, one version per line.
        assert_eq!(parse_bundle_version("1.0.4\n").as_deref(), Some("1.0.4"));
        assert_eq!(parse_bundle_version("  2.3.0 ").as_deref(), Some("2.3.0"));
        assert_eq!(
            parse_bundle_version("1.0.4-rc1").as_deref(),
            Some("1.0.4-rc1")
        );
        // A stray, truncated or hostile marker is ignored, not displayed.
        assert!(parse_bundle_version("").is_none());
        assert!(parse_bundle_version("   ").is_none());
        assert!(parse_bundle_version("v1.0.4").is_none());
        assert!(parse_bundle_version("1.0.4\rn -rf /").is_none());
        assert!(parse_bundle_version(&"1".repeat(40)).is_none());
    }

    /// The model-file whitelist must stay in lockstep between the compiled
    /// list (used by /api/ai/model-status), the embedded apply script (which
    /// validates the bundle's manifest) and the release workflow that builds
    /// the bundle. A drift on any side would silently drop file updates.
    #[test]
    fn model_file_whitelist_matches_apply_script_and_release_workflow() {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let apply = std::fs::read_to_string(manifest_dir.join("src/update-apply.sh"))
            .expect("update-apply.sh readable");
        let workflow = std::fs::read_to_string(
            std::path::Path::new(&manifest_dir).join("../../.github/workflows/release.yml"),
        )
        .expect("release.yml readable");

        for name in MODEL_FILES {
            assert!(
                apply.contains(name),
                "update-apply.sh MODEL_WHITELIST must contain {name}"
            );
            assert!(
                workflow.contains(name),
                "release.yml models bundle must package {name}"
            );
        }
    }

    /// The installer-run update depends on a three-way handshake: update.sh
    /// stages a kind="install" request (its default MODE), update-apply.sh
    /// routes that kind to the installer-execution branch and sets the flag
    /// install.sh uses to skip config-affecting rewrites, and install.sh
    /// honours that flag. A drift on any side would either stage a request
    /// the apply step cannot route ("staged but never applied") or silently
    /// rewrite the operator's [api] listener on every GUI update.
    #[test]
    fn installer_request_handshake_matches_all_three_scripts() {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let update = std::fs::read_to_string(manifest_dir.join("src/update.sh"))
            .expect("update.sh readable");
        let apply = std::fs::read_to_string(manifest_dir.join("src/update-apply.sh"))
            .expect("update-apply.sh readable");
        let installer =
            std::fs::read_to_string(std::path::Path::new(&manifest_dir).join("../../install.sh"))
                .expect("install.sh readable");

        // update.sh: the default MODE is the installer kind, staged through
        // the same stage_and_trigger the models branch uses.
        assert!(
            update.contains("MODE=\"install\""),
            "update.sh default MODE must be the installer kind"
        );
        assert!(
            update.contains("--automatic"),
            "scheduled runs must be tagged"
        );
        assert!(
            update.contains("\"automatic\":%s"),
            "the staged manifest carries the run tag"
        );
        assert!(
            apply.contains("\"automatic\":%s"),
            "terminal state preserves the run tag"
        );
        assert!(
            apply.contains("automatic") && apply.contains("grep -q"),
            "the root apply step reads the run tag from the staged manifest"
        );
        assert!(
            update.contains("stage_and_trigger \"$STAGE_SRC\" \"$TARGET_VERSION\" \"$MODE\""),
            "update.sh must stage through stage_and_trigger with the request kind"
        );
        // update-apply.sh: the kind routes to the installer branch, and the
        // branch sets the guard flag so the run does not rewrite config.
        assert!(
            apply.contains("[ \"$KIND\" = \"install\" ]"),
            "update-apply.sh must route kind=install to the installer branch"
        );
        assert!(
            apply.contains("DAYGLE_DNS_GUI_UPDATE"),
            "update-apply.sh must set DAYGLE_DNS_GUI_UPDATE for installer runs"
        );
        // A root updater must refuse older installers that do not protect
        // paths writable by the service account.
        assert!(apply.contains("# DAYGLE_DNS_GUI_UPDATE_SAFE_V1"));
        assert!(installer
            .lines()
            .any(|line| line == "# DAYGLE_DNS_GUI_UPDATE_SAFE_V1"));
        // install.sh: the guard flag exists and skips the listener/accounts
        // section.
        assert!(
            installer.contains("DAYGLE_DNS_GUI_UPDATE"),
            "install.sh must honour DAYGLE_DNS_GUI_UPDATE for console-driven runs"
        );
    }

    #[test]
    fn state_roundtrips() {
        let st = UpdateState {
            phase: "building".to_string(),
            pid: 4242,
            started_at: "2026-09-07T00:00:00Z".to_string(),
            kind: UpdateKind::Install,
            message: "compiling...".to_string(),
            exit_code: 0,
            automatic: true,
        };
        let json = serde_json::to_string(&st).unwrap();
        let back: UpdateState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, st);
        assert!(back.is_running());
        assert!(!back.is_terminal());
    }

    #[test]
    fn missing_state_is_idle() {
        // read_state reads a fixed path; the default is the idle shape we need.
        let idle = UpdateState::default();
        assert!(idle.phase.is_empty());
        assert!(!idle.is_terminal() && !idle.is_running());
    }

    #[test]
    fn partial_state_json_is_tolerated() {
        let st: UpdateState = serde_json::from_str(r#"{"phase":"done","message":"ok"}"#).unwrap();
        assert_eq!(st.phase, "done");
        assert_eq!(st.message, "ok");
        assert_eq!(st.pid, 0);
        assert!(st.is_terminal());
    }

    /// The installed files count as current with the latest release when
    /// its manifest lists the same checksums, whatever release the bundle
    /// marker names; any differing file, or no fetched manifest, says
    /// nothing.
    #[test]
    fn models_current_with_matches_by_checksum() {
        let installed = vec![
            ModelFileInfo {
                file: "a.bin".to_string(),
                present: true,
                size: Some(1),
                sha256: Some("aa".to_string()),
            },
            ModelFileInfo {
                file: "b.json".to_string(),
                present: true,
                size: Some(1),
                sha256: Some("bb".to_string()),
            },
        ];
        let manifest = |b: &str| {
            vec![
                ("a.bin".to_string(), "aa".to_string()),
                ("b.json".to_string(), b.to_string()),
            ]
        };
        let set = |v: Option<ModelsManifest>| {
            *LATEST_MODELS_MANIFEST.lock().unwrap() = v;
        };

        set(None);
        assert_eq!(models_current_with(&installed), None);

        set(Some(("1.0.100".to_string(), manifest("bb"))));
        assert_eq!(models_current_with(&installed).as_deref(), Some("1.0.100"));

        set(Some(("1.0.101".to_string(), manifest("changed"))));
        assert_eq!(models_current_with(&installed), None);

        set(Some(("1.0.102".to_string(), Vec::new())));
        assert_eq!(models_current_with(&installed), None);

        set(None);
    }

    #[test]
    fn parse_models_manifest_keeps_only_whitelisted_checksums() {
        let body = r#"{
            "files": [
                {"name": "daygle-starter.bin", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
                {"name": "minilm-centroids.json", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"},
                {"name": "not-a-model.txt", "sha256": "ab"},
                {"name": "all-MiniLM-L6-v2-int8.onnx", "sha256": "not-hex"},
                {"name": "minilm-tokenizer.json"}
            ]
        }"#;
        let files = parse_models_manifest(body).expect("recognizable manifest");
        assert_eq!(files.len(), 2);
        assert!(files.contains(&("daygle-starter.bin".to_string(), "1".repeat(64)),));
        assert!(files.contains(&("minilm-centroids.json".to_string(), "2".repeat(64)),));
        assert!(files
            .iter()
            .all(|(_, sha)| sha.chars().all(|c| c.is_ascii_hexdigit())));
    }

    #[test]
    fn parse_models_manifest_rejects_garbage_and_empty() {
        assert!(parse_models_manifest("404: Not Found").is_none());
        assert!(parse_models_manifest("{}").is_none());
        assert!(parse_models_manifest(r#"{"files": []}"#).is_none());
        assert!(parse_models_manifest(r#"{"files": [{"name": "x"}]}"#).is_none());
    }

    #[test]
    fn models_bundle_differs_matches_installed_file_states() {
        let manifest = vec![
            ("a.bin".to_string(), "1111".to_string()),
            ("b.json".to_string(), "2222".to_string()),
        ];
        // All matching (same names, same checksums): no update needed.
        let same = vec![
            file_info("a.bin", true, Some("1111")),
            file_info("b.json", true, Some("2222")),
        ];
        assert!(!models_bundle_differs(&same, &manifest));
        // One checksum differs.
        let changed = vec![
            file_info("a.bin", true, Some("1111")),
            file_info("b.json", true, Some("9999")),
        ];
        assert!(models_bundle_differs(&changed, &manifest));
        // One manifest file is missing on disk.
        let missing = vec![file_info("a.bin", true, Some("1111"))];
        assert!(models_bundle_differs(&missing, &manifest));
        // Extra/unknown files on disk alone never trigger a run.
        let extra = vec![
            file_info("a.bin", true, Some("1111")),
            file_info("b.json", true, Some("2222")),
            file_info("leftover.bin", true, Some("dead")),
        ];
        assert!(!models_bundle_differs(&extra, &manifest));
    }

    #[test]
    fn models_update_is_due_for_every_newer_release() {
        let manifest = vec![("a.bin".to_string(), "1111".to_string())];
        let same = vec![file_info("a.bin", true, Some("1111"))];
        let changed = vec![file_info("a.bin", true, Some("9999"))];
        // Same files, same release recorded: nothing to do.
        assert!(!models_update_due(
            &same,
            Some("1.0.144"),
            "1.0.144",
            &manifest
        ));
        // Same files but an older release recorded: the run records the new
        // one (without a restart), so the AI page names the latest release.
        assert!(models_update_due(
            &same,
            Some("1.0.143"),
            "1.0.144",
            &manifest
        ));
        // No release recorded (installed before versions were tracked).
        assert!(models_update_due(&same, None, "1.0.144", &manifest));
        // Different files always install, whatever is recorded.
        assert!(models_update_due(
            &changed,
            Some("1.0.144"),
            "1.0.144",
            &manifest
        ));
        // A newer recorded release (e.g. a pre-release installed by hand) is
        // never replaced by an older one with the same files.
        assert!(!models_update_due(
            &same,
            Some("1.0.145"),
            "1.0.144",
            &manifest
        ));
    }

    #[test]
    fn only_a_newer_release_counts_as_an_update() {
        assert_eq!(updated_from(None, "1.2.0"), None);
        assert_eq!(updated_from(Some("1.2.0"), "1.2.0"), None);
        assert_eq!(updated_from(Some("1.3.0"), "1.2.0"), None);
        assert_eq!(updated_from(Some("1.1.9"), "1.2.0"), Some("1.1.9"));
    }

    /// Serves `/`, answering the first `failures` posts with an error, and
    /// returns its URL and the bodies it accepted.
    async fn webhook(
        failures: usize,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    ) {
        let accepted = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = accepted.clone();
        let posts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let (seen, posts) = (seen.clone(), posts.clone());
                async move {
                    if posts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < failures {
                        return axum::http::StatusCode::BAD_GATEWAY;
                    }
                    seen.lock().unwrap().push(body);
                    axum::http::StatusCode::OK
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, accepted)
    }

    #[tokio::test]
    async fn a_retry_skips_the_destination_that_already_has_the_alert() {
        let (url, accepted) = webhook(1).await;
        let settings = daygle_dns_core::config::AlertSettings {
            enabled: true,
            webhook_url: url,
            ..Default::default()
        };
        let alert = installed_alert("1.0.0", "1.1.0");
        let mut delivered = crate::alerts::Delivered::default();
        for (attempt, ok) in [(1, false), (2, true), (3, true)] {
            let result = crate::alerts::deliver_remaining(&settings, &alert, &mut delivered).await;
            assert_eq!(result.is_ok(), ok, "attempt {attempt}: {result:?}");
        }
        let accepted = accepted.lock().unwrap();
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0]["kind"], "update_installed");
        assert_eq!(accepted[0]["title"], "Daygle DNS was updated to 1.1.0");
    }

    #[tokio::test]
    async fn a_restart_between_retries_does_not_repeat_the_alert() {
        let (url, accepted) = webhook(0).await;
        // A port nothing listens on: the email fails every time.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let smtp_port = closed.local_addr().unwrap().port();
        drop(closed);
        let settings = daygle_dns_core::config::AlertSettings {
            enabled: true,
            webhook_url: url,
            smtp_server: "127.0.0.1".into(),
            smtp_port,
            smtp_security: "none".into(),
            email_from: "dns@example.com".into(),
            email_to: vec!["ops@example.com".into()],
            ..Default::default()
        };
        let store = daygle_dns_authoritative::store::ZoneStore::open(":memory:").unwrap();
        let alert = installed_alert("1.0.0", "1.1.0");
        for _start in 0..2 {
            // Each start knows only what the database kept.
            let mut delivered = installed_progress(&store, "1.1.0");
            let result =
                deliver_installed(&store, &settings, &alert, "1.1.0", &mut delivered).await;
            let error = result.unwrap_err();
            assert!(error.starts_with("email: "), "{error}");
        }
        assert_eq!(accepted.lock().unwrap().len(), 1);

        // Another release is reported to every destination again, and so is
        // this one after its report was settled.
        assert_eq!(installed_progress(&store, "1.2.0"), Default::default());
        store.put_named_setting(INSTALLED_PROGRESS, &()).unwrap();
        assert_eq!(installed_progress(&store, "1.1.0"), Default::default());
    }

    #[tokio::test]
    async fn starts_without_an_update_only_record_the_version() {
        for last in [None, Some("999.0.0"), Some(daygle_dns_core::VERSION)] {
            let store = daygle_dns_authoritative::store::ZoneStore::open(":memory:").unwrap();
            if let Some(last) = last {
                store.put_named_setting(LAST_VERSION, &last).unwrap();
            }
            report_installed_update(
                Default::default(),
                store.clone(),
                std::sync::Arc::new(daygle_dns_core::LogStore::new(16)),
                Default::default(),
            )
            .await;
            assert_eq!(
                store
                    .get_named_setting::<String>(LAST_VERSION)
                    .unwrap()
                    .as_deref(),
                Some(daygle_dns_core::VERSION)
            );
        }
    }

    #[test]
    fn auto_install_is_due_once_per_local_date_during_the_selected_hour() {
        let hour = 3;
        let today = "2026-10-30";
        let during_hour = daygle_dns_core::schedule::WeekTime {
            day: 4,
            minute: 3 * 60 + 17,
        };
        assert!(auto_install_due(during_hour, today, hour, None));
        assert!(!auto_install_due(during_hour, today, hour, Some(today)));
        assert!(auto_install_due(
            during_hour,
            today,
            hour,
            Some("2026-10-29")
        ));
        assert!(!auto_install_due(
            daygle_dns_core::schedule::WeekTime {
                day: 4,
                minute: 4 * 60,
            },
            today,
            hour,
            None,
        ));
    }

    #[test]
    fn auto_install_skips_prereleases_but_accepts_stable_build_metadata() {
        assert!(!is_stable_release("1.2.3-rc1"));
        assert!(!is_stable_release("1.2.3-beta.2+build"));
        assert!(is_stable_release("1.2.3"));
        assert!(is_stable_release("1.2.3+build.7"));
    }

    #[test]
    fn auto_models_tick_early_returns_do_not_start_runs() {
        // On this Windows host update_in_progress may be idle, but
        // models_dir/config_dir are missing, so the tick must never reach
        // start_models. The failure mode to guard against is a run attempt
        // whose state file gets primed, so assert no workspace state was
        // written by this call. Other tests write that same file, so hold
        // their lock or one of their writes can land between the two checks.
        let _guard = STATE_LOCK.lock().unwrap();
        if workspace_dir().join("state.json").exists() {
            let _ = std::fs::remove_file(workspace_dir().join("state.json"));
        }
        assert_eq!(
            auto_models_tick(),
            ModelsTick::Done,
            "no models dir: nothing to do"
        );
        assert!(!workspace_dir().join("state.json").exists());
    }

    fn file_info(name: &str, present: bool, sha: Option<&str>) -> ModelFileInfo {
        ModelFileInfo {
            file: name.to_string(),
            present,
            size: None,
            sha256: sha.map(|s| s.to_string()),
        }
    }

    #[test]
    fn error_and_done_are_terminal() {
        for phase in ["done", "error"] {
            let st = UpdateState {
                phase: phase.to_string(),
                ..Default::default()
            };
            assert!(st.is_terminal(), "{phase} should be terminal");
            assert!(!st.is_running(), "{phase} should not be running");
        }
    }

    /// These tests share the single `workspace_dir()/state.json`, so they
    /// must not run concurrently (cargo runs tests in parallel threads).
    #[test]
    fn root_apply_phases_count_as_running() {
        // Phases written by update-apply.sh: a rollback in progress must not
        // read as idle, or a new run could start mid-rollback.
        for phase in ["applying", "restarting", "rolling_back"] {
            let st = UpdateState {
                phase: phase.to_string(),
                ..Default::default()
            };
            assert!(st.is_running(), "{phase} should be running");
        }
    }

    static STATE_LOCK: Mutex<()> = Mutex::new(());

    /// Ollama work waits while an update is being started, so it sees that one
    /// is running. (Only the Ollama side is called: it has nothing to launch
    /// where the update service is not installed, and the state says an update
    /// is running where it is.)
    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "only Linux installs update themselves"
    )]
    fn ollama_work_waits_for_an_update_being_started() {
        let _guard = STATE_LOCK.lock().unwrap();
        let dir = workspace_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let updating = LAUNCH.lock().unwrap();
        let running = UpdateState {
            phase: "preparing".to_string(),
            started_at: now_rfc3339(),
            ..Default::default()
        };
        write_state_atomic(&dir.join("state.json"), &running).unwrap();
        assert!(update_in_progress());
        let (done, result) = std::sync::mpsc::channel();
        let ollama = std::thread::spawn(move || {
            let _ = done.send(start_ollama("update", Some(Path::new("/etc/daygle-dns"))));
        });
        let early = result.recv_timeout(std::time::Duration::from_millis(300));
        drop(updating);
        ollama.join().unwrap();
        let _ = std::fs::remove_file(dir.join("state.json"));
        assert!(early.is_err(), "it did not wait");
        assert!(result.recv().unwrap().is_err());
    }

    #[test]
    fn clear_state_removes_terminal_snapshot() {
        let _guard = STATE_LOCK.lock().unwrap();
        let dir = workspace_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let st = UpdateState {
            phase: "error".to_string(),
            message: "boom".to_string(),
            ..Default::default()
        };
        write_state_atomic(&dir.join("state.json"), &st).unwrap();
        // A terminal snapshot is never "in progress", so clearing succeeds
        // regardless of which processes are alive.
        clear_state_for(read_state_with(|_| false))
            .expect("clear_state succeeds for a terminal snapshot");
        assert!(!dir.join("state.json").exists());
        // Clearing again (nothing recorded) is still a success.
        clear_state_for(read_state_with(|_| false))
            .expect("clear_state on a missing state file is a no-op");
    }

    #[test]
    fn clear_state_refuses_while_run_in_progress() {
        let _guard = STATE_LOCK.lock().unwrap();
        let dir = workspace_dir();
        std::fs::create_dir_all(&dir).unwrap();
        // A live updater helper keeps the run-shaped state in progress, so
        // clearing must be refused with AlreadyRunning. The test binary's own
        // pid does not look like an updater helper (see pid_alive), so the
        // read seam fakes a live helper process.
        let st = UpdateState {
            phase: "building".to_string(),
            pid: std::process::id() as i64,
            ..Default::default()
        };
        write_state_atomic(&dir.join("state.json"), &st).unwrap();
        let state = read_state_with(|_| true);
        assert!(state.is_running(), "a live helper keeps the state running");
        assert!(matches!(
            clear_state_for(state),
            Err(StartError::AlreadyRunning)
        ));
        // Clean up so the fake running state cannot leak elsewhere.
        let _ = std::fs::remove_file(dir.join("state.json"));
    }

    #[test]
    fn run_shaped_state_with_dead_pid_normalizes_to_error() {
        // A run-shaped snapshot whose helper is provably gone must read back
        // as terminal `error` so a new update can start (self-healing).
        let st = UpdateState {
            phase: "building".to_string(),
            pid: 424_242,
            ..Default::default()
        };
        let normalized = normalize_stale(st, None, |_| false);
        assert_eq!(normalized.phase, "error");
        assert!(normalized.is_terminal());
    }

    #[test]
    fn run_shaped_state_with_live_pid_stays_running() {
        let st = UpdateState {
            phase: "building".to_string(),
            pid: 424_242,
            ..Default::default()
        };
        let normalized = normalize_stale(st, None, |_| true);
        assert_eq!(normalized.phase, "building");
        assert!(normalized.is_running());
    }

    #[test]
    fn pidless_state_within_grace_period_stays_running() {
        let st = UpdateState {
            phase: "installing".to_string(),
            pid: 0,
            ..Default::default()
        };
        // Younger than START_GRACE_SECS: still running (normal helper start,
        // before it records its own pid).
        let normalized = normalize_stale(st, Some(std::time::Duration::from_secs(1)), |_| false);
        assert_eq!(normalized.phase, "installing");
    }

    #[test]
    fn stale_pidless_state_normalizes_to_error() {
        let st = UpdateState {
            phase: "installing".to_string(),
            pid: 0,
            ..Default::default()
        };
        let normalized = normalize_stale(
            st,
            Some(std::time::Duration::from_secs(START_GRACE_SECS + 60)),
            |_| false,
        );
        assert_eq!(normalized.phase, "error");
    }

    #[test]
    fn terminal_state_is_never_normalized() {
        let st = UpdateState {
            phase: "done".to_string(),
            pid: 424_242, // even with a "dead" pid
            ..Default::default()
        };
        let normalized = normalize_stale(st, None, |_| false);
        assert_eq!(normalized.phase, "done");
    }

    #[test]
    fn cfg_off_target_is_never_updateable() {
        // This box is Windows: self-update must be refused outright.
        #[cfg(target_os = "windows")]
        assert!(!can_update(Some(Path::new("/etc/daygle-dns"))));
        #[cfg(not(target_os = "windows"))]
        {
            // Harmless on Linux CI: no install evidence on CI hosts.
            assert!(!can_update(None));
        }
    }

    #[test]
    fn unmet_conditions_are_listed_for_the_console() {
        // Whatever the platform, a host that cannot update reports at least one
        // actionable gate, and engineers can read them off the /api/update
        // response without tracing the boolean.
        if !can_update(None) {
            let missing = gates(None);
            assert!(!missing.is_empty());
            assert!(missing.iter().all(|g| !g.is_empty() && g.contains(' ')));
        }
    }

    #[test]
    fn release_readiness_requires_complete_stable_assets() {
        use serde_json::json;
        let assets: Vec<_> = REQUIRED_ASSETS
            .iter()
            .chain(MODEL_FILES)
            .map(|name| json!({"name": name, "state": "uploaded", "size": 1}))
            .collect();
        let old = json!({"tag_name":"v1.0.132","draft":false,"prerelease":false,"assets":assets});
        let mut new = old.clone();
        new["tag_name"] = json!("v1.0.133");
        let selected = |r: &serde_json::Value| ready_release(&json!([r, old])).unwrap();
        assert_eq!(selected(&new), "1.0.132");
        new["assets"].as_array_mut().unwrap().push(json!({
            "name": "release-ready.sha256", "state": "uploaded", "size": 128
        }));
        assert_eq!(selected(&new), "1.0.133");
        for field in ["draft", "prerelease"] {
            let mut hidden = new.clone();
            hidden[field] = json!(true);
            assert_eq!(selected(&hidden), "1.0.132");
        }
        new["assets"][0]["state"] = json!("starter");
        assert_eq!(selected(&new), "1.0.132");
        new["assets"][0]["state"] = json!("uploaded");
        new["assets"][0]["size"] = json!(0);
        assert_eq!(ready_release(&json!([new])), None);
        assert_eq!(ready_release(&json!({"message":"rate limited"})), None);
    }

    #[test]
    fn version_comparison_covers_semver_shapes() {
        assert!(version_lt("1.0.1", "1.0.2"));
        assert!(!version_lt("1.0.2", "1.0.2"));
        assert!(!version_lt("1.0.2", "1.0.1"));
        assert!(version_lt("1.0", "1.0.1")); // missing segment reads as 0
        assert!(version_lt("v0.9", "1.0")); // v-prefix tolerated
        assert!(!version_lt("1.0.2-rc1", "1.0.2")); // prerelease suffix ignored
        assert!(version_lt("2", "10")); // numeric, not lexicographic
        assert!(!version_lt("1.0.3+abc", "1.0.3")); // build metadata ignored
        assert!(version_lt("1.0.2+abc", "1.0.3"));
    }

    #[test]
    fn operation_kind_survives_message_changes_and_accepts_legacy_state() {
        let state = parse_state(br#"{"kind":"ollama","message":"Checking service"}"#);
        assert_eq!(state.kind, UpdateKind::Ollama);
        assert_eq!(serde_json::to_value(state).unwrap()["kind"], "ollama");
        let legacy = parse_state(br#"{"phase":"applying","message":"Installing Ollama"}"#);
        assert_eq!(legacy.kind, UpdateKind::Unknown);
        assert!(legacy.is_running());
        let future = parse_state(br#"{"kind":"future","phase":"done"}"#);
        assert_eq!(future.kind, UpdateKind::Unknown);
        assert_eq!(future.phase, "done");
    }

    #[test]
    fn states_with_colour_codes_and_broken_characters_still_parse() {
        // What update-apply.sh wrote while install.sh's coloured log line
        // was the latest output, cut in the middle of a "─".
        let mut bytes = b"{\"phase\":\"applying\",\"pid\":7,\"started_at\":\"t\",\"message\":\"installer: \x1b[1;32m[daygle-dns-install]\x1b[0m Building \xe2\x94\",\"exit_code\":0}\n".to_vec();
        let st = parse_state(&bytes);
        assert_eq!(st.phase, "applying");
        assert!(!st.automatic);
        assert!(st.is_running());
        assert!(
            st.message
                .starts_with("installer: [daygle-dns-install] Building"),
            "{}",
            st.message
        );
        // A clean file parses as before; garbage still reads as idle.
        bytes =
            br#"{"phase":"building","pid":3,"started_at":"","message":"m","exit_code":0}"#.to_vec();
        assert_eq!(parse_state(&bytes).phase, "building");
        assert_eq!(parse_state(b"not json").phase, "");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn model_rollback_replaces_symlinks_and_removes_new_files() {
        use std::os::unix::fs::symlink;
        let dir =
            std::env::temp_dir().join(format!("daygle-model-rollback-{}", std::process::id()));
        let models = dir.join("models");
        let private = dir.join("private");
        std::fs::create_dir_all(&models).unwrap();
        std::fs::create_dir_all(private.join("model-backup")).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, "untouched").unwrap();
        symlink(&target, models.join("old.bin")).unwrap();
        std::fs::write(models.join("new.bin"), "new model").unwrap();
        std::fs::write(private.join("model-backup/old.bin"), "old model").unwrap();

        let script = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/update-apply.sh"),
        )
        .unwrap();
        let extract = |start: &str, end: &str| {
            let begin = script.find(start).unwrap();
            let finish = begin + script[begin..].find(end).unwrap();
            &script[begin..finish]
        };
        let user = std::process::Command::new("id")
            .arg("-un")
            .output()
            .unwrap();
        let program = format!(
            "set -eu\nSERVICE_USER=$1\nMODELS_DIR=$2\nPRIV=$3\nVALID='old.bin new.bin'\n{}\n{}\n{}\nrestore_models\n",
            extract("as_service() {", "\n# Publish through"),
            extract("model_write() {", "\n# ---- models-only update"),
            extract("file_sha() {", "\n\n# Nothing pending"),
        );
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(program)
            .arg("sh")
            .arg(String::from_utf8(user.stdout).unwrap().trim())
            .arg(&models)
            .arg(&private)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
        assert_eq!(
            std::fs::read_to_string(models.join("old.bin")).unwrap(),
            "old model"
        );
        assert!(!models.join("new.bin").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gui_installer_leaves_service_owned_configuration_untouched() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir =
            std::env::temp_dir().join(format!("daygle-installer-symlinks-{}", std::process::id()));
        let config = dir.join("config");
        let target = dir.join("target");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&target, config.join("zones")).unwrap();
        let blocklist_target = dir.join("blocklist-target");
        symlink(&blocklist_target, config.join("blocklist.txt")).unwrap();

        let installer = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install.sh"),
        )
        .unwrap();
        let start = installer
            .find("# An existing service owns these directories")
            .unwrap();
        let end = installer.find("# ---- systemd unit").unwrap();
        let program = format!(
            "set -eu\nDAYGLE_DNS_GUI_UPDATE=1\nCONFIG_DIR=$1\nDATA_DIR=$2\nlog() {{ :; }}\n{}",
            &installer[start..end],
        );
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(program)
            .arg("sh")
            .arg(&config)
            .arg(dir.join("data"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(!blocklist_target.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn helper_scripts_write_valid_json_for_coloured_log_lines() {
        // Run each script's json_escape on a coloured install.sh log line
        // with a box-drawing character, and parse what state() would write.
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        // Like the updater itself, the program is written to a file and run
        // from there. Handing the whole script to `sh -c` instead round-trips
        // it through the Windows argument encoding, which mangles the
        // backslash runs in the sed expressions ("unknown option to `s'") and
        // leaves json_escape with nothing to emit.
        let program_path =
            std::env::temp_dir().join(format!("daygle-json-escape-{}.sh", std::process::id()));
        for script in ["src/update.sh", "src/update-apply.sh"] {
            let text = std::fs::read_to_string(manifest_dir.join(script)).unwrap();
            let start = text.find("json_escape() {").expect("json_escape");
            let end = start + text[start..].find("\n}\n").expect("end of json_escape") + 3;
            let program = format!(
                "{}\nprintf '{{\"phase\":\"applying\",\"pid\":1,\"started_at\":\"\",\"message\":\"%s\",\"exit_code\":0}}' \"$(json_escape \"$(printf '\\033[1;32m[x]\\033[0m \\342\\224\\200 building')\")\"",
                &text[start..end]
            );
            std::fs::write(&program_path, &program).unwrap();
            let out = std::process::Command::new("sh")
                .arg(&program_path)
                .output()
                .expect("sh runs");
            let _ = std::fs::remove_file(&program_path);
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let json = String::from_utf8(out.stdout).expect("ASCII output");
            let st: UpdateState = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("{script}: {e}: {json} (sh stderr: {stderr})"));
            assert_eq!(st.message, "[x]  building", "{script}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn tools_are_found_on_path_only_when_executable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("daygle-on-path-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("fetcher");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        let path =
            std::env::join_paths(["/nonexistent-daygle-dir".as_ref(), dir.as_path()]).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!on_path("fetcher", Some(&path)), "not executable");
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(on_path("fetcher", Some(&path)));
        assert!(!on_path("missing", Some(&path)));
        assert!(!on_path("fetcher", None));
        for name in ["sh", "git", "wget"] {
            std::fs::copy(&tool, dir.join(name)).unwrap();
        }
        assert!(!tools_present(Some(&path)));
        std::fs::copy(&tool, dir.join("curl")).unwrap();
        assert!(tools_present(Some(&path)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_running_states_are_normalized_to_error() {
        let running = |pid: i64| UpdateState {
            phase: "building".to_string(),
            pid,
            started_at: "2026-09-07T00:00:00Z".to_string(),
            kind: UpdateKind::Install,
            message: "compiling...".to_string(),
            exit_code: 0,
            automatic: true,
        };

        // A run-shaped state whose helper is dead becomes a terminal error.
        let dead = normalize_stale(running(4242), None, |_| false);
        assert_eq!(dead.phase, "error");
        assert!(
            dead.automatic,
            "automatic-run identity survives stale normalization"
        );
        assert!(dead.is_terminal());
        assert!(!dead.is_running());

        // A live helper is reported unchanged.
        let live = normalize_stale(running(7), None, |_| true);
        assert_eq!(live.phase, "building");
        assert!(live.is_running());

        // A primed (pid 0) state inside the start grace period still counts
        // as running; past it, it is stale.
        let primed = UpdateState {
            phase: "preparing".to_string(),
            pid: 0,
            ..Default::default()
        };
        let fresh = normalize_stale(
            primed.clone(),
            Some(std::time::Duration::from_secs(5)),
            |_| false,
        );
        assert_eq!(fresh.phase, "preparing");
        let expired = normalize_stale(
            primed,
            Some(std::time::Duration::from_secs(START_GRACE_SECS + 60)),
            |_| false,
        );
        assert_eq!(expired.phase, "error");

        // Terminal states are never rewritten, whatever their age.
        let done = normalize_stale(
            UpdateState {
                phase: "done".to_string(),
                ..Default::default()
            },
            Some(std::time::Duration::from_secs(999_999)),
            |_| false,
        );
        assert_eq!(done.phase, "done");
    }
}
