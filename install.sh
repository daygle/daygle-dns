#!/usr/bin/env sh
# DAYGLE_DNS_GUI_UPDATE_SAFE_V1
# DAYGLE_DNS_SIGNED_SOURCE_V1
# Daygle DNS - one-line installer.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/daygle/daygle-dns/main/install.sh | sudo sh
#
# The script installs the `daygle-dns` binary to /usr/local/bin, a
# configuration file and a systemd unit (systemd-based Linux only). Missing
# prerequisites (Rust, a C compiler, git, a downloader such as curl) are
# installed automatically when possible via rustup and the detected package
# manager; DNS test tools (dig) are installed as a convenience. Set
# DAYGLE_DNS_NO_DEPS=1 to skip the automatic installs and get manual
# instructions instead.
#
# DAYGLE_DNS_GUI_UPDATE=1 marks an update run driven by the installed
# console (its updater stages this script and the root apply service
# executes it): everything still runs, but configuration-affecting rewrites
# - the [api] listen rebind, generated console accounts, firewall rule
# changes and freeing port 53 from systemd-resolved - are skipped, because
# the deployment's own config is authoritative on a host that is merely
# being updated.
#
# DAYGLE_DNS_KEEP_RESOLVED=1 leaves the systemd-resolved stub listener on
# (by default it is turned off so the server can bind port 53).
#
# DAYGLE_DNS_KEEP_RESOLV_CONF=1 only warns when /etc/resolv.conf names no DNS
# server (by default the installer fills it in, installing resolvconf on
# ifupdown hosts; see check_host_resolver).
#
# DAYGLE_DNS_ONNX=0 builds without the MiniLM/ONNX AI verifier, =1 with it.
# By default it is left out on x86 CPUs without AVX2, which its prebuilt
# ONNX Runtime needs (the binary would stop with "Illegal instruction").

set -eu

# A GUI-driven update runs this script from a systemd oneshot, whose
# environment has no HOME (and a PATH without ~/.cargo/bin). Fall back to the
# invoking user's passwd home so rustup/cargo resolve the same toolchain a
# hand-run install would, instead of tripping `set -u` or reinstalling Rust.
if [ -z "${HOME:-}" ]; then
    HOME="$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6 || true)"
    [ -n "$HOME" ] || HOME="/root"
    export HOME
fi
if [ -d "$HOME/.cargo/bin" ]; then
    case ":$PATH:" in
        *":$HOME/.cargo/bin:"*) ;;
        *) PATH="$HOME/.cargo/bin:$PATH"; export PATH ;;
    esac
fi

PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="${CONFIG_DIR:-/etc/daygle-dns}"
DATA_DIR="${DATA_DIR:-/var/lib/daygle-dns}"
SERVICE_USER="${SERVICE_USER:-daygle-dns}"
CONFIG_FILE="$CONFIG_DIR/daygle-dns.toml"
SERVICE_FILE="/etc/systemd/system/daygle-dns.service"
PRIV_LIB_DIR="${PRIV_LIB_DIR:-$PREFIX/lib/daygle-dns}"
APPLY_HELPER="$PRIV_LIB_DIR/update-apply.sh"
OLLAMA_HELPER="$PRIV_LIB_DIR/ollama-setup.sh"
HA_HELPER="$PRIV_LIB_DIR/ha-apply.sh"
HA_NOTIFY="$PRIV_LIB_DIR/ha-notify.sh"
# DAYGLE_DNS_AI=0 keeps the AI scanner off (the bundled starter model is
# still copied to the config dir; the [ai] section is simply not enabled).
# DAYGLE_DNS_OLLAMA=1 also installs (or updates) a local Ollama server for
# the AI's language-model reader, kept on 127.0.0.1 at low priority, and
# downloads DAYGLE_DNS_OLLAMA_MODEL (default qwen2.5:1.5b); =0 removes it.
# It needs about 3.5 GB of memory in total (DAYGLE_DNS_OLLAMA_FORCE=1 skips
# the check). It can also be installed later from the console (AI >
# Language Model) or by re-running this installer with the flag.

# Detect the installation mode before changing anything. A config file is the
# strongest signal, while the binary/unit checks also catch interrupted or
# partially completed installations that should be repaired as upgrades.
INSTALL_MODE="install"
if [ -f "$CONFIG_FILE" ] || [ -x "$PREFIX/bin/daygle-dns" ] || [ -f "$SERVICE_FILE" ]; then
    INSTALL_MODE="upgrade"
fi

log() { printf '\033[1;32m[daygle-dns-install]\033[0m %s\n' "$1"; }

# These paths and the account name are baked into root-run helper scripts
# (inside shell strings) and a sed command: plain characters only.
for value in "$PREFIX" "$CONFIG_DIR" "$DATA_DIR" "$SERVICE_USER"; do
    case "$value" in
        '' | *[!A-Za-z0-9/._+-]*)
            printf 'error: %s is not a plain path or name (letters, digits, / . _ + - only).\n' "$value" >&2
            exit 1
            ;;
    esac
done

# The admin username is written into a TOML string: refuse one that could
# end it (a quote, a backslash, a control character) before anything runs.
if [ -n "${DAYGLE_DNS_ADMIN_USER:-}" ]; then
    case "$DAYGLE_DNS_ADMIN_USER" in
        *[\"\\]* | *[[:space:]]* | *[[:cntrl:]]*)
            printf '%s\n' 'error: DAYGLE_DNS_ADMIN_USER must have no spaces, quotes, backslashes or control characters.' >&2
            exit 1
            ;;
    esac
    if [ "${#DAYGLE_DNS_ADMIN_USER}" -gt 64 ]; then
        printf '%s\n' 'error: DAYGLE_DNS_ADMIN_USER must be 1-64 characters.' >&2
        exit 1
    fi
fi

have_cmd() { command -v "$1" >/dev/null 2>&1; }

# The binary, unit files and /etc paths all need root: check now rather than
# failing with "Permission denied" after a several-minute build.
if [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' \
        'error: the installer must run as root. Re-run it with sudo:' \
        '' \
        '    curl -fsSL https://raw.githubusercontent.com/daygle/daygle-dns/main/install.sh | sudo sh' >&2
    exit 1
fi

# HTTPS only (redirects included), with timeouts, so a stalled or
# downgraded connection cannot hang or feed the install.
download_url() {
    if have_cmd curl; then
        curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 \
            --connect-timeout 15 --max-time 120 "$1"
    elif have_cmd wget; then
        wget --https-only --secure-protocol=TLSv1_2 --timeout=30 --tries=3 -qO- "$1"
    else
        return 1
    fi
}

# A value made safe for the right-hand side of a sed `s|...|...|`: the
# delimiter, `&` and backslashes are literal.
sed_escape() { printf '%s' "$1" | sed 's/[\\|&]/\\&/g'; }

need_cargo() { ! have_cmd cargo; }
need_git() { ! have_cmd git; }
need_downloader() { ! { have_cmd curl || have_cmd wget; }; }
need_dig() { ! have_cmd dig; }
need_cc() {
    ! { have_cmd cc || have_cmd gcc || have_cmd clang; }
}

has_configured_api_users() {
    [ -f "$CONFIG_FILE" ] && grep -q '^[[:space:]]*\[\[api\.users\]\]' "$CONFIG_FILE"
}

api_listen_address() {
    awk '
        /^\[api\][[:space:]]*$/ { in_api = 1; next }
        /^\[/ { in_api = 0 }
        in_api && $1 == "listen" {
            gsub(/["\r]/, "", $3)
            print $3
            exit
        }
    ' "$CONFIG_FILE" 2>/dev/null || true
}

first_api_username() {
    awk '
        /^\[\[api\.users\]\][[:space:]]*$/ { in_user = 1; next }
        /^\[/ { in_user = 0 }
        in_user && $1 == "username" {
            gsub(/["\r]/, "", $3)
            print $3
            exit
        }
    ' "$CONFIG_FILE" 2>/dev/null || true
}

has_ai_section() {
    [ -f "$CONFIG_FILE" ] && grep -q '^[[:space:]]*\[ai\][[:space:]]*$' "$CONFIG_FILE"
}

# Run a short-lived maintenance command as the service user (its SQLite
# database files are owned by it). The installer itself normally runs as
# root; being already the service user also works.
run_as_service() {
    if [ "$(id -u)" -eq 0 ]; then
        if have_cmd sudo; then
            sudo -H -u "$SERVICE_USER" -- "$@" || return 1
        elif have_cmd runuser; then
            runuser -u "$SERVICE_USER" -- "$@" || return 1
        else
            return 1
        fi
    elif [ "$(id -un)" = "$SERVICE_USER" ]; then
        "$@" || return 1
    else
        return 1
    fi
}

run_as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@" || return 1
    elif have_cmd sudo; then
        sudo "$@" || return 1
    else
        return 1
    fi
}

install_system_toolchain() {
    # C compiler, git, and curl via the platform package manager.
    if have_cmd apt-get; then
        run_as_root apt-get update || return 1
        run_as_root apt-get install -y --no-install-recommends build-essential git curl sudo jq || return 1
    elif have_cmd dnf; then
        run_as_root dnf -y group install "Development Tools" || return 1
        run_as_root dnf -y install git curl sudo jq || return 1
    elif have_cmd yum; then
        run_as_root yum -y groupinstall "Development Tools" || return 1
        run_as_root yum -y install git curl sudo jq || return 1
    elif have_cmd apk; then
        run_as_root apk add --no-cache build-base git curl sudo jq || return 1
    elif have_cmd pacman; then
        run_as_root pacman -S --needed --noconfirm base-devel git curl sudo jq || return 1
    elif have_cmd zypper; then
        run_as_root zypper -n install -t pattern devel_basis || return 1
        run_as_root zypper -n install git curl sudo jq || return 1
    elif [ "$(uname -s)" = "Darwin" ]; then
        # Xcode Command Line Tools provide a C compiler (and git); curl ships with macOS.
        xcode-select --install >/dev/null 2>&1 || true
    else
        return 1
    fi
}

install_dns_tools() {
    # Optional: dig for query testing. Best-effort - never fatal.
    if have_cmd dig; then
        return 0
    fi
    log "Installing DNS test tools (dig)..."
    if have_cmd apt-get; then
        run_as_root apt-get install -y --no-install-recommends dnsutils || true
    elif have_cmd dnf || have_cmd yum; then
        run_as_root dnf -y install bind-utils || run_as_root yum -y install bind-utils || true
    elif have_cmd apk; then
        run_as_root apk add --no-cache bind-tools || true
    elif have_cmd pacman; then
        run_as_root pacman -S --needed --noconfirm bind || true
    elif have_cmd zypper; then
        run_as_root zypper -n install bind-utils || true
    fi
    if have_cmd dig; then
        log "Installed dig (DNS test tool)."
    else
        log "dig not installed; DNS test tools are optional (dnsutils/bind-utils)."
    fi
}

install_rust() {
    log "Installing Rust via rustup (minimal profile)..."
    if have_cmd curl; then
        curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal || return 1
    elif have_cmd wget; then
        wget --https-only -qO- https://sh.rustup.rs | sh -s -- -y --profile minimal || return 1
    else
        return 1
    fi
    export PATH="$HOME/.cargo/bin:$PATH"
}

# Provision the root-owned apply step and the systemd units that perform the
# privileged half of an in-place update. The web console's updater (running as
# the unprivileged service account) only downloads, verifies and stages a
# release into $DATA_DIR/updates/staging, then drops a `request` marker into
# $DATA_DIR/updates. The daygle-dns-update.path watcher notices the marker and
# starts daygle-dns-update.service - a short root oneshot that swaps the
# binary, restarts the unit, health-checks and rolls back on failure. No sudo,
# no setuid, no CapabilityBoundingSet gymnastics: the privileged step is its
# own root systemd unit, so the service account never gains any other rights.
install_update_service() {
    run_as_root install -d "$PRIV_LIB_DIR" || return 1
    if [ "${DAYGLE_DNS_GUI_UPDATE:-}" = "1" ]; then
        # DATA_DIR is writable by the service; it can replace any child with
        # a symlink at any time. Operate there only with its own privileges.
        run_as_service mkdir -p "$DATA_DIR/updates/staging" || return 1
        run_as_service chmod 0770 "$DATA_DIR/updates" "$DATA_DIR/updates/staging" || return 1
    else
        run_as_root install -d "$DATA_DIR/updates" "$DATA_DIR/updates/staging" || return 1
        run_as_root chown "$SERVICE_USER":"$SERVICE_USER" "$DATA_DIR/updates" "$DATA_DIR/updates/staging" || return 1
        run_as_root chmod 0770 "$DATA_DIR/updates" "$DATA_DIR/updates/staging" || return 1
    fi
    # Install the apply step from the checkout (single source of truth) and
    # bake in the concrete binary/updates paths.
    run_as_root install -m 0700 "$SRC_DIR/crates/daygle-dns-api/src/update-apply.sh" "$APPLY_HELPER" || return 1
    run_as_root chown root:root "$APPLY_HELPER" || return 1
    run_as_root sed -i "s|__DAYGLE_DNS_EXE__|$(sed_escape "$PREFIX/bin/daygle-dns")|; s|__DAYGLE_DNS_UPDATES_DIR__|$(sed_escape "$DATA_DIR/updates")|; s|__DAYGLE_DNS_MODELS_DIR__|$(sed_escape "$CONFIG_DIR/models")|; s|__DAYGLE_DNS_USER__|$(sed_escape "$SERVICE_USER")|" "$APPLY_HELPER" || return 1
    # The Ollama setup helper the apply step runs when the console asks to
    # install, update or remove a local Ollama (root-owned, never taken from
    # a service-writable path).
    run_as_root install -m 0700 "$SRC_DIR/crates/daygle-dns-api/src/ollama-setup.sh" "$OLLAMA_HELPER" || return 1
    run_as_root chown root:root "$OLLAMA_HELPER" || return 1
    run_as_root tee /etc/systemd/system/daygle-dns-update.service > /dev/null <<EOF
[Unit]
Description=Daygle DNS update apply step (root oneshot)

[Service]
Type=oneshot
# A GUI-driven update rebuilds from source inside this oneshot and can
# legitimately run for several minutes on a small host; never time it out.
TimeoutStartSec=0
ExecStart=$APPLY_HELPER
EOF
    run_as_root tee /etc/systemd/system/daygle-dns-update.path > /dev/null <<EOF
[Unit]
Description=Daygle DNS update request watcher

[Path]
PathChanged=$DATA_DIR/updates
Unit=daygle-dns-update.service

[Install]
WantedBy=multi-user.target
EOF
    run_as_root systemctl daemon-reload || return 1
    run_as_root systemctl enable --quiet --now daygle-dns-update.path || return 1
    # Remove the sudo-based privilege plumbing provisioned by older installer
    # runs (it is obsolete and can no longer be exercised by the updater).
    run_as_root rm -f /etc/sudoers.d/"$SERVICE_USER" "$PRIV_LIB_DIR/update-priv.sh"
}

# Provision the root half of High Availability: the console (running as the
# service account) writes keepalived settings as a `request` into
# $DATA_DIR/ha, daygle-dns-ha.path notices it and daygle-dns-ha.service runs
# ha-apply.sh as root. That helper validates every field, renders
# /etc/keepalived/keepalived.conf itself, installs keepalived when asked and
# reloads it. ha-notify.sh records VRRP state changes for the console. As
# with updates, the service account gets no sudo, setuid or capabilities.
install_ha_service() {
    run_as_root install -d "$PRIV_LIB_DIR" || return 1
    if [ "${DAYGLE_DNS_GUI_UPDATE:-}" = "1" ]; then
        run_as_service mkdir -p "$DATA_DIR/ha" || return 1
        run_as_service chmod 0750 "$DATA_DIR/ha" || return 1
    else
        run_as_root install -d "$DATA_DIR/ha" || return 1
        run_as_root chown "$SERVICE_USER":"$SERVICE_USER" "$DATA_DIR/ha" || return 1
        run_as_root chmod 0750 "$DATA_DIR/ha" || return 1
    fi
    run_as_root install -m 0700 "$SRC_DIR/crates/daygle-dns-api/src/ha-apply.sh" "$HA_HELPER" || return 1
    run_as_root chown root:root "$HA_HELPER" || return 1
    run_as_root sed -i "s|__DAYGLE_DNS_EXE__|$(sed_escape "$PREFIX/bin/daygle-dns")|; s|__DAYGLE_DNS_CONFIG__|$(sed_escape "$CONFIG_FILE")|; s|__DAYGLE_DNS_HA_DIR__|$(sed_escape "$DATA_DIR/ha")|; s|__DAYGLE_DNS_NOTIFY__|$(sed_escape "$HA_NOTIFY")|; s|__DAYGLE_DNS_USER__|$(sed_escape "$SERVICE_USER")|" "$HA_HELPER" || return 1
    # keepalived runs the notify script as the service account and refuses
    # it unless root owns it and nobody else can write it.
    run_as_root install -m 0755 "$SRC_DIR/crates/daygle-dns-api/src/ha-notify.sh" "$HA_NOTIFY" || return 1
    run_as_root chown root:root "$HA_NOTIFY" || return 1
    run_as_root sed -i "s|__DAYGLE_DNS_HA_DIR__|$(sed_escape "$DATA_DIR/ha")|" "$HA_NOTIFY" || return 1
    run_as_root tee /etc/systemd/system/daygle-dns-ha.service > /dev/null <<EOF
[Unit]
Description=Daygle DNS high availability apply step (root oneshot)

[Service]
Type=oneshot
# Installing keepalived from the package manager can take a while.
TimeoutStartSec=600
ExecStart=$HA_HELPER
EOF
    run_as_root tee /etc/systemd/system/daygle-dns-ha.path > /dev/null <<EOF
[Unit]
Description=Daygle DNS high availability request watcher

[Path]
PathChanged=$DATA_DIR/ha
Unit=daygle-dns-ha.service

[Install]
WantedBy=multi-user.target
EOF
    run_as_root systemctl daemon-reload || return 1
    run_as_root systemctl enable --quiet --now daygle-dns-ha.path || return 1
}

# Networks the installer opens the firewall to: the same private ranges the
# server's "Private Networks Only" recursion access trusts (PRIVATE_NETWORKS
# in config.rs, loopback aside): RFC 1918, CGNAT 100.64.0.0/10 (also used by
# Tailscale), link-local, and IPv6 unique local and link-local addresses.
LAN_NETS_V4="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16"
LAN_NETS_V6="fc00::/7 fe80::/10"

open_lan_firewall() {
    # Best-effort: open LAN-scoped rules where possible, warn otherwise.
    # Prints a warning when a firewall is active that we cannot configure.
    # Port 853 is DNS over TLS (TCP) and DNS over QUIC (UDP).
    if command -v ufw >/dev/null 2>&1; then
        if ufw status 2>/dev/null | grep -qi '^Status: active'; then
            log "Opening ports 53, 853, and 5380 for private LAN ranges (IPv4 and IPv6) in ufw..."
            for net in $LAN_NETS_V4 $LAN_NETS_V6; do
                ufw allow from "$net" to any port 5380 proto tcp >/dev/null 2>&1 || true
                ufw allow from "$net" to any port 53 >/dev/null 2>&1 || true
                ufw allow from "$net" to any port 853 >/dev/null 2>&1 || true
            done
            return 0
        fi
        return 0
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        log "Opening ports 53, 853, and 5380 for private LAN ranges (IPv4 and IPv6) in firewalld..."
        for net in $LAN_NETS_V4 $LAN_NETS_V6; do
            case "$net" in
                *:*) family=ipv6 ;;
                *) family=ipv4 ;;
            esac
            for rule in 5380/tcp 53/udp 53/tcp 853/tcp 853/udp; do
                firewall-cmd --permanent --add-rich-rule="rule family=$family source address=$net port port=${rule%/*} protocol=${rule#*/} accept" >/dev/null 2>&1 || true
            done
        done
        firewall-cmd --reload >/dev/null 2>&1 || true
        return 0
    fi
    if command -v nft >/dev/null 2>&1 && nft list ruleset >/dev/null 2>&1 && [ -n "$(nft list ruleset 2>/dev/null)" ]; then
        log "NOTE: nftables rules were detected. If the web GUI is not reachable from your LAN,"
        log "      open ports 53, 853, and 5380 for your LAN in nftables (or your cloud/router firewall)."
        return 0
    fi
    if command -v iptables >/dev/null 2>&1 && iptables -S >/dev/null 2>&1 && [ -n "$(iptables -S 2>/dev/null)" ]; then
        log "NOTE: iptables rules were detected. If the web GUI is not reachable from your LAN,"
        log "      open ports 53, 853, and 5380 for your LAN in iptables (or your cloud/router firewall)."
        return 0
    fi
    return 0
}

# The value of `key` in config file section `[$1]` (empty when unset).
config_setting() {
    awk -v section="[$1]" -v key="$2" '
        /^\[/ { in_section = ($1 == section) ; next }
        in_section && $1 == key {
            sub(/^[^=]*=[[:space:]]*/, "")
            sub(/[[:space:]]*#.*$/, "")
            gsub(/["\r]/, "")
            print
            exit
        }
    ' "$CONFIG_FILE" 2>/dev/null || true
}

# Programs other than Daygle DNS listening on TCP or UDP port 53, as
# `address (program)` lines. Empty when `ss` is missing.
port_53_holders() {
    have_cmd ss || return 0
    ss -Hlntup 'sport = :53' 2>/dev/null | awk '
        $0 !~ /"daygle-dns"/ {
            prog = "unknown program"
            if (match($0, /users:\(\("[^"]+"/)) prog = substr($0, RSTART + 9, RLENGTH - 10)
            print $5 " (" prog ")"
        }
    ' | sort -u
}

# Give this host a DNS server of its own when it has none. With no
# `nameserver` line the C library quietly asks 127.0.0.1 - this server - so
# the host's own lookups (feed and model downloads among them) fail whenever
# Daygle DNS is starting or restarting. Seen with a static address in
# /etc/network/interfaces whose `dns-nameservers` needs the resolvconf
# package, while dhcpcd writes an empty /etc/resolv.conf.
#
# Only a plain file with no nameserver at all is rewritten (a symlink belongs
# to systemd-resolved, resolvconf or similar and is left alone): this server
# first when it answers on loopback, then the `dns-nameservers` of
# /etc/network/interfaces, else the default gateway. dhcpcd is told to stop
# rewriting the file. The old file is kept as /etc/resolv.conf.daygle-bak.
# On a Debian-style host configured by ifupdown (see use_resolvconf), the
# resolvconf package is then installed so those `dns-nameservers` lines take
# effect the standard way (setup_resolvconf).
# DAYGLE_DNS_KEEP_RESOLV_CONF=1, or a console-driven update, only warns.
check_host_resolver() {
    [ -e /etc/resolv.conf ] || return 0
    grep -qE '^[[:space:]]*nameserver[[:space:]]+[^[:space:]]' /etc/resolv.conf 2>/dev/null && return 0

    servers=""
    port="$(config_setting server port)"
    listen="$(config_setting server listen)"
    if [ -z "$port" ] || [ "$port" = "53" ]; then
        case ",${listen:-0.0.0.0}," in
            *0.0.0.0*|*127.0.0.1*) servers="127.0.0.1" ;;
        esac
    fi
    upstream="$(cat /etc/network/interfaces /etc/network/interfaces.d/* 2>/dev/null \
        | awk '$1 == "dns-nameservers" { for (i = 2; i <= NF; i++) print $i }' \
        | grep -vE '^(127\.|::1$)' | awk '!seen[$0]++' | head -n 2 | tr '\n' ' ')"
    from_interfaces=0
    [ -n "$upstream" ] && from_interfaces=1
    if [ -z "$upstream" ] && have_cmd ip; then
        upstream="$(ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "via") { print $(i + 1); exit } }')"
    fi
    servers="$(printf '%s %s' "$servers" "$upstream" | sed 's/^ *//; s/ *$//')"

    fix=1
    if [ "${DAYGLE_DNS_KEEP_RESOLV_CONF:-}" = "1" ] || [ "${DAYGLE_DNS_GUI_UPDATE:-}" = "1" ]; then
        fix=0
    elif [ -L /etc/resolv.conf ] || [ -z "$upstream" ]; then
        fix=0
    fi
    if [ "$fix" = "0" ]; then
        log "WARNING: /etc/resolv.conf names no DNS server, so this host's own lookups go to"
        log "         127.0.0.1 (this server) and fail while Daygle DNS restarts. Add one, e.g.:"
        log "           nameserver 127.0.0.1"
        log "           nameserver <your router or another resolver>"
        log "         and stop whatever rewrites the file from emptying it (for dhcpcd: add"
        log "         'nohook resolv.conf' to /etc/dhcpcd.conf)."
        return 0
    fi

    run_as_root cp -p /etc/resolv.conf /etc/resolv.conf.daygle-bak
    {
        echo "# Written by the Daygle DNS installer: this file named no DNS server."
        echo "# The previous file is /etc/resolv.conf.daygle-bak."
        for server in $servers; do
            echo "nameserver $server"
        done
    } | run_as_root tee /etc/resolv.conf >/dev/null
    log "Set this host's DNS servers in /etc/resolv.conf: $servers"
    if [ -f /etc/dhcpcd.conf ] && ! grep -qE '^[[:space:]]*nohook[[:space:]].*resolv\.conf' /etc/dhcpcd.conf; then
        printf '\n# Added by the Daygle DNS installer: keep /etc/resolv.conf as set.\nnohook resolv.conf\n' \
            | run_as_root tee -a /etc/dhcpcd.conf >/dev/null
        log "Told dhcpcd to leave /etc/resolv.conf alone (nohook resolv.conf in /etc/dhcpcd.conf)."
    fi
    # The file just written lets apt resolve; now hand it to resolvconf where
    # that is how the host is meant to be run. Failing that, the file stays.
    if [ "$from_interfaces" = "1" ] && use_resolvconf; then
        setup_resolvconf "$servers" || true
    fi
}

# Whether this host should get Debian's resolvconf package: apt, networking
# set up by ifupdown (/etc/network/interfaces, which names the DNS servers in
# `dns-nameservers` lines that only resolvconf applies), and no
# systemd-resolved, NetworkManager or openresolv already owning
# /etc/resolv.conf. DAYGLE_DNS_NO_DEPS=1 installs nothing.
use_resolvconf() {
    have_cmd apt-get && have_cmd dpkg || return 1
    [ "${DAYGLE_DNS_NO_DEPS:-0}" != "1" ] || return 1
    [ -f /etc/network/interfaces ] || return 1
    if have_cmd systemctl; then
        systemctl is-active --quiet systemd-resolved 2>/dev/null && return 1
        systemctl is-active --quiet NetworkManager 2>/dev/null && return 1
    fi
    if have_cmd resolvconf && ! dpkg -s resolvconf >/dev/null 2>&1; then
        return 1 # openresolv or another implementation: not ours to replace
    fi
    return 0
}

# Install resolvconf, put this server first through its `head` file when
# `servers` starts with 127.0.0.1, and register each interface's
# `dns-nameservers` now (ifup does this at boot, but the interfaces are
# already up), so /etc/resolv.conf works without restarting the network.
# If the result names no DNS server besides this one, the plain file written
# before is put back.
setup_resolvconf() {
    if ! dpkg -s resolvconf >/dev/null 2>&1; then
        log "Installing resolvconf so the dns-nameservers lines in /etc/network/interfaces take effect..."
        if ! run_as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends resolvconf; then
            log "WARNING: could not install resolvconf; keeping the /etc/resolv.conf written above."
            return 1
        fi
    fi
    head_file=/etc/resolvconf/resolv.conf.d/head
    case " $1 " in
        *" 127.0.0.1 "*)
            if ! grep -qE '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.1([[:space:]]|$)' "$head_file" 2>/dev/null; then
                run_as_root mkdir -p /etc/resolvconf/resolv.conf.d
                printf '# Added by the Daygle DNS installer: ask this server first.\nnameserver 127.0.0.1\n' \
                    | run_as_root tee -a "$head_file" >/dev/null
            fi
            ;;
    esac
    cat /etc/network/interfaces /etc/network/interfaces.d/* 2>/dev/null | awk '
        $1 == "iface" { name = $2 "." $3 }
        $1 == "dns-nameservers" && name != "" { for (i = 2; i <= NF; i++) print name, $i }
    ' | awk '!seen[$0]++' | while read -r record server; do
        printf 'nameserver %s\n' "$server" | run_as_root resolvconf -a "$record" 2>/dev/null || true
    done
    run_as_root resolvconf -u 2>/dev/null || true
    # Success needs a server other than this one, or the host is back to
    # having nothing to ask while Daygle DNS restarts.
    if awk '$1 == "nameserver" && $2 !~ /^(127\.|::1$)/ { found = 1 } END { exit !found }' /etc/resolv.conf 2>/dev/null; then
        log "resolvconf now manages /etc/resolv.conf: $(awk '$1 == "nameserver" { printf "%s ", $2 }' /etc/resolv.conf)"
        log "  (DNS servers: dns-nameservers in /etc/network/interfaces; this server first via $head_file)"
        return 0
    fi
    log "WARNING: resolvconf produced no DNS server besides this one; restoring the /etc/resolv.conf written above."
    run_as_root rm -f /etc/resolv.conf
    {
        echo "# Written by the Daygle DNS installer: this file named no DNS server."
        for server in $1; do
            echo "nameserver $server"
        done
    } | run_as_root tee /etc/resolv.conf >/dev/null
    return 1
}

# Free port 53 for the DNS server. systemd-resolved (Ubuntu, Fedora and
# other systemd distributions) runs a stub resolver on 127.0.0.53:53 and
# 127.0.0.54:53, and Linux will not let a wildcard listener share the port
# with it, so the service would exit with "Address already in use". Turn the
# stub off with a drop-in and point /etc/resolv.conf at the upstream servers
# systemd-resolved knows (not at this server, so the host keeps resolving
# while Daygle DNS is stopped). DAYGLE_DNS_KEEP_RESOLVED=1 leaves it alone.
free_dns_port() {
    port="$(config_setting server port)"
    [ -z "$port" ] || [ "$port" = "53" ] || return 0
    listen="$(config_setting server listen)"
    case ",${listen:-0.0.0.0}," in
        *0.0.0.0*|*,::,*|*'[::]'*|*127.0.0.53*|*127.0.0.54*) ;;
        *) return 0 ;; # only specific addresses: they do not collide
    esac

    if have_cmd systemctl && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        stub_on=1
        if have_cmd ss && ! ss -Hlntu 'sport = :53' 2>/dev/null | grep -qE '127\.0\.0\.5[34](%[^:]*)?:53'; then
            stub_on=0
        fi
        if [ "$stub_on" = "1" ]; then
            if [ "${DAYGLE_DNS_KEEP_RESOLVED:-}" = "1" ]; then
                log "WARNING: systemd-resolved is listening on port 53 and DAYGLE_DNS_KEEP_RESOLVED=1 is set,"
                log "         so Daygle DNS cannot bind port 53 until its stub listener is turned off."
                return 0
            fi
            log "Turning off the systemd-resolved stub listener so Daygle DNS can use port 53..."
            run_as_root mkdir -p /etc/systemd/resolved.conf.d
            run_as_root tee /etc/systemd/resolved.conf.d/daygle-dns.conf >/dev/null <<'EOF'
# Written by the Daygle DNS installer. Daygle DNS answers on port 53, so the
# systemd-resolved stub listener (127.0.0.53 and 127.0.0.54) is turned off.
# To undo: delete this file, link /etc/resolv.conf back to
# /run/systemd/resolve/stub-resolv.conf and restart systemd-resolved.
[Resolve]
DNSStubListener=no
EOF
            # The stub resolv.conf names 127.0.0.53, which stops answering:
            # use the list of real upstream servers instead.
            if [ -L /etc/resolv.conf ] && readlink /etc/resolv.conf | grep -q 'stub-resolv\.conf$'; then
                run_as_root ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
                log "Linked /etc/resolv.conf to /run/systemd/resolve/resolv.conf (the upstream DNS servers)."
            elif grep -qE '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.5[34]' /etc/resolv.conf 2>/dev/null; then
                log "WARNING: /etc/resolv.conf names 127.0.0.53 but is not the systemd-resolved stub link;"
                log "         point it at your DNS servers (or at this server) so this host keeps resolving."
            fi
            run_as_root systemctl restart systemd-resolved || log "WARNING: could not restart systemd-resolved."
        fi
    fi

    holders="$(port_53_holders)"
    if [ -n "$holders" ]; then
        log "WARNING: port 53 is still in use, so Daygle DNS may fail to start:"
        printf '%s\n' "$holders" | while IFS= read -r line; do log "           $line"; done
        log "         Stop or reconfigure that program (dnsmasq, bind9, unbound, another DNS server)."
    fi
}

# ---- prerequisites -----------------------------------------------------
# System packages first so curl is available for the rustup fetch below.
if need_cc || need_git || need_downloader || ! have_cmd jq; then
    if [ "${DAYGLE_DNS_NO_DEPS:-0}" != "1" ]; then
        install_system_toolchain || true
    fi
fi
if need_cc; then
    printf '%s\n' \
        'error: no C compiler (cc/gcc/clang) was found. Daygle also needs a system' \
        'C toolchain: bundled SQLite and aws-lc are compiled from C source.' \
        '' \
        'Install a C toolchain for your system:' \
        '    Debian/Ubuntu:  apt-get update && apt-get install -y build-essential' \
        '    RHEL/Fedora:    dnf groupinstall "Development Tools"' \
        '    Alpine:         apk add build-base' \
        '    Arch:           pacman -S --needed base-devel' \
        '    macOS:          xcode-select --install' \
        '' \
        'Then re-run this installer.' >&2
    exit 1
fi

if need_dig; then
    if [ "${DAYGLE_DNS_NO_DEPS:-0}" != "1" ]; then
        install_dns_tools || true
    fi
fi

if need_cargo; then
    if [ "${DAYGLE_DNS_NO_DEPS:-0}" != "1" ]; then
        install_rust || true
    fi
    if need_cargo; then
        printf '%s\n' \
            'error: cargo was not found. Daygle is built from source and requires Rust.' \
            'Install the minimal Rust toolchain non-interactively:' \
            '' \
            "    curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal" \
            '' \
            'Then open a new shell (or run: source "$HOME/.cargo/env") and re-run the installer.' \
            'See https://rustup.rs for other installation options.' >&2
        exit 1
    fi
fi

if [ "$INSTALL_MODE" = "upgrade" ]; then
    log "Existing Daygle DNS installation detected - upgrading in place."
    if [ -x "$PREFIX/bin/daygle-dns" ]; then
        INSTALLED_VERSION="$("$PREFIX/bin/daygle-dns" --version 2>/dev/null || true)"
        [ -n "$INSTALLED_VERSION" ] && log "Installed version: $INSTALLED_VERSION"
    fi
    log "Existing configuration, zones, certificates, and database will be preserved."
else
    log "No existing Daygle DNS installation detected - performing a fresh install."
fi

SRC_DIR="$(mktemp -d)"
trap 'rm -rf "$SRC_DIR"' EXIT

log "Downloading Daygle DNS source..."
if need_git; then
    printf '%s\n' \
        'error: git is required to download the Daygle source.' \
        'Install git for your system:' \
        '' \
        '    Debian/Ubuntu:  apt-get update && apt-get install -y git' \
        '    RHEL/Fedora:    dnf install -y git' \
        '    Alpine:         apk add git' \
        '    Arch:           pacman -S --needed git' \
        '    macOS:          xcode-select --install' \
        '' \
        'Then re-run this installer.' >&2
    exit 1
fi
# Keep in sync with update.rs. Only legacy releases predate release-ready.sha256.
ready_release() {
    jq -er '
        if type != "array" then error("invalid GitHub release list") else . end
        | [ .[]
            | select(.draft == false and .prerelease == false)
            | select(.tag_name | strings | test("^v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)\\z"))
            | (.tag_name[1:] | split(".") | map(tonumber)) as $version
            | (["daygle-dns-linux-x86_64","daygle-dns-linux-x86_64.sha256",
                "daygle-dns-models.tar.gz","daygle-dns-models.tar.gz.sha256","manifest.json",
                "daygle-starter.bin","starter-training.txt","all-MiniLM-L6-v2-int8.onnx",
                "minilm-tokenizer.json","minilm-centroids.json"]
               + if $version > [1,0,132] then ["release-ready.sha256"] else [] end) as $required
            | [.assets[]? | select(.state == "uploaded" and (.size | type == "number" and . > 0)) | .name] as $uploaded
            | select(($required - $uploaded) == [])
            | {version: $version, tag: .tag_name}
          ] | max_by(.version).tag // empty'
}

# Build the latest stable release, not the tip of main: "update to the
# latest release" must install exactly that release's code, and the version
# the binary reports must name the code it runs.
SIGNED_TAG="${DAYGLE_DNS_SIGNED_TAG:-}"
SIGNED_COMMIT="${DAYGLE_DNS_SIGNED_COMMIT:-}"
if [ -n "$SIGNED_TAG$SIGNED_COMMIT" ]; then
    if [ "${DAYGLE_DNS_GUI_UPDATE:-}" != "1" ] ||
       ! printf '%s\n' "$SIGNED_TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' ||
       ! printf '%s\n' "$SIGNED_COMMIT" | grep -Eq '^[0-9a-f]{40}$'; then
        log "ERROR: Invalid signed update source handoff."
        exit 1
    fi
fi
if ! have_cmd jq; then
    log "ERROR: Install jq to verify GitHub release readiness."
    exit 1
fi
if ! RELEASE_TAG="$(download_url 'https://api.github.com/repos/daygle/daygle-dns/releases?per_page=20' | ready_release)"; then
    log "ERROR: Cannot verify a complete stable GitHub release. Try again later."
    exit 1
fi
if [ -n "$SIGNED_TAG" ] && [ "$RELEASE_TAG" != "$SIGNED_TAG" ]; then
    log "ERROR: The signed tag is not the latest ready release."
    exit 1
fi
if [ -n "${DAYGLE_DNS_EXPECTED_TAG:-}" ] && [ "$RELEASE_TAG" != "$DAYGLE_DNS_EXPECTED_TAG" ]; then
    log "ERROR: The ready release changed since staging. Check for updates again."
    exit 1
fi
RELEASE_VERSION="${RELEASE_TAG#v}"
if ! printf '%s\n' "$RELEASE_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$'; then
    log "ERROR: Could not resolve a valid latest GitHub release version; refusing to build with a stale version."
    exit 1
fi
# Fallback must never turn an upgrade into a downgrade.
installed="${INSTALLED_VERSION:-}"
installed=${installed##* }
if [ -n "$installed" ] && printf '%s\n' "$installed" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
    if ! jq -ne --arg old "$installed" --arg new "$RELEASE_VERSION" '
        def parts: split(".") | map(tonumber);
        ($new | parts) >= ($old | parts)' >/dev/null; then
        log "ERROR: Refusing to downgrade $installed to $RELEASE_VERSION."
        exit 1
    fi
fi
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$RELEASE_TAG" \
    https://github.com/daygle/daygle-dns.git "$SRC_DIR"
if [ -n "$SIGNED_COMMIT" ] && [ "$(git -C "$SRC_DIR" rev-parse HEAD)" != "$SIGNED_COMMIT" ]; then
    log "ERROR: The release tag does not match the signed commit. Refusing to build it."
    exit 1
fi
cd "$SRC_DIR"

# Cargo embeds the workspace package version into the binary, and a tag's
# manifest can lag its tag (historically v1.0.0): set it from the tag.
if ! awk -v version="$RELEASE_VERSION" '
    /^\[workspace\.package\][[:space:]]*$/ { in_workspace_package = 1; print; next }
    /^\[/ { if (in_workspace_package) in_workspace_package = 0 }
    in_workspace_package && /^[[:space:]]*version[[:space:]]*=/ {
        print "version = \"" version "\""
        updated = 1
        next
    }
    { print }
    END { if (!updated) exit 1 }
' Cargo.toml > Cargo.toml.tmp; then
    rm -f Cargo.toml.tmp
    log "ERROR: Could not set the Cargo workspace version from release $RELEASE_TAG."
    exit 1
fi
mv Cargo.toml.tmp Cargo.toml
BUILD_LOCKED=""
if [ -n "$SIGNED_COMMIT" ]; then
    # Stamp only workspace versions, as the release workflow does. Do not
    # let Cargo re-resolve versions from the authenticated source's lockfile.
    if ! awk -v version="$RELEASE_VERSION" '
        /^name = "daygle-dns(-[a-z0-9]+)?"$/ { workspace = 1; print; next }
        workspace && /^version = "/ { print "version = \"" version "\""; count++; workspace = 0; next }
        { workspace = 0; print }
        END { if (!count) exit 1 }
    ' Cargo.lock > Cargo.lock.tmp; then
        log "ERROR: Could not stamp the signed release lockfile."
        exit 1
    fi
    mv Cargo.lock.tmp Cargo.lock
    BUILD_LOCKED=--locked
fi
# The MiniLM/ONNX AI verifier links a prebuilt ONNX Runtime compiled for
# CPUs with AVX2. On older or low-power x86 CPUs without it (Atom, many
# Celerons) the whole binary dies with "Illegal instruction" before it
# starts, so build without the verifier there: the AI scanner keeps its
# fastText classifier. DAYGLE_DNS_ONNX=0 or 1 forces the choice.
BUILD_FEATURES=""
case "${DAYGLE_DNS_ONNX:-auto}" in
    0) BUILD_FEATURES="--no-default-features" ;;
    1) ;;
    *)
        case "$(uname -m)" in
            x86_64 | amd64)
                if [ -r /proc/cpuinfo ] && ! grep -qw avx2 /proc/cpuinfo; then
                    BUILD_FEATURES="--no-default-features"
                    log "This CPU has no AVX2: building without the ONNX AI verifier (the AI scanner keeps its fastText classifier)."
                fi
                ;;
        esac
        ;;
esac
built_version() {
    target/release/daygle-dns --version 2>/dev/null | awk '{print $2}'
}
log "Building Daygle DNS release $RELEASE_TAG (this may take a few minutes)..."
# shellcheck disable=SC2086 # BUILD_LOCKED and BUILD_FEATURES are empty or one flag each
cargo build $BUILD_LOCKED --release -p daygle-dns $BUILD_FEATURES
BUILT_VERSION="$(built_version)"
# Safety net for a CPU the check above missed: a build with the verifier
# that will not run here is rebuilt without it.
if [ "$BUILT_VERSION" != "$RELEASE_VERSION" ] && [ -z "$BUILD_FEATURES" ] \
    && [ "${DAYGLE_DNS_ONNX:-auto}" != "1" ]; then
    log "The built binary does not run on this CPU: rebuilding without the ONNX AI verifier..."
    BUILD_FEATURES="--no-default-features"
    # shellcheck disable=SC2086
    cargo build $BUILD_LOCKED --release -p daygle-dns $BUILD_FEATURES
    BUILT_VERSION="$(built_version)"
fi
if [ "$BUILT_VERSION" != "$RELEASE_VERSION" ]; then
    log "ERROR: Built binary reports version '$BUILT_VERSION', expected '$RELEASE_VERSION'."
    exit 1
fi

log "Installing binary to $PREFIX/bin/daygle-dns..."
install -d "$PREFIX/bin"
# Install beside the target and rename: writing over the running executable
# fails with "Text file busy" (ETXTBSY); rename(2) swaps the directory entry
# atomically without touching the live inode.
rm -f "$PREFIX/bin/daygle-dns.new"
install -m 0755 target/release/daygle-dns "$PREFIX/bin/daygle-dns.new"
mv -f "$PREFIX/bin/daygle-dns.new" "$PREFIX/bin/daygle-dns"

# An existing service owns these directories and may replace any child
# path with a symlink. GUI updates must not touch them with root privileges.
# Their configuration and model data already exist and remain unchanged.
if [ "${DAYGLE_DNS_GUI_UPDATE:-}" = "1" ]; then
    log "Update run: leaving configuration and model files untouched."
else
log "Installing configuration to $CONFIG_DIR..."
install -d "$CONFIG_DIR" "$CONFIG_DIR/zones" "$CONFIG_DIR/certs" "$DATA_DIR"
if [ ! -f "$CONFIG_DIR/daygle-dns.toml" ]; then
    install -m 0644 daygle-dns.toml.example "$CONFIG_DIR/daygle-dns.toml"
fi
# Older example configs referenced an optional blocklist file that was
# never created; keep a placeholder so those configs can start.
if [ ! -f "$CONFIG_DIR/blocklist.txt" ]; then
    : > "$CONFIG_DIR/blocklist.txt"
fi

# ---- bundled AI starter model --------------------------------------------
# The AI scanner (daygle-dns-ml) is enabled out of the box: a small fastText
# classifier ships in the source tree. A fresh install's config (copied from
# daygle-dns.toml.example) enforces under earned authority: feed-corroborated
# findings block at once, and the model's own findings block once independent
# evidence has confirmed enough of them. An upgrade keeps its configuration;
# one that predates the AI section gets it in train mode below.
# DAYGLE_DNS_AI=0 keeps the scanner disabled without touching the rest of the
# install.
if [ "${DAYGLE_DNS_AI:-}" != "0" ]; then
    if [ -f "$SRC_DIR/models/daygle-starter.bin" ]; then
        install -d "$CONFIG_DIR/models"
        if [ ! -f "$CONFIG_DIR/models/daygle-starter.bin" ]; then
            install -m 0644 "$SRC_DIR/models/daygle-starter.bin" \
                "$CONFIG_DIR/models/daygle-starter.bin"
            chown "$SERVICE_USER":"$SERVICE_USER" \
                "$CONFIG_DIR/models/daygle-starter.bin" 2>/dev/null || true
            log "Installed bundled AI starter model to $CONFIG_DIR/models/daygle-starter.bin"
            # The labelled corpus that model was trained from: retraining
            # includes it so labels are not forgotten. Installed only with
            # the model it matches; upgrades get it from a models bundle.
            if [ -f "$SRC_DIR/models/starter-training.txt" ]; then
                install -m 0644 "$SRC_DIR/models/starter-training.txt" \
                    "$CONFIG_DIR/models/starter-training.txt"
                chown "$SERVICE_USER":"$SERVICE_USER" \
                    "$CONFIG_DIR/models/starter-training.txt" 2>/dev/null || true
            fi
            # Record the release these files came from: fastText and ONNX
            # carry no version of their own and the console's AI page shows
            # this. An upgrade keeps any existing model files (and their
            # marker) untouched, so this only runs on a fresh model install.
            printf '%s\n' "$RELEASE_VERSION" > "$CONFIG_DIR/models/bundle-version"
            chown "$SERVICE_USER":"$SERVICE_USER" "$CONFIG_DIR/models/bundle-version" 2>/dev/null || true
        fi
        # MiniLM/ONNX verifier artifacts: model, tokenizer, centroid refs.
        for f in all-MiniLM-L6-v2-int8.onnx minilm-tokenizer.json minilm-centroids.json; do
            if [ -f "$SRC_DIR/models/$f" ] && [ ! -f "$CONFIG_DIR/models/$f" ]; then
                install -m 0644 "$SRC_DIR/models/$f" "$CONFIG_DIR/models/$f"
                chown "$SERVICE_USER":"$SERVICE_USER" "$CONFIG_DIR/models/$f" 2>/dev/null || true
            fi
        done
        # Upgrades keep their existing configuration untouched, but an older
        # installer predates the AI section: seed it once, in train mode, so
        # the model the operator already has on disk is actually used.
        if ! has_ai_section && [ -f "$CONFIG_FILE" ]; then
            # The MiniLM verifier is a second, independent opinion on every
            # threat: it disputes confident disagreements (never blocks on
            # its own) and its agreement lets the AI learn from its own
            # verdicts safely. On whenever its files are installed.
            VERIFIER_LINE=""
            if [ -f "$CONFIG_DIR/models/all-MiniLM-L6-v2-int8.onnx" ]; then
                VERIFIER_LINE="verifier_model_path = \"$CONFIG_DIR/models/all-MiniLM-L6-v2-int8.onnx\""
            fi
            cat >> "$CONFIG_FILE" <<EOF

# AI scanner (added by the installer): train mode records verdicts only;
# nothing is blocked until you set mode = "enforce" below or in the GUI.
[ai]
enabled = true
mode = "train"
database = ""
model_path = "$CONFIG_DIR/models/daygle-starter.bin"
$VERIFIER_LINE
EOF
            chown "$SERVICE_USER":"$SERVICE_USER" "$CONFIG_FILE" 2>/dev/null || true
            log "Added safe [ai] section (train mode) to $CONFIG_FILE."
        fi
    else
        log "WARNING: bundled AI model missing from the source tree; the AI scanner will fall back to its heuristic backend."
    fi
else
    log "DAYGLE_DNS_AI=0 - leaving the AI scanner disabled."
    if [ "$INSTALL_MODE" = "install" ] && has_ai_section; then
        sed -i '/^\[ai\][[:space:]]*$/,/^\[/s/^enabled = true/enabled = false/' "$CONFIG_FILE"
        log "Fresh install with DAYGLE_DNS_AI=0: [ai] section disabled in $CONFIG_FILE."
    fi
fi

fi # non-GUI configuration and model installation

# ---- systemd unit (Linux with systemd only) -----------------------------
if [ -d /etc/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    log "Installing systemd unit..."
    cat > /etc/systemd/system/daygle-dns.service <<EOF
[Unit]
Description=Daygle DNS server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
ExecStart=${PREFIX}/bin/daygle-dns --config ${CONFIG_DIR}/daygle-dns.toml
Restart=on-failure
RestartSec=3
# DNS on port 53 needs privileges. The service drops to a dedicated user;
# the ambient cap covers the port bind. The privileged half of updates is
# performed by the separate root daygle-dns-update.service (see
# install_update_service), so this unit carries no setuid/sudo machinery and
# nothing it runs may gain privileges (ambient capabilities are unaffected).
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
# Files the server creates (the database with its private keys, TOTP
# secrets and password hashes, backups, TLS material) are not readable by
# other local accounts.
UMask=0027

[Install]
WantedBy=multi-user.target
EOF
    id "$SERVICE_USER" >/dev/null 2>&1 || useradd --system --no-create-home "$SERVICE_USER"
    # In-place updates from the web console hand the privileged binary swap,
    # restart and health-check to a root systemd oneshot triggered by a path
    # unit (no sudo, no setuid on the service account).
    install_update_service || log "WARNING: could not provision the systemd update service; in-place updates from the web console will be unavailable until a re-run succeeds."
    # High Availability (keepalived floating address) uses the same pattern:
    # a root oneshot applies what the console requests.
    install_ha_service || log "WARNING: could not provision the systemd HA service; the floating address cannot be managed from the web console until a re-run succeeds."
    # Older installer runs (and some debugging drop-ins) pinned the service's
    # CapabilityBoundingSet with setuid/sudo machinery that is no longer used.
    # Reconcile a stale drop-in so a reinstall heals the host without manual
    # edits; drop-ins with other, deliberate settings are left untouched.
    DROP_DIR=/etc/systemd/system/daygle-dns.service.d
    if [ -f "$DROP_DIR/capabilities.conf" ]; then
        if ! grep -vE '^[[:space:]]*(#.*)?$' "$DROP_DIR/capabilities.conf" 2>/dev/null | grep -qv '^CapabilityBoundingSet='; then
            run_as_root rm -f "$DROP_DIR/capabilities.conf"
            if [ -z "$(ls -A "$DROP_DIR" 2>/dev/null)" ]; then
                run_as_root rmdir "$DROP_DIR" 2>/dev/null || true
            fi
            log "Removed the stale capabilities drop-in (the service unit now grants only CAP_NET_BIND_SERVICE)."
        fi
    fi
    if [ "${DAYGLE_DNS_GUI_UPDATE:-}" != "1" ]; then
        chown -R "$SERVICE_USER":"$SERVICE_USER" "$CONFIG_DIR" "$DATA_DIR"
        # Config and data may contain secrets; keep other local users out.
        chmod 0750 "$CONFIG_DIR" "$DATA_DIR"
    fi
    # A GUI-driven update leaves the host's resolver setup alone.
    if [ "${DAYGLE_DNS_GUI_UPDATE:-}" != "1" ]; then
        free_dns_port || true
    fi
    check_host_resolver || true
    systemctl daemon-reload
    if [ "$INSTALL_MODE" = "upgrade" ]; then
        WAS_ACTIVE=0
        if systemctl is-active --quiet daygle-dns 2>/dev/null; then
            WAS_ACTIVE=1
        fi
        # The runtime settings overlay lives in the database and wins over
        # the config file: synchronize the [ai] section (bundled starter
        # model, train mode) for installs that predate the AI feature. This
        # writes SQLite, so the service must be down while it runs.
        systemctl stop daygle-dns 2>/dev/null || true
        if [ "${DAYGLE_DNS_AI:-}" != "0" ] && id "$SERVICE_USER" >/dev/null 2>&1; then
            # (global --config must precede the subcommand)
            # Its stdout says which branch it took; report that through log
            # rather than letting the bare line interleave with ours.
            if SEED_OUT=$(run_as_service "$PREFIX/bin/daygle-dns" --config "$CONFIG_FILE" seed-ai-settings); then
                case "$SEED_OUT" in
                    *"left untouched"*)
                        log "AI runtime settings were changed in the web console; keeping them (config file [ai] section not applied)." ;;
                    *)
                        log "AI runtime settings synchronized from the config file (bundled starter model, train mode)." ;;
                esac
            else
                log "WARNING: could not synchronize AI runtime settings; enable the AI scanner from the console's AI page if you want it."
            fi
        fi
        if [ "$WAS_ACTIVE" = "1" ]; then
            systemctl restart daygle-dns
        else
            # Also repairs an interrupted or previously disabled installation.
            systemctl enable --quiet --now daygle-dns
        fi
    else
        systemctl enable --quiet --now daygle-dns
    fi
fi

# ---- web GUI on the LAN -----------------------------------------
# The API/GUI binds to 127.0.0.1 by default so an unauthenticated admin
# console is never exposed. The installer always rebinds it to 0.0.0.0 so
# the first-run setup page (or a supplied admin account) is reachable from
# the LAN; opt out with DAYGLE_DNS_LAN_GUI=0.
#
# A GUI-driven update run (DAYGLE_DNS_GUI_UPDATE=1) skips this whole
# section: the operator's listen address, console accounts and firewall
# rules were explicit choices and an in-place update must not change them.
if [ "${DAYGLE_DNS_GUI_UPDATE:-}" = "1" ]; then
    log "Update run: configuration, [api] listener, accounts and firewall rules left untouched."
elif [ "${DAYGLE_DNS_LAN_GUI:-}" = "0" ]; then
    :
else
    ADMIN_USER="${DAYGLE_DNS_ADMIN_USER:-}"
    PRESERVE_USERS=0
    if [ "$INSTALL_MODE" = "upgrade" ] && has_configured_api_users; then
        PRESERVE_USERS=1
        EXISTING_USER="$(first_api_username)"
        [ -n "$EXISTING_USER" ] && ADMIN_USER="$EXISTING_USER"
        log "Preserving existing console account '$ADMIN_USER'; the installer will not replace its password."
    fi
    if [ "$PRESERVE_USERS" = "1" ]; then
        ADMIN_PASSWORD=""
        ADMIN_HASH=""
    elif [ -n "${DAYGLE_DNS_ADMIN_USER:-}" ]; then
        ADMIN_PASSWORD="${DAYGLE_DNS_ADMIN_PASSWORD:-}"
        if [ -z "$ADMIN_PASSWORD" ]; then
            if command -v openssl >/dev/null 2>&1; then
                ADMIN_PASSWORD="$(openssl rand -hex 12)"
            else
                # Never derive it from the clock/pid: those are guessable.
                ADMIN_PASSWORD="$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
            fi
            GENERATED_PASSWORD=1
        fi
    else
        # No explicit credentials: leave ADMIN_USER / ADMIN_PASSWORD empty so
        # no [[api.users]] is written and the first GUI visit shows the setup page.
        :
    fi

    # Rebind the API listener from 127.0.0.1 to 0.0.0.0. Only the [api] section
    # is touched (the DNS and DoT/DoH/DoQ listeners keep their own binds).
    awk '
        /^\[api\][[:space:]]*$/ { in_api = 1 }
        /^\[/ && $0 !~ /^\[api\][[:space:]]*$/ { in_api = 0 }
        in_api && $1 == "listen" { $0 = "listen = \"0.0.0.0\"" }
        { print }
    ' "$CONFIG_FILE" > "$CONFIG_FILE.tmp" && mv "$CONFIG_FILE.tmp" "$CONFIG_FILE"
    chown "$SERVICE_USER":"$SERVICE_USER" "$CONFIG_FILE" 2>/dev/null || true

    # Best-effort verification: if the awk pattern did not match the actual
    # listen line (unusual formatting, different quoting, a comment, etc.)
    # force the bind with a second, more explicit pass so the LAN GUI is
    # reachable without requiring the user to hand-edit the config.
    if [ "$(api_listen_address)" != "0.0.0.0" ]; then
        # Scoped to the [api] section: an unscoped substitution would also
        # rebind the DNS and DoT/DoH/DoQ listeners.
        sed -i '/^\[api\][[:space:]]*$/,/^\[/ s/^\([[:space:]]*listen[[:space:]]*=[[:space:]]*\)"[^"]*"/\1"0.0.0.0"/' "$CONFIG_FILE"
        chown "$SERVICE_USER":"$SERVICE_USER" "$CONFIG_FILE" 2>/dev/null || true
    fi

    if [ "$PRESERVE_USERS" != "1" ] && [ -n "${ADMIN_USER:-}" ] && [ -n "${ADMIN_PASSWORD:-}" ]; then
        # Explicit credentials: also write the admin account to the config so the
        # GUI is reachable immediately without the setup page.
        # The password goes in on stdin: arguments show in the process list.
        # (Its prompt is printed, and answered at once.)
        ADMIN_HASH="$(printf '%s\n' "$ADMIN_PASSWORD" | "$PREFIX/bin/daygle-dns" hash-password)"
        cat >> "$CONFIG_FILE" <<EOF

# Added by the installer: LAN web GUI login.
[[api.users]]
username = "$ADMIN_USER"
password_hash = "$ADMIN_HASH"
role = "admin"
EOF
    fi

    open_lan_firewall || true
fi

# ---- summary -------------------------------------------------------------
# Restart so the console listens where the config now says, wait until the
# service is up and the console answers, then report what is true: the
# addresses to use, the next step, and where to look if it is not running.

# Whether something answers HTTP(S) at $1 (any status counts: the console
# may redirect or ask for a login).
answers() {
    if have_cmd curl; then
        code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 2 "$1" 2>/dev/null || true)"
        [ -n "$code" ] && [ "$code" != "000" ]
    elif have_cmd wget; then
        # 8: the server answered with an error status, which still counts.
        rc=0
        wget -q -O /dev/null --no-check-certificate -T 2 -t 1 "$1" 2>/dev/null || rc=$?
        [ "$rc" -eq 0 ] || [ "$rc" -eq 8 ]
    else
        return 1
    fi
}

# The console URL on `$1` (an address), or empty when it does not answer.
# Settings → General may have moved it to HTTPS, so both ports are tried.
console_url() {
    for url in "http://$1:$API_PORT" "https://$1:$HTTPS_PORT"; do
        if answers "$url"; then
            printf '%s\n' "$url"
            return 0
        fi
    done
}

# ---- optional local Ollama (language-model reader) ---------------------
ollama_setup() { # action
    if [ -f "$OLLAMA_HELPER" ]; then
        run_as_root sh "$OLLAMA_HELPER" "$1"
    else
        run_as_root sh "$SRC_DIR/crates/daygle-dns-api/src/ollama-setup.sh" "$1"
    fi
}
# The console's runtime settings live in the database and win over the
# config file, so the reader is switched there (with the service stopped:
# it writes SQLite); the restart below brings the service back.
set_language_model() { # on|off
    if have_cmd systemctl && [ -f "$SERVICE_FILE" ]; then
        systemctl stop daygle-dns 2>/dev/null || true
    fi
    if id "$SERVICE_USER" >/dev/null 2>&1 \
        && run_as_service "$PREFIX/bin/daygle-dns" --config "$CONFIG_FILE" set-language-model "$1" >/dev/null; then
        log "Turned the AI's language-model reader $1."
    else
        log "WARNING: could not turn the language-model reader $1; use AI > Language Model in the console."
    fi
    if have_cmd systemctl && [ -f "$SERVICE_FILE" ]; then
        systemctl start daygle-dns 2>/dev/null || true
    fi
}
case "${DAYGLE_DNS_OLLAMA:-}" in
    1)
        log "Installing Ollama for the AI's language-model reader (DAYGLE_DNS_OLLAMA=1)..."
        if ollama_setup install; then
            set_language_model on
            log "Ollama is installed. Manage models under AI > Language Model in the console."
        else
            log "WARNING: Ollama was not installed (see above). Daygle DNS itself is unaffected; retry from the console (AI > Language Model) or re-run with DAYGLE_DNS_OLLAMA=1."
        fi
        ;;
    0)
        if [ -x /usr/local/bin/ollama ] || [ -x /usr/bin/ollama ] || [ -f /etc/systemd/system/ollama.service ]; then
            log "Removing Ollama (DAYGLE_DNS_OLLAMA=0)..."
            ollama_setup remove || log "WARNING: Ollama could not be removed completely (see above)."
            set_language_model off
        fi
        ;;
esac

# Run only when the installer is run by hand: a GUI-driven update has its
# own health check and rollback, and its output goes to the journal.
if [ "${DAYGLE_DNS_GUI_UPDATE:-}" != "1" ]; then
    API_PORT="$(config_setting api port)"; API_PORT="${API_PORT:-5380}"
    HTTPS_PORT="$(config_setting web https_port)"; HTTPS_PORT="${HTTPS_PORT:-5443}"
    DNS_PORT="$(config_setting server port)"; DNS_PORT="${DNS_PORT:-53}"
    LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
    VERSION="$("$PREFIX/bin/daygle-dns" --version 2>/dev/null | awk '{print $2}' || true)"
    if [ "$INSTALL_MODE" = "upgrade" ]; then DONE="upgraded"; else DONE="installed"; fi

    RUNNING=""
    LOCAL_URL=""
    if have_cmd systemctl && [ -f "$SERVICE_FILE" ]; then
        systemctl restart daygle-dns 2>/dev/null || true
        tries=0
        while [ "$tries" -lt 30 ]; do
            if systemctl is-active --quiet daygle-dns; then
                RUNNING=1
                LOCAL_URL="$(console_url 127.0.0.1)"
                [ -n "$LOCAL_URL" ] && break
            else
                RUNNING=""
            fi
            tries=$((tries + 1))
            sleep 1
        done
    fi

    log ""
    if [ -z "$RUNNING" ] && ! { have_cmd systemctl && [ -f "$SERVICE_FILE" ]; }; then
        log "Daygle DNS ${VERSION:+v$VERSION }is $DONE. No systemd was found, so start it yourself:"
        log "    $PREFIX/bin/daygle-dns --config $CONFIG_FILE"
    elif [ -z "$RUNNING" ]; then
        log "Daygle DNS ${VERSION:+v$VERSION }is $DONE, but the service is NOT running."
        log "See why with:  journalctl -u daygle-dns -n 30"
        log "Configuration: $CONFIG_FILE"
        exit 1
    else
        log "Daygle DNS ${VERSION:+v$VERSION }is $DONE and running."
    fi
    log ""

    # The console as other devices reach it, else as this machine does.
    SHOWN_URL=""
    if [ -n "$LOCAL_URL" ] && [ -n "$LAN_IP" ] && [ "$(api_listen_address)" != "127.0.0.1" ]; then
        SHOWN_URL="$(console_url "$LAN_IP")"
    fi
    if [ -n "$SHOWN_URL" ]; then
        log "  Web console:  $SHOWN_URL"
    elif [ -n "$LOCAL_URL" ]; then
        log "  Web console:  $LOCAL_URL (this machine only)"
    elif [ -n "$RUNNING" ]; then
        log "  Web console:  not answering yet on port $API_PORT; see journalctl -u daygle-dns"
    elif [ -n "$LAN_IP" ]; then
        log "  Web console:  http://$LAN_IP:$API_PORT once started"
    else
        log "  Web console:  http://<this server's address>:$API_PORT once started"
    fi
    if [ -n "${GENERATED_PASSWORD:-}" ]; then
        log "  Admin login:  $ADMIN_USER / $ADMIN_PASSWORD"
        log "                Shown only now: sign in and change it on the Account page."
    elif [ -n "${ADMIN_USER:-}" ]; then
        log "  Admin login:  $ADMIN_USER"
    elif [ "$INSTALL_MODE" = "install" ] && [ -n "$RUNNING" ]; then
        log "                Open it now to create the admin account."
    elif [ "$INSTALL_MODE" = "install" ]; then
        log "                Open it to create the admin account."
    fi

    # The fallback text has an apostrophe, which bash (outside POSIX mode)
    # misparses inside a quoted ${var:-word}; keep it in its own string.
    DNS_HOST=$LAN_IP
    [ -n "$DNS_HOST" ] || DNS_HOST="<this server's address>"
    if [ "$DNS_PORT" = "53" ]; then
        log "  DNS server:   $DNS_HOST (set it as the DNS server on your router or devices)"
    else
        log "  DNS server:   $DNS_HOST port $DNS_PORT"
    fi
    log "  Config file:  $CONFIG_FILE"
    if have_cmd dig && [ -n "$RUNNING" ]; then
        if [ "$DNS_PORT" = "53" ]; then
            log "  Test:         dig @${LAN_IP:-127.0.0.1} example.com"
        else
            log "  Test:         dig @${LAN_IP:-127.0.0.1} -p $DNS_PORT example.com"
        fi
    fi
fi
