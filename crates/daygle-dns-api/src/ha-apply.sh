#!/usr/bin/env sh
# Daygle DNS - root-side step for High Availability (keepalived).
#
# Started by systemd: daygle-dns-ha.path fires whenever the unprivileged
# service account drops a `request` file into <data>/ha, and
# daygle-dns-ha.service runs this script as root (a short oneshot).
#
# It does the ONLY privileged work the floating address needs: install
# keepalived (when asked), write /etc/keepalived/keepalived.conf, allow
# binding to an address the host does not hold yet, and enable, reload or
# stop keepalived. The service account gains no sudo, no setuid and no
# capabilities: it can only ask, and this script decides.
#
# Contract (paths baked in by install.sh via __DAYGLE_DNS_EXE__,
# __DAYGLE_DNS_CONFIG__, __DAYGLE_DNS_HA_DIR__, __DAYGLE_DNS_NOTIFY__ and
# __DAYGLE_DNS_USER__):
#   <ha>/request          key=value lines written by the console:
#                           action=apply|disable
#                           install=0|1
#                           interface=eth0
#                           virtual_address=192.168.20.5/24
#                           virtual_router_id=53
#                           priority=150|100
#                           peer_address=192.168.20.7
#                           vrrp_password=up-to-8
#                           preempt_delay=60
#                           witness=0|1   (optional, 0 when absent)
#   <ha>/keepalived.conf.staged
#                         the console's rendering, for people to read. It is
#                         NEVER installed: this script validates every field
#                         of the request and renders the file itself, so the
#                         service account cannot smuggle a script, a path or
#                         any other keepalived directive into a root config.
#   <ha>/last-error       written here when a request is refused or keepalived
#                         rejects the configuration; removed on success.
#
# Everything under <ha> is writable by the service account, so it is only
# ever read or written with that account's privileges (as_service).

set -eu

EXE="__DAYGLE_DNS_EXE__"
CONFIG_FILE="__DAYGLE_DNS_CONFIG__"
HA_DIR="__DAYGLE_DNS_HA_DIR__"
NOTIFY_SCRIPT="__DAYGLE_DNS_NOTIFY__"
SERVICE_USER="__DAYGLE_DNS_USER__"

# Root-owned destinations (overridable only by whoever starts this script,
# i.e. systemd or a test harness - never by the service account).
KEEPALIVED_DIR="${DAYGLE_DNS_KEEPALIVED_DIR:-/etc/keepalived}"
SYSCTL_FILE="${DAYGLE_DNS_HA_SYSCTL_FILE:-/etc/sysctl.d/90-daygle-dns-ha.conf}"
KEEPALIVED_CONF="$KEEPALIVED_DIR/keepalived.conf"
HEADER="# Managed by Daygle DNS (High Availability). Remove this line to manage the file by hand."

PRIV="$(mktemp -d)"
trap 'rm -rf "$PRIV"' EXIT HUP INT TERM

log() { printf '[daygle-dns-ha] %s\n' "$*" >&2; }

as_service() {
  if [ "$(id -un)" = "$SERVICE_USER" ]; then
    "$@"
  elif command -v runuser >/dev/null 2>&1; then
    runuser -u "$SERVICE_USER" -- "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -H -u "$SERVICE_USER" -- "$@"
  else
    return 1
  fi
}

# Write stdin to <ha>/<name> through the service account.
publish() { # name
  as_service sh -c '
    set -eu
    tmp=$(mktemp "$1/.daygle-ha.XXXXXXXX")
    trap '\''rm -f "$tmp"'\'' EXIT HUP INT TERM
    cat > "$tmp"
    chmod 0644 "$tmp"
    mv -fT -- "$tmp" "$1/$2"
  ' sh "$HA_DIR" "$1" 2>/dev/null || true
}

fail() {
  log "$*"
  printf '%s\n' "$*" | publish last-error
  exit 1
}

succeed() {
  as_service rm -f -- "$HA_DIR/last-error" 2>/dev/null || true
  log "$*"
  exit 0
}

# --- read the request -------------------------------------------------------

if [ -L "$HA_DIR" ] || [ ! -d "$HA_DIR" ]; then
  log "no HA directory at $HA_DIR; nothing to do"
  exit 0
fi

# Claim this generation before reading. A concurrent save can then replace
# request without our cleanup deleting it. Do nothing on unrelated path events.
if ! as_service sh -c '
  set -eu
  test -f "$1/request" || exit 1
  tmp=$(mktemp "$1/.request.XXXXXXXX")
  trap '\''rm -f "$tmp"'\'' EXIT HUP INT TERM
  mv -fT -- "$1/request" "$tmp"
  head -c 4097 "$tmp"
' sh "$HA_DIR" >"$PRIV/request" 2>/dev/null; then
  exit 0
fi
[ "$(wc -c <"$PRIV/request")" -le 4096 ] || fail "Refused the HA request: too large."

ACTION=""
INSTALL=""
IFACE=""
VIP=""
VRID=""
PRIORITY=""
PEER=""
PASS=""
PREEMPT=""
WITNESS="0"
SEEN=" "

while IFS= read -r line || [ -n "$line" ]; do
  [ -n "$line" ] || continue
  key=${line%%=*}
  [ "$key" != "$line" ] || fail "Refused the HA request: malformed line."
  value=${line#*=}
  case "$SEEN" in *" $key "*) fail "Refused the HA request: '$key' given twice." ;; esac
  SEEN="$SEEN$key "
  case "$key" in
    action) ACTION=$value ;;
    install) INSTALL=$value ;;
    interface) IFACE=$value ;;
    virtual_address) VIP=$value ;;
    virtual_router_id) VRID=$value ;;
    priority) PRIORITY=$value ;;
    peer_address) PEER=$value ;;
    vrrp_password) PASS=$value ;;
    preempt_delay) PREEMPT=$value ;;
    witness) WITNESS=$value ;;
    *) fail "Refused the HA request: unknown field." ;;
  esac
done <"$PRIV/request"

# --- validation (mirrors daygle-dns-core ha.rs) -----------------------------

is_uint() { # value max
  case "$1" in '' | *[!0-9]*) return 1 ;; esac
  [ "${#1}" -le 5 ] || return 1
  [ "$1" -le "$2" ]
}

is_ipv4() {
  case "$1" in '' | *[!0-9.]*) return 1 ;; esac
  old_ifs=$IFS
  IFS=.
  # shellcheck disable=SC2086 # deliberate split on dots
  set -- $1
  IFS=$old_ifs
  [ "$#" -eq 4 ] || return 1
  for octet in "$@"; do
    is_uint "$octet" 255 || return 1
    [ "${#octet}" -le 3 ] || return 1
  done
  [ "$1" -ne 0 ] && [ "$1" -ne 127 ] && [ "$1" -lt 224 ]
}

is_ipv6() {
  case "$1" in '' | *[!0-9A-Fa-f:]*) return 1 ;; *:*) ;; *) return 1 ;; esac
  [ "${#1}" -le 39 ] || return 1
  case "$1" in ::1 | :: | [Ff][Ff]*) return 1 ;; esac
  return 0
}

is_ip() { is_ipv4 "$1" || is_ipv6 "$1"; }

validate_apply() {
  case "$INSTALL" in 0 | 1) ;; *) fail "Refused the HA request: install must be 0 or 1." ;; esac
  case "$IFACE" in
    '' | [!A-Za-z0-9]* | *[!A-Za-z0-9._-]*) fail "Refused the HA request: bad interface name." ;;
  esac
  [ "${#IFACE}" -le 15 ] || fail "Refused the HA request: interface name too long."
  addr=${VIP%/*}
  prefix=${VIP#*/}
  [ "$addr" != "$VIP" ] || fail "Refused the HA request: the virtual address needs a prefix length."
  if is_ipv4 "$addr"; then
    is_uint "$prefix" 32 || fail "Refused the HA request: bad prefix length."
  elif is_ipv6 "$addr"; then
    is_uint "$prefix" 128 || fail "Refused the HA request: bad prefix length."
  else
    fail "Refused the HA request: bad virtual address."
  fi
  is_uint "$VRID" 255 && [ "$VRID" -ge 1 ] || fail "Refused the HA request: virtual_router_id must be 1-255."
  case "$PRIORITY" in 150 | 100) ;; *) fail "Refused the HA request: priority must be 150 or 100." ;; esac
  is_ip "$PEER" || fail "Refused the HA request: bad peer address."
  [ "$PEER" != "$addr" ] || fail "Refused the HA request: the peer cannot be the virtual address."
  case "$PASS" in *[!A-Za-z0-9._+=@%!-]*) fail "Refused the HA request: bad VRRP password." ;; esac
  [ "${#PASS}" -le 8 ] || fail "Refused the HA request: the VRRP password is longer than 8 characters."
  is_uint "$PREEMPT" 1000 || fail "Refused the HA request: preempt_delay must be 0-1000."
  case "$WITNESS" in 0 | 1) ;; *) fail "Refused the HA request: witness must be 0 or 1." ;; esac
}

# --- actions ----------------------------------------------------------------

# One word of the keepalived script line: as is when it is plain, else in
# single quotes (keepalived splits the line itself; no shell runs it). A path
# holding a quote cannot be written safely, so it is refused.
script_word() {
  case "$1" in
    *[\'\"]*) fail "Refused the HA request: the path $1 holds a quote." ;;
    *[!A-Za-z0-9/._+:-]*) printf "'%s'" "$1" ;;
    *) printf '%s' "$1" ;;
  esac
}

render() {
  exe_word="$(script_word "$EXE")"
  config_word="$(script_word "$CONFIG_FILE")"
  printf '%s\n' "$HEADER"
  printf 'global_defs {\n    enable_script_security\n    script_user %s\n}\n\n' "$SERVICE_USER"
  printf 'vrrp_script daygle_dns_check {\n    script "%s ha-check --config %s"\n' "$exe_word" "$config_word"
  printf '    interval 2\n    timeout 2\n    fall 2\n    rise 2\n    weight -60\n}\n\n'
  if [ "$WITNESS" = "1" ]; then
    # No weight: while it fails the instance is in FAULT and releases the
    # address, whatever the peer does.
    printf 'vrrp_script daygle_dns_witness {\n    script "%s ha-check --config %s --witness"\n' "$exe_word" "$config_word"
    printf '    interval 1\n    timeout 1\n    fall 1\n    rise 1\n}\n\n'
  fi
  printf 'vrrp_instance DAYGLE_DNS {\n    state BACKUP\n'
  printf '    interface %s\n    virtual_router_id %s\n    priority %s\n' "$IFACE" "$VRID" "$PRIORITY"
  printf '    advert_int 1\n    preempt_delay %s\n' "$PREEMPT"
  printf '    unicast_peer {\n        %s\n    }\n' "$PEER"
  if [ -n "$PASS" ]; then
    printf '    authentication {\n        auth_type PASS\n        auth_pass %s\n    }\n' "$PASS"
  fi
  printf '    virtual_ipaddress {\n        %s dev %s\n    }\n' "$VIP" "$IFACE"
  printf '    track_script {\n        daygle_dns_check\n'
  if [ "$WITNESS" = "1" ]; then
    printf '        daygle_dns_witness\n'
  fi
  printf '    }\n'
  printf '    notify "%s"\n}\n' "$NOTIFY_SCRIPT"
}

has_header() { [ -f "$1" ] && [ "$(head -n 1 "$1")" = "$HEADER" ]; }

install_keepalived() {
  command -v keepalived >/dev/null 2>&1 && return 0
  [ "$INSTALL" = "1" ] || fail "keepalived is not installed. Install it (apt install keepalived / dnf install keepalived) or allow Daygle to install it."
  log "installing keepalived"
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends keepalived >&2 \
      || { apt-get update >&2 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends keepalived >&2; } \
      || fail "Could not install keepalived with apt-get."
  elif command -v dnf >/dev/null 2>&1; then
    dnf -y install keepalived >&2 || fail "Could not install keepalived with dnf."
  elif command -v yum >/dev/null 2>&1; then
    yum -y install keepalived >&2 || fail "Could not install keepalived with yum."
  else
    fail "keepalived is not installed and no supported package manager (apt-get, dnf) was found."
  fi
  command -v keepalived >/dev/null 2>&1 || fail "keepalived is still not installed."
}

apply() {
  validate_apply
  install_keepalived
  render >"$PRIV/keepalived.conf"
  # keepalived refuses check/notify scripts writable by anyone but root,
  # and reports why; surface that rather than a silent no-op.
  if ! keepalived -t -f "$PRIV/keepalived.conf" >"$PRIV/check.log" 2>&1; then
    fail "keepalived rejected the configuration: $(tail -n 5 "$PRIV/check.log" | tr '\n' ' ')"
  fi
  mkdir -p "$KEEPALIVED_DIR"
  if [ -f "$KEEPALIVED_CONF" ] && ! has_header "$KEEPALIVED_CONF"; then
    backup="$KEEPALIVED_CONF.before-daygle-dns"
    [ -e "$backup" ] || cp -p "$KEEPALIVED_CONF" "$backup"
    log "kept the existing keepalived.conf as $backup"
  fi
  # Root only: it holds the VRRP password, and only keepalived reads it.
  install -m 0600 -o root -g root "$PRIV/keepalived.conf" "$KEEPALIVED_CONF.daygle-new" 2>/dev/null \
    || install -m 0600 "$PRIV/keepalived.conf" "$KEEPALIVED_CONF.daygle-new"
  mv -f "$KEEPALIVED_CONF.daygle-new" "$KEEPALIVED_CONF"

  # Let the DNS server bind the floating address while the peer holds it.
  mkdir -p "$(dirname "$SYSCTL_FILE")"
  printf '%s\nnet.ipv4.ip_nonlocal_bind = 1\nnet.ipv6.ip_nonlocal_bind = 1\n' "$HEADER" >"$SYSCTL_FILE"
  chmod 0644 "$SYSCTL_FILE"
  sysctl -q -p "$SYSCTL_FILE" >/dev/null 2>&1 \
    || sysctl -q -w net.ipv4.ip_nonlocal_bind=1 >/dev/null 2>&1 || true

  systemctl enable --quiet keepalived 2>/dev/null || true
  if systemctl is-active --quiet keepalived; then
    systemctl reload keepalived || systemctl restart keepalived \
      || fail "keepalived did not reload: see journalctl -u keepalived."
  else
    systemctl start keepalived || fail "keepalived did not start: see journalctl -u keepalived."
  fi
  succeed "keepalived configured on $IFACE for $VIP (priority $PRIORITY)"
}

disable() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now --quiet keepalived 2>/dev/null || true
  fi
  if has_header "$KEEPALIVED_CONF"; then
    rm -f "$KEEPALIVED_CONF"
    if [ -f "$KEEPALIVED_CONF.before-daygle-dns" ]; then
      mv -f "$KEEPALIVED_CONF.before-daygle-dns" "$KEEPALIVED_CONF"
    fi
  fi
  if has_header "$SYSCTL_FILE"; then
    rm -f "$SYSCTL_FILE"
  fi
  as_service rm -f -- "$HA_DIR/state" "$HA_DIR/keepalived.conf.staged" 2>/dev/null || true
  succeed "keepalived stopped and Daygle's configuration removed"
}

case "$ACTION" in
  apply) apply ;;
  disable) disable ;;
  *) fail "Refused the HA request: unknown action." ;;
esac
