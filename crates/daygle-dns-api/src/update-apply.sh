#!/usr/bin/env sh
# Daygle DNS - root-side apply step for in-place updates.
#
# Started by systemd: the daygle-dns-update.path watcher fires whenever the
# unprivileged service account drops a `request` marker into the updates dir,
# and daygle-dns-update.service runs this script as root (a short oneshot).
#
# It performs the ONLY privileged work an update needs - swap the binary,
# restart the unit, health-check, roll back on failure - and writes its
# progress to the same <temp>/daygle-dns-update/state.json the console polls
# (plus its own log as apply.log next to it).
# No sudo, no setuid, no capability gymnastics: the privileged step is a
# normal root systemd unit, so the service account itself never gains any
# rights beyond the staging dir it already owns.
#
# Contract (paths baked by install.sh via __DAYGLE_DNS_EXE__/
# __DAYGLE_DNS_UPDATES_DIR__/__DAYGLE_DNS_MODELS_DIR__/__DAYGLE_DNS_USER__):
#   <updates>/request               - empty trigger marker (created atomically
#                                     by the updater after staging completes)
#   <updates>/staging/apply.json   - {"kind":"install|models|ollama","version":"x.y.z","sha256":"<64hex>"}
#   <updates>/staging/apply.bin    - the staged installer script (kind=install),
#                                     models bundle tar.gz (kind=models), or
#                                     the action word (kind=ollama:
#                                     install|update|remove)
#
# Only the fixed staging paths are ever touched (the manifest cannot select a
# path). The manifest's sha256 is written by the same unprivileged account
# that writes apply.bin, so it only proves the copy is intact - never that
# the content is genuine. Root therefore trusts nothing it did not fetch
# itself: kind=install runs an installer root downloads from the canonical
# repository, and kind=models validates the release bundle before extracting
# it. Enrolled hosts require a detached signature and a pinned key; legacy
# hosts still use the HTTPS-only path. Any other
# kind - including the retired binary-swap "release" kind - is refused.

set -eu

EXE="__DAYGLE_DNS_EXE__"
UPDATES_DIR="__DAYGLE_DNS_UPDATES_DIR__"
MODELS_DIR="__DAYGLE_DNS_MODELS_DIR__"
SERVICE_USER="__DAYGLE_DNS_USER__"
AUTOMATIC=false
STATE_KIND=unknown
STAGING="$UPDATES_DIR/staging"
REQ="$UPDATES_DIR/request"
DIR="${DAYGLE_DNS_UPDATE_DIR:-/tmp/daygle-dns-update}"

# The manifest may only install AI model files with these exact flat names
# (mirrors update.rs MODEL_FILES). Nothing in a manifest or a bundle ever
# selects another path.
MODEL_WHITELIST="daygle-starter.bin starter-training.txt all-MiniLM-L6-v2-int8.onnx minilm-tokenizer.json minilm-centroids.json"
# Flat marker recording which release the installed model files came from
# (mirrors update.rs MODEL_VERSION_FILE); the console's AI page shows it.
MODEL_VERSION_FILE="bundle-version"

# Canonical sources, fixed here (the same ones install.sh itself uses): root
# never takes a URL, or content it runs, from the service-writable dirs.
REPO_SLUG="daygle/daygle-dns"
INSTALLER_URL="https://raw.githubusercontent.com/$REPO_SLUG/main/install.sh"
REPO_URL="https://github.com/$REPO_SLUG.git"
RELEASE_BASE_URL="https://github.com/$REPO_SLUG/releases/download"

# Download over HTTPS only (redirects included) as root.
root_fetch() { # url dest
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    # wget follows a redirect to HTTP whatever its options say: send plain
    # HTTP to a proxy that is not there.
    http_proxy=http://127.0.0.1:1 no_proxy='' \
      wget -q --https-only --tries=3 -O "$2" "$1"
  else
    return 1
  fi
}

# This step runs as root, but $DIR (and everything under $UPDATES_DIR) is
# writable by the unprivileged service account. Staging and progress file
# operations run with that account's privileges; private copies are made
# before verification. Swapping a path cannot redirect a root write or slip
# an unverified binary past the checksum.
PRIV="$(mktemp -d)"
trap 'rm -rf "$PRIV"' EXIT HUP INT TERM
LOG="$PRIV/apply.log"
: >"$LOG"

# Only publish into the workspace when it is a real directory (the service
# creates it before requesting an update); never create it as root, which
# would leave a root-owned workspace the service cannot use.
PUBLISH=1
if [ -L "$DIR" ] || [ ! -d "$DIR" ]; then
  PUBLISH=0
fi

# Never access service-writable paths with root privileges: even a checked
# directory can be replaced with a symlink before the next operation.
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

# Publish through the service account, which can access the destination but
# cannot redirect root into writing to a privileged path.
publish() { # private-file name
  [ "$PUBLISH" -eq 1 ] || return 0
  as_service sh -c '
    set -eu
    dir=$1
    name=$2
    tmp=$(mktemp "$dir/.daygle-update.XXXXXXXX")
    trap '\''rm -f "$tmp"'\'' EXIT HUP INT TERM
    cat > "$tmp"
    chmod 0644 "$tmp"
    mv -fT -- "$tmp" "$dir/$name"
  ' sh "$DIR" "$2" < "$1" 2>/dev/null || true
}

log() {
  printf '[daygle-dns-update] %s\n' "$*" >>"$LOG"
  { cp -f "$LOG" "$PRIV/apply.log.pub" && publish "$PRIV/apply.log.pub" apply.log; } || true
}

# Escape a message for embedding in a JSON string (see update.sh).
json_escape() {
  # Terminal colour codes (install.sh colours its log lines) and any other
  # control or non-ASCII bytes are dropped first: unescaped, they made the
  # JSON invalid (or cut a character in half), and the console then read
  # the running update as idle.
  printf '%s' "$1" | sed "s/$(printf '\033')\[[0-9;?]*[A-Za-z]//g" | tr -cd '\11\12\40-\176' \
    | sed 's/\\/\\\\/g; s/"/\\"/g; s/	/\\t/g' | awk '{
    gsub(/\\n/, "\\\\n");
    gsub(/\\r/, "\\\\r");
    if (NR == 1) printf "%s", $0;
    else printf "\\n%s", $0;
  }'
}

# Write state atomically (temp file + rename) so status polls never observe a
# half-written file.
state() { # phase message
  printf '{"kind":"%s","phase":"%s","pid":%s,"started_at":"%s","message":"%s","exit_code":0,"automatic":%s}\n' \
    "$STATE_KIND" "$1" "$$" "$(date -u +%FT%TZ)" "$(json_escape "$2")" "$AUTOMATIC" > "$PRIV/state.json" \
    && publish "$PRIV/state.json" state.json
}

fail() { # message
  printf '{"kind":"%s","phase":"error","pid":%s,"started_at":"%s","message":"%s","exit_code":1,"automatic":%s}\n' \
    "$STATE_KIND" "$$" "$(date -u +%FT%TZ)" "$(json_escape "$1")" "$AUTOMATIC" > "$PRIV/state.json" \
    && publish "$PRIV/state.json" state.json
}

# Most recent meaningful line of an arbitrary log file (see the installer
# branch, which streams the installer's last line as state).
last_log_error_from_file() {
  tail -n 8 "$1" 2>/dev/null | tr '\r' '\n' | grep -v '^[[:space:]]*$' | tail -n 1 | cut -c1-200
}

# The API endpoint the health check probes, read from the [api] section of
# the config file next to the models dir (defaults: 127.0.0.1:5380). A
# hard-coded port/host would fail the check - and roll back every update - on
# hosts whose console listens elsewhere. Only digits / address characters are
# accepted from the (service-writable) file.
CONFIG_FILE="${MODELS_DIR%/*}/daygle-dns.toml"
api_setting() { # key
  as_service awk -v key="$1" '
    /^\[api\][[:space:]]*$/ { in_api = 1; next }
    /^\[/ { in_api = 0 }
    in_api {
      line = $0
      sub(/#.*/, "", line)
      if (line ~ "^[[:space:]]*" key "[[:space:]]*=") {
        sub(/^[^=]*=[[:space:]]*/, "", line)
        gsub(/["[:space:]]/, "", line)
        print line
        exit
      }
    }
  ' "$CONFIG_FILE" 2>/dev/null || true
}
API_PORT="$(api_setting port)"
case "$API_PORT" in ''|*[!0-9]*) API_PORT=5380 ;; esac
API_HOST="$(api_setting listen)"
case "$API_HOST" in
  ''|0.0.0.0|*[!0-9A-Fa-f.:]*) API_HOST=127.0.0.1 ;;
  ::) API_HOST='[::1]' ;;
  *:*) API_HOST="[$API_HOST]" ;;
esac
HEALTH_URL="http://$API_HOST:$API_PORT/api/health"

# Wait up to 90 s for the service to come up. The console answering
# /api/health proves it. The console may not be where the config file says
# (moved to another port or HTTPS-only in Settings, which the database holds),
# so the unit staying active under one process for 20 s proves it too: a
# start that fails exits and is restarted under a new process.
health_check() {
  i=0
  pid=""
  steady=0
  while [ $i -lt 90 ]; do
    sleep 1
    i=$((i + 1))
    if ! systemctl is-active --quiet daygle-dns 2>/dev/null; then
      pid=""
      steady=0
      continue
    fi
    if curl -fsS --max-time 2 "$HEALTH_URL" >/dev/null 2>&1; then
      return 0
    fi
    now="$(systemctl show daygle-dns -p MainPID --value 2>/dev/null || true)"
    if [ -n "$now" ] && [ "$now" != 0 ] && [ "$now" = "$pid" ]; then
      steady=$((steady + 1))
      if [ $steady -ge 20 ]; then
        log "service up (pid $now) without the console answering at $HEALTH_URL"
        return 0
      fi
    else
      pid="$now"
      steady=0
    fi
  done
  return 1
}

MODEL_HEALTH_PATH="/api/ai/model-health"
MODEL_PROBE_FILE="$PRIV/model-probe.json"

# The service writes a fresh token here at every start; presenting it is
# what lets this step score models without a console login. Read through the
# service account (the directory is its own) and re-read after a restart.
model_probe_token() {
  as_service cat -- "$STAGING/model-probe.token" 2>/dev/null | tr -cd '0-9a-f' | head -c 128
}

# One probe request: plain HTTP first, then HTTPS for a console that only
# listens with TLS (its certificate is often self-signed, and the request
# never leaves this host).
model_probe_request() { # method [body file]
  token="$(model_probe_token)"
  for scheme in http https; do
    if [ "$1" = POST ]; then
      out="$(curl -fsS -k --max-time 10 -X POST -H 'Content-Type: application/json' \
        -H "X-Daygle-Model-Probe: $token" --data-binary @"$2" \
        "$scheme://$API_HOST:$API_PORT$MODEL_HEALTH_PATH" 2>>"$PRIV/model-probe.err")" \
        && { printf '%s' "$out"; return 0; }
    else
      out="$(curl -fsS -k --max-time 10 -H "X-Daygle-Model-Probe: $token" \
        "$scheme://$API_HOST:$API_PORT$MODEL_HEALTH_PATH" 2>>"$PRIV/model-probe.err")" \
        && { printf '%s' "$out"; return 0; }
    fi
  done
  return 1
}

# The saved baseline body. Posting that same body after the restart scores
# the new model on exactly the names the old one saw, even if the scanner
# recorded more verdicts in between.
model_probe_get() {
  model_probe_request GET
}

model_probe_post() { # baseline json file
  model_probe_request POST "$1"
}

# Why a probe gave nothing usable, for the log: the request error, or the
# reason the endpoint gave.
model_probe_why() { # response body
  reason="$(printf '%s' "$1" | sed -n 's/.*"reason":"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -n "$reason" ]; then
    printf '%s' "$reason"
  elif [ -s "$PRIV/model-probe.err" ]; then
    tail -n 1 "$PRIV/model-probe.err"
  else
    printf 'no answer'
  fi
}

# Held-out names the model reads as non-threats, or empty when the probe is
# unavailable (AI disabled, no model, an older binary). An unavailable probe
# must never block an update.
model_probe_lost() { # response body
  body="$1"
  case "$body" in
    *'"available":true'*) ;;
    *) return 0 ;;
  esac
  printf '%s' "$body" | tr -d '[:space:]' | sed -n 's/.*"lost":\([0-9][0-9]*\).*/\1/p' | head -n 1
}

# Checksum of a file (empty when unreadable).
file_sha() {
  (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1" 2>/dev/null) | cut -d' ' -f1 | tr -d '[:space:]'
}

# The signing trust root is installed separately by the operator, next to
# this root-owned helper. Either file enables fail-closed behavior, even if
# its counterpart is accidentally deleted. Never read keys from staging.
HELPER_DIR="$(dirname -- "$0")"
RELEASE_PUBKEY="$HELPER_DIR/release-signing.pub"
RELEASE_FLOOR="$HELPER_DIR/release-signing-required"
SIGNED_RELEASE=0

has_signing_policy() {
  [ -e "$RELEASE_FLOOR" ] || [ -L "$RELEASE_FLOOR" ] ||
    [ -e "$RELEASE_PUBKEY" ] || [ -L "$RELEASE_PUBKEY" ]
}

# This helper is a Linux systemd oneshot (root in production). Protect the
# key, policy and their containing directory from non-owner writes.
owner_controls() {
  [ ! -L "$1" ] || return 1
  actual="$(stat -c '%u %a' -- "$1")" || return 1
  [ "${actual%% *}" = "$(id -u)" ] || return 1
  case "${actual#* }" in
    *[2367]?|*[2367]) return 1 ;;
  esac
}

release_version() {
  printf '%s\n' "$1" | grep -Eq '^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'
}

# Both operands are checked by release_version before arithmetic.
version_at_least() {
  awk -v candidate="$1" -v floor="$2" 'BEGIN {
    split(candidate, c, "."); split(floor, f, ".");
    for (i = 1; i <= 3; i++) {
      if (c[i] + 0 > f[i] + 0) exit 0;
      if (c[i] + 0 < f[i] + 0) exit 1;
    }
    exit 0;
  }'
}

verify_signed_release() {
  [ -f "$RELEASE_PUBKEY" ] && [ -f "$RELEASE_FLOOR" ] &&
    owner_controls "$HELPER_DIR" && owner_controls "$RELEASE_PUBKEY" &&
    owner_controls "$RELEASE_FLOOR" || return 1
  release_version "$VERSION" || return 1
  minimum="$(cat -- "$RELEASE_FLOOR")" || return 1
  release_version "$minimum" && version_at_least "$VERSION" "$minimum" || return 1
  # Reject replays older than the installed server as well as the configured
  # floor. An administrator can still do an explicit manual rollback.
  current="$("$EXE" --version 2>/dev/null | awk '$1 == "daygle-dns" && NF == 2 {print $2; exit}')" || return 1
  release_version "$current" && version_at_least "$VERSION" "$current" || return 1

  command -v openssl >/dev/null 2>&1 || return 1
  manifest_url="$RELEASE_BASE_URL/v${VERSION}/daygle-dns-release-v1.txt"
  # Make private, bounded downloads before parsing anything. A missing
  # signature is an error, not permission to use the legacy update path.
  (ulimit -f 8; root_fetch "$manifest_url" "$PRIV/release.txt") >>"$LOG" 2>&1 &&
    (ulimit -f 8; root_fetch "$manifest_url.sig" "$PRIV/release.sig") >>"$LOG" 2>&1 || return 1
  openssl dgst -sha256 -verify "$RELEASE_PUBKEY" -signature "$PRIV/release.sig" "$PRIV/release.txt" >>"$LOG" 2>&1 || return 1

  fields="$(LC_ALL=C awk -v tag="v$VERSION" '
    function hex(s, n) { return length(s) == n && s ~ /^[0-9a-f]+$/ }
    NR == 1 && $0 == "DAYGLE-DNS-RELEASE-V1" { magic = 1; next }
    NR == 2 && $0 == "tag " tag { matched = 1; next }
    NR == 3 && NF == 2 && $1 == "commit" && hex($2, 40) { commit = $2; next }
    NR == 4 && NF == 2 && $1 == "installer" && hex($2, 64) { installer = $2; next }
    NR == 5 && NF == 2 && $1 == "models" && hex($2, 64) { models = $2; next }
    NR == 6 && NF == 2 && $1 == "binary" && hex($2, 64) { binary = $2; next }
    { bad = 1 }
    END {
      if (bad || NR != 6 || !magic || !matched || !commit || !installer || !models || !binary) exit 1;
      print commit, installer, models;
    }' "$PRIV/release.txt")" || return 1
  read -r RELEASE_COMMIT SIGNED_INSTALLER_SHA SIGNED_MODELS_SHA <<EOF
$fields
EOF
}

reject_signed_release() {
  log "signed release v${VERSION} failed verification: $1"
  as_service rm -f -- "$REQ.processing"
  fail "Signed release v${VERSION} rejected: $1. See apply.log."
  exit 1
}

# Nothing pending: the marker's own rename/removal events can re-trigger this
# unit; a run without a request is a clean no-op.
if ! as_service test -f "$REQ"; then
  exit 0
fi

# Consume the marker as the service user: its parent directory is writable
# and can be swapped after any check.
as_service mv -fT -- "$REQ" "$REQ.processing" || exit 1

MANIFEST="$STAGING/apply.json"
STAGED_BIN="$STAGING/apply.bin"
# Verify and install a root-private copy, never the service-writable file.
BIN="$PRIV/apply.bin"

if ! as_service test -f "$MANIFEST" || ! as_service test -f "$STAGED_BIN" \
   || as_service test -L "$STAGED_BIN" \
   || ! as_service cat -- "$STAGED_BIN" > "$BIN"; then
  log "request present but staged manifest/binary missing"
  as_service rm -f -- "$REQ.processing"
  fail "the update was requested but its staged manifest or binary is missing. Re-run the update from the console; if it persists, re-run the installer."
  exit 1
fi

if ! as_service cat -- "$MANIFEST" > "$PRIV/apply.json"; then
  log "cannot read staged manifest"
  as_service rm -f -- "$REQ.processing"
  fail "the staged manifest could not be read. Re-run the update from the console."
  exit 1
fi
VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$PRIV/apply.json" | head -n 1)"
SHA256="$(sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$PRIV/apply.json" | head -n 1)"
KIND="$(sed -n 's/.*"kind"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$PRIV/apply.json" | head -n 1)"
if [ "$KIND" = install ] && grep -q '"automatic"[[:space:]]*:[[:space:]]*true' "$PRIV/apply.json"; then
  AUTOMATIC=true
fi
BAD=""
case "$KIND" in
  install|models|ollama) STATE_KIND="$KIND" ;;
  *) BAD="unsupported update kind '$KIND' in the update manifest" ;;
esac

# Strict validation of the manifest: version is dotted numerics only; sha256
# is exactly 64 hex chars. Nothing in the manifest ever selects a path.
if [ -z "$BAD" ]; then
  case "$VERSION" in
    ''|*[!0-9.]*|*..*|.*|*.) BAD="invalid version '$VERSION' in the update manifest" ;;
  esac
fi
if [ -z "$BAD" ]; then
  case "$SHA256" in
    ''|*[!0-9a-fA-F]*) BAD="invalid sha256 in the update manifest" ;;
  esac
fi
if [ -z "$BAD" ] && [ "${#SHA256}" -ne 64 ]; then
  BAD="invalid sha256 length in the update manifest"
fi
if [ -n "$BAD" ]; then
  log "rejecting update: $BAD"
  as_service rm -f -- "$REQ.processing"
  fail "the staged update was rejected (${BAD}). Re-run the update from the console."
  exit 1
fi

ACTUAL="$( (sha256sum "$BIN" 2>/dev/null || shasum -a 256 "$BIN" 2>/dev/null) | cut -d' ' -f1 | tr -d '[:space:]')"
if [ -z "$ACTUAL" ] || [ "$ACTUAL" != "$SHA256" ]; then
  log "rejecting update: sha256 mismatch (expected $SHA256)"
  as_service rm -f -- "$REQ.processing"
  fail "the staged binary failed checksum verification - refusing to install it. Re-run the update from the console."
  exit 1
fi

# ---- local Ollama server ----------------------------------------------
# kind=ollama: install, update or remove the local Ollama server the AI's
# language-model reader uses. The staged file holds only the action word,
# checked here against a fixed list; the work is done by ollama-setup.sh,
# which the installer put root-owned beside this helper (never a script
# from the service-writable dirs). Progress streams into the shared state
# like an installer run; the DNS service itself is not touched.
if [ "$KIND" = "ollama" ]; then
  ACTION="$(tr -cd '[:lower:]' < "$BIN" | head -c 16)"
  case "$ACTION" in
    install|update|remove) ;;
    *)
      log "rejecting Ollama request: unknown action"
      as_service rm -f -- "$REQ.processing" "$MANIFEST" "$STAGED_BIN"
      fail "the Ollama request named an unknown action."
      exit 1
      ;;
  esac
  SETUP="$(dirname -- "$0")/ollama-setup.sh"
  if [ ! -f "$SETUP" ] || [ -L "$SETUP" ] || [ "$(stat -c %u "$SETUP" 2>/dev/null)" != "$(id -u)" ]; then
    log "ollama-setup.sh missing beside the apply helper"
    as_service rm -f -- "$REQ.processing" "$MANIFEST" "$STAGED_BIN"
    fail "this installation has no Ollama setup helper yet. Update Daygle DNS (or re-run its installer), then try again."
    exit 1
  fi
  case "$ACTION" in
    install) WHAT="Installing Ollama" ;;
    update) WHAT="Updating Ollama" ;;
    *) WHAT="Removing Ollama" ;;
  esac
  state applying "$WHAT..."
  log "Ollama: $ACTION"
  : > "$PRIV/ollama-exit"
  (
    rc=0
    HOME="${HOME:-/root}" sh "$SETUP" "$ACTION" >>"$LOG" 2>&1 || rc=$?
    printf '%s' "$rc" > "$PRIV/ollama-exit"
  ) &
  WORKER="$!"
  LAST="$WHAT..."
  while kill -0 "$WORKER" 2>/dev/null; do
    sleep 3
    STEP="$(tail -n 20 "$LOG" 2>/dev/null | tr '\r' '\n' | grep '^\[ollama-setup\]' | tail -n 1 | sed 's/^\[ollama-setup\] //' | cut -c1-160)"
    NEW="Ollama: ${STEP:-working...}"
    if [ "$NEW" != "$LAST" ]; then
      LAST="$NEW"
      state applying "$LAST"
    fi
  done
  RC="$(cat "$PRIV/ollama-exit" 2>/dev/null || true)"
  case "$RC" in ''|*[!0-9]*) RC=1 ;; esac
  as_service rm -f -- "$REQ.processing" "$MANIFEST" "$STAGED_BIN"
  LAST_LINE="$(tail -n 20 "$LOG" 2>/dev/null | grep '^\[ollama-setup\]' | tail -n 1 | sed 's/^\[ollama-setup\] //' | cut -c1-200)"
  if [ "$RC" -eq 0 ]; then
    log "Ollama $ACTION finished"
    state "done" "Ollama: ${LAST_LINE:-$ACTION finished}"
    exit 0
  fi
  fail "Ollama ${ACTION} failed${LAST_LINE:+: $LAST_LINE}. Details in apply.log."
  exit 1
fi

if has_signing_policy; then
  SIGNED_RELEASE=1
  verify_signed_release || reject_signed_release "check the signature, signing policy, version and OpenSSL installation"
fi

# ---- installer-run update ---------------------------------------------
# The canonical installer script (install.sh) from the repository's main
# branch - the same one-line install an operator would run by hand - run
# here as root through this dedicated oneshot. Configuration-affecting
# rewrites ([api] listen, console accounts) are disabled for this run via
# DAYGLE_DNS_GUI_UPDATE=1; the deployment's own config file is never touched.
#
# The service account staged its own copy, but root never runs that: a
# compromised service account could stage any script with a matching
# manifest checksum and so run code as root. Root downloads the installer
# itself from the canonical URL (or, without a downloader, takes it from a
# fresh clone of the canonical repository) into its private dir. Real deployment
# paths are handed in via the environment the installer already accepts
# (PREFIX/CONFIG_DIR/DATA_DIR/SERVICE_USER/PRIV_LIB_DIR), derived from the
# paths the installer baked into this helper - so a customised install is
# updated in place, not reset to the defaults.
if [ "$KIND" = "install" ]; then
  state applying "Running the full installer (this can take several minutes)..."
  log "running the canonical installer for v${VERSION}"

  unset DAYGLE_DNS_SIGNED_TAG DAYGLE_DNS_SIGNED_COMMIT || true
  if [ "$SIGNED_RELEASE" -eq 1 ]; then
    if ! (ulimit -f 4096; root_fetch "$RELEASE_BASE_URL/v${VERSION}/install.sh" "$PRIV/install.sh") >>"$LOG" 2>&1 ||
       [ "$(file_sha "$PRIV/install.sh")" != "$SIGNED_INSTALLER_SHA" ] ||
       ! grep -qxF '# DAYGLE_DNS_SIGNED_SOURCE_V1' "$PRIV/install.sh"; then
      reject_signed_release "the tagged installer is missing, does not match its signed hash, or cannot pin its source"
    fi
    DAYGLE_DNS_SIGNED_TAG="v${VERSION}"
    DAYGLE_DNS_SIGNED_COMMIT="$RELEASE_COMMIT"
    export DAYGLE_DNS_SIGNED_TAG DAYGLE_DNS_SIGNED_COMMIT
  elif root_fetch "$INSTALLER_URL" "$PRIV/install.sh" 2>>"$LOG" && [ -s "$PRIV/install.sh" ]; then
    :
  elif command -v git >/dev/null 2>&1 \
       && git clone --depth 1 "$REPO_URL" "$PRIV/repo" >>"$LOG" 2>&1 \
       && cp -f "$PRIV/repo/install.sh" "$PRIV/install.sh"; then
    :
  else
    log "cannot fetch the canonical installer from $INSTALLER_URL"
    as_service rm -f -- "$REQ.processing"
    fail "the update service could not download the canonical installer ($INSTALLER_URL). Check this host's network access to GitHub and retry."
    exit 1
  fi
  # Older installers access service-owned paths as root. Do not run one
  # until the canonical installer explicitly supports the safe update mode.
  if ! grep -qxF '# DAYGLE_DNS_GUI_UPDATE_SAFE_V1' "$PRIV/install.sh"; then
    log "canonical installer lacks the safe GUI update contract"
    as_service rm -f -- "$REQ.processing"
    fail "the canonical installer does not support safe GUI updates yet; update manually on a trusted host."
    exit 1
  fi
  chmod 0700 "$PRIV/install.sh"

  # Deployment layout from the baked-in helper paths (mirroring how
  # install.sh configures the placeholder substitutions).
  PREFIX="$(dirname "$(dirname "$EXE")")"
  CONFIG_DIR="$(dirname "$MODELS_DIR")"
  DATA_DIR="$(dirname "$UPDATES_DIR")"
  PRIV_LIB_DIR="$(dirname -- "$0")"
  export PREFIX CONFIG_DIR DATA_DIR SERVICE_USER PRIV_LIB_DIR
  # systemd starts this oneshot without HOME; rustup/cargo (and the
  # installer's `set -u`) need it, so give the installer root's home.
  HOME="${HOME:-/root}"
  export HOME
  # The installer's LAN-GUI section rebinds [api] listen to 0.0.0.0 and may
  # write console accounts - explicitly not wanted here ("update the app,
  # keep the operator's settings").
  export DAYGLE_DNS_GUI_UPDATE=1
  export DAYGLE_DNS_EXPECTED_TAG="v${VERSION}"
  unset DAYGLE_DNS_ADMIN_USER DAYGLE_DNS_ADMIN_PASSWORD DAYGLE_DNS_LAN_GUI DAYGLE_DNS_NO_DEPS || true

  # The checkout and release build take gigabytes: keep them off /tmp,
  # which many distributions mount as a small tmpfs (RAM).
  if [ -z "${TMPDIR:-}" ] && [ -d /var/tmp ]; then
    BUILD_TMP=/var/tmp
  else
    BUILD_TMP="${TMPDIR:-/tmp}"
  fi

  # Keep the binary the service runs now, to put back if the new one does
  # not come up. Prefer the running image: a previous update can have
  # replaced the file while this server kept running from the old inode.
  ROLLBACK="$PRIV/rollback.bin"
  BACKUP_SRC="$EXE"
  MAINPID="$(systemctl show daygle-dns -p MainPID --value 2>/dev/null || true)"
  case "$MAINPID" in
    ''|0) ;;
    *) if [ -r "/proc/$MAINPID/exe" ]; then BACKUP_SRC="/proc/$MAINPID/exe"; fi ;;
  esac
  if ! cp -f "$BACKUP_SRC" "$ROLLBACK" 2>>"$LOG"; then
    ROLLBACK=""
    log "could not keep a copy of the current binary; a failed update cannot be rolled back"
  fi

  # Put the kept binary back and restart; false when there is nothing to
  # roll back (no copy, or the installer never replaced the binary).
  rollback_binary() {
    [ -n "$ROLLBACK" ] && [ -s "$ROLLBACK" ] || return 1
    [ "$(file_sha "$ROLLBACK")" != "$(file_sha "$EXE")" ] || return 1
    state rolling_back "The update did not come up - restoring the previous version..."
    log "rolling back $EXE to the previous binary"
    install -m 0755 "$ROLLBACK" "$EXE.rollback" 2>>"$LOG" && mv -f "$EXE.rollback" "$EXE" || return 1
    systemctl restart daygle-dns 2>>"$LOG" || true
    return 0
  }

  # Run in the background so progress can be streamed: the installer's last
  # log line becomes the state message the console shows while it clones,
  # builds and installs (several minutes on a small host).
  : > "$PRIV/installer-exit"
  # (`|| rc=$?`: under `set -e` a failing installer would otherwise end the
  # subshell before its exit code is recorded, and every failure read as 1.)
  (
    rc=0
    TMPDIR="$BUILD_TMP" sh "$PRIV/install.sh" >>"$LOG" 2>&1 || rc=$?
    printf '%s' "$rc" > "$PRIV/installer-exit"
  ) &
  WORKER="$!"

  LAST="Installer: hand-off accepted"
  state applying "$LAST"
  while kill -0 "$WORKER" 2>/dev/null; do
    sleep 3
    STEP="$(tail -n 20 "$LOG" 2>/dev/null | tr '\r' '\n' | grep -v '^[[:space:]]*$' | tail -n 1 | cut -c1-160)"
    NEW="Installer: ${STEP:-working...}"
    if [ "$NEW" != "$LAST" ]; then
      LAST="$NEW"
      state applying "$LAST"
    fi
  done

  RC="$(cat "$PRIV/installer-exit" 2>/dev/null || true)"
  case "$RC" in ''|*[!0-9]*) RC=1 ;; esac

  if [ "$RC" -eq 0 ]; then
    # The installer restarts the service itself; require that it is back
    # and healthy, as with every other apply kind.
    state restarting "Installer finished - checking the restarted service..."
    if health_check; then
      as_service rm -f -- "$REQ.processing" "$MANIFEST" "$STAGED_BIN"
      log "installer completed v${VERSION} and health check passed"
      state "done" "Full update installed by the canonical installer and verified successfully (v${VERSION})."
      exit 0
    fi
    as_service rm -f -- "$REQ.processing" "$MANIFEST" "$STAGED_BIN"
    log "health check failed after installing v${VERSION}"
    if rollback_binary; then
      if health_check; then
        fail "v${VERSION} was installed but did not come up, so the previous version was restored and is running again. Details in apply.log."
      else
        fail "v${VERSION} did not come up, and neither did the restored previous version. Check 'systemctl status daygle-dns' (details in apply.log)."
      fi
    else
      if [ -n "$ROLLBACK" ] && [ -s "$ROLLBACK" ] && [ "$(file_sha "$ROLLBACK")" = "$(file_sha "$EXE")" ]; then
        if health_check; then
          fail "v${VERSION} failed its health check, but the previous binary was already in place and the service recovered. Details in apply.log."
        else
          fail "v${VERSION} failed its health check; the previous binary was already in place, but the service still did not pass its health check. Check 'systemctl status daygle-dns' (details in apply.log)."
        fi
      else
        fail "the installer completed but the service health check failed, and no previous binary could be restored. Check 'systemctl status daygle-dns' (details in apply.log)."
      fi
    fi
    exit 1
  fi

  # The installer failed. If it got as far as replacing the binary, put the
  # previous one back; either way make sure the service is running.
  STOP="$(last_log_error_from_file "$LOG")"
  as_service rm -f -- "$REQ.processing" "$MANIFEST" "$STAGED_BIN"
  if rollback_binary; then
    if health_check; then
      WHAT="the previous version was restored and passed its health check"
    else
      WHAT="the previous version was restored but did not pass its health check"
    fi
  else
    systemctl start daygle-dns 2>>"$LOG" || true
    if [ -n "$ROLLBACK" ] && [ -s "$ROLLBACK" ] && [ "$(file_sha "$ROLLBACK")" = "$(file_sha "$EXE")" ]; then
      if health_check; then
        WHAT="the installer left the previous binary unchanged and the service passed its health check"
      else
        WHAT="the installer left the previous binary unchanged but the service did not pass its health check"
      fi
    elif health_check; then
      WHAT="the previous version could not be restored, though the service passed its health check"
    else
      WHAT="the previous version could not be restored and the service did not pass its health check"
    fi
  fi
  fail "the full installer failed (exit ${RC})${STOP:+ - last installer message: $STOP}; ${WHAT}. Details in apply.log."
  exit 1
fi

# ---- model file operations ---------------------------------------------
# The model directory belongs to the service account. It can replace paths
# (including symlinks) while an update is in progress.
model_write() { # source name: read the private source before dropping privileges
  as_service sh -c '
    set -eu
    dir=$1
    name=$2
    tmp=$(mktemp "$dir/.daygle-model.XXXXXXXX")
    trap '\''rm -f "$tmp"'\'' EXIT HUP INT TERM
    cat > "$tmp"
    chmod 0644 "$tmp"
    mv -fT -- "$tmp" "$dir/$name"
  ' sh "$MODELS_DIR" "$2" < "$1"
}

restore_models() {
  restored=0
  for f in $VALID; do
    if [ -f "$PRIV/model-backup/$f" ]; then
      # A file the run left unchanged is already the backup: keep its
      # timestamp rather than rewrite the same bytes.
      if [ "$(file_sha "$PRIV/model-backup/$f")" = "$(file_sha "$MODELS_DIR/$f")" ]; then
        continue
      fi
      model_write "$PRIV/model-backup/$f" "$f" || restored=1
      # A successful write is not proof of the old bytes: verify what is now
      # in place against the backup before calling the rollback complete.
      want="$(file_sha "$PRIV/model-backup/$f")"
      got="$(file_sha "$MODELS_DIR/$f")"
      if [ -z "$want" ] || [ "$want" != "$got" ]; then
        log "restored model $f does not match its backup"
        restored=1
      fi
    else
      as_service rm -f -- "$MODELS_DIR/$f" || restored=1
    fi
  done
  [ "$restored" -eq 0 ]
}

# ---- models-only update ------------------------------------------------
# The staged file is a tar.gz bundle containing manifest.json + whitelisted
# model files. Install them INTO $MODELS_DIR, chmod/chown for the service
# account, restart, health-check and roll the files back on failure. The
# binary path below never runs for this kind.
if [ "$KIND" = "models" ]; then
  state applying "Applying AI model files (v${VERSION})..."
  log "applying models bundle v${VERSION} into $MODELS_DIR"

  # The manifest checksum only proves the staged copy is intact; the bundle
  # is genuine only if it matches the checksum published with the release,
  # fetched here by root (before root extracts anything from it).
  PUBLISHED="$PRIV/models.sha256"
  WANT_BUNDLE=""
  if [ "$SIGNED_RELEASE" -eq 1 ]; then
    WANT_BUNDLE="$SIGNED_MODELS_SHA"
  elif root_fetch "$RELEASE_BASE_URL/v${VERSION}/daygle-dns-models.tar.gz.sha256" "$PUBLISHED" 2>>"$LOG"; then
    WANT_BUNDLE="$(cut -d' ' -f1 "$PUBLISHED" 2>/dev/null | tr -d '[:space:]' | tr 'A-F' 'a-f')"
  fi
  if [ -z "$WANT_BUNDLE" ] || [ "$WANT_BUNDLE" != "$(printf '%s' "$ACTUAL" | tr 'A-F' 'a-f')" ]; then
    if [ "$SIGNED_RELEASE" -eq 1 ]; then
      reject_signed_release "the model bundle does not match its signed hash"
    fi
    log "rejecting models bundle: it does not match the checksum published for v${VERSION}"
    as_service rm -f -- "$REQ.processing"
    fail "the staged AI models bundle does not match the checksum published with release v${VERSION} (or it could not be fetched) - refusing to install it."
    exit 1
  fi

  WORK="$PRIV/models"
  mkdir -p "$WORK"
  # --no-same-owner: root must not recreate archive-chosen ownership.
  if ! tar --no-same-owner -xzf "$BIN" -C "$WORK"; then
    log "tar extraction failed for the models bundle"
    as_service rm -f -- "$REQ.processing"
    fail "the staged AI models bundle could not be extracted. Re-run the model update from the console."
    exit 1
  fi

  INNER="$WORK/manifest.json"
  if [ ! -f "$INNER" ] || [ -L "$INNER" ]; then
    log "models bundle is missing its manifest.json"
    as_service rm -f -- "$REQ.processing"
    fail "the staged AI models bundle is missing its internal manifest. Re-run the model update from the console."
    exit 1
  fi

  VALID=""
  for f in $MODEL_WHITELIST; do
    if grep -q "\"name\"[[:space:]]*:[[:space:]]*\"$f\"" "$INNER"; then
      VALID="$VALID $f"
    fi
  done
  if [ -z "$VALID" ]; then
    log "models manifest lists no whitelisted files"
    as_service rm -f -- "$REQ.processing"
    fail "the models bundle manifest lists no installed model files. Re-run the model update from the console."
    exit 1
  fi

  # Verify each file against the manifest's sha256 before installing.
  mkdir -p "$PRIV/model-backup"
  FAILED=""
  for f in $VALID; do
    SRCF="$WORK/$f"
    WANT="$(sed -n "s/.*\"name\"[[:space:]]*:[[:space:]]*\"$f\"[^}]*\"sha256\"[[:space:]]*:[[:space:]]*\"\([0-9a-fA-F]*\)\".*/\1/p" "$INNER" | head -n 1)"
    case "$WANT" in ''|*[!0-9a-fA-F]*) WANT="" ;; esac
    if [ -z "$WANT" ] || [ "${#WANT}" -ne 64 ] || [ -L "$SRCF" ] || [ ! -f "$SRCF" ]; then
      FAILED="$FAILED $f"
      continue
    fi
    ACT="$( (sha256sum "$SRCF" 2>/dev/null || shasum -a 256 "$SRCF" 2>/dev/null) | cut -d' ' -f1 | tr -d '[:space:]')"
    [ "$ACT" = "$WANT" ] || FAILED="$FAILED $f"
  done
  if [ -n "$FAILED" ]; then
    log "rejecting models bundle; failed:${FAILED}"
    as_service rm -f -- "$REQ.processing"
    fail "the staged AI models bundle failed file validation:${FAILED}. Re-run the model update from the console."
    exit 1
  fi

  # How the models in use score on names from held-out threat families,
  # before this bundle replaces them. Empty when the probe is unavailable.
  BASELINE_BODY="$(model_probe_get)" || BASELINE_BODY=""
  BASELINE_LOST="$(model_probe_lost "$BASELINE_BODY")"
  if [ -z "$BASELINE_LOST" ]; then
    # Never silent: an install without the comparison says so.
    log "model probe unavailable ($(model_probe_why "$BASELINE_BODY")); the bundle will install without the held-out threat comparison"
  fi
  if [ -n "$BASELINE_LOST" ]; then
    if ! printf '%s\n' "$BASELINE_BODY" > "$MODEL_PROBE_FILE" 2>>"$LOG"; then
      log "cannot save the baseline model probe; the bundle will install without that comparison"
      BASELINE_LOST=""
    fi
  fi

  # Back up before changing anything. Read through the service account so a
  # symlink cannot make root disclose a file that account cannot read.
  for f in $VALID; do
    if as_service test -e "$MODELS_DIR/$f" || as_service test -L "$MODELS_DIR/$f"; then
      if ! as_service cat -- "$MODELS_DIR/$f" > "$PRIV/model-backup/$f"; then
        log "cannot back up model $f"
        as_service rm -f -- "$REQ.processing"
        fail "the existing AI model $f could not be backed up; no models were changed."
        exit 1
      fi
    fi
  done
  CHANGED=0
  for f in $VALID; do
    # A file already identical to the bundle's is left alone: rewriting it
    # would only give it a new timestamp, and nothing about it changed.
    if as_service test -f "$MODELS_DIR/$f" && [ "$(file_sha "$PRIV/model-backup/$f")" = "$(file_sha "$WORK/$f")" ]; then
      log "model $f unchanged; left in place"
      continue
    fi
    CHANGED=1
    if ! model_write "$WORK/$f" "$f" 2>>"$LOG"; then
      FAILED="$FAILED $f"
      break
    fi
  done
  if [ -n "$FAILED" ]; then
    log "install failed for:${FAILED}"
    as_service rm -f -- "$REQ.processing"
    if restore_models; then
      fail "installing the AI model files failed (${FAILED}); the previous files were restored."
    else
      fail "installing the AI model files failed (${FAILED}), and some previous files could not be restored. Check apply.log and restore from backup."
    fi
    exit 1
  fi

  # Every file already matches this release's (a release often ships the
  # same models as the one before): the bundle is verified and nothing on
  # disk changed, so the running service already uses exactly these files.
  # Record the release without a restart, so an update never pauses DNS
  # just to move the version shown on the AI page.
  if [ "$CHANGED" -eq 0 ]; then
    as_service rm -f -- "$REQ.processing" "$MANIFEST" "$STAGED_BIN"
    if printf '%s\n' "$VERSION" > "$WORK/$MODEL_VERSION_FILE" 2>>"$LOG" \
       && model_write "$WORK/$MODEL_VERSION_FILE" "$MODEL_VERSION_FILE" 2>>"$LOG"; then
      log "models bundle v${VERSION} matches the installed files; recorded it without a restart"
      state "done" "AI model files verified: they already match v${VERSION}, so no restart was needed."
      exit 0
    fi
    fail "the AI model files already match v${VERSION}, but that version could not be recorded. See apply.log."
    exit 1
  fi

  state restarting "Restarting the service to load the new AI models..."
  if ! systemctl restart daygle-dns; then
    log "systemctl restart daygle-dns failed after model install"
    if restore_models; then
      WHAT="the previous model files were restored"
    else
      WHAT="some previous model files could not be restored; restore them from backup"
    fi
    systemctl restart daygle-dns 2>>"$LOG" || true
    as_service rm -f -- "$REQ.processing"
    fail "the new AI models were installed but the service restart failed; ${WHAT}."
    exit 1
  fi

  # Health check: the service must come back and the API answer.
  HEALTHY=0
  if health_check; then HEALTHY=1; fi

  # A bundle can be valid, signed and bootable and still lose detections.
  # Compare the same held-out probe against the pre-install baseline and put
  # the previous files back if the new models read more threats as non-threats.
  NEW_BODY=""
  if [ -n "$BASELINE_LOST" ] && [ -f "$MODEL_PROBE_FILE" ]; then
    NEW_BODY="$(model_probe_post "$MODEL_PROBE_FILE")" || NEW_BODY=""
  fi
  NEW_LOST="$(model_probe_lost "$NEW_BODY")"
  if [ -n "$BASELINE_LOST" ] && [ -z "$NEW_LOST" ]; then
    log "model probe after the install was unavailable ($(model_probe_why "$NEW_BODY")); the held-out threat comparison was skipped"
  fi
  if [ -n "$BASELINE_LOST" ] && [ -n "$NEW_LOST" ] && [ "$NEW_LOST" -gt "$BASELINE_LOST" ]; then
    log "model probe regressed: ${BASELINE_LOST} held-out threat(s) lost before, ${NEW_LOST} after"
    as_service rm -f -- "$REQ.processing" "$MANIFEST" "$STAGED_BIN"
    state rolling_back "The new AI models lost held-out threats - restoring the previous files..."
    if restore_models; then
      WHAT="the previous model files were restored"
    else
      WHAT="some previous model files could not be restored; restore them from backup"
    fi
    systemctl restart daygle-dns 2>>"$LOG" || true
    fail "The new AI models read ${NEW_LOST} held-out threat name(s) as non-threats, up from ${BASELINE_LOST}; ${WHAT}."
    exit 1
  fi

  as_service rm -f -- "$REQ.processing" "$MANIFEST" "$STAGED_BIN"
  if [ "$HEALTHY" -eq 1 ]; then
    # Record the release these files came from: neither fastText nor ONNX
    # stores a version. Only after the health check, so a rolled-back run
    # keeps the previous marker, which still describes the restored files.
    if printf '%s\n' "$VERSION" > "$WORK/$MODEL_VERSION_FILE" 2>>"$LOG"; then
      model_write "$WORK/$MODEL_VERSION_FILE" "$MODEL_VERSION_FILE" 2>>"$LOG" \
        || log "applied the model files but could not record their bundle version"
    fi
    log "applied models bundle v${VERSION} and health check passed"
    state "done" "AI model files updated and verified successfully (v${VERSION})."
    exit 0
  fi

  log "health check failed after model update - rolling back"
  state rolling_back "Model update failed - rolling back the AI model files..."
  if restore_models; then
    WHAT="the previous model files were restored"
  else
    WHAT="some previous model files could not be restored; restore them from backup"
  fi
  systemctl restart daygle-dns 2>>"$LOG" || true
  as_service rm -f -- "$REQ.processing"
  fail "Model update failed: ${WHAT}. Release v${VERSION} did not pass its health check."
  exit 1
fi

# Unreachable: the kind was validated above (install, models or ollama).
fail "unsupported update kind '$KIND'."
exit 1
