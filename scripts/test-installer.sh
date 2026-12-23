#!/usr/bin/env bash
# The scripts that download and install as root: they fetch over HTTPS only,
# redirects included, and never put the admin password in a process argument.
# Offline: runs the scripts' own functions against a local HTTPS server.
set -euo pipefail
tmp=$(mktemp -d)
server=''
trap '[[ -z $server ]] || kill "$server"; rm -rf "$tmp"' EXIT
fail() { echo "::error::$*"; exit 1; }

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost \
    -keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
cat >"$tmp/server.py" <<'PY'
import http.server, os, ssl, sys, threading

tmp = sys.argv[1]

class Plain(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        open(f"{tmp}/plain-http-was-used", "a").close()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"plain")
    def log_message(self, *args): pass

plain = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Plain)

class Secure(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        to = {"/downgrade": f"http://localhost:{plain.server_port}/file",
              "/moved": f"https://localhost:{secure.server_port}/file"}.get(self.path)
        self.send_response(302 if to else 200)
        if to:
            self.send_header("Location", to)
        self.end_headers()
        if not to:
            self.wfile.write(b"secure")
    def log_message(self, *args): pass

secure = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Secure)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(f"{tmp}/cert.pem", f"{tmp}/key.pem")
secure.socket = context.wrap_socket(secure.socket, server_side=True)
threading.Thread(target=plain.serve_forever, daemon=True).start()
with open(f"{tmp}/port.new", "w") as f:
    f.write(str(secure.server_port))
os.rename(f"{tmp}/port.new", f"{tmp}/port")
secure.serve_forever()
PY
python3 "$tmp/server.py" "$tmp" &
server=$!
for _ in $(seq 100); do [[ -s $tmp/port ]] && break; sleep .1; done
base="https://localhost:$(cat "$tmp/port")"

# One downloader at a time, trusting the test certificate. Exempting the host
# from proxies must not open a way to plain HTTP.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
export no_proxy=localhost NO_PROXY=localhost
for tool in curl wget; do
    real=$(command -v "$tool") || fail "$tool is not installed"
    option=--cacert
    [[ $tool == curl ]] || option=--ca-certificate
    mkdir "$tmp/$tool"
    printf '#!/bin/sh\nPATH="%s" exec "%s" %s "%s" "$@"\n' "$PATH" "$real" "$option" "$tmp/cert.pem" \
        >"$tmp/$tool/$tool"
    chmod +x "$tmp/$tool/$tool"
    ln -s "$(command -v cat)" "$tmp/$tool/cat"
done
shell=$(command -v sh)

check() { # script function, called as `function URL FILE` or printing the file
    local script=$1 name=$2 tool body got
    body=$(sed -n "/^$name() {/,/^}/p" "$script")
    [[ -n $body ]] || fail "$script has no $name()"
    for tool in curl wget; do
        for path in file moved downgrade; do
            rm -f "$tmp/out"
            # install.sh's function prints what it fetched.
            PATH="$tmp/$tool" DOWNLOADER=$tool "$shell" -c "
                have_cmd() { command -v \"\$1\" >/dev/null 2>&1; }
                $body
                $name '$base/$path' '$tmp/out' >'$tmp/printed'" 2>/dev/null || true
            got=$(cat "$tmp/out" "$tmp/printed" 2>/dev/null || true)
            if [[ $path == downgrade ]]; then
                [[ -z $got && ! -e $tmp/plain-http-was-used ]] ||
                    fail "$script: $name() followed a redirect to HTTP with $tool"
            else
                [[ $got == secure ]] || fail "$script: $name() did not fetch /$path with $tool"
            fi
        done
    done
    echo "$script: $name() stays on HTTPS"
}
check install.sh download_url
check crates/daygle-dns-api/src/update.sh fetch
check crates/daygle-dns-api/src/update-apply.sh root_fetch
check crates/daygle-dns-api/src/ollama-setup.sh fetch
# No other command fetches from a fixed address (in quotes, it is only shown).
if grep -nE "^[^#\"']*(curl|wget) .*https://" install.sh crates/daygle-dns-api/src/*.sh; then
    fail 'a download that does not go through those functions'
fi

# The admin account install.sh writes: the password reaches the program that
# hashes it on stdin.
mkdir -p "$tmp/prefix/bin"
cat >"$tmp/prefix/bin/daygle-dns" <<STUB
#!/bin/sh
echo "\$@" >>"$tmp/arguments"
read -r password
echo "hash-of-\$password"
STUB
chmod +x "$tmp/prefix/bin/daygle-dns"
account=$(sed -n '/^    if \[ "$PRESERVE_USERS" != "1" \] && \[ -n "${ADMIN_USER/,/^    fi$/p' install.sh)
[[ $account == *hash-password* ]] || fail 'install.sh no longer writes the admin account there'
: >"$tmp/config.toml"
PRESERVE_USERS=0 ADMIN_USER=admin ADMIN_PASSWORD='s3cret pass' PREFIX="$tmp/prefix" \
    CONFIG_FILE="$tmp/config.toml" sh -euc "$account"
grep -qx 'hash-password' "$tmp/arguments" || fail "hashed with: $(cat "$tmp/arguments")"
grep -qxF 'password_hash = "hash-of-s3cret pass"' "$tmp/config.toml" ||
    fail "the account is missing: $(cat "$tmp/config.toml")"
echo 'install.sh: the admin password stays out of the process list'
