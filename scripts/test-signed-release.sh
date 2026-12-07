#!/bin/sh
# Local integration test: real signatures, fake network and service control.
set -eu
src="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
temp="$(mktemp -d)"
trap 'rm -rf -- "$temp"' EXIT
key="$temp/test-private.pem"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$key" 2>/dev/null
openssl pkey -in "$key" -pubout -out "$temp/test-public.pem" 2>/dev/null
commit=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
digest() { sha256sum "$1" | cut -d' ' -f1; }

for test_case in valid bad-signature missing-signature wrong-tag changed-installer changed-models below-floor missing-key writable-policy outdated; do
    fixture="$temp/$test_case"
    updates="$fixture/updates"
    stage="$updates/staging"
    mkdir -p "$stage" "$fixture/models" "$fixture/gui" "$fixture/bin"
    chmod 0700 "$fixture"
    exe="$fixture/daygle-dns"
    version=9.9.0
    test "$test_case" != outdated || version=10.0.0
    printf '#!/bin/sh\nprintf "daygle-dns %s\\n"\n' "$version" > "$exe"
    chmod +x "$exe"
    cp "$temp/test-public.pem" "$fixture/release-signing.pub"
    floor=9.9.0
    test "$test_case" != below-floor || floor=10.0.0
    printf '%s\n' "$floor" > "$fixture/release-signing-required"
    cat > "$fixture/install.sh" <<'INSTALLER'
#!/bin/sh
# DAYGLE_DNS_GUI_UPDATE_SAFE_V1
# DAYGLE_DNS_SIGNED_SOURCE_V1
set -eu
test "$DAYGLE_DNS_SIGNED_TAG" = v9.9.9
test "$DAYGLE_DNS_SIGNED_COMMIT" = "$EXPECTED_COMMIT"
: > "$FIXTURE/installer-executed"
INSTALLER

    manifest="$fixture/daygle-dns-release-v1.txt"
    tag=v9.9.9
    test "$test_case" != wrong-tag || tag=v9.9.8
    printf 'DAYGLE-DNS-RELEASE-V1\ntag %s\ncommit %s\ninstaller %s\nmodels %064d\nbinary %064d\n' \
        "$tag" "$commit" "$(digest "$fixture/install.sh")" 1 2 > "$manifest"
    openssl dgst -sha256 -sign "$key" -out "$manifest.sig" "$manifest"
    case "$test_case" in
        bad-signature) printf 'bad signature' > "$manifest.sig" ;;
        missing-signature) rm -- "$manifest.sig" ;;
        changed-installer) printf 'changed installer' > "$fixture/install.sh" ;;
        missing-key) rm -- "$fixture/release-signing.pub" ;;
        writable-policy) chmod 0666 "$fixture/release-signing-required" ;;
    esac

    kind=install
    test "$test_case" != changed-models || kind=models
    printf 'Service staging is not an authorization.\n' > "$stage/apply.bin"
    printf '{"kind":"%s","version":"9.9.9","sha256":"%s"}\n' \
        "$kind" "$(digest "$stage/apply.bin")" > "$stage/apply.json"
    : > "$updates/request"
    sed "s|__DAYGLE_DNS_EXE__|$exe|;s|__DAYGLE_DNS_UPDATES_DIR__|$updates|;s|__DAYGLE_DNS_MODELS_DIR__|$fixture/models|;s|__DAYGLE_DNS_USER__|$(id -un)|" \
        "$src/crates/daygle-dns-api/src/update-apply.sh" > "$fixture/apply.sh"

    cat > "$fixture/bin/curl" <<'CURL'
#!/bin/sh
set -eu
out=''
previous=''
url=''
for arg in "$@"; do
    if [ "$previous" = -o ]; then out=$arg; fi
    url=$arg
    previous=$arg
done
printf '%s\n' "$url" >> "$FIXTURE/requests"
case "$url" in
    https://github.com/daygle/daygle-dns/releases/download/v9.9.9/daygle-dns-release-v1.txt|\
    https://github.com/daygle/daygle-dns/releases/download/v9.9.9/daygle-dns-release-v1.txt.sig|\
    https://github.com/daygle/daygle-dns/releases/download/v9.9.9/install.sh)
        cp -- "$FIXTURE/${url##*/}" "$out" ;;
    http://*/api/health|https://*/api/health) exit 0 ;;
    *) exit 1 ;;
esac
CURL
    cat > "$fixture/bin/systemctl" <<'SYSTEMCTL'
#!/bin/sh
: > "$FIXTURE/service-called"
if [ "$1" = show ]; then echo 0; fi
SYSTEMCTL
    for cmd in git tar; do
        printf '#!/bin/sh\n: > "$FIXTURE/%s-called"\nexit 1\n' "$cmd" > "$fixture/bin/$cmd"
    done
    printf '#!/bin/sh\nexit 0\n' > "$fixture/bin/sleep"
    chmod +x "$fixture/bin/"*
    : > "$fixture/requests"
    result=0
    PATH="$fixture/bin:$PATH" FIXTURE="$fixture" EXPECTED_COMMIT="$commit" \
        DAYGLE_DNS_UPDATE_DIR="$fixture/gui" \
        sh "$fixture/apply.sh" > "$fixture/output" 2>&1 || result=$?
    if [ "$test_case" = valid ]; then
        if [ "$result" -ne 0 ] || [ ! -f "$fixture/installer-executed" ]; then
            cat "$fixture/output" "$fixture/gui/apply.log" >&2 || true
            echo "Valid signed release was not applied ($result)." >&2
            exit 1
        fi
    else
        test "$result" -ne 0
        test ! -e "$fixture/installer-executed"
        test ! -e "$fixture/service-called"
    fi
    if grep -Eq 'raw.githubusercontent.com|\.tar\.gz\.sha256' "$fixture/requests"; then
        echo "$test_case accessed an unsigned fallback." >&2
        exit 1
    fi
    test ! -e "$fixture/git-called"
    test ! -e "$fixture/tar-called"
    test ! -e "$updates/request.processing"
    printf '%s: passed\n' "$test_case"
done
