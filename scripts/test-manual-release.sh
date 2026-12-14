#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GITHUB_REPOSITORY=example/test GITHUB_REF=refs/heads/main
export GITHUB_SHA=0123456789012345678901234567890123456789 RELEASE_TAG=v1.0.133
export CALLS="$tmp/calls"
cat >"$tmp/gh" <<'MOCK'
#!/usr/bin/env bash
echo "$*" >>"$CALLS"
case "$*" in
    'api repos/example/test/releases/latest --jq .tag_name') echo v1.0.132 ;;
    'api --method POST repos/example/test/git/refs -f ref=refs/tags/v1.0.133 -f sha=0123456789012345678901234567890123456789 --silent') test -z "${EXISTING:-}" ;;
    'api repos/example/test/git/ref/tags/v1.0.133 --jq .object.sha') echo "${EXISTING:-}" ;;
    *) exit 2 ;;
esac
MOCK
chmod +x "$tmp/gh"
export PATH="$tmp:$PATH"
run() { bash scripts/manual-release.sh "$@"; }
run check
for tag in v1.0.131 v1.0.132 v1.0.0133 v1.0.134-rc1 1.0.133 'v1.0.133;false'; do
    if RELEASE_TAG="$tag" run tag 2>/dev/null; then exit 1; fi
done
if GITHUB_REF=refs/heads/other run tag 2>/dev/null; then exit 1; fi
if grep -q POST "$CALLS"; then exit 1; fi
run tag
grep -q 'POST .*ref=refs/tags/v1.0.133 .*sha=0123456789012345678901234567890123456789' "$CALLS"
EXISTING="$GITHUB_SHA" run tag
if EXISTING=other run tag 2>/dev/null; then exit 1; fi
