#!/usr/bin/env bash
# Offline main-CI gate tests. Never call the real gh.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GITHUB_REPOSITORY=example/test
export GITHUB_SHA=0123456789012345678901234567890123456789
export CALLS="$tmp/calls" STUB="$tmp/stub.json" ERR="$tmp/err"
cat >"$tmp/gh" <<'MOCK'
#!/usr/bin/env bash
echo "$*" >>"$CALLS"
cat "$STUB"
MOCK
chmod +x "$tmp/gh"
export PATH="$tmp:$PATH"
stub() { printf '{"workflow_runs":%s}\n' "$1" >"$STUB"; }
run() { bash scripts/check-main-ci.sh; }
fail() {
    stub "$1"
    if run 2>"$ERR"; then
        echo "::error::the gate accepted $1"
        exit 1
    fi
    grep -q '::error::No green CI run on main' "$ERR"
}

stub '[{"head_branch":"main","status":"completed","conclusion":"success","html_url":"https://example/1"}]'
run
grep -qF "actions/workflows/ci.yml/runs?head_sha=$GITHUB_SHA&event=push" "$CALLS"

fail '[{"head_branch":"main","status":"completed","conclusion":"failure","html_url":"https://example/2"}]'
grep -qF 'completed/failure https://example/2' "$ERR"
fail '[{"head_branch":"main","status":"completed","conclusion":"cancelled"}]'
fail '[{"head_branch":"main","status":"in_progress","conclusion":null,"html_url":"https://example/3"}]'
grep -qF 'in_progress/- https://example/3' "$ERR"
# A green run on another ref for the same commit is not a run on main.
fail '[{"head_branch":"v1.0.133","status":"completed","conclusion":"success","html_url":"https://example/4"}]'
fail '[]'

# Results need not arrive in run number order.
green='{"head_branch":"main","run_number":1,"status":"completed","conclusion":"success"}'
red='{"head_branch":"main","run_number":2,"status":"completed","conclusion":"failure"}'
fail "[$green,$red]"
fail "[$red,$green]"
queued='{"head_branch":"main","run_number":2,"status":"queued"}'
fail "[$green,$queued]"
