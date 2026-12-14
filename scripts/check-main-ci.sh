#!/usr/bin/env bash
# Release gate: the tagged commit must have a successful CI run on main. The
# checks a release does not repeat (fmt, clippy, msrv, openapi, fuzz) count
# only through that run, so a red, missing or running one stops the release.
set -euo pipefail
sha=${GITHUB_SHA:?}
repo=${GITHUB_REPOSITORY:?}
runs=$(gh api "repos/$repo/actions/workflows/ci.yml/runs?head_sha=$sha&event=push")
# A previous green run must not mask a newer failure or pending run.
if jq -e '[.workflow_runs[] | select(.head_branch == "main")]
        | max_by(.run_number) | .status == "completed" and .conclusion == "success"' <<<"$runs" >/dev/null; then
    echo "CI on main passed for $sha."
    exit 0
fi
jq -r '.workflow_runs[] | select(.head_branch == "main")
        | "\(.status)/\(.conclusion // "-") \(.html_url)"' <<<"$runs" >&2 || true
echo "::error::No green CI run on main for $sha. Merge it to main, then wait for or re-run its CI." >&2
exit 1
