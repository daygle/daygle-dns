#!/usr/bin/env bash
# Check at dispatch and again just before tagging the exact tested revision.
set -euo pipefail
tag=${RELEASE_TAG:?}
repo=${GITHUB_REPOSITORY:?}
if [[ $GITHUB_REF != refs/heads/main ]]; then
    echo "::error::Choose main under Use workflow from." >&2
    exit 1
fi
if [[ ! $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    echo "::error::Enter a stable version such as v1.0.133." >&2
    exit 1
fi
latest=$(gh api "repos/$repo/releases/latest" --jq .tag_name)
if [[ ! $latest =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
   [[ $tag == "$latest" ]] ||
   [[ $(printf '%s\n' "$latest" "$tag" | sort -V | tail -1) != "$tag" ]]; then
    echo "::error::Choose a version newer than the latest release ($latest)." >&2
    exit 1
fi
case "$1" in
    check) exit 0 ;;
    tag) ;;
    *) exit 2 ;;
esac

# GITHUB_TOKEN does not trigger a second push workflow. Publication continues
# in this run. Never move an existing tag, including on a failed job retry.
if ! gh api --method POST "repos/$repo/git/refs" -f "ref=refs/tags/$tag" -f "sha=$GITHUB_SHA" --silent; then
    existing=$(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.sha)
    if [[ $existing != "$GITHUB_SHA" ]]; then
        echo "::error::The selected tag already points at a different revision." >&2
        exit 1
    fi
fi
