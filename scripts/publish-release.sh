#!/usr/bin/env bash
# Run only after CI and both artifact jobs have succeeded on the tagged commit.
set -euo pipefail
cd "$1"
tag=${GITHUB_REF_NAME:?}
repo=${GITHUB_REPOSITORY:?}
[[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]] || exit 1
files=(daygle-dns-linux-x86_64 daygle-dns-linux-x86_64.sha256
       daygle-dns-models.tar.gz daygle-dns-models.tar.gz.sha256 manifest.json
       daygle-starter.bin starter-training.txt all-MiniLM-L6-v2-int8.onnx
       minilm-tokenizer.json minilm-centroids.json)
for name in "${files[@]}"; do
    [[ -s $name && -f $name && ! -L $name ]]
done
for name in daygle-dns-linux-x86_64 daygle-dns-models.tar.gz; do
    [[ $(sha256sum "$name") == "$(cat "$name.sha256")" ]]
done
jq -e --arg version "${tag#v}" '.version == $version' manifest.json >/dev/null
sha256sum "${files[@]}" >release-ready.sha256

release() { gh release "$@" --repo "$repo"; }
flags=()
if [[ $tag == *-* ]]; then flags+=(--prerelease); fi
if ! release view "$tag" --json isDraft >/dev/null 2>&1; then
    release create "$tag" --verify-tag --draft --generate-notes "${flags[@]}"
fi
# Never replace a published set in place. A rerun can resume a draft, or
# complete an empty release created through the GitHub UI.
url=$(release view "$tag" --json apiUrl --jq .apiUrl)
metadata=$(gh api "$url")
if [[ $(jq -r .draft <<<"$metadata") == false ]]; then
    jq -e '.assets | length == 0' <<<"$metadata" >/dev/null || {
        echo "Refusing to overwrite published assets for $tag" >&2
        exit 1
    }
fi
release upload "$tag" "${files[@]}" --clobber
# Compare GitHub's actual uploaded bytes to the staged checksums before
# publishing the final readiness marker. Fail closed if any digest is absent.
verify() {
    local assets name digest
    assets=$(gh api "$url")
    for name in "$@"; do
        digest=$(sha256sum "$name")
        jq -e --arg name "$name" --arg digest "sha256:${digest%% *}" \
            'any(.assets[]; .name == $name and .state == "uploaded" and .digest == $digest)' \
            <<<"$assets" >/dev/null
    done
}
verify "${files[@]}"
release upload "$tag" release-ready.sha256 --clobber
verify release-ready.sha256
if [[ $(jq -r .draft <<<"$metadata") == true ]]; then
    release edit "$tag" --draft=false "${flags[@]}"
fi
