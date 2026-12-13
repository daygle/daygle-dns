#!/usr/bin/env bash
# Offline release selection and publication tests. Never call the real gh.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed -n '/^ready_release() {/,/^}/p' install.sh >"$tmp/select"
echo ready_release >>"$tmp/select"
export GITHUB_REF_NAME=v1.0.133 GITHUB_REPOSITORY=example/test
export FAKE="$tmp"
mkdir "$tmp/stage"
(
    cd "$tmp/stage"
    for file in daygle-dns-linux-x86_64 daygle-dns-models.tar.gz daygle-starter.bin starter-training.txt \
        all-MiniLM-L6-v2-int8.onnx minilm-tokenizer.json minilm-centroids.json; do
        echo fixture >"$file"
    done
    for file in daygle-dns-linux-x86_64 daygle-dns-models.tar.gz; do
        sha256sum "$file" >"$file.sha256"
    done
    echo '{"version":"1.0.133"}' >manifest.json
)
cat >"$tmp/gh" <<'MOCK'
#!/usr/bin/env bash
set -eu
echo "$*" >>"$FAKE/calls"
case "$1 $2" in
    'release view') test -f "$FAKE/meta" || exit 1; echo fixture ;;
    'release create') echo '{"draft":true,"assets":[]}' >"$FAKE/meta" ;;
    'api fixture') cat "$FAKE/meta" ;;
    'release upload')
        shift 3
        for file in "$@"; do
            [[ $file != --* ]] || break
            digest=$(sha256sum "$file")
            jq --arg name "$file" --arg digest "sha256:${digest%% *}" \
                '.assets += [{name:$name,state:"uploaded",size:1,digest:$digest}]' \
                "$FAKE/meta" >"$FAKE/next"
            mv "$FAKE/next" "$FAKE/meta"
        done
        if [[ ${BAD_DIGEST:-} ]]; then sed -i 's/sha256:/bad:/' "$FAKE/meta"; fi ;;
    'release edit') touch "$FAKE/published" ;;
    *) exit 2 ;;
esac
MOCK
chmod +x "$tmp/gh"
export PATH="$tmp:$PATH"
if BAD_DIGEST=1 bash scripts/publish-release.sh "$tmp/stage"; then exit 1; fi
test ! -e "$tmp/published"
if grep -q release-ready "$tmp/calls"; then exit 1; fi
rm "$tmp/meta"
bash scripts/publish-release.sh "$tmp/stage"
test -e "$tmp/published"
grep -q 'release create .*--draft' "$tmp/calls"
grep -q 'release edit .*--draft=false' "$tmp/calls"
jq '. + {draft:false,prerelease:false,tag_name:"v1.0.133"} |
    [., (. | .tag_name="v1.0.132" | .assets |= map(select(.name!="release-ready.sha256")))]' \
    "$tmp/meta" >"$tmp/list"
select_tag() { jq "$1" "$tmp/list" | sh "$tmp/select"; }
test "$(select_tag '.')" = v1.0.133
for filter in '.[0].draft=true' '.[0].prerelease=true' '.[0].tag_name="v1.0.134-rc1"' \
    '.[0].assets[0].size=0' '.[0].assets[0].state="starter"' 'del(.[0].assets[-1])'; do
    test "$(select_tag "$filter")" = v1.0.132
done
if select_tag '[]'; then exit 1; fi
if select_tag '{"message":"rate limited"}' 2>/dev/null; then exit 1; fi
