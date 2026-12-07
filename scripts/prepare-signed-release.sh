#!/bin/sh
# Prepare, but do not sign or publish, the exact files for an offline signer.
set -eu

if [ "$#" -ne 2 ]; then
    echo "Usage: sh scripts/prepare-signed-release.sh vX.Y.Z ASSET_DIRECTORY" >&2
    exit 2
fi
tag=$1
dir=$2
if ! printf '%s\n' "$tag" | grep -Eq '^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'; then
    echo "Expected a stable release tag (vX.Y.Z)." >&2
    exit 2
fi
commit=$(git rev-parse --verify "refs/tags/$tag^{commit}")
binary="$dir/daygle-dns-linux-x86_64"
models="$dir/daygle-dns-models.tar.gz"
[ -s "$binary" ] && [ -s "$models" ] || {
    echo "The verified prebuilt binary and models bundle must already be in $dir." >&2
    exit 1
}

# Read the installer from the exact local tag, never the current worktree.
installer=$(mktemp "$dir/.release-installer.XXXXXX")
manifest=$(mktemp "$dir/.release-manifest.XXXXXX")
trap 'rm -f -- "$installer" "$manifest"' EXIT
git show "$commit:install.sh" > "$installer"
grep -qxF '# DAYGLE_DNS_GUI_UPDATE_SAFE_V1' "$installer"
grep -qxF '# DAYGLE_DNS_SIGNED_SOURCE_V1' "$installer"

digest() {
    sum=$(sha256sum -- "$1") || return 1
    printf '%s\n' "${sum%% *}"
}
installer_digest=$(digest "$installer")
models_digest=$(digest "$models")
binary_digest=$(digest "$binary")
printf 'DAYGLE-DNS-RELEASE-V1\ntag %s\ncommit %s\ninstaller %s\nmodels %s\nbinary %s\n' \
    "$tag" "$commit" "$installer_digest" "$models_digest" "$binary_digest" > "$manifest"

chmod 0644 "$installer" "$manifest"
mv -f -- "$installer" "$dir/install.sh"
mv -f -- "$manifest" "$dir/daygle-dns-release-v1.txt"
printf 'Prepared %s (%s). No signature was made and nothing was uploaded.\n' "$tag" "$commit"
