# Signed Daygle DNS updates (systemd)

An enrolled host authenticates the release before executing the installer as
root or extracting a models bundle. The updater checks a detached OpenSSL
signature against a public key provisioned separately by the operator. It also
checks the signed tag, the installer or model SHA-256, and the minimum version.
The signed installer checks the Git checkout against the signed commit before
building with the checked-in dependency versions.

Hosts that have not enrolled still use the documented HTTPS-only path. The
existing tag workflow does not hold a signing key or publish signatures. The
first signed release and host enrollment are separate operator actions.

## Maintainer: prepare and sign a release

1. On a trusted checkout, verify the local stable tag and the release artifacts
   from the reviewed build. Do not use an unverified repository download as
   authority for what the key should sign.
2. Put the independently checked `daygle-dns-linux-x86_64` and
   `daygle-dns-models.tar.gz` in an asset directory. Run
   `sh scripts/prepare-signed-release.sh vX.Y.Z /path/to/assets`. It writes the
   installer from exactly that local tag and a manifest for that installer,
   commit and the two assets.
3. Inspect the manifest. On the independent signing machine, create the
   detached file with an offline RSA signing key:

   ```sh
   openssl dgst -sha256 -sign /secure/offline-signing-key.pem \
     -out daygle-dns-release-v1.txt.sig daygle-dns-release-v1.txt
   ```

   Keep the private key outside the repository and automated release jobs.
   Publish the public-key fingerprint through a separate trusted channel.
4. Attach `install.sh`, `daygle-dns-release-v1.txt` and
   `daygle-dns-release-v1.txt.sig` to the **same** release tag as the matching
   existing artifacts. Old clients continue to recognize the existing files.
   Enrolled hosts will refuse a release while these assets are missing. Upload
   and verify both the manifest and its signature before directing users to the
   release.

## Operator: enroll an existing host

Install a reviewed updater that supports signing through your trusted
deployment channel first. An old updater cannot gain an independent trust
root by fetching an unsigned update from the same server. Likewise, an
initial `curl | sudo sh` cannot establish this trust; verify the initial
installer and key separately before running anything as root.

Get the public PEM key and verify its fingerprint with the maintainer via
an independent trusted channel. Verify the first signed manifest for the
version you intend to trust. Install the public key and a version floor in
the same root-controlled directory as `update-apply.sh`, normally
`/usr/local/lib/daygle-dns`:

- `release-signing.pub`: trusted RSA public PEM.
- `release-signing-required`: one stable version number without the `v`,
  no lower than the first release you independently verified. For stations
  already running newer models, set the floor accordingly before enrollment.

Both files and the directory must be owned by root and must not be writable
by other accounts. Use regular files, not symlinks. Either filename triggers
enforcement, so an incomplete enrollment stops automatic updates instead of
falling back to HTTPS-only. Check that OpenSSL is installed and test with an
already signed release before relying on unattended updates.

The floor and the installed server version block older releases. They do
not prove that the remote service is serving the newest version, and do not
track a separate high-water mark for models-only updates. Raise the version
floor as appropriate. Rotate the key through the same independent trusted
channel, and use a separately verified manual procedure for any intentional
rollback. This policy is for Daygle release assets; it does not sign the
separate Ollama vendor update.
