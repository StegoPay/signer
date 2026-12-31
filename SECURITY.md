# Security

The signer holds merchants' keys, so we take reports about it seriously.

**Report privately** through GitHub: this repository's **Security** tab → **Report a vulnerability**.
Please don't open a public issue for anything that could put funds at risk. We'll reply within 3 days.

In scope: anything that lets someone other than the merchant make the signer sign, read or leak the seed,
or bypass `policy.yaml` (assets, caps, fee limits, cold addresses).

## Checking a signer image

Each release is built, pushed and signed by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a
version tag is pushed. The signature is keyless ([Sigstore cosign](https://docs.sigstore.dev/)): GitHub vouches that it
came from that workflow file, in this repository, run for that tag. No one holds a signing key that could leak.

The release page on GitHub (<https://github.com/StegoPay/signer/releases>) gives the image for each version as
`ghcr.io/stegopay/signer:X.Y.Z@sha256:<digest>` and the command to check it. For version 1.6.0, for example:

```bash
cosign verify \
  --certificate-identity 'https://github.com/StegoPay/signer/.github/workflows/release.yml@refs/tags/v1.6.0' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  'ghcr.io/stegopay/signer:1.6.0@sha256:<digest from the release page>'
```

Use the identity exactly as shown, with the version's own tag. Releases before the first signed one have no signature.
`gh attestation verify oci://<image> --repo StegoPay/signer` checks the build provenance as well.

Without cosign installed, the same check runs in Docker with Sigstore's own cosign image, pinned by digest (the one
`install.sh` uses is in its `COSIGN_IMAGE` line):

```bash
docker run --rm 'ghcr.io/sigstore/cosign/cosign:vA.B.C@sha256:<digest>' verify \
  --certificate-identity 'https://github.com/StegoPay/signer/.github/workflows/release.yml@refs/tags/v1.6.0' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  'ghcr.io/stegopay/signer:1.6.0@sha256:<digest from the release page>'
```

**The installer.** `install.sh` runs this check before it pulls or runs the signer, for a new install and for
`update`: with cosign if it's installed, else with that cosign image in Docker. If the check fails or can't run (for
example, the server can't reach `ghcr.io` or `*.sigstore.dev`), it stops. It goes ahead without the check only when
you set `STEGOPAY_SKIP_VERIFY=1`, and then prints a warning saying the signature is not being checked.

From 1.6.2 on, each release has `install.sh` attached, rendered by the release workflow for that release's digest,
with its sha256 in the release notes and in `install.sh.sha256`. StegoPay's API serves the same bytes for the version
it pins, so you can compare the two or install from GitHub alone:

```bash
curl -fsSLO https://github.com/StegoPay/signer/releases/download/vX.Y.Z/install.sh
echo '<sha256 from the release notes>  install.sh' | sha256sum -c -
sh install.sh <setup token>
```

The setup token is a command-line argument, never part of the file, which is why the file can be the same for everyone.

Install and update by digest, never by a tag alone. `:1` and `:latest` still exist so old installs keep working, but a
tag can be pointed at another image and a digest can't.

**What this protects against**

- Someone who can publish to our container registry, but can't push tags to this repository, shipping a different image:
  it won't match the digest, and they can't make a signature for it.
- A tag being moved to another image, or a copy changed by a mirror or proxy on the way to your server.
- A changed dependency: Python packages are installed only if their hashes match `requirements.txt`, and the base image
  is pinned by digest.

**What it doesn't protect against**

- Bad code that is merged here and released. The workflow signs whatever the tag points at, so the signature says where
  an image was built, not that its code is safe. The code is open: read the changes between releases.
- Someone who can push tags to this repository or change its workflow: they can get a valid signature for their own tag.
  We limit who can.
- Our own server being compromised. Our dashboard's install command and `install.sh` come from StegoPay's servers, which
  could serve another digest along with a matching check. Compare the digest with the release page on GitHub, which we
  don't serve, or use the `install.sh` attached to the release (check its sha256 against the release notes).
- Running with `STEGOPAY_SKIP_VERIFY=1`. The signature is then not checked at all.
- Packages that were already bad when we pinned them. Hashes stop later changes, not that. pip also doesn't
  hash-check the build tools it fetches to build `embit`, the one package installed from source.
- A compromise of GitHub, Sigstore or the Python base image itself.
