"""The signer installer, install.sh, rendered from install.sh.tmpl next to this file.

One template and one renderer, used in two places:
  - the engine serves it at /install.sh for the image in CDP_SIGNER_IMAGE (engine/api.py);
  - the public signer repo's release workflow attaches it to each GitHub release, for that release's digest:
      python3 -m stego_core.installer --image ghcr.io/stegopay/signer:X.Y.Z@sha256:<digest> --engine https://api.stegopay.com
Same inputs give the same bytes, so the script the engine serves can be checked against the release asset's sha256.

Standard library only: the release workflow runs it without installing anything. The setup token is never an input:
it is the script's command-line argument, so it never ends up in the file."""
import argparse
import os
import re
import sys

REPO = "StegoPay/signer"
ISSUER = "https://token.actions.githubusercontent.com"
TEMPLATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "install.sh.tmpl")
PINNED = re.compile(r"ghcr\.io/stegopay/signer:(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}")
# no quotes, $, backticks, backslashes or whitespace: the URL goes inside a double-quoted shell string
_ENGINE = re.compile(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*")

# Sigstore's own cosign image, used when cosign isn't installed on the merchant's server. Pinned by the digest of its
# multi-arch index (linux/amd64, arm64 and others). Sigstore documents the image at
# https://docs.sigstore.dev/cosign/system_config/installation/#container-images and signs it from its release build
# as keyless@projectsigstore.iam.gserviceaccount.com. To bump: take the tag of the new cosign release, then
#   crane digest ghcr.io/sigstore/cosign/cosign:vX.Y.Z
#   cosign verify ghcr.io/sigstore/cosign/cosign@<digest> \
#     --certificate-identity keyless@projectsigstore.iam.gserviceaccount.com --certificate-oidc-issuer https://accounts.google.com
COSIGN_IMAGE = "ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d"


def version(image: str) -> str:
    return PINNED.fullmatch(image).group(1)


def identity(image: str) -> str:
    """The subject of the certificate the release workflow signs with: its own path at the pushed tag."""
    return f"https://github.com/{REPO}/.github/workflows/release.yml@refs/tags/v{version(image)}"


def release_url(image: str) -> str:
    return f"https://github.com/{REPO}/releases/tag/v{version(image)}"


def render(image: str, engine: str) -> str:
    """install.sh for one pinned signer image and the engine's public URL (no trailing slash)."""
    if not PINNED.fullmatch(image):
        raise ValueError("image must be ghcr.io/stegopay/signer:X.Y.Z@sha256:<digest>")
    if not _ENGINE.fullmatch(engine):
        raise ValueError("engine must be a plain http(s) URL with no trailing slash")
    with open(TEMPLATE, encoding="utf-8", newline="") as f:
        text = f.read()
    for key, value in (("__ENGINE__", engine), ("__IMAGE__", image), ("__SIGNER_IDENTITY__", identity(image)),
                       ("__SIGNER_ISSUER__", ISSUER), ("__SIGNER_RELEASE__", release_url(image)),
                       ("__SIGNER_VERSION__", version(image)), ("__COSIGN_IMAGE__", COSIGN_IMAGE)):
        text = text.replace(key, value)
    left = re.search(r"__[A-Z_]+__", text)
    if left:
        raise ValueError(f"placeholder {left.group(0)} left in the template")
    return text


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python3 -m stego_core.installer", description="Render install.sh to stdout.")
    p.add_argument("--image", required=True, help="ghcr.io/stegopay/signer:X.Y.Z@sha256:<digest>")
    p.add_argument("--engine", required=True, help="the engine's public URL, e.g. https://api.stegopay.com")
    a = p.parse_args(argv)
    try:
        out = render(a.image, a.engine)
    except ValueError as e:
        print(f"installer: {e}", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(out.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
