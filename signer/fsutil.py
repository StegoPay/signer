"""Files in the signer's data folder keep an owner the signer can read.

The signer runs as uid 10001. A command run with `docker exec -u 0` (or on the host as root) writes files owned by
root, and a root-owned policy.yaml or imported-keys.enc stops the signer at its next start. So everything written into
the data folder gets the owner of seed.json, the one file the signer must always be able to read.
"""

import os
import stat

SEED_FILE = "seed.json"


def owner_of(path: str) -> tuple[int, int]:
    st = os.stat(path)
    return st.st_uid, st.st_gid


def signer_owner(data_dir: str) -> tuple[int, int] | None:
    """(uid, gid) the signer runs as: seed.json's owner, else the data folder's. None if neither exists."""
    for p in (os.path.join(data_dir, SEED_FILE), data_dir):
        try:
            return owner_of(p)
        except OSError:
            continue
    return None


def euid() -> int:
    return os.geteuid()


def chown(path: str, uid: int, gid: int) -> None:
    os.chown(path, uid, gid)


def give(path: str, owner: tuple[int, int] | None) -> None:
    """Make `path` owned by `owner`. Only root can give a file away; anyone else already writes as themselves."""
    if owner is None:
        return
    if owner_of(path) != owner and euid() == 0:
        chown(path, *owner)


def mode_of(path: str) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def replace_text(path: str, text: str, owner: tuple[int, int] | None, mode: int, keep_previous: bool = True) -> None:
    """Write `text` to `path` atomically (temp file, fsync, rename) with this owner and mode. The previous version is
    kept as `<path>.1`, with the same owner and mode."""
    d = os.path.dirname(path) or "."
    tmp = os.path.join(d, f".{os.path.basename(path)}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        give(tmp, owner)
        if keep_previous and os.path.exists(path):
            prev = path + ".1"
            with open(path, "rb") as src, open(prev, "wb") as dst:
                dst.write(src.read())
            os.chmod(prev, mode)
            give(prev, owner)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    dfd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
