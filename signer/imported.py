"""Imported keys: deposit keys a merchant brings from an older system, kept encrypted in the data folder.

imported-keys.enc is sealed like seed.json (scrypt + AES-GCM under CDP_SEED_KEY) with its own AAD, and unlike the
seed it is never written unencrypted: these keys have no paper backup, so a plain file on disk is the only copy.
Keys reach this module from stdin or a file (`signer import-keys`), never from the command line.

No function here puts a key in a message, a log line or a repr.
"""

import datetime as dt
import json
import os
import shutil
import time
from dataclasses import asdict, dataclass, field

from stego_core import imported as ik
from stego_core.assets import NETWORKS
from stego_core.keys import KeyPair, Wallet
from signer import fsutil, store

IMPORTED_FILE = "imported-keys.enc"
AAD = b"cdp-imported-v1"
# A seed address imported as if it were foreign would be signed for twice over; look this far into the seed.
SEED_CHECK_INDEXES = 200
MAX_LINES = 100_000


class ImportRefused(ValueError):
    """The import can't go ahead. The message lists what's wrong, never a key."""


@dataclass(frozen=True)
class ImportedKey:
    address: str
    family: str
    networks: tuple
    role: str
    script: str
    fmt: str
    label: str
    added_at: int
    private_key: bytes = field(repr=False)

    def public(self) -> dict:
        return {"address": self.address, "family": self.family, "networks": list(self.networks), "role": self.role,
                "script": self.script, "format": self.fmt, "label": self.label, "added_at": self.added_at}

    def keypair(self) -> KeyPair:
        return KeyPair(ik.ref(self.address), self.address, self.private_key,
                       ik.public_key(self.private_key, self.family))

    def __str__(self) -> str:
        return f"imported {self.role} key {self.family}:{self.address}"


def digest(keys) -> str:
    return ik.inventory_digest(k.public() for k in keys)


# ------------------------------------------------------------------ reading input
def parse_lines(lines, label: str, now: int | None = None) -> list[ImportedKey]:
    """One JSON object per line: {"network", "address", "role", "format", "key"[, "networks"]} ("format" may be left
    out: it is read from the key's shape). Every line is checked
    (the key must make the stated address) before anything is accepted; all problems are reported together."""
    if not isinstance(label, str) or not 0 < len(label) <= 64:
        raise ImportRefused("--label is required (up to 64 characters), e.g. coindrop:100015")
    now = int(now or time.time())
    out, problems, seen = [], [], set()
    for n, raw in enumerate(lines, 1):
        if n > MAX_LINES:
            problems.append(f"more than {MAX_LINES} lines: import in parts")
            break
        raw = raw.strip()
        if not raw:
            continue
        try:
            out.append(_parse_one(raw, label, now))
        except ImportRefused as e:
            problems.append(f"line {n}: {e}")
            continue
        if out[-1].address in seen:
            problems.append(f"line {n}: {out[-1].address} is listed twice")
        seen.add(out[-1].address)
    if problems:
        raise ImportRefused("\n".join(problems[:50]) + (f"\n... and {len(problems) - 50} more" if len(problems) > 50 else ""))
    if not out:
        raise ImportRefused("no keys given")
    return out


def _parse_one(raw: str, label: str, now: int) -> ImportedKey:
    try:
        d = json.loads(raw)
    except Exception:
        raise ImportRefused("not valid JSON (one object per line)") from None
    if not isinstance(d, dict):
        raise ImportRefused("not a JSON object")
    return parse_record(d, label, now)


def parse_record(d: dict, label: str, now: int) -> ImportedKey:
    """One key: {"network", "address", "key"[, "role", "format", "networks"]}. The key must make the address. No
    message here quotes the key, the format field or the address as given (a swapped column would put a key there):
    only the address the key makes, which is public."""
    network, address = d.get("network"), d.get("address")
    if not isinstance(address, str) or not 0 < len(address) <= 100:
        raise ImportRefused("address missing")
    if network not in NETWORKS:
        raise ImportRefused(f"unknown network {str(network)[:20]!r}")
    family = NETWORKS[network].family
    if family not in ik.IMPORT_FAMILIES:
        raise ImportRefused(f"{network} keys can't be imported yet (only {', '.join(ik.IMPORT_FAMILIES)})")
    role = d.get("role", "deposit")
    if role not in ik.ROLES:
        raise ImportRefused(f"role must be one of {', '.join(ik.ROLES)}")
    networks = d.get("networks", [n.id for n in NETWORKS.values() if n.family == family])
    if not isinstance(networks, list) or not networks or \
            any(n not in NETWORKS or NETWORKS[n].family != family for n in networks):
        raise ImportRefused(f"networks must list {family} networks only")
    try:
        priv = ik.parse_key(family, d.get("format"), d.get("key"))
    except ik.BadKey as e:
        raise ImportRefused(str(e)) from None
    made = ik.address_for_key(family, priv)
    if made != address:
        raise ImportRefused(f"the key does not match the address on that line (the key makes {made}): exported for "
                            "the wrong address, or columns swapped?")
    fmt = d.get("format") or ik.detect_format(family, d.get("key"))
    return ImportedKey(address, family, tuple(sorted(set(networks))), role, ik.SCRIPT[family], fmt, label, now, priv)


def merge(existing: list[ImportedKey], new: list[ImportedKey], wallet: Wallet) -> tuple[list[ImportedKey], int, int]:
    """(all keys, added, skipped). The same key again is skipped, so running an import twice is safe."""
    by_addr = {(k.family, k.address): k for k in existing}
    seed = _seed_addresses(wallet, {k.family for k in new})
    merged, added, skipped, problems = list(existing), 0, 0, []
    for k in new:
        if k.address in seed.get(k.family, ()):
            problems.append(f"{k.address} comes from this signer's own recovery phrase: it is not an imported key")
            continue
        old = by_addr.get((k.family, k.address))
        if old is None:
            merged.append(k)
            by_addr[(k.family, k.address)] = k
            added += 1
        elif old.private_key != k.private_key:
            problems.append(f"{k.address} is already imported with a different key")
        elif old.role != k.role:
            problems.append(f"{k.address} is already imported as a {old.role} key")
        else:
            skipped += 1
    if problems:
        raise ImportRefused("\n".join(problems[:50]))
    return merged, added, skipped


def _seed_addresses(wallet: Wallet, families) -> dict[str, set[str]]:
    out = {}
    for f in families:
        if f == "solana":   # ed25519: no shared chain to walk, each account on its own
            deps = [wallet.deposit_key(f, i).address for i in range(SEED_CHECK_INDEXES)]
        else:
            deps = wallet.deposit_addresses(f, SEED_CHECK_INDEXES)
        out[f] = {wallet.hot_key(f).address, *deps}
    return out


# ------------------------------------------------------------------ the encrypted file
def _encode(keys: list[ImportedKey]) -> bytes:
    return json.dumps({"v": 1, "keys": [{**k.public(), "key": k.private_key.hex()} for k in keys]}).encode()


def _decode(plain: bytes) -> list[ImportedKey]:
    doc = json.loads(plain)
    out = []
    for r in doc["keys"]:
        priv = bytes.fromhex(r["key"])
        if ik.address_for_key(r["family"], priv) != r["address"]:
            raise ValueError(f"imported key file is damaged: the key for {r['address']} doesn't match it")
        out.append(ImportedKey(r["address"], r["family"], tuple(r["networks"]), r["role"], r["script"], r["format"],
                               r["label"], int(r["added_at"]), priv))
    return out


def load_file(path: str, seed_key: str | None) -> list[ImportedKey]:
    with open(path) as f:
        doc = json.load(f)
    if doc.get("kind") != "imported-keys":
        raise ValueError(f"{os.path.basename(path)} is not an imported-keys file")
    return _decode(store.unseal(doc, seed_key, AAD))


def load(data_dir: str, seed_key: str | None) -> list[ImportedKey]:
    """The imported keys, or [] when none were ever imported. Needs CDP_SEED_KEY when there are some."""
    path = os.path.join(data_dir, IMPORTED_FILE)
    if not os.path.exists(path):
        return []
    return load_file(path, seed_key)


def _write_sealed(path: str, keys: list[ImportedKey], seed_key: str) -> None:
    """Atomic rewrite. The file gets the owner of seed.json next to it: `docker exec -u 0` would otherwise leave a
    root-owned file the signer (uid 10001) can't read, and it would stop at its next start."""
    doc = {"kind": "imported-keys", **store.seal(_encode(keys), seed_key, AAD)}
    owner = fsutil.signer_owner(os.path.dirname(path) or ".")
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f)
            f.flush()
            os.fsync(f.fileno())
        fsutil.give(tmp, owner)
        if os.path.exists(path):  # keep the last version: a bad write never loses the only copy
            shutil.copy2(path, path + ".1")
            os.chmod(path + ".1", 0o600)
            fsutil.give(path + ".1", owner)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    dfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def save(data_dir: str, keys: list[ImportedKey], seed_key: str | None) -> str:
    if not seed_key:
        raise ImportRefused("set CDP_SEED_KEY: imported keys are only ever stored encrypted")
    path = os.path.join(data_dir, IMPORTED_FILE)
    _write_sealed(path, keys, seed_key)
    return path


# ------------------------------------------------------------------ backup / restore
def manifest(keys: list[ImportedKey]) -> dict:
    return {"kind": "imported-keys-manifest", "count": len(keys), "digest": digest(keys),
            "keys": [{k2: v for k2, v in k.public().items() if k2 != "format"} for k in keys]}


def backup(data_dir: str, dest_dir: str, seed_key: str | None) -> tuple[str, str]:
    """A copy of the encrypted file (opened first, so a broken file is noticed now) and a public manifest."""
    keys = load(data_dir, seed_key)
    if not keys:
        raise ImportRefused("no imported keys to back up")
    owner = fsutil.signer_owner(data_dir)
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    fsutil.give(dest_dir, owner)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for n in range(1, 1000):    # two backups in the same second get -2, -3...
        name = f"imported-keys-{stamp}" + (f"-{n}" if n > 1 else "")
        enc, man = os.path.join(dest_dir, name + ".enc"), os.path.join(dest_dir, name + ".json")
        if not os.path.exists(enc) and not os.path.exists(man):
            break
    fd = os.open(enc, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f, open(os.path.join(data_dir, IMPORTED_FILE), "rb") as src:
        f.write(src.read())
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(man, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(manifest(keys), f, indent=1)
    fsutil.give(enc, owner)
    fsutil.give(man, owner)
    return enc, man


def restore(data_dir: str, src: str, seed_key: str | None, wallet: Wallet) -> tuple[list[ImportedKey], int, int]:
    """Merge a backup into this signer's imported keys (a fresh signer has none). Same rules as an import."""
    if not seed_key:
        raise ImportRefused("set CDP_SEED_KEY (the one the backup was made with)")
    try:
        new = load_file(src, seed_key)
    except ValueError as e:
        raise ImportRefused(f"can't open the backup: {e}") from None
    merged, added, skipped = merge(load(data_dir, seed_key), new, wallet)
    if added:
        save(data_dir, merged, seed_key)
    return merged, added, skipped


__all__ = ["ImportedKey", "ImportRefused", "IMPORTED_FILE", "parse_lines", "merge", "load", "load_file", "save",
           "backup", "restore", "digest", "manifest", "asdict"]
