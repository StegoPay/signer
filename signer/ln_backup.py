"""Encrypted backup of the Lightning wallet's exit state: what a unilateral exit needs beyond the 24 words.

The Lightning wallet (Breez SDK on Spark) holds its balance as leaves of a tree of pre-signed Bitcoin transactions.
To take a leaf on-chain WITHOUT the Spark operators (a unilateral exit), the wallet needs that leaf's chain of
pre-signed transactions. The SDK keeps them only in its local storage (`/data/lightning`). While the operators are
up, a wallet restored from the words fetches them again; once the operators are gone and that storage is lost,
nothing can rebuild them, and those funds can't be exited.

Breez SDK 0.32.0 exports exactly this data (`export_unilateral_exit_state`: every leaf with its exit transactions)
and takes it back (`import_unilateral_exit_state`, which also works with the operators unreachable). This module
keeps an encrypted copy of that export:

- When: at start, within a minute of the SDK's `UnilateralExitStateChanged` event, and checked hourly. A file is
  rewritten only when the export changed.
- Key: HKDF-SHA256 over the BIP-39 seed of the 24 words (no passphrase), salt "StegoPay lightning exit backup",
  info "v1". Only someone with the words can read it; StegoPay never has them.
- Cipher: AES-256-GCM over the zlib-compressed export. The clear header (format, version, network, time) is
  authenticated too. The wallet id, leaf count and transactions are only inside the ciphertext.
- Where: the signer's data folder, plus CDP_LN_BACKUP_DIR if set (a folder the merchant mounts, e.g. a second
  disk or a synced folder). Never sent anywhere.

Restore: `signer ln-restore <file>` (into this signer's wallet) or `signer ln-decrypt <file> <out>` (the plain export,
for Breez's own CLI). See docs/lightning.md.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import time
import unicodedata
import zlib

log = logging.getLogger("cdp.signer.ln_backup")

FORMAT = "stegopay-ln-exit-backup"
VERSION = 1
KDF_SALT = b"StegoPay lightning exit backup"
KDF_INFO = b"v1"
EVERY = 3600          # seconds: look at the export at least this often
MIN_GAP = 60          # seconds: at most one export this often, however often the SDK says it changed


class BackupError(Exception):
    pass


# ------------------------------------------------------------------ key and file name
def _bip39_seed(mnemonic: str) -> bytes:
    words = " ".join(mnemonic.split())
    return hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", words).encode(), b"mnemonic", 2048)


def backup_key(mnemonic: str) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(hashes.SHA256(), 32, salt=KDF_SALT, info=KDF_INFO).derive(_bip39_seed(mnemonic))


def file_name(mnemonic: str) -> str:
    """Per wallet, so two signers sharing one backup folder never overwrite each other. Made from the key, so the
    name doesn't tell anyone without the words which wallet it is."""
    tag = hmac.new(backup_key(mnemonic), b"file name", hashlib.sha256).hexdigest()[:12]
    return f"ln-exit-backup-{tag}.json"


# ------------------------------------------------------------------ sealing
def _aad(head: dict) -> bytes:
    return json.dumps(head, sort_keys=True, separators=(",", ":")).encode()


def leaf_ids(exit_state: str) -> set[str] | None:
    """The leaf ids in an export, or None if its layout isn't one we can read."""
    try:
        return {p["leaf"]["id"] for p in json.loads(exit_state)["pedigrees"]}
    except (ValueError, KeyError, TypeError):
        return None


def leaf_count(exit_state: str) -> int | None:
    """How many leaves an export holds, or None if its layout isn't one we can read (it's the SDK's to define)."""
    try:
        peds = json.loads(exit_state)["pedigrees"]
        return len(peds) if isinstance(peds, list) else None
    except (ValueError, KeyError, TypeError):
        return None


def seal(exit_state: str, mnemonic: str, network: str, identity_pubkey: str, now: float | None = None) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    head = {"format": FORMAT, "v": VERSION, "kdf": "bip39-seed+hkdf-sha256", "cipher": "aes-256-gcm+zlib",
            "network": network, "created_at": int(time.time() if now is None else now)}
    body = json.dumps({"identity_pubkey": identity_pubkey, "leaves": leaf_count(exit_state),
                       "exit_state": exit_state}).encode()
    nonce = os.urandom(12)
    ct = AESGCM(backup_key(mnemonic)).encrypt(nonce, zlib.compress(body, 6), _aad(head))
    return json.dumps({**head, "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()})


def open_backup(doc: str, mnemonic: str) -> dict:
    """{network, created_at, identity_pubkey, leaves, exit_state}. Raises BackupError."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        d = json.loads(doc)
    except ValueError:
        raise BackupError("not a StegoPay Lightning exit backup (not JSON)") from None
    if not isinstance(d, dict) or d.get("format") != FORMAT:
        raise BackupError("not a StegoPay Lightning exit backup")
    if d.get("v") != VERSION:
        raise BackupError(f"backup version {d.get('v')} is newer than this signer reads; update the signer")
    head = {k: d.get(k) for k in ("format", "v", "kdf", "cipher", "network", "created_at")}
    try:
        plain = AESGCM(backup_key(mnemonic)).decrypt(base64.b64decode(d["nonce"]), base64.b64decode(d["ct"]),
                                                     _aad(head))
        body = json.loads(zlib.decompress(plain))
        out = {"network": head["network"], "created_at": head["created_at"],
               "identity_pubkey": body["identity_pubkey"], "leaves": body["leaves"], "exit_state": body["exit_state"]}
    except (InvalidTag, KeyError, ValueError, TypeError, zlib.error):
        raise BackupError("can't decrypt: this backup was made from another recovery phrase, or the file is "
                          "damaged") from None
    return out


def _write(path: str, text: str) -> None:
    """Whole file or nothing: written to a temporary file, synced, then renamed over the old one."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ------------------------------------------------------------------ keeping it current
class ExitBackup:
    """Called from the signer's loop. Never raises: a backup problem is logged and retried, signing goes on."""

    def __init__(self, ln, mnemonic: str, data_dir: str, extra_dir: str | None = None, clock=time.time):
        self.ln, self._mnemonic, self.clock = ln, mnemonic, clock
        name = file_name(mnemonic)
        self.paths = [os.path.join(data_dir, name)] + ([os.path.join(extra_dir, name)] if extra_dir else [])
        self._written: dict[str, str] = {}      # path -> digest of the export last written there
        self._last = None                       # when the last export was taken
        self._retry = False                     # the last attempt failed somewhere: try again after MIN_GAP

    def due(self) -> bool:
        if self._last is None:
            return True
        gap = self.clock() - self._last
        return gap >= EVERY or (gap >= MIN_GAP and (self.ln.exit_changed.is_set() or self._retry))

    def run(self, now: bool = False) -> list[str]:
        """Back up if due (or `now`). Returns the files written."""
        if not (now or self.due()):
            return []
        self._last = self.clock()
        self.ln.exit_changed.clear()
        try:
            state = self.ln.export_exit_state()
            identity = self.ln.info()["identity_pubkey"]
        except Exception as e:
            log.warning("Lightning exit backup: export failed (%s: %s); the last backup stays, trying again in a "
                        "minute", type(e).__name__, e)
            self._retry = True
            return []
        digest = hashlib.sha256(state.encode()).hexdigest()
        leaves = leaf_count(state)
        written, failed = [], False
        for path in self.paths:
            if self._written.get(path) == digest:
                continue
            folder = os.path.dirname(path)
            if not os.path.isdir(folder):
                log.error("Lightning exit backup: folder %s doesn't exist. Mount your backup folder there "
                          "(CDP_LN_BACKUP_DIR); the data folder still gets a copy", folder)
                failed = True
                continue
            if leaves == 0 and self._leaves_in(path):
                log.warning("Lightning exit backup: the wallet has no leaves but %s holds some; keeping it "
                            "(was the wallet's storage lost?)", path)
                self._written[path] = digest
                continue
            try:
                _write(path, seal(state, self._mnemonic, self.ln.network, identity, self.clock()))
            except OSError as e:
                log.error("Lightning exit backup: couldn't write %s (%s); trying again in a minute", path, e)
                failed = True
                continue
            self._written[path] = digest
            written.append(path)
        self._retry = failed
        if written:
            log.info("Lightning exit backup written (%d bytes of exit data) to %s", len(state), ", ".join(written))
        return written

    def _leaves_in(self, path: str) -> int:
        try:
            with open(path) as f:
                return open_backup(f.read(), self._mnemonic)["leaves"] or 0
        except (OSError, BackupError):
            return 0


# ------------------------------------------------------------------ restore
def restore(path: str, mnemonic: str, ln) -> dict:
    """Merge a backup into a running Lightning wallet made from the same words. Works with the operators down.
    Returns the SDK's counts (imported_leaves, skipped_foreign_leaves, skipped_conflicting_leaves, skipped_chains),
    plus backup_leaves and missing_leaves: the backup's leaves that a fresh export doesn't hold. SDK 0.32.0 counts a
    leaf in imported_leaves before its last check (its keys must be this wallet's), which can still drop it, so only
    the export says what the wallet can exit."""
    with open(path) as f:
        b = open_backup(f.read(), mnemonic)
    if b["network"] != ln.network:
        raise BackupError(f"this backup is for {b['network']}, the wallet is on {ln.network}")
    me = ln.info()["identity_pubkey"]
    if b["identity_pubkey"] != me:
        raise BackupError(f"this backup is from another Lightning wallet ({b['identity_pubkey'][:12]}..., this one "
                          f"is {me[:12]}...)")
    r = ln.import_exit_state(b["exit_state"])
    want = leaf_ids(b["exit_state"]) or set()
    have = leaf_ids(ln.export_exit_state())
    r["backup_leaves"] = len(want)
    r["missing_leaves"] = sorted(want - have) if have is not None else []
    return r
