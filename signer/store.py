"""Signer storage in the data volume: the seed (optionally encrypted) and a journal.

The journal is written BEFORE a signed result leaves the process, so a retried job gets the
same signed bytes back and a withdrawal can never get two different signatures.
"""

import base64
import json
import os
import sqlite3
import time

SEED_FILE = "seed.json"
JOURNAL_FILE = "journal.db"


# ---------------------------------------------------------------- seed
def _kdf(passphrase: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode())


def seal(plaintext: bytes, seed_key: str, aad: bytes) -> dict:
    """scrypt + AES-GCM under CDP_SEED_KEY, the seed file's scheme. `aad` names what is sealed, so one sealed file can't
    be passed off as another."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_kdf(seed_key, salt)).encrypt(nonce, plaintext, aad)
    return {"v": 1, "enc": "scrypt-aesgcm", "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()}


def unseal(doc: dict, seed_key: str | None, aad: bytes) -> bytes:
    if doc.get("enc") != "scrypt-aesgcm":
        raise ValueError("unknown file format")
    if not seed_key:
        raise ValueError("this file is encrypted: set CDP_SEED_KEY")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        return AESGCM(_kdf(seed_key, base64.b64decode(doc["salt"]))).decrypt(
            base64.b64decode(doc["nonce"]), base64.b64decode(doc["ct"]), aad)
    except Exception:
        raise ValueError("wrong CDP_SEED_KEY") from None


def save_seed(data_dir: str, mnemonic: str, seed_key: str | None) -> str:
    path = os.path.join(data_dir, SEED_FILE)
    if os.path.exists(path):
        raise FileExistsError(f"{path} already exists; refusing to overwrite a seed")
    if seed_key:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        salt, nonce = os.urandom(16), os.urandom(12)
        ct = AESGCM(_kdf(seed_key, salt)).encrypt(nonce, mnemonic.encode(), b"cdp-seed-v1")
        doc = {"v": 1, "enc": "scrypt-aesgcm", "salt": base64.b64encode(salt).decode(),
               "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()}
    else:
        doc = {"v": 1, "enc": "none", "mnemonic": mnemonic}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f)
    return path


def load_seed(data_dir: str, seed_key: str | None) -> str:
    path = os.path.join(data_dir, SEED_FILE)
    with open(path) as f:
        doc = json.load(f)
    if doc.get("enc") == "none":
        return doc["mnemonic"]
    if doc.get("enc") != "scrypt-aesgcm":
        raise ValueError("unknown seed file format")
    if not seed_key:
        raise ValueError("seed is encrypted: set CDP_SEED_KEY")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        return AESGCM(_kdf(seed_key, base64.b64decode(doc["salt"]))).decrypt(
            base64.b64decode(doc["nonce"]), base64.b64decode(doc["ct"]), b"cdp-seed-v1").decode()
    except Exception:
        raise ValueError("wrong CDP_SEED_KEY") from None


# ---------------------------------------------------------------- journal
class Journal:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS jobs (job_id INTEGER PRIMARY KEY, result TEXT NOT NULL, at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS withdrawals (wkey TEXT PRIMARY KEY, job_id INTEGER NOT NULL, txid TEXT,
                                                    at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS spends (asset TEXT NOT NULL, amount TEXT NOT NULL, at REAL NOT NULL,
                                               job_id INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_spends ON spends (asset, at);
            CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)

    def cached(self, job_id: int) -> dict | None:
        row = self.db.execute("SELECT result FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def withdrawal_job(self, wkey: str) -> int | None:
        row = self.db.execute("SELECT job_id FROM withdrawals WHERE wkey=?", (wkey,)).fetchone()
        return row[0] if row else None

    def spent_24h(self, asset: str, now: float | None = None) -> int:
        since = (now or time.time()) - 86400
        rows = self.db.execute("SELECT amount FROM spends WHERE asset=? AND at>=?", (asset, since)).fetchall()
        return sum(int(r[0]) for r in rows)

    def begin(self, job_id: int, wkey: str, spends: list[tuple[str, int]], now: float | None = None) -> None:
        """Claim a withdrawal and count its spends BEFORE money moves (Lightning pays from inside the signer, so there
        is no signed transaction to store first). The job's result is recorded later, without claiming again."""
        t = now or time.time()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("INSERT INTO withdrawals (wkey, job_id, txid, at) VALUES (?,?,?,?)", (wkey, job_id, None, t))
            for key, amount in spends:
                self.db.execute("INSERT INTO spends (asset, amount, at, job_id) VALUES (?,?,?,?)",
                                (key, str(amount), t, job_id))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def get_value(self, key: str) -> str | None:
        row = self.db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_value(self, key: str, value: str) -> None:
        self.db.execute("INSERT INTO kv (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, value))

    def record(self, job_id: int, result: dict, wkey: str | list[str] | None = None,
               spend: tuple[str, int] | list[tuple[str, int]] | None = None, now: float | None = None) -> None:
        """One SQLite transaction: result + withdrawal claims (several for a batch) + spends (withdrawn amount, fee, gas top-up)."""
        t = now or time.time()
        spends = [spend] if isinstance(spend, tuple) else list(spend or [])
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("INSERT INTO jobs (job_id, result, at) VALUES (?,?,?)", (job_id, json.dumps(result), t))
            for k in [wkey] if isinstance(wkey, str) else wkey or []:
                self.db.execute("INSERT INTO withdrawals (wkey, job_id, txid, at) VALUES (?,?,?,?)",
                                (k, job_id, (result.get("signed") or {}).get("txid"), t))
            for key, amount in spends:
                self.db.execute("INSERT INTO spends (asset, amount, at, job_id) VALUES (?,?,?,?)",
                                (key, str(amount), t, job_id))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
