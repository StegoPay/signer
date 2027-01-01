"""Nano (XNO): accounts, state blocks, hashes, signatures and proof of work. Shared by the engine and the signer.

Everything here follows docs.nano.org (integration-guides/the-basics, key-management, work-generation) and was checked
against live mainnet blocks on 2027-01-01 (tests/fixtures/nano):
- an account is `nano_` + base32 of the 32-byte ed25519-blake2b public key (4 zero bits first) + a 5-byte blake2b
  checksum of the key, reversed;
- a state block's hash is blake2b-256 of the preamble 6 (32 bytes) || account key || previous || representative key ||
  balance (16 bytes, big-endian) || link. Neither the signature nor the work is part of it, so the hash (and the work,
  which hangs on the previous hash) is known before anything is signed;
- the signature is ed25519 with blake2b-512 in place of sha-512, over the hash;
- the work is a 64-bit nonce (hex, big-endian) with blake2b-64(nonce little-endian || root), read little-endian, at or
  above a threshold. The root is the previous block's hash, or the account key for an account's first block. Send and
  change blocks need fffffff800000000; receive and open blocks fffffe0000000000, 64 times less work.

Amounts are raw: 1 XNO = 10^30 raw, at most 2^128 - 1 (about 3.4 * 10^8 XNO). They are ints and decimal strings here,
never floats.
"""

import hashlib
import re

RAW_PER_XNO = 10 ** 30
MAX_RAW = 2 ** 128 - 1
ZERO = "0" * 64
PREAMBLE = (6).to_bytes(32, "big")
SEND_THRESHOLD = 0xFFFFFFF800000000
RECEIVE_THRESHOLD = 0xFFFFFE0000000000
THRESHOLDS = {"send": SEND_THRESHOLD, "receive": RECEIVE_THRESHOLD, "open": RECEIVE_THRESHOLD}
_ALPHABET = "13456789abcdefghijkmnopqrstuwxyz"
_HEX64 = re.compile(r"^[0-9A-Fa-f]{64}$")
_HEX128 = re.compile(r"^[0-9A-Fa-f]{128}$")
_HEX16 = re.compile(r"^[0-9A-Fa-f]{16}$")
_ACCOUNT = re.compile(r"^(nano|xrb)_[13][13456789abcdefghijkmnopqrstuwxyz]{59}$")
BLOCK_FIELDS = ("type", "account", "previous", "representative", "balance", "link")


def _b32(data: bytes, nchars: int) -> str:
    n = int.from_bytes(data, "big")
    return "".join(_ALPHABET[(n >> (5 * (nchars - 1 - i))) & 31] for i in range(nchars))


def _checksum(pub: bytes) -> bytes:
    return hashlib.blake2b(pub, digest_size=5).digest()[::-1]


def account_of(pub: bytes) -> str:
    if len(pub) != 32:
        raise ValueError("a Nano public key is 32 bytes")
    return "nano_" + _b32(pub, 52) + _b32(_checksum(pub), 8)


def pubkey_of(account: str) -> bytes:
    """The 32-byte public key of a nano_ (or legacy xrb_) account; ValueError if it is not one."""
    if not isinstance(account, str) or not _ACCOUNT.match(account):
        raise ValueError("not a Nano account")
    n = 0
    for c in account.split("_", 1)[1]:
        n = n * 32 + _ALPHABET.index(c)
    pub, check = (n >> 40).to_bytes(32, "big"), (n & (2 ** 40 - 1)).to_bytes(5, "big")
    if check != _checksum(pub):
        raise ValueError("bad Nano account checksum")
    return pub


def valid_account(account: str) -> bool:
    try:
        pubkey_of(account)
        return True
    except ValueError:
        return False


def canonical(account: str) -> str:
    """nano_ spelling of an account (xrb_ is the same key)."""
    return account_of(pubkey_of(account))


def _hex64(v, what: str) -> str:
    if not isinstance(v, str) or not _HEX64.match(v):
        raise ValueError(f"{what} must be 64 hex characters")
    return v.upper()


def _raw(v, what: str = "balance") -> int:
    s = str(v)
    if not re.fullmatch(r"0|[1-9][0-9]{0,38}", s) or int(s) > MAX_RAW:
        raise ValueError(f"{what} must be a whole number of raw from 0 to 2^128-1")
    return int(s)


def block(b: dict) -> dict:
    """A state block with every field checked and written one way (hex upper case, nano_ accounts, decimal balance).
    Extra keys (signature, work, link_as_account) are dropped: callers add back what they need."""
    if not isinstance(b, dict) or b.get("type") != "state":
        raise ValueError("only state blocks")
    return {"type": "state", "account": canonical(b.get("account")), "previous": _hex64(b.get("previous"), "previous"),
            "representative": canonical(b.get("representative")), "balance": str(_raw(b.get("balance"))),
            "link": _hex64(b.get("link"), "link")}


def block_hash(b: dict) -> str:
    x = block(b)
    data = (PREAMBLE + pubkey_of(x["account"]) + bytes.fromhex(x["previous"]) + pubkey_of(x["representative"])
            + int(x["balance"]).to_bytes(16, "big") + bytes.fromhex(x["link"]))
    return hashlib.blake2b(data, digest_size=32).hexdigest().upper()


def link_account(b: dict) -> str:
    """The link read as an account: a send's destination."""
    return account_of(bytes.fromhex(block(b)["link"]))


def root(b: dict) -> str:
    """What the block's work hangs on: the previous hash, or the account key for an account's first block."""
    x = block(b)
    return x["previous"] if x["previous"] != ZERO else pubkey_of(x["account"]).hex().upper()


def public_key(seed: bytes) -> bytes:
    import ed25519_blake2b
    return ed25519_blake2b.SigningKey(seed).get_verifying_key().to_bytes()


def sign(seed: bytes, block_hash_hex: str) -> str:
    """64-byte signature (hex upper) over a block hash. `seed` is the 32-byte private key (SLIP-10 output)."""
    import ed25519_blake2b
    return ed25519_blake2b.SigningKey(seed).sign(bytes.fromhex(_hex64(block_hash_hex, "hash"))).hex().upper()


def verify(account: str, block_hash_hex: str, signature: str) -> bool:
    import ed25519_blake2b
    if not isinstance(signature, str) or not _HEX128.match(signature):
        return False
    try:
        ed25519_blake2b.VerifyingKey(pubkey_of(account)).verify(bytes.fromhex(signature),
                                                                bytes.fromhex(_hex64(block_hash_hex, "hash")))
        return True
    except Exception:
        return False


def work_value(work: str, root_hex: str) -> int:
    if not isinstance(work, str) or not _HEX16.match(work):
        raise ValueError("work must be 16 hex characters")
    nonce = int(work, 16).to_bytes(8, "little")
    return int.from_bytes(hashlib.blake2b(nonce + bytes.fromhex(_hex64(root_hex, "root")), digest_size=8).digest(),
                          "little")


def work_ok(work: str, root_hex: str, threshold: int) -> bool:
    try:
        return work_value(work, root_hex) >= threshold
    except ValueError:
        return False


def search(root_hex: str, threshold: int, start: int, count: int) -> str | None:
    """Try `count` nonces from `start`; the first that meets `threshold`, as the 16-hex work field, or None.
    Pure Python (hashlib's C blake2b): about 4 million tries a second per core on an Apple M5."""
    r = bytes.fromhex(_hex64(root_hex, "root"))
    b2 = hashlib.blake2b
    frm = int.from_bytes
    for n in range(start, start + count):
        nonce = (n & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        if frm(b2(nonce + r, digest_size=8).digest(), "little") >= threshold:
            return f"{n & 0xFFFFFFFFFFFFFFFF:016x}"
    return None


def uri(account: str, raw: int | str | None = None) -> str:
    """nano:ACCOUNT?amount=RAW, the payment link Nano wallets read (amount in raw, as the Nano URI scheme says)."""
    a = canonical(account)
    return f"nano:{a}" if raw is None else f"nano:{a}?amount={_raw(raw, 'amount')}"
