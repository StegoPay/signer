"""Keys a merchant brings from an older system ("imported keys"), shared by the signer and the engine.

A job names an imported key as "imported:<address>" wherever it names a derivation path today. A derivation path
always starts with "m/", so the two can't be confused.

Nothing here ever puts key material in an exception message or a repr: callers print these messages.
"""

import hashlib
import json

from stego_core.utxo import PARAMS, address_for_script

PREFIX = "imported:"
# Families whose keys can be imported so far. One script type per network, matching the engine's own addresses
# there: Bitcoin and Litecoin p2wpkh, Dogecoin p2pkh; Solana ed25519 (a wallet address is its public key).
IMPORT_FAMILIES = ("bitcoin", "litecoin", "dogecoin", "solana")
UTXO_IMPORT_FAMILIES = ("bitcoin", "litecoin", "dogecoin")
SCRIPT = {"bitcoin": "p2wpkh", "litecoin": "p2wpkh", "dogecoin": "p2pkh", "solana": "ed25519"}
# WIF version bytes accepted per family. Litecoin WIFs exist with Bitcoin's 0x80 as well as Litecoin's own 0xb0.
WIF_PREFIXES = {"bitcoin": (0x80,), "litecoin": (0xB0, 0x80), "dogecoin": (0x9E,)}
# deposit: a customer's address, swept to the hot wallet. hot: the merchant's existing hot wallet on one network
# (policy.yaml keys.<network>.hot: imported:<address>), used for sweeps' destination and for payouts.
ROLES = ("deposit", "hot")
FORMATS = {"bitcoin": ("wif", "hex"), "litecoin": ("wif", "hex"), "dogecoin": ("wif", "hex"),
           "solana": ("sol_seed58", "sol_secret58", "sol_json", "hex")}
_B58 = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
_HEX = set("0123456789abcdef")


class BadKey(ValueError):
    """A key that can't be used. The message never contains the key."""


def ref(address: str) -> str:
    return PREFIX + address


def is_ref(path) -> bool:
    return isinstance(path, str) and path.startswith(PREFIX) and len(path) > len(PREFIX)


def address_of(path: str) -> str:
    if not is_ref(path):
        raise ValueError("not an imported key reference")
    return path[len(PREFIX):]


def inventory_digest(entries) -> str:
    """sha256 over the sorted "family:address:role" lines. Both sides compute it from public data only."""
    lines = sorted(f"{e['family']}:{e['address']}:{e['role']}" for e in entries)
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def migration_digest(items, hot) -> str:
    """sha256 over the sorted "customer_id|network|address|current" lines and "hot|network|address" lines of one
    `signer migrate`. The signer prints its start as the confirm code; the engine checks the list it was sent makes
    the same digest, and the merchant's confirm must name it."""
    lines = [f"{i['customer_id']}|{i['network']}|{i['address']}|{1 if i.get('current', True) else 0}" for i in items]
    lines += [f"hot|{n}|{a}" for n, a in (hot or {}).items()]
    return hashlib.sha256("\n".join(sorted(lines)).encode()).hexdigest()


CODE_LEN = 12


def confirm_code(digest: str) -> str:
    return digest[:CODE_LEN]


def _b58decode_check(s: str) -> bytes:
    from embit import base58
    try:
        return base58.decode_check(s)
    except Exception:
        raise BadKey("not a valid WIF") from None


def _b58decode(s: str) -> bytes:
    from embit import base58
    if not s or not set(s) <= _B58:
        raise BadKey("not valid base58")
    try:
        return base58.decode(s)
    except Exception:
        raise BadKey("not valid base58") from None


def detect_format(family: str, key) -> str:
    """The format of a key written the usual way for its family, so a migration file needs no format column.
    Looks at the shape only; the message never contains the key."""
    if family not in IMPORT_FAMILIES:
        raise BadKey(f"{family} keys can't be imported yet")
    if not isinstance(key, str) or not key.strip():
        raise BadKey("key missing")
    k = key.strip()
    low = k.lower()[2:] if k.lower().startswith("0x") else k.lower()
    if family == "solana":
        if k.startswith("["):
            return "sol_json"
        if len(low) in (64, 128) and set(low) <= _HEX:
            return "hex"
        n = len(_b58decode(k))
        if n == 32:
            return "sol_seed58"
        if n == 64:
            return "sol_secret58"
        raise BadKey("not a Solana key (expected a 32-byte seed or a 64-byte secret key, base58, hex or a JSON array)")
    if len(low) == 64 and set(low) <= _HEX:
        return "hex"
    return "wif"


def _solana_seed(fmt: str, key: str) -> bytes:
    """The 32-byte ed25519 seed. A 64-byte secret key is seed + public key: the public half must match."""
    k = key.strip()
    if fmt == "sol_json":
        try:
            arr = json.loads(k)
        except Exception:
            raise BadKey("not a JSON array of numbers") from None
        if not isinstance(arr, list) or any(not isinstance(b, int) or isinstance(b, bool) or not 0 <= b <= 255
                                            for b in arr):
            raise BadKey("not a JSON array of numbers 0-255")
        raw = bytes(arr)
    elif fmt == "hex":
        low = k.lower()[2:] if k.lower().startswith("0x") else k.lower()
        if len(low) not in (64, 128) or not set(low) <= _HEX:
            raise BadKey("hex Solana key must be 32 or 64 bytes")
        raw = bytes.fromhex(low)
    elif fmt in ("sol_seed58", "sol_secret58"):
        raw = _b58decode(k)
        if len(raw) != (32 if fmt == "sol_seed58" else 64):
            raise BadKey(f"{fmt} must decode to {32 if fmt == 'sol_seed58' else 64} bytes")
    else:
        raise BadKey(f"that format is not supported for solana (use {', '.join(FORMATS['solana'])})")
    if len(raw) not in (32, 64):
        raise BadKey("a Solana key is a 32-byte seed or a 64-byte secret key")
    seed = raw[:32]
    if len(raw) == 64 and _ed25519_public(seed) != raw[32:]:
        raise BadKey("the 64-byte secret key's public half doesn't match its seed: damaged key")
    return seed


def _ed25519_public(seed: bytes) -> bytes:
    from solders.keypair import Keypair
    return bytes(Keypair.from_seed(seed).pubkey())


def parse_key(family: str, fmt, key) -> bytes:
    """The raw 32-byte private key (an ed25519 seed on Solana). fmt None: work it out from the key's shape.
    Only compressed secp256k1 keys: every key the engine's scripts can spend is compressed."""
    if family not in IMPORT_FAMILIES:
        raise BadKey(f"{family} keys can't be imported yet")
    if not isinstance(key, str) or not key:
        raise BadKey("key missing")
    if fmt in (None, "", "auto"):
        fmt = detect_format(family, key)
    if family == "solana":
        return _solana_seed(fmt, key)
    if fmt == "wif":
        raw = _b58decode_check(key.strip())
        if raw[:1] == b"" or raw[0] not in WIF_PREFIXES[family]:
            raise BadKey(f"not a {family} WIF (wrong version byte)")
        if len(raw) == 33:
            raise BadKey("uncompressed WIF: only compressed keys can be imported")
        if len(raw) != 34 or raw[33] != 1:
            raise BadKey("not a valid WIF")
        priv = raw[1:33]
    elif fmt == "hex":
        k = key.strip().lower()
        if k.startswith("0x"):
            k = k[2:]
        if len(k) != 64 or any(c not in "0123456789abcdef" for c in k):
            raise BadKey("hex key must be 32 bytes (64 hex characters)")
        priv = bytes.fromhex(k)
    else:
        raise BadKey(f"that format is not supported for {family} (use wif or hex)")
    n = int.from_bytes(priv, "big")
    if not 0 < n < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141:
        raise BadKey("key is out of range")
    return priv


def public_key(priv: bytes, family: str = "bitcoin") -> bytes:
    if family == "solana":
        return _ed25519_public(priv)
    from embit import ec
    return ec.PrivateKey(priv).get_public_key().sec()


def address_for_key(family: str, priv: bytes) -> str:
    """The address the engine watches for this key on its family's one script type."""
    if family == "solana":
        from embit import base58
        return base58.encode(_ed25519_public(priv))
    from embit import ec
    from embit.script import p2pkh, p2wpkh
    pub = ec.PrivateKey(priv).get_public_key()
    net = family  # one network per import family so far
    script = p2wpkh(pub) if PARAMS[net]["segwit"] else p2pkh(pub)
    return address_for_script(net, script)


__all__ = ["PREFIX", "IMPORT_FAMILIES", "UTXO_IMPORT_FAMILIES", "SCRIPT", "ROLES", "FORMATS", "BadKey", "ref",
           "is_ref", "address_of", "inventory_digest", "migration_digest", "confirm_code", "detect_format",
           "parse_key", "public_key", "address_for_key"]
