"""Keys a merchant brings from an older system ("imported keys"), shared by the signer and the engine.

A job names an imported key as "imported:<address>" wherever it names a derivation path today. A derivation path
always starts with "m/", so the two can't be confused.

Nothing here ever puts key material in an exception message or a repr: callers print these messages.
"""

import hashlib

from stego_core.utxo import PARAMS, address_for_script

PREFIX = "imported:"
# Families whose deposit addresses can be imported so far. One script type per network, matching the engine's own
# addresses there: Bitcoin and Litecoin p2wpkh, Dogecoin p2pkh. More families come with their own signing checks.
IMPORT_FAMILIES = ("bitcoin", "litecoin", "dogecoin")
SCRIPT = {"bitcoin": "p2wpkh", "litecoin": "p2wpkh", "dogecoin": "p2pkh"}
# WIF version bytes accepted per family. Litecoin WIFs exist with Bitcoin's 0x80 as well as Litecoin's own 0xb0.
WIF_PREFIXES = {"bitcoin": (0x80,), "litecoin": (0xB0, 0x80), "dogecoin": (0x9E,)}
ROLES = ("deposit",)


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


def _b58decode_check(s: str) -> bytes:
    from embit import base58
    try:
        return base58.decode_check(s)
    except Exception:
        raise BadKey("not a valid WIF") from None


def parse_key(family: str, fmt: str, key) -> bytes:
    """The raw 32-byte private key. Only compressed keys: every key the engine's scripts can spend is compressed."""
    if family not in IMPORT_FAMILIES:
        raise BadKey(f"{family} keys can't be imported yet")
    if not isinstance(key, str) or not key:
        raise BadKey("key missing")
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
        raise BadKey(f"format {fmt!r} is not supported for {family} (use wif or hex)")
    n = int.from_bytes(priv, "big")
    if not 0 < n < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141:
        raise BadKey("key is out of range")
    return priv


def public_key(priv: bytes) -> bytes:
    from embit import ec
    return ec.PrivateKey(priv).get_public_key().sec()


def address_for_key(family: str, priv: bytes) -> str:
    """The address the engine watches for this key on its family's one script type."""
    from embit import ec
    from embit.script import p2pkh, p2wpkh
    pub = ec.PrivateKey(priv).get_public_key()
    net = family  # one network per import family so far
    script = p2wpkh(pub) if PARAMS[net]["segwit"] else p2pkh(pub)
    return address_for_script(net, script)


__all__ = ["PREFIX", "IMPORT_FAMILIES", "SCRIPT", "ROLES", "BadKey", "ref", "is_ref", "address_of",
           "inventory_digest", "parse_key", "public_key", "address_for_key"]
