"""Bitcoin Cash: CashAddr addresses and the SIGHASH_FORKID signature hash. Shared by the engine and the signer.

Addresses (bitcoincash.org spec/cashaddr.md, plus the CashTokens CHIP's token-aware types):
- We show and store `bitcoincash:q...` (P2PKH). As a payout destination we also take `p...` (P2SH, 20 or 32 bytes),
  the token-aware `z...` / `r...` forms of both (same locking script), no prefix, and all upper case (QR codes).
- Legacy base58 (1... / 3...) is refused: it is byte for byte a Bitcoin address, so a customer who pastes a BTC address
  by mistake would be paid BCH they may never see. Any other prefix (bchtest, ecash, ...) fails too: the checksum
  covers the prefix.

Signature hash (bitcoincash.org spec/replay-protected-sighash.md): the BIP143 digest with hash type
SIGHASH_ALL | SIGHASH_FORKID = 0x41 and fork id 0, written into the preimage as 4 bytes. A signature without the
FORKID bit is invalid on Bitcoin Cash, so every send would fail.
"""

import hashlib

PREFIX = "bitcoincash"
SIGHASH_ALL = 0x01
SIGHASH_FORKID = 0x40
SIGHASH_ALL_FORKID = SIGHASH_ALL | SIGHASH_FORKID     # 0x41

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GEN = (0x98F2BC8E61, 0x79B76D99E2, 0xF33E5FB3C4, 0xAE2EABE2A8, 0x1E4F43E470)
_SIZES = (20, 24, 28, 32, 40, 48, 56, 64)            # size bits -> hash bytes

P2PKH, P2SH, TOKEN_P2PKH, TOKEN_P2SH = 0, 1, 2, 3
# type bits -> (script kind, allowed hash sizes)
_TYPES = {P2PKH: ("p2pkh", (20,)), P2SH: ("p2sh", (20, 32)),
          TOKEN_P2PKH: ("p2pkh", (20,)), TOKEN_P2SH: ("p2sh", (20, 32))}


def _polymod(values) -> int:
    c = 1
    for d in values:
        c0 = c >> 35
        c = ((c & 0x07FFFFFFFF) << 5) ^ d
        for i, g in enumerate(_GEN):
            if (c0 >> i) & 1:
                c ^= g
    return c ^ 1


def _prefix_values(prefix: str) -> list[int]:
    return [ord(ch) & 0x1F for ch in prefix] + [0]


def _convert(data, frm: int, to: int, pad: bool) -> list[int]:
    acc = bits = 0
    out = []
    maxv = (1 << to) - 1
    for v in data:
        acc = (acc << frm) | v
        bits += frm
        while bits >= to:
            bits -= to
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (to - bits)) & maxv)
    elif bits >= frm or (acc << (to - bits)) & maxv:
        raise ValueError("bad padding")
    return out


def encode(prefix: str, kind: int, h: bytes) -> str:
    if len(h) not in _SIZES or not 0 <= kind < 16:
        raise ValueError("bad hash size or type")
    payload = _convert(bytes([(kind << 3) | _SIZES.index(len(h))]) + h, 8, 5, True)
    chk = _polymod(_prefix_values(prefix) + payload + [0] * 8)
    return prefix + ":" + "".join(CHARSET[v] for v in payload + [(chk >> 5 * (7 - i)) & 31 for i in range(8)])


def decode(address: str, default_prefix: str = PREFIX) -> tuple[str, int, bytes]:
    """(prefix, type bits, hash). Raises ValueError for anything that isn't a well-formed CashAddr."""
    if not isinstance(address, str) or not 8 < len(address) <= 120:
        raise ValueError("bad address")
    if address != address.lower() and address != address.upper():
        raise ValueError("mixed-case CashAddr")
    a = address.lower()
    if a.count(":") > 1:
        raise ValueError("bad address")
    prefix, payload = a.split(":") if ":" in a else (default_prefix, a)
    if not prefix or not payload or any(ch not in CHARSET for ch in payload):
        raise ValueError("not a CashAddr")
    values = [CHARSET.index(ch) for ch in payload]
    if len(values) < 9 or _polymod(_prefix_values(prefix) + values):
        raise ValueError("bad CashAddr checksum")
    raw = bytes(_convert(values[:-8], 5, 8, False))
    if not raw or raw[0] & 0x80:
        raise ValueError("bad CashAddr version")
    h = raw[1:]
    if len(h) != _SIZES[raw[0] & 7]:
        raise ValueError("CashAddr length does not match its size bits")
    return prefix, (raw[0] >> 3) & 0x0F, h


def script_for_address(address: str) -> bytes:
    """Locking script of a mainnet Bitcoin Cash CashAddr. Raises ValueError for anything else (legacy 1.../3...
    addresses, other prefixes, unknown types)."""
    prefix, kind, h = decode(address)
    if prefix != PREFIX:
        raise ValueError("address is for another network")
    if kind not in _TYPES or len(h) not in _TYPES[kind][1]:
        raise ValueError("unsupported CashAddr type")
    if _TYPES[kind][0] == "p2pkh":
        return b"\x76\xa9\x14" + h + b"\x88\xac"
    if len(h) == 32:
        return b"\xaa\x20" + h + b"\x87"            # P2SH32: OP_HASH256 <32 bytes> OP_EQUAL
    return b"\xa9\x14" + h + b"\x87"


def address_for_script(script: bytes) -> str:
    """The plain (not token-aware) CashAddr, with its prefix, for a P2PKH / P2SH / P2SH32 locking script."""
    s = bytes(script)
    if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac":
        return encode(PREFIX, P2PKH, s[3:23])
    if len(s) == 23 and s[:2] == b"\xa9\x14" and s[22:] == b"\x87":
        return encode(PREFIX, P2SH, s[2:22])
    if len(s) == 35 and s[:2] == b"\xaa\x20" and s[34:] == b"\x87":
        return encode(PREFIX, P2SH, s[2:34])
    raise ValueError("no CashAddr for this script")


def canonical(address: str) -> str:
    """The form we store and compare: prefixed, lower case, plain type. Raises ValueError like script_for_address."""
    return address_for_script(script_for_address(address))


# ------------------------------------------------------------------ signature hash
def _dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def sighash(tx, index: int, script_code: bytes, amount: int, hashtype: int = SIGHASH_ALL_FORKID) -> bytes:
    """Digest that input `index` of `tx` (an embit Transaction) signs, spending `amount` locked by `script_code`.
    Only SIGHASH_ALL | SIGHASH_FORKID: no ANYONECANPAY, SINGLE, NONE or UTXOS. `hashtype` is the full 32-bit value
    written into the preimage (fork id 0 for Bitcoin Cash, so 0x41)."""
    if (hashtype & 0xFF) != SIGHASH_ALL_FORKID or not 0 <= hashtype < 2**32:
        raise ValueError("only SIGHASH_ALL | SIGHASH_FORKID is supported")
    if not 0 <= index < len(tx.vin):
        raise ValueError("bad input index")
    prevouts = b"".join(bytes(reversed(i.txid)) + i.vout.to_bytes(4, "little") for i in tx.vin)
    sequences = b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin)
    outputs = b"".join(int(o.value).to_bytes(8, "little") + _varint(len(o.script_pubkey.data)) + o.script_pubkey.data
                       for o in tx.vout)
    inp = tx.vin[index]
    pre = (tx.version.to_bytes(4, "little") + _dsha(prevouts) + _dsha(sequences)
           + bytes(reversed(inp.txid)) + inp.vout.to_bytes(4, "little")
           + _varint(len(script_code)) + bytes(script_code)
           + int(amount).to_bytes(8, "little") + inp.sequence.to_bytes(4, "little")
           + _dsha(outputs) + tx.locktime.to_bytes(4, "little") + hashtype.to_bytes(4, "little"))
    return _dsha(pre)


def ecdsa_sig_ok_length(der: bytes) -> bool:
    """On Bitcoin Cash a 64-byte signature (65 with the hash type) is read as Schnorr. A DER signature that happens to
    be 64 bytes long would fail, so we never send one (deterministic signing makes it about a 1-in-a-billion key/tx)."""
    return len(der) != 64
