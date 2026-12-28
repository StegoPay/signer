"""Tron Transaction.raw protobuf codec (TRX + USDT-TRC20).

The codec is pure (no node calls) and strict: any field the engine never sets (memo, auths,
scripts, permission ids, token transfers, extra contracts) is refused, so the bytes the signer
signs can only mean what inspect() reports. txid = sha256(raw_data bytes).

Shared by the engine (engine/chains/tron.py) and the signer (signer/networks/tron.py).
"""

import hashlib

import base58

from stego_core.assets import ASSETS, token_by_contract
from stego_core.tx import Transfer

TRANSFER_CONTRACT = 1
TRIGGER_SMART_CONTRACT = 31
TYPE_URLS = {
    TRANSFER_CONTRACT: "type.googleapis.com/protocol.TransferContract",
    TRIGGER_SMART_CONTRACT: "type.googleapis.com/protocol.TriggerSmartContract",
}
TRANSFER_SELECTOR = bytes.fromhex("a9059cbb")  # transfer(address,uint256)

# Worst-case extra burn on top of fee_limit: bandwidth when the sender has no free bandwidth left
# (~350 bytes x 1000 sun) plus activating a brand-new recipient account (1 TRX + 0.1 TRX).
BANDWIDTH_FEE_MAX = 400_000
ACTIVATION_FEE_MAX = 1_100_000


class DecodeError(ValueError):
    pass


# ------------------------------------------------------------------ addresses
def b58_to_bytes(addr: str) -> bytes:
    try:
        raw = base58.b58decode_check(addr)
    except Exception:
        raise DecodeError(f"bad tron address {addr!r}") from None
    if len(raw) != 21 or raw[0] != 0x41:
        raise DecodeError(f"bad tron address {addr!r}")
    return raw


def bytes_to_b58(raw: bytes) -> str:
    if len(raw) != 21 or raw[0] != 0x41:
        raise DecodeError("tron address must be 21 bytes starting with 0x41")
    return base58.b58encode_check(raw).decode()


def is_valid_address(addr: str) -> bool:
    try:
        b58_to_bytes(addr)
        return True
    except DecodeError:
        return False


# ------------------------------------------------------------------ protobuf
def _varint(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative varint")
    out = bytearray()
    while True:
        x = n & 0x7F
        n >>= 7
        if n:
            out.append(x | 0x80)
        else:
            out.append(x)
            return bytes(out)


def _vi(field: int, n: int) -> bytes:
    return _varint(field << 3) + _varint(n)


def _ld(field: int, data: bytes) -> bytes:
    return _varint(field << 3 | 2) + _varint(len(data)) + data


def _read_varint(b: bytes, i: int) -> tuple[int, int]:
    n = shift = 0
    while True:
        if i >= len(b):
            raise DecodeError("truncated varint")
        c = b[i]
        i += 1
        n |= (c & 0x7F) << shift
        if not c & 0x80:
            return n, i
        shift += 7
        if shift > 63:
            raise DecodeError("varint too long")


def parse(b: bytes, allowed: set[int]) -> dict[int, int | bytes]:
    """Parse one protobuf message: only varint / length-delimited fields, each at most once,
    and only the field numbers in `allowed`."""
    out: dict[int, int | bytes] = {}
    i = 0
    while i < len(b):
        key, i = _read_varint(b, i)
        field, wt = key >> 3, key & 7
        if field not in allowed:
            raise DecodeError(f"unexpected field {field}")
        if field in out:
            raise DecodeError(f"repeated field {field}")
        if wt == 0:
            val, i = _read_varint(b, i)
        elif wt == 2:
            ln, i = _read_varint(b, i)
            if i + ln > len(b):
                raise DecodeError("truncated field")
            val, i = b[i:i + ln], i + ln
        else:
            raise DecodeError(f"unsupported wire type {wt}")
        out[field] = val
    return out


def _bytes(m: dict, f: int, what: str) -> bytes:
    v = m.get(f)
    if not isinstance(v, bytes):
        raise DecodeError(f"missing {what}")
    return v


def _int(m: dict, f: int, default: int | None = None) -> int:
    v = m.get(f, default)
    if not isinstance(v, int):
        raise DecodeError(f"field {f} must be a number")
    return v


def encode_raw(*, ref_block_bytes: bytes, ref_block_hash: bytes, expiration: int, timestamp: int,
               contract_type: int, owner: bytes, to: bytes | None = None, amount: int | None = None,
               contract: bytes | None = None, data: bytes | None = None, fee_limit: int | None = None) -> bytes:
    """Transaction.raw for a TransferContract or a TriggerSmartContract (field order as java-tron)."""
    if contract_type == TRANSFER_CONTRACT:
        value = _ld(1, owner) + _ld(2, to) + _vi(3, amount)
    elif contract_type == TRIGGER_SMART_CONTRACT:
        value = _ld(1, owner) + _ld(2, contract) + _ld(4, data)
    else:
        raise ValueError("unsupported contract type")
    any_ = _ld(1, TYPE_URLS[contract_type].encode()) + _ld(2, value)
    c = _vi(1, contract_type) + _ld(2, any_)
    raw = _ld(1, ref_block_bytes) + _ld(4, ref_block_hash) + _vi(8, expiration) + _ld(11, c) + _vi(14, timestamp)
    if fee_limit is not None:
        raw += _vi(18, fee_limit)
    return raw


def decode_raw(raw: bytes) -> dict:
    """Decode Transaction.raw strictly. Returns plain fields; addresses as base58."""
    m = parse(raw, {1, 3, 4, 8, 11, 14, 18})  # no auths(9), memo data(10), scripts(12)
    c = parse(_bytes(m, 11, "contract"), {1, 2, 5})
    if _int(c, 5, 0) != 0:
        raise DecodeError("permission_id must be 0")
    ctype = _int(c, 1)
    if ctype not in TYPE_URLS:
        raise DecodeError(f"unsupported contract type {ctype}")
    any_ = parse(_bytes(c, 2, "contract parameter"), {1, 2})
    if _bytes(any_, 1, "type_url").decode(errors="replace") != TYPE_URLS[ctype]:
        raise DecodeError("type_url does not match contract type")
    value = _bytes(any_, 2, "contract value")
    out = {
        "ref_block_bytes": _bytes(m, 1, "ref_block_bytes"), "ref_block_hash": _bytes(m, 4, "ref_block_hash"),
        "expiration": _int(m, 8), "timestamp": _int(m, 14, 0), "fee_limit": _int(m, 18, 0), "type": ctype,
    }
    if ctype == TRANSFER_CONTRACT:
        v = parse(value, {1, 2, 3})
        out.update(owner=bytes_to_b58(_bytes(v, 1, "owner")), to=bytes_to_b58(_bytes(v, 2, "to")),
                   amount=_int(v, 3))
    else:
        v = parse(value, {1, 2, 3, 4, 5, 6})
        if _int(v, 3, 0) != 0:
            raise DecodeError("call_value must be 0")
        if _int(v, 5, 0) != 0 or 6 in v:
            raise DecodeError("token transfers are not allowed")
        out.update(owner=bytes_to_b58(_bytes(v, 1, "owner")), contract=bytes_to_b58(_bytes(v, 2, "contract")),
                   data=_bytes(v, 4, "call data"))
    return out


def decode_trc20_transfer(data: bytes) -> tuple[str, int]:
    """transfer(address,uint256) call data -> (to base58, amount). Exactly 68 bytes, clean padding."""
    if len(data) != 68 or data[:4] != TRANSFER_SELECTOR:
        raise DecodeError("call is not transfer(address,uint256)")
    word, amt = data[4:36], data[36:68]
    if any(word[:12]):
        raise DecodeError("address word has non-zero padding")
    return bytes_to_b58(b"\x41" + word[12:]), int.from_bytes(amt, "big")


def encode_trc20_transfer(to: str, amount: int) -> bytes:
    if not 0 < amount < 2 ** 256:
        raise ValueError("bad amount")
    return TRANSFER_SELECTOR + b"\x00" * 12 + b58_to_bytes(to)[1:] + amount.to_bytes(32, "big")


def txid_of(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def encode_signed(raw: bytes, signatures: list[bytes]) -> bytes:
    """Full Transaction protobuf (raw_data=1, signature=2 repeated) for /wallet/broadcasthex."""
    return _ld(1, raw) + b"".join(_ld(2, s) for s in signatures)


def raw_of_signed(tx: bytes) -> bytes:
    i, raw = 0, None
    while i < len(tx):
        key, i = _read_varint(tx, i)
        ln, i = _read_varint(tx, i)
        if key == (1 << 3 | 2):
            raw = tx[i:i + ln]
        i += ln
    if raw is None:
        raise DecodeError("no raw_data")
    return raw


def transfers_of(d: dict) -> list[Transfer]:
    """What a decoded raw tx moves."""
    if d["type"] == TRANSFER_CONTRACT:
        if d["amount"] <= 0:
            raise DecodeError("amount must be positive")
        return [Transfer(d["to"], "TRX", d["amount"])]
    token = token_by_contract("tron", d["contract"])
    if token is None:
        raise DecodeError(f"unknown token contract {d['contract']}")
    to, amount = decode_trc20_transfer(d["data"])
    if amount <= 0:
        raise DecodeError("amount must be positive")
    return [Transfer(to, token.id, amount)]


def max_fee_of(d: dict) -> int:
    """Most the tx can burn, in sun."""
    if d["type"] == TRANSFER_CONTRACT:
        return BANDWIDTH_FEE_MAX + ACTIVATION_FEE_MAX
    if d["fee_limit"] <= 0:
        raise DecodeError("TRC20 transfer needs a fee_limit")
    return d["fee_limit"] + BANDWIDTH_FEE_MAX
