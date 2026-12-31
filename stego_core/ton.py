"""TON: addresses, the v4R2 wallet, and the few messages StegoPay builds and reads. Shared by the engine and the signer.

Everything here is strict on purpose: the signer decodes the engine's unsigned message with these functions and
refuses anything that isn't exactly one of the shapes below (docs/ton.md).

- Wallet: v4R2 (code hash feb5ff68...), workchain 0, wallet id 698983191, key at m/44'/607'/0' (SLIP-10 ed25519)
  from the merchant's BIP-39 phrase. Tonkeeper, MyTonWallet and Trust Wallet derive the same wallet from that phrase.
- Deposits: one wallet per merchant; the customer's text comment carries the number (like an XRP destination tag).
- USDT: Tether's jetton (master EQCxE6mU..., from tether.to/en/supported-protocols). A wallet's USDT lives in its own
  jetton wallet contract, whose address is computed here from the master and the owner.
"""

import base64
import re
from typing import NamedTuple

from pytoniq_core import Builder, Cell, Slice, begin_cell
from pytoniq_core.crypto.crc import crc16

WORKCHAIN = 0
WALLET_ID = 698983191                 # v4R2 default subwallet id (0x29a9a317), the same on mainnet and testnet
SEND_MODE = 3                         # pay fees separately + ignore errors: a failed send still uses the seqno,
                                      # so the signed message can never be replayed
# wallet_v4_r2 code, read from a live v4R2 wallet (accountStates code_boc, 2026-12-31); hash checked in tests
V4R2_CODE_B64 = (
    "te6ccgECFAEAAtQAART/APSkE/S88sgLAQIBIAIDAgFIBAUE+PKDCNcYINMf0x/THwL4I7vyZO1E0NMf0x/T//QE0VFDuvKhUVG68qIF+QFUEGT5"
    "EPKj+AAkpMjLH1JAyx9SMMv/UhD0AMntVPgPAdMHIcAAn2xRkyDXSpbTB9QC+wDoMOAhwAHjACHAAuMAAcADkTDjDQOkyMsfEssfy/8QERITAubQ"
    "AdDTAyFxsJJfBOAi10nBIJJfBOAC0x8hghBwbHVnvSKCEGRzdHK9sJJfBeAD+kAwIPpEAcjKB8v/ydDtRNCBAUDXIfQEMFyBAQj0Cm+hMbOSXwfg"
    "BdM/yCWCEHBsdWe6kjgw4w0DghBkc3RyupJfBuMNBgcCASAICQB4AfoA9AQw+CdvIjBQCqEhvvLgUIIQcGx1Z4MesXCAGFAEywUmzxZY+gIZ9ADL"
    "aRfLH1Jgyz8gyYBA+wAGAIpQBIEBCPRZMO1E0IEBQNcgyAHPFvQAye1UAXKwjiOCEGRzdHKDHrFwgBhQBcsFUAPPFiP6AhPLassfyz/JgED7AJJf"
    "A+ICASAKCwBZvSQrb2omhAgKBrkPoCGEcNQICEekk30pkQzmkD6f+YN4EoAbeBAUiYcVnzGEAgFYDA0AEbjJftRNDXCx+AA9sp37UTQgQFA1yH0B"
    "DACyMoHy//J0AGBAQj0Cm+hMYAIBIA4PABmtznaiaEAga5Drhf/AABmvHfaiaEAQa5DrhY/AAG7SB/oA1NQi+QAFyMoHFcv/ydB3dIAYyMsFywIi"
    "zxZQBfoCFMtrEszMyXP7AMhAFIEBCPRR8qcCAHCBAQjXGPoA0z/IVCBHgQEI9FHyp4IQbm90ZXB0gBjIywXLAlAGzxZQBPoCFMtqEssfyz/Jc/sA"
    "AgBsgQEI1xj6ANM/MFIkgQEI9Fnyp4IQZHN0cnB0gBjIywXLAlAFzxZQA/oCE8tqyx8Syz/Jc/sAAAr0AMntVA==")
V4R2_CODE_HASH = "feb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0"

# Tether USD on TON (tether.to/en/supported-protocols: EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs), 6 decimals
USDT_MASTER = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"
# Its jetton wallets' code: a library cell (the master's jetton_wallet_code_hash, iUaPAseO...). With it, the address of
# any owner's USDT wallet is computed locally, as the master's get_wallet_address does (checked live for two owners).
USDT_WALLET_CODE_B64 = "te6cckEBAQEAIwAIQgKPRS16Tf10BmtoI2UXclntBXNENb52tf1L1divK3w9aCBrv3Y="
USDT_WALLET_CODE_HASH = "89468f02c78e570802e39979c8516fc38df07ea76a48357e0536f2ba7b3ee37b"

OP_COMMENT = 0
OP_JETTON_TRANSFER = 0x0F8A7EA5
OP_INTERNAL_TRANSFER = 0x178D4519
OP_TRANSFER_NOTIFICATION = 0x7362D09C
OP_EXCESSES = 0xD53276DB
MAX_COMMENT_BYTES = 1024
# Most one v4R2 wallet transaction pays in fees (gas, forwarding, storage, deploy), nanoton. Paid today: about 0.0005-
# 0.002 TON. The signer counts this as the fee of a Gram payout (plus the TON attached to a USDT transfer).
TX_FEE_BOUND = 10_000_000
MAX_VALID_S = 3600            # the signer refuses a message valid for longer than this
MAX_JETTON_FORWARD = 1_000_000  # 0.001 TON: most a USDT payout may forward to the recipient
MAX_TAG = 2**32 - 1

_TAG_BOUNCEABLE, _TAG_NON_BOUNCEABLE, _TAG_TESTNET = 0x11, 0x51, 0x80
_RAW = re.compile(r"^(-?\d{1,3}):([0-9a-fA-F]{64})$")
_FRIENDLY = re.compile(r"^[A-Za-z0-9_\-+/]{48}$")
_DIGITS = re.compile(r"^[0-9]{1,10}$", re.ASCII)


class Addr(NamedTuple):
    wc: int
    hash: bytes
    bounceable: bool | None     # None: raw form (no flag)
    testnet: bool | None


def parse_address(s) -> Addr:
    """A TON address in raw (0:<hex>) or user-friendly (EQ.../UQ..., base64 or base64url) form. ValueError if not."""
    if not isinstance(s, str):
        raise ValueError("not a TON address")
    m = _RAW.match(s)
    if m:
        wc = int(m.group(1))
        if wc not in (0, -1):
            raise ValueError("unknown workchain")
        return Addr(wc, bytes.fromhex(m.group(2)), None, None)
    if not _FRIENDLY.match(s):
        raise ValueError("not a TON address")
    try:
        b = base64.b64decode(s.replace("-", "+").replace("_", "/"), validate=True)
    except Exception:
        raise ValueError("not a TON address") from None
    if len(b) != 36:
        raise ValueError("not a TON address")
    if crc16(b[:34]) != b[34:]:
        raise ValueError("TON address checksum does not match")
    tag = b[0]
    testnet = bool(tag & _TAG_TESTNET)
    tag &= ~_TAG_TESTNET
    if tag not in (_TAG_BOUNCEABLE, _TAG_NON_BOUNCEABLE):
        raise ValueError("unknown TON address flags")
    wc = b[1] - 256 if b[1] > 127 else b[1]
    if wc not in (0, -1):
        raise ValueError("unknown workchain")
    return Addr(wc, b[2:34], tag == _TAG_BOUNCEABLE, testnet)


def raw(s) -> str:
    """The account in raw form, lowercase: '0:<64 hex>'. Every comparison of TON accounts uses this."""
    a = parse_address(s) if not isinstance(s, Addr) else s
    return f"{a.wc}:{a.hash.hex()}"


def friendly(s, bounceable: bool = False, testnet: bool = False) -> str:
    """User-friendly, url-safe base64. Non-bounceable (UQ...) by default: what wallets show and what a payer
    should use, because a bounceable payment to a wallet that isn't deployed yet comes back."""
    a = parse_address(s)
    tag = (_TAG_BOUNCEABLE if bounceable else _TAG_NON_BOUNCEABLE) | (_TAG_TESTNET if testnet else 0)
    b = bytes([tag, a.wc & 0xFF]) + a.hash
    return base64.urlsafe_b64encode(b + crc16(b)).decode()


def same(a: str, b: str) -> bool:
    try:
        return raw(a) == raw(b)
    except ValueError:
        return False


# ------------------------------------------------------------------ cells
def b64boc(cell: Cell) -> str:
    return base64.b64encode(cell.to_boc()).decode()


def cell_from_b64(s: str) -> Cell:
    """One root cell from base64 BOC. ValueError on anything else."""
    try:
        cells = Cell.from_boc(base64.b64decode(s, validate=True))
    except Exception:
        raise ValueError("not a TON cell (bad BOC)") from None
    if len(cells) != 1:
        raise ValueError("BOC must have exactly one root")
    return cells[0]


def _store_addr(b: Builder, s) -> Builder:
    if s is None:
        return b.store_uint(0, 2)
    a = parse_address(s)
    return b.store_uint(0b100, 3).store_int(a.wc, 8).store_bytes(a.hash)


def address_cell(s) -> Cell:
    return _store_addr(begin_cell(), s).end_cell()


def _load_addr(sl: Slice, allow_none: bool = False) -> str | None:
    tag = sl.load_uint(2)
    if tag == 0 and allow_none:
        return None
    if tag != 0b10:
        raise ValueError("address must be a standard internal address")
    if sl.load_bit():
        raise ValueError("anycast addresses are not allowed")
    wc = sl.load_int(8)
    if wc not in (0, -1):
        raise ValueError("unknown workchain")
    return f"{wc}:{sl.load_bytes(32).hex()}"


def _done(sl: Slice, what: str) -> None:
    if sl.remaining_bits or sl.remaining_refs:
        raise ValueError(f"unexpected data after the {what}")


def _rest_as_cell(sl: Slice) -> Cell:
    b = begin_cell()
    if sl.remaining_bits:
        b.store_bits(sl.load_bits(sl.remaining_bits))
    while sl.remaining_refs:
        b.store_ref(sl.load_ref())
    return b.end_cell()


# ------------------------------------------------------------------ wallet v4R2
def _code() -> Cell:
    return cell_from_b64(V4R2_CODE_B64)


def wallet_state_init(public_key: bytes) -> Cell:
    if len(public_key) != 32:
        raise ValueError("an ed25519 public key is 32 bytes")
    data = begin_cell().store_uint(0, 32).store_uint(WALLET_ID, 32).store_bytes(public_key).store_bit(0).end_cell()
    return _state_init(_code(), data)


def _state_init(code: Cell, data: Cell) -> Cell:
    # split_depth:(Maybe) special:(Maybe) code:(Maybe ^Cell) data:(Maybe ^Cell) library:(HashmapE)
    return begin_cell().store_uint(0, 2).store_maybe_ref(code).store_maybe_ref(data).store_uint(0, 1).end_cell()


def wallet_address(public_key: bytes) -> str:
    return f"{WORKCHAIN}:{wallet_state_init(public_key).hash.hex()}"


def jetton_wallet(owner, master: str = USDT_MASTER) -> str:
    """The owner's jetton wallet for Tether's master (stablecoin jetton: status, balance, owner, master)."""
    if raw(master) != USDT_MASTER:
        raise ValueError("only USDT's wallet code is known")
    data = _store_addr(_store_addr(begin_cell().store_uint(0, 4).store_coins(0), owner), master).end_cell()
    return f"{WORKCHAIN}:{_state_init(cell_from_b64(USDT_WALLET_CODE_B64), data).hash.hex()}"


# ------------------------------------------------------------------ comments
def comment(text: str) -> Cell:
    """A text comment: op 0, then UTF-8, continued in a chain of refs when long."""
    data = text.encode()
    chunks, first = [], data[:123]
    rest = data[123:]
    while rest:
        chunks.append(rest[:127])
        rest = rest[127:]
    tail = None
    for c in reversed(chunks):
        b = begin_cell().store_bytes(c)
        if tail is not None:
            b.store_ref(tail)
        tail = b.end_cell()
    b = begin_cell().store_uint(OP_COMMENT, 32).store_bytes(first)
    if tail is not None:
        b.store_ref(tail)
    return b.end_cell()


def read_comment(cell: Cell | None) -> str | None:
    """The text of a plain text comment, or None (no body, another op, binary, too long, not UTF-8)."""
    if cell is None:
        return None
    try:
        sl = cell.begin_parse()
        if sl.remaining_bits < 32 or sl.load_uint(32) != OP_COMMENT:
            return None
        out = b""
        for _ in range(16):
            if sl.remaining_bits % 8 or sl.remaining_refs > 1:
                return None
            out += sl.load_bytes(sl.remaining_bits // 8)
            if len(out) > MAX_COMMENT_BYTES:
                return None
            if not sl.remaining_refs:
                return out.decode("utf-8")
            sl = sl.load_ref().begin_parse()
        return None
    except Exception:
        return None


def tag_of(text) -> int | None:
    """A deposit number from a comment: ASCII digits only (spaces around are fine), 0 .. 2^32-1."""
    if not isinstance(text, str):
        return None
    t = text.strip()
    if not _DIGITS.match(t):
        return None
    n = int(t)
    return n if n <= MAX_TAG else None


# ------------------------------------------------------------------ messages
def internal_message(dest, value: int, bounce: bool, body: Cell | None = None, state_init: Cell | None = None,
                     _extra_currency: bool = False) -> Cell:
    """int_msg_info with zeroed fees and times (the wallet fills them in). state_init/_extra_currency exist only so
    tests can build messages the signer must refuse."""
    b = begin_cell().store_uint(0, 1).store_bit(1).store_bit(1 if bounce else 0).store_bit(0)
    b.store_uint(0, 2)                                  # src: addr_none
    _store_addr(b, dest)
    b.store_coins(value)
    if _extra_currency:
        b.store_maybe_ref(begin_cell().store_uint(1, 8).end_cell())
    else:
        b.store_bit(0)                                  # no extra currencies
    b.store_coins(0).store_coins(0).store_uint(0, 64).store_uint(0, 32)
    if state_init is not None:
        b.store_bit(1).store_bit(1).store_ref(state_init)
    else:
        b.store_bit(0)
    if body is None:
        b.store_bit(0)
    else:
        b.store_bit(1).store_ref(body)
    return b.end_cell()


def decode_internal(cell: Cell) -> dict:
    """A message the wallet is asked to send. Only plain value transfers with an optional body; no state init, no
    extra currencies."""
    sl = cell.begin_parse()
    if sl.load_uint(1) != 0:
        raise ValueError("not an internal message")
    ihr_disabled, bounce, bounced = sl.load_bit(), sl.load_bit(), sl.load_bit()
    if not ihr_disabled or bounced:
        raise ValueError("bad internal message flags")
    if sl.load_uint(2) != 0:
        raise ValueError("source must be empty")
    dest = _load_addr(sl)
    value = sl.load_coins()
    if sl.load_bit():
        raise ValueError("extra currencies are not allowed")
    if sl.load_coins() or sl.load_coins() or sl.load_uint(64) or sl.load_uint(32):
        raise ValueError("fees and times must be zero")
    if sl.load_bit():
        raise ValueError("a state init in a payout is not allowed")
    if sl.load_bit():
        body = sl.load_ref()
        _done(sl, "message")
    else:
        body = _rest_as_cell(sl) if (sl.remaining_bits or sl.remaining_refs) else None
    return {"bounce": bool(bounce), "dest": dest, "value": int(value), "body": body}


def jetton_transfer(query_id: int, amount: int, destination, response, forward_ton: int,
                    forward_payload: Cell | None = None, custom_payload: Cell | None = None) -> Cell:
    """transfer#0f8a7ea5 query_id amount destination response_destination custom_payload forward_ton_amount
    forward_payload (as a ref when present)."""
    b = begin_cell().store_uint(OP_JETTON_TRANSFER, 32).store_uint(query_id, 64).store_coins(amount)
    _store_addr(b, destination)
    _store_addr(b, response)
    b.store_maybe_ref(custom_payload)
    b.store_coins(forward_ton)
    if forward_payload is None:
        b.store_bit(0)
    else:
        b.store_bit(1).store_ref(forward_payload)
    return b.end_cell()


def _either(sl: Slice) -> Cell | None:
    if sl.load_bit():
        p = sl.load_ref()
        _done(sl, "payload")
        return p
    return _rest_as_cell(sl) if (sl.remaining_bits or sl.remaining_refs) else None


def decode_jetton_transfer(cell: Cell) -> dict:
    sl = cell.begin_parse()
    if sl.load_uint(32) != OP_JETTON_TRANSFER:
        raise ValueError("not a jetton transfer")
    out = {"query_id": sl.load_uint(64), "amount": int(sl.load_coins()), "destination": _load_addr(sl),
           "response": _load_addr(sl, allow_none=True)}
    out["custom_payload"] = sl.load_maybe_ref() is not None
    out["forward_ton"] = int(sl.load_coins())
    out["forward_payload"] = _either(sl)
    return out


def internal_transfer_body(query_id: int, amount: int, sender, response, forward_ton: int,
                           forward_payload: Cell | None = None) -> Cell:
    """internal_transfer#178d4519, what one jetton wallet sends the next (tests build deposits with it)."""
    b = begin_cell().store_uint(OP_INTERNAL_TRANSFER, 32).store_uint(query_id, 64).store_coins(amount)
    _store_addr(b, sender)
    _store_addr(b, response)
    b.store_coins(forward_ton)
    if forward_payload is None:
        b.store_bit(0)
    else:
        b.store_bit(1).store_ref(forward_payload)
    return b.end_cell()


def decode_internal_transfer(cell: Cell) -> dict:
    sl = cell.begin_parse()
    if sl.load_uint(32) != OP_INTERNAL_TRANSFER:
        raise ValueError("not an internal_transfer")
    out = {"query_id": sl.load_uint(64), "amount": int(sl.load_coins()), "sender": _load_addr(sl, allow_none=True),
           "response": _load_addr(sl, allow_none=True)}
    out["forward_ton"] = int(sl.load_coins())
    out["forward_payload"] = _either(sl) if (sl.remaining_bits or sl.remaining_refs) else None
    return out


def signing_body(seqno: int, valid_until: int, messages: list[tuple[int, Cell]], wallet_id: int = WALLET_ID,
                 op: int = 0) -> Cell:
    """What the v4R2 wallet checks and the key signs: wallet_id, valid_until, seqno, op 0 (send), then up to four
    (mode, ^message)."""
    b = begin_cell().store_uint(wallet_id, 32).store_uint(valid_until, 32).store_uint(seqno, 32).store_uint(op, 8)
    for mode, msg in messages:
        b.store_uint(mode, 8).store_ref(msg)
    return b.end_cell()


def decode_signing_body(cell: Cell, signed: bool = False) -> dict:
    sl = cell.begin_parse()
    sig = sl.load_bytes(64) if signed else None
    out = {"signature": sig, "wallet_id": sl.load_uint(32), "valid_until": sl.load_uint(32), "seqno": sl.load_uint(32),
           "op": sl.load_uint(8), "messages": []}
    while sl.remaining_refs:
        if sl.remaining_bits < 8:
            raise ValueError("each message needs a mode byte")
        out["messages"].append((sl.load_uint(8), sl.load_ref()))
    _done(sl, "wallet message")
    return out


def unsigned_part(signed_body: Cell) -> Cell:
    """The signing body inside a signed one (the 512-bit signature taken off)."""
    sl = signed_body.begin_parse()
    sl.load_bytes(64)
    return _rest_as_cell(sl)


def signed_body(signature: bytes, body: Cell) -> Cell:
    if len(signature) != 64:
        raise ValueError("an ed25519 signature is 64 bytes")
    return begin_cell().store_bytes(signature).store_cell(body).end_cell()


def resign(signed: Cell, signature: bytes) -> Cell:
    """The same signed body with another signature (tests)."""
    return signed_body(signature, unsigned_part(signed))


def external_message(dest, body: Cell, state_init: Cell | None = None) -> Cell:
    """ext_in_msg_info$10 src:addr_none dest import_fee:0, state init (deploy) as a ref, body as a ref."""
    b = begin_cell().store_uint(0b10, 2).store_uint(0, 2)
    _store_addr(b, dest)
    b.store_coins(0)
    if state_init is not None:
        b.store_bit(1).store_bit(1).store_ref(state_init)
    else:
        b.store_bit(0)
    b.store_bit(1).store_ref(body)
    return b.end_cell()


def decode_external(cell: Cell) -> dict:
    sl = cell.begin_parse()
    if sl.load_uint(2) != 0b10:
        raise ValueError("not an external inbound message")
    if sl.load_uint(2) != 0:
        raise ValueError("source must be empty")
    dest = _load_addr(sl)
    if sl.load_coins() != 0:
        raise ValueError("import fee must be zero")
    state_init = None
    if sl.load_bit():
        if not sl.load_bit():
            raise ValueError("state init must be a ref")
        state_init = sl.load_ref()
    body = sl.load_ref() if sl.load_bit() else _rest_as_cell(sl)
    _done(sl, "external message")
    return {"dest": dest, "state_init": state_init, "body": body}


def normalized_hash(ext: Cell) -> bytes:
    """TEP-467: the hash of the external message with no state init and the body as a ref. It doesn't change with
    how a node or wallet packs the message, and toncenter's /api/v3/traces?msg_hash= finds the transaction by it."""
    d = decode_external(ext)
    return external_message(d["dest"], d["body"]).hash
