"""Zcash transparent payments: addresses, v5 transactions (ZIP 225), txids and signature hashes
(ZIP 244), conventional fees (ZIP 317). Shared by the engine and the signer.

Only transparent value moves here (t1 / t3 / tex addresses). Shielded bundles are parsed so that
txids of any v5 transaction can be computed, but we never build one.

Checked live 2026-12-30: v5 transactions are still mined after NU8 (block 3730357, tx 289a4961...,
consensus branch id 0x42e13092), and the node reports the branch id for the next block in
getblockchaininfo["consensus"]["nextblock"].
"""

import hashlib
import struct
from dataclasses import dataclass, field

from embit import base58, bech32

P2PKH_PREFIX = b"\x1c\xb8"        # t1
P2SH_PREFIX = b"\x1c\xbd"         # t3
TEX_HRP = "tex"                   # ZIP 320 transparent-source-only address (P2PKH)
V5_HEADER = 0x80000005            # version 5 with the fOverwintered flag
V5_VERSION_GROUP = 0x26A7270A
SIGHASH_ALL = 1

# ZIP 317 (revisions 2 and 3, both in force on mainnet since NU8 at height 3,685,000)
MARGINAL_FEE = 1_000              # zatoshis per logical action
GRACE_ACTIONS = 2
P2PKH_INPUT_SIZE = 160            # bytes of tx_in per logical action
P2PKH_OUTPUT_SIZE = 34
WEIGHT_RATIO_CAP = 10             # miners favour fees up to 10x the conventional fee
P2PKH_INPUT_ESTIMATE = 150        # 32+4 outpoint, 1+108 scriptSig (73-byte sig + 33-byte key), 4 sequence + slack


class ZcashError(ValueError):
    pass


# ------------------------------------------------------------------ addresses
def _p2pkh(h: bytes) -> bytes:
    return b"\x76\xa9\x14" + h + b"\x88\xac"


def _p2sh(h: bytes) -> bytes:
    return b"\xa9\x14" + h + b"\x87"


def script_for_address(address: str) -> bytes:
    """Locking script of a t1 / t3 / tex address. Raises ValueError for anything else (shielded,
    unified, testnet, other coins)."""
    if not isinstance(address, str) or not 26 <= len(address) <= 100:
        raise ZcashError("bad address")
    if address.lower().startswith(TEX_HRP + "1"):
        if address != address.lower() and address != address.upper():
            raise ZcashError("mixed-case tex address")
        enc, hrp, data = bech32.bech32_decode(address.lower())
        if enc != bech32.Encoding.BECH32M or hrp != TEX_HRP or data is None:
            raise ZcashError("bad tex address")
        h = bech32.convertbits(data, 5, 8, False)
        if h is None or len(h) != 20:
            raise ZcashError("bad tex address length")
        return _p2pkh(bytes(h))
    try:
        raw = base58.decode_check(address)
    except Exception:
        raise ZcashError("bad base58 address") from None
    if len(raw) != 22:
        raise ZcashError("not a transparent Zcash address")
    if raw[:2] == P2PKH_PREFIX:
        return _p2pkh(raw[2:])
    if raw[:2] == P2SH_PREFIX:
        return _p2sh(raw[2:])
    raise ZcashError("address is for another network")


def address_for_script(script: bytes) -> str:
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return base58.encode_check(P2PKH_PREFIX + script[3:23])
    if len(script) == 23 and script[:2] == b"\xa9\x14" and script[22:] == b"\x87":
        return base58.encode_check(P2SH_PREFIX + script[2:22])
    raise ZcashError("no transparent address for this script")


def tex_for_t1(address: str) -> str:
    raw = base58.decode_check(address)
    if len(raw) != 22 or raw[:2] != P2PKH_PREFIX:
        raise ZcashError("only a t1 address has a tex form")
    return bech32.bech32_encode(bech32.Encoding.BECH32M, TEX_HRP, bech32.convertbits(raw[2:], 8, 5))


# ------------------------------------------------------------------ encoding helpers
def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


class _Reader:
    def __init__(self, b: bytes):
        self.b, self.o = b, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.o + n > len(self.b):
            raise ZcashError("transaction ends early")
        v = self.b[self.o:self.o + n]
        self.o += n
        return v

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def i64(self) -> int:
        return struct.unpack("<q", self.take(8))[0]

    def cs(self) -> int:
        n = self.take(1)[0]
        if n < 0xFD:
            return n
        if n == 0xFD:
            v = struct.unpack("<H", self.take(2))[0]
            m = 0xFD
        elif n == 0xFE:
            v = struct.unpack("<I", self.take(4))[0]
            m = 0x10000
        else:
            v = struct.unpack("<Q", self.take(8))[0]
            m = 0x100000000
        if v < m:
            raise ZcashError("non-canonical compactSize")
        return v

    def var_bytes(self) -> bytes:
        return self.take(self.cs())


def _h(person: bytes, data: bytes = b"") -> bytes:
    assert len(person) == 16
    return hashlib.blake2b(data, digest_size=32, person=person).digest()


# ------------------------------------------------------------------ transaction
@dataclass
class TxIn:
    txid: str                    # display hex (as RPCs show it)
    vout: int
    script_sig: bytes = b""
    sequence: int = 0xFFFFFFFF

    def outpoint(self) -> bytes:
        return bytes.fromhex(self.txid)[::-1] + struct.pack("<I", self.vout)

    def serialize(self) -> bytes:
        return self.outpoint() + compact_size(len(self.script_sig)) + self.script_sig + struct.pack("<I", self.sequence)


@dataclass
class TxOut:
    value: int
    script: bytes

    def serialize(self) -> bytes:
        return struct.pack("<q", self.value) + compact_size(len(self.script)) + self.script


@dataclass
class ZTx:
    branch_id: int
    vin: list[TxIn]
    vout: list[TxOut]
    lock_time: int = 0
    expiry_height: int = 0
    # shielded parts, kept as parsed fields only to compute digests of transactions we didn't build
    sapling_spends: list[tuple[bytes, bytes, bytes]] = field(default_factory=list)       # cv, nullifier, rk
    sapling_outputs: list[tuple[bytes, bytes, bytes, bytes, bytes]] = field(default_factory=list)
    value_balance_sapling: int = 0
    anchor_sapling: bytes = b""
    orchard_actions: list[tuple[bytes, ...]] = field(default_factory=list)
    flags_orchard: int = 0
    value_balance_orchard: int = 0
    anchor_orchard: bytes = b""

    @property
    def transparent_only(self) -> bool:
        return not (self.sapling_spends or self.sapling_outputs or self.orchard_actions)

    # ---- serialization (transparent-only: the only kind we build)
    def serialize(self) -> bytes:
        if not self.transparent_only:
            raise ZcashError("only transparent transactions are built here")
        out = struct.pack("<IIIII", V5_HEADER, V5_VERSION_GROUP, self.branch_id, self.lock_time, self.expiry_height)
        out += compact_size(len(self.vin)) + b"".join(i.serialize() for i in self.vin)
        out += compact_size(len(self.vout)) + b"".join(o.serialize() for o in self.vout)
        out += b"\x00\x00"   # no Sapling spends or outputs
        out += b"\x00"       # no Orchard actions
        return out

    # ---- ZIP 244 digests
    def _header_digest(self) -> bytes:
        return _h(b"ZTxIdHeadersHash", struct.pack("<IIIII", V5_HEADER, V5_VERSION_GROUP, self.branch_id,
                                                   self.lock_time, self.expiry_height))

    def _prevouts(self) -> bytes:
        return _h(b"ZTxIdPrevoutHash", b"".join(i.outpoint() for i in self.vin))

    def _sequences(self) -> bytes:
        return _h(b"ZTxIdSequencHash", b"".join(struct.pack("<I", i.sequence) for i in self.vin))

    def _outputs(self) -> bytes:
        return _h(b"ZTxIdOutputsHash", b"".join(o.serialize() for o in self.vout))

    def _transparent_digest(self) -> bytes:
        if not self.vin and not self.vout:
            return _h(b"ZTxIdTranspaHash")
        return _h(b"ZTxIdTranspaHash", self._prevouts() + self._sequences() + self._outputs())

    def _sapling_digest(self) -> bytes:
        if not self.sapling_spends and not self.sapling_outputs:
            return _h(b"ZTxIdSaplingHash")
        if self.sapling_spends:
            compact = _h(b"ZTxIdSSpendCHash", b"".join(nf for _, nf, _ in self.sapling_spends))
            noncompact = _h(b"ZTxIdSSpendNHash",
                            b"".join(cv + self.anchor_sapling + rk for cv, _, rk in self.sapling_spends))
            spends = _h(b"ZTxIdSSpendsHash", compact + noncompact)
        else:
            spends = _h(b"ZTxIdSSpendsHash")
        if self.sapling_outputs:
            outs = self.sapling_outputs
            c = _h(b"ZTxIdSOutC__Hash", b"".join(cmu + epk + enc[:52] for _, cmu, epk, enc, _ in outs))
            m = _h(b"ZTxIdSOutM__Hash", b"".join(enc[52:564] for _, _, _, enc, _ in outs))
            n = _h(b"ZTxIdSOutN__Hash", b"".join(cv + enc[564:] + oc for cv, _, _, enc, oc in outs))
            outputs = _h(b"ZTxIdSOutputHash", c + m + n)
        else:
            outputs = _h(b"ZTxIdSOutputHash")
        return _h(b"ZTxIdSaplingHash", spends + outputs + struct.pack("<q", self.value_balance_sapling))

    def _orchard_digest(self) -> bytes:
        if not self.orchard_actions:
            return _h(b"ZTxIdOrchardHash")
        acts = self.orchard_actions   # cv, nullifier, rk, cmx, epk, enc, out
        c = _h(b"ZTxIdOrcActCHash", b"".join(nf + cmx + epk + enc[:52] for _, nf, _, cmx, epk, enc, _ in acts))
        m = _h(b"ZTxIdOrcActMHash", b"".join(enc[52:564] for *_, enc, _ in acts))
        n = _h(b"ZTxIdOrcActNHash", b"".join(cv + rk + enc[564:] + oc for cv, _, rk, _, _, enc, oc in acts))
        return _h(b"ZTxIdOrchardHash", c + m + n + bytes([self.flags_orchard])
                  + struct.pack("<q", self.value_balance_orchard) + self.anchor_orchard)

    def _top(self, transparent: bytes) -> bytes:
        person = b"ZcashTxHash_" + struct.pack("<I", self.branch_id)
        return _h(person, self._header_digest() + transparent + self._sapling_digest() + self._orchard_digest())

    def txid(self) -> str:
        """Display hex, as RPCs and explorers show it."""
        return self._top(self._transparent_digest())[::-1].hex()

    def sighash(self, index: int, amounts: list[int], scripts: list[bytes], hash_type: int = SIGHASH_ALL) -> bytes:
        """ZIP 244 signature digest for transparent input `index`, SIGHASH_ALL only. `amounts` and
        `scripts` are those of the coins every input spends: the digest commits to all of them, so a
        wrong amount or script makes the signature invalid on chain."""
        if hash_type != SIGHASH_ALL:
            raise ZcashError("only SIGHASH_ALL is supported")
        if len(amounts) != len(self.vin) or len(scripts) != len(self.vin) or not 0 <= index < len(self.vin):
            raise ZcashError("one amount and script per input")
        amounts_d = _h(b"ZTxTrAmountsHash", b"".join(struct.pack("<q", a) for a in amounts))
        scripts_d = _h(b"ZTxTrScriptsHash", b"".join(compact_size(len(s)) + s for s in scripts))
        i = self.vin[index]
        txin = _h(b"Zcash___TxInHash", i.outpoint() + struct.pack("<q", amounts[index]) + compact_size(len(scripts[index]))
                  + scripts[index] + struct.pack("<I", i.sequence))
        transparent = _h(b"ZTxIdTranspaHash", bytes([hash_type]) + self._prevouts() + amounts_d + scripts_d
                         + self._sequences() + self._outputs() + txin)
        return self._top(transparent)


def parse(raw: bytes) -> ZTx:
    """Parse a v5 transaction (any bundles). Raises ZcashError on anything else."""
    r = _Reader(raw)
    header, group, branch, lock_time, expiry = (r.u32() for _ in range(5))
    if header != V5_HEADER or group != V5_VERSION_GROUP:
        raise ZcashError(f"not a v5 transaction (header {header:#x}, group {group:#x})")
    vin = []
    for _ in range(r.cs()):
        op = r.take(36)
        script = r.var_bytes()
        seq = r.u32()
        vin.append(TxIn(op[:32][::-1].hex(), struct.unpack("<I", op[32:])[0], script, seq))
    vout = []
    for _ in range(r.cs()):
        value = r.i64()
        vout.append(TxOut(value, r.var_bytes()))
    tx = ZTx(branch, vin, vout, lock_time, expiry)
    n_spends = r.cs()
    tx.sapling_spends = [(r.take(32), r.take(32), r.take(32)) for _ in range(n_spends)]
    n_outputs = r.cs()
    tx.sapling_outputs = [(r.take(32), r.take(32), r.take(32), r.take(580), r.take(80)) for _ in range(n_outputs)]
    if n_spends + n_outputs:
        tx.value_balance_sapling = r.i64()
    if n_spends:
        tx.anchor_sapling = r.take(32)
    r.take(192 * n_spends + 64 * n_spends + 192 * n_outputs)   # proofs and spend auth signatures
    if n_spends + n_outputs:
        r.take(64)                                              # binding signature
    n_actions = r.cs()
    tx.orchard_actions = [(r.take(32), r.take(32), r.take(32), r.take(32), r.take(32), r.take(580), r.take(80))
                          for _ in range(n_actions)]
    if n_actions:
        tx.flags_orchard = r.take(1)[0]
        tx.value_balance_orchard = r.i64()
        tx.anchor_orchard = r.take(32)
        r.take(r.cs())                                          # aggregated proof
        r.take(64 * n_actions + 64)                             # spend auth signatures + binding signature
    if r.o != len(raw):
        raise ZcashError("trailing bytes after the transaction")
    return tx


# ------------------------------------------------------------------ fees (ZIP 317)
def logical_actions(tx_in_total_size: int, tx_out_total_size: int) -> int:
    return max(-(-tx_in_total_size // P2PKH_INPUT_SIZE), -(-tx_out_total_size // P2PKH_OUTPUT_SIZE))


def conventional_fee(n_inputs: int, out_scripts: list[bytes]) -> int:
    """Conventional fee of a transparent tx with n P2PKH inputs (sizes estimated high) and these outputs."""
    out_size = sum(8 + len(compact_size(len(s))) + len(s) for s in out_scripts)
    return MARGINAL_FEE * max(GRACE_ACTIONS, logical_actions(n_inputs * P2PKH_INPUT_ESTIMATE, out_size))


def conventional_fee_of(tx: ZTx) -> int:
    """Exact conventional fee of a built (signed) transparent transaction."""
    return MARGINAL_FEE * max(GRACE_ACTIONS, logical_actions(sum(len(i.serialize()) for i in tx.vin),
                                                           sum(len(o.serialize()) for o in tx.vout)))
