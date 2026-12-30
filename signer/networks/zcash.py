"""Zcash transparent signing (v5 transactions, ZIP 244 signature hashes).

The engine sends the transaction as fields (ztx): every input's outpoint, amount and script, and every
output. We build the transaction from them ourselves. We don't need the previous transactions: a ZIP 244
signature commits to the amount and script of every coin spent, so if the engine lied about one, the
signed transaction is simply invalid on chain and nothing moves.

For every input, the derivation path the engine named must be a deposit or hot path, and the key at that
path must be the one the input's script pays to. Outputs are decoded to addresses here; the fee is
inputs - outputs.
"""

from embit import ec, hashes

from stego_core import zcash as z
from stego_core.keys import Wallet
from signer.networks.base import Inspection, NetworkSigner, Refuse, Transfer, register

MAX_INPUTS = 200
MAX_MONEY = 21_000_000 * 100_000_000


def _push(b: bytes) -> bytes:
    if len(b) >= 0x4C:
        raise ValueError("push too long")
    return bytes([len(b)]) + b


def _int(v, lo: int, hi: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


class ZcashSigner(NetworkSigner):
    family = "zcash"
    networks = ("zcash",)

    def _load(self, network: str, tx: dict, wallet: Wallet):
        ztx = tx.get("ztx")
        if not isinstance(ztx, dict):
            raise Refuse("ztx missing")
        try:
            branch = int(ztx["branch_id"], 16) if isinstance(ztx.get("branch_id"), str) and \
                len(ztx["branch_id"]) == 8 else 0
        except ValueError:
            branch = 0
        lock, expiry = ztx.get("lock_time"), ztx.get("expiry_height")
        if not branch or not _int(lock, 0, 2**32 - 1) or not _int(expiry, 0, 499_999_999):
            raise Refuse("bad transaction header")
        ins, outs, paths = ztx.get("inputs"), ztx.get("outputs"), tx.get("paths")
        if not isinstance(ins, list) or not 0 < len(ins) <= MAX_INPUTS:
            raise Refuse(f"1-{MAX_INPUTS} inputs")
        if not isinstance(outs, list) or not 0 < len(outs) <= MAX_INPUTS:
            raise Refuse("bad outputs")
        if not isinstance(paths, list) or len(paths) != len(ins):
            raise Refuse("paths must list one derivation path per input")
        vin, amounts, scripts, keys = [], [], [], []
        for i, (inp, path) in enumerate(zip(ins, paths)):
            txid, n, value, script = inp.get("txid"), inp.get("vout"), inp.get("value"), inp.get("script")
            try:
                if not isinstance(txid, str) or len(bytes.fromhex(txid)) != 32 or not _int(n, 0, 2**32 - 1):
                    raise ValueError
                script_b = bytes.fromhex(script)
            except (ValueError, TypeError):
                raise Refuse(f"input {i}: bad outpoint or script") from None
            if not _int(value, 1, MAX_MONEY):
                raise Refuse(f"input {i}: bad amount")
            try:
                kp = wallet.key_at("zcash", path)
            except ValueError as e:
                raise Refuse(f"input {i}: {e}") from None
            if script_b != b"\x76\xa9\x14" + hashes.hash160(kp.public_key) + b"\x88\xac":
                raise Refuse(f"input {i}: the key at {path} does not own this input")
            vin.append(z.TxIn(txid.lower(), n))
            amounts.append(value)
            scripts.append(script_b)
            keys.append(kp)
        vout = []
        for j, o in enumerate(outs):
            value, script = o.get("value"), o.get("script")
            try:
                script_b = bytes.fromhex(script)
            except (ValueError, TypeError):
                raise Refuse(f"output {j}: bad script") from None
            if not _int(value, 1, MAX_MONEY):
                raise Refuse(f"output {j}: zero or bad value")
            vout.append(z.TxOut(value, script_b))
        return z.ZTx(branch, vin, vout, lock, expiry), amounts, scripts, keys

    def inspect(self, network: str, kind: str, tx: dict, wallet: Wallet) -> Inspection:
        ztx, amounts, _, keys = self._load(network, tx, wallet)
        transfers = []
        for j, out in enumerate(ztx.vout):
            try:
                addr = z.address_for_script(out.script)
            except ValueError:
                raise Refuse(f"output {j}: non-standard script") from None
            transfers.append(Transfer(addr, "ZEC", int(out.value)))
        fee = sum(amounts) - sum(o.value for o in ztx.vout)
        if fee < 0:
            raise Refuse("outputs exceed inputs")
        paths = []
        for k in keys:
            if k.path not in paths:
                paths.append(k.path)
        return Inspection(transfers, int(fee), paths)

    def sign(self, network: str, kind: str, tx: dict, wallet: Wallet, inspection: Inspection) -> dict:
        ztx, amounts, scripts, keys = self._load(network, tx, wallet)
        for i, kp in enumerate(keys):
            priv = ec.PrivateKey(kp.private_key)
            sig = priv.sign(ztx.sighash(i, amounts, scripts)).serialize() + bytes([z.SIGHASH_ALL])
            ztx.vin[i].script_sig = _push(sig) + _push(priv.get_public_key().sec())
        return {"raw": ztx.serialize().hex(), "txid": ztx.txid()}


register(ZcashSigner())
