"""Bitcoin / Litecoin / Dogecoin / Dash / Bitcoin Cash signing from PSBTs.

The PSBT comes from the engine, which we don't trust. So for every input:
- the full previous transaction (non_witness_utxo) must be present and hash to the prevout txid;
  amounts and scripts come from it, never from witness_utxo alone (a segwit witness_utxo must
  equal it);
- the derivation path the engine named must be a deposit or hot path, and the key derived from
  it must be the one the previous output pays to.
Then every output is decoded to an address here, and the fee is inputs - outputs.

Bitcoin Cash signs SIGHASH_ALL|SIGHASH_FORKID (0x41) over its own digest (stego_core/bch.py); a Bitcoin-style
signature is invalid there. Outputs show as CashAddr.
"""

from embit import ec
from embit.psbt import PSBT
from embit.script import Script, Witness, p2pkh, p2wpkh
from embit.transaction import SIGHASH, Transaction

from stego_core import bch
from stego_core.assets import NETWORKS
from stego_core.keys import Wallet
from stego_core.utxo import PARAMS, address_for_script
from signer.networks.base import Inspection, NetworkSigner, Refuse, Transfer, register

MAX_INPUTS = 200


def _push(b: bytes) -> bytes:
    if len(b) >= 0x4c:
        raise ValueError("push too long")
    return bytes([len(b)]) + b


class UtxoSigner(NetworkSigner):
    family = "utxo"
    networks = ("bitcoin", "litecoin", "dogecoin", "dash", "bitcoincash")

    def _load(self, network: str, tx: dict, wallet: Wallet):
        try:
            psbt = PSBT.from_base64(tx["psbt"])
        except Exception as e:
            raise Refuse(f"bad PSBT: {e}") from None
        paths = tx.get("paths")
        n = len(psbt.inputs)
        if not isinstance(paths, list) or len(paths) != n or not 0 < n <= MAX_INPUTS:
            raise Refuse("paths must list one derivation path per input")
        family = NETWORKS[network].family
        segwit = PARAMS[network]["segwit"]
        keys, utxos = [], []
        for i, (pin, path) in enumerate(zip(psbt.inputs, paths)):
            prev = pin.non_witness_utxo
            if prev is None:
                raise Refuse(f"input {i}: previous transaction missing")
            if prev.txid() != pin.txid:
                raise Refuse(f"input {i}: previous transaction does not match its txid")
            if pin.vout >= len(prev.vout):
                raise Refuse(f"input {i}: bad output index")
            utxo = prev.vout[pin.vout]
            if segwit:
                w = pin.witness_utxo
                if w is None or w.value != utxo.value or w.script_pubkey.data != utxo.script_pubkey.data:
                    raise Refuse(f"input {i}: witness_utxo does not match the previous transaction")
            elif pin.witness_utxo is not None:
                raise Refuse(f"input {i}: unexpected witness data on {network}")
            if pin.sighash_type not in (None, SIGHASH.ALL) or pin.redeem_script or pin.witness_script:
                raise Refuse(f"input {i}: only plain SIGHASH_ALL single-key inputs are signed")
            try:
                kp = wallet.key_at(family, path)
            except ValueError as e:
                raise Refuse(f"input {i}: {e}") from None
            pub = ec.PublicKey.parse(kp.public_key)
            want = p2wpkh(pub) if segwit else p2pkh(pub)
            if utxo.script_pubkey.data != want.data:
                raise Refuse(f"input {i}: the key at {path} does not own this input")
            keys.append(kp)
            utxos.append(utxo)
        return psbt, keys, utxos

    def inspect(self, network: str, kind: str, tx: dict, wallet: Wallet) -> Inspection:
        psbt, keys, utxos = self._load(network, tx, wallet)
        asset = PARAMS[network]["asset"]
        transfers = []
        for j, out in enumerate(psbt.tx.vout):
            try:
                addr = address_for_script(network, out.script_pubkey)
            except ValueError:
                raise Refuse(f"output {j}: non-standard script") from None
            if out.value <= 0:
                raise Refuse(f"output {j}: zero value")
            transfers.append(Transfer(addr, asset, int(out.value)))
        fee = sum(u.value for u in utxos) - sum(o.value for o in psbt.tx.vout)
        if fee < 0:
            raise Refuse("outputs exceed inputs")
        paths = []
        for k in keys:
            if k.path not in paths:
                paths.append(k.path)
        return Inspection(transfers, int(fee), paths)

    def sign(self, network: str, kind: str, tx: dict, wallet: Wallet, inspection: Inspection) -> dict:
        psbt, keys, utxos = self._load(network, tx, wallet)
        segwit = PARAMS[network]["segwit"]
        forkid = PARAMS[network].get("forkid", False)
        final = Transaction.parse(psbt.tx.serialize())
        for i, kp in enumerate(keys):
            priv = ec.PrivateKey(kp.private_key)
            if forkid:
                # the amount and script come from the previous transaction _load checked against its txid
                der = priv.sign(bch.sighash(final, i, utxos[i].script_pubkey.data, utxos[i].value)).serialize()
                if not bch.ecdsa_sig_ok_length(der):
                    raise Refuse(f"input {i}: this signature would be read as Schnorr; can't sign this transaction")
                sig = der + bytes([bch.SIGHASH_ALL_FORKID])
            else:
                h = psbt.sighash(i, SIGHASH.ALL)
                sig = priv.sign(h).serialize() + bytes([SIGHASH.ALL])
            sec = priv.get_public_key().sec()
            if segwit:
                final.vin[i].witness = Witness([sig, sec])
            else:
                final.vin[i].script_sig = Script(_push(sig) + _push(sec))
        return {"raw": final.serialize().hex(), "txid": final.txid().hex()}


register(UtxoSigner())
