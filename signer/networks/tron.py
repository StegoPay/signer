"""Tron (TRX + USDT-TRC20) inspection and signing. The byte codec lives in stego_core/tron_pb.py."""

import hashlib

import base58

from stego_core.assets import ASSETS, token_by_contract
from stego_core.keys import Wallet
from stego_core.tron_pb import *  # noqa: F401,F403
from stego_core.tron_pb import (ACTIVATION_FEE_MAX, BANDWIDTH_FEE_MAX, DecodeError, decode_raw,  # noqa: F401
                                encode_signed, max_fee_of, raw_of_signed, transfers_of, txid_of)
from signer.networks.base import Inspection, NetworkSigner, Refuse, Transfer, register


# ------------------------------------------------------------------ signer
class TronSigner(NetworkSigner):
    family = "tron"
    networks = ("tron",)

    def _decode(self, tx: dict) -> tuple[bytes, dict]:
        try:
            raw = bytes.fromhex(tx["raw_data_hex"])
            return raw, decode_raw(raw)
        except (KeyError, ValueError, TypeError) as e:
            raise Refuse(f"can't decode tron transaction: {e}") from None

    def inspect(self, network: str, kind: str, tx: dict, wallet: Wallet) -> Inspection:
        raw, d = self._decode(tx)
        path = tx.get("path")
        if not isinstance(path, str):
            raise Refuse("payload has no key path")
        try:
            key = wallet.key_at("tron", path)
        except ValueError as e:
            raise Refuse(str(e)) from None
        if d["owner"] != key.address:
            raise Refuse("transaction owner is not the key at the given path")
        try:
            transfers = transfers_of(d)
            fee = max_fee_of(d)
        except DecodeError as e:
            raise Refuse(str(e)) from None
        return Inspection(transfers, fee, [path], extra={"txid": txid_of(raw)})

    def sign(self, network: str, kind: str, tx: dict, wallet: Wallet, inspection: Inspection) -> dict:
        from tronpy.keys import PrivateKey
        raw, _ = self._decode(tx)
        txid = txid_of(raw)
        pk = PrivateKey(wallet.key_at("tron", tx["path"]).private_key)
        sig = pk.sign_msg_hash(bytes.fromhex(txid)).hex()
        return {"raw_data_hex": raw.hex(), "signature": [sig], "txid": txid}


register(TronSigner())

__all__ = ["TronSigner", "encode_raw", "decode_raw", "txid_of", "encode_signed", "raw_of_signed",
           "encode_trc20_transfer", "decode_trc20_transfer", "b58_to_bytes", "bytes_to_b58",
           "is_valid_address", "transfers_of", "max_fee_of", "DecodeError", "ASSETS"]
