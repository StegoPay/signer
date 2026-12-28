"""XRP inspection + signing inside the merchant's signer.

The engine sends the binary signing blob (without SigningPubKey). It is decoded here; only a
plain XRP Payment from the hot wallet is allowed: no IOUs, paths, SendMax, DeliverMin, partial
payments or other flags, and no fields beyond the short list below.
"""

import hashlib

from xrpl.core import binarycodec
from xrpl.core.keypairs import sign as xrpl_sign

from stego_core.keys import Wallet, hot_path
from signer.networks.base import Inspection, NetworkSigner, Refuse, Transfer, register

ALLOWED_FIELDS = {"TransactionType", "Account", "Destination", "Amount", "Fee", "Sequence", "LastLedgerSequence",
                  "Flags", "SigningPubKey", "DestinationTag"}
ALLOWED_FLAGS = {0, 0x80000000}  # none, or tfFullyCanonicalSig
MAX_LEDGER_WINDOW = 2000


def _hot_pub(wallet: Wallet) -> str:
    return wallet.hot_key("xrpl").public_key.hex().upper()


class XrplSigner(NetworkSigner):
    family = "xrpl"
    networks = ("xrpl",)

    def _decode(self, tx: dict, wallet: Wallet) -> dict:
        try:
            blob = str(tx["blob"])
            if not blob.upper().startswith("53545800"):
                raise Refuse("not a single-signing blob")
            d = binarycodec.decode(blob[8:])
        except Refuse:
            raise
        except Exception:
            raise Refuse("blob does not decode") from None
        extra = set(d) - ALLOWED_FIELDS
        if extra:
            raise Refuse(f"fields not allowed: {sorted(extra)}")
        if d.get("TransactionType") != "Payment":
            raise Refuse("only Payment transactions are allowed")
        if d.get("Account") != wallet.hot_key("xrpl").address:
            raise Refuse("payment is not from the hot wallet")
        if d.get("SigningPubKey") not in (None, "", _hot_pub(wallet)):
            raise Refuse("blob names another signing key")
        if int(d.get("Flags", 0)) not in ALLOWED_FLAGS:
            raise Refuse("payment flags not allowed (partial payments etc.)")
        amt, fee = d.get("Amount"), d.get("Fee")
        if not isinstance(amt, str) or not amt.isdigit() or int(amt) <= 0:
            raise Refuse("amount must be XRP drops (no IOUs)")
        if not isinstance(fee, str) or not fee.isdigit():
            raise Refuse("bad fee")
        if "LastLedgerSequence" not in d:
            raise Refuse("LastLedgerSequence required")
        if tx.get("path") not in (None, hot_path("xrpl")):
            raise Refuse("XRP payments are signed by the hot key only")
        return d

    def inspect(self, network: str, kind: str, tx: dict, wallet: Wallet) -> Inspection:
        if kind != "withdrawal":
            raise Refuse(f"{kind} is not used on the XRP Ledger")
        d = self._decode(tx, wallet)
        tag = d.get("DestinationTag")
        return Inspection([Transfer(d["Destination"], "XRP", int(d["Amount"]), None if tag is None else int(tag))],
                          int(d["Fee"]), [hot_path("xrpl")], fee_payer_path=hot_path("xrpl"))

    def sign(self, network: str, kind: str, tx: dict, wallet: Wallet, inspection: Inspection) -> dict:
        d = self._decode(tx, wallet)
        d["SigningPubKey"] = _hot_pub(wallet)
        key = wallet.hot_key("xrpl")
        sig = xrpl_sign(bytes.fromhex(binarycodec.encode_for_signing(d)), "00" + key.private_key.hex().upper())
        d["TxnSignature"] = sig
        blob = binarycodec.encode(d)
        txid = hashlib.sha512(bytes.fromhex("54584E00" + blob)).digest()[:32].hex().upper()
        return {"blob": blob, "txid": txid}


register(XrplSigner())
