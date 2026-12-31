"""TON inspection + signing inside the merchant's signer.

The engine sends the unsigned v4R2 signing body (a BOC). It is decoded here, and only one shape is allowed: from this
signer's own wallet, wallet id 698983191, op 0 (send), exactly one message with mode 3, valid for at most an hour.
The message is either
- Gram to a workchain-0 address, with no body or a numeric comment, or
- a USDT transfer: the TON goes to this wallet's own USDT wallet (computed here from Tether's master), and the body
  is a plain jetton transfer whose excess returns to this wallet, with no custom payload, at most 0.001 TON
  forwarded and no payload but a numeric comment. The TON attached counts as fee.
A jetton-transfer body sent anywhere else is just Gram sent to that address, and is checked as such.
"""

import time

from nacl.signing import SigningKey

from stego_core import ton
from stego_core.keys import Wallet, hot_path
from signer.networks.base import Inspection, NetworkSigner, Refuse, Transfer, register


def _tag(cell) -> int | None:
    """None for no body; the number for a numeric comment; Refuse for anything else."""
    if cell is None:
        return None
    t = ton.tag_of(ton.read_comment(cell))
    if t is None:
        raise Refuse("only a numeric comment may go with a TON payout")
    return t


class TonSigner(NetworkSigner):
    family = "ton"
    networks = ("ton",)

    def _decode(self, tx: dict, wallet: Wallet) -> tuple[dict, object]:
        hot = wallet.hot_key("ton")
        if tx.get("path") not in (None, hot_path("ton")):
            raise Refuse("TON payouts are signed by the hot key only")
        if tx.get("wallet") is not None and not ton.same(str(tx["wallet"]), hot.address):
            raise Refuse("the payout is not from this signer's TON wallet")
        try:
            body = ton.cell_from_b64(str(tx["body"]))
            d = ton.decode_signing_body(body)
        except Exception:
            raise Refuse("the TON message does not decode") from None
        if d["wallet_id"] != ton.WALLET_ID:
            raise Refuse("wrong wallet id")
        if d["op"] != 0:
            raise Refuse("only plain sends are allowed (op 0)")
        if len(d["messages"]) != 1:
            raise Refuse("a TON payout sends exactly one message")
        if d["valid_until"] > time.time() + ton.MAX_VALID_S:
            raise Refuse("message valid for too long")
        mode, msg = d["messages"][0]
        if mode != ton.SEND_MODE:
            raise Refuse(f"send mode {mode} not allowed (only {ton.SEND_MODE})")
        try:
            m = ton.decode_internal(msg)
        except Exception as e:
            raise Refuse(f"message not allowed: {e}") from None
        if not m["dest"].startswith("0:"):
            raise Refuse("payouts go to workchain 0 only")
        return d, (body, m)

    def inspect(self, network: str, kind: str, tx: dict, wallet: Wallet) -> Inspection:
        if kind != "withdrawal":
            raise Refuse(f"{kind} is not used on TON")
        _, (_, m) = self._decode(tx, wallet)
        hot = ton.raw(wallet.hot_key("ton").address)
        hp = hot_path("ton")
        if m["dest"] == ton.jetton_wallet(hot):
            try:
                jt = ton.decode_jetton_transfer(m["body"]) if m["body"] is not None else None
            except Exception:
                jt = None
            if jt is None:
                raise Refuse("message to the USDT wallet is not a plain jetton transfer")
            if jt["response"] != hot:
                raise Refuse("the jetton transfer's excess must come back to the hot wallet")
            if jt["custom_payload"]:
                raise Refuse("custom payloads are not allowed")
            if jt["forward_ton"] > ton.MAX_JETTON_FORWARD or jt["forward_ton"] > m["value"]:
                raise Refuse("too much TON forwarded with the USDT")
            if not jt["destination"].startswith("0:"):
                raise Refuse("payouts go to workchain 0 only")
            return Inspection([Transfer(jt["destination"], "USDT-TON", jt["amount"], _tag(jt["forward_payload"]))],
                              m["value"] + ton.TX_FEE_BOUND, [hp], fee_payer_path=hp)
        return Inspection([Transfer(m["dest"], "GRAM", m["value"], _tag(m["body"]))], ton.TX_FEE_BOUND, [hp],
                          fee_payer_path=hp)

    def sign(self, network: str, kind: str, tx: dict, wallet: Wallet, inspection: Inspection) -> dict:
        _, (body, _) = self._decode(tx, wallet)
        key = wallet.hot_key("ton")
        sig = SigningKey(key.private_key).sign(body.hash).signature
        ext = ton.external_message(ton.raw(key.address), ton.signed_body(sig, body),
                                   ton.wallet_state_init(key.public_key) if tx.get("deploy") else None)
        return {"boc": ton.b64boc(ext), "public_key": key.public_key.hex(), "txid": ton.normalized_hash(ext).hex()}


register(TonSigner())
