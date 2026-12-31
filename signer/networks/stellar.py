"""Stellar inspection + signing inside the merchant's signer.

The engine sends the unsigned transaction envelope (base64 XDR). It is decoded here against the public network's
passphrase, which is fixed in stego_core/stellar.py and never taken from the engine. Allowed, from the hot account
only, one operation each, with a ledger bound (max_ledger) and no other preconditions, and an ID memo or none:
- payouts (`withdrawal`): a payment of XLM or a listed asset (exact code and issuer) to a plain G... account, or
  create_account (XLM to an account that doesn't exist yet);
- `trustline`: change_trust for a listed asset at the largest limit (never removing or capping one).
Nothing else: no path payments, offers, options, merges, claimable balances, Soroban or fee bumps.
"""

from stellar_sdk import Asset as SdkAsset, ChangeTrust, CreateAccount, IdMemo, Keypair, NoneMemo, Payment, \
    TransactionEnvelope

from stego_core import stellar as sx
from stego_core.keys import Wallet, hot_path
from signer.networks.base import Inspection, NetworkSigner, Refuse, Transfer, register


def _plain(muxed, hot: str | None = None) -> str:
    if muxed.account_muxed_id is not None:
        raise Refuse("muxed (M...) accounts are not allowed")
    return muxed.account_id


class StellarSigner(NetworkSigner):
    family = "stellar"
    networks = ("stellar",)

    def _decode(self, tx: dict, wallet: Wallet):
        if tx.get("path") not in (None, hot_path("stellar")):
            raise Refuse("Stellar transactions are signed by the hot key only")
        try:
            env = TransactionEnvelope.from_xdr(str(tx["xdr"]), sx.PASSPHRASE)
        except Exception:
            raise Refuse("transaction does not decode") from None
        if env.signatures:
            raise Refuse("transaction is already signed")
        t = env.transaction
        hot = wallet.hot_key("stellar").address
        if t.source.account_muxed_id is not None or t.source.account_id != hot:
            raise Refuse("transaction is not from the hot wallet")
        if len(t.operations) != 1:
            raise Refuse("exactly one operation per transaction")
        if t.soroban_data is not None:
            raise Refuse("Soroban transactions are not allowed")
        pc = t.preconditions
        if pc is None or pc.ledger_bounds is None or pc.ledger_bounds.max_ledger <= 0:
            raise Refuse("a ledger bound (max_ledger) is required")
        if pc.min_sequence_number is not None or pc.min_sequence_age or pc.min_sequence_ledger_gap or pc.extra_signers:
            raise Refuse("sequence and extra-signer preconditions are not allowed")
        if isinstance(t.memo, NoneMemo):
            tag = None
        elif isinstance(t.memo, IdMemo):
            tag = int(t.memo.memo_id)
        else:
            raise Refuse("only an ID memo (or none) is allowed")
        op = t.operations[0]
        if op.source is not None and (op.source.account_muxed_id is not None or op.source.account_id != hot):
            raise Refuse("the operation's source must be the hot wallet")
        return env, t, op, tag

    def inspect(self, network: str, kind: str, tx: dict, wallet: Wallet) -> Inspection:
        if kind not in ("withdrawal", "trustline"):
            raise Refuse(f"{kind} is not used on Stellar")
        _, t, op, tag = self._decode(tx, wallet)
        hp = hot_path("stellar")
        if kind == "trustline":
            if not isinstance(op, ChangeTrust):
                raise Refuse(f"{type(op).__name__} is not allowed in a trustline job")
            a = sx.asset_id_of_sdk(op.asset) if isinstance(op.asset, SdkAsset) else None
            if a is None or a == "XLM":
                raise Refuse("not a known Stellar asset")
            if op.limit != sx.MAX_LIMIT and sx.to_stroops(op.limit) != sx.to_stroops(sx.MAX_LIMIT):
                raise Refuse("a trustline's limit must be the largest (removing or capping it is not allowed)")
            if tag is not None:
                raise Refuse("a trustline job carries no memo")
            return Inspection([], int(t.fee), [hp], fee_payer_path=hp, extra={"trust": a})
        if isinstance(op, Payment):
            dest = _plain(op.destination)
            a = sx.asset_id_of_sdk(op.asset)
            if a is None:
                raise Refuse("not a known Stellar asset (code and issuer must match exactly)")
            amount = sx.to_stroops(op.amount)
        elif isinstance(op, CreateAccount):
            dest, a, amount = op.destination, "XLM", sx.to_stroops(op.starting_balance)
        else:
            raise Refuse(f"{type(op).__name__} is not allowed in a payout")
        if not sx.valid_account(dest):
            raise Refuse("bad destination")
        return Inspection([Transfer(dest, a, amount, tag)], int(t.fee), [hp], fee_payer_path=hp)

    def sign(self, network: str, kind: str, tx: dict, wallet: Wallet, inspection: Inspection) -> dict:
        env, _, _, _ = self._decode(tx, wallet)
        env.sign(Keypair.from_raw_ed25519_seed(wallet.hot_key("stellar").private_key))
        return {"xdr": env.to_xdr(), "txid": env.hash_hex()}


register(StellarSigner())
