"""Bitcoin over Lightning in the merchant's signer: a Breez SDK (Spark) wallet made from the same recovery phrase.

The engine never holds Lightning keys. It asks this wallet for invoices (`ln_invoice` jobs) and for payouts
(`withdrawal` jobs on the `lightning` network); the wallet reports what it received and sent.

The wallet's keys come from the 24 words with no passphrase, as any Breez SDK wallet would make them, so the
funds can be recovered in another Breez SDK wallet from the same words. Spark derives them under its own
purpose path, apart from the BIP-84/BIP-44 keys the signer uses on-chain.

The SDK is asynchronous; this module runs it on its own event loop in a background thread and offers plain
blocking calls to the signer's loop.
"""

import asyncio
import logging
import os
import threading
from dataclasses import dataclass

from stego_core.lightning import payout_key

log = logging.getLogger("cdp.signer.lightning")

CALL_TIMEOUT = 90           # seconds for one SDK call
PAY_TIMEOUT = 60            # how long a payout waits to settle before it is reported as pending


def idempotency_key(wkey: str) -> str:
    """The same payout always gets the same key, so the SDK makes one payment however often it is asked."""
    return payout_key(wkey)


@dataclass
class Quote:
    kind: str                # invoice | address
    amount_sats: int
    fee_sats: int
    payment_hash: str | None
    prepared: object         # the SDK's prepare response


class LightningError(Exception):
    pass


def _int(v) -> int:
    return int(str(v)) if v is not None else 0


class LightningWallet:
    def __init__(self, mnemonic: str, api_key: str | None, storage_dir: str, network: str = "mainnet", sdk=None):
        if sdk is None:
            import breez_sdk_spark as sdk
        self.b = sdk
        self.network = network
        self._mnemonic = mnemonic
        self._api_key = api_key
        self._dir = storage_dir
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, name="lightning", daemon=True)
        self._sdk = None
        self.chain = "bitcoin" if network == "mainnet" else network   # what its invoices say (stego_core.lightning)
        self.changed = threading.Event()   # set when the SDK reports a payment: report soon
        self.exit_changed = threading.Event()   # set when the SDK's exit data changed: back it up (signer/ln_backup.py)

    # ------------------------------------------------------------------ lifecycle
    def _call(self, coro, timeout: float = CALL_TIMEOUT):
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout)

    def start(self) -> None:
        b = self.b
        os.makedirs(self._dir, mode=0o700, exist_ok=True)
        net = {"mainnet": b.Network.MAINNET, "regtest": b.Network.REGTEST}[self.network]
        cfg = b.default_config(net)
        if self._api_key:
            cfg.api_key = self._api_key
        elif self.network == "mainnet":
            raise LightningError("a Breez API key is needed for Lightning on mainnet (BREEZ_API_KEY)")
        cfg.lnurl_domain = None          # StegoPay serves the Lightning addresses; no breez.tips names
        self._thread.start()
        seed = b.Seed.MNEMONIC(mnemonic=self._mnemonic, passphrase=None)
        self._sdk = self._call(b.connect(b.ConnectRequest(config=cfg, seed=seed, storage_dir=self._dir)))

        wallet = self

        class _Listener(b.EventListener):
            async def on_event(self, event):
                if isinstance(event, (b.SdkEvent.PAYMENT_SUCCEEDED, b.SdkEvent.PAYMENT_FAILED,
                                      b.SdkEvent.PAYMENT_PENDING, b.SdkEvent.SYNCED)):
                    wallet.changed.set()
                elif isinstance(event, b.SdkEvent.UNILATERAL_EXIT_STATE_CHANGED):
                    wallet.exit_changed.set()
        self._call(self._sdk.add_event_listener(listener=_Listener()))

    def stop(self) -> None:
        if self._sdk is not None:
            try:
                self._call(self._sdk.disconnect(), 15)
            except Exception:
                pass
        self._loop.call_soon_threadsafe(self._loop.stop)

    # ------------------------------------------------------------------ reading
    def info(self) -> dict:
        i = self._call(self._sdk.get_info(self.b.GetInfoRequest(ensure_synced=False)))
        return {"identity_pubkey": i.identity_pubkey, "balance_sats": _int(i.balance_sats)}

    def _report(self, p) -> dict | None:
        """A payment as the engine wants it, or None for ones it doesn't track (Spark transfers, on-chain)."""
        b = self.b
        d = p.details
        if not isinstance(d, b.PaymentDetails.LIGHTNING):
            return None
        status = {b.PaymentStatus.COMPLETED: "completed", b.PaymentStatus.PENDING: "pending",
                  b.PaymentStatus.FAILED: "failed"}[p.status]
        return {"payment_id": p.id, "direction": "send" if p.payment_type == b.PaymentType.SEND else "receive",
                "status": status, "amount_sats": _int(p.amount), "fee_sats": _int(p.fees), "timestamp": int(p.timestamp),
                "invoice": d.invoice, "payment_hash": d.htlc_details.payment_hash,
                "preimage": d.htlc_details.preimage if status == "completed" else None}

    def payments_since(self, from_timestamp: int, limit: int = 500) -> list[dict]:
        r = self._call(self._sdk.list_payments(self.b.ListPaymentsRequest(
            from_timestamp=from_timestamp, limit=limit, sort_ascending=True)))
        return [x for x in (self._report(p) for p in r.payments) if x]

    def payment(self, payment_id: str) -> dict | None:
        try:
            r = self._call(self._sdk.get_payment(self.b.GetPaymentRequest(payment_id=payment_id)))
        except Exception as e:  # the SDK raises when it has no such payment
            log.info("no payment %s: %s", payment_id, e)
            return None
        return self._report(r.payment)

    # ------------------------------------------------------------------ exit state (unilateral exit data)
    def export_exit_state(self) -> str:
        """Every leaf with the pre-signed transactions that exit it without the Spark operators: what the 24 words
        alone can't rebuild once the operators are gone. Opaque to us; sensitive (balance and history)."""
        return self._call(self._sdk.export_unilateral_exit_state()).exit_state

    def import_exit_state(self, exit_state: str) -> dict:
        """Merge an exported exit state back in. Works with the operators unreachable; never loses data the wallet
        already has (SDK 0.32.0, import_unilateral_exit_state)."""
        r = self._call(self._sdk.import_unilateral_exit_state(
            request=self.b.ImportUnilateralExitStateRequest(exit_state=exit_state)))
        return {"imported_leaves": int(r.imported_leaves), "skipped_foreign_leaves": int(r.skipped_foreign_leaves),
                "skipped_conflicting_leaves": int(r.skipped_conflicting_leaves), "skipped_chains": int(r.skipped_chains)}

    # ------------------------------------------------------------------ receiving
    def create_invoice(self, amount_sats: int | None, description: str | None, description_hash: str | None,
                       expiry_secs: int) -> dict:
        b = self.b
        desc = (b.Bolt11InvoiceDescription.HASH(hash=description_hash) if description_hash
                else b.Bolt11InvoiceDescription.MEMO(memo=description or ""))
        r = self._call(self._sdk.receive_payment(b.ReceivePaymentRequest(payment_method=b.ReceivePaymentMethod.BOLT11_INVOICE(
            description=desc, amount_sats=amount_sats, expiry_secs=expiry_secs, payment_hash=None,
            receiver_identity_public_key=None, preimage=None))))
        return {"invoice": r.payment_request, "fee_sats": _int(r.fee)}

    # ------------------------------------------------------------------ paying
    def quote(self, to: str, kind: str, amount_sats: int, amountless: bool = False) -> Quote:
        """Ask the SDK what paying `to` costs. For a Lightning address this fetches an invoice from its server.
        amountless: an invoice that leaves the amount to the payer (else the invoice's own amount is paid)."""
        b = self.b
        if kind == "invoice":
            prep = self._call(self._sdk.prepare_send_payment(b.PrepareSendPaymentRequest(
                payment_request=b.PaymentRequest.INPUT(input=to), amount=str(amount_sats) if amountless else None,
                token_identifier=None,
                conversion_options=None, fee_policy=b.FeePolicy.FEES_EXCLUDED)))
            m = prep.payment_method
            if not isinstance(m, b.SendPaymentMethod.BOLT11_INVOICE):
                raise LightningError("the wallet would not pay this as a Lightning invoice")
            fee = _int(m.lightning_fee_sats)
            return Quote("invoice", _int(prep.amount), fee, m.invoice_details.payment_hash, prep)
        parsed = self._call(self._sdk.parse(input=to))
        if not isinstance(parsed, b.InputType.LIGHTNING_ADDRESS):
            raise LightningError("not a Lightning address")
        prep = self._call(self._sdk.prepare_lnurl_pay(b.PrepareLnurlPayRequest(
            amount=str(amount_sats), pay_request=parsed[0].pay_request, comment=None,
            validate_success_action_url=None, token_identifier=None, conversion_options=None,
            fee_policy=b.FeePolicy.FEES_EXCLUDED)))
        return Quote("address", _int(prep.amount_sats), _int(prep.fee_sats), prep.invoice_details.payment_hash, prep)

    def pay(self, q: Quote, key: str) -> dict:
        """Pay once. The same key returns the same payment instead of paying again."""
        b = self.b
        if q.kind == "invoice":
            r = self._call(self._sdk.send_payment(b.SendPaymentRequest(
                prepare_response=q.prepared,
                options=b.SendPaymentOptions.BOLT11_INVOICE(prefer_spark=False, completion_timeout_secs=PAY_TIMEOUT),
                idempotency_key=key)), PAY_TIMEOUT + 30)
        else:
            r = self._call(self._sdk.lnurl_pay(b.LnurlPayRequest(prepare_response=q.prepared, idempotency_key=key)),
                           PAY_TIMEOUT + 30)
        out = self._report(r.payment)
        if out is None:
            raise LightningError("the wallet paid in a way StegoPay can't track")
        return out
