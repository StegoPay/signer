"""Signer: Lightning invoices and payouts, against a fake Lightning wallet (no network)."""

import json
import os
import time

import httpx
import pytest

from stego_core import auth, lightning as lnparse
from stego_core.keys import Wallet
from signer import core, store
from signer.client import Signer
from signer.lightning import Quote, idempotency_key
from signer.policy import Policy

MN = "abandon " * 11 + "about"
SECRET = "x" * 40
HASH = "ab" * 32


def make_invoice(amount_sats=None, payment_hash=HASH, expiry=3600, ts=None, hrp_net="lnbc", desc_hash=None):
    """A BOLT11 invoice with a fake signature (the signer reads it; the SDK checks signatures)."""
    def bits(n, length):
        return [(n >> 5 * (length - 1 - i)) & 31 for i in range(length)]

    def field(typ, data):
        return [typ] + bits(len(data), 2) + data

    def to5(b):
        acc, nb, out = 0, 0, []
        for x in b:
            acc, nb = acc << 8 | x, nb + 8
            while nb >= 5:
                nb -= 5
                out.append(acc >> nb & 31)
        if nb:
            out.append(acc << (5 - nb) & 31)
        return out
    data = bits(int(ts or time.time()), 7) + field(1, to5(bytes.fromhex(payment_hash))) + field(6, bits(expiry, 4))
    if desc_hash:
        data += field(23, to5(bytes.fromhex(desc_hash)))
    hrp = hrp_net + (f"{amount_sats * 10}n" if amount_sats else "")
    return lnparse.bech32_encode(hrp, data + [0] * 104)


class FakeLN:
    chain = "bitcoin"

    def __init__(self):
        self.paid, self.payments, self.fee, self.quote_amount, self.quote_hash = [], {}, 3, None, None
        self.pay_raises = None
        self.invoice_override = None

    def create_invoice(self, amount_sats, description, description_hash, expiry_secs):
        self.asked = (amount_sats, description, description_hash, expiry_secs)
        return {"invoice": self.invoice_override or make_invoice(amount_sats, desc_hash=description_hash,
                                                                  expiry=expiry_secs), "fee_sats": 0}

    def quote(self, to, kind, amount_sats, amountless=False):
        self.quoted = (to, kind, amount_sats, amountless)
        if kind == "invoice":
            inv = lnparse.parse_invoice(to)
            amt = amount_sats if amountless else inv.amount_msat // 1000
            h = inv.payment_hash
        else:
            amt, h = amount_sats, "cd" * 32
        return Quote(kind, self.quote_amount or amt, self.fee, self.quote_hash or h, object())

    def pay(self, q, key):
        if self.pay_raises:
            raise self.pay_raises
        self.paid.append(key)
        p = {"payment_id": key, "direction": "send", "status": "completed", "amount_sats": q.amount_sats,
             "fee_sats": q.fee_sats, "timestamp": int(time.time()), "invoice": "lnbc...", "payment_hash": q.payment_hash,
             "preimage": "00" * 32}
        self.payments[key] = p
        return p

    def payment(self, payment_id):
        return self.payments.get(payment_id)


def policy(**over):
    d = {"version": 1, "withdrawal_auth_secret": SECRET, "allowed_assets": ["BTC-LN"],
         "withdrawals": {"BTC-LN": {"max_per_withdrawal": "100000", "max_per_24h": "250000"}},
         "max_fee": {"lightning": "500"}}
    d.update(over)
    return Policy(d)


@pytest.fixture
def env(tmp_path):
    return Wallet(MN), store.Journal(str(tmp_path / "j.db")), FakeLN()


def wjob(job_id, to, amount=1000, wid="w1", secret=SECRET, kind="withdrawal", asset="BTC-LN", max_fee=None,
         signed_max_fee="same"):
    signed = max_fee if signed_max_fee == "same" else signed_max_fee
    w = {"kind": kind, "withdrawal_id": wid, "asset": asset, "to": to, "destination_tag": None, "amount": str(amount),
         "authorization": auth.withdrawal_authorization(secret, wid, asset, to, None, str(amount), signed)}
    if max_fee is not None:
        w["max_fee"] = max_fee
    return {"job_id": job_id, "kind": "withdrawal", "network": "lightning", "payload": {"withdrawal": w}}


def ijob(job_id, **p):
    payload = {"amount_sats": 2500, "description": "Deposit", "description_hash": None, "expiry_secs": 3600}
    payload.update(p)
    return {"job_id": job_id, "kind": "ln_invoice", "network": "lightning", "payload": payload}


# ------------------------------------------------------------------ invoices
def test_invoice_made(env):
    w, j, ln = env
    r = core.handle(ijob(1), w, policy(), j, ln)
    assert r["status"] == "signed"
    inv = lnparse.parse_invoice(r["signed"]["invoice"])
    assert inv.amount_msat == 2_500_000 and r["signed"]["payment_hash"] == inv.payment_hash
    assert ln.asked == (2500, "Deposit", None, 3600)


def test_invoice_with_description_hash_and_no_amount(env):
    w, j, ln = env
    r = core.handle(ijob(1, amount_sats=None, description=None, description_hash="12" * 32), w, policy(), j, ln)
    assert r["status"] == "signed"
    inv = lnparse.parse_invoice(r["signed"]["invoice"])
    assert inv.amount_msat is None and inv.description_hash == "12" * 32


def test_invoices_need_no_payout_policy(env):
    """Receiving can't lose money: an account that never set Lightning limits still gets invoices."""
    w, j, ln = env
    p = Policy({"version": 1, "withdrawal_auth_secret": SECRET, "allowed_assets": ["BTC"]})
    assert core.handle(ijob(1), w, p, j, ln)["status"] == "signed"


@pytest.mark.parametrize("over, why", [
    (dict(amount_sats=0), "amount"), (dict(amount_sats=-5), "amount"), (dict(amount_sats="100"), "amount"),
    (dict(amount_sats=10**10), "amount"), (dict(expiry_secs=10), "expiry"), (dict(expiry_secs=30 * 86400), "expiry"),
    (dict(description_hash="zz"), "hash"), (dict(description="x" * 301), "description"),
])
def test_invoice_refusals(env, over, why):
    w, j, ln = env
    r = core.handle(ijob(1, **over), w, policy(), j, ln)
    assert r["status"] == "refused" and why in r["reason"]


def test_invoice_refused_when_wallet_makes_another_one(env):
    w, j, ln = env
    ln.invoice_override = make_invoice(9999)
    r = core.handle(ijob(1), w, policy(), j, ln)
    assert r["status"] == "refused" and "different invoice" in r["reason"]


def test_invoice_for_another_network_refused(env):
    w, j, ln = env
    ln.invoice_override = make_invoice(2500, hrp_net="lnbcrt")
    assert core.handle(ijob(1), w, policy(), j, ln)["status"] == "refused"


def test_lightning_off_refuses_everything(env):
    w, j, _ = env
    r = core.handle(ijob(1), w, policy(), j, None)
    assert r["status"] == "refused" and "BREEZ_API_KEY" in r["reason"]


# ------------------------------------------------------------------ payouts
def test_pays_an_invoice_once(env):
    w, j, ln = env
    r = core.handle(wjob(1, make_invoice(1000)), w, policy(), j, ln)
    assert r["status"] == "signed"
    paid = r["signed"]["lightning"]
    assert paid["status"] == "completed" and paid["amount_sats"] == 1000
    assert ln.paid == [idempotency_key("withdrawal:w1")]
    assert j.spent_24h("BTC-LN") == 1000 and j.spent_24h("fee:lightning") == 3
    # the same job again: cached, nothing paid twice
    assert core.handle(wjob(1, make_invoice(1000)), w, policy(), j, ln) == r
    # a second job for the same withdrawal: refused
    r2 = core.handle(wjob(2, make_invoice(1000)), w, policy(), j, ln)
    assert r2["status"] == "refused" and "pay again" in r2["reason"]
    assert len(ln.paid) == 1


def test_pays_an_amountless_invoice_the_authorised_amount(env):
    w, j, ln = env
    r = core.handle(wjob(1, make_invoice(None), amount=777), w, policy(), j, ln)
    assert r["status"] == "signed" and ln.quoted[2:] == (777, True)


def test_pays_a_lightning_address(env):
    w, j, ln = env
    r = core.handle(wjob(1, "alice@example.com", amount=1234), w, policy(), j, ln)
    assert r["status"] == "signed" and ln.quoted == ("alice@example.com", "address", 1234, False)


@pytest.mark.parametrize("make, why", [
    (lambda: wjob(1, make_invoice(1000), secret="y" * 40), "authorization"),
    (lambda: wjob(1, make_invoice(1000), asset="BTC"), "asset"),
    (lambda: wjob(1, make_invoice(1000), kind="treasury"), "only withdrawals"),
    (lambda: wjob(1, make_invoice(2000), amount=1000), "different amount"),
    (lambda: wjob(1, make_invoice(1000, ts=time.time() - 4000)), "expired"),
    (lambda: wjob(1, make_invoice(1000, hrp_net="lnbcrt")), "regtest"),
    (lambda: wjob(1, make_invoice(200_000), amount=200_000), "max_per_withdrawal"),
    (lambda: wjob(1, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"), "can pay"),
])
def test_payout_refusals(env, make, why):
    w, j, ln = env
    r = core.handle(make(), w, policy(), j, ln)
    assert r["status"] == "refused" and why in r["reason"], r
    assert ln.paid == [] and j.spent_24h("BTC-LN") == 0


def test_payout_needs_asset_fee_cap_and_limits(env):
    w, j, ln = env
    for p, why in [(policy(allowed_assets=["BTC"]), "allowed_assets"), (policy(max_fee={}), "max_fee"),
                   (policy(withdrawals={}), "caps")]:
        r = core.handle(wjob(1, make_invoice(1000)), w, p, store.Journal(":memory:"), ln)
        assert r["status"] == "refused" and why in r["reason"], (why, r)
    assert ln.paid == []


def test_fee_over_cap_refused(env):
    w, j, ln = env
    ln.fee = 501
    r = core.handle(wjob(1, make_invoice(1000)), w, policy(), j, ln)
    assert r["status"] == "refused" and "fee 501" in r["reason"] and ln.paid == []


def test_wallet_reading_another_amount_or_invoice_refused(env):
    w, j, ln = env
    ln.quote_amount = 1001
    assert "not the authorised" in core.handle(wjob(1, make_invoice(1000)), w, policy(), j, ln)["reason"]
    ln.quote_amount, ln.quote_hash = None, "ef" * 32
    assert "different invoice" in core.handle(wjob(2, make_invoice(1000), wid="w2"), w, policy(), j, ln)["reason"]
    assert ln.paid == []


def test_daily_cap(env):
    w, j, ln = env
    for i in range(2):
        assert core.handle(wjob(i + 1, make_invoice(100_000, payment_hash=f"{i:02d}" * 32), amount=100_000, wid=f"w{i}"),
                           w, policy(), j, ln)["status"] == "signed"
    r = core.handle(wjob(9, make_invoice(60_000), amount=60_000, wid="w9"), w, policy(), j, ln)
    assert r["status"] == "refused" and "max_per_24h" in r["reason"]


def test_payment_trouble_is_never_reported_as_refused(env):
    """Once paying started, money may have moved: the engine must wait for the report, not refund."""
    w, j, ln = env
    ln.pay_raises = TimeoutError("no answer")
    r = core.handle(wjob(1, make_invoice(1000)), w, policy(), j, ln)
    assert r["status"] == "signed" and r["signed"]["lightning"]["status"] == "unknown"
    assert r["signed"]["lightning"]["payment_id"] == idempotency_key("withdrawal:w1")
    assert j.withdrawal_job("withdrawal:w1") == 1


def test_restart_after_paying_looks_the_payment_up_instead_of_paying_again(env):
    w, j, ln = env
    key = idempotency_key("withdrawal:w1")
    j.begin(1, "withdrawal:w1", [("BTC-LN", 1000)])           # claimed, then the signer died mid-payment
    ln.payments[key] = {"payment_id": key, "status": "completed", "amount_sats": 1000}
    r = core.handle(wjob(1, make_invoice(1000)), w, policy(), j, ln)
    assert r["signed"]["lightning"]["status"] == "completed" and ln.paid == []
    assert j.spent_24h("BTC-LN") == 1000                       # counted once


def test_restart_before_paying_pays_with_the_same_key(env):
    w, j, ln = env
    j.begin(1, "withdrawal:w1", [("BTC-LN", 1000)])
    r = core.handle(wjob(1, make_invoice(1000)), w, policy(), j, ln)
    assert r["signed"]["lightning"]["status"] == "completed"
    assert ln.paid == [idempotency_key("withdrawal:w1")] and j.spent_24h("BTC-LN") == 1000


def test_idempotency_key_is_stable_and_per_withdrawal():
    assert idempotency_key("withdrawal:a") == idempotency_key("withdrawal:a") != idempotency_key("withdrawal:b")


# ------------------------------------------------------------------ reports to the engine
class ReportLN(FakeLN):
    def __init__(self, payments):
        super().__init__()
        self.list = payments
        import threading
        self.changed = threading.Event()

    def payments_since(self, start):
        return [p for p in self.list if p["timestamp"] >= start]

    def info(self):
        return {"identity_pubkey": "02" + "11" * 32, "balance_sats": 5}


def test_reports_payments_and_moves_the_cursor(tmp_path):
    posted = []

    def handler(req):
        posted.append(json.loads(req.content))
        return httpx.Response(200, json={"ok": True})
    j = store.Journal(str(tmp_path / "j.db"))
    ln = ReportLN([{"payment_id": "a", "status": "completed", "timestamp": 1000},
                   {"payment_id": "b", "status": "pending", "timestamp": 2000},
                   {"payment_id": "c", "status": "completed", "timestamp": 5000}])
    s = Signer("https://e", "t", Wallet(MN), policy(), j, client=httpx.Client(transport=httpx.MockTransport(handler)), ln=ln)
    assert s.report_lightning(force=True) == 3
    assert posted[0]["wallet"]["balance_sats"] == 5
    assert j.get_value("ln_from") == "2000"                    # the oldest still-pending one is read again
    ln.list[1]["status"] = "completed"
    assert s.report_lightning(force=True) == 2
    assert j.get_value("ln_from") == str(5000 - 600)
    assert s.report_lightning() == 0                           # nothing changed, too soon


def test_hello_says_lightning(tmp_path):
    seen = []

    def handler(req):
        seen.append(json.loads(req.content))
        return httpx.Response(200, json={"ok": True})
    s = Signer("https://e", "t", Wallet(MN), policy(), store.Journal(str(tmp_path / "j.db")),
               client=httpx.Client(transport=httpx.MockTransport(handler)), ln=ReportLN([]))
    s.hello()
    assert {"lightning", "ln_max_fee"} <= set(seen[0]["features"]) and seen[0]["lightning"]["identity_pubkey"].startswith("02")
    s2 = Signer("https://e", "t", Wallet(MN), policy(), store.Journal(str(tmp_path / "k.db")),
                client=httpx.Client(transport=httpx.MockTransport(handler)))
    s2.hello()
    assert "lightning" not in seen[1]["features"] and "ln_max_fee" not in seen[1]["features"] and "lightning" not in seen[1]


# ------------------------------------------------------------------ max_fee: the backend's own fee limit (v2)
def test_max_fee_lets_a_payout_through_when_the_fee_fits(env):
    w, j, ln = env
    ln.fee = 40
    r = core.handle(wjob(1, make_invoice(1000), max_fee="40"), w, policy(), j, ln)
    assert r["status"] == "signed" and ln.paid == [lnparse.payout_key("withdrawal:w1")]


def test_max_fee_refuses_a_dearer_route_and_pays_nothing(env):
    w, j, ln = env
    ln.fee = 41   # under the policy's 500, over what the backend charged its user
    r = core.handle(wjob(1, "bob@example.com", max_fee="40"), w, policy(), j, ln)
    assert r["status"] == "refused" and "max_fee of 40" in r["reason"] and ln.paid == []
    # nothing was claimed: the backend may refund, and the same withdrawal can't be paid behind its back
    assert j.withdrawal_job("withdrawal:w1") is None


def test_max_fee_never_raises_the_policy_cap(env):
    w, j, ln = env
    ln.fee = 501
    r = core.handle(wjob(1, make_invoice(1000), max_fee="100000"), w, policy(), j, ln)
    assert r["status"] == "refused" and "policy max 500" in r["reason"] and ln.paid == []


@pytest.mark.parametrize("max_fee, signed", [
    ("40", None),        # max_fee added after signing (v1 HMAC): someone loosened or tightened it
    ("4000", "40"),      # raised after signing
    (None, "40"),        # dropped after signing
])
def test_max_fee_must_be_the_signed_one(env, max_fee, signed):
    w, j, ln = env
    r = core.handle(wjob(1, make_invoice(1000), max_fee=max_fee, signed_max_fee=signed), w, policy(), j, ln)
    assert r["status"] == "refused" and "authorization" in r["reason"] and ln.paid == []


@pytest.mark.parametrize("bad", ["-1", "1.5", "", " 40", 40])
def test_bad_max_fee_refused(env, bad):
    w, j, ln = env
    job = wjob(1, make_invoice(1000))
    job["payload"]["withdrawal"]["max_fee"] = bad
    r = core.handle(job, w, policy(), j, ln)
    assert r["status"] == "refused" and ln.paid == []


def test_max_fee_zero_means_fee_free_only(env):
    w, j, ln = env
    ln.fee = 0
    assert core.handle(wjob(1, make_invoice(1000), max_fee="0"), w, policy(), j, ln)["status"] == "signed"
    ln.fee = 1
    r = core.handle(wjob(2, make_invoice(1000, payment_hash="ef" * 32), wid="w2", max_fee="0"), w, policy(), j, ln)
    assert r["status"] == "refused"
