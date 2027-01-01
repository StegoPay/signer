"""Decide and sign one job (docs/design.md "Signer protocol" + "Trust model")."""

import logging
import re
import time

from stego_core import auth, imported as ik, lightning as lnparse, utxo as utxo_core, zcash
from stego_core.assets import ASSETS, NETWORKS
from stego_core.keys import Wallet, hot_path
from signer.keyring import is_seed_deposit_path
from signer.networks.base import Inspection, Refuse, signer_for
from signer.lightning import idempotency_key
from signer.policy import Policy
from signer.store import Journal

log = logging.getLogger("cdp.signer")
MAX_POOL_BATCH = 1000
POOL_FAMILIES = ("solana", "nano")
BATCH_FAMILIES = ("bitcoin", "litecoin", "dogecoin", "dash", "zcash", "bitcoincash")   # one transaction can pay several people
MAX_WITHDRAWAL_BATCH = 100
LN_ASSET = "BTC-LN"
LN_MAX_INVOICE_SATS = 10**8 * 10        # 10 BTC: far above any sane deposit; stops nonsense amounts
LN_EXPIRY = (60, 7 * 86400)
LN_MIN_TIME_LEFT = 30                   # don't start paying an invoice that expires within this many seconds
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _same_address(network: str, a: str, b: str) -> bool:
    if NETWORKS[network].family == "evm":
        return a.lower() == b.lower()
    if network == "ton":  # one account, several spellings (raw, bounceable EQ..., non-bounceable UQ...)
        from stego_core import ton
        return ton.same(a, b)
    if network == "zcash":  # a tex address (ZIP 320) pays the same script as its t1 address
        try:
            return zcash.script_for_address(a) == zcash.script_for_address(b)
        except ValueError:
            return False
    if network == "bitcoincash":  # CashAddr: with or without the prefix, upper case, or token-aware: one script
        return utxo_core.same_destination(network, a, b)
    if network == "nano":  # nano_ and the older xrb_ spelling are the same account
        from stego_core import nano
        try:
            return nano.canonical(a) == nano.canonical(b)
        except ValueError:
            return False
    return a == b


def _is_deposit_path(family: str, path: str) -> bool:
    return is_seed_deposit_path(family, path)


def _deposit_ref_ok(wallet, network: str, family: str, path: str) -> bool:
    """A key a sweep may be signed with: a seed deposit key, or an imported deposit key where policy.yaml allows it
    (wallet is then a signer.keyring.Keyring)."""
    if hasattr(wallet, "is_deposit_ref"):
        return wallet.is_deposit_ref(network, path)
    return not ik.is_ref(path) and _is_deposit_path(family, path)


def _hot(wallet, network: str, family: str) -> tuple[str, str]:
    """(hot address, how jobs name its key) on this network. With a Keyring, policy.yaml may name an imported hot
    wallet (keys.<network>.hot): it is then the only hot wallet there, and the seed's hot key is refused."""
    if hasattr(wallet, "hot_ref"):
        return wallet.hot_key(family, network).address, wallet.hot_ref(network)
    return wallet.hot_key(family).address, hot_path(family)


def handle(job: dict, wallet: Wallet, policy: Policy, journal: Journal, ln=None) -> dict:
    """Returns the body to POST back: {"status": "signed", "signed": {...}} or {"status": "refused", ...}.
    ln: the Lightning wallet (signer/lightning.py), or None when this signer doesn't run Lightning."""
    job_id = int(job["job_id"])
    cached = journal.cached(job_id)
    if cached is not None:
        return cached
    try:
        if job.get("network") == "lightning":
            result, wkey, spend = _decide_lightning(job, policy, journal, ln)
        else:
            result, wkey, spend = _decide(job, wallet, policy, journal)
    except Refuse as e:
        result, wkey, spend = {"status": "refused", "reason": str(e)[:400]}, None, None
    except Exception as e:  # undecodable / unexpected: refuse, never sign on an error path
        log.exception("job %s failed", job_id)
        result, wkey, spend = {"status": "refused", "reason": f"signer error: {type(e).__name__}: {e}"[:400]}, None, None
    journal.record(job_id, result, wkey, spend)
    return result


def _check_authorised(network: str, w: dict, o, policy: Policy) -> tuple[str, int]:
    """The merchant's backend signed exactly this payout, and the transaction's output `o` is exactly it."""
    asset_id = w.get("asset")
    if asset_id not in ASSETS or ASSETS[asset_id].network != network:
        raise Refuse("asset does not belong to this network")
    if not policy.asset_allowed(asset_id):
        raise Refuse(f"{asset_id} is not in allowed_assets")
    tag = w.get("destination_tag")
    amount = int(str(w.get("amount")))
    if amount <= 0:
        raise Refuse("withdrawal of zero; refusing")
    if w.get("max_fee") is not None:
        raise Refuse("max_fee is only for Lightning payouts")
    if not auth.verify_withdrawal_authorization(policy.auth_secret, w.get("authorization", ""),
                                                w.get("withdrawal_id"), asset_id, w.get("to"), tag, str(amount)):
        raise Refuse("authorization does not match (not signed by your backend)")
    if not _same_address(network, o.to, w["to"]) or o.asset != asset_id or o.amount != amount:
        raise Refuse("transaction does not match the authorised recipient / asset / amount")
    if (o.destination_tag is None) != (tag is None) or (tag is not None and int(tag) != o.destination_tag):
        raise Refuse("destination tag does not match")
    return asset_id, amount


def _check_caps(asset_id: str, amount: int, new_total: int, policy: Policy, journal: Journal) -> None:
    """new_total: what this job adds to the day's total so far."""
    caps = policy.withdrawal_caps(asset_id)
    if not caps:
        raise Refuse(f"no withdrawal caps for {asset_id} in policy.yaml")
    per, daily = caps
    if amount > per:
        raise Refuse(f"amount over max_per_withdrawal ({per})")
    if journal.spent_24h(asset_id) + new_total > daily:
        raise Refuse(f"over max_per_24h ({daily}) for {asset_id}")


def _check_unsigned(wkey: str, w: dict, journal: Journal) -> None:
    prior = journal.withdrawal_job(wkey)
    if prior is not None:
        raise Refuse(f"already signed {wkey.split(':')[0]} {w['withdrawal_id']} in job {prior}; "
                     "refusing a second signature")


def _decide(job: dict, wallet: Wallet, policy: Policy, journal: Journal):
    kind, network, payload = job["kind"], job["network"], job["payload"]
    if network not in NETWORKS:
        raise Refuse(f"unknown network {network}")
    family = NETWORKS[network].family

    if kind == "address_pool":
        # ed25519 families have no public derivation: the signer hands out deposit addresses in batches
        if family not in POOL_FAMILIES or payload.get("family") != family:
            raise Refuse("address pools are only for " + " and ".join(POOL_FAMILIES))
        start, count = int(payload["start"]), int(payload["count"])
        first = 1 if family == "nano" else 0   # Nano account 0 is the hot account
        if start < first or not 0 < count <= MAX_POOL_BATCH or start + count >= 2147483646:
            raise Refuse("bad pool range")
        addrs = [{"index": i, "address": wallet.deposit_key(family, i).address}
                 for i in range(start, start + count)]
        return {"status": "signed", "signed": {"addresses": addrs}}, None, None

    ns = signer_for(network)
    tx = payload["tx"]
    insp: Inspection = ns.inspect(network, kind, tx, wallet)
    hot, hp = _hot(wallet, network, family)

    cap = policy.fee_cap(network)
    if cap < 0:
        raise Refuse(f"no max_fee set for {network} in policy.yaml")
    if insp.fee > cap:
        raise Refuse(f"fee {insp.fee} over policy max {cap}")
    budget = policy.fee_budget(network)
    if journal.spent_24h(f"fee:{network}") + insp.fee > budget:
        raise Refuse(f"network fees on {network} would pass max_fee_per_24h ({budget}) in the last 24 h")
    if not insp.signing_paths:
        raise Refuse("nothing to sign")
    # A transaction must move something. (A zero entry alongside a real transfer is fine: closing a Solana token
    # account returns its rent that way.) Otherwise a compromised engine could spend fees on empty transactions.
    if insp.transfers and not any(t.amount > 0 for t in insp.transfers):
        raise Refuse("transaction moves nothing (every transfer is zero); refusing")
    if any(t.amount < 0 for t in insp.transfers):
        raise Refuse("negative transfer amount")

    wkey, spends = None, [(f"fee:{network}", insp.fee)] if insp.fee > 0 else []
    if kind == "sweep":
        for p in insp.signing_paths:
            if not (_deposit_ref_ok(wallet, network, family, p) or (p == hp and p == insp.fee_payer_path)):
                raise Refuse(f"sweep signs with {p}, which is not a deposit key")
        for t in insp.transfers:
            if not _same_address(network, t.to, hot):
                raise Refuse(f"sweep sends to {t.to}, not your hot wallet")
        if not insp.transfers:
            raise Refuse("sweep moves nothing")

    elif kind == "gas_topup":
        if insp.signing_paths != [hp]:
            raise Refuse("gas top-up must be signed by the hot wallet only")
        info = payload.get("gas_topup") or {}
        idx = int(info.get("address_index", -1))
        target = wallet.deposit_key(family, idx).address
        native = NETWORKS[network].native_asset
        if len(insp.transfers) != 1:
            raise Refuse("gas top-up must have exactly one recipient")
        t = insp.transfers[0]
        if t.amount <= 0:
            raise Refuse("gas top-up of zero; refusing")
        if not _same_address(network, t.to, target) or t.asset != native:
            raise Refuse("gas top-up recipient is not your deposit address at that index")
        tcap = policy.topup_cap(network)
        if tcap < 0 or t.amount > tcap:
            raise Refuse(f"gas top-up {t.amount} over policy max {tcap}")
        tbudget = policy.topup_budget(network)
        if journal.spent_24h(f"topup:{network}") + t.amount > tbudget:
            raise Refuse(f"gas top-ups on {network} would pass gas_topup.max_per_24h ({tbudget}) in the last 24 h")
        spends.append((f"topup:{network}", t.amount))

    elif kind == "withdrawal":
        w = payload.get("withdrawal") or {}
        wk = w.get("kind", "withdrawal")
        if wk not in ("withdrawal", "treasury"):
            raise Refuse("bad withdrawal kind")
        if insp.signing_paths != [hp]:
            raise Refuse("withdrawal must be signed by the hot wallet only")
        outgoing = [t for t in insp.transfers if not _same_address(network, t.to, hot)]
        if len(outgoing) != 1:
            raise Refuse(f"withdrawal pays {len(outgoing)} outside addresses; expected exactly 1")
        o = outgoing[0]
        asset_id, amount = _check_authorised(network, w, o, policy)
        if wk == "treasury":
            if not policy.is_cold(network, o.to):
                raise Refuse(f"{o.to} is not in cold_addresses for {network}")
        else:
            _check_caps(asset_id, amount, amount, policy, journal)
            spends.append((asset_id, amount))
        wkey = f"{wk}:{w['withdrawal_id']}"
        _check_unsigned(wkey, w, journal)

    elif kind == "trustline":
        # Stellar: the hot account trusts a listed asset (USDC) so it can receive it. Moves nothing; costs a fee and
        # locks 0.5 XLM of reserve. The network signer allows only change_trust at the largest limit.
        if insp.signing_paths != [hp] or insp.transfers:
            raise Refuse("a trustline is signed by the hot wallet and moves nothing")
        asset_id = insp.extra.get("trust")
        if asset_id not in ASSETS or ASSETS[asset_id].network != network:
            raise Refuse("trustline for an asset not on this network")
        if not policy.asset_allowed(asset_id):
            raise Refuse(f"{asset_id} is not in allowed_assets")

    elif kind == "withdrawal_batch":
        # Several withdrawals paid by one transaction. Every one must pass on its own, and nothing else may be paid.
        items = payload.get("withdrawals")
        if family not in BATCH_FAMILIES:
            raise Refuse(f"withdrawals on {network} are signed one by one")
        if not isinstance(items, list) or not 2 <= len(items) <= MAX_WITHDRAWAL_BATCH:
            raise Refuse(f"a batch pays 2 to {MAX_WITHDRAWAL_BATCH} withdrawals")
        if insp.signing_paths != [hp]:
            raise Refuse("withdrawals must be signed by the hot wallet only")
        outgoing = [t for t in insp.transfers if not _same_address(network, t.to, hot)]
        if len(outgoing) != len(items):
            raise Refuse(f"batch pays {len(outgoing)} outside addresses for {len(items)} withdrawals")
        wkey, totals = [], {}
        for w, o in zip(items, outgoing):
            if w.get("kind", "withdrawal") != "withdrawal":
                raise Refuse("only withdrawals can share a transaction")
            asset_id, amount = _check_authorised(network, w, o, policy)
            totals[asset_id] = totals.get(asset_id, 0) + amount
            _check_caps(asset_id, amount, totals[asset_id], policy, journal)
            key = f"withdrawal:{w['withdrawal_id']}"
            if key in wkey:
                raise Refuse(f"withdrawal {w['withdrawal_id']} is in the batch twice")
            _check_unsigned(key, w, journal)
            wkey.append(key)
        spends.extend(totals.items())
    else:
        raise Refuse(f"unknown job kind {kind}")

    signed = ns.sign(network, kind, tx, wallet, insp)
    return {"status": "signed", "signed": signed}, wkey, spends


# ------------------------------------------------------------------ Lightning
def _decide_lightning(job: dict, policy: Policy, journal: Journal, ln):
    """Lightning jobs. Receiving (an invoice) can't lose money, so it needs only Lightning to be on. Paying needs
    everything an on-chain payout needs: the merchant backend's authorization, BTC-LN in allowed_assets, its caps,
    and max_fee.lightning. Here the signer pays itself, so the claim is journaled before any money moves."""
    if ln is None:
        raise Refuse("Lightning is not set up in this signer (set BREEZ_API_KEY and restart it)")
    kind, payload = job["kind"], job["payload"]
    if kind == "ln_invoice":
        return _ln_invoice(payload, ln), None, None
    if kind != "withdrawal":
        raise Refuse(f"{kind} jobs don't exist on Lightning")
    return _ln_withdrawal(int(job["job_id"]), payload, policy, journal, ln)


def _ln_invoice(p: dict, ln) -> dict:
    amount = p.get("amount_sats")
    if amount is not None and (not isinstance(amount, int) or isinstance(amount, bool)
                               or not 0 < amount <= LN_MAX_INVOICE_SATS):
        raise Refuse("bad invoice amount")
    desc, desc_hash = p.get("description"), p.get("description_hash")
    if desc is not None and (not isinstance(desc, str) or len(desc) > 300):
        raise Refuse("bad invoice description")
    if desc_hash is not None and (not isinstance(desc_hash, str) or not _HEX64.match(desc_hash)):
        raise Refuse("bad invoice description hash")
    expiry = p.get("expiry_secs")
    if not isinstance(expiry, int) or isinstance(expiry, bool) or not LN_EXPIRY[0] <= expiry <= LN_EXPIRY[1]:
        raise Refuse("bad invoice expiry")
    r = ln.create_invoice(amount, desc, desc_hash, expiry)
    inv = lnparse.parse_invoice(r["invoice"])   # check the wallet made what was asked for
    if inv.network != ln.chain or (amount is not None and inv.amount_msat != amount * 1000) \
            or (amount is None and inv.amount_msat is not None) or (desc_hash and inv.description_hash != desc_hash):
        raise Refuse("the Lightning wallet made a different invoice than asked")
    return {"status": "signed", "signed": {"invoice": r["invoice"], "payment_hash": inv.payment_hash,
                                           "expires_at": inv.expires_at}}


def _ln_withdrawal(job_id: int, payload: dict, policy: Policy, journal: Journal, ln):
    w = payload.get("withdrawal") or {}
    if w.get("kind", "withdrawal") != "withdrawal":
        raise Refuse("only withdrawals are paid over Lightning")
    if w.get("asset") != LN_ASSET:
        raise Refuse("asset does not belong to this network")
    if not policy.asset_allowed(LN_ASSET):
        raise Refuse(f"{LN_ASSET} is not in allowed_assets")
    to, amount = w.get("to"), int(str(w.get("amount")))
    if amount <= 0:
        raise Refuse("withdrawal of zero; refusing")
    if w.get("destination_tag") is not None:
        raise Refuse("destination tag on Lightning")
    max_fee = w.get("max_fee")
    if max_fee is not None and (not isinstance(max_fee, str) or not max_fee.isdigit()):
        raise Refuse("bad max_fee")
    if not auth.verify_withdrawal_authorization(policy.auth_secret, w.get("authorization", ""), w.get("withdrawal_id"),
                                                LN_ASSET, to, None, str(amount), max_fee):
        raise Refuse("authorization does not match (not signed by your backend)")
    try:
        dkind = lnparse.destination_kind(to, ln.chain)
    except ValueError as e:
        raise Refuse(f"not something Lightning can pay: {e}")
    amountless = False
    inv = None
    if dkind == "invoice":
        inv = lnparse.parse_invoice(to)
        amountless = inv.amount_msat is None
        if not amountless and inv.amount_msat != amount * 1000:
            raise Refuse("the invoice is for a different amount than the authorised one")
        if inv.expires_at - LN_MIN_TIME_LEFT <= time.time():
            raise Refuse("the invoice has expired")

    wkey = f"withdrawal:{w['withdrawal_id']}"
    key = idempotency_key(wkey)
    prior = journal.withdrawal_job(wkey)
    if prior is not None and prior != job_id:
        raise Refuse(f"already paid or paying withdrawal {w['withdrawal_id']} in job {prior}; refusing to pay again")
    if prior == job_id:
        # This job was claimed and then the signer stopped before it recorded the outcome. Never pay again blind:
        # look the payment up. Not there = it never left; paying with the same key is then still safe.
        found = ln.payment(key)
        if found is not None:
            return {"status": "signed", "signed": {"lightning": found}}, None, None
    else:
        _check_caps(LN_ASSET, amount, amount, policy, journal)

    cap = policy.fee_cap("lightning")
    if cap < 0:
        raise Refuse("no max_fee set for lightning in policy.yaml")
    try:
        q = ln.quote(to, dkind, amount, amountless)
    except Exception as e:
        raise Refuse(f"can't pay this: {type(e).__name__}: {e}"[:300])
    if q.amount_sats != amount:
        raise Refuse(f"the wallet would pay {q.amount_sats} sats, not the authorised {amount}")
    if inv is not None and q.payment_hash != inv.payment_hash:
        raise Refuse("the wallet read a different invoice")
    if q.fee_sats > cap:
        raise Refuse(f"fee {q.fee_sats} over policy max {cap}")
    if max_fee is not None and q.fee_sats > int(max_fee):
        raise Refuse(f"fee {q.fee_sats} sats over this withdrawal's max_fee of {max_fee}")
    if journal.spent_24h("fee:lightning") + q.fee_sats > policy.fee_budget("lightning"):
        raise Refuse(f"network fees on lightning would pass max_fee_per_24h ({policy.fee_budget('lightning')}) in the last 24 h")

    if prior is None:
        journal.begin(job_id, wkey, [(LN_ASSET, amount)] + ([("fee:lightning", q.fee_sats)] if q.fee_sats else []))
    # From here money may move: never answer "refused". If paying raises, the engine waits for the payment report.
    try:
        paid = ln.pay(q, key)
    except Exception as e:
        log.exception("paying withdrawal %s", w["withdrawal_id"])
        paid = {"payment_id": key, "status": "unknown", "error": f"{type(e).__name__}: {e}"[:300]}
    return {"status": "signed", "signed": {"lightning": paid}}, None, None
