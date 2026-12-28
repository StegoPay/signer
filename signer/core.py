"""Decide and sign one job (docs/design.md "Signer protocol" + "Trust model")."""

import logging

from stego_core import auth
from stego_core.assets import ASSETS, NETWORKS
from stego_core.keys import Wallet, deposit_path, hot_path
from signer.networks.base import Inspection, Refuse, signer_for
from signer.policy import Policy
from signer.store import Journal

log = logging.getLogger("cdp.signer")
MAX_POOL_BATCH = 1000


def _same_address(network: str, a: str, b: str) -> bool:
    if NETWORKS[network].family == "evm":
        return a.lower() == b.lower()
    return a == b


def _is_deposit_path(family: str, path: str) -> bool:
    try:
        prefix = deposit_path(family, 0)[:-1]
    except ValueError:
        return False
    if family == "solana":
        parts = path.split("/")
        return len(parts) == 5 and parts[:3] == ["m", "44'", "501'"] and parts[4] == "0'" \
            and parts[3].endswith("'") and parts[3][:-1].isdigit() and path != hot_path(family)
    return path.startswith(prefix) and path[len(prefix):].isdigit()


def handle(job: dict, wallet: Wallet, policy: Policy, journal: Journal) -> dict:
    """Returns the body to POST back: {"status": "signed", "signed": {...}} or {"status": "refused", ...}."""
    job_id = int(job["job_id"])
    cached = journal.cached(job_id)
    if cached is not None:
        return cached
    try:
        result, wkey, spend = _decide(job, wallet, policy, journal)
    except Refuse as e:
        result, wkey, spend = {"status": "refused", "reason": str(e)[:400]}, None, None
    except Exception as e:  # undecodable / unexpected: refuse, never sign on an error path
        log.exception("job %s failed", job_id)
        result, wkey, spend = {"status": "refused", "reason": f"signer error: {type(e).__name__}: {e}"[:400]}, None, None
    journal.record(job_id, result, wkey, spend)
    return result


def _decide(job: dict, wallet: Wallet, policy: Policy, journal: Journal):
    kind, network, payload = job["kind"], job["network"], job["payload"]
    if network not in NETWORKS:
        raise Refuse(f"unknown network {network}")
    family = NETWORKS[network].family

    if kind == "address_pool":
        if family != "solana" or payload.get("family") != "solana":
            raise Refuse("address pools are only for solana")
        start, count = int(payload["start"]), int(payload["count"])
        if start < 0 or not 0 < count <= MAX_POOL_BATCH or start + count >= 2147483646:
            raise Refuse("bad pool range")
        addrs = [{"index": i, "address": wallet.deposit_key("solana", i).address}
                 for i in range(start, start + count)]
        return {"status": "signed", "signed": {"addresses": addrs}}, None, None

    ns = signer_for(network)
    tx = payload["tx"]
    insp: Inspection = ns.inspect(network, kind, tx, wallet)
    hot = wallet.hot_key(family).address
    hp = hot_path(family)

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
            if not (_is_deposit_path(family, p) or (p == hp and p == insp.fee_payer_path)):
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
        asset_id = w.get("asset")
        if asset_id not in ASSETS or ASSETS[asset_id].network != network:
            raise Refuse("asset does not belong to this network")
        if not policy.asset_allowed(asset_id):
            raise Refuse(f"{asset_id} is not in allowed_assets")
        tag = w.get("destination_tag")
        amount = int(str(w.get("amount")))
        if amount <= 0:
            raise Refuse("withdrawal of zero; refusing")
        if not auth.verify_withdrawal_authorization(policy.auth_secret, w.get("authorization", ""),
                                                    w.get("withdrawal_id"), asset_id, w.get("to"), tag, str(amount)):
            raise Refuse("authorization does not match (not signed by your backend)")
        # what the tx actually does must be exactly what was authorised
        outgoing = [t for t in insp.transfers if not _same_address(network, t.to, hot)]
        if len(outgoing) != 1:
            raise Refuse(f"withdrawal pays {len(outgoing)} outside addresses; expected exactly 1")
        o = outgoing[0]
        if not _same_address(network, o.to, w["to"]) or o.asset != asset_id or o.amount != amount:
            raise Refuse("transaction does not match the authorised recipient / asset / amount")
        if (o.destination_tag is None) != (tag is None) or (tag is not None and int(tag) != o.destination_tag):
            raise Refuse("destination tag does not match")
        if wk == "treasury":
            if not policy.is_cold(network, o.to):
                raise Refuse(f"{o.to} is not in cold_addresses for {network}")
        else:
            caps = policy.withdrawal_caps(asset_id)
            if not caps:
                raise Refuse(f"no withdrawal caps for {asset_id} in policy.yaml")
            per, daily = caps
            if amount > per:
                raise Refuse(f"amount over max_per_withdrawal ({per})")
            if journal.spent_24h(asset_id) + amount > daily:
                raise Refuse(f"over max_per_24h ({daily}) for {asset_id}")
            spends.append((asset_id, amount))
        wkey = f"{wk}:{w['withdrawal_id']}"
        prior = journal.withdrawal_job(wkey)
        if prior is not None:
            raise Refuse(f"already signed {wk} {w['withdrawal_id']} in job {prior}; refusing a second signature")
    else:
        raise Refuse(f"unknown job kind {kind}")

    signed = ns.sign(network, kind, tx, wallet, insp)
    return {"status": "signed", "signed": signed}, wkey, spends
