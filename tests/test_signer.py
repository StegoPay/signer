import os

import pytest
import yaml

from stego_core import auth
from stego_core.keys import Wallet
from signer import core, store
from signer.networks import base as nbase
from signer.policy import Policy, PolicyError
from tests.fakesigner import FakeNetworkSigner

MN = "abandon " * 11 + "about"
SECRET = "x" * 40
DEST = "0x000000000000000000000000000000000000dEaD"
COLD = "0x00000000000000000000000000000000000C01d0"


@pytest.fixture(scope="module")
def wallet():
    return Wallet(MN)


def policy_dict(**over):
    d = {"version": 1, "withdrawal_auth_secret": SECRET, "allowed_assets": ["USDT-ETH", "ETH"],
         "withdrawals": {"USDT-ETH": {"max_per_withdrawal": "1000", "max_per_24h": "2500"}},
         "sweeps": {"max_fee": {"ethereum": "500"}}, "gas_topup": {"max_amount": {"ethereum": "2000"}},
         "cold_addresses": {"ethereum": [COLD]}}
    d.update(over)
    return d


@pytest.fixture
def env(tmp_path, wallet):
    nbase._REGISTRY.clear()
    nbase.register(FakeNetworkSigner())
    return Policy(policy_dict()), store.Journal(str(tmp_path / "j.db"))


def wjob(job_id, wallet, wid="w1", amount=500, to=DEST, tx_amount=None, tx_to=None, kind="withdrawal",
         secret=SECRET, fee=100, asset="USDT-ETH"):
    w = {"kind": kind, "withdrawal_id": wid, "asset": asset, "to": to, "destination_tag": None,
         "amount": str(amount), "authorization": auth.withdrawal_authorization(secret, wid, asset, to, None, str(amount))}
    tx = {"op": "withdraw", "from": wallet.hot_key("evm").address, "to": tx_to or to,
          "amount": str(tx_amount if tx_amount is not None else amount), "fee": fee, "asset": asset}
    return {"job_id": job_id, "kind": "withdrawal", "network": "ethereum", "payload": {"tx": tx, "withdrawal": w}}


def test_withdrawal_signed(env, wallet):
    p, j = env
    r = core.handle(wjob(1, wallet), wallet, p, j)
    assert r["status"] == "signed"


@pytest.mark.parametrize("kw,why", [
    (dict(secret="y" * 40), "authorization"),
    (dict(tx_amount=900), "does not match"),
    (dict(tx_to="0x" + "2" * 40), "does not match"),
    (dict(amount=1001), "max_per_withdrawal"),
    (dict(fee=501), "fee"),
    (dict(asset="ETH"), "no withdrawal caps"),
])
def test_withdrawal_refusals(env, wallet, kw, why):
    p, j = env
    r = core.handle(wjob(1, wallet, **kw), wallet, p, j)
    assert r["status"] == "refused" and why in r["reason"]


def test_max_fee_is_lightning_only(env, wallet):
    """An on-chain job with max_fee (even a correctly signed v2 one) is refused: only Lightning enforces it."""
    p, j = env
    job = wjob(1, wallet)
    w = job["payload"]["withdrawal"]
    w["max_fee"] = "50"
    w["authorization"] = auth.withdrawal_authorization(SECRET, "w1", "USDT-ETH", DEST, None, "500", "50")
    r = core.handle(job, wallet, p, j)
    assert r["status"] == "refused" and "only for Lightning" in r["reason"]


def test_daily_cap(env, wallet):
    p, j = env
    assert core.handle(wjob(1, wallet, "a", 1000), wallet, p, j)["status"] == "signed"
    assert core.handle(wjob(2, wallet, "b", 1000), wallet, p, j)["status"] == "signed"
    r = core.handle(wjob(3, wallet, "c", 600), wallet, p, j)
    assert r["status"] == "refused" and "max_per_24h" in r["reason"]


def test_same_job_returns_same_result_and_second_job_refused(env, wallet):
    p, j = env
    a = core.handle(wjob(1, wallet), wallet, p, j)
    assert core.handle(wjob(1, wallet), wallet, p, j) == a
    r = core.handle(wjob(2, wallet), wallet, p, j)
    assert r["status"] == "refused" and "already signed" in r["reason"]
    assert j.spent_24h("USDT-ETH") == 500


def test_refusal_is_cached(env, wallet):
    p, j = env
    core.handle(wjob(1, wallet, amount=5000), wallet, p, j)
    assert core.handle(wjob(1, wallet, amount=10), wallet, p, j)["status"] == "refused"


def test_treasury_only_to_cold(env, wallet):
    p, j = env
    r = core.handle(wjob(1, wallet, kind="treasury", amount=10**9), wallet, p, j)
    assert r["status"] == "refused" and "cold_addresses" in r["reason"]
    r = core.handle(wjob(2, wallet, kind="treasury", amount=10**9, to=COLD.lower()), wallet, p, j)
    assert r["status"] == "signed"  # uncapped, case-insensitive for EVM


def test_withdrawal_from_deposit_key_refused(env, wallet):
    p, j = env
    job = wjob(1, wallet)
    job["payload"]["tx"]["from"] = wallet.deposit_key("evm", 3).address
    assert "hot wallet only" in core.handle(job, wallet, p, j)["reason"]


def sweep_job(job_id, wallet, to=None, frm_idx=0, fee=100):
    return {"job_id": job_id, "kind": "sweep", "network": "ethereum", "payload": {
        "tx": {"op": "sweep", "from": wallet.deposit_key("evm", frm_idx).address,
               "to": to or wallet.hot_key("evm").address, "amount": "5", "fee": fee},
        "sweep": {"asset": "USDT-ETH", "amount": "5"}}}


def test_sweep_rules(env, wallet):
    p, j = env
    assert core.handle(sweep_job(1, wallet), wallet, p, j)["status"] == "signed"
    r = core.handle(sweep_job(2, wallet, to=DEST), wallet, p, j)
    assert r["status"] == "refused" and "not your hot wallet" in r["reason"]
    job = sweep_job(3, wallet)
    job["payload"]["tx"]["from"] = wallet.hot_key("evm").address
    assert "not a deposit key" in core.handle(job, wallet, p, j)["reason"]


def topup_job(job_id, wallet, idx=4, to_idx=4, amount=1000):
    return {"job_id": job_id, "kind": "gas_topup", "network": "ethereum", "payload": {
        "tx": {"op": "gas", "from": wallet.hot_key("evm").address, "to": wallet.deposit_key("evm", to_idx).address,
               "amount": str(amount)},
        "gas_topup": {"address_index": idx, "amount": str(amount)}}}


def test_topup_rules(env, wallet):
    p, j = env
    assert core.handle(topup_job(1, wallet), wallet, p, j)["status"] == "signed"
    assert "not your deposit address" in core.handle(topup_job(2, wallet, idx=4, to_idx=5), wallet, p, j)["reason"]
    assert "over policy max" in core.handle(topup_job(3, wallet, amount=2001), wallet, p, j)["reason"]


def test_address_pool(env, wallet):
    p, j = env
    r = core.handle({"job_id": 9, "kind": "address_pool", "network": "solana",
                     "payload": {"family": "solana", "start": 5, "count": 3}}, wallet, p, j)
    assert [a["address"] for a in r["signed"]["addresses"]] == [wallet.deposit_key("solana", i).address for i in (5, 6, 7)]
    r = core.handle({"job_id": 10, "kind": "address_pool", "network": "solana",
                     "payload": {"family": "solana", "start": 0, "count": 100000}}, wallet, p, j)
    assert r["status"] == "refused"


def test_unsupported_network_refused(env, wallet):
    p, j = env
    job = wjob(1, wallet)
    job["network"] = "bitcoin"
    assert core.handle(job, wallet, p, j)["status"] == "refused"


@pytest.mark.parametrize("over", [dict(version=2), dict(withdrawal_auth_secret="short"),
                                  dict(allowed_assets=["NOPE"]), dict(cold_addresses={"mars": []})])
def test_policy_validation(over):
    with pytest.raises(PolicyError):
        Policy(policy_dict(**over))


def test_seed_storage(tmp_path):
    d = str(tmp_path)
    store.save_seed(d, MN, "k" * 20)
    assert store.load_seed(d, "k" * 20) == MN
    with pytest.raises(ValueError):
        store.load_seed(d, "wrong")
    with pytest.raises(FileExistsError):
        store.save_seed(d, MN, None)
    assert oct(os.stat(os.path.join(d, store.SEED_FILE)).st_mode)[-3:] == "600"
    assert MN.split()[0] not in open(os.path.join(d, store.SEED_FILE)).read()


# ---------------------------------------------------------------- daily fee / top-up budgets, zero transfers
def test_zero_amount_transfers_refused(env, wallet):
    p, j = env
    job = sweep_job(1, wallet)
    job["payload"]["tx"]["amount"] = "0"
    r = core.handle(job, wallet, p, j)
    assert r["status"] == "refused" and "zero" in r["reason"]
    r = core.handle(topup_job(2, wallet, amount=0), wallet, p, j)
    assert r["status"] == "refused" and "zero" in r["reason"]


def test_daily_network_fee_budget(tmp_path, wallet):
    nbase._REGISTRY.clear()
    nbase.register(FakeNetworkSigner())
    p = Policy(policy_dict(max_fee_per_24h={"ethereum": "250"}))
    j = store.Journal(str(tmp_path / "j.db"))
    assert core.handle(sweep_job(1, wallet, fee=100), wallet, p, j)["status"] == "signed"
    assert core.handle(sweep_job(2, wallet, fee=100), wallet, p, j)["status"] == "signed"
    r = core.handle(sweep_job(3, wallet, fee=100), wallet, p, j)  # 300 > 250
    assert r["status"] == "refused" and "max_fee_per_24h" in r["reason"]
    # withdrawals pay fees from the same budget
    r = core.handle(wjob(4, wallet, fee=100), wallet, p, j)
    assert r["status"] == "refused" and "max_fee_per_24h" in r["reason"]
    assert j.spent_24h("fee:ethereum") == 200  # refusals spend nothing
    # a fee paid more than 24 h ago no longer counts
    import time
    j.db.execute("UPDATE spends SET at=? WHERE asset='fee:ethereum'", (time.time() - 90000,))
    assert core.handle(sweep_job(5, wallet, fee=100), wallet, p, j)["status"] == "signed"


def test_daily_gas_topup_budget(tmp_path, wallet):
    nbase._REGISTRY.clear()
    nbase.register(FakeNetworkSigner())
    p = Policy(policy_dict(gas_topup={"max_amount": {"ethereum": "2000"}, "max_per_24h": {"ethereum": "2500"}}))
    j = store.Journal(str(tmp_path / "j.db"))
    assert core.handle(topup_job(1, wallet, amount=1000), wallet, p, j)["status"] == "signed"
    assert core.handle(topup_job(2, wallet, amount=1000, idx=5, to_idx=5), wallet, p, j)["status"] == "signed"
    r = core.handle(topup_job(3, wallet, amount=1000, idx=6, to_idx=6), wallet, p, j)
    assert r["status"] == "refused" and "gas_topup.max_per_24h" in r["reason"]


def test_old_policy_files_get_a_bounded_fallback_budget():
    p = Policy(policy_dict())  # no max_fee_per_24h / gas_topup.max_per_24h
    assert p.fee_budget("ethereum") == 500 * 200
    assert p.topup_budget("ethereum") == 2000 * 200
    assert p.fee_budget("solana") == -1  # no fee cap at all: still refused outright
    p = Policy(policy_dict(max_fee_per_24h={"ethereum": "777"}))
    assert p.fee_budget("ethereum") == 777


@pytest.mark.parametrize("over", [dict(max_fee_per_24h={"mars": "1"}),
                                  dict(gas_topup={"max_amount": {}, "max_per_24h": {"mars": "1"}}),
                                  dict(max_fee_per_24h={"ethereum": "-1"})])
def test_budget_policy_validation(over):
    with pytest.raises(PolicyError):
        Policy(policy_dict(**over))


def test_default_policy_sets_daily_budgets_for_every_capped_network():
    from signer import default_policy
    p = Policy(yaml.safe_load(default_policy.TEMPLATE.format(secret="s" * 40)))
    assert set(p.max_fee_24h) == set(p.max_fee)
    assert set(p.max_topup_24h) == set(p.max_topup)
    for n in p.max_fee:
        assert p.max_fee_24h[n] >= 10 * p.max_fee[n]  # room for ordinary daily traffic


# ------------------------------------------------------------------ coins added in 1.5.0 (no engine needed)
def _evm_transfer(network, contract, wallet):
    from stego_core.assets import NETWORKS
    from stego_core.keys import hot_path
    to = "0x000000000000000000000000000000000000dEaD"
    data = "0xa9059cbb" + to[2:].lower().rjust(64, "0") + hex(10**6)[2:].rjust(64, "0")
    return {"unsigned": {"type": 2, "chainId": NETWORKS[network].chain_id, "nonce": "0x0", "to": contract,
                         "value": "0x0", "data": data, "gas": hex(80000), "maxFeePerGas": hex(10**9),
                         "maxPriorityFeePerGas": hex(10**8), "from": wallet.hot_key("evm").address},
            "from_path": hot_path("evm")}


@pytest.mark.parametrize("asset_id", ["USDC-POLYGON", "USDC-ARB", "USDT-ARB", "EURC-ETH", "EURC-BASE", "DAI-ETH",
                                      "PYUSD-ETH", "USDC-OP", "USDT-OP", "USDC-AVAX", "USDT-AVAX", "USDC-LINEA"])
def test_evm_signer_knows_the_1_5_tokens(wallet, asset_id):
    from stego_core.assets import ASSETS
    from signer.networks.evm import EvmSigner
    a = ASSETS[asset_id]
    insp = EvmSigner().inspect(a.network, "withdrawal", _evm_transfer(a.network, a.contract, wallet), wallet)
    assert insp.transfers[0].asset == asset_id and insp.transfers[0].amount == 10**6


@pytest.mark.parametrize("network,contract", [
    ("polygon", "0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174"),    # bridged USDC.e, not the native USDC we list
    ("arbitrum", "0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8"),   # bridged USDC.e
    ("optimism", "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff86"),   # USDC with the last digit changed
    ("optimism", "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),   # Arbitrum's USDC, on the wrong chain
])
def test_evm_signer_refuses_lookalike_contracts(wallet, network, contract):
    from signer.networks.base import Refuse
    from signer.networks.evm import EvmSigner
    with pytest.raises(Refuse, match="not a known token contract"):
        EvmSigner().inspect(network, "withdrawal", _evm_transfer(network, contract, wallet), wallet)


def test_hello_features_follow_the_policy():
    from signer import default_policy
    from signer.client import features
    full = yaml.safe_load(default_policy.render("s" * 40))
    assert {"withdrawal_batch", "assets_v2", "net_optimism", "net_avalanche", "net_linea"} <= set(features(Policy(full)))
    full["max_fee"].pop("linea")
    full["gas_topup"]["max_amount"].pop("avalanche")
    f = features(Policy(full))
    assert "net_linea" not in f and "net_avalanche" not in f and "net_optimism" in f
