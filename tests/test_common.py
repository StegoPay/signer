import pytest

from stego_core import auth
from stego_core.assets import ASSETS, NETWORKS, CUSTOMER_ASSETS, token_by_contract
from stego_core.keys import XPUB_FAMILIES, Wallet, address_from_xpub, deposit_path, hot_path

MN = "abandon " * 11 + "about"


@pytest.fixture(scope="module")
def w():
    return Wallet(MN)


def test_known_vectors(w):
    assert w.deposit_key("bitcoin", 0).address == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    assert w.deposit_key("evm", 0).address == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"


@pytest.mark.parametrize("family", XPUB_FAMILIES)
def test_engine_xpub_matches_signer_seed(w, family):
    xpub = w.account_xpub(family)
    for i in (0, 1, 7, 1000):
        assert address_from_xpub(family, xpub, i) == w.deposit_key(family, i).address


def test_address_prefixes(w):
    assert w.deposit_key("litecoin", 0).address.startswith("ltc1q")
    assert w.deposit_key("dogecoin", 0).address.startswith("D")
    assert w.deposit_key("tron", 0).address.startswith("T")
    assert w.hot_key("xrpl").address.startswith("r")


def test_hot_differs_from_deposits(w):
    for f in ("bitcoin", "evm", "tron", "solana"):
        assert w.hot_key(f).address not in {w.deposit_key(f, i).address for i in range(5)}


def test_solana_deposit_keys_distinct(w):
    addrs = {w.deposit_key("solana", i).address for i in range(5)}
    assert len(addrs) == 5


def test_key_at_only_allows_deposit_and_hot_paths(w):
    assert w.key_at("evm", deposit_path("evm", 3)).address == w.deposit_key("evm", 3).address
    assert w.key_at("evm", hot_path("evm")).address == w.hot_key("evm").address
    assert w.key_at("solana", deposit_path("solana", 9)).address == w.deposit_key("solana", 9).address
    for bad in ("m/44'/60'/5'/0/0", "m/44'/60'/0'/1/0", "m/44'/60'/0'/0/1'", "m/44'/0'/0'/0/0",
                "m/44'/60'/0'/0/x", "m/44'/60'/0'/0/"):
        with pytest.raises(ValueError):
            w.key_at("evm", bad)
    with pytest.raises(ValueError):
        w.key_at("solana", "m/44'/501'/0'/1'")


def test_xpub_must_be_account_level(w):
    from bip_utils import Bip44, Bip44Coins
    from bip_utils import Bip39SeedGenerator
    coin_level = Bip44.FromSeed(Bip39SeedGenerator(MN).Generate(), Bip44Coins.ETHEREUM).Purpose().Coin()
    with pytest.raises(ValueError):
        address_from_xpub("evm", coin_level.PublicKey().ToExtended(), 0)


def test_bad_mnemonic():
    with pytest.raises(ValueError):
        Wallet("abandon " * 12)


def test_export_is_public_only(w):
    e = w.export()
    blob = repr(e)
    assert "prv" not in blob and set(e["hot_addresses"]) >= {"evm", "solana", "xrpl"}


def test_assets_consistent():
    for a in ASSETS.values():
        assert a.network in NETWORKS
    assert "POL" not in CUSTOMER_ASSETS
    assert token_by_contract("tron", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t").id == "USDT-TRON"
    assert token_by_contract("ethereum", ASSETS["USDT-ETH"].contract.lower()).id == "USDT-ETH"


class TestAuth:
    S = "s3cret"

    def test_roundtrip(self):
        a = auth.withdrawal_authorization(self.S, "w1", "USDT-TRON", "TAddr", None, "1000000")
        assert auth.verify_withdrawal_authorization(self.S, a, "w1", "USDT-TRON", "TAddr", None, "1000000")
        assert auth.verify_withdrawal_authorization(self.S, a.upper(), "w1", "USDT-TRON", "TAddr", "", 1000000)

    @pytest.mark.parametrize("change", [
        dict(amount="1000001"), dict(to="TOther"), dict(asset="USDT-ETH"), dict(withdrawal_id="w2"),
        dict(destination_tag="5")])
    def test_any_change_fails(self, change):
        base = dict(withdrawal_id="w1", asset="USDT-TRON", to="TAddr", destination_tag=None, amount="1000000")
        a = auth.withdrawal_authorization(self.S, **base)
        assert not auth.verify_withdrawal_authorization(self.S, a, **{**base, **change})

    def test_canonical_exact(self):
        assert auth.canonical_withdrawal("w1", "XRP", "rX", 42, "5") == "v1|w1|XRP|rX|42|5"

    @pytest.mark.parametrize("kw", [
        dict(amount="0"), dict(amount="01"), dict(amount="-1"), dict(amount="1.5"),
        dict(to="a|b"), dict(withdrawal_id=""), dict(to="a b"), dict(destination_tag="4294967296"),
        dict(destination_tag="-1")])
    def test_rejects_ambiguous(self, kw):
        base = dict(withdrawal_id="w1", asset="XRP", to="rX", destination_tag=None, amount="5")
        with pytest.raises(ValueError):
            auth.canonical_withdrawal(**{**base, **kw})
        assert not auth.verify_withdrawal_authorization(self.S, "00", **{**base, **kw})

    def test_webhook(self):
        body = b'{"a":1}'
        sig = auth.sign_webhook("ws", 1000, body)
        assert auth.verify_webhook("ws", "1000", body, sig, now=1100)
        assert not auth.verify_webhook("ws", "1000", body, sig, now=1400)
        assert not auth.verify_webhook("ws", "1000", body + b" ", sig, now=1100)
        assert not auth.verify_webhook("ws", "x", body, sig, now=1100)
