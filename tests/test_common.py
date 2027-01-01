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


# ---------------------------------------------------------------- recovery without StegoPay
# stegopay.com/docs/recovery tells merchants which path and address type to give another wallet. These checks derive
# each address from that path with other libraries than the signer's (embit, eth-account, solders, base58), so the
# guide and the signer can't drift apart. "abandon ... about" is the public BIP-39 test phrase: never a real one.
def _recovery_address(kind: str, path: str, mnemonic: str = MN, passphrase: str = "") -> str:
    import base58
    from eth_account import Account
    from embit import bip32, bip39, script
    from embit import base58 as eb58
    from embit.hashes import hash160
    from embit.networks import NETWORKS as EMBIT
    from solders.keypair import Keypair
    seed = bip39.mnemonic_to_seed(mnemonic, passphrase)
    if kind == "nano":
        # SLIP-10 ed25519 (solders) gives the private key; the public key is ed25519 with blake2b-512 (libsodium's
        # scalar multiplication, PyNaCl), and the account is written out here from docs.nano.org's encoding
        import hashlib
        from nacl.bindings import crypto_scalarmult_ed25519_base_noclamp
        priv = Keypair.from_seed_and_derivation_path(seed, path).secret()
        a = bytearray(hashlib.blake2b(priv, digest_size=64).digest()[:32])
        a[0] &= 248
        a[31] = (a[31] & 127) | 64
        pub = crypto_scalarmult_ed25519_base_noclamp(bytes(a))
        alphabet, check = "13456789abcdefghijkmnopqrstuwxyz", hashlib.blake2b(pub, digest_size=5).digest()[::-1]
        n = (int.from_bytes(pub, "big") << 40) | int.from_bytes(check, "big")
        return "nano_" + "".join(alphabet[(n >> (5 * (59 - i))) & 31] for i in range(60))
    if kind == "ton":
        # SLIP-10 ed25519 (solders) and bip_utils' own v4R2 encoder: what Tonkeeper, MyTonWallet and Trust Wallet
        # derive from a BIP-39 phrase (wallet v4R2, workchain 0, wallet id 698983191), shown non-bounceable (UQ...)
        from bip_utils import TonAddrEncoder
        pub = bytes(Keypair.from_seed_and_derivation_path(seed, path).pubkey())
        return TonAddrEncoder.EncodeKey(b"\x00" + pub)
    if kind == "solana":
        return str(Keypair.from_seed_and_derivation_path(seed, path).pubkey())
    if kind == "stellar":  # SEP-0005: SLIP-10 ed25519 (solders), the raw key as a G... strkey (stellar-sdk)
        from stellar_sdk import StrKey
        return StrKey.encode_ed25519_public_key(bytes(Keypair.from_seed_and_derivation_path(seed, path).pubkey()))
    if kind in ("evm", "tron"):
        Account.enable_unaudited_hdwallet_features()
        eth = Account.from_mnemonic(MN, account_path=path).address
        return eth if kind == "evm" else base58.b58encode_check(b"\x41" + bytes.fromhex(eth[2:])).decode()
    pub = bip32.HDKey.from_seed(seed).derive(path).get_public_key()
    if kind in ("bc", "ltc"):
        return script.p2wpkh(pub).address({**EMBIT["main"], "bech32": kind})
    if kind == "xrpl":
        return base58.b58encode_check(b"\x00" + hash160(pub.sec()), alphabet=base58.XRP_ALPHABET).decode()
    if kind == "cashaddr":
        return _cashaddr_p2pkh(hash160(pub.sec()))
    return eb58.encode_check(bytes.fromhex(kind) + hash160(pub.sec()))     # P2PKH with this version prefix


def _cashaddr_p2pkh(h: bytes) -> str:
    """Bitcoin Cash P2PKH CashAddr, written from bitcoincash.org spec/cashaddr.md alone (not stego_core/bch.py)."""
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    bits = "".join(f"{b:08b}" for b in b"\x00" + h) + "00"           # version byte 0 (P2PKH, 160 bits), padded
    payload = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    c = 1
    for d in [ord(x) & 31 for x in "bitcoincash"] + [0] + payload + [0] * 8:
        c0, c = c >> 35, ((c & 0x07FFFFFFFF) << 5) ^ d
        for i, g in enumerate((0x98F2BC8E61, 0x79B76D99E2, 0xF33E5FB3C4, 0xAE2EABE2A8, 0x1E4F43E470)):
            c ^= g if (c0 >> i) & 1 else 0
    c ^= 1
    return "bitcoincash:" + "".join(alphabet[v] for v in payload + [(c >> 5 * (7 - i)) & 31 for i in range(8)])


# family: (address kind, deposit path for index {i}, hot path), as the recovery guide states them
RECOVERY = {
    "bitcoin": ("bc", "m/84'/0'/0'/0/{i}", "m/84'/0'/1'/0/0"),            # native segwit, bc1q
    "litecoin": ("ltc", "m/84'/2'/0'/0/{i}", "m/84'/2'/1'/0/0"),          # native segwit, ltc1q
    "dogecoin": ("1e", "m/44'/3'/0'/0/{i}", "m/44'/3'/1'/0/0"),           # legacy P2PKH, D…
    "dash": ("4c", "m/44'/5'/0'/0/{i}", "m/44'/5'/1'/0/0"),               # P2PKH, X…
    "zcash": ("1cb8", "m/44'/133'/0'/0/{i}", "m/44'/133'/1'/0/0"),        # transparent P2PKH, t1…
    "bitcoincash": ("cashaddr", "m/44'/145'/0'/0/{i}", "m/44'/145'/1'/0/0"),  # CashAddr P2PKH, bitcoincash:q…
    "evm": ("evm", "m/44'/60'/0'/0/{i}", "m/44'/60'/1'/0/0"),
    "tron": ("tron", "m/44'/195'/0'/0/{i}", "m/44'/195'/1'/0/0"),
    "solana": ("solana", "m/44'/501'/{i}'/0'", "m/44'/501'/2147483646'/0'"),
    "xrpl": ("xrpl", None, "m/44'/144'/1'/0/0"),                          # one address; deposits use tags
    "stellar": ("stellar", None, "m/44'/148'/0'"),                        # SEP-0005 account 0; deposits use memos
    "ton": ("ton", None, "m/44'/607'/0'"),                                 # one v4R2 wallet; deposits use comments
    "nano": ("nano", "m/44'/165'/{i}'", "m/44'/165'/0'"),                  # Ledger / Trust Wallet / Nault BIP39; i >= 1
}


@pytest.mark.parametrize("family", RECOVERY)
def test_recovery_guide_paths_give_the_signers_addresses(w, family):
    kind, dep, hot = RECOVERY[family]
    assert hot_path(family) == hot and w.hot_key(family).path == hot
    assert _recovery_address(kind, hot) == w.hot_key(family).address
    if dep:
        for i in (0, 1, 7, 1000) if family != "nano" else (1, 7, 1000):   # Nano index 0 is the hot account
            assert deposit_path(family, i) == dep.format(i=i)
            assert _recovery_address(kind, dep.format(i=i)) == w.deposit_key(family, i).address


def test_recovery_helper_matches_published_vectors():
    """The independent derivation itself, against known first addresses for the test phrase."""
    assert _recovery_address("bc", "m/84'/0'/0'/0/0") == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"   # BIP-84
    assert _recovery_address("evm", "m/44'/60'/0'/0/0") == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    assert _recovery_address("solana", "m/44'/501'/0'/0'") == "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
    assert _recovery_address("tron", "m/44'/195'/0'/0/0") == "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"
    assert _recovery_address("xrpl", "m/44'/144'/0'/0/0") == "rHsMGQEkVNJmpGWs8XUBoTBiAAbwxZN5v3"
    # what Freighter / stellar-sdk (SEP-0005, m/44'/148'/0') show for the test phrase
    from stellar_sdk import Keypair as XlmKeypair
    assert _recovery_address("stellar", "m/44'/148'/0'") == XlmKeypair.from_mnemonic_phrase(MN).public_key \
        == "GB3JDWCQJCWMJ3IILWIGDTQJJC5567PGVEVXSCVPEQOTDN64VJBDQBYX"
    assert _recovery_address("ltc", "m/84'/2'/0'/0/0") == "ltc1qjmxnz78nmc8nq77wuxh25n2es7rzm5c2rkk4wh"
    assert _recovery_address("1e", "m/44'/3'/0'/0/0") == "DBus3bamQjgJULBJtYXpEzDWQRwF5iwxgC"
    # Bitcoin Cash: the spec's translation table (1BpEi6… is bitcoincash:qpm2…), then the test phrase's first address
    assert _cashaddr_p2pkh(bytes.fromhex("76a04053bda0a88bda5177b86a15c3b29f559873")) == \
        "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"
    assert _recovery_address("cashaddr", "m/44'/145'/0'/0/0") == "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"
    # docs.nano.org/integration-guides/key-management, "Test Vectors": 24 words with the passphrase "some password"
    nano_words = ("edge defense waste choose enrich upon flee junk siren film clown finish luggage leader kid quick brick "
                  "print evidence swap drill paddle truly occur")
    assert [_recovery_address("nano", f"m/44'/165'/{i}'", nano_words, "some password") for i in range(3)] == [
        "nano_1pu7p5n3ghq1i1p4rhmek41f5add1uh34xpb94nkbxe8g4a6x1p69emk8y1d",
        "nano_3phqgrqbso99xojkb1bijmfryo7dy1k38ep1o3k3yrhb7rqu1h1k47yu78gz",
        "nano_3b5fnnerfrkt4me4wepqeqggwtfsxu8fai4n473iu6gxprfq4xd8pk9gh1dg"]
    # Trust Wallet's wallet-core test vector (tests/interface/TWStoredKeyTests.cpp, UpdateAddressWithMnemonic)
    assert _recovery_address("ton", "m/44'/607'/0'", "team engine square letter hero song dizzy scrub tornado "
                             "fabric divert saddle") == "UQDSRYDMMez8BdcOuPEiaR6aJZpO6EjlIwmOBFn14mMbnRah"
