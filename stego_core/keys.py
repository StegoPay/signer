"""Key derivation (docs/design.md "Keys and addresses").

Engine side: derive deposit addresses from the account xpub the signer exported.
Signer side: derive private keys from the seed.
"""

import hashlib
import hmac
import logging
from dataclasses import dataclass, field

from bip_utils import (Bip32Slip10Ed25519, Bip32Slip10Secp256k1, Bip39MnemonicGenerator, Bip39MnemonicValidator,
                       Bip39SeedGenerator, Bip39WordsNum, Bip44, Bip44Changes, Bip44Coins, Bip44Levels, Bip84,
                       Bip84Coins)

HOT_ACCOUNT = 1
SOL_HOT_ACCOUNT = 2147483646
# Stellar: SEP-0005, ed25519 at m/44'/148'/{account}'. There are no deposit addresses (memos instead), so the hot
# key is account 0: the first account Freighter and other SEP-0005 wallets show for the recovery phrase.
XLM_HOT_ACCOUNT = 0

# family -> (bip class, coin enum, purpose path text)
_SECP = {
    "bitcoin": (Bip84, Bip84Coins.BITCOIN, "m/84'/0'"),
    "litecoin": (Bip84, Bip84Coins.LITECOIN, "m/84'/2'"),
    "dogecoin": (Bip44, Bip44Coins.DOGECOIN, "m/44'/3'"),
    "dash": (Bip44, Bip44Coins.DASH, "m/44'/5'"),
    "zcash": (Bip44, Bip44Coins.ZCASH, "m/44'/133'"),
    "bitcoincash": (Bip44, Bip44Coins.BITCOIN_CASH, "m/44'/145'"),   # CashAddr P2PKH; Electron Cash's default path
    "evm": (Bip44, Bip44Coins.ETHEREUM, "m/44'/60'"),
    "tron": (Bip44, Bip44Coins.TRON, "m/44'/195'"),
    "xrpl": (Bip44, Bip44Coins.RIPPLE, "m/44'/144'"),
}
XPUB_FAMILIES = ("bitcoin", "litecoin", "dogecoin", "evm", "tron")
# Families added after launch. Signers that predate them don't send their keys, so they are never
# required: an account gets them when a newer signer registers or says hello.
OPTIONAL_FAMILIES = ("dash", "zcash", "bitcoincash")
# The same, for families that send only a hot address at registration (no xpub). Stellar and TON: one account,
# deposits carry a memo / comment. Nano: deposit accounts come from the signer's address pool, like Solana.
OPTIONAL_HOT_ONLY = ("stellar", "ton", "nano")
# One hot address and no xpub: deposits go to it with a tag (XRP destination tag, Stellar memo, TON comment).
HOT_ONLY_FAMILIES = ("xrpl", "stellar", "ton")
# Nano: BIP-44 over SLIP-10 ed25519 with blake2b, m/44'/165'/{i}' (docs.nano.org key-management; Ledger, Trust
# Wallet, Nault's "BIP39 mnemonic" import and the Nault Sweeper). Account 0, the first one those wallets show, is the
# hot account; deposit accounts are 1, 2, 3... ed25519 keys have no public derivation, so the signer hands the
# engine its deposit accounts in batches (an address pool job), as for Solana.
NANO_PREFIX = "m/44'/165'"
# TON: SLIP-10 ed25519 at m/44'/607'/0', wallet v4R2. Tonkeeper, MyTonWallet and Trust Wallet derive this wallet
# from a BIP-39 phrase (stego_core/ton.py).
TON_PATH = "m/44'/607'/0'"
log = logging.getLogger("cdp.keys")


def ton_native_valid(mnemonic: str) -> bool:
    """True if these words are also a valid TON-native mnemonic (ton-crypto mnemonicValidate, no password): about 1
    BIP-39 phrase in 256. Tonkeeper reads such a phrase the TON-native way and would show a different wallet."""
    entropy = hmac.new(mnemonic.encode(), b"", hashlib.sha512).digest()
    return hashlib.pbkdf2_hmac("sha512", entropy, b"TON seed version", 100000 // 256, 64)[0] == 0


def new_mnemonic() -> str:
    # Drawn again while the words would also read as a TON-native phrase, so every TON wallet app restores the
    # same TON wallet from them. That gives up about 0.006 bits of the 256.
    while True:
        m = str(Bip39MnemonicGenerator().FromWordsNumber(Bip39WordsNum.WORDS_NUM_24))
        if not ton_native_valid(m):
            return m


def valid_mnemonic(m: str) -> bool:
    try:
        return Bip39MnemonicValidator().IsValid(m)
    except Exception:
        return False


def deposit_path(family: str, index: int) -> str:
    if family == "solana":
        return f"m/44'/501'/{index}'/0'"
    if family == "nano":
        if not isinstance(index, int) or isinstance(index, bool) or not 1 <= index < 2**31:
            raise ValueError("Nano deposit accounts start at 1 (account 0 is the hot account)")
        return f"{NANO_PREFIX}/{index}'"
    if family in HOT_ONLY_FAMILIES:
        raise ValueError(f"{family} uses the hot address with a destination tag / memo / comment")
    return f"{_SECP[family][2]}/0'/0/{index}"


def hot_path(family: str) -> str:
    if family == "solana":
        return f"m/44'/501'/{SOL_HOT_ACCOUNT}'/0'"
    if family == "stellar":
        return f"m/44'/148'/{XLM_HOT_ACCOUNT}'"
    if family == "ton":
        return TON_PATH
    if family == "nano":
        return f"{NANO_PREFIX}/0'"
    return f"{_SECP[family][2]}/{HOT_ACCOUNT}'/0/0"


def _check_index(index: int) -> None:
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < 2**31:
        raise ValueError("bad index")


def address_from_xpub(family: str, xpub: str, index: int) -> str:
    """Deposit address i from the account-level xpub (…/0')."""
    _check_index(index)
    cls, coin, _ = _SECP[family]
    try:
        acct = cls.FromExtendedKey(xpub, coin)
    except Exception as e:  # bad encoding, wrong depth, wrong coin version bytes
        raise ValueError(f"bad xpub for {family}: {e}") from None
    if not acct.IsLevel(Bip44Levels.ACCOUNT):
        raise ValueError("xpub must be the account-level key")
    return acct.Change(Bip44Changes.CHAIN_EXT).AddressIndex(index).PublicKey().ToAddress()


@dataclass(frozen=True)
class KeyPair:
    path: str
    address: str
    private_key: bytes = field(repr=False)  # raw 32 bytes (secp256k1) or ed25519 seed (solana, stellar, ton, nano); never in a repr
    public_key: bytes


class Wallet:
    """The merchant's seed. Lives only in the signer."""

    def __init__(self, mnemonic: str, passphrase: str = ""):
        if not valid_mnemonic(mnemonic):
            raise ValueError("invalid recovery phrase")
        self._seed = Bip39SeedGenerator(mnemonic).Generate(passphrase)

    def _secp_account(self, family: str, account: int):
        cls, coin, _ = _SECP[family]
        return cls.FromSeed(self._seed, coin).Purpose().Coin().Account(account)

    def _xlm(self, account: int):
        return Bip44.FromSeed(self._seed, Bip44Coins.STELLAR).Purpose().Coin().Account(account)

    def _sol(self, account: int):
        return (Bip44.FromSeed(self._seed, Bip44Coins.SOLANA).Purpose().Coin()
                .Account(account).Change(Bip44Changes.CHAIN_EXT))

    @staticmethod
    def _pair(path: str, node) -> KeyPair:
        return KeyPair(path, node.PublicKey().ToAddress(), node.PrivateKey().Raw().ToBytes(),
                       node.PublicKey().RawCompressed().ToBytes())

    def account_xpub(self, family: str) -> str:
        return self._secp_account(family, 0).PublicKey().ToExtended()

    def _nano(self, index: int) -> KeyPair:
        from stego_core import nano
        node = Bip44.FromSeed(self._seed, Bip44Coins.NANO).Purpose().Coin().Account(index)
        pub = node.PublicKey().RawCompressed().ToBytes()[1:]  # ed25519: drop bip_utils' 0x00 prefix
        return KeyPair(f"{NANO_PREFIX}/{index}'", nano.account_of(pub), node.PrivateKey().Raw().ToBytes(), pub)

    def deposit_key(self, family: str, index: int) -> KeyPair:
        _check_index(index)
        if family == "nano":
            deposit_path(family, index)   # refuses index 0
            return self._nano(index)
        if family == "solana":
            return self._pair(deposit_path(family, index), self._sol(index))
        node = self._secp_account(family, 0).Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
        return self._pair(deposit_path(family, index), node)

    def deposit_addresses(self, family: str, count: int) -> list[str]:
        """Deposit addresses 0..count-1, deriving the account once."""
        chain = self._secp_account(family, 0).Change(Bip44Changes.CHAIN_EXT)
        return [chain.AddressIndex(i).PublicKey().ToAddress() for i in range(count)]

    def _ton(self) -> KeyPair:
        from stego_core import ton
        node = Bip32Slip10Ed25519.FromSeed(self._seed).DerivePath(TON_PATH)
        pub = node.PublicKey().RawCompressed().ToBytes()[1:]  # ed25519: drop bip_utils' 0x00 prefix
        return KeyPair(TON_PATH, ton.friendly(ton.wallet_address(pub)), node.PrivateKey().Raw().ToBytes(), pub)

    def hot_key(self, family: str) -> KeyPair:
        if family == "ton":
            return self._ton()
        if family == "nano":
            return self._nano(0)
        if family == "solana":
            return self._pair(hot_path(family), self._sol(SOL_HOT_ACCOUNT))
        if family == "stellar":
            return self._pair(hot_path(family), self._xlm(XLM_HOT_ACCOUNT))
        node = self._secp_account(family, HOT_ACCOUNT).Change(Bip44Changes.CHAIN_EXT).AddressIndex(0)
        return self._pair(hot_path(family), node)

    def key_at(self, family: str, path: str) -> KeyPair:
        """Private key for a path the engine named; only deposit/hot paths are allowed."""
        if path == hot_path(family):
            return self.hot_key(family)
        if family in HOT_ONLY_FAMILIES:
            raise ValueError(f"path {path!r} is not the {family} hot path")
        if family == "nano":
            parts = path.split("/")
            if len(parts) == 4 and parts[:3] == ["m", "44'", "165'"] and parts[3].endswith("'") \
                    and parts[3][:-1].isdigit() and parts[3][:-1] == str(int(parts[3][:-1])):
                return self.deposit_key(family, int(parts[3][:-1]))
            raise ValueError(f"path {path!r} is not a deposit or hot path for nano")
        prefix = deposit_path(family, 0)[:-1]
        if family == "solana":
            parts = path.split("/")
            if len(parts) == 5 and parts[:3] == ["m", "44'", "501'"] and parts[4] == "0'" \
                    and parts[3].endswith("'") and parts[3][:-1].isdigit():
                return self.deposit_key(family, int(parts[3][:-1]))
        elif path.startswith(prefix) and path[len(prefix):].isdigit():
            return self.deposit_key(family, int(path[len(prefix):]))
        raise ValueError(f"path {path!r} is not a deposit or hot path for {family}")

    def export(self) -> dict:
        """What the merchant sends us at registration (public data only)."""
        hot = {}
        for f in ("bitcoin", "litecoin", "dogecoin", "evm", "tron", "solana", "xrpl") + OPTIONAL_FAMILIES + OPTIONAL_HOT_ONLY:
            try:
                hot[f] = self.hot_key(f).address
            except ImportError as e:  # a signer built without TON's library: it just doesn't offer TON
                log.warning("no %s keys: %s", f, e)
        return {
            "xpubs": {f: self.account_xpub(f) for f in XPUB_FAMILIES + OPTIONAL_FAMILIES},
            "hot_addresses": hot,
        }


__all__ = ["Wallet", "KeyPair", "address_from_xpub", "deposit_path", "hot_path", "new_mnemonic",
           "valid_mnemonic", "ton_native_valid", "XPUB_FAMILIES", "OPTIONAL_FAMILIES", "OPTIONAL_HOT_ONLY",
           "HOT_ONLY_FAMILIES", "NANO_PREFIX", "Bip32Slip10Secp256k1"]
