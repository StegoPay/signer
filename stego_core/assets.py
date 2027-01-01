"""Networks and assets stegopay supports. Shared by the engine and the signer.

Contract addresses are checked live by scripts/check_assets.py (symbol + decimals
on chain); run it after editing this file.
"""

from dataclasses import dataclass, field

# Key families: every network in a family shares derivation paths and addresses.
FAMILIES = ("bitcoin", "litecoin", "dogecoin", "evm", "tron", "solana", "xrpl", "dash", "zcash", "bitcoincash", "stellar",
            "ton", "nano")
# One hot address per account; each customer is told the hot address plus a number (destination_tag): the XRP
# destination tag, the Stellar memo (MEMO_ID) or the TON comment. Nothing to sweep.
TAG_FAMILIES = ("xrpl", "stellar", "ton")


@dataclass(frozen=True)
class Network:
    id: str
    family: str
    kind: str  # utxo | evm | tron | solana | xrpl | stellar | ton | nano | lightning
    confirmations: int  # default before deposit.confirmed (solana/xrpl/stellar: finalized/validated/closed)
    chain_id: int | None = None
    native_asset: str = ""
    poa: bool = False  # EVM chains that need the POA extraData middleware
    # False: a family added after launch. It goes live for an account once that account's signer sends
    # its keys (engine/tenants.py _switch_on_family); an operator can also enable it (admin enable-network).
    default_on: bool = True
    # A network added after signers were already out (same keys, e.g. a new EVM chain): the engine offers it to a
    # live account only while that account's signer reports this feature in hello (signer/client.py features()).
    signer_feature: str | None = None


@dataclass(frozen=True)
class Asset:
    id: str
    network: str
    symbol: str
    decimals: int
    contract: str | None = None  # ERC20/TRC20 contract or SPL mint; None = native coin
    # A token added after signers were already out: older signers refuse its contract, so the engine offers it to a
    # live account only while that account's signer reports this feature.
    signer_feature: str | None = None

    @property
    def native(self) -> bool:
        return self.contract is None


NETWORKS: dict[str, Network] = {n.id: n for n in [
    Network("bitcoin", "bitcoin", "utxo", 2, native_asset="BTC"),
    Network("litecoin", "litecoin", "utxo", 4, native_asset="LTC"),
    Network("dogecoin", "dogecoin", "utxo", 20, native_asset="DOGE"),
    Network("dash", "dash", "utxo", 2, native_asset="DASH", default_on=False),
    Network("zcash", "zcash", "utxo", 10, native_asset="ZEC", default_on=False),
    # 10-minute blocks on about 0.4% of Bitcoin's hashrate (3.4 EH/s vs 914 EH/s, blockchair 2026-12-31): 6 blocks,
    # about an hour, so a reorg costs an attacker roughly 7 blocks of rewards. Merchants can ask for more.
    Network("bitcoincash", "bitcoincash", "utxo", 6, native_asset="BCH", default_on=False,
            signer_feature="net_bitcoincash"),
    Network("ethereum", "evm", "evm", 12, chain_id=1, native_asset="ETH"),
    Network("base", "evm", "evm", 20, chain_id=8453, native_asset="ETH-BASE"),
    Network("arbitrum", "evm", "evm", 20, chain_id=42161, native_asset="ETH-ARB"),
    Network("bsc", "evm", "evm", 15, chain_id=56, native_asset="BNB", poa=True),
    Network("polygon", "evm", "evm", 128, chain_id=137, native_asset="POL", poa=True),
    Network("optimism", "evm", "evm", 20, chain_id=10, native_asset="ETH-OP", default_on=False,
            signer_feature="net_optimism"),
    Network("avalanche", "evm", "evm", 4, chain_id=43114, native_asset="AVAX", default_on=False,
            signer_feature="net_avalanche"),  # Snowman: a block the node serves is final
    Network("linea", "evm", "evm", 20, chain_id=59144, native_asset="ETH-LINEA", default_on=False,
            signer_feature="net_linea"),
    Network("tron", "tron", "tron", 19, native_asset="TRX"),
    Network("solana", "solana", "solana", 0, native_asset="SOL"),
    Network("xrpl", "xrpl", "xrpl", 0, native_asset="XRP"),
    # Stellar (2027-01, signer 1.6.0): one hot account, deposits carry a MEMO_ID. A closed ledger is final (SCP has no
    # reorgs). Offered to a live account only while its signer reports net_stellar.
    Network("stellar", "stellar", "stellar", 0, native_asset="XLM", default_on=False, signer_feature="net_stellar"),
    # TON: final once a masterchain block holds the transaction (about a second); toncenter's index serves only
    # those. Live for an account once its signer sends a TON wallet and reports net_ton (max_fee.ton in policy).
    Network("ton", "ton", "ton", 0, native_asset="GRAM", default_on=False, signer_feature="net_ton"),
    # Nano: a block is final once the network confirms it (cemented, usually under a second); the engine reads
    # confirmed blocks only. Live for an account once its signer sends a Nano account and reports net_nano
    # (max_fee.nano in policy; Nano has no fees, so the line is "0").
    Network("nano", "nano", "nano", 0, native_asset="XNO", default_on=False, signer_feature="net_nano"),
    # Bitcoin over Lightning: the merchant's signer runs the wallet (Breez SDK on Spark) and reports payments,
    # final as soon as they settle. Nothing to scan or sweep. On for an account once its signer runs Lightning.
    Network("lightning", "lightning", "lightning", 0, native_asset="BTC-LN", default_on=False),
]}

V2 = "assets_v2"
# The first signer version that reports each feature (for "update your signer" messages).
SIGNER_FEATURE_SINCE = {"assets_v2": "1.5.0", "net_optimism": "1.5.0", "net_avalanche": "1.5.0", "net_linea": "1.5.0",
                        "net_bitcoincash": "1.6.0", "net_stellar": "1.6.0", "net_ton": "1.6.0",
                        "net_nano": "1.7.0"}

ASSETS: dict[str, Asset] = {a.id: a for a in [
    Asset("BTC", "bitcoin", "BTC", 8),
    Asset("LTC", "litecoin", "LTC", 8),
    Asset("DOGE", "dogecoin", "DOGE", 8),
    Asset("DASH", "dash", "DASH", 8),
    Asset("ZEC", "zcash", "ZEC", 8),
    Asset("BCH", "bitcoincash", "BCH", 8),
    Asset("ETH", "ethereum", "ETH", 18),
    Asset("ETH-BASE", "base", "ETH", 18),
    Asset("ETH-ARB", "arbitrum", "ETH", 18),
    Asset("BNB", "bsc", "BNB", 18),
    # POL is gas only (not offered to customers in v1), but the hot wallet must hold it.
    Asset("POL", "polygon", "POL", 18),
    Asset("USDT-ETH", "ethereum", "USDT", 6, "0xdAC17F958D2ee523a2206206994597C13D831ec7"),
    Asset("USDC-ETH", "ethereum", "USDC", 6, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
    Asset("USDT-BSC", "bsc", "USDT", 18, "0x55d398326f99059fF775485246999027B3197955"),
    Asset("USDC-BSC", "bsc", "USDC", 18, "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"),
    Asset("USDT-POLYGON", "polygon", "USDT", 6, "0xc2132D05D31c914a87C6611C10748AEb04B58e8F"),
    Asset("USDC-BASE", "base", "USDC", 6, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    # Added 2027-01 (signer 1.5.0). Each contract is from the issuer's own page (Circle, Tether / USDT0, Sky
    # chainlog, Paxos) and was checked on chain (symbol, decimals) on 2026-12-31.
    Asset("USDC-POLYGON", "polygon", "USDC", 6, "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", V2),  # native, not USDC.e
    Asset("USDC-ARB", "arbitrum", "USDC", 6, "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", V2),      # native, not USDC.e
    Asset("USDT-ARB", "arbitrum", "USDT", 6, "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", V2),      # USDT0 (symbol USD₮0)
    Asset("EURC-ETH", "ethereum", "EURC", 6, "0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c", V2),
    Asset("EURC-BASE", "base", "EURC", 6, "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42", V2),
    Asset("DAI-ETH", "ethereum", "DAI", 18, "0x6B175474E89094C44Da98b954EedeAC495271d0F", V2),
    Asset("PYUSD-ETH", "ethereum", "PYUSD", 6, "0x6c3ea9036406852006290770BEdFcAbA0e23A0e8", V2),
    Asset("ETH-OP", "optimism", "ETH", 18),
    Asset("USDC-OP", "optimism", "USDC", 6, "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"),
    Asset("USDT-OP", "optimism", "USDT", 6, "0x01bFF41798a0BcF287b996046Ca68b395DbC1071"),           # USDT0
    Asset("AVAX", "avalanche", "AVAX", 18),
    Asset("USDC-AVAX", "avalanche", "USDC", 6, "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E"),
    Asset("USDT-AVAX", "avalanche", "USDT", 6, "0x9702230A8Ea53601f5cD2dc00fDBc13d4dF4A8c7"),        # Tether-issued
    Asset("ETH-LINEA", "linea", "ETH", 18),
    Asset("USDC-LINEA", "linea", "USDC", 6, "0x176211869cA2b568f2A7D4EE941E073a821EE1ff"),           # Tether lists no USDT here
    Asset("TRX", "tron", "TRX", 6),
    Asset("USDT-TRON", "tron", "USDT", 6, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"),
    Asset("SOL", "solana", "SOL", 9),
    Asset("USDC-SOL", "solana", "USDC", 6, "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
    Asset("XRP", "xrpl", "XRP", 6),
    # Stellar amounts have 7 decimals (stroops), USDC there too. The contract is CODE:ISSUER (SEP-11). Circle's issuer,
    # from developers.circle.com/stablecoins/usdc-contract-addresses and centre.io/.well-known/stellar.toml, checked on
    # Horizon 2026-12-31 (home_domain circle.com, 2.6M trustlines).
    Asset("XLM", "stellar", "XLM", 7),
    Asset("USDC-XLM", "stellar", "USDC", 7, "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"),
    # Gram (ticker GRAM), formerly Toncoin (TON): ton.org/en/media, "Gram is the name of the token, GRAM its ticker"
    Asset("GRAM", "ton", "GRAM", 9),
    # Tether's jetton master, from tether.to/en/supported-protocols; checked on chain 2026-12-31 (toncenter
    # jetton/masters: decimals 6, symbol USD₮, metadata uri tether.to/usdt-ton.json).
    Asset("USDT-TON", "ton", "USDT", 6, "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
    Asset("BTC-LN", "lightning", "BTC", 8),  # base unit: the satoshi, like BTC
    # Nano: 1 XNO = 10^30 raw (docs.nano.org, "Units"). Amounts reach 39 digits: keep them ints, and display them with
    # to_display (Decimal's default 28 digits would round them).
    Asset("XNO", "nano", "XNO", 30),
]}

# Assets customers can deposit / withdraw (POL is gas only).
CUSTOMER_ASSETS = tuple(a for a in ASSETS if a != "POL")


def to_display(base_units, decimals: int) -> str:
    """Base units as a coin amount, every digit kept ("1.5", "0.000001", "123.456789012345678901234567890123").
    Integer arithmetic: Decimal's default 28-digit precision would round Nano's 31-39 digit raw amounts."""
    n = int(base_units)
    sign, n = ("-" if n < 0 else ""), abs(n)
    whole, frac = divmod(n, 10 ** decimals)
    frac_s = str(frac).rjust(decimals, "0").rstrip("0") if decimals else ""
    return f"{sign}{whole}" + (f".{frac_s}" if frac_s else "")


def quote_base_units(amount_usd, rate, decimals: int) -> int:
    """The base units that cover amount_usd at rate (USD per coin), rounded up. Exact (fractions), so it doesn't
    depend on Decimal's precision: 10^30 raw per XNO would otherwise lose digits."""
    from decimal import Decimal
    from fractions import Fraction
    q = Fraction(Decimal(str(amount_usd))) * 10 ** decimals / Fraction(Decimal(str(rate)))
    return -((-q.numerator) // q.denominator)


def asset(asset_id: str) -> Asset:
    try:
        return ASSETS[asset_id]
    except KeyError:
        raise ValueError(f"unknown asset {asset_id!r}") from None


def network_of(asset_id: str) -> Network:
    return NETWORKS[asset(asset_id).network]


def assets_on(network_id: str) -> list[Asset]:
    return [a for a in ASSETS.values() if a.network == network_id]


def token_by_contract(network_id: str, contract: str) -> Asset | None:
    c = contract.lower()
    for a in assets_on(network_id):
        if a.contract and a.contract.lower() == c:
            return a
    return None
