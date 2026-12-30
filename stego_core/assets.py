"""Networks and assets stegopay supports. Shared by the engine and the signer.

Contract addresses are checked live by scripts/check_assets.py (symbol + decimals
on chain); run it after editing this file.
"""

from dataclasses import dataclass, field

# Key families: every network in a family shares derivation paths and addresses.
FAMILIES = ("bitcoin", "litecoin", "dogecoin", "evm", "tron", "solana", "xrpl", "dash", "zcash")


@dataclass(frozen=True)
class Network:
    id: str
    family: str
    kind: str  # utxo | evm | tron | solana | xrpl | lightning
    confirmations: int  # default before deposit.confirmed (solana/xrpl: finalized/validated)
    chain_id: int | None = None
    native_asset: str = ""
    poa: bool = False  # EVM chains that need the POA extraData middleware
    # False: a family added after launch. It goes live for an account once that account's signer sends
    # its keys (engine/tenants.py _switch_on_family); an operator can also enable it (admin enable-network).
    default_on: bool = True


@dataclass(frozen=True)
class Asset:
    id: str
    network: str
    symbol: str
    decimals: int
    contract: str | None = None  # ERC20/TRC20 contract or SPL mint; None = native coin

    @property
    def native(self) -> bool:
        return self.contract is None


NETWORKS: dict[str, Network] = {n.id: n for n in [
    Network("bitcoin", "bitcoin", "utxo", 2, native_asset="BTC"),
    Network("litecoin", "litecoin", "utxo", 4, native_asset="LTC"),
    Network("dogecoin", "dogecoin", "utxo", 20, native_asset="DOGE"),
    Network("dash", "dash", "utxo", 2, native_asset="DASH", default_on=False),
    Network("zcash", "zcash", "utxo", 10, native_asset="ZEC", default_on=False),
    Network("ethereum", "evm", "evm", 12, chain_id=1, native_asset="ETH"),
    Network("base", "evm", "evm", 20, chain_id=8453, native_asset="ETH-BASE"),
    Network("arbitrum", "evm", "evm", 20, chain_id=42161, native_asset="ETH-ARB"),
    Network("bsc", "evm", "evm", 15, chain_id=56, native_asset="BNB", poa=True),
    Network("polygon", "evm", "evm", 128, chain_id=137, native_asset="POL", poa=True),
    Network("tron", "tron", "tron", 19, native_asset="TRX"),
    Network("solana", "solana", "solana", 0, native_asset="SOL"),
    Network("xrpl", "xrpl", "xrpl", 0, native_asset="XRP"),
    # Bitcoin over Lightning: the merchant's signer runs the wallet (Breez SDK on Spark) and reports payments,
    # final as soon as they settle. Nothing to scan or sweep. On for an account once its signer runs Lightning.
    Network("lightning", "lightning", "lightning", 0, native_asset="BTC-LN", default_on=False),
]}

ASSETS: dict[str, Asset] = {a.id: a for a in [
    Asset("BTC", "bitcoin", "BTC", 8),
    Asset("LTC", "litecoin", "LTC", 8),
    Asset("DOGE", "dogecoin", "DOGE", 8),
    Asset("DASH", "dash", "DASH", 8),
    Asset("ZEC", "zcash", "ZEC", 8),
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
    Asset("TRX", "tron", "TRX", 6),
    Asset("USDT-TRON", "tron", "USDT", 6, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"),
    Asset("SOL", "solana", "SOL", 9),
    Asset("USDC-SOL", "solana", "USDC", 6, "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
    Asset("XRP", "xrpl", "XRP", 6),
    Asset("BTC-LN", "lightning", "BTC", 8),  # base unit: the satoshi, like BTC
]}

# Assets customers can deposit / withdraw (POL is gas only).
CUSTOMER_ASSETS = tuple(a for a in ASSETS if a != "POL")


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
