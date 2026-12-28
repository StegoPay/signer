"""Signer-side counterpart of tests/fakechain.py (same JSON tx format)."""

from stego_core.assets import NETWORKS
from signer.networks.base import Inspection, NetworkSigner, Refuse, Transfer


class FakeNetworkSigner(NetworkSigner):
    family = "evm"
    networks = ("ethereum",)
    asset_of = None  # optional override: tx -> asset id

    def inspect(self, network, kind, tx, wallet):
        hot = wallet.hot_key("evm")
        if tx.get("from", "").lower() == hot.address.lower():
            path = hot.path
        else:
            path = None
            for i in range(50):
                k = wallet.deposit_key("evm", i)
                if k.address.lower() == tx.get("from", "").lower():
                    path = k.path
            if not path:
                raise Refuse("from address is not mine")
        asset = tx.get("asset") or (NETWORKS[network].native_asset if tx["op"] == "gas" else "USDT-ETH")
        return Inspection([Transfer(tx["to"], asset, int(tx["amount"]), tx.get("tag"))], int(tx.get("fee", 100)),
                          [path])

    def sign(self, network, kind, tx, wallet, insp):
        return {"tx": tx}
