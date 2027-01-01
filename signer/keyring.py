"""The signer's keys: the seed's (stego_core.keys.Wallet) plus imported deposit keys (signer/imported.py).

Network modules look keys up only through key_at / hot_key / deposit_key, so a Keyring stands in for the Wallet and
they don't change. An imported key is named "imported:<address>" and only ever signs sweeps (signer/core.py checks
is_deposit_ref): withdrawals and gas top-ups still need the seed's hot key.
"""

from stego_core import imported as ik
from stego_core.assets import NETWORKS
from stego_core.keys import KeyPair, Wallet, deposit_path, hot_path
from signer import imported as keystore
from signer.policy import Policy


class Keyring:
    def __init__(self, wallet: Wallet, imported: list, policy: Policy):
        self.wallet = wallet
        self.policy = policy
        self._imported = {(k.family, k.address): k for k in imported}

    # ---- the Wallet interface the network modules use
    def key_at(self, family: str, path: str) -> KeyPair:
        if ik.is_ref(path):
            k = self._imported.get((family, ik.address_of(path)))
            if k is None:
                raise ValueError(f"{path} is not an imported key of this signer for {family}")
            return k.keypair()
        return self.wallet.key_at(family, path)

    def hot_key(self, family: str, network: str | None = None) -> KeyPair:
        # one hot wallet per family, the seed's (policy.yaml keys: hot: seed); per-network overrides come later
        return self.wallet.hot_key(family)

    def deposit_key(self, family: str, index: int) -> KeyPair:
        return self.wallet.deposit_key(family, index)

    def export(self) -> dict:
        return self.wallet.export()

    def account_xpub(self, family: str) -> str:
        return self.wallet.account_xpub(family)

    # ---- imported keys
    def is_deposit_ref(self, network: str, path: str) -> bool:
        """May a sweep on `network` be signed with this key? Seed deposit paths as before; an imported key only when
        it is a deposit key of this family, lists this network, and policy.yaml allows imported deposits here."""
        family = NETWORKS[network].family
        if not ik.is_ref(path):
            return is_seed_deposit_path(family, path) and "seed" in self.policy.deposit_sources(network)
        k = self._imported.get((family, ik.address_of(path)))
        return bool(k) and k.role == "deposit" and network in k.networks \
            and "imported" in self.policy.deposit_sources(network)

    def inventory(self) -> list[dict]:
        """Public data only: what the engine needs to match the merchant's address list against."""
        return [{"address": k.address, "family": k.family, "networks": list(k.networks), "role": k.role}
                for k in self._imported.values()]

    def inventory_digest(self) -> str:
        return keystore.digest(self._imported.values())

    def __len__(self) -> int:
        return len(self._imported)


def is_seed_deposit_path(family: str, path: str) -> bool:
    if family == "nano":   # m/44'/165'/{i}' with i >= 1 (0 is the hot account)
        parts = path.split("/")
        return len(parts) == 4 and parts[:3] == ["m", "44'", "165'"] and parts[3].endswith("'") \
            and parts[3][:-1].isdigit() and parts[3][:-1] == str(int(parts[3][:-1])) and 1 <= int(parts[3][:-1]) < 2**31
    try:
        prefix = deposit_path(family, 0)[:-1]
    except ValueError:
        return False
    if family == "solana":
        parts = path.split("/")
        return len(parts) == 5 and parts[:3] == ["m", "44'", "501'"] and parts[4] == "0'" \
            and parts[3].endswith("'") and parts[3][:-1].isdigit() and path != hot_path(family)
    return path.startswith(prefix) and path[len(prefix):].isdigit()
