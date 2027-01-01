"""The merchant's policy file (policy.yaml). Anything not allowed here is refused."""

import hashlib
import json

import yaml

from stego_core.assets import ASSETS, NETWORKS


class PolicyError(ValueError):
    pass


# Older policy files have no daily fee / top-up budgets. They still get one, so a compromised engine can't spend
# gas without limit: this many times the per-transaction cap, per rolling 24 h. Set the real numbers in policy.yaml.
LEGACY_BUDGET_MULTIPLE = 200


def _int(v, what) -> int:
    try:
        n = int(str(v))
    except ValueError:
        raise PolicyError(f"{what} must be a whole number of base units") from None
    if n < 0:
        raise PolicyError(f"{what} must not be negative")
    return n


def _keys_block(block) -> dict[str, dict]:
    """keys:                                 (absent = the seed for everything, as before)
         dogecoin: { hot: seed, deposits: [seed, imported] }
         litecoin: { hot: "imported:ltc1q...", deposits: [seed, imported] }
    Which keys may sign on a network. Imported deposit keys sign sweeps only where this lists them. hot: imported:<a>
    makes that imported hot key the network's one hot wallet: sweeps go to it, payouts come from it, and the seed's
    hot wallet signs nothing there (signer/keyring.py checks the key exists)."""
    from stego_core.imported import IMPORT_FAMILIES
    if block is None:
        return {}
    if not isinstance(block, dict):
        raise PolicyError("keys: must be a mapping of network -> {hot, deposits}")
    out = {}
    for n, c in block.items():
        if n not in NETWORKS:
            raise PolicyError(f"unknown network {n} in keys")
        if NETWORKS[n].family not in IMPORT_FAMILIES:
            raise PolicyError(f"keys.{n}: {n} can't use imported keys in this signer version")
        if not isinstance(c, dict):
            raise PolicyError(f"keys.{n} must be a mapping with hot and deposits")
        hot = c.get("hot", "seed")
        if hot != "seed":
            from stego_core.imported import is_ref
            if not (is_ref(hot) and len(hot) <= 120 and " " not in hot):
                raise PolicyError(f"keys.{n}.hot must be seed or imported:<address of an imported hot key>")
        deps = c.get("deposits", ["seed"])
        if not isinstance(deps, list) or not deps or any(d not in ("seed", "imported") for d in deps):
            raise PolicyError(f"keys.{n}.deposits must list seed and/or imported")
        out[n] = {"hot": hot, "deposits": frozenset(deps)}
    return out


class Policy:
    def __init__(self, data: dict):
        if not isinstance(data, dict) or data.get("version") != 1:
            raise PolicyError("policy.yaml must have version: 1")
        self.auth_secret = str(data.get("withdrawal_auth_secret") or "")
        if len(self.auth_secret) < 32 or self.auth_secret.startswith("PASTE"):
            raise PolicyError("withdrawal_auth_secret missing or too short (32+ characters)")
        self.allowed_assets = set(data.get("allowed_assets") or [])
        for a in self.allowed_assets:
            if a not in ASSETS:
                raise PolicyError(f"unknown asset {a} in allowed_assets")
        self.caps: dict[str, tuple[int, int]] = {}
        for a, c in (data.get("withdrawals") or {}).items():
            if a not in ASSETS:
                raise PolicyError(f"unknown asset {a} in withdrawals")
            self.caps[a] = (_int(c.get("max_per_withdrawal"), f"{a}.max_per_withdrawal"),
                            _int(c.get("max_per_24h"), f"{a}.max_per_24h"))
        # max_fee applies to every transaction the signer signs (sweeps, top-ups, withdrawals).
        # `sweeps: max_fee:` is accepted for older policy files.
        fees = data.get("max_fee") or (data.get("sweeps") or {}).get("max_fee") or {}
        self.max_fee = {n: _int(v, f"max_fee.{n}") for n, v in fees.items()}
        self.max_topup = {n: _int(v, f"gas_topup.max_amount.{n}")
                          for n, v in ((data.get("gas_topup") or {}).get("max_amount") or {}).items()}
        # rolling 24 h totals: every fee the signer agrees to pay, and every gas top-up it sends
        self.max_fee_24h = {n: _int(v, f"max_fee_per_24h.{n}") for n, v in (data.get("max_fee_per_24h") or {}).items()}
        self.max_topup_24h = {n: _int(v, f"gas_topup.max_per_24h.{n}")
                              for n, v in ((data.get("gas_topup") or {}).get("max_per_24h") or {}).items()}
        self.cold: dict[str, set[str]] = {}
        for n, addrs in (data.get("cold_addresses") or {}).items():
            if n not in NETWORKS:
                raise PolicyError(f"unknown network {n} in cold_addresses")
            self.cold[n] = {str(a) for a in addrs or []}
        for n in list(self.max_fee) + list(self.max_topup) + list(self.max_fee_24h) + list(self.max_topup_24h):
            if n not in NETWORKS:
                raise PolicyError(f"unknown network {n}")
        self.keys = _keys_block(data.get("keys"))
        self.digest = hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()[:16]

    @classmethod
    def load(cls, path: str) -> "Policy":
        with open(path) as f:
            return cls(yaml.safe_load(f))

    def asset_allowed(self, asset: str) -> bool:
        return asset in self.allowed_assets

    def fee_cap(self, network: str) -> int:
        """Highest fee any one transaction on this network may pay. Missing = refuse everything."""
        return self.max_fee.get(network, -1)

    def topup_cap(self, network: str) -> int:
        return self.max_topup.get(network, -1)

    def fee_budget(self, network: str) -> int:
        """Most this signer pays in network fees on this network per rolling 24 h. -1 = refuse everything."""
        if network in self.max_fee_24h:
            return self.max_fee_24h[network]
        cap = self.fee_cap(network)
        return cap * LEGACY_BUDGET_MULTIPLE if cap >= 0 else -1

    def topup_budget(self, network: str) -> int:
        """Most this signer sends as gas top-ups on this network per rolling 24 h. -1 = refuse everything."""
        if network in self.max_topup_24h:
            return self.max_topup_24h[network]
        cap = self.topup_cap(network)
        return cap * LEGACY_BUDGET_MULTIPLE if cap >= 0 else -1

    def withdrawal_caps(self, asset: str) -> tuple[int, int] | None:
        return self.caps.get(asset)

    def deposit_sources(self, network: str) -> set[str]:
        """Which keys may sign sweeps on this network: "seed" (always) and "imported" when the keys: block says so."""
        return set(self.keys.get(network, {}).get("deposits", {"seed"}))

    def hot_ref(self, network: str) -> str:
        return self.keys.get(network, {}).get("hot", "seed")

    def is_cold(self, network: str, address: str) -> bool:
        cold = self.cold.get(network, set())
        if NETWORKS[network].family == "evm":
            return address.lower() in {c.lower() for c in cold}
        if network == "nano":  # nano_ or xrb_, one account
            from stego_core import nano
            try:
                return nano.canonical(address) in {nano.canonical(c) for c in cold if nano.valid_account(c)}
            except ValueError:
                return False
        return address in cold
