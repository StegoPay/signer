"""The merchant's policy file (policy.yaml). Anything not allowed here is refused."""

import hashlib
import json

import yaml

from stego_core.assets import ASSETS, NETWORKS


class PolicyError(ValueError):
    pass


def _int(v, what) -> int:
    try:
        n = int(str(v))
    except ValueError:
        raise PolicyError(f"{what} must be a whole number of base units") from None
    if n < 0:
        raise PolicyError(f"{what} must not be negative")
    return n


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
        self.cold: dict[str, set[str]] = {}
        for n, addrs in (data.get("cold_addresses") or {}).items():
            if n not in NETWORKS:
                raise PolicyError(f"unknown network {n} in cold_addresses")
            self.cold[n] = {str(a) for a in addrs or []}
        for n in list(self.max_fee) + list(self.max_topup):
            if n not in NETWORKS:
                raise PolicyError(f"unknown network {n}")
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

    def withdrawal_caps(self, asset: str) -> tuple[int, int] | None:
        return self.caps.get(asset)

    def is_cold(self, network: str, address: str) -> bool:
        cold = self.cold.get(network, set())
        if NETWORKS[network].family == "evm":
            return address.lower() in {c.lower() for c in cold}
        return address in cold
