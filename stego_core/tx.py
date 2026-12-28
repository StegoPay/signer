"""Types shared by the engine and the signer."""

from dataclasses import dataclass


@dataclass
class Transfer:
    to: str
    asset: str          # asset id, e.g. "USDT-TRON"
    amount: int         # base units
    destination_tag: int | None = None
