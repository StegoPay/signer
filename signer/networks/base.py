"""Per-network transaction inspection and signing, inside the merchant's signer.

inspect() must decode the unsigned transaction ITSELF from the raw/structured tx in the payload
and report every movement of value. Never copy amounts or recipients from payload metadata: the
engine may be compromised, the signer is the last line of defence.
"""

from dataclasses import dataclass, field

from stego_core.keys import Wallet
from stego_core.tx import Transfer  # noqa: F401  (re-exported)


class Refuse(Exception):
    """The job breaks policy or can't be decoded; the reason is sent back to the engine."""


@dataclass
class Inspection:
    transfers: list[Transfer]   # every output / recipient, including change to the hot address
    fee: int                    # most the tx can pay in fees, native base units
    signing_paths: list[str]    # derivation paths of every key that must sign
    fee_payer_path: str | None = None
    extra: dict = field(default_factory=dict)


class NetworkSigner:
    family: str = ""
    networks: tuple[str, ...] = ()

    def inspect(self, network: str, kind: str, tx: dict, wallet: Wallet) -> Inspection:
        raise NotImplementedError

    def sign(self, network: str, kind: str, tx: dict, wallet: Wallet, inspection: Inspection) -> dict:
        """Return the `signed` object the engine's adapter.accept_signed() expects."""
        raise NotImplementedError


_REGISTRY: dict[str, NetworkSigner] = {}


def register(ns: NetworkSigner) -> None:
    for n in ns.networks:
        _REGISTRY[n] = ns


def signer_for(network: str) -> NetworkSigner:
    try:
        return _REGISTRY[network]
    except KeyError:
        raise Refuse(f"this signer does not support {network}") from None


def registered() -> dict[str, NetworkSigner]:
    return dict(_REGISTRY)
