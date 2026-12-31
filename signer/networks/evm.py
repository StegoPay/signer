"""EVM signing (ethereum, base, arbitrum, bsc, polygon, optimism, avalanche, linea) inside the merchant's signer.

inspect() reads only the unsigned tx fields themselves: chain id, to, value, data, gas, fee.
Plain transfers of the native coin, or exactly ERC-20 transfer(address,uint256) on a known
asset contract. Anything else is refused.
"""

from eth_account import Account
from eth_utils import keccak, to_checksum_address

from stego_core.assets import NETWORKS, token_by_contract
from signer.networks.base import Inspection, NetworkSigner, Refuse, Transfer, register

EVM_NETWORKS = ("ethereum", "base", "arbitrum", "bsc", "polygon", "optimism", "avalanche", "linea")
TRANSFER_SELECTOR = "a9059cbb"
_ALLOWED_KEYS = {"type", "chainId", "nonce", "to", "value", "data", "gas", "maxFeePerGas",
                 "maxPriorityFeePerGas", "gasPrice", "from"}


def _q(x, name) -> int:
    if not isinstance(x, str) or not x.startswith("0x"):
        raise Refuse(f"{name} must be a 0x-hex quantity")
    try:
        return int(x, 16) if x != "0x" else 0
    except ValueError:
        raise Refuse(f"bad {name}") from None


def _addr(a, name) -> str:
    if not isinstance(a, str) or len(a) != 42 or not a.startswith("0x"):
        raise Refuse(f"bad {name} address")
    try:
        return to_checksum_address(a)
    except ValueError:
        raise Refuse(f"bad {name} address") from None


def parse_unsigned(network: str, u: dict) -> dict:
    if not isinstance(u, dict) or set(u) - _ALLOWED_KEYS:
        raise Refuse("unexpected fields in transaction")
    chain_id = NETWORKS[network].chain_id
    if u.get("chainId") != chain_id:
        raise Refuse(f"chainId {u.get('chainId')} is not {network} ({chain_id})")
    t = u.get("type")
    out = {"type": t, "chainId": chain_id, "nonce": _q(u.get("nonce"), "nonce"), "gas": _q(u.get("gas"), "gas"),
           "to": _addr(u.get("to"), "to"), "value": _q(u.get("value"), "value"), "from": _addr(u.get("from"), "from")}
    data = u.get("data", "0x")
    if not isinstance(data, str) or not data.startswith("0x"):
        raise Refuse("bad data")
    try:
        bytes.fromhex(data[2:])
    except ValueError:
        raise Refuse("bad data") from None
    out["data"] = data.lower()
    if t == 2:
        if "gasPrice" in u:
            raise Refuse("type-2 tx with gasPrice")
        out["maxFeePerGas"] = _q(u.get("maxFeePerGas"), "maxFeePerGas")
        out["maxPriorityFeePerGas"] = _q(u.get("maxPriorityFeePerGas"), "maxPriorityFeePerGas")
        if out["maxPriorityFeePerGas"] > out["maxFeePerGas"]:
            raise Refuse("priority fee above max fee")
    elif t == 0:
        if "maxFeePerGas" in u or "maxPriorityFeePerGas" in u:
            raise Refuse("legacy tx with EIP-1559 fees")
        out["gasPrice"] = _q(u.get("gasPrice"), "gasPrice")
    else:
        raise Refuse("only type 0 and type 2 transactions")
    if out["gas"] <= 0:
        raise Refuse("gas must be positive")
    return out


def transfers_of(network: str, p: dict) -> list[Transfer]:
    data = p["data"][2:]
    if data == "":
        if p["value"] <= 0:
            raise Refuse("transfer of nothing")
        return [Transfer(p["to"], NETWORKS[network].native_asset, p["value"])]
    asset = token_by_contract(network, p["to"])
    if not asset:
        raise Refuse(f"{p['to']} is not a known token contract on {network}")
    if p["value"] != 0:
        raise Refuse("token transfer must not carry native value")
    if len(data) != 8 + 64 + 64 or data[:8] != TRANSFER_SELECTOR:
        raise Refuse("only ERC-20 transfer(address,uint256) is allowed")
    word = data[8:72]
    if word[:24] != "0" * 24:
        raise Refuse("bad recipient encoding")
    amount = int(data[72:], 16)
    if amount <= 0:
        raise Refuse("token transfer of nothing")
    return [Transfer(to_checksum_address("0x" + word[24:]), asset.id, amount)]


class EvmSigner(NetworkSigner):
    family = "evm"
    networks = EVM_NETWORKS

    def inspect(self, network, kind, tx, wallet) -> Inspection:
        p = parse_unsigned(network, tx.get("unsigned"))
        path = tx.get("from_path")
        try:
            key = wallet.key_at("evm", path)
        except (ValueError, TypeError):
            raise Refuse(f"{path!r} is not one of your deposit or hot keys") from None
        if key.address.lower() != p["from"].lower():
            raise Refuse("from address is not the key at from_path")
        fee = p["gas"] * (p["maxFeePerGas"] if p["type"] == 2 else p["gasPrice"])
        return Inspection(transfers_of(network, p), fee, [path], extra={"parsed": p})

    def sign(self, network, kind, tx, wallet, insp) -> dict:
        p = insp.extra["parsed"]
        key = wallet.key_at("evm", tx["from_path"])
        fields = {"chainId": p["chainId"], "nonce": p["nonce"], "to": p["to"], "value": p["value"],
                  "data": p["data"], "gas": p["gas"]}
        if p["type"] == 2:
            fields.update(type=2, maxFeePerGas=p["maxFeePerGas"], maxPriorityFeePerGas=p["maxPriorityFeePerGas"],
                          accessList=[])
        else:
            fields["gasPrice"] = p["gasPrice"]
        st = Account.sign_transaction(fields, key.private_key)
        raw = bytes(st.raw_transaction)
        return {"raw": "0x" + raw.hex(), "txid": "0x" + keccak(raw).hex()}


register(EvmSigner())
