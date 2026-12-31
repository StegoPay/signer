"""UTXO network parameters and address/script helpers, shared by the engine and the signer."""

from embit import base58, bech32
from embit.script import Script
from embit.transaction import Transaction

from stego_core import bch, zcash

# ------------------------------------------------------------------ network parameters
PARAMS = {
    "bitcoin": {"p2pkh": b"\x00", "p2sh": b"\x05", "bech32": "bc", "segwit": True, "dust": 546,
                "min_rate": 1.0, "max_rate": 200.0, "max_fee": 20_000, "asset": "BTC"},
    "litecoin": {"p2pkh": b"\x30", "p2sh": b"\x32", "p2sh_alt": b"\x05", "bech32": "ltc", "segwit": True,
                 "dust": 1_000, "min_rate": 1.0, "max_rate": 100.0, "max_fee": 100_000, "asset": "LTC"},
    # Dogecoin Core 1.14.6+: 0.01 DOGE/kB recommended relay fee (= 1000 sat/byte), 0.01 DOGE dust
    "dogecoin": {"p2pkh": b"\x1e", "p2sh": b"\x16", "bech32": None, "segwit": False, "dust": 1_000_000,
                 "min_rate": 1000.0, "max_rate": 20_000.0, "max_fee": 200_000_000, "asset": "DOGE"},
    # Dash Core: 1 duff/byte relay fee (insight.dash.org relayfee 0.00001 DASH/kB, checked 2026-12-30), no segwit
    "dash": {"p2pkh": b"\x4c", "p2sh": b"\x10", "bech32": None, "segwit": False, "dust": 1_000,
             "min_rate": 1.0, "max_rate": 50.0, "max_fee": 100_000, "asset": "DASH"},
    # Zcash transparent (stego_core/zcash.py): fees are ZIP 317 conventional fees, so the "rate" here is a
    # multiple of the conventional fee, not sat/vB. Addresses: t1 / t3, and tex (ZIP 320) as a destination.
    "zcash": {"p2pkh": None, "p2sh": None, "bech32": None, "segwit": False, "dust": 5_000,
              "min_rate": 1.0, "max_rate": float(zcash.WEIGHT_RATIO_CAP), "max_fee": 100_000, "asset": "ZEC",
              "zip317": True},
    # Bitcoin Cash (stego_core/bch.py): CashAddr only, signatures with SIGHASH_ALL|SIGHASH_FORKID (0x41). BCHN relays
    # at 1 sat/byte (minrelaytxfee 1000 sat/kB; the default Fulcrum servers answer 0.00001 BCH/kB). Its dust limit is
    # 546 sat for P2PKH and 576 for P2SH32 outputs (policy.cpp: 3 x (output + 148 bytes) at 1 sat/byte), so 1,000.
    "bitcoincash": {"p2pkh": None, "p2sh": None, "bech32": None, "segwit": False, "dust": 1_000,
                    "min_rate": 1.0, "max_rate": 10.0, "max_fee": 100_000, "asset": "BCH", "forkid": True,
                    "tx_version": 2},
}

def script_for_address(network: str, address: str) -> Script:
    """Locking script for an address of this network. Raises ValueError if it isn't one."""
    p = PARAMS[network]
    if network == "zcash":
        return Script(zcash.script_for_address(address))
    if network == "bitcoincash":
        return Script(bch.script_for_address(address))
    if not isinstance(address, str) or not 20 <= len(address) <= 100:
        raise ValueError("bad address")
    hrp = p["bech32"]
    if hrp and address.lower().startswith(hrp + "1"):
        if address != address.lower() and address != address.upper():
            raise ValueError("mixed-case bech32")
        ver, prog = bech32.decode(hrp, address.lower())
        if ver is None or prog is None:
            raise ValueError("bad bech32 address")
        prog = bytes(prog)
        if ver == 0 and len(prog) in (20, 32):
            return Script(bytes([0, len(prog)]) + prog)
        if ver == 1 and len(prog) == 32 and network == "bitcoin":
            return Script(bytes([0x51, 32]) + prog)
        raise ValueError("unsupported witness program")
    try:
        raw = base58.decode_check(address)
    except Exception:
        raise ValueError("bad base58 address") from None
    if len(raw) != 21:
        raise ValueError("bad address length")
    ver, h = raw[:1], raw[1:]
    if ver == p["p2pkh"]:
        return Script(b"\x76\xa9\x14" + h + b"\x88\xac")
    if ver == p["p2sh"] or ver == p.get("p2sh_alt"):
        return Script(b"\xa9\x14" + h + b"\x87")
    raise ValueError("address is for another network")


def address_for_script(network: str, script: Script) -> str:
    p = PARAMS[network]
    if network == "zcash":
        return zcash.address_for_script(script.data)
    if network == "bitcoincash":
        return bch.address_for_script(script.data)
    t = script.script_type()
    d = script.data
    if t == "p2pkh":
        return base58.encode_check(p["p2pkh"] + d[3:23])
    if t == "p2sh":
        return base58.encode_check(p["p2sh"] + d[2:22])
    if t in ("p2wpkh", "p2wsh") and p["bech32"]:
        return bech32.encode(p["bech32"], 0, d[2:])
    if t == "p2tr" and network == "bitcoin":
        return bech32.encode(p["bech32"], 1, d[2:])
    raise ValueError(f"no address form for {t} on {network}")


def same_destination(network: str, a: str, b: str) -> bool:
    """Both addresses pay the same script (CashAddr has several spellings of one address: prefix or not, upper case,
    token-aware). False if either isn't an address of this network."""
    try:
        return script_for_address(network, a).data == script_for_address(network, b).data
    except (ValueError, TypeError):
        return False


def compute_txid(raw_hex: str) -> str:
    tx = Transaction.parse(bytes.fromhex(raw_hex))
    return tx.txid().hex()
