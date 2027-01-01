"""Importing this package registers every network signer that is installed."""

import importlib
import logging

for _m in ("evm", "utxo", "zcash", "tron", "solana", "xrpl", "stellar", "ton", "nano"):
    try:
        importlib.import_module(f"signer.networks.{_m}")
    except ModuleNotFoundError as e:  # a network module not shipped in this build
        if e.name != f"signer.networks.{_m}":
            raise
        logging.getLogger("cdp.signer").warning("network module %s not available", _m)
