"""Stellar helpers shared by the engine and the signer (stellar-sdk).

Amounts: Stellar has 7 decimals for every asset; base units are stroops. Horizon writes amounts as decimal strings
("10.2500000"); these are turned into integers exactly or refused, never through floats.
"""

import re

from stellar_sdk import Asset as SdkAsset, Network, StrKey
from stellar_sdk import xdr as X

from stego_core.assets import assets_on

# Signer and engine only ever use the public network. The passphrase is not part of the XDR: it is fixed here, so an
# engine can't get a signature that is valid on another network.
PASSPHRASE = Network.PUBLIC_NETWORK_PASSPHRASE
STROOPS = 10**7
MAX_LIMIT = "922337203685.4775807"        # ChangeTrust's largest limit (int64 stroops): "no limit"
UINT64 = 2**64 - 1
_AMOUNT = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]{1,7})?$")
_DIGITS = re.compile(r"^(0|[1-9][0-9]{0,19})$")


def to_stroops(amount) -> int:
    if not isinstance(amount, str) or not _AMOUNT.match(amount):
        raise ValueError(f"bad Stellar amount {amount!r}")
    whole, _, frac = amount.partition(".")
    n = int(whole) * STROOPS + int((frac + "0000000")[:7])
    if n > 2**63 - 1:
        raise ValueError("Stellar amount too large")
    return n


def from_stroops(n: int) -> str:
    if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n <= 2**63 - 1:
        raise ValueError("bad stroops")
    return f"{n // STROOPS}.{n % STROOPS:07d}"


def valid_account(address) -> bool:
    """A plain account (G...). Muxed M... addresses are refused: payouts take the G address and a memo."""
    return isinstance(address, str) and StrKey.is_valid_ed25519_public_key(address)


def memo_tag(memo_type, memo) -> int | None:
    """The customer number a deposit's memo carries. MEMO_ID is what we hand out; a MEMO_TEXT that is exactly the
    same number (no sign, spaces or leading zeros) is taken too, since many wallets only offer a text memo. Anything
    else (hash, return, other text, none) is no number: the deposit is not credited, like an XRP payment with no tag."""
    if memo_type == "id" and isinstance(memo, str) and _DIGITS.match(memo):
        v = int(memo)
    elif memo_type == "text" and isinstance(memo, str) and _DIGITS.match(memo):
        v = int(memo)
    else:
        return None
    return v if v <= UINT64 else None


def asset_id_for(asset_type, code, issuer) -> str | None:
    """Our asset id for a Horizon (asset_type, asset_code, asset_issuer), or None for any other asset."""
    if asset_type == "native":
        return "XLM"
    for a in assets_on("stellar"):
        if a.contract and asset_type == ("credit_alphanum4" if len(a.contract.split(":")[0]) <= 4
                                         else "credit_alphanum12") and a.contract == f"{code}:{issuer}":
            return a.id
    return None


def sdk_asset(asset_id: str) -> SdkAsset:
    for a in assets_on("stellar"):
        if a.id == asset_id:
            if a.contract is None:
                return SdkAsset.native()
            code, issuer = a.contract.split(":")
            return SdkAsset(code, issuer)
    raise ValueError(f"{asset_id} is not a Stellar asset")


def asset_id_of_sdk(asset: SdkAsset) -> str | None:
    if asset.is_native():
        return "XLM"
    return asset_id_for(asset.type, asset.code, asset.issuer)


# Readable reasons for the operation results a payout can fail with (stellar-core OperationResultCode names).
REASONS = {
    "PAYMENT_NO_TRUST": "the recipient has no trustline for this asset; it must add one before it can receive it",
    "PAYMENT_NOT_AUTHORIZED": "the recipient's trustline is not authorized by the issuer",
    "PAYMENT_LINE_FULL": "the recipient's trustline limit is too low for this amount",
    "PAYMENT_NO_DESTINATION": "the recipient account does not exist",
    "PAYMENT_UNDERFUNDED": "the hot wallet did not have enough",
    "PAYMENT_SRC_NO_TRUST": "the hot wallet has no trustline for this asset",
    "PAYMENT_NO_ISSUER": "the asset's issuer does not exist",
    "CREATE_ACCOUNT_ALREADY_EXIST": "the recipient account was created meanwhile; send again",
    "CREATE_ACCOUNT_UNDERFUNDED": "the hot wallet did not have enough",
    "CREATE_ACCOUNT_LOW_RESERVE": "the amount is below the minimum balance a new account needs",
    "CHANGE_TRUST_LOW_RESERVE": "the hot wallet cannot cover the trustline's reserve",
}


def result_codes(result_xdr: str) -> tuple[str, list[str]]:
    """(transaction code, operation codes) from a TransactionResult XDR, e.g. ("txFAILED", ["PAYMENT_NO_TRUST"])."""
    r = X.TransactionResult.from_xdr(result_xdr).result
    code, results = r.code, r.results
    if r.inner_result_pair is not None:  # fee bump: the inner transaction's codes are the ones that matter
        code, results = r.inner_result_pair.result.result.code, r.inner_result_pair.result.result.results
    ops = []
    for o in results or []:
        if o.code != X.OperationResultCode.opINNER or o.tr is None:
            ops.append(o.code.name)
            continue
        inner = next((v for k, v in vars(o.tr).items() if k != "type" and v is not None), None)
        ops.append(inner.code.name if inner is not None and hasattr(inner, "code") else o.tr.type.name)
    return code.name, ops


def explain(result_xdr: str) -> str:
    try:
        tx, ops = result_codes(result_xdr)
    except Exception:
        return "unreadable result"
    why = [f"{REASONS[o]} ({o})" for o in ops if o in REASONS]
    return "; ".join(why) if why else ", ".join([tx] + [o for o in ops if not o.endswith("SUCCESS")])
