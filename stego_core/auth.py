"""HMACs shared by the engine, the signer and merchant backends.

withdrawal authorization: made by the merchant backend with a secret the engine
never sees; verified by the signer against the transaction it decoded itself.
webhook signature: made by the engine with the tenant's webhook secret.
"""

import hashlib
import hmac
import re

_AMOUNT = re.compile(r"^(0|[1-9][0-9]*)$")
_TAG = re.compile(r"^(|0|[1-9][0-9]{0,9})$")
WEBHOOK_TOLERANCE = 300


def _field(name: str, value: str) -> str:
    if not isinstance(value, str) or not value or "|" in value or any(ord(c) < 33 for c in value):
        raise ValueError(f"bad {name}")
    return value


def canonical_withdrawal(withdrawal_id: str, asset: str, to: str,
                         destination_tag: str | int | None, amount: str | int, max_fee: str | int | None = None) -> str:
    """v1 without max_fee. v2 appends max_fee: the most network fee (base units) this payout may cost, so a
    backend that charges its user a fixed fee can stop a payee from pushing the fee up (Lightning)."""
    amount = str(amount)
    tag = "" if destination_tag is None else str(destination_tag)
    if not _AMOUNT.match(amount) or amount == "0":
        raise ValueError("bad amount")
    if not _TAG.match(tag) or (tag and int(tag) > 0xFFFFFFFF):
        raise ValueError("bad destination_tag")
    fields = [_field("withdrawal_id", withdrawal_id), _field("asset", asset), _field("to", to), tag, amount]
    if max_fee is None:
        return "|".join(["v1", *fields])
    max_fee = str(max_fee)
    if not _AMOUNT.match(max_fee):
        raise ValueError("bad max_fee")
    return "|".join(["v2", *fields, max_fee])


def withdrawal_authorization(secret: str, withdrawal_id: str, asset: str, to: str,
                             destination_tag, amount, max_fee=None) -> str:
    msg = canonical_withdrawal(withdrawal_id, asset, to, destination_tag, amount, max_fee)
    return hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()


def verify_withdrawal_authorization(secret: str, authorization: str, withdrawal_id: str,
                                    asset: str, to: str, destination_tag, amount, max_fee=None) -> bool:
    try:
        want = withdrawal_authorization(secret, withdrawal_id, asset, to, destination_tag, amount, max_fee)
    except ValueError:
        return False
    return isinstance(authorization, str) and hmac.compare_digest(want, authorization.lower())


def sign_webhook(secret: str, timestamp: int, body: bytes) -> str:
    return hmac.new(secret.encode(), str(timestamp).encode() + b"." + body, hashlib.sha256).hexdigest()


def verify_webhook(secret: str, timestamp: str | int, body: bytes, signature: str, now: float,
                   tolerance: int = WEBHOOK_TOLERANCE) -> bool:
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(now - ts) > tolerance:
        return False
    return hmac.compare_digest(sign_webhook(secret, ts, body), str(signature).lower())
