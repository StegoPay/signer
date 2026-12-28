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
                         destination_tag: str | int | None, amount: str | int) -> str:
    amount = str(amount)
    tag = "" if destination_tag is None else str(destination_tag)
    if not _AMOUNT.match(amount) or amount == "0":
        raise ValueError("bad amount")
    if not _TAG.match(tag) or (tag and int(tag) > 0xFFFFFFFF):
        raise ValueError("bad destination_tag")
    return "|".join(["v1", _field("withdrawal_id", withdrawal_id), _field("asset", asset),
                     _field("to", to), tag, amount])


def withdrawal_authorization(secret: str, withdrawal_id: str, asset: str, to: str,
                             destination_tag, amount) -> str:
    msg = canonical_withdrawal(withdrawal_id, asset, to, destination_tag, amount)
    return hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()


def verify_withdrawal_authorization(secret: str, authorization: str, withdrawal_id: str,
                                    asset: str, to: str, destination_tag, amount) -> bool:
    try:
        want = withdrawal_authorization(secret, withdrawal_id, asset, to, destination_tag, amount)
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
