"""Lightning payment strings, shared by the engine and the signer: BOLT11 invoices, Lightning addresses (LUD-16)
and LNURL (LUD-01). Only reads them; paying and invoicing happen in the merchant's signer.

Amounts on Lightning are millisatoshis. StegoPay counts whole satoshis (BTC-LN has 8 decimals, like BTC), so an
invoice for a fraction of a satoshi is refused.
"""

import re
import time
import uuid
from dataclasses import dataclass

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

# BOLT11 prefixes, longest first ("lnbcrt" starts with "lnbc")
_PREFIXES = (("lnbcrt", "regtest"), ("lntbs", "signet"), ("lntb", "testnet"), ("lnbc", "bitcoin"))
_MULT = {"m": 10**8, "u": 10**5, "n": 10**2, "p": 10**-1}  # in millisatoshi per unit of BTC fraction
_USERNAME = re.compile(r"^[a-z0-9\-_.+]{1,64}$")
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
DEFAULT_EXPIRY = 3600
_PAYOUT_NAMESPACE = uuid.UUID("5d7e0a8c-6a43-4f3b-9d2e-1c1a3f0b7e21")
MAX_INVOICE_LEN = 2000


def _polymod(values) -> int:
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= _GEN[i] if (b >> i) & 1 else 0
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_decode(s: str) -> tuple[str, list[int]]:
    """(hrp, 5-bit data without checksum). No 90-character limit: invoices and LNURLs are longer."""
    if s.lower() != s and s.upper() != s:
        raise ValueError("mixed case")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s) or any(ord(c) < 33 or ord(c) > 126 for c in s):
        raise ValueError("not bech32")
    hrp, data = s[:pos], []
    for c in s[pos + 1:]:
        d = _CHARSET.find(c)
        if d < 0:
            raise ValueError("bad bech32 character")
        data.append(d)
    if _polymod(_hrp_expand(hrp) + data) != 1:
        raise ValueError("bad checksum")
    return hrp, data[:-6]


def bech32_encode(hrp: str, data: list[int]) -> str:
    values = _hrp_expand(hrp) + data
    pm = _polymod(values + [0] * 6) ^ 1
    return hrp + "1" + "".join(_CHARSET[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


def _convert(data, frombits: int, tobits: int, pad: bool) -> list[int]:
    acc, bits, out, maxv = 0, 0, [], (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad and bits:
        out.append((acc << (tobits - bits)) & maxv)
    elif not pad and (bits >= frombits or (acc << (tobits - bits)) & maxv):
        raise ValueError("bad padding")
    return out


def _int(bits5: list[int]) -> int:
    n = 0
    for b in bits5:
        n = n << 5 | b
    return n


@dataclass(frozen=True)
class Invoice:
    network: str                 # bitcoin | testnet | signet | regtest
    amount_msat: int | None      # None: the payer chooses the amount
    payment_hash: str            # hex
    timestamp: int
    expiry: int
    description: str | None
    description_hash: str | None

    @property
    def expires_at(self) -> int:
        return self.timestamp + self.expiry

    def expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expires_at


def parse_invoice(s: str) -> Invoice:
    """Read a BOLT11 invoice (checksum checked; the signature is checked by the signer's Lightning library)."""
    if not isinstance(s, str) or not 20 < len(s) <= MAX_INVOICE_LEN:
        raise ValueError("not an invoice")
    s = s.strip()
    if s.lower().startswith("lightning:"):
        raise ValueError("drop the lightning: prefix")
    hrp, data = bech32_decode(s)
    for prefix, net in _PREFIXES:
        if hrp.startswith(prefix):
            network, amount = net, hrp[len(prefix):]
            break
    else:
        raise ValueError("not a Lightning invoice")
    amount_msat = None
    if amount:
        m = re.fullmatch(r"([1-9][0-9]*)([munp]?)", amount)
        if not m:
            raise ValueError("bad invoice amount")
        n, unit = int(m.group(1)), m.group(2)
        if unit == "p":
            if n % 10:
                raise ValueError("bad invoice amount")
            amount_msat = n // 10
        else:
            amount_msat = n * (_MULT[unit] if unit else 10**11)
    if len(data) < 7 + 104:
        raise ValueError("invoice too short")
    timestamp = _int(data[:7])
    fields = data[7:-104]  # the last 104 groups are the signature
    payment_hash = description = description_hash = None
    expiry = DEFAULT_EXPIRY
    i = 0
    while i + 3 <= len(fields):
        typ, length = fields[i], fields[i + 1] << 5 | fields[i + 2]
        val = fields[i + 3:i + 3 + length]
        if len(val) != length:
            raise ValueError("truncated invoice")
        i += 3 + length
        if typ == 1 and length == 52 and payment_hash is None:
            payment_hash = bytes(_convert(val, 5, 8, False)).hex()
        elif typ == 13 and description is None:
            description = bytes(_convert(val, 5, 8, True)[: length * 5 // 8]).decode("utf-8", "replace")
        elif typ == 23 and length == 52 and description_hash is None:
            description_hash = bytes(_convert(val, 5, 8, False)).hex()
        elif typ == 6:
            expiry = _int(val)
    if payment_hash is None:
        raise ValueError("invoice has no payment hash")
    return Invoice(network, amount_msat, payment_hash, timestamp, expiry, description, description_hash)


def is_lightning_address(s: str) -> bool:
    if not isinstance(s, str) or s.count("@") != 1 or len(s) > 320:
        return False
    user, domain = s.split("@")
    return bool(_USERNAME.match(user)) and bool(_DOMAIN.match(domain))


def lnurl_encode(url: str) -> str:
    return bech32_encode("lnurl", _convert(url.encode(), 8, 5, True)).upper()


def lnurl_decode(s: str) -> str:
    hrp, data = bech32_decode(s)
    if hrp != "lnurl":
        raise ValueError("not an LNURL")
    return bytes(_convert(data, 5, 8, False)).decode()


def destination_kind(to: str, network: str = "bitcoin") -> str:
    """'invoice' or 'address' for something a payout may go to on `network`; ValueError otherwise."""
    if is_lightning_address(to):
        return "address"
    inv = parse_invoice(to)
    if inv.network != network:
        raise ValueError(f"invoice is for {inv.network}, not {network}")
    return "invoice"


def payout_key(wkey: str) -> str:
    """The id a Lightning payout gets in the merchant's wallet ("withdrawal:<withdrawal_id>" -> UUID). The signer pays
    with it as the idempotency key, so the same payout is paid once however often it is asked; the engine uses it to
    match the wallet's reports to its withdrawals."""
    return str(uuid.uuid5(_PAYOUT_NAMESPACE, wkey))
