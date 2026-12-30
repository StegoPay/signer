"""stego_core.lightning: reading invoices, Lightning addresses and LNURLs (no database, no network)."""

import pytest

from stego_core import lightning as ln

# BOLT11 spec example ("Please send $3 for a cup of coffee to the same peer, within one minute")
SPEC = ("lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsy"
        "qcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353"
        "s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh")
# BOLT11 spec example with no amount ("Please make a donation of any amount")
SPEC_ANY = ("lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5"
        "rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls0"
        "87fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql")


def test_spec_invoice():
    inv = ln.parse_invoice(SPEC)
    assert inv.network == "bitcoin"
    assert inv.amount_msat == 250_000_000          # 2500u = 250,000 sat
    assert inv.payment_hash == "0001020304050607080900010203040506070809000102030405060708090102"
    assert inv.description == "1 cup coffee"
    assert inv.expiry == 60
    assert inv.expired()                             # it is from 2017


def test_spec_invoice_without_amount():
    inv = ln.parse_invoice(SPEC_ANY)
    assert inv.amount_msat is None
    assert inv.expiry == ln.DEFAULT_EXPIRY


def test_uppercase_invoice_reads_the_same():
    assert ln.parse_invoice(SPEC.upper()) == ln.parse_invoice(SPEC)


@pytest.mark.parametrize("bad", [
    SPEC[:-1] + ("q" if SPEC[-1] != "q" else "p"),   # checksum
    SPEC[:60],                                      # truncated
    "lightning:" + SPEC,                             # URI, not an invoice
    "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",     # a Bitcoin address
    "",
    SPEC[:10] + SPEC[10:].replace("q", "Q", 1),     # mixed case
])
def test_bad_invoices_are_refused(bad):
    with pytest.raises(ValueError):
        ln.parse_invoice(bad)


@pytest.mark.parametrize("hrp, msat", [("lnbc1m", 100_000_000), ("lnbc10n", 1_000), ("lnbc20p", 2), ("lnbc1", 100_000_000_000)])
def test_amount_units(hrp, msat):
    data = [0] * (7 + 104)
    # payment hash field so the invoice parses: type 1 (p), length 52
    data = data[:7] + [1, 1, 20] + [0] * 52 + data[7:]
    inv = ln.parse_invoice(ln.bech32_encode(hrp, data))
    assert inv.amount_msat == msat


def test_half_a_picobitcoin_is_refused():
    data = [0] * 7 + [1, 1, 20] + [0] * 52 + [0] * 104
    with pytest.raises(ValueError):
        ln.parse_invoice(ln.bech32_encode("lnbc15p", data))


@pytest.mark.parametrize("hrp, net", [("lnbcrt10u", "regtest"), ("lntbs10u", "signet"), ("lntb10u", "testnet")])
def test_test_networks_are_named(hrp, net):
    data = [0] * 7 + [1, 1, 20] + [0] * 52 + [0] * 104
    inv = ln.parse_invoice(ln.bech32_encode(hrp, data))
    assert inv.network == net
    with pytest.raises(ValueError):
        ln.destination_kind(ln.bech32_encode(hrp, data), "bitcoin")


@pytest.mark.parametrize("addr, ok", [
    ("alice@stegopay.com", True), ("u-7f3k_2.m+x@ln.example.co.uk", True),
    ("Alice@stegopay.com", False), ("alice@localhost", False), ("alice@@x.com", False), ("@x.com", False),
    ("alice@x", False), ("a lice@x.com", False), ("alice@-x.com", False), ("a" * 65 + "@x.com", False),
])
def test_lightning_addresses(addr, ok):
    assert ln.is_lightning_address(addr) is ok


def test_destination_kind():
    assert ln.destination_kind("alice@stegopay.com") == "address"
    assert ln.destination_kind(SPEC) == "invoice"
    with pytest.raises(ValueError):
        ln.destination_kind("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")


def test_lnurl_round_trip():
    url = "https://stegopay.com/.well-known/lnurlp/alice"
    enc = ln.lnurl_encode(url)
    assert enc.startswith("LNURL1")
    assert ln.lnurl_decode(enc) == url
    assert ln.lnurl_decode(enc.lower()) == url


def test_lnurl_spec_vector():
    # LUD-01 example
    enc = ("LNURL1DP68GURN8GHJ7UM9WFMXJCM99E3K7MF0V9CXJ0M385EKVCENXC6R2C35XVUKXEFCV5MKVV34X5EKZD3EV56NYD3HXQURZEPEXEJXXEPNXSCRVWFNV9NXZCN9XQ6XYEFHVGCXXCMYXYMNSERXFQ5FNS")
    assert ln.lnurl_decode(enc) == "https://service.com/api?q=3fc3645b439ce8e7f2553a69e5267081d96dcd340693afabe04be7b0ccd178df"


# ------------------------------------------------------------------ v2 withdrawal authorization (max_fee)
def test_v1_and_v2_messages():
    from stego_core import auth
    assert auth.canonical_withdrawal("w1", "BTC-LN", "bob@shop.com", None, "1000") == "v1|w1|BTC-LN|bob@shop.com||1000"
    assert auth.canonical_withdrawal("w1", "BTC-LN", "bob@shop.com", None, "1000", "120") == \
        "v1|w1|BTC-LN|bob@shop.com||1000".replace("v1", "v2") + "|120"
    assert auth.canonical_withdrawal("w1", "BTC-LN", "x", None, "5", 0).endswith("|5|0")
    for bad in ("-1", "1.0", "", "01", "1 "):
        with pytest.raises(ValueError):
            auth.canonical_withdrawal("w1", "BTC-LN", "x", None, "5", bad)
    a1 = auth.withdrawal_authorization("s", "w1", "BTC-LN", "x", None, "5")
    a2 = auth.withdrawal_authorization("s", "w1", "BTC-LN", "x", None, "5", "1")
    assert a1 != a2
    assert auth.verify_withdrawal_authorization("s", a2, "w1", "BTC-LN", "x", None, "5", "1")
    assert not auth.verify_withdrawal_authorization("s", a2, "w1", "BTC-LN", "x", None, "5")
    assert not auth.verify_withdrawal_authorization("s", a1, "w1", "BTC-LN", "x", None, "5", "1")
