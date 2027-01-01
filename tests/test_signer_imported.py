"""Imported keys in the signer: a merchant's existing deposit keys (CoinDrop's old Dogecoin addresses first).

Every key here is made inside the test. The key-safety tests check that no key (raw hex, WIF) ever reaches stdout,
stderr, a log line, an exception message or a repr.
"""

import io
import json
import logging
import os
import stat
import sys

import httpx
import pytest
from embit import base58, ec
from embit.psbt import PSBT
from embit.script import Script, p2pkh, p2wpkh
from embit.transaction import SIGHASH, Transaction, TransactionInput, TransactionOutput

from stego_core import imported as ik
from stego_core.keys import Wallet, deposit_path, hot_path
from stego_core.utxo import PARAMS, address_for_script, script_for_address
from signer import cli, core, store
from signer import imported as keystore
from signer.client import Signer
from signer.keyring import Keyring
from signer.networks import base as nbase
from signer.networks.utxo import UtxoSigner
from signer.policy import Policy, PolicyError
from signer.store import Journal

MN = "abandon " * 11 + "about"
W = Wallet(MN)
SECRET = "s" * 40
SEED_KEY = "correct horse battery staple"
WIF_PREFIX = {"bitcoin": 0x80, "litecoin": 0xB0, "dogecoin": 0x9E}


def new_key() -> bytes:
    while True:
        k = os.urandom(32)
        if 0 < int.from_bytes(k, "big") < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141:
            return k


def wif(family: str, priv: bytes, compressed: bool = True, prefix: int | None = None) -> str:
    return base58.encode_check(bytes([WIF_PREFIX[family] if prefix is None else prefix]) + priv
                               + (b"\x01" if compressed else b""))


def line(family, priv, address=None, fmt="wif", role="deposit", **extra) -> str:
    key = wif(family, priv) if fmt == "wif" else priv.hex()
    return json.dumps({"network": family, "address": address or ik.address_for_key(family, priv), "role": role,
                       "format": fmt, "key": key, **extra})


def secrets_of(*privs) -> list[str]:
    """Every spelling of these keys that must never be printed."""
    out = []
    for p in privs:
        out += [p.hex(), p.hex().upper()] + [wif(f, p) for f in WIF_PREFIX]
    return out


def assert_clean(text: str, privs) -> None:
    for s in secrets_of(*privs):
        assert s not in text, "key material leaked"


def policy(**keys) -> Policy:
    d = {"version": 1, "withdrawal_auth_secret": SECRET, "allowed_assets": ["BTC", "LTC", "DOGE"],
         "withdrawals": {a: {"max_per_withdrawal": "100000000000", "max_per_24h": "1000000000000"}
                         for a in ("BTC", "LTC", "DOGE")},
         "max_fee": {"bitcoin": "20000", "litecoin": "100000", "dogecoin": "200000000"}}
    if keys:
        d["keys"] = keys
    return Policy(d)


DOGE_KEYS = {"dogecoin": {"hot": "seed", "deposits": ["seed", "imported"]}}


@pytest.fixture(autouse=True)
def _utxo_signer():
    for n in UtxoSigner.networks:
        nbase._REGISTRY.pop(n, None)
    nbase.register(UtxoSigner())
    yield


# ------------------------------------------------------------------ stego_core.imported
@pytest.mark.parametrize("family", ["bitcoin", "litecoin", "dogecoin"])
def test_address_for_key_matches_the_engines_own_addresses(family):
    kp = W.deposit_key(family, 7)
    assert ik.address_for_key(family, kp.private_key) == kp.address
    assert ik.parse_key(family, "wif", wif(family, kp.private_key)) == kp.private_key
    assert ik.parse_key(family, "hex", kp.private_key.hex()) == kp.private_key


def test_litecoin_accepts_bitcoin_version_wifs():
    p = new_key()
    assert ik.parse_key("litecoin", "wif", wif("litecoin", p, prefix=0x80)) == p


@pytest.mark.parametrize("family,fmt,make,why", [
    ("dogecoin", "wif", lambda p: wif("dogecoin", p, compressed=False), "uncompressed"),
    ("dogecoin", "wif", lambda p: wif("bitcoin", p), "wrong version byte"),
    ("dogecoin", "wif", lambda p: wif("dogecoin", p)[:-1] + "1", "not a valid WIF"),
    ("dogecoin", "hex", lambda p: p.hex()[:-2], "32 bytes"),
    ("dogecoin", "xprv", lambda p: p.hex(), "not supported"),
    ("evm", "hex", lambda p: p.hex(), "can't be imported yet"),
    ("dogecoin", "hex", lambda p: "00" * 32, "out of range"),
])
def test_bad_keys_are_refused_without_echoing_them(family, fmt, make, why):
    p = new_key()
    with pytest.raises(ik.BadKey) as e:
        ik.parse_key(family, fmt, make(p))
    assert why in str(e.value)
    assert_clean(str(e.value) + repr(e.value), [p])
    assert e.value.__cause__ is None and (e.value.__context__ is None or e.value.__suppress_context__)


def test_refs():
    assert ik.ref("D123") == "imported:D123" and ik.is_ref("imported:D123") and ik.address_of("imported:D123") == "D123"
    assert not ik.is_ref(deposit_path("dogecoin", 0)) and not ik.is_ref("imported:")


def test_inventory_digest_ignores_order():
    a = [{"family": "dogecoin", "address": "Da", "role": "deposit"}, {"family": "dogecoin", "address": "Db", "role": "deposit"}]
    assert ik.inventory_digest(a) == ik.inventory_digest(list(reversed(a)))
    assert ik.inventory_digest(a) != ik.inventory_digest(a[:1])


# ------------------------------------------------------------------ keystore
def _keys(n=2, family="dogecoin"):
    privs = [new_key() for _ in range(n)]
    return privs, keystore.parse_lines([line(family, p) for p in privs], "coindrop:100015", now=1767225600)


def test_keystore_refuses_to_write_without_a_seed_key(tmp_path):
    privs, keys = _keys()
    with pytest.raises(keystore.ImportRefused, match="CDP_SEED_KEY"):
        keystore.save(str(tmp_path), keys, None)
    assert not os.listdir(tmp_path)


def test_keystore_round_trip_is_encrypted(tmp_path):
    privs, keys = _keys()
    path = keystore.save(str(tmp_path), keys, SEED_KEY)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    raw = open(path).read()
    assert_clean(raw, privs)
    for k in keys:
        assert k.address not in raw          # even the addresses are inside the ciphertext
    back = keystore.load(str(tmp_path), SEED_KEY)
    assert [(k.address, k.private_key, k.networks, k.label) for k in back] == \
        [(k.address, k.private_key, k.networks, k.label) for k in keys]
    with pytest.raises(ValueError, match="wrong CDP_SEED_KEY"):
        keystore.load(str(tmp_path), "another key")
    with pytest.raises(ValueError, match="CDP_SEED_KEY"):
        keystore.load(str(tmp_path), None)
    assert keystore.load(str(tmp_path / "empty"), None) == []    # no file: no imported keys


def test_keystore_keeps_the_previous_version(tmp_path):
    privs, keys = _keys(3)
    keystore.save(str(tmp_path), keys[:1], SEED_KEY)
    keystore.save(str(tmp_path), keys, SEED_KEY)
    assert os.path.exists(tmp_path / (keystore.IMPORTED_FILE + ".1"))
    prev = keystore.load_file(str(tmp_path / (keystore.IMPORTED_FILE + ".1")), SEED_KEY)
    assert [k.address for k in prev] == [keys[0].address]
    assert [k.address for k in keystore.load(str(tmp_path), SEED_KEY)] == [k.address for k in keys]


def test_reprs_never_show_the_key():
    privs, keys = _keys(1)
    kp = keys[0].keypair()
    assert_clean(repr(keys[0]) + str(keys[0]) + repr(kp) + str(kp) + json.dumps(keys[0].public()), privs)
    seed_kp = W.deposit_key("dogecoin", 0)
    assert seed_kp.private_key.hex() not in repr(seed_kp)


# ------------------------------------------------------------------ parse / merge rules
def test_parse_refuses_a_key_for_another_address():
    p, q = new_key(), new_key()
    with pytest.raises(keystore.ImportRefused) as e:
        keystore.parse_lines([line("dogecoin", p), line("dogecoin", q, address=ik.address_for_key("dogecoin", p))], "x")
    assert "line 2" in str(e.value) and "does not match" in str(e.value)
    assert_clean(str(e.value), [p, q])


@pytest.mark.parametrize("raw,why", [
    ("not json", "not valid JSON"),
    (json.dumps({"network": "dogecoin"}), "address"),
    (json.dumps({"network": "ethereum", "address": "0x1", "role": "deposit", "format": "hex", "key": "00"}), "can't be imported yet"),
    (json.dumps({"network": "dogecoin", "address": "D1", "role": "cold", "format": "wif", "key": "x"}), "role"),
])
def test_parse_refusals(raw, why):
    with pytest.raises(keystore.ImportRefused, match=why):
        keystore.parse_lines([raw], "x")


def test_parse_takes_a_networks_list_only_within_the_family():
    p = new_key()
    keys = keystore.parse_lines([line("dogecoin", p, networks=["dogecoin"])], "x")
    assert keys[0].networks == ("dogecoin",)
    with pytest.raises(keystore.ImportRefused, match="networks"):
        keystore.parse_lines([line("dogecoin", p, networks=["litecoin"])], "x")


def test_merge_rules():
    privs, keys = _keys(2)
    merged, added, skipped = keystore.merge([], keys, W)
    assert (len(merged), added, skipped) == (2, 2, 0)
    merged2, added, skipped = keystore.merge(merged, keys, W)          # the same import again: nothing changes
    assert (len(merged2), added, skipped) == (2, 0, 2)
    # the same address with a different key: refused (a key exported for the wrong user)
    other = keystore.ImportedKey(**{**keys[0].__dict__, "private_key": new_key()})
    with pytest.raises(keystore.ImportRefused, match="different key"):
        keystore.merge(merged, [other], W)
    # an address this signer's own seed makes
    seed = W.deposit_key("dogecoin", 3)
    mine = keystore.parse_lines([line("dogecoin", seed.private_key)], "x")
    with pytest.raises(keystore.ImportRefused, match="recovery phrase"):
        keystore.merge([], mine, W)
    hot = keystore.parse_lines([line("dogecoin", W.hot_key("dogecoin").private_key)], "x")
    with pytest.raises(keystore.ImportRefused, match="recovery phrase"):
        keystore.merge([], hot, W)


# ------------------------------------------------------------------ policy keys: block
def test_policy_keys_block():
    p = policy(**DOGE_KEYS)
    assert p.deposit_sources("dogecoin") == {"seed", "imported"}
    assert p.deposit_sources("litecoin") == {"seed"}            # not listed: seed keys only
    assert p.hot_ref("dogecoin") == "seed" and p.hot_ref("litecoin") == "seed"
    assert policy().deposit_sources("dogecoin") == {"seed"}
    # the block is part of the digest the engine sees in every hello
    assert policy(**DOGE_KEYS).digest != policy().digest


@pytest.mark.parametrize("keys,why", [
    ({"nowhere": {"hot": "seed", "deposits": ["seed"]}}, "unknown network"),
    ({"xrpl": {"hot": "seed", "deposits": ["seed", "imported"]}}, "can't use imported keys"),
    ({"ethereum": {"hot": "seed", "deposits": ["seed", "imported"]}}, "can't use imported keys"),
    ({"dogecoin": {"hot": "imported:", "deposits": ["seed"]}}, "imported hot key"),   # an imported hot needs an address
    ({"dogecoin": {"hot": "cold", "deposits": ["seed"]}}, "hot"),
    ({"dogecoin": {"hot": "seed", "deposits": ["seed", "paper"]}}, "deposits"),
    ({"dogecoin": {"hot": "seed", "deposits": []}}, "deposits"),
    ({"dogecoin": "seed"}, "mapping"),
])
def test_policy_keys_refusals(keys, why):
    with pytest.raises(PolicyError, match=why):
        policy(**keys)


# ------------------------------------------------------------------ keyring
def test_keyring_names_imported_keys():
    privs, keys = _keys(1)
    kr = Keyring(W, keys, policy(**DOGE_KEYS))
    ref = ik.ref(keys[0].address)
    kp = kr.key_at("dogecoin", ref)
    assert kp.address == keys[0].address and kp.path == ref and kp.private_key == privs[0]
    assert kr.key_at("dogecoin", deposit_path("dogecoin", 2)) == W.deposit_key("dogecoin", 2)
    assert kr.hot_key("dogecoin") == W.hot_key("dogecoin")
    with pytest.raises(ValueError, match="not an imported key"):
        kr.key_at("dogecoin", ik.ref("DSomethingElse"))
    with pytest.raises(ValueError, match="not an imported key"):
        kr.key_at("litecoin", ref)                          # another family's lookup never finds it
    assert kr.is_deposit_ref("dogecoin", ref)
    assert kr.is_deposit_ref("dogecoin", deposit_path("dogecoin", 4))
    assert not kr.is_deposit_ref("dogecoin", hot_path("dogecoin"))
    assert not Keyring(W, keys, policy()).is_deposit_ref("dogecoin", ref)     # policy doesn't allow imported here
    assert kr.export() == W.export()                        # the registered keys never change


# ------------------------------------------------------------------ signing sweeps
def _psbt(family, addresses, to, value=50_000_000, fee=10_000):
    """An unsigned sweep of one output at each address, built here the way the engine builds it."""
    segwit = PARAMS[family]["segwit"]
    prevs = [Transaction(version=1, vin=[TransactionInput(bytes([40 + n]) * 32, 0, script_sig=Script(b"\x51"))],
                         vout=[TransactionOutput(value, script_for_address(family, a))]) for n, a in enumerate(addresses)]
    tx = Transaction(version=2 if segwit else 1, vin=[TransactionInput(p.txid(), 0, sequence=0xFFFFFFFF) for p in prevs],
                     vout=[TransactionOutput(value * len(addresses) - fee, script_for_address(family, to))], locktime=0)
    psbt = PSBT(tx)
    for pin, p in zip(psbt.inputs, prevs):
        pin.non_witness_utxo = p
        if segwit:
            pin.witness_utxo = p.vout[0]
    return psbt


def _verify(psbt, raw_hex):
    """Each input carries a valid SIGHASH_ALL signature by the key its output pays to."""
    tx = Transaction.parse(bytes.fromhex(raw_hex))
    for i, vin in enumerate(tx.vin):
        spk = psbt.inputs[i].non_witness_utxo.vout[vin.vout].script_pubkey
        if spk.script_type() == "p2wpkh":
            sig, pub = vin.witness.items
            assert p2wpkh(ec.PublicKey.parse(pub)).data == spk.data
        else:
            d = vin.script_sig.data
            sig, pub = d[1:1 + d[0]], d[2 + d[0]:]
            assert p2pkh(ec.PublicKey.parse(pub)).data == spk.data
        assert sig[-1] == SIGHASH.ALL
        assert ec.PublicKey.parse(pub).verify(ec.Signature.parse(sig[:-1]), psbt.sighash(i, SIGHASH.ALL))
    return tx


def _imported_sweep(family, privs, seed_idx=(), to=None):
    addrs = [ik.address_for_key(family, p) for p in privs] + [W.deposit_key(family, j).address for j in seed_idx]
    paths = [ik.ref(a) for a in addrs[:len(privs)]] + [deposit_path(family, j) for j in seed_idx]
    psbt = _psbt(family, addrs, to or W.hot_key(family).address)
    payload = {"psbt": psbt.to_base64(), "paths": paths, "input_addresses": addrs, "fee": "10000"}
    return psbt, payload, {"job_id": 7, "kind": "sweep", "network": family, "payload": {"tx": payload, "sweep": {}}}


@pytest.mark.parametrize("family", ["dogecoin", "litecoin", "bitcoin"])
def test_sweep_from_imported_and_seed_addresses_is_signed(family, tmp_path):
    privs = [new_key(), new_key()]
    keys = keystore.parse_lines([line(family, p) for p in privs], "x")
    psbt, payload, job = _imported_sweep(family, privs, seed_idx=(1,))
    pol = policy(**{family: {"hot": "seed", "deposits": ["seed", "imported"]}})
    res = core.handle(job, Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert res["status"] == "signed", res
    tx = _verify(psbt, res["signed"]["raw"])
    assert len(tx.vin) == 3
    assert address_for_script(family, tx.vout[0].script_pubkey) == W.hot_key(family).address


def test_imported_sweep_refused_when_policy_does_not_list_imported(tmp_path):
    privs = [new_key()]
    keys = keystore.parse_lines([line("dogecoin", privs[0])], "x")
    psbt, payload, job = _imported_sweep("dogecoin", privs)
    pol = policy()
    res = core.handle(job, Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert res["status"] == "refused" and "not a deposit key" in res["reason"]


def test_unknown_imported_key_refused(tmp_path):
    privs = [new_key()]
    psbt, payload, job = _imported_sweep("dogecoin", privs)
    pol = policy(**DOGE_KEYS)
    res = core.handle(job, Keyring(W, [], pol), pol, Journal(str(tmp_path / "j.db")))
    assert res["status"] == "refused" and "not an imported key" in res["reason"]


def test_imported_key_cannot_sign_a_withdrawal(tmp_path):
    """Withdrawals and gas top-ups are signed by the hot wallet only, never by an imported deposit key."""
    privs = [new_key()]
    keys = keystore.parse_lines([line("dogecoin", privs[0])], "x")
    psbt, payload, job = _imported_sweep("dogecoin", privs)
    pol = policy(**DOGE_KEYS)
    job = {**job, "kind": "withdrawal", "payload": {"tx": payload, "withdrawal": {
        "kind": "withdrawal", "withdrawal_id": "w1", "asset": "DOGE", "to": W.hot_key("dogecoin").address,
        "destination_tag": None, "amount": "1", "authorization": "0" * 64}}}
    res = core.handle(job, Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert res["status"] == "refused" and "hot wallet only" in res["reason"]


def test_imported_sweep_to_elsewhere_refused(tmp_path):
    privs = [new_key()]
    keys = keystore.parse_lines([line("dogecoin", privs[0])], "x")
    psbt, payload, job = _imported_sweep("dogecoin", privs, to=ik.address_for_key("dogecoin", new_key()))
    pol = policy(**DOGE_KEYS)
    res = core.handle(job, Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert res["status"] == "refused" and "not your hot wallet" in res["reason"]


def test_imported_key_only_signs_on_its_own_networks(tmp_path):
    privs = [new_key()]
    keys = keystore.parse_lines([line("dogecoin", privs[0])], "x")
    narrowed = [keystore.ImportedKey(**{**keys[0].__dict__, "networks": ()})]
    psbt, payload, job = _imported_sweep("dogecoin", privs)
    pol = policy(**DOGE_KEYS)
    res = core.handle(job, Keyring(W, narrowed, pol), pol, Journal(str(tmp_path / "j.db")))
    assert res["status"] == "refused" and "not a deposit key" in res["reason"]


# ------------------------------------------------------------------ signer import-keys
class Pipe(io.StringIO):
    def isatty(self):
        return False


class Tty(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def data(tmp_path, monkeypatch):
    d = tmp_path / "data"
    d.mkdir()
    store.save_seed(str(d), MN, SEED_KEY)
    monkeypatch.setenv("CDP_DATA_DIR", str(d))
    monkeypatch.setenv("CDP_SEED_KEY", SEED_KEY)
    monkeypatch.setattr(sys, "stdout", Pipe())
    return d


def run(monkeypatch, argv, stdin="", stdin_cls=Pipe, stdout_cls=Pipe):
    out, err = stdout_cls(), io.StringIO()
    monkeypatch.setattr(sys, "stdin", stdin_cls(stdin))
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def test_import_keys_from_stdin(data, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    privs = [new_key() for _ in range(3)]
    text = "\n".join(line("dogecoin", p) for p in privs) + "\n"
    code, out, err = run(monkeypatch, ["import-keys", "--label", "coindrop:100015"], text)
    assert code == 0, err
    keys = keystore.load(str(data), SEED_KEY)
    assert sorted(k.address for k in keys) == sorted(ik.address_for_key("dogecoin", p) for p in privs)
    assert all(k.label == "coindrop:100015" and k.networks == ("dogecoin",) for k in keys)
    assert "dogecoin deposit: 3 added" in out
    assert keystore.digest(keys) in out
    for k in keys:
        assert k.address not in out         # the list only with --list
    assert_clean(out + err + caplog.text, privs)
    # again: nothing changes
    code, out, err = run(monkeypatch, ["import-keys", "--label", "coindrop:100015", "--list"], text)
    assert code == 0 and "3 already imported" in out and keys[0].address in out


def test_import_keys_from_a_file(data, monkeypatch, tmp_path):
    p = new_key()
    f = tmp_path / "keys.jsonl"
    f.write_text(line("dogecoin", p) + "\n")
    code, out, err = run(monkeypatch, ["import-keys", "--label", "x", "--file", str(f)])
    assert code == 0, err
    assert [k.address for k in keystore.load(str(data), SEED_KEY)] == [ik.address_for_key("dogecoin", p)]


def test_import_keys_dry_run_writes_nothing(data, monkeypatch):
    p = new_key()
    code, out, err = run(monkeypatch, ["import-keys", "--label", "x", "--dry-run"], line("dogecoin", p))
    assert code == 0 and "dry run" in out
    assert not os.path.exists(data / keystore.IMPORTED_FILE)


def test_import_keys_one_bad_line_writes_nothing(data, monkeypatch):
    p, q = new_key(), new_key()
    text = line("dogecoin", p) + "\n" + line("dogecoin", q, address=ik.address_for_key("dogecoin", p)) + "\n"
    code, out, err = run(monkeypatch, ["import-keys", "--label", "x"], text)
    assert code == 1 and "line 2" in err and "nothing was imported" in err
    assert not os.path.exists(data / keystore.IMPORTED_FILE)
    assert_clean(out + err, [p, q])


def test_import_keys_refuses_a_terminal_on_stdin(data, monkeypatch):
    code, out, err = run(monkeypatch, ["import-keys", "--label", "x"], "", stdin_cls=Tty)
    assert code == 1 and "pipe" in err


def test_import_keys_refuses_a_terminal_for_output(data, monkeypatch):
    p = new_key()
    code, out, err = run(monkeypatch, ["import-keys", "--label", "x"], line("dogecoin", p), stdout_cls=Tty)
    assert code == 1 and "-t" in err
    assert not os.path.exists(data / keystore.IMPORTED_FILE)


def test_import_keys_never_takes_a_key_as_an_argument(data, monkeypatch):
    p = new_key()
    for argv in (["import-keys", "--label", "x", wif("dogecoin", p)], ["import-keys", wif("dogecoin", p)],
                 ["import-keys", "--label", "x", "--key", p.hex()], ["import-keys", "--label=" + p.hex(), "--file"]):
        code, out, err = run(monkeypatch, argv, "")
        assert code == 2, argv
        assert_clean(out + err, [p])
    assert not os.path.exists(data / keystore.IMPORTED_FILE)


def test_import_keys_refuses_without_seed_key(data, monkeypatch):
    monkeypatch.delenv("CDP_SEED_KEY")
    code, out, err = run(monkeypatch, ["import-keys", "--label", "x"], line("dogecoin", new_key()))
    assert code == 1 and "CDP_SEED_KEY" in err


def test_import_keys_refuses_a_seed_key_that_does_not_open_the_seed(data, monkeypatch):
    monkeypatch.setenv("CDP_SEED_KEY", "not the seed's key")
    code, out, err = run(monkeypatch, ["import-keys", "--label", "x"], line("dogecoin", new_key()))
    assert code == 1 and "wrong CDP_SEED_KEY" in err
    assert not os.path.exists(data / keystore.IMPORTED_FILE)


def test_import_keys_refuses_a_plain_seed_file_signer_without_seed_key(tmp_path, monkeypatch):
    d = tmp_path / "plain"
    d.mkdir()
    store.save_seed(str(d), MN, None)
    monkeypatch.setenv("CDP_DATA_DIR", str(d))
    monkeypatch.delenv("CDP_SEED_KEY", raising=False)
    code, out, err = run(monkeypatch, ["import-keys", "--label", "x"], line("dogecoin", new_key()))
    assert code == 1 and "CDP_SEED_KEY" in err
    assert not os.path.exists(d / keystore.IMPORTED_FILE)


def test_import_keys_error_paths_never_print_keys(data, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    p = new_key()
    bad = [
        line("dogecoin", p, address="DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L"),
        json.dumps({"network": "dogecoin", "address": "D1", "role": "deposit", "format": "wif",
                    "key": wif("dogecoin", p, compressed=False)}),
        json.dumps({"network": "dogecoin", "address": "D1", "role": "deposit", "format": "wif",
                    "key": wif("bitcoin", p)}),
        json.dumps({"network": "dogecoin", "address": "D1", "role": "deposit", "format": "hex", "key": p.hex()[:63]}),
        "{" + p.hex(),
        wif("dogecoin", p),
    ]
    for text in bad:
        code, out, err = run(monkeypatch, ["import-keys", "--label", "x"], text)
        assert code == 1
        assert_clean(out + err + caplog.text, [p])


# ------------------------------------------------------------------ keys list / backup / restore
def test_keys_list_backup_and_restore(data, monkeypatch, tmp_path):
    privs = [new_key() for _ in range(2)]
    text = "\n".join(line("dogecoin", p) for p in privs)
    assert run(monkeypatch, ["import-keys", "--label", "x"], text)[0] == 0
    code, out, err = run(monkeypatch, ["keys", "list"])
    keys = keystore.load(str(data), SEED_KEY)
    assert code == 0 and all(k.address in out for k in keys) and keystore.digest(keys) in out
    assert_clean(out + err, privs)

    bdir = tmp_path / "backup"
    code, out, err = run(monkeypatch, ["keys", "backup", str(bdir)])
    assert code == 0, err
    files = sorted(os.listdir(bdir))
    enc = [f for f in files if f.endswith(".enc")]
    manifest = [f for f in files if f.endswith(".json")]
    assert len(enc) == 1 and len(manifest) == 1
    assert_clean(open(bdir / enc[0]).read() + open(bdir / manifest[0]).read(), privs)
    m = json.load(open(bdir / manifest[0]))
    assert m["digest"] == keystore.digest(keys) and m["count"] == 2
    assert stat.S_IMODE(os.stat(bdir / enc[0]).st_mode) == 0o600

    # a fresh signer: same 24 words and CDP_SEED_KEY, the data folder lost
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    store.save_seed(str(fresh), MN, SEED_KEY)
    monkeypatch.setenv("CDP_DATA_DIR", str(fresh))
    code, out, err = run(monkeypatch, ["keys", "restore", str(bdir / enc[0])])
    assert code == 0, err
    assert keystore.digest(keystore.load(str(fresh), SEED_KEY)) == keystore.digest(keys)
    assert keystore.digest(keys) in out
    # restoring again changes nothing
    code, out, err = run(monkeypatch, ["keys", "restore", str(bdir / enc[0])])
    assert code == 0 and "0 added" in out
    # the backup can't be opened with another CDP_SEED_KEY
    monkeypatch.setenv("CDP_SEED_KEY", "wrong")
    code, out, err = run(monkeypatch, ["keys", "restore", str(bdir / enc[0])])
    assert code == 1 and "CDP_SEED_KEY" in err
    assert_clean(out + err, privs)


def test_keys_backup_refuses_when_nothing_is_imported(data, monkeypatch, tmp_path):
    code, out, err = run(monkeypatch, ["keys", "backup", str(tmp_path / "b")])
    assert code == 1 and "no imported keys" in err


# ------------------------------------------------------------------ hello + inventory
def test_hello_reports_imported_keys_and_sends_the_inventory(tmp_path):
    privs, keys = _keys(2)
    pol = policy(**DOGE_KEYS)
    seen = []

    def handler(req):
        body = json.loads(req.content)
        seen.append((req.url.path, body))
        if req.url.path == "/v1/signer/hello":
            return httpx.Response(200, json={"ok": True, "inventory_wanted": True})
        return httpx.Response(200, json={"ok": True})
    s = Signer("https://e", "t", Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")),
               client=httpx.Client(transport=httpx.MockTransport(handler)))
    s.hello()
    hello, inv = seen[0][1], seen[1]
    assert "imported_keys" in hello["features"]
    assert hello["imported"] == {"count": 2, "digest": keystore.digest(keys)}
    assert hello["xpubs"] == W.export()["xpubs"] and hello["hot_addresses"] == W.export()["hot_addresses"]
    assert inv[0] == "/v1/signer/inventory"
    assert inv[1]["digest"] == keystore.digest(keys)
    assert sorted(x["address"] for x in inv[1]["keys"]) == sorted(k.address for k in keys)
    assert all(set(x) == {"address", "family", "networks", "role"} for x in inv[1]["keys"])
    assert_clean(json.dumps(seen), privs)


def test_hello_without_inventory_request_sends_no_inventory(tmp_path):
    privs, keys = _keys(1)
    pol = policy(**DOGE_KEYS)
    paths = []

    def handler(req):
        paths.append(req.url.path)
        return httpx.Response(200, json={"ok": True})
    Signer("https://e", "t", Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")),
           client=httpx.Client(transport=httpx.MockTransport(handler))).hello()
    assert paths == ["/v1/signer/hello"]


def test_run_loads_imported_keys_only_with_the_seed_key(data, monkeypatch, tmp_path):
    privs, keys = _keys(1)
    keystore.save(str(data), keys, SEED_KEY)
    got = {}

    class Stop(Exception):
        pass

    def fake_run(self):
        got["wallet"] = self.wallet
        raise Stop
    monkeypatch.setattr(Signer, "run_forever", fake_run)
    monkeypatch.setenv("CDP_ENGINE_URL", "https://e")
    monkeypatch.setenv("CDP_SIGNER_TOKEN", "t")
    pol_path = tmp_path / "policy.yaml"
    import yaml
    pol_path.write_text(yaml.safe_dump({"version": 1, "withdrawal_auth_secret": SECRET, "allowed_assets": ["DOGE"],
                                        "max_fee": {"dogecoin": "1"}, "max_fee_per_24h": {"dogecoin": "1"},
                                        "keys": DOGE_KEYS}))
    monkeypatch.setenv("CDP_POLICY_FILE", str(pol_path))
    with pytest.raises(Stop):
        cli.main(["run"])
    assert isinstance(got["wallet"], Keyring) and got["wallet"].is_deposit_ref("dogecoin", ik.ref(keys[0].address))
