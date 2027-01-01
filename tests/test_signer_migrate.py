"""`signer migrate`, imported hot wallets and Solana keys in the signer (MIGRATE-EXISTING-KEYS.md phase 2).

Every key here is made inside the test. The key-safety tests check that no spelling of a key (hex, WIF, base58 seed,
base58 64-byte secret, JSON array) reaches stdout, stderr, a log line, an exception message, the engine or a file
other than the encrypted keystore.
"""

import base64
import io
import json
import logging
import os
import signal
import stat
import sys

import httpx
import pytest
import yaml
from embit import base58
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import Message
from solders.pubkey import Pubkey
from solders.system_program import TransferParams, transfer
from solders.transaction import Transaction

from stego_core import auth, imported as ik
from stego_core.keys import Wallet, deposit_path, hot_path
from signer import cli, core, fsutil, migrate, store
from signer import imported as keystore
from signer.client import Signer
from signer.default_policy import render as render_policy
from signer.keyring import Keyring, KeyringError
from signer.networks import base as nbase
from signer.networks.solana import SolanaSigner
from signer.networks.utxo import UtxoSigner
from signer.policy import Policy, PolicyError
from signer.store import Journal
from tests.test_signer_imported import (SECRET, SEED_KEY, Pipe, Tty, _imported_sweep, _psbt, _verify, line, new_key,
                                        secrets_of as utxo_secrets, wif)

MN = "abandon " * 11 + "about"
W = Wallet(MN)
TOKEN_PROGRAM = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
ATA_PROGRAM = Pubkey.from_string("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
SYSTEM_PROGRAM = Pubkey.from_string("11111111111111111111111111111111")
USDC_MINT = Pubkey.from_string("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")


@pytest.fixture(autouse=True)
def _signers():
    for s in (UtxoSigner(), SolanaSigner()):
        for n in s.networks:
            nbase._REGISTRY.pop(n, None)
        nbase.register(s)
    yield


# ------------------------------------------------------------------ keys made here, and every way to print them
def sol_seed() -> bytes:
    return os.urandom(32)


def sol_addr(seed: bytes) -> str:
    return str(Keypair.from_seed(seed).pubkey())


def sol_secret(seed: bytes) -> bytes:
    return seed + bytes(Keypair.from_seed(seed).pubkey())


def sol_spellings(seed: bytes) -> list[str]:
    sec = sol_secret(seed)
    return [seed.hex(), seed.hex().upper(), base58.encode(seed), sec.hex(), base58.encode(sec),
            json.dumps(list(sec)), json.dumps(list(sec), separators=(",", ":")), json.dumps(list(seed))]


def clean(text: str, utxo=(), sol=()) -> None:
    for s in utxo_secrets(*utxo) + [x for seed in sol for x in sol_spellings(seed)]:
        assert s not in text, "key material leaked"


def mline(network, key, address, customer_id=None, **extra) -> str:
    d = {"network": network, "address": address, "key": key}
    if customer_id is not None:
        d["customer_id"] = customer_id
    d.update(extra)
    return json.dumps(d)


def ltc_line(p, cid="42", **extra):
    return mline("litecoin", wif("litecoin", p), ik.address_for_key("litecoin", p), cid, **extra)


def sol_line(seed, cid="42", **extra):
    return mline("solana", base58.encode(seed), sol_addr(seed), cid, **extra)


# ------------------------------------------------------------------ stego_core: Solana keys
def test_solana_address_for_key_matches_the_signers_own_keys():
    kp = W.deposit_key("solana", 3)
    assert ik.address_for_key("solana", kp.private_key) == kp.address
    assert ik.address_for_key("solana", W.hot_key("solana").private_key) == W.hot_key("solana").address


def test_solana_key_formats_all_give_the_same_seed():
    seed = sol_seed()
    sec = sol_secret(seed)
    spellings = {"sol_seed58": base58.encode(seed), "sol_secret58": base58.encode(sec), "sol_json": json.dumps(list(sec)),
                 "hex": seed.hex()}
    for fmt, key in spellings.items():
        assert ik.detect_format("solana", key) == fmt
        assert ik.parse_key("solana", fmt, key) == seed
        assert ik.parse_key("solana", None, key) == seed          # format read from the shape
    assert ik.parse_key("solana", None, sec.hex()) == seed         # 64-byte secret as hex
    assert ik.parse_key("solana", None, json.dumps(list(seed))) == seed   # 32-number array


@pytest.mark.parametrize("make,why", [
    (lambda s: base58.encode(s + bytes(32)), "public half"),                 # secret key whose public half is wrong
    (lambda s: base58.encode(s[:31]), "not a Solana key"),
    (lambda s: json.dumps(list(s)[:20]), "32-byte seed or a 64-byte"),
    (lambda s: json.dumps([300] + list(s)[1:]), "0-255"),
    (lambda s: "0x" + s.hex()[:60], "base58"),
    (lambda s: base58.encode(s) + "0OIl", "base58"),
])
def test_bad_solana_keys_are_refused_without_echoing_them(make, why):
    seed = sol_seed()
    with pytest.raises(ik.BadKey) as e:
        ik.parse_key("solana", None, make(seed))
    assert why in str(e.value)
    clean(str(e.value) + repr(e.value), sol=[seed])
    assert e.value.__cause__ is None and (e.value.__context__ is None or e.value.__suppress_context__)


def test_a_format_field_holding_a_key_is_not_echoed():
    p = new_key()
    with pytest.raises(ik.BadKey) as e:
        ik.parse_key("litecoin", wif("litecoin", p), wif("litecoin", p))
    clean(str(e.value), utxo=[p])


def test_migration_digest_ignores_order_and_covers_everything():
    items = [{"customer_id": "1", "network": "litecoin", "address": "ltc1qa", "current": True},
             {"customer_id": "2", "network": "solana", "address": "So1", "current": False}]
    d = ik.migration_digest(items, {"litecoin": "ltc1qh"})
    assert d == ik.migration_digest(list(reversed(items)), {"litecoin": "ltc1qh"})
    assert d != ik.migration_digest(items, {})
    assert d != ik.migration_digest([{**items[0], "customer_id": "9"}, items[1]], {"litecoin": "ltc1qh"})
    assert d != ik.migration_digest([{**items[0], "current": False}, items[1]], {"litecoin": "ltc1qh"})
    assert ik.confirm_code(d) == d[:12]


# ------------------------------------------------------------------ keystore: Solana and hot keys
def test_keystore_takes_solana_and_hot_keys_and_round_trips(tmp_path):
    s1, s2, p = sol_seed(), sol_seed(), new_key()
    keys = keystore.parse_lines([mline("solana", base58.encode(s1), sol_addr(s1)),
                                 mline("solana", json.dumps(list(sol_secret(s2))), sol_addr(s2), role="hot"),
                                 line("litecoin", p, role="hot")], "x")
    assert [(k.family, k.role, k.script) for k in keys] == [("solana", "deposit", "ed25519"), ("solana", "hot", "ed25519"),
                                                           ("litecoin", "hot", "p2wpkh")]
    assert keys[0].fmt == "sol_seed58" and keys[1].fmt == "sol_json"
    keystore.save(str(tmp_path), keys, SEED_KEY)
    raw = open(tmp_path / keystore.IMPORTED_FILE).read()
    clean(raw, utxo=[p], sol=[s1, s2])
    back = keystore.load(str(tmp_path), SEED_KEY)
    assert [(k.address, k.private_key) for k in back] == [(k.address, k.private_key) for k in keys]
    kp = back[0].keypair()
    assert kp.address == sol_addr(s1) and kp.private_key == s1 and kp.path == ik.ref(sol_addr(s1))


def test_swapped_columns_never_echo_the_key():
    """A key in the address column (and the address in the key column) must not come back in the message."""
    p, seed = new_key(), sol_seed()
    bad = [json.dumps({"network": "litecoin", "address": wif("litecoin", p), "key": ik.address_for_key("litecoin", p)}),
           json.dumps({"network": "solana", "address": base58.encode(seed), "key": sol_addr(seed)}),
           json.dumps({"network": "solana", "address": sol_addr(seed), "key": base58.encode(seed), "format": base58.encode(seed)})]
    for raw in bad:
        with pytest.raises(keystore.ImportRefused) as e:
            keystore.parse_lines([raw], "x")
        clean(str(e.value), utxo=[p], sol=[seed])


def test_solana_seed_addresses_are_refused_as_imports():
    mine = keystore.parse_lines([mline("solana", base58.encode(W.deposit_key("solana", 5).private_key),
                                       W.deposit_key("solana", 5).address)], "x")
    with pytest.raises(keystore.ImportRefused, match="recovery phrase"):
        keystore.merge([], mine, W)
    hot = keystore.parse_lines([mline("solana", base58.encode(W.hot_key("solana").private_key),
                                      W.hot_key("solana").address)], "x")
    with pytest.raises(keystore.ImportRefused, match="recovery phrase"):
        keystore.merge([], hot, W)


def test_keystore_file_gets_the_seed_files_owner_when_written_as_root(tmp_path, monkeypatch):
    store.save_seed(str(tmp_path), MN, SEED_KEY)
    calls = _fake_root(monkeypatch, tmp_path)
    keys = keystore.parse_lines([line("dogecoin", new_key())], "x")
    keystore.save(str(tmp_path), keys, SEED_KEY)
    keystore.save(str(tmp_path), keys, SEED_KEY)                  # second write keeps .1 too
    given = {os.path.basename(p): o for p, o in calls}
    assert any(n.startswith(keystore.IMPORTED_FILE + ".tmp") for n in given)
    assert given.get(keystore.IMPORTED_FILE + ".1") == (10001, 10001)
    assert set(given.values()) == {(10001, 10001)}


def _fake_root(monkeypatch, data_dir, seed_owner=(10001, 10001), others=(0, 0)):
    """Pretend to run as root in a container where seed.json belongs to the signer's uid. Records every chown."""
    calls = []
    real_owner = fsutil.owner_of
    given = {}

    def owner_of(path):
        path = str(path)
        if path in given:
            return given[path]
        if os.path.basename(path) == fsutil.SEED_FILE:
            return seed_owner
        real_owner(path)          # still raises for a missing file
        return others
    monkeypatch.setattr(fsutil, "euid", lambda: 0)
    monkeypatch.setattr(fsutil, "owner_of", owner_of)

    def chown(path, uid, gid):
        calls.append((str(path), (uid, gid)))
        given[str(path)] = (uid, gid)
    monkeypatch.setattr(fsutil, "chown", chown)
    return calls


# ------------------------------------------------------------------ policy + keyring: imported hot wallets
LTC_OVERRIDE = {"hot": "imported:ltc1qplaceholder", "deposits": ["seed", "imported"]}


def policy(**keys) -> Policy:
    d = {"version": 1, "withdrawal_auth_secret": SECRET, "allowed_assets": ["LTC", "DOGE", "SOL", "USDC-SOL"],
         "withdrawals": {a: {"max_per_withdrawal": "100000000000", "max_per_24h": "1000000000000"}
                         for a in ("LTC", "DOGE", "SOL", "USDC-SOL")},
         "max_fee": {"litecoin": "100000", "dogecoin": "200000000", "solana": "3000000"}}
    if keys:
        d["keys"] = keys
    return Policy(d)


def test_policy_accepts_an_imported_hot_wallet_and_refuses_nonsense():
    p = policy(litecoin=LTC_OVERRIDE)
    assert p.hot_ref("litecoin") == "imported:ltc1qplaceholder"
    assert policy(solana={"hot": "imported:So1", "deposits": ["seed", "imported"]}).hot_ref("solana") == "imported:So1"
    for bad in ("imported:", "imported:a b", "cold", "imported:" + "x" * 200):
        with pytest.raises(PolicyError, match="hot"):
            policy(litecoin={"hot": bad, "deposits": ["seed"]})


def _ltc_keys(n_dep=1):
    hot, deps = new_key(), [new_key() for _ in range(n_dep)]
    keys = keystore.parse_lines([line("litecoin", hot, role="hot")] + [line("litecoin", d) for d in deps], "x")
    return hot, deps, keys


def _ltc_policy(hot_addr, **extra):
    return policy(litecoin={"hot": ik.ref(hot_addr), "deposits": ["seed", "imported"]}, **extra)


def test_keyring_uses_the_imported_hot_wallet_where_policy_names_it():
    hot, deps, keys = _ltc_keys()
    haddr = ik.address_for_key("litecoin", hot)
    kr = Keyring(W, keys, _ltc_policy(haddr))
    assert kr.hot_key("litecoin").address == haddr and kr.hot_key("litecoin", "litecoin").private_key == hot
    assert kr.hot_ref("litecoin") == ik.ref(haddr)
    assert kr.hot_key("dogecoin") == W.hot_key("dogecoin") and kr.hot_ref("dogecoin") == hot_path("dogecoin")
    assert kr.hot_overrides() == {"litecoin": haddr}
    assert kr.export() == W.export()                             # what the engine registered never changes
    assert not kr.is_deposit_ref("litecoin", ik.ref(haddr))      # a hot key never signs as a deposit key


def test_keyring_refuses_a_policy_naming_a_hot_key_it_does_not_hold():
    hot, deps, keys = _ltc_keys()
    with pytest.raises(KeyringError, match="no imported hot key"):
        Keyring(W, keys, _ltc_policy(ik.address_for_key("litecoin", new_key())))
    dep_addr = ik.address_for_key("litecoin", deps[0])           # an imported DEPOSIT key named as hot
    with pytest.raises(KeyringError, match="no imported hot key"):
        Keyring(W, keys, _ltc_policy(dep_addr))


# ------------------------------------------------------------------ signing with an imported hot wallet (Litecoin)
def _withdrawal_job(payload, to, amount, wid="w1", asset="LTC", job_id=11, network="litecoin"):
    return {"job_id": job_id, "kind": "withdrawal", "network": network, "payload": {"tx": payload, "withdrawal": {
        "kind": "withdrawal", "withdrawal_id": wid, "asset": asset, "to": to, "destination_tag": None,
        "amount": str(amount), "authorization": auth.withdrawal_authorization(SECRET, wid, asset, to, None, str(amount))}}}


def _ltc_withdrawal(from_addr, path, to, amount=40_000_000):
    psbt = _psbt("litecoin", [from_addr], to, value=amount + 10_000)
    return psbt, {"psbt": psbt.to_base64(), "paths": [path], "input_addresses": [from_addr], "fee": "10000"}


def test_ltc_sweep_to_the_imported_hot_wallet_is_signed(tmp_path):
    hot, deps, keys = _ltc_keys(2)
    haddr = ik.address_for_key("litecoin", hot)
    pol = _ltc_policy(haddr)
    psbt, payload, job = _imported_sweep("litecoin", deps, seed_idx=(3,), to=haddr)
    r = core.handle(job, Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert r["status"] == "signed", r
    _verify(psbt, r["signed"]["raw"])


def test_ltc_sweep_to_the_seed_hot_wallet_is_refused_while_overridden(tmp_path):
    hot, deps, keys = _ltc_keys()
    pol = _ltc_policy(ik.address_for_key("litecoin", hot))
    psbt, payload, job = _imported_sweep("litecoin", deps, to=W.hot_key("litecoin").address)
    r = core.handle(job, Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert r["status"] == "refused" and "not your hot wallet" in r["reason"]


def test_ltc_payout_from_the_imported_hot_wallet_is_signed(tmp_path):
    hot, deps, keys = _ltc_keys()
    haddr = ik.address_for_key("litecoin", hot)
    pol = _ltc_policy(haddr)
    to = ik.address_for_key("litecoin", new_key())
    psbt, payload = _ltc_withdrawal(haddr, ik.ref(haddr), to)
    r = core.handle(_withdrawal_job(payload, to, 40_000_000), Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert r["status"] == "signed", r
    _verify(psbt, r["signed"]["raw"])


def test_ltc_payout_signed_by_the_seed_hot_is_refused_while_overridden(tmp_path):
    hot, deps, keys = _ltc_keys()
    pol = _ltc_policy(ik.address_for_key("litecoin", hot))
    seed_hot = W.hot_key("litecoin").address
    to = ik.address_for_key("litecoin", new_key())
    psbt, payload = _ltc_withdrawal(seed_hot, hot_path("litecoin"), to)
    r = core.handle(_withdrawal_job(payload, to, 40_000_000), Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert r["status"] == "refused" and "hot wallet only" in r["reason"]


def test_an_imported_hot_key_not_named_in_policy_signs_nothing(tmp_path):
    hot, deps, keys = _ltc_keys()
    haddr = ik.address_for_key("litecoin", hot)
    pol = policy(litecoin={"hot": "seed", "deposits": ["seed", "imported"]})
    to = ik.address_for_key("litecoin", new_key())
    psbt, payload = _ltc_withdrawal(haddr, ik.ref(haddr), to)
    r = core.handle(_withdrawal_job(payload, to, 40_000_000), Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert r["status"] == "refused" and "hot wallet only" in r["reason"]
    psbt, payload, job = _imported_sweep("litecoin", [hot], to=W.hot_key("litecoin").address)   # nor as a deposit key
    r = core.handle(job, Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j2.db")))
    assert r["status"] == "refused" and "not a deposit key" in r["reason"]


# ------------------------------------------------------------------ Solana: imported deposit keys + hot wallet
def _ata(owner: Pubkey) -> Pubkey:
    return Pubkey.find_program_address([bytes(owner), bytes(TOKEN_PROGRAM), bytes(USDC_MINT)], ATA_PROGRAM)[0]


def _transfer_checked(src, dst, owner, amount):
    return Instruction(TOKEN_PROGRAM, bytes([12]) + amount.to_bytes(8, "little") + bytes([6]),
                       [AccountMeta(src, False, True), AccountMeta(USDC_MINT, False, False),
                        AccountMeta(dst, False, True), AccountMeta(owner, True, False)])


def _close(account, dest, owner):
    return Instruction(TOKEN_PROGRAM, bytes([9]), [AccountMeta(account, False, True), AccountMeta(dest, False, True),
                                                   AccountMeta(owner, True, False)])


def _create_ata(payer, owner):
    return Instruction(ATA_PROGRAM, bytes([1]), [
        AccountMeta(payer, True, True), AccountMeta(_ata(owner), False, True), AccountMeta(owner, False, False),
        AccountMeta(USDC_MINT, False, False), AccountMeta(SYSTEM_PROGRAM, False, False),
        AccountMeta(TOKEN_PROGRAM, False, False)])


def _sol_msg(ixs, payer) -> str:
    return base64.b64encode(bytes(Message.new_with_blockhash(ixs, payer, Hash.default()))).decode()


def _sol_keys():
    hot, dep = sol_seed(), sol_seed()
    keys = keystore.parse_lines([sol_line(dep), mline("solana", base58.encode(hot), sol_addr(hot), role="hot")], "x")
    pol = policy(solana={"hot": ik.ref(sol_addr(hot)), "deposits": ["seed", "imported"]})
    return hot, dep, keys, pol


def _sol_job(kind, tx, extra=None, job_id=21):
    return {"job_id": job_id, "kind": kind, "network": "solana", "payload": {"tx": tx, **(extra or {})}}


def _check_signed(r, signers):
    tx = Transaction.from_bytes(base64.b64decode(r["signed"]["tx"]))
    assert all(tx.verify_with_results())
    assert {str(k) for k in tx.message.account_keys[:tx.message.header.num_required_signatures]} == set(signers)


def test_sol_sweep_from_an_imported_address_to_the_imported_hot_is_signed(tmp_path):
    hot, dep, keys, pol = _sol_keys()
    H, D = Pubkey.from_string(sol_addr(hot)), Pubkey.from_string(sol_addr(dep))
    tx = {"message": _sol_msg([transfer(TransferParams(from_pubkey=D, to_pubkey=H, lamports=5_000_000))], H),
          "paths": {str(H): ik.ref(str(H)), str(D): ik.ref(str(D))}}
    r = core.handle(_sol_job("sweep", tx), Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert r["status"] == "signed", r
    _check_signed(r, {str(H), str(D)})


def test_usdc_sweep_from_an_imported_address_closes_its_account_to_the_imported_hot(tmp_path):
    hot, dep, keys, pol = _sol_keys()
    H, D = Pubkey.from_string(sol_addr(hot)), Pubkey.from_string(sol_addr(dep))
    ixs = [_create_ata(H, H), _transfer_checked(_ata(D), _ata(H), D, 7_000_000), _close(_ata(D), H, D)]
    tx = {"message": _sol_msg(ixs, H), "paths": {str(H): ik.ref(str(H)), str(D): ik.ref(str(D))},
          "token_owners": {str(_ata(H)): str(H)}}
    r = core.handle(_sol_job("sweep", tx), Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert r["status"] == "signed", r
    insp = SolanaSigner().inspect("solana", "sweep", tx, Keyring(W, keys, pol))
    assert {t.to for t in insp.transfers} == {str(H)}                     # the rent comes back to the hot wallet


def test_sol_sweep_to_the_seed_hot_is_refused_while_overridden(tmp_path):
    hot, dep, keys, pol = _sol_keys()
    S, D = Pubkey.from_string(W.hot_key("solana").address), Pubkey.from_string(sol_addr(dep))
    tx = {"message": _sol_msg([transfer(TransferParams(from_pubkey=D, to_pubkey=S, lamports=5))], S),
          "paths": {str(S): hot_path("solana"), str(D): ik.ref(str(D))}}
    r = core.handle(_sol_job("sweep", tx), Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert r["status"] == "refused"


def test_sol_payout_from_the_imported_hot_is_signed_and_the_seed_hot_refused(tmp_path):
    hot, dep, keys, pol = _sol_keys()
    H, S = Pubkey.from_string(sol_addr(hot)), Pubkey.from_string(W.hot_key("solana").address)
    to = sol_addr(sol_seed())
    tx = {"message": _sol_msg([transfer(TransferParams(from_pubkey=H, to_pubkey=Pubkey.from_string(to),
                                                       lamports=1_000_000))], H), "paths": {str(H): ik.ref(str(H))}}
    r = core.handle(_withdrawal_job(tx, to, 1_000_000, asset="SOL", network="solana"), Keyring(W, keys, pol), pol,
                    Journal(str(tmp_path / "j.db")))
    assert r["status"] == "signed", r
    _check_signed(r, {str(H)})
    tx = {"message": _sol_msg([transfer(TransferParams(from_pubkey=S, to_pubkey=Pubkey.from_string(to),
                                                       lamports=1_000_000))], S), "paths": {str(S): hot_path("solana")}}
    r = core.handle(_withdrawal_job(tx, to, 1_000_000, asset="SOL", network="solana", wid="w2", job_id=22),
                    Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j2.db")))
    assert r["status"] == "refused"


def test_sol_imported_key_needs_policy_to_allow_imported_deposits(tmp_path):
    hot, dep, keys, _ = _sol_keys()
    pol = policy()
    S, D = Pubkey.from_string(W.hot_key("solana").address), Pubkey.from_string(sol_addr(dep))
    tx = {"message": _sol_msg([transfer(TransferParams(from_pubkey=D, to_pubkey=S, lamports=5))], S),
          "paths": {str(S): hot_path("solana"), str(D): ik.ref(str(D))}}
    r = core.handle(_sol_job("sweep", tx), Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")))
    assert r["status"] == "refused" and "not a deposit key" in r["reason"]


# ------------------------------------------------------------------ hello
def test_hello_announces_the_hot_override_and_no_key(tmp_path):
    hot, deps, keys = _ltc_keys()
    haddr = ik.address_for_key("litecoin", hot)
    pol = _ltc_policy(haddr)
    seen = []

    def handler(req):
        seen.append(json.loads(req.content))
        return httpx.Response(200, json={"ok": True, "inventory_wanted": True})
    s = Signer("https://e", "t", Keyring(W, keys, pol), pol, Journal(str(tmp_path / "j.db")),
               client=httpx.Client(transport=httpx.MockTransport(handler)))
    s.hello()
    assert seen[0]["hot_overrides"] == {"litecoin": haddr}
    assert "imported_hot" in seen[0]["features"]
    assert seen[0]["hot_addresses"] == W.export()["hot_addresses"]      # the registration check is untouched
    assert {x["role"] for x in seen[1]["keys"]} == {"hot", "deposit"}
    clean(json.dumps(seen), utxo=[hot] + deps)


# ------------------------------------------------------------------ signer migrate
class FakeEngine:
    def __init__(self, status=200, fail=False):
        self.calls, self.status, self.fail = [], status, fail

    def __call__(self, req):
        if self.fail:
            raise httpx.ConnectError("down")
        self.calls.append((req.url.path, req.headers.get("authorization"), json.loads(req.content)))
        if self.status != 200:
            return httpx.Response(self.status, json={"detail": "refused by test"})
        return httpx.Response(200, json={"migration_id": 5, "code": json.loads(req.content)["digest"][:12]})


@pytest.fixture
def sdata(tmp_path, monkeypatch):
    d = tmp_path / "data"
    d.mkdir()
    store.save_seed(str(d), MN, SEED_KEY)
    (d / "policy.yaml").write_text(render_policy(SECRET))
    os.chmod(d / "policy.yaml", 0o640)
    (d / "engine.json").write_text(json.dumps({"engine_url": "https://engine.test", "signer_token": "stego_signer_t"}))
    monkeypatch.setenv("CDP_DATA_DIR", str(d))
    monkeypatch.setenv("CDP_SEED_KEY", SEED_KEY)
    monkeypatch.delenv("CDP_POLICY_FILE", raising=False)
    monkeypatch.delenv("CDP_ENGINE_URL", raising=False)
    monkeypatch.delenv("CDP_SIGNER_TOKEN", raising=False)
    eng = FakeEngine()
    monkeypatch.setattr(cli, "_http", lambda: httpx.Client(transport=httpx.MockTransport(lambda r: eng(r))))
    monkeypatch.setattr(migrate, "signer_is_pid1", lambda: False)
    return d, eng


def mrun(monkeypatch, argv, stdin="", stdin_cls=Pipe):
    out, err = Pipe(), io.StringIO()
    monkeypatch.setattr(sys, "stdin", stdin_cls(stdin))
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    code = cli.main(["migrate", *argv])
    return code, out.getvalue(), err.getvalue()


def _file(ltc_hot, ltc_deps, sol_hot, sol_deps):
    rows = [ltc_line(p, cid=str(1000 + i)) for i, p in enumerate(ltc_deps)]
    rows += [sol_line(s, cid=str(1000 + i)) for i, s in enumerate(sol_deps)]
    rows.append(mline("litecoin", wif("litecoin", ltc_hot), ik.address_for_key("litecoin", ltc_hot), role="hot"))
    rows.append(mline("solana", json.dumps(list(sol_secret(sol_hot))), sol_addr(sol_hot), role="hot"))
    return "\n".join(rows) + "\n"


def test_migrate_does_everything_in_one_go(sdata, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    d, eng = sdata
    lh, ld, sh, sd = new_key(), [new_key(), new_key()], sol_seed(), [sol_seed(), sol_seed(), sol_seed()]
    old_policy = (d / "policy.yaml").read_text()
    code, out, err = mrun(monkeypatch, ["-"], _file(lh, ld, sh, sd))
    assert code == 0, err
    # keys stored encrypted
    keys = keystore.load(str(d), SEED_KEY)
    assert sorted((k.family, k.role) for k in keys) == sorted([("litecoin", "deposit")] * 2 + [("litecoin", "hot")]
                                                              + [("solana", "deposit")] * 3 + [("solana", "hot")])
    # policy.yaml: the keys: block added, everything else (comments too) byte for byte, mode kept, old file kept
    new_policy = (d / "policy.yaml").read_text()
    assert new_policy.startswith(old_policy)
    pol = Policy.load(str(d / "policy.yaml"))
    lha, sha = ik.address_for_key("litecoin", lh), sol_addr(sh)
    assert pol.hot_ref("litecoin") == ik.ref(lha) and pol.hot_ref("solana") == ik.ref(sha)
    assert pol.deposit_sources("litecoin") == {"seed", "imported"} == pol.deposit_sources("solana")
    assert stat.S_IMODE(os.stat(d / "policy.yaml").st_mode) == 0o640
    assert (d / "policy.yaml.1").read_text() == old_policy
    Keyring(W, keys, pol)                                              # the signer will start with it
    # a backup was made, and said where
    backups = os.listdir(d / "backup")
    assert any(b.endswith(".enc") for b in backups) and any(b.endswith(".json") for b in backups)
    assert "backup" in out and "offline" in out
    # StegoPay got the public list, signed in with the signer token, and no key
    (path, authz, body), = eng.calls
    assert path == "/v1/signer/migrations" and authz == "Bearer stego_signer_t"
    assert body["hot"] == {"litecoin": lha, "solana": sha}
    assert sorted((i["customer_id"], i["network"]) for i in body["items"]) == sorted(
        [("1000", "litecoin"), ("1001", "litecoin"), ("1000", "solana"), ("1001", "solana"), ("1002", "solana")])
    assert all(i["current"] is True for i in body["items"])
    assert body["digest"] == ik.migration_digest(body["items"], body["hot"])
    assert f"Confirm code: {body['digest'][:12]}" in out and "/v1/migrations/5/confirm" in out
    # no key anywhere but the encrypted keystore
    everything = out + err + caplog.text + json.dumps(eng.calls) + new_policy
    everything += "".join(open(d / "backup" / b).read() for b in backups)
    clean(everything, utxo=[lh] + ld, sol=[sh] + sd)


def test_migrate_is_safe_to_run_again(sdata, monkeypatch):
    d, eng = sdata
    text = _file(new_key(), [new_key()], sol_seed(), [sol_seed()])
    assert mrun(monkeypatch, ["-"], text)[0] == 0
    first_policy = (d / "policy.yaml").read_text()
    code, out, err = mrun(monkeypatch, ["-"], text)
    assert code == 0, err
    assert "0 added" in out and "already right" in out
    assert (d / "policy.yaml").read_text() == first_policy
    assert len(eng.calls) == 2 and eng.calls[0][2] == eng.calls[1][2]


def test_migrate_reads_csv_and_a_file(sdata, monkeypatch, tmp_path):
    d, eng = sdata
    p, seed = new_key(), sol_seed()
    f = tmp_path / "m.csv"
    f.write_text("network,address,key,customer_id,current\n"
                 f"litecoin,{ik.address_for_key('litecoin', p)},{wif('litecoin', p)},7,true\n"
                 f"solana,{sol_addr(seed)},{seed.hex()},8,false\n")
    code, out, err = mrun(monkeypatch, [str(f)])
    assert code == 0, err
    items = {i["customer_id"]: i for i in eng.calls[0][2]["items"]}
    assert items["7"]["network"] == "litecoin" and items["7"]["current"] is True
    assert items["8"]["network"] == "solana" and items["8"]["current"] is False
    assert "Delete the export file" in out
    clean(out + err, utxo=[p], sol=[seed])


def test_migrate_dry_run_writes_and_sends_nothing(sdata, monkeypatch):
    d, eng = sdata
    old = (d / "policy.yaml").read_text()
    lh = new_key()
    code, out, err = mrun(monkeypatch, ["-", "--dry-run"], _file(lh, [new_key()], sol_seed(), [sol_seed()]))
    assert code == 0, err
    assert "dry run" in out and "keys:" in out and ik.address_for_key("litecoin", lh) in out
    assert not (d / keystore.IMPORTED_FILE).exists() and not (d / "backup").exists()
    assert (d / "policy.yaml").read_text() == old and not (d / "policy.yaml.1").exists()
    assert eng.calls == []


def test_migrate_without_a_seed_key_explains_what_to_do(sdata, monkeypatch):
    d, eng = sdata
    monkeypatch.delenv("CDP_SEED_KEY")
    code, out, err = mrun(monkeypatch, ["-"], _file(new_key(), [new_key()], sol_seed(), [sol_seed()]))
    assert code == 1
    assert "openssl rand" in err and "offline" in err and "signer.env" in err and "Nothing was imported" in err
    assert not (d / keystore.IMPORTED_FILE).exists() and eng.calls == []


def test_migrate_one_bad_line_writes_nothing_and_names_the_line(sdata, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    d, eng = sdata
    p, q, seed = new_key(), new_key(), sol_seed()
    old = (d / "policy.yaml").read_text()
    text = "\n".join([ltc_line(p), mline("litecoin", wif("litecoin", q), ik.address_for_key("litecoin", p), "9"),
                      sol_line(seed)])
    code, out, err = mrun(monkeypatch, ["-"], text)
    assert code == 1 and "line 2" in err and "nothing was imported" in err
    assert not (d / keystore.IMPORTED_FILE).exists() and (d / "policy.yaml").read_text() == old and eng.calls == []
    clean(out + err + caplog.text, utxo=[p, q], sol=[seed])


@pytest.mark.parametrize("rows,why", [
    (lambda p, s: [ltc_line(p, cid=None)], "customer_id is required"),
    (lambda p, s: [mline("litecoin", wif("litecoin", p), ik.address_for_key("litecoin", p), "3", role="hot")],
     "no customer_id"),
    (lambda p, s: [mline("solana", base58.encode(s), sol_addr(s), role="hot"),
                   mline("solana", base58.encode(sol_secret(s)), sol_addr(s), role="hot")], "also on line 1"),
    (lambda p, s: [ltc_line(p, current="maybe")], "current must be"),
    (lambda p, s: [ltc_line(p, secret="x")], "unknown field"),
    (lambda p, s: [mline("ethereum", p.hex(), "0x" + "1" * 40, "1")], "can't be imported yet"),
])
def test_migrate_refusals(sdata, monkeypatch, rows, why):
    d, eng = sdata
    p, s = new_key(), sol_seed()
    code, out, err = mrun(monkeypatch, ["-"], "\n".join(rows(p, s)))
    assert code == 1 and why in err, err
    assert not (d / keystore.IMPORTED_FILE).exists() and eng.calls == []
    clean(out + err, utxo=[p], sol=[s])


def test_migrate_refuses_two_hot_wallets_for_one_network(sdata, monkeypatch):
    d, eng = sdata
    a, b = new_key(), new_key()
    text = "\n".join(mline("litecoin", wif("litecoin", k), ik.address_for_key("litecoin", k), role="hot") for k in (a, b))
    code, out, err = mrun(monkeypatch, ["-"], text)
    assert code == 1 and "second hot wallet" in err


def test_migrate_never_takes_a_key_on_the_command_line(sdata, monkeypatch):
    d, eng = sdata
    p, seed = new_key(), sol_seed()
    for argv in ([wif("litecoin", p)], [base58.encode(seed)], ["-", "--key", p.hex()], ["-", "-", ],
                 ["--label=" + p.hex()], []):
        code, out, err = mrun(monkeypatch, argv)
        assert code in (1, 2), argv
        clean(out + err, utxo=[p], sol=[seed])
    assert not (d / keystore.IMPORTED_FILE).exists() and eng.calls == []


def test_migrate_refuses_a_terminal_on_stdin(sdata, monkeypatch):
    code, out, err = mrun(monkeypatch, ["-"], "", stdin_cls=Tty)
    assert code == 1 and "pipe" in err


def test_migrate_keeps_other_networks_in_an_existing_keys_block(sdata, monkeypatch):
    d, eng = sdata
    text = (d / "policy.yaml").read_text().replace("cold_addresses: {}\n", "", 1)
    text += "keys:\n  dogecoin: { hot: seed, deposits: [seed, imported] }\n\ncold_addresses: {}\n"
    (d / "policy.yaml").write_text(text)
    code, out, err = mrun(monkeypatch, ["-"], ltc_line(new_key()))
    assert code == 0, err
    pol = Policy.load(str(d / "policy.yaml"))
    assert pol.deposit_sources("dogecoin") == {"seed", "imported"} and pol.deposit_sources("litecoin") == {"seed", "imported"}
    assert pol.hot_ref("litecoin") == "seed"
    raw = yaml.safe_load((d / "policy.yaml").read_text())
    assert raw["cold_addresses"] == {}                                   # what followed the block is still there


def test_migrate_gives_policy_yaml_back_to_the_signer_when_run_as_root(sdata, monkeypatch):
    """docker exec -u 0: a root-owned policy.yaml stops a signer that runs as uid 10001 (it happened on a live one).
    migrate writes it with seed.json's owner and keeps its mode."""
    d, eng = sdata
    calls = _fake_root(monkeypatch, d)
    code, out, err = mrun(monkeypatch, ["-"], _file(new_key(), [new_key()], sol_seed(), [sol_seed()]))
    assert code == 0, err
    given = {os.path.basename(p): o for p, o in calls}
    assert given.get(".policy.yaml.tmp-%d" % os.getpid()) == (10001, 10001)
    assert given.get("policy.yaml.1") == (10001, 10001)
    assert given.get(keystore.IMPORTED_FILE + ".tmp-%d" % os.getpid()) == (10001, 10001)
    assert given.get("backup") == (10001, 10001)
    assert all(o == (10001, 10001) for o in given.values())
    assert "uid 0" in out and "uid 10001" in out
    assert stat.S_IMODE(os.stat(d / "policy.yaml").st_mode) == 0o640


def test_migrate_as_the_signers_own_user_changes_no_owner(sdata, monkeypatch):
    d, eng = sdata
    chowns = []
    monkeypatch.setattr(fsutil, "chown", lambda *a: chowns.append(a))
    code, out, err = mrun(monkeypatch, ["-"], ltc_line(new_key()))
    assert code == 0, err
    assert chowns == [] and "uid" not in out


def test_migrate_when_stegopay_is_unreachable_keeps_the_keys_and_says_run_again(sdata, monkeypatch):
    d, eng = sdata
    eng.fail = True
    code, out, err = mrun(monkeypatch, ["-"], ltc_line(new_key()))
    assert code == 1 and "run the same command again" in err.lower()
    assert keystore.load(str(d), SEED_KEY)
    eng.fail = False
    assert mrun(monkeypatch, ["-"], ltc_line(new_key()))[0] == 0


def test_migrate_reports_what_stegopay_refused(sdata, monkeypatch):
    d, eng = sdata
    eng.status = 400
    code, out, err = mrun(monkeypatch, ["-"], ltc_line(new_key()))
    assert code == 1 and "refused by test" in err


def test_migrate_restarts_the_signer_itself(sdata, monkeypatch):
    d, eng = sdata
    killed = []
    monkeypatch.setattr(migrate, "signer_is_pid1", lambda: True)
    monkeypatch.setattr(migrate.os, "kill", lambda pid, sig: killed.append((pid, sig)))
    code, out, err = mrun(monkeypatch, ["-"], ltc_line(new_key()))
    assert code == 0 and killed == [(1, signal.SIGTERM)] and "Restarting the signer" in out
    killed.clear()
    code, out, err = mrun(monkeypatch, ["-", "--no-restart"], ltc_line(new_key()))
    assert code == 0 and killed == [] and "docker restart stegopay-signer" in out


def test_migrate_refuses_before_setup(sdata, monkeypatch):
    d, eng = sdata
    (d / "engine.json").unlink()
    code, out, err = mrun(monkeypatch, ["-"], ltc_line(new_key()))
    assert code == 1 and "set up" in err and not (d / keystore.IMPORTED_FILE).exists()


def test_run_refuses_a_policy_naming_a_missing_hot_key(sdata, monkeypatch, tmp_path):
    d, eng = sdata
    text = (d / "policy.yaml").read_text() + '\nkeys:\n  litecoin: { hot: "imported:ltc1qnothere", deposits: [seed] }\n'
    (d / "policy.yaml").write_text(text)
    monkeypatch.setattr(Signer, "run_forever", lambda self: (_ for _ in ()).throw(AssertionError("must not run")))
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    assert cli.main(["run"]) == 1 and "no imported hot key" in err.getvalue()


def test_new_policy_text_replaces_only_the_keys_block():
    text = "version: 1\nkeys:\n  dogecoin: { hot: seed, deposits: [seed] }\n  # a note\n\nallowed_assets: [LTC]\n"
    block = {"litecoin": {"hot": "seed", "deposits": ["seed", "imported"]}}
    out = migrate.new_policy_text(text, block)
    assert out == "version: 1\nkeys:\n  litecoin: { hot: seed, deposits: [seed, imported] }\n\nallowed_assets: [LTC]\n"
    assert migrate.new_policy_text("version: 1", block).endswith("keys:\n  litecoin: { hot: seed, deposits: [seed, imported] }\n")


def test_sigterm_stops_the_signer_between_jobs(sdata, monkeypatch):
    """As PID 1 in its container the signer would ignore SIGTERM without a handler: `docker stop` would wait for the
    kill, and `signer migrate` couldn't restart it. The handler lets the job in hand finish, then leaves the loop."""
    seen = []

    def fake_run(self):
        os.kill(os.getpid(), signal.SIGTERM)
        seen.append(self.stopping.is_set())
    old = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(Signer, "run_forever", fake_run)
    try:
        assert cli.main(["run"]) == 0
    finally:
        signal.signal(signal.SIGTERM, old)
    assert seen == [True]


def test_run_forever_returns_once_stopping(tmp_path):
    calls = []

    def handler(req):
        calls.append(req.url.path)
        return httpx.Response(200, json=[] if req.url.path.endswith("/jobs") else {"ok": True})
    pol = policy()
    s = Signer("https://e", "t", Keyring(W, [], pol), pol, Journal(str(tmp_path / "j.db")),
               client=httpx.Client(transport=httpx.MockTransport(handler)))
    orig = s.run_once
    s.run_once = lambda: (s.stopping.set(), orig())[1]
    s.run_forever(idle_sleep=30)          # would sleep 30 s if the stop didn't cut the wait short
    assert "/v1/signer/hello" in calls
