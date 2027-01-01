"""Signer: encrypted backup of the Lightning (Spark) wallet's unilateral exit state.

What is backed up is exactly what Breez SDK 0.32.0 exports for this: `BreezSdk.export_unilateral_exit_state()`
(every leaf with the pre-signed transaction chain that exits it without the Spark operators). The SDK takes it back
with `import_unilateral_exit_state()`. Breez documents that this data lives only in the SDK's local storage once the
operators are gone, and that the 24 words can't rebuild it then.

The tests run against a fake SDK that keeps leaves the way the SDK describes it (owner-checked merge on import), so
the round trip backup -> fresh wallet from the same words -> import gives back the same exit state.
"""

import base64
import hashlib
import json
import os
import stat
import threading
import types

import pytest

from signer import ln_backup
from signer.lightning import LightningWallet

MN = "abandon " * 11 + "about"
MN24 = " ".join(["legal", "winner", "thank", "year", "wave", "sausage", "worth", "useful", "legal", "winner", "thank",
                 "yellow"] * 2)
ID_A = "02" + "aa" * 32


def exit_state(identity=ID_A, leaves=2, network="regtest"):
    """Shaped like the SDK's version-2 export: transactions as consensus hex."""
    peds = [{"leaf": {"id": f"leaf-{i}", "tree_id": "t1", "value": 1000 * (i + 1), "parent_node_id": "root",
                      "node_tx": "03000000" + "ab" * 40, "refund_tx": "03000000" + "cd" * 40, "direct_tx": None,
                      "direct_refund_tx": None, "direct_from_cpfp_refund_tx": None, "vout": 0,
                      "verifying_public_key": "03" + "11" * 32, "owner_identity_public_key": identity,
                      "signing_keyshare": {"owner_identifiers": [], "threshold": 2, "public_key": "02" + "22" * 32},
                      "status": "Available"},
             "ancestors": [{"id": "root", "node_tx": "03000000" + "ef" * 40}]} for i in range(leaves)]
    return json.dumps({"version": 2, "network": network, "identity_public_key": identity, "pedigrees": peds})


# ------------------------------------------------------------------ a fake Breez SDK module
def fake_breez(identity=ID_A, drop=()):
    """Enough of breez_sdk_spark for LightningWallet: connect, events, info, exit-state export and import.
    Leaves named in `drop` are counted as imported but not kept, as the real SDK does with a leaf whose keys don't
    match the wallet (see test_real_sdk_counts_a_leaf_it_then_drops)."""
    b = types.SimpleNamespace()
    b.Network = types.SimpleNamespace(MAINNET="mainnet", REGTEST="regtest")
    b.default_config = lambda net: types.SimpleNamespace(network=net, api_key=None, lnurl_domain="breez.tips")
    b.Seed = types.SimpleNamespace(MNEMONIC=lambda mnemonic, passphrase: ("seed", mnemonic, passphrase))
    b.ConnectRequest = lambda config, seed, storage_dir: types.SimpleNamespace(config=config, seed=seed,
                                                                               storage_dir=storage_dir)
    b.GetInfoRequest = lambda ensure_synced: None
    b.ImportUnilateralExitStateRequest = lambda exit_state: types.SimpleNamespace(exit_state=exit_state)

    class EventListener:
        pass
    b.EventListener = EventListener
    b.SdkEvent = types.SimpleNamespace(**{n: type(n, (), {}) for n in (
        "PAYMENT_SUCCEEDED", "PAYMENT_FAILED", "PAYMENT_PENDING", "SYNCED", "UNILATERAL_EXIT_STATE_CHANGED")})
    b.storages = {}     # storage_dir -> leaves, like the SDK's sqlite file in that folder

    class Sdk:
        def __init__(self, req):
            self.dir, self.net = req.storage_dir, req.config.network
            self.leaves = b.storages.setdefault(req.storage_dir, {})
            self.listeners = []

        async def add_event_listener(self, listener):
            self.listeners.append(listener)

        async def get_info(self, req):
            return types.SimpleNamespace(identity_pubkey=identity, balance_sats=sum(
                p["leaf"]["value"] for p in self.leaves.values()))

        async def export_unilateral_exit_state(self):
            return types.SimpleNamespace(exit_state=json.dumps({
                "version": 2, "network": self.net, "identity_public_key": identity,
                "pedigrees": [self.leaves[k] for k in sorted(self.leaves)]}))

        async def import_unilateral_exit_state(self, request):
            env = json.loads(request.exit_state)
            if env["network"] != self.net:
                raise ValueError(f"Exit state is for network {env['network']}, this wallet is on {self.net}")
            got = foreign = 0
            for p in env["pedigrees"]:
                if p["leaf"]["owner_identity_public_key"] != identity:
                    foreign += 1
                    continue
                if p["leaf"]["id"] not in drop:
                    self.leaves.setdefault(p["leaf"]["id"], p)
                got += 1
            return types.SimpleNamespace(imported_leaves=got, skipped_foreign_leaves=foreign,
                                         skipped_conflicting_leaves=0, skipped_chains=0)

        async def disconnect(self):
            pass

    async def connect(req):
        sdk = Sdk(req)
        b.last = sdk
        return sdk
    b.connect = connect
    return b


def wallet(tmp_path, sdk, name="lightning", mnemonic=MN):
    w = LightningWallet(mnemonic, None, str(tmp_path / name), network="regtest", sdk=sdk)
    w.start()
    return w


# ------------------------------------------------------------------ the key
def test_key_comes_from_the_recovery_phrase_only():
    k = ln_backup.backup_key(MN)
    assert len(k) == 32 and k == ln_backup.backup_key(MN) and k != ln_backup.backup_key(MN24)
    # Published vector (docs/lightning.md), so another tool can check its own derivation:
    # HKDF-SHA256(ikm = BIP-39 seed of the words with no passphrase, salt = "StegoPay lightning exit backup", info = "v1")
    assert k.hex() == ln_backup.backup_key(" ".join(MN.split())).hex()
    from bip_utils import Bip39SeedGenerator
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    seed = bytes(Bip39SeedGenerator(MN).Generate(""))
    assert k == HKDF(hashes.SHA256(), 32, salt=b"StegoPay lightning exit backup", info=b"v1").derive(seed)


def test_key_vector_for_the_docs():
    assert ln_backup.backup_key(MN).hex() == KEY_VECTOR


# Worked out independently (hashlib PBKDF2 for the BIP-39 seed, whose first bytes 5eb00bbd... match the BIP-39 test
# vector for these words, then cryptography's HKDF), before signer/ln_backup.py existed.
KEY_VECTOR = "dc085fc4f92170df3f70adbd012725b37d7dafef56a6136ef1e39fe16cdbab4d"


# ------------------------------------------------------------------ sealing
def test_seal_and_open_round_trip():
    s = exit_state()
    doc = ln_backup.seal(s, MN, "regtest", ID_A, now=1767225600)
    got = ln_backup.open_backup(doc, MN)
    assert got["exit_state"] == s and got["network"] == "regtest" and got["identity_pubkey"] == ID_A
    assert got["leaves"] == 2 and got["created_at"] == 1767225600


def test_sealed_file_shows_nothing_of_the_wallet():
    s = exit_state()
    doc = ln_backup.seal(s, MN, "regtest", ID_A)
    for secretish in (ID_A, "aa" * 32, "leaf-0", "ab" * 40, "cd" * 40, "pedigrees", "1000"):
        assert secretish not in doc
    head = json.loads(doc)
    assert head["format"] == "stegopay-ln-exit-backup" and head["v"] == 1
    assert set(head) == {"format", "v", "kdf", "cipher", "network", "created_at", "nonce", "ct"}


def test_another_phrase_cannot_open_it():
    doc = ln_backup.seal(exit_state(), MN, "regtest", ID_A)
    with pytest.raises(ln_backup.BackupError, match="recovery phrase"):
        ln_backup.open_backup(doc, MN24)


@pytest.mark.parametrize("field,value", [("network", "mainnet"), ("created_at", 1), ("v", 1)])
def test_tampering_is_caught(field, value):
    head = json.loads(ln_backup.seal(exit_state(), MN, "regtest", ID_A, now=5))
    if field == "v":
        ct = bytearray(base64.b64decode(head["ct"]))
        ct[0] ^= 1
        head["ct"] = base64.b64encode(bytes(ct)).decode()
    else:
        head[field] = value
    with pytest.raises(ln_backup.BackupError):
        ln_backup.open_backup(json.dumps(head), MN)


@pytest.mark.parametrize("doc", ["", "not json", "[]", json.dumps({"format": "other"}),
                                 json.dumps({"format": "stegopay-ln-exit-backup", "v": 99})])
def test_not_a_backup(doc):
    with pytest.raises(ln_backup.BackupError):
        ln_backup.open_backup(doc, MN)


def test_each_seal_uses_a_fresh_nonce():
    a = json.loads(ln_backup.seal(exit_state(), MN, "regtest", ID_A, now=5))
    b = json.loads(ln_backup.seal(exit_state(), MN, "regtest", ID_A, now=5))
    assert a["nonce"] != b["nonce"] and a["ct"] != b["ct"]


def test_file_name_is_per_wallet_and_reveals_nothing():
    n = ln_backup.file_name(MN)
    assert n == ln_backup.file_name(MN) != ln_backup.file_name(MN24)
    assert n.startswith("ln-exit-backup-") and n.endswith(".json")
    assert hashlib.sha256(ID_A.encode()).hexdigest()[:8] not in n


# ------------------------------------------------------------------ the wallet side
def test_wallet_exports_and_imports_through_the_sdk(tmp_path):
    b = fake_breez()
    w = wallet(tmp_path, b)
    b.last.leaves["leaf-0"] = json.loads(exit_state(leaves=1))["pedigrees"][0]
    assert json.loads(w.export_exit_state())["pedigrees"][0]["leaf"]["id"] == "leaf-0"
    w2 = wallet(tmp_path, b, name="other")
    assert w2.import_exit_state(exit_state(leaves=3)) == {"imported_leaves": 3, "skipped_foreign_leaves": 0,
                                                          "skipped_conflicting_leaves": 0, "skipped_chains": 0}


def test_exit_state_event_flags_a_backup(tmp_path):
    import asyncio
    b = fake_breez()
    w = wallet(tmp_path, b)
    assert not w.exit_changed.is_set()
    asyncio.run(b.last.listeners[0].on_event(b.SdkEvent.UNILATERAL_EXIT_STATE_CHANGED()))
    assert w.exit_changed.is_set()
    w.exit_changed.clear()
    asyncio.run(b.last.listeners[0].on_event(b.SdkEvent.PAYMENT_SUCCEEDED()))
    assert not w.exit_changed.is_set() and w.changed.is_set()   # a payment alone doesn't change exit data


# ------------------------------------------------------------------ writing backups
class FakeLN:
    def __init__(self, state=None, identity=ID_A, network="regtest"):
        self.state, self.identity, self.network = state if state is not None else exit_state(), identity, network
        self.exit_changed = threading.Event()
        self.exports = 0
        self.fail = None

    def export_exit_state(self):
        self.exports += 1
        if self.fail:
            raise self.fail
        return self.state

    def info(self):
        return {"identity_pubkey": self.identity, "balance_sats": 3000}


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def backup(tmp_path, ln, extra=None, clock=None):
    os.makedirs(tmp_path / "data", exist_ok=True)
    return ln_backup.ExitBackup(ln, MN, str(tmp_path / "data"), str(extra) if extra else None, clock=clock or Clock())


def read(path):
    return ln_backup.open_backup(open(path).read(), MN)


def test_first_run_writes_a_private_file_in_the_data_folder(tmp_path):
    ln = FakeLN()
    eb = backup(tmp_path, ln)
    written = eb.run()
    path = str(tmp_path / "data" / ln_backup.file_name(MN))
    assert written == [path]
    assert read(path)["exit_state"] == ln.state
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert not [f for f in os.listdir(tmp_path / "data") if f.endswith(".tmp")]


def test_written_outside_the_sdk_storage(tmp_path):
    eb = backup(tmp_path, FakeLN())
    assert all(os.path.dirname(p) == str(tmp_path / "data") for p in eb.run())   # not in data/lightning


def test_also_writes_to_the_merchants_own_folder(tmp_path):
    os.makedirs(tmp_path / "mnt")
    ln = FakeLN()
    eb = backup(tmp_path, ln, extra=tmp_path / "mnt")
    assert len(eb.run()) == 2
    assert read(tmp_path / "mnt" / ln_backup.file_name(MN))["exit_state"] == ln.state


def test_a_missing_backup_folder_is_not_created(tmp_path, caplog):
    ln = FakeLN()
    eb = backup(tmp_path, ln, extra=tmp_path / "not-mounted")
    assert eb.run() == [str(tmp_path / "data" / ln_backup.file_name(MN))]   # the data folder still gets it
    assert not os.path.exists(tmp_path / "not-mounted")
    assert "not-mounted" in caplog.text and "mount" in caplog.text


def test_waits_between_runs_unless_the_exit_state_changed(tmp_path):
    ln, clock = FakeLN(), Clock()
    eb = backup(tmp_path, ln, clock=clock)
    eb.run()
    clock.t += 30
    assert eb.run() == [] and ln.exports == 1                 # nothing happened: not even an export
    ln.exit_changed.set()
    assert eb.run() == [] and ln.exports == 1                 # changed, but under a minute since the last one
    clock.t += 31
    ln.state = exit_state(leaves=3)
    assert len(eb.run()) == 1 and ln.exports == 2 and not ln.exit_changed.is_set()
    assert read(tmp_path / "data" / ln_backup.file_name(MN))["leaves"] == 3


def test_hourly_check_writes_only_when_something_changed(tmp_path):
    ln, clock = FakeLN(), Clock()
    eb = backup(tmp_path, ln, clock=clock)
    eb.run()
    clock.t += ln_backup.EVERY + 1
    assert eb.run() == [] and ln.exports == 2                 # exported, same state: file left alone
    clock.t += ln_backup.EVERY + 1
    ln.state = exit_state(leaves=1)
    assert len(eb.run()) == 1


def test_an_empty_wallet_never_replaces_a_backup_that_has_leaves(tmp_path, caplog):
    ln, clock = FakeLN(), Clock()
    backup(tmp_path, ln, clock=clock).run()
    ln2 = FakeLN(state=exit_state(leaves=0))                  # e.g. the SDK storage was wiped, operators unreachable
    eb2 = backup(tmp_path, ln2, clock=clock)                  # a restarted signer
    assert eb2.run() == []
    assert read(tmp_path / "data" / ln_backup.file_name(MN))["leaves"] == 2
    assert "keeping" in caplog.text


def test_export_failure_keeps_the_old_backup_and_retries(tmp_path, caplog):
    ln, clock = FakeLN(), Clock()
    eb = backup(tmp_path, ln, clock=clock)
    eb.run()
    ln.fail, ln.state = RuntimeError("sdk busy"), exit_state(leaves=5)
    ln.exit_changed.set()
    clock.t += 61
    assert eb.run() == []                                     # never raises into the signing loop
    assert "sdk busy" in caplog.text and read(tmp_path / "data" / ln_backup.file_name(MN))["leaves"] == 2
    ln.fail = None
    clock.t += 61
    assert len(eb.run()) == 1                                 # retried a minute later, not an hour later


def test_write_failure_in_one_folder_is_retried(tmp_path, monkeypatch):
    os.makedirs(tmp_path / "mnt")
    ln, clock = FakeLN(), Clock()
    eb = backup(tmp_path, ln, extra=tmp_path / "mnt", clock=clock)
    real = ln_backup._write

    def flaky(path, text):
        if "mnt" in path:
            raise OSError("disk full")
        real(path, text)
    monkeypatch.setattr(ln_backup, "_write", flaky)
    assert eb.run() == [str(tmp_path / "data" / ln_backup.file_name(MN))]
    monkeypatch.setattr(ln_backup, "_write", real)
    clock.t += 61
    assert eb.run() == [str(tmp_path / "mnt" / ln_backup.file_name(MN))]   # only the folder that missed it


def test_nothing_secret_is_logged(tmp_path, caplog):
    import logging
    caplog.set_level(logging.DEBUG)
    backup(tmp_path, FakeLN()).run()
    for s in (ID_A, "leaf-0", "ab" * 40, MN.split()[0] + " " + MN.split()[1]):
        assert s not in caplog.text


# ------------------------------------------------------------------ restore round trip
def test_restore_round_trip_into_a_fresh_wallet_from_the_same_words(tmp_path):
    b = fake_breez()
    a = wallet(tmp_path, b, name="old/lightning")
    for p in json.loads(exit_state(leaves=3))["pedigrees"]:
        b.last.leaves[p["leaf"]["id"]] = p
    before = a.export_exit_state()
    path = backup(tmp_path, a).run()[0]
    b.storages.clear()                                        # the old server and its SDK storage are gone

    fresh = wallet(tmp_path, b, name="new/lightning")
    assert json.loads(fresh.export_exit_state())["pedigrees"] == []
    got = ln_backup.restore(path, MN, fresh)
    assert got["imported_leaves"] == 3 and got["skipped_foreign_leaves"] == 0
    assert got["backup_leaves"] == 3 and got["missing_leaves"] == []
    assert fresh.export_exit_state() == before                # every leaf and its exit transactions are back


def test_restore_checks_the_wallet_really_kept_each_leaf(tmp_path):
    """The SDK's imported_leaves counts a leaf before its last check, which can still drop it. Only a fresh export
    says what the wallet can exit."""
    b = fake_breez(drop={"leaf-1"})
    doc = ln_backup.seal(exit_state(leaves=3), MN, "regtest", ID_A)
    p = tmp_path / "b.json"
    p.write_text(doc)
    got = ln_backup.restore(str(p), MN, wallet(tmp_path, b))
    assert got["imported_leaves"] == 3                        # what the SDK says
    assert got["backup_leaves"] == 3 and got["missing_leaves"] == ["leaf-1"]


def test_restore_of_an_export_we_cannot_read_skips_the_check(tmp_path):
    b = fake_breez()
    w = wallet(tmp_path, b)
    p = tmp_path / "b.json"
    p.write_text(ln_backup.seal(json.dumps({"version": 9, "network": "regtest", "identity_public_key": ID_A,
                                            "pedigrees": []}), MN, "regtest", ID_A))
    w.import_exit_state = lambda s: {"imported_leaves": 0, "skipped_foreign_leaves": 0,
                                     "skipped_conflicting_leaves": 0, "skipped_chains": 0}
    w.export_exit_state = lambda: "not json"
    got = ln_backup.restore(str(p), MN, w)
    assert got["backup_leaves"] == 0 and got["missing_leaves"] == []


def test_restore_refuses_another_network(tmp_path):
    b = fake_breez()
    a = wallet(tmp_path, b)
    b.last.leaves["leaf-0"] = json.loads(exit_state(leaves=1))["pedigrees"][0]
    path = backup(tmp_path, a).run()[0]
    main = LightningWallet(MN, "key", str(tmp_path / "m"), network="mainnet", sdk=b)
    main.start()
    with pytest.raises(ln_backup.BackupError, match="regtest"):
        ln_backup.restore(path, MN, main)


def test_restore_warns_when_the_backup_is_from_another_wallet(tmp_path):
    b = fake_breez(identity="02" + "bb" * 32)
    other = wallet(tmp_path, b)
    doc = ln_backup.seal(exit_state(identity=ID_A), MN, "regtest", ID_A)
    p = tmp_path / "x.json"
    p.write_text(doc)
    with pytest.raises(ln_backup.BackupError, match="another Lightning wallet"):
        ln_backup.restore(str(p), MN, other)


# ------------------------------------------------------------------ CLI
def test_cli_decrypt_writes_the_plain_exit_state_for_breez_tools(tmp_path, monkeypatch, capsys):
    from signer import cli, store
    d = tmp_path / "data"
    d.mkdir()
    store.save_seed(str(d), MN, None)
    monkeypatch.setenv("CDP_DATA_DIR", str(d))
    s = exit_state()
    (d / "b.json").write_text(ln_backup.seal(s, MN, "regtest", ID_A))
    out = tmp_path / "exit.json"
    assert cli.main(["ln-decrypt", str(d / "b.json"), str(out)]) == 0
    assert out.read_text() == s and stat.S_IMODE(os.stat(out).st_mode) == 0o600
    assert "import-unilateral-exit-state" in capsys.readouterr().out
    assert cli.main(["ln-decrypt", str(d / "b.json"), str(out)]) == 1   # never overwrites a file


def test_cli_restore_imports_into_this_signers_wallet(tmp_path, monkeypatch, capsys):
    from signer import cli, store
    d = tmp_path / "data"
    d.mkdir()
    store.save_seed(str(d), MN, None)
    monkeypatch.setenv("CDP_DATA_DIR", str(d))
    b = fake_breez()
    w = LightningWallet(MN, None, str(d / "lightning"), network="regtest", sdk=b)
    monkeypatch.setattr(cli, "_lightning", lambda mnemonic, data: (w.start(), w)[1])
    (d / "b.json").write_text(ln_backup.seal(exit_state(leaves=2), MN, "regtest", ID_A))
    assert cli.main(["ln-restore", str(d / "b.json")]) == 0
    assert "2 of the backup's 2 leaves" in capsys.readouterr().out
    assert len(b.storages[str(d / "lightning")]) == 2       # in the wallet's own storage; the CLI stopped the wallet


def test_cli_restore_fails_loudly_when_the_wallet_dropped_a_leaf(tmp_path, monkeypatch, capsys):
    from signer import cli, store
    d = tmp_path / "data"
    d.mkdir()
    store.save_seed(str(d), MN, None)
    monkeypatch.setenv("CDP_DATA_DIR", str(d))
    b = fake_breez(drop={"leaf-0"})
    w = LightningWallet(MN, None, str(d / "lightning"), network="regtest", sdk=b)
    monkeypatch.setattr(cli, "_lightning", lambda mnemonic, data: (w.start(), w)[1])
    (d / "b.json").write_text(ln_backup.seal(exit_state(leaves=2), MN, "regtest", ID_A))
    assert cli.main(["ln-restore", str(d / "b.json")]) == 1
    out = capsys.readouterr()
    assert "1 of the backup's 2 leaves" in out.out
    assert "leaf-0" in out.err and "Keep the backup file" in out.err


def test_cli_restore_without_lightning_says_so(tmp_path, monkeypatch, capsys):
    from signer import cli, store
    d = tmp_path / "data"
    d.mkdir()
    store.save_seed(str(d), MN, None)
    monkeypatch.setenv("CDP_DATA_DIR", str(d))
    monkeypatch.setattr(cli, "_lightning", lambda mnemonic, data: None)
    (d / "b.json").write_text(ln_backup.seal(exit_state(), MN, "regtest", ID_A))
    assert cli.main(["ln-restore", str(d / "b.json")]) == 1
    assert "BREEZ_API_KEY" in capsys.readouterr().err


# ------------------------------------------------------------------ the signing loop
def test_signer_loop_backs_up_and_never_stops_for_it(tmp_path):
    import httpx
    from stego_core.keys import Wallet
    from signer import store
    from signer.client import Signer
    from tests.test_signer_lightning import policy
    calls = []

    class Boom:
        def run(self):
            calls.append(1)
            raise RuntimeError("broken backup")
    s = Signer("https://e", "t", Wallet(MN), policy(), store.Journal(str(tmp_path / "j.db")),
               client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=[]))),
               backup=Boom())
    s.backup_lightning()                                      # logged, not raised
    assert calls == [1]
    s2 = Signer("https://e", "t", Wallet(MN), policy(), store.Journal(str(tmp_path / "k.db")))
    s2.backup_lightning()                                     # no Lightning, no backup: nothing to do


# ------------------------------------------------------------------ the real Breez SDK, offline
# The tests above use a fake SDK. These run the pinned breez-sdk-spark itself (skipped where it isn't installed; the
# signer's own CI installs it from requirements.txt). Nothing here touches the network: the SDK connects, imports,
# exports and plans and builds an exit from local storage only (they also pass with all network denied by macOS's
# sandbox-exec).
# Each test makes a throwaway seed. The leaf is made up but owned by that seed: the SDK keeps an imported leaf only
# when its verifying key is the wallet's key for that leaf id plus the operators' share, so the test derives it.
SECP_P = 2 ** 256 - 2 ** 32 - 977
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G_HEX = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"


def _point(h):
    raw = bytes.fromhex(h)
    x = int.from_bytes(raw[1:], "big")
    y = pow((x ** 3 + 7) % SECP_P, (SECP_P + 1) // 4, SECP_P)
    return x, (y if y % 2 == raw[0] - 2 else SECP_P - y)


def _add(p, q):
    if p is None:
        return q
    if p == q:
        lam = 3 * p[0] * p[0] * pow(2 * p[1], -1, SECP_P) % SECP_P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, SECP_P) % SECP_P
    x = (lam * lam - p[0] - q[0]) % SECP_P
    return x, (lam * (p[0] - x) - p[1]) % SECP_P


def _mul(k, p):
    r = None
    while k:
        if k & 1:
            r = _add(r, p)
        p, k = _add(p, p), k >> 1
    return r


def _hex(p):
    return ("02" if p[1] % 2 == 0 else "03") + p[0].to_bytes(32, "big").hex()


def _tx(prev_txid: bytes, value: int, sequence: int = 0xFFFFFFFF) -> bytes:
    """Version-3 transaction, one input, a P2TR output and the zero-value P2A anchor Spark's transactions carry."""
    import struct
    return (struct.pack("<I", 3) + b"\x01" + prev_txid + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", sequence)
            + b"\x02" + struct.pack("<Q", value) + b"\x22\x51\x20" + b"\x07" * 32
            + struct.pack("<Q", 0) + b"\x04\x51\x02\x4e\x73" + struct.pack("<I", 0))


def _txid(raw: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()


def _node(node_id, parent, node_tx, refund_tx, value, owner, status, verifying, share):
    return {"id": node_id, "tree_id": "tree-1", "value": value, "parent_node_id": parent, "node_tx": node_tx.hex(),
            "refund_tx": refund_tx.hex() if refund_tx else None, "direct_tx": None, "direct_refund_tx": None,
            "direct_from_cpfp_refund_tx": None, "vout": 0, "verifying_public_key": verifying,
            "owner_identity_public_key": owner,
            "signing_keyshare": {"owner_identifiers": [], "threshold": 2, "public_key": share}, "status": status}


@pytest.fixture
def breez():
    real = pytest.importorskip("breez_sdk_spark")

    class Offline:
        """The real module, with a config that starts no background work and sends every request to a closed local
        port, so the SDK can't reach Spark's operators, Breez or a chain service. (Without the proxy,
        prepare_recover_funds asks the operators about the leaves first.)"""
        def __getattr__(self, name):
            return getattr(real, name)

        @staticmethod
        def default_config(net):
            cfg = real.default_config(net)
            cfg.background_tasks_enabled = False
            cfg.leaf_optimization_config.auto_enabled = False
            cfg.token_optimization_config.auto_enabled = False
            cfg.real_time_sync_server_url = None
            cfg.proxy = real.ProxyConfig(host="127.0.0.1", port=9)
            return cfg
    return Offline()


def owned_exit_state(breez, w, mnemonic, value=99000, tamper=False):
    """A one-leaf exit state in the SDK's version-2 layout, for a leaf the wallet `w` (made from `mnemonic`) owns."""
    import uuid
    leaf_id = str(uuid.uuid4())
    identity = w.info()["identity_pubkey"]
    signers = breez.default_external_signers(mnemonic, None, breez.Network.REGTEST, None)
    ours = w._call(signers.spark_signer.get_public_key_for_leaf(breez.ExternalTreeNodeId(id=leaf_id)))   # its loop
    ours = bytes(ours.bytes).hex()                            # PublicKeyBytes: 33-byte compressed key
    share = _hex(_mul(int.from_bytes(os.urandom(32), "big") % SECP_N, _point(G_HEX)))
    verifying = _hex(_add(_point(ours), _point(share)))
    if tamper:
        verifying = _hex(_add(_point(verifying), _point(G_HEX)))
    root = _tx(os.urandom(32), value + 1000)
    leaf = _tx(_txid(root), value)
    refund = _tx(_txid(leaf), value, sequence=2000)          # the refund waits out a relative timelock
    return leaf_id, json.dumps({"version": 2, "network": "regtest", "identity_public_key": identity, "pedigrees": [{
        "leaf": _node(leaf_id, "root-1", leaf, refund, value, identity, "Available", verifying, share),
        "ancestors": [_node("root-1", None, root, None, value + 1000, None, "Splitted", G_HEX, G_HEX)]}]})


def real_wallet(breez, tmp_path, name, mnemonic):
    w = LightningWallet(mnemonic, None, str(tmp_path / name), network="regtest", sdk=breez)
    w.start()
    return w


def test_real_sdk_backup_restores_into_a_fresh_wallet_that_can_plan_the_exit(breez, tmp_path):
    """Lost storage, operators gone: the backup alone puts the leaf back, and the SDK builds the whole unilateral exit
    (tree transactions with their CPFP children, the timelocked refund, the sweep) from it."""
    from stego_core.keys import new_mnemonic
    mn = new_mnemonic()
    old = real_wallet(breez, tmp_path, "old", mn)
    leaf_id, state = owned_exit_state(breez, old, mn)
    old.import_exit_state(state)                              # as if the SDK had collected it from the operators
    before = old.export_exit_state()
    assert ln_backup.leaf_count(before) == 1
    data = tmp_path / "data"
    data.mkdir()
    path = ln_backup.ExitBackup(old, mn, str(data)).run(now=True)[0]
    old.stop()

    new = real_wallet(breez, tmp_path, "new", mn)             # rebuilt from the words, empty storage
    assert ln_backup.leaf_count(new.export_exit_state()) == 0 and new.info()["balance_sats"] == 0
    got = ln_backup.restore(path, mn, new)
    assert got["imported_leaves"] == 1 and got["backup_leaves"] == 1 and got["missing_leaves"] == []
    assert json.loads(new.export_exit_state()) == json.loads(before)
    assert new.info()["balance_sats"] == 99000

    b = breez
    q = new._call(new._sdk.prepare_recover_funds(request=b.PrepareRecoverFundsRequest(
        fee_rate_sat_per_vbyte=2, funding_kind=b.CpfpFundingKind.P2WPKH(),
        destination="bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", selection=b.ExitLeafSelection.ALL())))
    assert [(x.leaf_id, x.value_sats, x.method) for x in q.leaves] == [(leaf_id, 99000, b.RecoveryMethod.UNILATERAL)]
    assert q.skipped == [] and q.funding.single_utxo_sats > 0
    k = int.from_bytes(os.urandom(32), "big") % SECP_N        # a throwaway key for the fee UTXO
    fee_utxo = b.CpfpInput.P2WPKH(txid=os.urandom(32).hex(), vout=0, value_sats=q.funding.single_utxo_sats + 10000,
                                  pubkey=_hex(_mul(k, _point(G_HEX))))
    r = new._call(new._sdk.recover_funds(request=b.RecoverFundsRequest(prepared=q, funding_inputs=[fee_utxo]),
                                         signer=b.single_key_cpfp_signer(k.to_bytes(32, "big"))))
    assert r.failed == []
    steps = [(t.kind, t.node_id, bool(t.cpfp_tx_hex), t.csv_timelock_blocks) for t in r.transactions]
    assert steps == [(b.RecoveryTxKind.NODE, "root-1", True, None), (b.RecoveryTxKind.NODE, leaf_id, True, None),
                     (b.RecoveryTxKind.REFUND, leaf_id, True, 2000), (b.RecoveryTxKind.SWEEP, None, False, None)]
    new.stop()


def test_real_sdk_imports_the_decrypted_file_as_breez_cli_does(breez, tmp_path, monkeypatch):
    """`signer ln-decrypt` output, read whole and passed to import_unilateral_exit_state: exactly what Breez's CLI
    `advanced import-unilateral-exit-state --input-file` does (crates/breez-sdk/cli/src/command/advanced.rs, 0.32.0)."""
    from signer import cli, store
    from stego_core.keys import new_mnemonic
    mn = new_mnemonic()
    d = tmp_path / "data"
    d.mkdir()
    store.save_seed(str(d), mn, None)
    monkeypatch.setenv("CDP_DATA_DIR", str(d))
    old = real_wallet(breez, tmp_path, "old", mn)
    _, state = owned_exit_state(breez, old, mn)
    old.import_exit_state(state)
    path = ln_backup.ExitBackup(old, mn, str(d)).run(now=True)[0]
    old.stop()
    out = tmp_path / "exit.json"
    assert cli.main(["ln-decrypt", path, str(out)]) == 0

    other = real_wallet(breez, tmp_path, "cli", mn)           # stands in for Breez's CLI wallet from the same words
    r = other.import_exit_state(out.read_text())
    assert r["imported_leaves"] == 1 and ln_backup.leaf_count(other.export_exit_state()) == 1
    other.stop()


def test_real_sdk_other_words_keep_nothing(breez, tmp_path):
    from stego_core.keys import new_mnemonic
    mn = new_mnemonic()
    w = real_wallet(breez, tmp_path, "w", mn)
    _, state = owned_exit_state(breez, w, mn)
    w.stop()
    stranger = real_wallet(breez, tmp_path, "s", new_mnemonic())
    assert stranger.import_exit_state(state)["skipped_foreign_leaves"] == 1
    assert ln_backup.leaf_count(stranger.export_exit_state()) == 0
    stranger.stop()


def test_real_sdk_counts_a_leaf_it_then_drops(breez, tmp_path):
    """SDK 0.32.0 counts a leaf in imported_leaves before restore_leaves checks its keys, and then drops it. restore()
    looks at a fresh export instead, so a damaged backup is reported, not taken as restored."""
    from stego_core.keys import new_mnemonic
    mn = new_mnemonic()
    w = real_wallet(breez, tmp_path, "w", mn)
    identity = w.info()["identity_pubkey"]
    leaf_id, state = owned_exit_state(breez, w, mn, tamper=True)
    p = tmp_path / "b.json"
    p.write_text(ln_backup.seal(state, mn, "regtest", identity))
    got = ln_backup.restore(str(p), mn, w)
    assert got["imported_leaves"] == 1                        # the SDK's count
    assert got["missing_leaves"] == [leaf_id]                 # what the wallet really kept: nothing
    w.stop()
