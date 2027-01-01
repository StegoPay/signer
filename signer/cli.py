"""signer setup <token> | init | import | show | run   (data dir: $CDP_DATA_DIR, default /data)

run            sign jobs. With BREEZ_API_KEY set it also runs a Lightning wallet made from the same recovery phrase,
               and keeps an encrypted backup of its exit data in the data folder (and CDP_LN_BACKUP_DIR if set).

ln-restore <backup file>          merge a Lightning exit backup into this signer's wallet (stop `run` first)
ln-decrypt <backup file> <out>    write the backup's plain exit state, for Breez's own CLI

setup <token>  self-serve: make keys here, register them with the engine, write policy.yaml and the
               engine config, then show the recovery phrase to the person at the terminal (once).

migrate <file> | - [--dry-run] [--no-restart]
               move from your own wallet system in one go: checks each key against its address, stores the keys
               encrypted (CDP_SEED_KEY), writes policy.yaml's keys: block, backs them up to /data/backup, and
               sends StegoPay the public list (customer, network, address). Then confirm it once with the code
               it prints. The file format is in signer/migrate.py and the README.

import-keys --label L [--file F] [--dry-run] [--list]
               add existing deposit keys (JSON Lines on stdin or in F, never on the command line) to
               imported-keys.enc, encrypted with CDP_SEED_KEY. Each key must make the address given with it.
               Run it without a terminal: <export> | docker exec -i stegopay-signer signer import-keys --label L
keys list [--network N]     the imported addresses (public) and their digest
keys backup <dir>           copy the encrypted imported-keys file + a public manifest into <dir>. The recovery
                            phrase does NOT cover imported keys: keep this backup, and CDP_SEED_KEY apart from it.
keys restore <file>         merge a backup into this signer's imported keys (needs the same CDP_SEED_KEY)"""

import getpass
import json
import stat
import logging
import os
import secrets
import sys

from stego_core.keys import Wallet, new_mnemonic, valid_mnemonic
from signer import store


def _data_dir() -> str:
    d = os.environ.get("CDP_DATA_DIR", "/data")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def _seed_key() -> str | None:
    return os.environ.get("CDP_SEED_KEY") or None


def _print_public(w: Wallet) -> None:
    print(json.dumps(w.export(), indent=2))


def cmd_init() -> int:
    d = _data_dir()
    m = new_mnemonic()
    store.save_seed(d, m, _seed_key())
    w = Wallet(m)
    print("=" * 72)
    print("RECOVERY PHRASE (shown once; write it down offline, never store it online):\n")
    words = m.split()
    for i in range(0, len(words), 6):
        print("  " + "  ".join(f"{i + j + 1:>2}. {words[i + j]:<10}" for j in range(6)))
    print("\nwithdrawal_auth_secret (put in policy.yaml AND your backend's secret store):\n")
    print("  " + secrets.token_hex(32))
    print("=" * 72)
    print("\nPublic keys to send to StegoPay (also: `signer show`):")
    _print_public(w)
    print("\nSeed file:", os.path.join(d, store.SEED_FILE),
          "(encrypted)" if _seed_key() else "(NOT encrypted: set CDP_SEED_KEY to encrypt it)")
    return 0


def cmd_import() -> int:
    d = _data_dir()
    m = " ".join(getpass.getpass("Recovery phrase: ").strip().split())
    if not valid_mnemonic(m):
        print("That is not a valid BIP-39 phrase.", file=sys.stderr)
        return 1
    store.save_seed(d, m, _seed_key())
    _print_public(Wallet(m))
    return 0


def cmd_show() -> int:
    _print_public(Wallet(store.load_seed(_data_dir(), _seed_key())))
    return 0


ENGINE_FILE = "engine.json"
SHOWN_FILE = "phrase-shown"


def _http():
    import httpx
    return httpx.Client(timeout=30)


def _engine_config(d: str) -> tuple[str | None, str | None]:
    url, token = os.environ.get("CDP_ENGINE_URL"), os.environ.get("CDP_SIGNER_TOKEN")
    path = os.path.join(d, ENGINE_FILE)
    if (not url or not token) and os.path.exists(path):
        cfg = json.load(open(path))
        url, token = url or cfg.get("engine_url"), token or cfg.get("signer_token")
    return url, token


def _write_private(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def _box(words: list[str], secret: str) -> None:
    print("=" * 72)
    print("RECOVERY PHRASE: the only backup of your funds. Write it on paper now, keep it offline.")
    print("Never type it into a website, a chat or an AI agent. It is not shown again.\n")
    for i in range(0, len(words), 6):
        print("  " + "  ".join(f"{i + j + 1:>2}. {words[i + j]:<10}" for j in range(6)))
    print("\nWITHDRAWAL SECRET (only if you send withdrawals): put it in your backend's environment as")
    print("STEGOPAY_WITHDRAWAL_SECRET. It is also in policy.yaml next to your keys.\n")
    print("  " + secret)
    print("=" * 72)


def cmd_setup(argv: list[str]) -> int:
    from signer.default_policy import render as render_policy
    token = argv[1] if len(argv) > 1 else ""
    if not token.startswith("stego_setup_"):
        print("usage: signer setup <setup token from your dashboard>", file=sys.stderr)
        return 2
    if not (sys.stdin.isatty() and sys.stdout.isatty()) and os.environ.get("CDP_SETUP_ALLOW_NO_TTY") != "1":
        print("Run setup yourself in a terminal: it shows your recovery phrase, which no AI agent, log or CI "
              "job should ever see.", file=sys.stderr)
        return 1
    url = os.environ.get("CDP_ENGINE_URL")
    if not url:
        print("set CDP_ENGINE_URL", file=sys.stderr)
        return 1
    d = _data_dir()
    if os.path.exists(os.path.join(d, ENGINE_FILE)):
        print(f"This signer is already set up (config in {os.path.join(d, ENGINE_FILE)}). Start it with `signer run`.")
        return 0
    seed_path = os.path.join(d, store.SEED_FILE)
    if os.path.exists(seed_path):
        m = store.load_seed(d, _seed_key())  # an earlier attempt made keys but didn't finish registering
    else:
        m = new_mnemonic()
        store.save_seed(d, m, _seed_key())
    policy_path = os.path.join(d, "policy.yaml")
    if not os.path.exists(policy_path):
        _write_private(policy_path, render_policy(secrets.token_hex(32)))
    from signer.policy import Policy
    secret = Policy.load(policy_path).auth_secret

    w = Wallet(m)
    e = w.export()
    try:
        with _http() as http:
            r = http.post(f"{url.rstrip('/')}/v1/signer/register", json=e, headers={"Authorization": f"Bearer {token}"})
    except Exception as x:  # network trouble: keys are kept, run the same command again
        print(f"Couldn't reach {url}: {x}. Your keys are saved; run the same command again.", file=sys.stderr)
        return 1
    if r.status_code == 401:
        print("That setup token is invalid or already used. Make a new one in your dashboard (Go live) and run "
              "setup again; your keys are kept.", file=sys.stderr)
        return 1
    if r.status_code != 200:
        print(f"The engine refused the keys ({r.status_code}): {r.text[:300]}", file=sys.stderr)
        return 1
    out = r.json()
    _write_private(os.path.join(d, ENGINE_FILE), json.dumps({"engine_url": url, "signer_token": out["signer_token"]}))
    if not os.path.exists(os.path.join(d, SHOWN_FILE)):
        _box(m.split(), secret)
        if sys.stdin.isatty():
            while input("\nType YES once the 24 words are written down: ").strip() != "YES":
                pass
        _write_private(os.path.join(d, SHOWN_FILE), "1")
    print("\nRegistered with StegoPay." + (" Your account is waiting for review; test mode keeps working."
                                              if out.get("status") == "review" else " You're live."))
    if not _seed_key():
        print("Seed file is not encrypted: set CDP_SEED_KEY and re-import to encrypt it (see the docs).")
    return 0


# ------------------------------------------------------------------ imported keys
_LABEL_OK = set("abcdefghijklmnopqrstuvwxyz0123456789:._-")


def _refuse(msg: str, code: int = 1) -> int:
    print(msg, file=sys.stderr)
    return code


def _import_args(argv: list[str]) -> dict | None:
    """--label L, --file F, --dry-run, --list. Anything else is refused WITHOUT echoing it: keys must never go on the
    command line (shell history, ps), and an error message must not print one either."""
    out = {"label": None, "file": None, "dry_run": False, "list": False}
    i = 0
    while i < len(argv):
        a = argv[i]
        name, eq, val = a.partition("=")
        if a in ("--dry-run", "--list"):
            out[a[2:].replace("-", "_")] = True
        elif name in ("--label", "--file"):
            if not eq:
                i += 1
                if i >= len(argv):
                    return None
                val = argv[i]
            out[name[2:]] = val
        else:
            return None
        i += 1
    return out


def cmd_import_keys(argv: list[str]) -> int:
    from signer import imported as keystore
    a = _import_args(argv[1:])
    if a is None:
        return _refuse("usage: signer import-keys --label LABEL [--file FILE] [--dry-run] [--list]\n"
                       "(an argument wasn't understood and isn't shown: keys are read from stdin or --file, never "
                       "from the command line)", 2)
    label = a["label"] or ""
    if not 0 < len(label) <= 40 or not set(label) <= _LABEL_OK:
        return _refuse("--label is required: lower case letters, digits and : . _ - (up to 40), e.g. coindrop:100015", 2)
    if sys.stdout.isatty():
        return _refuse("import-keys runs without a terminal: use docker exec -i (not -t), and pipe the keys in")
    if not a["file"] and sys.stdin.isatty():
        return _refuse("import-keys reads keys from a pipe or --file, never typed at a terminal: "
                       "<export script> | docker exec -i stegopay-signer signer import-keys --label ...")
    seed_key = _seed_key()
    if not seed_key:
        return _refuse("set CDP_SEED_KEY: imported keys are only ever stored encrypted (the same key as the seed's)")
    d = _data_dir()
    try:
        wallet = Wallet(store.load_seed(d, seed_key))   # also proves CDP_SEED_KEY is this signer's own
        existing = keystore.load(d, seed_key)
        if a["file"]:
            try:
                with open(a["file"]) as f:
                    lines = f.read().splitlines()
            except OSError:
                return _refuse("can't read the --file given; nothing was imported")
        else:
            lines = sys.stdin.read().splitlines()
        new = keystore.parse_lines(lines, label)
        before = {(k.family, k.address) for k in existing}
        merged, added, skipped = keystore.merge(existing, new, wallet)
        if added and not a["dry_run"]:
            keystore.save(d, merged, seed_key)
    except (keystore.ImportRefused, ValueError, FileNotFoundError) as e:
        msg = str(e) if isinstance(e, (keystore.ImportRefused, ValueError)) else "no seed in the data folder"
        return _refuse(f"{msg}\nnothing was imported")
    except Exception as e:  # never print an unexpected error's text: it could quote its input
        return _refuse(f"import-keys failed ({type(e).__name__}); nothing was imported")
    groups: dict[tuple[str, str], list[int]] = {}
    for k in new:
        g = groups.setdefault((k.family, k.role), [0, 0])
        g[0 if (k.family, k.address) not in before else 1] += 1
    for (fam, role), (n_add, n_skip) in sorted(groups.items()):
        print(f"{fam} {role}: {n_add} added, {n_skip} already imported")
    if a["list"]:
        for k in new:
            print(f"  {k.family} {k.address}")
    final = existing if a["dry_run"] else merged
    if a["dry_run"]:
        print("dry run: nothing written")
    print(f"imported keys: {len(final)}, digest {keystore.digest(final)}")
    if added and not a["dry_run"]:
        print("Back them up now: signer keys backup <dir>. The recovery phrase does not cover imported keys.")
    return 0


def cmd_keys(argv: list[str]) -> int:
    from signer import imported as keystore
    sub = argv[1] if len(argv) > 1 else ""
    d = _data_dir()
    try:
        if sub == "list" and (len(argv) == 2 or (len(argv) == 4 and argv[2] == "--network")):
            keys = keystore.load(d, _seed_key())
            net = argv[3] if len(argv) == 4 else None
            for k in keys:
                if net is None or net in k.networks:
                    print(f"{k.family} {k.role} {k.address} {k.label}")
            print(f"imported keys: {len(keys)}, digest {keystore.digest(keys)}")
            return 0
        if sub == "backup" and len(argv) == 3:
            enc, man = keystore.backup(d, argv[2], _seed_key())
            keys = keystore.load(d, _seed_key())
            print(f"wrote {enc} (encrypted with CDP_SEED_KEY) and {man} (public list)")
            print(f"imported keys: {len(keys)}, digest {keystore.digest(keys)}")
            print("Copy both to two offline places, and keep CDP_SEED_KEY apart from them.")
            return 0
        if sub == "restore" and len(argv) == 3:
            wallet = Wallet(store.load_seed(d, _seed_key()))
            merged, added, skipped = keystore.restore(d, argv[2], _seed_key(), wallet)
            print(f"{added} added, {skipped} already there")
            print(f"imported keys: {len(merged)}, digest {keystore.digest(merged)}")
            return 0
    except (keystore.ImportRefused, ValueError, OSError) as e:
        return _refuse(str(e) if not isinstance(e, OSError) else f"{type(e).__name__}: {e.strerror}")
    except Exception as e:
        return _refuse(f"keys {sub} failed ({type(e).__name__})")
    return _refuse("usage: signer keys list [--network N] | keys backup <dir> | keys restore <file>", 2)


def cmd_run() -> int:
    from signer import networks  # noqa: F401  registers network signers
    from signer.client import Signer
    from signer.policy import LEGACY_BUDGET_MULTIPLE, Policy
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    d = _data_dir()
    url, token = _engine_config(d)
    if not url or not token:
        print("not set up: run `signer setup <token>` (or set CDP_ENGINE_URL and CDP_SIGNER_TOKEN)", file=sys.stderr)
        return 1
    policy = Policy.load(os.environ.get("CDP_POLICY_FILE", os.path.join(d, "policy.yaml")))
    unset = sorted(n for n in policy.max_fee if n not in policy.max_fee_24h)
    if unset:
        logging.warning("policy.yaml has no max_fee_per_24h for %s: using %dx max_fee per 24 h. Set your own limits "
                        "(template: signer/default_policy.py in github.com/StegoPay/signer) and restart.", ", ".join(unset),
                        LEGACY_BUDGET_MULTIPLE)
    mnemonic = store.load_seed(d, _seed_key())
    from signer import imported as keystore
    from signer.keyring import Keyring
    try:
        imported = keystore.load(d, _seed_key())
    except ValueError as e:
        print(f"can't open {keystore.IMPORTED_FILE}: {e}", file=sys.stderr)
        return 1
    if imported:
        logging.info("%d imported keys loaded (digest %s)", len(imported), keystore.digest(imported))
    from signer.keyring import KeyringError
    try:
        wallet = Keyring(Wallet(mnemonic), imported, policy)
    except KeyringError as e:
        print(str(e), file=sys.stderr)
        return 1
    ln = _lightning(mnemonic, d)
    backup = None
    if ln:
        from signer.ln_backup import ExitBackup
        backup = ExitBackup(ln, mnemonic, d, os.environ.get("CDP_LN_BACKUP_DIR") or None)
    s = Signer(url, token, wallet, policy, store.Journal(os.path.join(d, store.JOURNAL_FILE)), ln=ln, backup=backup)
    import signal
    signal.signal(signal.SIGTERM, lambda *_: s.stopping.set())   # finish the job in hand, then exit (Docker restarts)
    s.run_forever()
    return 0


def cmd_ln_restore(argv: list[str]) -> int:
    """Merge an exit backup into this signer's Lightning wallet: after rebuilding a signer from the 24 words when the
    old data folder is gone, so the new wallet can exit those leaves even if the Spark operators later can't help.
    The import needs no operators: on regtest the SDK connects, imports and plans the exit with no network at all
    (tests/test_signer_ln_backup.py); on mainnet that is untested (it needs a real Breez API key). For the exit itself
    use `ln-decrypt` and Breez's CLI. Run it with `signer run` stopped (one wallet per storage folder)."""
    from signer import ln_backup
    if len(argv) != 2:
        print("usage: signer ln-restore <backup file>", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(message)s")
    d = _data_dir()
    mnemonic = store.load_seed(d, _seed_key())
    ln = _lightning(mnemonic, d)
    if not ln:
        print("Lightning isn't running: set BREEZ_API_KEY (the same as for `signer run`) and try again.",
              file=sys.stderr)
        return 1
    try:
        r = ln_backup.restore(argv[1], mnemonic, ln)
    except (OSError, ln_backup.BackupError) as e:
        print(f"Restore failed: {e}", file=sys.stderr)
        return 1
    finally:
        ln.stop()
    kept = r["backup_leaves"] - len(r["missing_leaves"])
    print(f"The wallet now holds the exit data of {kept} of the backup's {r['backup_leaves']} leaves "
          f"(the SDK reports: {r['imported_leaves']} imported, {r['skipped_foreign_leaves']} not this wallet's, "
          f"{r['skipped_conflicting_leaves']} conflicting, {r['skipped_chains']} where the wallet's own copy already "
          "works).")
    if r["missing_leaves"]:
        print(f"{len(r['missing_leaves'])} leaves from the backup are not in the wallet: "
              f"{', '.join(r['missing_leaves'])}. Their keys don't match these 24 words or the data is damaged. "
              "Keep the backup file; don't delete anything.", file=sys.stderr)
        return 1
    return 0


def cmd_ln_decrypt(argv: list[str]) -> int:
    """Decrypt an exit backup to the plain exit state Breez's CLI imports. Needs only the seed, not Lightning."""
    from signer import ln_backup
    if len(argv) != 3:
        print("usage: signer ln-decrypt <backup file> <output file>", file=sys.stderr)
        return 2
    src, out = argv[1], argv[2]
    if os.path.exists(out):
        print(f"{out} already exists; pick a new file name.", file=sys.stderr)
        return 1
    try:
        with open(src) as f:
            b = ln_backup.open_backup(f.read(), store.load_seed(_data_dir(), _seed_key()))
    except (OSError, ln_backup.BackupError) as e:
        print(f"Decrypt failed: {e}", file=sys.stderr)
        return 1
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w") as f:
        f.write(b["exit_state"])
    print(f"Wrote the exit state ({b['network']}, {b['leaves']} leaves) to {out}. It shows your Lightning balance and "
          "history: delete it when done.\nIn Breez's CLI (same 24 words, same network): "
          f"advanced import-unilateral-exit-state --input-file {out}")
    return 0


def _lightning(mnemonic: str, d: str):
    """The Lightning wallet when BREEZ_API_KEY is set (a free key from Breez), else None: Lightning stays off and
    everything on-chain works as before. A Lightning wallet that won't start doesn't stop the signer either."""
    key = os.environ.get("BREEZ_API_KEY", "").strip()
    network = os.environ.get("CDP_LIGHTNING_NETWORK", "mainnet")   # regtest: tests only
    if not key and network == "mainnet":
        return None
    from signer.lightning import LightningWallet
    ln = LightningWallet(mnemonic, key or None, os.path.join(d, "lightning"), network)
    try:
        ln.start()
        i = ln.info()
        logging.info("Lightning on: wallet %s, balance %s sats", i["identity_pubkey"], i["balance_sats"])
        return ln
    except Exception as e:
        logging.error("Lightning didn't start (%s: %s); running without it. Check BREEZ_API_KEY.", type(e).__name__, e)
        ln.stop()
        return None


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "setup":
        return cmd_setup(argv)
    if argv and argv[0] == "ln-restore":
        return cmd_ln_restore(argv)
    if argv and argv[0] == "ln-decrypt":
        return cmd_ln_decrypt(argv)
    if argv and argv[0] == "import-keys":
        return cmd_import_keys(argv)
    if argv and argv[0] == "migrate":
        from signer import migrate
        return migrate.run(argv[1:], sys.stdin, sys.stdout, sys.stderr)
    if argv and argv[0] == "keys":
        return cmd_keys(argv)
    cmds = {"init": cmd_init, "import": cmd_import, "show": cmd_show, "run": cmd_run}
    if not argv or argv[0] not in cmds:
        print(__doc__)
        return 2
    return cmds[argv[0]]()


if __name__ == "__main__":
    sys.exit(main())
