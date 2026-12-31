"""signer setup <token> | init | import | show | run   (data dir: $CDP_DATA_DIR, default /data)

run            sign jobs. With BREEZ_API_KEY set it also runs a Lightning wallet made from the same recovery phrase,
               and keeps an encrypted backup of its exit data in the data folder (and CDP_LN_BACKUP_DIR if set).

ln-restore <backup file>          merge a Lightning exit backup into this signer's wallet (stop `run` first)
ln-decrypt <backup file> <out>    write the backup's plain exit state, for Breez's own CLI

setup <token>  self-serve: make keys here, register them with the engine, write policy.yaml and the
               engine config, then show the recovery phrase to the person at the terminal (once)."""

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
    wallet = Wallet(mnemonic)
    ln = _lightning(mnemonic, d)
    backup = None
    if ln:
        from signer.ln_backup import ExitBackup
        backup = ExitBackup(ln, mnemonic, d, os.environ.get("CDP_LN_BACKUP_DIR") or None)
    Signer(url, token, wallet, policy, store.Journal(os.path.join(d, store.JOURNAL_FILE)), ln=ln,
           backup=backup).run_forever()
    return 0


def cmd_ln_restore(argv: list[str]) -> int:
    """Merge an exit backup into this signer's Lightning wallet: after rebuilding a signer from the 24 words when the
    old data folder is gone, so the new wallet can exit those leaves even if the Spark operators later can't help.
    The import itself needs no operators (SDK docs); whether the SDK connects while they are down is untested, so for
    a real exit use `ln-decrypt` and Breez's CLI. Run it with `signer run` stopped (one wallet per storage folder)."""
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
    print(f"Restored the exit data of {r['imported_leaves']} leaves "
          f"(skipped: {r['skipped_foreign_leaves']} not this wallet's, {r['skipped_conflicting_leaves']} conflicting, "
          f"{r['skipped_chains']} where the wallet's own copy already works).")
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
    cmds = {"init": cmd_init, "import": cmd_import, "show": cmd_show, "run": cmd_run}
    if not argv or argv[0] not in cmds:
        print(__doc__)
        return 2
    return cmds[argv[0]]()


if __name__ == "__main__":
    sys.exit(main())
