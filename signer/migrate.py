"""`signer migrate`: move a merchant's existing wallet system onto StegoPay in one command.

    <export> | docker exec -i stegopay-signer python -m signer.cli migrate -          (keys never touch the disk)
    docker exec stegopay-signer python -m signer.cli migrate /data/migrate.jsonl   (a file in the data folder; delete it after)

One file, one line per key (JSON Lines, or CSV with a header row):

    {"network": "litecoin", "address": "ltc1q...", "key": "T...", "customer_id": "42"}
    {"network": "solana", "address": "7xKX...", "key": "<base58 seed>", "customer_id": "42"}
    {"network": "litecoin", "address": "ltc1q...", "key": "T...", "role": "hot"}

  network       bitcoin, litecoin, dogecoin or solana
  address       the deposit (or hot) address
  key           its private key: WIF or 64 hex characters (Bitcoin, Litecoin, Dogecoin); base58 32-byte seed,
                base58 64-byte secret key, hex, or the [..] JSON array of a Solana CLI key file (Solana)
  customer_id   who the address belongs to in your system (deposit lines only)
  role          deposit (default) or hot: your existing hot wallet on that network, at most one per network
  current       true (default): keep handing this address to that customer. false: only watch it
  format        optional: wif, hex, sol_seed58, sol_secret58, sol_json (otherwise read from the key's shape)

What it does, all or nothing:
  1. checks every key makes the address on its line (nothing is written if one line is wrong);
  2. stores the keys encrypted in imported-keys.enc (CDP_SEED_KEY), and makes an encrypted backup in /data/backup;
  3. writes the keys: block of policy.yaml (owner and mode kept, the old file kept as policy.yaml.1);
  4. sends StegoPay the public list (customer, network, address; hot wallet addresses), never a key;
  5. restarts the signer so it loads them (docker restarts it), unless --no-restart.
Nothing is watched or swept until the merchant confirms the list once, with the code this prints (dashboard, or
POST /v1/migrations/{id}/confirm with the API key). A stolen signer token alone can't make StegoPay use an address.

No message here contains a key. Lines are reported by number.
"""

import csv
import io
import json
import os
import re
import signal
import time

import yaml

from stego_core import imported as ik
from stego_core.assets import NETWORKS
from signer import fsutil
from signer import imported as keystore

MAX_ITEMS = 20_000
TRUE = {"true", "1", "yes", "y"}
FALSE = {"false", "0", "no", "n"}
FIELDS = {"network", "address", "key", "customer_id", "role", "current", "format", "networks"}


class MigrateRefused(ValueError):
    """The migration can't go ahead. The message never contains a key."""


class Plan:
    def __init__(self, keys: list, items: list[dict], hot: dict[str, str]):
        self.keys = keys            # keystore.ImportedKey, deposit and hot
        self.items = items          # {"customer_id", "network", "address", "current"}: public
        self.hot = hot              # network -> hot address
        self.digest = ik.migration_digest(items, hot)

    @property
    def code(self) -> str:
        return ik.confirm_code(self.digest)

    def counts(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for k in self.keys:
            for n in k.networks:
                out.setdefault(n, {"deposit": 0, "hot": 0})[k.role] += 1
        return out

    def networks(self) -> list[str]:
        return sorted({n for k in self.keys for n in k.networks})


# ------------------------------------------------------------------ reading the file
def read_rows(text: str) -> list[tuple[int, dict]]:
    """(line number, fields) for each non-empty line. JSON Lines if the first line starts with "{", else CSV with a
    header row. A line that can't be read is reported by number only."""
    lines = text.splitlines()
    first = next((ln.strip() for ln in lines if ln.strip()), "")
    if not first:
        raise MigrateRefused("the file is empty")
    rows, problems = [], []
    if first.startswith("{"):
        for n, raw in enumerate(lines, 1):
            if not raw.strip():
                continue
            try:
                d = json.loads(raw)
            except Exception:
                problems.append(f"line {n}: not valid JSON (one object per line)")
                continue
            if not isinstance(d, dict):
                problems.append(f"line {n}: not a JSON object")
                continue
            rows.append((n, d))
    else:
        try:
            reader = csv.reader(io.StringIO(text))
            header = [h.strip().lower() for h in next(reader)]
        except Exception:
            raise MigrateRefused("line 1: not a CSV header row") from None
        unknown = [h for h in header if h not in FIELDS]
        if unknown or not {"network", "address", "key"} <= set(header):
            # never echo the header: a file without one would put a key here
            raise MigrateRefused("line 1 must be a header row naming network, address, key, customer_id (and "
                                 "optionally role, current, format)")
        n = 1
        try:
            for vals in reader:
                n += 1
                if not any(v.strip() for v in vals):
                    continue
                if len(vals) != len(header):
                    problems.append(f"line {n}: {len(vals)} columns, the header has {len(header)}")
                    continue
                rows.append((n, {h: v.strip() for h, v in zip(header, vals) if v.strip() != ""}))
        except Exception:
            problems.append(f"line {n}: not valid CSV")
    if problems:
        raise MigrateRefused(_join(problems))
    if len(rows) > MAX_ITEMS:
        raise MigrateRefused(f"more than {MAX_ITEMS} lines: split the file and run it once per part")
    return rows


def _join(problems: list[str]) -> str:
    return "\n".join(problems[:50]) + (f"\n... and {len(problems) - 50} more" if len(problems) > 50 else "")


def _current(v) -> bool:
    if v is None or v == "":
        return True
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in TRUE:
        return True
    if s in FALSE:
        return False
    raise keystore.ImportRefused("current must be true or false")


def parse(rows: list[tuple[int, dict]], label: str, now: int | None = None) -> Plan:
    now = int(now or time.time())
    keys, items, hot, problems = [], [], {}, []
    seen: dict[tuple[str, str], int] = {}
    for n, d in rows:
        try:
            extra = set(d) - FIELDS
            if extra:
                raise keystore.ImportRefused(f"unknown field(s): {', '.join(sorted(str(e)[:20] for e in extra))}")
            role = d.get("role") or "deposit"
            if role not in ik.ROLES:
                raise keystore.ImportRefused("role must be deposit or hot")
            cid = d.get("customer_id")
            if role == "deposit":
                if not isinstance(cid, (str, int)) or isinstance(cid, bool) or not 0 < len(str(cid)) <= 128:
                    raise keystore.ImportRefused("customer_id is required on a deposit line (1 to 128 characters)")
            elif cid not in (None, ""):
                raise keystore.ImportRefused("a hot line has no customer_id")
            current = _current(d.get("current"))
            rec = {k: d[k] for k in ("network", "address", "key", "format", "networks") if k in d}
            rec["role"] = role
            if isinstance(rec.get("networks"), str):
                rec["networks"] = [x.strip() for x in rec["networks"].split(",") if x.strip()]
            k = keystore.parse_record(rec, label, now)
        except keystore.ImportRefused as e:
            problems.append(f"line {n}: {e}")
            continue
        except ik.BadKey as e:
            problems.append(f"line {n}: {e}")
            continue
        if (k.family, k.address) in seen:
            problems.append(f"line {n}: {k.address} is also on line {seen[(k.family, k.address)]}")
            continue
        seen[(k.family, k.address)] = n
        keys.append(k)
        if role == "hot":
            net = d["network"]
            if net in hot:
                problems.append(f"line {n}: a second hot wallet for {net} (one per network)")
                continue
            hot[net] = k.address
        else:
            items.append({"customer_id": str(cid), "network": d["network"], "address": k.address,
                          "current": current})
    if problems:
        raise MigrateRefused(_join(problems))
    if not keys:
        raise MigrateRefused("no keys in the file")
    return Plan(keys, items, hot)


# ------------------------------------------------------------------ policy.yaml
_TOP_KEYS = re.compile(r"^keys:.*$", re.M)


def keys_block(policy_data: dict, plan: Plan) -> dict:
    """The keys: block after this migration: imported deposit keys allowed on each network in the file, and the
    hot wallet named where the file has one. What was there for other networks stays."""
    block = {n: {"hot": c.get("hot", "seed"), "deposits": list(c.get("deposits", ["seed"]))}
             for n, c in (policy_data.get("keys") or {}).items()}
    for n in plan.networks():
        c = block.setdefault(n, {"hot": "seed", "deposits": ["seed"]})
        if any(k.role == "deposit" and n in k.networks for k in plan.keys):
            c["deposits"] = [d for d in ("seed", "imported") if d in c["deposits"] or d == "imported"]
        if n in plan.hot:
            c["hot"] = ik.ref(plan.hot[n])
    return block


def render_block(block: dict) -> str:
    out = ["keys:"]
    for n in sorted(block):
        c = block[n]
        hot = c["hot"] if c["hot"] == "seed" else f'"{c["hot"]}"'
        out.append(f"  {n}: {{ hot: {hot}, deposits: [{', '.join(c['deposits'])}] }}")
    return "\n".join(out) + "\n"


def new_policy_text(text: str, block: dict) -> str:
    """policy.yaml with its top-level keys: block replaced (or added at the end). Everything else, comments
    included, stays byte for byte."""
    rendered = render_block(block)
    m = _TOP_KEYS.search(text)
    if not m:
        sep = "" if text.endswith("\n") else "\n"
        return (text + sep + "\n# Keys brought over by `signer migrate` (imported-keys.enc). The recovery phrase does "
                "not cover them:\n# keep the backup in /data/backup.\n" + rendered)
    start = m.start()
    end = last = min(m.end() + 1, len(text))   # the region: keys: and the indented lines under it
    off = end
    for line in text[end:].splitlines(keepends=True):
        if line.strip() and not line.startswith((" ", "\t")):
            break
        off += len(line)
        if line.strip():
            last = off
    return text[:start] + rendered + text[last:]


def check_policy_text(old_text: str, new_text: str, block: dict) -> None:
    from signer.policy import Policy
    old, new = yaml.safe_load(old_text), yaml.safe_load(new_text)
    if {k: v for k, v in new.items() if k != "keys"} != {k: v for k, v in old.items() if k != "keys"}:
        raise MigrateRefused("policy.yaml couldn't be updated without changing other settings; add the keys: block "
                             "by hand (it is shown above) and run again")
    got = {n: {"hot": c.get("hot", "seed"), "deposits": list(c.get("deposits", []))}
           for n, c in (new.get("keys") or {}).items()}
    if got != block:
        raise MigrateRefused("policy.yaml's keys: block didn't come out as planned; nothing was written")
    Policy(new)


# ------------------------------------------------------------------ restart
def signer_is_pid1() -> bool:
    try:
        with open("/proc/1/cmdline", "rb") as f:
            parts = f.read().split(b"\0")
    except OSError:
        return False
    return b"signer.cli" in parts and b"run" in parts


def restart_signer() -> bool:
    """Stop the running signer (PID 1 in its container): Docker's --restart unless-stopped starts it again with the
    new keys and policy. Signing is journaled, so stopping between jobs or mid-job is safe."""
    if not signer_is_pid1():
        return False
    try:
        os.kill(1, signal.SIGTERM)
        return True
    except OSError:
        return False


SEED_KEY_HELP = """\
CDP_SEED_KEY is not set. Imported keys are only ever stored encrypted with it, and your recovery phrase does not
cover them, so set it first (it is never shown by these steps):

  1. On the server, add a new random one to the signer's env file:
       printf 'CDP_SEED_KEY=%s\\n' "$(openssl rand -hex 32)" >> ~/stegopay-signer/signer.env
       chmod 600 ~/stegopay-signer/signer.env
  2. Copy that value to offline storage (paper or a password manager), apart from any backup file: without it
     your imported-key backups can't be opened.
  3. Recreate the signer with that file (README, "Update"), then run this command again.

Nothing was imported."""


# ------------------------------------------------------------------ the command
USAGE = ("usage: signer migrate <file> | - [--dry-run] [--label LABEL] [--no-restart]\n"
         "  <file>: a JSON Lines or CSV file inside the container (e.g. /data/migrate.jsonl); - reads a pipe")


def _args(argv: list[str]) -> dict | None:
    """Anything not understood is refused WITHOUT echoing it: keys never go on the command line."""
    out = {"src": None, "dry_run": False, "label": None, "restart": True}
    i = 0
    while i < len(argv):
        a = argv[i]
        name, eq, val = a.partition("=")
        if a == "--dry-run":
            out["dry_run"] = True
        elif a == "--no-restart":
            out["restart"] = False
        elif name == "--label":
            if not eq:
                i += 1
                if i >= len(argv):
                    return None
                val = argv[i]
            out["label"] = val
        elif not a.startswith("-") or a == "-":
            if out["src"] is not None:
                return None
            out["src"] = a
        else:
            return None
        i += 1
    return out if out["src"] else None


_LABEL_OK = set("abcdefghijklmnopqrstuvwxyz0123456789:._-")


def run(argv: list[str], stdin, stdout, stderr) -> int:
    from signer import cli
    from signer.keyring import Keyring, KeyringError
    from signer.policy import Policy, PolicyError
    from signer import store
    from stego_core.keys import Wallet

    def say(msg=""):
        print(msg, file=stdout)

    def refuse(msg, code=1):
        print(msg, file=stderr)
        return code

    a = _args(argv)
    if a is None:
        return refuse(USAGE + "\n(an argument wasn't understood and isn't shown: keys are read from the file or a "
                              "pipe, never from the command line)", 2)
    label = a["label"] or time.strftime("migrate:%Y%m%d", time.gmtime())
    if not 0 < len(label) <= 40 or not set(label) <= _LABEL_OK:
        return refuse("--label: lower case letters, digits and : . _ - (up to 40)", 2)
    if a["src"] == "-":
        if stdin.isatty():
            return refuse("migrate reads keys from a pipe or a file, never typed at a terminal:\n"
                          "  <export> | docker exec -i stegopay-signer python -m signer.cli migrate -")
    elif not os.path.isfile(a["src"]):
        return refuse("that file doesn't exist inside the signer's container (the name isn't shown, in case it was "
                      "a key). Put the file in ~/stegopay-signer/data/ and give /data/<name>, or pipe it in with -.")
    seed_key = cli._seed_key()
    if not seed_key:
        return refuse(SEED_KEY_HELP)
    d = cli._data_dir()
    policy_path = os.environ.get("CDP_POLICY_FILE", os.path.join(d, "policy.yaml"))
    url, token = cli._engine_config(d)
    try:
        if not url or not token:
            raise MigrateRefused("this signer isn't set up yet: run the installer (signer setup) first")
        try:
            wallet = Wallet(store.load_seed(d, seed_key))   # also proves CDP_SEED_KEY is this signer's own
        except FileNotFoundError:
            raise MigrateRefused("no seed in the data folder: run the installer (signer setup) first") from None
        existing = keystore.load(d, seed_key)
        try:
            if a["src"] == "-":
                text = stdin.read()
            else:
                with open(a["src"]) as f:
                    text = f.read()
        except (OSError, UnicodeDecodeError):
            raise MigrateRefused("can't read the file") from None
        plan = parse(read_rows(text), label)
        del text
        merged, added, skipped = keystore.merge(existing, plan.keys, wallet)
        try:
            with open(policy_path) as f:
                old_policy = f.read()
            pdata = yaml.safe_load(old_policy)
            Policy(pdata)
        except OSError:
            raise MigrateRefused(f"can't read {policy_path}") from None
        except (yaml.YAMLError, PolicyError) as e:
            raise MigrateRefused(f"policy.yaml has a problem to fix first: {str(e)[:200]}") from None
        block = keys_block(pdata, plan)
        new_policy = new_policy_text(old_policy, block)
        check_policy_text(old_policy, new_policy, block)
        try:
            Keyring(wallet, merged, Policy(yaml.safe_load(new_policy)))
        except KeyringError as e:
            raise MigrateRefused(str(e)) from None
    except (MigrateRefused, keystore.ImportRefused) as e:
        return refuse(f"{e}\nnothing was imported")
    except ValueError as e:   # wrong CDP_SEED_KEY, a damaged imported-keys file
        return refuse(f"{str(e)[:300]}\nnothing was imported")
    except Exception as e:    # never print an unexpected error's text: it could quote its input
        return refuse(f"migrate failed ({type(e).__name__}); nothing was imported")

    before = {(k.family, k.address) for k in existing}
    say("Checked: every key makes the address on its line.")
    for n, c in sorted(plan.counts().items()):
        new = sum(1 for k in plan.keys if n in k.networks and (k.family, k.address) not in before)
        say(f"  {n}: {c['deposit']} deposit address(es)" + (", 1 hot wallet" if c["hot"] else "")
            + f" ({new} new to this signer)")
    for n, addr in sorted(plan.hot.items()):
        say(f"  {n} hot wallet: {addr}")
    say(f"  customers: {len({i['customer_id'] for i in plan.items})}")
    if a["dry_run"]:
        say("dry run: nothing written, nothing sent.")
        say(f"policy.yaml would get:\n{render_block(block)}")
        return 0

    # ---- write: keys, policy, backup
    try:
        if added:
            keystore.save(d, merged, seed_key)
        owner_note = ""
        if new_policy != old_policy:
            owner = fsutil.signer_owner(d)
            was = fsutil.owner_of(policy_path)
            if owner and was != owner:
                owner_note = (f"policy.yaml was owned by uid {was[0]}; it now belongs to uid {owner[0]} like "
                              "seed.json, so the signer can read it")
            fsutil.replace_text(policy_path, new_policy, owner or was, fsutil.mode_of(policy_path))
        enc, man = keystore.backup(d, os.path.join(d, "backup"), seed_key)
    except (OSError, keystore.ImportRefused) as e:
        return refuse(f"writing failed ({type(e).__name__}: {getattr(e, 'strerror', '') or e}). "
                      "Fix it and run the same command again: it is safe to repeat.")
    say(f"Stored {len(merged)} imported key(s), encrypted with CDP_SEED_KEY ({added} added, {skipped} already there).")
    say("policy.yaml: keys: block " + ("written (the old file is policy.yaml.1)." if new_policy != old_policy
                                       else "already right."))
    if owner_note:
        say(owner_note + ".")
    say(f"Encrypted backup: {enc}")
    say(f"  public list:    {man}")
    say("  On the server that is ~/stegopay-signer/data/backup/. Copy both files to two offline places now, and keep "
        "CDP_SEED_KEY apart from them. Your recovery phrase does NOT cover imported keys.")

    # ---- tell StegoPay who owns each address (public data only)
    body = {"digest": plan.digest, "items": plan.items, "hot": plan.hot}
    try:
        with cli._http() as http:
            r = http.post(f"{url.rstrip('/')}/v1/signer/migrations", json=body,
                          headers={"Authorization": f"Bearer {token}"})
    except Exception as e:
        return refuse(f"The keys are stored, but StegoPay couldn't be reached ({type(e).__name__}). Run the same "
                      "command again: it is safe to repeat.")
    if r.status_code != 200:
        return refuse(f"The keys are stored, but StegoPay refused the address list ({r.status_code}): "
                      f"{r.text[:500]}\nFix it and run the same command again.")
    out = r.json()
    mid = out.get("migration_id")
    say("")
    say(f"Sent StegoPay the address list (migration {mid}). Nothing is watched until you confirm it once.")
    say(f"Confirm code: {plan.code}")
    say("  Check the counts above, then confirm with your API key:")
    say(f"  curl -X POST {url.rstrip('/')}/v1/migrations/{mid}/confirm -H \"Authorization: Bearer "
        f"$STEGOPAY_API_KEY\" -H 'Content-Type: application/json' -d '{{\"code\": \"{plan.code}\"}}'")
    say("Once your old system no longer watches these addresses, add \"handover\": \"now\" to the confirm: deposits "
        "count from then on, and what the old system left there is swept to your hot wallet and reported as "
        "handover.swept, credited to no one.")
    say("Delete the export file now: it holds plain private keys.")
    if a["restart"] and restart_signer():
        say("Restarting the signer to load the keys (Docker starts it again in a few seconds).")
    else:
        say("Restart the signer to load the keys: docker restart stegopay-signer")
    return 0
