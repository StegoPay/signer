"""The signer's loop: hello, pull jobs, decide, post results. Outbound HTTPS only."""

import importlib
import logging
import threading
import time

import httpx

from stego_core.assets import ASSETS, NETWORKS
from stego_core.keys import Wallet
from signer import core
from signer.policy import Policy
from signer.store import Journal

log = logging.getLogger("cdp.signer")
VERSION = "1.8.0"
# job kinds newer than 1.0 (the engine only sends them to signers that list them); imported_keys: this signer can
# hold a merchant's existing deposit keys (signer/imported.py) and reports them (hello "imported" + inventory);
# imported_hot: an imported hot wallet per network (hello "hot_overrides") and Solana keys, and `signer migrate`
FEATURES = ["withdrawal_batch", "imported_keys", "imported_hot"]
LN_REPORT_EVERY = 30              # seconds between Lightning payment reports when nothing happened
LN_OVERLAP = 600                  # re-read this many seconds before the last report, in case one was late


def features(policy: Policy) -> list[str]:
    """What this signer tells the engine it can do. Coins added after signers were out carry a feature: the engine
    offers them only to accounts whose signer reports it. A newer network is reported only when policy.yaml lets this
    signer pay its fees (max_fee) and, on EVM, top up gas for token sweeps: otherwise every sweep there is refused."""
    out = list(FEATURES)
    out += sorted({a.signer_feature for a in ASSETS.values() if a.signer_feature})
    for n in NETWORKS.values():
        if n.signer_feature and policy.fee_cap(n.id) >= 0 \
                and (n.kind != "evm" or policy.topup_cap(n.id) >= 0) \
                and (n.kind == "evm" or _has_network_module(n.kind)):
            out.append(n.signer_feature)
    return out


def _has_network_module(kind: str) -> bool:
    """A new network needs its kind's network module and that module's library (stellar-sdk for Stellar) in this
    build. By kind, not family: Bitcoin Cash (family bitcoincash) is signed by signer/networks/utxo.py."""
    try:
        importlib.import_module(f"signer.networks.{kind}")
        return True
    except ImportError:
        return False


class Signer:
    def __init__(self, engine_url: str, token: str, wallet: Wallet, policy: Policy, journal: Journal,
                 client: httpx.Client | None = None, ln=None, backup=None):
        self.url = engine_url.rstrip("/")
        self.wallet, self.policy, self.journal = wallet, policy, journal
        self.ln = ln                  # signer/lightning.py LightningWallet, or None
        self.backup = backup          # signer/ln_backup.py ExitBackup, or None
        self._ln_reported = 0.0
        # set by SIGTERM (cli.cmd_run): leave the loop between jobs. `docker stop` and `signer migrate`'s restart use
        # it; as PID 1 in a container the process would otherwise ignore SIGTERM.
        self.stopping = threading.Event()
        self.http = client or httpx.Client(timeout=30)
        self.http.headers["Authorization"] = f"Bearer {token}"

    def hello(self) -> dict:
        e = self.wallet.export()
        body = {"version": VERSION, "xpubs": e["xpubs"], "hot_addresses": e["hot_addresses"],
                "policy_digest": self.policy.digest,
                "features": features(self.policy) + (["lightning", "ln_max_fee"] if self.ln else [])}
        if self.ln:
            try:
                body["lightning"] = self.ln.info()
            except Exception as e:  # the Lightning wallet is having trouble: on-chain work goes on
                log.warning("Lightning wallet info failed: %s", e)
        if hasattr(self.wallet, "inventory"):
            body["imported"] = {"count": len(self.wallet), "digest": self.wallet.inventory_digest()}
            # the engine uses an imported hot wallet only once the merchant confirms that address (API or dashboard)
            body["hot_overrides"] = self.wallet.hot_overrides()
        r = self.http.post(f"{self.url}/v1/signer/hello", json=body)
        if r.status_code != 200:
            raise RuntimeError(f"engine refused hello ({r.status_code}): {r.text[:300]}")
        out = r.json()
        if out.get("inventory_wanted") and hasattr(self.wallet, "inventory"):
            self.send_inventory()
        return out

    def send_inventory(self) -> None:
        """The imported addresses (public data only). The engine activates an imported deposit address only when the
        merchant's backend listed it too."""
        body = {"digest": self.wallet.inventory_digest(), "keys": self.wallet.inventory()}
        r = self.http.post(f"{self.url}/v1/signer/inventory", json=body)
        if r.status_code != 200:
            raise RuntimeError(f"engine refused the imported-key inventory ({r.status_code}): {r.text[:300]}")
        log.info("sent the engine %d imported addresses", len(body["keys"]))

    def run_once(self, limit: int = 20) -> int:
        r = self.http.get(f"{self.url}/v1/signer/jobs", params={"limit": limit})
        r.raise_for_status()
        done = 0
        for job in r.json():
            result = core.handle(job, self.wallet, self.policy, self.journal, self.ln)
            log.info("job %s %s %s -> %s %s", job["job_id"], job["kind"], job["network"], result["status"],
                     result.get("reason", ""))
            for attempt in range(5):
                try:
                    pr = self.http.post(f"{self.url}/v1/signer/jobs/{job['job_id']}", json=result)
                    if pr.status_code < 500:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(2 ** attempt)
            done += 1
        return done

    def report_lightning(self, force: bool = False) -> int:
        """Tell the engine what the Lightning wallet received and paid, when something changed or every
        LN_REPORT_EVERY seconds. The engine takes the same report any number of times. Returns how many were sent."""
        if not self.ln:
            return 0
        now = time.time()
        if not (force or self.ln.changed.is_set() or now - self._ln_reported >= LN_REPORT_EVERY):
            return 0
        self.ln.changed.clear()
        start = int(self.journal.get_value("ln_from") or 0)
        sent = 0
        while True:
            batch = self.ln.payments_since(start)
            if batch:
                r = self.http.post(f"{self.url}/v1/signer/lightning/payments",
                                   json={"payments": batch, "wallet": self.ln.info()})
                r.raise_for_status()
                sent += len(batch)
            pending = [p["timestamp"] for p in batch if p["status"] == "pending"]
            newest = max((p["timestamp"] for p in batch), default=start)
            nxt = min(pending) if pending else max(start, newest - LN_OVERLAP)
            self.journal.set_value("ln_from", str(nxt))
            if len(batch) < 500 or nxt <= start:
                break
            start = nxt
        self._ln_reported = now
        return sent

    def backup_lightning(self) -> None:
        """Keep the encrypted exit-state backup current. Its trouble never stops signing."""
        if not self.backup:
            return
        try:
            self.backup.run()
        except Exception as e:
            log.warning("Lightning exit backup failed: %s", e)

    def run_forever(self, idle_sleep: float = 2.0) -> None:
        self.hello()
        log.info("connected to %s", self.url)
        last_hello = time.time()
        while not self.stopping.is_set():
            try:
                if time.time() - last_hello > 300:
                    self.hello()
                    last_hello = time.time()
                done = self.run_once()
                try:
                    self.report_lightning(force=done > 0)
                except httpx.HTTPError:
                    raise
                except Exception as e:  # Lightning trouble must not stop on-chain signing
                    log.warning("Lightning report failed: %s", e)
                self.backup_lightning()
                if done == 0:
                    if self.ln:
                        self.ln.changed.wait(idle_sleep)   # a payment arriving wakes the loop at once
                    else:
                        self.stopping.wait(idle_sleep)
            except (httpx.HTTPError, RuntimeError, TimeoutError) as e:
                log.warning("engine unreachable or refused: %s", e)
                self.stopping.wait(10)
        log.info("stopped")
