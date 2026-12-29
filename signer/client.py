"""The signer's loop: hello, pull jobs, decide, post results. Outbound HTTPS only."""

import logging
import time

import httpx

from stego_core.keys import Wallet
from signer import core
from signer.policy import Policy
from signer.store import Journal

log = logging.getLogger("cdp.signer")
VERSION = "1.1.0"
FEATURES = ["withdrawal_batch"]   # job kinds newer than 1.0; the engine only sends them to signers that list them


class Signer:
    def __init__(self, engine_url: str, token: str, wallet: Wallet, policy: Policy, journal: Journal,
                 client: httpx.Client | None = None):
        self.url = engine_url.rstrip("/")
        self.wallet, self.policy, self.journal = wallet, policy, journal
        self.http = client or httpx.Client(timeout=30)
        self.http.headers["Authorization"] = f"Bearer {token}"

    def hello(self) -> dict:
        e = self.wallet.export()
        r = self.http.post(f"{self.url}/v1/signer/hello", json={
            "version": VERSION, "xpubs": e["xpubs"], "hot_addresses": e["hot_addresses"],
            "policy_digest": self.policy.digest, "features": FEATURES})
        if r.status_code != 200:
            raise RuntimeError(f"engine refused hello ({r.status_code}): {r.text[:300]}")
        return r.json()

    def run_once(self, limit: int = 20) -> int:
        r = self.http.get(f"{self.url}/v1/signer/jobs", params={"limit": limit})
        r.raise_for_status()
        done = 0
        for job in r.json():
            result = core.handle(job, self.wallet, self.policy, self.journal)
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

    def run_forever(self, idle_sleep: float = 2.0) -> None:
        self.hello()
        log.info("connected to %s", self.url)
        last_hello = time.time()
        while True:
            try:
                if time.time() - last_hello > 300:
                    self.hello()
                    last_hello = time.time()
                if self.run_once() == 0:
                    time.sleep(idle_sleep)
            except (httpx.HTTPError, RuntimeError) as e:
                log.warning("engine unreachable or refused: %s", e)
                time.sleep(10)
