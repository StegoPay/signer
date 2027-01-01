"""Nano inspection + signing inside the merchant's signer.

Nano keeps one chain of blocks per account. Money sent to an account waits as "receivable" until that account signs a
receive block, so one job is a short chain from one account: receive blocks (the balance goes up), then at most one
send, last. A sweep is a deposit account's chain ending in a send of everything to the hot account; a payout is the
hot account's chain ending in a send to the recipient.

A block's signature covers its final balance, not the change: the amount a send moves is the balance before it minus
the balance after. So the signer never takes the starting balance from the engine's word. The engine sends the
account's current last block (`previous`) as the network has it, with its signature; the signer checks that this
account's own key signed it and that the job's first block builds on its hash, and reads the balance from it. An
account's first block has no previous block and starts from zero. Change blocks (a new representative, nothing
moved) and epoch-signed previous blocks are refused: the engine never needs either for accounts this signer owns.

Nano has no fees (the work that stops spam is computed by the engine after signing; it is not part of the hash).
"""

from stego_core import nano
from stego_core.keys import Wallet
from signer.networks.base import Inspection, NetworkSigner, Refuse, Transfer, register

MAX_BLOCKS = 10        # at most 9 receives and a send in one job


class NanoSigner(NetworkSigner):
    family = "nano"
    networks = ("nano",)

    def _decode(self, kind: str, tx: dict, wallet: Wallet):
        if not isinstance(tx, dict):
            raise Refuse("transaction does not decode")
        try:
            key = wallet.key_at("nano", str(tx.get("path")))
        except ValueError as e:
            raise Refuse(str(e)) from None
        account = key.address
        if tx.get("account") != account:
            raise Refuse("the blocks' account is not the key's account")
        raw = tx.get("blocks")
        if not isinstance(raw, list) or not raw:
            raise Refuse("no blocks to sign")
        if len(raw) > MAX_BLOCKS:
            raise Refuse(f"at most {MAX_BLOCKS} blocks in one job")
        try:
            blocks = [nano.block(b) for b in raw]
        except (ValueError, TypeError, AttributeError) as e:
            raise Refuse(f"bad block: {e}") from None
        for b, r in zip(blocks, raw):
            if b["account"] != account or nano.canonical(str(r.get("account"))) != account:
                raise Refuse("a block is for another account")

        prev = tx.get("previous")
        if prev is None:
            start_hash, balance, rep = nano.ZERO, 0, None
        else:
            try:
                p = nano.block(prev)
            except (ValueError, TypeError, AttributeError) as e:
                raise Refuse(f"bad previous block: {e}") from None
            if p["account"] != account:
                raise Refuse("the previous block is not from this account")
            start_hash = nano.block_hash(p)
            if start_hash == nano.ZERO or not nano.verify(account, start_hash, str(prev.get("signature", ""))):
                raise Refuse("the previous block is not signed by this account's key")
            balance, rep = int(p["balance"]), p["representative"]

        if blocks[0]["previous"] != start_hash:
            raise Refuse("the first block does not build on the previous block")
        sends: list[tuple[int, dict]] = []
        hashes = []
        h = start_hash
        for i, b in enumerate(blocks):
            if b["previous"] != h:
                raise Refuse("the blocks do not form one chain")
            if rep is not None and b["representative"] != rep:
                raise Refuse("a block changes the representative")
            rep = b["representative"]
            new = int(b["balance"])
            if new == balance:
                raise Refuse("a change block (nothing moved) is not allowed")
            if new < balance:
                sends.append((i, b))
                if b["link"] == nano.ZERO:
                    raise Refuse("a send to the burn account")
                amount_out = balance - new
            elif b["link"] == nano.ZERO:
                raise Refuse("a receive of nothing")
            balance = new
            h = nano.block_hash(b)
            hashes.append(h)
        if len(sends) > 1:
            raise Refuse("more than one send in a job")
        if sends and sends[0][0] != len(blocks) - 1:
            raise Refuse("the send must be the last block")
        transfers = [Transfer(nano.link_account(sends[0][1]), "XNO", amount_out, None)] if sends else []
        return key, blocks, hashes, transfers

    def inspect(self, network: str, kind: str, tx: dict, wallet: Wallet) -> Inspection:
        if kind not in ("sweep", "withdrawal"):
            raise Refuse(f"{kind} is not used on Nano")
        key, _, hashes, transfers = self._decode(kind, tx, wallet)
        return Inspection(transfers, 0, [key.path], extra={"hashes": hashes})

    def sign(self, network: str, kind: str, tx: dict, wallet: Wallet, inspection: Inspection) -> dict:
        key, _, hashes, _ = self._decode(kind, tx, wallet)
        if hashes != inspection.extra.get("hashes"):
            raise Refuse("the blocks changed between inspection and signing")
        return {"hashes": hashes, "signatures": [nano.sign(key.private_key, h) for h in hashes]}


register(NanoSigner())
