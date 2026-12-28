"""Solana inspection + signing inside the merchant's signer.

The unsigned tx arrives as a base64 legacy Message. It is decoded here, instruction by
instruction; only these are allowed, anything else is refused:
  ComputeBudget  SetComputeUnitLimit / SetComputeUnitPrice
  System         Transfer
  SPL Token      TransferChecked (USDC only), CloseAccount (sweeps only)
  ATA program    CreateIdempotent (USDC only)
Token accounts are mapped to their owner by re-deriving the associated token account (ATA);
a token account that isn't the ATA of the named owner is refused.
"""

import base64

from solders.keypair import Keypair
from solders.message import Message
from solders.pubkey import Pubkey
from solders.transaction import Transaction

from stego_core.assets import ASSETS
from stego_core.keys import Wallet
from signer.networks.base import Inspection, NetworkSigner, Refuse, Transfer, register

SYSTEM_PROGRAM = Pubkey.from_string("11111111111111111111111111111111")
TOKEN_PROGRAM = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
ATA_PROGRAM = Pubkey.from_string("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
COMPUTE_BUDGET = Pubkey.from_string("ComputeBudget111111111111111111111111111111")
USDC_MINT = Pubkey.from_string(ASSETS["USDC-SOL"].contract)
USDC_DECIMALS = ASSETS["USDC-SOL"].decimals
LAMPORTS_PER_SIGNATURE = 5000
ATA_RENT = 2_039_280
MAX_CU_LIMIT = 1_400_000


def ata(owner: Pubkey) -> Pubkey:
    return Pubkey.find_program_address([bytes(owner), bytes(TOKEN_PROGRAM), bytes(USDC_MINT)], ATA_PROGRAM)[0]


def _u64(b: bytes) -> int:
    return int.from_bytes(b, "little")


class SolanaSigner(NetworkSigner):
    family = "solana"
    networks = ("solana",)

    def _decode(self, tx: dict) -> Message:
        try:
            raw = base64.b64decode(tx["message"], validate=True)
        except Exception:
            raise Refuse("message is not base64") from None
        if not raw or raw[0] & 0x80:
            raise Refuse("only legacy messages are accepted (no versioned / lookup-table messages)")
        try:
            msg = Message.from_bytes(raw)
        except Exception:
            raise Refuse("message does not decode") from None
        if bytes(msg) != raw:
            raise Refuse("message does not re-encode to the same bytes")
        return msg

    def _keys(self, msg: Message, tx: dict, wallet: Wallet):
        keys = list(msg.account_keys)
        n = msg.header.num_required_signatures
        paths = tx.get("paths") or {}
        signers: dict[Pubkey, str] = {}
        for k in keys[:n]:
            path = paths.get(str(k))
            if not path:
                raise Refuse(f"no derivation path for signer {k}")
            try:
                kp = wallet.key_at("solana", path)
            except ValueError as e:
                raise Refuse(str(e)) from None
            if kp.address != str(k):
                raise Refuse(f"path {path} does not derive {k}")
            signers[k] = path
        return keys, n, signers

    def inspect(self, network: str, kind: str, tx: dict, wallet: Wallet) -> Inspection:
        if kind not in ("sweep", "withdrawal"):
            raise Refuse(f"{kind} is not used on solana")
        msg = self._decode(tx)
        keys, n, signers = self._keys(msg, tx, wallet)
        hot = Pubkey.from_string(wallet.hot_key("solana").address)
        owners = {Pubkey.from_string(a): Pubkey.from_string(o) for a, o in (tx.get("token_owners") or {}).items()}
        for a, o in owners.items():
            # a == o: the recipient named a USDC token account itself (paid directly; the token program
            # rejects the transfer if it isn't a USDC account). Otherwise a must be o's standard account.
            if a != o and ata(o) != a:
                raise Refuse(f"{a} is not the USDC token account of {o}")

        transfers: list[Transfer] = []
        fee = LAMPORTS_PER_SIGNATURE * n
        cu_limit = cu_price = None

        for ix in msg.instructions:
            prog = keys[ix.program_id_index]
            acc = [keys[i] for i in bytes(ix.accounts)]
            data = bytes(ix.data)
            if prog == COMPUTE_BUDGET:
                if len(data) == 5 and data[0] == 2 and cu_limit is None:
                    cu_limit = int.from_bytes(data[1:5], "little")
                elif len(data) == 9 and data[0] == 3 and cu_price is None:
                    cu_price = _u64(data[1:9])
                else:
                    raise Refuse("unexpected compute-budget instruction")
            elif prog == SYSTEM_PROGRAM:
                if len(data) != 12 or int.from_bytes(data[:4], "little") != 2 or len(acc) != 2:
                    raise Refuse("only plain System transfers are allowed")
                src, dst = acc
                if src not in signers:
                    raise Refuse("transfer from an account this signer does not hold")
                if kind == "withdrawal" and src != hot:
                    raise Refuse("withdrawals pay from the hot wallet only")
                transfers.append(Transfer(str(dst), "SOL", _u64(data[4:12])))
            elif prog == TOKEN_PROGRAM:
                if len(data) == 10 and data[0] == 12 and len(acc) == 4:  # TransferChecked
                    src, mint, dst, auth = acc
                    if mint != USDC_MINT or data[9] != USDC_DECIMALS:
                        raise Refuse("only USDC token transfers are allowed")
                    if auth not in signers:
                        raise Refuse("token transfer source is not a token account this signer holds")
                    if kind == "withdrawal" and (auth != hot or ata(hot) != src):
                        raise Refuse("withdrawals pay from the hot wallet only")
                    # sweeps may empty any token account a deposit key controls (the token program
                    # checks `auth` really is its owner); the destination is checked below either way
                    if dst not in owners:
                        raise Refuse("token transfer destination has no named owner")
                    transfers.append(Transfer(str(owners[dst]), "USDC-SOL", _u64(data[1:9])))
                elif data == bytes([9]) and len(acc) == 3:  # CloseAccount
                    account, dest, owner = acc
                    if kind != "sweep":
                        raise Refuse("closing token accounts is only part of sweeps")
                    if owner not in signers:
                        raise Refuse("close of a token account this signer does not hold")
                    transfers.append(Transfer(str(dest), "SOL", 0))  # returns its rent to `dest`
                else:
                    raise Refuse("unexpected token instruction")
            elif prog == ATA_PROGRAM:
                if data != bytes([1]) or len(acc) != 6:
                    raise Refuse("only CreateIdempotent of an associated token account is allowed")
                payer, new_ata, owner, mint, sysp, tokp = acc
                if payer != hot or mint != USDC_MINT or sysp != SYSTEM_PROGRAM or tokp != TOKEN_PROGRAM \
                        or ata(owner) != new_ata:
                    raise Refuse("bad token account creation")
                if owner == hot:
                    transfers.append(Transfer(str(hot), "SOL", ATA_RENT))  # rent stays in our own account
                elif kind == "withdrawal":
                    fee += ATA_RENT  # rent for the recipient's new token account
                else:
                    raise Refuse("sweeps may only create the hot wallet's token account")
            else:
                raise Refuse(f"program {prog} is not allowed")

        if cu_price is not None:
            if cu_limit is None or cu_limit > MAX_CU_LIMIT:
                raise Refuse("priority fee without a sane compute unit limit")
            fee += -(-cu_limit * cu_price // 1_000_000)

        fee_payer = keys[0]
        return Inspection(transfers=transfers, fee=fee, signing_paths=list(signers.values()),
                          fee_payer_path=signers.get(fee_payer))

    def sign(self, network: str, kind: str, tx: dict, wallet: Wallet, inspection: Inspection) -> dict:
        msg = self._decode(tx)
        keys, n, signers = self._keys(msg, tx, wallet)
        kps = [Keypair.from_seed(wallet.key_at("solana", signers[k]).private_key) for k in keys[:n]]
        signed = Transaction(kps, msg, msg.recent_blockhash)
        return {"tx": base64.b64encode(bytes(signed)).decode(), "txid": str(signed.signatures[0])}


register(SolanaSigner())
