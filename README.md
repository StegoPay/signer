# StegoPay signer

The part of StegoPay that **you** run. It holds your keys on your own server and signs only what your
policy allows. StegoPay's hosted API watches the chains, builds transactions and sends webhooks, but it
has no keys: it can't move, hold or freeze your money. This code is open so you can check that.

## How it works

```
your server                                  StegoPay API (hosted)
┌──────────────────────────┐   outbound    ┌───────────────────────────┐
│ signer                   │ ───HTTPS────▶ │ detects deposits, builds  │
│  • seed (never leaves)   │ ◀── jobs ──── │ sweeps & withdrawals,     │
│  • policy.yaml (limits)  │ ── signed ──▶ │ broadcasts, webhooks      │
└──────────────────────────┘               └───────────────────────────┘
```

- **Keys are made here**, by `signer setup`, and never sent anywhere. The API only gets public keys (xpubs
  and hot-wallet addresses) so it can watch deposit addresses.
- **Every job is checked, not trusted.** Before signing, the signer decodes the transaction itself and
  checks it against `policy.yaml`: allowed assets, per-withdrawal and 24 h caps, maximum network fee, gas
  top-ups only to its own addresses, treasury transfers only to your cold addresses.
- **Withdrawals need your backend's signature** (HMAC with `withdrawal_auth_secret`), so even a fully
  compromised API can't invent a payout.
- **Several Bitcoin, Litecoin or Dogecoin withdrawals can share one transaction** (since 1.1). Each one is checked on its
  own as above, in order, against the transaction's real outputs. If one fails, nothing is signed.
- **Dash and Zcash** (since 1.2; Zcash transparent t-addresses). An existing signer adds their public keys
  when it next connects. To allow their withdrawals, add `DASH` and `ZEC` to `assets` in your `policy.yaml`.
- **Bitcoin over Lightning** (since 1.3, optional). With `BREEZ_API_KEY` set (a free key from
  [Breez](https://breez.technology/request-api-key/)), the signer also runs a Lightning wallet (Breez SDK on Spark) made from
  the same 24 words, so the same paper backup restores it in any Breez SDK wallet. It makes the invoices your customers
  pay and pays your Lightning payouts itself, under the same rules: your backend's signature, `BTC-LN` in
  `allowed_assets`, its caps under `withdrawals`, and `max_fee.lightning` (sats per payment). Each payout is recorded
  before it is paid and is paid under a fixed idempotency key, so a retry or a restart never pays it twice. No channels
  or liquidity to manage. Without the key, nothing changes.
- **Lightning exit backup** (since 1.6). The 24 words restore the Lightning wallet while the Spark network runs.
  Leaving without Spark's operators (a unilateral exit) also needs the wallet's pre-signed exit transactions, which
  live only in its storage. The signer keeps an encrypted copy of them in the data folder as `ln-exit-backup-….json`,
  updated when they change. It is encrypted with a key made from your 24 words, so only you can read it. Set
  `CDP_LN_BACKUP_DIR` to a folder you mount from somewhere else (a second disk, a synced folder) to get a second copy
  there: for example add `-v /mnt/backup:/backup` to `docker run` and `CDP_LN_BACKUP_DIR=/backup` to `signer.env`.
  It is never sent anywhere. `signer ln-decrypt` turns it back into the file Breez's own CLI imports for the
  exit.
  - **Restore, Spark operators still up:** nothing to do. A wallet restored from the 24 words fetches the exit data again.
    If you rebuilt the signer and the old data folder is gone, you can still merge the backup in: stop `signer run`,
    then run `signer ln-restore <file>`. It prints how many of the backup's leaves the wallet now holds. It exits
    with an error, and names the leaves, if any leaf didn't go in.
  - **Exit, operators gone:** on a machine you trust, with the backup file and the 24 words:
    1. `signer ln-decrypt <file> exit.json`. This needs only the seed.
    2. Build Breez's CLI at the SDK version the signer pins (0.32.0):
       `git clone --branch 0.32.0 https://github.com/breez/spark-sdk`, then
       `cd spark-sdk/crates/breez-sdk/cli && cargo run -- --network mainnet -d <dir>`.
       Put the same 24 words in `<dir>/phrase` *before* the first run (otherwise the CLI makes a new wallet), with no
       passphrase, and set `BREEZ_API_KEY`.
    3. `advanced import-unilateral-exit-state --input-file exit.json`
    4. `advanced recover-funds --all --fee-rate <sat/vB> --destination <your bc1 address> --output-file rec.json`.
       It asks for a confirmed native-SegWit UTXO of yours to pay the fees (the pre-signed transactions pay none).
       The CLI assumes a P2TR (`bc1p…`) UTXO. For a `bc1q…` UTXO, add `--funding-kind p2wpkh`.
    5. Broadcast the packages it prints, top of the tree first. Run
       `advanced check-recover-funds --input-file rec.json` after each one. The refund waits out its timelock, so the
       exit takes days.
    6. Delete `exit.json` and `<dir>/phrase`.
  - **What's tested:** the tests run the pinned Breez SDK itself, with no network, and a throwaway seed. They write a
    backup, restore it into a new wallet from the same words, and import the `ln-decrypt` output the way Breez's CLI
    does. On the restored wallet the SDK then plans the unilateral exit and builds every transaction of it.
    **Not yet tested:** a backup of real mainnet leaves, signed by the Spark operators, and the Breez CLI steps above
    with real money. The restore commands on mainnet with the operators down are untested too.
- **More EVM coins** (since 1.5): USDC on Polygon and Arbitrum, USDT on Arbitrum, EURC (Ethereum, Base), DAI and PYUSD
  (Ethereum), and three more networks with their coin and stablecoins: Optimism (ETH, USDC, USDT), Avalanche C-Chain
  (AVAX, USDC, USDT) and Linea (ETH, USDC). The same EVM keys and addresses; nothing new to back up. An existing signer
  tells StegoPay it can take them once updated. To take the new networks, add their lines under `max_fee`,
  `max_fee_per_24h` and `gas_topup` (see `signer/default_policy.py`), and to pay out any new coin, add it to
  `allowed_assets` with caps under `withdrawals`. Until then StegoPay doesn't offer them for your account.
- **Bitcoin Cash** (since 1.6): BCH on its own keys (`m/44'/145'`, Electron Cash's path), CashAddr addresses
  (`bitcoincash:q...`), signed with SIGHASH_FORKID. An existing signer adds its public keys when it next connects.
  Payouts go to CashAddr addresses only: a legacy `1...` address is refused, because it is the same text as a Bitcoin
  address. To take BCH, add `bitcoincash` under `max_fee` and `max_fee_per_24h`, and to pay it out, add `BCH` to
  `allowed_assets` with caps under `withdrawals` (see `signer/default_policy.py`). Until then StegoPay doesn't offer
  it for your account.
- **Stellar** (since 1.6): XLM and Circle's USDC. One hot account (SEP-0005, `m/44'/148'/0'`: the first account
  Freighter shows for your recovery phrase); customers add a memo. Fund the account with at least 2 XLM: 1 XLM is the
  network's minimum balance and 0.5 XLM the reserve for the USDC trustline, which the signer adds once by itself (a
  `trustline` job: change_trust for USDC at the largest limit, nothing else). To take it, add `stellar` under
  `max_fee` and `max_fee_per_24h`, and `XLM` / `USDC-XLM` to `allowed_assets` with caps under `withdrawals`
  (see `signer/default_policy.py`).
- **TON** (Gram, formerly Toncoin, and USDT on TON). One TON wallet (v4R2, key at `m/44'/607'/0'` of the same 24 words; MyTonWallet,
  Trust Wallet and Tonkeeper show the same wallet from them), so nothing new to back up. Deposits go to it with the
  customer's number as the comment. Send it some Gram before the first payout: that payout also deploys the wallet. To
  take TON, add `ton` under `max_fee` and `max_fee_per_24h` (a USDT payout counts the 0.05 GRAM it sends along for the
  jetton fees, most of which comes back), and add `GRAM` and `USDT-TON` to `allowed_assets` with caps under `withdrawals`.
  The signer only signs a single transfer from its own wallet: Gram, or USDT through its own USDT wallet, with at
  most a numeric comment.
- **Nano** (since 1.7): XNO. Each customer gets their own account at `m/44'/165'/i'` of the same 24 words (from 1);
  the hot account is `m/44'/165'/0'`, the first account Ledger, Trust Wallet and Nault's BIP39 import show. Nano has
  no fees: to take it, add `nano: "0"` under `max_fee` and `max_fee_per_24h`, and `XNO` to `allowed_assets` with caps
  under `withdrawals` (amounts in raw: 1 XNO = 10^30). The signer signs only a short chain from one of its own
  accounts: receive blocks, then at most one send, last. It reads the starting balance from that account's current
  block, which must carry the account's own signature, so every amount is what really moves. Sweeps send only to the
  hot account; payouts need your backend's authorization like every other coin.
- **Outbound only.** No open ports; it polls the API for jobs.

## Install

From your StegoPay dashboard, **Get started → Go live** gives a one-line command for a server with Docker:

```bash
curl -fsSL <your StegoPay API URL>/install.sh | sh -s -- <setup token>
```

It checks the signature of one exact signer image, `ghcr.io/stegopay/signer:X.Y.Z@sha256:<digest>`, then pulls it,
runs `signer setup` (makes the keys, registers the public keys, writes `policy.yaml`, shows your 24-word recovery
phrase **once**) and starts the signer under Docker. Read `install.sh` first if you like: it's short.

The signature check always runs, before anything is pulled. It uses
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) if it's installed, and otherwise Sigstore's own
cosign image (`ghcr.io/sigstore/cosign/cosign`, pinned by digest) in Docker. Either way the server needs to reach
`ghcr.io` and Sigstore (`*.sigstore.dev`). If the check fails or can't run, the installer stops without pulling or
running the signer. The only way past it is to set `STEGOPAY_SKIP_VERIFY=1` yourself
(`curl -fsSL … | STEGOPAY_SKIP_VERIFY=1 sh -s -- …`), and the installer then warns that the image is not being checked.
Do that only if you've checked the image yourself: see [SECURITY.md](SECURITY.md#checking-a-signer-image).

### Install from GitHub instead

From 1.6.2 on, each [release](https://github.com/StegoPay/signer/releases) has `install.sh` attached, with its sha256
in the release notes and in `install.sh.sha256`. It is the same file, byte for byte, that StegoPay's API serves for
that version, so you don't have to take it from StegoPay's server:

```bash
curl -fsSLO https://github.com/StegoPay/signer/releases/download/vX.Y.Z/install.sh
echo '<sha256 from the release notes>  install.sh' | sha256sum -c -
sh install.sh <setup token>
```

The setup token comes from your dashboard and is only ever a command-line argument; it is never part of the file.

Write the recovery phrase on paper. It's the only backup of your funds. Never paste it into a website,
chat or AI agent.

### Update

Your keys, limits and history are in the data folder, so updating only replaces the container.
`curl -fsSL <your StegoPay API URL>/install.sh | sh -s -- update`, or `sh install.sh update` with the release's
`install.sh`, checks the signature the same way and then swaps the container. By hand: take the image and the tag
from the version's [release page](https://github.com/StegoPay/signer/releases), check it, then swap the container:

```bash
IMAGE='ghcr.io/stegopay/signer:X.Y.Z@sha256:<digest from the release page>'
cosign verify --certificate-identity 'https://github.com/StegoPay/signer/.github/workflows/release.yml@refs/tags/vX.Y.Z' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' "$IMAGE"
docker pull "$IMAGE"
docker rm -f stegopay-signer
docker run -d --name stegopay-signer --restart unless-stopped --env-file ~/stegopay-signer/signer.env -v ~/stegopay-signer/data:/data "$IMAGE" run
```

Don't update from `:1` or `:latest`. They still exist so old installs keep working, but a tag can be moved and a digest
can't.

`signer.env` holds optional settings such as `BREEZ_API_KEY=…` (the installer writes it; an empty file is fine, and
older installs can create one with `touch ~/stegopay-signer/signer.env`). If you set `CDP_SEED_KEY` or other variables on
the old container, put them there too. Never run `setup` to update.

## Commands

```
signer setup <token>   make keys, register them, write policy.yaml + engine.json (first run)
signer run             connect and sign jobs (the container's default)
signer show            print public keys and addresses
signer init | import   manual setup (generate or restore a seed) for custom deployments
signer ln-restore <file>        merge a Lightning exit backup into this signer's wallet (stop `run` first)
signer ln-decrypt <file> <out>  write a Lightning exit backup's plain exit state, for Breez's CLI
signer migrate <file | -> [--dry-run] [--no-restart]          move from your own wallet system in one go (see below)
signer import-keys --label L [--file F] [--dry-run] [--list]   add existing deposit keys (lower level)
signer keys list | backup <dir> | restore <file>                 imported keys: list, back up, restore
```

Data lives in `/data` (mount a volume): `seed.json`, `policy.yaml`, `engine.json`, the signing journal.
Set `CDP_SEED_KEY` to encrypt the seed at rest.

### Moving from your own wallet system

Keep your customers' existing Bitcoin, Litecoin, Dogecoin and Solana (SOL, USDC) deposit addresses, and, if you
like, your old hot wallet. Existing customers keep their address; new customers get a new one from this signer.

1. Export one file from your old system, one address per line. JSON lines or CSV with a header:

   ```
   network,address,key,customer_id
   litecoin,ltc1q...,T...,user_42
   solana,9WzD...,5Kd3...,user_42
   litecoin,ltc1q...,T...,              <- add a role column with "hot" on this line to keep it as the hot wallet
   ```

   `key` is the address's private key: WIF for Bitcoin, Litecoin and Dogecoin (compressed keys; `hex` also works);
   for Solana the base58 secret key (64 bytes, as Phantom and `solana-keygen` export it), a 64-number JSON array, a
   base58 32-byte seed, or hex. `customer_id` is your own id for the customer. Optional columns: `role` (`deposit`,
   the default, or `hot`: no `customer_id`, at most one per network), `current` (`false`: watched, but the customer is
   given a new address) and `format` (detected when left out).
2. Run one command on this server. The file goes in on stdin or by path inside the container, never on the command line:

   ```
   docker exec -i stegopay-signer python -m signer.cli migrate - --dry-run < export.csv   # check only, shows the plan
   docker exec -i stegopay-signer python -m signer.cli migrate - < export.csv
   ```

   It checks every key makes its address (one bad line: nothing is saved, and no key is ever printed), stores the keys
   in `imported-keys.enc` encrypted with `CDP_SEED_KEY`, writes the `keys:` block in `policy.yaml` (keeping the file's
   owner, mode and every other line; the old file stays as `policy.yaml.1`), writes an encrypted backup to
   `data/backup/`, sends StegoPay the customer -> address list and the hot wallet address (public data only), and
   restarts the signer. Running it again with the same file changes nothing. Without `CDP_SEED_KEY` it says how to
   make one and stops.
3. Confirm once. It prints a migration id, a 12-character confirm code and the counts per network. Check the counts,
   then confirm with your API key:

   ```
   curl -X POST https://api.stegopay.com/v1/migrations/<id>/confirm -H "Authorization: Bearer $STEGOPAY_API_KEY" \
        -H "Content-Type: application/json" -d '{"code": "<code>", "handover": "now"}'
   ```

   Leave out `"handover": "now"` until your old system has stopped watching those addresses; until then StegoPay
   credits nothing sent to them. Later: `POST /v1/handover` with `{"network": "litecoin", "block": "now"}`. What your
   old system left there is swept once to your hot wallet, credited to no one, and reported as `handover.swept`.
4. Copy `data/backup/` to two offline places, keep `CDP_SEED_KEY` apart from it, and delete the export file. **Your
   recovery phrase does not cover imported keys.**

Why the confirm: this signer's token alone can only propose a list, and your API key alone can only confirm what the
signer proposed, so neither stolen credential can send a customer's deposits elsewhere or change your hot wallet.
An imported hot wallet is used only while this signer announces it, holds its key and you confirmed it. Once it is, stop
your old system sending from it on Bitcoin, Litecoin and Dogecoin (both spending the same coins would clash). Imported
keys only ever sign sweeps to your hot wallet; other tokens at those Solana addresses are left alone.

Lower-level commands, for custom setups: `signer import-keys --label L` adds keys only (same line format, `role` and
`customer_id` aside), then you allow them in `policy.yaml` (`keys: {dogecoin: {hot: seed, deposits: [seed, imported]}}`),
post the customer list with `POST /v1/addresses/import` and restart. `signer keys list | backup <dir> | restore <file>`
manage them:

```
docker exec stegopay-signer python -m signer.cli keys backup /data/backup     # then copy that folder off the server
```

## Develop

```bash
pip install --require-hashes -r requirements.txt
pip install pytest
pytest -q
```

`requirements.txt` is hash-locked from `requirements.in`; the comment at the top of `requirements.in` says how to re-lock.

This repository is exported from StegoPay's main codebase, where end-to-end tests also check that the
API's deposit addresses match the signer's keys. Issues and pull requests are welcome here.

Apache-2.0 licensed. Security reports: see [SECURITY.md](SECURITY.md).
