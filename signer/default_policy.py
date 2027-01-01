"""policy.yaml written by `signer setup`: every coin on, modest caps. Edit it and restart the signer."""

TEMPLATE = """\
# StegoPay signer policy. Anything not allowed here is refused. Edit, then restart the signer:
#   docker restart stegopay-signer
version: 1

# Your backend signs each withdrawal request with this (STEGOPAY_WITHDRAWAL_SECRET). Keep it secret.
withdrawal_auth_secret: "{secret}"

allowed_assets: [BTC, LTC, DOGE, ETH, ETH-BASE, ETH-ARB, BNB, USDT-ETH, USDC-ETH, USDT-BSC, USDC-BSC,
                 USDT-POLYGON, USDC-BASE, TRX, USDT-TRON, SOL, USDC-SOL, XRP, DASH, ZEC, BTC-LN,
                 USDC-POLYGON, USDC-ARB, USDT-ARB, EURC-ETH, EURC-BASE, DAI-ETH, PYUSD-ETH,
                 ETH-OP, USDC-OP, USDT-OP, AVAX, USDC-AVAX, USDT-AVAX, ETH-LINEA, USDC-LINEA, BCH,
                 XLM, USDC-XLM, GRAM, USDT-TON, XNO]

# Withdrawal caps, base units (comment = per withdrawal / per rolling 24 h). Start small; raise as you grow.
withdrawals:
  BTC:          {{ max_per_withdrawal: "2000000",               max_per_24h: "20000000" }}               # 0.02 / 0.2 BTC
  LTC:          {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 10 / 100 LTC
  DOGE:         {{ max_per_withdrawal: "1000000000000",         max_per_24h: "10000000000000" }}         # 10,000 / 100,000 DOGE
  ETH:          {{ max_per_withdrawal: "500000000000000000",    max_per_24h: "5000000000000000000" }}    # 0.5 / 5 ETH
  ETH-BASE:     {{ max_per_withdrawal: "500000000000000000",    max_per_24h: "5000000000000000000" }}    # 0.5 / 5 ETH
  ETH-ARB:      {{ max_per_withdrawal: "500000000000000000",    max_per_24h: "5000000000000000000" }}    # 0.5 / 5 ETH
  BNB:          {{ max_per_withdrawal: "2000000000000000000",   max_per_24h: "20000000000000000000" }}   # 2 / 20 BNB
  USDT-ETH:     {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDT
  USDC-ETH:     {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDC
  USDT-BSC:     {{ max_per_withdrawal: "1000000000000000000000", max_per_24h: "10000000000000000000000" }} # 1,000 / 10,000 USDT (18 dp)
  USDC-BSC:     {{ max_per_withdrawal: "1000000000000000000000", max_per_24h: "10000000000000000000000" }} # 1,000 / 10,000 USDC (18 dp)
  USDT-POLYGON: {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDT
  USDC-BASE:    {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDC
  TRX:          {{ max_per_withdrawal: "5000000000",            max_per_24h: "50000000000" }}            # 5,000 / 50,000 TRX
  USDT-TRON:    {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDT
  SOL:          {{ max_per_withdrawal: "10000000000",           max_per_24h: "100000000000" }}           # 10 / 100 SOL
  USDC-SOL:     {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDC
  XRP:          {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 XRP
  DASH:         {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 10 / 100 DASH
  ZEC:          {{ max_per_withdrawal: "50000000",              max_per_24h: "500000000" }}              # 0.5 / 5 ZEC
  BTC-LN:       {{ max_per_withdrawal: "2000000",               max_per_24h: "20000000" }}               # 0.02 / 0.2 BTC over Lightning
  USDC-POLYGON: {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDC
  USDC-ARB:     {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDC
  USDT-ARB:     {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDT
  EURC-ETH:     {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 EURC
  EURC-BASE:    {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 EURC
  DAI-ETH:      {{ max_per_withdrawal: "1000000000000000000000", max_per_24h: "10000000000000000000000" }} # 1,000 / 10,000 DAI (18 dp)
  PYUSD-ETH:    {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 PYUSD
  ETH-OP:       {{ max_per_withdrawal: "500000000000000000",    max_per_24h: "5000000000000000000" }}    # 0.5 / 5 ETH
  USDC-OP:      {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDC
  USDT-OP:      {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDT
  AVAX:         {{ max_per_withdrawal: "100000000000000000000", max_per_24h: "1000000000000000000000" }} # 100 / 1,000 AVAX
  USDC-AVAX:    {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDC
  USDT-AVAX:    {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDT
  ETH-LINEA:    {{ max_per_withdrawal: "500000000000000000",    max_per_24h: "5000000000000000000" }}    # 0.5 / 5 ETH
  USDC-LINEA:   {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDC
  BCH:          {{ max_per_withdrawal: "200000000",             max_per_24h: "2000000000" }}             # 2 / 20 BCH
  XLM:          {{ max_per_withdrawal: "50000000000",           max_per_24h: "500000000000" }}           # 5,000 / 50,000 XLM (7 dp)
  USDC-XLM:     {{ max_per_withdrawal: "10000000000",           max_per_24h: "100000000000" }}           # 1,000 / 10,000 USDC (7 dp)
  GRAM:         {{ max_per_withdrawal: "1500000000000",         max_per_24h: "15000000000000" }}         # 1,500 / 15,000 GRAM
  USDT-TON:     {{ max_per_withdrawal: "1000000000",            max_per_24h: "10000000000" }}            # 1,000 / 10,000 USDT
  XNO:          {{ max_per_withdrawal: "5000000000000000000000000000000000", max_per_24h: "50000000000000000000000000000000000" }} # 5,000 / 50,000 XNO (30 dp)

# Highest network fee one transaction may pay, native base units. Missing network = all refused.
max_fee:
  bitcoin:  "20000"               # 0.0002 BTC
  litecoin: "100000"              # 0.001 LTC
  dogecoin: "200000000"           # 2 DOGE
  ethereum: "3000000000000000"    # 0.003 ETH
  base:     "200000000000000"     # 0.0002 ETH
  arbitrum: "200000000000000"     # 0.0002 ETH
  bsc:      "1000000000000000"    # 0.001 BNB
  polygon:  "500000000000000000"  # 0.5 POL
  tron:     "50000000"            # 50 TRX
  solana:   "3000000"             # 0.003 SOL
  xrpl:     "100000"              # 0.1 XRP
  dash:     "100000"              # 0.001 DASH
  zcash:    "100000"              # 0.001 ZEC
  lightning: "10000"              # 10,000 sats (only used if BREEZ_API_KEY turns Lightning on)
  optimism: "200000000000000"     # 0.0002 ETH
  avalanche: "20000000000000000"  # 0.02 AVAX
  linea:    "200000000000000"     # 0.0002 ETH
  bitcoincash: "100000"           # 0.001 BCH
  stellar:  "100000"              # 0.01 XLM (Stellar charges the going rate, usually 0.00001 XLM)
  ton:      "100000000"           # 0.1 GRAM (a USDT payout counts the 0.05 GRAM sent along for gas; most returns)
  nano:     "0"                   # Nano has no fees; this line turns Nano on

# Total network fees this signer will pay per network in any rolling 24 hours (each transaction counts at
# the most it could cost). Raise these if a busy day gets refused.
max_fee_per_24h:
  bitcoin:  "2000000"               # 0.02 BTC
  litecoin: "10000000"              # 0.1 LTC
  dogecoin: "20000000000"           # 200 DOGE
  ethereum: "300000000000000000"    # 0.3 ETH
  base:     "20000000000000000"     # 0.02 ETH
  arbitrum: "20000000000000000"     # 0.02 ETH
  bsc:      "100000000000000000"    # 0.1 BNB
  polygon:  "50000000000000000000"  # 50 POL
  tron:     "5000000000"            # 5,000 TRX
  solana:   "300000000"             # 0.3 SOL
  xrpl:     "10000000"              # 10 XRP
  dash:     "10000000"              # 0.1 DASH
  zcash:    "10000000"              # 0.1 ZEC
  lightning: "200000"               # 200,000 sats
  optimism: "20000000000000000"     # 0.02 ETH
  avalanche: "2000000000000000000"  # 2 AVAX
  linea:    "20000000000000000"     # 0.02 ETH
  bitcoincash: "10000000"           # 0.1 BCH
  stellar:  "50000000"              # 5 XLM
  ton:      "20000000000"           # 20 GRAM
  nano:     "0"                     # no fees on Nano

# Gas sent to a deposit address before a token sweep (only to addresses this signer derives).
gas_topup:
  max_amount:
    ethereum: "5000000000000000"    # 0.005 ETH
    base:     "500000000000000"     # 0.0005 ETH
    arbitrum: "500000000000000"     # 0.0005 ETH
    bsc:      "2000000000000000"    # 0.002 BNB
    polygon:  "1000000000000000000" # 1 POL
    tron:     "35000000"            # 35 TRX
    optimism: "500000000000000"     # 0.0005 ETH
    avalanche: "50000000000000000"  # 0.05 AVAX
    linea:    "500000000000000"     # 0.0005 ETH
  max_per_24h:                      # total top-ups per rolling 24 hours
    ethereum: "250000000000000000"  # 0.25 ETH
    base:     "25000000000000000"   # 0.025 ETH
    arbitrum: "25000000000000000"   # 0.025 ETH
    bsc:      "100000000000000000"  # 0.1 BNB
    polygon:  "50000000000000000000" # 50 POL
    tron:     "3500000000"          # 3,500 TRX
    optimism: "25000000000000000"   # 0.025 ETH
    avalanche: "2500000000000000000" # 2.5 AVAX
    linea:    "25000000000000000"   # 0.025 ETH

# Treasury transfers go ONLY to these addresses. Add your cold wallets, e.g.
#   ethereum: ["0x..."]
cold_addresses: {{}}

# Moving from another system with your customers' existing deposit addresses? `signer migrate` writes this block
# itself (Bitcoin, Litecoin, Dogecoin and Solana). `hot: "imported:<address>"` keeps your old hot wallet as the hot
# wallet on that network, once you confirm it. Your recovery phrase does not cover imported keys: keep the backup
# `signer migrate` makes in data/backup/ offline.
#   keys:
#     dogecoin: {{ hot: seed, deposits: [seed, imported] }}
#     litecoin: {{ hot: "imported:ltc1q...", deposits: [seed, imported] }}
"""


def render(secret: str) -> str:
    return TEMPLATE.format(secret=secret)
