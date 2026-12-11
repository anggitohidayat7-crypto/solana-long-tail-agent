# Solana Token Due-Diligence Agent (CoinGecko)

Long-tail AI agent for the Superteam × CoinGecko bounty: give it a ticker,
CoinGecko id, or Solana mint address; it returns a sourced due-diligence
memo (price, market cap, FDV, 24h volume, volume/market-cap liquidity
signal, supply, ATH drawdown, exchange tickers) plus a transparent
rule-based risk score. With a mint address it adds Solana onchain data:
GT score, mint/freeze authority, holder count + top-10 concentration, and
top pool reserves. Fields an endpoint does not return are reported as
**UNKNOWN** — never invented. Built during the hackathon window
(11 Dec 2026, after 1 Dec); not an existing project.

Data by CoinGecko API (https://www.coingecko.com/en/api).
Not financial advice.

## Screenshots
![Demo memo with onchain risk flags](docs/screenshot-memo.png)
![Live Solana memo](docs/screenshot-solana-live.png)
![Comparables table](docs/screenshot-compare.png)

## Run
No key, 30 seconds (judge path):
```bash
python3 agent.py --demo                       # offline fixture, labelled DEMO
python3 agent.py --demo --compare BONK        # offline comparables table
python3 -m unittest discover -s tests         # 90 tests, offline
./demo.sh                                     # same three, one command
```
With a CoinGecko key (Analyst claim via the Superteam listing):
```bash
export COINGECKO_API_KEY=...        # Analyst/Demo/Pro key; env var only —
export COINGECKO_API_PLAN=analyst   # agent.py does not read .env; never commit a key
python3 agent.py solana
python3 agent.py BONK --compare JUP --out compare.md
python3 agent.py <SolanaMintAddress> --json   # + Token Info / pools / holders
python3 agent.py --wallet <SolanaAddress>     # onchain wallet balances (Analyst)
python3 agent.py --screen BONK JUP WIF        # batch-screen ≤20, ranked by score
python3 agent.py --screen BONK JUP WIF --min-score 50 --csv --out screen.csv
python3 agent.py --check                      # offline config doctor (no key shown)
python3 agent.py --demo                       # offline, clearly labelled DEMO
```
Stdlib only (Python 3.10+), no install step, no wallet signing, no funds.

## How CoinGecko API is used
CoinGecko data is the product: every number in the memo comes from a
CoinGecko response or is labelled UNKNOWN/DEMO.
- `GET /coins/{id}` — price, market cap, FDV, volume, supply, ATH, tickers, categories.
- `GET /coins/{id}/market_chart?vs_currency=usd&days=30` — 30d price history (change/low/high).
- `GET /coins/solana/contract/{address}` — resolve a Solana mint to a coin.
- `GET /onchain/networks/solana/tokens/{address}/info` — GT score,
  mint/freeze authority, holder count + top-10 distribution.
- `GET /onchain/networks/solana/tokens/{address}/pools` — top pool
  reserves + 24h pool volume (exit-liquidity signal).
- `GET /onchain/networks/solana/tokens/{address}/top_holders` (Analyst+).
- `GET /onchain/wallets/{address}/balances?networks=solana` (Analyst+).
Auth: `x-cg-pro-api-key` on `pro-api.coingecko.com` for pro/analyst plans,
`x-cg-demo-api-key` on `api.coingecko.com` otherwise. Unauthenticated
onchain calls return HTTP 401 (verified 11 Dec 2026) and degrade to
UNKNOWN with the reason printed — the agent fails honestly, not silently.
Attribution ("Data by CoinGecko API" + link) is printed in every
memo, JSON payload, comparables table, and screen output.
Worked outputs are in `examples/` (demo, compare, live SOL, live USDC mint,
live screen table + CSV). `--check` verifies plan/key/host wiring offline
before the Analyst key arrives — it prints only booleans, never the key.

## How Solana is used
Solana is the analysis target, not decoration: mint-address input resolves
through the Solana contract endpoint, then Token Info + pool + holder
endpoints on network `solana` drive the security flags (live mint/freeze
authority, top-10 concentration >30/50%, top-5 pool reserves
<$100k/$10k, GT score <30). `--wallet` reads Solana wallet balances via
the onchain wallet endpoint. No transaction is signed or sent.

## Risk rules (auditable, in `analyse()`)
Thin volume/mcap, FDV≫mcap dilution, low circulating share, >90% below
ATH, missing homepage/GitHub, no tickers, plus the Solana onchain flags
above. Score is a triage aid, not advice. Malformed API payloads
(string numbers, null markets, `javascript:` homepages) degrade to
UNKNOWN instead of crashing — covered by `tests/test_robustness.py`.

## Security
`COINGECKO_BASE_URL` overrides are accepted only for
`https://api.coingecko.com/api/v3` / `https://pro-api.coingecko.com/api/v3`,
cross-host redirects are refused (the API key never leaves CoinGecko),
mint/wallet (base58 32–44) and coin-id (`[a-z0-9-]`, ≤100 chars) inputs are
validated and URL-quoted, responses are size-capped with a 30s total
deadline (slow-drip safe), hostile JSON (NaN/Infinity, huge ints, deep
nesting) degrades to UNKNOWN, upstream error text is sanitised and the
API key is redacted from it, and `.gitignore` blocks `.env`. A frozen
golden/eval set (`tests/test_eval_golden.py`) pins exact scores/flags for
healthy, empty, garbage and hostile-payload cases.

## Demo video (≤3 min) shot list
1. `agent.py solana` — live memo, point at source + attribution. (30s)
2. `agent.py <mint>` — onchain section: authority/holders/pools. (60s)
3. `agent.py BONK --compare JUP` — comparables table. (30s)
4. `--demo` offline + UNKNOWNs: what it refuses to invent. (30s)
5. Tests green (90/90). (15s)

## Status / honesty
Built and tested locally 11 Dec 2026 (90/90 tests; live SOL + USDC-mint
memos in `examples/`, regenerated 11 Dec). Without an Analyst key the
onchain endpoints return HTTP 401 and degrade to UNKNOWN (shown honestly
in `examples/memo-usdc-mint-live.md`); with the key they populate.
