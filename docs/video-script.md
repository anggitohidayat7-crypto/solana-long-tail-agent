# Demo video script (≤3 min, record after Analyst key is active)

Rule: never show the API key on screen. Export it before recording;
clear terminal history/scrollback first. Record 1080p, terminal font ≥16.

| Time | On screen | Say |
|---|---|---|
| 0:00–0:20 | README title + screenshots | "Solana Token Due-Diligence Agent. Give it a ticker or a Solana mint; every number comes from CoinGecko, or it says UNKNOWN." |
| 0:20–0:50 | `python3 agent.py solana` | "Live memo: price, market cap, FDV, volume, supply, ATH drawdown — with source and CoinGecko attribution printed." |
| 0:50–1:50 | `python3 agent.py EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` | "Mint input resolves on Solana, then Token Info, pools and holders: GT score, mint/freeze authority, top-10 concentration, pool reserves. These drive the security flags." |
| 1:50–2:20 | `python3 agent.py BONK --compare JUP`, lalu `python3 agent.py --screen BONK JUP WIF` | "Comparables table, and a ranked batch screen of up to twenty long-tail tokens — failures stay UNKNOWN, never scored on invented data." |
| 2:20–2:45 | `python3 agent.py --demo` | "Offline fixture, clearly labelled DEMO. Thin liquidity, live mint authority, concentrated holders — each flag shows its rule and deduction. What the API does not return stays UNKNOWN; nothing is invented." |
| 2:45–3:00 | `python3 -m unittest discover -s tests` → 90 OK | "Stdlib-only Python, 90 offline tests, API key locked to CoinGecko hosts. Not financial advice." |

Fallback if the key has not arrived: record the same flow; the onchain
section will honestly show HTTP 401 → UNKNOWN. Say so on camera instead
of hiding it, and re-record the mint segment once the key is active if
time allows before the 15 Dec 2026 23:59 UTC submit deadline.
