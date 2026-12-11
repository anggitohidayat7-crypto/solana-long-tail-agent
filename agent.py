#!/usr/bin/env python3
"""Solana token due-diligence memo agent powered by CoinGecko data.

Stdlib only. Every number in the memo comes from a CoinGecko response
(or is explicitly labelled UNKNOWN / DEMO). No invented holder or
security data: fields CoinGecko does not return stay UNKNOWN.
Not financial advice.
"""
import argparse, csv, io, json, os, re, sys, time, urllib.parse, urllib.request, urllib.error
from datetime import datetime, timezone

# M1: the API key may only ever be sent to these hosts, over HTTPS.
ALLOWED_HOSTS = frozenset({"api.coingecko.com", "pro-api.coingecko.com"})
_API_KEY_HEADERS = frozenset({"x-cg-demo-api-key", "x-cg-pro-api-key"})
# M2: Solana addresses are base58 (no 0, O, I, l), 32-44 chars;
# CoinGecko coin ids are lowercase alphanumerics and hyphens.
_BASE58_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{32,44}")
_COIN_ID_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
MAX_RESPONSE_BYTES = 5_000_000  # cap untrusted API payloads (audit Low-3)
FETCH_TIMEOUT_SECONDS = 30  # total deadline, incl. slow-drip bodies
ATTRIBUTION = "Data by CoinGecko API (https://www.coingecko.com/en/api)"

KNOWN = {"sol": "solana", "solana": "solana", "usdc": "usd-coin",
         "usdt": "tether", "bonk": "bonk", "jup": "jupiter-exchange-solana",
         "jupiter": "jupiter-exchange-solana", "ray": "raydium",
         "pyth": "pyth-network", "wif": "dogwifcoin"}

def _validate_base_url(raw):
    """Return a normalised base URL, or fail closed (M1).

    Only https://{api,pro-api}.coingecko.com/api/v3 is accepted: no
    userinfo (credential-in-URL), no non-443 port, no query/fragment,
    no other path. The rejected value is never echoed back, since it
    could itself contain credentials.
    """
    try:
        parts = urllib.parse.urlsplit(raw.strip())
        port = parts.port  # raises ValueError on a malformed port
    except ValueError:
        parts, port = None, None
    if (parts is None or parts.scheme != "https"
            or parts.hostname not in ALLOWED_HOSTS
            or parts.username or parts.password
            or port not in (None, 443)
            or parts.path.rstrip("/") != "/api/v3"
            or parts.query or parts.fragment):
        raise SystemExit(
            "Refusing COINGECKO_BASE_URL: only "
            "https://api.coingecko.com/api/v3 or "
            "https://pro-api.coingecko.com/api/v3 is allowed "
            "(the API key must never go to another host).")
    return f"https://{parts.hostname}/api/v3"

def _plan():
    """Normalised COINGECKO_API_PLAN, the single source of truth.

    config_check() used to strip whitespace while base_url()/fetch()
    did not, so COINGECKO_API_PLAN=' analyst ' (a common copy-paste)
    made --check report READY with no warnings while real calls went
    to the public host with the demo header and 401'd. Every reader
    now goes through here."""
    return os.environ.get("COINGECKO_API_PLAN", "demo").strip().lower() \
        or "demo"

def base_url():
    override = os.environ.get("COINGECKO_BASE_URL")
    if override:
        return _validate_base_url(override)
    if _plan() in ("pro", "analyst") and _api_key():
        return "https://pro-api.coingecko.com/api/v3"
    return "https://api.coingecko.com/api/v3"

class _SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """M1: urllib copies request headers (incl. the API key) onto
    redirects, even cross-host. Refuse any redirect that is not
    https on the exact same host/port, and strip the API-key header
    even on an allowed same-host redirect (defence in depth)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        try:
            old_port, new_port = old.port or 443, new.port or 443
        except ValueError:
            old_port = new_port = None
        if (new.scheme != "https" or new.hostname != old.hostname
                or new.hostname not in ALLOWED_HOSTS
                or new_port != old_port or new.username or new.password):
            raise urllib.error.URLError(
                "refusing redirect to a different host/scheme "
                "(API key would leak)")
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            for store in (new_req.headers, new_req.unredirected_hdrs):
                for name in [n for n in store
                             if n.lower() in _API_KEY_HEADERS]:
                    del store[name]
        return new_req

def _api_key():
    """Validated API key from env, or '' — fail closed, never echo it.

    A key pasted with whitespace/CRLF must not reach a request header
    (header injection / confusing upstream 401s)."""
    key = os.environ.get("COINGECKO_API_KEY", "").strip()
    if key and (len(key) > 512 or any(not c.isprintable() or c.isspace()
                                      for c in key)):
        raise SystemExit("Refusing COINGECKO_API_KEY: it contains "
                         "whitespace/control characters (check for a "
                         "bad copy-paste); value not shown.")
    return key

def _redact(text):
    """Strip the API key out of untrusted text before printing it.

    An upstream error body can echo the key it received; printing it
    would leak the secret into terminal logs / memo UNKNOWN lines."""
    key = os.environ.get("COINGECKO_API_KEY", "").strip()
    return text.replace(key, "[redacted]") if key else text

def _read_capped(resp, deadline, clock=time.monotonic):
    """Read <= MAX_RESPONSE_BYTES before a total deadline.

    A single read() with a socket timeout bounds each recv, not the
    whole body: a slow-drip upstream could hold the agent forever
    under the size cap. Chunk + monotonic deadline bounds both."""
    chunks, total = [], 0
    while total <= MAX_RESPONSE_BYTES:
        if clock() > deadline:
            raise SystemExit("CoinGecko response timed out "
                             f"(>{FETCH_TIMEOUT_SECONDS}s total); "
                             "treating it as unavailable.")
        chunk = resp.read(min(65536, MAX_RESPONSE_BYTES + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)

def _reject_json_constant(name):
    raise ValueError(f"invalid JSON constant {name}")

def fetch(path):
    # Internal callers build `path` from validated, quoted segments;
    # still refuse anything that could smuggle a scheme/host/controls.
    if (not path.startswith("/") or path.startswith("//")
            or any(c in path for c in "\\ \t\r\n")):
        raise SystemExit(f"Refusing unsafe CoinGecko path: {path!r}")
    url = base_url() + path  # base_url() enforces the M1 allowlist
    req = urllib.request.Request(url,
                                 headers={"Accept": "application/json",
                                          "User-Agent": "solana-dd-agent/1.0"})
    key = _api_key()
    if key:
        req.add_header("x-cg-pro-api-key" if _plan() in ("pro", "analyst")
                       else "x-cg-demo-api-key", key)
    opener = urllib.request.build_opener(_SameHostRedirectHandler())
    deadline = time.monotonic() + FETCH_TIMEOUT_SECONDS
    try:
        with opener.open(req, timeout=FETCH_TIMEOUT_SECONDS) as r:
            raw = _read_capped(r, deadline)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise SystemExit(
                    f"CoinGecko response for {path} exceeds "
                    f"{MAX_RESPONSE_BYTES} bytes; refusing to parse it.")
            try:
                # parse_constant: reject NaN/Infinity (not valid JSON;
                # they would poison scores and --json output).
                return json.loads(raw.decode(),
                                  parse_constant=_reject_json_constant)
            except (UnicodeDecodeError, ValueError, RecursionError):
                # ValueError covers JSONDecodeError + the int-digit
                # limit; RecursionError covers deeply nested bodies.
                # A 200 with an HTML error page / truncated body must
                # degrade like any other upstream failure (clean
                # SystemExit -> UNKNOWN via fetch_optional), never a
                # raw traceback that kills the whole memo.
                raise SystemExit(
                    f"CoinGecko returned a non-JSON response for {path}; "
                    "treating it as unavailable. Try again or use --demo.")
    except urllib.error.HTTPError as e:
        # Bounded read (error bodies are untrusted too) + strip
        # control chars so a hostile body cannot inject terminal
        # escapes / fake log lines via the printed message.
        body = e.read(4096).decode(errors="replace")[:300]
        body = "".join(c if c.isprintable() else " " for c in body)
        raise SystemExit(f"CoinGecko HTTP {e.code} for {path}: "
                         f"{_redact(body)}\n"
                         "Tip: set COINGECKO_API_KEY (Analyst claim) or use --demo.")
    except urllib.error.URLError as e:
        raise SystemExit(f"Network error for {path}: "
                         f"{_redact(str(e.reason))}. Try --demo offline.")

def fetch_optional(path):
    """fetch() that degrades to (None, reason) instead of aborting.

    Used for enrichment endpoints (onchain token info / pools / holders):
    a plan-gated or missing endpoint must become an honest UNKNOWN in
    the memo, never a crash and never invented data.
    """
    try:
        return fetch(path), None
    except SystemExit as e:
        msg = str(e).splitlines()[0]
        m = re.search(r"HTTP (\d+)", msg)
        if m:
            return None, (f"CoinGecko HTTP {m.group(1)} — API key/plan "
                          "required for this endpoint")
        return None, msg[:160]

def _as_float(value):
    """Best-effort finite float from untrusted API JSON, else None.

    CoinGecko onchain fields arrive as strings; market fields as
    numbers. Booleans, NaN/Infinity and non-numeric strings are
    rejected so analyse() can never crash or score on garbage.
    """
    if isinstance(value, bool) or value is None:
        return None
    try:
        out = float(value)
    except (TypeError, ValueError, OverflowError):
        # OverflowError: a huge JSON int (10**400) is valid JSON but
        # not a float — UNKNOWN, never a crash.
        return None
    return out if out == out and out not in (float("inf"), float("-inf")) else None

def _clean_text(value, limit=120):
    """Strip control/markdown-link characters from API-supplied text
    before it lands in a memo that may be rendered as markdown."""
    if not isinstance(value, str):
        return None
    cleaned = "".join(c for c in value if c.isprintable())
    # Neutralise markdown-link, table-cell and raw-HTML metachars:
    # memo/compare output may be rendered as markdown/HTML.
    for bad, good in (("[", "("), ("]", ")"), ("`", "'"),
                      ("|", "/"), ("<", "("), (">", ")")):
        cleaned = cleaned.replace(bad, good)
    for scheme in ("javascript:", "data:", "vbscript:"):
        cleaned = re.sub(re.escape(scheme), "", cleaned, flags=re.I)
    cleaned = " ".join(cleaned.split())[:limit].strip()
    return cleaned or None

def _clean_url(value):
    """Only clean https URLs survive; anything else -> None.

    Rejects whitespace/control chars and markdown/HTML metachars
    anywhere in the string (a homepage like
    'https://x.example/\\n# injected [a](https://evil)' previously
    passed urlsplit and landed raw in the memo), plus userinfo
    (credential-in-URL) and malformed ports.
    """
    if not isinstance(value, str):
        return None
    url = value.strip()
    if (not url or len(url) > 300
            or any(not c.isprintable() or c.isspace()
                   or c in '<>[]{}|\\"`\'' for c in url)):
        return None
    try:
        parts = urllib.parse.urlsplit(url)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        return None
    if (parts.scheme != "https" or not parts.hostname
            or parts.username or parts.password):
        return None
    return url

def _as_nonneg(value):
    """Finite float >= 0 from untrusted JSON, else None.

    Negative market cap/volume/supply previously bypassed every
    liquidity flag (vol/mcap of two negatives looks healthy).
    """
    out = _as_float(value)
    return out if out is not None and out >= 0 else None

def _as_pct(value):
    """Finite float in [0, 100] (holder share, GT score), else None."""
    out = _as_float(value)
    return out if out is not None and 0 <= out <= 100 else None

def _rank(value):
    """Positive plausible market-cap rank, else None (-> UNKNOWN)."""
    out = _as_float(value)
    return int(out) if out is not None and 1 <= out <= 10_000_000 else None

def _ratio(a, b):
    """Finite a/b, else None (1e308/1e-308 is inf, not a signal)."""
    if a is None or not b:
        return None
    out = a / b
    return out if out == out and out not in (float("inf"),
                                              float("-inf")) else None

def is_solana_address(value):
    """True only for a base58 string of 32-44 chars (M2)."""
    return isinstance(value, str) and _BASE58_RE.fullmatch(value) is not None

def validate_solana_address(value, what="address"):
    if not is_solana_address(value):
        raise SystemExit(
            f"Invalid Solana {what}: expected a base58 address "
            f"(32-44 chars, no 0/O/I/l), got {str(value)[:64]!r}")
    return value

def validate_coin_id(cid):
    # Length cap too: an unbounded id becomes an unbounded URL.
    if (not isinstance(cid, str) or len(cid) > 100
            or _COIN_ID_RE.fullmatch(cid) is None):
        raise SystemExit(
            f"Invalid CoinGecko coin id: expected [a-z0-9-] only, "
            f"max 100 chars, got {str(cid)[:64]!r}")
    return cid

def resolve(query):
    q = query.strip()
    if is_solana_address(q):  # Solana mint address
        data = fetch("/coins/solana/contract/"
                     + urllib.parse.quote(q, safe=""))
        cid = data.get("id") if isinstance(data, dict) else None
        if not isinstance(cid, str) or not cid:
            raise SystemExit(
                "CoinGecko contract lookup returned no coin id for that "
                "mint (unknown mint or plan-gated). Verify the mint "
                "address, or pass a ticker/CoinGecko id instead.")
        return validate_coin_id(cid), data
    if len(q) >= 32 and " " not in q and "-" not in q:
        # Long spaceless token that is not valid base58: it was meant
        # as a mint address (or is an injection attempt) — refuse it
        # instead of interpolating it into a URL path (M2).
        validate_solana_address(q, "mint address")
    cid = KNOWN.get(q.lower(), q.lower().replace(" ", "-"))
    return validate_coin_id(cid), None

def get_coin(cid, prefetched=None):
    if prefetched and prefetched.get("market_data"):
        return prefetched
    validate_coin_id(cid)
    return fetch(f"/coins/{urllib.parse.quote(cid, safe='')}"
                 "?localization=false&tickers=true"
                 "&market_data=true&community_data=true&developer_data=true&sparkline=false")

def num(d, *keys):
    cur = d
    for k in keys:
        if not isinstance(cur, dict) or cur.get(k) is None:
            return None
        cur = cur[k]
    return cur

def _attrs(payload):
    """data.attributes dict from a CoinGecko onchain payload, else {}."""
    if not isinstance(payload, dict):
        return {}
    data = payload.get("data")
    if isinstance(data, dict) and isinstance(data.get("attributes"), dict):
        return data["attributes"]
    return {}

def _authority(value):
    if is_solana_address(value):
        return value
    if isinstance(value, str) and value.strip():
        return "present (invalid format, value not shown)"
    return None

def solana_onchain(mint):
    """Solana onchain enrichment for a mint address (CoinGecko API).

    Token Info (GT score, mint/freeze authority, holders) and top
    pools are on all plans; top holders needs Analyst+. Every field
    that an endpoint does not return stays None -> UNKNOWN in the
    memo. Endpoint failures degrade to UNKNOWN with the reason kept.
    """
    validate_solana_address(mint, "mint address")
    q = urllib.parse.quote(mint, safe="")
    info, info_err = fetch_optional(f"/onchain/networks/solana/tokens/{q}/info")
    pools, pools_err = fetch_optional(
        f"/onchain/networks/solana/tokens/{q}/pools?page=1")
    holders, holders_err = (None, "Analyst API key required")
    if _api_key():  # whitespace-only key = no key, not a doomed call
        holders, holders_err = fetch_optional(
            f"/onchain/networks/solana/tokens/{q}/top_holders")
    ia = _attrs(info)
    holder_block = ia.get("holders") if isinstance(ia.get("holders"), dict) else {}
    dist = holder_block.get("distribution_percentage")
    dist = dist if isinstance(dist, dict) else {}
    pool_rows = []
    if isinstance(pools, dict) and isinstance(pools.get("data"), list):
        for row in pools["data"][:5]:
            at = row.get("attributes") if isinstance(row, dict) else None
            if not isinstance(at, dict):
                continue
            vol24 = at.get("volume_usd")
            pool_rows.append({
                "name": _clean_text(at.get("name"), 60),
                "reserve_usd": _as_nonneg(at.get("reserve_in_usd")),
                "volume_24h_usd": _as_nonneg(
                    vol24.get("h24") if isinstance(vol24, dict) else None),
            })
    reserves = [p["reserve_usd"] for p in pool_rows
                if p["reserve_usd"] is not None]
    top_holders = None
    if isinstance(holders, dict):
        raw = holders.get("data")
        if isinstance(raw, list):
            top_holders = len(raw)
    return {
        "mint": mint,
        "gt_score": _as_pct(ia.get("gt_score")),
        # Authority: alamat base58 sah ditampilkan; string bebas lain
        # dari API tetap dihitung "present" (flag risiko tidak hilang)
        # tapi nilainya tidak mentah masuk JSON/memo.
        "mint_authority": _authority(ia.get("mint_authority")),
        "freeze_authority": _authority(ia.get("freeze_authority")),
        "holder_count": _as_nonneg(holder_block.get("count")),
        "top10_holder_pct": _as_pct(dist.get("top_10")),
        "top_holders_returned": top_holders,
        "top_pools": pool_rows,
        "pool_reserve_usd_top5": sum(reserves) if reserves else None,
        "errors": {k: _clean_text(_redact(str(v)), 200) or "unavailable"
                   for k, v in
                   (("token_info", info_err), ("pools", pools_err),
                    ("top_holders", holders_err)) if v},
    }

def summarise_history(payload):
    """30d price-history summary from /coins/{id}/market_chart, or None.

    Untrusted shape: {"prices": [[ts_ms, price], ...]}. Non-finite,
    negative or malformed points are dropped; fewer than 2 usable
    points -> None (UNKNOWN), never an invented trend.
    """
    prices = payload.get("prices") if isinstance(payload, dict) else None
    if not isinstance(prices, list):
        return None
    pts = []
    for row in prices[:5000]:  # cap work on hostile payloads
        if isinstance(row, (list, tuple)) and len(row) >= 2:
            v = _as_nonneg(row[1])
            if v:
                pts.append(v)
    if len(pts) < 2:
        return None
    change = _ratio(pts[-1] - pts[0], pts[0])
    return {"points": len(pts), "first_usd": pts[0], "last_usd": pts[-1],
            "low_usd": min(pts), "high_usd": max(pts),
            "change_30d_pct": change * 100 if change is not None else None}

def price_history(cid):
    """CoinGecko market_chart (30d). Failure -> (None, reason)."""
    validate_coin_id(cid)
    data, err = fetch_optional(
        f"/coins/{urllib.parse.quote(cid, safe='')}"
        "/market_chart?vs_currency=usd&days=30")
    if err:
        return None, err
    summary = summarise_history(data)
    return summary, None if summary else "no usable price points returned"

def analyse(coin, demo=False, onchain=None, history=None, history_err=None):
    if not isinstance(coin, dict):
        coin = {}
    md = coin.get("market_data") if isinstance(coin.get("market_data"), dict) else {}
    price = _as_nonneg(num(md, "current_price", "usd"))
    mcap = _as_nonneg(num(md, "market_cap", "usd"))
    fdv = _as_nonneg(num(md, "fully_diluted_valuation", "usd"))
    vol = _as_nonneg(num(md, "total_volume", "usd"))
    ath_chg = _as_float(num(md, "ath_change_percentage", "usd"))
    circ = _as_nonneg(md.get("circulating_supply"))
    total = _as_nonneg(md.get("total_supply"))
    tickers = [t for t in (coin.get("tickers") or []) if isinstance(t, dict)] \
        if isinstance(coin.get("tickers"), list) else []
    flags, score = [], 100
    def flag(points, text):
        nonlocal score
        score -= points; flags.append(f"-{points}: {text}")
    vol_ratio = _ratio(vol, mcap)
    if vol_ratio is not None:
        if vol_ratio < 0.01:
            flag(25, f"Very thin trading: 24h volume/market cap = {vol_ratio:.2%}")
        elif vol_ratio < 0.05:
            flag(12, f"Low trading activity: volume/market cap = {vol_ratio:.2%}")
    elif not (mcap and vol):
        flag(15, "Market cap or volume missing from CoinGecko response (UNKNOWN liquidity)")
    fdv_ratio = _ratio(fdv, mcap)
    if mcap and fdv and (fdv_ratio is None or fdv_ratio > 3):
        shown = f"{fdv_ratio:.1f}x" if fdv_ratio and fdv_ratio <= 1000 \
            else ">1000x"
        flag(15, f"FDV/market cap = {shown} — large future unlock/dilution overhang")
    circ_ratio = _ratio(circ, total)
    if circ_ratio is not None and circ and circ_ratio < 0.3:
        flag(10, f"Only {circ_ratio:.0%} of total supply circulating")
    if ath_chg is not None and ath_chg < -90:
        flag(10, f"Price {ath_chg:.1f}% below all-time high")
    links = coin.get("links") if isinstance(coin.get("links"), dict) else {}
    homepages = links.get("homepage")
    homepage = _clean_url(homepages[0]) if isinstance(homepages, list) and homepages else None
    if not homepage:
        flag(8, "No (https) homepage listed on CoinGecko")
    repos = links.get("repos_url") if isinstance(links.get("repos_url"), dict) else {}
    if not repos.get("github"):
        flag(7, "No GitHub repo listed on CoinGecko")
    if not tickers:
        flag(10, "No exchange tickers returned — exit liquidity unverified")
    oc = onchain if isinstance(onchain, dict) else None
    if oc:
        if oc.get("mint_authority"):
            flag(15, "Mint authority still set (supply can be inflated): "
                     + (_clean_text(oc["mint_authority"], 60)
                        or "present (value not printable)"))
        if oc.get("freeze_authority"):
            flag(10, "Freeze authority still set (balances can be frozen): "
                     + (_clean_text(oc["freeze_authority"], 60)
                        or "present (value not printable)"))
        top10 = _as_pct(oc.get("top10_holder_pct"))
        if top10 is not None and top10 > 50:
            flag(15, f"Top-10 holders control {top10:.1f}% of supply")
        elif top10 is not None and top10 > 30:
            flag(8, f"Top-10 holders control {top10:.1f}% of supply")
        reserve = _as_nonneg(oc.get("pool_reserve_usd_top5"))
        if reserve is not None and reserve < 10_000:
            flag(15, f"Top-5 Solana pool reserves only ${reserve:,.0f} "
                     "(exit liquidity is thin)")
        elif reserve is not None and reserve < 100_000:
            flag(8, f"Top-5 Solana pool reserves ${reserve:,.0f}")
        gt = _as_pct(oc.get("gt_score"))
        if gt is not None and gt < 30:
            flag(10, f"CoinGecko GT score {gt:.0f}/100 is low")
    score = max(0, score)
    verdict = ("LOWER RISK (still verify manually)" if score >= 75 else
               "MEDIUM RISK — dig deeper before any decision" if score >= 50 else
               "HIGH RISK — multiple red flags")
    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source": "DEMO FIXTURE (not live)" if demo else f"CoinGecko {base_url()}",
        "id": _clean_text(coin.get("id"), 80),
        "name": _clean_text(coin.get("name"), 80) or "UNKNOWN",
        "symbol": (_clean_text(coin.get("symbol"), 20) or "").upper(),
        "market_cap_rank": _rank(coin.get("market_cap_rank")),
        "price_usd": price, "market_cap_usd": mcap, "fdv_usd": fdv,
        "volume_24h_usd": vol,
        "volume_to_mcap": vol_ratio,
        "change_24h_pct": _as_float(md.get("price_change_percentage_24h")),
        "change_7d_pct": _as_float(md.get("price_change_percentage_7d")),
        "ath_change_pct": ath_chg,
        "circulating_supply": circ, "total_supply": total,
        "categories": [c for c in (_clean_text(x, 60) for x in
                       (coin.get("categories")[:8]
                        if isinstance(coin.get("categories"), list)
                        else [])) if c],
        "price_history_30d": history if isinstance(history, dict) else None,
        "price_history_error": _clean_text(_redact(str(history_err)), 200)
            if history_err else None,
        "ticker_count": len(tickers),
        "solana_onchain": oc,
        "holder_concentration": (
            f"top-10 = {oc['top10_holder_pct']:.1f}% "
            f"(holders: {fmt(oc.get('holder_count'))})"
            if oc and _as_pct(oc.get("top10_holder_pct")) is not None
            else "UNKNOWN — pass a Solana mint address (Token Info) "
                 "or verify on a Solana explorer"),
        "mint_authority": (
            _clean_text(oc.get("mint_authority"), 60) or
            "none returned by Token Info (renounced or not applicable)"
            if oc and "token_info" not in (oc.get("errors") or {})
            else "UNKNOWN — pass a Solana mint address or verify on-chain"),
        "risk_score_100": score, "verdict": verdict, "flags": flags or ["No flags triggered by the rules above."],
        "homepage": homepage,
        "attribution": ATTRIBUTION,
        "disclaimer": "Data summary only, not financial advice. Verify contract, holders and liquidity on-chain.",
    }

def fmt(v, money=False, pct=False):
    v = _as_float(v)
    if v is None: return "UNKNOWN"
    if pct: return f"{v:.2f}%"
    if money:
        if abs(v) >= 1000: return f"${v:,.0f}"
        if v == 0 or abs(v) >= 1: return f"${v:,.2f}"
        if abs(v) >= 0.01:  # keep >=2 decimals, up to 4 (0.0123)
            text = f"${v:.4f}".rstrip("0")
            return text + "0" if text.endswith(".") or len(text.rsplit(".",1)[1]) < 2 else text
        # Long-tail prices are routinely sub-cent: $0.00001234 must not
        # render as $0.00 (that reads as worthless, not tiny).
        text = f"${v:.10f}".rstrip("0").rstrip(".")
        return text if text not in ("$0", "$-0") else f"${v:.4g}"
    return f"{v:,.0f}"

def memo(a):
    lines = [f"# Due-diligence memo: {a['name']} ({a['symbol']})", "",
             f"- Generated (UTC): {a['generated_utc']}", f"- Source: {a['source']}",
             f"- CoinGecko id: `{a['id'] or 'UNKNOWN'}` · Rank: {a['market_cap_rank'] or 'UNKNOWN'}",
             f"- Homepage: {a['homepage'] or 'UNKNOWN'}", "",
             "## Market (CoinGecko)", f"- Price: {fmt(a['price_usd'], money=True)}",
             f"- Market cap: {fmt(a['market_cap_usd'], money=True)} · FDV: {fmt(a['fdv_usd'], money=True)}",
             f"- 24h volume: {fmt(a['volume_24h_usd'], money=True)} "
             f"(volume/mcap: {fmt(a['volume_to_mcap']*100, pct=True) if a['volume_to_mcap'] is not None else 'UNKNOWN'})",
             f"- Change 24h / 7d: {fmt(a['change_24h_pct'], pct=True)} / {fmt(a['change_7d_pct'], pct=True)}",
             f"- Vs ATH: {fmt(a['ath_change_pct'], pct=True)}",
             f"- Supply circulating/total: {fmt(a['circulating_supply'])} / {fmt(a['total_supply'])}",
             f"- Categories: {', '.join(a.get('categories') or []) or 'UNKNOWN'}",
             f"- Exchange tickers returned: {a['ticker_count']}", ""]
    hist = a.get("price_history_30d")
    if hist:
        lines += ["## Price history 30d (CoinGecko market_chart)",
                  f"- {hist['points']} points · change: "
                  f"{fmt(hist.get('change_30d_pct'), pct=True)} · "
                  f"low {fmt(hist.get('low_usd'), money=True)} · "
                  f"high {fmt(hist.get('high_usd'), money=True)}", ""]
    elif a.get("price_history_error"):
        lines += ["## Price history 30d (CoinGecko market_chart)",
                  f"- UNKNOWN: {a['price_history_error']}", ""]
    oc = a.get("solana_onchain")
    if oc:
        lines += ["## Solana onchain (CoinGecko Token Info / pools)",
                  f"- Mint: `{oc.get('mint')}`",
                  f"- GT score: {fmt(oc.get('gt_score'))}/100",
                  f"- Holder count: {fmt(oc.get('holder_count'))} · "
                  f"top-10 share: {fmt(oc.get('top10_holder_pct'), pct=True)}",
                  f"- Mint authority: {a['mint_authority']}",
                  f"- Freeze authority: "
                  f"{_clean_text(oc.get('freeze_authority'), 60) or 'UNKNOWN/none returned'}",
                  f"- Top-5 pool reserves: "
                  f"{fmt(oc.get('pool_reserve_usd_top5'), money=True)}"]
        for p in oc.get("top_pools") or []:
            lines.append(f"  - Pool {_clean_text(p.get('name'), 60) or 'UNKNOWN'}: reserve "
                         f"{fmt(p.get('reserve_usd'), money=True)}, 24h vol "
                         f"{fmt(p.get('volume_24h_usd'), money=True)}")
        for k, v in (oc.get("errors") or {}).items():
            # Error text can carry an upstream body: clean it like any
            # other API text before it lands in rendered markdown.
            lines.append(f"- UNKNOWN ({k}): "
                         f"{_clean_text(_redact(str(v)), 200) or 'unavailable'}")
        lines.append("")
    lines += ["## Unknowns (not invented)",
              f"- Holder concentration: {a['holder_concentration']}",
              f"- Mint authority: {a['mint_authority']}", "",
              f"## Risk score: {a['risk_score_100']}/100 — {a['verdict']}", ""]
    lines += [f"- {f}" for f in a["flags"]]
    lines += ["", f"_{a['disclaimer']}_", f"_{a.get('attribution', ATTRIBUTION)}_", ""]
    return "\n".join(lines)

def compare_memo(a, b):
    """Side-by-side comparables table from two analyse() results."""
    rows = [("Price", "price_usd", {"money": True}),
            ("Market cap", "market_cap_usd", {"money": True}),
            ("FDV", "fdv_usd", {"money": True}),
            ("24h volume", "volume_24h_usd", {"money": True}),
            ("Change 24h", "change_24h_pct", {"pct": True}),
            ("Vs ATH", "ath_change_pct", {"pct": True}),
            ("Tickers", "ticker_count", {}),
            ("Risk score /100", "risk_score_100", {})]
    lines = [f"# Comparables: {a['name']} ({a['symbol']}) vs "
             f"{b['name']} ({b['symbol']})", "",
             f"| Metric | {a['symbol']} | {b['symbol']} |",
             "|---|---|---|"]
    for label, key, kw in rows:
        lines.append(f"| {label} | {fmt(a.get(key), **kw)} | "
                     f"{fmt(b.get(key), **kw)} |")
    lines += ["", f"- {a['symbol']}: {a['verdict']} "
              f"({len(a['flags'])} flag lines)",
              f"- {b['symbol']}: {b['verdict']} "
              f"({len(b['flags'])} flag lines)",
              "", f"_{a['disclaimer']}_", f"_{ATTRIBUTION}_", ""]
    return "\n".join(lines)

DEMO = {"id": "demo-token", "name": "Demo Token", "symbol": "demo",
        "market_cap_rank": 999, "categories": ["Demo Fixture (not live)"],
        "links": {"homepage": ["https://example.invalid"], "repos_url": {"github": []}},
        "tickers": [{"market": {"name": "Raydium"}, "base": "DEMO"}],
        "market_data": {"current_price": {"usd": 0.0123}, "market_cap": {"usd": 1230000},
                        "fully_diluted_valuation": {"usd": 6150000},
                        "total_volume": {"usd": 9000}, "ath_change_percentage": {"usd": -94.2},
                        "price_change_percentage_24h": -3.4, "price_change_percentage_7d": 12.1,
                        "circulating_supply": 100_000_000, "total_supply": 500_000_000}}

DEMO_ONCHAIN = {"mint": "DEMO-MINT (fixture, not a real address)",
                "gt_score": 24.0, "mint_authority": "DemoMintAuthority111",
                "freeze_authority": None, "holder_count": 812.0,
                "top10_holder_pct": 63.5, "top_holders_returned": None,
                "top_pools": [{"name": "DEMO / SOL (fixture)",
                               "reserve_usd": 4200.0,
                               "volume_24h_usd": 900.0}],
                "pool_reserve_usd_top5": 4200.0,
                "errors": {"top_holders": "DEMO fixture"}}

# Distinct, healthier second fixture so `--demo --compare X` shows a
# real side-by-side offline instead of DEMO vs DEMO.
DEMO_COMPARE = {"id": "demo-healthy", "name": "Demo Healthy", "symbol": "dhlth",
        "market_cap_rank": 42, "categories": ["Demo Fixture (not live)"],
        "links": {"homepage": ["https://example.invalid"],
                  "repos_url": {"github": ["https://example.invalid/repo"]}},
        "tickers": [{"market": {"name": "Raydium"}, "base": "DHLTH"}],
        "market_data": {"current_price": {"usd": 2.50},
                        "market_cap": {"usd": 250_000_000},
                        "fully_diluted_valuation": {"usd": 300_000_000},
                        "total_volume": {"usd": 25_000_000},
                        "ath_change_percentage": {"usd": -18.0},
                        "price_change_percentage_24h": 1.2,
                        "price_change_percentage_7d": 4.5,
                        "circulating_supply": 100_000_000,
                        "total_supply": 120_000_000}}
DEMO_HISTORY = {"points": 31, "first_usd": 0.02, "last_usd": 0.0123,
                "low_usd": 0.011, "high_usd": 0.021, "change_30d_pct": -38.5}
DEMO_COMPARE_HISTORY = {"points": 31, "first_usd": 2.0, "last_usd": 2.50,
                        "low_usd": 1.9, "high_usd": 2.6,
                        "change_30d_pct": 25.0}

def analyse_query(query):
    cid, pre = resolve(query)
    onchain = solana_onchain(query.strip()) \
        if is_solana_address(query.strip()) else None
    history, history_err = price_history(cid)
    return analyse(get_coin(cid, pre), onchain=onchain,
                   history=history, history_err=history_err)

MAX_SCREEN_QUERIES = 20  # one screen = <=20 CoinGecko lookups (rate-limit friendly)

def screen_queries(queries, analyser=analyse_query, min_score=None):
    """Batch-screen long-tail candidates, ranked by risk score.

    One bad ticker/mint must not kill the whole screen (the single-query
    path aborts via SystemExit): it becomes an UNKNOWN row with the
    sanitised reason, never an invented score. Duplicates are dropped,
    input is capped, and rows sort score-desc then name for stable,
    diffable output."""
    if min_score is not None and not (isinstance(min_score, int)
                                      and not isinstance(min_score, bool)
                                      and 0 <= min_score <= 100):
        raise SystemExit("Refusing --min-score: expected an integer 0-100.")
    seen, unique = set(), []
    for q in queries:
        key = str(q).strip()
        # Tickers/ids are case-insensitive (BONK == bonk, one lookup);
        # Solana addresses are case-sensitive base58, never folded.
        dedupe = key if is_solana_address(key) else key.lower()
        if key and dedupe not in seen:
            seen.add(dedupe); unique.append(key)
    if not unique:
        raise SystemExit("Refusing --screen: give at least one ticker/id/mint.")
    if len(unique) > MAX_SCREEN_QUERIES:
        raise SystemExit(
            f"Refusing --screen with {len(unique)} queries: max "
            f"{MAX_SCREEN_QUERIES} per run (CoinGecko rate limits).")
    rows = []
    for q in unique:
        try:
            a = analyser(q)
            rows.append({"query": q, "ok": True, "name": a["name"],
                         "symbol": a["symbol"], "id": a["id"],
                         "risk_score_100": a["risk_score_100"],
                         "verdict": a["verdict"],
                         "market_cap_usd": a["market_cap_usd"],
                         "volume_to_mcap": a["volume_to_mcap"],
                         "flag_count": len(a["flags"]),
                         "top_flag": a["flags"][0] if a["flags"] else None})
        except SystemExit as e:
            rows.append({"query": q, "ok": False,
                         "error": _clean_text(_redact(str(e)), 200)
                         or "unavailable"})
    succeeded = sum(1 for r in rows if r["ok"])  # before min-score filter
    rows.sort(key=lambda r: (not r["ok"],
                             -(r["risk_score_100"] if r["ok"] else 0),
                             (r.get("name") or r["query"]).lower()))
    filtered_out = 0
    if min_score is not None:
        # Shortlist view: scored rows below the bar drop out (counted,
        # never silently); UNKNOWN rows stay visible so a failed lookup
        # is not mistaken for a rejected token.
        kept = [r for r in rows
                if not r["ok"] or r["risk_score_100"] >= min_score]
        filtered_out = len(rows) - len(kept); rows = kept
    return {"generated_utc": datetime.now(timezone.utc).isoformat(),
            "source": f"CoinGecko {base_url()}",
            "screened": len(rows) + filtered_out,
            "succeeded": succeeded,
            "min_score": min_score, "filtered_out": filtered_out,
            "results": rows, "attribution": ATTRIBUTION,
            "disclaimer": "Data summary only, not financial advice. "
                          "UNKNOWN rows were not scored."}

def screen_memo(result):
    lines = ["# Long-tail screen (ranked by risk score)", "",
             f"- Generated (UTC): {result['generated_utc']}",
             f"- Source: {result['source']} · "
             f"{result['succeeded']}/{result['screened']} scored"
             + (f" · min-score {result['min_score']}, "
                f"{result['filtered_out']} below bar hidden"
                if result.get("min_score") is not None else ""), "",
             "| # | Token | Score /100 | Market cap | Vol/mcap | Flags | Top flag / error |",
             "|---|---|---|---|---|---|---|"]
    for i, r in enumerate(result["results"], 1):
        if r["ok"]:
            vol = (fmt(r["volume_to_mcap"] * 100, pct=True)
                   if r["volume_to_mcap"] is not None else "UNKNOWN")
            lines.append(
                f"| {i} | {_clean_text(r['name'], 60)} "
                f"({_clean_text(r['symbol'], 20)}) | {r['risk_score_100']} "
                f"| {fmt(r['market_cap_usd'], money=True)} | {vol} "
                f"| {r['flag_count']} | "
                f"{_clean_text(r['top_flag'], 120) or 'none'} |")
        else:
            lines.append(
                f"| {i} | {_clean_text(r['query'], 64)} | UNKNOWN | "
                f"UNKNOWN | UNKNOWN | - | {r['error']} |")
    lines += ["", f"_{result['disclaimer']}_",
              f"_{result['attribution']}_", ""]
    return "\n".join(lines)

def _csv_cell(value):
    """One CSV cell, spreadsheet-formula safe.

    Token names/symbols/errors are API-supplied text: a cell starting
    with = + - @ (or tab/CR) would execute as a formula when the CSV
    is opened in a spreadsheet, so it is quote-prefixed."""
    text = "" if value is None else str(value)
    if re.match(r"-\d+: ", text):
        return text  # our own "-10: flag" format, not a formula
    # Spreadsheets ignore leading space/tab/BOM before a formula:
    # " =2+5" must be neutralised exactly like "=2+5".
    stripped = text.lstrip(" \t\r\n\ufeff")
    return "'" + text if stripped[:1] in ("=", "+", "-", "@") else text

def screen_csv(result):
    """Screen result as CSV (same rows/order as the memo table)."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["rank", "query", "name", "symbol", "id", "status",
                "risk_score_100", "verdict", "market_cap_usd",
                "volume_to_mcap", "flag_count", "top_flag_or_error",
                "attribution"])
    for i, r in enumerate(result["results"], 1):
        if r["ok"]:
            row = [i, r["query"], r["name"], r["symbol"], r["id"], "scored",
                   r["risk_score_100"], r["verdict"], r["market_cap_usd"],
                   r["volume_to_mcap"], r["flag_count"],
                   r["top_flag"] or "none", result["attribution"]]
        else:
            row = [i, r["query"], "", "", "", "UNKNOWN", "", "", "", "",
                   "", r["error"], result["attribution"]]
        w.writerow([_csv_cell(c) for c in row])
    return buf.getvalue()

def config_check():
    """Offline config doctor: is the env ready for the Analyst key?

    Reports only booleans/host/plan — never the key value — and makes
    no network call, so it is safe to run (and paste) before claiming
    a key or in a demo recording. Misconfigurations that would
    silently degrade to demo/401 become explicit warnings."""
    plan = _plan()
    key_present = bool(_api_key())  # raises (redacted) on a bad paste
    url = base_url()                # raises on a non-CoinGecko override
    warnings = []
    if plan not in ("demo", "pro", "analyst"):
        # Never echo the raw value: a key pasted into the wrong env
        # var (or newline/control injection) would leak into the
        # check output that README invites users to paste/share.
        warnings.append("COINGECKO_API_PLAN is set to an unrecognised "
                        "value (not shown); expected demo/pro/analyst. "
                        "The agent will treat it as demo.")
    if plan in ("pro", "analyst") and not key_present:
        warnings.append(f"Plan is {plan} but COINGECKO_API_KEY is unset: "
                        "calls go to the public host and onchain "
                        "endpoints return HTTP 401 (UNKNOWN).")
    if plan == "demo" and key_present:
        warnings.append("A key is set but plan is demo: it is sent as "
                        "x-cg-demo-api-key; set COINGECKO_API_PLAN="
                        "analyst for an Analyst claim key.")
    if os.environ.get("COINGECKO_BASE_URL") and "pro-api" in url \
            and plan == "demo":
        warnings.append("COINGECKO_BASE_URL points at pro-api while "
                        "plan is demo; check the header/plan pairing.")
    if plan in ("pro", "analyst") and key_present \
            and "pro-api" not in url:
        warnings.append("COINGECKO_BASE_URL points at the public host "
                        "while plan is " + plan + ": onchain calls "
                        "would 401; unset it or use pro-api.")
    onchain_ready = (plan in ("pro", "analyst") and key_present
                     and "pro-api" in url)
    return {"plan": plan if plan in ("demo", "pro", "analyst")
            else "unknown (value not shown)",
            "api_key_present": key_present,
            "base_url": url, "onchain_ready": onchain_ready,
            "status": "READY (onchain)" if onchain_ready else
                      "NOT READY (see warnings)" if warnings else
                      "DEMO/PUBLIC (onchain = UNKNOWN until Analyst key)",
            "warnings": warnings, "attribution": ATTRIBUTION}

def config_check_memo(c):
    lines = ["# CoinGecko agent config check (offline, no key shown)", "",
             f"- Plan: {c['plan']} · API key present: "
             f"{'yes' if c['api_key_present'] else 'no'}",
             f"- Base URL: {c['base_url']}",
             f"- Status: {c['status']}"]
    lines += [f"- ⚠️ {w}" for w in c["warnings"]] or ["- No warnings."]
    if not c["onchain_ready"]:
        lines.append("- Next: claim the Analyst key via the Superteam "
                     "listing access form, then export "
                     "COINGECKO_API_KEY + COINGECKO_API_PLAN=analyst "
                     "and re-run --check.")
    lines += ["", f"_{c['attribution']}_", ""]
    return "\n".join(lines)

def wallet_balances(address):
    """CoinGecko onchain wallet balances (Analyst+). No key -> UNKNOWN, never invented."""
    validate_solana_address(address, "wallet address")
    if not _api_key():  # whitespace-only key = no key (UNKNOWN, no call)
        return {"address": address, "balances": "UNKNOWN — Analyst API key required (claim via Superteam listing form)",
                "attribution": ATTRIBUTION}
    data = fetch("/onchain/wallets/"
                 + urllib.parse.quote(address, safe="")
                 + "/balances?networks=solana")
    def _scrub(v):  # upstream body must never echo our key back out
        if isinstance(v, str):
            return "".join(c if c.isprintable() else " "
                           for c in _redact(v))
        if isinstance(v, dict):
            return {_scrub(k): _scrub(x) for k, x in v.items()}
        if isinstance(v, list):
            return [_scrub(x) for x in v]
        return v
    return {"address": address, "source": f"CoinGecko {base_url()}",
            "balances": _scrub(data), "attribution": ATTRIBUTION,
            "disclaimer": "Data summary only, not financial advice."}

def write_out(path, text):
    """Write memo to --out without following symlinks (audit Low-5).

    Overwriting a regular file the operator named stays allowed;
    a symlink (planted or via untrusted automation args) must not
    redirect the write onto another file.
    """
    # No O_TRUNC before the fstat check: a hardlink to another file
    # must not be truncated before detection (nlink>1), and a FIFO
    # must not block forever (O_NONBLOCK + regular-file check).
    flags = os.O_WRONLY | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags, 0o644)
        st = os.fstat(fd)
        import stat as _stat
        if not _stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            os.close(fd)
            raise SystemExit(f"Refusing --out {path!r}: not a single "
                             "regular file (symlink/hardlink/FIFO "
                             "targets are not followed)")
        os.ftruncate(fd, 0)
    except OSError as e:
        raise SystemExit(f"Refusing --out {path!r}: {e.strerror or e} "
                         "(symlink targets are not followed)")
    with os.fdopen(fd, "w") as f:
        f.write(text)

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("query", nargs="?", default=None,
                   help="ticker, CoinGecko id, or Solana mint address")
    p.add_argument("--demo", action="store_true", help="offline demo fixture, labelled DEMO")
    p.add_argument("--json", action="store_true", help="print JSON instead of memo")
    p.add_argument("--out", help="also write memo markdown to this path")
    p.add_argument("--wallet", metavar="ADDRESS",
                   help="Solana wallet balances via CoinGecko onchain (Analyst key; UNKNOWN without key)")
    p.add_argument("--compare", metavar="QUERY",
                   help="second ticker/id/mint for a comparables table")
    p.add_argument("--screen", nargs="+", metavar="QUERY",
                   help=f"batch-screen up to {MAX_SCREEN_QUERIES} tickers/ids/"
                        "mints, ranked by risk score (failures = UNKNOWN rows)")
    p.add_argument("--min-score", type=int, metavar="N",
                   help="with --screen: hide scored rows below N (0-100); "
                        "UNKNOWN rows stay visible")
    p.add_argument("--csv", action="store_true",
                   help="with --screen: print CSV instead of the memo table")
    p.add_argument("--check", action="store_true",
                   help="offline config doctor (plan/key-present/host; "
                        "never prints the key, no network call)")
    args = p.parse_args(argv)
    if args.query and (args.check or args.wallet or args.screen
                       or args.demo):
        raise SystemExit("A positional query cannot combine with "
                         "--check/--wallet/--screen/--demo "
                         "(it would be silently ignored).")
    # Fail loudly on flag combos that used to be silently ignored
    # (e.g. --wallet --screen ran the screen and dropped the wallet).
    if args.check and (args.screen or args.wallet or args.compare
                       or args.demo or args.csv or args.min_score is not None):
        raise SystemExit("--check runs alone (optionally with --json/--out).")
    if args.wallet and (args.screen or args.compare or args.demo
                        or args.csv or args.min_score is not None):
        raise SystemExit("--wallet cannot combine with --screen/--compare/"
                         "--demo/--csv/--min-score.")
    if (args.csv or args.min_score is not None) and not args.screen:
        raise SystemExit("--csv/--min-score need --screen.")
    if args.csv and args.json:
        raise SystemExit("Pick one output format: --csv or --json.")
    if args.check:
        c = config_check()
        text = config_check_memo(c)
        print(json.dumps(c, indent=2) if args.json else text)
        if args.out:
            write_out(args.out, json.dumps(c, indent=2) if args.json else text)
            print(f"[written] {args.out}", file=sys.stderr)
        return 0 if not c["warnings"] else 2
    if args.screen:
        if args.demo:
            raise SystemExit("--screen needs live CoinGecko data; "
                             "it cannot run on the DEMO fixture.")
        result = screen_queries(args.screen, min_score=args.min_score)
        text = screen_csv(result) if args.csv else screen_memo(result)
        print(json.dumps(result, indent=2) if args.json else text, end=""
              if args.csv and not args.json else "\n")
        if args.out:
            write_out(args.out, json.dumps(result, indent=2)
                      if args.json else text)
            print(f"[written] {args.out}", file=sys.stderr)
        return 0 if result["succeeded"] else 2
    if args.wallet:
        text = json.dumps(wallet_balances(args.wallet), indent=2)
        print(text)
        if args.out:
            write_out(args.out, text)
            print(f"[written] {args.out}", file=sys.stderr)
        return 0
    if args.demo:
        a = analyse(DEMO, demo=True, onchain=DEMO_ONCHAIN,
                    history=DEMO_HISTORY)
        b = analyse(DEMO_COMPARE, demo=True,
                    history=DEMO_COMPARE_HISTORY) if args.compare else None
    else:
        a = analyse_query(args.query or "solana")
        b = analyse_query(args.compare) if args.compare else None
    text = compare_memo(a, b) if b else memo(a)
    if b and args.json:
        payload = json.dumps({"a": a, "b": b}, indent=2)
        print(payload)
        if args.out:
            write_out(args.out, payload)
            print(f"[written] {args.out}", file=sys.stderr)
        return 0
    print(json.dumps(a, indent=2) if args.json else text)
    if args.out:
        write_out(args.out, json.dumps(a, indent=2) if args.json else text)
        print(f"[written] {args.out}", file=sys.stderr)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
