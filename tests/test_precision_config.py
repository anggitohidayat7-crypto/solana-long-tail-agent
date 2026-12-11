"""Sub-cent price precision, screen counts, config host, flag conflicts.

Offline only. Regression set from the 11 Dec 13:41 WIB audit:
- fmt(0.00001234, money=True) rendered "$0.00" (long-tail prices!).
- --screen --min-score counted filtered-out rows as not scored.
- --check said READY for analyst+key with a public-host override.
- `agent.py solana --check/--wallet/--demo` silently ignored the query.
"""
import os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent

FAKE_KEY = "CG-fake-key-for-tests-only-456"


def fake(scores):
    def analyse(q):
        if q.lower() not in scores:
            raise SystemExit(f"lookup failed for {q}")
        return {"name": q.title(), "symbol": q.upper(), "id": q.lower(),
                "risk_score_100": scores[q.lower()], "verdict": "V",
                "market_cap_usd": 1_000_000.0, "volume_to_mcap": 0.1,
                "flags": ["-1: sample"]}
    return analyse


class MoneyPrecisionTest(unittest.TestCase):
    def test_sub_cent_price_not_zero(self):
        self.assertEqual(agent.fmt(0.00001234, money=True), "$0.00001234")
        self.assertEqual(agent.fmt(0.0123, money=True), "$0.0123")

    def test_normal_prices_unchanged(self):
        self.assertEqual(agent.fmt(0, money=True), "$0.00")
        self.assertEqual(agent.fmt(0.5, money=True), "$0.50")
        self.assertEqual(agent.fmt(2.5, money=True), "$2.50")
        self.assertEqual(agent.fmt(1234.5, money=True), "$1,234")
        self.assertEqual(agent.fmt(None, money=True), "UNKNOWN")


class ScreenCountTest(unittest.TestCase):
    def test_succeeded_counted_before_min_score_filter(self):
        r = agent.screen_queries(["high", "low"],
                                 analyser=fake({"high": 90, "low": 40}),
                                 min_score=50)
        self.assertEqual((r["screened"], r["succeeded"],
                          r["filtered_out"]), (2, 2, 1))
        self.assertIn("2/2 scored", agent.screen_memo(r))

    def test_all_below_bar_still_scored(self):
        r = agent.screen_queries(["low"], analyser=fake({"low": 40}),
                                 min_score=50)
        self.assertEqual((r["succeeded"], r["results"]), (1, []))


class ConfigHostTest(unittest.TestCase):
    def env(self, **kw):
        base = {k: v for k, v in os.environ.items()
                if not k.startswith("COINGECKO_")}
        base.update(kw)
        return mock.patch.dict(os.environ, base, clear=True)

    def test_analyst_key_public_override_not_ready(self):
        with self.env(COINGECKO_API_PLAN="analyst",
                      COINGECKO_API_KEY=FAKE_KEY,
                      COINGECKO_BASE_URL="https://api.coingecko.com/api/v3"):
            c = agent.config_check()
        self.assertFalse(c["onchain_ready"])
        self.assertTrue(any("public host" in w for w in c["warnings"]))
        self.assertNotIn(FAKE_KEY, str(c))

    def test_analyst_key_pro_override_ready(self):
        with self.env(COINGECKO_API_PLAN="analyst",
                      COINGECKO_API_KEY=FAKE_KEY,
                      COINGECKO_BASE_URL="https://pro-api.coingecko.com/api/v3"):
            c = agent.config_check()
        self.assertTrue(c["onchain_ready"]); self.assertEqual(c["warnings"], [])

    def test_misconfig_status_not_demo(self):
        with self.env(COINGECKO_API_PLAN="analyst"):
            self.assertIn("NOT READY", agent.config_check()["status"])


class PositionalConflictTest(unittest.TestCase):
    def test_query_not_silently_ignored(self):
        for argv in (["solana", "--check"], ["solana", "--demo"],
                     ["solana", "--wallet", "1" * 32],
                     ["solana", "--screen", "bonk"]):
            with self.assertRaises(SystemExit, msg=str(argv)):
                agent.main(argv)


if __name__ == "__main__":
    unittest.main()
