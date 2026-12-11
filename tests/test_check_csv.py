"""--check config doctor, --csv/--min-score screen, flag conflicts.

Offline only: env is patched, screen uses a fake analyser, no network.
The key value must never appear in any --check output.
"""
import csv, io, json, os, sys, unittest, urllib.request
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent

FAKE_KEY = "CG-fake-key-for-tests-only-123"

def fake(scores):
    def analyse(q):
        if q.lower() not in scores:
            raise SystemExit(f"CoinGecko lookup failed for {q}")
        return {"name": q.title(), "symbol": q.upper(), "id": q.lower(),
                "risk_score_100": scores[q.lower()], "verdict": "V",
                "market_cap_usd": 1_000_000.0, "volume_to_mcap": 0.1,
                "flags": ["-1: sample"]}
    return analyse

class CheckTest(unittest.TestCase):
    def env(self, **kw):
        base = {k: v for k, v in os.environ.items()
                if not k.startswith("COINGECKO_")}
        base.update(kw)
        return mock.patch.dict(os.environ, base, clear=True)

    def test_demo_no_key_ok(self):
        with self.env():
            c = agent.config_check()
        self.assertEqual(c["status"].split()[0], "DEMO/PUBLIC")
        self.assertFalse(c["api_key_present"]); self.assertFalse(c["onchain_ready"])
        self.assertEqual(c["warnings"], [])

    def test_analyst_with_key_ready_and_key_never_shown(self):
        with self.env(COINGECKO_API_PLAN="analyst", COINGECKO_API_KEY=FAKE_KEY):
            c = agent.config_check()
            memo = agent.config_check_memo(c)
        self.assertTrue(c["onchain_ready"])
        self.assertIn("pro-api.coingecko.com", c["base_url"])
        self.assertNotIn(FAKE_KEY, str(c)); self.assertNotIn(FAKE_KEY, memo)

    def test_analyst_without_key_warns(self):
        with self.env(COINGECKO_API_PLAN="analyst"):
            c = agent.config_check()
        self.assertFalse(c["onchain_ready"]); self.assertTrue(c["warnings"])

    def test_key_with_demo_plan_and_bad_plan_warn(self):
        with self.env(COINGECKO_API_KEY=FAKE_KEY):
            self.assertTrue(agent.config_check()["warnings"])
        with self.env(COINGECKO_API_PLAN="enterprise"):
            c = agent.config_check()
        self.assertTrue(c["warnings"])
        self.assertNotIn("enterprise", str(c))  # raw env value never echoed

    def test_padded_plan_check_and_real_calls_agree(self):
        # Regression: ' analyst ' made --check say READY/no warnings
        # while base_url()/fetch() used the public host + demo header.
        with self.env(COINGECKO_API_PLAN=" analyst ",
                      COINGECKO_API_KEY=FAKE_KEY):
            c = agent.config_check()
            self.assertTrue(c["onchain_ready"]); self.assertEqual(c["warnings"], [])
            self.assertIn("pro-api.coingecko.com", c["base_url"])
            self.assertEqual(agent.base_url(), c["base_url"])
            captured = {}
            class FakeResp(io.BytesIO):
                def __enter__(self): return self
                def __exit__(self, *a): self.close()
            class FakeOpener:
                def open(self, req, timeout=None):
                    captured["url"] = req.full_url
                    captured["headers"] = {k.lower(): v for k, v
                                           in req.headers.items()}
                    return FakeResp(json.dumps({"ok": True}).encode())
            with mock.patch.object(urllib.request, "build_opener",
                                   return_value=FakeOpener()):
                agent.fetch("/coins/solana")
        self.assertTrue(captured["url"].startswith(
            "https://pro-api.coingecko.com/"))
        self.assertEqual(captured["headers"].get("x-cg-pro-api-key"), FAKE_KEY)
        self.assertNotIn("x-cg-demo-api-key", captured["headers"])

    def test_whitespace_only_key_is_no_key(self):
        with self.env(COINGECKO_API_PLAN="analyst", COINGECKO_API_KEY="   "):
            c = agent.config_check()
            self.assertFalse(c["api_key_present"])
            self.assertFalse(c["onchain_ready"]); self.assertTrue(c["warnings"])
            w = agent.wallet_balances("1" * 32)
        self.assertIn("UNKNOWN", w["balances"])

    def test_check_exit_codes(self):
        with self.env(), mock.patch("builtins.print"):
            self.assertEqual(agent.main(["--check"]), 0)
        with self.env(COINGECKO_API_PLAN="analyst"), \
                mock.patch("builtins.print"):
            self.assertEqual(agent.main(["--check"]), 2)

class ScreenCsvMinScoreTest(unittest.TestCase):
    def test_min_score_hides_low_keeps_unknown_counted(self):
        r = agent.screen_queries(["high", "low", "gone"],
                                 analyser=fake({"high": 90, "low": 40}),
                                 min_score=50)
        self.assertEqual([x["query"] for x in r["results"]], ["high", "gone"])
        self.assertEqual((r["screened"], r["filtered_out"]), (3, 1))
        self.assertIn("min-score 50, 1 below bar hidden", agent.screen_memo(r))

    def test_min_score_validation(self):
        for bad in (-1, 101, True, "50"):
            with self.assertRaises(SystemExit):
                agent.screen_queries(["x"], analyser=fake({}), min_score=bad)

    def test_dedupe_case_insensitive_ticker_not_address(self):
        calls = []
        def counting(q):
            calls.append(q); return fake({"bonk": 80})(q)
        r = agent.screen_queries(["BONK", "bonk", " Bonk "], analyser=counting)
        self.assertEqual((r["screened"], len(calls)), (1, 1))

    def test_csv_rows_and_formula_injection_guard(self):
        r = agent.screen_queries(["high", "gone"],
                                 analyser=fake({"high": 90}))
        r["results"][0]["name"] = "=2+5+cmd|' /C calc'!A0"
        rows = list(csv.reader(io.StringIO(agent.screen_csv(r))))
        self.assertEqual(rows[0][:3], ["rank", "query", "name"])
        self.assertTrue(rows[1][2].startswith("'="))  # not a formula
        self.assertEqual(rows[1][5:7], ["scored", "90"])
        self.assertEqual(rows[2][5], "UNKNOWN")
        self.assertIn("CoinGecko", rows[1][-1])

class FlagConflictTest(unittest.TestCase):
    def test_conflicts_fail_loudly(self):
        for argv in (["--wallet", "x" * 32, "--screen", "solana"],
                     ["--csv"], ["--min-score", "50"],
                     ["--screen", "solana", "--csv", "--json"],
                     ["--check", "--demo"]):
            with self.assertRaises(SystemExit, msg=str(argv)):
                agent.main(argv)

if __name__ == "__main__":
    unittest.main()
