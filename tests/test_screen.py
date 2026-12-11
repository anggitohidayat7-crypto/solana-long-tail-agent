"""Batch screen: ranking, failure isolation, caps (offline, injected analyser)."""
import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent

def fake_factory(scores):
    def analyser(q):
        if q not in scores:
            raise SystemExit(f"CoinGecko HTTP 404 for /coins/{q}: "
                             "key=FAKESECRET [click](https://evil)")
        a = agent.analyse({"id": q, "name": q.title(), "symbol": q[:4],
                           "market_data": {}, "links": {}, "tickers": []})
        a["risk_score_100"] = scores[q]
        a["flags"] = [f"-1: flag for {q}"]
        return a
    return analyser

class ScreenTests(unittest.TestCase):
    def test_ranked_score_desc_failures_last_unknown(self):
        r = agent.screen_queries(["low", "gone", "high"],
                                 analyser=fake_factory({"low": 20, "high": 90}))
        self.assertEqual([x["query"] for x in r["results"]],
                         ["high", "low", "gone"])
        self.assertEqual((r["screened"], r["succeeded"]), (3, 2))
        bad = r["results"][-1]
        self.assertFalse(bad["ok"])
        self.assertNotIn("risk_score_100", bad)  # never invent a score

    def test_error_row_sanitised_and_redacted(self):
        os.environ["COINGECKO_API_KEY"] = "FAKESECRET"
        try:
            r = agent.screen_queries(["gone"], analyser=fake_factory({}))
        finally:
            del os.environ["COINGECKO_API_KEY"]
        err = r["results"][0]["error"]
        self.assertNotIn("FAKESECRET", err)
        self.assertNotIn("[click]", err)
        # _clean_text neutralises [] -> () in rendered markdown.
        self.assertIn("(redacted)", err)

    def test_dedupe_and_empty_and_cap(self):
        r = agent.screen_queries(["a", " a ", "a"],
                                 analyser=fake_factory({"a": 50}))
        self.assertEqual(r["screened"], 1)
        with self.assertRaises(SystemExit):
            agent.screen_queries(["  "], analyser=fake_factory({}))
        with self.assertRaises(SystemExit):
            agent.screen_queries([f"t{i}" for i in range(21)],
                                 analyser=fake_factory({}))

    def test_memo_and_json_attribution(self):
        r = agent.screen_queries(["high", "gone"],
                                 analyser=fake_factory({"high": 90}))
        text = agent.screen_memo(r)
        self.assertIn("UNKNOWN", text)
        self.assertIn("Data by CoinGecko API", text)
        json.dumps(r)  # must stay valid JSON (no inf/nan)

    def test_demo_screen_refused(self):
        with self.assertRaises(SystemExit):
            agent.main(["--demo", "--screen", "solana"])

    def test_memo_unknown_id_not_none(self):
        text = agent.memo(agent.analyse({}))
        self.assertIn("`UNKNOWN`", text)
        self.assertNotIn("`None`", text)

if __name__ == "__main__":
    unittest.main()
