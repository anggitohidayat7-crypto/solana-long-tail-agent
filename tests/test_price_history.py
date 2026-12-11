"""Price-history + categories + distinct demo-compare (offline)."""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent

class TestSummariseHistory(unittest.TestCase):
    def test_normal(self):
        h = agent.summarise_history(
            {"prices": [[1, 10.0], [2, 12.0], [3, 15.0]]})
        self.assertEqual(h["points"], 3)
        self.assertAlmostEqual(h["change_30d_pct"], 50.0)
        self.assertEqual((h["low_usd"], h["high_usd"]), (10.0, 15.0))

    def test_hostile_points_dropped(self):
        h = agent.summarise_history({"prices": [
            [1, "10"], [2, None], [3, -5], [4, True], "junk",
            [5, float("inf")], [6, 10**400], [7, 20.0]]})
        self.assertEqual(h["points"], 2)  # "10" and 20.0 only
        self.assertAlmostEqual(h["change_30d_pct"], 100.0)

    def test_too_few_or_bad_shape_is_none(self):
        for payload in (None, {}, {"prices": "x"}, {"prices": [[1, 5]]},
                        {"prices": [[1, 0], [2, 0]]}):
            self.assertIsNone(agent.summarise_history(payload))

    def test_extreme_ratio_stays_finite_or_none(self):
        h = agent.summarise_history(
            {"prices": [[1, 1e-308], [2, 1e308]]})
        self.assertIsNone(h["change_30d_pct"])  # never inf in JSON

class TestMemoHistoryCategories(unittest.TestCase):
    def test_demo_memo_shows_history_categories_attribution(self):
        a = agent.analyse(agent.DEMO, demo=True,
                          onchain=agent.DEMO_ONCHAIN,
                          history=agent.DEMO_HISTORY)
        m = agent.memo(a)
        self.assertIn("Price history 30d", m)
        self.assertIn("-38.50%", m)
        self.assertIn("Categories: Demo Fixture", m)
        self.assertIn("Data by CoinGecko API", m)

    def test_history_error_is_unknown_not_invented(self):
        a = agent.analyse(agent.DEMO, demo=True,
                          history_err="CoinGecko HTTP 401 — key required")
        self.assertIn("UNKNOWN: CoinGecko HTTP 401", agent.memo(a))

    def test_hostile_categories_cleaned_and_capped(self):
        coin = dict(agent.DEMO)
        coin["categories"] = ["[x](https://evil)"] + ["c"] * 20
        a = agent.analyse(coin, demo=True)
        self.assertLessEqual(len(a["categories"]), 8)
        self.assertNotIn("[x]", " ".join(a["categories"]))

    def test_demo_compare_is_distinct(self):
        a = agent.analyse(agent.DEMO, demo=True,
                          onchain=agent.DEMO_ONCHAIN,
                          history=agent.DEMO_HISTORY)
        b = agent.analyse(agent.DEMO_COMPARE, demo=True,
                          history=agent.DEMO_COMPARE_HISTORY)
        text = agent.compare_memo(a, b)
        self.assertIn("| Metric | DEMO | DHLTH |", text)
        self.assertGreater(b["risk_score_100"], a["risk_score_100"])

if __name__ == "__main__":
    unittest.main()
