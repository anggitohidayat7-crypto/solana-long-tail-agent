import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent

class TestAgent(unittest.TestCase):
    def test_demo_flags_thin_and_diluted(self):
        a = agent.analyse(agent.DEMO, demo=True)
        self.assertLess(a["risk_score_100"], 75)
        self.assertTrue(any("thin" in f for f in a["flags"]))
        self.assertIn("UNKNOWN", a["holder_concentration"])
        self.assertIn("DEMO", a["source"])
    def test_memo_has_disclaimer_and_unknowns(self):
        m = agent.memo(agent.analyse(agent.DEMO, demo=True))
        self.assertIn("not financial advice", m)
        self.assertIn("UNKNOWN", m)
    def test_resolve_known_ticker_offline(self):
        self.assertEqual(agent.KNOWN["sol"], "solana")
    def test_healthy_coin_scores_high(self):
        coin = {"id": "x", "name": "X", "symbol": "x", "market_cap_rank": 5,
                "links": {"homepage": ["https://example.invalid"],
                          "repos_url": {"github": ["https://github.com/example/x"]}},
                "tickers": [{"market": {"name": "Binance"}, "base": "X"}],
                "market_data": {"current_price": {"usd": 10}, "market_cap": {"usd": 1e9},
                                "fully_diluted_valuation": {"usd": 1.1e9},
                                "total_volume": {"usd": 2e8},
                                "ath_change_percentage": {"usd": -20},
                                "circulating_supply": 9e7, "total_supply": 1e8}}
        self.assertGreaterEqual(agent.analyse(coin)["risk_score_100"], 90)

if __name__ == "__main__":
    unittest.main()
