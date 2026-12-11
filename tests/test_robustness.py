"""Robustness + Solana onchain + comparables tests (11 Dec 2026).

Offline only: fetch is mocked. Malformed API payloads must degrade to
UNKNOWN, never crash (audit Low-3/Low-4 regression).
"""
import os, sys, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent

MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"


class TestMalformedPayloads(unittest.TestCase):
    def test_garbage_coin_never_crashes(self):
        for coin in [None, {}, {"market_data": "x", "tickers": "y",
                                "links": [1], "symbol": 7, "name": None},
                     {"tickers": [{"market": None}, None, "z"],
                      "market_data": {"current_price": {"usd": "abc"},
                                      "market_cap": {"usd": "1e9"},
                                      "total_volume": {"usd": float("nan")},
                                      "circulating_supply": "50"},
                      "links": {"homepage": ["javascript:alert(1)"],
                                "repos_url": None}}]:
            a = agent.analyse(coin)
            m = agent.memo(a)  # must render
            self.assertIn("UNKNOWN", m)
            self.assertIn("CoinGecko", m)  # attribution present

    def test_string_numbers_parsed_bool_rejected(self):
        self.assertEqual(agent._as_float("1234.5"), 1234.5)
        self.assertIsNone(agent._as_float(True))
        self.assertIsNone(agent._as_float("inf"))
        self.assertEqual(agent.fmt("not-a-number"), "UNKNOWN")

    def test_homepage_and_markdown_sanitised(self):
        coin = {"name": "Evil [x](javascript:1)", "symbol": "ev`il",
                "links": {"homepage": ["javascript:alert(1)"]},
                "tickers": [], "market_data": {}}
        a = agent.analyse(coin)
        self.assertIsNone(a["homepage"])
        self.assertNotIn("](", agent.memo(a))
        self.assertNotIn("javascript:", agent.memo(a))


class TestSolanaOnchain(unittest.TestCase):
    def fake_fetch(self, path):
        if path.endswith("/info"):
            return {"data": {"attributes": {
                "gt_score": "82.5", "mint_authority": None,
                "freeze_authority": "FreezeAuth111",
                "holders": {"count": 12345,
                            "distribution_percentage": {"top_10": "41.2"}}}}}
        if "/pools" in path:
            return {"data": [
                {"attributes": {"name": "X / SOL",
                                "reserve_in_usd": "50000",
                                "volume_usd": {"h24": "8000"}}},
                {"attributes": None}, "junk"]}
        raise AssertionError(path)

    def test_onchain_parsed_and_scored(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(agent, "fetch", side_effect=self.fake_fetch):
            oc = agent.solana_onchain(MINT)
        self.assertEqual(oc["gt_score"], 82.5)
        self.assertEqual(oc["top10_holder_pct"], 41.2)
        self.assertEqual(oc["pool_reserve_usd_top5"], 50000.0)
        self.assertIn("top_holders", oc["errors"])  # no key -> UNKNOWN
        a = agent.analyse(agent.DEMO, demo=True, onchain=oc)
        self.assertTrue(any("Freeze authority" in f for f in a["flags"]))
        self.assertTrue(any("Top-10" in f for f in a["flags"]))
        self.assertIn("Solana onchain", agent.memo(a))

    def test_onchain_endpoint_failure_is_unknown_not_crash(self):
        def boom(path):
            raise SystemExit("CoinGecko HTTP 401 for x: plan required")
        with mock.patch.dict(os.environ, {"COINGECKO_API_KEY": "dummy"},
                             clear=True), \
                mock.patch.object(agent, "fetch", side_effect=boom):
            oc = agent.solana_onchain(MINT)
        self.assertIsNone(oc["gt_score"])
        self.assertEqual(set(oc["errors"]),
                         {"token_info", "pools", "top_holders"})
        a = agent.analyse(agent.DEMO, demo=True, onchain=oc)
        self.assertIn("UNKNOWN", a["mint_authority"])

    def test_onchain_rejects_bad_mint_before_fetch(self):
        with mock.patch.object(agent, "fetch") as fetch:
            with self.assertRaises(SystemExit):
                agent.solana_onchain("../../etc")
        fetch.assert_not_called()


class TestNonJsonUpstream(unittest.TestCase):
    """11 Dec 2026: a 200 non-JSON body / id-less contract reply used to
    raise JSONDecodeError/KeyError tracebacks; now clean SystemExit,
    which fetch_optional turns into UNKNOWN."""

    def _fetch_returning(self, raw):
        class Resp:
            def __init__(self):
                self.pos = 0
            def read(self, n=-1):
                chunk = raw[self.pos:] if n < 0 \
                    else raw[self.pos:self.pos + n]
                self.pos += len(chunk)
                return chunk
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        opener = mock.Mock()
        opener.open.return_value = Resp()
        return mock.patch("urllib.request.build_opener",
                          return_value=opener)

    def test_non_json_body_is_clean_systemexit(self):
        with self._fetch_returning(b"<html>gateway error</html>"):
            with self.assertRaises(SystemExit) as cm:
                agent.fetch("/coins/solana")
        self.assertIn("non-JSON", str(cm.exception))

    def test_invalid_utf8_body_is_clean_systemexit(self):
        with self._fetch_returning(b"\xff\xfe\x00bad"):
            with self.assertRaises(SystemExit):
                agent.fetch("/coins/solana")

    def test_non_json_enrichment_degrades_to_unknown(self):
        with self._fetch_returning(b"not json"):
            data, err = agent.fetch_optional("/onchain/networks/solana/x")
        self.assertIsNone(data)
        self.assertIn("non-JSON", err)

    def test_contract_reply_without_id_is_clean_systemexit(self):
        for payload in [{"error": "nope"}, {}, ["x"], {"id": 7}]:
            with mock.patch.object(agent, "fetch", return_value=payload):
                with self.assertRaises(SystemExit):
                    agent.resolve(MINT)


class TestCompareAndDemo(unittest.TestCase):
    def test_compare_table(self):
        a = agent.analyse(agent.DEMO, demo=True, onchain=agent.DEMO_ONCHAIN)
        text = agent.compare_memo(a, a)
        self.assertIn("| Metric | DEMO | DEMO |", text)
        self.assertIn("Data by CoinGecko API", text)

    def test_demo_flags_onchain_risks(self):
        a = agent.analyse(agent.DEMO, demo=True, onchain=agent.DEMO_ONCHAIN)
        joined = " ".join(a["flags"])
        for needle in ["Mint authority", "Top-10", "pool reserves",
                       "GT score"]:
            self.assertIn(needle, joined)


if __name__ == "__main__":
    unittest.main()
