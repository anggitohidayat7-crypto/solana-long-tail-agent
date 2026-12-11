"""Golden/eval regression set (agent-evaluation-harness skill, 11 Dec 2026).

Frozen deterministic cases: input shape -> expected score band / flag /
UNKNOWN behaviour. No LLM judge: every scorer here is exact. A change
that moves any case must be intentional and reviewed, not vibes.
Offline only; fetch/opener mocked, dummy key only.
"""
import io, os, sys, unittest, urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent

HEALTHY = {
    "id": "healthy", "name": "Healthy", "symbol": "hlt",
    "market_cap_rank": 42,
    "links": {"homepage": ["https://example.com"],
              "repos_url": {"github": ["https://github.com/x/y"]}},
    "tickers": [{"market": {"name": "Raydium"}}],
    "market_data": {
        "current_price": {"usd": 2.0}, "market_cap": {"usd": 1_000_000_000},
        "fully_diluted_valuation": {"usd": 1_100_000_000},
        "total_volume": {"usd": 100_000_000},
        "ath_change_percentage": {"usd": -10.0},
        "price_change_percentage_24h": 1.0,
        "price_change_percentage_7d": 2.0,
        "circulating_supply": 900_000_000, "total_supply": 1_000_000_000}}


class TestGoldenScores(unittest.TestCase):
    # (label, coin, onchain, expected_score, flag_substring_or_None)
    CASES = [
        ("healthy", HEALTHY, None, 100, None),
        ("demo_fixture", agent.DEMO, agent.DEMO_ONCHAIN, 0,
         "Mint authority"),
        ("empty_coin", {}, None, 60, "UNKNOWN liquidity"),
        ("garbage_types", {"market_data": "x", "tickers": "y"}, None,
         60, "UNKNOWN liquidity"),
    ]

    def test_golden_cases(self):
        for label, coin, oc, score, needle in self.CASES:
            with self.subTest(label=label):
                a = agent.analyse(coin, onchain=oc)
                if score is not None:
                    self.assertEqual(a["risk_score_100"], score)
                if needle:
                    self.assertIn(needle, " ".join(a["flags"]))
                self.assertIn("CoinGecko", agent.memo(a))


class TestHostileApiPayloads(unittest.TestCase):
    """Abuse cases from the threat model: API JSON is untrusted input."""

    def test_huge_int_never_crashes(self):
        self.assertIsNone(agent._as_float(10 ** 400))
        a = agent.analyse({"market_data": {
            "market_cap": {"usd": 10 ** 400},
            "total_volume": {"usd": 1}}})
        self.assertIsNone(a["market_cap_usd"])
        self.assertIn("UNKNOWN", agent.memo(a))

    def test_extreme_ratio_not_inf(self):
        a = agent.analyse({"market_data": {
            "market_cap": {"usd": 1e-308},
            "fully_diluted_valuation": {"usd": 1e308},
            "total_volume": {"usd": 1e308}}})
        joined = " ".join(a["flags"])
        self.assertNotIn("inf", joined)
        self.assertIn("FDV/market cap", joined)
        self.assertNotIn("inf", agent.memo(a))

    def test_bogus_rank_is_unknown(self):
        for rank in (-5, 0, 1e308, "abc", True):
            self.assertIsNone(
                agent.analyse({"market_cap_rank": rank})["market_cap_rank"],
                rank)
        self.assertEqual(
            agent.analyse({"market_cap_rank": 7})["market_cap_rank"], 7)

    def test_authority_controls_not_none_text(self):
        a = agent.analyse({}, onchain={
            "mint_authority": "\x01\x02", "freeze_authority": "\x03",
            "errors": {}})
        self.assertNotIn(": None", " ".join(a["flags"]))

    def test_negative_pool_volume_rejected(self):
        payload = {"data": [{"attributes": {
            "name": "X / SOL", "reserve_in_usd": "5000",
            "volume_usd": {"h24": "-999"}}}]}
        with mock.patch.object(agent, "fetch", return_value=payload), \
                mock.patch.dict(os.environ, {}, clear=True):
            oc = agent.solana_onchain(
                "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
        self.assertIsNone(oc["top_pools"][0]["volume_24h_usd"])

    def test_memo_error_text_sanitised(self):
        a = agent.analyse(agent.DEMO, demo=True, onchain={
            **agent.DEMO_ONCHAIN,
            "errors": {"pools": "[click](https://evil.example) | <script>"}})
        memo = agent.memo(a)
        self.assertNotIn("](https://evil.example)", memo)
        self.assertNotIn("<script>", memo)


class TestFetchHardening(unittest.TestCase):
    def _opener_returning(self, raw):
        class Resp:
            def __init__(self):
                self.buf = io.BytesIO(raw)
            def read(self, n=-1):
                return self.buf.read(n)
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        opener = mock.Mock()
        opener.open.return_value = Resp()
        return mock.patch("urllib.request.build_opener",
                          return_value=opener)

    def test_nan_and_infinity_json_rejected(self):
        for raw in (b'{"x": NaN}', b'{"x": Infinity}'):
            with self._opener_returning(raw):
                with self.assertRaises(SystemExit):
                    agent.fetch("/coins/solana")

    def test_big_digit_and_deep_json_clean_exit(self):
        for raw in (b'{"x": 1' + b"0" * 5000 + b"}",
                    b"[" * 10000 + b"]" * 10000):
            with self._opener_returning(raw):
                with self.assertRaises(SystemExit):
                    agent.fetch("/coins/solana")

    def test_slow_drip_total_deadline(self):
        class Drip:
            def read(self, n=-1):
                return b"x" * min(n, 1024)  # never EOF
        ticks = iter([0.0, 0.0, 999.0, 999.0, 999.0])
        with self.assertRaises(SystemExit) as cm:
            agent._read_capped(Drip(), deadline=30.0,
                               clock=lambda: next(ticks))
        self.assertIn("timed out", str(cm.exception))

    def test_http_error_never_echoes_api_key(self):
        err = urllib.error.HTTPError(
            "https://api.coingecko.com/x", 401, "no", {},
            io.BytesIO(b"bad key DUMMYKEY123 [x](https://evil.example)"))
        opener = mock.Mock()
        opener.open.side_effect = err
        with mock.patch.dict(os.environ,
                             {"COINGECKO_API_KEY": "DUMMYKEY123"},
                             clear=True), \
                mock.patch("urllib.request.build_opener",
                           return_value=opener):
            with self.assertRaises(SystemExit) as cm:
                agent.fetch("/ping")
        self.assertNotIn("DUMMYKEY123", str(cm.exception))
        self.assertIn("[redacted]", str(cm.exception))

    def test_crlf_api_key_refused_without_echo(self):
        with mock.patch.dict(
                os.environ, {"COINGECKO_API_KEY": "abc\r\nInjected: 1"},
                clear=True), \
                mock.patch("urllib.request.build_opener") as opener:
            with self.assertRaises(SystemExit) as cm:
                agent.fetch("/ping")
        opener.assert_not_called()
        self.assertNotIn("Injected", str(cm.exception))

    def test_coin_id_length_capped(self):
        with self.assertRaises(SystemExit):
            agent.validate_coin_id("a" * 101)
        self.assertEqual(agent.validate_coin_id("a" * 100), "a" * 100)


if __name__ == "__main__":
    unittest.main()
