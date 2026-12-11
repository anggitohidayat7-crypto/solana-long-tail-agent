"""Offline regression tests for audit findings M1-M3 (11 Dec 2026).

No network: fetch/opener are mocked. Dummy key only, never a real one.
"""
import io, json, os, sys, unittest, urllib.error, urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent

DUMMY_KEY = "dummy-test-key-not-real"
# System Program address: 32 base58 '1' chars, a valid-shaped address.
VALID_ADDR = "1" * 32
VALID_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"  # 44 base58 chars


class TestM1BaseUrlAllowlist(unittest.TestCase):
    def base(self, env):
        with mock.patch.dict(os.environ, env, clear=True):
            return agent.base_url()

    def test_defaults(self):
        self.assertEqual(self.base({}), "https://api.coingecko.com/api/v3")
        self.assertEqual(
            self.base({"COINGECKO_API_PLAN": "pro",
                       "COINGECKO_API_KEY": DUMMY_KEY}),
            "https://pro-api.coingecko.com/api/v3")

    def test_valid_overrides_normalised(self):
        for raw, want in [
            ("https://api.coingecko.com/api/v3",
             "https://api.coingecko.com/api/v3"),
            ("https://pro-api.coingecko.com/api/v3/",
             "https://pro-api.coingecko.com/api/v3"),
            ("https://API.CoinGecko.com:443/api/v3",
             "https://api.coingecko.com/api/v3"),
        ]:
            self.assertEqual(self.base({"COINGECKO_BASE_URL": raw}), want, raw)

    def test_rejected_overrides_fail_closed(self):
        for raw in [
            "http://attacker.example/collect",          # audit PoC
            "https://attacker.example/api/v3",
            "http://api.coingecko.com/api/v3",          # no https
            "https://api.coingecko.com.evil.example/api/v3",
            "https://evil-api.coingecko.com/api/v3",
            "https://api.coingecko.com@attacker.example/api/v3",
            "https://user:pass@api.coingecko.com/api/v3",
            "https://api.coingecko.com:8443/api/v3",
            "https://api.coingecko.com/api/v3?x=1",
            "https://api.coingecko.com/api/v3#frag",
            "https://api.coingecko.com/other",
            "https://api.coingecko.com/api/v3/../../collect",
            "//api.coingecko.com/api/v3",
            "api.coingecko.com/api/v3",
            "https://api.coingecko.com:notaport/api/v3",
        ]:
            with self.assertRaises(SystemExit, msg=raw):
                self.base({"COINGECKO_BASE_URL": raw})

    def test_rejection_never_echoes_value_or_key(self):
        env = {"COINGECKO_BASE_URL": "https://user:s3cr3t@attacker.example/",
               "COINGECKO_API_KEY": DUMMY_KEY}
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(SystemExit) as cm:
                agent.base_url()
        self.assertNotIn("s3cr3t", str(cm.exception))
        self.assertNotIn(DUMMY_KEY, str(cm.exception))

    def test_fetch_sends_no_key_when_base_rejected(self):
        env = {"COINGECKO_BASE_URL": "http://attacker.example/collect",
               "COINGECKO_API_KEY": DUMMY_KEY}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(urllib.request, "build_opener") as opener:
            with self.assertRaises(SystemExit):
                agent.fetch("/coins/solana")
        opener.assert_not_called()

    def test_fetch_key_only_to_allowlisted_host(self):
        captured = {}

        class FakeResp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): self.close()

        class FakeOpener:
            def open(self, req, timeout=None):
                captured["url"] = req.full_url
                captured["headers"] = {k.lower(): v
                                       for k, v in req.headers.items()}
                return FakeResp(json.dumps({"ok": True}).encode())

        env = {"COINGECKO_API_KEY": DUMMY_KEY}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(urllib.request, "build_opener",
                                  return_value=FakeOpener()):
            self.assertEqual(agent.fetch("/coins/solana"), {"ok": True})
        self.assertEqual(captured["url"],
                         "https://api.coingecko.com/api/v3/coins/solana")
        self.assertEqual(captured["headers"].get("x-cg-demo-api-key"),
                         DUMMY_KEY)

    def test_fetch_rejects_unsafe_paths(self):
        for path in ["//attacker.example/x", "https://attacker.example/x",
                     "/coins/solana\r\nX-Inject: 1", "/coins\\solana",
                     "coins/solana"]:
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(urllib.request, "build_opener") as op:
                with self.assertRaises(SystemExit, msg=path):
                    agent.fetch(path)
            op.assert_not_called()


class TestM1Redirects(unittest.TestCase):
    def setUp(self):
        self.handler = agent._SameHostRedirectHandler()
        self.req = urllib.request.Request(
            "https://api.coingecko.com/api/v3/coins/solana",
            headers={"Accept": "application/json"})
        self.req.add_header("x-cg-demo-api-key", DUMMY_KEY)

    def redirect(self, newurl):
        return self.handler.redirect_request(
            self.req, None, 302, "Found", {}, newurl)

    def test_cross_host_redirect_refused(self):
        for newurl in ["https://attacker.example/collect",
                       "https://pro-api.coingecko.com/api/v3/coins/solana",
                       "https://api.coingecko.com.evil.example/x",
                       "https://api.coingecko.com:8443/api/v3/x"]:
            with self.assertRaises(urllib.error.URLError, msg=newurl):
                self.redirect(newurl)

    def test_https_downgrade_refused(self):
        with self.assertRaises(urllib.error.URLError):
            self.redirect("http://api.coingecko.com/api/v3/coins/solana")

    def test_same_host_redirect_strips_api_key(self):
        new_req = self.redirect(
            "https://api.coingecko.com/api/v3/coins/solana?x=1")
        names = {n.lower() for n in new_req.headers}
        names |= {n.lower() for n in new_req.unredirected_hdrs}
        self.assertNotIn("x-cg-demo-api-key", names)
        self.assertNotIn(DUMMY_KEY, str(new_req.headers))


class TestM2InputValidation(unittest.TestCase):
    def test_solana_address_validator(self):
        self.assertTrue(agent.is_solana_address(VALID_ADDR))
        self.assertTrue(agent.is_solana_address(VALID_MINT))
        for bad in ["", "1" * 31, "1" * 45, "0" * 32, "O" * 32,
                    "l" * 32, "I" * 32, VALID_ADDR + "/../x",
                    "../../onchain/wallets/x?networks=solana#",
                    None, 123]:
            self.assertFalse(agent.is_solana_address(bad), repr(bad))

    def test_coin_id_validator(self):
        for good in ["solana", "usd-coin", "jupiter-exchange-solana", "1inch"]:
            self.assertEqual(agent.validate_coin_id(good), good)
        for bad in ["", "Solana", "solana?localization=true#x",
                    "../onchain", "sol ana", "-solana", "solana-",
                    "sol--ana", "sol_ana", "sol.ana", None]:
            with self.assertRaises(SystemExit, msg=repr(bad)):
                agent.validate_coin_id(bad)

    def test_resolve_injection_never_fetches(self):
        for query in ["../../onchain/wallets/abc?networks=solana#",
                      "solana?localization=true#x",
                      "0" * 44,                      # not base58
                      VALID_MINT + "?networks=solana#",
                      "solana/../../onchain"]:
            with mock.patch.object(agent, "fetch") as fetch:
                with self.assertRaises(SystemExit, msg=query):
                    agent.resolve(query)
            fetch.assert_not_called()

    def test_resolve_valid_mint_and_ticker(self):
        with mock.patch.object(agent, "fetch",
                               return_value={"id": "usd-coin"}) as fetch:
            cid, _ = agent.resolve(VALID_MINT)
        self.assertEqual(cid, "usd-coin")
        fetch.assert_called_once_with(
            f"/coins/solana/contract/{VALID_MINT}")
        self.assertEqual(agent.resolve("SOL"), ("solana", None))
        self.assertEqual(agent.resolve("USD Coin"), ("usd-coin", None))

    def test_get_coin_validates_and_quotes(self):
        with mock.patch.object(agent, "fetch") as fetch:
            with self.assertRaises(SystemExit):
                agent.get_coin("solana?localization=true#x")
        fetch.assert_not_called()
        with mock.patch.object(agent, "fetch",
                               return_value={"id": "usd-coin"}) as fetch:
            agent.get_coin("usd-coin")
        path = fetch.call_args[0][0]
        self.assertTrue(path.startswith("/coins/usd-coin?"), path)

    def test_wallet_validated_before_any_fetch(self):
        for bad in ["../../onchain/wallets/x", "solana?x=1#", "0" * 40, ""]:
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(agent, "fetch") as fetch:
                with self.assertRaises(SystemExit, msg=bad):
                    agent.wallet_balances(bad)
            fetch.assert_not_called()

    def test_wallet_valid_no_key_unknown_and_with_key_quoted(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(agent, "fetch") as fetch:
            out = agent.wallet_balances(VALID_ADDR)
        self.assertIn("UNKNOWN", out["balances"])
        fetch.assert_not_called()

        env = {"COINGECKO_API_KEY": DUMMY_KEY}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(agent, "fetch",
                                  return_value={"data": []}) as fetch:
            agent.wallet_balances(VALID_ADDR)
        fetch.assert_called_once_with(
            f"/onchain/wallets/{VALID_ADDR}/balances?networks=solana")


class TestM3Gitignore(unittest.TestCase):
    def test_gitignore_covers_env_and_pycache(self):
        path = os.path.join(os.path.dirname(__file__), "..", ".gitignore")
        with open(path) as f:
            lines = {ln.strip() for ln in f
                     if ln.strip() and not ln.startswith("#")}
        self.assertIn(".env", lines)
        self.assertIn("__pycache__/", lines)
        self.assertIn("!.env.example", lines)


if __name__ == "__main__":
    unittest.main()


class TestDeepAudit20261211(unittest.TestCase):
    """Sisa Low: markdown injection, nilai negatif, --out symlink."""

    def test_clean_url_rejects_injection_and_userinfo(self):
        for bad in ["https://example.com/\n# INJECTED [x](https://evil.example)",
                    "https://user:pass@example.com/",
                    "https://example.com/a b",
                    "https://example.com/<script>",
                    "https://example.com:badport/",
                    "javascript:alert(1)", None, 42]:
            self.assertIsNone(agent._clean_url(bad), repr(bad))
        self.assertEqual(agent._clean_url("https://example.com/path?q=1"),
                         "https://example.com/path?q=1")

    def test_clean_text_neutralises_table_and_html(self):
        out = agent._clean_text("A|B <script>alert(1)</script>")
        self.assertNotIn("|", out)
        self.assertNotIn("<", out)
        self.assertNotIn(">", out)

    def test_negative_market_data_cannot_bypass_flags(self):
        coin = {"name": "X", "symbol": "x",
                "links": {"homepage": ["https://e.example"],
                          "repos_url": {"github": ["r"]}},
                "tickers": [{}],
                "market_data": {"market_cap": {"usd": -100},
                                "total_volume": {"usd": -5},
                                "circulating_supply": -1,
                                "total_supply": -2}}
        a = agent.analyse(coin)
        self.assertIsNone(a["market_cap_usd"])
        self.assertTrue(any("UNKNOWN liquidity" in f for f in a["flags"]))

    def test_write_out_refuses_symlink_keeps_victim(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            victim = os.path.join(d, "victim.txt")
            link = os.path.join(d, "memo.md")
            with open(victim, "w") as f:
                f.write("original")
            os.symlink(victim, link)
            with self.assertRaises(SystemExit):
                agent.write_out(link, "overwritten")
            with open(victim) as f:
                self.assertEqual(f.read(), "original")
            plain = os.path.join(d, "plain.md")
            agent.write_out(plain, "memo")
            with open(plain) as f:
                self.assertEqual(f.read(), "memo")
