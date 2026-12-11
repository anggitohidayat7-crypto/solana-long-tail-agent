"""Regression: own-code audit 11 Dec 2026 round 2 — plan env echo,
CSV leading-space formula, --out hardlink/FIFO, authority sanitising.
Offline only, fake values only."""
import os, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent))
import agent


class TestPlanNeverEchoed(unittest.TestCase):
    def test_unknown_plan_value_not_in_output(self):
        fake = "FAKEKEYPASTEDINPLAN123\n# injected"
        with mock.patch.dict(os.environ, {"COINGECKO_API_PLAN": fake},
                             clear=True):
            c = agent.config_check()
            memo = agent.config_check_memo(c)
        self.assertNotIn("FAKEKEYPASTEDINPLAN123", str(c))
        self.assertNotIn("FAKEKEYPASTEDINPLAN123", memo)
        self.assertNotIn("# injected", memo)
        self.assertTrue(c["warnings"])


class TestCsvFormula(unittest.TestCase):
    def test_leading_space_bom_formula_neutralised(self):
        for cell in (" =2+5", "\t=2+5", "\ufeff=2+5", "  @SUM(A1)"):
            self.assertTrue(agent._csv_cell(cell).startswith("'"), cell)
        self.assertEqual(agent._csv_cell("-10: thin volume"),
                         "-10: thin volume")


class TestWriteOut(unittest.TestCase):
    def test_hardlink_victim_not_truncated(self):
        with tempfile.TemporaryDirectory() as d:
            victim = Path(d) / "victim"; victim.write_text("ORIGINAL")
            link = Path(d) / "hard"; os.link(victim, link)
            with self.assertRaises(SystemExit):
                agent.write_out(str(link), "OVERWRITTEN")
            self.assertEqual(victim.read_text(), "ORIGINAL")

    def test_fifo_refused_not_blocking(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = Path(d) / "fifo"; os.mkfifo(fifo)
            with self.assertRaises(SystemExit):
                agent.write_out(str(fifo), "x")


class TestAuthority(unittest.TestCase):
    def test_invalid_authority_present_but_value_hidden(self):
        self.assertEqual(agent._authority("FreezeAuth111"),
                         "present (invalid format, value not shown)")
        self.assertIsNone(agent._authority(None))
        self.assertIsNone(agent._authority("  "))


if __name__ == "__main__":
    unittest.main()
