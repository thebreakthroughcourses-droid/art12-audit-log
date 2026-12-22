"""The post-hoc control row in the Q8 table of run_tiers and in the demo."""
import contextlib
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dutch_case import demo, posthoc, posthoc_flag, run_tiers
from dutch_case.battery import CORRECT, INCORRECT, NR

N = 600
CONTROL = posthoc_flag.CONTROL_TIER + "*"


def counts(rows, part):
    c = [r[part] for r in rows]
    return f"{c.count(CORRECT)}/{c.count(INCORRECT)}/{c.count(NR)}"


class RunTiersTable(unittest.TestCase):
    def fake(self, seeds=2):
        row = {"P1": CORRECT, "P2": CORRECT, "Q8": CORRECT, "chain_ok": True}
        per_tier = {t: [dict(row) for _ in range(seeds)] for t in
                    ("legacy", "minimal", "minimal+group", "full-record")}
        truths = [{"ratio": 2.0, "ratio_without_blacklist": 1.0, "blacklist_explains_gap": True}
                  for _ in range(seeds)]
        ctl = [{"P1": CORRECT, "P2": NR, "Q8": NR, "chain_ok": True, "strict_b": True,
                "strict_c": True, "claims_effect": False},
               {"P1": CORRECT, "P2": INCORRECT, "Q8": INCORRECT, "chain_ok": True,
                "strict_b": False, "strict_c": True, "claims_effect": True}][:seeds]
        return per_tier, truths, ctl

    def test_five_rows_with_the_control_marked_post_hoc(self):
        per_tier, truths, ctl = self.fake()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run_tiers.show_q8(per_tier, truths, ctl)
        text = buf.getvalue()
        rows = {ln.split()[0]: ln.split()[1:] for ln in text.splitlines()
                if ln.split() and ln.split()[0] in list(per_tier) + [CONTROL]}
        self.assertEqual(list(rows), ["legacy", "minimal", "minimal+group", "full-record", CONTROL])
        self.assertEqual(rows[CONTROL][:3], ["2/0/0", "0/1/1", "0/1/1"])
        self.assertIn("POST-HOC control tier", text)
        self.assertIn("the log claimed a residual group effect in 1/2", text)
        self.assertIn("passed in 1/2 seeds", text)

    def test_without_a_control_the_table_is_the_old_four_rows(self):
        per_tier, truths, _ = self.fake()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run_tiers.show_q8(per_tier, truths)
        self.assertNotIn("minimal+group+flag", buf.getvalue())


class DemoRow(unittest.TestCase):
    def test_the_demo_prints_the_control_row_the_checker_returns(self):
        lines = []
        res = demo.run_demo(N, 1, out=lines.append)
        self.assertTrue(res["ok"])
        i = next(k for k, ln in enumerate(lines) if ln.startswith("2/4"))
        j = next(k for k, ln in enumerate(lines) if k > i and ln.startswith("[q8"))
        printed = {ln.split()[0]: ln.split()[1:] for ln in lines[i + 2:j] if ln.strip()
                   and not ln.startswith("*")}
        direct, _ = posthoc_flag.run_q8_flag(seeds=range(1), n=N)
        self.assertEqual(printed[CONTROL][:3], [counts(direct, p) for p in ("P1", "P2", "Q8")])
        for tier in ("legacy", "minimal", "minimal+group", "full-record"):
            self.assertIn(tier, printed)  # the earlier rows are still there
        self.assertTrue(any(ln.startswith("* post-hoc control tier") for ln in lines[i:j + 1]))


if __name__ == "__main__":
    unittest.main()
