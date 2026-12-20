"""The demo's printed numbers are cross-checked against direct calls of the real functions."""
import ast
import re
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from art12log import generate_key
from dutch_case import RiskScorer, demo, generate_families, posthoc
from dutch_case.battery import CORRECT, INCORRECT, NR, run_battery
from dutch_case.replay import write_run
from dutch_case.retention import FLOOR_DAYS, battery_before_after
from dutch_case.truth import build_truth

N, SEEDS = 600, 1


def cell(res):
    return f"{res[CORRECT]}/{res[INCORRECT]}/{res[NR]}"


def rows(lines, start, stop):
    """{first token: remaining tokens} for the lines between a header and a footer."""
    i = next(k for k, ln in enumerate(lines) if ln.startswith(start))
    j = next(k for k, ln in enumerate(lines) if k > i and ln.startswith(stop))
    return {ln.split()[0]: ln.split()[1:] for ln in lines[i + 2:j] if ln.strip()}


class DemoPrintsWhatTheFunctionsReturn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = []
        cls.res = demo.run_demo(N, SEEDS, out=cls.lines.append)

    def test_the_four_sections_print_in_order_with_the_family_count_and_warning(self):
        heads = [i for i, ln in enumerate(self.lines) if re.match(r"[1-4]/4 ", ln)]
        self.assertEqual([self.lines[i][:3] for i in heads], ["1/4", "2/4", "3/4", "4/4"])
        self.assertEqual(self.lines[0], f"families: {N}")
        self.assertTrue(self.lines[1].startswith("WARNING"))
        self.assertTrue(self.res["ok"])

    def test_tier_table_cells_equal_direct_battery_runs(self):
        printed = rows(self.lines, "1/4", "[tiers")
        families, scorer, salt = generate_families(n=N, scenario="equal"), RiskScorer(), "s"
        checks = 0
        for tier, q in (("full-record", "Q4"), ("minimal+group", "Q5"), ("legacy", "Q2"),
                        ("full-record", "Q1")):
            with tempfile.TemporaryDirectory() as tmp:
                log, _, _ = write_run(families, scorer, tier, Path(tmp) / "l",
                                      Path(tmp) / "w" / "a.jsonl", generate_key(), salt)
                direct = run_battery(log, build_truth(families, scorer, tier, salt))
            col = int(q[1:]) - 1
            self.assertEqual(printed[tier][col], cell(direct[q]), (tier, q))
            checks += 1
        self.assertGreaterEqual(checks, 3)

    def test_q8_row_equals_a_direct_run_q8(self):
        printed = rows(self.lines, "2/4", "[q8")
        per_tier, _ = posthoc.run_q8(seeds=range(SEEDS), n=N)
        for tier in ("full-record", "minimal+group", "legacy"):
            want = []
            for part in ("P1", "P2", "Q8"):
                c = [r[part] for r in per_tier[tier]]
                want.append(f"{c.count(CORRECT)}/{c.count(INCORRECT)}/{c.count(NR)}")
            self.assertEqual(printed[tier][:3], want, tier)

    def test_erasure_section_equals_direct_erasure(self):
        fams = generate_families(n=N, scenario="equal")
        with tempfile.TemporaryDirectory() as tmp:
            r = battery_before_after(fams, RiskScorer(), secrets.token_hex(16), generate_key(),
                                     Path(tmp) / "l", Path(tmp) / "w" / "a.jsonl")
        text = "\n".join(self.lines)
        self.assertIn(f"day {FLOOR_DAYS - 1}: erasure refused: {r['refusal_message']}", text)
        self.assertIn(f"day {FLOOR_DAYS}: {r['erased']} decisions erased", text)
        v = r["verified_after"]
        self.assertIn(f"after: yes ({v['entries']} entries, {v['erased_refs']} erased refs)", text)
        printed = rows(self.lines, "3/4", "[erasure")
        for q, (before, after) in {q: (r["before"][q], r["after"][q]) for q in r["after"]}.items():
            self.assertEqual(printed[q][:2], [cell(before), cell(after)], q)
            self.assertEqual(printed[q][2], "yes" if after[NR] == 0 else "no", q)

    def test_evidence_section_tree_size_matches_chain_entries_and_the_verifier_runs(self):
        scorer = RiskScorer()
        want_size = N + scorer.capacity(N)  # scorer entries + one reviewer entry per flag
        head = next(ln for ln in self.lines if ln.startswith("4/4"))
        self.assertIn(f"tree size {want_size},", head)
        self.assertEqual(self.res["evidence"]["stats"]["tree_size"], want_size)
        self.assertEqual((self.res["evidence"]["ok_rc"], self.res["evidence"]["ok_first"]),
                         (0, ["OK"]))
        self.assertEqual((self.res["evidence"]["bad_rc"], self.res["evidence"]["bad_first"]),
                         (1, ["FAIL"]))

    def test_exit_status_follows_the_demos_own_checks(self):
        self.assertEqual(demo.main(["--families", "300", "--seeds", "1"]), 0)


class Options(unittest.TestCase):
    def test_defaults_and_full(self):
        self.assertEqual(demo.parse([]), (demo.DEFAULT_FAMILIES, demo.DEFAULT_SEEDS))
        self.assertEqual(demo.parse(["--full"]), (5000, demo.FULL_SEEDS))
        self.assertEqual(demo.parse(["--families", "200"]), (200, demo.DEFAULT_SEEDS))
        self.assertEqual(demo.parse(["--full", "--seeds", "2"]), (5000, 2))


class NoTypedNumbers(unittest.TestCase):
    def test_demo_source_has_no_numeric_literals_beyond_defaults_and_layout(self):
        tree = ast.parse((REPO / "dutch_case" / "demo.py").read_text())
        layout = set()  # column widths and the salt length are not results
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                    and n.func.attr in ("rjust", "token_hex"):
                layout |= {id(a) for a in n.args}
        nums = {n.value for n in ast.walk(tree)
                if isinstance(n, ast.Constant) and isinstance(n.value, (int, float))
                and not isinstance(n.value, bool) and id(n) not in layout}
        self.assertEqual(nums - {0, 1, 3, 20, 1000}, set())


if __name__ == "__main__":
    unittest.main()
