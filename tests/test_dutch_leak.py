"""Task C: what the chain alone reveals about nationality group after erasure."""
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import generate_key
from dutch_case import generate_families, RiskScorer
from dutch_case.leak import (analyse, chain_view, distinct_scores, group_by_case, leak_report)
from dutch_case.retention import FLOOR_DAYS, erase_all, reopen, write_aged


class LeakAnalysis(unittest.TestCase):
    def test_analyse_on_a_hand_built_view(self):
        view = {"a": {"score": 1, "decision": "flagged", "top3": None},
                "b": {"score": 1, "decision": "flagged", "top3": None},
                "c": {"score": 2, "decision": "not_flagged", "top3": None},
                "d": {"score": 2, "decision": "not_flagged", "top3": None},
                "e": {"score": 2, "decision": "not_flagged", "top3": None}}
        groups = {"a": "x", "b": "x", "c": "y", "d": "x", "e": "x"}
        r = analyse(view, groups, near=0.6)
        self.assertEqual(r["families"], 5)
        self.assertEqual(r["bins"], 2)
        self.assertEqual(r["unique_n"], 2)                 # score 1 holds only "x"
        self.assertEqual(r["near_unique_n"], 5)            # score 2 is 2/3 x >= 0.6
        self.assertAlmostEqual(r["best_guess_accuracy"], 4 / 5)
        self.assertAlmostEqual(r["baseline_accuracy"], 4 / 5)
        f = analyse(view, groups, flagged_only=True)
        self.assertEqual((f["families"], f["unique_share"]), (2, 1.0))


class LeakOnAnErasedLog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.families, salt = generate_families(n=1000), secrets.token_hex(16)
        log, clock, _ = write_aged(cls.families, RiskScorer(), "full-record", root / "l",
                                   root / "w" / "a.jsonl", generate_key(), salt)
        clock.jump(FLOOR_DAYS)
        cls.h = reopen(log, clock)
        erase_all(cls.h)
        cls.salt = salt
        cls.report = leak_report(cls.h, cls.families, salt)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_the_view_comes_from_the_chain_not_from_content(self):
        self.assertEqual(list((self.h.root / "content").glob("*.json")), [])
        view = chain_view(self.h)
        self.assertEqual(len(view), 1000)
        flagged = [v for v in view.values() if v["decision"] == "flagged"]
        self.assertEqual(len(flagged), 50)
        self.assertTrue(all(v["top3"] and len(v["top3"]) == 3 for v in flagged))
        self.assertTrue(all(v["top3"] is None for v in view.values() if v["decision"] != "flagged"))

    def test_the_score_is_coarse_and_discrete(self):
        # at most 2*2*3*3 = 36 feature combinations, so far fewer scores than families
        self.assertLessEqual(self.report["distinct_scores"], 36)
        self.assertLess(self.report["distinct_scores"], 100)
        self.assertEqual(self.report["distinct_scores"], distinct_scores(chain_view(self.h)))

    def test_scores_beat_the_majority_baseline_and_top3_reveals_flagged_groups(self):
        s = self.report["rows"]
        self.assertGreater(s[("score only", False)]["best_guess_accuracy"],
                           s[("score only", False)]["baseline_accuracy"])
        self.assertGreater(s[("score only", True)]["best_guess_accuracy"],
                           s[("score only", True)]["baseline_accuracy"])
        # the chained reviewer top-3 gives the flagged families' group away
        self.assertEqual(s[("score + reviewer top-3", True)]["best_guess_accuracy"], 1.0)

    def test_group_labels_are_used_only_for_scoring(self):
        groups = group_by_case(self.families, self.salt)
        shuffled = dict(zip(groups, reversed(list(groups.values()))))
        r = analyse(chain_view(self.h), shuffled)
        self.assertLess(r["best_guess_accuracy"],
                        self.report["rows"][("score only", False)]["best_guess_accuracy"])


if __name__ == "__main__":
    unittest.main()
