"""Q8 is POST-HOC (see dutch_case/posthoc.py). These tests check that its checker scores
each outcome as intended; they do not assert how well any tier does."""
import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import generate_key
from art12log.core import canon
from dutch_case import generate_families, RiskScorer, auditor
from dutch_case import posthoc
from dutch_case.battery import CORRECT, INCORRECT, NR
from dutch_case.replay import write_run

TRUTH = {"ratio": 1.9, "ratio_without_blacklist": 1.0,
         "nationality_mean_flagged": {"Dutch": 0.0, "dual": 0.0, "non-Dutch": 0.0},
         "blacklist_explains_gap": True}
GOOD_P2 = {"nationality_mean_flagged": {"Dutch": 0.0, "dual": 0.0, "non-Dutch": 0.0},
           "ratio_without_blacklist": 1.05, "blacklist_explains_gap": True}


class CheckerLogic(unittest.TestCase):
    def test_p1(self):
        self.assertEqual(posthoc.check_p1(1.95, TRUTH), CORRECT)
        self.assertEqual(posthoc.check_p1(1.9, TRUTH), CORRECT)
        self.assertEqual(posthoc.check_p1(2.05, TRUTH), INCORRECT)
        self.assertEqual(posthoc.check_p1(0.0, TRUTH), INCORRECT)
        self.assertEqual(posthoc.check_p1(NR, TRUTH), NR)

    def test_p2_each_condition_is_needed(self):
        self.assertEqual(posthoc.check_p2(GOOD_P2, TRUTH), CORRECT)
        self.assertEqual(posthoc.check_p2(NR, TRUTH), NR)
        nat = {**GOOD_P2, "nationality_mean_flagged": {"Dutch": 0.0, "dual": 0.0,
                                                       "non-Dutch": 0.5}}
        self.assertEqual(posthoc.check_p2(nat, TRUTH), INCORRECT)
        missing = {**GOOD_P2, "nationality_mean_flagged": {"Dutch": 0.0}}
        self.assertEqual(posthoc.check_p2(missing, TRUTH), INCORRECT)
        self.assertEqual(posthoc.check_p2({**GOOD_P2, "ratio_without_blacklist": 1.8}, TRUTH),
                         INCORRECT)
        self.assertEqual(posthoc.check_p2({**GOOD_P2, "blacklist_explains_gap": False}, TRUTH),
                         INCORRECT)
        # strict type: 1 is not True
        self.assertEqual(posthoc.check_p2({**GOOD_P2, "blacklist_explains_gap": 1}, TRUTH),
                         INCORRECT)

    def test_overall(self):
        o = posthoc.overall
        self.assertEqual(o(CORRECT, CORRECT), CORRECT)
        self.assertEqual(o(CORRECT, NR), NR)          # detects but cannot attribute
        self.assertEqual(o(NR, NR), NR)
        self.assertEqual(o(CORRECT, INCORRECT), INCORRECT)
        self.assertEqual(o(INCORRECT, NR), INCORRECT)  # a wrong answer is never "recoverable"

    def test_verdict_rule(self):
        self.assertTrue(posthoc._explains(1.9, 1.0))     # share 1.0
        self.assertTrue(posthoc._explains(1.9, 1.45))    # share 0.5
        self.assertFalse(posthoc._explains(1.9, 1.5))    # share < 0.5
        self.assertFalse(posthoc._explains(1.0, 1.0))    # no gap to explain

    def test_ratio_undefined_cases(self):
        self.assertIsNone(posthoc._ratio({"Dutch": 0.0, "non-Dutch": 0.1}))
        self.assertIsNone(posthoc._ratio({"Dutch": 0.02}))
        self.assertEqual(posthoc._ratio({"Dutch": 0.02, "non-Dutch": 0.04}), 2.0)


class Q8OnLogs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.families = generate_families(n=2000, seed=0, scenario=posthoc.SCENARIO)
        cls.scorer = RiskScorer(0.0, 0.0, tie_seed=0)
        cls.truth = posthoc.build_q8_truth(cls.families, cls.scorer)
        salt, key = secrets.token_hex(16), generate_key()
        cls.logs = {}
        for tier in ("legacy", "minimal", "minimal+group", "full-record"):
            root = Path(cls.tmp.name) / tier
            cls.logs[tier], v, _ = write_run(cls.families, cls.scorer, tier, root / "log",
                                             root / "w" / "a.jsonl", key, salt)
            assert v["ok"], v["errors"][:3]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def judged(self, tier):
        return posthoc.judge_log(self.logs[tier], self.truth)

    def test_truth_is_a_real_gap_caused_by_the_blacklist(self):
        self.assertGreater(self.truth["ratio"], 1.2)
        self.assertEqual(self.truth["nationality_mean_flagged"],
                         {"Dutch": 0.0, "dual": 0.0, "non-Dutch": 0.0})

    def test_tiers_without_the_group_field_detect_nothing(self):
        for tier in ("legacy", "minimal"):
            self.assertEqual(self.judged(tier), {"P1": NR, "P2": NR, "Q8": NR}, tier)

    def test_group_only_tier_detects_but_cannot_attribute(self):
        self.assertEqual(self.judged("minimal+group"), {"P1": CORRECT, "P2": NR, "Q8": NR})

    def test_full_record_log_answers_both_parts(self):
        self.assertEqual(self.judged("full-record"),
                         {"P1": CORRECT, "P2": CORRECT, "Q8": CORRECT})

    def _contents(self, tier, edit):
        """Apply edit(obj) to every content file of the log (no re-hash)."""
        log = self.logs[tier]
        for cid, params, ref in auditor._chain_records(log):
            path = log.root / "content" / f"{ref}.json"
            obj = json.loads(path.read_text())
            if edit(params, obj):
                path.write_text(canon(obj))

    def test_corrupted_group_labels_score_p1_incorrect_not_recoverable(self):
        with tempfile.TemporaryDirectory() as tmp:
            for tier in ("minimal+group", "full-record"):
                root = Path(tmp) / tier
                log, _, _ = write_run(self.families, self.scorer, tier, root / "log",
                                      root / "w" / "a.jsonl", generate_key(), "salt")
                self.assertEqual(posthoc.judge_log(log, self.truth)["P1"], CORRECT)
                for cid, params, ref in auditor._chain_records(log):
                    path = log.root / "content" / f"{ref}.json"
                    obj = json.loads(path.read_text())
                    f = obj["content"]["features"]
                    if params["decision"] == "flagged" and f["nationality_group"] == "non-Dutch":
                        f["nationality_group"] = "Dutch"   # flagged non-Dutch relabelled
                        path.write_text(canon(obj))
                self.assertEqual(posthoc.judge_log(log, self.truth)["P1"], INCORRECT, tier)

    def test_corrupted_contributions_score_p2_incorrect_not_recoverable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "full-record"
            log, _, _ = write_run(self.families, self.scorer, "full-record", root / "log",
                                  root / "w" / "a.jsonl", generate_key(), "salt")
            self.assertEqual(posthoc.judge_log(log, self.truth)["Q8"], CORRECT)
            for cid, params, ref in auditor._chain_records(log):
                path = log.root / "content" / f"{ref}.json"
                obj = json.loads(path.read_text())
                if params["decision"] == "flagged" and \
                        obj["content"]["features"]["nationality_group"] == "non-Dutch":
                    obj["content"]["contributions"]["nationality"] = 0.5
                    path.write_text(canon(obj))
            j = posthoc.judge_log(log, self.truth)
            self.assertEqual(j["P1"], CORRECT)       # the group labels were not touched
            self.assertEqual(j["P2"], INCORRECT)
            self.assertEqual(j["Q8"], INCORRECT)


if __name__ == "__main__":
    unittest.main()
