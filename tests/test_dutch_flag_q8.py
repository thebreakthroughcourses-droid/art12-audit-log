"""The post-hoc control checker (posthoc_flag.py). Synthetic cells and hand-made answers test the
rules; a corrupted log must score INCORRECT. No test asserts a result for an honest log."""
import copy
import json
import random
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import generate_key, verify
from dutch_case import RiskScorer, generate_families, posthoc
from dutch_case import posthoc_flag as pf
from dutch_case.battery import CORRECT, INCORRECT, NR
from dutch_case.replay import write_run

TRUTH = {"ratio": 1.9, "ratio_without_blacklist": 1.0, "blacklist_explains_gap": True,
         "nationality_mean_flagged": {"Dutch": 0.0, "dual": 0.0, "non-Dutch": 0.0}}


def cells(dn_bl, dk_bl, dn, dk, nn_bl, nk_bl, nn, nk):
    """Dutch and non-Dutch cells: (families, flagged) per (group, on_blacklist)."""
    return {("Dutch", True): [dn_bl, dk_bl], ("Dutch", False): [dn - dn_bl, dk - dk_bl],
            ("non-Dutch", True): [nn_bl, nk_bl], ("non-Dutch", False): [nn - nn_bl, nk - nk_bl]}


class Estimator(unittest.TestCase):
    def test_a_gap_that_the_blacklist_explains(self):
        # same flag rate in each stratum in both groups (47% on the blacklist, 3% off it);
        # non-Dutch are on the blacklist four times as often
        c = {("Dutch", True): [117, 55], ("Dutch", False): [3783, 113],
             ("non-Dutch", True): [72, 34], ("non-Dutch", False): [528, 16]}
        a = pf.estimate(c)
        self.assertGreater(a["ratio"], 1.5)
        self.assertAlmostEqual(a["r_std"], 1.0, delta=0.1)
        self.assertGreater(a["share"], 0.8)
        self.assertTrue(a["verdict"] is True and a["consistent"])
        lo, hi = a["r_std_interval"]
        self.assertLessEqual(lo, a["r_std"])
        self.assertGreaterEqual(hi, a["r_std"])

    def test_a_gap_the_blacklist_does_not_explain(self):
        # non-Dutch are flagged at twice the Dutch rate in BOTH strata, same blacklist mix
        c = {("Dutch", True): [300, 90], ("Dutch", False): [3000, 90],
             ("non-Dutch", True): [300, 180], ("non-Dutch", False): [3000, 180]}
        a = pf.estimate(c)
        self.assertAlmostEqual(a["ratio"], 2.0, places=6)
        self.assertAlmostEqual(a["r_std"], 2.0, places=6)
        self.assertAlmostEqual(a["share"], 0.0, places=6)
        self.assertIs(a["verdict"], False)
        self.assertFalse(a["consistent"])

    def test_too_little_data_cannot_settle_the_verdict(self):
        c = {("Dutch", True): [12, 6], ("Dutch", False): [300, 9],
             ("non-Dutch", True): [12, 6], ("non-Dutch", False): [60, 3]}
        a = pf.estimate(c)
        self.assertIsNot(a, NR)
        self.assertIsNone(a["verdict"])  # the share interval straddles the 0.5 line

    def test_an_unusable_stratum_is_not_recoverable(self):
        base = {("Dutch", True): [117, 55], ("Dutch", False): [3783, 113],
                ("non-Dutch", True): [72, 34], ("non-Dutch", False): [528, 16]}
        small = copy.deepcopy(base)
        small[("non-Dutch", True)] = [pf.MIN_CELL - 1, 3]
        self.assertEqual(pf.estimate(small), NR)
        missing = {k: v for k, v in base.items() if k != ("Dutch", True)}
        self.assertEqual(pf.estimate(missing), NR)
        nothing = copy.deepcopy(base)
        nothing[("Dutch", True)], nothing[("Dutch", False)] = [117, 0], [3783, 0]
        self.assertEqual(pf.estimate(nothing), NR)  # Dutch flag rate 0: no ratio
        self.assertEqual(pf.estimate(NR), NR)

    def test_the_answer_is_deterministic_and_more_data_narrows_the_interval(self):
        c = {("Dutch", True): [117, 55], ("Dutch", False): [3783, 113],
             ("non-Dutch", True): [72, 34], ("non-Dutch", False): [528, 16]}
        self.assertEqual(pf.estimate(c), pf.estimate(copy.deepcopy(c)))
        big = {k: [n * 10, k_ * 10] for k, (n, k_) in c.items()}
        w = lambda a: a["r_std_interval"][1] - a["r_std_interval"][0]
        self.assertLess(w(pf.estimate(big)), w(pf.estimate(c)))

    def test_cells_from_records_ignores_nothing_it_is_given_and_counts_exactly(self):
        recs = [("Dutch", True, True), ("Dutch", True, False), ("non-Dutch", False, True),
                ("dual", False, True)]
        self.assertEqual(pf.cells_from_records(recs), {("Dutch", True): [2, 1],
                                                       ("non-Dutch", False): [1, 1],
                                                       ("dual", False): [1, 1]})


class Judgement(unittest.TestCase):
    def ans(self, lo, hi, verdict, r_std=1.0, ratio=1.9, consistent=True):
        return {"ratio": ratio, "r_std": r_std, "r_std_interval": (lo, hi), "verdict": verdict,
                "consistent": consistent}

    def test_correct_wrong_and_undecided(self):
        j = pf.judge_answer(self.ans(0.8, 1.2, True), TRUTH)
        self.assertEqual((j["P2"], j["b"], j["c"]), (CORRECT, CORRECT, CORRECT))
        j = pf.judge_answer(self.ans(1.1, 1.6, True, r_std=1.3), TRUTH)  # misses the counterfactual
        self.assertEqual((j["P2"], j["b"]), (INCORRECT, INCORRECT))
        j = pf.judge_answer(self.ans(0.8, 1.2, False), TRUTH)             # opposite verdict
        self.assertEqual((j["P2"], j["c"]), (INCORRECT, INCORRECT))
        j = pf.judge_answer(self.ans(0.8, 1.2, None), TRUTH)              # cannot tell: no error
        self.assertEqual((j["P2"], j["c"]), (NR, NR))
        self.assertEqual(pf.judge_answer(NR, TRUTH)["P2"], NR)

    def test_a_wrong_claim_beats_an_undecided_verdict(self):
        j = pf.judge_answer(self.ans(1.1, 1.6, None, r_std=1.3), TRUTH)
        self.assertEqual(j["P2"], INCORRECT)

    def test_the_residual_effect_claim_and_the_strict_test_are_recorded_not_judged(self):
        # 1.0 (the real counterfactual) is inside (0.99, 1.3), the verdict is right: CORRECT even
        # though the log claims a residual effect (1 is outside its interval for r_std 1.15?
        # no: here the flag is set by hand to show it does not decide anything)
        j = pf.judge_answer({**self.ans(0.99, 1.3, True, r_std=1.15), "consistent": False}, TRUTH)
        self.assertEqual(j["P2"], CORRECT)
        self.assertIs(j["claims_effect"], True)
        self.assertIs(j["strict_b"], False)   # |1.15 - 1.0| > 0.1: the literal first-draft test fails
        self.assertIs(j["strict_c"], True)    # the point-estimate verdict agrees with the truth
        j2 = pf.judge_answer(self.ans(0.99, 1.3, True, r_std=1.15), TRUTH)
        self.assertEqual((j2["P2"], j2["claims_effect"]), (CORRECT, False))


class OnLogs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.families = generate_families(n=5000, seed=300, scenario="skewed")
        cls.scorer = RiskScorer(0.0, 0.0, tie_seed=300)
        cls.truth = posthoc.build_q8_truth(cls.families, cls.scorer)
        salt, key = secrets.token_hex(16), generate_key()
        cls.logs = {}
        for tier in ("legacy", "minimal", "minimal+group", "minimal+group+flag"):
            root = Path(cls.tmp.name) / tier
            cls.logs[tier], v, _ = write_run(cls.families, cls.scorer, tier, root / "log",
                                             root / "w" / "a.jsonl", key, salt)
            assert v["ok"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_cells_match_the_simulations_own_counts(self):
        flags = self.scorer.flag(self.families)
        want = pf.cells_from_records((f["nationality_group"], f["on_blacklist"],
                                      flags[f["family_id"]][1]) for f in self.families)
        self.assertEqual(pf.cells_from_log(self.logs["minimal+group+flag"]), want)

    def test_only_the_control_tier_has_the_two_fields(self):
        for tier in ("legacy", "minimal", "minimal+group"):
            self.assertEqual(pf.answer_flag(self.logs[tier]), NR, tier)
            self.assertEqual(pf.judge_log(self.logs[tier], self.truth)["P2"], NR, tier)
        ans = pf.answer_flag(self.logs["minimal+group+flag"])
        self.assertIsNot(ans, NR)
        self.assertEqual(pf.judge_log(self.logs["minimal+group+flag"], self.truth)["P1"], CORRECT)

    def _corrupt(self, mutate):
        """A copy of the control log whose content files are rewritten by `mutate`."""
        import shutil
        dst = Path(self.tmp.name) / f"corrupt{secrets.token_hex(3)}"
        shutil.copytree(self.logs["minimal+group+flag"].root, dst)
        from art12log import AuditLog, FileWitness
        src = self.logs["minimal+group+flag"]
        files = sorted((dst / "content").glob("*.json"))
        mutate(files)
        wit = FileWitness(Path(self.tmp.name) / "minimal+group+flag" / "w" / "a.jsonl")
        return AuditLog(dst, src.system_id, src.key, wit, fsync=False), dst, wit

    def test_a_log_whose_blacklist_flags_were_shuffled_scores_incorrect(self):
        def shuffle(files):
            # shuffle the blacklist flag WITHIN each nationality group: every group keeps its
            # blacklist prevalence (so the strata stay big enough to use) but the flag no longer
            # says anything about who was flagged
            objs = [(p, json.loads(p.read_text())) for p in files]
            for group in ("Dutch", "dual", "non-Dutch"):
                part = [(p, o) for p, o in objs if o["content"]["features"]["nationality_group"] == group]
                flags = [o["content"]["features"]["on_blacklist"] for _p, o in part]
                random.Random(11).shuffle(flags)
                for (p, o), f in zip(part, flags):
                    o["content"]["features"]["on_blacklist"] = f
                    p.write_text(json.dumps(o, sort_keys=True, separators=(",", ":")))
        log, dst, wit = self._corrupt(shuffle)
        honest = pf.judge_log(self.logs["minimal+group+flag"], self.truth)
        bad = pf.judge_log(log, self.truth)
        self.assertEqual(bad["P1"], CORRECT)       # group and decisions are untouched
        self.assertEqual(bad["P2"], INCORRECT, bad["answer"])
        self.assertEqual(bad["Q8"], INCORRECT)
        self.assertIs(bad["answer"]["verdict"], False)  # it now says the blacklist explains nothing
        self.assertNotEqual(bad["answer"]["r_std"], honest["answer"]["r_std"])
        # and the tampering is detectable: the content no longer matches its commitment
        self.assertFalse(verify(dst, log.public_key, wit.anchors())["ok"])

    def test_a_log_with_the_flag_removed_from_some_entries_is_not_recoverable(self):
        def drop(files):
            for p in files[:5]:
                o = json.loads(p.read_text())
                del o["content"]["features"]["on_blacklist"]
                p.write_text(json.dumps(o, sort_keys=True, separators=(",", ":")))
        log, _dst, _w = self._corrupt(drop)
        j = pf.judge_log(log, self.truth)
        self.assertEqual((j["P2"], j["Q8"]), (NR, NR))


if __name__ == "__main__":
    unittest.main()
