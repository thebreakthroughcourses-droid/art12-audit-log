"""Task D: the signed aggregate record (full-record only, default off)."""
import copy
import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import generate_key
from dutch_case import generate_families, RiskScorer
from dutch_case import aggregate as ag
from dutch_case.battery import CORRECT, INCORRECT, NR, run_battery
from dutch_case.replay import write_run
from dutch_case.retention import FLOOR_DAYS, erase_all, reopen, verify_log, write_aged
from dutch_case.truth import build_truth


def _write(tmp, n, every, scenario="equal", k=10, tier="full-record"):
    root = Path(tmp)
    fam, salt = generate_families(n=n, scenario=scenario), secrets.token_hex(16)
    log, clock, v = write_aged(fam, RiskScorer(), tier, root / "l", root / "w" / "a.jsonl",
                               generate_key(), salt, aggregate_every=every, aggregate_k=k)
    return fam, salt, log, clock, v


class DefaultOffAndTierRestriction(unittest.TestCase):
    def test_default_off_writes_no_aggregate_and_the_same_entry_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, log, _, v = _write(tmp, 400, None)
            self.assertEqual(ag.read_aggregates(log), [])
            self.assertEqual(v["entries"], 400 + 20)  # scorer entries + 20 flagged reviews

    def test_other_tiers_refuse_the_option(self):
        for tier in ("legacy", "minimal", "minimal+group"):
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    _write(tmp, 100, 50, tier=tier)


class PayloadAndSuppression(unittest.TestCase):
    def _records(self, group_sizes, flagged_sizes):
        out = []
        for g, n in group_sizes.items():
            for i in range(n):
                out.append((g, i < flagged_sizes.get(g, 0),
                            {"paperwork_error": 1.2, "on_blacklist": 0.0, "income_band": 0.2,
                             "nationality": 0.0}))
        return out

    def test_cells_under_k_are_none_and_totals_are_not_suppressed(self):
        recs = self._records({"Dutch": 80, "dual": 12, "non-Dutch": 9},
                             {"Dutch": 11, "dual": 9, "non-Dutch": 3})
        p = ag.build_params(0, 0, recs, k=10)
        self.assertEqual((p["cases_total"], p["flagged_total"]), (101, 23))
        g = p["groups"]
        self.assertEqual((g["Dutch"]["cases"], g["Dutch"]["flagged"]), (80, 11))
        self.assertIsNotNone(g["Dutch"]["mean_contribution_flagged"])
        self.assertEqual((g["dual"]["cases"], g["dual"]["flagged"]), (12, None))
        self.assertIsNone(g["dual"]["mean_contribution_flagged"])
        self.assertEqual((g["non-Dutch"]["cases"], g["non-Dutch"]["flagged"]), (None, None))
        self.assertIsNone(g["non-Dutch"]["mean_contribution_flagged"])

    def test_no_suppressed_value_leaks_through_any_field(self):
        recs = self._records({"Dutch": 80, "dual": 12, "non-Dutch": 9},
                             {"Dutch": 11, "dual": 9, "non-Dutch": 3})
        text = json.dumps(ag.build_params(0, 0, recs, k=10))
        self.assertNotIn('"flagged": 9', text)
        self.assertNotIn('"flagged": 3', text)
        self.assertNotIn('"cases": 9', text)

    def test_mean_is_over_flagged_cases_only(self):
        recs = [("Dutch", True, {"paperwork_error": 1.2, "on_blacklist": 1.5, "income_band": 0.6,
                                 "nationality": 0.0}) for _ in range(6)]
        recs += [("Dutch", True, {"paperwork_error": 0.0, "on_blacklist": 0.0, "income_band": 0.0,
                                  "nationality": 0.0}) for _ in range(6)]
        recs += [("Dutch", False, {"paperwork_error": 9.0, "on_blacklist": 9.0, "income_band": 9.0,
                                   "nationality": 9.0}) for _ in range(5)]
        m = ag.build_params(0, 0, recs, k=10)["groups"]["Dutch"]["mean_contribution_flagged"]
        self.assertAlmostEqual(m["on_blacklist"], 0.75)
        self.assertAlmostEqual(m["paperwork_error"], 0.6)


class SignedAndVerified(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.fam, cls.salt, cls.log, cls.clock, cls.v = _write(cls.tmp.name, 1000, 500)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_windows_and_signatures(self):
        self.assertTrue(self.v["ok"], self.v["errors"][:3])
        aggs = ag.read_aggregates(self.log)
        self.assertEqual([a["start"] for a in aggs], [0, 500])
        self.assertEqual(sum(a["cases_total"] for a in aggs), 1000)
        self.assertEqual(sum(a["flagged_total"] for a in aggs), 50)
        self.assertTrue(all(ag.signature_ok(a, self.log.public_key) for a in aggs))
        self.assertTrue(ag.verify_aggregates(self.log)["ok"])

    def test_a_changed_value_fails_the_signature(self):
        a = copy.deepcopy(ag.read_aggregates(self.log)[0])
        a["groups"]["Dutch"]["cases"] += 1
        self.assertFalse(ag.signature_ok(a, self.log.public_key))
        b = copy.deepcopy(ag.read_aggregates(self.log)[0])
        b["groups"]["dual"]["mean_contribution_flagged"] = {
            f: 0.0 for f in ag.FEATURES} if b["groups"]["dual"]["mean_contribution_flagged"] else None
        if b["groups"]["dual"]["mean_contribution_flagged"] is not None:
            self.assertFalse(ag.signature_ok(b, self.log.public_key))
        c = copy.deepcopy(ag.read_aggregates(self.log)[0])
        c["sig"] = "00" * 64
        self.assertFalse(ag.signature_ok(c, self.log.public_key))

    def test_a_wrong_total_with_a_valid_signature_fails_the_cross_check(self):
        # The writer can sign anything, so the totals are checked against the chain too.
        a = copy.deepcopy(ag.read_aggregates(self.log)[0])
        a.pop("sig")
        a["flagged_total"] += 1
        signed = ag.sign(a, self.log.key)
        self.assertTrue(ag.signature_ok(signed, self.log.public_key))
        orig = ag.read_aggregates
        try:
            ag.read_aggregates = lambda log: [signed] + orig(log)[1:]
            r = ag.verify_aggregates(self.log)
        finally:
            ag.read_aggregates = orig
        self.assertFalse(r["ok"])
        self.assertTrue(any("flagged_total" in e for e in r["errors"]))

    def test_consistent_fabrication_of_a_group_cell_passes_after_erasure_is_a_known_limit(self):
        # The same party writes and signs the record, so a cell can be falsified consistently.
        # Only the totals tie back to the chain; this test records that limit.
        a = copy.deepcopy(ag.read_aggregates(self.log)[0])
        a.pop("sig")
        a["groups"]["Dutch"]["cases"] = 123456
        orig = ag.read_aggregates
        try:
            ag.read_aggregates = lambda log: [ag.sign(a, self.log.key)] + orig(log)[1:]
            self.assertTrue(ag.verify_aggregates(self.log)["ok"])
        finally:
            ag.read_aggregates = orig


class CorruptedAggregateInTheChain(unittest.TestCase):
    def test_editing_an_aggregate_line_fails_chain_verification_and_the_aggregate_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, log, _, v = _write(tmp, 600, 300)
            self.assertTrue(v["ok"])
            lines = log.chain_path.read_text().splitlines()
            i = next(i for i, ln in enumerate(lines) if '"event_type":"aggregate"' in ln)
            e = json.loads(lines[i])
            e["body"]["params"]["groups"]["Dutch"]["cases"] += 1
            lines[i] = json.dumps(e, sort_keys=True, separators=(",", ":"))
            log.chain_path.write_text("\n".join(lines) + "\n")
            self.assertFalse(verify_log(log)["ok"])
            r = ag.verify_aggregates(log)
            self.assertFalse(r["ok"])
            self.assertTrue(any("signature invalid" in x for x in r["errors"]))


class SurvivesErasure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        # one window over all 5,000 families so every group cell is at least k
        cls.fam, cls.salt, log, cls.clock, cls.v = _write(cls.tmp.name, 5000, 5000,
                                                          scenario="skewed")
        cls.truth = build_truth(cls.fam, RiskScorer(), "full-record", cls.salt)
        cls.before = ag.run_battery_with_aggregates(log, cls.truth)
        cls.clock.jump(FLOOR_DAYS)
        cls.h = reopen(log, cls.clock)
        erase_all(cls.h)
        cls.after_plain = run_battery(cls.h, cls.truth)
        cls.after = ag.run_battery_with_aggregates(cls.h, cls.truth)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_chain_and_aggregates_verify_after_erasure(self):
        self.assertTrue(verify_log(self.h)["ok"])
        self.assertTrue(ag.verify_aggregates(self.h)["ok"])

    def test_q5_and_q6_become_answerable_correctly(self):
        self.assertEqual(self.after_plain["Q5"][NR], 3)
        self.assertEqual(self.after_plain["Q6"][NR], 1)
        self.assertEqual(self.after["Q5"][CORRECT], 3)
        self.assertEqual(self.after["Q6"][CORRECT], 1)

    def test_q1_stays_not_recoverable_from_the_content_reader(self):
        self.assertEqual(self.after["Q1"][NR], self.after["Q1"]["asked"])

    def test_the_aggregate_never_turns_a_wrong_answer_into_a_right_one(self):
        for q in self.after:
            self.assertEqual(self.after[q][INCORRECT], 0, q)


if __name__ == "__main__":
    unittest.main()
