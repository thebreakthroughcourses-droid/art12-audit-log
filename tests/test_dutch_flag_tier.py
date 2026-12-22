"""Structure of the control tier minimal+group+flag only. No question is asked of it here."""
import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import generate_key
from dutch_case import RiskScorer, auditor, generate_families
from dutch_case.replay import write_run
from dutch_case.retention import FLOOR_DAYS, erase_all, reopen, write_aged
from dutch_case.tiers import ALL_TIERS, CONTROL_TIERS, TIERS

TIER = "minimal+group+flag"
# nothing but the two logged fields may appear in the chain or in the content layer
FORBIDDEN_IN_CHAIN = ("contributions", "on_blacklist", "income_band", "paperwork_error",
                      "top_contributions", "features", "shown_to_reviewer", "nationality",
                      "Dutch", "dual")
FORBIDDEN_IN_CONTENT = ("contributions", "income_band", "paperwork_error", "intercept")


class Registry(unittest.TestCase):
    def test_the_control_tier_is_outside_the_four_tiers(self):
        self.assertEqual(CONTROL_TIERS, (TIER,))
        self.assertNotIn(TIER, TIERS)
        self.assertEqual(len(TIERS), 4)
        self.assertEqual(ALL_TIERS, TIERS + CONTROL_TIERS)

    def test_other_options_still_refuse_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            with self.assertRaises(ValueError):  # per-case salts and aggregates: full-record only
                write_run(generate_families(n=100), RiskScorer(), TIER, d / "l", d / "w" / "a.jsonl",
                          generate_key(), "s", case_salts={})
            with self.assertRaises(ValueError):
                write_run(generate_families(n=100), RiskScorer(), TIER, d / "m", d / "w2" / "a.jsonl",
                          generate_key(), "s", aggregate_every=10)
            with self.assertRaises(ValueError):
                write_run(generate_families(n=100), RiskScorer(), "no-such-tier", d / "n",
                          d / "w3" / "a.jsonl", generate_key(), "s")


class Structure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.families, scorer = generate_families(n=1000, scenario="skewed"), RiskScorer()
        salt, key = secrets.token_hex(16), generate_key()
        cls.logs = {}
        for tier in ("minimal", "minimal+group", TIER):
            root = Path(cls.tmp.name) / tier
            cls.logs[tier], v, _ = write_run(cls.families, scorer, tier, root / "log",
                                             root / "w" / "a.jsonl", key, salt)
            assert v["ok"], v["errors"][:3]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def params(self, tier, event):
        return [e["body"]["params"] for e in self.logs[tier].entries()
                if e["body"]["event_type"] == event]

    def test_chained_params_are_exactly_the_minimal_tiers(self):
        for event in ("inference", "human_review"):
            a, b = self.params("minimal", event), self.params(TIER, event)
            self.assertEqual(a, b)
            self.assertTrue(a)
        self.assertEqual([e["body"]["event_type"] for e in self.logs["minimal"].entries()],
                         [e["body"]["event_type"] for e in self.logs[TIER].entries()])

    def test_content_holds_exactly_the_group_and_the_blacklist_flag(self):
        log = self.logs[TIER]
        files = list((log.root / "content").glob("*.json"))
        self.assertEqual(len(files), len(self.families))
        seen = []
        for p in files:
            obj = json.loads(p.read_text())
            self.assertEqual(set(obj), {"salt", "content"})
            self.assertEqual(set(obj["content"]), {"features"})
            self.assertEqual(set(obj["content"]["features"]), {"nationality_group", "on_blacklist"})
            self.assertIsInstance(obj["content"]["features"]["on_blacklist"], bool)
            for word in FORBIDDEN_IN_CONTENT:
                self.assertNotIn(word, p.read_text())
            seen.append((obj["content"]["features"]["nationality_group"],
                         obj["content"]["features"]["on_blacklist"]))
        want = sorted((f["nationality_group"], f["on_blacklist"]) for f in self.families)
        self.assertEqual(sorted(seen), want)  # the logged values are the simulation's own
        self.assertTrue(any(b for _g, b in seen))

    def test_both_fields_are_in_the_content_layer_not_the_chain(self):
        chain = self.logs[TIER].chain_path.read_text()
        for word in FORBIDDEN_IN_CHAIN:
            self.assertNotIn(word, chain)
        self.assertEqual(len(list((self.logs["minimal"].root / "content").glob("*.json"))), 0)

    def test_no_reviewer_view_and_no_contributions(self):
        for params in self.params(TIER, "human_review"):
            self.assertEqual(set(params), {"reviewer_decision", "contests_received"})
        for params in self.params(TIER, "inference"):
            self.assertNotIn("contributions", params)
            self.assertNotIn("rule", params)

    def test_the_earlier_group_tier_still_holds_only_the_group(self):
        for p in (self.logs["minimal+group"].root / "content").glob("*.json"):
            self.assertEqual(set(json.loads(p.read_text())["content"]["features"]),
                             {"nationality_group"})

    def test_an_auditor_can_read_the_group_from_the_content_layer(self):
        rates = auditor.group_flag_rates(self.logs[TIER])
        self.assertEqual(set(rates), {"Dutch", "dual", "non-Dutch"})
        self.assertEqual(auditor.nationality_effect(self.logs[TIER]), auditor.NOT_RECOVERABLE)


class Erasable(unittest.TestCase):
    def test_the_content_layer_is_erased_through_the_real_api_and_the_chain_still_verifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            fams = generate_families(n=300, scenario="skewed")
            log, clock, v = write_aged(fams, RiskScorer(), TIER, d / "log", d / "w" / "a.jsonl",
                                       generate_key(), secrets.token_hex(16))
            self.assertTrue(v["ok"])
            self.assertNotEqual(auditor.group_flag_rates(log), auditor.NOT_RECOVERABLE)
            with self.assertRaises(PermissionError):      # the retention lock applies as usual
                erase_all(log)
            clock.jump(FLOOR_DAYS)
            log = reopen(log, clock)
            erased, _ = erase_all(log)
            self.assertEqual(erased, len(fams))
            self.assertEqual(list((log.root / "content").glob("*.json")), [])
            self.assertEqual(auditor.group_flag_rates(log), auditor.NOT_RECOVERABLE)
            from art12log import verify
            self.assertTrue(verify(log.root, log.public_key, log.witness.anchors())["ok"])


if __name__ == "__main__":
    unittest.main()
