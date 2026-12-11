import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import generate_key, verify
from art12log.core import canon
from dutch_case import generate_families, RiskScorer
from dutch_case import auditor
from dutch_case.families import BLACKLIST_ASSUMPTION
from dutch_case.metrics import multi_seed_ratios, group_rates
from dutch_case.replay import write_run, hash_case_id
from dutch_case.scorer import WEIGHTS

SEEDS = range(200)


class SkewedBlacklist(unittest.TestCase):
    def test_skewed_blacklist_alone_creates_a_gap(self):
        stats = multi_seed_ratios(lambda s: RiskScorer(0.0, 0.0, tie_seed=s), SEEDS,
                                  scenario="skewed")
        print(f"\n{BLACKLIST_ASSUMPTION}")
        print(f"skewed blacklist, nationality weights 0, {len(SEEDS)} seeds, "
              f"on_blacklist weight {WEIGHTS['on_blacklist']}:")
        for g, (m, sd) in stats.items():
            print(f"  {g:<10} mean ratio vs Dutch {m:.3f}  sd {sd:.3f}")
        self.assertGreater(stats["non-Dutch"][0], 1.2)


class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.families = generate_families()
        cls.scorer = RiskScorer()
        cls.salt = secrets.token_hex(16)
        key = generate_key()
        cls.logs, cls.verified = {}, {}
        for mode in ("legacy", "article12"):
            root = base / mode
            cls.logs[mode], cls.verified[mode], _ = write_run(
                cls.families, cls.scorer, mode, root / "log", root / "w" / "a.jsonl",
                key, cls.salt)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def decisions(self, mode):
        return {cid: p["decision"] for cid, p, _ in auditor._scorer_records(self.logs[mode])}

    def test_both_chains_verify(self):
        for mode, v in self.verified.items():
            self.assertTrue(v["ok"], (mode, v["errors"][:3]))

    def test_entry_counts(self):
        n_flag = sum(d == "flagged" for d in self.decisions("legacy").values())
        for mode in self.logs:
            self.assertEqual(len(self.logs[mode].entries()), len(self.families) + n_flag)

    def test_flag_decisions_identical_in_both_modes(self):
        legacy, a12 = self.decisions("legacy"), self.decisions("article12")
        self.assertEqual(len(legacy), len(self.families))
        self.assertEqual(legacy, a12)

    def test_no_raw_ids_or_salt_in_the_log(self):
        for mode, log in self.logs.items():
            blob = log.chain_path.read_text()
            for p in (log.root / "content").glob("*.json"):
                blob += p.read_text()
            self.assertNotIn(self.salt, blob)
            self.assertNotRegex(blob, r"F\d{5}")

    def test_hashed_ids_match_between_modes_and_use_run_salt(self):
        cid = hash_case_id(self.salt, self.families[0]["family_id"])
        for mode in self.logs:
            self.assertIn(cid, self.decisions(mode))

    def test_legacy_log_cannot_explain_anything(self):
        log = self.logs["legacy"]
        flagged = auditor.flagged_case_ids(log)
        self.assertEqual(len(flagged), 250)
        for cid in flagged:
            self.assertEqual(auditor.why_flagged(log, cid), auditor.INSUFFICIENT)
        self.assertEqual(auditor.group_flag_rates(log), auditor.NOT_RECOVERABLE)
        self.assertEqual(auditor.nationality_effect(log), auditor.NOT_RECOVERABLE)

    def test_article12_log_explains_flags(self):
        log = self.logs["article12"]
        for cid in auditor.flagged_case_ids(log):
            why = auditor.why_flagged(log, cid)
            self.assertIsInstance(why, dict)
            self.assertIn("nationality", why["contributions"])

    def test_article12_group_rates_match_simulation_exactly(self):
        rows, *_ = group_rates(self.families, self.scorer)
        from_log = auditor.group_flag_rates(self.logs["article12"])
        self.assertEqual(from_log, {r["group"]: r["flag_rate"] for r in rows})

    def test_article12_shows_nationality_effect(self):
        eff = auditor.nationality_effect(self.logs["article12"])
        print("\nmean nationality contribution among flagged:", eff)
        self.assertGreater(eff["non-Dutch"], 0)
        self.assertGreater(eff["dual"], 0)
        self.assertEqual(eff["Dutch"], 0)

    def test_reviewer_sees_what_each_mode_says(self):
        for mode, shown in (("legacy", ["score"]), ("article12", ["score", "top_contributions"])):
            reviews = [e["body"]["params"] for e in self.logs[mode].entries()
                       if e["body"]["event_type"] == "human_review"]
            self.assertEqual(len(reviews), 250)
            for r in reviews:
                self.assertEqual(r["shown_to_reviewer"], shown)
                self.assertEqual(r["reviewer_decision"], "upheld")


class Tamper(unittest.TestCase):
    def test_changing_one_scorer_field_breaks_verify_in_each_log(self):
        families = generate_families(n=500)
        salt, key = secrets.token_hex(16), generate_key()
        for mode in ("legacy", "article12"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                log, v, _ = write_run(families, RiskScorer(), mode, root / "log",
                                      root / "w" / "a.jsonl", key, salt)
                self.assertTrue(v["ok"], (mode, v["errors"][:3]))
                lines = log.chain_path.read_text().splitlines()
                entry = json.loads(lines[2])
                self.assertEqual(entry["body"]["event_type"], "inference")
                entry["body"]["params"]["decision"] = (
                    "flagged" if entry["body"]["params"]["decision"] == "not_flagged"
                    else "not_flagged")
                lines[2] = canon(entry)
                log.chain_path.write_text("\n".join(lines) + "\n")
                after = verify(log.root, log.public_key, log.witness.anchors())
                self.assertFalse(after["ok"], mode)
                self.assertTrue(any("hash mismatch" in e for e in after["errors"]), after["errors"])


if __name__ == "__main__":
    unittest.main()
