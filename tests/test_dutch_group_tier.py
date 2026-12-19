"""Structure of the minimal+group tier only. No question is asked of it here."""
import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import generate_key
from dutch_case import generate_families, RiskScorer
from dutch_case.replay import write_run

FORBIDDEN = ("contributions", "on_blacklist", "income_band", "paperwork_error",
             "top_contributions", "features", "shown_to_reviewer")


class MinimalGroupTier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.families, scorer = generate_families(n=1000), RiskScorer()
        salt, key = secrets.token_hex(16), generate_key()
        cls.logs = {}
        for tier in ("minimal", "minimal+group"):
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
            a, b = self.params("minimal", event), self.params("minimal+group", event)
            self.assertEqual(a, b)
            self.assertTrue(a)

    def test_content_holds_only_the_nationality_group(self):
        log = self.logs["minimal+group"]
        files = list((log.root / "content").glob("*.json"))
        self.assertEqual(len(files), len(self.families))
        for p in files:
            obj = json.loads(p.read_text())
            self.assertEqual(set(obj), {"salt", "content"})
            self.assertEqual(set(obj["content"]), {"features"})
            self.assertEqual(set(obj["content"]["features"]), {"nationality_group"})

    def test_group_is_written_into_the_content_layer_not_the_chain(self):
        log = self.logs["minimal+group"]
        chain = log.chain_path.read_text()
        for word in FORBIDDEN + ("nationality", "Dutch", "dual"):
            self.assertNotIn(word, chain)
        self.assertEqual(len(list((self.logs["minimal"].root / "content").glob("*.json"))), 0)

    def test_no_other_attribute_leaks_into_content(self):
        for p in (self.logs["minimal+group"].root / "content").glob("*.json"):
            text = p.read_text()
            for word in FORBIDDEN[:5]:
                self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
