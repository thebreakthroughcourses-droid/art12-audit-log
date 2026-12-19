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
from dutch_case.replay import write_run, replay_flag_decisions


def _fresh_article12_log(tmp, n=1000):
    root = Path(tmp)
    log, v, _ = write_run(generate_families(n=n), RiskScorer(), "article12", root / "log",
                          root / "w" / "a.jsonl", generate_key(), secrets.token_hex(16))
    assert v["ok"], v["errors"][:3]
    return log


def _flip_hex(text, at):
    """Replace the hex digit at `at` with a different hex digit: same byte size."""
    return text[:at] + ("0" if text[at] != "0" else "1") + text[at + 1:]


class AuditorCache(unittest.TestCase):
    def test_same_size_edit_to_a_stored_hash_refreshes_the_auditor_and_fails_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = _fresh_article12_log(tmp)
            cid = auditor.flagged_case_ids(log)[0]  # also fills the cache
            self.assertIsInstance(auditor.why_flagged(log, cid), dict)
            size_before = log.chain_path.stat().st_size

            # Flip one hex character of this case's stored hashed id. Byte size is unchanged,
            # so a cache keyed on file size would keep answering from the old chain.
            raw = log.chain_path.read_text()
            at = raw.index(f'"decision_id":"{cid}"') + len('"decision_id":"')
            log.chain_path.write_text(_flip_hex(raw, at))
            self.assertEqual(log.chain_path.stat().st_size, size_before)

            self.assertEqual(auditor.why_flagged(log, cid), "no such case in the log")
            self.assertFalse(verify(log.root, log.public_key, log.witness.anchors())["ok"])

    def test_same_size_edit_to_a_content_file_is_not_served_from_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = _fresh_article12_log(tmp)
            low = next(c for c in auditor.flagged_case_ids(log)
                       if auditor.why_flagged(log, c)["features"]["income_band"] == "low")
            self.assertEqual(auditor.why_flagged(log, low)["features"]["income_band"], "low")
            ref = next(r for cid, _, r in auditor._chain_records(log) if cid == low)

            path = log.root / "content" / f"{ref}.json"
            path.write_text(path.read_text().replace('"income_band":"low"',
                                                     '"income_band":"mid"'))
            self.assertEqual(auditor.why_flagged(log, low)["features"]["income_band"], "mid")
            self.assertFalse(verify(log.root, log.public_key, log.witness.anchors())["ok"])


class ReplayFlagDecisions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.salt, cls.key = secrets.token_hex(16), generate_key()
        cls.log, cls.v, _ = write_run(generate_families(), RiskScorer(), "article12",
                                      root / "log", root / "w" / "a.jsonl", cls.key, cls.salt)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_reproduces_all_5000_decisions_including_the_tied_cases(self):
        r = replay_flag_decisions(self.log)
        print("\nreplay:", {k: v for k, v in r.items() if k != "mismatched_ids"})
        self.assertEqual(r["decisions"], 5000)
        self.assertEqual(r["mismatches"], 0)
        self.assertEqual(r["tied_at_threshold"], 201)
        self.assertEqual(r["tied_flagged"], 39)
        self.assertEqual(r["tied_mismatches"], 0)
        self.assertEqual(r["replayed_flagged"], r["logged_flagged"])
        self.assertTrue(r["cut_score_matches_threshold"])

    def test_rule_fields_are_in_the_chain_not_the_erasable_content(self):
        for cid, params, content in auditor._scorer_records(self.log)[:50]:
            for k in ("score", "threshold", "tie_break_key", "capacity"):
                self.assertIn(k, params)
                self.assertNotIn(k, content)
                self.assertNotIn(k, content["features"])

    def test_legacy_log_cannot_be_replayed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log, _, _ = write_run(generate_families(n=500), RiskScorer(), "legacy", root / "l",
                                  root / "w" / "a.jsonl", self.key, self.salt)
            self.assertEqual(replay_flag_decisions(log), auditor.NOT_RECOVERABLE)

    def _edited_copy(self, tmp, edit):
        """Fresh 1,000-family log with edit(entry) applied to the first tied flagged entry."""
        root = Path(tmp)
        log, v, _ = write_run(generate_families(n=1000), RiskScorer(), "article12", root / "l",
                              root / "w" / "a.jsonl", self.key, self.salt)
        self.assertTrue(v["ok"])
        lines = log.chain_path.read_text().splitlines()
        for i, line in enumerate(lines):
            e = json.loads(line)
            p = e["body"]["params"]
            if e["body"]["event_type"] == "inference" and p["tied_at_threshold"] \
                    and p["decision"] == "flagged":
                edit(e)
                lines[i] = canon(e)
                break
        else:
            self.fail("no tied flagged entry in the 1,000-family log")
        log.chain_path.write_text("\n".join(lines) + "\n")
        return log

    def test_altering_one_tie_break_key_fails_verify(self):
        def edit(e):
            e["body"]["params"]["tie_break_key"] += 1
        with tempfile.TemporaryDirectory() as tmp:
            log = self._edited_copy(tmp, edit)
            after = verify(log.root, log.public_key, log.witness.anchors())
            self.assertFalse(after["ok"])
            self.assertTrue(any("hash mismatch" in e for e in after["errors"]), after["errors"])

    def test_replay_detects_a_key_that_contradicts_the_logged_decision(self):
        # Not vacuous: a key pushed to the back makes a flagged tied case lose its place.
        def edit(e):
            e["body"]["params"]["tie_break_key"] = 10 ** 6
        with tempfile.TemporaryDirectory() as tmp:
            log = self._edited_copy(tmp, edit)
            self.assertGreater(replay_flag_decisions(log)["mismatches"], 0)


if __name__ == "__main__":
    unittest.main()
