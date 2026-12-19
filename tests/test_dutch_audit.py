import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import generate_key, verify
from dutch_case import generate_families, RiskScorer
from dutch_case import auditor
from dutch_case.replay import write_run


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


if __name__ == "__main__":
    unittest.main()
