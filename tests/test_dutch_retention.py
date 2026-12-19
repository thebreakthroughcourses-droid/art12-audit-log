"""Erasure through the real AuditLog path (retention floor, injectable clock)."""
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import AuditLog, generate_key
from dutch_case import generate_families, RiskScorer
from dutch_case.battery import CORRECT, INCORRECT, NR, run_battery
from dutch_case.retention import (FLOOR_DAYS, IndexedLog, content_decisions, erase_all, reopen,
                                  verify_log, write_aged)
from dutch_case.truth import build_truth


def _aged(tmp, n=300, name="l", key=None, salt=None, **opts):
    root = Path(tmp) / name
    families, scorer = generate_families(n=n), RiskScorer()
    key, salt = key or generate_key(), salt or secrets.token_hex(16)
    log, clock, v = write_aged(families, scorer, "full-record", root / "log",
                               root / "w" / "a.jsonl", key, salt, **opts)
    assert v["ok"], v["errors"][:3]
    return families, scorer, salt, log, clock


class RetentionFloor(unittest.TestCase):
    def test_floor_is_184_days(self):
        self.assertEqual(FLOOR_DAYS, 184)

    def test_erasure_before_the_floor_is_refused_and_at_the_floor_succeeds(self):
        for indexed in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                _, _, _, log, clock = _aged(tmp)
                clock.jump(FLOOR_DAYS - 1)
                h = reopen(log, clock, indexed=indexed)
                cid = content_decisions(h)[0]
                with self.assertRaises(PermissionError):
                    h.erase_content(cid, "too early")
                # nothing changed: content still there, chain still verifies
                self.assertEqual(len(content_decisions(h)), 300)
                self.assertTrue(verify_log(h)["ok"])
                clock.jump(1)
                self.assertEqual(len(h.erase_content(cid, "at the floor")), 1)
                self.assertEqual(len(content_decisions(h)), 299)

    def test_erase_all_refuses_when_the_clock_is_early(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, _, log, clock = _aged(tmp)
            with self.assertRaises(PermissionError):
                erase_all(reopen(log, clock))

    def test_chain_verifies_after_erasing_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, _, log, clock = _aged(tmp)
            clock.jump(FLOOR_DAYS)
            h = reopen(log, clock)
            erased, _ = erase_all(h)
            v = verify_log(h)
            self.assertEqual(erased, 300)
            self.assertTrue(v["ok"], v["errors"][:3])
            self.assertEqual(v["erased_refs"], 300)
            self.assertEqual(list((log.root / "content").glob("*.json")), [])

    def test_a_missing_content_file_without_an_erasure_entry_still_fails_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, _, log, clock = _aged(tmp)
            next((log.root / "content").glob("*.json")).unlink()
            self.assertFalse(verify_log(log)["ok"])


class IndexedLogMatchesTheBaseClass(unittest.TestCase):
    def test_same_erasures_and_same_refusals(self):
        key, salt = generate_key(), secrets.token_hex(16)
        with tempfile.TemporaryDirectory() as tmp:
            outcomes = {}
            for name, indexed in (("base", False), ("indexed", True)):
                _, _, _, log, clock = _aged(tmp, name=name, key=key, salt=salt)
                clock.jump(FLOOR_DAYS)
                h = reopen(log, clock, indexed=indexed)
                erase_all(h)
                es = [e["body"] for e in h.entries() if e["body"]["event_type"] == "content_erasure"]
                refs = {cid: ref for cid, _p, ref in
                        __import__("dutch_case.auditor", fromlist=["x"])._chain_records(h)}
                outcomes[name] = {
                    "order": [b["decision_id"] for b in es],
                    "erased_own_refs": sorted(b["params"]["erased_ref"] for b in es)
                    == sorted(refs.values()),
                    "reasons": {b["params"]["reason"] for b in es},
                    "entries": len(h.entries()), "ok": verify_log(h)["ok"]}
            a, b = outcomes["base"], outcomes["indexed"]
            self.assertTrue(a["erased_own_refs"] and b["erased_own_refs"])
            self.assertEqual(a["order"], b["order"])
            self.assertEqual((a["entries"], a["ok"], a["reasons"]),
                             (b["entries"], b["ok"], b["reasons"]))
            self.assertIsInstance(reopen(log, clock, indexed=True), IndexedLog)
            self.assertNotIsInstance(reopen(log, clock, indexed=False), IndexedLog)
            self.assertIsInstance(reopen(log, clock, indexed=False), AuditLog)


class BatteryAfterErasure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.families, cls.scorer, cls.salt, log, clock = _aged(cls.tmp.name, n=1000)
        cls.truth = build_truth(cls.families, cls.scorer, "full-record", cls.salt)
        cls.before = run_battery(log, cls.truth)
        clock.jump(FLOOR_DAYS)
        cls.h = reopen(log, clock)
        erase_all(cls.h)
        cls.after = run_battery(cls.h, cls.truth)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_before_everything_is_correct(self):
        for q, r in self.before.items():
            self.assertEqual(r[CORRECT], r["asked"], q)

    def test_content_questions_are_not_recoverable_after_erasure(self):
        for q in ("Q1", "Q5", "Q6"):
            self.assertEqual(self.after[q][NR], self.after[q]["asked"], q)
            self.assertEqual(self.after[q][INCORRECT], 0, q)

    def test_chain_questions_survive_erasure(self):
        for q in ("Q2", "Q3", "Q4", "Q7"):
            self.assertEqual(self.after[q][CORRECT], self.after[q]["asked"], q)

    def test_a_wrong_answer_after_erasure_is_incorrect_not_recoverable(self):
        # Corrupt one chained model hash (no re-hash) after erasure: Q3 must say incorrect.
        h = self.h
        lines = h.chain_path.read_text().splitlines()
        flagged = self.truth["flagged_ids"][0]
        i = next(i for i, ln in enumerate(lines)
                 if f'"decision_id":"{flagged}"' in ln and '"model_version_hash"' in ln)
        at = lines[i].index('"model_version_hash":"') + len('"model_version_hash":"')
        lines[i] = lines[i][:at] + ("0" if lines[i][at] != "0" else "1") + lines[i][at + 1:]
        h.chain_path.write_text("\n".join(lines) + "\n")
        bad = run_battery(h, self.truth)
        self.assertEqual(bad["Q3"][INCORRECT], 1)
        self.assertEqual(bad["Q3"][NR], 0)
        self.assertFalse(verify_log(h)["ok"])


if __name__ == "__main__":
    unittest.main()
