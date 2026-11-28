import datetime as dt
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import (AuditLog, EvidenceAccess, FileWitness, generate_key, verify,
                      verify_bundle, build_report, coverage)
from art12log.core import canon, sha, entry_hash, GENESIS


class FakeClock:
    def __init__(self):
        self.t = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)

    def __call__(self):
        self.t += dt.timedelta(minutes=1)
        return self.t

    def jump(self, days):
        self.t += dt.timedelta(days=days)


class Base(unittest.TestCase):
    N = 120

    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        self.d, self.clock, self.key = tmp / "store", FakeClock(), generate_key()
        self.pub = self.key.public_key()
        self.witness = FileWitness(tmp / "witness" / "anchors.jsonl")
        self.log = self.open()
        for i in range(self.N):
            self.log.record(f"D{i:04d}", "inference", model_id="loan-1.4",
                            params={"threshold": 0.7}, latency_ms=40,
                            content={"applicant": f"person-{i}", "decision": "REJECTED"})
        self.log.checkpoint()

    def open(self):
        return AuditLog(self.d, "loan-screener", self.key, self.witness, checkpoint_every=25,
                        clock=self.clock, fsync=False)

    def check(self):
        return verify(self.d, self.pub, self.witness.anchors())

    def assertCaught(self, text):
        r = self.check()
        self.assertFalse(r["ok"])
        self.assertTrue(any(text in x for x in r["errors"]), r["errors"])

    def write(self, entries):
        (self.d / "chain.jsonl").write_text("".join(canon(e) + "\n" for e in entries))

    def rehash(self, entries):
        """What an attacker with write access and no key can do."""
        prev = GENESIS
        for i, e in enumerate(entries, 1):
            e["seq"], e["prev_hash"] = i, prev
            e["body_hash"] = sha(canon(e["body"]))
            prev = e["hash"] = entry_hash(e)
        self.write(entries)


class TamperTests(Base):
    def test_clean_chain_verifies(self):
        r = self.check()
        self.assertTrue(r["ok"], r["errors"])
        self.assertEqual((r["entries"], r["anchored_through"], r["unanchored_entries"]), (120, 120, 0))

    def test_edit_detected(self):
        es = self.log.entries()
        es[10]["body"]["params"]["threshold"] = 0.2
        self.write(es)
        self.assertCaught("entry hash mismatch")

    def test_deleted_entry_detected(self):
        es = self.log.entries()
        del es[40]
        self.write(es)
        self.assertCaught("broken link")

    def test_no_anchor_is_never_ok(self):
        self.assertFalse(verify(self.d, self.pub, [])["ok"])

    def test_rewrite_with_local_checkpoints_deleted(self):
        es = self.log.entries()
        es[10]["body"]["params"]["threshold"] = 0.2
        self.rehash(es)
        (self.d / "checkpoints.jsonl").unlink()
        self.assertCaught("chain rewritten before anchor")

    def test_truncation_with_local_checkpoints_trimmed(self):
        self.write(self.log.entries()[:60])
        p = self.d / "checkpoints.jsonl"
        p.write_text("\n".join(p.read_text().splitlines()[:2]) + "\n")
        self.assertCaught("truncation: anchor")

    def test_rewrite_resigned_with_another_key(self):
        other = generate_key()
        es = self.log.entries()
        es[10]["body"]["params"]["threshold"] = 0.2
        self.rehash(es)
        forged = {"system_id": "loan-screener", "seq": 120, "head": es[-1]["hash"], "ts": es[-1]["ts"]}
        forged["sig"] = other.sign(canon(forged).encode()).hex()
        self.assertFalse(verify(self.d, self.pub, [forged])["ok"])

    def test_witness_refuses_second_history(self):
        with self.assertRaises(ValueError):
            self.witness.publish({**self.witness.anchors()[-1], "head": "f" * 64})

    def test_unanchored_tail_is_reported(self):
        self.log.record("D9999", "inference")
        r = self.check()
        self.assertTrue(r["ok"], r["errors"])
        self.assertEqual(r["unanchored_entries"], 1)

    def test_witness_inside_store_refused(self):
        with self.assertRaises(ValueError):
            AuditLog(self.d, "x", self.key, FileWitness(self.d / "anchors.jsonl"))

    def test_content_deleted_without_erasure_detected(self):
        ref = self.log.entries()[5]["body"]["content_ref"]
        (self.d / "content" / f"{ref}.json").unlink()
        self.assertCaught("no valid erasure event")

    def test_content_edited_detected(self):
        ref = self.log.entries()[5]["body"]["content_ref"]
        p = self.d / "content" / f"{ref}.json"
        o = json.loads(p.read_text())
        o["content"]["decision"] = "APPROVED"
        p.write_text(canon(o))
        self.assertCaught("altered")

    def fake_erasure(self, sign_with=None):
        es = self.log.entries()
        ref = es[5]["body"]["content_ref"]
        (self.d / "content" / f"{ref}.json").unlink()
        body = {**es[-1]["body"], "decision_id": "D0005", "event_type": "content_erasure",
                "params": {"erased_ref": ref, "reason": "fake"}, "content_ref": None,
                "content_commitment": None}
        e = {"seq": 121, "ts": self.clock().isoformat(), "prev_hash": es[-1]["hash"],
             "body_hash": sha(canon(body)), "body": body}
        e["hash"] = entry_hash(e)
        if sign_with:
            e["auth"] = sign_with.sign(("erasure:" + e["hash"]).encode()).hex()
        self.write(es + [e])

    def test_unsigned_fake_erasure_detected(self):
        self.fake_erasure()
        self.assertCaught("not signed by the log key")

    def test_early_erasure_detected_even_when_signed_by_owner(self):
        self.fake_erasure(sign_with=self.key)
        self.assertCaught("breaks the 184-day floor")

    def test_malformed_store_fails_cleanly(self):
        (self.d / "chain.jsonl").write_text("not json\n")
        self.assertCaught("malformed")

    def test_public_record_cannot_write_reserved_events(self):
        with self.assertRaises(ValueError):
            self.log.record("D0001", "content_erasure")

    def test_two_writers_do_not_fork_the_chain(self):
        other = self.open()
        other.record("A", "inference")
        self.log.record("B", "inference")
        other.record("C", "inference")
        self.assertTrue(self.check()["ok"], self.check()["errors"])

    def test_coverage_finds_omissions(self):
        expected = [f"D{i:04d}" for i in range(125)]
        self.assertEqual(coverage(self.d, expected)["missing"], [f"D{i:04d}" for i in range(120, 125)])


class ErasureTests(Base):
    def test_blocked_inside_retention_floor(self):
        with self.assertRaises(PermissionError):
            self.log.erase_content("D0003", "subject request")

    def test_182_days_is_still_locked(self):
        self.clock.jump(182)  # can be less than six calendar months
        with self.assertRaises(PermissionError):
            self.log.erase_content("D0003", "subject request")

    def test_floor_cannot_be_lowered(self):
        with self.assertRaises(ValueError):
            AuditLog(self.d, "loan-screener", self.key, self.witness, retention_days=1)

    def test_after_floor_keeps_chain_valid(self):
        self.clock.jump(200)
        self.log.erase_content("D0003", "subject request")
        r = self.check()
        self.assertTrue(r["ok"], r["errors"])
        self.assertEqual((r["erased_refs"], r["unanchored_entries"]), (1, 0))
        self.assertEqual(self.log.erase_content("D0003", "again"), [])

    def test_erasure_is_all_or_nothing(self):
        self.clock.jump(200)
        self.log.record("D0003", "human_override", content={"note": "new"})
        before = len(self.log.entries())
        with self.assertRaises(PermissionError):
            self.log.erase_content("D0003", "subject request")
        self.assertEqual(len(self.log.entries()), before)
        self.assertTrue(self.check()["ok"])


class AccessTests(Base):
    N = 12

    def setUp(self):
        super().setUp()
        self.acc = EvidenceAccess(self.log)
        self.insp = self.acc.register("inspector-17", "market_surveillance_authority")
        self.deployer = self.acc.register("dpo", "deployer_reviewer")
        self.auditor = self.acc.register("auditor-2", "auditor")
        self.admin = self.acc.register("ops", "provider_admin")
        self.mei = self.acc.register("mei", "affected_person", ["D0003"])

    def bundle_ok(self, b):
        return verify_bundle(b, self.pub, self.witness.anchors())

    def outcomes(self):
        return [e["body"]["params"]["outcome"] for e in self.log.entries()
                if e["body"]["event_type"] == "evidence_access"]

    def test_role_views(self):
        for token in (self.deployer, self.auditor, self.insp):
            b = self.acc.export_bundle(token, "D0003", "review", case_id="C1")
            self.assertEqual(set(b["content_status"].values()), {"withheld_by_policy"})
            self.assertTrue(self.bundle_ok(b)["ok"])
        for token in (self.mei, self.admin):
            b = self.acc.export_bundle(token, "D0003", "review")
            self.assertEqual(set(b["content_status"].values()), {"included"})

    def test_case_grant_is_per_person(self):
        self.acc.grant("C1", "inspector-17", ["D0003"])
        other = self.acc.register("inspector-99", "market_surveillance_authority")
        b = self.acc.export_bundle(self.insp, "D0003", "complaint", case_id="C1")
        self.assertEqual(set(b["content_status"].values()), {"included"})
        b = self.acc.export_bundle(other, "D0003", "complaint", case_id="C1")
        self.assertEqual(set(b["content_status"].values()), {"withheld_by_policy"})

    def test_cannot_claim_a_role(self):
        with self.assertRaises(PermissionError):
            self.acc.export_bundle("provider_admin", "D0003", "because")
        self.assertEqual(self.outcomes(), ["denied_unauthenticated"])

    def test_affected_person_limited_to_own_decision(self):
        for other in ("D0004", "NOPE"):
            with self.assertRaisesRegex(PermissionError, "not your decision"):
                self.acc.export_bundle(self.mei, other, "curious")
        self.assertEqual(self.outcomes(), ["denied_not_your_decision"] * 2)

    def test_every_request_is_logged(self):
        with self.assertRaises(KeyError):
            self.acc.export_bundle(self.admin, "NOPE", "lookup")
        with self.assertRaises(PermissionError):
            self.acc.export_bundle(self.admin, "D0003", "  ")
        self.acc.export_bundle(self.admin, "D0003", "audit")
        self.assertEqual(self.outcomes(), ["denied_not_found", "denied_no_purpose", "granted"])
        self.assertTrue(self.check()["ok"])

    def test_bundle_leaks_nothing_about_others(self):
        self.acc.export_bundle(self.insp, "D0005", "secret probe")
        self.acc.export_bundle(self.insp, "D0003", "another secret")
        b = self.acc.export_bundle(self.deployer, "D0003", "review")
        text = json.dumps(b)
        for secret in ("D0004", "D0005", "secret probe", "another secret", "inspector-17"):
            self.assertNotIn(secret, text)
        self.assertTrue(self.bundle_ok(b)["ok"])

    def test_bundle_tampering_detected(self):
        b = self.acc.export_bundle(self.mei, "D0003", "my record")
        self.assertTrue(self.bundle_ok(b)["ok"])

        def broken(change):
            c = json.loads(json.dumps(b))
            change(c)
            self.assertFalse(self.bundle_ok(c)["ok"])

        ref = next(iter(b["content"]))
        broken(lambda c: c["content"][ref]["content"].update(decision="APPROVED"))
        broken(lambda c: next(e for e in c["entries"] if "body" in e)["body"]["params"].update(threshold=0.2))
        broken(lambda c: c["entries"][1].update(body_hash="0" * 64))
        broken(lambda c: c.update(entries=c["entries"][2:]))
        broken(lambda c: (c["content"].clear(), c["content_status"].update({ref: "erased"})))
        broken(lambda c: (c["content"].clear(), c["content_status"].clear()))
        broken(lambda c: c.update(entries=[]))
        broken(lambda c: c.update(decision_id="D0004"))
        self.assertFalse(verify_bundle(b, self.pub, [])["ok"])
        self.assertFalse(verify_bundle(b, generate_key().public_key(), self.witness.anchors())["ok"])

    def test_history_moved_past_old_anchors_detected(self):
        """Owner changes a decision, moves it after the last old anchor, re-signs and
        republishes. The extract must still conflict with the old anchors."""
        es = self.log.entries()
        moved = es.pop(3)
        moved["body"]["params"]["threshold"] = 0.2
        while es[-1]["body"]["event_type"] != "inference":
            es.pop()
        es.append(moved)
        for e in es:
            e["ts"] = es[0]["ts"]
        filler = json.loads(json.dumps(es[0]))  # push past the old head
        es = es[:-1] + [json.loads(json.dumps(filler)) for _ in range(40)] + [moved]
        for i, e in enumerate(es[-41:-1]):
            e["body"]["decision_id"] = f"X{i}"
        self.rehash(es)
        acc = EvidenceAccess(self.open())
        b = acc.export_bundle(acc.register("ops", "provider_admin"), "D0003", "audit")
        result = self.bundle_ok(b)
        self.assertFalse(result["ok"])
        self.assertTrue(any("conflicts with the witness" in x for x in result["errors"]))
        trimmed = {**b, "entries": [e for e in b["entries"] if e["seq"] >= len(es)]}
        self.assertFalse(self.bundle_ok(trimmed)["ok"])

    def test_known_limit_hidden_entry_is_not_detected(self):
        """Documents a limit: whoever builds the extract can hide a related entry as a
        header-only stub. Only a check against the full log would reveal it."""
        self.log.record("D0003", "human_override", params={"to": "approve"})
        b = self.acc.export_bundle(self.admin, "D0003", "audit")
        for i, e in enumerate(b["entries"]):
            if "body" in e and e["body"]["event_type"] == "human_override":
                b["entries"][i] = {k: v for k, v in e.items() if k not in ("body", "auth")}
        self.assertTrue(self.bundle_ok(b)["ok"])
        self.assertIn("hidden in this extract", build_report(b, self.pub, self.witness.anchors()))

    def test_report_in_plain_language(self):
        b = self.acc.export_bundle(self.mei, "D0003", "my record")
        text = build_report(b, self.pub, self.witness.anchors())
        self.assertIn("CHECKS PASSED", text)
        self.assertIn("decision: REJECTED", text)
        self.assertNotIn("person-4", text)

    def test_report_hides_details_when_checks_fail(self):
        b = self.acc.export_bundle(self.mei, "D0003", "my record")
        next(iter(b["content"].values()))["content"]["decision"] = "APPROVED"
        text = build_report(b, self.pub, self.witness.anchors())
        self.assertIn("CHECKS FAILED", text)
        self.assertNotIn("APPROVED", text)

    def test_report_after_erasure(self):
        self.clock.jump(200)
        self.log.erase_content("D0003", "subject request")
        b = self.acc.export_bundle(self.mei, "D0003", "my record")
        text = build_report(b, self.pub, self.witness.anchors())
        self.assertIn("CHECKS PASSED", text)
        self.assertIn("deleted from the log store", text)


if __name__ == "__main__":
    unittest.main()
