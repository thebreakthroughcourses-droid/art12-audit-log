"""Family evidence: per-case salts, RFC 6962 tree, bundles and the standalone verifier."""
import ast
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import verify_bundle as vb
from art12log import FileWitness, generate_key
from dutch_case import RiskScorer, generate_families
from dutch_case import merkle
from dutch_case.bundle import countersign, issue_bundle
from dutch_case.replay import hash_case_id, write_run
from dutch_case.retention import FLOOR_DAYS, erase_all, reopen, write_aged


def pub(key):
    return merkle.public_key_hex(key)


class Setup:
    """A 300-family full-record log with a salt per family and one issued bundle."""

    def __init__(self, erase=False):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.fams = generate_families(n=300)
        self.store = merkle.SaltStore(d / "salts.json").populate(f["family_id"] for f in self.fams)
        self.key, self.auditor = generate_key(), generate_key()
        log, self.clock, v = write_aged(self.fams, RiskScorer(), "full-record", d / "log",
                                        d / "w" / "a.jsonl", self.key, "unused",
                                        case_salts=self.store.salts)
        assert v["ok"], v["errors"][:2]
        if erase:
            self.clock.jump(FLOOR_DAYS)
            log = reopen(log, self.clock)
            erase_all(log)
        self.log, self.mw = log, FileWitness(d / "mw" / "a.jsonl")
        flagged = {e["body"]["decision_id"] for e in log.entries()
                   if e["body"]["event_type"] == "human_review"}
        self.flagged = [f["family_id"] for f in self.fams
                        if merkle.hash_case_id_v2(self.store.get(f["family_id"]),
                                                  f["family_id"]) in flagged]
        self.fid = self.flagged[0]
        self.bundle, self.stats = self.issue(self.fid)

    def issue(self, fid, salt=None):
        return issue_bundle(self.log, fid, salt or self.store.get(fid), self.mw,
                            auditor_key=self.auditor)

    def check(self, bundle, **kw):
        return vb.verify(bundle, pubkey=kw.get("pubkey", pub(self.key)),
                         auditor_pubkey=kw.get("auditor", pub(self.auditor)))[0]

    def close(self):
        self.tmp.cleanup()


class SaltsAndIds(unittest.TestCase):
    def test_ids_depend_on_the_salt_and_are_deterministic(self):
        a, b = merkle.new_case_salt(), merkle.new_case_salt()
        self.assertEqual(len(bytes.fromhex(a)), 32)
        self.assertEqual(merkle.hash_case_id_v2(a, "F1"), merkle.hash_case_id_v2(a, "F1"))
        self.assertNotEqual(merkle.hash_case_id_v2(a, "F1"), merkle.hash_case_id_v2(b, "F1"))
        self.assertNotEqual(merkle.hash_case_id_v2(a, "F1"), merkle.hash_case_id_v2(a, "F2"))
        self.assertEqual(merkle.hash_case_id_v2(a, "F1"), vb.hashed_case_id(a, "F1"))
        with self.assertRaises(ValueError):
            merkle.hash_case_id_v2("00" * 8, "F1")

    def test_default_off_keeps_the_run_salt_ids_and_other_tiers_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            fams = generate_families(n=100)
            log, _, _ = write_run(fams, RiskScorer(), "full-record", d / "l",
                                  d / "w" / "a.jsonl", generate_key(), "runsalt")
            ids = {e["body"]["decision_id"] for e in log.entries()}
            self.assertIn(hash_case_id("runsalt", fams[0]["family_id"]), ids)
            for tier in ("legacy", "minimal", "minimal+group"):
                with self.assertRaises(ValueError):
                    write_run(fams, RiskScorer(), tier, d / f"x{tier}", d / "w2" / "a.jsonl",
                              generate_key(), "s", case_salts={})

    def test_salt_store_is_private_and_outside_the_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = merkle.SaltStore(Path(tmp) / "s" / "salts.json").populate(["F1", "F2"])
            store.save()
            self.assertEqual(os.stat(store.path).st_mode & 0o777, 0o600)
            self.assertEqual(merkle.SaltStore(store.path).get("F1"), store.get("F1"))


class Tree(unittest.TestCase):
    def test_tree_paths_and_reference_agree_for_every_size_to_64(self):
        for n in range(1, 65):
            hs = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(n)]
            lv = merkle.build_levels(hs)
            root = merkle.tree_root(lv)
            self.assertEqual(root, merkle.mth_reference(hs), n)
            for i in range(n):
                path = merkle.audit_path(lv, i)
                self.assertTrue(vb.inclusion_ok(hs[i], i, n, path, root.hex()), (n, i))
                self.assertTrue(merkle.verify_audit_path(hs[i], i, n, path, root.hex()))
                if n > 1:
                    self.assertFalse(vb.inclusion_ok(hs[i], (i + 1) % n, n, path, root.hex()),
                                     (n, i))
                    self.assertFalse(vb.inclusion_ok(hs[i], i, n, path[:-1], root.hex()))

    def test_proof_length_is_logarithmic(self):
        hs = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(10250)]
        lv = merkle.build_levels(hs)
        self.assertLessEqual(max(len(merkle.audit_path(lv, i)) for i in (0, 5000, 10249)), 14)


class Ed25519Verifier(unittest.TestCase):
    def test_rfc8032_vector_1(self):
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
                            "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(vb.ed25519_verify(pk, b"", sig))
        self.assertFalse(vb.ed25519_verify(pk, b"x", sig))

    def test_agrees_with_cryptography_and_rejects_tampering(self):
        for i in range(25):
            k, m = Ed25519PrivateKey.generate(), os.urandom(i + 1)
            p = k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
            s = k.sign(m)
            self.assertTrue(vb.ed25519_verify(p, m, s))
            for bit in (0, 100, 255, 256, 400, 511):
                bad = bytearray(s)
                bad[bit // 8] ^= 1 << (bit % 8)
                self.assertFalse(vb.ed25519_verify(p, m, bytes(bad)), bit)
            self.assertFalse(vb.ed25519_verify(p, m + b"!", s))

    def test_rejects_malleated_s_and_bad_lengths(self):
        k, m = Ed25519PrivateKey.generate(), b"msg"
        p = k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
        s = k.sign(m)
        s_plus_l = (int.from_bytes(s[32:], "little") + vb._Q).to_bytes(32, "little")
        self.assertFalse(vb.ed25519_verify(p, m, s[:32] + s_plus_l))
        self.assertFalse(vb.ed25519_verify(p, m, s[:63]))
        self.assertFalse(vb.ed25519_verify(p[:31], m, s))


class StandaloneVerifier(unittest.TestCase):
    def test_imports_only_the_standard_library(self):
        tree = ast.parse((REPO / "verify_bundle.py").read_text())
        mods = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)}
        mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertTrue(mods <= {"hashlib", "hmac", "json", "sys"}, mods)

    def test_runs_isolated_from_a_temp_directory_without_the_repo(self):
        s = Setup()
        try:
            with tempfile.TemporaryDirectory() as t:
                shutil.copy(REPO / "verify_bundle.py", t)
                Path(t, "bundle.json").write_text(json.dumps(s.bundle))
                r = subprocess.run([sys.executable, "-I", "verify_bundle.py", "bundle.json",
                                    "--pubkey", pub(s.key), "--auditor-pubkey", pub(s.auditor)],
                                   cwd=t, capture_output=True, text=True, env={})
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(r.stdout.splitlines()[0], "OK")
                bad = copy.deepcopy(s.bundle)
                bad["entries"][0]["entry"]["body"]["params"]["score"] = 0.99
                Path(t, "bad.json").write_text(json.dumps(bad))
                r = subprocess.run([sys.executable, "-I", "verify_bundle.py", "bad.json"],
                                   cwd=t, capture_output=True, text=True, env={})
                self.assertEqual((r.returncode, r.stdout.splitlines()[0]), (1, "FAIL"))
        finally:
            s.close()


class BundleMustFail(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Setup()

    @classmethod
    def tearDownClass(cls):
        cls.s.close()

    def test_a_good_bundle_verifies_for_a_flagged_family(self):
        self.assertEqual(self.s.check(self.s.bundle), [])
        self.assertEqual(len(self.s.bundle["entries"]), 2)  # scorer entry and reviewer entry

    def test_a_one_byte_flip_in_any_entry_field_fails(self):
        for where in ("body_param", "entry_hash", "prev_hash", "ts", "body_hash"):
            b = copy.deepcopy(self.s.bundle)
            e = b["entries"][0]["entry"]
            if where == "body_param":
                e["body"]["params"]["score"] += 1e-9
            else:
                key = {"entry_hash": "hash"}.get(where, where)
                v = e[key]
                e[key] = v[:-1] + ("0" if v[-1] != "0" else "1")
            self.assertTrue(self.s.check(b), where)

    def test_a_wrong_salt_finds_no_entries(self):
        other = next(f for f in self.s.flagged if f != self.s.fid)
        before = len(self.s.log.entries())
        with self.assertRaises(KeyError):
            self.s.issue(self.s.fid, salt=self.s.store.get(other))
        self.assertEqual(len(self.s.log.entries()), before)  # nothing logged for a miss
        b = copy.deepcopy(self.s.bundle)
        b["case_salt"] = self.s.store.get(other)
        errs = self.s.check(b)
        self.assertTrue(any("hashed id" in e for e in errs), errs)

    def test_a_proof_checked_against_a_different_root_fails(self):
        later, _ = self.s.issue(self.s.flagged[1])  # a validly signed checkpoint, larger tree
        self.assertNotEqual(later["checkpoint"]["root"], self.s.bundle["checkpoint"]["root"])
        b = copy.deepcopy(self.s.bundle)
        b["checkpoint"] = later["checkpoint"]
        errs = self.s.check(b)
        self.assertTrue(any("audit path" in e for e in errs), errs)
        b2 = copy.deepcopy(self.s.bundle)
        b2["checkpoint"]["root"] = "00" * 32
        self.assertTrue(self.s.check(b2))

    def test_a_forged_checkpoint_signature_fails(self):
        for forged in (generate_key().sign(merkle.checkpoint_message(self.s.bundle["checkpoint"])),
                       os.urandom(64)):
            b = copy.deepcopy(self.s.bundle)
            b["checkpoint"]["sig"] = forged.hex()
            errs = self.s.check(b)
            self.assertTrue(any("checkpoint signature" in e for e in errs), errs)
        b = copy.deepcopy(self.s.bundle)
        b["checkpoint"]["tree_size"] += 1  # changing a signed field breaks the signature
        self.assertTrue(self.s.check(b))

    def test_a_forged_key_in_the_bundle_is_caught_only_when_pinned(self):
        evil = generate_key()
        b = copy.deepcopy(self.s.bundle)
        b["public_key"] = pub(evil)
        cp = {k: b["checkpoint"][k] for k in ("system_id", "tree_size", "root", "chain_head", "ts")}
        b["checkpoint"]["sig"] = evil.sign(merkle.checkpoint_message(cp)).hex()
        pinned = vb.verify(b, pubkey=pub(self.s.key))[0]
        self.assertTrue(pinned)  # fails against the real key
        unpinned, notes = vb.verify(b)  # the bundle's own key: not caught on that point, warned
        self.assertTrue(any("not pinned" in n for n in notes))

    def test_swapped_leaf_indexes_fail(self):
        b = copy.deepcopy(self.s.bundle)
        i0, i1 = b["entries"][0], b["entries"][1]
        i0["leaf_index"], i1["leaf_index"] = i1["leaf_index"], i0["leaf_index"]
        errs = self.s.check(b)
        self.assertTrue(any("leaf index" in e for e in errs)
                        and any("audit path" in e for e in errs), errs)
        b2 = copy.deepcopy(self.s.bundle)
        b2["entries"][0]["audit_path"], b2["entries"][1]["audit_path"] = (
            b2["entries"][1]["audit_path"], b2["entries"][0]["audit_path"])
        self.assertTrue(self.s.check(b2))

    def test_other_tamperings_fail(self):
        b = copy.deepcopy(self.s.bundle)
        b["entries"][0]["content"]["content"]["features"]["income_band"] = "low" \
            if b["entries"][0]["content"]["content"]["features"]["income_band"] != "low" else "high"
        self.assertTrue(any("commitment" in e for e in self.s.check(b)))
        b = copy.deepcopy(self.s.bundle)
        b["chain_anchor"] = None
        self.assertTrue(self.s.check(b))
        b = copy.deepcopy(self.s.bundle)
        b["entries"][0]["entry"]["body"]["decision_id"] = "ab" * 32
        self.assertTrue(self.s.check(b))
        b = copy.deepcopy(self.s.bundle)
        b["entries"].append(copy.deepcopy(b["entries"][0]))
        self.assertTrue(any("twice" in e for e in self.s.check(b)))
        b = copy.deepcopy(self.s.bundle)
        b["entries"] = []
        self.assertTrue(any("no entries" in e for e in self.s.check(b)))

    def test_the_auditor_countersignature_must_be_valid_and_from_the_given_key(self):
        self.assertEqual(self.s.check(self.s.bundle), [])
        errs = vb.verify(self.s.bundle, pubkey=pub(self.s.key), auditor_pubkey=pub(generate_key()))[0]
        self.assertTrue(any("countersignature" in e for e in errs))
        b = copy.deepcopy(self.s.bundle)
        b["countersignatures"][0]["sig"] = "00" * 64
        self.assertTrue(self.s.check(b))

    def test_countersign_refuses_a_tampered_chain_or_a_wrong_root(self):
        cp = self.s.bundle["checkpoint"]
        chain = self.s.log.root / "chain.jsonl"
        wrong = dict(cp, root="11" * 32)
        wrong["sig"] = self.s.key.sign(merkle.checkpoint_message(wrong)).hex()
        with self.assertRaises(ValueError):
            countersign(chain, wrong, self.s.auditor, self.s.key.public_key())
        lines = chain.read_text().splitlines()
        saved = lines[3]
        e = json.loads(saved)
        e["body"]["params"]["score"] = 0.5
        lines[3] = json.dumps(e, sort_keys=True, separators=(",", ":"))
        chain.write_text("\n".join(lines) + "\n")
        try:
            with self.assertRaises(ValueError):
                countersign(chain, cp, self.s.auditor, self.s.key.public_key())
        finally:
            lines[3] = saved
            chain.write_text("\n".join(lines) + "\n")


class IssuingLeavesATrace(unittest.TestCase):
    def test_the_request_is_logged_outside_the_bundles_own_checkpoint(self):
        s = Setup()
        try:
            n = s.stats["tree_size"]
            reqs = [e for e in s.log.entries() if e["body"]["event_type"] == "evidence_request"]
            self.assertEqual(len(reqs), 1)
            r = reqs[0]
            self.assertEqual(r["seq"], n + 1)
            self.assertEqual(r["body"]["params"], {"checkpoint_size": n})
            self.assertEqual(r["body"]["decision_id"], s.bundle["hashed_id"])
            self.assertNotIn(r["seq"], [i["entry"]["seq"] for i in s.bundle["entries"]])
            self.assertEqual(s.bundle["checkpoint"]["tree_size"], n)
            again, _ = s.issue(s.fid)  # a second bundle for the same case shows the first request
            self.assertIn(r["seq"], [i["entry"]["seq"] for i in again["entries"]])
            self.assertEqual(s.check(again), [])
            # the witness holds every issued root; two different roots for one size are refused
            anchors = s.mw.anchors()
            self.assertEqual(len(anchors), 2)
            clash = dict(anchors[0], head="22" * 32)
            with self.assertRaises(ValueError):
                s.mw.publish(clash)
        finally:
            s.close()


class ErasedContent(unittest.TestCase):
    def test_an_erased_case_still_verifies_and_reports_erased(self):
        s = Setup(erase=True)
        try:
            b = s.bundle
            statuses = [i["content"]["status"] for i in b["entries"]]
            self.assertIn("erased", statuses)
            self.assertNotIn("included", statuses)
            self.assertTrue(any(i["entry"]["body"]["event_type"] == "content_erasure"
                                for i in b["entries"]))
            self.assertEqual(s.check(b), [])
            # claiming "included" with invented content fails the commitment
            c = copy.deepcopy(b)
            it = next(i for i in c["entries"] if i["content"]["status"] == "erased")
            it["content"] = {"status": "included", "salt": "00" * 16, "content": {"x": 1}}
            self.assertTrue(any("commitment" in e for e in s.check(c)))
            # claiming erased with no signed erasure event fails
            c = copy.deepcopy(b)
            c["entries"] = [i for i in c["entries"]
                            if i["entry"]["body"]["event_type"] != "content_erasure"]
            self.assertTrue(any("erasure" in e for e in s.check(c)))
        finally:
            s.close()


class OtherFamiliesSalt(unittest.TestCase):
    def test_another_familys_salt_cannot_test_whether_a_case_id_is_in_the_log(self):
        s = Setup()
        try:
            a, b = s.flagged[0], s.flagged[1]
            ids = {e["body"]["decision_id"] for e in s.log.entries()}
            real = merkle.hash_case_id_v2(s.store.get(a), a)
            self.assertIn(real, ids)
            probe = merkle.hash_case_id_v2(s.store.get(b), a)  # B's salt, A's case id
            self.assertNotIn(probe, ids)
            self.assertNotEqual(probe, real)
            with self.assertRaises(KeyError):
                s.issue(a, salt=s.store.get(b))
            # and the old shared-salt id is not in this log at all
            self.assertNotIn(hash_case_id("unused", a), ids)
            # a case id that was never in the log looks the same as one tested with a wrong salt
            self.assertNotIn(merkle.hash_case_id_v2(s.store.get(b), "F99999"), ids)
        finally:
            s.close()


if __name__ == "__main__":
    unittest.main()
