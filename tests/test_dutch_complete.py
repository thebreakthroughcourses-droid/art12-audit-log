"""Completeness: a second Merkle tree over one leaf per hashed id, sorted by id. Each tamper test
below must fail verification with a COMPLETENESS error, not just any error."""
import copy
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_bundle as vb
from art12log import generate_key
from dutch_case import merkle
from dutch_case.bundle import countersign, issue_bundle, issue_non_inclusion
from test_dutch_evidence import Setup, pub


def complete_errors(errs):
    return [e for e in errs if e.startswith("completeness")]


def cp_tree(s, bundle):
    """The completeness tree for the bundle's own checkpoint, rebuilt from the chain."""
    n = bundle["checkpoint"]["tree_size"]
    return merkle.build_completeness(s.log.entries()[:n])


def absent_salt_case(s, want_room):
    """A (case id, salt) that is not in the log and sits in the middle of the sorted ids."""
    ct = merkle.build_completeness(s.log.entries()[:s.bundle["checkpoint"]["tree_size"]])
    ids = [r["id"] for r in ct["rows"]]
    import bisect
    for i in range(200):
        salt = hashlib.sha256(f"probe{i}".encode()).hexdigest()
        case = f"NOFAMILY{i}"
        j = bisect.bisect_left(ids, merkle.hash_case_id_v2(salt, case))
        if 1 <= j and j + want_room < len(ids):
            return case, salt
    raise AssertionError("no probe landed mid-tree")


class Good(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Setup()

    @classmethod
    def tearDownClass(cls):
        cls.s.close()

    def test_a_complete_bundle_says_complete_with_the_entry_count(self):
        errs, notes = vb.verify(self.s.bundle, pub(self.s.key), pub(self.s.auditor))
        self.assertEqual(errs, [])
        self.assertEqual(self.s.bundle["format"], "art12-evidence/2")
        n = len(self.s.bundle["entries"])
        self.assertTrue(any(x.startswith(f"complete: exactly {n} entries") for x in notes), notes)
        self.assertTrue(any("countersigned by the given auditor" in x for x in notes), notes)

    def test_runs_isolated_from_a_temp_directory_and_prints_complete(self):
        with tempfile.TemporaryDirectory() as t:
            shutil.copy(REPO / "verify_bundle.py", t)
            Path(t, "bundle.json").write_text(json.dumps(self.s.bundle))
            r = subprocess.run([sys.executable, "-I", "verify_bundle.py", "bundle.json",
                                "--pubkey", pub(self.s.key), "--auditor-pubkey",
                                pub(self.s.auditor), "--require-complete"],
                               cwd=t, capture_output=True, text=True, env={})
            lines = r.stdout.splitlines()
            self.assertEqual((r.returncode, lines[0]), (0, "OK"), r.stdout + r.stderr)
            n = len(self.s.bundle["entries"])
            self.assertTrue(any(l.strip().startswith(f"complete: exactly {n} entries")
                                for l in lines), lines)

    def test_a_family_with_erased_content_is_still_complete(self):
        s = Setup(erase=True)
        try:
            kinds = [i["entry"]["body"]["event_type"] for i in s.bundle["entries"]]
            self.assertIn("content_erasure", kinds)  # erasure entries carry the case's id: counted
            errs, notes = vb.verify(s.bundle, pub(s.key), pub(s.auditor))
            self.assertEqual(errs, [])
            self.assertTrue(any(x.startswith(f"complete: exactly {len(kinds)} entries")
                                for x in notes), notes)
        finally:
            s.close()

    def test_the_tree_has_one_sorted_leaf_per_distinct_hashed_id(self):
        n = self.s.bundle["checkpoint"]["tree_size"]
        entries = self.s.log.entries()[:n]
        ids = [r["id"] for r in cp_tree(self.s, self.s.bundle)["rows"]]
        self.assertEqual(ids, sorted(set(ids)))
        self.assertEqual(set(ids), {e["body"]["decision_id"] for e in entries})
        self.assertEqual(self.s.bundle["checkpoint"]["completeness_size"], len(ids))
        total = sum(r["count"] for r in cp_tree(self.s, self.s.bundle)["rows"])
        self.assertEqual(total, n)  # every entry of this log carries a hashed id

    def test_the_checkpoint_signs_both_roots_and_the_witness_holds_both(self):
        cp = self.s.bundle["checkpoint"]
        self.assertEqual(cp["version"], 2)
        rec = self.s.mw.anchors()[0]
        self.assertEqual(rec["checkpoint"]["completeness_root"], cp["completeness_root"])
        self.assertEqual(rec["checkpoint"]["root"], cp["root"])
        self.assertEqual(rec["head"], merkle.witness_head(cp))
        self.assertNotEqual(rec["head"], cp["root"])  # the witness's own comparison covers both
        clash = dict(rec, head=merkle.witness_head(dict(cp, completeness_root="22" * 32)))
        with self.assertRaises(ValueError):  # same size, different completeness root: refused
            self.s.mw.publish(clash)
        b = copy.deepcopy(self.s.bundle)
        b["witness_anchors"][0]["checkpoint"]["completeness_root"] = "22" * 32
        self.assertTrue(any("witness holds a different" in e for e in self.s.check(b)))

    def test_neighbour_leaves_in_a_proof_reveal_no_entry_count(self):
        case, salt = absent_salt_case(self.s, 1)
        b, _ = issue_non_inclusion(self.s.log, case, salt, self.s.mw, auditor_key=self.s.auditor)
        for side in ("left", "right"):
            self.assertEqual(set(b["completeness"][side]), {"id", "payload", "index", "audit_path"})


class MustFail(unittest.TestCase):
    """(a)-(f): each must name a completeness problem."""

    @classmethod
    def setUpClass(cls):
        cls.s = Setup()
        cls.other, _ = cls.s.issue(cls.s.flagged[1])

    @classmethod
    def tearDownClass(cls):
        cls.s.close()

    def test_a_one_of_the_familys_entries_removed(self):
        for drop in (0, 1):
            b = copy.deepcopy(self.s.bundle)
            del b["entries"][drop]
            errs = complete_errors(self.s.check(b))
            self.assertTrue(any("shows 1 entries but the log committed 2" in e and "missing" in e
                                for e in errs), errs)

    def test_b_count_lowered_to_match_the_removed_entry(self):
        b = copy.deepcopy(self.s.bundle)
        del b["entries"][1]
        b["completeness"]["count"] = 1
        errs = complete_errors(self.s.check(b))
        self.assertTrue(any("does not match its 2 listed positions" in e for e in errs), errs)
        b["completeness"]["positions"] = b["completeness"]["positions"][:1]  # lowered consistently
        errs = complete_errors(self.s.check(b))
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("does not reach the signed completeness root", errs[0])

    def test_c_positions_edited(self):
        for k, delta in ((0, 1), (1, 1), (1, -1)):
            b = copy.deepcopy(self.s.bundle)
            b["completeness"]["positions"][k] += delta
            errs = complete_errors(self.s.check(b))
            self.assertTrue(any("do not match" in e or "differ from the committed" in e
                                or "malformed" in e for e in errs), (k, delta, errs))
            self.assertTrue(any("does not reach the signed completeness root" in e or
                                "malformed" in e for e in errs), (k, delta, errs))
        b = copy.deepcopy(self.s.bundle)  # both edits at once, keeping them consistent with each other
        b["completeness"]["positions"].reverse()
        self.assertTrue(complete_errors(self.s.check(b)))

    def test_d_completeness_leaf_from_a_different_family(self):
        b = copy.deepcopy(self.s.bundle)
        b["completeness"] = copy.deepcopy(self.other["completeness"])
        errs = complete_errors(self.s.check(b))
        self.assertTrue(any("does not reach the signed completeness root" in e for e in errs), errs)
        # a different family's leaf whose count and positions are rewritten to look like ours
        b2 = copy.deepcopy(self.s.bundle)
        b2["completeness"]["index"] = self.other["completeness"]["index"]
        b2["completeness"]["audit_path"] = self.other["completeness"]["audit_path"]
        self.assertTrue(complete_errors(self.s.check(b2)))

    def test_e_non_inclusion_with_non_adjacent_neighbours(self):
        case, salt = absent_salt_case(self.s, 1)
        good, _ = issue_non_inclusion(self.s.log, case, salt, self.s.mw, auditor_key=self.s.auditor)
        self.assertEqual(complete_errors(self.s.check(good)), [])
        ct = cp_tree(self.s, good)
        j = good["completeness"]["right"]["index"]
        for tamper in ("right_one_further", "left_one_earlier"):
            b = copy.deepcopy(good)
            if tamper == "right_one_further":
                b["completeness"]["right"] = merkle._neighbour(ct, j + 1)
            else:
                b["completeness"]["left"] = merkle._neighbour(ct, j - 2) if j >= 2 else None
            errs = complete_errors(self.s.check(b))
            self.assertTrue(errs, tamper)
            if tamper == "right_one_further":
                self.assertTrue(any("not adjacent" in e for e in errs), errs)

    def test_f_non_inclusion_claim_for_an_id_that_exists(self):
        s = self.s
        ct = cp_tree(s, s.bundle)
        ids = [r["id"] for r in ct["rows"]]
        fam = next(f for f in s.flagged
                   if 1 <= ids.index(merkle.hash_case_id_v2(s.store.get(f), f)) < len(ids) - 1)
        b0, _ = s.issue(fam)
        ct = cp_tree(s, b0)
        ids = [r["id"] for r in ct["rows"]]
        i = ids.index(b0["hashed_id"])
        claims = {"neighbours around it": (i - 1, i + 1),   # not adjacent: its own leaf is between
                  "its own leaf as right": (i - 1, i),
                  "its own leaf as left": (i, i + 1)}
        for name, (l, r) in claims.items():
            b = copy.deepcopy(b0)
            b["kind"], b["entries"] = "non_inclusion", []
            b["completeness"] = {"kind": "non_inclusion", "left": merkle._neighbour(ct, l),
                                 "right": merkle._neighbour(ct, r)}
            errs = complete_errors(s.check(b))
            self.assertTrue(errs, name)
        b = copy.deepcopy(b0)
        b["kind"], b["entries"] = "non_inclusion", []
        b["completeness"] = {"kind": "non_inclusion", "left": merkle._neighbour(ct, i - 1),
                             "right": merkle._neighbour(ct, i + 1)}
        self.assertTrue(any("not adjacent" in e for e in complete_errors(s.check(b))))
        with self.assertRaises(ValueError):  # and the honest issuer refuses to make that claim
            issue_non_inclusion(s.log, b0["case_id"], b0["case_salt"], s.mw)

    def test_a_section_cannot_be_dropped_or_relabelled(self):
        b = copy.deepcopy(self.s.bundle)
        del b["completeness"]
        self.assertTrue(any("no completeness section" in e for e in self.s.check(b)))
        b = copy.deepcopy(self.s.bundle)
        b["completeness"]["kind"] = "non_inclusion"
        self.assertTrue(complete_errors(self.s.check(b)))

    def test_downgrade_to_a_version_1_checkpoint_needs_require_complete(self):
        s = self.s
        n = s.bundle["checkpoint"]["tree_size"]
        v1, _ = merkle.make_checkpoint(s.log, n, s.log.entries())  # validly signed, no completeness
        b = copy.deepcopy(s.bundle)
        b["checkpoint"] = v1
        # the witness holds the version-2 record for this size, so the swap is visible there
        self.assertTrue(any("witness holds a different" in e for e in s.check(b)))
        b["witness_anchors"] = []
        errs, notes = vb.verify(b, pub(s.key))
        self.assertEqual(errs, [])
        self.assertTrue(any("completeness NOT checked" in x for x in notes), notes)
        errs, _ = vb.verify(b, pub(s.key), None, True)
        self.assertTrue(any("completeness required" in e for e in errs), errs)


class NoEntries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Setup()

    @classmethod
    def tearDownClass(cls):
        cls.s.close()

    def test_a_family_with_no_entries_gets_a_valid_non_inclusion_proof(self):
        s = self.s
        before_entries, before_anchors = len(s.log.entries()), len(s.mw.anchors())
        for k in range(3):
            salt = merkle.new_case_salt()
            b, st = issue_non_inclusion(s.log, f"NOBODY{k}", salt, s.mw, auditor_key=s.auditor)
            errs, notes = vb.verify(b, pub(s.key), pub(s.auditor), True)
            self.assertEqual(errs, [], k)
            self.assertTrue(any(x.startswith("complete: NO entry carries this hashed id")
                                for x in notes), notes)
            self.assertEqual(b["entries"], [])
            self.assertEqual(b["kind"], "non_inclusion")
        # nothing was written to the chain or to the witness for these misses
        self.assertEqual(len(s.log.entries()), before_entries)
        self.assertEqual(len(s.mw.anchors()), before_anchors)
        # and the standalone script says OK for one
        with tempfile.TemporaryDirectory() as t:
            shutil.copy(REPO / "verify_bundle.py", t)
            Path(t, "n.json").write_text(json.dumps(b))
            r = subprocess.run([sys.executable, "-I", "verify_bundle.py", "n.json", "--pubkey",
                                pub(s.key), "--auditor-pubkey", pub(s.auditor)],
                               cwd=t, capture_output=True, text=True, env={})
            self.assertEqual((r.returncode, r.stdout.splitlines()[0]), (0, "OK"), r.stdout)

    def test_the_same_proof_does_not_verify_for_a_different_salt_or_case(self):
        s = self.s
        salt = merkle.new_case_salt()
        b, _ = issue_non_inclusion(s.log, "NOBODY", salt, s.mw)
        for field, value in (("case_id", "NOBODY2"), ("case_salt", merkle.new_case_salt())):
            x = copy.deepcopy(b)
            x[field] = value
            self.assertTrue(any("hashed id" in e for e in vb.verify(x, pub(s.key))[0]))


class TreeEdgeCases(unittest.TestCase):
    """Empty tree, one leaf, boundaries, and an exhaustive check that only the true bracket is
    ever accepted, on synthetic trees checked by the standalone verifier's own code."""

    @staticmethod
    def synth(values):
        rows = []
        for v in values:
            pid = format(v, "064x")
            pay = merkle.payload_hash(1, merkle.positions_hash([v])).hex()
            rows.append({"id": pid, "count": 1, "positions": [v], "payload": pay,
                         "leaf": merkle.complete_leaf_hash(pid, bytes.fromhex(pay))})
        return {"rows": rows, "levels": merkle.levels_from_leaves([r["leaf"] for r in rows],
                                                                   merkle.COMPLETE_EMPTY)}

    def test_only_the_true_bracket_is_accepted_for_every_size_up_to_9(self):
        for size in range(0, 10):
            vals = [10 * (k + 1) for k in range(size)]
            ct = self.synth(vals)
            root, c = merkle.completeness_root(ct).hex(), len(vals)
            probes = [5] + [10 * k + 5 for k in range(1, size + 1)]
            for p in probes:  # absent ids: below first, between, above last
                hid = format(p, "064x")
                i = sum(1 for v in vals if v < p)
                block = merkle.completeness_proof(ct, hid)
                self.assertEqual(block["kind"], "non_inclusion")
                self.assertEqual(vb.non_inclusion_errors(hid, block, c, root), [], (size, p))
                if size:
                    cands = [None] + list(range(size))
                    for l in cands:
                        for r in cands:
                            blk = {"left": None if l is None else merkle._neighbour(ct, l),
                                   "right": None if r is None else merkle._neighbour(ct, r)}
                            ok = not vb.non_inclusion_errors(hid, blk, c, root)
                            want = (l == (i - 1 if i > 0 else None)
                                    and r == (i if i < size else None))
                            self.assertEqual(ok, want, (size, p, l, r))
            for v in vals:  # ids that exist: NO claim is accepted, whatever the neighbours
                hid = format(v, "064x")
                self.assertEqual(merkle.completeness_proof(ct, hid)["kind"], "inclusion")
                cands = [None] + list(range(size))
                for l in cands:
                    for r in cands:
                        blk = {"left": None if l is None else merkle._neighbour(ct, l),
                               "right": None if r is None else merkle._neighbour(ct, r)}
                        self.assertTrue(vb.non_inclusion_errors(hid, blk, c, root), (size, v, l, r))

    def test_the_empty_tree(self):
        ct = self.synth([])
        root = merkle.completeness_root(ct)
        self.assertEqual(root, merkle.COMPLETE_EMPTY)
        self.assertEqual(vb.COMPLETE_EMPTY, merkle.COMPLETE_EMPTY)
        hid = "ab" * 32
        self.assertEqual(vb.non_inclusion_errors(hid, {"left": None, "right": None}, 0,
                                                 root.hex()), [])
        self.assertTrue(vb.non_inclusion_errors(hid, {"left": None, "right": None}, 0, "00" * 32))

    def test_inclusion_proofs_verify_for_every_leaf_and_size(self):
        for size in range(1, 12):
            ct = self.synth([7 * (k + 1) for k in range(size)])
            root = merkle.completeness_root(ct).hex()
            for i, row in enumerate(ct["rows"]):
                block = merkle.completeness_proof(ct, row["id"])
                self.assertEqual(vb.inclusion_complete_errors(row["id"], block, row["positions"],
                                                              99, size, root), [], (size, i))
                self.assertTrue(vb.inclusion_complete_errors(row["id"], block, [], 99, size, root))

    def test_leaf_and_positions_hashes_agree_between_builder_and_verifier(self):
        for seqs in ([1], [1, 5, 9], list(range(1, 40)), [2 ** 40]):
            self.assertEqual(merkle.positions_hash(seqs), vb.positions_hash(seqs))
            pay = merkle.payload_hash(len(seqs), merkle.positions_hash(seqs)).hex()
            self.assertEqual(merkle.complete_leaf_hash("cd" * 32, bytes.fromhex(pay)),
                             vb.complete_leaf("cd" * 32, pay))
        # the order of positions matters, and a leaf is not an entries-tree leaf
        self.assertNotEqual(merkle.positions_hash([1, 2]), merkle.positions_hash([2, 1]))
        self.assertNotEqual(merkle.complete_leaf_hash("cd" * 32, b"\x00" * 32),
                            merkle.leaf_hash("cd" * 32))

    def test_only_64_hex_ids_are_in_the_tree(self):
        def e(seq, did):
            return {"seq": seq, "body": {"decision_id": did}}
        good = "0a" * 32
        entries = [e(1, good), e(2, "aggregate-3"), e(3, good), e(4, "0A" * 32), e(5, "ab" * 31),
                   e(6, None), e(7, 17), e(8, "")]
        rows = merkle.build_completeness(entries)["rows"]
        self.assertEqual([(r["id"], r["count"], r["positions"]) for r in rows],
                         [(good, 2, [1, 3])])
        self.assertFalse(any(merkle.is_case_id(x) for x in ("aggregate-3", "0A" * 32, "", None)))


class CountersignChecksBothRoots(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Setup()

    @classmethod
    def tearDownClass(cls):
        cls.s.close()

    def test_refuses_a_wrong_completeness_root_or_size_even_if_the_log_key_signed_it(self):
        s = self.s
        cp, chain = s.bundle["checkpoint"], s.log.root / "chain.jsonl"
        for field, value in (("completeness_root", "11" * 32),
                             ("completeness_size", cp["completeness_size"] + 1)):
            bad = dict(cp, **{field: value})
            bad["sig"] = s.key.sign(merkle.checkpoint_message(bad)).hex()
            with self.assertRaises(ValueError) as cm:
                countersign(chain, bad, s.auditor, s.key.public_key())
            self.assertIn("completeness", str(cm.exception))
        # with the right values it signs, and the signature covers BOTH roots
        c = countersign(chain, cp, s.auditor, s.key.public_key())
        self.assertTrue(vb.sig_ok(pub(s.auditor), vb._countersign_message(cp), c["sig"]))
        changed = dict(cp, completeness_root="11" * 32)
        self.assertFalse(vb.sig_ok(pub(s.auditor), vb._countersign_message(changed), c["sig"]))
        # a version-1 countersignature cannot be read as a version-2 one
        self.assertNotEqual(merkle.countersign_message(cp),
                            merkle.countersign_message({k: v for k, v in cp.items()
                                                        if k not in ("version", "completeness_root",
                                                                     "completeness_size")}))

    def test_a_countersignature_over_another_checkpoint_does_not_verify(self):
        b = copy.deepcopy(self.s.bundle)
        later, _ = self.s.issue(self.s.flagged[1])
        b["countersignatures"] = later["countersignatures"]
        self.assertTrue(any("countersignature" in e for e in self.s.check(b)))


class OldBundlesStillWork(unittest.TestCase):
    def test_a_format_1_bundle_verifies_and_says_completeness_was_not_checked(self):
        s = Setup()
        try:
            old, _ = issue_bundle(s.log, s.fid, s.store.get(s.fid), s.mw, auditor_key=s.auditor,
                                  completeness=False)
            self.assertEqual(old["format"], "art12-evidence/1")
            self.assertNotIn("version", old["checkpoint"])
            errs, notes = vb.verify(old, pub(s.key), pub(s.auditor))
            self.assertEqual(errs, [])
            self.assertTrue(any("completeness NOT checked" in x for x in notes), notes)
            self.assertFalse(any(x.startswith("complete:") for x in notes))
            errs, _ = vb.verify(old, pub(s.key), pub(s.auditor), True)
            self.assertTrue(any("completeness required" in e for e in errs), errs)
        finally:
            s.close()


if __name__ == "__main__":
    unittest.main()
