"""Derived tie-break keys (tiebreak.py): an option, default OFF.

The tamper tests are the strong kind: the tamperer re-hashes the WHOLE chain and re-signs the
witness records over the new chain, so the plain chain verify() still passes. Only the
derivation check can catch them."""
import copy
import json
import random
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import generate_key, verify
from art12log.core import GENESIS, canon, entry_hash, sha
from dutch_case import RiskScorer, generate_families
from dutch_case import tiebreak as tb
from dutch_case.replay import hash_case_id, write_run

SEED, NONCE = "11" * 32, "22" * 16
OPT = {"seed": SEED, "nonce": NONCE}
N = 1000


def make(tier="full-record", derived=OPT, n=N, fams=None, salt=None, root=None):
    tmp = tempfile.TemporaryDirectory()
    d = Path(root or tmp.name)
    fams = fams or generate_families(n=n)
    log, v, _ = write_run(fams, RiskScorer(), tier, d / "log", d / "w" / "a.jsonl",
                          generate_key(), salt or secrets.token_hex(16), derived_ties=derived)
    assert v["ok"], v["errors"][:2]
    return tmp, log, fams


def plain_ok(log):
    return verify(log.root, log.public_key, log.witness.anchors())["ok"]


def rewrite(log, mutate, resign_witness=True):
    """Apply `mutate(entries)`, re-hash and re-link every entry, and (unless told not to)
    re-sign the witness's and the log's own checkpoints over the new chain: an owner who
    controls the witness too."""
    entries = [json.loads(ln) for ln in log.chain_path.read_text().splitlines() if ln.strip()]
    entries = mutate(entries) or entries
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        e["seq"], e["prev_hash"] = i, prev
        e["body_hash"] = sha(canon(e["body"]))
        e["hash"] = entry_hash(e)
        prev = e["hash"]
    log.chain_path.write_text("".join(canon(e) + "\n" for e in entries))
    if not resign_witness:
        return
    fixed = []
    for a in log.witness.anchors():
        if a["seq"] > len(entries):
            continue
        a = {k: a[k] for k in ("system_id", "seq", "head", "ts")}
        a["head"] = entries[a["seq"] - 1]["hash"]
        a["sig"] = log.key.sign(canon(a).encode()).hex()
        fixed.append(a)
    text = "".join(canon(a) + "\n" for a in fixed)
    log.witness.path.write_text(text)
    (log.root / "checkpoints.jsonl").write_text(text)


def by_event(entries, event):
    return [e for e in entries if e["body"]["event_type"] == event]


def tied_pair(entries):
    """(a flagged tied id, an unflagged tied id): the cut falls inside a tie."""
    inf = by_event(entries, "inference")
    th = inf[0]["body"]["params"]["threshold"]
    tied = [e["body"]["decision_id"] for e in inf if e["body"]["params"]["score"] == th]
    flagged = {e["body"]["decision_id"] for e in inf if e["body"]["params"]["decision"] == "flagged"}
    f = next(i for i in tied if i in flagged)
    u = next(i for i in tied if i not in flagged)
    return f, u


class Honest(unittest.TestCase):
    def test_a_clean_run_verifies_on_both_tiers_with_zero_mismatches(self):
        for tier in ("minimal", "full-record"):
            tmp, log, _ = make(tier)
            try:
                r = tb.verify_derived_ties(log)
                self.assertTrue(r["ok"], (tier, r["errors"]))
                nums = r["numbers"]
                self.assertEqual((nums["key_mismatches"], nums["decision_mismatches"],
                                  nums["tied_mismatches"]), (0, 0, 0))
                self.assertGreater(nums["tied_flagged"], 0)
                self.assertLess(nums["tied_flagged"], nums["tied"])  # the cut is inside a tie
                self.assertTrue(all(r["checks"].values()))
                ev = log.entries()
                self.assertEqual(ev[0]["body"]["event_type"], tb.EVENT_COMMIT)
                self.assertEqual(ev[0]["seq"], 1)
                self.assertEqual(ev[-1]["body"]["event_type"], tb.EVENT_REVEAL)
                self.assertTrue(plain_ok(log))
            finally:
                tmp.cleanup()

    def test_the_commitment_is_witnessed_before_any_case(self):
        tmp, log, _ = make()
        try:
            first = log.witness.anchors()[0]
            self.assertEqual((first["seq"], first["head"]), (1, log.entries()[0]["hash"]))
            r = tb.verify_derived_ties(log, anchors=[])  # without that witness record
            self.assertFalse(r["checks"]["commitment_witnessed"])
            self.assertTrue(any("pins the commitment" in e for e in r["errors"]))
        finally:
            tmp.cleanup()

    def test_option_off_changes_nothing(self):
        tmp, log, fams = make(derived=None)
        try:
            self.assertEqual(tb.verify_derived_ties(log), tb.NOT_RECOVERABLE)
            events = {e["body"]["event_type"] for e in log.entries()}
            self.assertEqual(events, {"inference", "human_review"})
            keys = {e["body"]["decision_id"]: e["body"]["params"]["tie_break_key"]
                    for e in by_event(log.entries(), "inference")}
            self.assertEqual(sorted(keys.values()), list(range(len(fams))))  # a shuffle position
        finally:
            tmp.cleanup()

    def test_the_version_hash_names_the_rule_only_when_the_option_is_on(self):
        from dutch_case.replay import model_version_hash
        sc = RiskScorer()
        self.assertEqual(model_version_hash(sc), model_version_hash(sc, None))
        self.assertNotEqual(model_version_hash(sc), model_version_hash(sc, tb.TieBreak.rule))

    def test_other_tiers_refuse_the_option(self):
        for tier in ("legacy", "minimal+group", "minimal+group+flag"):
            with tempfile.TemporaryDirectory() as t:
                d = Path(t)
                with self.assertRaises(ValueError):
                    write_run(generate_families(n=100), RiskScorer(), tier, d / "l",
                              d / "w" / "a.jsonl", generate_key(), "s", derived_ties=True)

    def test_a_random_seed_is_drawn_when_none_is_given(self):
        tmp, log, _ = make(derived=True, n=200)
        tmp2, log2, _ = make(derived=True, n=200)
        try:
            s1 = by_event(log.entries(), tb.EVENT_REVEAL)[0]["body"]["params"]["seed"]
            s2 = by_event(log2.entries(), tb.EVENT_REVEAL)[0]["body"]["params"]["seed"]
            self.assertNotEqual(s1, s2)
            self.assertTrue(tb.verify_derived_ties(log)["ok"])
        finally:
            tmp.cleanup()
            tmp2.cleanup()


class KeyFunction(unittest.TestCase):
    def test_derivation_properties(self):
        seed = bytes.fromhex(SEED)
        a, b = hash_case_id("s", "F1"), hash_case_id("s", "F2")
        self.assertEqual(tb.derive_key(seed, a), tb.derive_key(seed, a))
        self.assertNotEqual(tb.derive_key(seed, a), tb.derive_key(seed, b))
        self.assertNotEqual(tb.derive_key(seed, a), tb.derive_key(bytes(32), a))
        self.assertTrue(0 <= tb.derive_key(seed, a) < 2 ** tb.KEY_BITS)
        self.assertEqual(tb.batch_hash([a, b]), tb.batch_hash([b, a]))
        self.assertNotEqual(tb.batch_hash([a, b]), tb.batch_hash([a]))
        self.assertNotEqual(tb.commitment(seed, bytes(16)), tb.commitment(seed, b"\x01" * 16))

    def test_keys_and_flags_do_not_depend_on_the_input_order(self):
        fams = generate_families(n=600)
        shuffled = list(fams)
        random.Random(5).shuffle(shuffled)
        self.assertNotEqual([f["family_id"] for f in fams], [f["family_id"] for f in shuffled])
        out = []
        for order in (fams, shuffled):
            tmp, log, _ = make("minimal", fams=order, salt="fixed-salt")
            try:
                inf = by_event(log.entries(), "inference")
                out.append(({e["body"]["decision_id"]: e["body"]["params"]["tie_break_key"]
                             for e in inf},
                            {e["body"]["decision_id"] for e in inf
                             if e["body"]["params"]["decision"] == "flagged"}))
                self.assertTrue(tb.verify_derived_ties(log)["ok"])
            finally:
                tmp.cleanup()
        self.assertEqual(out[0][0], out[1][0])  # identical key for every case
        self.assertEqual(out[0][1], out[1][1])  # identical flag set
        # the old shuffle, by contrast, DOES depend on the order of the input list
        sc = RiskScorer()
        self.assertNotEqual(sc.tie_break_keys(fams), sc.tie_break_keys(shuffled))

    def test_a_different_seed_changes_the_keys_and_who_is_flagged_among_ties(self):
        fams = generate_families(n=N)
        runs = []
        for seed in ("11" * 32, "33" * 32):
            tmp, log, _ = make("minimal", derived={"seed": seed, "nonce": NONCE}, fams=fams,
                               salt="fixed-salt")
            try:
                inf = by_event(log.entries(), "inference")
                runs.append(({e["body"]["decision_id"]: e["body"]["params"]["tie_break_key"]
                              for e in inf},
                             {e["body"]["decision_id"] for e in inf
                              if e["body"]["params"]["decision"] == "flagged"}))
            finally:
                tmp.cleanup()
        self.assertNotEqual(runs[0][0], runs[1][0])
        self.assertNotEqual(runs[0][1], runs[1][1])
        self.assertEqual(len(runs[0][1]), len(runs[1][1]))  # the capacity is the same


class MustFail(unittest.TestCase):
    """(a)-(e), each with the chain re-hashed and the witness re-signed by the tamperer."""

    def setUp(self):
        self.tmp, self.log, _ = make()
        self.addCleanup(self.tmp.cleanup)
        self.assertTrue(tb.verify_derived_ties(self.log)["ok"])

    def test_a_one_logged_key_changed_and_the_chain_rehashed(self):
        def change(entries):
            e = by_event(entries, "inference")[17]
            e["body"]["params"]["tie_break_key"] += 1
        # the weak case: chain re-hashed but the witness not re-signed. The plain chain check
        # already fails; the derivation check fails too.
        tmp2, log2, _ = make()
        try:
            rewrite(log2, change, resign_witness=False)
            self.assertFalse(plain_ok(log2))
            self.assertFalse(tb.verify_derived_ties(log2)["checks"]["keys_are_derived"])
        finally:
            tmp2.cleanup()
        # the strong case: everything consistent, including the witness
        rewrite(self.log, change)
        self.assertTrue(plain_ok(self.log), "the tamperer's log passes the chain check")
        r = tb.verify_derived_ties(self.log)
        self.assertFalse(r["ok"])
        self.assertFalse(r["checks"]["keys_are_derived"])
        self.assertTrue(any("1 logged tie_break_key values differ from the derived key" in e
                            for e in r["errors"]), r["errors"])
        self.assertEqual(r["numbers"]["key_mismatches"], 1)

    def test_b_a_wrong_seed_in_the_reveal(self):
        def change(entries):
            by_event(entries, tb.EVENT_REVEAL)[0]["body"]["params"]["seed"] = "99" * 32
        rewrite(self.log, change)
        self.assertTrue(plain_ok(self.log))
        r = tb.verify_derived_ties(self.log)
        self.assertFalse(r["ok"])
        self.assertFalse(r["checks"]["commitment_matches_reveal"])
        self.assertFalse(r["checks"]["keys_are_derived"])
        self.assertTrue(any("does not match the revealed seed" in e for e in r["errors"]))

    def test_c_a_commitment_that_does_not_match_the_reveal(self):
        def change(entries):
            p = by_event(entries, tb.EVENT_COMMIT)[0]["body"]["params"]
            p["commitment"] = tb.commitment(bytes.fromhex("99" * 32), bytes.fromhex(NONCE))
        rewrite(self.log, change)
        self.assertTrue(plain_ok(self.log))
        r = tb.verify_derived_ties(self.log)
        self.assertFalse(r["ok"])
        self.assertFalse(r["checks"]["commitment_matches_reveal"])
        self.assertTrue(r["checks"]["keys_are_derived"])  # the keys fit the REVEALED seed
        self.assertTrue(any("does not match the revealed seed" in e for e in r["errors"]))

    def test_d_a_decision_moved_to_a_different_tied_family_with_consistent_keys(self):
        f, u = tied_pair(self.log.entries())

        def change(entries):
            for e in by_event(entries, "inference"):
                if e["body"]["decision_id"] == f:
                    e["body"]["params"]["decision"] = "not_flagged"
                elif e["body"]["decision_id"] == u:
                    e["body"]["params"]["decision"] = "flagged"
        rewrite(self.log, change)
        self.assertTrue(plain_ok(self.log))
        r = tb.verify_derived_ties(self.log)
        self.assertFalse(r["ok"])
        self.assertTrue(r["checks"]["keys_are_derived"])           # the keys are all consistent
        self.assertFalse(r["checks"]["decisions_replayed"])
        self.assertEqual((r["numbers"]["decision_mismatches"], r["numbers"]["tied_mismatches"]),
                         (2, 2))
        self.assertFalse(r["checks"]["reviews_are_the_flagged"])   # and the review entries lag

    def test_d2_the_review_entry_moved_as_well_is_still_caught(self):
        f, u = tied_pair(self.log.entries())

        def change(entries):
            for e in by_event(entries, "inference"):
                if e["body"]["decision_id"] == f:
                    e["body"]["params"]["decision"] = "not_flagged"
                elif e["body"]["decision_id"] == u:
                    e["body"]["params"]["decision"] = "flagged"
            for e in by_event(entries, "human_review"):
                if e["body"]["decision_id"] == f:
                    e["body"]["decision_id"] = u
        rewrite(self.log, change)
        self.assertTrue(plain_ok(self.log))
        r = tb.verify_derived_ties(self.log)
        self.assertFalse(r["ok"])
        self.assertTrue(r["checks"]["reviews_are_the_flagged"])
        self.assertFalse(r["checks"]["decisions_replayed"])
        self.assertEqual(r["numbers"]["decision_mismatches"], 2)

    def test_e_the_reveal_is_missing(self):
        rewrite(self.log, lambda entries: entries[:-1])
        r = tb.verify_derived_ties(self.log)
        self.assertFalse(r["ok"])
        self.assertFalse(r["checks"]["reveal_present"])
        self.assertTrue(any("no seed reveal" in e for e in r["errors"]))
        self.assertIsNone(r["numbers"]["key_mismatches"])  # nothing can be derived without it

    def test_e2_a_reveal_removed_without_fixing_the_witness_also_breaks_the_chain_check(self):
        lines = self.log.chain_path.read_text().splitlines()
        self.log.chain_path.write_text("\n".join(lines[:-1]) + "\n")
        self.assertFalse(plain_ok(self.log))
        self.assertFalse(tb.verify_derived_ties(self.log)["checks"]["reveal_present"])

    def test_the_batch_cannot_be_swapped_after_the_commitment(self):
        def change(entries):
            by_event(entries, "inference")[3]["body"]["decision_id"] = "ab" * 32
        rewrite(self.log, change)
        r = tb.verify_derived_ties(self.log)
        self.assertFalse(r["ok"])
        self.assertFalse(r["checks"]["batch_is_the_committed_batch"])

    def test_a_commitment_written_after_the_first_case_is_not_before_the_cases(self):
        def change(entries):
            entries.insert(5, entries.pop(0))  # the commitment moves behind four decisions
        rewrite(self.log, change)
        r = tb.verify_derived_ties(self.log)
        self.assertFalse(r["ok"])
        self.assertFalse(r["checks"]["commitment_before_cases"])

    def test_duplicate_events_are_refused(self):
        def change(entries):
            entries.insert(1, copy.deepcopy(entries[0]))
        rewrite(self.log, change)
        r = tb.verify_derived_ties(self.log)
        self.assertFalse(r["checks"]["one_commitment"])


if __name__ == "__main__":
    unittest.main()
