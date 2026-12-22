"""Derived tie-break keys: an OPTION (default OFF) of the minimal and full-record tiers.

PROBLEM. replay_flag_decisions (auditor.py) reproduces every flag decision from the logged
tie_break_key, but the party that writes the log also writes the keys, so a clean replay shows
INTERNAL CONSISTENCY, not honesty: the agency can pick any key per case.

THIS OPTION. The key is no longer a free per-case value. For a run with the option on:
  1. entry 1 is a `seed_commitment`: sha256(domain || seed || nonce), plus a BATCH commitment
     (sha256 over the sorted hashed ids of every case about to be decided). It is published to
     the witness (a checkpoint) before any case is logged.
  2. tie_break_key = first KEY_BITS bits of HMAC-SHA256(seed, domain || hashed id). It depends
     on the case's hashed id and the seed only, never on input order.
  3. flag rule, unchanged: rank by score descending, then key ascending (then hashed id, so an
     equal-key collision is not ambiguous), take the first `capacity`.
  4. the last entry before the final checkpoint is a `seed_reveal` (seed, nonce).
verify_derived_ties() is the auditor's check: commitment == reveal; the commitment was witnessed
before the first case; the cases decided are exactly the committed batch; every logged key is the
derived key; every decision, ties included, is reproduced; the reviewer entries are the flagged.
All of it reads the log and the witness, nothing from the simulation.

WHAT IT BUYS. After the witnessed commitment, nobody can change a key, a decision, or the set of
cases without being caught, even if they also re-hash the whole chain and re-sign the witness
records (the derivation does not depend on the chain's hashes). Moving a tied case in or out of
the flagged set now needs a different seed or different hashed ids, both committed.

WHAT IT DOES NOT BUY (read this before relying on it).
 * GRINDING. The agency chooses the seed, the nonce AND the salts that make the hashed ids. If
   it chooses them AFTER seeing the cases it can search for a combination whose derived keys
   flag the families it wants: the commitment only proves what was fixed, and when, relative to
   the log, not that it was fixed before the cases were KNOWN (the batch exists before the run).
   That is why the batch commitment is in the same event: with the seed alone, the agency could
   still pick the salts after the witnessed commitment.
 * PROPOSED ANCHOR (not built): make the seed depend on randomness the agency cannot control. The
   agency commits to (batch hash, hash of its own seed share) with the witness; the witness
   returns a beacon that did not exist before that record (for example its signature over the
   record, or a public randomness-beacon round published after it); seed = H(agency share ||
   beacon). The agency can no longer search after seeing the beacon, and cannot see the beacon
   before it commits. This needs a witness that signs, and a share/beacon field in the events.
 * WHAT WAS BUILT instead: the commitment is entry 1 and a witness checkpoint covers it before the
   first case; verify_derived_ties() checks that checkpoint (signature, seq, head). With a witness
   the agency cannot rewrite, that fixes the ORDER: the seed and the batch were fixed before the
   decisions were written.
 * SCORES. The replay trusts the logged scores. It shows keys, decisions and capacity agree with
   them; it does not show the scores are what the model would have produced.
 * KEY SIZE. KEY_BITS = 52 keeps the integer exactly representable in JSON consumers that use
   doubles; at 5,000 cases an equal-key collision has probability about 3e-9 and is resolved by
   the hashed id in any case."""
import hashlib
import hmac
import secrets

from art12log.core import checkpoint_valid

from .auditor import NOT_RECOVERABLE

EVENT_COMMIT = "seed_commitment"
EVENT_REVEAL = "seed_reveal"
SEED_ID = "tie-break-seed"   # decision_id of both events; not 64 hex, so not a case id
COMMIT_DOMAIN = b"art12/tie-seed-commit/v1\x00"
KEY_DOMAIN = b"art12/tie-key/v1\x00"
BATCH_DOMAIN = b"art12/tie-batch/v1\x00"
KEY_BITS = 52
SEED_BYTES = 32
NONCE_BYTES = 16
KEY_RULE = (f"first {KEY_BITS} bits of HMAC-SHA256(seed, domain || hashed id); "
            "then hashed id on an equal key")
TIE_BREAK_TEXT = "derived: " + KEY_RULE + "; seed committed in the first entry, revealed in the last"


def commitment(seed: bytes, nonce: bytes) -> str:
    return hashlib.sha256(COMMIT_DOMAIN + seed + nonce).hexdigest()


def batch_hash(hashed_ids) -> str:
    """Over the SORTED ids, one per line: the same set gives the same hash in any order."""
    return hashlib.sha256(BATCH_DOMAIN + "\n".join(sorted(hashed_ids)).encode("ascii")).hexdigest()


def derive_key(seed: bytes, hashed_id: str) -> int:
    mac = hmac.new(seed, KEY_DOMAIN + hashed_id.encode("ascii"), hashlib.sha256).digest()
    return int.from_bytes(mac[:8], "big") >> (64 - KEY_BITS)


class TieBreak:
    """The seed material of one run (used by the writer)."""

    def __init__(self, seed: bytes, nonce: bytes):
        if len(seed) != SEED_BYTES or len(nonce) != NONCE_BYTES:
            raise ValueError(f"seed is {SEED_BYTES} bytes and nonce {NONCE_BYTES} bytes")
        self.seed, self.nonce = seed, nonce

    @classmethod
    def new(cls, seed=None, nonce=None):
        """seed and nonce are hex strings; random when omitted."""
        return cls(bytes.fromhex(seed) if seed else secrets.token_bytes(SEED_BYTES),
                   bytes.fromhex(nonce) if nonce else secrets.token_bytes(NONCE_BYTES))

    rule = TIE_BREAK_TEXT

    def keys(self, ids_by_family):
        """{family_id: derived key}, from the hashed ids only."""
        return {fid: derive_key(self.seed, hid) for fid, hid in ids_by_family.items()}

    def flag(self, families, scorer, ids_by_family):
        """{family_id: (score, flagged)} by the SAME rule verify_derived_ties replays: rank by
        score descending, then derived key, then hashed id; take the first capacity. Does not
        depend on the order of `families`."""
        score = {f["family_id"]: scorer.score(f) for f in families}
        key = self.keys(ids_by_family)
        ranked = sorted(score, key=lambda i: (-score[i], key[i], ids_by_family[i]))
        flagged = set(ranked[:scorer.capacity(len(families))])
        return {i: (score[i], i in flagged) for i in score}

    def commit_params(self, hashed_ids):
        ids = list(hashed_ids)
        return {"commitment": commitment(self.seed, self.nonce),
                "scheme": "sha256(domain || seed || nonce)", "key_rule": KEY_RULE,
                "batch_size": len(ids), "batch_hash": batch_hash(ids)}

    def reveal_params(self, commit_seq):
        return {"seed": self.seed.hex(), "nonce": self.nonce.hex(), "commitment_seq": commit_seq}


# -- the auditor's check ------------------------------------------------------------------
def verify_derived_ties(log, anchors=None):
    """From the log and the witness only. NOT_RECOVERABLE for a log with no seed commitment
    (the old tie_break_key path). Otherwise {"ok", "errors", "checks", "numbers"}."""
    entries = log.entries()
    commits = [e for e in entries if e["body"]["event_type"] == EVENT_COMMIT]
    reveals = [e for e in entries if e["body"]["event_type"] == EVENT_REVEAL]
    if not commits and not reveals:
        return NOT_RECOVERABLE
    anchors = log.witness.anchors() if anchors is None else anchors
    errors, checks = [], {}
    scored = [e for e in entries if e["body"]["event_type"] == "inference"]
    reviews = [e for e in entries if e["body"]["event_type"] == "human_review"]

    def check(name, ok, why):
        checks[name] = bool(ok)
        if not ok:
            errors.append(why)

    check("one_commitment", len(commits) == 1, f"{len(commits)} seed commitments (need exactly 1)")
    check("reveal_present", len(reveals) == 1,
          "no seed reveal" if not reveals else f"{len(reveals)} seed reveals (need exactly 1)")
    commit = commits[0] if commits else None
    reveal = reveals[0] if reveals else None
    cp = commit["body"]["params"] if commit else {}
    if commit:
        check("commitment_before_cases", all(commit["seq"] < e["seq"] for e in scored),
              "the seed commitment does not come before every decision")
        pins = [a for a in anchors if a.get("seq") == commit["seq"]
                and a.get("head") == commit["hash"] and checkpoint_valid(a, log.public_key)]
        check("commitment_witnessed", pins,
              "no valid witness checkpoint pins the commitment at its own seq: it is not "
              "shown to precede the cases")
    if reveal:
        check("reveal_after_cases", all(reveal["seq"] > e["seq"] for e in scored + reviews),
              "the seed reveal does not come after every decision and review")
    seed = None
    if commit and reveal:
        rp = reveal["body"]["params"]
        try:
            seed, nonce = bytes.fromhex(rp["seed"]), bytes.fromhex(rp["nonce"])
        except (KeyError, ValueError, TypeError):
            seed = nonce = None
        check("reveal_well_formed", seed is not None and len(seed) == SEED_BYTES
              and len(nonce) == NONCE_BYTES and rp.get("commitment_seq") == commit["seq"],
              "the seed reveal is malformed or names another commitment")
        if seed is None or len(seed) != SEED_BYTES or len(nonce) != NONCE_BYTES:
            seed = None
        else:
            check("commitment_matches_reveal", commitment(seed, nonce) == cp.get("commitment"),
                  "the commitment does not match the revealed seed and nonce")
    ids = [e["body"]["decision_id"] for e in scored]
    if commit:
        check("batch_is_the_committed_batch",
              len(set(ids)) == len(ids) and len(ids) == cp.get("batch_size")
              and batch_hash(ids) == cp.get("batch_hash"),
              "the cases decided are not exactly the committed batch (or an id repeats)")
    numbers = {"decisions": len(scored), "flagged": 0, "tied": 0, "tied_flagged": 0,
               "key_mismatches": None, "decision_mismatches": None, "tied_mismatches": None}
    if seed is not None and scored:
        needed = ("score", "tie_break_key", "capacity", "threshold", "decision")
        if any(k not in e["body"]["params"] for e in scored for k in needed):
            check("fields_present", False, "a decision lacks score, key, capacity or threshold")
        else:
            P = {e["body"]["decision_id"]: e["body"]["params"] for e in scored}
            bad_keys = [i for i, p in P.items() if p["tie_break_key"] != derive_key(seed, i)]
            check("keys_are_derived", not bad_keys,
                  f"{len(bad_keys)} logged tie_break_key values differ from the derived key")
            caps = {p["capacity"] for p in P.values()}
            ths = {p["threshold"] for p in P.values()}
            check("one_capacity_and_threshold", len(caps) == 1 and len(ths) == 1,
                  "capacity or threshold differs between decisions")
            if len(caps) == 1 and len(ths) == 1:
                (cap,), (th,) = caps, ths
                # the replay uses the DERIVED key, not the logged one
                ranked = sorted(P, key=lambda i: (-P[i]["score"], derive_key(seed, i), i))
                replayed = set(ranked[:cap])
                mism = [i for i, p in P.items() if (i in replayed) != (p["decision"] == "flagged")]
                tied = [i for i, p in P.items() if p["score"] == th]
                tmis = [i for i in tied if i in mism]
                check("decisions_replayed", not mism,
                      f"{len(mism)} flag decisions are not reproduced from the derived keys")
                flagged = {i for i, p in P.items() if p["decision"] == "flagged"}
                check("reviews_are_the_flagged", {e["body"]["decision_id"] for e in reviews}
                      == flagged and len(reviews) == len(flagged),
                      "the reviewer entries are not exactly the flagged cases")
                numbers.update({"flagged": len(flagged), "tied": len(tied),
                                "tied_flagged": sum(i in flagged for i in tied),
                                "key_mismatches": len(bad_keys), "decision_mismatches": len(mism),
                                "tied_mismatches": len(tmis)})
    return {"ok": not errors and bool(checks), "errors": errors, "checks": checks,
            "numbers": numbers}
