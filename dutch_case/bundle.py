"""Evidence bundle for ONE case: its chain entries, each with an RFC 6962 inclusion proof to a
signed tree checkpoint, plus the content (or "erased"). verify_bundle.py, at the repo root,
checks it with no access to dutch_case or art12log.

ISSUING ORDER (so a bundle cannot be issued without a trace outside the agency's say-so):
  1. log.checkpoint()            a witnessed hash-chain checkpoint at size n
  2. log an `evidence_request`   hashed id and checkpoint size n; it is entry n+1, so it is
                                 NOT inside the bundle's own checkpoint (a later bundle for
                                 the same case does include it)
  3. tree over the first n entries; signed checkpoint; published to a SEPARATE witness file
     (the log's own verify() rejects foreign anchors in its witness file)
A request that matches nothing (wrong salt) is not logged: anyone could otherwise write
unauthenticated junk into the chain. The Build's evidence_access layer does log those.

KNOWN LIMITS
 * Inclusion proofs show an entry is in the log, not that the bundle is COMPLETE: the agency
   can omit entries of this case. A better design (not built): a second tree sorted by hashed
   id, one leaf per id committing (id, entry count, hash of its seq list), so a missing case
   is shown by two adjacent leaves that bracket it. Cost: a second tree rebuilt at every
   checkpoint (it is not append-only), a second signed root, proofs of about two audit paths
   (roughly 28 hashes at 10,000 entries) per case, and an auditor who recomputes it.
 * The root is the agency's own signature unless a witness holds it or an auditor who
   recomputed it from the full chain countersigns it (countersign below). Without RFC 6962
   consistency proofs between sizes, a witness catches two roots for the same size, not a
   rewritten earlier history.
 * The salt is handed to the family without authentication here."""
import json

from art12log.core import FORMAT, canon, entry_hash, sha

from . import merkle

EVENT = "evidence_request"
BUNDLE_FORMAT = "art12-evidence/1"


def family_entries(entries, hashed_id, upto):
    return [e for e in entries if e["body"]["decision_id"] == hashed_id and e["seq"] <= upto]


def issue_bundle(log, case_id, salt_hex, merkle_witness, auditor_key=None):
    """Returns (bundle, stats). Raises KeyError if the salt and case id match no entry."""
    import time
    hid = merkle.hash_case_id_v2(salt_hex, case_id)
    if not any(e["body"]["decision_id"] == hid for e in log.entries()):
        raise KeyError("no entries for this case id and salt")
    t0 = time.perf_counter()
    chain_cp = log.checkpoint()                                   # 1. witnessed, size n
    n = chain_cp["seq"]
    log.record(hid, EVENT, params={"checkpoint_size": n})         # 2. the trace
    entries = log.entries()                                       # now n + 1 entries
    t1 = time.perf_counter()
    cp, levels = merkle.make_checkpoint(log, n, entries)          # 3. tree over the first n
    t2 = time.perf_counter()
    merkle_witness.publish({"system_id": log.system_id + "#merkle", "seq": n,
                            "head": cp["root"], "checkpoint": cp})
    items = []
    for e in family_entries(entries, hid, n):
        ref = e["body"]["content_ref"]
        content = {"status": "none"}
        if ref:
            obj = log.read_content(ref)
            content = ({"status": "erased"} if obj is None else
                       {"status": "included", "salt": obj["salt"], "content": obj["content"]})
        items.append({"entry": e, "leaf_index": e["seq"] - 1,
                      "audit_path": merkle.audit_path(levels, e["seq"] - 1), "content": content})
    bundle = {"format": BUNDLE_FORMAT, "case_id": case_id, "case_salt": salt_hex,
              "hashed_id": hid, "system_id": log.system_id,
              "public_key": merkle.public_key_hex(log.key), "checkpoint": cp,
              "chain_anchor": chain_cp,
              "witness_anchors": [a for a in merkle_witness.anchors()
                                  if a.get("system_id") == log.system_id + "#merkle"
                                  and a["checkpoint"]["tree_size"] == n],
              "countersignatures": [], "entries": items}
    if auditor_key is not None:
        bundle["countersignatures"].append(countersign(log.root / "chain.jsonl", cp, auditor_key,
                                                       log.public_key))
    stats = {"entries": len(items), "tree_size": n,
             "proof_hashes": [len(i["audit_path"]) for i in items],
             "seconds_tree_checkpoint": t2 - t1, "seconds_total": time.perf_counter() - t0,
             "bundle_bytes": len(json.dumps(bundle))}
    return bundle, stats


def countersign(chain_path, cp, auditor_key, log_public_key):
    """The auditor's step: read chain.jsonl itself, recheck every entry's hash and link in the
    first tree_size entries, recompute the root and head, and only then sign. This is what ties
    the tree to the real chain; the log key's own signature on the root does not."""
    from art12log.core import GENESIS
    with open(chain_path, encoding="utf-8") as f:
        entries = [json.loads(line) for line in f if line.strip()]
    size = cp["tree_size"]
    if len(entries) < size:
        raise ValueError("the chain is shorter than the checkpoint")
    prev = GENESIS
    for i, e in enumerate(entries[:size], 1):
        if (e["seq"] != i or e["prev_hash"] != prev or sha(canon(e["body"])) != e["body_hash"]
                or entry_hash(e) != e["hash"]):
            raise ValueError(f"chain does not verify at seq {i}")
        prev = e["hash"]
    levels = merkle.build_levels([e["hash"] for e in entries[:size]])
    if merkle.tree_root(levels).hex() != cp["root"] or entries[size - 1]["hash"] != cp["chain_head"]:
        raise ValueError("the checkpoint's root or head does not match the chain")
    log_public_key.verify(bytes.fromhex(cp["sig"]), merkle.checkpoint_message(cp))
    msg = merkle.COUNTERSIGN_DOMAIN + canon({k: cp[k] for k in (
        "system_id", "tree_size", "root", "chain_head")}).encode("utf-8")
    return {"public_key": merkle.public_key_hex(auditor_key), "sig": auditor_key.sign(msg).hex()}
