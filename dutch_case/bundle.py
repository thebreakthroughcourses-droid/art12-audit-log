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
unauthenticated junk into the chain. The Build's evidence_access layer does log those. A
non-inclusion proof (issue_non_inclusion) likewise writes nothing to the chain: it reuses the
latest published tree checkpoint, so it says "no entry up to size n", not "none now".

KNOWN LIMITS
 * COMPLETENESS (format 2) is relative to what the chain contains and is only as strong as
   whoever recomputes the trees from chain.jsonl (countersign) or holds the roots (witness); see
   the comment above build_completeness in merkle.py. An entry never logged, or logged under
   another id, cannot be detected. A non-inclusion proof is about the hashed id, i.e. a salt the
   agency handed over: a decoy salt gets a valid "absent" proof. A format 1 bundle (issued with
   completeness=False) shows inclusion only and cannot show that nothing was left out.
 * The root is the agency's own signature unless a witness holds it or an auditor who
   recomputed it from the full chain countersigns it (countersign below). Without RFC 6962
   consistency proofs between sizes, a witness catches two roots for the same size, not a
   rewritten earlier history.
 * The salt is handed to the family without authentication here."""
import json

from art12log.core import FORMAT, canon, entry_hash, sha

from . import merkle

EVENT = "evidence_request"
BUNDLE_FORMAT = "art12-evidence/1"      # inclusion only
BUNDLE_FORMAT_V2 = "art12-evidence/2"   # plus the completeness section


def family_entries(entries, hashed_id, upto):
    return [e for e in entries if e["body"]["decision_id"] == hashed_id and e["seq"] <= upto]


def _publish(log, merkle_witness, cp):
    merkle_witness.publish({"system_id": log.system_id + "#merkle", "seq": cp["tree_size"],
                            "head": merkle.witness_head(cp), "checkpoint": cp})


def _witness_anchors(log, merkle_witness, n):
    return [a for a in merkle_witness.anchors()
            if a.get("system_id") == log.system_id + "#merkle"
            and a["checkpoint"]["tree_size"] == n]


def issue_bundle(log, case_id, salt_hex, merkle_witness, auditor_key=None, completeness=True):
    """Returns (bundle, stats). Raises KeyError if the salt and case id match no entry (for a
    proof of absence use issue_non_inclusion). completeness=False issues the old format 1."""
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
    if completeness:                                              # 3. both trees over the first n
        cp, levels, ct = merkle.make_checkpoint_v2(log, n, entries)
    else:
        (cp, levels), ct = merkle.make_checkpoint(log, n, entries), None
    t2 = time.perf_counter()
    _publish(log, merkle_witness, cp)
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
    bundle = {"format": BUNDLE_FORMAT_V2 if completeness else BUNDLE_FORMAT,
              "case_id": case_id, "case_salt": salt_hex,
              "hashed_id": hid, "system_id": log.system_id,
              "public_key": merkle.public_key_hex(log.key), "checkpoint": cp,
              "chain_anchor": chain_cp,
              "witness_anchors": _witness_anchors(log, merkle_witness, n),
              "countersignatures": [], "entries": items}
    stats = {"entries": len(items), "tree_size": n,
             "proof_hashes": [len(i["audit_path"]) for i in items]}
    if completeness:
        bundle["kind"] = "inclusion"
        bundle["completeness"] = merkle.completeness_proof(ct, hid)
        stats["completeness_leaves"] = len(ct["rows"])
        stats["completeness_proof_hashes"] = len(bundle["completeness"]["audit_path"])
    if auditor_key is not None:
        bundle["countersignatures"].append(countersign(log.root / "chain.jsonl", cp, auditor_key,
                                                       log.public_key))
    stats.update({"seconds_tree_checkpoint": t2 - t1, "seconds_total": time.perf_counter() - t0,
                  "bundle_bytes": len(json.dumps(bundle))})
    return bundle, stats


def issue_non_inclusion(log, case_id, salt_hex, merkle_witness, auditor_key=None):
    """A bundle that shows NO entry carries this case id's hashed id, up to the tree size of the
    latest published version-2 checkpoint (made here, once, if there is none). Nothing is logged
    to the chain for a request, so unauthenticated misses cannot fill it. Raises ValueError if
    the id does have entries in that range (use issue_bundle). Returns (bundle, stats)."""
    import time
    hid = merkle.hash_case_id_v2(salt_hex, case_id)
    t0 = time.perf_counter()
    mine = [a["checkpoint"] for a in merkle_witness.anchors()
            if a.get("system_id") == log.system_id + "#merkle"
            and a["checkpoint"].get("version", 1) == 2]
    entries = log.entries()
    if mine:
        cp = max(mine, key=lambda c: c["tree_size"])
        n = cp["tree_size"]
        levels, ct = (merkle.build_levels([e["hash"] for e in entries[:n]]),
                      merkle.build_completeness(entries[:n]))
        if (merkle.tree_root(levels).hex() != cp["root"] or entries[n - 1]["hash"] != cp["chain_head"]
                or merkle.completeness_root(ct).hex() != cp["completeness_root"]):
            raise ValueError("the witnessed checkpoint does not match the chain")
        chain_cp = next((c for c in _read_chain_checkpoints(log)
                         if c["seq"] == n and c["head"] == cp["chain_head"]), None)
        if chain_cp is None:
            raise ValueError("no hash-chain checkpoint for the witnessed tree size")
    else:
        chain_cp = log.checkpoint()
        n = chain_cp["seq"]
        cp, levels, ct = merkle.make_checkpoint_v2(log, n, entries)
        _publish(log, merkle_witness, cp)
    if any(e["body"]["decision_id"] == hid for e in entries[:n]):
        raise ValueError("this id has entries: use issue_bundle")
    t1 = time.perf_counter()
    bundle = {"format": BUNDLE_FORMAT_V2, "kind": "non_inclusion", "case_id": case_id,
              "case_salt": salt_hex, "hashed_id": hid, "system_id": log.system_id,
              "public_key": merkle.public_key_hex(log.key), "checkpoint": cp,
              "chain_anchor": chain_cp,
              "witness_anchors": _witness_anchors(log, merkle_witness, n),
              "countersignatures": [], "entries": [],
              "completeness": merkle.completeness_proof(ct, hid)}
    if auditor_key is not None:
        bundle["countersignatures"].append(countersign(log.root / "chain.jsonl", cp, auditor_key,
                                                       log.public_key))
    sides = [bundle["completeness"][k] for k in ("left", "right") if bundle["completeness"][k]]
    return bundle, {"tree_size": n, "completeness_leaves": len(ct["rows"]),
                    "proof_hashes": [len(x["audit_path"]) for x in sides],
                    "seconds_total": time.perf_counter() - t0, "seconds_build": t1 - t0,
                    "bundle_bytes": len(json.dumps(bundle))}


def _read_chain_checkpoints(log):
    with open(log.cp_path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def countersign(chain_path, cp, auditor_key, log_public_key):
    """The auditor's step: read chain.jsonl itself, recheck every entry's hash and link in the
    first tree_size entries, recompute the entries root and (for a version-2 checkpoint) the
    completeness root and size, and sign only if ALL match. This is what ties the trees to the
    real chain; the log key's own signature on the roots does not. (A real auditor would run
    its own implementation: this one shares code with the builder, so a bug there would be
    shared. The verifier's leaf and path code is independent of it.)"""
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
    if cp.get("version", 1) == 2:
        ct = merkle.build_completeness(entries[:size])
        if (merkle.completeness_root(ct).hex() != cp["completeness_root"]
                or len(ct["rows"]) != cp["completeness_size"]):
            raise ValueError("the checkpoint's completeness root or size does not match the chain")
    log_public_key.verify(bytes.fromhex(cp["sig"]), merkle.checkpoint_message(cp))
    return {"public_key": merkle.public_key_hex(auditor_key),
            "sig": auditor_key.sign(merkle.countersign_message(cp)).hex()}
