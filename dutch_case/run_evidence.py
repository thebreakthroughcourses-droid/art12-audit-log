"""python -m dutch_case.run_evidence --family F00042 [--bundle bundle.json] [--out DIR]
                                    [--erase] [--first-flagged] [--no-auditor]

Writes a full-record log of 5,000 families with a per-case salt each (first run only; the
state is kept under --out and reused), optionally erases every content object through the
real AuditLog.erase_content (--erase), then issues the evidence bundle for one family and
writes it to --bundle. Check it with:

    cd $(mktemp -d) && cp <repo>/verify_bundle.py <bundle.json> . && python -I verify_bundle.py bundle.json

State under --out (NOT part of the log): key.hex, auditor_key.hex, salts.json (the salt store;
each salt is handed only to its family), log/, witness/ (the log's own witness),
merkle_witness/ (tree-checkpoint witness).

The bundle is format 2: it carries a completeness section (see merkle.build_completeness). For a
case id with NO entries the same command writes a proof of absence instead (nothing is logged
for it). Check either with `python -I verify_bundle.py bundle.json`; it prints OK and a line
starting "complete:"."""
import argparse
import json
import secrets
import tempfile
import time
from pathlib import Path

from art12log import AuditLog, FileWitness, generate_key

from . import merkle
from .bundle import issue_bundle, issue_non_inclusion
from .families import generate_families
from .retention import IndexedLog, erase_all, utcnow, write_aged
from .scorer import RiskScorer


def _state(out, scenario):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    fams = generate_families(scenario=scenario)
    if (out / "log" / "chain.jsonl").exists():
        key = merkle.load_key(out / "key.hex")
        store = merkle.SaltStore(out / "salts.json")
        return fams, key, store
    key = generate_key()
    merkle.save_key(key, out / "key.hex")
    merkle.save_key(generate_key(), out / "auditor_key.hex")
    store = merkle.SaltStore(out / "salts.json").populate(f["family_id"] for f in fams)
    store.save()
    t0 = time.perf_counter()
    log, _clock, v = write_aged(fams, RiskScorer(), "full-record", out / "log",
                                out / "witness" / "anchors.jsonl", key, secrets.token_hex(16),
                                case_salts=store.salts)
    print(f"wrote {v['entries']} entries in {time.perf_counter() - t0:.1f}s; chain verifies: "
          f"{v['ok']}")
    return fams, key, store


def _open(out, key):
    # entries written with the aged clock are older than the retention floor by the real clock
    return IndexedLog(Path(out) / "log", "dutch_case-full-record", key,
                      FileWitness(Path(out) / "witness" / "anchors.jsonl"), clock=utcnow)


def _flagged_ids(log):
    return {e["body"]["decision_id"] for e in log.entries()
            if e["body"]["event_type"] == "human_review"}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--family", help="the case id, e.g. F00042")
    p.add_argument("--first-flagged", action="store_true", help="use the first flagged family")
    p.add_argument("--salt", help="the family's salt, if it is not in the store (a proof of "
                   "absence is about THIS salt's hashed id)")
    p.add_argument("--bundle", default="bundle.json")
    p.add_argument("--out", default=None)
    p.add_argument("--scenario", default="equal", choices=("equal", "skewed"))
    p.add_argument("--erase", action="store_true", help="erase all content first (real API)")
    p.add_argument("--no-auditor", action="store_true", help="no auditor countersignature")
    a = p.parse_args()
    out = a.out or tempfile.mkdtemp(prefix="dutch_evidence_")
    fams, key, store = _state(out, a.scenario)
    log = _open(out, key)
    if a.erase:
        n, secs = erase_all(log)
        print(f"erased {n} decisions through erase_content in {secs:.1f}s")
    if a.first_flagged:
        flagged = _flagged_ids(log)
        a.family = next(f["family_id"] for f in fams
                        if merkle.hash_case_id_v2(store.get(f["family_id"]), f["family_id"])
                        in flagged)
    if not a.family:
        p.error("give --family CASE_ID or --first-flagged")
    # the time to build one checkpoint over the whole log (read chain, hash, sign)
    t0 = time.perf_counter()
    cp, levels, ct = merkle.make_checkpoint_v2(log)
    print(f"checkpoint over {cp['tree_size']} entries, both roots (entries tree of "
          f"{len(levels) - 1} levels, completeness tree of {cp['completeness_size']} leaves, "
          f"{len(ct['levels']) - 1} levels): {time.perf_counter() - t0:.3f}s")
    auditor = None if a.no_auditor else merkle.load_key(Path(out) / "auditor_key.hex")
    mw = FileWitness(Path(out) / "merkle_witness" / "anchors.jsonl")
    salt = a.salt or store.get(a.family)
    if salt is None:
        p.error(f"no salt for {a.family} in the salt store: give --salt")
    try:
        bundle, stats = issue_bundle(log, a.family, salt, mw, auditor_key=auditor)
    except KeyError:  # no entries under this id and salt: a proof of absence, nothing logged
        bundle, stats = issue_non_inclusion(log, a.family, salt, mw, auditor_key=auditor)
    Path(a.bundle).write_text(json.dumps(bundle, indent=1))
    if bundle["kind"] == "non_inclusion":
        print(f"proof of absence for {a.family}: no entry carries its hashed id up to tree size "
              f"{stats['tree_size']}; neighbour proofs {stats['proof_hashes']} hashes; bundle "
              f"{stats['bundle_bytes']} bytes; built in {stats['seconds_total']:.3f}s")
    else:
        c = [i["content"]["status"] for i in bundle["entries"]]
        print(f"bundle for {a.family}: {stats['entries']} entries, content {c}")
        print(f"entries proofs: {stats['proof_hashes']} hashes per entry (tree size "
              f"{stats['tree_size']}); completeness proof: {stats['completeness_proof_hashes']} "
              f"hashes (tree of {stats['completeness_leaves']} leaves); bundle "
              f"{stats['bundle_bytes']} bytes; issue took {stats['seconds_total']:.3f}s "
              f"(both-root checkpoint {stats['seconds_tree_checkpoint']:.4f}s)")
    print(f"wrote {a.bundle}")
    print(f"log public key (pin it with --pubkey): {merkle.public_key_hex(key)}")
    if auditor:
        print(f"auditor public key (--auditor-pubkey): {merkle.public_key_hex(auditor)}")


if __name__ == "__main__":
    main()
