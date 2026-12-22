"""python -m dutch_case.demo [--families N | --full] [--seeds N]

One command, four sections, in order. Every printed number comes from running the real
functions on this run's data; nothing numeric is typed here (the day the lock refuses is
FLOOR_DAYS - 1, and the baseline size is families.N_FAMILIES). Exit status is 0 only if the
demo's own checks hold: the good bundle verifies OK and the tampered copy fails.

  1 logging tiers      write_run per tier + the fixed seven-question battery, equal
  2 proxy attribution  posthoc.run_q8, skewed blacklist, nationality weights 0
  3 erasure            retention.battery_before_after (real erase_content, injectable clock)
  4 family evidence    bundle.issue_bundle, then `python -I verify_bundle.py` from a
                       temporary directory holding only that file and the bundle"""
import argparse
import json
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from art12log import FileWitness, generate_key

from . import merkle, posthoc, posthoc_flag
from .battery import CORRECT, INCORRECT, NR, QUESTIONS
from .bundle import issue_bundle
from .families import N_FAMILIES, generate_families
from .replay import write_run
from .retention import FLOOR_DAYS, battery_before_after
from .scorer import RiskScorer

DEFAULT_FAMILIES, DEFAULT_SEEDS, FULL_SEEDS = 1000, 3, 20
VERIFIER = Path(__file__).resolve().parent.parent / "verify_bundle.py"


def cell(res):
    return f"{res[CORRECT]}/{res[INCORRECT]}/{res[NR]}"


def section_tiers(n, out):
    key, salt = generate_key(), secrets.token_hex(16)
    with tempfile.TemporaryDirectory() as tmp:
        families = generate_families(n=n, scenario="equal")
        _f, rows = run_tiers_n(Path(tmp), families, key, salt)
    out("1/4 logging tiers, equal blacklist; per question: correct/incorrect/not recoverable")
    out(f"{'':<14}" + "".join(f"{q:>11}" for q in QUESTIONS) + f"{'chain ok':>10}")
    for tier, (verified, res) in rows.items():
        out(f"{tier:<14}" + "".join(cell(res[q]).rjust(11) for q in QUESTIONS)
            + f"{('yes' if verified['ok'] else 'NO'):>10}")
    return rows


def run_tiers_n(out_dir, families, key, salt):
    """run_tiers.run builds its own families; this does the same for a given list."""
    from .battery import run_battery
    from .tiers import TIERS
    from .truth import build_truth
    scorer, rows = RiskScorer(), {}
    for tier in TIERS:
        root = out_dir / tier
        log, verified, _ = write_run(families, scorer, tier, root / "log",
                                     root / "witness" / "anchors.jsonl", key, salt)
        rows[tier] = (verified, run_battery(log, build_truth(families, scorer, tier, salt)))
    return families, rows


def section_q8(n, seeds, out):
    per_tier, _truths = posthoc.run_q8(seeds=range(seeds), n=n)
    per_tier = {**per_tier, posthoc_flag.CONTROL_TIER + "*": posthoc_flag.run_q8_flag(
        seeds=range(seeds), n=n)[0]}
    out(f"2/4 proxy attribution (post-hoc Q8), {posthoc.SCENARIO} blacklist, nationality weights "
        f"0, {seeds} seeds x {n} families; correct/incorrect/not recoverable")
    out(f"{'':<20}{'P1 detect':>14}{'P2 attribute':>14}{'Q8 both':>14}{'chain ok':>10}")
    for tier, rows in per_tier.items():
        cells = []
        for part in ("P1", "P2", "Q8"):
            c = [r[part] for r in rows]
            cells.append(f"{c.count(CORRECT)}/{c.count(INCORRECT)}/{c.count(NR)}".rjust(14))
        out(f"{tier:<20}" + "".join(cells) + f"{sum(r['chain_ok'] for r in rows)}/{seeds}".rjust(10))
    out(f"* post-hoc control tier ({posthoc_flag.CONTROL_TIER}), judged by a statistical checker")
    return per_tier


def section_erasure(n, out):
    key, salt = generate_key(), secrets.token_hex(16)
    families = generate_families(n=n, scenario="equal")
    with tempfile.TemporaryDirectory() as tmp:
        r = battery_before_after(families, RiskScorer(), salt, key, Path(tmp) / "log",
                                 Path(tmp) / "w" / "a.jsonl")
    v = r["verified_after"]
    out(f"3/4 erasure, full-record log, {n} families; per question: correct/incorrect/not "
        f"recoverable")
    out(f"day {FLOOR_DAYS - 1}: erasure {'refused' if r['refused_early'] else 'NOT refused'}: "
        f"{r['refusal_message']}")
    out(f"day {FLOOR_DAYS}: {r['erased']} decisions erased in {r['erase_seconds']:.1f}s")
    out(f"chain verifies before erasure: {'yes' if r['written_ok'] else 'NO'}; after: "
        f"{'yes' if v['ok'] else 'NO'} ({v['entries']} entries, {v['erased_refs']} erased refs)")
    out(f"{'':<5}{'before':>14}{'after':>14}  answerable after")
    for q in QUESTIONS:
        after = r["after"][q]
        out(f"{q:<5}{cell(r['before'][q]):>14}{cell(after):>14}  "
            f"{'yes' if after[NR] == 0 else 'no'}")
    return r


def _flip_one_char(text):
    """Flip one hex character of the first entry's hash in the bundle's JSON text."""
    marker = '"hash": "'
    i = text.index(marker, text.index('"entries"')) + len(marker)
    return text[:i] + ("0" if text[i] != "0" else "1") + text[i + 1:]


def _run_verifier(bundle_text, name, pubkey, auditor_pubkey):
    with tempfile.TemporaryDirectory() as tmp:  # only the verifier and the bundle
        (Path(tmp) / "verify_bundle.py").write_text(VERIFIER.read_text())
        (Path(tmp) / name).write_text(bundle_text)
        r = subprocess.run([sys.executable, "-I", "verify_bundle.py", name, "--pubkey", pubkey,
                            "--auditor-pubkey", auditor_pubkey], cwd=tmp, capture_output=True,
                           text=True, env={})
    return r.returncode, r.stdout.splitlines() + r.stderr.splitlines()


def section_evidence(n, out):
    key, auditor, salt = generate_key(), generate_key(), secrets.token_hex(16)
    families = generate_families(n=n, scenario="equal")
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        store = merkle.SaltStore(d / "salts.json").populate(f["family_id"] for f in families)
        log, _v, _ = write_run(families, RiskScorer(), "full-record", d / "log",
                               d / "w" / "a.jsonl", key, salt, case_salts=store.salts)
        flagged = {e["body"]["decision_id"] for e in log.entries()
                   if e["body"]["event_type"] == "human_review"}
        fid = next(f["family_id"] for f in families
                   if merkle.hash_case_id_v2(store.get(f["family_id"]), f["family_id"]) in flagged)
        bundle, stats = issue_bundle(log, fid, store.get(fid),
                                     FileWitness(d / "mw" / "a.jsonl"), auditor_key=auditor)
    text = json.dumps(bundle, indent=1)
    pk, apk = merkle.public_key_hex(key), merkle.public_key_hex(auditor)
    out(f"4/4 family evidence: {fid}, {stats['entries']} entries, tree size "
        f"{stats['tree_size']}, proof hashes per entry {stats['proof_hashes']}")
    rc_ok, lines_ok = _run_verifier(text, "bundle.json", pk, apk)
    out("python -I verify_bundle.py bundle.json:")
    for line in lines_ok:
        out("  " + line)
    rc_bad, lines_bad = _run_verifier(_flip_one_char(text), "bundle_flipped.json", pk, apk)
    out("python -I verify_bundle.py bundle_flipped.json (one character of an entry hash flipped):")
    for line in lines_bad:
        out("  " + line)
    return {"ok_rc": rc_ok, "ok_first": lines_ok[:1], "bad_rc": rc_bad,
            "bad_first": lines_bad[:1], "stats": stats, "family": fid}


def run_demo(n, seeds, out=print):
    """Runs the four sections and returns their results. Prints through `out`."""
    t0 = time.perf_counter()
    out(f"families: {n}")
    if n < N_FAMILIES:
        out(f"WARNING: fewer than {N_FAMILIES} families: numbers differ from the committed "
            f"baselines")
    results = {}
    for name, fn in (("tiers", lambda: section_tiers(n, out)),
                     ("q8", lambda: section_q8(n, seeds, out)),
                     ("erasure", lambda: section_erasure(n, out)),
                     ("evidence", lambda: section_evidence(n, out))):
        t = time.perf_counter()
        results[name] = fn()
        out(f"[{name}: {time.perf_counter() - t:.1f}s]")
    results["seconds"] = time.perf_counter() - t0
    out(f"total: {results['seconds']:.1f}s")
    ev = results["evidence"]
    results["ok"] = (ev["ok_rc"] == 0 and ev["ok_first"] == ["OK"]
                     and ev["bad_rc"] != 0 and ev["bad_first"] == ["FAIL"])
    return results


def parse(argv=None):
    """(families, seeds) from the command line."""
    p = argparse.ArgumentParser()
    p.add_argument("--families", type=int, default=DEFAULT_FAMILIES)
    p.add_argument("--full", action="store_true", help=f"{N_FAMILIES} families, {FULL_SEEDS} seeds")
    p.add_argument("--seeds", type=int, default=None, help="Q8 seeds")
    a = p.parse_args(argv)
    n = N_FAMILIES if a.full else a.families
    seeds = a.seeds if a.seeds is not None else (FULL_SEEDS if a.full else DEFAULT_SEEDS)
    return n, seeds


def main(argv=None):
    n, seeds = parse(argv)
    res = run_demo(n, seeds)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
