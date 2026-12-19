"""python -m dutch_case.run_retention [--out DIR] [--q8-seeds N] [--windows N [N ...]]

What survives erasure of the content layer (the erasable part of a full-record log).
  Task B  the fixed seven-question battery and the post-hoc Q8, before and after real erasure
  Task C  what the chained fields alone still reveal about nationality group
  Task D  the same after erasure with the signed aggregate record switched ON (default is off)
  Task E  which questions a challenge arriving after a given delay can still get answered
Both blacklist scenarios, 5,000 families. Erasure goes through AuditLog.erase_content with the
retention floor intact; only the clock is moved. Q8 needs one real erasure per seed per
window setting, so the full run takes a long time (--q8-seeds 0 skips it)."""
import argparse
import secrets
import tempfile
from pathlib import Path

from art12log import generate_key

from . import posthoc
from .battery import CORRECT, INCORRECT, NR, QUESTIONS
from .delays import PLACEHOLDER_DELAYS, print_answerable
from .families import BLACKLIST_ASSUMPTION, SCENARIOS, generate_families
from .leak import leak_report
from .retention import FLOOR_DAYS, battery_before_after, q8_before_after
from .scorer import RiskScorer

WINDOWS = (1000, 5000)  # aggregate window sizes tried (cases per aggregate record)
K = 10                  # minimum cohort size (cells under K are suppressed)


def cell(res):
    return f"{res[CORRECT]}/{res[INCORRECT]}/{res[NR]} of {res['asked']}"


def show_battery(scenario, n, r):
    v = r["verified_after"]
    print(f"\n=== TASK B  blacklist scenario: {scenario} ({n} families, full-record log) ===")
    print(f"erasure one day before the {FLOOR_DAYS}-day floor: "
          f"{'refused' if r['refused_early'] else 'NOT REFUSED'}; at the floor: "
          f"{r['erased']} decisions erased in {r['erase_seconds']:.1f}s")
    print(f"chain verifies before erasure: {'yes' if r['written_ok'] else 'NO'}; after: "
          f"{'yes' if v['ok'] else 'NO ' + str(v['errors'][:2])} "
          f"({v['entries']} entries, {v['erased_refs']} erased refs)")
    print("correct / incorrect / not recoverable")
    print(f"{'':<5}{'before':>22}{'after erasure':>24}")
    for q in QUESTIONS:
        print(f"{q:<5}{cell(r['before'][q]):>22}{cell(r['after'][q]):>24}")


def show_leak(scenario, rep):
    print(f"\n=== TASK C  what the chain alone gives away after erasure: {scenario} ===")
    print(f"distinct score values: {rep['distinct_scores']} over all families, "
          f"{rep['distinct_scores_flagged']} among flagged. The score is coarse and discrete "
          f"here (at most 36 feature combinations), unlike a real model's.")
    print("IN-SAMPLE best guess per bin: an upper bound on what an adversary gains from the bin.")
    print(f"{'adversary reads':<26}{'families':<10}{'bins':>5}{'unique':>9}{'near-unique':>13}"
          f"{'best guess':>12}{'baseline':>10}")
    for (name, flagged), a in rep["rows"].items():
        print(f"{name:<26}{'flagged' if flagged else 'all':<10}{a['bins']:>5}"
              f"{a['unique_share']:>9.1%}{a['near_unique_share']:>13.1%}"
              f"{a['best_guess_accuracy']:>12.1%}{a['baseline_accuracy']:>9.1%}"
              f" ({a['baseline_group']})")
    print(f"unique = the bin holds one group only; near-unique = the commonest group is >= "
          f"{rep['rows'][('score only', False)]['near']:.0%} of the bin")


def show_aggregates(scenario, window, r):
    print(f"\n=== TASK D  aggregate record ON, {scenario}, one record per {window} cases, "
          f"k={K} ===")
    print(f"chain verifies after erasure: {'yes' if r['verified_after']['ok'] else 'NO'}; "
          f"aggregates verify: {'yes' if r['aggregates_ok'] else 'NO'}")
    print("correct / incorrect / not recoverable, AFTER erasure")
    print(f"{'':<5}{'no aggregate':>24}{'with aggregate':>24}")
    for q in QUESTIONS:
        print(f"{q:<5}{cell(r['after'][q]):>24}{cell(r['after_agg'][q]):>24}")


def show_q8(title, rows, columns):
    seeds = len(rows)
    print(f"\n=== {title} ({seeds} seeds x {posthoc.N_FAMILIES} families, {posthoc.SCENARIO} "
          f"blacklist, nationality weights 0; correct/incorrect/not recoverable) ===")
    print(f"chain verifies after erasure in {sum(r['chain_ok_after'] for r in rows)}/{seeds}")
    print(f"{'':<14}" + "".join(f"{name:>20}" for name, _ in columns))
    for part, label in (("P1", "P1 detect"), ("P2", "P2 attribute"), ("Q8", "Q8 both")):
        line = f"{label:<14}"
        for _name, key in columns:
            xs = [r[key][part] for r in rows]
            line += f"{xs.count(CORRECT)}/{xs.count(INCORRECT)}/{xs.count(NR)}".rjust(20)
        print(line)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=None, help="folder for the logs (default: a new temp folder)")
    p.add_argument("--q8-seeds", type=int, default=len(posthoc.SEEDS),
                   help="seeds for the Q8 parts (0 skips them)")
    p.add_argument("--windows", type=int, nargs="+", default=list(WINDOWS),
                   help="aggregate window sizes for Task D")
    a = p.parse_args()
    out = Path(a.out or tempfile.mkdtemp(prefix="dutch_retention_"))
    out.mkdir(parents=True, exist_ok=True)
    key, salt = generate_key(), secrets.token_hex(16)
    print(f"logs written under {out}")
    print(BLACKLIST_ASSUMPTION)
    for scenario in SCENARIOS:
        families = generate_families(scenario=scenario)
        root = out / scenario
        r = battery_before_after(families, RiskScorer(), salt, key, root / "log",
                                 root / "witness" / "anchors.jsonl")
        show_battery(scenario, len(families), r)
        show_leak(scenario, leak_report(r["log"], families, salt))
        for w in a.windows:
            rd = battery_before_after(families, RiskScorer(), salt, key, root / f"log_agg{w}",
                                      root / f"witness_agg{w}" / "anchors.jsonl",
                                      aggregate_every=w, aggregate_k=K)
            show_aggregates(scenario, w, rd)
    if a.q8_seeds:
        seeds = range(a.q8_seeds)
        for i, w in enumerate(a.windows):
            rows = q8_before_after(seeds, posthoc.N_FAMILIES, key, salt, out,
                                   aggregate_every=w, aggregate_k=K)
            if i == 0:  # the aggregate entries do not change the content-layer answers
                show_q8("TASK B  Q8 POST-HOC, before and after erasure", rows,
                        [("before", "before"), ("after erasure", "after")])
            show_q8(f"TASK D  Q8 POST-HOC after erasure, aggregate per {w} cases, k={K}", rows,
                    [("no aggregate", "after"), ("with aggregate", "after_agg")])
    print("\n=== TASK E  delay table (PLACEHOLDER delays, not real data) ===")
    print_answerable(PLACEHOLDER_DELAYS)


if __name__ == "__main__":
    main()
