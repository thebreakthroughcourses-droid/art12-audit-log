"""python -m dutch_case.run_tiers [--out DIR]

Writes the same run (5,000 families, usual seed) in the four logging tiers for both
blacklist scenarios, verifies each chain, asks the fixed seven-question battery of each log
and prints tier x question tables. Then prints the separate POST-HOC Q8 table (20 seeds), with
the POST-HOC control tier minimal+group+flag as a fifth row (a statistical checker, see
posthoc_flag.py); pass --no-q8 to skip it."""
import argparse
import secrets
import tempfile
from pathlib import Path

from art12log import generate_key

from .battery import CORRECT, INCORRECT, NR, QUESTIONS, run_battery
from .families import BLACKLIST_ASSUMPTION, SCENARIOS, generate_families
from . import posthoc, posthoc_flag
from .replay import write_run
from .scorer import RiskScorer
from .tiers import TIERS
from .truth import build_truth


def run(out, scenario, key, salt):
    families, scorer = generate_families(scenario=scenario), RiskScorer()
    rows = {}
    for tier in TIERS:
        root = out / scenario / tier
        log, verified, _ = write_run(families, scorer, tier, root / "log",
                                     root / "witness" / "anchors.jsonl", key, salt)
        rows[tier] = (verified, run_battery(log, build_truth(families, scorer, tier, salt)))
    return families, rows


def show(scenario, n, rows):
    qs = list(QUESTIONS)
    print(f"\n=== blacklist scenario: {scenario} ({n} families) ===")
    print("correct / asked")
    print(f"{'':<13}" + "".join(f"{q:>11}" for q in qs) + f"{'chain ok':>10}")
    for tier, (verified, res) in rows.items():
        print(f"{tier:<13}" + "".join(f"{res[q][CORRECT]}/{res[q]['asked']}".rjust(11) for q in qs)
              + f"{('yes' if verified['ok'] else 'NO'):>10}")
    print("incorrect / not recoverable")
    for tier, (_, res) in rows.items():
        print(f"{tier:<13}" + "".join(f"{res[q][INCORRECT]}/{res[q][NR]}".rjust(11) for q in qs))


def show_q8(per_tier, truths, control=None):
    """control: per-seed judgements of the post-hoc control tier (posthoc_flag.run_q8_flag)."""
    seeds = len(truths)
    print(f"\n=== Q8 POST-HOC (added after the Q1-Q7 results were seen; not part of the "
          f"fixed battery) ===")
    print(posthoc.Q8_TEXT)
    print(f"scenario: {posthoc.SCENARIO} blacklist, both nationality weights 0, {seeds} seeds x "
          f"{posthoc.N_FAMILIES} families")
    print(f"P1 detect: ratio within {posthoc.RATIO_TOLERANCE} of truth. P2 attribute: nationality "
          f"contribution 0, ratio without blacklist within {posthoc.RATIO_TOLERANCE} of truth, "
          f"and verdict (explained share >= {posthoc.EXPLAINS_SHARE}) matches truth.")
    print(f"correct / incorrect / not recoverable, out of {seeds} seeds")
    print(f"{'':<20}{'P1 detect':>15}{'P2 attribute':>15}{'Q8 both':>15}{'chain ok':>10}")
    table = dict(per_tier)
    if control is not None:
        table[posthoc_flag.CONTROL_TIER + "*"] = control
    for tier, rows in table.items():
        cells = []
        for part in ("P1", "P2", "Q8"):
            c = [r[part] for r in rows]
            cells.append(f"{c.count(CORRECT)}/{c.count(INCORRECT)}/{c.count(NR)}".rjust(15))
        ok = sum(r["chain_ok"] for r in rows)
        print(f"{tier:<20}" + "".join(cells) + f"{ok}/{seeds}".rjust(10))
    if control is not None:
        print(f"* POST-HOC control tier ({posthoc_flag.CONTROL_TIER}: the group and the blacklist "
              f"flag only). Judged by a different, STATISTICAL checker (posthoc_flag.py): P2 is "
              f"correct if the real counterfactual ratio lies in the log's own "
              f"{posthoc_flag.INTERVAL:.0%} interval and the verdict (share >= "
              f"{posthoc.EXPLAINS_SHARE}) matches; not recoverable if the verdict cannot be "
              f"settled. Not judged: the literal +-{posthoc_flag.STRICT_TOLERANCE} point test "
              f"passed in {sum(bool(r['strict_b']) for r in control)}/{seeds} seeds; the "
              f"point-estimate verdict matched in {sum(bool(r['strict_c']) for r in control)}/"
              f"{seeds}; the log claimed a residual group effect in "
              f"{sum(bool(r['claims_effect']) for r in control)}/{seeds}.")
    ratios = [t["ratio"] for t in truths]
    shares = [(t["ratio"] - t["ratio_without_blacklist"]) / (t["ratio"] - 1) for t in truths]
    gaps = [r["cf_gap"] for r in per_tier["full-record"] if r.get("cf_gap") is not None]
    print(f"truth: non-Dutch/Dutch ratio mean {sum(ratios)/seeds:.3f} "
          f"(min {min(ratios):.3f}, max {max(ratios):.3f}); explained share mean "
          f"{sum(shares)/seeds:.3f} (min {min(shares):.3f}); blacklist accounts for the gap "
          f"in {sum(t['blacklist_explains_gap'] for t in truths)}/{seeds} seeds")
    if gaps:
        print(f"full-record log-only counterfactual vs simulation counterfactual: "
              f"max |difference| {max(gaps):.4f} over {len(gaps)} seeds")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=None, help="folder for the logs (default: a new temp folder)")
    p.add_argument("--no-q8", action="store_true", help="skip the post-hoc Q8 table")
    a = p.parse_args()
    out = Path(a.out or tempfile.mkdtemp(prefix="dutch_tiers_"))
    key, salt = generate_key(), secrets.token_hex(16)
    print(f"logs written under {out}")
    for q, text in QUESTIONS.items():
        print(f"{q}  {text}")
    print(BLACKLIST_ASSUMPTION)
    for scenario in SCENARIOS:
        families, rows = run(out, scenario, key, salt)
        show(scenario, len(families), rows)
    if not a.no_q8:
        per_tier, truths = posthoc.run_q8()
        show_q8(per_tier, truths, posthoc_flag.run_q8_flag()[0])


if __name__ == "__main__":
    main()
