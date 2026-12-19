"""python -m dutch_case.run_tiers [--out DIR]

Writes the same run (5,000 families, usual seed) in the three logging tiers for both
blacklist scenarios, verifies each chain, asks the fixed question battery of each log and
prints tier x question tables."""
import argparse
import secrets
import tempfile
from pathlib import Path

from art12log import generate_key

from .battery import CORRECT, INCORRECT, NR, QUESTIONS, run_battery
from .families import BLACKLIST_ASSUMPTION, SCENARIOS, generate_families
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


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=None, help="folder for the logs (default: a new temp folder)")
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


if __name__ == "__main__":
    main()
