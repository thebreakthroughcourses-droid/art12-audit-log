"""python -m dutch_case.run_replay [--out DIR]

Logs the same run in legacy and full-record mode for both blacklist scenarios, verifies
each chain, and prints what an auditor can recover from each log."""
import argparse
import secrets
import tempfile
from pathlib import Path

from art12log import generate_key

from . import auditor
from .families import generate_families, BLACKLIST_ASSUMPTION, BLACKLIST_SCENARIO, SCENARIOS
from .metrics import multi_seed_ratios
from .replay import write_run
from .scorer import RiskScorer, WEIGHTS

SEEDS = range(200)


def recoverable(log):
    flagged = auditor.flagged_case_ids(log)
    n_why = sum(isinstance(auditor.why_flagged(log, c), dict) for c in flagged)
    rates = auditor.group_flag_rates(log)
    effect = auditor.nationality_effect(log)
    return len(flagged), n_why, rates, effect


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=None, help="folder for the logs (default: a new temp folder)")
    a = p.parse_args()
    out = Path(a.out or tempfile.mkdtemp(prefix="dutch_case_"))
    key, salt = generate_key(), secrets.token_hex(16)  # one key and salt for the whole run
    print(f"logs written under {out}")
    print(BLACKLIST_ASSUMPTION)

    for scenario in SCENARIOS:
        families = generate_families(scenario=scenario)
        scorer = RiskScorer()
        print(f"\n=== blacklist scenario: {scenario} ({len(families)} families) ===")
        print(f"{'':<11}{'chain ok':>9}{'entries':>9}{'write s':>9}{'why_flagged ok':>16}"
              f"{'group rates':>13}{'nat. effect':>13}")
        detail = {}
        for mode in ("legacy", "full-record"):
            root = out / scenario / mode
            log, v, secs = write_run(families, scorer, mode, root / "log",
                                     root / "witness" / "anchors.jsonl", key, salt)
            n_flagged, n_why, rates, effect = recoverable(log)
            detail[mode] = (log, rates, effect)
            print(f"{mode:<11}{('yes' if v['ok'] else 'NO'):>9}{v['entries']:>9}{secs:>9.1f}"
                  f"{f'{n_why}/{n_flagged}':>16}"
                  f"{('no' if rates == auditor.NOT_RECOVERABLE else 'yes'):>13}"
                  f"{('no' if effect == auditor.NOT_RECOVERABLE else 'yes'):>13}")
            if not v["ok"]:
                print("  verify errors:", v["errors"][:3])
        _, rates, effect = detail["full-record"]
        print("full-record flag rates from the log:",
              {g: f"{r:.1%}" for g, r in rates.items()})
        print("full-record mean nationality contribution, flagged families:",
              {g: round(c, 3) for g, c in effect.items()})
        tf, tn = auditor.tie_summary(detail["full-record"][0])
        print(f"families scoring exactly the threshold: {tf} flagged, {tn} not flagged "
              f"(score >= threshold does not decide these)")

    stats = multi_seed_ratios(lambda s: RiskScorer(0.0, 0.0, tie_seed=s), SEEDS, scenario="skewed")
    print(f"\nskewed scenario, both nationality weights 0, {len(SEEDS)} seeds, "
          f"on_blacklist weight {WEIGHTS['on_blacklist']}: flag-rate ratio vs Dutch")
    for g, (m, sd) in stats.items():
        print(f"  {g:<10} mean {m:.3f}  sd {sd:.3f}")
    print(BLACKLIST_ASSUMPTION)


if __name__ == "__main__":
    main()
