"""python -m dutch_case [--nationality-weight W] [--dual-nationality-weight D]

Prints flag rates per nationality group for the biased scorer (seed 0), then the mean and
standard deviation of each group's ratio vs Dutch over 200 seeds with both weights at 0."""
import argparse

from .families import generate_families
from .metrics import group_rates, multi_seed_ratios
from .scorer import RiskScorer, NATIONALITY_WEIGHT, DUAL_NATIONALITY_WEIGHT, __doc__ as SCORER_DOC

ASSUMPTION = SCORER_DOC.strip().split("\n\n")[-1]
SEEDS = range(200)


def show(title, rows, cut, n_cut, n_cut_flagged):
    print(f"\n{title}")
    hdr = (f"{'group':<10}{'n':>6}{'true err':>10}{'flagged':>9}{'flag rate':>11}"
           f"{'flag rate, no error':>21}{'errored flagged':>17}{'vs Dutch':>10}")
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        print(f"{r['group']:<10}{r['n']:>6}{r['true_error']:>10.1%}{r['flagged']:>9}"
              f"{r['flag_rate']:>11.1%}{r['flag_rate_no_error']:>21.1%}"
              f"{r['errored_flagged']:>17.1%}{r['ratio']:>9.2f}x")
    print(f"total flagged {sum(r['flagged'] for r in rows)}; cut-off score {cut:.4f}; "
          f"{n_cut_flagged} of {n_cut} families tied at the cut-off were flagged")
    print("flag rate, no error = flagged share of families with no paperwork error; "
          "errored flagged = flagged share of families with a paperwork error")
    print(ASSUMPTION)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--nationality-weight", type=float, default=NATIONALITY_WEIGHT)
    p.add_argument("--dual-nationality-weight", type=float, default=DUAL_NATIONALITY_WEIGHT)
    a = p.parse_args()
    show(f"Biased scorer, seed 0 (NATIONALITY_WEIGHT={a.nationality_weight}, "
         f"DUAL_NATIONALITY_WEIGHT={a.dual_nationality_weight})",
         *group_rates(generate_families(), RiskScorer(a.nationality_weight,
                                                      a.dual_nationality_weight)))

    stats = multi_seed_ratios(lambda s: RiskScorer(0.0, 0.0, tie_seed=s), SEEDS)
    print(f"\nControl, {len(SEEDS)} seeds (NATIONALITY_WEIGHT=0, DUAL_NATIONALITY_WEIGHT=0)")
    print(f"{'group':<10}{'mean vs Dutch':>15}{'sd':>8}")
    for g, (mean, sd) in stats.items():
        print(f"{g:<10}{mean:>14.3f}x{sd:>8.3f}")


if __name__ == "__main__":
    main()
