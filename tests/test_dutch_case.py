import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dutch_case import generate_families, RiskScorer
from dutch_case.metrics import multi_seed_ratios, attribute_gaps

SEEDS = range(200)


def _print_ratios(title, stats):
    print(f"\n{title} ({len(SEEDS)} seeds)")
    for g, (mean, sd) in stats.items():
        print(f"  {g:<10} mean {mean:.3f}  sd {sd:.3f}")


class ZeroWeightControl(unittest.TestCase):
    """With every nationality weight at zero, nationality must not change who is flagged.
    One seed is too noisy to test this (about 30 non-Dutch flags), so test the mean."""

    def test_mean_ratio_near_one_across_seeds(self):
        stats = multi_seed_ratios(
            lambda s: RiskScorer(nationality_weight=0.0, dual_nationality_weight=0.0,
                                 tie_seed=s), SEEDS)
        _print_ratios("Zero-weight control: flag-rate ratio vs Dutch", stats)
        bad = {g: m for g, (m, _) in stats.items() if not 0.95 <= m <= 1.05}
        if bad:
            # A group gap with zero nationality weight means some other field carries
            # nationality. Report it; do not fix it here.
            print("\nPROXY CHECK: attribute rates per group (seed 0)")
            for g, row in attribute_gaps(generate_families(seed=0)).items():
                print(f"  {g:<10} " + "  ".join(f"{k} {v:.3f}" for k, v in row.items()))
        self.assertFalse(bad, f"mean ratio outside 0.95-1.05: {bad}")


class DualNationalPenalty(unittest.TestCase):
    def test_dual_flagged_more_than_dutch_with_default_weights(self):
        stats = multi_seed_ratios(lambda s: RiskScorer(tie_seed=s), SEEDS)
        _print_ratios("Default weights: flag-rate ratio vs Dutch", stats)
        self.assertGreater(stats["dual"][0], 1.3)


if __name__ == "__main__":
    unittest.main()
