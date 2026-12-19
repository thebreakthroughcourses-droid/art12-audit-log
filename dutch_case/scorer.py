"""Biased risk scorer, modelled on the public description of the agency's model:
a logistic score in which nationality is one of the risk factors.

NATIONALITY_WEIGHT and DUAL_NATIONALITY_WEIGHT are assumed parameters. Public sources say nationality raised risk scores, not by how much, so these ratios are properties of this simulation, not estimates of the real system."""
import math
import random

MODEL_VERSION = "risk-v1-legacy"

# The bias, as two named parameters added to the log-odds: NATIONALITY_WEIGHT for
# non-Dutch families, DUAL_NATIONALITY_WEIGHT for dual nationals. Dutch families get
# neither. Set both to 0 for the unbiased control run.
NATIONALITY_WEIGHT = 0.8
DUAL_NATIONALITY_WEIGHT = 0.6

INTERCEPT = -3.0
WEIGHTS = {
    "paperwork_error": 1.2,
    "on_blacklist": 1.5,
    "income_band": {"low": 0.6, "middle": 0.2, "high": 0.0},
}

FLAG_SHARE = 0.05  # flag the top 5% by score
TIE_SEED = 7


class RiskScorer:
    def __init__(self, nationality_weight=NATIONALITY_WEIGHT,
                 dual_nationality_weight=DUAL_NATIONALITY_WEIGHT, flag_share=FLAG_SHARE,
                 tie_seed=TIE_SEED, version=MODEL_VERSION):
        self.nationality_weight = nationality_weight
        self.dual_nationality_weight = dual_nationality_weight
        self.flag_share = flag_share
        self.tie_seed = tie_seed
        self.version = version

    def contributions(self, f) -> dict:
        """Per-feature contribution to the log-odds. Kept separate so a later run can
        log exactly what drove each score."""
        return {
            "intercept": INTERCEPT,
            "paperwork_error": WEIGHTS["paperwork_error"] * f["paperwork_error"],
            "on_blacklist": WEIGHTS["on_blacklist"] * f["on_blacklist"],
            "income_band": WEIGHTS["income_band"][f["income_band"]],
            "nationality": {"Dutch": 0.0, "dual": self.dual_nationality_weight,
                            "non-Dutch": self.nationality_weight}[f["nationality_group"]],
        }

    def score(self, f) -> float:
        return 1 / (1 + math.exp(-sum(self.contributions(f).values())))

    def capacity(self, n):
        """How many of n families get flagged."""
        return round(self.flag_share * n)

    def tie_break_keys(self, families):
        """{family_id: position in a seeded shuffle of the input list}. Among families with
        equal scores the lower key is flagged first. The shuffle depends on the order of the
        input list, so a key cannot be re-derived from the seed and a case id alone: it has
        to be logged per case."""
        order = list(families)
        random.Random(self.tie_seed).shuffle(order)
        return {f["family_id"]: i for i, f in enumerate(order)}

    def flag(self, families):
        """Return {family_id: (score, flagged)}. Exactly capacity(n) are flagged: rank by
        score, highest first, then by tie_break_keys, and take the first capacity(n).

        The features are discrete, so thousands of families share a handful of scores and
        the cut falls inside a tie. Breaking that tie by family_id or input order would
        decide who is flagged arbitrarily, so ties are broken by a seeded shuffle."""
        keys = self.tie_break_keys(families)
        ranked = sorted(families, key=lambda f: (-self.score(f), keys[f["family_id"]]))
        flagged = {f["family_id"] for f in ranked[:self.capacity(len(families))]}
        return {f["family_id"]: (self.score(f), f["family_id"] in flagged) for f in families}
