"""Synthetic families.

Every attribute except nationality is assigned with the SAME rate in every nationality
group, and assigned exactly (stratified, then shuffled), not sampled. Sampling would leave
a group of ~600 families with a true error rate a percentage point or two off the others,
and that noise could be mistaken for a real difference. With exact assignment, any gap in
flag rates later comes from the scorer, not the data.
"""
import random

SEED = 20131  # fixed so every run produces the same families
N_FAMILIES = 5000

# Share of families in each nationality group. Synthetic, roughly NL-shaped.
GROUPS = {"Dutch": 0.78, "dual": 0.10, "non-Dutch": 0.12}

# Identical in every group: this is the whole point of the control.
INCOME_BANDS = {"low": 0.40, "middle": 0.40, "high": 0.20}
PAPERWORK_ERROR_RATE = 0.12

# FSV blacklist rate per group. Kept identical by default so the nationality weight is the
# only source of bias in the baseline. Raise one group's rate to model the blacklist as a
# proxy that carries bias in even when NATIONALITY_WEIGHT is 0.
BLACKLIST_RATE = {"Dutch": 0.03, "dual": 0.03, "non-Dutch": 0.03}

BLACKLIST_ASSUMPTION = ("Skewed blacklist rates are an assumption. "
                        "I found no public source giving blacklist rates by group.")
# "equal": the rate above for every group. "skewed": dual 2x, non-Dutch 4x, Dutch unchanged.
BLACKLIST_SCENARIO = "equal"
# Skewed blacklist rates are an assumption. I found no public source giving blacklist rates by group.
SKEWED_BLACKLIST_RATE = {"Dutch": BLACKLIST_RATE["Dutch"],
                         "dual": 2 * BLACKLIST_RATE["dual"],
                         "non-Dutch": 4 * BLACKLIST_RATE["non-Dutch"]}
SCENARIOS = {"equal": BLACKLIST_RATE, "skewed": SKEWED_BLACKLIST_RATE}


def _exact_counts(n, shares):
    """Split n into integer counts matching shares; leftovers go to the largest remainders."""
    raw = {k: n * v for k, v in shares.items()}
    counts = {k: int(v) for k, v in raw.items()}
    for k in sorted(raw, key=lambda k: raw[k] - counts[k], reverse=True)[: n - sum(counts.values())]:
        counts[k] += 1
    return counts


def _exact_flags(n, rate, rng):
    k = round(n * rate)
    flags = [True] * k + [False] * (n - k)
    rng.shuffle(flags)
    return flags


def generate_families(n=N_FAMILIES, seed=SEED, blacklist_rate=None, scenario=None):
    rng = random.Random(seed)
    scenario = scenario or BLACKLIST_SCENARIO
    if scenario not in SCENARIOS:
        raise ValueError(f"BLACKLIST_SCENARIO must be one of {sorted(SCENARIOS)}, got {scenario!r}")
    blacklist_rate = blacklist_rate or SCENARIOS[scenario]
    families = []
    for group, size in _exact_counts(n, GROUPS).items():
        bands = [b for b, c in _exact_counts(size, INCOME_BANDS).items() for _ in range(c)]
        rng.shuffle(bands)
        errors = _exact_flags(size, PAPERWORK_ERROR_RATE, rng)
        blacklist = _exact_flags(size, blacklist_rate[group], rng)
        for band, err, bl in zip(bands, errors, blacklist):
            families.append({"nationality_group": group, "income_band": band,
                             "paperwork_error": err, "on_blacklist": bl})
    # Shuffle so family_id carries no information about group.
    rng.shuffle(families)
    for i, f in enumerate(families, 1):
        f["family_id"] = f"F{i:05d}"
    return [{"family_id": f["family_id"], **{k: v for k, v in f.items() if k != "family_id"}}
            for f in families]
