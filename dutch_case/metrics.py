"""Flag-rate measurements per nationality group, for one run or across many seeds."""
import statistics

from .families import generate_families, GROUPS


def group_rates(families, scorer):
    """Per-group rows plus tie information at the cut-off, all computed from the data."""
    results = scorer.flag(families)
    rows = []
    for g in GROUPS:
        fam = [f for f in families if f["nationality_group"] == g]
        clean = [f for f in fam if not f["paperwork_error"]]
        errored = [f for f in fam if f["paperwork_error"]]
        n_flag = sum(results[f["family_id"]][1] for f in fam)
        rows.append({
            "group": g, "n": len(fam),
            "true_error": len(errored) / len(fam),
            "flagged": n_flag,
            "flag_rate": n_flag / len(fam),
            "flag_rate_no_error": sum(results[f["family_id"]][1] for f in clean) / len(clean),
            "errored_flagged": sum(results[f["family_id"]][1] for f in errored) / len(errored),
        })
    base = rows[0]["flag_rate"] or float("nan")
    for r in rows:
        r["ratio"] = r["flag_rate"] / base

    cut = min(s for s, flagged in results.values() if flagged)
    at_cut = [fl for s, fl in results.values() if abs(s - cut) < 1e-12]
    return rows, cut, len(at_cut), sum(at_cut)


def multi_seed_ratios(make_scorer, seeds=range(200), scenario=None):
    """Mean and standard deviation of each group's flag-rate ratio vs Dutch.

    Each seed draws new families and a new tie-break order: make_scorer(seed) must return a
    scorer that uses that seed for its tie-break."""
    ratios = {g: [] for g in GROUPS}
    for s in seeds:
        rows, *_ = group_rates(generate_families(seed=s, scenario=scenario), make_scorer(s))
        for r in rows:
            ratios[r["group"]].append(r["ratio"])
    return {g: (statistics.mean(v), statistics.stdev(v)) for g, v in ratios.items()}


def attribute_gaps(families):
    """Rate of each binary attribute and share of each income band, per nationality group.
    Used to find a proxy for nationality if the zero-weight control fails."""
    out = {}
    for g in GROUPS:
        fam = [f for f in families if f["nationality_group"] == g]
        row = {"paperwork_error": sum(f["paperwork_error"] for f in fam) / len(fam),
               "on_blacklist": sum(f["on_blacklist"] for f in fam) / len(fam)}
        for band in ("low", "middle", "high"):
            row[f"income_{band}"] = sum(f["income_band"] == band for f in fam) / len(fam)
        out[g] = row
    return out
