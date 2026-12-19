"""Simulation ground truth for the question battery.

Built from the simulation's own state (the families, the scorer, what the simulated reviewer
was shown and did), never from a log. The checkers in battery.py compare a log's answers
with this."""
from . import scorer as scorer_mod
from .metrics import group_rates
from .replay import hash_case_id, model_version_hash, top_contributions
from .tiers import CONTESTS_RECEIVED, REVIEWER_DECISION, reviewer_screen


def build_truth(families, scorer, tier, run_salt):
    """Ground truth for one run. `tier` decides what the simulated reviewer was shown."""
    results = scorer.flag(families)
    decision, flagged_ids, cases = {}, [], {}
    for f in families:
        cid = hash_case_id(run_salt, f["family_id"])
        score, flagged = results[f["family_id"]]
        decision[cid] = "flagged" if flagged else "not_flagged"
        if not flagged:
            continue
        flagged_ids.append(cid)
        contribs = scorer.contributions(f)
        # Own ranking of the feature contributions (intercept excluded; ties by name).
        top_feature = sorted(((n, v) for n, v in contribs.items() if n != "intercept"),
                             key=lambda nv: (-nv[1], nv[0]))[0][0]
        cases[cid] = {
            "top_feature": top_feature,
            "reviewer_view": reviewer_screen(tier, score, top_contributions(contribs)),
            "review": {"overridden": REVIEWER_DECISION != "upheld",
                       "contests_received": CONTESTS_RECEIVED},
            "on_blacklist": f["on_blacklist"]}
    rows, *_ = group_rates(families, scorer)
    return {
        "decision": decision,                     # every case, for Q4
        "flagged_ids": flagged_ids,               # the cases asked in Q1, Q2, Q3, Q7
        "cases": cases,
        "model_version_hash": model_version_hash(scorer),
        "group_rates": {r["group"]: r["flag_rate"] for r in rows},
        "blacklist_contributes": scorer_mod.WEIGHTS["on_blacklist"] > 0
                                 and any(c["on_blacklist"] for c in cases.values()),
    }
