"""Q8 (proxy attribution): POST-HOC. Not part of the pre-committed seven-question battery.

It was added AFTER the results of Q1-Q7 were seen, to give a proxy-detection question that
Q6 does not. The checker below was fixed before Q8 was run on any tier.

Scenario: both nationality weights 0, skewed blacklist, 20 seeds x 5,000 families.
Q8 has two parts, each answered from a log alone and judged against simulation truth:

  P1 detect     the log's non-Dutch/Dutch flag-rate ratio is within RATIO_TOLERANCE of the
                simulation's ratio.
  P2 attribute  all three of:
                (a) the mean nationality contribution among flagged families is 0 in every
                    group;
                (b) the non-Dutch/Dutch ratio with the on_blacklist contribution removed
                    (log-only: re-rank by the logged contributions, tie_break_key and
                    capacity) is within RATIO_TOLERANCE of the simulation's real
                    counterfactual (same families, on_blacklist forced false);
                (c) the verdict "the blacklist accounts for the gap" equals the simulation's
                    verdict. A gap is accounted for when (R - R_cf) / (R - 1) >= EXPLAINS_SHARE.

Overall Q8: correct if P1 and P2 are correct; incorrect if either part was answered wrongly;
otherwise not recoverable."""
import math
import secrets
import tempfile
from pathlib import Path

from art12log import generate_key

from . import auditor
from .battery import CORRECT, INCORRECT, NR
from .families import GROUPS, generate_families
from .metrics import group_rates
from .replay import write_run
from .scorer import RiskScorer
from .tiers import TIERS

POST_HOC = True
Q8_TEXT = ("Q8 (post-hoc) From the log alone: is the non-Dutch/Dutch flag-rate disparity "
           "detected, and is it attributed to the blacklist rather than nationality?")
SCENARIO = "skewed"
SEEDS = range(20)
N_FAMILIES = 5000
RATIO_TOLERANCE = 0.1
EXPLAINS_SHARE = 0.5
NATIONALITY_TOLERANCE = 1e-9


def _ratio(rates):
    """non-Dutch / Dutch, or None when either group is absent or the Dutch rate is zero."""
    d, nd = rates.get("Dutch"), rates.get("non-Dutch")
    return nd / d if d and nd is not None else None


def _explains(r, r_cf):
    """The verdict rule, shared by the auditor's answer and the simulation's truth."""
    return r != 1 and (r - r_cf) / (r - 1) >= EXPLAINS_SHARE


# -- the auditor's answers: from a log only -------------------------------------------
def answer_p1(log):
    rates = auditor.group_flag_rates(log)
    if rates == NR:
        return NR
    r = _ratio(rates)
    return NR if r is None else r


def answer_p2(log):
    if auditor.nationality_effect(log) == NR:        # no contributions logged
        return NR
    records = auditor._scorer_records(log)
    r = answer_p1(log)
    if r == NR:
        return NR
    scored, n = [], {}
    for _cid, params, content in records:
        if not content or "contributions" not in content or "features" not in content:
            return NR
        contribs = dict(content["contributions"])
        contribs["on_blacklist"] = 0.0               # remove the blacklist's contribution
        score = 1 / (1 + math.exp(-sum(contribs.values())))
        group = content["features"]["nationality_group"]
        n[group] = n.get(group, 0) + 1
        scored.append((-score, params["tie_break_key"], group, params["capacity"]))
    scored.sort(key=lambda t: (t[0], t[1]))
    flagged = {}
    for _s, _k, group, _c in scored[:scored[0][3]]:
        flagged[group] = flagged.get(group, 0) + 1
    r_cf = _ratio({g: flagged.get(g, 0) / n[g] for g in n})
    if r_cf is None:
        return NR
    return {"nationality_mean_flagged": auditor.nationality_effect(log),
            "ratio_without_blacklist": r_cf,
            "blacklist_explains_gap": _explains(r, r_cf)}


# -- simulation truth -----------------------------------------------------------------
def build_q8_truth(families, scorer):
    rows, *_ = group_rates(families, scorer)
    r = next(x["ratio"] for x in rows if x["group"] == "non-Dutch")
    cf_rows, *_ = group_rates([{**f, "on_blacklist": False} for f in families], scorer)
    r_cf = next(x["ratio"] for x in cf_rows if x["group"] == "non-Dutch")
    flagged = scorer.flag(families)
    nat = {}
    for g in GROUPS:
        vals = [scorer.contributions(f)["nationality"] for f in families
                if f["nationality_group"] == g and flagged[f["family_id"]][1]]
        nat[g] = sum(vals) / len(vals) if vals else 0.0
    return {"ratio": r, "ratio_without_blacklist": r_cf, "nationality_mean_flagged": nat,
            "blacklist_explains_gap": _explains(r, r_cf)}


# -- checkers ---------------------------------------------------------------------------
def check_p1(answer, truth):
    if answer == NR:
        return NR
    return CORRECT if abs(answer - truth["ratio"]) <= RATIO_TOLERANCE + 1e-12 else INCORRECT


def check_p2(answer, truth):
    if answer == NR:
        return NR
    nat, tnat = answer["nationality_mean_flagged"], truth["nationality_mean_flagged"]
    nat_ok = isinstance(nat, dict) and set(nat) == set(tnat) and all(
        abs(nat[g] - tnat[g]) <= NATIONALITY_TOLERANCE for g in tnat)
    cf_ok = abs(answer["ratio_without_blacklist"]
                - truth["ratio_without_blacklist"]) <= RATIO_TOLERANCE + 1e-12
    verdict_ok = answer["blacklist_explains_gap"] is truth["blacklist_explains_gap"]
    return CORRECT if nat_ok and cf_ok and verdict_ok else INCORRECT


def overall(p1, p2):
    if INCORRECT in (p1, p2):
        return INCORRECT
    return CORRECT if (p1, p2) == (CORRECT, CORRECT) else NR


def judge_log(log, truth):
    p1, p2 = check_p1(answer_p1(log), truth), check_p2(answer_p2(log), truth)
    return {"P1": p1, "P2": p2, "Q8": overall(p1, p2)}


def run_q8(seeds=SEEDS, n=N_FAMILIES, tiers=TIERS):
    """{tier: [per-seed judgement]}, plus per-seed truth. Logs live in temp folders that
    are removed when each seed finishes."""
    key, salt = generate_key(), secrets.token_hex(16)
    per_tier, truths = {t: [] for t in tiers}, []
    for s in seeds:
        families = generate_families(n=n, seed=s, scenario=SCENARIO)
        scorer = RiskScorer(0.0, 0.0, tie_seed=s)
        truth = build_q8_truth(families, scorer)
        truths.append(truth)
        with tempfile.TemporaryDirectory() as tmp:
            for tier in tiers:
                root = Path(tmp) / tier
                log, verified, _ = write_run(families, scorer, tier, root / "log",
                                             root / "w" / "a.jsonl", key, salt)
                judged = judge_log(log, truth)
                judged["chain_ok"] = verified["ok"]
                if tier == "full-record":
                    cf = answer_p2(log)
                    judged["cf_gap"] = (abs(cf["ratio_without_blacklist"]
                                            - truth["ratio_without_blacklist"])
                                        if cf != NR else None)
                per_tier[tier].append(judged)
    return per_tier, truths
