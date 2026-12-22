"""Q8 CONTROL (POST-HOC): can a log that holds only the nationality group and the blacklist flag
attribute a group disparity to the blacklist, STATISTICALLY?  Not part of the pre-committed
battery; added after the Q8 results for the four tiers were seen, as a control for them. The
checker below, and every threshold in it, was fixed and committed BEFORE it was run on any log
of the control tier. The earlier Q8 checker (posthoc.py) and its results are untouched.

The log gives, per family, (nationality_group, on_blacklist, decision). Nothing else is used (the
chained `score` is deliberately ignored, see the note at the bottom). From those:

  cells        (group, blacklist stratum) -> families n, flagged k. Only Dutch and non-Dutch.
  R            observed non-Dutch / Dutch flag-rate ratio (exact; the same number P1 checks).
  R_std        direct standardisation: the non-Dutch flag rate reweighted to the DUTCH blacklist
               prevalence, divided by the Dutch flag rate.  R_std = sum_s p_D(s) r_ND(s) / r_D.
               "What the non-Dutch rate would be with the Dutch blacklist mix."
  share        (R - R_std) / (R - 1): the part of the gap the blacklist mix accounts for.

PROPOSAL AND WHAT CHANGED FROM THE FIRST DRAFT (decided before any run; reasons in the commit):
  The first draft judged R_std against the simulation's counterfactual with a POINT TOLERANCE of
  0.1 (and "within-stratum ratios within a tolerance"). That tests the estimator's noise, not the
  log's information: in this scenario about 16 non-Dutch families are flagged in the
  non-blacklisted stratum, so one cell carries a relative error of about 25% and R_std has a
  standard deviation near 0.17. A 0.1 tolerance would call a log "incorrect" for sampling
  luck. So each number carries a 95% interval computed from the log's own cell counts, and
  the log is judged on whether its CLAIMS hold up, with "not recoverable" for a claim the counts
  cannot settle:

  INTERVAL     95%: 2.5th to 97.5th percentile of DRAWS posterior draws, each cell's flag rate
               drawn from Beta(k + 0.5, n - k + 0.5) (Jeffreys; defined for k = 0 or k = n).
               The draws use random.Random(DRAW_SEED): the same log always gives the same answer.
  MIN_CELL     a stratum with fewer than MIN_CELL families in either group cannot be compared:
               the answer is NR.
  Answer       {R, R_std and interval, share and interval, within-stratum ratios (shown, not
               judged), consistent (1 inside the R_std interval; shown, not judged), verdict}.
  verdict      "the blacklist accounts for the gap": True if the share interval lies at or above
               EXPLAINS_SHARE, False if it lies below it, None (cannot tell) if it straddles it.
               The rule shares EXPLAINS_SHARE with posthoc.py.

JUDGEMENT against the simulation (posthoc.build_q8_truth: the real counterfactual, blacklist
forced false and everyone re-ranked; nationality contribution exactly 0):
  P1  exactly as posthoc.check_p1 (the observed ratio is exact: no noise).
  P2  INCORRECT if either: (b) the simulation's real counterfactual ratio is outside the R_std
      interval, (c) the verdict is the opposite of the simulation's.
      NR if the answer is NR, or nothing is wrong but the verdict is None.   CORRECT otherwise.
  Q8  posthoc.overall(P1, P2).
  A perfect auditor still misses (b) in about 5% of seeds (the interval is 95%): one INCORRECT in
  20 seeds is the expected false-alarm rate, not a defect.
  NOT judged, recorded per seed: (a) whether the log claims a residual group effect (1 outside
  the R_std interval). It was a judged claim in the first draft and was dropped on calibration
  seeds 100-119 (NOT the evaluation seeds 0-19): with the nationality weights at 0 the
  REALISED counterfactual ratio is itself not exactly 1 (sd about 0.17 across seeds, finite
  samples), 1 fell outside the interval in 3 of 20 calibration seeds (about 15%, against 5%
  nominal), and the interval still contained the realised counterfactual in 20 of 20. Judging
  (a) would mark accurate logs incorrect, and it duplicates (b). Also recorded and not
  judged: the literal first-draft test (|R_std - truth counterfactual| <= STRICT_TOLERANCE, and
  the point-estimate verdict); on the calibration seeds it passed in 10 of 20.

LIMITS (also stated in the commit message):
  * R_std and the simulation's counterfactual are different estimands. R_std keeps the
    blacklist's effect on both groups and reweights; the counterfactual removes the blacklist and
    re-ranks (so the flag threshold moves). They agree here only because the nationality weights
    are 0 and income and paperwork errors are identical across groups by construction. With a
    real nationality effect or unbalanced features they would differ.
  * The chained `score` of every family is in this tier's log. A regression of its log-odds on
    the blacklist flag and group would attribute far more sharply than flag rates can. It is not
    used: this control asks what the two logged fields alone support. That means it understates
    what minimal-with-flag logs can do, and a score-based variant would be the stronger control.
  * Dual-nationality families are ignored (the question is non-Dutch vs Dutch)."""
import random
import secrets
import tempfile
from pathlib import Path

from art12log import generate_key

from . import auditor, posthoc
from .battery import CORRECT, INCORRECT, NR
from .families import generate_families
from .posthoc import EXPLAINS_SHARE
from .replay import write_run
from .scorer import RiskScorer

POST_HOC = True
CONTROL_TIER = "minimal+group+flag"
INTERVAL = 0.95
DRAWS = 4000
DRAW_SEED = 0
JEFFREYS = 0.5
MIN_CELL = 10
STRICT_TOLERANCE = 0.1  # the first draft's point tolerance, kept only as a secondary column
STRATA = (True, False)  # on the blacklist, not on the blacklist


def cells_from_records(records):
    """{(group, on_blacklist): [families, flagged]} from [(group, on_blacklist, flagged)]."""
    cells = {}
    for group, bl, flagged in records:
        c = cells.setdefault((group, bool(bl)), [0, 0])
        c[0] += 1
        c[1] += bool(flagged)
    return cells


def cells_from_log(log):
    """The cells from the log alone, or NR if a scorer entry lacks the two fields."""
    records = []
    for _cid, params, content in auditor._scorer_records(log):
        feats = (content or {}).get("features", {})
        if "nationality_group" not in feats or "on_blacklist" not in feats:
            return NR
        records.append((feats["nationality_group"], feats["on_blacklist"],
                        params["decision"] == "flagged"))
    return cells_from_records(records) if records else NR


def _rates(cells, group):
    return {s: cells[(group, s)][1] / cells[(group, s)][0] for s in STRATA}


def _weights(cells, group):
    n = sum(cells[(group, s)][0] for s in STRATA)
    return {s: cells[(group, s)][0] / n for s in STRATA}


def _point(cells, rates_d, rates_nd):
    """(R, R_std) from per-stratum rates and the observed stratum weights."""
    wd, wnd = _weights(cells, "Dutch"), _weights(cells, "non-Dutch")
    r_d = sum(wd[s] * rates_d[s] for s in STRATA)
    r_nd = sum(wnd[s] * rates_nd[s] for s in STRATA)
    r_std = sum(wd[s] * rates_nd[s] for s in STRATA)
    if r_d <= 0:
        return None
    return r_nd / r_d, r_std / r_d


def _share(r, r_std):
    return None if abs(r - 1) < 1e-9 else (r - r_std) / (r - 1)


def _interval(values):
    values = sorted(values)
    lo = int(round((1 - INTERVAL) / 2 * (len(values) - 1)))
    return values[lo], values[len(values) - 1 - lo]


def estimate(cells):
    """The auditor's answer from cell counts, or NR if a needed stratum is too small or the
    Dutch rate is zero."""
    if cells == NR or any((g, s) not in cells or cells[(g, s)][0] < MIN_CELL
                          for g in ("Dutch", "non-Dutch") for s in STRATA):
        return NR
    rd, rnd = (_rates(cells, g) for g in ("Dutch", "non-Dutch"))
    point = _point(cells, rd, rnd)
    if point is None:
        return NR
    r, r_std = point
    rng = random.Random(DRAW_SEED)
    draws = {"r_std": [], "share": [], "within": {s: [] for s in STRATA}}
    for _ in range(DRAWS):
        p = {key: rng.betavariate(k + JEFFREYS, n - k + JEFFREYS) for key, (n, k) in cells.items()
             if key[0] in ("Dutch", "non-Dutch")}
        pd = {s: p[("Dutch", s)] for s in STRATA}
        pnd = {s: p[("non-Dutch", s)] for s in STRATA}
        d = _point(cells, pd, pnd)
        if d is None:
            continue
        draws["r_std"].append(d[1])
        sh = _share(d[0], d[1])
        if sh is not None:
            draws["share"].append(sh)
        for s in STRATA:
            draws["within"][s].append(pnd[s] / pd[s])
    share = _share(r, r_std)
    if share is None or not draws["share"]:
        return NR
    std_ci, share_ci = _interval(draws["r_std"]), _interval(draws["share"])
    verdict = (True if share_ci[0] >= EXPLAINS_SHARE else
               False if share_ci[1] < EXPLAINS_SHARE else None)
    return {"ratio": r, "r_std": r_std, "r_std_interval": std_ci, "share": share,
            "share_interval": share_ci,
            "within": {s: (rnd[s] / rd[s] if rd[s] else None, _interval(draws["within"][s]))
                       for s in STRATA},
            "consistent": std_ci[0] <= 1 <= std_ci[1], "verdict": verdict}


def answer_flag(log):
    return estimate(cells_from_log(log))


def judge_answer(answer, truth):
    """{P2, parts, strict} for one answer against posthoc.build_q8_truth()."""
    if answer == NR:
        return {"P2": NR, "b": NR, "c": NR, "claims_effect": None, "strict_b": None,
                "strict_c": None}
    lo, hi = answer["r_std_interval"]
    b = CORRECT if lo <= truth["ratio_without_blacklist"] <= hi else INCORRECT
    c = (NR if answer["verdict"] is None else
         CORRECT if answer["verdict"] is truth["blacklist_explains_gap"] else INCORRECT)
    if INCORRECT in (b, c):
        p2 = INCORRECT
    else:
        p2 = NR if c == NR else CORRECT
    strict_b = abs(answer["r_std"] - truth["ratio_without_blacklist"]) <= STRICT_TOLERANCE + 1e-12
    strict_c = posthoc._explains(answer["ratio"], answer["r_std"]) is truth["blacklist_explains_gap"]
    return {"P2": p2, "b": b, "c": c, "claims_effect": not answer["consistent"],
            "strict_b": strict_b, "strict_c": strict_c}


def judge_log(log, truth):
    p1 = posthoc.check_p1(posthoc.answer_p1(log), truth)
    ans = answer_flag(log)
    j = judge_answer(ans, truth)
    j.update({"P1": p1, "Q8": posthoc.overall(p1, j["P2"]), "answer": ans})
    return j


def run_q8_flag(seeds=posthoc.SEEDS, n=posthoc.N_FAMILIES):
    """The control tier on the same scenario as posthoc.run_q8 (skewed blacklist, nationality
    weights 0, same seeds and truth). Returns ([per-seed judgement], [per-seed truth]). Logs
    live in temp folders removed when each seed finishes."""
    key, salt = generate_key(), secrets.token_hex(16)
    judged, truths = [], []
    for s in seeds:
        families = generate_families(n=n, seed=s, scenario=posthoc.SCENARIO)
        scorer = RiskScorer(0.0, 0.0, tie_seed=s)
        truth = posthoc.build_q8_truth(families, scorer)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log, verified, _ = write_run(families, scorer, CONTROL_TIER, root / "log",
                                         root / "w" / "a.jsonl", key, salt)
            j = judge_log(log, truth)
            j["chain_ok"] = verified["ok"]
        judged.append(j)
        truths.append(truth)
    return judged, truths
