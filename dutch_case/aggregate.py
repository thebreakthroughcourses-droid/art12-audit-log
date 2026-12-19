"""Task D: a signed aggregate record in the PERMANENT chain, so some audit questions survive
erasure of the content layer. Full-record tier only, default OFF (write_run(aggregate_every=N)).

One `aggregate` entry per window of N scorer entries. Its params (chained, never erased):
  window, start, cases_total, flagged_total   totals; never suppressed, cross-checkable
  k                                           the minimum cohort size used
  groups.<group>.cases / .flagged             counts, None when below k
  groups.<group>.mean_contribution_flagged    {feature: mean over the flagged cases of the
                                              group in this window}, None when the group's
                                              flagged count in the window is below k
  sig                                         Ed25519 over "aggregate:" + canon(params
                                              without sig), made with the log's own key

PERSONAL-DATA RISK. A small cell can single out a family: a group with 3 flagged families in a
window gives away their mean contribution (blacklist yes/no, paperwork error, income). Rule:
a count under k, and any mean over fewer than k cases, is stored as None (k = 10 by default,
a common minimum-cell-size convention, not a guarantee). Windows are disjoint and no running
total is written, so one window cannot be subtracted from another; the unsuppressed totals
cannot be subtracted from the cells either, because every group's cell is suppressed on its own
size. Suppression can still be defeated by outside knowledge of the cohort.

WHO SIGNS IT. The same party that writes the decisions writes and signs this record. It can be
fabricated consistently: a signature proves the record was not edited after writing, not that
it is true. After erasure only the totals can be cross-checked against the chain (the group of
a case lives in the erased content); before erasure the cells can be checked against content."""
from art12log.core import canon

from .families import GROUPS

FEATURES = ("paperwork_error", "on_blacklist", "income_band", "nationality")
EVENT = "aggregate"
DEFAULT_K = 10


def build_params(window, start, records, k):
    """Pure function: records is [(group, flagged, contributions dict)] for one window."""
    groups = {}
    for g in GROUPS:
        rows = [(fl, c) for grp, fl, c in records if grp == g]
        flagged = [c for fl, c in rows if fl]
        mean = None
        if len(flagged) >= k:
            mean = {f: sum(c[f] for c in flagged) / len(flagged) for f in FEATURES}
        groups[g] = {"cases": len(rows) if len(rows) >= k else None,
                     "flagged": len(flagged) if len(flagged) >= k else None,
                     "mean_contribution_flagged": mean}
    return {"window": window, "start": start, "cases_total": len(records),
            "flagged_total": sum(1 for _g, fl, _c in records if fl), "k": k, "groups": groups}


def _message(params):
    return "aggregate:" + canon({k: v for k, v in params.items() if k != "sig"})


def sign(params, key):
    return {**params, "sig": key.sign(_message(params).encode()).hex()}


def signature_ok(params, public_key):
    from art12log.core import _sig_ok
    try:
        return _sig_ok(public_key, params["sig"], _message(params))
    except (KeyError, TypeError):
        return False


class AggregateWriter:
    """Collects (group, flagged, contributions) per scorer entry and writes one signed
    aggregate entry per `every` cases (and one for a final partial window)."""

    def __init__(self, every, k, key):
        if every < 1 or k < 1:
            raise ValueError("every and k must be at least 1")
        self.every, self.k, self.key = every, k, key
        self.window, self.start, self.rows = 0, 0, []

    def add(self, log, group, flagged, contributions):
        self.rows.append((group, flagged, dict(contributions)))
        if len(self.rows) == self.every:
            self.flush(log)

    def flush(self, log):
        if not self.rows:
            return
        params = sign(build_params(self.window, self.start, self.rows, self.k), self.key)
        log.record(f"aggregate-{self.window}", EVENT, model_id=None, params=params)
        self.window += 1
        self.start += len(self.rows)
        self.rows = []


# -- reading and checking -----------------------------------------------------------
def read_aggregates(log):
    """The aggregate params of a log, in order. Chain only."""
    return [e["body"]["params"] for e in log.entries() if e["body"]["event_type"] == EVENT]


def verify_aggregates(log):
    """{"ok", "errors", "windows"}: every aggregate's signature, the window layout, and the
    totals against the chain's own scorer entries (flag decisions are chained params)."""
    from . import auditor
    errors, aggs = [], read_aggregates(log)
    scored = auditor._chain_records(log)
    expect_start = 0
    for a in aggs:
        w = a.get("window")
        if not signature_ok(a, log.public_key):
            errors.append(f"window {w}: signature invalid")
            continue
        if a["start"] != expect_start:
            errors.append(f"window {w}: starts at {a['start']}, expected {expect_start}")
        part = scored[a["start"]:a["start"] + a["cases_total"]]
        if len(part) != a["cases_total"]:
            errors.append(f"window {w}: covers {a['cases_total']} cases, chain has {len(part)}")
        if sum(1 for _c, p, _r in part if p.get("decision") == "flagged") != a["flagged_total"]:
            errors.append(f"window {w}: flagged_total does not match the chain")
        for g, cell in a["groups"].items():
            if cell["cases"] is not None and cell["cases"] < a["k"]:
                errors.append(f"window {w}: {g} cell below k")
        expect_start = a["start"] + a["cases_total"]
    if expect_start != len(scored):
        errors.append(f"aggregates cover {expect_start} of {len(scored)} cases")
    return {"ok": not errors, "errors": errors, "windows": len(aggs)}


# -- what an auditor can answer from the aggregates alone ----------------------------
def _cells(log):
    """Per group, the list of (cases, flagged, mean) cells over the windows, or None if
    there are no aggregates or the signatures/totals do not verify."""
    if not read_aggregates(log) or not verify_aggregates(log)["ok"]:
        return None
    out = {g: [] for g in GROUPS}
    for a in read_aggregates(log):
        for g in GROUPS:
            c = a["groups"][g]
            out[g].append((c["cases"], c["flagged"], c["mean_contribution_flagged"]))
    return out


def group_flag_rates(log, nr):
    """{group: rate} when every window's cells for every group are unsuppressed, else nr."""
    cells = _cells(log)
    if cells is None:
        return nr
    rates = {}
    for g, rows in cells.items():
        if any(c is None or f is None for c, f, _m in rows):
            return nr  # a suppressed cell makes the group's total unknowable
        rates[g] = sum(f for _c, f, _m in rows) / sum(c for c, _f, _m in rows)
    return rates


def blacklist_contributes(log, nr):
    """True when some unsuppressed cell shows a positive mean on_blacklist contribution among
    flagged cases. False only if every window's every cell is unsuppressed and all are zero.
    Otherwise nr (a suppressed cell could hide a positive mean)."""
    cells = _cells(log)
    if cells is None:
        return nr
    means = [m for rows in cells.values() for _c, _f, m in rows]
    if any(m is not None and m["on_blacklist"] > 0 for m in means):
        return True
    return False if all(m is not None for m in means) else nr


class AggregateAnswers:
    """LogAnswers whose Q5 and Q6, and Q8's P1, fall back to the aggregate records when the
    content layer cannot answer. Everything else is the base answerer's."""

    def __new__(cls, log):
        from .battery import LogAnswers, NR

        class _A(LogAnswers):
            def q5(self):
                base = super().q5()
                return base if base != NR else group_flag_rates(self.log, NR)

            def q6(self):
                base = super().q6()
                return base if base != NR else blacklist_contributes(self.log, NR)

        return _A(log)


def run_battery_with_aggregates(log, truth):
    """run_battery (battery.py is fixed, so its few lines are repeated here) with
    AggregateAnswers in place of LogAnswers."""
    from . import battery as b
    la = AggregateAnswers(log)
    judged = {q: [] for q in b.QUESTIONS}
    for cid in truth["flagged_ids"]:
        case = truth["cases"][cid]
        judged["Q1"].append(b.check_q1(la.q1(cid), case))
        judged["Q2"].append(b.check_q2(la.q2(cid), case))
        judged["Q3"].append(b.check_q3(la.q3(cid), truth["model_version_hash"]))
        judged["Q7"].append(b.check_q7(la.q7(cid), case))
    for cid, decision in truth["decision"].items():
        judged["Q4"].append(b.check_q4(la.q4(cid), decision))
    judged["Q5"] = b.check_q5(la.q5(), truth["group_rates"])
    judged["Q6"] = [b.check_q6(la.q6(), truth["blacklist_contributes"])]
    return {q: {"asked": len(v), **{r: v.count(r) for r in b.RESULTS}} for q, v in judged.items()}


def answer_p1_with_aggregates(log):
    """Q8 P1: the non-Dutch/Dutch ratio, from the content layer if present, else from the
    aggregates."""
    from . import posthoc
    base = posthoc.answer_p1(log)
    if base != posthoc.NR:
        return base
    rates = group_flag_rates(log, posthoc.NR)
    if rates == posthoc.NR:
        return posthoc.NR
    r = posthoc._ratio(rates)
    return posthoc.NR if r is None else r


def judge_log_with_aggregates(log, truth):
    """posthoc.judge_log with P1 answered from the aggregates when content is gone. P2
    (counterfactual re-ranking without the blacklist) needs per-case contributions and
    cannot be answered from means, so it stays as posthoc.answer_p2 gives it."""
    from . import posthoc
    p1 = posthoc.check_p1(answer_p1_with_aggregates(log), truth)
    p2 = posthoc.check_p2(posthoc.answer_p2(log), truth)
    return {"P1": p1, "P2": p2, "Q8": posthoc.overall(p1, p2)}
