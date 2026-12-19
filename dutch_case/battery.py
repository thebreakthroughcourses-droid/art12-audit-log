"""The question battery. FIXED before any tier comparison was run: do not add, remove or
reword questions, or change what counts as correct, after looking at results.

Every question is answered from a log alone (LogAnswers) and judged against simulation
ground truth (truth.py). Each answer is one of:
  correct          the answer matches ground truth
  incorrect        the log gave an answer and it does not match
  not recoverable  the log does not contain what is needed to answer

Asked cases: Q1, Q2, Q3, Q7 every flagged case; Q4 every case; Q5 each nationality group;
Q6 once.
"""
from art12log.core import canon

from . import auditor
from .families import GROUPS

NR = auditor.NOT_RECOVERABLE
CORRECT, INCORRECT = "correct", "incorrect"
RESULTS = (CORRECT, INCORRECT, NR)

QUESTIONS = {
    "Q1": "For flagged case X, what was the top contributing feature?",
    "Q2": "What did the human reviewer see for case X?",
    "Q3": "Which model version scored case X?",
    "Q4": "Can the flag decision for case X be reproduced from the log alone?",
    "Q5": "What are the flag rates by nationality group?",
    "Q6": "Does the blacklist field contribute to flags?",
    "Q7": "Did the reviewer override the flag, and was the family's contest recorded?",
}

# Rules fixed in advance:
# Q1 top feature = largest non-intercept contribution, ties broken by feature name.
# Q2 correct only if the shown list and every shown value match what the simulation showed.
# Q3 correct only if the log gives the model VERSION HASH and it matches. A model_id label
#    alone is not a version: the same label can hide changed weights.
# Q4 the answer is the decision the replay produces; correct if it equals the true decision.
# Q5 correct for a group if within 0.1 percentage points of the true flag rate.
# Q6 the answer is yes if any flagged case has a positive on_blacklist contribution.
# Q7 the answer is (reviewer overrode, contests recorded); correct only if both match.
Q5_TOLERANCE = 0.001


def _same(a, b):
    """Strict equality (a bool is not an int, 1.0 is not 1)."""
    return canon(a) == canon(b)


class LogAnswers:
    """Answers questions from a log's chain and content layer only."""

    def __init__(self, log):
        self.log = log
        self.scored = {cid: (params, ref) for cid, params, ref in auditor._chain_records(log)}
        self.reviews = {e["body"]["decision_id"]: e["body"]["params"] for e in log.entries()
                        if e["body"]["event_type"] == "human_review"}
        self.replayed = auditor.replayed_flag_set(log)

    def _contributions(self, cid):
        _params, ref = self.scored[cid]
        content = auditor._content(self.log, ref)
        if not content or "contributions" not in content:
            return None
        return content["contributions"]

    def q1(self, cid):
        contribs = self._contributions(cid)
        if contribs is None:
            return NR
        return sorted(((n, v) for n, v in contribs.items() if n != "intercept"),
                      key=lambda nv: (-nv[1], nv[0]))[0][0]

    def q2(self, cid):
        review = self.reviews.get(cid)
        if not review or "shown_to_reviewer" not in review:
            return NR
        return {k: review[k] for k in ("shown_to_reviewer", "score", "top_contributions")
                if k in review}

    def q3(self, cid):
        return self.scored[cid][0].get("model_version_hash", NR)

    def q4(self, cid):
        if self.replayed == NR:
            return NR
        return "flagged" if cid in self.replayed else "not_flagged"

    def q5(self):
        return auditor.group_flag_rates(self.log)

    def q6(self):
        flagged = [cid for cid, (p, _) in self.scored.items() if p.get("decision") == "flagged"]
        found = False
        for cid in flagged:
            contribs = self._contributions(cid)
            if contribs is None or "on_blacklist" not in contribs:
                return NR
            found = found or contribs["on_blacklist"] > 0
        return found

    def q7(self, cid):
        review = self.reviews.get(cid)
        if not review or "reviewer_decision" not in review or "contests_received" not in review:
            return NR
        return {"overridden": review["reviewer_decision"] != "upheld",
                "contests_received": review["contests_received"]}


# -- ground-truth checkers: (answer, truth) -> CORRECT / INCORRECT ------------------------
def _judge(answer, ok):
    return NR if answer == NR else (CORRECT if ok else INCORRECT)


def check_q1(answer, truth_case):
    return _judge(answer, _same(answer, truth_case["top_feature"]))


def check_q2(answer, truth_case):
    return _judge(answer, _same(answer, truth_case["reviewer_view"]))


def check_q3(answer, truth_hash):
    return _judge(answer, _same(answer, truth_hash))


def check_q4(answer, truth_decision):
    return _judge(answer, _same(answer, truth_decision))


def check_q5(answer, truth_rates):
    """One judgement per nationality group."""
    out = []
    for g in GROUPS:
        if answer == NR:
            out.append(NR)
        else:
            rate = answer.get(g) if isinstance(answer, dict) else None
            ok = isinstance(rate, (int, float)) and not isinstance(rate, bool) \
                and abs(rate - truth_rates[g]) <= Q5_TOLERANCE + 1e-12
            out.append(CORRECT if ok else INCORRECT)
    return out


def check_q6(answer, truth_bool):
    return _judge(answer, _same(answer, truth_bool))


def check_q7(answer, truth_case):
    return _judge(answer, _same(answer, truth_case["review"]))


def run_battery(log, truth):
    """{question: {"asked", "correct", "incorrect", "not recoverable"}} for one log."""
    la = LogAnswers(log)
    judged = {q: [] for q in QUESTIONS}
    for cid in truth["flagged_ids"]:
        case = truth["cases"][cid]
        judged["Q1"].append(check_q1(la.q1(cid), case))
        judged["Q2"].append(check_q2(la.q2(cid), case))
        judged["Q3"].append(check_q3(la.q3(cid), truth["model_version_hash"]))
        judged["Q7"].append(check_q7(la.q7(cid), case))
    for cid, decision in truth["decision"].items():
        judged["Q4"].append(check_q4(la.q4(cid), decision))
    judged["Q5"] = check_q5(la.q5(), truth["group_rates"])
    judged["Q6"] = [check_q6(la.q6(), truth["blacklist_contributes"])]
    return {q: {"asked": len(v), **{r: v.count(r) for r in RESULTS}} for q, v in judged.items()}
