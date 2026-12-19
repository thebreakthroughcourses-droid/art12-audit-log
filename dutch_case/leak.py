"""Task C: what the CHAINED fields still reveal about nationality group after erasure.

The adversary reads only the chain (scorer entry: score and decision; reviewer entry of a
flagged case: the top-3 contributions it was shown). It guesses the nationality group of a
case from a "bin" key built from those fields. Ground truth (case id -> group) is used only to
SCORE the guesses, never to make them.

Reading these numbers:
 * IN-SAMPLE. The best guess per bin is the group that is commonest in that bin of THIS data,
   which is the most an adversary could gain from the bin; it is an upper bound on a guess
   made from a prior or a model, not an out-of-sample estimate.
 * The score is coarse and DISCRETE here. It is a logistic of a sum of four features that take
   a handful of values (paperwork_error 2, on_blacklist 2, income_band 3, nationality 3), so
   there are at most 36 combinations and fewer distinct scores (different combinations can sum
   to the same score). distinct_scores() reports how many occur. A real model with continuous
   inputs would give far finer scores, so these figures describe THIS synthetic scorer.
 * A bin of one group means that group is revealed exactly; a bin whose majority group
   reaches NEAR (default 0.9) of its families counts as near-unique."""
import json
from collections import Counter, defaultdict

from . import auditor
from .replay import hash_case_id

NEAR = 0.9


def chain_view(log):
    """{case id: {"score", "decision", "top3" (tuple of (feature, contribution) or None)}},
    read from the chain only (no content files)."""
    view = {cid: {"score": p["score"], "decision": p["decision"], "top3": None}
            for cid, p, _ref in auditor._chain_records(log)}
    for line in log.chain_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        b = json.loads(line)["body"]
        if b["event_type"] == "human_review" and "top_contributions" in b["params"]:
            view[b["decision_id"]]["top3"] = tuple(
                (c["feature"], c["contribution"]) for c in b["params"]["top_contributions"])
    return view


def group_by_case(families, salt):
    return {hash_case_id(salt, f["family_id"]): f["nationality_group"] for f in families}


def distinct_scores(view, flagged_only=False):
    return len({v["score"] for v in view.values()
                if not flagged_only or v["decision"] == "flagged"})


def _key_score(v):
    return v["score"]


def _key_score_top3(v):
    return (v["score"], v["top3"])


def analyse(view, groups, key=_key_score, flagged_only=False, near=NEAR):
    """Bin the cases by key(view entry) and measure how well the bin gives away the group."""
    bins = defaultdict(Counter)
    for cid, v in view.items():
        if flagged_only and v["decision"] != "flagged":
            continue
        bins[key(v)][groups[cid]] += 1
    n = sum(sum(c.values()) for c in bins.values())
    overall = Counter()
    for c in bins.values():
        overall.update(c)
    base_group, base_n = overall.most_common(1)[0]
    unique = sum(sum(c.values()) for c in bins.values() if len(c) == 1)
    near_unique = sum(sum(c.values()) for c in bins.values()
                      if max(c.values()) / sum(c.values()) >= near)
    hit = sum(max(c.values()) for c in bins.values())
    return {"families": n, "bins": len(bins), "baseline_group": base_group,
            "baseline_accuracy": base_n / n, "best_guess_accuracy": hit / n,
            "unique_share": unique / n, "near_unique_share": near_unique / n,
            "unique_n": unique, "near_unique_n": near_unique, "near": near}


def leak_report(log, families, salt):
    """The Task C numbers for one erased full-record log."""
    view, groups = chain_view(log), group_by_case(families, salt)
    keys = (("score only", _key_score), ("score + reviewer top-3", _key_score_top3))
    return {"distinct_scores": distinct_scores(view),
            "distinct_scores_flagged": distinct_scores(view, True),
            "rows": {(name, flagged): analyse(view, groups, key, flagged)
                     for name, key in keys for flagged in (False, True)}}
