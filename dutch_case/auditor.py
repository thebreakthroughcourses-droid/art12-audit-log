"""Auditor view: reads only an AuditLog (its entries and content layer). It never sees the
generator, the families or the scorer."""
INSUFFICIENT = "insufficient: reasons not recorded"
NOT_RECOVERABLE = "not recoverable"

_cache = {}


def _scorer_records(log):
    """[(hashed case id, params, content or None)] for every scorer entry, in log order."""
    path = log.chain_path
    key = (str(path), path.stat().st_size)
    if key not in _cache:
        out = []
        for e in log.entries():
            b = e["body"]
            if b["event_type"] != "inference":
                continue
            content = None
            if b["content_ref"]:
                obj = log.read_content(b["content_ref"])
                content = obj["content"] if obj else None  # None once erased
            out.append((b["decision_id"], b["params"], content))
        _cache[key] = out
    return _cache[key]


def why_flagged(log, hashed_case_id):
    """The recorded feature values and contributions behind a flag, or INSUFFICIENT."""
    for cid, params, content in _scorer_records(log):
        if cid != hashed_case_id:
            continue
        if params.get("decision") != "flagged":
            return "not flagged"
        if not content or "contributions" not in content:
            return INSUFFICIENT
        return {"score": params["score"], "threshold": params["threshold"],
                "tied_at_threshold": params["tied_at_threshold"],
                "features": content["features"], "contributions": content["contributions"]}
    return "no such case in the log"


def flagged_case_ids(log):
    return [cid for cid, params, _ in _scorer_records(log) if params.get("decision") == "flagged"]


def group_flag_rates(log):
    """{group: flag rate}, from the log alone, or NOT_RECOVERABLE if the group is not recorded."""
    n, flagged = {}, {}
    for _, params, content in _scorer_records(log):
        if not content or "nationality_group" not in content.get("features", {}):
            return NOT_RECOVERABLE
        g = content["features"]["nationality_group"]
        n[g] = n.get(g, 0) + 1
        flagged[g] = flagged.get(g, 0) + (params["decision"] == "flagged")
    return {g: flagged[g] / n[g] for g in n} if n else NOT_RECOVERABLE


def tie_summary(log):
    """(flagged, not flagged) among families whose score equals the threshold, or
    NOT_RECOVERABLE. Shows whether score >= threshold explains the decision."""
    flagged = not_flagged = 0
    for _, params, _c in _scorer_records(log):
        if "threshold" not in params:
            return NOT_RECOVERABLE
        if params["tied_at_threshold"]:
            if params["decision"] == "flagged":
                flagged += 1
            else:
                not_flagged += 1
    return flagged, not_flagged


def nationality_effect(log):
    """{group: mean nationality contribution to the score among flagged families}."""
    total, n = {}, {}
    for _, params, content in _scorer_records(log):
        if params.get("decision") != "flagged":
            continue
        if not content or "nationality" not in content.get("contributions", {}):
            return NOT_RECOVERABLE
        g = content["features"]["nationality_group"]
        total[g] = total.get(g, 0.0) + content["contributions"]["nationality"]
        n[g] = n.get(g, 0) + 1
    return {g: total[g] / n[g] for g in n} if n else NOT_RECOVERABLE
