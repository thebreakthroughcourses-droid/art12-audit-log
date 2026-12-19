"""Auditor view: reads only an AuditLog (its entries and content layer). It never sees the
generator, the families or the scorer."""
import hashlib
import json

INSUFFICIENT = "insufficient: reasons not recorded"
NOT_RECOVERABLE = "not recoverable"

# Only the chain-derived part is cached, keyed on a sha256 of the chain file, so any edit to
# the chain (even one that keeps the byte size) invalidates it. Content files are never
# cached: the chain hash does not cover them, so they are read fresh on every use.
_cache = {}  # chain path -> (sha256 of chain bytes, [(case id, params, content_ref)])


def _chain_records(log):
    path = log.chain_path
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    hit = _cache.get(str(path))
    if hit and hit[0] == digest:
        return hit[1]
    out = []
    for line in raw.decode("utf-8").splitlines():
        if not line.strip():
            continue
        b = json.loads(line)["body"]
        if b["event_type"] == "inference":
            out.append((b["decision_id"], b["params"], b["content_ref"]))
    _cache[str(path)] = (digest, out)
    return out


def _content(log, ref):
    obj = log.read_content(ref) if ref else None
    return obj["content"] if obj else None  # None once erased


def _scorer_records(log):
    """[(hashed case id, params, content or None)] for every scorer entry, in log order."""
    return [(cid, params, _content(log, ref)) for cid, params, ref in _chain_records(log)]


def why_flagged(log, hashed_case_id):
    """The recorded feature values and contributions behind a flag, or INSUFFICIENT."""
    for cid, params, ref in _chain_records(log):
        if cid != hashed_case_id:
            continue
        if params.get("decision") != "flagged":
            return "not flagged"
        content = _content(log, ref)
        if not content or "contributions" not in content:
            return INSUFFICIENT
        return {"score": params["score"], "threshold": params["threshold"],
                "tied_at_threshold": params["tied_at_threshold"],
                "features": content["features"], "contributions": content["contributions"]}
    return "no such case in the log"


def flagged_case_ids(log):
    return [cid for cid, params, _ in _chain_records(log) if params.get("decision") == "flagged"]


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
    for _, params, _ref in _chain_records(log):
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
