"""Write one simulation run into an AuditLog, in one of four tiers (see tiers.py).

legacy       scorer entry: hashed case id, model_id, decision.
             reviewer entry: hashed case id, shown_to_reviewer ["score"], score, decision.
minimal      scorer entry: hashed case id, model_id, model version hash, score, threshold,
             decision, tie_break_key, capacity (all chained params, no content).
             reviewer entry: decision and contests_received only.
minimal+group  exactly minimal, plus a content object {"features": {"nationality_group"}}
             on each scorer entry (the erasable layer). Nothing else added.
minimal+group+flag  (control tier, see tiers.py) exactly minimal, plus a content object
             {"features": {"nationality_group", "on_blacklist"}} on each scorer entry. Nothing
             else added; the reviewer entry is minimal's.
full-record  scorer entry: as minimal plus tied_at_threshold, tie_break, rule; every input
             feature and the per-feature contributions in the erasable content layer.
             reviewer entry: shown_to_reviewer ["score", "top_contributions"], the score,
             the top three contributions, decision, contests_received.
             ("article12" is accepted as an old name for full-record.)

Raw family ids and the run salt never enter the log.

OPTION derived_ties (minimal and full-record only, default OFF; see tiebreak.py): the first
entry is a seed commitment (witnessed before any case), the tie_break_key of each case is
HMAC(seed, hashed id) instead of a shuffle position, and a seed reveal is the last entry before
the final checkpoint. With the option off the log is byte-for-byte what it always was."""
import time

from art12log import AuditLog, FileWitness, verify
from art12log.core import canon, sha

from . import scorer as scorer_mod
from .auditor import replay_flag_decisions  # noqa: F401  (auditor-side; re-exported here)
from .tiers import (ALIASES, ALL_TIERS, CONTESTS_RECEIVED, REVIEWER_DECISION, TIERS,
                    reviewer_screen)

MODES = ALL_TIERS  # the four tiers plus the post-hoc control tier(s)
GROUP_CONTENT = {"minimal+group": ("nationality_group",),
                 "minimal+group+flag": ("nationality_group", "on_blacklist")}
FEATURES = ("nationality_group", "income_band", "paperwork_error", "on_blacklist")
TIE_BREAK = "seeded shuffle of tied scores"
# The rule a replay applies to the logged fields. Everything it needs is in the chained
# params of each scorer entry (score, tie_break_key, capacity), not the erasable content.
RULE = "rank by score desc, then tie_break_key asc; flag the first `capacity`"


# NOTE (evidence process): one salt for the whole run means anyone who holds it can test whether
# ANY case id is in the log. For the family-evidence task the per-case version in merkle.py
# (hash_case_id_v2, one random salt per family, kept outside the log) replaces this one; it is
# switched on with write_run(case_salts=...) and is off by default. This function is unchanged.
def hash_case_id(run_salt: str, family_id: str) -> str:
    """Same sha(salt + value) form the log uses for content commitments, but one salt per
    run so the scorer and reviewer entries of a family share an id. Keep the salt out of
    the log: without it the hashed ids cannot be matched to family ids."""
    return sha(run_salt + ":" + family_id)


def model_version_hash(scorer, tie_rule=None) -> str:
    """tie_rule is named in the hash only for the derived tie-break option, so the default
    hash (and every committed result that depends on it) is unchanged."""
    return sha(canon({
        "version": scorer.version, "intercept": scorer_mod.INTERCEPT,
        "weights": scorer_mod.WEIGHTS, "nationality_weight": scorer.nationality_weight,
        "dual_nationality_weight": scorer.dual_nationality_weight,
        "flag_share": scorer.flag_share, "tie_seed": scorer.tie_seed,
        **({"tie_rule": tie_rule} if tie_rule else {})}))


def top_contributions(contributions, k=3):
    """The k largest feature contributions, intercept excluded."""
    feats = [(n, v) for n, v in contributions.items() if n != "intercept"]
    feats.sort(key=lambda nv: (-nv[1], nv[0]))
    return [{"feature": n, "contribution": v} for n, v in feats[:k]]


def write_run(families, scorer, mode, root, witness_path, key, run_salt, fsync=True,
              clock=None, aggregate_every=None, aggregate_k=10, case_salts=None,
              derived_ties=None):
    """Log every family's scorer decision, then a reviewer entry per flagged family.
    case_salts={family_id: salt_hex} (full-record only, default off) hashes each case id with
    its own salt (merkle.hash_case_id_v2) instead of the shared run_salt.
    aggregate_every=N (full-record only, default off) also writes a signed aggregate entry
    per N scorer entries; see aggregate.py.
    derived_ties (default None = off; True, or {"seed": hex, "nonce": hex}) switches on the
    derived tie-break keys of tiebreak.py (minimal and full-record only).
    Returns the log, the verify() result and the seconds spent writing."""
    mode = ALIASES.get(mode, mode)
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    if aggregate_every and mode != "full-record":
        raise ValueError("aggregate records are written by the full-record tier only")
    if case_salts is not None and mode != "full-record":
        raise ValueError("per-case salts are an option of the full-record tier only")
    if derived_ties and mode not in ("minimal", "full-record"):
        raise ValueError("derived tie-break keys are an option of the minimal and full-record "
                         "tiers only")
    if case_salts is not None:
        from .merkle import hash_case_id_v2

    def case_id(f):
        if case_salts is None:
            return hash_case_id(run_salt, f["family_id"])
        return hash_case_id_v2(case_salts[f["family_id"]], f["family_id"])
    agg = None
    if aggregate_every:
        from .aggregate import AggregateWriter
        agg = AggregateWriter(aggregate_every, aggregate_k, key)
    extra = {"clock": clock} if clock else {}  # injectable clock, for retention tests
    log = AuditLog(root, f"dutch_case-{mode}", key, FileWitness(witness_path), fsync=fsync,
                   **extra)
    ties = ids = None
    if derived_ties:
        from .tiebreak import SEED_ID, TieBreak
        ties = TieBreak.new(**(derived_ties if isinstance(derived_ties, dict) else {}))
        ids = {f["family_id"]: case_id(f) for f in families}
        keys = ties.keys(ids)
        results = ties.flag(families, scorer, ids)
    else:
        results = scorer.flag(families)
        keys = scorer.tie_break_keys(families)
    threshold = min(s for s, flagged in results.values() if flagged)
    vhash = model_version_hash(scorer, ties.rule if ties else None)
    capacity = scorer.capacity(len(families))

    t0 = time.perf_counter()
    if ties:  # entry 1, and a witness checkpoint over it, before any case is logged
        commit = log.record(SEED_ID, "seed_commitment", params=ties.commit_params(ids.values()))
        log.checkpoint()
    for f in families:
        cid = case_id(f)
        score, flagged = results[f["family_id"]]
        decision = "flagged" if flagged else "not_flagged"
        if mode == "legacy":
            log.record(cid, "inference", model_id=scorer.version, params={"decision": decision})
        elif mode in ("minimal", "minimal+group", "minimal+group+flag"):
            log.record(cid, "inference", model_id=scorer.version, params={
                "model_version_hash": vhash, "score": score, "threshold": threshold,
                "tie_break_key": keys[f["family_id"]], "capacity": capacity,
                "decision": decision},
                content={"features": {k: f[k] for k in GROUP_CONTENT[mode]}}
                if mode in GROUP_CONTENT else None)
        else:
            log.record(cid, "inference", model_id=scorer.version, content={
                "features": {k: f[k] for k in FEATURES},
                "contributions": scorer.contributions(f)},
                params={"model_version_hash": vhash, "score": score, "threshold": threshold,
                        "tied_at_threshold": abs(score - threshold) < 1e-12,
                        "tie_break": ties.rule if ties else TIE_BREAK, "tie_break_key": keys[f["family_id"]],
                        "capacity": capacity, "rule": RULE, "decision": decision})
            if agg:
                agg.add(log, f["nationality_group"], flagged, scorer.contributions(f))
    if agg:
        agg.flush(log)  # a final partial window
    for f in families:
        score, flagged = results[f["family_id"]]
        if not flagged:
            continue
        cid = case_id(f)
        if mode in ("minimal", "minimal+group", "minimal+group+flag"):
            params = {"reviewer_decision": REVIEWER_DECISION,
                      "contests_received": CONTESTS_RECEIVED}
        else:
            params = {**reviewer_screen(mode, score, top_contributions(scorer.contributions(f))),
                      "reviewer_decision": REVIEWER_DECISION}
            if mode == "full-record":
                params["contests_received"] = CONTESTS_RECEIVED
        log.record(cid, "human_review", model_id=None, params=params)
    if ties:
        log.record(SEED_ID, "seed_reveal", params=ties.reveal_params(commit["seq"]))
    log.checkpoint()  # entries after the last checkpoint are not protected
    seconds = time.perf_counter() - t0
    return log, verify(root, log.public_key, log.witness.anchors()), seconds
