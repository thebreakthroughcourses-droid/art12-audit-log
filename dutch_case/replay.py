"""Write one simulation run into an AuditLog, in one of two modes.

legacy     scorer entry: hashed case id, model_id, decision.
           reviewer entry: hashed case id, shown_to_reviewer ["score"], score, decision.
article12  scorer entry: hashed case id, model_id, model version hash, score, threshold,
           decision in params; every input feature and the per-feature contributions in the
           erasable content layer. reviewer entry: shown_to_reviewer ["score",
           "top_contributions"], the top three contributions, decision.

Raw family ids and the run salt never enter the log."""
import time

from art12log import AuditLog, FileWitness, verify
from art12log.core import canon, sha

from . import scorer as scorer_mod

MODES = ("legacy", "article12")
FEATURES = ("nationality_group", "income_band", "paperwork_error", "on_blacklist")
REVIEWER_DECISION = "upheld"  # every flag is upheld; reviewer behaviour is not modelled
TIE_BREAK = "seeded shuffle of tied scores"


def hash_case_id(run_salt: str, family_id: str) -> str:
    """Same sha(salt + value) form the log uses for content commitments, but one salt per
    run so the scorer and reviewer entries of a family share an id. Keep the salt out of
    the log: without it the hashed ids cannot be matched to family ids."""
    return sha(run_salt + ":" + family_id)


def model_version_hash(scorer) -> str:
    return sha(canon({
        "version": scorer.version, "intercept": scorer_mod.INTERCEPT,
        "weights": scorer_mod.WEIGHTS, "nationality_weight": scorer.nationality_weight,
        "dual_nationality_weight": scorer.dual_nationality_weight,
        "flag_share": scorer.flag_share, "tie_seed": scorer.tie_seed}))


def top_contributions(contributions, k=3):
    """The k largest feature contributions, intercept excluded."""
    feats = [(n, v) for n, v in contributions.items() if n != "intercept"]
    feats.sort(key=lambda nv: (-nv[1], nv[0]))
    return [{"feature": n, "contribution": v} for n, v in feats[:k]]


def write_run(families, scorer, mode, root, witness_path, key, run_salt, fsync=True):
    """Log every family's scorer decision, then a reviewer entry per flagged family.
    Returns the log, the verify() result and the seconds spent writing."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    log = AuditLog(root, f"dutch_case-{mode}", key, FileWitness(witness_path), fsync=fsync)
    results = scorer.flag(families)
    threshold = min(s for s, flagged in results.values() if flagged)
    vhash = model_version_hash(scorer)

    t0 = time.perf_counter()
    for f in families:
        cid = hash_case_id(run_salt, f["family_id"])
        score, flagged = results[f["family_id"]]
        decision = "flagged" if flagged else "not_flagged"
        if mode == "legacy":
            log.record(cid, "inference", model_id=scorer.version, params={"decision": decision})
        else:
            log.record(cid, "inference", model_id=scorer.version, content={
                "features": {k: f[k] for k in FEATURES},
                "contributions": scorer.contributions(f)},
                params={"model_version_hash": vhash, "score": score, "threshold": threshold,
                        "tied_at_threshold": abs(score - threshold) < 1e-12,
                        "tie_break": TIE_BREAK, "decision": decision})
    for f in families:
        score, flagged = results[f["family_id"]]
        if not flagged:
            continue
        cid = hash_case_id(run_salt, f["family_id"])
        if mode == "legacy":
            params = {"shown_to_reviewer": ["score"], "score": score,
                      "reviewer_decision": REVIEWER_DECISION}
        else:
            params = {"shown_to_reviewer": ["score", "top_contributions"], "score": score,
                      "top_contributions": top_contributions(scorer.contributions(f)),
                      "reviewer_decision": REVIEWER_DECISION}
        log.record(cid, "human_review", model_id=None, params=params)
    log.checkpoint()  # entries after the last checkpoint are not protected
    seconds = time.perf_counter() - t0
    return log, verify(root, log.public_key, log.witness.anchors()), seconds
