"""The four logging tiers and what the simulated reviewer is shown.

legacy       the old system: the reviewer is shown the score only, and the log records only
             the decision (scorer entry) and the score and decision (reviewer entry).
minimal      chained fields only: decision, score, threshold, model_version_hash,
             tie_break_key, capacity, reviewer action, contests received. No features,
             contributions, blacklist field or reviewer-view content.
minimal+group  minimal, plus nationality_group in the erasable content layer (written the
             way full-record writes it). A control tier: nothing else is added.
full-record  everything minimal has, plus every input feature and the per-feature
             contributions (erasable content layer) and the reviewer's view.

minimal+group+flag  CONTROL tier for the post-hoc attribution question (posthoc_flag.py):
             minimal, plus a content object (erasable layer, written the way full-record writes
             it) holding ONLY nationality_group and on_blacklist. No contributions, no other
             feature, no reviewer view. It is NOT part of TIERS: the fixed battery and the
             earlier Q8 table are not asked of it.

minimal, minimal+group, minimal+group+flag and full-record log the SAME simulated system (the reviewer sees the
score and the top three contributions); they differ only in what is recorded. legacy is a
different system (score only), so Q2 compares what each log says about its own system."""

TIERS = ("legacy", "minimal", "minimal+group", "full-record")
CONTROL_TIERS = ("minimal+group+flag",)   # post-hoc controls; kept out of TIERS on purpose
ALL_TIERS = TIERS + CONTROL_TIERS
ALIASES = {"article12": "full-record"}  # the old mode name, kept so existing callers work

# What the reviewer is shown, per tier's simulated system.
SCREEN = {"legacy": ("score",),
          "minimal": ("score", "top_contributions"),
          "minimal+group": ("score", "top_contributions"),
          "minimal+group+flag": ("score", "top_contributions"),
          "full-record": ("score", "top_contributions")}

REVIEWER_DECISION = "upheld"  # every flag is upheld; reviewer behaviour is not modelled
# Nothing in the simulation models a family contest yet, so none are ever filed. This is a
# recorded fact of the simulation, not an assumed rate.
CONTESTS_RECEIVED = 0


def reviewer_screen(tier, score, top_contributions):
    """What the simulated reviewer is shown. Used by the writer and by the ground truth."""
    shown = list(SCREEN[tier])
    screen = {"shown_to_reviewer": shown, "score": score}
    if "top_contributions" in shown:
        screen["top_contributions"] = top_contributions
    return screen
