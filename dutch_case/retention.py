"""Erasure through the real AuditLog path, with an injectable clock.

AuditLog.erase_content(decision_id, reason) refuses unless every entry of the decision that
still has content is at least RETENTION_DAYS old (age.days < floor raises PermissionError),
appends a signed content_erasure entry per object, unlinks the content file and checkpoints.
Nothing here bypasses that lock: the clock is moved forward, never the check."""
import datetime as dt
import time

from art12log import AuditLog, verify
from art12log.core import RETENTION_DAYS, utcnow

from . import auditor
from .replay import write_run

FLOOR_DAYS = RETENTION_DAYS  # 184


class Clock:
    """Clock for AuditLog(clock=...): each call returns a strictly later instant, so chain
    timestamps never go backwards; jump(days) moves time forward."""

    def __init__(self, start, step=dt.timedelta(milliseconds=1)):
        self.t, self.step = start, step

    def __call__(self):
        self.t += self.step
        return self.t

    def jump(self, days):
        self.t += dt.timedelta(days=days)


_UNINDEXED = ("evidence_access", "access_admin")  # the events AuditLog.find() leaves out


class IndexedLog(AuditLog):
    """AuditLog with find() answered from an in-memory index instead of re-parsing the whole
    chain on every call (erase_content calls find once per decision, which is quadratic over
    thousands of decisions). erase_content, its retention-floor check, the erasure entries
    and the checkpoints are all the base class's. Single writer only: the index sees this
    object's appends, not another writer's."""

    _index = None

    def _build_index(self):
        idx = {}
        for e in self.entries():
            if e["body"]["event_type"] not in _UNINDEXED:
                idx.setdefault(e["body"]["decision_id"], []).append(e)
        self._index = idx

    def find(self, decision_id):
        if self._index is None:
            self._build_index()
        return list(self._index.get(decision_id, []))

    def _append(self, *args, **kwargs):
        entry = super()._append(*args, **kwargs)
        if self._index is not None and entry["body"]["event_type"] not in _UNINDEXED:
            self._index.setdefault(entry["body"]["decision_id"], []).append(entry)
        return entry


def reopen(log, clock, indexed=True):
    """A fresh handle on the same log folder (as a later process would have), with the
    given clock. Same system id, key and witness."""
    cls = IndexedLog if indexed else AuditLog
    return cls(log.root, log.system_id, log.key, log.witness, clock=clock,
               retention_days=log.retention_days, fsync=log.fsync,
               checkpoint_every=log.every)


def aged_clock(margin_days=6):
    """A clock that starts FLOOR + margin days in the past, so that after jumping exactly the
    floor the log's newest entries are still in the past (verify rejects future timestamps)."""
    return Clock(utcnow() - dt.timedelta(days=FLOOR_DAYS + margin_days))


def write_aged(families, scorer, tier, root, witness_path, key, salt, clock=None, **opts):
    """write_run with an injectable clock. Returns (log, clock, verify result)."""
    clock = clock or aged_clock()
    log, verified, _ = write_run(families, scorer, tier, root, witness_path, key, salt,
                                 clock=clock, **opts)
    return log, clock, verified


def content_decisions(log):
    """Decision ids that still have a content object, in log order."""
    seen, out = set(), []
    for cid, _params, ref in auditor._chain_records(log):
        if ref and cid not in seen and (log.root / "content" / f"{ref}.json").exists():
            seen.add(cid)
            out.append(cid)
    return out


def erase_all(log, reason="retention floor reached"):
    """Erase every content object through AuditLog.erase_content. Raises PermissionError if
    the clock has not moved past the retention floor. Returns how many decisions were erased
    and the seconds taken."""
    t0, n = time.perf_counter(), 0
    for cid in content_decisions(log):
        if log.erase_content(cid, reason):
            n += 1
    return n, time.perf_counter() - t0


def verify_log(log):
    return verify(log.root, log.public_key, log.witness.anchors())


# -- Task B: the battery and Q8 before and after erasure ------------------------------
def battery_before_after(families, scorer, salt, key, root, witness_path, **opts):
    """Write a full-record log, ask the fixed battery, erase every content object through the
    real API once the floor has passed, verify the chain, ask the battery again.
    Also checks that erasing one floor-day early is refused."""
    from .battery import run_battery
    from .truth import build_truth
    log, clock, written = write_aged(families, scorer, "full-record", root, witness_path, key,
                                     salt, **opts)
    truth = build_truth(families, scorer, "full-record", salt)
    before = run_battery(log, truth)
    clock.jump(FLOOR_DAYS - 1)
    handle = reopen(log, clock)
    refusal = None
    try:
        handle.erase_content(content_decisions(handle)[0], "too early")
        refused = False
    except PermissionError as exc:
        refused, refusal = True, str(exc)
    clock.jump(1)
    erased, seconds = erase_all(handle)
    verified = verify_log(handle)
    after = run_battery(handle, truth)
    extra = {}
    if opts.get("aggregate_every"):
        from . import aggregate
        extra = {"after_agg": aggregate.run_battery_with_aggregates(handle, truth),
                 "aggregates_ok": aggregate.verify_aggregates(handle)["ok"]}
    return {**extra, "log": handle, "truth": truth, "before": before, "after": after,
            "written_ok": written["ok"], "refused_early": refused, "refusal_message": refusal, "erased": erased,
            "erase_seconds": seconds, "verified_after": verified}


def q8_before_after(seeds, n, key, salt, tmp_root, **opts):
    """Post-hoc Q8 on a full-record log before and after real erasure, per seed.
    Returns [{"before": judgement, "after": judgement, "chain_ok_after": bool, "truth": ...}]."""
    import tempfile
    from pathlib import Path
    from . import posthoc
    from .families import generate_families
    from .scorer import RiskScorer
    out = []
    for s in seeds:
        families = generate_families(n=n, seed=s, scenario=posthoc.SCENARIO)
        scorer = RiskScorer(0.0, 0.0, tie_seed=s)
        truth = posthoc.build_q8_truth(families, scorer)
        with tempfile.TemporaryDirectory(dir=tmp_root) as tmp:
            root = Path(tmp)
            log, clock, _ = write_aged(families, scorer, "full-record", root / "l",
                                       root / "w" / "a.jsonl", key, salt, **opts)
            before = posthoc.judge_log(log, truth)
            clock.jump(FLOOR_DAYS)
            handle = reopen(log, clock)
            erase_all(handle)
            row = {"before": before, "after": posthoc.judge_log(handle, truth),
                   "chain_ok_after": verify_log(handle)["ok"], "truth": truth}
            if opts.get("aggregate_every"):
                from . import aggregate
                row["after_agg"] = aggregate.judge_log_with_aggregates(handle, truth)
            out.append(row)
    return out
