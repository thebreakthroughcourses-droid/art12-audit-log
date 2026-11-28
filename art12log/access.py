"""Evidence-access layer: token-authenticated roles, every request logged in the same
chain, and per-decision bundles that can be verified offline.

The tokens are a minimal stand-in. Proving that a person is who they say they are is
the job of whoever calls register() (an identity provider in a real deployment)."""
import hashlib
import secrets

from .core import (AuditLog, GENESIS, canon, sha, entry_hash, checkpoint_valid, erasure_authorised, FORMAT)

# role -> which content it may read
POLICY = {
    "provider_admin": "always",
    "deployer_reviewer": "never",
    "auditor": "never",
    "market_surveillance_authority": "with_case_grant",
    "affected_person": "own_decisions",
}
MAX_ID, MAX_PURPOSE = 128, 500


def _digest(token) -> str:
    return hashlib.sha256(str(token).encode()).hexdigest()


def _stub(e):
    """Header only: keeps the chain checkable and reveals no body."""
    return {k: e[k] for k in ("seq", "ts", "prev_hash", "body_hash", "hash")}


class EvidenceAccess:
    def __init__(self, log: AuditLog):
        self.log = log
        self._principals = {}  # token digest -> (actor, role, own decision ids)
        self._grants = set()   # (case_id, actor, decision_id)

    # -- administration (trusted host application only) ------------------------
    def register(self, actor, role, decisions=()) -> str:
        if role not in POLICY:
            raise ValueError(f"unknown role {role}")
        if decisions and role != "affected_person":
            raise ValueError("only an affected_person is linked to decisions")
        token = secrets.token_urlsafe(32)
        self._principals[_digest(token)] = (actor, role, frozenset(decisions))
        self.log._append(None, "access_admin",
                         params={"action": "register", "actor": actor, "role": role,
                                 "decisions": sorted(decisions)})
        return token

    def grant(self, case_id, actor, decision_ids):
        """A case grant is tied to one named person, not to a whole role."""
        for d in decision_ids:
            self._grants.add((case_id, actor, d))
        self.log._append(None, "access_admin",
                         params={"action": "grant", "case_id": case_id, "actor": actor,
                                 "decisions": sorted(decision_ids)})

    # -- requests --------------------------------------------------------------
    def _log_request(self, decision_id, outcome, **params):
        return self.log._append(decision_id, "evidence_access",
                                params={**params, "outcome": outcome})

    def export_bundle(self, token, decision_id, purpose, case_id=None):
        """Log the request (allowed or not), publish a checkpoint, return a bundle."""
        decision_id = str(decision_id)[:MAX_ID]
        purpose = str(purpose or "").strip()[:MAX_PURPOSE]
        principal = self._principals.get(_digest(token))
        if principal is None:
            self._log_request(decision_id, "denied_unauthenticated", purpose=purpose)
            raise PermissionError("unknown credential")
        actor, role, own = principal
        who = {"actor": actor, "role": role, "purpose": purpose, "case_id": case_id}
        if not purpose:
            self._log_request(decision_id, "denied_no_purpose", **who)
            raise PermissionError("a purpose is required for every access")
        if role == "affected_person" and decision_id not in own:
            # same answer whether or not the decision exists
            self._log_request(decision_id, "denied_not_your_decision", **who)
            raise PermissionError("not your decision")
        related = self.log.find(decision_id)
        if not related:
            self._log_request(decision_id, "denied_not_found", **who)
            raise KeyError(decision_id)
        rule = POLICY[role]
        release = (rule in ("always", "own_decisions")
                   or (rule == "with_case_grant" and (case_id, actor, decision_id) in self._grants))
        request = self._log_request(decision_id, "granted", content_released=release, **who)
        cp = self.log.checkpoint()

        shown = {e["seq"] for e in related} | {request["seq"]}
        chain = [e for e in self.log.entries() if e["seq"] <= cp["seq"]]
        entries = [e if e["seq"] in shown else _stub(e) for e in chain]
        content, status = {}, {}
        for e in related:
            ref = e["body"]["content_ref"]
            if not ref:
                continue
            obj = self.log.read_content(ref)
            if obj is None:
                status[ref] = "erased"
            elif not release:
                status[ref] = "withheld_by_policy"
            else:
                status[ref] = "included"
                content[ref] = obj
        return {"format": FORMAT, "system_id": self.log.system_id, "decision_id": decision_id,
                "entries": entries, "content": content, "content_status": status,
                "checkpoint": cp}


def verify_bundle(bundle, public_key, anchors) -> dict:
    """Offline check. Shows that every entry shown is authentic, that the chain from entry 1
    ends at a checkpoint the witness holds, and that it agrees with every older anchor.
    It does NOT show that a hidden (header-only) entry was not about this decision."""
    errors = []
    try:
        _verify_bundle(bundle, public_key, list(anchors or []), errors)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
        errors.append(f"bundle is malformed: {type(exc).__name__}: {exc}")
    return {"ok": not errors, "errors": errors}


def _verify_bundle(bundle, public_key, anchors, errors):
    entries, cp = bundle["entries"], bundle["checkpoint"]
    full = [e for e in entries if "body" in e]
    # must start at entry 1, or history could be moved past the older anchors
    prev, prev_seq, by_seq = GENESIS, 0, {}
    for e in entries:
        if e["prev_hash"] != prev or e["seq"] != prev_seq + 1:
            errors.append(f"broken link at seq {e['seq']}")
        if entry_hash(e) != e["hash"]:
            errors.append(f"entry hash mismatch at seq {e['seq']}")
        prev, prev_seq, by_seq[e["seq"]] = e["hash"], e["seq"], e["hash"]
    for e in full:
        if sha(canon(e["body"])) != e["body_hash"]:
            errors.append(f"entry body altered at seq {e['seq']}")
        if e["body"]["decision_id"] != bundle["decision_id"]:
            errors.append(f"entry {e['seq']} is about a different decision")
        if e["body"]["system_id"] != bundle["system_id"]:
            errors.append(f"entry {e['seq']} is from a different system")

    if not checkpoint_valid(cp, public_key) or cp["system_id"] != bundle["system_id"]:
        errors.append("checkpoint signature invalid")
    if (entries[-1]["seq"], entries[-1]["hash"]) != (cp["seq"], cp["head"]):
        errors.append("bundle does not end at the signed head")
    mine = [a for a in anchors if a.get("system_id") == bundle["system_id"]]
    if not any(checkpoint_valid(a, public_key) and (a["seq"], a["head"]) == (cp["seq"], cp["head"])
               for a in mine):
        errors.append("the witness does not hold this checkpoint")
    for a in mine:
        if not checkpoint_valid(a, public_key):
            errors.append(f"anchor signature invalid at seq {a.get('seq')}")
        elif a["seq"] in by_seq and by_seq[a["seq"]] != a["head"]:
            errors.append(f"bundle conflicts with the witness at seq {a['seq']}")

    commitments = {e["body"]["content_ref"]: e["body"]["content_commitment"]
                   for e in full if e["body"]["content_ref"]}
    erased = {e["body"]["params"]["erased_ref"] for e in full
              if e["body"]["event_type"] == "content_erasure" and erasure_authorised(e, public_key)}
    status, content = bundle["content_status"], bundle["content"]
    if set(status) != set(commitments):
        errors.append("content status does not cover exactly the records shown")
    if set(content) != {r for r, s in status.items() if s == "included"}:
        errors.append("content does not match its listed status")
    for ref, s in status.items():
        if s not in ("included", "withheld_by_policy", "erased"):
            errors.append(f"unknown content status for {ref}")
        if s == "erased" and ref not in erased:
            errors.append(f"content {ref} marked erased with no signed erasure event")
    for ref, obj in content.items():
        if sha(obj["salt"] + canon(obj["content"])) != commitments.get(ref):
            errors.append(f"content {ref} does not match its commitment")
