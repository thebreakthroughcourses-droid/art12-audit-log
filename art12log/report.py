"""Plain-language evidence report built from a verified bundle."""
import json

from .access import verify_bundle

EVENTS = {"inference": "The AI system made a decision",
          "human_override": "A person reviewed the decision",
          "content_erasure": "Stored personal information was deleted"}


def _clean(value) -> str:
    """Logged values are untrusted: keep each on one line with no control characters."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return "".join(c if c.isprintable() else " " for c in text)


def build_report(bundle, public_key, anchors) -> str:
    check = verify_bundle(bundle, public_key, anchors)
    if not check["ok"]:
        return "\n".join(["EVIDENCE REPORT: CHECKS FAILED",
                          "Do not rely on this record. No decision details are shown.", "",
                          "What failed:"] + [f"  - {_clean(x)}" for x in check["errors"]]) + "\n"
    out = ["EVIDENCE REPORT: CHECKS PASSED",
           f"Decision reference: {_clean(bundle['decision_id'])}",
           f"AI system: {_clean(bundle['system_id'])}", "", "What happened (times as logged):"]
    for e in bundle["entries"]:
        body = e.get("body")
        if not body or body["event_type"] == "evidence_access":
            continue
        kind = body["event_type"]
        out.append(f"\n  {_clean(e['ts'])}: {EVENTS.get(kind, _clean(kind))}")
        if body["model_id"]:
            out.append(f"    Model used: {_clean(body['model_id'])}")
        for k, v in body["params"].items():
            if k != "erased_ref":
                out.append(f"    {_clean(k)}: {_clean(v)}")
        ref = body["content_ref"]
        if ref:
            status = bundle["content_status"][ref]
            if status == "included":
                data = bundle["content"][ref]["content"]
                out.append("    Information recorded:")
                items = data.items() if isinstance(data, dict) else [("value", data)]
                out += [f"      {_clean(k)}: {_clean(v)}" for k, v in items]
            elif status == "erased":
                out.append("    Information recorded: deleted from the log store")
            else:
                out.append("    Information recorded: not released to this requester")
    out += ["", "What the checks show:",
            "  - The entries and information shown match their fingerprints in the log.",
            "  - The record ends at a signed checkpoint that the outside witness also holds.",
            "  - It agrees with every earlier outside checkpoint that was supplied.",
            "", "What the checks do NOT show:",
            "  - That the information was true or the decision was fair or lawful.",
            "  - That every related event was logged in the first place.",
            "  - That no related entry is among those hidden in this extract.",
            "  - That nothing was changed before the log's first outside checkpoint covering it."]
    return "\n".join(out) + "\n"
