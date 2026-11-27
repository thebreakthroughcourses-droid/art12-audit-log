"""End-to-end demo: a loan-screening AI (Annex III, creditworthiness) logs decisions,
then the affected person, a deployer and a regulator ask for the evidence.
Usage: python3 demo.py [output_dir]. All people and data are invented."""
import datetime as dt
import json
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parent))
from art12log import (AuditLog, EvidenceAccess, FileWitness, generate_key, verify,
                      verify_bundle, build_report, coverage)

t = [dt.datetime(2025, 1, 6, 9, tzinfo=dt.timezone.utc)]


def clock():
    t[0] += dt.timedelta(minutes=3)
    return t[0]


out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="art12demo_"))
if (out / "store").exists():
    sys.exit(f"{out} already holds a demo run; choose an empty directory")
root, witness = out / "store", FileWitness(out / "witness" / "anchors.jsonl")
key = generate_key()  # private key stays in memory and is never written
public = key.public_key()
log = AuditLog(root, "loan-screener-v1", key, witness, checkpoint_every=25, clock=clock)

ids = []
for i in range(60):
    did = f"D{i:04d}"
    ids.append(did)
    log.record(did, "inference", model_id="credit-1.4", params={"threshold": 0.7},
               latency_ms=38 + i % 9,
               content={"applicant": "Mei (invented)" if i == 12 else f"applicant-{i}",
                        "score": round(0.4 + (i % 6) / 10, 2),
                        "decision": "APPROVED" if 0.4 + (i % 6) / 10 >= 0.7 else "REJECTED"})
    if i == 12:
        log.record(did, "human_override", params={"reviewer_role": "credit officer",
                                                  "outcome": "rejection upheld"})
log.checkpoint()

print(f"logged {log.seq} events")
print("verify:", verify(root, public, witness.anchors()))
print("coverage:", coverage(root, ids + ["D9999"]))

access = EvidenceAccess(log)
mei = access.register("mei", "affected_person", ["D0012"])
deployer = access.register("deployer-dpo", "deployer_reviewer")
inspector = access.register("inspector-17", "market_surveillance_authority")
access.grant("CASE-14", "inspector-17", ["D0012"])
for name, token, case in (("affected person", mei, None), ("deployer", deployer, None),
                          ("regulator", inspector, "CASE-14")):
    bundle = access.export_bundle(token, "D0012", "demo request", case_id=case)
    print(f"{name}: content {sorted(set(bundle['content_status'].values()))} "
          f"| offline verify ok={verify_bundle(bundle, public, witness.anchors())['ok']}")
    if token == mei:
        mei_bundle = bundle
try:
    access.export_bundle(mei, "D0013", "curious")
except PermissionError as exc:
    print("affected person asking about someone else:", exc)

report = build_report(mei_bundle, public, witness.anchors())
print("\n" + report)
(out / "sample_bundle.json").write_text(json.dumps(mei_bundle, indent=2))
(out / "sample_report.txt").write_text(report)
(out / "public_key.pem").write_bytes(public.public_bytes(Encoding.PEM,
                                                        PublicFormat.SubjectPublicKeyInfo))

t[0] += dt.timedelta(days=200)
log.erase_content("D0012", "data subject request")
print("after erasure verify ok:", verify(root, public, witness.anchors())["ok"])
bundle = access.export_bundle(inspector, "D0012", "follow-up", case_id="CASE-14")
print("content status after erasure:", sorted(set(bundle["content_status"].values())))
