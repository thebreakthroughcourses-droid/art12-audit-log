"""Shows each tampering attack and what verify() says."""
import datetime as dt
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from art12log import AuditLog, FileWitness, generate_key, verify
from art12log.core import canon, sha, entry_hash, GENESIS


def fresh():
    tmp = Path(tempfile.mkdtemp())
    t = [dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)]

    def clock():
        t[0] += dt.timedelta(minutes=1)
        return t[0]

    key, witness = generate_key(), FileWitness(tmp / "witness.jsonl")
    log = AuditLog(tmp / "store", "demo", key, witness, checkpoint_every=25, clock=clock,
                   fsync=False)
    for i in range(100):
        log.record(f"D{i:03d}", "inference", model_id="m",
                   content={"applicant": f"p{i}", "decision": "REJECTED"},
                   params={"decision": "REJECTED"})
    return tmp / "store", log, key.public_key(), witness


def write(d, es):
    (d / "chain.jsonl").write_text("".join(canon(e) + "\n" for e in es))


def rehash(d, es):
    prev = GENESIS
    for i, e in enumerate(es, 1):
        e["seq"], e["prev_hash"], e["body_hash"] = i, prev, sha(canon(e["body"]))
        prev = e["hash"] = entry_hash(e)
    write(d, es)


def forge(es):
    es[10]["body"]["params"]["decision"] = "APPROVED"
    return es


def cut(d, log, rehash_too):
    write(d, log.entries()[:60])
    p = d / "checkpoints.jsonl"
    p.write_text("\n".join(p.read_text().splitlines()[:2]) + "\n")


def delete_content(d, log, fake_record):
    ref = log.entries()[5]["body"]["content_ref"]
    (d / "content" / f"{ref}.json").unlink()
    if fake_record:  # the owner uses the library's internals, inside the retention floor
        log._append("D005", "content_erasure", params={"erased_ref": ref, "reason": "fake"})


ATTACKS = {
    "0. untouched log": lambda d, log: None,
    "1. change REJECTED to APPROVED": lambda d, log: write(d, forge(log.entries())),
    "2. delete one entry": lambda d, log: write(d, [e for e in log.entries() if e["seq"] != 41]),
    "3. cut the last 40 entries": lambda d, log: write(d, log.entries()[:60]),
    "4. forge, then recompute every hash": lambda d, log: rehash(d, forge(log.entries())),
    "5. attack 4, then delete local checkpoints": lambda d, log: (
        rehash(d, forge(log.entries())), (d / "checkpoints.jsonl").unlink()),
    "6. cut entries AND their local checkpoints": lambda d, log: cut(d, log, True),
    "7. delete personal data, no record": lambda d, log: delete_content(d, log, False),
    "8. delete personal data early, add erasure record": lambda d, log: delete_content(d, log, True),
}

for name, attack in ATTACKS.items():
    d, log, public, witness = fresh()
    attack(d, log)
    r = verify(d, public, witness.anchors())
    print(f"\n[{name}] ok={r['ok']}")
    for e in r["errors"][:2]:
        print("   -", e)
    if len(r["errors"]) > 2:
        print(f"   ... {len(r['errors'])} errors total")
    if r["ok"] != name.startswith("0."):
        sys.exit(f"unexpected result for {name}")
