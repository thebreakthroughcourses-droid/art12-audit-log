"""Art. 12 audit log: hash-chained entries, separate content layer, Ed25519-signed
checkpoints that are published to a witness outside the log store."""
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

try:
    import fcntl
except ImportError:  # pragma: no cover  (Windows: single writer only)
    fcntl = None

GENESIS = "0" * 64
FORMAT = 2
# Arts. 19 and 26(6) say at least six months. Six calendar months can span 184 days.
RETENTION_DAYS = 184
RESERVED_EVENTS = {"content_erasure", "evidence_access", "access_admin"}
CLOCK_SKEW = dt.timedelta(minutes=5)
_REF = re.compile(r"[0-9a-f]{16}")


def canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False)


def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def entry_hash(e: dict) -> str:
    """Hashes the header only. The header commits to the body through body_hash, so a
    bundle can withhold a body and the link is still checkable."""
    return sha(canon({"v": FORMAT, "seq": e["seq"], "ts": e["ts"],
                      "prev_hash": e["prev_hash"], "body_hash": e["body_hash"]}))


def utcnow():
    return dt.datetime.now(dt.timezone.utc)


def generate_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _sig_ok(public_key: Ed25519PublicKey, sig_hex, message: str) -> bool:
    try:
        public_key.verify(bytes.fromhex(sig_hex), message.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _checkpoint_message(cp) -> str:
    return canon({k: cp[k] for k in ("system_id", "seq", "head", "ts")})


def checkpoint_valid(cp, public_key) -> bool:
    try:
        return _sig_ok(public_key, cp["sig"], _checkpoint_message(cp))
    except (KeyError, TypeError):
        return False


def erasure_authorised(entry, public_key) -> bool:
    return _sig_ok(public_key, entry.get("auth"), "erasure:" + entry["hash"])


def _read_jsonl(path: Path):
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


class FileWitness:
    """Stand-in for a party the log owner cannot edit (regulator, notary, timestamping
    service). It only gives real protection if it is run by someone else, on storage
    the log owner cannot write to."""

    def __init__(self, path):
        self.path = Path(path)

    def publish(self, cp: dict):
        for old in self.anchors():
            if old["system_id"] != cp["system_id"]:
                continue
            if cp["seq"] < old["seq"] or (cp["seq"] == old["seq"] and cp["head"] != old["head"]):
                raise ValueError(f"witness refused conflicting checkpoint at seq {cp['seq']}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(canon(cp) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def anchors(self):
        return _read_jsonl(self.path)


class AuditLog:
    """Append-only log. Personal data lives in a separate content object that can be
    erased (after the retention floor) without breaking the chain."""

    def __init__(self, root, system_id, signing_key: Ed25519PrivateKey, witness,
                 checkpoint_every=50, retention_days=RETENTION_DAYS, clock=utcnow, fsync=True):
        if retention_days < RETENTION_DAYS:
            raise ValueError(f"retention_days cannot be below the {RETENTION_DAYS}-day floor")
        self.root = Path(root)
        if getattr(witness, "path", None) is not None and \
                self.root.resolve() in Path(witness.path).resolve().parents:
            raise ValueError("the witness must not live inside the log store")
        (self.root / "content").mkdir(parents=True, exist_ok=True)
        self.chain_path = self.root / "chain.jsonl"
        self.cp_path = self.root / "checkpoints.jsonl"
        self.system_id = system_id
        self.key = signing_key
        self.public_key = signing_key.public_key()
        self.witness = witness
        self.every = checkpoint_every
        self.retention_days = retention_days
        self.clock = clock
        self.fsync = fsync
        self.seq, self.head, self._size = 0, GENESIS, 0
        self._refresh()

    # -- writing -------------------------------------------------------------
    @contextlib.contextmanager
    def _lock(self):
        with (self.root / ".lock").open("a") as f:
            if fcntl:
                fcntl.flock(f, fcntl.LOCK_EX)
            yield

    def _refresh(self):
        """Pick up entries written by another writer so the chain does not fork."""
        size = self.chain_path.stat().st_size if self.chain_path.exists() else 0
        if size != self._size:
            entries = _read_jsonl(self.chain_path)
            self.seq = entries[-1]["seq"] if entries else 0
            self.head = entries[-1]["hash"] if entries else GENESIS
            self._size = size

    def _append(self, decision_id, event_type, model_id=None, params=None, latency_ms=None,
                content_ref=None, content_commitment=None) -> dict:
        body = {"system_id": self.system_id, "decision_id": decision_id,
                "event_type": event_type, "model_id": model_id, "params": params or {},
                "latency_ms": latency_ms, "content_ref": content_ref,
                "content_commitment": content_commitment,
                "nonce": secrets.token_hex(16)}  # stops guessing a hidden body from its hash
        with self._lock():
            self._refresh()
            entry = {"seq": self.seq + 1, "ts": self.clock().isoformat(),
                     "prev_hash": self.head, "body_hash": sha(canon(body)), "body": body}
            entry["hash"] = entry_hash(entry)
            if event_type == "content_erasure":
                entry["auth"] = self.key.sign(("erasure:" + entry["hash"]).encode()).hex()
            with self.chain_path.open("a", encoding="utf-8") as f:
                f.write(canon(entry) + "\n")
                f.flush()
                if self.fsync:
                    os.fsync(f.fileno())
            self.seq, self.head = entry["seq"], entry["hash"]
            self._size = self.chain_path.stat().st_size
        if entry["seq"] % self.every == 0:
            self.checkpoint()
        return entry

    def checkpoint(self) -> dict:
        """Sign the current head and publish it to the witness. Raises if the witness
        refuses it. Entries after the latest published checkpoint are not yet protected."""
        with self._lock():
            self._refresh()
            if not self.seq:
                raise ValueError("nothing to checkpoint")
            cp = {"system_id": self.system_id, "seq": self.seq, "head": self.head,
                  "ts": self.clock().isoformat()}
            cp["sig"] = self.key.sign(_checkpoint_message(cp).encode()).hex()
            self.witness.publish(cp)
            with self.cp_path.open("a", encoding="utf-8") as f:
                f.write(canon(cp) + "\n")
        return cp

    def record(self, decision_id, event_type, model_id=None, params=None,
               latency_ms=None, content=None) -> dict:
        if event_type in RESERVED_EVENTS:
            raise ValueError(f"{event_type} is written only by the library")
        ref = commitment = None
        if content is not None:
            ref, salt = secrets.token_hex(8), secrets.token_hex(16)
            commitment = sha(salt + canon(content))  # salted: not guessable
            (self.root / "content" / f"{ref}.json").write_text(
                canon({"salt": salt, "content": content}), encoding="utf-8")
        return self._append(decision_id, event_type, model_id, params, latency_ms, ref, commitment)

    # -- lookup / erasure ----------------------------------------------------
    def entries(self):
        return _read_jsonl(self.chain_path)

    def find(self, decision_id):
        return [e for e in self.entries() if e["body"]["decision_id"] == decision_id
                and e["body"]["event_type"] not in ("evidence_access", "access_admin")]

    def erase_content(self, decision_id, reason):
        """GDPR-style erasure of the content layer. All-or-nothing: if any part of the
        decision is still inside the retention floor, nothing is erased."""
        pending, now = [], self.clock()
        for e in self.find(decision_id):
            ref = e["body"]["content_ref"]
            if not ref or not (self.root / "content" / f"{ref}.json").exists():
                continue
            age = now - dt.datetime.fromisoformat(e["ts"])
            if age.days < self.retention_days:
                raise PermissionError(f"retention floor: entry {e['seq']} is {age.days}d old, "
                                      f"floor {self.retention_days}d")
            pending.append(ref)
        for ref in pending:
            self._append(decision_id, "content_erasure",
                         params={"erased_ref": ref, "reason": reason})
            (self.root / "content" / f"{ref}.json").unlink()
        if pending:
            self.checkpoint()
        return pending

    def read_content(self, ref):
        p = self.root / "content" / f"{ref}.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


# -- verification (needs the files, the public key and the witness's anchors) ----
def verify(root, public_key, anchors, now=None) -> dict:
    """`anchors` must come from the witness, never from the log store itself.
    `ok` covers the whole chain as far as it can be checked; edits to the last
    `unanchored_entries` entries cannot be ruled out."""
    root = Path(root)
    result = {"ok": False, "entries": 0, "anchors": 0, "anchored_through": 0,
              "unanchored_entries": 0, "erased_refs": 0, "errors": []}
    try:
        _verify(root, public_key, list(anchors or []), now or utcnow(), result)
    except (KeyError, TypeError, ValueError, AttributeError, OSError) as exc:
        result["errors"].append(f"log store or anchor is malformed: {type(exc).__name__}: {exc}")
    result["ok"] = not result["errors"]
    return result


def _verify(root, public_key, anchors, now, result):
    errors = result["errors"]
    entries = _read_jsonl(root / "chain.jsonl")
    local = _read_jsonl(root / "checkpoints.jsonl")
    result["entries"], result["anchors"] = len(entries), len(anchors)
    if not anchors:
        errors.append("no outside anchor supplied: the log cannot be verified")
    prev, last_ts, content_owner, erased = GENESIS, None, {}, {}
    for i, e in enumerate(entries, 1):
        body = e["body"]
        if e["seq"] != i:
            errors.append(f"seq gap or reorder at position {i} (seq {e['seq']})")
        if e["prev_hash"] != prev:
            errors.append(f"broken link at seq {e['seq']}")
        if sha(canon(body)) != e["body_hash"] or entry_hash(e) != e["hash"]:
            errors.append(f"entry hash mismatch at seq {e['seq']}")
        ts = dt.datetime.fromisoformat(e["ts"])
        if last_ts and ts < last_ts:
            errors.append(f"timestamp goes backwards at seq {e['seq']}")
        if ts > now + CLOCK_SKEW:
            errors.append(f"timestamp is in the future at seq {e['seq']}")
        last_ts, prev = ts, e["hash"]
        if body["content_ref"]:
            content_owner[body["content_ref"]] = (e, ts)
        if body["event_type"] == "content_erasure":
            ref = body["params"]["erased_ref"]
            if not erasure_authorised(e, public_key):
                errors.append(f"erasure at seq {e['seq']} is not signed by the log key")
                continue
            owner = content_owner.get(ref)
            if not owner or owner[0]["body"]["decision_id"] != body["decision_id"]:
                errors.append(f"erasure at seq {e['seq']} points at no matching record")
                continue
            if (ts - owner[1]).days < RETENTION_DAYS:
                errors.append(f"erasure at seq {e['seq']} breaks the {RETENTION_DAYS}-day floor")
                continue
            erased[ref] = e["seq"]
    result["erased_refs"] = len(erased)

    systems = {e["body"]["system_id"] for e in entries}
    for source, cps in (("anchor", anchors), ("local checkpoint", local)):
        for cp in cps:
            if not checkpoint_valid(cp, public_key):
                errors.append(f"{source} signature invalid at seq {cp.get('seq')}")
            elif systems and systems != {cp["system_id"]}:
                errors.append(f"{source} at seq {cp['seq']} belongs to a different system")
            elif cp["seq"] > len(entries):
                errors.append(f"truncation: {source} at seq {cp['seq']} but chain ends at {len(entries)}")
            elif cp["seq"] < 1 or entries[cp["seq"] - 1]["hash"] != cp["head"]:
                errors.append(f"chain rewritten before {source} seq {cp['seq']}")
            elif source == "anchor":
                result["anchored_through"] = max(result["anchored_through"], cp["seq"])
    result["unanchored_entries"] = len(entries) - result["anchored_through"]

    for ref, (e, _) in content_owner.items():
        if not _REF.fullmatch(ref):
            errors.append(f"invalid content reference at seq {e['seq']}")
            continue
        p = root / "content" / f"{ref}.json"
        if not p.exists():
            if ref not in erased:
                errors.append(f"content {ref} (seq {e['seq']}) missing with no valid erasure event")
            continue
        if ref in erased:
            errors.append(f"content {ref} (seq {e['seq']}) recorded as erased but still present")
        obj = json.loads(p.read_text(encoding="utf-8"))
        if sha(obj["salt"] + canon(obj["content"])) != e["body"]["content_commitment"]:
            errors.append(f"content {ref} (seq {e['seq']}) altered")


def coverage(root, expected_decision_ids, max_gap_minutes=None) -> dict:
    """Omissions matter more than edits: compare the log to what the host app says it ran."""
    entries = _read_jsonl(Path(root) / "chain.jsonl")
    logged = {e["body"]["decision_id"] for e in entries if e["body"]["event_type"] == "inference"}
    missing = sorted(set(expected_decision_ids) - logged)
    out = {"expected": len(set(expected_decision_ids)),
           "logged": len(logged & set(expected_decision_ids)), "missing": missing}
    if max_gap_minutes:
        ts = [dt.datetime.fromisoformat(e["ts"]) for e in entries]
        out["time_gaps"] = [(a.isoformat(), b.isoformat()) for a, b in zip(ts, ts[1:])
                            if (b - a).total_seconds() > max_gap_minutes * 60]
    return out
