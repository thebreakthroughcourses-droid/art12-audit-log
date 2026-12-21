"""Per-case salts and an RFC 6962 Merkle tree over the chain's entry hashes.

SALTS. hash_case_id (replay.py) uses ONE salt per run, so anyone who holds that salt can test
whether any case id is in the log. For the evidence process each family gets its own random
salt, kept in a salt store OUTSIDE the log and handed only to that family. The hashed id is
HMAC-SHA256 keyed with the salt (a keyed hash, so a fixed-length key and no concatenation
ambiguity), with a domain-separation prefix. With a different family's salt the same case id
hashes to a different value, so a bundle holder cannot test other case ids. The agency holds
the salt store, so this protects against other holders of the log and of bundles, not against
the agency.

TREE. Leaf = SHA256(0x00 || entry hash bytes), node = SHA256(0x01 || left || right); an
unpaired node is carried up unchanged, which is the RFC 6962 tree for any size. The signed
checkpoint binds (tree_size, root, chain_head, ts). Its signature proves the agency said this;
it proves the root matches the real chain only if someone else recomputes the root from the
full chain (bundle.countersign) or a witness holds it."""
import hashlib
import hmac
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from art12log.core import canon

SALT_BYTES = 32
ID_DOMAIN = b"art12/case-id/v2\x00"
CHECKPOINT_DOMAIN = b"art12/merkle-checkpoint/v1\n"
COUNTERSIGN_DOMAIN = b"art12/merkle-countersign/v1\n"
CHECKPOINT_DOMAIN_V2 = b"art12/merkle-checkpoint/v2\n"      # both roots, signed together
COUNTERSIGN_DOMAIN_V2 = b"art12/merkle-countersign/v2\n"
COMPLETE_LEAF_DOMAIN = b"art12/complete-leaf/v1\x00"
POSITIONS_DOMAIN = b"art12/positions/v1\x00"
COMPLETE_EMPTY = hashlib.sha256(b"art12/complete-empty/v1").digest()


# -- per-case salts ---------------------------------------------------------------
def new_case_salt() -> str:
    return os.urandom(SALT_BYTES).hex()


def hash_case_id_v2(salt_hex: str, case_id: str) -> str:
    salt = bytes.fromhex(salt_hex)
    if len(salt) != SALT_BYTES:
        raise ValueError(f"a case salt is {SALT_BYTES} bytes")
    return hmac.new(salt, ID_DOMAIN + case_id.encode("utf-8"), hashlib.sha256).hexdigest()


class SaltStore:
    """{case id: salt} in a JSON file OUTSIDE the log folder (mode 0600). The salt is given
    only to that case's family. Handing it over is unauthenticated here: proving who the
    family is, is out of scope."""

    def __init__(self, path):
        self.path = Path(path)
        self.salts = json.loads(self.path.read_text()) if self.path.exists() else {}

    def get(self, case_id, create=False):
        if case_id not in self.salts and create:
            self.salts[case_id] = new_case_salt()
        return self.salts.get(case_id)

    def populate(self, case_ids):
        for c in case_ids:
            self.get(c, create=True)
        return self

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.salts, sort_keys=True))
        os.chmod(self.path, 0o600)


# -- RFC 6962 tree ------------------------------------------------------------------
def leaf_hash(entry_hash_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(entry_hash_hex)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def build_levels(entry_hashes):
    """All levels of the tree, leaves first. An odd last node is carried up unchanged."""
    level = [leaf_hash(h) for h in entry_hashes]
    if not level:
        return [[hashlib.sha256(b"").digest()]]
    levels = [level]
    while len(level) > 1:
        level = [node_hash(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
                 for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


def tree_root(levels) -> bytes:
    return levels[-1][0]


def audit_path(levels, index):
    """Sibling hashes from the leaf up (hex), skipping levels where the node is carried up."""
    path, i = [], index
    for level in levels[:-1]:
        sib = i ^ 1
        if sib < len(level):
            path.append(level[sib].hex())
        i //= 2
    return path


def verify_audit_path(entry_hash_hex, index, tree_size, path, root_hex) -> bool:
    """RFC 9162 section 2.1.3.2 inclusion verification of an entry hash."""
    return verify_leaf_path(leaf_hash(entry_hash_hex), index, tree_size, path, root_hex)


def verify_leaf_path(leaf: bytes, index, tree_size, path, root_hex) -> bool:
    """The same check for any leaf hash (the completeness tree uses it too)."""
    if not isinstance(index, int) or not 0 <= index < tree_size:
        return False
    fn, sn, r = index, tree_size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        p = bytes.fromhex(p)
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root_hex


def mth_reference(entry_hashes) -> bytes:
    """The RFC 6962 definition, recursively, for tests."""
    n = len(entry_hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hash(entry_hashes[0])
    k = 1
    while k * 2 < n:
        k *= 2
    return node_hash(mth_reference(entry_hashes[:k]), mth_reference(entry_hashes[k:]))


# -- signed checkpoint ---------------------------------------------------------------
CP_FIELDS_V1 = ("system_id", "tree_size", "root", "chain_head", "ts")
CP_FIELDS_V2 = CP_FIELDS_V1 + ("version", "completeness_root", "completeness_size")


def _cp_fields(cp):
    return {k: cp[k] for k in (CP_FIELDS_V2 if cp.get("version", 1) == 2 else CP_FIELDS_V1)}


def checkpoint_message(cp) -> bytes:
    """v1 (no version field) signs five fields; v2 signs those plus the version and the
    completeness root and size, under a different domain prefix, so a v1 signature can never be
    read as a v2 one and the other way round."""
    domain = CHECKPOINT_DOMAIN_V2 if cp.get("version", 1) == 2 else CHECKPOINT_DOMAIN
    return domain + canon(_cp_fields(cp)).encode("utf-8")


def countersign_message(cp) -> bytes:
    if cp.get("version", 1) == 2:
        keys = ("system_id", "tree_size", "root", "chain_head", "version", "completeness_root",
                "completeness_size")
        return COUNTERSIGN_DOMAIN_V2 + canon({k: cp[k] for k in keys}).encode("utf-8")
    return COUNTERSIGN_DOMAIN + canon({k: cp[k] for k in (
        "system_id", "tree_size", "root", "chain_head")}).encode("utf-8")


def witness_head(cp) -> str:
    """What the witness compares for one size. For v2 it covers BOTH roots, so the witness
    refuses a second, different completeness root for a size it already holds."""
    if cp.get("version", 1) == 2:
        return hashlib.sha256(canon({"root": cp["root"], "completeness_root":
                                     cp["completeness_root"]}).encode("utf-8")).hexdigest()
    return cp["root"]


def make_checkpoint(log, size=None, entries=None):
    """Sign a tree checkpoint over the first `size` chain entries (default: all).
    Returns (checkpoint, levels). The tree is built from chain.jsonl's entry hashes."""
    entries = log.entries() if entries is None else entries
    size = len(entries) if size is None else size
    if not 1 <= size <= len(entries):
        raise ValueError(f"tree size {size} outside the log ({len(entries)} entries)")
    levels = build_levels([e["hash"] for e in entries[:size]])
    cp = {"system_id": log.system_id, "tree_size": size, "root": tree_root(levels).hex(),
          "chain_head": entries[size - 1]["hash"], "ts": log.clock().isoformat()}
    cp["sig"] = log.key.sign(checkpoint_message(cp)).hex()
    return cp, levels


# -- completeness tree: one leaf per distinct hashed id, sorted by id -----------------------
#
# WHAT IT PROVES. For tree size n, the leaf for id X commits (count, positions): X has exactly
# `count` chain entries in the first n, at exactly these chain positions (seq numbers). A bundle
# that shows fewer entries than the committed count, or entries at other positions, is caught by
# the standalone verifier. An id with no entries is shown by two ADJACENT leaves that bracket it
# (or one boundary leaf), with the paths to the signed completeness root.
#
# WHAT IT DOES NOT PROVE (the limits that remain):
#  * It is relative to what the CHAIN contains. An entry that was never logged, or was logged
#    under a different id (a typo, a second case id for the same family, no id at all), cannot be
#    detected: nothing in the log says it should exist.
#  * The tree's SORTEDNESS and its one-leaf-per-id shape are not visible in any proof. They are
#    enforced only by someone who recomputes the tree from chain.jsonl (bundle.countersign) or by
#    a witness holding the root. A dishonest agency that re-signs a fresh checkpoint with a
#    doctored tree passes the verifier unless an auditor countersignature or an independent
#    witness record for that size is required.
#  * Non-inclusion is about the HASHED id, i.e. a salt. The salt is handed to the family by the
#    agency, unauthenticated: a decoy salt gets a perfectly valid "absent" proof. (An inclusion
#    proof does not have this problem: the family recognises its own content.)
#  * Entries after tree_size are not covered.
# Only ids that are 64 lowercase hex characters count. Aggregate entries ("aggregate-N") and
# anything else are outside this tree. Erasure and evidence_request entries carry the case's own
# hashed id, so they are counted as that case's entries.
def is_case_id(x) -> bool:
    return (isinstance(x, str) and len(x) == 64
            and all(c in "0123456789abcdef" for c in x))


def positions_hash(seqs) -> bytes:
    """Commits to the ordered list of chain positions (8-byte big-endian each)."""
    return hashlib.sha256(POSITIONS_DOMAIN + b"".join(int(q).to_bytes(8, "big")
                                                       for q in seqs)).digest()


def payload_hash(count: int, pos_hash: bytes) -> bytes:
    """H(count || positions_hash). The leaf holds this, not the count itself, so a
    non-inclusion proof (which must show its two neighbours' leaves) reveals only an opaque
    hash of another family's entry count, not the count."""
    return hashlib.sha256(int(count).to_bytes(8, "big") + pos_hash).digest()


def complete_leaf_hash(id_hex: str, payload: bytes) -> bytes:
    """Fixed widths: 32-byte id, 32-byte payload. Its own domain tag, so no hash from this tree
    is ever a valid leaf or node of the entries tree."""
    return hashlib.sha256(b"\x00" + COMPLETE_LEAF_DOMAIN + bytes.fromhex(id_hex) + payload).digest()


def levels_from_leaves(level, empty_root):
    if not level:
        return [[empty_root]]
    levels = [level]
    while len(level) > 1:
        level = [node_hash(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
                 for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


def build_completeness(entries):
    """From the first `size` chain entries: {"rows": [one per id, sorted], "levels": ...}.
    A row is {"id", "count", "positions", "payload" (hex), "leaf" (bytes)}."""
    by = {}
    for e in entries:
        did = e["body"]["decision_id"]
        if is_case_id(did):
            by.setdefault(did, []).append(e["seq"])
    rows = []
    for did in sorted(by):
        pos = by[did]  # chain order, so strictly increasing
        pay = payload_hash(len(pos), positions_hash(pos))
        rows.append({"id": did, "count": len(pos), "positions": pos, "payload": pay.hex(),
                     "leaf": complete_leaf_hash(did, pay)})
    return {"rows": rows, "levels": levels_from_leaves([r["leaf"] for r in rows],
                                                       COMPLETE_EMPTY)}


def completeness_root(ct) -> bytes:
    return tree_root(ct["levels"])


def _neighbour(ct, i):
    r = ct["rows"][i]
    return {"id": r["id"], "payload": r["payload"], "index": i,
            "audit_path": audit_path(ct["levels"], i)}


def completeness_proof(ct, hid):
    """The block a bundle carries: an inclusion leaf (count and positions shown) if the id is in
    the tree, else the bracketing neighbours (None on a side with no neighbour)."""
    import bisect
    ids = [r["id"] for r in ct["rows"]]
    i = bisect.bisect_left(ids, hid)
    if i < len(ids) and ids[i] == hid:
        r = ct["rows"][i]
        return {"kind": "inclusion", "index": i, "count": r["count"], "positions": r["positions"],
                "audit_path": audit_path(ct["levels"], i)}
    return {"kind": "non_inclusion", "left": _neighbour(ct, i - 1) if i > 0 else None,
            "right": _neighbour(ct, i) if i < len(ids) else None}


def make_checkpoint_v2(log, size=None, entries=None):
    """Like make_checkpoint, but the signed checkpoint carries BOTH roots for the same tree size
    (version 2). Returns (checkpoint, entries-tree levels, completeness tree). make_checkpoint
    (version 1) is unchanged, so old bundles and old checkpoints still verify."""
    entries = log.entries() if entries is None else entries
    size = len(entries) if size is None else size
    if not 1 <= size <= len(entries):
        raise ValueError(f"tree size {size} outside the log ({len(entries)} entries)")
    levels = build_levels([e["hash"] for e in entries[:size]])
    ct = build_completeness(entries[:size])
    cp = {"system_id": log.system_id, "tree_size": size, "root": tree_root(levels).hex(),
          "chain_head": entries[size - 1]["hash"], "ts": log.clock().isoformat(), "version": 2,
          "completeness_root": completeness_root(ct).hex(), "completeness_size": len(ct["rows"])}
    cp["sig"] = log.key.sign(checkpoint_message(cp)).hex()
    return cp, levels, ct


def public_key_hex(private_key) -> str:
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def save_key(private_key, path):
    raw = private_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                    serialization.NoEncryption())
    Path(path).write_text(raw.hex())
    os.chmod(path, 0o600)


def load_key(path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(Path(path).read_text().strip()))
