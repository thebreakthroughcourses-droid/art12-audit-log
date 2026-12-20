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
    """RFC 9162 section 2.1.3.2 inclusion verification."""
    if not 0 <= index < tree_size:
        return False
    fn, sn, r = index, tree_size - 1, leaf_hash(entry_hash_hex)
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
def _cp_fields(cp):
    return {k: cp[k] for k in ("system_id", "tree_size", "root", "chain_head", "ts")}


def checkpoint_message(cp) -> bytes:
    return CHECKPOINT_DOMAIN + canon(_cp_fields(cp)).encode("utf-8")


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
