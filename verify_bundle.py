#!/usr/bin/env python3
"""Independent verifier for an art12 evidence bundle.  Standard library only.

    python -I verify_bundle.py bundle.json [--pubkey HEX] [--auditor-pubkey HEX]
                                           [--require-complete]

It imports nothing from dutch_case or art12log. The Ed25519 check is a pure-Python RFC 8032
verifier (the standard library has none); it only verifies public data, so there are no
secrets to leak, but it is slow (milliseconds per signature) and not constant-time.

WHAT "OK" MEANS. For this case id and salt: every entry shown is about this case (hashed id),
is bit-for-bit what the entry hash commits to, is included in the tree whose root is signed
by the log key, and that root is tied to the log's own hash-chain checkpoint. Erased content
is shown as erased with the signed erasure event.
COMPLETENESS (format 2, checkpoint version 2). The checkpoint also signs a second root over one
leaf per hashed id, sorted by id; the id's leaf commits how many entries it has and at which
chain positions. The check prints "complete" only if the bundle shows exactly those entries,
and a leaf path reaches the signed completeness root. A bundle for an id with no entries
carries two adjacent leaves that bracket it. A format 1 bundle has no such section: it is
reported as "completeness NOT checked", and --require-complete turns that into a failure (use
it, or an old-format bundle is a way to skip the check).
WHAT IT DOES NOT MEAN.
 * Completeness is relative to what the chain contains: an entry never logged, or logged under
   another id, cannot be detected. And the tree's sortedness is not visible in any proof: a
   dishonest agency that re-signs a fresh checkpoint with a doctored tree passes this check
   unless the roots are countersigned by an auditor (--auditor-pubkey) or held by a witness.
 * For "no entries": the salt is the agency's to hand out, so a decoy salt gets a valid
   proof of absence for the wrong hashed id.
 * The root matches the real chain, unless a witness holds it or an auditor who recomputed
   it from the full chain countersigned it (--auditor-pubkey). The log key signs the root
   itself, so on its own that proves only what the agency said.
 * The public key is the log's, unless you pass --pubkey (obtained out of band). A key taken
   from the bundle itself proves nothing.
 * Who the family is: the salt is handed over without authentication."""
import hashlib
import hmac
import json
import sys

FORMAT = 2  # the log's entry format version, part of the entry hash
ID_DOMAIN = b"art12/case-id/v2\x00"
CHECKPOINT_DOMAIN = b"art12/merkle-checkpoint/v1\n"
COUNTERSIGN_DOMAIN = b"art12/merkle-countersign/v1\n"
CHECKPOINT_DOMAIN_V2 = b"art12/merkle-checkpoint/v2\n"
COUNTERSIGN_DOMAIN_V2 = b"art12/merkle-countersign/v2\n"
COMPLETE_LEAF_DOMAIN = b"art12/complete-leaf/v1\x00"
POSITIONS_DOMAIN = b"art12/positions/v1\x00"
COMPLETE_EMPTY = hashlib.sha256(b"art12/complete-empty/v1").digest()


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False)


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


# ---- Ed25519 verification, RFC 8032 section 6 (reference algorithm) -------------------
_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    return _P - x if (x & 1) != sign else x


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _add(a, b):
    A, B = (a[1] - a[0]) * (b[1] - b[0]) % _P, (a[1] + a[0]) * (b[1] + b[0]) % _P
    C, D = 2 * a[3] * b[3] * _D % _P, 2 * a[2] * b[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _mul(s, point):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, point)
        point = _add(point, point)
        s >>= 1
    return q


def _equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a, r = _decompress(public), _decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= _Q:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(),
                       "little") % _Q
    return _equal(_mul(s, _G), _add(r, _mul(h, a)))


def sig_ok(public_hex, message: bytes, sig_hex):
    try:
        return ed25519_verify(bytes.fromhex(public_hex), message, bytes.fromhex(sig_hex))
    except (ValueError, TypeError):
        return False


# ---- RFC 6962 / 9162 --------------------------------------------------------------------
def _leaf(entry_hash_hex):
    return hashlib.sha256(b"\x00" + bytes.fromhex(entry_hash_hex)).digest()


def _node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def inclusion_ok(entry_hash_hex, index, tree_size, path, root_hex):
    return path_ok(_leaf(entry_hash_hex), index, tree_size, path, root_hex)


def path_ok(leaf, index, tree_size, path, root_hex):
    """RFC 9162 2.1.3.2 for any leaf hash."""
    if (not isinstance(index, int) or isinstance(index, bool) or not isinstance(tree_size, int)
            or not 0 <= index < tree_size):
        return False
    fn, sn, r = index, tree_size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        p = bytes.fromhex(p)
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root_hex


# ---- the bundle ---------------------------------------------------------------------------
def hashed_case_id(salt_hex, case_id):
    return hmac.new(bytes.fromhex(salt_hex), ID_DOMAIN + case_id.encode("utf-8"),
                    hashlib.sha256).hexdigest()


def _v2(cp):
    return cp.get("version", 1) == 2


def _cp_message(cp):
    if _v2(cp):
        return CHECKPOINT_DOMAIN_V2 + canon({k: cp[k] for k in (
            "system_id", "tree_size", "root", "chain_head", "ts", "version",
            "completeness_root", "completeness_size")}).encode("utf-8")
    return CHECKPOINT_DOMAIN + canon({k: cp[k] for k in (
        "system_id", "tree_size", "root", "chain_head", "ts")}).encode("utf-8")


def _countersign_message(cp):
    if _v2(cp):
        return COUNTERSIGN_DOMAIN_V2 + canon({k: cp[k] for k in (
            "system_id", "tree_size", "root", "chain_head", "version", "completeness_root",
            "completeness_size")}).encode("utf-8")
    return COUNTERSIGN_DOMAIN + canon({k: cp[k] for k in (
        "system_id", "tree_size", "root", "chain_head")}).encode("utf-8")


# ---- the completeness tree ------------------------------------------------------------------
def _hex32(x):
    return isinstance(x, str) and len(x) == 64 and all(c in "0123456789abcdef" for c in x)


def positions_hash(seqs):
    return hashlib.sha256(POSITIONS_DOMAIN + b"".join(q.to_bytes(8, "big") for q in seqs)).digest()


def complete_leaf(id_hex, payload_hex):
    return hashlib.sha256(b"\x00" + COMPLETE_LEAF_DOMAIN + bytes.fromhex(id_hex)
                          + bytes.fromhex(payload_hex)).digest()


def inclusion_complete_errors(hid, block, shown_seqs, tree_size, c_size, c_root):
    """Errors (strings) for a completeness inclusion block against the entries the bundle
    shows. The leaf is rebuilt from OUR hashed id, never from an id the bundle states."""
    errs = []
    pos, count = block.get("positions"), block.get("count")
    if (not isinstance(pos, list) or not all(isinstance(q, int) and not isinstance(q, bool)
                                             and q >= 1 for q in pos)
            or any(b <= a for a, b in zip(pos, pos[1:])) or not isinstance(count, int)):
        return ["completeness: count or positions are malformed"]
    if count != len(pos):
        errs.append(f"completeness: the claimed count {count} does not match its "
                    f"{len(pos)} listed positions")
    if pos and pos[-1] > tree_size:
        errs.append("completeness: a committed position is beyond the tree size")
    shown = sorted(shown_seqs)
    if len(shown) != count:
        errs.append(f"completeness: the bundle shows {len(shown)} entries but the log "
                    f"committed {count} for this case ({count - len(shown)} missing)")
    elif shown != pos:
        errs.append("completeness: the positions of the entries shown differ from the "
                    "committed positions")
    payload = hashlib.sha256(count.to_bytes(8, "big") + positions_hash(pos)).hexdigest() \
        if count >= 0 and all(q < 2 ** 63 for q in pos) else None
    if payload is None or not path_ok(complete_leaf(hid, payload), block.get("index"), c_size,
                                      block.get("audit_path", []), c_root):
        errs.append("completeness: this case's leaf (count and positions) does not reach the "
                    "signed completeness root")
    return errs


def non_inclusion_errors(hid, block, c_size, c_root):
    """Errors for a proof that NO leaf has id `hid`: the two neighbours that bracket it, adjacent
    in the sorted tree, each with its path to the signed root. Handles an empty tree, one
    leaf, and an id below the first or above the last."""
    left, right = block.get("left"), block.get("right")
    if c_size == 0:
        if left or right or c_root != COMPLETE_EMPTY.hex():
            return ["completeness: the tree is empty, but the proof is not the empty tree"]
        return []
    errs = []
    for name, nb in (("left", left), ("right", right)):
        if nb is None:
            continue
        if not (isinstance(nb, dict) and _hex32(nb.get("id")) and _hex32(nb.get("payload"))):
            return [f"completeness: the {name} neighbour is malformed"]
        if not path_ok(complete_leaf(nb["id"], nb["payload"]), nb.get("index"), c_size,
                       nb.get("audit_path", []), c_root):
            errs.append(f"completeness: the {name} neighbour's leaf does not reach the signed "
                        "completeness root")
    if left is None and right is None:
        return errs + ["completeness: no neighbour given for a non-empty tree"]
    if errs:
        return errs
    if left is not None and not left["id"] < hid:
        errs.append("completeness: the left neighbour does not sort below this id "
                    "(the id may exist)")
    if right is not None and not hid < right["id"]:
        errs.append("completeness: the right neighbour does not sort above this id "
                    "(the id may exist)")
    if left is None and right["index"] != 0:
        errs.append("completeness: an id below the first leaf must be bracketed by leaf 0")
    elif right is None and left["index"] != c_size - 1:
        errs.append("completeness: an id above the last leaf must be bracketed by the last leaf")
    elif left is not None and right is not None and right["index"] != left["index"] + 1:
        errs.append("completeness: the two neighbours are not adjacent in the sorted tree, so "
                    "they do not show the id is absent")
    return errs


def verify(bundle, pubkey=None, auditor_pubkey=None, require_complete=False):
    """(errors, notes). errors empty means OK."""
    errors, notes = [], []
    try:
        _verify(bundle, pubkey, auditor_pubkey, errors, notes, require_complete)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
        errors.append(f"bundle is malformed: {type(exc).__name__}: {exc}")
    return errors, notes


def _verify(bundle, pubkey, auditor_pubkey, errors, notes, require_complete=False):
    fmt = bundle.get("format")
    if fmt not in ("art12-evidence/1", "art12-evidence/2"):
        errors.append("unknown bundle format")
    kind = bundle.get("kind", "inclusion")
    if kind not in ("inclusion", "non_inclusion"):
        errors.append(f"unknown bundle kind {kind!r}")
    key = pubkey or bundle["public_key"]
    if not pubkey:
        notes.append("WARNING: the public key was taken from the bundle, not pinned (--pubkey)")
    cp = bundle["checkpoint"]
    if not sig_ok(key, _cp_message(cp), cp["sig"]):
        errors.append("checkpoint signature invalid")

    hid = hashed_case_id(bundle["case_salt"], bundle["case_id"])
    if bundle.get("hashed_id") != hid:
        errors.append("salt and case id do not reproduce the hashed id in the bundle")
    items = bundle["entries"]
    if kind == "non_inclusion":
        if items:
            errors.append("a non-inclusion bundle must not carry entries")
    elif not items:
        errors.append("no entries: this salt and case id match nothing in the log")
    erased_refs, seqs = set(), set()
    for it in items:
        e, seq = it["entry"], it["entry"]["seq"]
        body = e["body"]
        if seq in seqs:
            errors.append(f"seq {seq} appears twice")
        seqs.add(seq)
        if body["decision_id"] != hid:
            errors.append(f"seq {seq}: entry is not about this case (hashed id differs)")
        if sha(canon(body)) != e["body_hash"]:
            errors.append(f"seq {seq}: body does not match its body_hash")
        header = {"v": FORMAT, "seq": seq, "ts": e["ts"], "prev_hash": e["prev_hash"],
                  "body_hash": e["body_hash"]}
        if sha(canon(header)) != e["hash"]:
            errors.append(f"seq {seq}: entry hash does not match its fields")
        if it["leaf_index"] != seq - 1:
            errors.append(f"seq {seq}: leaf index {it['leaf_index']} is not seq - 1")
        if seq > cp["tree_size"]:
            errors.append(f"seq {seq} is beyond the checkpoint's tree size")
        if not inclusion_ok(e["hash"], it["leaf_index"], cp["tree_size"], it["audit_path"],
                            cp["root"]):
            errors.append(f"seq {seq}: audit path does not reach the checkpoint root")
        if body["event_type"] == "content_erasure":
            if sig_ok(key, ("erasure:" + e["hash"]).encode("utf-8"), e.get("auth", "")):
                erased_refs.add(body["params"]["erased_ref"])
            else:
                errors.append(f"seq {seq}: erasure event is not signed by the log key")

    content_report = {"included": 0, "erased": 0}
    for it in items:
        body = it["entry"]["body"]
        ref = body["content_ref"]
        if not ref:
            continue
        c = it["content"]
        if c["status"] == "included":
            content_report["included"] += 1
            if sha(c["salt"] + canon(c["content"])) != body["content_commitment"]:
                errors.append(f"seq {it['entry']['seq']}: content does not match its commitment")
        elif c["status"] == "erased":
            content_report["erased"] += 1
            if ref not in erased_refs:
                errors.append(f"seq {it['entry']['seq']}: marked erased with no signed erasure")
        else:
            errors.append(f"seq {it['entry']['seq']}: unknown content status {c['status']!r}")

    anchor = bundle.get("chain_anchor")
    if not anchor:
        errors.append("no hash-chain checkpoint in the bundle: the tree is not tied to the chain")
    else:
        msg = canon({k: anchor[k] for k in ("system_id", "seq", "head", "ts")}).encode("utf-8")
        if not sig_ok(key, msg, anchor["sig"]):
            errors.append("hash-chain checkpoint signature invalid")
        if (anchor["seq"], anchor["head"]) != (cp["tree_size"], cp["chain_head"]):
            errors.append("hash-chain checkpoint does not match the tree checkpoint")
    agree = 0
    for w in bundle.get("witness_anchors", []):
        wcp = w["checkpoint"]
        if wcp["tree_size"] == cp["tree_size"]:
            if (wcp["root"] != cp["root"] or not sig_ok(key, _cp_message(wcp), wcp["sig"])
                    or wcp.get("completeness_root") != cp.get("completeness_root")
                    or wcp.get("completeness_size") != cp.get("completeness_size")):
                errors.append("a witness holds a different or unsigned root for this size")
            else:
                agree += 1
    notes.append(f"witness records agreeing with the root: {agree}"
                 + ("" if agree else "  (WARNING: none; the root is the agency's word alone)"))
    counters = bundle.get("countersignatures", [])
    if auditor_pubkey:
        if not any(c["public_key"] == auditor_pubkey
                   and sig_ok(auditor_pubkey, _countersign_message(cp), c["sig"])
                   for c in counters):
            errors.append("no valid countersignature from the given auditor key")
        else:
            notes.append("root countersigned by the given auditor key")
    else:
        notes.append(f"countersignatures in the bundle: {len(counters)} (not checked: "
                     "no --auditor-pubkey)")
    if kind == "inclusion":
        notes.append(f"entries shown: {len(items)}; tree size {cp['tree_size']}; content "
                     f"included {content_report['included']}, erased {content_report['erased']}")
    _completeness(bundle, cp, hid, kind, items, auditor_pubkey, require_complete, errors, notes)


def _completeness(bundle, cp, hid, kind, items, auditor_pubkey, require_complete, errors, notes):
    block = bundle.get("completeness")
    if not _v2(cp):
        if require_complete:
            errors.append("completeness required, but this bundle's checkpoint is version 1 "
                          "(no completeness root)")
        else:
            notes.append("completeness NOT checked: old bundle format, nothing in it shows "
                         "that no entry of this case was left out")
        return
    if not isinstance(block, dict):
        errors.append("completeness: the checkpoint carries a completeness root but the bundle "
                      "has no completeness section")
        return
    if block.get("kind") != kind:
        errors.append(f"completeness: the section is a {block.get('kind')!r} proof but the "
                      f"bundle is {kind!r}")
        return
    c_size, c_root = cp["completeness_size"], cp["completeness_root"]
    if kind == "inclusion":
        errs = inclusion_complete_errors(hid, block, [it["entry"]["seq"] for it in items],
                                         cp["tree_size"], c_size, c_root)
        what = (f"complete: exactly {block.get('count')} entries carry this case's hashed id "
                f"up to tree size {cp['tree_size']}; the bundle shows all of them")
    else:
        errs = non_inclusion_errors(hid, block, c_size, c_root)
        what = (f"complete: NO entry carries this hashed id up to tree size {cp['tree_size']} "
                "(the salt is the agency's to hand out: this proves absence of that hashed id)")
    errors.extend(errs)
    if not errs:
        notes.append(what)
        notes.append("completeness root countersigned by the given auditor key" if auditor_pubkey
                     else "completeness root is the agency's word unless countersigned or "
                          "witnessed (no --auditor-pubkey given)")
        notes.append("NOT shown: an entry never logged, or logged under another id")


def main(argv):
    args, flags = [], {}
    it = iter(argv)
    for a in it:
        if a in ("--pubkey", "--auditor-pubkey"):
            flags[a] = next(it, None)
        elif a == "--require-complete":
            flags[a] = True
        else:
            args.append(a)
    if len(args) != 1 or None in flags.values():
        print("usage: verify_bundle.py bundle.json [--pubkey HEX] [--auditor-pubkey HEX] "
              "[--require-complete]")
        return 2
    with open(args[0], encoding="utf-8") as f:
        bundle = json.load(f)
    errors, notes = verify(bundle, flags.get("--pubkey"), flags.get("--auditor-pubkey"),
                           bool(flags.get("--require-complete")))
    if errors:
        print("FAIL")
        for e in errors:
            print("  -", e)
        return 1
    print("OK")
    for n in notes:
        print("  " + n)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
