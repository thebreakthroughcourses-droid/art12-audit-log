#!/usr/bin/env python3
"""Independent verifier for an art12 evidence bundle.  Standard library only.

    python -I verify_bundle.py bundle.json [--pubkey HEX] [--auditor-pubkey HEX]

It imports nothing from dutch_case or art12log. The Ed25519 check is a pure-Python RFC 8032
verifier (the standard library has none); it only verifies public data, so there are no
secrets to leak, but it is slow (milliseconds per signature) and not constant-time.

WHAT "OK" MEANS. For this case id and salt: every entry shown is about this case (hashed id),
is bit-for-bit what the entry hash commits to, is included in the tree whose root is signed
by the log key, and that root is tied to the log's own hash-chain checkpoint. Erased content
is shown as erased with the signed erasure event.
WHAT IT DOES NOT MEAN.
 * The bundle is complete: the agency can leave out entries of this case. Inclusion proofs
   cannot show absence. (A tree sorted by hashed id would be needed for that.)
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
    if not isinstance(index, int) or not 0 <= index < tree_size:
        return False
    fn, sn, r = index, tree_size - 1, _leaf(entry_hash_hex)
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


def _cp_message(cp):
    return CHECKPOINT_DOMAIN + canon({k: cp[k] for k in (
        "system_id", "tree_size", "root", "chain_head", "ts")}).encode("utf-8")


def _countersign_message(cp):
    return COUNTERSIGN_DOMAIN + canon({k: cp[k] for k in (
        "system_id", "tree_size", "root", "chain_head")}).encode("utf-8")


def verify(bundle, pubkey=None, auditor_pubkey=None):
    """(errors, notes). errors empty means OK."""
    errors, notes = [], []
    try:
        _verify(bundle, pubkey, auditor_pubkey, errors, notes)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
        errors.append(f"bundle is malformed: {type(exc).__name__}: {exc}")
    return errors, notes


def _verify(bundle, pubkey, auditor_pubkey, errors, notes):
    if bundle.get("format") != "art12-evidence/1":
        errors.append("unknown bundle format")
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
    if not items:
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
            if wcp["root"] != cp["root"] or not sig_ok(key, _cp_message(wcp), wcp["sig"]):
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
    notes.append(f"entries shown: {len(items)}; tree size {cp['tree_size']}; content "
                 f"included {content_report['included']}, erased {content_report['erased']}")
    notes.append("NOT shown by this check: that no entry of this case was left out")


def main(argv):
    args, flags = [], {}
    it = iter(argv)
    for a in it:
        if a in ("--pubkey", "--auditor-pubkey"):
            flags[a] = next(it, None)
        else:
            args.append(a)
    if len(args) != 1 or None in flags.values():
        print("usage: verify_bundle.py bundle.json [--pubkey HEX] [--auditor-pubkey HEX]")
        return 2
    with open(args[0], encoding="utf-8") as f:
        bundle = json.load(f)
    errors, notes = verify(bundle, flags.get("--pubkey"), flags.get("--auditor-pubkey"))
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
