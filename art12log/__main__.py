"""Command line:
  python -m art12log verify <log_dir>     <public_key.pem> <witness_anchors.jsonl>
  python -m art12log report <bundle.json> <public_key.pem> <witness_anchors.jsonl>
Get the public key and anchors from outside the log owner's storage."""
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_public_key

from .access import verify_bundle
from .core import FileWitness, verify
from .report import build_report


def main(argv) -> int:
    if len(argv) != 4 or argv[0] not in ("verify", "report"):
        print(__doc__, file=sys.stderr)
        return 2
    command, target, key_path, anchor_path = argv
    key = load_pem_public_key(Path(key_path).read_bytes())
    anchors = FileWitness(anchor_path).anchors()
    if command == "verify":
        result = verify(target, key, anchors)
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    bundle = json.loads(Path(target).read_text(encoding="utf-8"))
    print(build_report(bundle, key, anchors), end="")
    return 0 if verify_bundle(bundle, key, anchors)["ok"] else 1


sys.exit(main(sys.argv[1:]))
