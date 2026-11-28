"""Measures this implementation only: several runs, median and range, with and without
fsync. For the other library see comparison/bench_systima.mjs."""
import platform
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from art12log import AuditLog, FileWitness, generate_key, verify

N, RUNS = 10_000, 7


def once(fsync):
    tmp = Path(tempfile.mkdtemp())
    key, witness = generate_key(), FileWitness(tmp / "witness.jsonl")
    log = AuditLog(tmp / "store", "bench", key, witness, checkpoint_every=500, fsync=fsync)
    t = time.perf_counter()
    for i in range(N):
        log.record(f"B{i}", "inference", model_id="m", params={"t": 0.7}, latency_ms=5,
                   content={"applicant": f"p{i}", "score": 0.5})
    write_s = time.perf_counter() - t
    t = time.perf_counter()
    result = verify(tmp / "store", key.public_key(), witness.anchors())
    verify_s = time.perf_counter() - t
    assert result["ok"], result["errors"][:3]
    size = sum(f.stat().st_size for f in (tmp / "store").rglob("*") if f.is_file())
    shutil.rmtree(tmp)
    return N / write_s, verify_s, size / N


print(f"Python {platform.python_version()} on {platform.system()} {platform.machine()}")
print(f"{N} entries, {RUNS} runs each; median (min to max)")
for fsync in (True, False):
    rates, verifies, sizes = zip(*(once(fsync) for _ in range(RUNS)))
    print(f"fsync {'ON ' if fsync else 'OFF'}  write {statistics.median(rates):,.0f} entries/s "
          f"({min(rates):,.0f} to {max(rates):,.0f})  verify {statistics.median(verifies):.2f}s "
          f"({min(verifies):.2f} to {max(verifies):.2f})  {statistics.median(sizes):.0f} bytes/entry")
