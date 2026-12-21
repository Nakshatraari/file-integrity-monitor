#!/usr/bin/env python3
"""Local benchmark for the File Integrity Monitor.

Generates a temporary tree of random files, then times:
  1. sequential hashing        (workers=1, no cache)
  2. parallel hashing          (workers=N, no cache)
  3. incremental verify        (cache warm: size+mtime unchanged)

Numbers are from YOUR machine, for relative comparison only — disk
speed, CPU count, and OS page cache dominate. The temp tree is deleted
afterwards. Nothing here is a claim about production performance.

Usage:
    python3 benchmarks/benchmark.py [--files 200] [--size-kb 256] [--workers 4]
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import fim


def time_scan(label: str, **kwargs) -> tuple[float, fim.ScanResult]:
    start = time.perf_counter()
    result = fim.scan_detailed(**kwargs)
    elapsed = time.perf_counter() - start
    print(f"{label:<38s} {elapsed:7.3f}s   "
          f"({result.hashed} hashed, {result.cache_hits} cache hits)")
    return elapsed, result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=200)
    parser.add_argument("--size-kb", type=int, default=256)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    total_mb = args.files * args.size_kb / 1024
    print(f"Generating {args.files} files x {args.size_kb} KiB "
          f"({total_mb:.1f} MiB) in a temp directory...")
    with tempfile.TemporaryDirectory(prefix="fim-bench-") as tmp:
        for i in range(args.files):
            sub = os.path.join(tmp, f"dir{i % 10}")
            os.makedirs(sub, exist_ok=True)
            with open(os.path.join(sub, f"file{i:04d}.bin"), "wb") as fh:
                fh.write(os.urandom(args.size_kb * 1024))

        print(f"CPU count: {os.cpu_count()}   Python: {sys.version.split()[0]}")
        seq_time, first = time_scan("sequential (workers=1)",
                                    directory=tmp, workers=1)
        par_time, _ = time_scan(f"parallel   (workers={args.workers})",
                                directory=tmp, workers=args.workers)
        cache = {
            rel: {"size": e["size"], "mtime_ns": e["mtime_ns"], "sha256": e["sha256"]}
            for rel, e in first.entries.items()
        }
        cache_time, _ = time_scan("incremental (warm cache)",
                                  directory=tmp, workers=1, cache=cache)

        print()
        if par_time > 0:
            print(f"Parallel speedup vs sequential: {seq_time / par_time:.2f}x "
                  f"(local machine only; small files / fast disks limit gains)")
        if cache_time > 0:
            print(f"Warm-cache speedup vs sequential: {seq_time / cache_time:.2f}x "
                  f"(skips re-reading unchanged files; see README trade-off)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
