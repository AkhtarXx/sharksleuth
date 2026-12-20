#!/usr/bin/env python3
"""Reproducible synthetic benchmark for SharkSleuth.

Generates deterministic enterprise-like captures with scripts/generate_large_pcap.py
and records wall time, effective packets/s, case size, and ledger size.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--packets", type=int, nargs="+", default=[20000, 320000])
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--chunk-size", type=int, default=100000)
    ap.add_argument("--out", default="docs/BENCHMARKS.json")
    args = ap.parse_args()
    rows = []
    with tempfile.TemporaryDirectory(prefix="sharksleuth-bench-") as td:
        tmp = Path(td)
        for n in args.packets:
            cap = tmp / f"bench_{n}.pcap"
            manifest = tmp / f"bench_{n}.manifest.json"
            g = subprocess.run([sys.executable, str(ROOT / "scripts" / "generate_large_pcap.py"), "--out", str(cap),
                                "--packets", str(n), "--seed", "42", "--manifest", str(manifest)],
                               cwd=str(ROOT), capture_output=True, text=True, timeout=600)
            if g.returncode != 0:
                print(g.stderr[:500], file=sys.stderr)
                return 1
            cdir = tmp / f"case_{n}"
            t0 = time.monotonic()
            p = subprocess.run([sys.executable, "-m", "sharksleuth", "analyze", str(cap), "--case-dir", str(cdir),
                                "--workers", str(args.workers), "--chunk-size", str(args.chunk_size), "--json"],
                               cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3600)
            wall = time.monotonic() - t0
            if p.returncode != 0:
                print(f"analyze failed for {n}: {p.stderr[:500]}", file=sys.stderr)
                return 1
            data = json.loads(p.stdout)["report"]
            ledger = cdir / "queries.jsonl"
            case_bytes = sum(f.stat().st_size for f in cdir.rglob("*") if f.is_file())
            row = {
                "packets": n, "size_bytes": cap.stat().st_size, "wall_s": round(wall, 2),
                "packets_per_s": round(n / wall, 1), "findings": len(data.get("findings", [])),
                "verified": sum(1 for f in data.get("findings", []) if f.get("verified")),
                "coverage": {k: sum(1 for c in data.get("coverage", []) if c.get("status") == k)
                             for k in ("complete", "partial", "not_applicable", "not_run", "failed")},
                "ledger_bytes": ledger.stat().st_size if ledger.exists() else 0,
                "case_bytes": case_bytes, "workers": args.workers, "chunk_size": args.chunk_size,
            }
            rows.append(row)
            print(json.dumps(row))
    out = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": platform.platform(), "python": platform.python_version(),
        "cpu_count": os.cpu_count(), "tshark": os.environ.get("SHARKSLEUTH_TSHARK", "tshark on PATH"),
        "note": "Synthetic enterprise-like capture; not a real 5 GB trace. Times vary with disk/CPU/load.",
        "results": rows,
    }
    target = Path(args.out)
    if not target.is_absolute():
        target = ROOT / target
    target.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
