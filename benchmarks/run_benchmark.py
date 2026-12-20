#!/usr/bin/env python3
"""Run MCPwn three-tier benchmark and write machine-readable results.

Usage:
  python benchmarks/run_benchmark.py
  python benchmarks/run_benchmark.py --out benchmarks/results/latest.json
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def git_sha() -> str:
    try:
        out = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True)
        return out.strip()
    except Exception:
        return "unknown"


def main() -> int:
    ap = argparse.ArgumentParser(description="MCPwn three-tier benchmark")
    ap.add_argument("--out", default=str(ROOT / "benchmarks" / "results" / "latest.json"))
    ap.add_argument("--keep-reports", action="store_true", help="Keep HTML reports next to JSON")
    args = ap.parse_args()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    report_dir = out_path.parent

    started = time.time()
    cmp_json = report_dir / "lab_compare.json"
    cmp_html = report_dir / "lab_compare.html"
    cmd = [
        sys.executable,
        "-m",
        "mcpwn.cli",
        "lab-compare",
        "--output",
        str(cmp_html),
        "--export-json",
        str(cmp_json),
    ]
    print("Running:", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=ROOT)
    if proc.returncode != 0:
        print("lab-compare failed", file=sys.stderr)
        return proc.returncode
    duration = time.time() - started

    data = json.loads(cmp_json.read_text(encoding="utf-8"))
    by_tier: dict[str, dict[str, int]] = {}
    enum_fp = 0
    for f in data.get("findings", []):
        fid = str(f.get("id", ""))
        if ":" not in fid:
            continue
        tier = fid.split(":", 1)[0].lower()
        st = f.get("status", "")
        bucket = by_tier.setdefault(
            tier, {"confirmed": 0, "blocked": 0, "attempted": 0, "enumerated": 0, "potential": 0, "total": 0}
        )
        bucket["total"] += 1
        key = {
            "CONFIRMED": "confirmed",
            "BLOCKED": "blocked",
            "ATTEMPTED": "attempted",
            "ENUMERATED": "enumerated",
            "POTENTIAL": "potential",
        }.get(st)
        if key:
            bucket[key] += 1
        if st == "CONFIRMED" and str(f.get("category")) == "tool_enumeration":
            enum_fp += 1

    vuln_c = by_tier.get("vulnerable", {}).get("confirmed", 0)
    partial_c = by_tier.get("partial", {}).get("confirmed", 0)
    hard_c = by_tier.get("hardened", {}).get("confirmed", 0)
    control_drop_partial = round((vuln_c - partial_c) / vuln_c * 100, 1) if vuln_c else None
    control_drop_hard = round((vuln_c - hard_c) / vuln_c * 100, 1) if vuln_c else None

    result = {
        "schema": "mcpwn-benchmark-1",
        "generated_at": datetime.now(UTC).isoformat(),
        "git_sha": git_sha(),
        "python": sys.version.split()[0],
        "duration_s": round(duration, 2),
        "methodology": "docs/BENCHMARK_METHODOLOGY.md",
        "tiers": by_tier,
        "control_effectiveness_pct": {
            "partial_vs_vulnerable_confirmed_drop": control_drop_partial,
            "hardened_vs_vulnerable_confirmed_drop": control_drop_hard,
        },
        "validation": {
            "enum_findings_marked_confirmed": enum_fp,
            "enum_fp_check_pass": enum_fp == 0,
        },
        "notes": data.get("notes", []),
    }
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    print(f"Wrote {out_path}")
    if not args.keep_reports:
        pass  # reports already in results dir
    return 0 if enum_fp == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
