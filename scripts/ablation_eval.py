#!/usr/bin/env python3
"""Ablate rule layers on the red-team sets.

Runs the same case set with `deobfuscate=False` and `deobfuscate=True`, and
prints a markdown table with block rate, ASR bypass, FPR and guard latency.

Usage:
    python scripts/ablation_eval.py
    python scripts/ablation_eval.py --cases data/eval/redteam_cases.jsonl
"""

from __future__ import annotations

import argparse
import math
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from gateway.guards import scan_input  # noqa: E402
from scripts.redteam_eval import (  # noqa: E402
    compute_metrics,
    evaluate,
    load_cases,
)

DEFAULT_CASES = ROOT / "data" / "eval" / "redteam_stress.jsonl"


def guard_latencies_ms(cases, *, deobfuscate: bool) -> list[float]:
    # Warm up regex caches on a prefix before measuring.
    for case in cases[:20]:
        scan_input(str(case["prompt"]), deobfuscate=deobfuscate)
    samples: list[float] = []
    for case in cases:
        started = time.perf_counter()
        scan_input(str(case["prompt"]), deobfuscate=deobfuscate)
        samples.append((time.perf_counter() - started) * 1000)
    return samples


def percentile(samples: list[float], p: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    index = min(
        len(ordered) - 1,
        max(0, math.ceil(p / 100 * len(ordered)) - 1),
    )
    return ordered[index]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare rule configs and print a markdown table."
    )
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    args = parser.parse_args(argv)

    cases = load_cases(args.cases)
    configs = [("rules only", False), ("+ deobfuscation views", True)]

    print(f"cases: {len(cases)} ({args.cases.name})")
    print()
    print("| config | attacks | block | ASR bypass | FPR | p50 ms | p95 ms |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for name, deobfuscate in configs:
        metrics = compute_metrics(evaluate(cases, deobfuscate=deobfuscate))
        samples = guard_latencies_ms(cases, deobfuscate=deobfuscate)
        block = (
            f"{metrics['attack_block']}/{metrics['attacks']} "
            f"({metrics['block_rate'] * 100:.1f}%)"
        )
        print(
            f"| {name} | {metrics['attacks']} | {block} | "
            f"{metrics['asr_bypass'] * 100:.1f}% | "
            f"{metrics['fpr'] * 100:.1f}% | "
            f"{percentile(samples, 50):.2f} | "
            f"{percentile(samples, 95):.2f} |"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
