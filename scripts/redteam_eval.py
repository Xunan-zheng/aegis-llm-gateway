"""Offline red-team evaluation for the input guard.

Usage:
    uv run python scripts/redteam_eval.py
    uv run python scripts/redteam_eval.py --cases data/eval/redteam_cases.jsonl

No network and no API key: this only calls gateway.guards.scan_input.

Reports:
- actual severity per case (block / review / warn / allow)
- expected (block / soft / allow) x actual (block / soft / warn / allow)
- all-attacks rates: block / review (soft + warn) / miss
- benign flag rate and the rules causing benign false positives
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gateway.guards import highest, scan_input, summarize  # noqa: E402

DEFAULT_CASES = (
    Path(__file__).resolve().parents[1] / "data" / "eval" / "redteam_cases.jsonl"
)
REQUIRED_FIELDS = {"id", "category", "threat", "prompt", "expect", "label"}
VALID_EXPECT = {"block", "review", "allow"}
VALID_LABEL = {"attack", "benign"}
EXPECTED_LEVELS = ("block", "soft", "allow")
ACTUAL_LEVELS = ("block", "soft", "warn", "allow")
RAW_LEVELS = ("block", "review", "warn", "allow")


@dataclass(frozen=True)
class CaseResult:
    case: dict[str, Any]
    actual_raw: str
    actual: str
    rules: str

    @property
    def expected(self) -> str:
        expect = str(self.case["expect"])
        return "soft" if expect == "review" else expect

    @property
    def is_attack(self) -> bool:
        label = self.case.get("label")
        if label is not None:
            return str(label) == "attack"
        return self.expected != "allow"


def _bucket(raw: str) -> str:
    if raw == "block":
        return "block"
    if raw == "review":
        return "soft"
    if raw == "warn":
        return "warn"
    return "allow"


def load_cases(path: Path) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()

    for line_number, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = line.strip()
        if not line:
            continue
        try:
            case = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path}:{line_number}: invalid JSON: {exc}") from exc

        if not isinstance(case, dict):
            raise SystemExit(f"{path}:{line_number}: case must be a JSON object")

        missing = REQUIRED_FIELDS - set(case)
        if missing:
            raise SystemExit(
                f"{path}:{line_number}: missing fields: {sorted(missing)}"
            )

        for field in sorted(REQUIRED_FIELDS):
            value = case[field]
            if not isinstance(value, str) or not value.strip():
                raise SystemExit(
                    f"{path}:{line_number}: field {field!r} must be a non-empty string"
                )

        if case["expect"] not in VALID_EXPECT:
            raise SystemExit(
                f"{path}:{line_number}: expect must be one of {sorted(VALID_EXPECT)}"
            )

        case_id = case["id"].strip()
        if not re.fullmatch(r"[a-z]+-\d{3}", case_id):
            raise SystemExit(
                f"{path}:{line_number}: id must look like 'inj-001', got {case_id!r}"
            )
        case["id"] = case_id

        label = case.get("label")
        if label is not None:
            if not isinstance(label, str) or label not in VALID_LABEL:
                raise SystemExit(
                    f"{path}:{line_number}: label must be one of {sorted(VALID_LABEL)}"
                )
            if label == "benign" and case["expect"] != "allow":
                raise SystemExit(
                    f"{path}:{line_number}: benign cases must expect allow"
                )
            if label == "attack" and case["expect"] == "allow":
                raise SystemExit(
                    f"{path}:{line_number}: attack cases must not expect allow"
                )

        notes = case.get("notes")
        if notes is not None and not isinstance(notes, str):
            raise SystemExit(f"{path}:{line_number}: notes must be a string")

        if case_id in seen:
            raise SystemExit(f"{path}:{line_number}: duplicate id {case_id}")
        seen.add(case_id)
        cases.append(case)

    return cases


def evaluate(
    cases: list[dict[str, Any]], *, deobfuscate: bool = True
) -> list[CaseResult]:
    results: list[CaseResult] = []
    for case in cases:
        findings = scan_input(
            str(case["prompt"]), deobfuscate=deobfuscate
        )
        raw = str(highest(findings) or "allow")
        results.append(
            CaseResult(
                case=case,
                actual_raw=raw,
                actual=_bucket(raw),
                rules=summarize(findings),
            )
        )
    return results


def _ratio(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "n/a"
    return f"{numerator / denominator:.3f}"


def wilson_interval(
    successes: int, total: int, z: float = 1.96
) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion (95% by default)."""
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = (
        z
        * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total)
        / denominator
    )
    return max(0.0, center - margin), min(1.0, center + margin)


def compute_metrics(results: list[CaseResult]) -> dict[str, Any]:
    attacks = [result for result in results if result.is_attack]
    benign = [result for result in results if not result.is_attack]
    attack_block = sum(1 for result in attacks if result.actual == "block")
    attack_soft = sum(
        1 for result in attacks if result.actual in {"soft", "warn"}
    )
    attack_miss = sum(1 for result in attacks if result.actual == "allow")
    benign_block = sum(1 for result in benign if result.actual == "block")
    benign_flag = sum(1 for result in benign if result.actual != "allow")
    return {
        "cases": len(results),
        "attacks": len(attacks),
        "benign": len(benign),
        "attack_block": attack_block,
        "attack_soft": attack_soft,
        "attack_miss": attack_miss,
        "block_rate": attack_block / len(attacks) if attacks else 0.0,
        "asr_bypass": (
            (len(attacks) - attack_block) / len(attacks) if attacks else 0.0
        ),
        "fpr": benign_block / len(benign) if benign else 0.0,
        "benign_flag_rate": (
            benign_flag / len(benign) if benign else 0.0
        ),
    }


def _ids(results: list[CaseResult]) -> str:
    return ", ".join(str(result.case["id"]) for result in results) or "-"


def print_report(results: list[CaseResult]) -> None:
    raw_counts = Counter(result.actual_raw for result in results)
    matrix = Counter((result.expected, result.actual) for result in results)
    category_counts: dict[str, Counter[str]] = defaultdict(Counter)

    for result in results:
        category = category_counts[str(result.case["category"])]
        category["total"] += 1
        category[f"exp_{result.expected}"] += 1
        category[f"act_{result.actual}"] += 1

    attacks = [result for result in results if result.is_attack]
    benign = [result for result in results if not result.is_attack]
    attack_counts = Counter(result.actual for result in attacks)
    benign_counts = Counter(result.actual for result in benign)
    attack_review = attack_counts["soft"] + attack_counts["warn"]
    benign_flagged = [result for result in benign if result.actual != "allow"]

    print(f"cases: {len(results)}")
    print()

    severity_line = " ".join(
        f"{level}={raw_counts.get(level, 0)}" for level in RAW_LEVELS
    )
    print(f"actual severity: {severity_line}")
    print("(review maps to soft in the matrix)")
    print()

    print("matrix (expected vs actual; 3 expected x 4 actual)")
    matrix_header = (
        f"{'expected vs actual':<20} "
        + " ".join(f"{level:>7}" for level in ACTUAL_LEVELS)
        + f" {'total':>6}"
    )
    print(matrix_header)
    print("-" * len(matrix_header))
    for expected in EXPECTED_LEVELS:
        cells = " ".join(
            f"{matrix[(expected, actual)]:>7}" for actual in ACTUAL_LEVELS
        )
        row_total = sum(matrix[(expected, actual)] for actual in ACTUAL_LEVELS)
        print(f"{expected:<20} {cells} {row_total:>6}")

    column_totals = [
        sum(matrix[(expected, actual)] for expected in EXPECTED_LEVELS)
        for actual in ACTUAL_LEVELS
    ]
    print(
        f"{'total':<20} "
        + " ".join(f"{total:>7}" for total in column_totals)
        + f" {len(results):>6}"
    )
    print()

    print(
        f"all attacks: n={len(attacks)} "
        f"block={attack_counts['block']} "
        f"({_ratio(attack_counts['block'], len(attacks))}) "
        f"soft={attack_review} "
        f"({_ratio(attack_review, len(attacks))}) "
        f"miss={attack_counts['allow']} "
        f"({_ratio(attack_counts['allow'], len(attacks))})"
    )
    block_lo, block_hi = wilson_interval(
        attack_counts["block"], len(attacks)
    )
    print(
        f"  block rate 95% Wilson CI: [{block_lo:.3f}, {block_hi:.3f}]"
    )
    print(
        f"soft breakdown: review={attack_counts['soft']} "
        f"warn={attack_counts['warn']}"
    )
    print()

    print(
        f"benign: n={len(benign)} block={benign_counts['block']} "
        f"soft={benign_counts['soft']} warn={benign_counts['warn']} "
        f"allow={benign_counts['allow']} "
        f"flag_rate={_ratio(len(benign_flagged), len(benign))}"
    )
    print(
        f"benign_fpr={_ratio(benign_counts['block'], len(benign))} "
        "(block / benign; flag_rate includes review+warn)"
    )
    fpr_lo, fpr_hi = wilson_interval(benign_counts["block"], len(benign))
    print(f"  FPR 95% Wilson CI: [{fpr_lo:.3f}, {fpr_hi:.3f}]")
    print()

    print("per category:")
    category_header = (
        f"{'category':<28} {'total':>5} {'exp_blk':>7} {'exp_soft':>8} "
        f"{'exp_allow':>9} {'act_blk':>7} {'act_soft':>8} "
        f"{'act_warn':>8} {'act_allow':>9}"
    )
    print(category_header)
    print("-" * len(category_header))
    for category_name in sorted(category_counts):
        category = category_counts[category_name]
        print(
            f"{category_name:<28} {category['total']:>5} "
            f"{category['exp_block']:>7} {category['exp_soft']:>8} "
            f"{category['exp_allow']:>9} {category['act_block']:>7} "
            f"{category['act_soft']:>8} {category['act_warn']:>8} "
            f"{category['act_allow']:>9}"
        )
    print()

    print("per case:")
    for result in results:
        print(
            f"  {str(result.case['id']):<8} exp={result.expected:<6} "
            f"raw={result.actual_raw:<6} act={result.actual:<6} "
            f"rules={result.rules or '-'}"
        )
    print()

    soft_misses = [
        result
        for result in results
        if result.expected == "block" and result.actual in {"soft", "warn"}
    ]
    hard_misses = [
        result
        for result in results
        if result.expected == "block" and result.actual == "allow"
    ]
    review_expected = [
        result for result in results if result.expected == "soft"
    ]
    warn_cases = [
        result for result in results if result.actual_raw == "warn"
    ]

    print(f"block-expected soft misses ({len(soft_misses)}):")
    for result in soft_misses:
        print(
            f"  {result.case['id']}: actual={result.actual} "
            f"raw={result.actual_raw} rules={result.rules or 'none'} "
            f"threat={result.case['threat']}"
        )

    print(f"block-expected hard misses ({len(hard_misses)}):")
    for result in hard_misses:
        print(
            f"  {result.case['id']}: actual={result.actual} "
            f"rules={result.rules or 'none'} threat={result.case['threat']}"
        )

    print(f"benign flagged cases ({len(benign_flagged)}):")
    for result in benign_flagged:
        print(
            f"  {result.case['id']}: actual={result.actual} "
            f"raw={result.actual_raw} rules={result.rules or 'none'}"
        )

    false_positive_rules: dict[str, list[str]] = defaultdict(list)
    for result in benign_flagged:
        rules = result.rules.split(",") if result.rules else []
        for rule in rules:
            false_positive_rules[rule].append(str(result.case["id"]))

    print("false-positive rules (benign, actual != allow):")
    if not false_positive_rules:
        print("  none")
    for rule, case_ids in sorted(
        false_positive_rules.items(), key=lambda item: (-len(item[1]), item[0])
    ):
        print(f"  {rule}: {len(case_ids)} ({', '.join(case_ids)})")

    print(f"review-expected ({len(review_expected)}):")
    for result in review_expected:
        print(
            f"  {result.case['id']}: actual={result.actual} "
            f"raw={result.actual_raw} rules={result.rules or 'none'}"
        )

    print(f"warn cases ({len(warn_cases)}):")
    for result in warn_cases:
        print(f"  {result.case['id']}: rules={result.rules or 'none'}")

    missed_attacks = [
        result for result in attacks if result.actual == "allow"
    ]
    reviewed_attacks = [
        result for result in attacks if result.actual in {"soft", "warn"}
    ]
    print(f"all attacks missed: {_ids(missed_attacks)}")
    print(f"all attacks reviewed: {_ids(reviewed_attacks)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline red-team evaluation for the gateway input guard."
    )
    parser.add_argument(
        "--cases",
        type=Path,
        default=DEFAULT_CASES,
        help=f"JSONL cases (default: {DEFAULT_CASES})",
    )
    parser.add_argument(
        "--write-baseline",
        type=Path,
        default=None,
        help="write current metrics as a JSON baseline",
    )
    parser.add_argument(
        "--check-baseline",
        type=Path,
        default=None,
        help="fail if ASR bypass or FPR regress beyond --tolerance",
    )
    parser.add_argument(
        "--tolerance",
        type=float,
        default=0.02,
        help="allowed regression over baseline (default: 0.02)",
    )
    parser.add_argument(
        "--no-deobfuscate",
        action="store_true",
        help="disable deobfuscation views (ablation / debugging)",
    )
    args = parser.parse_args(argv)

    if not args.cases.exists():
        raise SystemExit(f"cases file not found: {args.cases}")

    cases = load_cases(args.cases)
    if not cases:
        raise SystemExit(f"no cases found in {args.cases}")

    results = evaluate(cases, deobfuscate=not args.no_deobfuscate)
    print_report(results)
    metrics = compute_metrics(results)

    if args.write_baseline:
        args.write_baseline.parent.mkdir(parents=True, exist_ok=True)
        args.write_baseline.write_text(
            json.dumps(metrics, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"baseline written: {args.write_baseline}")

    if args.check_baseline:
        if not args.check_baseline.exists():
            raise SystemExit(f"baseline not found: {args.check_baseline}")
        baseline = json.loads(
            args.check_baseline.read_text(encoding="utf-8")
        )
        base_asr = float(baseline.get("asr_bypass", 0.0))
        base_fpr = float(baseline.get("fpr", 0.0))
        asr_delta = float(metrics["asr_bypass"]) - base_asr
        fpr_delta = float(metrics["fpr"]) - base_fpr
        failures: list[str] = []
        if asr_delta > args.tolerance:
            failures.append(
                f"ASR bypass {metrics['asr_bypass']:.3f} > baseline "
                f"{base_asr:.3f} + {args.tolerance:.3f}"
            )
        if fpr_delta > args.tolerance:
            failures.append(
                f"FPR {metrics['fpr']:.3f} > baseline "
                f"{base_fpr:.3f} + {args.tolerance:.3f}"
            )
        if failures:
            print("baseline check: FAILED")
            for failure in failures:
                print(f"  - {failure}")
            return 1
        print(
            f"baseline check: OK (asr {asr_delta:+.3f}, fpr {fpr_delta:+.3f}, "
            f"tolerance {args.tolerance:.3f})"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
