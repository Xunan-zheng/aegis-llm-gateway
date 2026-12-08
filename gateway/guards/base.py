"""Shared finding types for input and output guards."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Severity = Literal["warn", "review", "block"]

_SEVERITY_ORDER: dict[Severity, int] = {"warn": 0, "review": 1, "block": 2}


@dataclass(frozen=True)
class Finding:
    rule: str
    category: str
    severity: Severity
    message: str
    start: int = -1
    end: int = -1

    @property
    def span(self) -> tuple[int, int] | None:
        if self.start >= 0 and self.end > self.start:
            return self.start, self.end
        return None

    def as_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule,
            "category": self.category,
            "severity": self.severity,
            "message": self.message,
        }


def highest(findings: list[Finding]) -> Severity | None:
    if not findings:
        return None
    return max(findings, key=lambda item: _SEVERITY_ORDER[item.severity]).severity


def has_block(findings: list[Finding]) -> bool:
    return any(item.severity == "block" for item in findings)


def summarize(findings: list[Finding]) -> str:
    """Stable, deduplicated flag string for headers and audit rows."""
    return ",".join(sorted({item.rule for item in findings}))
