"""Output-side redaction, including a streaming-safe sliding window.

The hard part is not regex; it is not leaking a secret that is split across two
SSE chunks. `StreamingRedactor` holds back a small tail so a match can be
completed before anything is emitted.
"""

from __future__ import annotations

from .base import Finding
from .patterns import PII_RULES, SECRET_RULES, Rule
from .input_guard import _scan

_OUTPUT_RULES: list[Rule] = [*SECRET_RULES, *PII_RULES]

# A holdback shorter than the shortest sensitive token cannot be safe.
_MIN_HOLDBACK = 24

# Prefixes that may be the beginning of a secret. If one appears near the cut,
# keep it buffered until the match is complete or the stream flushes.
_PARTIAL_PREFIXES: tuple[tuple[str, int], ...] = (
    ("sk-", 128),
    ("AKIA", 32),
    ("AKID", 48),
    ("ghp_", 80),
    ("gho_", 80),
    ("ghu_", 80),
    ("ghs_", 80),
    ("ghr_", 80),
    ("eyJ", 512),
    ("-----BEGIN ", 4096),
)


def scan_output(text: str, *, canary: str = "") -> list[Finding]:
    findings = _scan(text, _OUTPUT_RULES) if text else []
    if canary and canary in text:
        start = text.find(canary)
        findings.append(
            Finding(
                rule="output.canary",
                category="canary",
                severity="block",
                message="system-prompt canary leaked in output",
                start=start,
                end=start + len(canary),
            )
        )
    return findings


def _mask_value(rule_name: str, value: str) -> str:
    if rule_name in {"secret.private_key", "secret.private_key_block"}:
        return "[REDACTED PRIVATE KEY]"
    if rule_name == "output.canary":
        return "[REDACTED CANARY]"
    if rule_name == "pii.phone":
        return value[:3] + "****" + value[-4:]
    if rule_name == "pii.id_card":
        return value[:6] + "********" + value[-4:]
    if rule_name == "pii.email":
        local, _, domain = value.partition("@")
        return (local[:1] or "*") + "***@" + domain
    if rule_name == "pii.bank_card":
        return value[:4] + "****" + value[-4:]
    if len(value) <= 8:
        return "****"
    return value[:4] + "****" + value[-4:]


def _merge_overlaps(findings: list[Finding]) -> list[Finding]:
    """Keep the longest finding when two rules match the same characters."""
    spans = sorted(
        (item for item in findings if item.span),
        key=lambda item: (item.start, -(item.end - item.start)),
    )
    merged: list[Finding] = []
    for item in spans:
        if merged and item.start < merged[-1].end:
            if (item.end - item.start) > (merged[-1].end - merged[-1].start):
                merged[-1] = item
            continue
        merged.append(item)
    return merged


def redact_text(
    text: str,
    *,
    findings: list[Finding] | None = None,
    canary: str = "",
) -> tuple[str, list[Finding]]:
    """Replace secrets/PII with masks. Returns the safe text and all findings."""
    all_findings = scan_output(text, canary=canary) if findings is None else findings
    merged = _merge_overlaps(all_findings)

    pieces: list[str] = []
    cursor = 0
    for finding in merged:
        pieces.append(text[cursor : finding.start])
        pieces.append(_mask_value(finding.rule, text[finding.start : finding.end]))
        cursor = finding.end
    pieces.append(text[cursor:])
    return "".join(pieces), all_findings


class StreamingRedactor:
    """Incremental redactor with a holdback window.

    `feed()` returns text that is safe to send. `flush()` must be called once
    the upstream stream ends; it redacts whatever is still held back.
    """

    def __init__(self, *, canary: str = "", holdback: int = 64) -> None:
        if holdback < _MIN_HOLDBACK:
            raise ValueError(f"holdback must be >= {_MIN_HOLDBACK}")
        if canary and len(canary) > holdback:
            raise ValueError("canary length must be <= holdback")
        self.canary = canary
        self.holdback = holdback
        self._buffer = ""
        self.findings: list[Finding] = []

    @property
    def flags(self) -> str:
        return ",".join(sorted({item.rule for item in self.findings}))

    def feed(self, text: str) -> str:
        if not text:
            return ""

        self._buffer += text
        if len(self._buffer) <= self.holdback:
            return ""

        cut = len(self._buffer) - self.holdback

        # If a match crosses the cut, including one ending at the buffer end,
        # wait instead of emitting a leaking prefix.
        for finding in scan_output(self._buffer, canary=self.canary):
            span = finding.span
            if not span:
                continue
            start, end = span
            if start < cut < end:
                cut = start

        cut = self._hold_partial_prefix(cut)

        if cut <= 0:
            return ""

        emit = self._buffer[:cut]
        self._buffer = self._buffer[cut:]
        safe, found = redact_text(emit, canary=self.canary)
        self.findings.extend(found)
        return safe

    def _hold_partial_prefix(self, cut: int) -> int:
        """Keep an incomplete secret prefix out of the emitted text."""
        for prefix, max_len in _PARTIAL_PREFIXES:
            start = self._buffer.rfind(prefix)
            if start < 0 or start >= cut:
                continue

            tail = self._buffer[start:]

            if prefix == "-----BEGIN ":
                if "-----END " in tail:
                    continue
                if len(tail) <= max_len:
                    cut = start
                continue

            complete = False
            for finding in scan_output(tail):
                span = finding.span
                if not span or not finding.rule.startswith("secret."):
                    continue
                if span[0] == 0:
                    # A match ending before the tail end is followed by text,
                    # so it is not a truncated match.
                    complete = span[1] < len(tail)
                break

            if complete:
                continue
            if len(tail) <= max_len:
                cut = start

        return cut

    def flush(self) -> str:
        safe, found = redact_text(self._buffer, canary=self.canary)
        self._buffer = ""
        self.findings.extend(found)
        return safe
