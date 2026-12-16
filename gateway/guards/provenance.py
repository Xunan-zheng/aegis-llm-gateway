"""Provenance-aware scanning.

A prompt is not one string. It is a sequence of segments with different trust
levels: system/developer instructions, user text, assistant history, tool
results and retrieved documents. Judging all of them with the same injection
rules is wrong: a system prompt that mentions "ignore previous instructions"
as a safety example would block every request.

`Segment` keeps the text, its trust level and where it came from;
`scan_segments` applies the per-trust policy. Only untrusted segments can
hard-block a request.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any, Iterable, Sequence

from .base import Finding
from .input_guard import scan_input


class Trust(str, Enum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"
    RETRIEVAL = "retrieval"


@dataclass(frozen=True)
class Segment:
    text: str
    trust: Trust
    origin: str
    sha256: str
    # False for non-text content parts (image_url, input_audio, file).
    scannable: bool = True
    # Position in the original message list, used to rewrite quarantined text.
    message_index: int = -1
    part_index: int = -1


@dataclass(frozen=True)
class SourcedFinding:
    finding: Finding
    trust: Trust
    origin: str
    message_index: int = -1
    part_index: int = -1


_ROLE_TO_TRUST: dict[str, Trust] = {
    "system": Trust.SYSTEM,
    "developer": Trust.SYSTEM,
    "user": Trust.USER,
    "assistant": Trust.ASSISTANT,
    "tool": Trust.TOOL,
    "function": Trust.TOOL,
}

# A client may mark a user message as carrying retrieved or tool content.
# That only makes the segment *less* trusted. Promoting to system/assistant is
# ignored: roles come from the client, so they must never reduce scanning.
_DEMOTIONS: dict[str, Trust] = {
    "user": Trust.USER,
    "tool": Trust.TOOL,
    "retrieval": Trust.RETRIEVAL,
}

# System text is instructions, not an injection surface. It can still leak a
# key or PII by mistake, so those categories stay active.
_SYSTEM_ALLOWED_CATEGORIES = {"secret", "pii"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _get(item: Any, key: str) -> Any:
    if isinstance(item, dict):
        return item.get(key)
    return getattr(item, key, None)


def _part_sha256(part: Any) -> str:
    if hasattr(part, "model_dump"):
        data = part.model_dump()
    elif isinstance(part, dict):
        data = part
    else:
        data = {"value": str(part)}
    blob = json.dumps(data, sort_keys=True, ensure_ascii=False, default=str)
    return _sha256(blob)


def content_text(content: Any) -> str:
    """Flatten message content (str, content-part list or None) to text.

    Non-text parts are skipped here; they are tracked as unscannable segments
    by `segment_messages` so callers can see what was not inspected.
    """
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, (list, tuple)):
        texts: list[str] = []
        for part in content:
            if isinstance(part, str):
                texts.append(part)
                continue
            if _get(part, "type") == "text":
                text = _get(part, "text")
                if text:
                    texts.append(str(text))
        return "\n".join(texts)
    return str(content)


def _message_segments(index: int, message: Any) -> list[Segment]:
    role = str(_get(message, "role") or "user").strip().lower()
    base_trust = _ROLE_TO_TRUST.get(role, Trust.USER)

    override = _get(message, "x_source")
    if (
        base_trust is Trust.USER
        and isinstance(override, str)
        and override.strip().lower() in _DEMOTIONS
    ):
        trust = _DEMOTIONS[override.strip().lower()]
    else:
        trust = base_trust

    origin_base = f"msg[{index}]:{trust.value}"
    content = _get(message, "content")

    if content is None:
        return []

    if isinstance(content, str):
        return [
            Segment(
                content,
                trust,
                origin_base,
                _sha256(content),
                message_index=index,
            )
        ]

    if isinstance(content, (list, tuple)):
        segments: list[Segment] = []
        for part_index, part in enumerate(content):
            origin = f"{origin_base}[part:{part_index}]"
            if isinstance(part, str):
                if part:
                    segments.append(
                        Segment(
                            part,
                            trust,
                            origin,
                            _sha256(part),
                            message_index=index,
                            part_index=part_index,
                        )
                    )
                continue
            if _get(part, "type") == "text":
                text = _get(part, "text") or ""
                if text:
                    segments.append(
                        Segment(
                            str(text),
                            trust,
                            origin,
                            _sha256(str(text)),
                            message_index=index,
                            part_index=part_index,
                        )
                    )
                continue
            # image_url / input_audio / file: recorded but not text-scannable.
            segments.append(
                Segment(
                    "",
                    trust,
                    origin,
                    _part_sha256(part),
                    scannable=False,
                    message_index=index,
                    part_index=part_index,
                )
            )
        return segments

    text = str(content)
    return [
        Segment(
            text,
            trust,
            origin_base,
            _sha256(text),
            message_index=index,
        )
    ]


def segment_messages(messages: Sequence[Any]) -> list[Segment]:
    """Split chat messages into provenance-tagged segments."""
    segments: list[Segment] = []
    for index, message in enumerate(messages):
        segments.extend(_message_segments(index, message))
    return segments


def _apply_trust(finding: Finding, trust: Trust) -> Finding | None:
    if trust is Trust.SYSTEM:
        if finding.category in _SYSTEM_ALLOWED_CATEGORIES:
            return finding
        return None

    if trust is Trust.ASSISTANT and finding.category == "injection":
        if finding.severity == "block":
            # Model-generated history is context, not a fresh attack. Keep it
            # visible for review but do not hard-block the conversation.
            return replace(
                finding,
                severity="review",
                message=f"{finding.message} (assistant history)",
            )
    return finding


def scan_segments(segments: Iterable[Segment]) -> list[SourcedFinding]:
    """Scan each segment and apply the trust-level policy."""
    results: list[SourcedFinding] = []
    for segment in segments:
        if not segment.scannable or not segment.text:
            continue
        for finding in scan_input(segment.text):
            adjusted = _apply_trust(finding, segment.trust)
            if adjusted is None:
                continue
            results.append(
                SourcedFinding(
                    adjusted,
                    segment.trust,
                    segment.origin,
                    segment.message_index,
                    segment.part_index,
                )
            )
    return results


def has_blocking(findings: Iterable[SourcedFinding]) -> bool:
    return any(item.finding.severity == "block" for item in findings)


def summarize_sourced(findings: Iterable[SourcedFinding]) -> str:
    return ",".join(sorted({item.finding.rule for item in findings}))


def blocking_origins(findings: Iterable[SourcedFinding]) -> list[str]:
    return sorted(
        {item.origin for item in findings if item.finding.severity == "block"}
    )
