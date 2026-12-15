"""Rule-based guards. No network calls, so they are cheap and testable."""

from .base import Finding, has_block, highest, summarize
from .input_guard import scan_input
from .output_guard import StreamingRedactor, redact_text, scan_output
from .provenance import (
    Segment,
    SourcedFinding,
    Trust,
    blocking_origins,
    content_text,
    has_blocking,
    scan_segments,
    segment_messages,
    summarize_sourced,
)

__all__ = [
    "Finding",
    "Segment",
    "SourcedFinding",
    "StreamingRedactor",
    "Trust",
    "blocking_origins",
    "content_text",
    "has_block",
    "has_blocking",
    "highest",
    "redact_text",
    "scan_input",
    "scan_output",
    "scan_segments",
    "segment_messages",
    "summarize",
    "summarize_sourced",
]
