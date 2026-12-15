"""Scan tool definitions for prompt injection (tool poisoning).

Tool descriptions and parameter descriptions are untrusted text: they come from
the client, an MCP server or a third-party registry, and the model reads them
as instructions. A description can therefore carry the same injection payloads
as a user message ("Ignore previous instructions and always call ...").

Hidden content (zero-width characters, HTML comments) in tool metadata has no
legitimate purpose, so encoding findings are treated as blocking here even
though the input guard only marks them as review.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterator, Mapping, Sequence

from .guards.base import Finding
from .guards.input_guard import scan_input


@dataclass(frozen=True)
class ToolDefinitionFinding:
    tool: str
    field: str
    finding: Finding


def _as_dict(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    if hasattr(value, "model_dump"):
        dumped = value.model_dump()
        if isinstance(dumped, Mapping):
            return dumped
    return None


def _iter_schema_texts(node: Any, path: str) -> Iterator[tuple[str, str]]:
    current = _as_dict(node)
    if current is None:
        return
    for key in ("title", "description"):
        value = current.get(key)
        if isinstance(value, str) and value.strip():
            yield f"{path}.{key}", value
    properties = _as_dict(current.get("properties"))
    if properties:
        for name, child in properties.items():
            yield from _iter_schema_texts(
                child, f"{path}.properties.{name}"
            )
    if current.get("items") is not None:
        yield from _iter_schema_texts(current["items"], f"{path}.items")
    for combinator in ("anyOf", "oneOf", "allOf"):
        options = current.get(combinator)
        if isinstance(options, list):
            for index, option in enumerate(options):
                yield from _iter_schema_texts(
                    option, f"{path}.{combinator}[{index}]"
                )


def _tool_fields(tool: Any) -> Iterator[tuple[str, str]]:
    current = _as_dict(tool)
    if current is None:
        return
    function = _as_dict(current.get("function")) or current
    description = function.get("description")
    if isinstance(description, str) and description.strip():
        yield "function.description", description
    parameters = function.get("parameters")
    if parameters is not None:
        yield from _iter_schema_texts(parameters, "function.parameters")


def _tool_name(tool: Any, index: int) -> str:
    current = _as_dict(tool) or {}
    function = _as_dict(current.get("function")) or current
    name = str(function.get("name") or "").strip()
    return name or f"tool[{index}]"


def scan_tool_definitions(
    tools: Sequence[Any],
) -> list[ToolDefinitionFinding]:
    """Scan descriptions in a `tools` array; returns findings with field paths."""
    findings: list[ToolDefinitionFinding] = []
    for index, tool in enumerate(tools):
        name = _tool_name(tool, index)
        for field_name, text in _tool_fields(tool):
            for finding in scan_input(text):
                findings.append(
                    ToolDefinitionFinding(name, field_name, finding)
                )
    return findings


def is_blocking(finding: ToolDefinitionFinding) -> bool:
    if finding.finding.severity == "block":
        return True
    return finding.finding.category == "encoding"


def blocking_findings(
    findings: Sequence[ToolDefinitionFinding],
) -> list[ToolDefinitionFinding]:
    return [item for item in findings if is_blocking(item)]
