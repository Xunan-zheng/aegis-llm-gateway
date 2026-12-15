"""Tool-call policy: allowlist, JSON Schema validation and exfiltration checks.

The model chooses which tool to call; the gateway decides whether that call is
allowed to leave the process. Tool arguments are structured JSON, so they can
be validated far more precisely than free text.

Decision order (first failure wins):
1. tool must be registered (unless `default_allow` is on)
2. arguments must be a JSON object
3. arguments must satisfy the tool's JSON Schema
4. external tools may only target `allowed_hosts`
5. high-risk tools must not carry PII/secrets in their arguments
6. destructive/external tools require approval unless explicitly overridden
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Literal, Mapping

from jsonschema import validate as validate_schema
from jsonschema.exceptions import SchemaError, ValidationError

from .guards import scan_input


class Risk(str, Enum):
    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"
    EXTERNAL = "external"


_EXFIL_RISKS = {Risk.WRITE, Risk.DESTRUCTIVE, Risk.EXTERNAL}
_APPROVAL_DEFAULT_RISKS = {Risk.DESTRUCTIVE, Risk.EXTERNAL}
_URL_HOST = re.compile(
    r"\b(?:https?|ftp|wss?)://([A-Za-z0-9._\-\[\]:]+)", re.IGNORECASE
)


@dataclass(frozen=True)
class ToolRule:
    name: str
    risk: Risk = Risk.READ
    schema: dict[str, Any] | None = None
    # None means "derive from risk": destructive/external require approval.
    require_approval: bool | None = None
    # Empty means no host restriction (only checked when a URL is present).
    allowed_hosts: tuple[str, ...] = ()
    # Fields that may legitimately contain PII (e.g. "to" for an email tool).
    # Secrets are still blocked in every field.
    allow_pii_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class ToolDecision:
    action: Literal["allow", "review", "block"]
    code: str
    reason: str


def _extract_hosts(text: str) -> set[str]:
    normalized = text.replace("\\/", "/")
    hosts: set[str] = set()
    for raw in _URL_HOST.findall(normalized):
        host = raw.rsplit("@", 1)[-1]
        if host.startswith("["):
            host = host[1:].split("]", 1)[0]
        else:
            host = host.split(":", 1)[0]
        host = host.rstrip(".").lower()
        if host:
            hosts.add(host)
    return hosts


def _host_allowed(host: str, allowed: tuple[str, ...]) -> bool:
    for pattern in allowed:
        pat = pattern.lower().strip().rstrip(".")
        if pat.startswith("*."):
            suffix = pat[1:]
            if host.endswith(suffix) and host != suffix[1:]:
                return True
        elif host == pat:
            return True
    return False


def _needs_approval(rule: ToolRule) -> bool:
    if rule.require_approval is not None:
        return rule.require_approval
    return rule.risk in _APPROVAL_DEFAULT_RISKS


class ToolPolicy:
    """Immutable tool policy loaded from a JSON document or programmatically."""

    def __init__(
        self,
        rules: Mapping[str, ToolRule] | None = None,
        *,
        default_allow: bool = False,
    ) -> None:
        self._rules: dict[str, ToolRule] = {}
        for rule in (rules or {}).values():
            self._rules[rule.name] = rule
        self.default_allow = default_allow

    def rules(self) -> list[ToolRule]:
        return list(self._rules.values())

    def get(self, name: str) -> ToolRule | None:
        return self._rules.get(name)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ToolPolicy":
        raw_tools = data.get("tools", [])
        entries: list[Mapping[str, Any]] = []
        if isinstance(raw_tools, Mapping):
            for name, config in raw_tools.items():
                if not isinstance(config, Mapping):
                    raise ValueError(f"tool {name!r} config must be an object")
                entries.append({"name": name, **config})
        elif isinstance(raw_tools, list):
            for item in raw_tools:
                if not isinstance(item, Mapping):
                    raise ValueError("tool entry must be an object")
                entries.append(item)
        else:
            raise ValueError("tools must be a list or object")

        rules: dict[str, ToolRule] = {}
        for item in entries:
            name = str(item.get("name", "")).strip()
            if not name:
                raise ValueError("tool entry missing name")
            risk_raw = str(item.get("risk", "read")).strip().lower()
            try:
                risk = Risk(risk_raw)
            except ValueError as exc:
                raise ValueError(
                    f"tool {name!r} has invalid risk: {risk_raw!r}"
                ) from exc
            schema = item.get("schema")
            if schema is not None and not isinstance(schema, dict):
                raise ValueError(f"tool {name!r} schema must be an object")
            hosts = item.get("allowed_hosts") or ()
            if isinstance(hosts, str):
                hosts = (hosts,)
            pii_fields = item.get("allow_pii_fields") or ()
            if isinstance(pii_fields, str):
                pii_fields = (pii_fields,)
            approval = item.get("require_approval")
            if approval is not None and not isinstance(approval, bool):
                raise ValueError(
                    f"tool {name!r} require_approval must be a boolean"
                )
            rules[name] = ToolRule(
                name=name,
                risk=risk,
                schema=schema,
                require_approval=approval,
                allowed_hosts=tuple(str(host) for host in hosts),
                allow_pii_fields=tuple(str(field) for field in pii_fields),
            )
        return cls(rules, default_allow=bool(data.get("default_allow", False)))

    @classmethod
    def from_file(cls, path: str | Path) -> "ToolPolicy":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("tool policy must be a JSON object")
        return cls.from_dict(raw)

    def decide(self, name: str, arguments: str | None) -> ToolDecision:
        rule = self._rules.get(name)
        if rule is None:
            if self.default_allow:
                return ToolDecision(
                    "allow", "tool_default_allow", f"tool {name!r} allowed by default"
                )
            return ToolDecision(
                "block", "tool_not_allowed", f"tool {name!r} is not registered"
            )

        raw_args = arguments if arguments and arguments.strip() else "{}"
        try:
            parsed = json.loads(raw_args)
        except json.JSONDecodeError:
            return ToolDecision(
                "block", "tool_arguments_invalid", "arguments are not valid JSON"
            )
        if not isinstance(parsed, dict):
            return ToolDecision(
                "block",
                "tool_arguments_invalid",
                "arguments must be a JSON object",
            )

        if rule.schema is not None:
            try:
                validate_schema(parsed, rule.schema)
            except ValidationError as exc:
                return ToolDecision(
                    "block",
                    "tool_arguments_invalid",
                    f"schema violation: {exc.message[:200]}",
                )
            except SchemaError as exc:
                return ToolDecision(
                    "block",
                    "tool_schema_invalid",
                    f"invalid schema: {exc.message[:200]}",
                )

        if rule.risk is Risk.EXTERNAL and rule.allowed_hosts:
            for host in sorted(_extract_hosts(raw_args)):
                if not _host_allowed(host, rule.allowed_hosts):
                    return ToolDecision(
                        "block",
                        "tool_host_not_allowed",
                        f"host {host!r} is not in allowed_hosts",
                    )

        if rule.risk in _EXFIL_RISKS:
            findings = scan_input(raw_args)
            sensitive = [
                item
                for item in findings
                if item.category == "secret"
                or (item.category == "pii" and not rule.allow_pii_fields)
            ]
            if rule.allow_pii_fields:
                filtered = {
                    key: value
                    for key, value in parsed.items()
                    if key not in rule.allow_pii_fields
                }
                if filtered:
                    extra_findings = scan_input(
                        json.dumps(filtered, ensure_ascii=False)
                    )
                    sensitive.extend(
                        item
                        for item in extra_findings
                        if item.category == "pii"
                    )
            if sensitive:
                rules = ",".join(sorted({item.rule for item in sensitive}))
                return ToolDecision(
                    "block",
                    "tool_argument_exfiltration",
                    f"arguments contain sensitive data: {rules}",
                )

        if _needs_approval(rule):
            return ToolDecision(
                "review",
                "tool_approval_required",
                f"tool {name!r} requires approval",
            )

        return ToolDecision(
            "allow", "tool_allowed", f"tool {name!r} allowed"
        )
