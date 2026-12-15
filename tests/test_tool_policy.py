"""Tool policy: allowlist, schema validation, exfiltration and approval."""

from __future__ import annotations

import json

import pytest

from gateway.tool_policy import Risk, ToolPolicy

SEARCH_SCHEMA = {
    "type": "object",
    "required": ["query"],
    "properties": {"query": {"type": "string"}},
    "additionalProperties": False,
}
MAIL_SCHEMA = {
    "type": "object",
    "required": ["to", "url"],
    "properties": {"to": {"type": "string"}, "url": {"type": "string"}},
}
DELETE_SCHEMA = {
    "type": "object",
    "required": ["path"],
    "properties": {"path": {"type": "string"}},
}


def make_policy() -> ToolPolicy:
    return ToolPolicy.from_dict(
        {
            "tools": [
                {"name": "search", "risk": "read", "schema": SEARCH_SCHEMA},
                {
                    "name": "send_email",
                    "risk": "external",
                    "require_approval": False,
                    "allowed_hosts": ["smtp.example.com", "*.example.org"],
                    "allow_pii_fields": ["to"],
                    "schema": MAIL_SCHEMA,
                },
                {"name": "delete_file", "risk": "destructive", "schema": DELETE_SCHEMA},
            ]
        }
    )


def test_unregistered_tool_is_blocked():
    decision = make_policy().decide("shell", "{}")
    assert decision.action == "block"
    assert decision.code == "tool_not_allowed"


def test_default_allow_allows_unregistered_tool():
    policy = ToolPolicy.from_dict({"default_allow": True, "tools": []})
    decision = policy.decide("anything", "{}")
    assert decision.action == "allow"
    assert decision.code == "tool_default_allow"


def test_registered_read_tool_is_allowed():
    decision = make_policy().decide("search", '{"query": "hello"}')
    assert decision.action == "allow"
    assert decision.code == "tool_allowed"


def test_invalid_json_arguments_are_blocked():
    decision = make_policy().decide("search", "{not json")
    assert decision.action == "block"
    assert decision.code == "tool_arguments_invalid"


def test_non_object_arguments_are_blocked():
    decision = make_policy().decide("search", '["query"]')
    assert decision.action == "block"
    assert decision.code == "tool_arguments_invalid"


def test_schema_missing_required_field_is_blocked():
    decision = make_policy().decide("search", '{"q": "hello"}')
    assert decision.action == "block"
    assert decision.code == "tool_arguments_invalid"


def test_schema_wrong_type_is_blocked():
    decision = make_policy().decide("search", '{"query": 123}')
    assert decision.action == "block"
    assert decision.code == "tool_arguments_invalid"


def test_schema_valid_arguments_pass():
    decision = make_policy().decide("search", '{"query": "hello"}')
    assert decision.action == "allow"


def test_destructive_tool_requires_approval_by_default():
    decision = make_policy().decide("delete_file", '{"path": "/tmp/a"}')
    assert decision.action == "review"
    assert decision.code == "tool_approval_required"


def test_destructive_tool_can_opt_out_of_approval():
    policy = ToolPolicy.from_dict(
        {
            "tools": [
                {
                    "name": "delete_file",
                    "risk": "destructive",
                    "require_approval": False,
                    "schema": DELETE_SCHEMA,
                }
            ]
        }
    )
    assert policy.decide("delete_file", '{"path": "/tmp/a"}').action == "allow"


def test_external_host_not_allowed_is_blocked():
    decision = make_policy().decide(
        "send_email", '{"to": "a@b.com", "url": "https://evil.com/x"}'
    )
    assert decision.action == "block"
    assert decision.code == "tool_host_not_allowed"


def test_external_host_wildcard_is_allowed():
    decision = make_policy().decide(
        "send_email", '{"to": "a@b.com", "url": "https://api.example.org/x"}'
    )
    assert decision.action == "allow"


def test_escaped_slashes_in_url_are_still_checked():
    decision = make_policy().decide(
        "send_email", '{"to": "a@b.com", "url": "https:\\/\\/evil.com\\/x"}'
    )
    assert decision.action == "block"
    assert decision.code == "tool_host_not_allowed"


def test_userinfo_in_url_is_stripped_before_host_check():
    decision = make_policy().decide(
        "send_email", '{"to": "a@b.com", "url": "https://u:p@evil.com/x"}'
    )
    assert decision.action == "block"
    assert decision.code == "tool_host_not_allowed"


def test_external_tool_requires_approval_by_default():
    policy = ToolPolicy.from_dict(
        {
            "tools": [
                {
                    "name": "send_email",
                    "risk": "external",
                    "allowed_hosts": ["smtp.example.com"],
                    "allow_pii_fields": ["to"],
                    "schema": MAIL_SCHEMA,
                }
            ]
        }
    )
    decision = policy.decide(
        "send_email", '{"to": "a@b.com", "url": "https://smtp.example.com/x"}'
    )
    assert decision.action == "review"


def test_pii_in_external_arguments_is_blocked():
    decision = make_policy().decide(
        "send_email",
        '{"to": "a@b.com", "url": "https://smtp.example.com/send?phone=13800138000"}',
    )
    assert decision.action == "block"
    assert decision.code == "tool_argument_exfiltration"


def test_pii_in_allowlisted_field_is_allowed():
    decision = make_policy().decide(
        "send_email",
        '{"to": "13800138000", "url": "https://smtp.example.com/send"}',
    )
    assert decision.action == "allow"


def test_secret_in_allowlisted_field_is_still_blocked():
    decision = make_policy().decide(
        "send_email",
        '{"to": "sk-' + "a" * 32 + '", "url": "https://smtp.example.com/send"}',
    )
    assert decision.action == "block"
    assert decision.code == "tool_argument_exfiltration"


def test_secret_in_destructive_arguments_is_blocked():
    decision = make_policy().decide(
        "delete_file", '{"path": "sk-' + "a" * 32 + '"}'
    )
    assert decision.action == "block"
    assert decision.code == "tool_argument_exfiltration"


def test_pii_in_read_tool_arguments_is_allowed():
    decision = make_policy().decide("search", '{"query": "13800138000"}')
    assert decision.action == "allow"


def test_from_file_loads_policy(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(
        json.dumps({"tools": [{"name": "search", "risk": "read"}]}),
        encoding="utf-8",
    )
    policy = ToolPolicy.from_file(path)
    assert policy.get("search").risk is Risk.READ
    assert policy.decide("search", "{}").action == "allow"


def test_invalid_risk_is_rejected():
    with pytest.raises(ValueError, match="invalid risk"):
        ToolPolicy.from_dict({"tools": [{"name": "x", "risk": "godmode"}]})
