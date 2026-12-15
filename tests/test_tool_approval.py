"""One-time tool approval tokens: store semantics and admin CLI."""

from __future__ import annotations

import sqlite3

import pytest

from gateway import admin
from gateway.store import Store


def make_store(tmp_path) -> Store:
    store = Store(str(tmp_path / "gateway.db"))
    store.init()
    return store


def test_approval_token_is_single_use(tmp_path):
    store = make_store(tmp_path)
    token, _ = store.create_approval("delete_file", 60)

    assert store.consume_approval(token, "delete_file") is True
    assert store.consume_approval(token, "delete_file") is False


def test_approval_token_is_bound_to_tool_name(tmp_path):
    store = make_store(tmp_path)
    token, _ = store.create_approval("send_email", 60)

    assert store.consume_approval(token, "delete_file") is False
    # A failed attempt must not burn the token for the right tool.
    assert store.consume_approval(token, "send_email") is True


def test_approval_token_expires(tmp_path):
    store = make_store(tmp_path)
    token, _ = store.create_approval("delete_file", 60)

    with sqlite3.connect(store.path) as connection:
        connection.execute("UPDATE tool_approvals SET expires_at = 0")
        connection.commit()

    assert store.consume_approval(token, "delete_file") is False


def test_unknown_token_is_rejected(tmp_path):
    store = make_store(tmp_path)
    assert store.consume_approval("appr_nope", "delete_file") is False


def test_approval_requires_tool_name(tmp_path):
    store = make_store(tmp_path)
    with pytest.raises(ValueError, match="tool_name"):
        store.create_approval("  ", 60)


def test_admin_approve_prints_usable_token(tmp_path, capsys):
    db_path = str(tmp_path / "gateway.db")

    admin.main(["--db", db_path, "approve", "--tool", "delete_file", "--ttl", "60"])

    output = capsys.readouterr().out
    token = next(line for line in output.splitlines() if line.startswith("appr_"))

    store = Store(db_path)
    store.init()
    assert store.consume_approval(token, "delete_file") is True
