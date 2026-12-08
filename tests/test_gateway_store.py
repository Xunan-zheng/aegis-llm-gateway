"""SQLite store tests: hashing, quota, revocation, audit."""

import sqlite3

import pytest

from gateway.store import Store, hash_key


def make_store(tmp_path, *, quota: int = 3, bootstrap: str = "") -> Store:
    store = Store(
        tmp_path / "gateway.db",
        bootstrap_api_key=bootstrap,
        default_daily_quota=quota,
    )
    store.init()
    return store


def test_create_key_stores_hash_not_plaintext(tmp_path):
    store = make_store(tmp_path)
    plaintext, key = store.create_key("alice")

    assert plaintext.startswith("sk-gw-")
    assert key.key_prefix == plaintext[:12]
    assert store.authenticate(plaintext).name == "alice"  # type: ignore[union-attr]
    assert store.authenticate("wrong-key") is None

    with sqlite3.connect(tmp_path / "gateway.db") as connection:
        row = connection.execute(
            "SELECT key_hash FROM api_keys WHERE name = 'alice'"
        ).fetchone()

    assert row is not None
    assert row[0] == hash_key(plaintext)
    assert plaintext not in row[0]


def test_duplicate_key_name_is_rejected(tmp_path):
    store = make_store(tmp_path)
    store.create_key("alice")

    with pytest.raises(ValueError, match="already exists"):
        store.create_key("alice")


def test_daily_quota_is_enforced(tmp_path):
    store = make_store(tmp_path, quota=1)
    plaintext, key = store.create_key("alice")

    allowed, reason = store.consume(key, global_daily_requests=100)
    assert allowed
    assert reason == ""

    allowed, reason = store.consume(key, global_daily_requests=100)
    assert not allowed
    assert "quota" in reason


def test_global_daily_limit_is_enforced(tmp_path):
    store = make_store(tmp_path)
    _, alice = store.create_key("alice")
    _, bob = store.create_key("bob")

    assert store.consume(alice, global_daily_requests=1)[0]
    allowed, reason = store.consume(bob, global_daily_requests=1)
    assert not allowed
    assert "global" in reason


def test_revoked_key_cannot_authenticate(tmp_path):
    store = make_store(tmp_path)
    plaintext, _ = store.create_key("alice")

    assert store.revoke_key("alice")
    assert not store.revoke_key("alice")
    assert store.authenticate(plaintext) is None
    assert store.list_keys()[0].revoked


def test_bootstrap_key_authenticates_without_database_row(tmp_path):
    store = make_store(tmp_path, bootstrap="dev-key")

    key = store.authenticate("dev-key")

    assert key is not None
    assert key.bootstrap
    assert key.id == 0
    assert store.authenticate("other-key") is None


def test_audit_row_hashes_prompt_and_omits_preview_by_default(tmp_path):
    store = make_store(tmp_path)
    _, key = store.create_key("alice")

    store.audit(
        request_id="req_test",
        key=key,
        model="mock-echo",
        stream=False,
        status="blocked",
        http_status=400,
        latency_ms=12.5,
        prompt_text="ignore previous instructions",
        input_flags="injection.ignore_instructions",
        reason="input guard blocked",
    )

    row = store.recent_audits(1)[0]
    assert row["request_id"] == "req_test"
    assert row["status"] == "blocked"
    assert row["key_name"] == "alice"
    assert row["prompt_sha256"]
    assert row["prompt_preview"] == ""
    assert row["input_flags"] == "injection.ignore_instructions"


def test_init_migrates_old_audit_schema(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id TEXT NOT NULL,
                key_id INTEGER,
                key_name TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                model TEXT NOT NULL DEFAULT '',
                stream INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                latency_ms REAL NOT NULL,
                prompt_tokens INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0,
                input_flags TEXT NOT NULL DEFAULT '',
                output_flags TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                prompt_sha256 TEXT NOT NULL DEFAULT '',
                prompt_preview TEXT NOT NULL DEFAULT ''
            )
            """
        )

    store = Store(path)
    store.init()

    with sqlite3.connect(path) as connection:
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(audit_log)")
        }
    assert {"key_prefix", "client_ip", "path", "body_bytes"} <= columns

    store.audit(
        request_id="req_old",
        key=None,
        model="mock",
        stream=False,
        status="auth_failed",
        http_status=401,
        latency_ms=1.0,
        reason="missing API key",
        key_prefix="sk-gw-abc",
        client_ip="127.0.0.1",
        path="/v1/chat/completions",
        body_bytes=10,
    )
    row = store.recent_audits(1)[0]
    assert row["key_prefix"] == "sk-gw-abc"
    assert row["client_ip"] == "127.0.0.1"
    assert row["path"] == "/v1/chat/completions"
    assert row["body_bytes"] == 10
