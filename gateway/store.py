"""SQLite persistence: API keys, daily quota, usage, and audit rows.

The database is intentionally boring. One process, one file, WAL mode, and a
process-local lock. When traffic outgrows this, move `usage_daily` to Redis and
`audit_log` to Postgres without changing the gateway API.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    daily_quota INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS usage_daily (
    key_id INTEGER NOT NULL,
    day TEXT NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (key_id, day)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    key_id INTEGER,
    key_name TEXT NOT NULL DEFAULT '',
    key_prefix TEXT NOT NULL DEFAULT '',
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
    prompt_preview TEXT NOT NULL DEFAULT '',
    client_ip TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    body_bytes INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_status ON audit_log(status);

CREATE TABLE IF NOT EXISTS tool_approvals (
    token_hash TEXT PRIMARY KEY,
    tool_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at REAL NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS document_chunks (
    doc_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (doc_id, chunk_index)
);
"""


@dataclass(frozen=True)
class ApiKey:
    id: int
    name: str
    key_prefix: str
    daily_quota: int
    revoked: bool = False
    bootstrap: bool = False


@dataclass(frozen=True)
class UsageSummary:
    requests: int
    prompt_tokens: int
    completion_tokens: int
    blocked: int


def hash_key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_key() -> str:
    return "sk-gw-" + secrets.token_urlsafe(32)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _today() -> str:
    # Daily quotas reset at the server's local midnight. A single-region
    # deployment does not need timezone negotiation.
    return date.today().isoformat()


class Store:
    def __init__(
        self,
        path: str | Path,
        *,
        bootstrap_api_key: str = "",
        default_daily_quota: int = 200,
    ) -> None:
        self.path = str(path)
        self._bootstrap_api_key = bootstrap_api_key
        self._default_daily_quota = default_daily_quota
        self._lock = threading.Lock()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10.0)
        connection.row_factory = sqlite3.Row
        connection.isolation_level = None  # explicit BEGIN for atomic quota
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    def init(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._lock, closing(self._connect()) as connection:
            connection.executescript(_SCHEMA)
            self._migrate_audit_columns(connection)

    @staticmethod
    def _migrate_audit_columns(connection: sqlite3.Connection) -> None:
        """Add v1.1 audit columns to older databases in place."""
        existing = {
            str(row["name"])
            for row in connection.execute("PRAGMA table_info(audit_log)")
        }
        additions = {
            "key_prefix": "TEXT NOT NULL DEFAULT ''",
            "client_ip": "TEXT NOT NULL DEFAULT ''",
            "path": "TEXT NOT NULL DEFAULT ''",
            "body_bytes": "INTEGER NOT NULL DEFAULT 0",
        }
        for name, declaration in additions.items():
            if name not in existing:
                connection.execute(
                    f"ALTER TABLE audit_log ADD COLUMN {name} {declaration}"
                )

    # ---- keys ---------------------------------------------------------

    def create_key(self, name: str, daily_quota: int | None = None) -> tuple[str, ApiKey]:
        name = name.strip()
        if not name:
            raise ValueError("key name is required")

        quota = self._default_daily_quota if daily_quota is None else int(daily_quota)
        if quota < 1:
            raise ValueError("daily_quota must be >= 1")

        plaintext = generate_key()
        prefix = plaintext[:12]
        created_at = _utc_now()

        with self._lock, closing(self._connect()) as connection:
            try:
                cursor = connection.execute(
                    """
                    INSERT INTO api_keys
                        (name, key_hash, key_prefix, daily_quota, revoked, created_at)
                    VALUES (?, ?, ?, ?, 0, ?)
                    """,
                    (name, hash_key(plaintext), prefix, quota, created_at),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"key name already exists: {name}") from exc
            key_id = int(cursor.lastrowid or 0)

        return plaintext, ApiKey(key_id, name, prefix, quota)

    def list_keys(self) -> list[ApiKey]:
        with self._lock, closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT id, name, key_prefix, daily_quota, revoked
                FROM api_keys ORDER BY id
                """
            ).fetchall()
        return [
            ApiKey(
                id=int(row["id"]),
                name=str(row["name"]),
                key_prefix=str(row["key_prefix"]),
                daily_quota=int(row["daily_quota"]),
                revoked=bool(row["revoked"]),
            )
            for row in rows
        ]

    def revoke_key(self, name: str) -> bool:
        with self._lock, closing(self._connect()) as connection:
            cursor = connection.execute(
                "UPDATE api_keys SET revoked = 1 WHERE name = ? AND revoked = 0",
                (name,),
            )
            return cursor.rowcount > 0

    def authenticate(self, token: str | None) -> ApiKey | None:
        if not token:
            return None

        if self._bootstrap_api_key and hmac.compare_digest(
            token, self._bootstrap_api_key
        ):
            return ApiKey(
                id=0,
                name="bootstrap",
                key_prefix=token[:12],
                daily_quota=self._default_daily_quota,
                bootstrap=True,
            )

        with self._lock, closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT id, name, key_prefix, daily_quota, revoked
                FROM api_keys WHERE key_hash = ?
                """,
                (hash_key(token),),
            ).fetchone()

        if row is None or int(row["revoked"]):
            return None
        return ApiKey(
            id=int(row["id"]),
            name=str(row["name"]),
            key_prefix=str(row["key_prefix"]),
            daily_quota=int(row["daily_quota"]),
        )

    # ---- quota / usage ------------------------------------------------

    def consume(
        self,
        key: ApiKey,
        *,
        global_daily_requests: int,
    ) -> tuple[bool, str]:
        """Atomically check and increment today's counters."""
        if key.daily_quota <= 0:
            return False, "daily quota exceeded (0/day)"

        day = _today()
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT requests FROM usage_daily WHERE key_id = ? AND day = ?",
                    (key.id, day),
                ).fetchone()
                used = int(row["requests"]) if row else 0
                if used >= key.daily_quota:
                    connection.execute("ROLLBACK")
                    return False, f"daily quota exceeded ({key.daily_quota}/day)"

                if global_daily_requests > 0:
                    total_row = connection.execute(
                        "SELECT COALESCE(SUM(requests), 0) AS total FROM usage_daily WHERE day = ?",
                        (day,),
                    ).fetchone()
                    if int(total_row["total"]) >= global_daily_requests:
                        connection.execute("ROLLBACK")
                        return False, "global daily request limit reached"

                connection.execute(
                    """
                    INSERT INTO usage_daily (key_id, day, requests)
                    VALUES (?, ?, 1)
                    ON CONFLICT(key_id, day) DO UPDATE SET requests = requests + 1
                    """,
                    (key.id, day),
                )
                connection.execute("COMMIT")
                return True, ""
            except Exception:
                connection.execute("ROLLBACK")
                raise

    def add_usage(
        self,
        key_id: int,
        *,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        blocked: bool = False,
    ) -> None:
        day = _today()
        with self._lock, closing(self._connect()) as connection:
            connection.execute(
                """
                INSERT INTO usage_daily
                    (key_id, day, requests, prompt_tokens, completion_tokens, blocked)
                VALUES (?, ?, 0, ?, ?, ?)
                ON CONFLICT(key_id, day) DO UPDATE SET
                    prompt_tokens = prompt_tokens + excluded.prompt_tokens,
                    completion_tokens = completion_tokens + excluded.completion_tokens,
                    blocked = blocked + excluded.blocked
                """,
                (
                    key_id,
                    day,
                    max(0, int(prompt_tokens or 0)),
                    max(0, int(completion_tokens or 0)),
                    1 if blocked else 0,
                ),
            )

    def usage_summary(self, day: str | None = None) -> UsageSummary:
        target = day or _today()
        with self._lock, closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT
                    COALESCE(SUM(requests), 0) AS requests,
                    COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                    COALESCE(SUM(completion_tokens), 0) AS completion_tokens,
                    COALESCE(SUM(blocked), 0) AS blocked
                FROM usage_daily WHERE day = ?
                """,
                (target,),
            ).fetchone()
        return UsageSummary(
            requests=int(row["requests"]),
            prompt_tokens=int(row["prompt_tokens"]),
            completion_tokens=int(row["completion_tokens"]),
            blocked=int(row["blocked"]),
        )

    # ---- audit --------------------------------------------------------

    def audit(
        self,
        *,
        request_id: str,
        key: ApiKey | None,
        model: str,
        stream: bool,
        status: str,
        http_status: int,
        latency_ms: float,
        prompt_text: str = "",
        input_flags: str = "",
        output_flags: str = "",
        reason: str = "",
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        store_prompt: bool = False,
        key_prefix: str = "",
        client_ip: str = "",
        path: str = "",
        body_bytes: int = 0,
    ) -> None:
        prompt_sha256 = (
            hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()
            if prompt_text
            else ""
        )
        prompt_preview = prompt_text[:200] if store_prompt else ""
        effective_prefix = key_prefix or (key.key_prefix if key else "")

        with self._lock, closing(self._connect()) as connection:
            connection.execute(
                """
                INSERT INTO audit_log (
                    request_id, key_id, key_name, key_prefix, created_at,
                    model, stream, status, http_status, latency_ms,
                    prompt_tokens, completion_tokens, input_flags,
                    output_flags, reason, prompt_sha256, prompt_preview,
                    client_ip, path, body_bytes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    key.id if key else None,
                    key.name if key else "",
                    effective_prefix,
                    _utc_now(),
                    model,
                    1 if stream else 0,
                    status,
                    int(http_status),
                    round(float(latency_ms), 2),
                    max(0, int(prompt_tokens or 0)),
                    max(0, int(completion_tokens or 0)),
                    input_flags,
                    output_flags,
                    reason[:500],
                    prompt_sha256,
                    prompt_preview,
                    client_ip[:64],
                    path[:200],
                    max(0, int(body_bytes or 0)),
                ),
            )

    # ---- retrieval document pinning ------------------------------------

    def observe_chunk(
        self, doc_id: str, chunk_index: int, sha256: str
    ) -> str:
        """Pin a retrieval chunk hash; returns 'new' | 'same' | 'changed'."""
        doc = (doc_id or "").strip()[:200]
        if not doc:
            raise ValueError("doc_id is required")
        chunk = int(chunk_index)
        if chunk < 0:
            raise ValueError("chunk_index must be >= 0")
        now = _utc_now()
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT sha256 FROM document_chunks
                    WHERE doc_id = ? AND chunk_index = ?
                    """,
                    (doc, chunk),
                ).fetchone()
                if row is None:
                    connection.execute(
                        """
                        INSERT INTO document_chunks
                            (doc_id, chunk_index, sha256, first_seen, last_seen)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (doc, chunk, sha256, now, now),
                    )
                    connection.execute("COMMIT")
                    return "new"
                connection.execute(
                    """
                    UPDATE document_chunks SET last_seen = ?
                    WHERE doc_id = ? AND chunk_index = ?
                    """,
                    (now, doc, chunk),
                )
                connection.execute("COMMIT")
                return "same" if str(row["sha256"]) == sha256 else "changed"
            except Exception:
                connection.execute("ROLLBACK")
                raise

    # ---- tool approvals ------------------------------------------------

    def create_approval(
        self, tool_name: str, ttl_seconds: int = 300
    ) -> tuple[str, float]:
        """Issue a one-time approval token bound to one tool name."""
        name = tool_name.strip()
        if not name:
            raise ValueError("tool_name is required")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")

        token = "appr_" + secrets.token_urlsafe(24)
        expires_at = time.time() + ttl_seconds
        with self._lock, closing(self._connect()) as connection:
            connection.execute(
                """
                INSERT INTO tool_approvals
                    (token_hash, tool_name, created_at, expires_at, used_at)
                VALUES (?, ?, ?, ?, NULL)
                """,
                (hash_key(token), name, _utc_now(), expires_at),
            )
        return token, expires_at

    def consume_approval(self, token: str, tool_name: str) -> bool:
        """Atomically consume a token if it matches the tool and is unused."""
        value = (token or "").strip()
        name = (tool_name or "").strip()
        if not value or not name:
            return False

        token_hash = hash_key(value)
        now = time.time()
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT tool_name, expires_at, used_at
                    FROM tool_approvals WHERE token_hash = ?
                    """,
                    (token_hash,),
                ).fetchone()
                if (
                    row is None
                    or row["used_at"] is not None
                    or float(row["expires_at"]) < now
                    or str(row["tool_name"]) != name
                ):
                    connection.execute("ROLLBACK")
                    return False
                cursor = connection.execute(
                    """
                    UPDATE tool_approvals SET used_at = ?
                    WHERE token_hash = ? AND used_at IS NULL
                    """,
                    (_utc_now(), token_hash),
                )
                if cursor.rowcount != 1:
                    connection.execute("ROLLBACK")
                    return False
                connection.execute("COMMIT")
                return True
            except Exception:
                connection.execute("ROLLBACK")
                raise

    def recent_audits(self, limit: int = 20) -> list[dict[str, object]]:
        with self._lock, closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [dict(row) for row in rows]
