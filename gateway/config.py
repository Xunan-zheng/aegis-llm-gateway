"""Gateway settings: every knob is a GATEWAY_* environment variable."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class GatewaySettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="GATEWAY_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # SQLite database. Created automatically; keep it out of git.
    db_path: str = "data/gateway.db"

    # Dev convenience: accept this plaintext key without creating a DB key.
    # Leave empty in production.
    bootstrap_api_key: str = ""

    default_daily_quota: int = 200
    global_daily_requests: int = 2000

    # Store a 200-char prompt preview in the audit log. Off by default.
    store_prompts: bool = False

    # Random string placed in a system prompt; leaking it is a canary hit.
    canary: str = ""

    # JSON file with the tool allowlist/policies. Empty disables tool guard
    # checks (tool calls pass through unchanged for backward compatibility).
    tool_policy_path: str = ""

    # Retrieval segments that trigger a block-level finding are replaced with
    # a placeholder instead of failing the whole request. Set to false to keep
    # the old hard-block behavior.
    quarantine_retrieval: bool = True

    max_input_chars: int = 20_000
    max_output_chars: int = 100_000
    max_tokens_cap: int = 8_192
    # Must be >= 24 (enforced). Larger is safer for long keys but adds latency.
    stream_holdback_chars: int = Field(default=64, ge=24)

    # Two-stage judge prototype. Off by default; W4 will add a review queue.
    judge_enabled: bool = False
    judge_provider: Literal["mock", "llm"] = "mock"
    judge_mock_action: Literal["allow", "review", "block"] = "review"
    # Failure behavior: review = fail soft (default), block = fail closed.
    judge_fail_mode: Literal["review", "block"] = "review"
    judge_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    judge_max_tokens: int = Field(default=128, ge=1, le=2048)
    judge_mask_pii: bool = True


@lru_cache
def get_gateway_settings() -> GatewaySettings:
    return GatewaySettings()
