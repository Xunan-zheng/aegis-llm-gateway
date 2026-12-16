"""OpenAI-compatible security gateway.

Client -> auth -> quota -> input guard -> upstream -> output guard -> audit.
The public surface is deliberately small: three routes plus health.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from app.config import Settings, get_settings as get_app_settings
from .config import GatewaySettings, get_gateway_settings
from .guards import (
    Trust,
    blocking_origins,
    content_text,
    has_block,
    scan_segments,
    segment_messages,
    summarize,
    summarize_sourced,
)
from .guards.output_guard import StreamingRedactor, redact_text
from .judge import Judge, LLMJudge, MockJudge
from .store import ApiKey, Store
from .tool_definitions import (
    blocking_findings as blocking_definition_findings,
)
from .tool_definitions import scan_tool_definitions
from .tool_policy import ToolDecision, ToolPolicy
from .upstream import Upstream, UpstreamError

_SSE_HEADERS = {
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}


class ContentPart(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: str = "text"
    text: str | None = None
    image_url: dict[str, Any] | None = None
    input_audio: dict[str, Any] | None = None


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="allow")

    role: Literal["system", "user", "assistant", "tool", "developer"] = "user"
    content: str | list[ContentPart] | None = None
    name: str | None = None
    tool_call_id: str | None = None
    # Gateway-only provenance hint, stripped before forwarding upstream.
    # It can only demote trust (user -> retrieval/tool), never promote it.
    x_source: Literal["user", "tool", "retrieval"] | None = None
    # Optional document identity for retrieval chunks (chunk hash pinning).
    x_doc_id: str | None = Field(default=None, max_length=200)
    x_chunk_index: int | None = Field(default=None, ge=0)


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    model: str = "default"
    messages: list[ChatMessage] = Field(min_length=1, max_length=100)
    stream: bool = False
    temperature: float = Field(0.7, ge=0, le=2)
    max_tokens: int | None = Field(default=None, ge=1)
    # OpenAI-compatible passthrough fields.
    tools: list[dict[str, Any]] | None = None
    tool_choice: str | dict[str, Any] | None = None
    parallel_tool_calls: bool | None = None
    response_format: dict[str, Any] | None = None
    top_p: float | None = Field(default=None, ge=0, le=1)
    stop: str | list[str] | None = None
    seed: int | None = None
    presence_penalty: float | None = Field(default=None, ge=-2, le=2)
    frequency_penalty: float | None = Field(default=None, ge=-2, le=2)
    user: str | None = None


def _flatten(messages: list[ChatMessage]) -> str:
    return "\n".join(
        f"{item.role}: {content_text(item.content)}" for item in messages
    )


def _upstream_messages(
    payload: ChatCompletionRequest,
    quarantine: dict[tuple[int, int], str] | None = None,
) -> list[dict[str, Any]]:
    """Serialize messages for upstream; gateway-only fields never leave.

    `quarantine` maps (message_index, part_index) to a placeholder; part_index
    -1 replaces the whole string content.
    """
    messages: list[dict[str, Any]] = []
    for index, item in enumerate(payload.messages):
        data = item.model_dump(
            exclude_none=True,
            exclude={"x_source", "x_doc_id", "x_chunk_index"},
        )
        if quarantine:
            whole = quarantine.get((index, -1))
            if whole is not None:
                data["content"] = whole
            elif isinstance(data.get("content"), list):
                for part_index, part in enumerate(data["content"]):
                    placeholder = quarantine.get((index, part_index))
                    if placeholder is not None and isinstance(part, dict):
                        part["text"] = placeholder
        messages.append(data)
    return messages


def _quarantine_summary(
    reasons: dict[tuple[int, int], list[str]],
) -> str:
    parts: list[str] = []
    for (index, part_index), values in sorted(reasons.items()):
        where = (
            f"msg[{index}]"
            if part_index < 0
            else f"msg[{index}][part:{part_index}]"
        )
        parts.append(f"{where}:{'+'.join(values)}")
    return ";".join(parts)[:250]


def _collect_quarantine(
    sourced: list[Any],
    payload: ChatCompletionRequest,
    store: Store | None,
) -> tuple[dict[tuple[int, int], str], dict[tuple[int, int], list[str]]]:
    """Replace poisoned retrieval chunks and drifted documents on the fly."""
    reasons: dict[tuple[int, int], set[str]] = {}
    for item in sourced:
        if item.trust is Trust.RETRIEVAL and item.finding.severity == "block":
            reasons.setdefault(
                (item.message_index, item.part_index), set()
            ).add(item.finding.rule)

    if store is not None:
        for index, message in enumerate(payload.messages):
            if message.x_source != "retrieval" or not message.x_doc_id:
                continue
            chunk_index = (
                message.x_chunk_index
                if message.x_chunk_index is not None
                else 0
            )
            text = content_text(message.content)
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            state = store.observe_chunk(
                message.x_doc_id, chunk_index, digest
            )
            if state == "changed":
                reasons.setdefault((index, -1), set()).add(
                    f"doc_drift:{message.x_doc_id}"
                )

    normalized = {
        key: sorted(values) for key, values in reasons.items()
    }
    placeholders = {
        key: "[retrieved content quarantined: " + ",".join(values) + "]"
        for key, values in normalized.items()
    }
    return placeholders, normalized


def _upstream_params(
    payload: ChatCompletionRequest, max_tokens: int
) -> dict[str, Any]:
    """Build upstream kwargs, omitting unset optionals for test/proxy compat."""
    params: dict[str, Any] = {
        "temperature": payload.temperature,
        "max_tokens": max_tokens,
    }
    extra: dict[str, Any] = {}
    for name in (
        "top_p",
        "stop",
        "seed",
        "presence_penalty",
        "frequency_penalty",
        "user",
    ):
        value = getattr(payload, name)
        if value is not None:
            extra[name] = value
    if payload.tools:
        params["tools"] = payload.tools
        if payload.tool_choice is not None:
            params["tool_choice"] = payload.tool_choice
        if payload.parallel_tool_calls is not None:
            extra["parallel_tool_calls"] = payload.parallel_tool_calls
    if payload.response_format is not None:
        params["response_format"] = payload.response_format
    if extra:
        params["extra"] = extra
    return params


def _merge_tool_delta(
    acc: dict[int, dict[str, Any]], data: dict[str, Any]
) -> None:
    """Accumulate streamed tool_call deltas into complete calls."""
    try:
        index = int(data.get("index", 0))
    except (TypeError, ValueError):
        index = 0
    entry = acc.setdefault(
        index,
        {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
    )
    if data.get("id"):
        entry["id"] = str(data["id"])
    if data.get("type"):
        entry["type"] = str(data["type"])
    if data.get("name"):
        entry["function"]["name"] += str(data["name"])
    if data.get("arguments"):
        entry["function"]["arguments"] += str(data["arguments"])


def _finalize_tool_calls(
    acc: dict[int, dict[str, Any]],
) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for index in sorted(acc):
        entry = acc[index]
        if not entry["id"]:
            entry["id"] = f"call_gw_{index}"
        if not entry["type"]:
            entry["type"] = "function"
        calls.append(entry)
    return calls


def _check_tool_calls(
    policy: ToolPolicy | None,
    calls: list[dict[str, Any]],
    *,
    store: Store | None = None,
    approval_token: str = "",
) -> tuple[ToolDecision | None, list[str]]:
    """Return (first non-allow decision or None, tools approved by token)."""
    if policy is None:
        return None, []
    approved: list[str] = []
    for call in calls:
        function = call.get("function") or {}
        name = str(function.get("name") or "")
        arguments = str(function.get("arguments") or "")
        decision = policy.decide(name, arguments)
        if decision.action == "allow":
            continue
        if (
            decision.action == "review"
            and approval_token
            and store is not None
            and store.consume_approval(approval_token, name)
        ):
            approved.append(name)
            continue
        return decision, approved
    return None, approved


def _tool_error(decision: ToolDecision) -> JSONResponse:
    if decision.action == "block":
        return _error(
            400,
            f"tool call blocked: {decision.reason}",
            code="tool_blocked",
        )
    return _error(
        403,
        f"tool call requires approval: {decision.reason}",
        code="tool_approval_required",
    )


def _empty_usage() -> dict[str, int]:
    return {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}


def _normalize_usage(value: dict[str, Any] | None) -> dict[str, int]:
    if not value:
        return _empty_usage()

    prompt = max(0, int(value.get("prompt_tokens") or 0))
    completion = max(0, int(value.get("completion_tokens") or 0))
    total = max(0, int(value.get("total_tokens") or prompt + completion))
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": total,
    }


def _extract_token(authorization: str | None, x_api_key: str | None) -> str:
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            return value.strip()
    return ""


def _new_request_id() -> str:
    return "req_" + uuid.uuid4().hex


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    # Caddy is the only public entry in the example deployment; trust its
    # X-Forwarded-For only when the direct peer is loopback.
    if peer in {"127.0.0.1", "::1", "localhost"}:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            peer = forwarded.split(",", 1)[0].strip()
    return peer[:64]


def _body_bytes(request: Request) -> int:
    raw = request.headers.get("content-length", "")
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 0


def _error(
    status_code: int,
    message: str,
    *,
    error_type: str = "invalid_request_error",
    code: str = "gateway_error",
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "message": message,
                "type": error_type,
                "code": code,
            }
        },
        headers=headers,
    )


def _chunk(
    completion_id: str,
    created: int,
    model: str,
    delta: dict[str, Any],
    finish_reason: str | None,
    *,
    usage: dict[str, int] | None = None,
    x_gateway: dict[str, Any] | None = None,
) -> str:
    body: dict[str, Any] = {
        "id": completion_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [
            {
                "index": 0,
                "delta": delta,
                "finish_reason": finish_reason,
            }
        ],
    }
    if usage is not None:
        body["usage"] = usage
    if x_gateway is not None:
        body["x_gateway"] = x_gateway
    return f"data: {json.dumps(body, ensure_ascii=False)}\n\n"


def _build_judge(
    gs: GatewaySettings, app_settings: Settings
) -> Judge | None:
    if not gs.judge_enabled:
        return None
    if gs.judge_provider == "mock":
        return MockJudge(gs.judge_mock_action)
    return LLMJudge(
        settings=app_settings,
        fail_mode=gs.judge_fail_mode,
        timeout_seconds=gs.judge_timeout_seconds,
        max_tokens=gs.judge_max_tokens,
        mask_pii=gs.judge_mask_pii,
    )


def create_app(
    gateway_settings: GatewaySettings | None = None,
    app_settings: Settings | None = None,
    *,
    store: Store | None = None,
    upstream: Upstream | None = None,
    judge: Judge | None = None,
    tool_policy: ToolPolicy | None = None,
) -> FastAPI:
    gs = gateway_settings or get_gateway_settings()
    app_settings = app_settings or get_app_settings()

    if gs.canary and len(gs.canary) > gs.stream_holdback_chars:
        raise ValueError(
            "GATEWAY_CANARY must be <= GATEWAY_STREAM_HOLDBACK_CHARS"
        )

    store = store or Store(
        gs.db_path,
        bootstrap_api_key=gs.bootstrap_api_key,
        default_daily_quota=gs.default_daily_quota,
    )
    store.init()
    upstream = upstream or Upstream(app_settings)
    judge = judge or _build_judge(gs, app_settings)
    if tool_policy is None and gs.tool_policy_path:
        tool_policy = ToolPolicy.from_file(gs.tool_policy_path)

    app = FastAPI(
        title="Aegis LLM Gateway",
        version="0.1.0",
        description="OpenAI-compatible gateway with auth, quota, guards, and audit.",
    )
    app.state.gateway_settings = gs
    app.state.app_settings = app_settings
    app.state.store = store
    app.state.upstream = upstream
    app.state.judge = judge
    app.state.tool_policy = tool_policy

    def audit(
        *,
        request_id: str,
        key: ApiKey | None,
        status: str,
        http_status: int,
        started: float,
        prompt_text: str,
        input_findings: list[Any] | None = None,
        output_findings: list[Any] | None = None,
        reason: str = "",
        usage: dict[str, int] | None = None,
        stream: bool = False,
        request: Request | None = None,
    ) -> None:
        usage = usage or _empty_usage()
        store.audit(
            request_id=request_id,
            key=key,
            model=upstream.model,
            stream=stream,
            status=status,
            http_status=http_status,
            latency_ms=(time.perf_counter() - started) * 1000,
            prompt_text=prompt_text,
            input_flags=summarize(input_findings or []),
            output_flags=summarize(output_findings or []),
            reason=reason,
            prompt_tokens=usage["prompt_tokens"],
            completion_tokens=usage["completion_tokens"],
            store_prompt=gs.store_prompts,
            client_ip=_client_ip(request) if request else "",
            path=request.url.path if request else "",
            body_bytes=_body_bytes(request) if request else 0,
        )

    def audit_entry_failure(
        *,
        request: Request,
        request_id: str,
        status: str,
        http_status: int,
        reason: str,
        key: ApiKey | None = None,
        key_prefix: str = "",
    ) -> None:
        started = getattr(request.state, "started", None)
        latency_ms = (
            (time.perf_counter() - started) * 1000 if started is not None else 0.0
        )
        store.audit(
            request_id=request_id,
            key=key,
            key_prefix=key_prefix,
            model=upstream.model,
            stream=False,
            status=status,
            http_status=http_status,
            latency_ms=latency_ms,
            reason=reason,
            client_ip=_client_ip(request),
            path=request.url.path,
            body_bytes=_body_bytes(request),
        )

    def require_key(
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> ApiKey:
        request.state.started = time.perf_counter()
        token = _extract_token(authorization, x_api_key)
        request.state.key_prefix = (
            token[:12] if token.startswith("sk-gw-") else ""
        )
        if not token:
            raise HTTPException(
                status_code=401,
                detail="missing API key: use Authorization: Bearer <key>",
                headers={"WWW-Authenticate": "Bearer"},
            )
        key = store.authenticate(token)
        if key is None:
            raise HTTPException(
                status_code=401,
                detail="invalid or revoked API key",
                headers={"WWW-Authenticate": "Bearer"},
            )
        request.state.api_key = key
        return key

    @app.exception_handler(HTTPException)
    async def _http_error(request: Request, exc: HTTPException) -> JSONResponse:
        request_id = _new_request_id()
        error_type = (
            "authentication_error"
            if exc.status_code == 401
            else "rate_limit_error"
            if exc.status_code == 429
            else "invalid_request_error"
        )
        code = {
            401: "invalid_api_key",
            429: "quota_exceeded",
        }.get(exc.status_code, "gateway_error")
        try:
            audit_entry_failure(
                request=request,
                request_id=request_id,
                status="auth_failed" if exc.status_code == 401 else "http_error",
                http_status=exc.status_code,
                reason=str(exc.detail),
                key=getattr(request.state, "api_key", None),
                key_prefix=getattr(request.state, "key_prefix", ""),
            )
        except Exception:  # noqa: BLE001 - audit must not break the response
            pass
        headers = dict(exc.headers or {})
        headers["X-Request-ID"] = request_id
        return _error(
            exc.status_code,
            str(exc.detail),
            error_type=error_type,
            code=code,
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = exc.errors()
        first = errors[0] if errors else {}
        location = ".".join(str(part) for part in first.get("loc", ()))
        message = f"invalid request at {location}: {first.get('msg', 'validation failed')}"
        request_id = _new_request_id()
        try:
            audit_entry_failure(
                request=request,
                request_id=request_id,
                status="invalid_request",
                http_status=400,
                reason=message,
                key=getattr(request.state, "api_key", None),
                key_prefix=getattr(request.state, "key_prefix", ""),
            )
        except Exception:  # noqa: BLE001 - audit must not break the response
            pass
        return _error(
            400,
            message,
            code="invalid_request",
            headers={"X-Request-ID": request_id},
        )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {
            "status": "ok",
            "provider": upstream.provider,
            "model": upstream.model,
            "store": "sqlite",
        }

    @app.get("/v1/models")
    async def models(_: ApiKey = Depends(require_key)) -> dict[str, Any]:
        return {
            "object": "list",
            "data": [
                {
                    "id": upstream.model,
                    "object": "model",
                    "created": 0,
                    "owned_by": upstream.provider,
                }
            ],
        }

    @app.post("/v1/chat/completions")
    async def chat_completions(
        payload: ChatCompletionRequest,
        request: Request,
        key: ApiKey = Depends(require_key),
    ) -> Any:
        request_id = _new_request_id()
        started = time.perf_counter()
        prompt_text = _flatten(payload.messages)

        if len(prompt_text) > gs.max_input_chars:
            audit(
                request_id=request_id,
                key=key,
                request=request,
                status="rejected",
                http_status=413,
                started=started,
                prompt_text=prompt_text,
                reason="input too large",
            )
            return _error(
                413,
                f"input exceeds {gs.max_input_chars} characters",
                code="input_too_large",
            )

        max_tokens = payload.max_tokens or app_settings.max_output_tokens
        if max_tokens > gs.max_tokens_cap:
            audit(
                request_id=request_id,
                key=key,
                request=request,
                status="rejected",
                http_status=400,
                started=started,
                prompt_text=prompt_text,
                reason="max_tokens too large",
            )
            return _error(
                400,
                f"max_tokens exceeds gateway cap ({gs.max_tokens_cap})",
                code="max_tokens_too_large",
            )

        allowed, reason = store.consume(
            key, global_daily_requests=gs.global_daily_requests
        )
        if not allowed:
            audit(
                request_id=request_id,
                key=key,
                request=request,
                status="rate_limited",
                http_status=429,
                started=started,
                prompt_text=prompt_text,
                reason=reason,
            )
            return _error(
                429,
                reason,
                error_type="rate_limit_error",
                code="quota_exceeded",
            )

        sourced = scan_segments(segment_messages(payload.messages))
        findings = [item.finding for item in sourced]

        if gs.quarantine_retrieval:
            hard_blocking = [
                item
                for item in sourced
                if item.finding.severity == "block"
                and item.trust is not Trust.RETRIEVAL
            ]
        else:
            hard_blocking = [
                item for item in sourced if item.finding.severity == "block"
            ]

        if hard_blocking:
            store.add_usage(key.id, blocked=True)
            flags = summarize_sourced(sourced)
            origins = ",".join(blocking_origins(hard_blocking))
            audit(
                request_id=request_id,
                key=key,
                request=request,
                status="blocked",
                http_status=400,
                started=started,
                prompt_text=prompt_text,
                input_findings=findings,
                reason=f"input guard blocked: {flags} at {origins}",
                stream=payload.stream,
            )
            return _error(
                400,
                f"request blocked by input guard: {flags}",
                code="security_blocked",
            )

        definition_findings = scan_tool_definitions(payload.tools or [])
        blocked_definitions = blocking_definition_findings(
            definition_findings
        )
        if blocked_definitions:
            store.add_usage(key.id, blocked=True)
            tools_hit = sorted({item.tool for item in blocked_definitions})
            fields_hit = sorted(
                {item.field for item in blocked_definitions}
            )
            audit(
                request_id=request_id,
                key=key,
                request=request,
                status="tool_definition_blocked",
                http_status=400,
                started=started,
                prompt_text=prompt_text,
                input_findings=[
                    *findings,
                    *(item.finding for item in definition_findings),
                ],
                reason=(
                    "tool definition blocked: "
                    + ",".join(tools_hit)
                    + " ("
                    + ",".join(fields_hit)
                    + ")"
                )[:300],
                stream=payload.stream,
            )
            return _error(
                400,
                f"tool definition blocked: {', '.join(tools_hit)}",
                code="tool_definition_blocked",
            )

        judge_note = ""
        if judge is not None and any(
            item.severity == "review" for item in findings
        ):
            decision = await judge.decide(prompt_text, findings)
            judge_note = f"judge:{decision.action}:{decision.reason}"[:300]
            if decision.action == "block":
                store.add_usage(key.id, blocked=True)
                audit(
                    request_id=request_id,
                    key=key,
                    request=request,
                    status="blocked_by_judge",
                    http_status=400,
                    started=started,
                    prompt_text=prompt_text,
                    input_findings=findings,
                    reason=judge_note,
                    stream=payload.stream,
                )
                return _error(
                    400,
                    f"blocked by judge: {decision.reason}",
                    code="security_blocked",
                )

        quarantine, quarantine_reasons = _collect_quarantine(
            sourced, payload, store
        )
        quarantine_note = _quarantine_summary(quarantine_reasons)
        if quarantine_note:
            judge_note = (
                f"{judge_note} quarantine:{quarantine_note}".strip()
                if judge_note
                else f"quarantine:{quarantine_note}"
            )

        approval_token = (
            request.headers.get("x-tool-approval") or ""
        ).strip()

        if payload.stream:
            return _stream_response(
                payload=payload,
                key=key,
                request=request,
                prompt_text=prompt_text,
                input_findings=findings,
                judge_note=judge_note,
                request_id=request_id,
                started=started,
                max_tokens=max_tokens,
                approval_token=approval_token,
                quarantine=quarantine,
                quarantine_note=quarantine_note,
            )

        return await _complete_response(
            payload=payload,
            key=key,
            request=request,
            prompt_text=prompt_text,
            input_findings=findings,
            judge_note=judge_note,
            request_id=request_id,
            started=started,
            max_tokens=max_tokens,
            approval_token=approval_token,
            quarantine=quarantine,
            quarantine_note=quarantine_note,
        )

    async def _complete_response(
        *,
        payload: ChatCompletionRequest,
        key: ApiKey,
        request: Request,
        prompt_text: str,
        input_findings: list[Any],
        request_id: str,
        started: float,
        max_tokens: int,
        judge_note: str = "",
        approval_token: str = "",
        quarantine: dict[tuple[int, int], str] | None = None,
        quarantine_note: str = "",
    ) -> JSONResponse:
        text_parts: list[str] = []
        tool_acc: dict[int, dict[str, Any]] = {}
        usage = _empty_usage()
        upstream_finish: str | None = None

        try:
            async for event in upstream.stream(
                _upstream_messages(payload, quarantine),
                **_upstream_params(payload, max_tokens),
            ):
                if event.type == "delta":
                    text_parts.append(event.text)
                elif event.type == "tool_delta":
                    _merge_tool_delta(tool_acc, event.data)
                elif event.type == "done":
                    usage = _normalize_usage(event.data.get("usage"))
                    upstream_finish = event.data.get("finish_reason")
        except (UpstreamError, RuntimeError) as exc:
            audit(
                request_id=request_id,
                key=key,
                request=request,
                status="error",
                http_status=502,
                started=started,
                prompt_text=prompt_text,
                reason=str(exc),
            )
            return _error(
                502,
                str(exc),
                error_type="upstream_error",
                code="upstream_error",
            )

        tool_calls = _finalize_tool_calls(tool_acc)
        decision, approved_tools = _check_tool_calls(
            tool_policy,
            tool_calls,
            store=store,
            approval_token=approval_token,
        )
        if approved_tools:
            note = "approval:used:" + ",".join(approved_tools)
            judge_note = f"{judge_note} {note}".strip() if judge_note else note
        if decision is not None and decision.action != "allow":
            store.add_usage(
                key.id,
                prompt_tokens=usage["prompt_tokens"],
                completion_tokens=usage["completion_tokens"],
                blocked=True,
            )
            audit(
                request_id=request_id,
                key=key,
                request=request,
                status=(
                    "tool_blocked"
                    if decision.action == "block"
                    else "tool_review"
                ),
                http_status=400 if decision.action == "block" else 403,
                started=started,
                prompt_text=prompt_text,
                input_findings=input_findings,
                reason=f"tool:{decision.code}:{decision.reason}"[:300],
                usage=usage,
            )
            return _tool_error(decision)

        safe_text, output_findings = redact_text(
            "".join(text_parts), canary=gs.canary
        )
        if len(safe_text) > gs.max_output_chars:
            safe_text = safe_text[: gs.max_output_chars] + "\n[truncated by gateway]"

        store.add_usage(
            key.id,
            prompt_tokens=usage["prompt_tokens"],
            completion_tokens=usage["completion_tokens"],
        )
        status = (
            "masked"
            if has_block(output_findings)
            else ("quarantined" if quarantine else "ok")
        )
        flags = summarize(output_findings)
        latency_ms = (time.perf_counter() - started) * 1000
        audit(
            request_id=request_id,
            key=key,
            request=request,
            status=status,
            http_status=200,
            started=started,
            prompt_text=prompt_text,
            input_findings=input_findings,
            output_findings=output_findings,
            reason=judge_note,
            usage=usage,
        )

        message: dict[str, Any] = {"role": "assistant", "content": safe_text}
        if tool_calls:
            message["content"] = safe_text or None
            message["tool_calls"] = tool_calls
        finish_reason = (
            "tool_calls" if tool_calls else (upstream_finish or "stop")
        )

        x_gateway: dict[str, Any] = {
            "request_id": request_id,
            "flags": flags,
            "latency_ms": round(latency_ms, 1),
        }
        if quarantine_note:
            x_gateway["quarantined"] = quarantine_note

        body = {
            "id": "chatcmpl-" + uuid.uuid4().hex,
            "object": "chat.completion",
            "created": int(time.time()),
            "model": upstream.model,
            "choices": [
                {
                    "index": 0,
                    "message": message,
                    "finish_reason": finish_reason,
                }
            ],
            "usage": usage,
            "x_gateway": x_gateway,
        }
        headers = {"X-Request-Id": request_id}
        if flags:
            headers["X-Gateway-Flags"] = flags
        if quarantine_note:
            headers["X-Gateway-Quarantined"] = str(len(quarantine or {}))
        return JSONResponse(body, headers=headers)

    def _stream_response(
        *,
        payload: ChatCompletionRequest,
        key: ApiKey,
        request: Request,
        prompt_text: str,
        input_findings: list[Any],
        request_id: str,
        started: float,
        max_tokens: int,
        judge_note: str = "",
        approval_token: str = "",
        quarantine: dict[tuple[int, int], str] | None = None,
        quarantine_note: str = "",
    ) -> StreamingResponse:
        completion_id = "chatcmpl-" + uuid.uuid4().hex
        created = int(time.time())
        model = upstream.model
        redactor = StreamingRedactor(
            canary=gs.canary,
            holdback=gs.stream_holdback_chars,
        )
        usage = _empty_usage()
        state = {"status": "ok", "finished": False, "reason": judge_note}

        async def generate():
            tool_acc: dict[int, dict[str, Any]] = {}
            upstream_finish: str | None = None
            try:
                yield _chunk(
                    completion_id,
                    created,
                    model,
                    {"role": "assistant", "content": ""},
                    None,
                )
                async for event in upstream.stream(
                    _upstream_messages(payload, quarantine),
                    **_upstream_params(payload, max_tokens),
                ):
                    if event.type == "delta":
                        safe = redactor.feed(event.text)
                        if safe:
                            yield _chunk(
                                completion_id,
                                created,
                                model,
                                {"content": safe},
                                None,
                            )
                    elif event.type == "tool_delta":
                        _merge_tool_delta(tool_acc, event.data)
                    elif event.type == "done":
                        usage.update(_normalize_usage(event.data.get("usage")))
                        upstream_finish = event.data.get("finish_reason")

                tail = redactor.flush()
                if tail:
                    yield _chunk(
                        completion_id,
                        created,
                        model,
                        {"content": tail},
                        None,
                    )

                if has_block(redactor.findings):
                    state["status"] = "masked"
                elif quarantine:
                    state["status"] = "quarantined"

                tool_calls = _finalize_tool_calls(tool_acc)
                decision, approved_tools = _check_tool_calls(
                    tool_policy,
                    tool_calls,
                    store=store,
                    approval_token=approval_token,
                )
                if approved_tools:
                    note = "approval:used:" + ",".join(approved_tools)
                    state["reason"] = (
                        f"{state['reason']} {note}".strip()
                        if state["reason"]
                        else note
                    )
                if decision is not None and decision.action != "allow":
                    state["status"] = (
                        "tool_blocked"
                        if decision.action == "block"
                        else "tool_review"
                    )
                    state["reason"] = (
                        f"tool:{decision.code}:{decision.reason}"[:300]
                    )
                    state["finished"] = True
                    error_body = {
                        "error": {
                            "message": f"tool call rejected: {decision.reason}",
                            "type": "invalid_request_error",
                            "code": (
                                "tool_blocked"
                                if decision.action == "block"
                                else "tool_approval_required"
                            ),
                        }
                    }
                    yield f"data: {json.dumps(error_body, ensure_ascii=False)}\n\n"
                    yield "data: [DONE]\n\n"
                    return

                for index, call in enumerate(tool_calls):
                    yield _chunk(
                        completion_id,
                        created,
                        model,
                        {"tool_calls": [{"index": index, **call}]},
                        None,
                    )

                finish_reason = (
                    "tool_calls" if tool_calls else (upstream_finish or "stop")
                )
                yield _chunk(
                    completion_id,
                    created,
                    model,
                    {},
                    finish_reason,
                    usage=usage,
                    x_gateway={
                        "request_id": request_id,
                        "flags": redactor.flags,
                        **(
                            {"quarantined": quarantine_note}
                            if quarantine_note
                            else {}
                        ),
                    },
                )
                yield "data: [DONE]\n\n"
                state["finished"] = True
            except (UpstreamError, RuntimeError) as exc:
                state["status"] = "error"
                state["reason"] = str(exc)
                error_body = {
                    "error": {
                        "message": str(exc),
                        "type": "upstream_error",
                        "code": "upstream_error",
                    }
                }
                yield f"data: {json.dumps(error_body, ensure_ascii=False)}\n\n"
                yield "data: [DONE]\n\n"
                state["finished"] = True
            finally:
                if not state["finished"] and state["status"] == "ok":
                    state["status"] = "cancelled"
                store.add_usage(
                    key.id,
                    prompt_tokens=usage["prompt_tokens"],
                    completion_tokens=usage["completion_tokens"],
                )
                audit(
                    request_id=request_id,
                    key=key,
                    request=request,
                    status=state["status"],
                    http_status=200,
                    started=started,
                    prompt_text=prompt_text,
                    input_findings=input_findings,
                    output_findings=redactor.findings,
                    reason=state["reason"],
                    usage=usage,
                    stream=True,
                )

        headers = {**_SSE_HEADERS, "X-Request-Id": request_id}
        if quarantine_note:
            headers["X-Gateway-Quarantined"] = str(len(quarantine or {}))
        return StreamingResponse(
            generate(),
            media_type="text/event-stream",
            headers=headers,
        )

    return app


app = create_app()
