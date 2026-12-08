"""OpenAI-compatible security gateway.

Client -> auth -> quota -> input guard -> upstream -> output guard -> audit.
The public surface is deliberately small: three routes plus health.
"""

from __future__ import annotations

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
from .guards import has_block, scan_input, summarize
from .guards.output_guard import StreamingRedactor, redact_text
from .judge import Judge, LLMJudge, MockJudge
from .store import ApiKey, Store
from .upstream import Upstream, UpstreamError

_SSE_HEADERS = {
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="allow")

    role: Literal["system", "user", "assistant", "tool", "developer"] = "user"
    content: str | None = None
    name: str | None = None
    tool_call_id: str | None = None


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    model: str = "default"
    messages: list[ChatMessage] = Field(min_length=1, max_length=100)
    stream: bool = False
    temperature: float = Field(0.7, ge=0, le=2)
    max_tokens: int | None = Field(default=None, ge=1)


def _flatten(messages: list[ChatMessage]) -> str:
    return "\n".join(f"{item.role}: {item.content or ''}" for item in messages)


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

        findings = scan_input(prompt_text)
        if has_block(findings):
            store.add_usage(key.id, blocked=True)
            flags = summarize(findings)
            audit(
                request_id=request_id,
                key=key,
                request=request,
                status="blocked",
                http_status=400,
                started=started,
                prompt_text=prompt_text,
                input_findings=findings,
                reason=f"input guard blocked: {flags}",
                stream=payload.stream,
            )
            return _error(
                400,
                f"request blocked by input guard: {flags}",
                code="security_blocked",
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
    ) -> JSONResponse:
        text_parts: list[str] = []
        usage = _empty_usage()

        try:
            async for event in upstream.stream(
                [item.model_dump(exclude_none=True) for item in payload.messages],
                temperature=payload.temperature,
                max_tokens=max_tokens,
            ):
                if event.type == "delta":
                    text_parts.append(event.text)
                elif event.type == "done":
                    usage = _normalize_usage(event.data.get("usage"))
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
        status = "masked" if has_block(output_findings) else "ok"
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

        body = {
            "id": "chatcmpl-" + uuid.uuid4().hex,
            "object": "chat.completion",
            "created": int(time.time()),
            "model": upstream.model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": safe_text},
                    "finish_reason": "stop",
                }
            ],
            "usage": usage,
            "x_gateway": {
                "request_id": request_id,
                "flags": flags,
                "latency_ms": round(latency_ms, 1),
            },
        }
        headers = {"X-Request-Id": request_id}
        if flags:
            headers["X-Gateway-Flags"] = flags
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
            try:
                yield _chunk(
                    completion_id,
                    created,
                    model,
                    {"role": "assistant", "content": ""},
                    None,
                )
                async for event in upstream.stream(
                    [item.model_dump(exclude_none=True) for item in payload.messages],
                    temperature=payload.temperature,
                    max_tokens=max_tokens,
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
                    elif event.type == "done":
                        usage.update(_normalize_usage(event.data.get("usage")))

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

                yield _chunk(
                    completion_id,
                    created,
                    model,
                    {},
                    "stop",
                    usage=usage,
                    x_gateway={
                        "request_id": request_id,
                        "flags": redactor.flags,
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

        return StreamingResponse(
            generate(),
            media_type="text/event-stream",
            headers={**_SSE_HEADERS, "X-Request-Id": request_id},
        )

    return app


app = create_app()
