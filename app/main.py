"""FastAPI 入口：三条链路共用同一个 provider 抽象。

POST /api/chat      流式聊天（SSE）
POST /api/extract   结构化抽取（JSON 模式 + Pydantic 校验 + 重试）
POST /api/agent     工具调用 Agent（非流式，返回完整步骤便于复盘）
POST /api/rag       知识库问答（BM25 检索 + 带引用回答）
GET  /api/health    当前 provider / model / key 状态
GET  /api/tools     工具清单
GET  /api/rag/status 知识库文档/片段数量
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError

from .agent import run_agent
from .config import get_settings
from .history import estimate_messages_tokens, trim_messages
from .providers import LLMClient, friendly_error
from .rag_service import RagService
from .schemas import (
    STRUCTURED_SYSTEM_PROMPT,
    MeetingNote,
    parse_json_text,
)
from .tools import TOOL_SCHEMAS

BASE_DIR = Path(__file__).resolve().parent
settings = get_settings()
client = LLMClient(settings)
rag_service = RagService(client=client)

app = FastAPI(title="LLM Lab", version="0.1.0")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

_SSE_HEADERS = {
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=20000)


class ChatRequest(BaseModel):
    messages: list[ChatMessage] = Field(min_length=1, max_length=100)
    temperature: float = Field(0.7, ge=0, le=2)


class ExtractRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)


class ExtractResponse(BaseModel):
    data: MeetingNote
    attempts: int
    model: str


class AgentRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    temperature: float = Field(0.3, ge=0, le=2)


class RagRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000)
    k: int = Field(3, ge=1, le=8)


class RagSourceResponse(BaseModel):
    source: str
    chunk_index: int
    score: float
    preview: str


class RagResponse(BaseModel):
    answer: str
    sources: list[RagSourceResponse]


def _sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(BASE_DIR / "static" / "index.html")


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {
        "provider": client.provider,
        "model": client.model,
        "key_configured": (
            bool(settings.deepseek_api_key)
            if client.provider == "deepseek"
            else True
        ),
        "tools_supported": client.supports_tools,
        "history_token_budget": settings.history_token_budget,
    }


@app.get("/api/tools")
async def tools() -> list[dict[str, Any]]:
    return [tool["function"] for tool in TOOL_SCHEMAS]


@app.get("/api/rag/status")
async def rag_status() -> dict[str, Any]:
    return {"docs": rag_service.doc_count, "chunks": len(rag_service.chunks)}


@app.post("/api/rag", response_model=RagResponse)
async def rag(request: RagRequest) -> RagResponse:
    try:
        answer, sources = await rag_service.answer(request.question, request.k)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=friendly_error(exc)) from exc

    return RagResponse(
        answer=answer,
        sources=[
            RagSourceResponse(
                source=source.source,
                chunk_index=source.chunk_index,
                score=source.score,
                preview=source.preview,
            )
            for source in sources
        ],
    )


@app.post("/api/chat")
async def chat(request: ChatRequest) -> StreamingResponse:
    messages = [message.model_dump() for message in request.messages]
    trimmed, dropped = trim_messages(messages, settings.history_token_budget)

    async def event_stream():
        yield _sse(
            "meta",
            {
                "provider": client.provider,
                "model": client.model,
                "dropped": dropped,
                "est_context_tokens": estimate_messages_tokens(trimmed),
            },
        )
        try:
            async for event in client.stream_chat(
                trimmed, temperature=request.temperature
            ):
                if event.type == "delta":
                    yield _sse("delta", {"text": event.text})
                elif event.type == "reasoning":
                    yield _sse("reasoning", {"text": event.text})
                elif event.type == "done":
                    yield _sse("done", event.data)
                else:
                    yield _sse("error", {"message": event.text})
        except Exception as exc:  # noqa: BLE001 - 响应头已发出，只能走事件流
            message = str(exc) if isinstance(exc, RuntimeError) else friendly_error(exc)
            yield _sse("error", {"message": message})

    return StreamingResponse(
        event_stream(), media_type="text/event-stream", headers=_SSE_HEADERS
    )


@app.post("/api/extract", response_model=ExtractResponse)
async def extract(request: ExtractRequest) -> ExtractResponse:
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": STRUCTURED_SYSTEM_PROMPT},
        {"role": "user", "content": request.text},
    ]
    last_error = ""

    for attempt in range(1, 3):
        try:
            raw = await client.complete(messages, json_mode=True)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=friendly_error(exc)) from exc

        try:
            payload = json.loads(parse_json_text(raw))
            data = MeetingNote.model_validate(payload)
            return ExtractResponse(data=data, attempts=attempt, model=client.model)
        except (ValueError, ValidationError) as exc:
            last_error = str(exc)
            # 把错误回灌给模型，让它只修格式，不要重新创作
            messages.append({"role": "assistant", "content": raw})
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"上面的 JSON 不符合要求：{last_error}\n"
                        "请只输出修正后的 JSON，不要解释，不要加代码围栏。"
                    ),
                }
            )

    raise HTTPException(
        status_code=502,
        detail=f"结构化输出连续两次校验失败：{last_error[:300]}",
    )


@app.post("/api/agent")
async def agent(request: AgentRequest) -> dict[str, Any]:
    try:
        return await run_agent(
            client, settings, request.message, temperature=request.temperature
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=friendly_error(exc)) from exc
