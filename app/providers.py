"""模型接入层：上层只依赖三个原语，不关心背后是谁。

- stream_chat   流式输出（聊天页 / CLI）
- complete      非流式输出（结构化抽取）
- complete_turn 带工具调用的一轮对话（Agent）

DeepSeek 与 Ollama 都兼容 OpenAI 协议，所以共用 AsyncOpenAI 客户端，
只是 base_url / model 不同；mock 用于无 key、无网络时跑通整条链路。
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Literal

from openai import AsyncOpenAI

from .config import Settings

_MOCK_REPLY = (
    "【mock 模式】这是一条本地模拟回复，没有调用真实模型。\n\n"
    "你刚才说：「{content}」\n\n"
    "把 .env 里的 LLM_PROVIDER 改成 deepseek 并填入 DEEPSEEK_API_KEY，"
    "就能收到真实回复。"
)

_MOCK_MEETING = json.dumps(
    {
        "title": "Q3 增长复盘会",
        "meeting_date": "2026-11-25",
        "attendees": ["王敏", "李哲", "陈晨"],
        "decisions": ["下季度重点投入企业版", "预算增加 20%"],
        "action_items": [
            {"owner": "李哲", "task": "输出企业版需求清单", "due": "12 月 5 日"},
            {"owner": "陈晨", "task": "迁移监控到新看板", "due": "12 月 12 日"},
        ],
    },
    ensure_ascii=False,
)


@dataclass
class StreamEvent:
    """流式事件。错误也走事件流，避免响应头发出去后无法改状态码。"""

    type: Literal["delta", "reasoning", "tool_delta", "done", "error"]
    text: str = ""
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: str


@dataclass
class AssistantTurn:
    content: str | None
    tool_calls: list[ToolCall]


def friendly_error(exc: Exception) -> str:
    """把 SDK 异常翻译成用户能行动的信息。"""
    name = type(exc).__name__
    text = str(exc)
    if "Authentication" in name or "401" in text:
        return "鉴权失败：检查 DEEPSEEK_API_KEY 是否正确（platform.deepseek.com）。"
    if "RateLimit" in name or "402" in text or "429" in text:
        return "触发限流或余额不足：稍后重试，或检查账户余额。"
    if "Connection" in name or "Timeout" in name:
        return "连不上模型服务：检查网络、BASE_URL，或先切回 mock 模式。"
    return f"{name}: {text[:300]}"


class LLMClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.provider = settings.llm_provider.strip().lower()

        if self.provider == "deepseek":
            self.model = settings.deepseek_model
            self._client: AsyncOpenAI | None = AsyncOpenAI(
                api_key=settings.deepseek_api_key or "missing-key",
                base_url=settings.deepseek_base_url,
            )
        elif self.provider == "ollama":
            self.model = settings.ollama_model
            self._client = AsyncOpenAI(
                api_key="ollama",
                base_url=settings.ollama_base_url,
            )
        elif self.provider == "mock":
            self.model = "mock-echo"
            self._client = None
        else:
            raise ValueError(
                f"未知 LLM_PROVIDER: {self.provider}（可选 deepseek / ollama / mock）"
            )

    @property
    def supports_tools(self) -> bool:
        if self.provider == "mock":
            return True
        # deepseek-reasoner 不支持 function calling；官方后续支持后可删掉这个判断。
        if self.provider == "deepseek" and "reasoner" in self.model:
            return False
        return True

    def _ensure_usable(self) -> None:
        if self.provider == "deepseek" and not self.settings.deepseek_api_key:
            raise RuntimeError(
                "DEEPSEEK_API_KEY 未配置：在 .env 里填入 key，"
                "或先用 LLM_PROVIDER=mock。"
            )
        if self._client is None:
            raise RuntimeError("当前 provider 没有可用的 HTTP 客户端。")

    def _common_kwargs(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "max_tokens": max_tokens or self.settings.max_output_tokens,
        }
        # reasoner 不接受 temperature
        if "reasoner" not in self.model:
            kwargs["temperature"] = temperature
        return kwargs

    async def stream_chat(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float = 0.7,
        max_tokens: int | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        response_format: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> AsyncIterator[StreamEvent]:
        if self.provider == "mock":
            async for event in self._mock_stream(messages, tools=tools):
                yield event
            return

        self._ensure_usable()
        assert self._client is not None

        kwargs = self._common_kwargs(
            messages, temperature=temperature, max_tokens=max_tokens
        )
        kwargs["stream"] = True
        if tools and self.supports_tools:
            kwargs["tools"] = tools
            if tool_choice is not None:
                kwargs["tool_choice"] = tool_choice
        if response_format is not None:
            kwargs["response_format"] = response_format
        for key, value in (extra or {}).items():
            if value is not None:
                kwargs[key] = value
        if self.provider == "deepseek":
            kwargs["stream_options"] = {"include_usage": True}

        usage: dict[str, Any] | None = None
        finish_reason: str | None = None
        try:
            stream = await self._client.chat.completions.create(**kwargs)
            async for chunk in stream:
                if getattr(chunk, "usage", None) is not None:
                    usage = chunk.usage.model_dump()
                if not chunk.choices:
                    continue
                choice = chunk.choices[0]
                delta = choice.delta
                reasoning = getattr(delta, "reasoning_content", None)
                if reasoning:
                    yield StreamEvent("reasoning", reasoning)
                if delta.content:
                    yield StreamEvent("delta", delta.content)
                for tool_call in getattr(delta, "tool_calls", None) or []:
                    function = getattr(tool_call, "function", None)
                    yield StreamEvent(
                        "tool_delta",
                        data={
                            "index": getattr(tool_call, "index", 0) or 0,
                            "id": getattr(tool_call, "id", None) or "",
                            "type": getattr(tool_call, "type", None) or "function",
                            "name": (
                                (getattr(function, "name", None) or "")
                                if function
                                else ""
                            ),
                            "arguments": (
                                (getattr(function, "arguments", None) or "")
                                if function
                                else ""
                            ),
                        },
                    )
                if getattr(choice, "finish_reason", None):
                    finish_reason = choice.finish_reason
            yield StreamEvent(
                "done",
                data={
                    "usage": usage,
                    "model": self.model,
                    "finish_reason": finish_reason,
                },
            )
        except Exception as exc:  # noqa: BLE001 - 流式场景只能通过事件报错
            yield StreamEvent("error", text=friendly_error(exc))

    async def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        json_mode: bool = False,
        temperature: float = 0.0,
        max_tokens: int | None = None,
    ) -> str:
        if self.provider == "mock":
            return _MOCK_MEETING

        self._ensure_usable()
        assert self._client is not None

        kwargs = self._common_kwargs(
            messages, temperature=temperature, max_tokens=max_tokens
        )
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        resp = await self._client.chat.completions.create(**kwargs)
        return resp.choices[0].message.content or ""

    async def complete_turn(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.3,
    ) -> AssistantTurn:
        if self.provider == "mock":
            return self._mock_turn(messages, tools)

        self._ensure_usable()
        assert self._client is not None

        kwargs = self._common_kwargs(messages, temperature=temperature)
        if tools and self.supports_tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"

        resp = await self._client.chat.completions.create(**kwargs)
        message = resp.choices[0].message
        return AssistantTurn(
            content=message.content,
            tool_calls=[
                ToolCall(id=tc.id, name=tc.function.name, arguments=tc.function.arguments)
                for tc in (message.tool_calls or [])
            ],
        )

    # ---- mock 实现：只为让链路可运行，不模拟真实推理 ----

    async def _mock_stream(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
    ) -> AsyncIterator[StreamEvent]:
        if tools and messages and messages[-1].get("role") != "tool":
            name = "get_current_time"
            for tool in tools:
                if isinstance(tool, dict):
                    function = tool.get("function") or {}
                    if function.get("name"):
                        name = str(function["name"])
                        break
            yield StreamEvent(
                "tool_delta",
                data={
                    "index": 0,
                    "id": "call_mock_1",
                    "type": "function",
                    "name": name,
                    "arguments": "",
                },
            )
            yield StreamEvent(
                "tool_delta",
                data={
                    "index": 0,
                    "id": "",
                    "type": "function",
                    "name": "",
                    "arguments": "{}",
                },
            )
            yield StreamEvent(
                "done",
                data={
                    "usage": None,
                    "model": self.model,
                    "finish_reason": "tool_calls",
                },
            )
            return

        content = str(messages[-1].get("content", "")) if messages else ""
        reply = _MOCK_REPLY.format(content=content[:200])
        for i in range(0, len(reply), 6):
            yield StreamEvent("delta", reply[i : i + 6])
            await asyncio.sleep(0.015)
        yield StreamEvent(
            "done",
            data={"usage": None, "model": self.model, "finish_reason": "stop"},
        )

    def _mock_turn(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
    ) -> AssistantTurn:
        if tools and messages and messages[-1].get("role") != "tool":
            return AssistantTurn(
                content=None,
                tool_calls=[
                    ToolCall(id="mock-call-1", name="get_current_time", arguments="{}"),
                    ToolCall(
                        id="mock-call-2",
                        name="calculate",
                        arguments='{"expression": "(35*12+8)/4"}',
                    ),
                ],
            )
        results = [str(m.get("content", "")) for m in messages if m.get("role") == "tool"]
        return AssistantTurn(
            content="【mock 模式】工具已执行：" + "；".join(results),
            tool_calls=[],
        )
