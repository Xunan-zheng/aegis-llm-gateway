"""回归测试：确保每次调用 SDK 都带上 messages / model。

mock 路径不经过 SDK，所以必须有这层「参数装配」测试，
否则像漏传 messages 这类错误只会在真实调用时才暴露。
"""

from types import SimpleNamespace

from app.config import Settings
from app.providers import LLMClient


class FakeStream:
    def __init__(self, chunks):
        self._chunks = chunks

    def __aiter__(self):
        return self._iterate()

    async def _iterate(self):
        for chunk in self._chunks:
            yield chunk


class FakeCompletions:
    def __init__(self):
        self.calls: list[dict] = []

    async def create(self, **kwargs):
        self.calls.append(kwargs)
        if kwargs.get("stream"):
            chunk = SimpleNamespace(
                usage=None,
                choices=[SimpleNamespace(delta=SimpleNamespace(content="hi"))],
            )
            return FakeStream([chunk])
        message = SimpleNamespace(content="ok", tool_calls=[])
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])


class FakeClient:
    def __init__(self):
        self.chat = SimpleNamespace(completions=FakeCompletions())


def make_client() -> LLMClient:
    settings = Settings(
        llm_provider="deepseek",
        deepseek_api_key="test-key",
        deepseek_model="test-model",
    )
    client = LLMClient(settings)
    client._client = FakeClient()  # type: ignore[assignment]
    return client


async def test_stream_chat_passes_messages_and_model():
    client = make_client()
    messages = [{"role": "user", "content": "hello"}]

    events = [event async for event in client.stream_chat(messages)]

    call = client._client.chat.completions.calls[0]  # type: ignore[union-attr]
    assert call["messages"] == messages
    assert call["model"] == "test-model"
    assert call["stream"] is True
    assert call["stream_options"] == {"include_usage": True}
    assert [event.text for event in events if event.type == "delta"] == ["hi"]
    assert events[-1].type == "done"


async def test_complete_passes_messages_and_json_mode():
    client = make_client()
    messages = [{"role": "user", "content": "extract"}]

    raw = await client.complete(messages, json_mode=True)

    call = client._client.chat.completions.calls[0]  # type: ignore[union-attr]
    assert call["messages"] == messages
    assert call["model"] == "test-model"
    assert call["response_format"] == {"type": "json_object"}
    assert raw == "ok"


async def test_complete_turn_passes_messages_and_tools():
    client = make_client()
    messages = [{"role": "user", "content": "what time is it"}]
    tools = [{"type": "function", "function": {"name": "get_current_time"}}]

    turn = await client.complete_turn(messages, tools=tools)

    call = client._client.chat.completions.calls[0]  # type: ignore[union-attr]
    assert call["messages"] == messages
    assert call["tools"] == tools
    assert call["tool_choice"] == "auto"
    assert turn.content == "ok"
    assert turn.tool_calls == []
