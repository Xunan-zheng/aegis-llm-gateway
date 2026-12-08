"""回归测试：三个 SDK 调用都必须带 messages / model。

mock 模式不经过 OpenAI SDK，曾因此漏掉 messages 参数而测试全绿。
这里用假 client 捕获真实调用参数，不产生网络请求。
"""

from types import SimpleNamespace

from app.config import Settings
from app.providers import LLMClient


class FakeCompletions:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    async def create(self, **kwargs):
        self.calls.append(kwargs)
        if kwargs.get("stream"):
            async def empty_stream():
                if False:
                    yield None

            return empty_stream()

        message = SimpleNamespace(content="ok", tool_calls=[])
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])


def make_client() -> tuple[LLMClient, FakeCompletions]:
    settings = Settings(
        llm_provider="deepseek",
        deepseek_api_key="test-key",
        deepseek_model="deepseek-chat",
    )
    client = LLMClient(settings)
    assert client._client is not None
    fake = FakeCompletions()
    client._client.chat.completions.create = fake.create  # type: ignore[method-assign]
    return client, fake


async def test_stream_chat_passes_required_arguments():
    client, fake = make_client()

    events = [
        event
        async for event in client.stream_chat([{"role": "user", "content": "hi"}])
    ]

    assert events[-1].type == "done"
    call = fake.calls[0]
    assert call["messages"] == [{"role": "user", "content": "hi"}]
    assert call["model"] == "deepseek-chat"
    assert call["stream"] is True


async def test_complete_passes_messages_and_json_mode():
    client, fake = make_client()

    text = await client.complete([{"role": "user", "content": "hi"}], json_mode=True)

    assert text == "ok"
    assert fake.calls[0]["messages"]
    assert fake.calls[0]["response_format"] == {"type": "json_object"}


async def test_complete_turn_passes_messages_and_tools():
    client, fake = make_client()
    tools = [{"type": "function", "function": {"name": "calculate"}}]

    turn = await client.complete_turn(
        [{"role": "user", "content": "hi"}], tools=tools
    )

    assert turn.content == "ok"
    assert turn.tool_calls == []
    assert fake.calls[0]["messages"]
    assert fake.calls[0]["tools"] == tools
    assert fake.calls[0]["tool_choice"] == "auto"
