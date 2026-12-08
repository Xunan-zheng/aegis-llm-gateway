from app.agent import run_agent
from app.config import Settings
from app.providers import LLMClient


async def test_mock_agent_executes_tools_and_finishes():
    settings = Settings(llm_provider="mock", agent_max_steps=3)
    client = LLMClient(settings)

    result = await run_agent(client, settings, "现在几点？顺便算一下 (35*12+8)/4。")

    assert result["supported"] is True
    names = [step["name"] for step in result["steps"]]
    assert "get_current_time" in names
    assert "calculate" in names
    assert "mock" in result["answer"]
    assert "107" in result["answer"] or "107.0" in result["answer"]


async def test_mock_stream_yields_deltas_and_done():
    settings = Settings(llm_provider="mock")
    client = LLMClient(settings)

    events = [event async for event in client.stream_chat([{"role": "user", "content": "你好"}])]

    assert any(event.type == "delta" for event in events)
    assert events[-1].type == "done"
