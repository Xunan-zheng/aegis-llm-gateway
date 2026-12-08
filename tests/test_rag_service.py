from pathlib import Path

from app.rag_service import RagService


class FakeClient:
    def __init__(self, answer: str = "答案 [a.md]") -> None:
        self.answer = answer
        self.calls: list[list[dict]] = []

    async def complete(self, messages, *, temperature: float = 0.0, json_mode: bool = False):
        self.calls.append(messages)
        return self.answer


def make_service(tmp_path: Path, client=None) -> RagService:
    (tmp_path / "a.md").write_text(
        "token 预算用于控制上下文长度，超出后从最旧的消息开始裁剪。",
        encoding="utf-8",
    )
    (tmp_path / "b.md").write_text(
        "SSE 用空行分隔事件帧，delta 只包含新增文本。",
        encoding="utf-8",
    )
    return RagService(tmp_path, client=client or FakeClient())


async def test_answer_retrieves_and_returns_sources(tmp_path):
    client = FakeClient("预算控制上下文长度 [a.md]")
    service = make_service(tmp_path, client)

    answer, sources = await service.answer("预算怎么控制上下文", k=2)

    assert "预算" in answer
    assert sources
    assert sources[0].source == "a.md"
    assert sources[0].chunk_index == 0
    assert len(client.calls) == 1


async def test_answer_refuses_when_no_match(tmp_path):
    client = FakeClient()
    service = make_service(tmp_path, client)

    answer, sources = await service.answer("火星探测", k=3)

    assert answer == "资料中没有提到。"
    assert sources == []
    assert client.calls == []


async def test_refusal_discards_noisy_sources(tmp_path):
    client = FakeClient("资料中没有提到。")
    service = make_service(tmp_path, client)

    answer, sources = await service.answer("预算", k=2)

    assert answer == "资料中没有提到。"
    assert sources == []


async def test_sources_only_include_cited_files(tmp_path):
    client = FakeClient("只提预算，不引用其他文件 [a.md]")
    service = make_service(tmp_path, client)

    answer, sources = await service.answer("预算怎么控制上下文", k=2)

    assert [source.source for source in sources] == ["a.md"]


def test_doc_and_chunk_count(tmp_path):
    service = make_service(tmp_path)

    assert service.doc_count == 2
    assert len(service.chunks) == 2
