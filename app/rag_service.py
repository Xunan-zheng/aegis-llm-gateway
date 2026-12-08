"""RAG 服务层：启动时建一次索引，接口层只负责检索和生成。

索引在进程内缓存；新增/修改文档后需要重启服务（或后续加 reload 接口）。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from rag.bm25 import BM25
from rag.chunking import Chunk, load_chunks
from rag.mini_rag import DOCS_DIR, SYSTEM_PROMPT, build_prompt

from .config import get_settings
from .providers import LLMClient

REFUSAL_MARKERS = ("资料中没有提到", "资料未提及", "无法回答", "没有相关信息")
CITATION_RE = re.compile(r"\[([A-Za-z0-9_.-]+\.md)[^\]]*\]")


@dataclass
class RagSource:
    source: str
    chunk_index: int
    score: float
    preview: str


class RagService:
    def __init__(
        self,
        docs_dir: Path = DOCS_DIR,
        client: LLMClient | None = None,
    ) -> None:
        self.docs_dir = docs_dir
        self.chunks: list[Chunk] = load_chunks(docs_dir)
        self.bm25 = BM25([chunk.text for chunk in self.chunks])
        self._client = client

    @property
    def client(self) -> LLMClient:
        if self._client is None:
            self._client = LLMClient(get_settings())
        return self._client

    @property
    def doc_count(self) -> int:
        return len({chunk.source for chunk in self.chunks})

    def search(self, question: str, k: int = 3) -> list[tuple[float, int]]:
        return self.bm25.search(question, k=k)

    async def answer(
        self, question: str, k: int = 3
    ) -> tuple[str, list[RagSource]]:
        results = self.search(question, k)
        if not results:
            return "资料中没有提到。", []

        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": build_prompt(question, results, self.chunks),
            },
        ]
        answer = await self.client.complete(messages, temperature=0)

        # 拒答时不给来源；正常回答只返回回答里真正引用过的片段。
        if any(marker in answer for marker in REFUSAL_MARKERS):
            return answer, []

        cited = set(CITATION_RE.findall(answer))
        sources = [
            RagSource(
                source=self.chunks[index].source,
                chunk_index=self.chunks[index].index,
                score=round(score, 4),
                preview=self.chunks[index].text[:120],
            )
            for score, index in results
            if self.chunks[index].source in cited
        ]
        return answer, sources
