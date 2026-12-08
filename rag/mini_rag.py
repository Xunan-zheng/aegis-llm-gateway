"""最小 RAG：BM25 检索 + 带引用的回答。

用法（在项目根目录）：
    uv run python -m rag.mini_rag "token 预算怎么算"
    uv run python -m rag.mini_rag "token 预算怎么算" --no-llm
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from app.config import get_settings
from app.providers import LLMClient

from .bm25 import BM25
from .chunking import load_chunks

DOCS_DIR = Path(__file__).resolve().parents[1] / "data" / "docs"

SYSTEM_PROMPT = """你是知识库问答助手。规则：
1. 只根据用户提供的资料回答，不要使用资料之外的知识。
2. 资料没有提到时，直接回答“资料中没有提到”。
3. 每个结论后面用 [文件名] 标注来源。
4. 回答用中文，简洁，不要复述大段原文。"""


def build_prompt(question: str, results: list[tuple[float, int]], chunks) -> str:
    context = "\n\n".join(
        f"[{chunks[index].source} 第{chunks[index].index + 1}段]\n{chunks[index].text}"
        for _, index in results
    )
    return f"资料：\n{context}\n\n问题：{question}"


def main() -> None:
    parser = argparse.ArgumentParser(description="最小 RAG 演示")
    parser.add_argument("question", help="要问的问题")
    parser.add_argument("-k", type=int, default=3, help="召回片段数")
    parser.add_argument("--no-llm", action="store_true", help="只检索，不调用模型")
    args = parser.parse_args()

    chunks = load_chunks(DOCS_DIR)
    if not chunks:
        raise SystemExit(f"没有找到文档：{DOCS_DIR}")

    bm25 = BM25([chunk.text for chunk in chunks])
    results = bm25.search(args.question, k=args.k)

    print(f"问题：{args.question}")
    print(f"索引：{len(chunks)} 个片段，来自 {DOCS_DIR}")

    if not results:
        print("检索结果：无。资料中没有相关内容。")
        return

    print("\n检索结果：")
    for rank, (score, index) in enumerate(results, 1):
        chunk = chunks[index]
        preview = chunk.text[:80].replace("\n", " ")
        print(f"{rank}. [{chunk.source} 第{chunk.index + 1}段] score={score:.3f}")
        print(f"   {preview}...")

    if args.no_llm:
        return

    client = LLMClient(get_settings())
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": build_prompt(args.question, results, chunks)},
    ]
    answer = asyncio.run(client.complete(messages, temperature=0))
    print("\n回答：")
    print(answer)


if __name__ == "__main__":
    main()
