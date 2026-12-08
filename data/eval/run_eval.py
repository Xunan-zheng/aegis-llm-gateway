"""RAG 评测：检索指标 + 可选的生成指标。

用法（在项目根目录）：
    uv run python data/eval/run_eval.py          # 只评检索，不调用模型
    uv run python data/eval/run_eval.py --llm    # 额外评测拒答和引用
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_settings  # noqa: E402
from app.providers import LLMClient  # noqa: E402
from rag.bm25 import BM25  # noqa: E402
from rag.chunking import load_chunks  # noqa: E402
from rag.mini_rag import DOCS_DIR, SYSTEM_PROMPT, build_prompt  # noqa: E402

QUESTIONS_PATH = Path(__file__).with_name("questions.json")

REFUSAL_MARKERS = ("资料中没有提到", "资料未提及", "无法回答", "没有相关信息")
CITATION_RE = re.compile(r"\[([A-Za-z0-9_.-]+\.md)[^\]]*\]")


def expected_sources(item: dict[str, Any]) -> list[str]:
    value = item.get("expected_source")
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(source) for source in value]
    return []


def rank_of(docs: list[str], expected: list[str]) -> int | None:
    """期望来源全部进入 top-k 时，返回最差名次；否则 None。"""
    if not expected:
        return None
    positions: list[int] = []
    for source in expected:
        if source not in docs:
            return None
        positions.append(docs.index(source) + 1)
    return max(positions)


def cited_files(answer: str) -> set[str]:
    return set(CITATION_RE.findall(answer))


def retrieve(
    question: str, chunks, bm25: BM25, k: int
) -> tuple[list[tuple[float, int]], list[str]]:
    results = bm25.search(question, k=k)
    docs = [chunks[index].source for _, index in results]
    return results, docs


def evaluate_retrieval(
    questions: list[dict[str, Any]], chunks, bm25: BM25, k: int
) -> dict[str, Any]:
    answerable: list[dict[str, Any]] = []
    unanswerable: list[dict[str, Any]] = []

    for index, item in enumerate(questions, 1):
        question = item["question"]
        expected = expected_sources(item)
        results, docs = retrieve(question, chunks, bm25, k)
        row = {
            "index": index,
            "question": question,
            "expected": expected,
            "results": results,
            "docs": docs,
            "answerable": bool(item.get("answerable")),
            "rank": None,
            "status": "",
        }

        if row["answerable"]:
            rank = rank_of(docs, expected)
            row["rank"] = rank
            row["status"] = f"hit@{rank}" if rank else "未命中"
            answerable.append(row)
        else:
            row["status"] = "不判定（需 --llm）"
            unanswerable.append(row)

    total = len(answerable)
    hit1 = sum(1 for row in answerable if row["rank"] == 1)
    hit3 = sum(1 for row in answerable if row["rank"] and row["rank"] <= 3)
    mrr = sum(1.0 / row["rank"] for row in answerable if row["rank"]) / total if total else 0.0

    return {
        "answerable": answerable,
        "unanswerable": unanswerable,
        "total": total,
        "hit1": hit1,
        "hit3": hit3,
        "mrr": mrr,
    }


def print_retrieval(report: dict[str, Any]) -> None:
    print("=== 检索评测（可回答题）===")
    for row in report["answerable"]:
        expected = ", ".join(row["expected"]) or "-"
        top3 = ", ".join(row["docs"][:3]) or "无"
        print(f"{row['index']}. {row['question']}")
        print(f"   期望: {expected}")
        print(f"   Top3: {top3}")
        print(f"   状态: {row['status']}")
        print()

    total = report["total"]
    if total:
        print(f"hit@1: {report['hit1']}/{total} ({report['hit1'] / total:.1%})")
        print(f"hit@3: {report['hit3']}/{total} ({report['hit3'] / total:.1%})")
        print(f"MRR:   {report['mrr']:.3f}")
    else:
        print("没有可回答题，跳过检索指标。")

    print()
    print("=== 资料外题（检索层不判定）===")
    for row in report["unanswerable"]:
        top3 = ", ".join(row["docs"][:3]) or "无"
        print(f"{row['index']}. {row['question']}")
        print(f"   Top3: {top3}")
    print(f"共 {len(report['unanswerable'])} 道；拒答准确率需要加 --llm 评测。")
    print()


async def evaluate_generation(
    report: dict[str, Any], chunks, client: LLMClient
) -> dict[str, Any]:
    answered = 0
    citation_ok = 0
    refused = 0
    details: list[dict[str, Any]] = []

    rows = report["answerable"] + report["unanswerable"]
    for row in rows:
        results = row["results"]
        if results:
            messages = [
                {"role": "system", "content": SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": build_prompt(row["question"], results, chunks),
                },
            ]
            answer = await client.complete(messages, temperature=0)
        else:
            answer = "资料中没有提到。"

        cites = cited_files(answer)
        expected = row["expected"]

        if row["answerable"]:
            did_answer = not any(marker in answer for marker in REFUSAL_MARKERS)
            cited_expected = bool(expected) and all(
                source in cites for source in expected
            )
            answered += int(did_answer)
            citation_ok += int(cited_expected)
            status = "✅ 回答成功" if did_answer else "❌ 误拒答"
            if did_answer and not cited_expected:
                status += "，但引用不对"
        else:
            is_refusal = any(marker in answer for marker in REFUSAL_MARKERS)
            refused += int(is_refusal)
            status = "✅ 正确拒答" if is_refusal else "❌ 未拒答"

        details.append(
            {
                "index": row["index"],
                "status": status,
                "cites": sorted(cites),
                "answer": answer,
                "answerable": row["answerable"],
            }
        )

    return {
        "answered": answered,
        "citation_ok": citation_ok,
        "refused": refused,
        "total_answerable": len(report["answerable"]),
        "total_unanswerable": len(report["unanswerable"]),
        "details": details,
    }


def print_generation(result: dict[str, Any]) -> None:
    print("=== 生成评测（--llm）===")
    for detail in result["details"]:
        print(f"{detail['index']}. {detail['status']}")
        print(f"   引用: {', '.join(detail['cites']) or '无'}")
        print(f"   回答: {detail['answer'][:120].replace(chr(10), ' ')}")
        print()

    n = result["total_answerable"]
    m = result["total_unanswerable"]
    if n:
        print(f"可回答题: 回答成功 {result['answered']}/{n}，引用正确 {result['citation_ok']}/{n}")
    if m:
        print(f"资料外题: 正确拒答 {result['refused']}/{m}")


def main() -> None:
    parser = argparse.ArgumentParser(description="RAG 评测")
    parser.add_argument("--llm", action="store_true", help="额外评测拒答和引用")
    parser.add_argument("-k", type=int, default=3, help="检索返回片段数")
    parser.add_argument(
        "--questions",
        type=Path,
        default=QUESTIONS_PATH,
        help="评测题目 JSON 路径（默认 questions.json）",
    )
    args = parser.parse_args()

    questions = json.loads(args.questions.read_text(encoding="utf-8"))
    print(f"=== 题目文件: {args.questions} ===")
    chunks = load_chunks(DOCS_DIR)
    if not chunks:
        raise SystemExit(f"没有找到文档：{DOCS_DIR}")

    bm25 = BM25([chunk.text for chunk in chunks])
    report = evaluate_retrieval(questions, chunks, bm25, args.k)
    print_retrieval(report)

    if not args.llm:
        print("提示：加 --llm 才会调用模型，评测拒答和引用。")
        return

    client = LLMClient(get_settings())
    result = asyncio.run(evaluate_generation(report, chunks, client))
    print_generation(result)


if __name__ == "__main__":
    main()
