"""文档切分：把 markdown 变成带来源的片段。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Chunk:
    source: str
    index: int
    text: str


def chunk_text(text: str, size: int = 400, overlap: int = 50) -> list[str]:
    """按字符窗口切分，保留一点重叠，避免答案正好被切断。

    这是最小实现：不按段落/标题切，先跑通链路。
    下一版可以改成“先按标题/段落切，再合并到 size”。
    """
    if size <= 0:
        raise ValueError("size 必须大于 0")
    if overlap < 0 or overlap >= size:
        raise ValueError("overlap 必须在 [0, size) 之间")

    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return []

    chunks: list[str] = []
    start = 0
    while start < len(text):
        end = min(start + size, len(text))
        chunks.append(text[start:end])
        if end == len(text):
            break
        start = end - overlap
    return chunks


def load_chunks(
    docs_dir: Path, size: int = 400, overlap: int = 50
) -> list[Chunk]:
    """读取目录下所有 .md，切分并记录来源文件名和段号。"""
    chunks: list[Chunk] = []
    for path in sorted(docs_dir.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        for index, piece in enumerate(chunk_text(text, size, overlap)):
            chunks.append(Chunk(source=path.name, index=index, text=piece))
    return chunks
