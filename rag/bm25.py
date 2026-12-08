"""BM25 检索：不依赖模型和向量库的第一版检索基线。

中文没有空格，这里用「汉字单字 + 相邻双字」作为 token；
英文和数字按连续字母数字切分。
"""

from __future__ import annotations

import math
import re
from collections import Counter

_WORD_RE = re.compile(r"[a-z0-9]+")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]+")


def tokenize(text: str) -> list[str]:
    text = text.lower()
    tokens = _WORD_RE.findall(text)
    for run in _CJK_RE.findall(text):
        tokens.extend(run)                                  # 单字，保召回
        tokens.extend(run[i : i + 2] for i in range(len(run) - 1))  # 双字，保精度
    return tokens


class BM25:
    def __init__(self, docs: list[str], k1: float = 1.5, b: float = 0.75) -> None:
        self.docs = docs
        self.k1 = k1
        self.b = b
        self.tokens = [tokenize(doc) for doc in docs]
        self.tfs = [Counter(tokens) for tokens in self.tokens]
        self.lengths = [len(tokens) for tokens in self.tokens]
        self.avgdl = (
            sum(self.lengths) / len(self.lengths) if self.lengths else 0.0
        )

        document_freq: Counter[str] = Counter()
        for tokens in self.tokens:
            document_freq.update(set(tokens))
        n = len(self.docs)
        self.idf = {
            term: math.log(1 + (n - freq + 0.5) / (freq + 0.5))
            for term, freq in document_freq.items()
        }

    def _score(self, query_tokens: list[str], index: int) -> float:
        if self.avgdl == 0:
            return 0.0
        score = 0.0
        term_freq = self.tfs[index]
        doc_len = self.lengths[index]
        for term in query_tokens:
            freq = term_freq.get(term)
            if not freq:
                continue
            idf = self.idf.get(term, 0.0)
            denominator = freq + self.k1 * (
                1 - self.b + self.b * doc_len / self.avgdl
            )
            score += idf * freq * (self.k1 + 1) / denominator
        return score

    def search(self, query: str, k: int = 3) -> list[tuple[float, int]]:
        """返回 [(score, doc_index)]，按分数降序，过滤 0 分。"""
        if not self.docs or k <= 0:
            return []
        query_tokens = tokenize(query)
        if not query_tokens:
            return []
        scored = [
            (self._score(query_tokens, index), index)
            for index in range(len(self.docs))
        ]
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [
            (score, index)
            for score, index in scored[:k]
            if score > 0
        ]
