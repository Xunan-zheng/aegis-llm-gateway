"""上下文预算管理。

这是 L1 最重要的工程能力之一：
- 模型不会记得你「以为」它记得的内容
- 每条消息都花钱，而且会挤占输出空间
- 超长历史要么裁剪、要么摘要，没有第三条路

这里用字符启发式估算 token（中文约 1.5 字/token，英文约 4 字符/token），
生产环境应换成对应模型的 tokenizer（DeepSeek 官方有 tokenizer 文档）。
"""

from __future__ import annotations

import math
from typing import Any

Message = dict[str, Any]


def estimate_tokens(text: str) -> int:
    """粗略估算 token 数，宁多勿少。"""
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    others = len(text) - cjk
    return int(math.ceil(cjk / 1.5 + others / 4)) + 1


def estimate_messages_tokens(messages: list[Message]) -> int:
    """每条消息有固定开销（role、分隔符等），统一加 4。"""
    return sum(estimate_tokens(str(m.get("content") or "")) + 4 for m in messages)


def trim_messages(
    messages: list[Message], budget: int
) -> tuple[list[Message], int]:
    """保留全部 system 消息 + 最新的若干轮对话。

    返回 (裁剪后的消息, 被丢弃的条数)。
    至少保留最后一条消息（当前问题不能被裁掉）。
    """
    systems = [m for m in messages if m.get("role") == "system"]
    rest = [m for m in messages if m.get("role") != "system"]

    if not rest:
        return list(systems), 0

    remaining = max(budget - estimate_messages_tokens(systems), 0)
    kept_reversed: list[Message] = []
    used = 0

    for message in reversed(rest):
        cost = estimate_messages_tokens([message])
        if kept_reversed and used + cost > remaining:
            break
        kept_reversed.append(message)
        used += cost

    kept = list(reversed(kept_reversed))
    dropped = len(rest) - len(kept)

    if dropped:
        note = {
            "role": "system",
            "content": f"（为控制上下文，已省略较早的 {dropped} 条消息）",
        }
        return systems + [note] + kept, dropped

    return systems + kept, 0
