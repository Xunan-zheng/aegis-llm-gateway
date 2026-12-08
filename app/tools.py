"""工具定义与执行。

两个原则：
1. 工具描述就是 prompt，写给模型看，要说明「什么时候用」
2. 永远不要用 eval 执行模型给的表达式 —— 这里用 AST 白名单
"""

from __future__ import annotations

import ast
import json
import operator
import re
from datetime import datetime
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .rag_service import RagService

TOOL_SCHEMAS: list[dict] = [
    {
        "type": "function",
        "function": {
            "name": "get_current_time",
            "description": "获取指定时区的当前日期和时间。用户问现在几点、今天几号、今天星期几时使用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "timezone": {
                        "type": "string",
                        "description": "IANA 时区名，如 Asia/Shanghai、UTC、America/New_York，默认 Asia/Shanghai",
                    }
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "calculate",
            "description": "计算数学表达式，支持 + - * / ** % 和括号。任何算术都必须调用它，不要心算。",
            "parameters": {
                "type": "object",
                "properties": {
                    "expression": {
                        "type": "string",
                        "description": "数学表达式，例如 (35*12+8)/4",
                    }
                },
                "required": ["expression"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "word_count",
            "description": (
                "统计文本的词数：每个汉字算 1 个词，连续的英文或数字算 1 个词。"
                "用户问字数、词数、文本长度时使用。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "要统计的文本"}
                },
                "required": ["text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_docs",
            "description": (
                "检索本地知识库文档（项目资料）。用户询问项目概念、SSE、RAG、"
                "部署、结构化输出、工具调用等问题时，先调用它查资料，"
                "再基于返回的片段回答并注明来源。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "检索问题或关键词",
                    },
                    "k": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 5,
                        "description": "返回片段数，默认 3",
                    },
                },
                "required": ["query"],
            },
        },
    },
]

_BINARY_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}

_UNARY_OPS = {
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}

_WEEKDAYS = "一二三四五六日"

_WORD_COUNT_RE = re.compile(r"[A-Za-z0-9]+")


def calculate(expression: str) -> str:
    """只允许数字、四则运算、取模、幂和括号。"""
    if len(expression) > 200:
        raise ValueError("表达式过长")

    def _eval(node: ast.AST):
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                return node.value
            raise ValueError("只支持数字常量")
        if isinstance(node, ast.BinOp) and type(node.op) in _BINARY_OPS:
            left = _eval(node.left)
            right = _eval(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("指数过大")
            return _BINARY_OPS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
            return _UNARY_OPS[type(node.op)](_eval(node.operand))
        raise ValueError("只支持四则运算和括号")

    value = _eval(ast.parse(expression, mode="eval"))
    return str(round(value, 6))


def get_current_time(timezone: str = "Asia/Shanghai") -> str:
    try:
        zone = ZoneInfo(timezone)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"未知时区：{timezone}") from exc
    now = datetime.now(zone)
    weekday = _WEEKDAYS[now.weekday()]
    return now.strftime(f"%Y-%m-%d %H:%M:%S %Z 星期{weekday}")


def word_count(text: str) -> str:
    """每个汉字算 1 个词，连续的英文/数字算 1 个词。"""
    if text is None:
        text = ""
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    words = len(_WORD_COUNT_RE.findall(text))
    return str(cjk + words)


@lru_cache(maxsize=1)
def _rag_service() -> RagService:
    """索引只建一次，供 Agent 工具复用。"""
    return RagService()


def search_docs(query: str, k: int = 3) -> str:
    """检索本地知识库，返回带来源标记的片段。"""
    if not query.strip():
        raise ValueError("query 不能为空")
    k = max(1, min(int(k), 5))
    service = _rag_service()
    results = service.search(query, k)
    if not results:
        return "知识库中没有找到相关片段。"

    parts: list[str] = []
    for score, index in results:
        chunk = service.chunks[index]
        parts.append(f"[{chunk.source}#{chunk.index}] {chunk.text[:400]}")
    return "\n\n".join(parts)


def execute_tool(name: str, arguments_json: str) -> str:
    """执行工具，任何异常都转成字符串回给模型，让它自己决定下一步。"""
    try:
        arguments = json.loads(arguments_json) if arguments_json.strip() else {}
    except json.JSONDecodeError as exc:
        return f"工具参数不是合法 JSON：{exc}"

    try:
        if name == "get_current_time":
            return get_current_time(**arguments)
        if name == "calculate":
            return calculate(**arguments)
        if name == "word_count":
            return word_count(**arguments)
        if name == "search_docs":
            return search_docs(**arguments)
        return f"未知工具：{name}"
    except Exception as exc:  # noqa: BLE001 - 工具错误要回灌给模型
        return f"工具执行失败：{exc}"