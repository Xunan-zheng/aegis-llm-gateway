"""Agent 循环：模型决定调用哪个工具，我们执行并把结果回灌。

流程（ReAct 的简化版）：
user → 模型 → tool_calls? → 执行工具 → 追加 tool 消息 → 模型 → ... → 最终回答

工程要点：
- 最大步数（防止无限循环）
- 工具异常转成文本回灌，而不是让整个请求崩掉
- 每一步都记录，便于在 UI / trace 里复盘
"""

from __future__ import annotations

import json
from typing import Any

from .config import Settings
from .providers import LLMClient
from .tools import TOOL_SCHEMAS, execute_tool

AGENT_SYSTEM_PROMPT = """你是一个会使用工具的助手。
规则：
1. 需要实时时间或精确计算时，必须调用工具，不要心算或编造。
2. 工具返回错误时，可以修正参数重试一次。
3. 回答用中文，简洁，说明结论即可，不要复述工具原始输出。
4. 涉及项目文档或概念解释时，先调用 search_docs 检索，再基于片段回答并注明来源。
"""


async def run_agent(
    client: LLMClient,
    settings: Settings,
    user_message: str,
    *,
    temperature: float = 0.3,
) -> dict[str, Any]:
    if not client.supports_tools:
        return {
            "supported": False,
            "answer": "当前模型不支持工具调用（deepseek-reasoner 不支持 function calling），请切换到 deepseek-chat。",
            "steps": [],
        }

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": AGENT_SYSTEM_PROMPT},
        {"role": "user", "content": user_message},
    ]
    steps: list[dict[str, Any]] = []

    for _ in range(settings.agent_max_steps):
        turn = await client.complete_turn(
            messages, tools=TOOL_SCHEMAS, temperature=temperature
        )

        if not turn.tool_calls:
            return {"supported": True, "answer": turn.content or "", "steps": steps}

        messages.append(
            {
                "role": "assistant",
                "content": turn.content,
                "tool_calls": [
                    {
                        "id": call.id,
                        "type": "function",
                        "function": {
                            "name": call.name,
                            "arguments": call.arguments,
                        },
                    }
                    for call in turn.tool_calls
                ],
            }
        )

        for call in turn.tool_calls:
            result = execute_tool(call.name, call.arguments)
            steps.append(
                {
                    "type": "tool",
                    "name": call.name,
                    "arguments": _safe_json(call.arguments),
                    "result": result[:2000],
                }
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call.id,
                    "content": result,
                }
            )

    return {
        "supported": True,
        "answer": "达到最大工具调用步数，仍未得到最终答案。可以调大 AGENT_MAX_STEPS 或简化问题。",
        "steps": steps,
    }


def _safe_json(text: str) -> Any:
    try:
        return json.loads(text) if text.strip() else {}
    except json.JSONDecodeError:
        return text
