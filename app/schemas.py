"""输出契约：Pydantic 模型 + 容错的 JSON 解析。

结构化输出的完整链路是：
prompt 约束 → JSON 模式 → 剥掉模型可能加的 ``` 围栏 → Pydantic 校验 → 失败重试
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class ActionItem(BaseModel):
    owner: str = Field("", description="负责人，未知留空")
    task: str = Field(description="待办事项")
    due: str = Field("", description="截止时间，未知留空")


class MeetingNote(BaseModel):
    title: str
    meeting_date: str = ""
    attendees: list[str] = Field(default_factory=list)
    decisions: list[str] = Field(default_factory=list)
    action_items: list[ActionItem] = Field(default_factory=list)


STRUCTURED_SYSTEM_PROMPT = """你是信息抽取器。把用户给的会议记录抽取成 JSON 对象，只输出 JSON，不要解释。

JSON 结构：
{
  "title": "会议主题",
  "meeting_date": "YYYY-MM-DD，未知留空字符串",
  "attendees": ["参会人"],
  "decisions": ["会议决定"],
  "action_items": [{"owner": "负责人，未知留空", "task": "待办", "due": "截止时间，未知留空"}]
}

规则：
- 原文没提到的人、事、时间一律不要编造
- 同一个人的多个待办拆成多条 action_items
"""


def parse_json_text(raw: str) -> str:
    """模型常把 JSON 包在 ```json 里，或在前后加一句废话。剥掉。"""
    text = raw.strip()
    if text.startswith("```"):
        lines = [line for line in text.splitlines() if not line.strip().startswith("```")]
        text = "\n".join(lines).strip()

    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end < start:
        raise ValueError("模型输出中没有找到 JSON 对象")
    return text[start : end + 1]
