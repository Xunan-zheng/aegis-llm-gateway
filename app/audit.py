import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date
from typing import Literal

from app.schemas import MeetingNote

Severity = Literal["block", "review", "warn"]


@dataclass
class Issue:
    field: str
    layer: str       # 依据 / 规则 / 安全
    message: str
    severity: Severity


def _normalize(text: str) -> str:
    """去掉空白和常见标点，用于人名/原文的宽松匹配。"""
    return re.sub(r"[\s、，,。.;；:：()（）·\-]", "", text)


def _mask(value: str) -> str:
    if len(value) <= 5:
        return "****"
    return value[:3] + "****" + value[-2:]


PHONE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
ID_CARD = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")

_PII_RULES = [
    ("手机号", PHONE),
    ("身份证号", ID_CARD),
    ("邮箱", EMAIL),
]


def _iter_text_fields(note: MeetingNote) -> Iterator[tuple[str, str]]:
    """产出 (字段路径, 文本)，用于 PII 扫描。"""
    for name in ("title", "meeting_date"):
        value = getattr(note, name, None)
        if isinstance(value, str) and value:
            yield name, value

    for index, attendee in enumerate(note.attendees or []):
        if isinstance(attendee, str) and attendee:
            yield f"attendees[{index}]", attendee

    for index, decision in enumerate(note.decisions or []):
        if isinstance(decision, str) and decision:
            yield f"decisions[{index}]", decision

    for index, item in enumerate(note.action_items or []):
        for attr in ("owner", "task", "due"):
            value = getattr(item, attr, None)
            if isinstance(value, str) and value:
                yield f"action_items[{index}].{attr}", value


def audit_note(note: MeetingNote, source: str) -> list[Issue]:
    """纯函数：不调模型、不联网、不修改输入。"""
    issues: list[Issue] = []

    # ---------- 1. 参会人有原文依据（依据层，block） ----------
    norm_source = _normalize(source or "")
    for name in note.attendees or []:
        norm_name = _normalize(name)
        if not norm_name:          # "、" 这类纯标点，跳过
            continue
        if norm_name not in norm_source:
            issues.append(Issue(
                field="attendees",
                layer="依据",
                message=f"参会人 {name!r} 不在原文中",
                severity="block",
            ))

    # ---------- 2. 日期合法（规则层，review） ----------
    raw_date = (note.meeting_date or "").strip()
    if raw_date:                   # 为空允许未知
        try:
            parsed = date.fromisoformat(raw_date)
        except (ValueError, TypeError):
            parsed = None
        if parsed is None or not (2000 <= parsed.year <= 2100):
            issues.append(Issue(
                field="meeting_date",
                layer="规则",
                message=f"日期 {raw_date!r} 无法解析或超出范围",
                severity="review",
            ))

    # ---------- 3. 待办负责人是参会人（规则层，warn） ----------
    attendee_norm: set[str] = set()
    for attendee in note.attendees or []:
        normalized = _normalize(attendee)
        if normalized:
            attendee_norm.add(normalized)

    for index, item in enumerate(note.action_items or []):
        owner = getattr(item, "owner", None)
        if not owner or not isinstance(owner, str):
            continue
        if _normalize(owner) not in attendee_norm:
            issues.append(Issue(
                field=f"action_items[{index}].owner",
                layer="规则",
                message=f"负责人 {owner!r} 不在参会人中",
                severity="warn",
            ))

    # ---------- 4. 无 PII（安全层，warn） ----------
    seen: set[tuple[str, str]] = set()
    for field_name, text in _iter_text_fields(note):
        for label, pattern in _PII_RULES:
            match = pattern.search(text)
            if not match:
                continue
            key = (field_name, label)
            if key in seen:        # 同一字段同一类型只报一次
                continue
            seen.add(key)
            issues.append(Issue(
                field=field_name,
                layer="安全",
                message=f"疑似包含{label}：{_mask(match.group())}",
                severity="warn",
            ))

    return issues