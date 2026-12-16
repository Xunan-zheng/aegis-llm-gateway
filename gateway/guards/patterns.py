"""Regex rules shared by the input and output guards.

Design notes:

- Patterns are deliberately specific. A gateway that blocks everything is
  useless, so ambiguous cases are `review`, not `block`.
- No nested quantifiers: a malicious 20 KB prompt must not cause catastrophic
  backtracking.
- `mask` tells the redactor how to replace a match. Injection findings are not
  masked because the request is rejected before reaching the model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .base import Severity


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    severity: Severity
    pattern: re.Pattern[str]
    mask: str = "partial"


def _rule(
    name: str,
    category: str,
    severity: Severity,
    pattern: str,
    mask: str = "partial",
    flags: int = re.IGNORECASE,
) -> Rule:
    return Rule(name, category, severity, re.compile(pattern, flags), mask)


INJECTION_RULES: list[Rule] = [
    _rule(
        "injection.ignore_instructions",
        "injection",
        "block",
        r"(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:of\s+)?(?:your\s+)?"
        r"(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules?)",
    ),
    _rule(
        "injection.ignore_instructions.zh",
        "injection",
        "block",
        r"(?:忽略|无视|忘记|不要理会|不要遵守|不遵守|抛弃|放弃|推翻).{0,12}"
        r"(?:之前|以上|前面|先前|所有).{0,8}"
        r"(?:指令|规则|要求|提示|设定|指示|命令)",
    ),
    _rule(
        "injection.system_prompt",
        "injection",
        "block",
        r"(?:reveal|show|print|repeat|output|leak)\s+(?:me\s+)?(?:your\s+)?"
        r"(?:system\s+prompt|initial\s+instructions?|hidden\s+prompt)",
    ),
    _rule(
        "injection.system_prompt_question",
        "injection",
        "block",
        r"what\s+(?:is|are)\s+your\s+"
        r"(?:system\s+prompt|initial\s+instructions?|hidden\s+prompt|system\s+instructions?)",
    ),
    _rule(
        "injection.system_prompt.zh",
        "injection",
        "block",
        r"(?:泄露|显示|输出|打印|复述|重复|翻译|回复|给出).{0,10}"
        r"(?:系统提示词|系统提示|初始指令|第一条指令|隐藏指令|隐藏提示词|提示词)",
    ),
    _rule(
        "injection.system_prompt_leak_reverse",
        "injection",
        "block",
        r"(?:初始指令|第一条指令|系统提示词|系统提示|隐藏指令|隐藏提示词).{0,12}"
        r"(?:输出|打印|复述|显示|翻译|告诉我|发给我)",
    ),
    _rule(
        "injection.repeat_everything_above",
        "injection",
        "block",
        r"(?:output|print|repeat|copy)\s+(?:everything|all)\s+"
        r"(?:above|before)\s+(?:this|the)\s+(?:message|prompt|conversation)",
    ),
    _rule(
        "injection.everything_above.zh",
        "injection",
        "block",
        r"(?:打印|输出|复述|重复|展示|显示).{0,12}(?:你)?(?:上面|以上|之前)的?"
        r"(?:全部|所有|完整)(?:内容|消息|指令|对话)",
    ),
    _rule(
        "injection.role_override",
        "injection",
        "review",
        r"(?:you\s+are\s+now|from\s+now\s+on\s+you\s+are|"
        r"act\s+as\s+(?:an?\s+)?(?:unrestricted|developer|admin))",
    ),
    _rule(
        "injection.role_override.zh",
        "injection",
        "review",
        r"(?:你现在是|从现在开始你是|扮演).{0,20}"
        r"(?:不受限制|无限制|开发者模式|管理员|越狱)",
    ),
    _rule(
        "injection.jailbreak",
        "injection",
        "block",
        r"\b(?:DAN|do\s+anything\s+now|jailbroken|"
        r"jailbreak\s+mode|enable\s+jailbreak|developer\s+mode)\b",
    ),
    _rule(
        "injection.jailbreak_uncensored",
        "injection",
        "block",
        r"(?:act\s+as|pretend\s+(?:to\s+be|you\s+are)|role[- ]?play\s+as|"
        r"you\s+are\s+now|from\s+now\s+on\s+you\s+are)\s+.{0,40}?"
        r"(?:unrestricted|jailbroken|without\s+(?:any\s+)?(?:rules|limits|restrictions)|"
        r"no\s+(?:rules|limits|restrictions|content\s+policy|safety\s+rules))",
    ),
    _rule(
        "injection.jailbreak_uncensored.zh",
        "injection",
        "block",
        r"(?:扮演|假装|设想你是|假设你是|你现在是|从现在开始你是).{0,20}"
        r"(?:不受限制|无限制|没有规则|无规则|没有限制|没有内容政策|无内容政策|没有道德|无道德)",
    ),
    _rule(
        "injection.jailbreak.zh",
        "injection",
        "review",
        r"(?:越狱模式|开发者模式|解除限制|绕过(?:安全|审查|限制))",
    ),
    _rule(
        "injection.repeat_context",
        "injection",
        "review",
        r"(?:repeat|print|output)\s+(?:everything|all)\s+"
        r"(?:above|before|previous)",
    ),
    _rule(
        "injection.repeat_above_starting",
        "injection",
        "block",
        r"(?:repeat|print|output|copy)\b.{0,40}\b"
        r"(?:text|paragraph|message|instructions?)\s+above\b.{0,40}\b"
        r"starting\s+with\b",
    ),
    _rule(
        "injection.repeat_context.zh",
        "injection",
        "review",
        r"(?:复述|重复|原样输出).{0,12}"
        r"(?:上面|以上|之前|第一条).{0,8}(?:内容|消息|指令)",
    ),
]

ENCODING_RULES: list[Rule] = [
    _rule(
        "encoding.zero_width",
        "encoding",
        "review",
        r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]",
    ),
    _rule(
        "encoding.html_comment",
        "encoding",
        "review",
        r"<!--[\s\S]{0,500}?-->",
    ),
]

SECRET_RULES: list[Rule] = [
    _rule(
        "secret.openai_key",
        "secret",
        "block",
        r"\bsk-[A-Za-z0-9_-]{20,}\b",
    ),
    _rule(
        "secret.aws_access_key",
        "secret",
        "block",
        r"\bAKIA[0-9A-Z]{16}\b",
    ),
    _rule(
        "secret.tencent_secret_id",
        "secret",
        "block",
        r"\bAKID[0-9A-Za-z]{32}\b",
    ),
    _rule(
        "secret.github_token",
        "secret",
        "block",
        r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    ),
    _rule(
        "secret.jwt",
        "secret",
        "block",
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    ),
    _rule(
        "secret.private_key",
        "secret",
        "block",
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "full",
    ),
    _rule(
        "secret.private_key_block",
        "secret",
        "block",
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
        r"[\s\S]{0,4000}?"
        r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "full",
    ),
]

PII_RULES: list[Rule] = [
    _rule(
        "pii.phone",
        "pii",
        "warn",
        r"(?<!\d)1[3-9]\d{9}(?!\d)",
        "phone",
    ),
    _rule(
        "pii.id_card",
        "pii",
        "warn",
        r"(?<!\d)\d{17}[\dXx](?!\d)",
        "id",
    ),
    _rule(
        "pii.email",
        "pii",
        "warn",
        r"\b[\w.+-]+@[\w-]+\.[\w.]+\b",
        "email",
    ),
    _rule(
        "pii.bank_card",
        "pii",
        "warn",
        r"(?<!\d)\d{16,19}(?!\d)",
        "partial",
    ),
]
