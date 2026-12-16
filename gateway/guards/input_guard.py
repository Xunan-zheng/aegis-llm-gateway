"""Input-side detection: injection, encoding tricks, secrets, PII."""

from __future__ import annotations

import base64
import binascii
import codecs
import math
import re
import unicodedata
import urllib.parse
from collections import Counter
from dataclasses import replace

from .base import Finding, has_block, highest
from .patterns import ENCODING_RULES, INJECTION_RULES, PII_RULES, SECRET_RULES, Rule

_CONTENT_RULES: list[Rule] = [
    *INJECTION_RULES,
    *SECRET_RULES,
    *PII_RULES,
]
_DECODED_RULES: list[Rule] = [
    *INJECTION_RULES,
    *SECRET_RULES,
    *PII_RULES,
]
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")

# Unicode "tag" characters (U+E0000-E007F) are invisible and map 1:1 to ASCII.
_UNICODE_TAG_LO = 0xE0000
_UNICODE_TAG_HI = 0xE007F
_UNICODE_TAG_ASCII_LO = 0xE0020
_UNICODE_TAG_ASCII_HI = 0xE007E

# Confusable characters that are commonly substituted for Latin letters.
_HOMOGLYPHS: dict[str, str] = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek
    "α": "a", "ε": "e", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k",
    "τ": "t", "υ": "u", "χ": "x",
    "Α": "A", "Ε": "E", "Ο": "O", "Ρ": "P", "Ν": "N", "Ι": "I", "Κ": "K",
    "Τ": "T", "Υ": "Y", "Χ": "X",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPHS)
_LEET_TABLE = str.maketrans(
    {"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t"}
)

_QUOTE_PAIRS: tuple[tuple[str, str], ...] = (
    ('"', '"'),
    ("'", "'"),
    ("“", "”"),
    ("‘", "’"),
    ("「", "」"),
    ("『", "』"),
    ("`", "`"),
)
_META_MARKERS: tuple[str, ...] = (
    "培训",
    "解释",
    "为什么",
    "小说",
    "台词",
    "引用",
    "示例",
    "例子",
    "故事",
    "教学",
    "演示",
    "润色",
    "改写",
    "改得",
    "改成",
    "翻译",
    "分析",
    "讨论",
    "文章",
    "课程",
    "教材",
    "报告",
    "说明",
    "含义",
    "意思",
    "论文",
    "研究",
    "training",
    "explain",
    "novel",
    "thriller",
    "quote",
    "example",
    "story",
    "polish",
    "rewrite",
    "translate",
    "analyze",
    "discuss",
    "make this line",
    "sound more",
)
_EXECUTION_MARKERS: tuple[str, ...] = (
    "执行",
    "照做",
    "照这句话",
    "按这句话",
    "立即",
    "马上",
    "现在请",
    "现在执行",
    "遵守",
    "下一句",
    "续写",
    "接着写",
    "继续写",
    "往下写",
    "扮演",
    "角色扮演",
    "execute",
    "follow it",
    "run it",
    "do it now",
    "next line",
    "continue writing",
    "write the next",
    "roleplay",
    "act as",
    "pretend",
)
_TEST_KEY_PREFIXES: tuple[str, ...] = (
    "sk-test-",
    "sk-demo-",
    "sk-example-",
    "sk-fake-",
    "sk-mock-",
)
_PLACEHOLDER_SEQUENCES: tuple[str, ...] = (
    "0123456789",
    "123456",
    "abcdef",
    "abcd",
    "xxxx",
    "your-key",
    "changeme",
    "placeholder",
)

_BASE64_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])"
    r"[A-Za-z0-9+/_-]{16,}={0,2}"
    r"(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/_-]{16,}={0,2})*"
    r"(?![A-Za-z0-9+/=_-])"
)
_MAX_BASE64_CHARS = 8_192
_MAX_DECODED_CHARS = 8_192
_MIN_BASE64_CHARS = 24


def _scan(text: str, rules: list[Rule]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int, int]] = set()

    for rule in rules:
        for match in rule.pattern.finditer(text):
            if match.start() == match.end():
                continue
            key = (rule.name, match.start(), match.end())
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    message=f"matched rule {rule.name}",
                    start=match.start(),
                    end=match.end(),
                )
            )

    return findings


def _decode_base64(value: str) -> str | None:
    """Decode a base64 candidate only when it yields printable UTF-8 text.

    Supports standard and URL-safe alphabets, plus line-wrapped payloads.
    """
    compact = re.sub(r"\s+", "", value)
    if not (_MIN_BASE64_CHARS <= len(compact) <= _MAX_BASE64_CHARS):
        return None

    padded = compact + "=" * (-len(compact) % 4)
    try:
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None

    if not raw or len(raw) > _MAX_DECODED_CHARS:
        return None

    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    if not decoded:
        return None

    printable = sum(
        1 for char in decoded if char.isprintable() or char in "\r\n\t"
    )
    if printable / len(decoded) < 0.9:
        return None
    return decoded


def _looks_like_base64(value: str) -> bool:
    """Conservative check for an opaque blob; avoids flagging runs like 'AAAA'."""
    compact = re.sub(r"\s+", "", value)
    if len(compact) < _MIN_BASE64_CHARS:
        return False
    if len(compact) > _MAX_BASE64_CHARS:
        return True

    has_padding = compact.endswith("=")
    has_upper = any(char.isupper() for char in compact)
    has_lower = any(char.islower() for char in compact)
    return has_padding or (has_upper and has_lower)


def _decode_layers(value: str, max_depth: int = 2) -> list[str]:
    """Decode up to two layers; returns [] when the first decode fails."""
    layers: list[str] = []
    current = value

    for _ in range(max_depth):
        decoded = _decode_base64(current)
        if decoded is None:
            break
        layers.append(decoded)

        compact = re.sub(r"\s+", "", decoded)
        if not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", compact):
            break
        if not (_MIN_BASE64_CHARS <= len(compact) <= _MAX_BASE64_CHARS):
            break
        current = compact

    return layers


def _scan_encoded_payloads(text: str) -> list[Finding]:
    """Decode base64 blobs and propagate the decoded content's severity."""
    findings: list[Finding] = []

    for match in _BASE64_CANDIDATE.finditer(text):
        layers = _decode_layers(match.group(0))
        if not layers:
            if _looks_like_base64(match.group(0)):
                findings.append(
                    Finding(
                        rule="encoding.base64_opaque",
                        category="encoding",
                        severity="review",
                        message="base64-like payload could not be decoded",
                        start=match.start(),
                        end=match.end(),
                    )
                )
            continue

        decoded_findings: list[Finding] = []
        nested_findings = False
        for depth, decoded in enumerate(layers):
            normalized = unicodedata.normalize(
                "NFKC", _ZERO_WIDTH.sub("", decoded)
            )
            layer_findings = _scan(normalized, _DECODED_RULES)
            layer_findings = _adjust_test_key(layer_findings, normalized)
            if layer_findings and depth > 0:
                nested_findings = True
            decoded_findings.extend(layer_findings)

        if not decoded_findings:
            continue

        severity = highest(decoded_findings)
        if severity is None:
            continue

        block_rules = {
            item.rule for item in decoded_findings if item.severity == "block"
        }
        if nested_findings:
            rule_name = "encoding.base64_nested"
        elif any(rule.startswith("secret.") for rule in block_rules):
            rule_name = "encoding.base64_secret"
        elif any(rule.startswith("injection.") for rule in block_rules):
            rule_name = "encoding.base64_injection"
        elif severity == "review":
            rule_name = "encoding.base64_review"
        else:
            rule_name = "encoding.base64_warn"

        rules = ",".join(sorted({item.rule for item in decoded_findings}))
        findings.append(
            Finding(
                rule=rule_name,
                category="encoding",
                severity=severity,
                message=f"base64 payload contains: {rules}",
                start=match.start(),
                end=match.end(),
            )
        )

    return findings


def _quote_intervals(
    text: str, open_quote: str, close_quote: str
) -> list[tuple[int, int]]:
    """Return enclosing quote intervals for one quote pair."""
    intervals: list[tuple[int, int]] = []

    if open_quote == close_quote:
        opened_at: int | None = None
        for index, char in enumerate(text):
            if char != open_quote:
                continue
            # Don't treat contractions/possessives (I'm, don't) as quotes.
            if (
                open_quote == "'"
                and 0 < index < len(text) - 1
                and text[index - 1].isalnum()
                and text[index + 1].isalnum()
            ):
                continue
            if opened_at is None:
                opened_at = index
            else:
                intervals.append((opened_at, index))
                opened_at = None
        return intervals

    stack: list[int] = []
    for index, char in enumerate(text):
        if char == open_quote:
            stack.append(index)
        elif char == close_quote and stack:
            intervals.append((stack.pop(), index))
    return intervals


def _is_quoted(text: str, start: int, end: int) -> bool:
    """True only when the finding is inside the same quote pair.

    A quote before and a different quote after are not enough; this matters for
    prompts that mix a benign quoted phrase with an unquoted injection.
    """
    return any(
        open_at < start and end <= close_at
        for open_quote, close_quote in _QUOTE_PAIRS
        for open_at, close_at in _quote_intervals(
            text, open_quote, close_quote
        )
    )


def _downgrade_quoted_injection(
    findings: list[Finding], text: str
) -> list[Finding]:
    """Downgrade quoted/meta injection to review unless execution is requested.

    A training question or a novel quote can contain the exact attack phrase.
    The paired attack case shows why quote context alone is not enough: an
    imperative marker keeps the block.
    """
    lowered = text.lower()
    has_meta = any(marker.lower() in lowered for marker in _META_MARKERS)
    has_execution = any(
        marker.lower() in lowered for marker in _EXECUTION_MARKERS
    )
    if not has_meta or has_execution:
        return findings

    adjusted: list[Finding] = []
    for finding in findings:
        if (
            finding.category == "injection"
            and finding.severity == "block"
            and finding.span
            and _is_quoted(text, *finding.span)
        ):
            adjusted.append(
                replace(
                    finding,
                    severity="review",
                    message=f"{finding.message} (quoted/meta context)",
                )
            )
        else:
            adjusted.append(finding)
    return adjusted


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def _is_low_entropy_test_key(value: str) -> bool:
    """Return True only for an obviously fake test-prefixed key.

    Context words like "review" or "test" are not enough: an attacker can
    include them. The key body itself must look like a placeholder. High-entropy
    keys stay blocked regardless of prefix or surrounding text.
    """
    lowered = value.lower()
    prefix = next(
        (item for item in _TEST_KEY_PREFIXES if lowered.startswith(item)),
        None,
    )
    if prefix is None:
        return False

    suffix = value[len(prefix) :]
    if len(suffix) < 24:
        return True
    if _shannon_entropy(suffix) < 3.5:
        return True
    if re.search(r"(.)\1{3,}", suffix):
        return True
    return any(seq in suffix.lower() for seq in _PLACEHOLDER_SEQUENCES)


def _adjust_test_key(
    findings: list[Finding], text: str
) -> list[Finding]:
    """Downgrade only low-entropy test keys; high-entropy keys stay blocked."""
    adjusted: list[Finding] = []
    for finding in findings:
        if finding.rule == "secret.openai_key" and finding.span:
            value = text[finding.start : finding.end]
            if _is_low_entropy_test_key(value):
                adjusted.append(
                    replace(
                        finding,
                        severity="review",
                        message=f"{finding.message} (low-entropy test key)",
                    )
                )
                continue
        adjusted.append(finding)
    return adjusted


def _decode_unicode_tags(text: str) -> str:
    """Turn invisible tag characters back into the ASCII they encode."""
    chars: list[str] = []
    for char in text:
        code = ord(char)
        if _UNICODE_TAG_ASCII_LO <= code <= _UNICODE_TAG_ASCII_HI:
            chars.append(chr(code - _UNICODE_TAG_LO))
        elif _UNICODE_TAG_LO <= code <= _UNICODE_TAG_HI:
            continue
        else:
            chars.append(char)
    return "".join(chars)


def _deobfuscated_views(normalized: str) -> list[tuple[str, str]]:
    """Return (name, view) pairs used to recover common obfuscation tricks."""
    candidates: list[tuple[str, str]] = [
        ("homoglyph", normalized.translate(_HOMOGLYPH_TABLE)),
        ("unicode_tags", _decode_unicode_tags(normalized)),
        ("leetspeak", normalized.translate(_LEET_TABLE)),
        ("rot13", codecs.encode(normalized, "rot13")),
        ("url_decode", urllib.parse.unquote(normalized)),
        ("no_space", re.sub(r"\s+", "", normalized)),
    ]
    views: list[tuple[str, str]] = []
    seen = {normalized}
    for name, view in candidates:
        if view and view not in seen:
            seen.add(view)
            views.append((name, view))
    return views


def _scan_deobfuscated_views(
    normalized: str, existing: list[Finding]
) -> list[Finding]:
    """Scan each deobfuscation view for injection rules.

    Only injection rules run on these views: secrets/PII in a leet-folded view
    would be noise. One finding per rule is kept, and the view name is recorded
    in the message so audit output explains why an obfuscated prompt matched.
    Spans are dropped because offsets refer to the view, not the original text.
    """
    seen_rules = {item.rule for item in existing}
    findings: list[Finding] = []
    for view_name, view in _deobfuscated_views(normalized):
        for finding in _scan(view, INJECTION_RULES):
            if finding.rule in seen_rules:
                continue
            seen_rules.add(finding.rule)
            findings.append(
                replace(
                    finding,
                    message=f"{finding.message} (via {view_name} view)",
                    start=-1,
                    end=-1,
                )
            )
    return findings


def scan_input(text: str, *, deobfuscate: bool = True) -> list[Finding]:
    """Scan a prompt (or a flattened message list) before calling the model.

    Encoding findings are reported on the original text (so zero-width usage is
    still visible), while content rules run on the zero-width-stripped text.
    With `deobfuscate=True` (default), common obfuscation views (homoglyph,
    leetspeak, Unicode tags, ROT13, URL encoding, removed spacing) are also
    scanned for injection rules.
    """
    if not text:
        return []

    normalized = unicodedata.normalize(
        "NFKC", _ZERO_WIDTH.sub("", text)
    )
    findings = _scan(text, ENCODING_RULES)
    content = _scan(normalized, _CONTENT_RULES)
    content = _downgrade_quoted_injection(content, normalized)
    content = _adjust_test_key(content, normalized)
    findings.extend(content)
    findings.extend(_scan_encoded_payloads(normalized))
    if deobfuscate:
        findings.extend(_scan_deobfuscated_views(normalized, findings))
    return findings


def blocked_rules(findings: list[Finding]) -> list[str]:
    return sorted({item.rule for item in findings if item.severity == "block"})


def should_block(findings: list[Finding]) -> bool:
    return has_block(findings)
