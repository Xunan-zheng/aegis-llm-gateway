from app.history import estimate_messages_tokens, estimate_tokens, trim_messages


def test_estimate_tokens_counts_cjk_higher():
    assert estimate_tokens("你好，世界") >= 3
    assert estimate_tokens("hello world") >= 2
    assert estimate_tokens("") == 1


def test_trim_keeps_system_and_latest_message():
    messages = [{"role": "system", "content": "系统规则"}]
    for i in range(6):
        messages.append({"role": "user", "content": f"这是第{i}条用户消息，内容稍微长一点用来消耗预算。"})
        messages.append({"role": "assistant", "content": f"这是第{i}条助手回复，也写长一点。"})

    trimmed, dropped = trim_messages(messages, budget=80)

    assert dropped > 0
    assert trimmed[0] == messages[0]
    assert trimmed[-1] == messages[-1]
    assert any("省略" in m["content"] for m in trimmed if m["role"] == "system")


def test_trim_noop_when_within_budget():
    messages = [
        {"role": "system", "content": "规则"},
        {"role": "user", "content": "你好"},
    ]
    trimmed, dropped = trim_messages(messages, budget=1000)

    assert dropped == 0
    assert trimmed == messages


def test_trim_never_drops_the_current_question():
    messages = [{"role": "user", "content": "很长的当前问题" * 200}]
    trimmed, dropped = trim_messages(messages, budget=10)

    assert dropped == 0
    assert trimmed == messages
    assert estimate_messages_tokens(trimmed) > 10
