import pytest

from app.tools import calculate, execute_tool, get_current_time


def test_calculate_basic():
    assert float(calculate("(35*12+8)/4")) == 107.0
    assert float(calculate("2 ** 10")) == 1024.0
    assert float(calculate("-3 + 5")) == 2.0


def test_calculate_rejects_code():
    with pytest.raises(ValueError):
        calculate("__import__('os').system('echo hi')")


def test_calculate_rejects_huge_power():
    with pytest.raises(ValueError):
        calculate("9 ** 999")


def test_current_time_format():
    text = get_current_time("UTC")
    assert "星期" in text
    assert "UTC" in text


def test_execute_tool_returns_error_string_instead_of_raising():
    result = execute_tool("calculate", '{"expression": "1/0"}')
    assert "工具执行失败" in result


def test_execute_tool_handles_bad_json():
    result = execute_tool("calculate", "{not json")
    assert "不是合法 JSON" in result


# ---------- word_count ----------


def test_word_count_pure_chinese():
    assert execute_tool("word_count", '{"text": "你好世界"}') == "4"


def test_word_count_pure_english():
    assert execute_tool("word_count", '{"text": "hello world foo"}') == "3"


def test_word_count_mixed():
    # 2 个汉字 + "world" + "123" = 4
    assert execute_tool("word_count", '{"text": "你好 world 123"}') == "4"


def test_word_count_contiguous_alnum_counts_once():
    # 连续的英文/数字算 1 个词
    assert execute_tool("word_count", '{"text": "abc123"}') == "1"


def test_word_count_empty_string():
    assert execute_tool("word_count", '{"text": ""}') == "0"


def test_word_count_punctuation_not_counted():
    # 标点、空格不产生词
    assert execute_tool("word_count", '{"text": "，。！？   "}') == "0"


def test_word_count_existing_tool_error_wrapping():
    # 缺少必填参数 text，应被 execute_tool 捕获成错误字符串，而不是抛异常
    result = execute_tool("word_count", "{}")
    assert "工具执行失败" in result


# ---------- search_docs ----------


def test_search_docs_returns_matching_source():
    from app.tools import search_docs

    result = search_docs("SSE 和 WebSocket 的区别", 3)
    assert "sse-streaming.md" in result or "websocket.md" in result


def test_search_docs_empty_query_raises():
    from app.tools import search_docs

    with pytest.raises(ValueError):
        search_docs("   ", 3)