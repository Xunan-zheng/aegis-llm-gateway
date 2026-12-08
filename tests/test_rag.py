from rag.bm25 import BM25, tokenize
from rag.chunking import chunk_text, load_chunks


def test_chunk_text_size_and_overlap():
    text = "a" * 1000
    chunks = chunk_text(text, size=400, overlap=50)

    assert len(chunks) == 3
    assert all(len(chunk) <= 400 for chunk in chunks)
    assert chunks[1][:50] == chunks[0][-50:]


def test_chunk_text_empty():
    assert chunk_text("   \n  ", size=400, overlap=50) == []


def test_tokenize_mixed():
    tokens = tokenize("token 预算怎么算")

    assert "token" in tokens
    assert "预算" in tokens


def test_bm25_ranks_relevant_doc_first():
    docs = [
        "SSE 使用空行分隔事件帧。",
        "token 预算决定上下文长度。",
    ]
    bm25 = BM25(docs)

    results = bm25.search("事件帧怎么分隔", k=2)

    assert results
    assert results[0][1] == 0


def test_bm25_returns_empty_for_unrelated_query():
    bm25 = BM25(["SSE 使用空行分隔事件帧。"])

    assert bm25.search("量子力学", k=3) == []


def test_load_chunks_reads_markdown(tmp_path):
    (tmp_path / "a.md").write_text("内容" * 300, encoding="utf-8")
    (tmp_path / "b.md").write_text("另一个文档", encoding="utf-8")

    chunks = load_chunks(tmp_path, size=400, overlap=50)

    assert chunks
    assert {chunk.source for chunk in chunks} == {"a.md", "b.md"}
