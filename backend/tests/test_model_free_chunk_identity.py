"""Exact duplicate chunk identities must not consume bounds or collide in storage."""
from app.indexing.chunker import chunk_file, unique_chunkable_symbols
from app.ingestion.schemas import FileEntry, ParsedSymbol, SymbolKind


def test_duplicate_anonymous_class_chunks_deduplicate_before_limits():
    repeated = ParsedSymbol(name="anonymous", kind=SymbolKind.CLASS, start_line=1, end_line=1)
    distinct = ParsedSymbol(name="anonymous", kind=SymbolKind.CLASS, start_line=2, end_line=2)
    source = "const A = class {};\nconst B = class {};\n"
    file = FileEntry(path="module.ts", language="typescript", lines_count=2,
                     symbols=[repeated, repeated.model_copy(), distinct])
    chunks = chunk_file(file, "a" * 40, source, max_chunks=2)
    assert len(unique_chunkable_symbols(file)) == 2
    assert [(item.start_line, item.end_line) for item in chunks] == [(1, 1), (2, 2)]
    assert len({item.chunk_id for item in chunks}) == 2


def test_duplicate_chunk_does_not_consume_byte_budget():
    first = ParsedSymbol(name="anonymous", kind=SymbolKind.CLASS, start_line=1, end_line=1)
    second = ParsedSymbol(name="anonymous", kind=SymbolKind.CLASS, start_line=2, end_line=2)
    source = "class {}\nclass {}"
    file = FileEntry(path="module.ts", language="typescript", lines_count=2,
                     symbols=[first, first.model_copy(), second])
    chunks = chunk_file(file, "a" * 40, source, max_content_bytes=16)
    assert len(chunks) == 2
    assert {item.start_line for item in chunks} == {1, 2}
