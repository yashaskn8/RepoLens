from types import SimpleNamespace

from app.agent_tools.context import RepositorySnapshot


def test_symbol_iterator_keeps_manifest_path_and_source_order():
    def symbol(name, line, kind):
        return SimpleNamespace(name=name, start_line=line, kind=SimpleNamespace(value=kind))

    snapshot = SimpleNamespace(manifest=SimpleNamespace(files=[
        SimpleNamespace(path="z.py", symbols=[symbol("last", 1, "FUNCTION")]),
        SimpleNamespace(path=r"a\b.py", symbols=[symbol("second", 3, "FUNCTION"), symbol("first", 1, "CLASS")]),
    ]))
    result = [(path, item.name) for path, item in RepositorySnapshot.symbol_records(snapshot)]
    assert result == [("a/b.py", "first"), ("a/b.py", "second"), ("z.py", "last")]
