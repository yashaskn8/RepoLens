from app.agent_runtime.deepresolve_hybrid import Document, retrieve, reciprocal_rank_fusion, terms


def test_fusion_agreement_and_unique_votes():
    assert reciprocal_rank_fusion({"A": ("a", "b"), "B": ("b", "c")})[0] == ("b", ("A", "B"))
    assert reciprocal_rank_fusion({"A": ("a", "a", "b")}) == (("a", ("A",)), ("b", ("A",)))


def test_code_tokenization():
    assert terms("getUserProfile.py") == ("user", "profile")
    assert terms("user_profile.ts") == ("user", "profile")


def test_disconnected_relevant_metadata_and_determinism():
    docs = (Document("seed", "client/profile.ts", "userProfile", "/profile"),
            Document("target", "server/profile.py", "user_profile", "/profile"),
            Document("neighbor", "common/util.py", "utility"),
            Document("noise", "other.py", "unrelated"))
    result = retrieve(docs, ("seed",), ("seed", "neighbor"))
    assert result == retrieve(tuple(reversed(docs)), ("seed",), ("seed", "neighbor"))
    assert result[0] == ("target", ("BM25_METADATA", "EXACT_METADATA"))
    assert "noise" not in dict(result)
    assert dict(result)["neighbor"] == ("GRAPH",)


def test_missing_and_duplicate_documents():
    doc = Document("a", "a.py")
    assert retrieve((doc,), ("b",), ("a",)) == ()
    assert retrieve((doc, doc), ("a",), ("a",)) == ()
    assert retrieve((doc,), (), ("a",)) == ()


def test_budgets_and_unknown_graph_nodes():
    docs = (Document("seed", "user.py", "user"),) + tuple(
        Document(str(i), "user.py", "user") for i in range(100))
    result = retrieve(docs, ("seed",), ("unknown", "seed"))
    assert len(result) == 20
    assert "unknown" not in dict(result)
    assert retrieve((docs[0],) * 20_001, ("seed",), ()) == ()


def test_no_query_overlap_does_not_invent_candidates():
    assert retrieve((Document("seed", "a.py"), Document("b", "b.py")), ("seed",), ("seed",)) == (("seed", ("GRAPH",)),)


def test_frozen_metadata_retrieval_cases():
    # Synthetic labels are fixed independently of the ranker. These cases
    # measure navigation only; they are not a real-repository benchmark.
    cases = [
        ("profile", "userProfile", "/profile", ("seed", "noise")),
        ("invoice", "invoiceTotal", "/invoice", ("seed", "target")),
        ("inventory", "inventoryCount", "", ("seed", "noise")),
    ]
    baseline_hits = hybrid_hits = 0
    for name, label, route, graph in cases:
        docs = (Document("seed", f"client/{name}.ts", label, route),
                Document("target", f"server/{name}.py", label, route),
                Document("noise", "unrelated.py", "unrelated"))
        baseline_hits += "target" in graph[:20]
        ranked = retrieve(docs, ("seed",), graph)
        hybrid_hits += "target" in dict(ranked)
    assert baseline_hits == 1 and hybrid_hits == 3


def test_retrieval_does_not_call_external_services(monkeypatch):
    import socket
    import subprocess

    def forbidden(*args, **kwargs):
        raise AssertionError("External execution is forbidden")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    docs = (Document("seed", "client/profile.ts", "userProfile"),
            Document("target", "server/profile.py", "userProfile"))
    assert "target" in dict(retrieve(docs, ("seed",), ("seed",)))
