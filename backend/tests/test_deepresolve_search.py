from app.agent_runtime.deepresolve_search import Link, search


def run(graph, **kwargs):
    return search(snapshot="s1", expected_snapshot="s1", adjacency=graph,
                  seeds=("a",), **kwargs)


def test_rank_and_provenance():
    graph = {"a": (Link("b", "IMPORTS", "e1"), Link("c", "CALLS", "e2")),
             "b": (), "c": (Link("d", "CALLS", "e3"),), "d": ()}
    result = run(graph)
    assert [c.node for c in result.candidates] == ["a", "c", "d", "b"]
    assert [link.evidence_id for link in result.candidates[2].trail] == ["e2", "e3"]
    assert result == run({**graph, "a": tuple(reversed(graph["a"]))})


def test_snapshot_and_unknown_seed():
    assert search(snapshot="old", expected_snapshot="new", adjacency={"a": ()},
                  seeds=("a",)).limitations == ("SNAPSHOT_MISMATCH",)
    assert run({"b": ()}).limitations == ("UNAUTHORIZED_SEED",)


def test_unsupported_links():
    result = run({"a": (Link("b", "CALLS", ""), Link("x", "CALLS", "e"),
                        Link("b", "INVENTED", "e")), "b": ()})
    assert [c.node for c in result.candidates] == ["a"]
    assert result.limitations == ("UNSUPPORTED_LINK",)


def test_cycles():
    result = run({"a": (Link("b", "CALLS", "1"),), "b": (Link("a", "CALLS", "2"),)})
    assert [c.node for c in result.candidates] == ["a", "b"]
    assert result.edges_examined == 2


def test_limits():
    graph = {"a": (Link("b", "CALLS", "1"), Link("c", "CALLS", "2")), "b": (), "c": ()}
    assert run(graph, max_edges=1).limitations == ("EDGE_BUDGET",)
    assert run(graph, max_depth=0).limitations == ("DEPTH_BUDGET",)
    assert run(graph, max_nodes=1).limitations == ("NODE_BUDGET",)
    assert run(graph, max_edges=1).edges_examined == 0


def test_shallow_alternative_retained():
    graph = {"a": (Link("b", "CALLS", "1"), Link("c", "IMPORTS", "2")),
             "b": (Link("c", "CALLS", "3"),), "c": (Link("d", "CALLS", "4"),), "d": ()}
    assert "d" in {c.node for c in run(graph, max_depth=2).candidates}


def test_dominated_cycles_do_not_consume_expansion_budget():
    graph = {"a": (Link("b", "CALLS", "1"), Link("c", "IMPORTS", "2")),
             "b": (Link("a", "CALLS", "3"), Link("c", "IMPORTS", "4")),
             "c": (Link("d", "CALLS", "5"),), "d": ()}
    result = run(graph, max_nodes=4)
    assert {c.node for c in result.candidates} == {"a", "b", "c", "d"}
    assert "NODE_BUDGET" not in result.limitations

def test_seed_is_never_revisited_at_higher_cost():
    graph = {"a": (Link("b", "CALLS", "1"),), "b": (Link("a", "CALLS", "2"),)}
    result = search(snapshot="s1", expected_snapshot="s1", adjacency=graph,
                    seeds=("a", "b"), max_nodes=2)
    assert result.limitations == ()
    assert result.edges_examined == 2
