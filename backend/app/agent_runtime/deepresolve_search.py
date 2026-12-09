"""Experimental zero-model, bounded evidence navigation; not a verifier.

Inputs must be server-owned, snapshot-bound projections, never client graphs.
Search scores prioritize inspection; they do not establish causality or absence.
"""
from dataclasses import dataclass
from heapq import heappop, heappush
from typing import Mapping


@dataclass(frozen=True)
class Link:
    target: str
    relationship: str
    evidence_id: str


@dataclass(frozen=True)
class Candidate:
    node: str
    cost: int
    trail: tuple[Link, ...]
    seed: str


@dataclass(frozen=True)
class SearchResult:
    candidates: tuple[Candidate, ...]
    edges_examined: int
    limitations: tuple[str, ...]


# Costs are a scheduling heuristic, not probabilities or causal weights.
_COST = {"CALLS": 1, "MATCHES_ROUTE": 1, "EXPOSES_ROUTE": 1,
         "REQUESTS_ROUTE": 1, "CONTAINS": 2, "IMPORTS": 3,
         "DEPENDS_ON": 3, "TESTS": 3}


def search(*, snapshot: str, expected_snapshot: str,
           adjacency: Mapping[str, tuple[Link, ...]], seeds: tuple[str, ...],
           max_nodes: int = 24, max_edges: int = 128,
           max_depth: int = 4) -> SearchResult:
    """Best-first expansion of known links, with bounded work and abstention.

    Adjacency includes every authorized node (leaves have empty tuples).
    Each link must be issued by the evidence authority for this snapshot.
    Directions must be projected explicitly by the trusted caller.
    """
    if not snapshot or snapshot != expected_snapshot:
        return SearchResult((), 0, ("SNAPSHOT_MISMATCH",))
    if not (1 <= max_nodes <= 128 and 1 <= max_edges <= 1024
            and 0 <= max_depth <= 8 and 1 <= len(seeds) <= 32):
        raise ValueError("Search budget or seed count is out of range.")
    if any(seed not in adjacency for seed in seeds):
        return SearchResult((), 0, ("UNAUTHORIZED_SEED",))
    # Depth is part of the state: a cheap deep path must not suppress a
    # shallower path which can still reach additional evidence.
    queue = []
    best = {}
    # Non-dominated (depth, cost) labels per node. Positive edge costs mean
    # a repeated node can never improve a path; no path-dependent pruning.
    labels = {}
    serial = 0
    for seed in sorted(set(seeds)):
        best[(seed, 0)] = 0
        labels[seed] = {0: 0}
        heappush(queue, (0, 0, seed, serial, seed, ()))
        serial += 1
    found = {}
    examined = 0
    expanded = 0
    limitations = set()
    while queue:
        cost, depth, node, _, seed, trail = heappop(queue)
        if best.get((node, depth)) != cost:
            continue
        if expanded >= max_nodes:
            limitations.add("NODE_BUDGET")
            break
        expanded += 1
        if node not in found:
            found[node] = Candidate(node, cost, trail, seed)
        links = adjacency[node]
        if depth == max_depth:
            if links:
                limitations.add("DEPTH_BUDGET")
            continue
        if len(links) > max_edges - examined:
            # Do not sort or materialize a potentially enormous frontier.
            limitations.add("EDGE_BUDGET")
            continue
        examined += len(links)
        for link in sorted(links, key=lambda e: (e.target, e.relationship, e.evidence_id)):
            if (link.target not in adjacency or not link.evidence_id
                    or link.relationship not in _COST):
                limitations.add("UNSUPPORTED_LINK")
                continue
            new_cost = cost + _COST[link.relationship]
            state = (link.target, depth + 1)
            previous = labels.setdefault(link.target, {})
            if any(d <= depth + 1 and c <= new_cost for d, c in previous.items()):
                continue
            for d, c in tuple(previous.items()):
                if d >= depth + 1 and c >= new_cost:
                    del previous[d]
                    best.pop((link.target, d), None)
            previous[depth + 1] = new_cost
            best[state] = new_cost
            heappush(queue, (new_cost, depth + 1, link.target, serial,
                             seed, trail + (link,)))
            serial += 1
    return SearchResult(tuple(found.values()), examined, tuple(sorted(limitations)))
