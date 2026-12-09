"""Bounded metadata retrieval. Rankings are navigation hints, not cause proofs."""
from collections import Counter
from dataclasses import dataclass
from fractions import Fraction
from math import log1p
import re

MAX_DOCUMENTS = 20_000
MAX_FIELD = 1024
MAX_TOKENS = 128
MAX_QUERY_TERMS = 64
CHANNEL_LIMIT = 64
RESULT_LIMIT = 20
STOP = {"py", "ts", "tsx", "js", "jsx", "src", "app", "lib", "get", "post",
        "head", "put", "patch", "delete", "http", "https", "api", "test", "tests"}


@dataclass(frozen=True)
class Document:
    node: str
    path: str
    label: str = ""
    route: str = ""


def terms(value: str) -> tuple[str, ...]:
    if not isinstance(value, str):
        return ()
    # CamelCase, acronyms and snake_case are common across repository languages.
    value = re.sub(r"([A-Z])([A-Z][a-z])", r"\1 \2", value[:MAX_FIELD])
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", value[:MAX_FIELD])
    return tuple(t for t in re.findall(r"[^\W_]+", value.casefold())[:MAX_TOKENS]
                 if 2 <= len(t) <= 128 and t not in STOP)


def tokens(doc: Document) -> tuple[str, ...]:
    return (terms(doc.label) + terms(doc.route) + terms(doc.path))[:MAX_TOKENS]


def reciprocal_rank_fusion(channels: dict[str, tuple[str, ...]]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    scores = {}
    provenance = {}
    for channel, ranking in sorted(channels.items()):
        for rank, node in enumerate(dict.fromkeys(ranking[:CHANNEL_LIMIT]), 1):
            scores[node] = scores.get(node, Fraction(0)) + Fraction(1, 60 + rank)
            provenance.setdefault(node, []).append(channel)
    return tuple((node, tuple(provenance[node])) for node in
                 sorted(scores, key=lambda n: (-scores[n], n))[:RESULT_LIMIT])


def retrieve(documents: tuple[Document, ...], seeds: tuple[str, ...],
             graph_order: tuple[str, ...]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Fuse BM25 over graph metadata, exact label/route matching, and verified navigation.

    Seed terms come only from selected evidence locations in the existing graph.
    This is not full source-text BM25, a semantic embedding, or program slicing.
    """
    if not 1 <= len(documents) <= MAX_DOCUMENTS or not 1 <= len(seeds) <= 32:
        return ()
    by_id = {doc.node: doc for doc in documents}
    if len(by_id) != len(documents) or any(seed not in by_id for seed in seeds):
        return ()
    query = {word for seed in seeds for word in tokens(by_id[seed])}
    seed_labels = {tuple(terms(by_id[seed].label)) for seed in seeds} - {()}
    seed_routes = {by_id[seed].route for seed in seeds if by_id[seed].route}
    lengths = {}
    frequencies = {}
    df = Counter()
    exact = []
    for node, doc in by_id.items():
        words = tokens(doc)
        lengths[node] = len(words)
        matched = Counter(word for word in words if word in query)
        frequencies[node] = matched
        df.update(matched.keys())
        if tuple(terms(doc.label)) in seed_labels or (doc.route and doc.route in seed_routes):
            exact.append(node)
    # Prefer rare identifiers actually observed in the corpus over alphabetical order.
    anchor_df = Counter(word for seed in set(seeds) for word in set(tokens(by_id[seed])))
    query = set(sorted((word for word in query if df[word] > anchor_df[word]),
                       key=lambda word: (df[word], word))[:MAX_QUERY_TERMS])
    avg = sum(lengths.values()) / len(documents) or 1.0
    idf = {word: log1p((len(documents) - count + 0.5) / (count + 0.5)) for word, count in df.items()}
    scores = {}
    for node, counts in frequencies.items():
        norm = 1.2 * (0.25 + 0.75 * lengths[node] / avg)
        if query.intersection(counts):
            scores[node] = sum(idf[word] * count * 2.2 / (count + norm)
                               for word, count in sorted(counts.items()) if word in query)
    # Evidence anchors are retained in graph_order, not counted as independent
    # matches by the other two channels; the channels discover related nodes.
    anchors = set(seeds)
    graph = tuple(node for node in graph_order if node in by_id)
    def diverse(ranking):
        seen = set()
        first, rest = [], []
        for node in ranking:
            path = by_id[node].path
            (rest if path in seen else first).append(node)
            seen.add(path)
        return tuple((first + rest)[:CHANNEL_LIMIT])

    lexical = diverse(sorted((node for node in scores if node not in anchors),
                             key=lambda node: (-scores[node], node)))
    structural = diverse(sorted(set(exact) - anchors,
                                key=lambda node: (-scores.get(node, 0), node)))
    return reciprocal_rank_fusion({"GRAPH": graph, "BM25_METADATA": lexical,
                                  "EXACT_METADATA": structural})
