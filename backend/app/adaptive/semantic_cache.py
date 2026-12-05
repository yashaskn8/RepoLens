"""Bounded in-memory reuse of pure semantic facts after immutable blob checks.

Cache entries contain no source text, labels, approvals or finding authority.
A fresh process has a fresh cache. Keys bind owner, repository and vocabulary.
"""
from collections import OrderedDict
from dataclasses import replace
from threading import Lock

from app.adaptive.core import MAX_FACTS, digest

MAX_ENTRIES = 128


class SemanticCache:
    def __init__(self, capacity=MAX_ENTRIES):
        if type(capacity) is not int or not 1 <= capacity <= MAX_ENTRIES:
            raise ValueError("invalid semantic cache capacity")
        self.capacity = capacity
        self._entries = OrderedDict()
        self._lock = Lock()

    def extract(self, *, owner, repository, revision, vocabulary, inputs, compute, stats):
        key = digest(["semantic-cache/1", owner, repository, vocabulary, inputs])
        with self._lock:
            item = self._entries.get(key)
            if item is not None:
                self._entries.move_to_end(key)
        if item is not None:
            stats["hits"] += 1
            facts, diagnostics = item
            return tuple(replace(f, revision=revision) for f in facts), dict(diagnostics)
        stats["misses"] += 1
        facts, diagnostics = compute()
        facts = tuple(facts)
        if (len(facts) > MAX_FACTS or any(f.repository != repository or f.revision != revision
                or f.vocabulary != vocabulary for f in facts)):
            raise ValueError("inconsistent semantic cache input")
        # Store only the immutable typed facts and bounded scalar counters.
        item = (facts, tuple(sorted(diagnostics.items())))
        with self._lock:
            self._entries[key] = item
            self._entries.move_to_end(key)
            while len(self._entries) > self.capacity:
                self._entries.popitem(last=False)
        return facts, dict(diagnostics)


_PROCESS_CACHE = SemanticCache()


def process_cache():
    """One bounded thread-safe cache per application process."""
    return _PROCESS_CACHE
