"""Byte-bounded source cache for a pinned persistent intelligence snapshot."""

from collections import OrderedDict, deque
from collections.abc import Mapping
from contextlib import contextmanager

from sqlalchemy import event

from app.models.intelligence import IndexEntryModel, IndexProjectionModel, IndexSnapshotModel


@contextmanager
def retain_snapshot_metadata(index):
    """Keep bounded references to immutable tree entries and small projections."""
    if index is None or index.building:
        yield
        return
    retained = deque(maxlen=384)
    small_projections = deque(maxlen=32)

    def remember(_session, row):
        if isinstance(row, IndexEntryModel) or (
            isinstance(row, IndexSnapshotModel) and row.id == index.snapshot_id
        ):
            retained.append(row)
        elif (
            isinstance(row, IndexProjectionModel)
            and row.payload_bytes <= 16_384
            and row.tenant_id == index.tenant_id
            and row.repository_id == index.repository_id
            and row.producer_digest == index.producer
        ):
            small_projections.append(row)

    # Keep SQLAlchemy's normal identity-map and transaction semantics. Holding
    # references during this query avoids repeated loads between graph hops.
    event.listen(index.db, "loaded_as_persistent", remember)
    try:
        yield
    finally:
        event.remove(index.db, "loaded_as_persistent", remember)
        retained.clear()
        small_projections.clear()


class LazyChunks(Mapping):
    def __init__(self, index, *, max_bytes=2_097_152):
        self.index = index
        self.max_bytes = max_bytes
        self.cache = OrderedDict()
        self.cache_bytes = 0

    def __getitem__(self, chunk_id):
        if chunk_id in self.cache:
            self.cache.move_to_end(chunk_id)
            return self.cache[chunk_id]
        chunk = self.index.load_chunk(chunk_id)
        if chunk is None:
            raise KeyError(chunk_id)
        size = len(chunk.content.encode("utf-8"))
        while self.cache and self.cache_bytes + size > self.max_bytes:
            _, removed = self.cache.popitem(last=False)
            self.cache_bytes -= len(removed.content.encode("utf-8"))
        if size <= self.max_bytes:
            self.cache[chunk_id] = chunk
            self.cache_bytes += size
        return chunk

    def __iter__(self):
        # Only the active working set can be enumerated. Discovery of source
        # must go through a bounded persistent query, never Mapping.values().
        return iter(tuple(self.cache))

    def __len__(self):
        return len(self.cache)
