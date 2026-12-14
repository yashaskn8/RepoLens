"""Bounded passive Git object reads. No worktree programs or filters execute."""

import hashlib
import os
import re
import subprocess
import threading
import time
from collections import OrderedDict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass


class InventoryBound(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class TreeEntry:
    mode: str
    kind: str
    object_id: str
    name: str


class GitInventory:
    _MAX_TREE_CACHE = 256
    _MAX_TREE_CACHE_ENTRIES = 4096
    _MAX_TREE_OBJECT_BYTES = 32 * 1024 * 1024

    def __init__(self, repo_dir: str, *, timeout: float = 20, max_record_bytes: int = 8192):
        self.repo_dir = repo_dir
        self.timeout = timeout
        self.max_record_bytes = max_record_bytes
        self._batch_process = None
        self._batch_lock = threading.Lock()
        self._op_deadline: float | None = None
        self._watchdog_stop = threading.Event()
        self._watchdog_thread: threading.Thread | None = None
        self._tree_cache: OrderedDict[str, tuple[tuple[TreeEntry, ...], dict[str, TreeEntry]]] = OrderedDict()
        self._tree_cache_entries = 0

    def _ensure_watchdog_locked(self) -> None:
        if self._watchdog_thread is not None and self._watchdog_thread.is_alive():
            return
        self._watchdog_stop.clear()

        def _watch() -> None:
            while not self._watchdog_stop.wait(0.25):
                deadline = self._op_deadline
                proc = self._batch_process
                if deadline is not None and proc is not None and time.monotonic() >= deadline:
                    try:
                        proc.kill()
                    except OSError:
                        pass

        thread = threading.Thread(target=_watch, name="git-inventory-watchdog", daemon=True)
        thread.start()
        self._watchdog_thread = thread

    def _open(self, *args: str, input_pipe: bool = False):
        # A passive object reader must never use ambient repository pointers,
        # object alternates, or a promisor remote.
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0",
                   GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
        return subprocess.Popen(
            ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
             "-c", "core.pager=cat", *args], cwd=self.repo_dir, env=env,
            stdin=subprocess.PIPE if input_pipe else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )

    def _close_batch_locked(self) -> None:
        self._op_deadline = None
        process, self._batch_process = self._batch_process, None
        if process is None:
            return
        try:
            if process.stdin is not None:
                process.stdin.close()
            process.wait(timeout=1)
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
            process.wait()
        finally:
            if process.stdout is not None:
                process.stdout.close()

    def close(self) -> None:
        self._watchdog_stop.set()
        with self._batch_lock:
            self._close_batch_locked()
            self._tree_cache.clear()
            self._tree_cache_entries = 0
        thread, self._watchdog_thread = self._watchdog_thread, None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=0.5)

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    @staticmethod
    def validate_oid(value: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", value):
            raise InventoryBound("invalid immutable Git object identity")
        return value

    def _read_object_raw(self, oid: str, *, kind: str, max_bytes: int, content_digest: str | None = None) -> bytes:
        self.validate_oid(oid)
        if kind not in {"blob", "tree", "commit"}:
            raise InventoryBound("unsupported Git object kind")
        with self._batch_lock:
            process = self._batch_process
            if process is None or process.poll() is not None:
                self._close_batch_locked()
                process = self._open("cat-file", "--batch", input_pipe=True)
                self._batch_process = process
                self._ensure_watchdog_locked()
            self._op_deadline = time.monotonic() + self.timeout
            try:
                process.stdin.write((oid + "\n").encode("ascii"))
                process.stdin.flush()
                header = process.stdout.readline(256)
                if not header.endswith(b"\n"):
                    raise InventoryBound("object_unavailable_or_timeout")
                fields = header.rstrip(b"\n").split(b" ")
                if len(fields) != 3:
                    raise InventoryBound("object_unavailable_or_timeout")
                returned_oid, returned_kind, raw_size = fields
                try:
                    object_size = int(raw_size)
                except ValueError as exc:
                    raise InventoryBound("object_unavailable_or_timeout") from exc
                if (returned_oid.decode("ascii") != oid or returned_kind.decode("ascii") != kind
                        or object_size < 0):
                    raise InventoryBound("object_identity_mismatch")
                if object_size > max_bytes:
                    raise InventoryBound("object_byte_limit")
                if content_digest is None:
                    payload = process.stdout.read(object_size)
                else:
                    if kind != "blob" or object_size != max_bytes:
                        raise InventoryBound("object_identity_mismatch")
                    git_digest = hashlib.new("sha1" if len(oid) == 40 else "sha256")
                    git_digest.update(f"blob {object_size}\0".encode("ascii"))
                    source_digest = hashlib.sha256()
                    chunks = bytearray()
                    while len(chunks) < object_size:
                        chunk = process.stdout.read(min(16_384, object_size - len(chunks)))
                        if not chunk:
                            raise InventoryBound("object_unavailable_or_timeout")
                        git_digest.update(chunk)
                        source_digest.update(chunk)
                        chunks.extend(chunk)
                    if git_digest.hexdigest() != oid or source_digest.hexdigest() != content_digest:
                        raise InventoryBound("object_digest_mismatch")
                    payload = bytes(chunks)
                delimiter = process.stdout.read(1)
                if len(payload) != object_size or delimiter != b"\n":
                    raise InventoryBound("object_unavailable_or_timeout")
                return payload
            except (InventoryBound, OSError, UnicodeError):
                self._close_batch_locked()
                raise
            finally:
                self._op_deadline = None

    def read_object(self, oid: str, *, kind: str, max_bytes: int) -> bytes:
        return self._read_object_raw(oid, kind=kind, max_bytes=max_bytes)

    def read_attested_blob(self, oid: str, *, size: int, sha256: str) -> bytes:
        return self._read_object_raw(oid, kind="blob", max_bytes=size, content_digest=sha256)

    def read_verified_object(self, oid: str, *, kind: str, max_bytes: int) -> bytes:
        return self._verify_identity(self.read_object(oid, kind=kind, max_bytes=max_bytes), oid, kind)

    @staticmethod
    def _verify_identity(raw: bytes, oid: str, kind: str) -> bytes:
        digest = hashlib.new("sha1" if len(oid) == 40 else "sha256")
        digest.update(f"{kind} {len(raw)}\0".encode("ascii"))
        digest.update(raw)
        if digest.hexdigest() != oid:
            raise InventoryBound("object_digest_mismatch")
        return raw

    def _load_tree(self, tree_oid: str) -> tuple[tuple[TreeEntry, ...], dict[str, TreeEntry]]:
        self.validate_oid(tree_oid)
        cached = self._tree_cache.get(tree_oid)
        if cached is not None:
            self._tree_cache.move_to_end(tree_oid)
            return cached
        # Metadata traversal stays separate from source-payload reads even
        # when both are authenticated by their Git object ID.
        raw = self._read_object_raw(tree_oid, kind="tree", max_bytes=self._MAX_TREE_OBJECT_BYTES)
        self._verify_identity(raw, tree_oid, "tree")
        oid_bytes = len(tree_oid) // 2
        entries_list: list[TreeEntry] = []
        entry_map: dict[str, TreeEntry] = {}
        pos = 0
        total = len(raw)
        while pos < total:
            space = raw.find(b" ", pos)
            if space < 0:
                raise InventoryBound("inventory_incomplete_or_timeout")
            nul = raw.find(b"\0", space + 1)
            if nul < 0 or nul + 1 + oid_bytes > total:
                raise InventoryBound("inventory_incomplete_or_timeout")
            if nul - pos > self.max_record_bytes:
                raise InventoryBound("inventory_record_limit")
            mode_str = raw[pos:space].decode("ascii")
            if len(mode_str) == 5:
                mode_str = "0" + mode_str
            if mode_str == "040000":
                kind = "tree"
            elif mode_str == "160000":
                kind = "commit"
            else:
                kind = "blob"
            name = raw[space + 1:nul].decode("utf-8", errors="strict")
            if not name or name in {".", ".."} or any(c in name for c in "/\\\x00") or len(name) > 1024:
                raise InventoryBound("unsupported_path_identity")
            child_oid = self.validate_oid(raw[nul + 1:nul + 1 + oid_bytes].hex())
            item = TreeEntry(mode_str, kind, child_oid, name)
            entries_list.append(item)
            entry_map[name] = item
            pos = nul + 1 + oid_bytes
        result = (tuple(entries_list), entry_map)
        self._tree_cache[tree_oid] = result
        self._tree_cache_entries += len(entries_list)
        while len(self._tree_cache) > 1 and (
            len(self._tree_cache) > self._MAX_TREE_CACHE
            or self._tree_cache_entries > self._MAX_TREE_CACHE_ENTRIES
        ):
            _, evicted = self._tree_cache.popitem(last=False)
            self._tree_cache_entries = max(0, self._tree_cache_entries - len(evicted[0]))
        return result

    def root_tree(self, commit_sha: str) -> str:
        self.validate_oid(commit_sha)
        try:
            raw = self._read_object_raw(commit_sha, kind="commit", max_bytes=262_144)
            first_line = raw.split(b"\n", 1)[0]
            if first_line.startswith(b"tree "):
                return self.validate_oid(first_line[5:].decode("ascii").strip())
        except (InventoryBound, UnicodeError):
            pass
        process = self._open("rev-parse", "--verify", commit_sha + "^{tree}")
        try:
            out, _ = process.communicate(timeout=self.timeout)
            if process.returncode or len(out) > 128:
                raise InventoryBound("immutable_root_unavailable")
            return self.validate_oid(out.decode("ascii").strip())
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    @staticmethod
    def validate_path(path: str) -> str:
        if (not path or path.startswith("/")
                or any(part in {"", ".", ".."} for part in path.split("/"))
                or "\\" in path or "\x00" in path):
            raise InventoryBound("unsupported_path_identity")
        return path

    def path_entry(self, tree_oid: str, path: str) -> TreeEntry | None:
        """Exact immutable lookup over cached Git tree objects; zero ls-tree spawns."""
        self.validate_oid(tree_oid)
        self.validate_path(path)
        parts = path.split("/")
        current_oid = tree_oid
        for idx, part in enumerate(parts):
            _, entry_map = self._load_tree(current_oid)
            item = entry_map.get(part)
            if item is None:
                return None
            if idx == len(parts) - 1:
                return TreeEntry(item.mode, item.kind, item.object_id, path)
            if item.kind != "tree":
                return None
            current_oid = item.object_id
        return None

    def path_entries(self, tree_oid: str, paths: Sequence[str], *,
                     max_batch_paths: int = 64, max_batch_chars: int = 8192) -> dict[str, TreeEntry]:
        """Exact immutable path lookup over cached Git tree objects; zero ls-tree spawns."""
        self.validate_oid(tree_oid)
        found: dict[str, TreeEntry] = {}
        seen: set[str] = set()
        for path in paths:
            self.validate_path(path)
            if path in seen:
                continue
            seen.add(path)
            item = self.path_entry(tree_oid, path)
            if item is not None:
                found[path] = item
        return found

    def entries(self, tree_oid: str) -> Iterator[TreeEntry]:
        items, _ = self._load_tree(tree_oid)
        yield from items
