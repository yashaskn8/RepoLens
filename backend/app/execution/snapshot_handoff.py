"""Bounded, digest-pinned source-only handoff for isolated staging workers.

This format is not a Git repository, authorization token or storage service.
The trusted controller must independently bind tenant, job, repository, commit
and the returned digest to its durable record before scheduling consumption.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from uuid import UUID
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo
from zlib import compress

from app.ingestion.git_inventory import GitInventory

MAX_FILES = 5000
MAX_FILE_BYTES = 1024 * 1024
MAX_SOURCE_BYTES = 50 * 1024 * 1024
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_TREE_ENTRIES = 20000
MAX_GIT_OBJECT_BYTES = 8 * 1024 * 1024
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_REPOSITORY = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git\Z")


class HandoffError(ValueError):
    """Invalid, incomplete or mismatched source artifact."""


def identity(tenant: str, job: str, repository: str, commit: str) -> dict:
    for value in (tenant, job):
        try:
            if not isinstance(value, str) or str(UUID(value)) != value:
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            raise HandoffError("Invalid handoff identity") from None
    if (not isinstance(repository, str) or not isinstance(commit, str)
            or not _REPOSITORY.fullmatch(repository) or not _SHA.fullmatch(commit)):
        raise HandoffError("Invalid repository or commit")
    if any(p in {".", "..", ".git", "..git"} for p in repository.split("/")[-2:]):
        raise HandoffError("Invalid repository identity")
    return {"tenant": tenant, "job": job, "repository": repository, "commit": commit}


def _path(path: str) -> str:
    if not isinstance(path, str) or not path or len(path.encode("utf-8")) > 2048:
        raise HandoffError("Unsupported source path")
    parts = path.split("/")
    if (len(parts) > 32 or any(not p or p in {".", ".."} or p.casefold() == ".git"
                               or len(p.encode("utf-8")) > 255 for p in parts)
            or any(ord(c) < 32 or ord(c) == 127 or c in "\\:" for c in path)):
        raise HandoffError("Unsupported source path")
    return path


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise HandoffError("Duplicate manifest key")
        result[key] = value
    return result


def _register_path(path: str, files: set[str], directories: set[str], spelling: dict[str, str]) -> None:
    """Reject ambiguous case aliases and file/directory collisions."""
    parts = path.split("/")
    for index in range(1, len(parts) + 1):
        prefix = "/".join(parts[:index])
        key = prefix.casefold()
        if key in spelling and spelling[key] != prefix:
            raise HandoffError("Ambiguous source path")
        spelling[key] = prefix
        if index < len(parts):
            if key in files:
                raise HandoffError("File/directory collision")
            directories.add(key)
        else:
            if key in files or key in directories:
                raise HandoffError("Duplicate or conflicting source path")
            files.add(key)


def _blob_sha(data: bytes) -> str:
    return hashlib.sha1(_git_object("blob", data), usedforsecurity=False).hexdigest()


def _git_object(kind: str, data: bytes) -> bytes:
    return f"{kind} {len(data)}\0".encode("ascii") + data


def _json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def _write(z: ZipFile, name: str, data: bytes) -> None:
    # Stable timestamps, stored data and regular-file metadata.
    info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = ZIP_STORED
    info.create_system = 3
    info.external_attr = 0o100400 << 16
    z.writestr(info, data)


def publish_snapshot(repository_dir: str, binding: dict, output: Path, *, include_git: bool = False) -> dict:
    """Export exact tracked regular blobs, never repository files or symlinks."""
    if identity(**binding) != binding:
        raise HandoffError("Invalid binding")
    output = Path(output)
    if output.exists():
        raise HandoffError("Artifact already exists")
    inventory = GitInventory(repository_dir)
    records, total, omitted, visited = [], 0, 0, 0
    paths, directories, spelling = set(), set(), {}
    objects = {}
    git_bytes = 0
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".handoff-", delete=False) as f:
            temp = Path(f.name)
        with ZipFile(temp, "w", compression=ZIP_STORED, allowZip64=False) as z:
            def include_object(kind: str, oid: str) -> None:
                nonlocal git_bytes
                if not include_git or oid in objects:
                    return
                data = inventory.read_object(oid, kind=kind, max_bytes=MAX_GIT_OBJECT_BYTES - git_bytes)
                if hashlib.sha1(_git_object(kind, data), usedforsecurity=False).hexdigest() != oid:
                    raise HandoffError("Git object identity mismatch")
                git_bytes += len(data)
                _write(z, "git/" + oid, data)
                objects[oid] = kind

            def walk(tree: str, prefix: str = "") -> None:
                nonlocal total, omitted, visited
                include_object("tree", tree)
                for entry in inventory.entries(tree):
                    visited += 1
                    if visited > MAX_TREE_ENTRIES:
                        raise HandoffError("Tree entry budget exceeded")
                    path = _path(prefix + entry.name)
                    if entry.kind == "tree" and entry.mode == "040000":
                        walk(entry.object_id, path + "/")
                        continue
                    if entry.kind != "blob" or entry.mode not in {"100644", "100755"}:
                        # Git links and symlinks are never materialized.
                        if entry.kind == "blob" and entry.mode == "120000":
                            include_object("blob", entry.object_id)
                        omitted += 1
                        continue
                    if len(records) >= MAX_FILES or path in paths:
                        raise HandoffError("File budget or identity violation")
                    data = inventory.read_object(entry.object_id, kind="blob", max_bytes=MAX_FILE_BYTES)
                    if _blob_sha(data) != entry.object_id:
                        raise HandoffError("Git blob identity mismatch")
                    total += len(data)
                    if total > MAX_SOURCE_BYTES:
                        raise HandoffError("Source byte budget exceeded")
                    _register_path(path, paths, directories, spelling)
                    records.append({"path": path, "bytes": len(data),
                                    "sha256": hashlib.sha256(data).hexdigest(),
                                    "git_blob": entry.object_id})
                    _write(z, "source/" + path, data)
            include_object("commit", binding["commit"])
            walk(inventory.root_tree(binding["commit"]))
            manifest = {"version": 2 if include_git else 1, "identity": binding,
                        "coverage": "PARTIAL" if omitted else "REGULAR_BLOBS_ONLY",
                        "omitted_entries": omitted, "files": records}
            if include_git:
                manifest["git_objects"] = objects
            encoded = _json(manifest)
            if len(encoded) > MAX_MANIFEST_BYTES:
                raise HandoffError("Manifest budget exceeded")
            _write(z, "manifest.json", encoded)
        if temp.stat().st_size > MAX_BUNDLE_BYTES:
            raise HandoffError("Bundle budget exceeded")
        with temp.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        # Atomic, no-replacement publication on the same operator-owned volume.
        if os.name == "posix":
            os.chmod(temp, 0o400)
        os.link(temp, output)
        return {"identity": binding, "sha256": digest, "files": len(records),
                "source_bytes": total, "coverage": manifest["coverage"]}
    finally:
        inventory.close()
        if temp is not None:
            temp.unlink(missing_ok=True)


def copy_bounded_bundle(source, destination) -> str:
    """Copy an archive in bounded chunks and return the digest of copied bytes."""
    digest = hashlib.sha256()
    total = 0
    while True:
        block = source.read(min(1024 * 1024, MAX_BUNDLE_BYTES - total + 1))
        if not block:
            return digest.hexdigest()
        total += len(block)
        if total > MAX_BUNDLE_BYTES:
            raise HandoffError("Artifact digest or size mismatch")
        digest.update(block)
        destination.write(block)


def materialize_snapshot(
    bundle: Path, digest: str, binding: dict, destination: Path, *, restore_git: bool = False,
) -> dict:
    """Verify the complete artifact and extract only regular, declared files.

    Destination must be an empty, private directory created by the worker.
    On any error the caller must discard it; no scanner may consume partial data.
    """
    if identity(**binding) != binding or not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise HandoffError("Invalid expected artifact identity")
    destination = Path(destination)
    if destination.is_symlink() or not destination.is_dir() or any(destination.iterdir()):
        raise HandoffError("Destination is not a fresh directory")
    bundle = Path(bundle)
    if bundle.is_symlink() or not bundle.is_file():
        raise HandoffError("Artifact must be a regular file")
    # Use a private verified copy; both validation and extraction consume the
    # same bytes even if the delivered archive changes after verification.
    with tempfile.TemporaryFile(mode="w+b", dir=destination.parent) as private:
        with bundle.open("rb") as source:
            if copy_bounded_bundle(source, private) != digest:
                raise HandoffError("Artifact digest or size mismatch")
        private.seek(0)
        try:
            archive = ZipFile(private)
        except BadZipFile:
            raise HandoffError("Malformed source archive") from None
        with archive as z:
            return _materialize_verified_archive(z, binding, destination, restore_git=restore_git)


def _materialize_verified_archive(z, binding, destination, *, restore_git):
    entries = z.infolist()
    names = [entry.filename for entry in entries]
    if len(entries) > MAX_FILES + MAX_TREE_ENTRIES + 2 or len(names) != len(set(names)):
        raise HandoffError("Invalid artifact entry count")
    for entry in entries:
        if (entry.orig_filename != entry.filename or entry.is_dir()
                or entry.compress_type != ZIP_STORED
                or entry.flag_bits & 1
                or entry.file_size > (MAX_MANIFEST_BYTES if entry.filename == "manifest.json" or entry.filename.startswith("git/")
                                      else MAX_FILE_BYTES)
                or (entry.external_attr >> 16) != 0o100400):
            raise HandoffError("Unsupported artifact entry")
    if "manifest.json" not in names:
        raise HandoffError("Manifest missing")
    try:
        manifest = json.loads(z.read("manifest.json"), object_pairs_hook=_unique_object)
    except (ValueError, UnicodeError, BadZipFile, RuntimeError, RecursionError):
        raise HandoffError("Invalid source manifest") from None
    if (not isinstance(manifest, dict) or type(manifest.get("version")) is not int
            or manifest["version"] not in (1, 2) or manifest.get("identity") != binding):
        raise HandoffError("Artifact binding mismatch")
    version = manifest["version"]
    fields = {"version", "identity", "coverage", "omitted_entries", "files"}
    if version == 2:
        fields.add("git_objects")
    if set(manifest) != fields:
        raise HandoffError("Artifact binding mismatch")
    if restore_git and version != 2:
        raise HandoffError("Git provenance is required for the canonical workspace")
    omitted = manifest.get("omitted_entries")
    if (type(omitted) is not int or not 0 <= omitted <= MAX_TREE_ENTRIES
            or manifest.get("coverage") != ("PARTIAL" if omitted else "REGULAR_BLOBS_ONLY")):
        raise HandoffError("Invalid coverage metadata")
    records = manifest.get("files")
    if not isinstance(records, list) or len(records) > MAX_FILES:
        raise HandoffError("Invalid manifest inventory")
    expected = {"manifest.json"}
    total = 0
    paths, directories, spelling = set(), set(), {}
    verified = []
    for record in records:
        if not isinstance(record, dict) or set(record) != {"path", "bytes", "sha256", "git_blob"}:
            raise HandoffError("Invalid manifest record")
        path = _path(record["path"])
        name = "source/" + path
        if name in expected or name not in names:
            raise HandoffError("Duplicate or missing source")
        expected.add(name)
        _register_path(path, paths, directories, spelling)
        try:
            data = z.read(name)
        except (BadZipFile, RuntimeError, OSError):
            raise HandoffError("Malformed source entry") from None
        total += len(data)
        if (total > MAX_SOURCE_BYTES or type(record["bytes"]) is not int
                or len(data) != record["bytes"]
                or hashlib.sha256(data).hexdigest() != record["sha256"]
                or _blob_sha(data) != record["git_blob"]):
            raise HandoffError("Source integrity mismatch")
        verified.append((path, name, record["git_blob"]))
    git_objects = {}
    if version == 2:
        object_types = manifest["git_objects"]
        if (not isinstance(object_types, dict) or len(object_types) > MAX_TREE_ENTRIES + 1
                or object_types.get(binding["commit"]) != "commit"):
            raise HandoffError("Git provenance inventory does not match")
        git_bytes = 0
        for oid, kind in object_types.items():
            if not _SHA.fullmatch(oid) or kind not in ("blob", "tree", "commit"):
                raise HandoffError("Invalid Git provenance entry")
            git_name = "git/" + oid
            try:
                info = z.getinfo(git_name)
                git_bytes += info.file_size
                if git_bytes > MAX_GIT_OBJECT_BYTES:
                    raise HandoffError("Git provenance exceeds its byte budget")
                object_bytes = _git_object(kind, z.read(info))
            except (BadZipFile, KeyError, OSError, RuntimeError):
                raise HandoffError("Malformed Git provenance object") from None
            if hashlib.sha1(object_bytes, usedforsecurity=False).hexdigest() != oid:
                raise HandoffError("Git provenance object digest does not match")
            expected.add(git_name)
            if restore_git:
                git_objects[oid] = object_bytes
    if expected != set(names):
        raise HandoffError("Undeclared artifact entries")
    # Do not materialize any source until the entire inventory, bytes,
    # coverage and name set have been verified.
    if restore_git:
        _restore_git(destination, binding["commit"], git_objects, verified, omitted, z)
    for path, name, _ in verified:
        data = z.read(name)
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as f:
            f.write(data)
        if os.name == "posix":
            target.chmod(0o400)
    return manifest


def _restore_git(destination, commit, git_objects, verified, expected_omitted, archive):
    """Restore data objects only. No inherited configuration, remotes, hooks or checkout."""
    git = destination / ".git"
    (git / "refs").mkdir(parents=True)
    (git / "objects").mkdir()
    (git / "HEAD").write_text(commit + "\n", encoding="ascii")
    (git / "shallow").write_text(commit + "\n", encoding="ascii")
    paths = {}

    def write_object(oid, data):
        target = git / "objects" / oid[:2] / oid[2:]
        target.parent.mkdir(exist_ok=True)
        if not target.exists():
            target.write_bytes(compress(data))

    for oid, data in git_objects.items():
        write_object(oid, data)
    for path, name, oid in verified:
        write_object(oid, _git_object("blob", archive.read(name)))
        paths[path] = oid

    inventory = GitInventory(str(destination))
    remaining = MAX_TREE_ENTRIES
    omitted = 0

    def walk(tree, prefix=""):
        nonlocal remaining, omitted
        for entry in inventory.entries(tree):
            remaining -= 1
            if remaining < 0:
                raise HandoffError("Git provenance tree budget exceeded")
            path = _path(prefix + entry.name)
            if entry.kind == "tree" and entry.mode == "040000":
                walk(entry.object_id, path + "/")
            elif entry.kind == "blob" and entry.mode in {"100644", "100755"}:
                if paths.pop(path, None) != entry.object_id:
                    raise HandoffError("Regular source does not match Git provenance")
            else:
                omitted += 1
    try:
        walk(inventory.root_tree(commit))
    finally:
        inventory.close()
    if paths or omitted != expected_omitted:
        raise HandoffError("Source coverage does not match Git provenance")
