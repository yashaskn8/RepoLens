"""Deterministic Structural Diff Engine for RepoLens Change Intelligence.

Converts exact base/head repository workspaces into deterministic semantic change facts.
Extracts:
1. File additions, deletions, modifications, and renames with line ranges
2. Symbol additions, deletions, modifications, and signature changes
3. Package dependency manifest deltas (package.json, requirements.txt, pyproject.toml)
4. Environment and configuration deltas (.env, .env.example, yaml, json, toml)
5. Route / API definition changes (FastAPI, Express, fetch, axios)
6. Data model and schema deltas (Pydantic models, database models)

Guarantees:
- Zero LLM reasoning (100% deterministic AST & structural facts).
- Reuses Tree-sitter parsers, manifest builders, and relationship extractors.
- Truthfully marks unparsed, binary, and unsupported language files.
"""

from collections import defaultdict
import difflib
import hashlib
import json
import os
import re
import stat
import tomllib
from typing import Any, Dict, List, Optional, Set, Tuple

from app.core.config import Settings, get_settings
from app.ingestion.detector import detect_language
from app.ingestion.manifest import BINARY_EXTENSIONS, DEFAULT_IGNORE_DIRS, _is_binary_file, build_manifest
from app.ingestion.parser import parse_file_with_calls
from app.ingestion.schemas import FileEntry, ParsedCall, ParsedSymbol, RepositoryManifest, SymbolKind


def _extract_and_normalize_symbol_lines(file_path: Optional[str], start_line: int, end_line: int) -> str:
    """Read a bounded, strict UTF-8 symbol region or fail rather than claiming no change."""
    if not file_path or start_line < 1 or end_line < start_line:
        raise ValueError("Structural diff source locator is unavailable or invalid.")
    limit = int(get_settings().MAX_FILE_SIZE_BYTES)
    if limit < 1:
        raise ValueError("Structural diff source byte limit is invalid.")
    try:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        descriptor = os.open(file_path, flags)
        with os.fdopen(descriptor, "rb") as source:
            size = os.fstat(source.fileno())
            if not stat.S_ISREG(size.st_mode) or size.st_size > limit:
                raise ValueError("Structural diff source cannot be read within its byte budget.")
            contents = source.read(limit + 1)
            if len(contents) > limit or len(contents) != size.st_size:
                raise ValueError("Structural diff source changed during comparison.")
        lines = contents.decode("utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        raise ValueError("Structural diff source could not be read exactly.") from None

    if end_line > len(lines):
        raise ValueError("Structural diff symbol range exceeds the source file.")
    selected = lines[start_line - 1:end_line]
    normalized = []
    for line in selected:
        line = re.sub(r"#.*$", "", line)
        line = re.sub(r"//.*$", "", line)
        stripped = line.strip()
        if stripped:
            normalized.append(stripped)
    return "\n".join(normalized)
from app.schemas.change_analysis import (
    ConfigDelta,
    DependencyDelta,
    FileChangeType,
    FileDiffFact,
    RouteContractDelta,
    SchemaModelDelta,
    StructuralDiffResult,
    SymbolChangeType,
    SymbolDiffFact,
)

_ENV_KEY_VAL_REGEX = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_REQ_PKG_REGEX = re.compile(r"^\s*([a-zA-Z0-9_\-\.]+)(\[[A-Za-z0-9_,.\-]+\])?\s*([=><~^!;].*)?$")


def _is_breaking_signature_change(b_params_str: str, h_params_str: str, b_ret: str, h_ret: str) -> bool:
    """Determine if a function signature change is backwards-incompatible for existing callers."""
    b_str = b_params_str.strip()
    if b_str.startswith("(") and b_str.endswith(")"):
        b_str = b_str[1:-1].strip()
    h_str = h_params_str.strip()
    if h_str.startswith("(") and h_str.endswith(")"):
        h_str = h_str[1:-1].strip()

    def split_params(p_str: str) -> List[str]:
        if not p_str:
            return []
        parts: List[str] = []
        current: List[str] = []
        depth = 0
        in_quote: Optional[str] = None
        for ch in p_str:
            if in_quote:
                current.append(ch)
                if ch == in_quote:
                    in_quote = None
            elif ch in ("'", '"'):
                in_quote = ch
                current.append(ch)
            elif ch in "([{<":
                depth += 1
                current.append(ch)
            elif ch in ")]}>":
                depth = max(0, depth - 1)
                current.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(current).strip())
                current = []
            else:
                current.append(ch)
        if current:
            parts.append("".join(current).strip())
        return [p for p in parts if p and p not in ("self", "cls")]

    b_parts = split_params(b_str)
    h_parts = split_params(h_str)

    if len(h_parts) < len(b_parts):
        return True

    def is_optional(param: str) -> bool:
        return "=" in param or "?" in param or param.startswith("*")

    # A formerly optional argument now required breaks existing callers even
    # when the total number of arguments is unchanged.
    for before, after in zip(b_parts, h_parts):
        if is_optional(before) and not is_optional(after):
            return True

    for new_param in h_parts[len(b_parts):]:
        if not is_optional(new_param):
            return True

    return False


def _extract_line_ranges_from_diff(
    base_lines: List[str],
    head_lines: List[str],
) -> Tuple[List[List[int]], List[List[int]]]:
    """Compute 1-indexed changed line ranges [start_line, end_line] in head and base."""
    matcher = difflib.SequenceMatcher(None, base_lines, head_lines)
    head_ranges: List[List[int]] = []
    base_ranges: List[List[int]] = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag in ("replace", "insert"):
            # j1:j2 represents range in head (0-indexed)
            if j2 > j1:
                head_ranges.append([j1 + 1, j2])
        if tag in ("replace", "delete"):
            # i1:i2 represents range in base (0-indexed)
            if i2 > i1:
                base_ranges.append([i1 + 1, i2])

    return head_ranges, base_ranges


def _parse_env_file(content: str) -> Dict[str, str]:
    """Parse key-value pairs from an env file without evaluating shell expressions."""
    result: Dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = _ENV_KEY_VAL_REGEX.match(line)
        if match:
            k, v = match.groups()
            result[k.strip()] = v.strip().strip("\"'")
    return result


def _collapse_requirement_variants(variants: Dict[str, List[str]]) -> Dict[str, str]:
    """Keep all distinct constraints for a package without depending on file order.

    Single requirements retain their existing human-readable representation.
    Direct-reference entries have already been fingerprinted before reaching
    this helper, so multiple alternatives cannot expose credential-bearing URLs.
    """
    result: Dict[str, str] = {}
    for name, values in variants.items():
        unique = sorted(set(values))
        if unique:
            result[name] = (
                unique[0] if len(unique) == 1
                else "MULTIPLE_REQUIREMENTS:" + json.dumps(unique, separators=(",", ":"))
            )
    return result


def _parse_requirements_txt(content: str) -> Dict[str, str]:
    """Parse package names and version specifications from a requirements.txt file."""
    deps: Dict[str, List[str]] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # PEP 508 direct references otherwise match only their package name,
        # hiding URL/revision updates. Fingerprint the entire requirement
        # instead of emitting credential-bearing network locations.
        direct = re.match(
            r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9_,.-]+\])?\s*@\s*\S",
            line,
        )
        if direct:
            deps.setdefault(direct.group(1).lower(), []).append(
                "DIRECT_REFERENCE_SHA256:" + hashlib.sha256(line.encode("utf-8")).hexdigest()
            )
            continue
        match = _REQ_PKG_REGEX.match(line)
        if match:
            pkg, extras, ver = match.groups()
            # Extras change the installed dependency set; marker-only
            # requirements are also meaningful even without a version pin.
            deps.setdefault(pkg.lower(), []).append((extras or "") + (ver or "").strip())
    return _collapse_requirement_variants(deps)


def _redact_dependency_reference(value: str) -> str:
    """Preserve ordinary versions but fingerprint remote/local reference locations."""
    if "://" in value or value.startswith(
        ("git@", "file:", "link:", "github:", "gitlab:", "bitbucket:")
    ):
        return "DIRECT_REFERENCE_SHA256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()
    return value



def _reject_duplicate_json_object_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """Reject ambiguous JSON objects rather than silently overwriting evidence."""
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            # Do not echo potentially sensitive configuration keys in errors.
            raise ValueError("JSON document contains duplicate object keys.")
        result[key] = value
    return result


def _parse_package_json(content: str) -> Dict[str, str]:
    """Parse npm dependency scopes without hiding malformed manifest evidence."""
    try:
        data = json.loads(content, object_pairs_hook=_reject_duplicate_json_object_pairs)
    except json.JSONDecodeError:
        raise ValueError("Dependency manifest JSON could not be parsed.") from None
    if not isinstance(data, dict):
        raise ValueError("Dependency manifest JSON must contain an object.")

    deps: Dict[str, str] = {}
    for section, suffix in (
        ("dependencies", ""),
        ("devDependencies", "[dev]"),
        ("optionalDependencies", "[optional]"),
        ("peerDependencies", "[peer]"),
    ):
        if section not in data:
            continue
        entries = data[section]
        if not isinstance(entries, dict):
            raise ValueError("Dependency manifest scope must contain an object.")
        for name, version in entries.items():
            if not isinstance(version, str):
                raise ValueError("Dependency manifest version must be a string.")
            deps[f"{name}{suffix}"] = _redact_dependency_reference(version)
    return deps


def _parse_pyproject_toml(content: str) -> Dict[str, str]:
    """Read PEP 621 dependencies and the historical dependency table as data."""
    try:
        document = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        raise ValueError("Dependency manifest TOML could not be parsed.") from None
    project = document.get("project", {})
    if not isinstance(project, dict):
        raise ValueError("Dependency manifest project must contain a table.")
    raw_dependencies = project.get("dependencies", [])
    dependencies: Dict[str, List[str]] = {}
    def record_requirement(requirement: Any, group: str | None = None) -> None:
        if not isinstance(requirement, str):
            raise ValueError("Dependency manifest requirement must be a string.")
        match = re.fullmatch(
            r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?=\s|[<>=!~;\[@]|$)(.*)",
            requirement,
        )
        if not match:
            raise ValueError("Dependency manifest requirement is malformed.")
        name, spec = match.groups()
        spec = spec.strip()
        # Direct references can embed credentials. Keep a stable change
        # fingerprint without copying the URL into review evidence.
        if "@" in spec or "://" in spec:
            spec = "DIRECT_REFERENCE_SHA256:" + hashlib.sha256(
                requirement.encode("utf-8")
            ).hexdigest()
        # Keep optional groups separate from core and from each other, so
        # moving a dependency between groups is represented as a delta.
        key = name.lower() if group is None else f"{name.lower()}[{group}]"
        dependencies.setdefault(key, []).append(spec)

    if isinstance(raw_dependencies, list):
        for requirement in raw_dependencies:
            record_requirement(requirement)
    elif isinstance(raw_dependencies, dict):
        # Preserve compatibility with existing [project.dependencies] inputs.
        for name, version in raw_dependencies.items():
            if not isinstance(version, str):
                raise ValueError("Dependency manifest version must be a string.")
            if "@" in version or "://" in version:
                version = "DIRECT_REFERENCE_SHA256:" + hashlib.sha256(
                    (name + "=" + version).encode("utf-8")
                ).hexdigest()
            dependencies.setdefault(name.lower(), []).append(version)
    else:
        raise ValueError("Dependency manifest dependencies must be a list or table.")

    optional_groups = project.get("optional-dependencies", {})
    if not isinstance(optional_groups, dict):
        raise ValueError("Dependency manifest optional dependencies must be a table.")
    for group, requirements in optional_groups.items():
        if not isinstance(group, str) or not isinstance(requirements, list):
            raise ValueError("Dependency manifest optional group must contain a list.")
        for requirement in requirements:
            record_requirement(requirement, group)
    return _collapse_requirement_variants(dependencies)


def _read_bounded_snapshot_file(path: str, max_bytes: int) -> bytes:
    """Read exact regular source bytes under a descriptor-enforced budget."""
    if max_bytes < 1:
        raise ValueError("Invalid source byte budget")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as source:
        opened = os.fstat(source.fileno())
        if not stat.S_ISREG(opened.st_mode) or opened.st_size > max_bytes:
            raise ValueError("Source file unavailable or outside comparison budget")
        content = source.read(max_bytes + 1)
        if len(content) > max_bytes or len(content) != opened.st_size:
            raise ValueError("Source size changed during structural comparison")
    return content


def _source_line_facts(path: str, filename: str, max_bytes: int) -> tuple[bool, int, str | None]:
    """Compute truthful bounded text coverage for an added/deleted/renamed file."""
    try:
        candidate = os.stat(path, follow_symlinks=False)
        if candidate.st_size > max_bytes:
            return False, 0, "EXCEEDS_MAX_FILE_SIZE"
        payload = _read_bounded_snapshot_file(path, max_bytes)
        is_binary = _is_binary_file(filename, payload[:4096])
        if is_binary:
            return True, 0, "BINARY"
        try:
            return False, len(payload.decode("utf-8").splitlines()), None
        except UnicodeDecodeError:
            return False, 0, "INVALID_SOURCE_ENCODING"
    except (OSError, ValueError):
        return False, 0, "SOURCE_UNAVAILABLE_OR_CHANGED"


class ChangeDiffEngine:
    """Deterministic structural diff engine comparing two repository workspaces."""

    def __init__(self, settings: Optional[Settings] = None):
        self.settings = settings or get_settings()

    def _discover_files(self, workspace_path: str) -> Dict[str, str]:
        """Enumerate only regular files, rejecting incomplete or linked source trees."""
        is_junction = getattr(os.path, "isjunction", None)
        if (
            not workspace_path
            or os.path.islink(workspace_path)
            or (is_junction is not None and is_junction(workspace_path))
            or not os.path.isdir(workspace_path)
        ):
            raise ValueError("Structural diff workspace root is unavailable or unsafe.")

        def on_walk_error(_exc: OSError) -> None:
            raise ValueError("Structural diff workspace could not be completely inspected.")

        files_map: Dict[str, str] = {}
        for root, dirs, files in os.walk(
            workspace_path, followlinks=False, onerror=on_walk_error
        ):
            safe_dirs: List[str] = []
            for dirname in dirs:
                if dirname in DEFAULT_IGNORE_DIRS:
                    continue
                candidate = os.path.join(root, dirname)
                if os.path.islink(candidate) or (
                    is_junction is not None and is_junction(candidate)
                ):
                    raise ValueError("Structural diff workspace contains a linked directory.")
                safe_dirs.append(dirname)
            dirs[:] = safe_dirs
            for name in files:
                abs_path = os.path.join(root, name)
                if os.path.islink(abs_path) or (
                    is_junction is not None and is_junction(abs_path)
                ) or not stat.S_ISREG(os.stat(abs_path, follow_symlinks=False).st_mode):
                    raise ValueError("Structural diff workspace contains a non-regular file.")
                rel_path = os.path.relpath(abs_path, workspace_path).replace("\\", "/")
                files_map[rel_path] = abs_path
        return files_map

    def _compute_file_sha256_bounded(self, abs_path: str, max_size: int) -> Optional[str]:
        """Compute streaming SHA-256 hash only if os.stat proves file size <= max_size.

        Returns None (skips the file) when the file exceeds max_size,
        guaranteeing that large files are never read into memory during
        rename detection.
        """
        if not isinstance(max_size, int) or max_size < 1:
            return None
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            # Check the opened descriptor, not a separate pre-open stat that
            # an untrusted workspace can swap between calls.
            descriptor = os.open(abs_path, flags)
            with os.fdopen(descriptor, "rb") as source:
                st = os.fstat(source.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_size > max_size:
                    return None
                h = hashlib.sha256()
                consumed = 0
                while True:
                    chunk = source.read(min(65536, max_size - consumed + 1))
                    if not chunk:
                        break
                    consumed += len(chunk)
                    if consumed > max_size:
                        return None
                    h.update(chunk)
                if consumed != st.st_size:
                    return None
                return h.hexdigest()
        except OSError:
            return None

    def compute_structural_diff(
        self,
        base_workspace: str,
        head_workspace: str,
        base_commit_sha: str,
        head_commit_sha: str,
        repository_url: str,
    ) -> StructuralDiffResult:
        """Deterministically compute structural change facts between base and head revisions."""
        if os.path.exists(os.path.join(base_workspace, ".git")) and os.path.exists(os.path.join(head_workspace, ".git")):
            from app.ingestion.change_objects import changed_workspaces
            with changed_workspaces(base_workspace, head_workspace, base_commit_sha, head_commit_sha,
                    max_files=min(self.settings.MAX_REPO_FILES, 512),
                    max_file_bytes=self.settings.MAX_FILE_SIZE_BYTES,
                    max_bytes=self.settings.MAX_TOTAL_SOURCE_BYTES) as (base_region, head_region, coverage):
                result = self.compute_structural_diff(base_region, head_region, base_commit_sha, head_commit_sha, repository_url)
                result.discovery_coverage = coverage
                return result
        # 1. Discover all files in base and head
        base_files = self._discover_files(base_workspace)
        head_files = self._discover_files(head_workspace)

        base_rel_set = set(base_files.keys())
        head_rel_set = set(head_files.keys())

        potentially_added = head_rel_set - base_rel_set
        potentially_deleted = base_rel_set - head_rel_set
        common_rel_paths = base_rel_set & head_rel_set

        # 2. Detect renames via bounded streaming content hashing (memory-safe)
        #    os.stat size check BEFORE reading; streaming SHA-256 instead of full byte buffers
        renamed_pairs: List[Tuple[str, str]] = []
        added_files: Set[str] = set(potentially_added)
        deleted_files: Set[str] = set(potentially_deleted)
        max_file_size = getattr(self.settings, "MAX_FILE_SIZE_BYTES", 1048576)

        deleted_file_hashes: Dict[str, str] = {}
        for del_path in list(deleted_files):
            h = self._compute_file_sha256_bounded(base_files[del_path], max_file_size)
            if h is not None:
                deleted_file_hashes[del_path] = h

        for add_path in list(added_files):
            add_hash = self._compute_file_sha256_bounded(head_files[add_path], max_file_size)
            if add_hash is not None:
                for del_path, del_hash in list(deleted_file_hashes.items()):
                    if add_hash == del_hash:
                        renamed_pairs.append((del_path, add_path))
                        added_files.remove(add_path)
                        deleted_files.remove(del_path)
                        del deleted_file_hashes[del_path]
                        break

        # 3. Classify file facts and line-level diffs
        changed_files: List[FileDiffFact] = []
        modified_files_list: List[str] = []
        max_file_size = getattr(self.settings, "MAX_FILE_SIZE_BYTES", 1048576)

        # Process Added Files
        for add_path in sorted(added_files):
            is_bin, lines_count, read_reason = _source_line_facts(
                head_files[add_path], add_path, max_file_size
            )
            lang = detect_language(add_path)
            skipped_reason = read_reason or (None if lang else "UNSUPPORTED_LANGUAGE")
            changed_files.append(
                FileDiffFact(
                    file_path=add_path,
                    old_path=None,
                    change_type=FileChangeType.ADDED,
                    is_binary=is_bin,
                    is_parsed=lang is not None and skipped_reason is None,
                    skipped_reason=skipped_reason,
                    language=lang,
                    changed_line_ranges=[[1, lines_count]] if not read_reason and lines_count > 0 else [],
                    base_line_ranges=[],
                )
            )

        # Process Deleted Files
        for del_path in sorted(deleted_files):
            is_bin, lines_count, read_reason = _source_line_facts(
                base_files[del_path], del_path, max_file_size
            )
            lang = detect_language(del_path)
            skipped_reason = read_reason or (None if lang else "UNSUPPORTED_LANGUAGE")
            changed_files.append(
                FileDiffFact(
                    file_path=del_path,
                    old_path=None,
                    change_type=FileChangeType.DELETED,
                    is_binary=is_bin,
                    is_parsed=lang is not None and skipped_reason is None,
                    skipped_reason=skipped_reason,
                    language=lang,
                    changed_line_ranges=[],
                    base_line_ranges=[[1, lines_count]] if not read_reason and lines_count > 0 else [],
                )
            )

        # Process Renamed Files
        for old_p, new_p in sorted(renamed_pairs):
            is_bin, _, read_reason = _source_line_facts(
                head_files[new_p], new_p, max_file_size
            )
            lang = detect_language(new_p)
            skipped_reason = read_reason or (None if lang else "UNSUPPORTED_LANGUAGE")
            changed_files.append(
                FileDiffFact(
                    file_path=new_p,
                    old_path=old_p,
                    change_type=FileChangeType.RENAMED,
                    is_binary=is_bin,
                    is_parsed=lang is not None and skipped_reason is None,
                    skipped_reason=skipped_reason,
                    language=lang,
                    changed_line_ranges=[],
                    base_line_ranges=[],
                )
            )

        # Process Common Files (Modified or Unmodified)
        for rel_path in sorted(common_rel_paths):
            base_abs = base_files[rel_path]
            head_abs = head_files[rel_path]

            file_too_large = False
            try:
                st_b = os.stat(base_abs)
                st_h = os.stat(head_abs)
                if st_b.st_size > max_file_size or st_h.st_size > max_file_size:
                    file_too_large = True
            except OSError:
                continue

            if file_too_large:
                modified_files_list.append(rel_path)
                changed_files.append(
                    FileDiffFact(
                        file_path=rel_path,
                        old_path=None,
                        change_type=FileChangeType.MODIFIED,
                        is_binary=False,
                        is_parsed=False,
                        skipped_reason="EXCEEDS_MAX_FILE_SIZE",
                        language=detect_language(rel_path),
                        changed_line_ranges=[],
                        base_line_ranges=[],
                    )
                )
                continue

            try:
                base_bytes = _read_bounded_snapshot_file(base_abs, max_file_size)
                head_bytes = _read_bounded_snapshot_file(head_abs, max_file_size)
            except (OSError, ValueError):
                # A file replaced after enumeration is unknown, not unchanged.
                modified_files_list.append(rel_path)
                changed_files.append(
                    FileDiffFact(
                        file_path=rel_path,
                        old_path=None,
                        change_type=FileChangeType.MODIFIED,
                        is_binary=False,
                        is_parsed=False,
                        skipped_reason="SOURCE_UNAVAILABLE_OR_CHANGED",
                        language=detect_language(rel_path),
                        changed_line_ranges=[],
                        base_line_ranges=[],
                    )
                )
                continue

            if base_bytes == head_bytes:
                continue  # Unmodified file

            is_bin = _is_binary_file(rel_path, base_bytes[:4096]) or _is_binary_file(rel_path, head_bytes[:4096])
            lang = detect_language(rel_path)
            skipped_reason = "BINARY" if is_bin else (None if lang else "UNSUPPORTED_LANGUAGE")

            head_ranges: List[List[int]] = []
            base_ranges: List[List[int]] = []

            if not is_bin:
                try:
                    base_lines = base_bytes.decode("utf-8").splitlines()
                    head_lines = head_bytes.decode("utf-8").splitlines()
                except UnicodeDecodeError:
                    skipped_reason = "INVALID_SOURCE_ENCODING"
                else:
                    head_ranges, base_ranges = _extract_line_ranges_from_diff(base_lines, head_lines)

            modified_files_list.append(rel_path)
            changed_files.append(
                FileDiffFact(
                    file_path=rel_path,
                    old_path=None,
                    change_type=FileChangeType.MODIFIED,
                    is_binary=is_bin,
                    is_parsed=lang is not None and not is_bin and skipped_reason is None,
                    skipped_reason=skipped_reason,
                    language=lang,
                    changed_line_ranges=head_ranges,
                    base_line_ranges=base_ranges,
                )
            )

        # 4. Manifest & AST Symbol Extraction for Base and Head
        base_manifest = build_manifest(
            repo_dir=base_workspace,
            repository_url=repository_url,
            commit_hash=base_commit_sha,
        )
        head_manifest = build_manifest(
            repo_dir=head_workspace,
            repository_url=repository_url,
            commit_hash=head_commit_sha,
        )

        base_symbols_by_key: Dict[Tuple[str, str, str], ParsedSymbol] = {}
        for f in base_manifest.files:
            for s in f.symbols:
                # Key: (file_path, kind, name)
                base_symbols_by_key[(f.path, s.kind.value, s.name)] = s

        head_symbols_by_key: Dict[Tuple[str, str, str], ParsedSymbol] = {}
        for f in head_manifest.files:
            for s in f.symbols:
                head_symbols_by_key[(f.path, s.kind.value, s.name)] = s

        added_symbols: List[SymbolDiffFact] = []
        deleted_symbols: List[SymbolDiffFact] = []
        modified_symbols: List[SymbolDiffFact] = []

        # Find Added Symbols
        for (f_path, s_kind, s_name), h_sym in head_symbols_by_key.items():
            if (f_path, s_kind, s_name) not in base_symbols_by_key:
                added_symbols.append(
                    SymbolDiffFact(
                        file_path=f_path,
                        symbol_name=s_name,
                        symbol_kind=s_kind,
                        change_type=SymbolChangeType.ADDED,
                        base_location=None,
                        head_location={
                            "start_line": h_sym.start_line,
                            "end_line": h_sym.end_line,
                            "start_column": h_sym.start_column,
                            "end_column": h_sym.end_column,
                        },
                        evidence={"details": h_sym.details},
                    )
                )

        # Find Deleted Symbols
        for (f_path, s_kind, s_name), b_sym in base_symbols_by_key.items():
            if (f_path, s_kind, s_name) not in head_symbols_by_key:
                deleted_symbols.append(
                    SymbolDiffFact(
                        file_path=f_path,
                        symbol_name=s_name,
                        symbol_kind=s_kind,
                        change_type=SymbolChangeType.DELETED,
                        base_location={
                            "start_line": b_sym.start_line,
                            "end_line": b_sym.end_line,
                            "start_column": b_sym.start_column,
                            "end_column": b_sym.end_column,
                        },
                        head_location=None,
                        evidence={"details": b_sym.details},
                    )
                )

        # Find Modified Symbols (common keys)
        common_symbols = set(base_symbols_by_key.keys()) & set(head_symbols_by_key.keys())
        for f_path, s_kind, s_name in sorted(common_symbols):
            b_sym = base_symbols_by_key[(f_path, s_kind, s_name)]
            h_sym = head_symbols_by_key[(f_path, s_kind, s_name)]

            b_params = b_sym.details.get("parameters", "")
            h_params = h_sym.details.get("parameters", "")
            b_ret = b_sym.details.get("return_type", "")
            h_ret = h_sym.details.get("return_type", "")

            b_loc = {
                "start_line": b_sym.start_line,
                "end_line": b_sym.end_line,
                "start_column": b_sym.start_column,
                "end_column": b_sym.end_column,
            }
            h_loc = {
                "start_line": h_sym.start_line,
                "end_line": h_sym.end_line,
                "start_column": h_sym.start_column,
                "end_column": h_sym.end_column,
            }

            # Check for signature change
            if b_params != h_params or b_ret != h_ret:
                is_breaking = _is_breaking_signature_change(b_params, h_params, b_ret, h_ret)
                modified_symbols.append(
                    SymbolDiffFact(
                        file_path=f_path,
                        symbol_name=s_name,
                        symbol_kind=s_kind,
                        change_type=SymbolChangeType.SIGNATURE_CHANGED,
                        base_location=b_loc,
                        head_location=h_loc,
                        evidence={
                            "base_parameters": b_params,
                            "head_parameters": h_params,
                            "base_return_type": b_ret,
                            "head_return_type": h_ret,
                            "is_breaking": is_breaking,
                            "diff": f"Parameters: '{b_params}' -> '{h_params}', Returns: '{b_ret}' -> '{h_ret}'",
                        },
                    )
                )
            else:
                # Check for structural body modification (independent of line shifting)
                b_fp = b_sym.details.get("body_fingerprint")
                h_fp = h_sym.details.get("body_fingerprint")

                is_body_modified = False
                if b_fp is not None and h_fp is not None:
                    is_body_modified = (b_fp != h_fp)
                else:
                    b_clean = _extract_and_normalize_symbol_lines(base_files.get(f_path), b_sym.start_line, b_sym.end_line)
                    h_clean = _extract_and_normalize_symbol_lines(head_files.get(f_path), h_sym.start_line, h_sym.end_line)
                    is_body_modified = (b_clean != h_clean) if (b_clean or h_clean) else False

                if is_body_modified:
                    modified_symbols.append(
                        SymbolDiffFact(
                            file_path=f_path,
                            symbol_name=s_name,
                            symbol_kind=s_kind,
                            change_type=SymbolChangeType.MODIFIED,
                            base_location=b_loc,
                            head_location=h_loc,
                            evidence={
                                "base_details": b_sym.details,
                                "head_details": h_sym.details,
                            },
                        )
                    )

        all_changed_symbols = added_symbols + deleted_symbols + modified_symbols

        # 5. Dependency Manifest Deltas
        dep_deltas: List[DependencyDelta] = []
        dep_manifest_names = {"package.json", "requirements.txt", "pyproject.toml"}

        # Monorepos commonly keep manifests under frontend/, backend/, or
        # individual packages. Retain each relative path as provenance.
        for m_name in sorted(base_rel_set | head_rel_set):
            manifest_type = m_name.rsplit("/", 1)[-1]
            if manifest_type not in dep_manifest_names:
                continue
            base_has = m_name in base_files
            head_has = m_name in head_files

            if not base_has and not head_has:
                continue

            # Do not turn unreadable, oversized, or invalid-UTF-8 manifests
            # into an apparently empty dependency set. Enforce the byte
            # budget on the opened descriptor, including nested manifests.
            base_content = (
                _read_bounded_snapshot_file(
                    base_files[m_name], int(self.settings.MAX_FILE_SIZE_BYTES)
                ).decode("utf-8")
                if base_has else ""
            )
            head_content = (
                _read_bounded_snapshot_file(
                    head_files[m_name], int(self.settings.MAX_FILE_SIZE_BYTES)
                ).decode("utf-8")
                if head_has else ""
            )

            # An absent manifest has no dependencies, but a *present* empty
            # or malformed JSON/TOML manifest must still fail closed.
            if manifest_type == "package.json":
                parser = _parse_package_json
            elif manifest_type == "requirements.txt":
                parser = _parse_requirements_txt
            else:
                parser = _parse_pyproject_toml
            base_deps = parser(base_content) if base_has else {}
            head_deps = parser(head_content) if head_has else {}

            all_pkgs = set(base_deps.keys()) | set(head_deps.keys())
            for pkg in sorted(all_pkgs):
                b_v = base_deps.get(pkg)
                h_v = head_deps.get(pkg)
                if b_v is None and h_v is not None:
                    dep_deltas.append(
                        DependencyDelta(
                            manifest_file=m_name,
                            package_name=pkg,
                            base_version=None,
                            head_version=h_v,
                            change_type="ADDED",
                        )
                    )
                elif b_v is not None and h_v is None:
                    dep_deltas.append(
                        DependencyDelta(
                            manifest_file=m_name,
                            package_name=pkg,
                            base_version=b_v,
                            head_version=None,
                            change_type="REMOVED",
                        )
                    )
                elif b_v != h_v:
                    dep_deltas.append(
                        DependencyDelta(
                            manifest_file=m_name,
                            package_name=pkg,
                            base_version=b_v,
                            head_version=h_v,
                            change_type="UPDATED",
                        )
                    )

        # 6. Environment & Configuration Deltas (Secret-Safe: zero raw values stored)
        config_deltas: List[ConfigDelta] = []
        for rel_p in sorted(base_rel_set | head_rel_set):
            if rel_p.endswith((".env", ".env.example", ".env.local", ".env.test", "config.json")) or rel_p.rsplit("/", 1)[-1].startswith(".env."):
                b_has = rel_p in base_files
                h_has = rel_p in head_files

                # Read configuration through the same descriptor-enforced budget
                # as dependency manifests. An unreadable or malformed file is
                # unknown evidence, never an empty configuration.
                b_text = (
                    _read_bounded_snapshot_file(
                        base_files[rel_p], int(self.settings.MAX_FILE_SIZE_BYTES)
                    ).decode("utf-8")
                    if b_has else ""
                )
                h_text = (
                    _read_bounded_snapshot_file(
                        head_files[rel_p], int(self.settings.MAX_FILE_SIZE_BYTES)
                    ).decode("utf-8")
                    if h_has else ""
                )

                if rel_p.endswith(".json"):
                    def parse_config_json(content: str, present: bool) -> Dict[str, str]:
                        if not present:
                            return {}
                        try:
                            document = json.loads(content, object_pairs_hook=_reject_duplicate_json_object_pairs)
                        except json.JSONDecodeError:
                            raise ValueError("Configuration JSON could not be parsed.") from None
                        if not isinstance(document, dict):
                            raise ValueError("Configuration JSON must contain an object.")
                        return {
                            str(k): json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                            for k, v in document.items()
                        }

                    b_dict = parse_config_json(b_text, b_has)
                    h_dict = parse_config_json(h_text, h_has)
                else:
                    b_dict = _parse_env_file(b_text)
                    h_dict = _parse_env_file(h_text)

                all_keys = set(b_dict.keys()) | set(h_dict.keys())
                for k in sorted(all_keys):
                    b_val = b_dict.get(k)
                    h_val = h_dict.get(k)
                    b_fp = hashlib.sha256(b_val.encode("utf-8")).hexdigest()[:16] if b_val is not None else None
                    h_fp = hashlib.sha256(h_val.encode("utf-8")).hexdigest()[:16] if h_val is not None else None

                    if b_val is None and h_val is not None:
                        config_deltas.append(
                            ConfigDelta(
                                file_path=rel_p,
                                key=k,
                                change_type="ADDED",
                                base_present=False,
                                head_present=True,
                                value_changed=True,
                                base_fingerprint=None,
                                head_fingerprint=h_fp,
                                base_value=None,
                                head_value=None,
                            )
                        )
                    elif b_val is not None and h_val is None:
                        config_deltas.append(
                            ConfigDelta(
                                file_path=rel_p,
                                key=k,
                                change_type="REMOVED",
                                base_present=True,
                                head_present=False,
                                value_changed=True,
                                base_fingerprint=b_fp,
                                head_fingerprint=None,
                                base_value=None,
                                head_value=None,
                            )
                        )
                    elif b_val != h_val:
                        config_deltas.append(
                            ConfigDelta(
                                file_path=rel_p,
                                key=k,
                                change_type="MODIFIED",
                                base_present=True,
                                head_present=True,
                                value_changed=True,
                                base_fingerprint=b_fp,
                                head_fingerprint=h_fp,
                                base_value=None,
                                head_value=None,
                            )
                        )

        # 7. Route / API Definition & Frontend Client Deltas
        route_deltas: List[RouteContractDelta] = []

        base_routes: Dict[Tuple[str, str, str], ParsedSymbol] = {}
        for f in base_manifest.files:
            for s in f.symbols:
                if s.kind in (SymbolKind.FASTAPI_ROUTE, SymbolKind.EXPRESS_ROUTE):
                    handler = s.details.get("handler") or s.name
                    base_routes[(f.path, s.kind.value, handler)] = s
                elif s.kind in (SymbolKind.FETCH_CALL, SymbolKind.AXIOS_CALL):
                    base_routes[(f.path, s.kind.value, s.name)] = s

        head_routes: Dict[Tuple[str, str, str], ParsedSymbol] = {}
        for f in head_manifest.files:
            for s in f.symbols:
                if s.kind in (SymbolKind.FASTAPI_ROUTE, SymbolKind.EXPRESS_ROUTE):
                    handler = s.details.get("handler") or s.name
                    head_routes[(f.path, s.kind.value, handler)] = s
                elif s.kind in (SymbolKind.FETCH_CALL, SymbolKind.AXIOS_CALL):
                    head_routes[(f.path, s.kind.value, s.name)] = s

        # Match direct keys
        matched_keys = set(base_routes.keys()) & set(head_routes.keys())
        unmatched_base = set(base_routes.keys()) - matched_keys
        unmatched_head = set(head_routes.keys()) - matched_keys

        for f_path, r_kind, r_key in sorted(matched_keys):
            b_r = base_routes[(f_path, r_kind, r_key)]
            h_r = head_routes[(f_path, r_kind, r_key)]

            b_m = b_r.details.get("http_method")
            h_m = h_r.details.get("http_method")
            b_p = b_r.details.get("path") or b_r.details.get("url") or b_r.details.get("target")
            h_p = h_r.details.get("path") or h_r.details.get("url") or h_r.details.get("target")

            if b_m != h_m or b_p != h_p:
                if b_m != h_m and b_p == h_p:
                    c_type = "METHOD_CHANGED"
                elif b_m == h_m and b_p != h_p:
                    c_type = "PATH_CHANGED"
                else:
                    c_type = "METHOD_AND_PATH_CHANGED"

                route_deltas.append(
                    RouteContractDelta(
                        file_path=f_path,
                        route_type=r_kind,
                        route_name=h_r.name,
                        base_http_method=b_m,
                        head_http_method=h_m,
                        base_path=b_p,
                        head_path=h_p,
                        change_type=c_type,
                        details=f"Changed {r_key}: method ({b_m} -> {h_m}), path ({b_p} -> {h_p})",
                    )
                )

        # For unmatched client calls within same file, check if target URL changed
        unmatched_base_calls = [k for k in unmatched_base if k[1] in ("FETCH_CALL", "AXIOS_CALL")]
        unmatched_head_calls = [k for k in unmatched_head if k[1] in ("FETCH_CALL", "AXIOS_CALL")]

        for b_k in list(unmatched_base_calls):
            for h_k in list(unmatched_head_calls):
                if b_k[0] == h_k[0] and b_k[1] == h_k[1]:  # same file and kind
                    b_r = base_routes[b_k]
                    h_r = head_routes[h_k]
                    b_p = b_r.details.get("url") or b_r.details.get("target")
                    h_p = h_r.details.get("url") or h_r.details.get("target")
                    route_deltas.append(
                        RouteContractDelta(
                            file_path=b_k[0],
                            route_type=b_k[1],
                            route_name=h_r.name,
                            base_http_method=b_r.details.get("http_method"),
                            head_http_method=h_r.details.get("http_method"),
                            base_path=b_p,
                            head_path=h_p,
                            change_type="TARGET_CHANGED",
                            details=f"Changed client call target from '{b_p}' to '{h_p}'",
                        )
                    )
                    unmatched_base.remove(b_k)
                    unmatched_head.remove(h_k)
                    break

        for f_path, r_kind, r_key in sorted(unmatched_head):
            h_r = head_routes[(f_path, r_kind, r_key)]
            route_deltas.append(
                RouteContractDelta(
                    file_path=f_path,
                    route_type=r_kind,
                    route_name=h_r.name,
                    base_http_method=None,
                    head_http_method=h_r.details.get("http_method"),
                    base_path=None,
                    head_path=h_r.details.get("path") or h_r.details.get("url"),
                    change_type="ADDED",
                    details=f"Added {r_kind} {h_r.name}",
                )
            )

        for f_path, r_kind, r_key in sorted(unmatched_base):
            b_r = base_routes[(f_path, r_kind, r_key)]
            route_deltas.append(
                RouteContractDelta(
                    file_path=f_path,
                    route_type=r_kind,
                    route_name=b_r.name,
                    base_http_method=b_r.details.get("http_method"),
                    head_http_method=None,
                    base_path=b_r.details.get("path") or b_r.details.get("url"),
                    head_path=None,
                    change_type="REMOVED",
                    details=f"Removed {r_kind} {b_r.name}",
                )
            )

        # 8. Schema and Model Deltas (Pydantic / SQLAlchemy / TypeScript interfaces)

        schema_deltas: List[SchemaModelDelta] = []
        base_classes: Dict[Tuple[str, str], ParsedSymbol] = {}
        for f in base_manifest.files:
            for s in f.symbols:
                if s.kind == SymbolKind.CLASS:
                    base_classes[(f.path, s.name)] = s

        head_classes: Dict[Tuple[str, str], ParsedSymbol] = {}
        for f in head_manifest.files:
            for s in f.symbols:
                if s.kind == SymbolKind.CLASS:
                    head_classes[(f.path, s.name)] = s

        all_class_keys = set(base_classes.keys()) & set(head_classes.keys())
        for f_path, c_name in sorted(all_class_keys):
            b_c = base_classes[(f_path, c_name)]
            h_c = head_classes[(f_path, c_name)]

            b_fields: Dict[str, str] = b_c.details.get("fields", {})
            h_fields: Dict[str, str] = h_c.details.get("fields", {})
            b_supers: List[str] = b_c.details.get("superclasses", [])
            h_supers: List[str] = h_c.details.get("superclasses", [])

            recognized_bases = {
                "BaseModel", "Model", "Base", "Entity", "Schema",
                "SQLModel", "DeclarativeBase", "TypedDict", "NamedTuple",
            }
            all_supers = set(b_supers) | set(h_supers)
            is_schema = any(
                s in recognized_bases or s.endswith(("Model", "Schema", "Entity", "Base"))
                for s in all_supers
            )
            if not is_schema and f_path.endswith((".ts", ".js")):
                if "schema" in f_path.lower() or "model" in f_path.lower() or "dto" in f_path.lower():
                    is_schema = True

            if not is_schema:
                continue

            model_kind = "PYDANTIC_MODEL" if "BaseModel" in (h_supers or b_supers) else "MODEL"

            all_field_names = set(b_fields.keys()) | set(h_fields.keys())
            for field in sorted(all_field_names):
                b_type = b_fields.get(field)
                h_type = h_fields.get(field)

                if b_type is None and h_type is not None:
                    schema_deltas.append(
                        SchemaModelDelta(
                            file_path=f_path,
                            model_name=c_name,
                            model_kind=model_kind,
                            field_name=field,
                            base_type=None,
                            head_type=h_type,
                            change_type="ADDED_FIELD",
                            details=f"Added field '{field}: {h_type}' to {c_name}",
                        )
                    )
                elif b_type is not None and h_type is None:
                    schema_deltas.append(
                        SchemaModelDelta(
                            file_path=f_path,
                            model_name=c_name,
                            model_kind=model_kind,
                            field_name=field,
                            base_type=b_type,
                            head_type=None,
                            change_type="REMOVED_FIELD",
                            details=f"Removed field '{field}' from {c_name}",
                        )
                    )
                elif b_type != h_type:
                    schema_deltas.append(
                        SchemaModelDelta(
                            file_path=f_path,
                            model_name=c_name,
                            model_kind=model_kind,
                            field_name=field,
                            base_type=b_type,
                            head_type=h_type,
                            change_type="MODIFIED_TYPE",
                            details=f"Modified field '{field}' type from '{b_type}' to '{h_type}' in {c_name}",
                        )
                    )

        # 9. Numerical Summary
        summary = {
            "total_files_changed": len(changed_files),
            "added_files_count": len(added_files),
            "deleted_files_count": len(deleted_files),
            "renamed_files_count": len(renamed_pairs),
            "modified_files_count": len(modified_files_list),
            "total_symbols_changed": len(all_changed_symbols),
            "added_symbols_count": len(added_symbols),
            "deleted_symbols_count": len(deleted_symbols),
            "modified_symbols_count": len(modified_symbols),
            "total_dependencies_changed": len(dep_deltas),
            "total_configs_changed": len(config_deltas),
            "total_routes_changed": len(route_deltas),
            "total_schemas_changed": len(schema_deltas),
        }

        return StructuralDiffResult(
            base_commit_sha=base_commit_sha,
            head_commit_sha=head_commit_sha,
            repository_url=repository_url,
            changed_files=changed_files,
            added_files=sorted(added_files),
            deleted_files=sorted(deleted_files),
            renamed_files=[[old_p, new_p] for old_p, new_p in sorted(renamed_pairs)],
            modified_files=sorted(modified_files_list),
            changed_symbols=all_changed_symbols,
            added_symbols=added_symbols,
            deleted_symbols=deleted_symbols,
            modified_symbols=modified_symbols,
            dependency_deltas=dep_deltas,
            config_deltas=config_deltas,
            route_deltas=route_deltas,
            schema_deltas=schema_deltas,
            summary=summary,
        )

    # Alias for backward compatibility
    compute_diff = compute_structural_diff



# Global singleton instance
_default_diff_engine: Optional[ChangeDiffEngine] = None


def get_diff_engine() -> ChangeDiffEngine:
    """Retrieve singleton ChangeDiffEngine."""
    global _default_diff_engine
    if _default_diff_engine is None:
        _default_diff_engine = ChangeDiffEngine()
    return _default_diff_engine
