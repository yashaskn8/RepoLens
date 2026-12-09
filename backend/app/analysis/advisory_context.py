"""Independent offline OSV-format advisory evidence.

The catalog is an operator-owned, digest-pinned JSON array, never a scanned
repository file or scanner-authored record. Only exact PyPI package identity
and supported explicit versions / ECOSYSTEM ranges are evaluated. Positive
matches do not establish installation, platform applicability or reachability.
"""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

MAX_CATALOG_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 10_000


@dataclass(frozen=True)
class AdvisoryMatch:
    state: str
    note: str


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate advisory field")
        result[key] = value
    return result


def load_catalog(path: str, digest: str, repo_dir: str):
    if not path or not re.fullmatch(r"[a-fA-F0-9]{64}", digest or ""):
        return ()
    try:
        candidate = Path(path)
        if not candidate.is_absolute() or candidate.is_symlink():
            return ()
        resolved = candidate.resolve(strict=True)
        if resolved.is_relative_to(Path(repo_dir).resolve()) or not resolved.is_file():
            return ()
        with resolved.open("rb") as stream:
            raw = stream.read(MAX_CATALOG_BYTES + 1)
        if len(raw) > MAX_CATALOG_BYTES or hashlib.sha256(raw).hexdigest() != digest.lower():
            return ()
        records = json.loads(raw, object_pairs_hook=_unique_object)
        if not isinstance(records, list) or len(records) > MAX_RECORDS:
            return ()
        if not all(isinstance(r, dict) for r in records):
            return ()
        return tuple(records)
    except (OSError, ValueError, RecursionError):
        return ()


def _range_state(events, version):
    if not isinstance(events, list) or not 1 <= len(events) <= 256:
        return None
    opened = False
    lower = None
    previous = None
    matched = False
    try:
        for event in events:
            if not isinstance(event, dict) or len(event) != 1:
                return None
            kind, raw = next(iter(event.items()))
            if not isinstance(raw, str):
                return None
            bound = None if kind == "introduced" and raw == "0" else Version(raw)
            if bound is None and previous is not None:
                return None
            if previous is not None and bound < previous:
                return None
            if kind == "introduced" and not opened:
                lower = bound
                opened = True
            elif kind in {"fixed", "last_affected"} and opened and bound is not None:
                if lower is not None and bound < lower:
                    return None
                matched |= (lower is None or version >= lower) and (
                    version <= bound if kind == "last_affected" else version < bound
                )
                opened = False
            else:
                return None
            previous = bound
        if opened:
            matched |= lower is None or version >= lower
        return matched
    except (InvalidVersion, TypeError):
        return None


class AdvisoryIndex:
    """Per-verifier lookup index; ambiguous aliases remain ambiguous."""
    def __init__(self, records):
        self.by_id = {}
        self.complete = True
        for record in records:
            if not isinstance(record, dict):
                self.complete = False
                break
            aliases = record.get("aliases", [])
            if not isinstance(aliases, list) or len(aliases) > 256:
                self.complete = False
                break
            identities = {item for item in [record.get("id"), *aliases]
                          if isinstance(item, str) and 0 < len(item) <= 256}
            for identity in identities:
                self.by_id.setdefault(identity, []).append(record)

    def matching(self, advisory_id):
        return self.by_id.get(advisory_id, ()) if self.complete else ()


def evaluate_advisory(records, advisory_id: str | None, observation: dict[str, str] | None):
    obs = observation or {}
    if str(obs.get("ecosystem", "")).lower() not in {"pypi", "pip", "pipenv"}:
        return None
    name, raw = obs.get("pkg_name"), obs.get("installed")
    if not advisory_id or not name or not raw or not isinstance(name, str) or not isinstance(raw, str):
        return None
    try:
        version = Version(raw)
    except InvalidVersion:
        return None
    index = records if isinstance(records, AdvisoryIndex) else AdvisoryIndex(records)
    matches = index.matching(advisory_id)
    if len(matches) != 1 or matches[0].get("withdrawn"):
        return None
    entries = matches[0].get("affected")
    if not isinstance(entries, list) or len(entries) > 256:
        return None
    states = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("package"), dict):
            return None
        pkg = entry["package"]
        if pkg.get("ecosystem") != "PyPI" or not isinstance(pkg.get("name"), str) or canonicalize_name(pkg["name"]) != canonicalize_name(name):
            continue
        # Ecosystem-specific qualifiers can restrict the otherwise matching range.
        if entry.get("ecosystem_specific") or entry.get("database_specific"):
            states.append(None)
            continue
        versions = entry.get("versions", [])
        ranges = entry.get("ranges", [])
        if not isinstance(versions, list) or len(versions) > 4096 or not isinstance(ranges, list) or len(ranges) > 64:
            states.append(None)
            continue
        try:
            explicit = any(Version(v) == version for v in versions)
        except (InvalidVersion, TypeError):
            states.append(None)
            continue
        if not versions and not ranges:
            states.append(None)
        if versions:
            states.append(explicit)
        for interval in ranges:
            if not isinstance(interval, dict) or interval.get("type") != "ECOSYSTEM" or version.local is not None:
                states.append(None)
            else:
                states.append(_range_state(interval.get("events"), version))
    if True in states and None not in states:
        return AdvisoryMatch("RANGE_MATCH", "Independent digest-pinned advisory record includes this declared package version; platform, installation and reachability remain unresolved.")
    if states and all(state is False for state in states):
        return AdvisoryMatch("NO_RANGE_MATCH", "Supported entries in the pinned advisory record do not include this version; this is not a general clean-security conclusion.")
    return None
