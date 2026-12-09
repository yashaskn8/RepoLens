"""Independent, bounded localization of literal Python dependency pins.

A source pin is not proof that an advisory applies, that a dependency is installed,
or that affected functionality is reachable. No package imports or execution.
"""
from pathlib import PurePosixPath
import re

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version


_HASH_SUFFIX = re.compile(r'(?:\s+--hash=sha256:[0-9a-fA-F]{64})+\s*(path: str, source: str, observation: dict[str, str] | None) -> str | None:
    obs = observation or {}
    if str(obs.get("ecosystem", "")).lower() not in {"pypi", "pip", "pipenv"}:
        return None
    filename = PurePosixPath(path).name.lower()
    if not (filename.startswith("requirements") and filename.endswith((".txt", ".in"))):
        return None
    if len(source.encode("utf-8")) > 1_048_576:
        return None
    name = obs.get("pkg_name")
    raw_version = obs.get("installed")
    if not name or not raw_version:
        return None
    try:
        version = Version(raw_version)
    except InvalidVersion:
        return None
    hits = []
    for number, text in _logical_requirements(source):
        if not text:
            continue
        try:
            req = Requirement(text)
            specs = list(req.specifier)
            if canonicalize_name(req.name) != canonicalize_name(name) or len(specs) != 1 or specs[0].operator != "==":
                continue
            if Version(specs[0].version) != version:
                continue
        except (InvalidRequirement, InvalidVersion):
            continue
        hits.append((number, req.marker is not None))
    if len(hits) != 1:
        return None
    line, conditional = hits[0]
    return f"Exact declared Python package/version pin attested at line {line}." + (
        " Environment marker applicability is unresolved." if conditional else " Installation and runtime applicability remain unresolved."
    )
)


def _logical_requirements(source: str):
    """Bound logical declarations; only literal pins with optional hashes."""
    parts = []
    size = 0
    first = 0
    for number, line in enumerate(source.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not parts:
            first = number
        continued = stripped.endswith("\\")
        part = stripped[:-1].rstrip() if continued else stripped
        parts.append(part)
        size += len(part)
        if size > 16_384 or len(parts) > 64:
            return
        if continued:
            continue
        text = " ".join(parts)
        parts.clear()
        size = 0
        # Inline comments are only interpreted when no quotes are present.
        if " #" in text and "'" not in text and '"' not in text:
            text = text.split(" #", 1)[0].rstrip()
        text = _HASH_SUFFIX.sub("", text).strip()
        if text and not text.startswith("-") and "--hash" not in text:
            yield first, text


def exact_pypi_pin_note(path: str, source: str, observation: dict[str, str] | None) -> str | None:
    obs = observation or {}
    if str(obs.get("ecosystem", "")).lower() not in {"pypi", "pip", "pipenv"}:
        return None
    filename = PurePosixPath(path).name.lower()
    if not (filename.startswith("requirements") and filename.endswith((".txt", ".in"))):
        return None
    if len(source.encode("utf-8")) > 1_048_576:
        return None
    name = obs.get("pkg_name")
    raw_version = obs.get("installed")
    if not name or not raw_version:
        return None
    try:
        version = Version(raw_version)
    except InvalidVersion:
        return None
    hits = []
    for number, text in _logical_requirements(source):
        if not text:
            continue
        try:
            req = Requirement(text)
            specs = list(req.specifier)
            if canonicalize_name(req.name) != canonicalize_name(name) or len(specs) != 1 or specs[0].operator != "==":
                continue
            if Version(specs[0].version) != version:
                continue
        except (InvalidRequirement, InvalidVersion):
            continue
        hits.append((number, req.marker is not None))
    if len(hits) != 1:
        return None
    line, conditional = hits[0]
    return f"Exact declared Python package/version pin attested at line {line}." + (
        " Environment marker applicability is unresolved." if conditional else " Installation and runtime applicability remain unresolved."
    )
