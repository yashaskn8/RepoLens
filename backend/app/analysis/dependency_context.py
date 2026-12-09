"""Independent, bounded localization of literal Python dependency pins.

A source pin is not proof that an advisory applies, that a dependency is installed,
or that affected functionality is reachable. No package imports or execution.
"""
from pathlib import PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version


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
    for number, line in enumerate(source.splitlines(), 1):
        text = line.strip().split(" #", 1)[0].split(" --hash=", 1)[0].rstrip(" \\\\")
        if not text or text.startswith(("#", "-")):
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
