"""Local content measurements for offline evaluations, independent of caller labels."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import sysconfig
from functools import lru_cache
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]


def _digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(data).hexdigest()


def _file(path):
    if path.is_symlink():
        raise ValueError("Qualification cannot bind an indirect source")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _inventory(root, *, packages=False):
    def unavailable(error):
        raise error

    if not root.is_dir() or root.is_symlink():
        raise ValueError("Qualification tree unavailable")
    files = {}
    for folder, dirs, names in os.walk(root, onerror=unavailable):
        if "__pycache__" in dirs:
            dirs.remove("__pycache__")
        if any((Path(folder) / name).is_symlink() for name in dirs):
            raise ValueError("Indirect qualification directory")
        for name in names:
            if not (name.endswith(".py") or packages and (
                name.endswith((".pyd", ".so", ".dll", ".dylib", ".pth", ".zip")) or
                ".so." in name or name in {"RECORD", "METADATA"}
            )):
                continue
            path = Path(folder) / name
            files[path.relative_to(root.parent if not packages else root).as_posix()] = _file(path)
    if not files:
        raise ValueError("Empty execution inventory")
    return _digest(files)


def measure_dependencies():
    """Hash installed code as well as declared locks. No package is imported."""
    scheme = sysconfig.get_paths()
    roots = dict.fromkeys(Path(scheme[key]).resolve() for key in ("purelib", "platlib"))
    return _digest([_inventory(root, packages=True) for root in roots])


_startup_packages = lru_cache(maxsize=1)(measure_dependencies)


@lru_cache(maxsize=1)
def running_identity():
    """Pin a process to its first measurement. Activation requires a fresh check."""
    return measure_engine()["identity"]


def current_execution():
    measured = measure_engine()
    if measured["identity"] != running_identity():
        raise ValueError("Reload the evaluation process after an engine change")
    return measured


def measure_engine(*, refresh=False):
    """Measure the checkout in use, including unpublished modifications."""
    locks = {name: _file(BACKEND / name) for name in ("pyproject.toml", "uv.lock", "requirements.txt")}
    runtime = [sys.version, sys.platform, sys.implementation.cache_tag, sys.flags.optimize,
               _file(Path(sys.executable).resolve())]
    packages = _startup_packages()
    if refresh and packages != measure_dependencies():
        raise ValueError("Installed code changed during qualification")
    data = {"schema": "repolens-execution/1", "engine": _inventory(BACKEND / "app"),
            "locks": _digest(locks), "python": _digest(runtime), "packages": packages}
    return {**data, "identity": _digest(data)}
