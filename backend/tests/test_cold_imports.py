"""Import-order regressions must run outside pytest's preloaded app graph."""

from pathlib import Path
import subprocess
import sys

import pytest

BACKEND = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("module", [
    "app.patching.verification",
    "app.patching.agent",
    "app.agents.helpers",
    "app.agents.grounding",
    "app.analysis.reviewer",
    "app.context.engine",
    "app.context.prompt",
])
def test_independent_cold_import(module):
    result = subprocess.run(
        [sys.executable, "-c", "import importlib, sys; importlib.import_module(sys.argv[1])", module],
        cwd=BACKEND, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("package", ["app.analysis", "app.context", "app.patching"])
def test_public_exports_resolve_in_fresh_process(package):
    code = (
        "import importlib, sys; p = importlib.import_module(sys.argv[1]); "
        "assert all(getattr(p, name) is not None for name in p.__all__)"
    )
    result = subprocess.run(
        [sys.executable, "-c", code, package],
        cwd=BACKEND, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
