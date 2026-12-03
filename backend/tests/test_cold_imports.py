"""Every module imports on its own in a fresh interpreter (import cycles depend on which module comes first).

The suite's conftest imports the API app before anything else, which hid a cycle that broke
`python -m openedr.cli migrate` in the compose stack (release_rings -> ... -> policy.compiler).
"""

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]


def _modules() -> list[str]:
    names = []
    for path in sorted((BACKEND / "openedr").rglob("*.py")):
        parts = path.relative_to(BACKEND).with_suffix("").parts
        if parts[-1] == "__main__":  # importing it runs the service
            continue
        if parts[-1] == "__init__":
            parts = parts[:-1]
        names.append(".".join(parts))
    return names


def _cold_import(module: str) -> str | None:
    proc = subprocess.run(
        [sys.executable, "-c", f"import {module}"],
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        cwd=BACKEND,
        timeout=120,
    )
    if proc.returncode == 0:
        return None
    return f"{module}: {proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else proc.returncode}"


def test_entrypoints_are_among_the_modules():
    modules = _modules()
    for entry in ("openedr.cli", "openedr.release_sync", "openedr.relay", "openedr.api.app", "openedr.gateway.app"):
        assert entry in modules


def test_every_module_imports_first():
    with ThreadPoolExecutor(max_workers=8) as pool:
        failures = [f for f in pool.map(_cold_import, _modules()) if f]
    assert not failures, "\n".join(failures)
