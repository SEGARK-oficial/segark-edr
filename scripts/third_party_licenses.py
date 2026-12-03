"""Regenerate THIRD_PARTY_LICENSES.md from the locked environments (run from the repository root):

    (cd backend && uv run python ../scripts/third_party_licenses.py)

Sources: the backend's production dependencies (uv export --no-dev) with their installed metadata,
the signer's crates (cargo metadata), the console's production npm packages (web/node_modules), and
the base images pinned in the Dockerfiles / Compose file.
"""

import importlib.metadata as md
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


# The commands below are developer tools from PATH with fixed arguments: no input reaches them.


# Dependencies installed only on Linux (the backend image), so absent where this script may run.
# Licences as published by each project (PyPI metadata).
LINUX_ONLY = {"greenlet": "MIT AND Python-2.0", "tzdata": "Apache-2.0"}


def python_rows() -> list[tuple[str, str, str]]:
    uv = [
        "uv",
        "export",
        "--frozen",
        "--no-dev",
        "--no-emit-project",
        "--no-hashes",
        "--format",
        "requirements-txt",
    ]
    req = subprocess.run(uv, cwd=ROOT / "backend", check=True, capture_output=True, text=True).stdout  # noqa: S603
    rows = []
    for line in req.splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+)==([^\s;]+)", line)
        if not m:
            continue
        name, version = m.groups()
        try:
            meta = md.metadata(name)
            lic = meta.get("License-Expression") or ""
            if not lic:
                classifiers = [
                    c.split("::")[-1].strip() for c in meta.get_all("Classifier") or [] if c.startswith("License ::")
                ]
                lic = ", ".join(classifiers) or (meta.get("License") or "").splitlines()[0][:60]
        except md.PackageNotFoundError:  # wheels only for the Linux image: licence from the project itself
            lic = LINUX_ONLY.get(name.lower(), "(platform-specific; not installed here)")
        rows.append((name, version, lic or "(unspecified)"))
    return sorted(rows, key=lambda r: (r[0].lower(), r[1]))


def rust_rows() -> list[tuple[str, str, str]] | None:
    if not (ROOT / "signer" / "Cargo.toml").exists():  # public tree: the signer ships as an image
        return None
    cargo = [
        shutil.which("cargo") or str(Path.home() / ".cargo/bin/cargo"),
        "+1.90.0",
        "metadata",
        "--locked",
        "--format-version",
        "1",
    ]
    meta = json.loads(subprocess.run(cargo, cwd=ROOT / "signer", check=True, capture_output=True, text=True).stdout)  # noqa: S603
    rows = {
        (p["name"], p["version"], p.get("license") or "(see crate)") for p in meta["packages"] if p.get("source")
    }  # registry crates only; workspace/vendored crates are listed separately
    return sorted(rows, key=lambda r: (r[0].lower(), r[1]))


def npm_rows() -> list[tuple[str, str, str]]:
    npm = ["npm", "ls", "--omit=dev", "--all", "--json"]
    tree = json.loads(subprocess.run(npm, cwd=ROOT / "web", check=False, capture_output=True, text=True).stdout or "{}")  # noqa: S603
    seen: dict[str, tuple[str, str, str]] = {}

    def walk(deps: dict) -> None:
        for name, info in (deps or {}).items():
            pkg = ROOT / "web" / "node_modules" / name / "package.json"
            lic = json.loads(pkg.read_text()).get("license", "(unspecified)") if pkg.exists() else "(not installed)"
            seen[name] = (name, info.get("version", ""), str(lic))
            walk(info.get("dependencies", {}))

    walk(tree.get("dependencies", {}))
    return sorted(seen.values(), key=lambda r: r[0].lower())


IMAGES = [
    (
        "postgres:15-alpine",
        "PostgreSQL License (server); Alpine packages under their own licenses",
    ),
    ("clickhouse/clickhouse-server:24.3-alpine", "Apache-2.0"),
    ("nginxinc/nginx-unprivileged:1.27.3-alpine", "BSD-2-Clause (nginx)"),
    (
        "python:3.12.8-slim-bookworm",
        "PSF-2.0 (CPython); Debian packages under their own licenses",
    ),
    ("node:22.12.0-alpine3.20 (build stage only)", "MIT (Node.js)"),
    ("rust:1.90-bookworm (build stage only)", "MIT OR Apache-2.0 (Rust)"),
    (
        "gcr.io/distroless/cc-debian12:nonroot",
        "Apache-2.0 (distroless); Debian packages under their own licenses",
    ),
    ("prom/prometheus (optional observability overlay)", "Apache-2.0"),
    ("prom/alertmanager (optional observability overlay)", "Apache-2.0"),
    ("quay.io/prometheuscommunity/postgres-exporter (optional observability overlay)", "Apache-2.0"),
    ("grafana/grafana (optional observability overlay, unmodified, separate program)", "AGPL-3.0-only"),
]


def previous_section(heading: str) -> str:
    """The committed table under `heading` (kept when its source is not in this tree)."""
    text = (ROOT / "THIRD_PARTY_LICENSES.md").read_text()
    start = text.index(heading)
    body = text[text.index("\n\n", start) + 2 :]
    return body[: body.index("\n\n")]


def table(rows: list[tuple[str, str, str]]) -> str:
    return "| Package | Version | License |\n|---|---|---|\n" + "\n".join(f"| {a} | {b} | {c} |" for a, b, c in rows)


def main() -> int:
    out = [
        "# Third-party software",
        "",
        "Generated by `scripts/third_party_licenses.py` from the locked dependency sets. Each component",
        "keeps its own license; see the package metadata for the full text.",
        "",
        "## Signer image",
        "",
        "The signer service is distributed as a prebuilt container image (`SIGNER_IMAGE`, see",
        "`docs/OPERATIONS.md`); its source is not part of the public repository. The crates it is built from",
        "are listed below for attribution.",
        "",
        "## Backend (Python, production dependencies)",
        "",
        table(python_rows()),
        "",
        "## Signer image (Rust crates from crates.io)",
        "",
        table(rows) if (rows := rust_rows()) is not None else previous_section("## Signer image (Rust crates"),
        "",
        "## Console (npm, production dependencies)",
        "",
        table(npm_rows()),
        "",
        "## Container base images",
        "",
        "| Image | License |\n|---|---|",
        *[f"| {i} | {lic} |" for i, lic in IMAGES],
        "",
    ]
    (ROOT / "THIRD_PARTY_LICENSES.md").write_text("\n".join(out))
    print(f"wrote {ROOT / 'THIRD_PARTY_LICENSES.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
