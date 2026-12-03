"""Sensor update channel (crate 15 ``sus.rs``): catalog model and validation shared by API and gateway.

The catalog body is ``{"packages":[{"name","version","sequence","kind","path","sha256","size"}]}``.
The signer adds ``X-Content-Signature: sha256=..; size=..; iat=..; exp=..; sig=..; kid=..`` (Ed25519
over ``"<sha256>|<size>|<iat>|<exp>"``). Package bytes are SDD3 containers produced by the agent
build pipeline; the agent authenticates them with their own X.509 signature and anti-rollback.
"""

import json
import re
from pathlib import Path
from typing import Any

from openedr.settings import get_settings

COMPONENT_RE = re.compile(r"^(?!\.)[A-Za-z0-9_.-]{1,64}$")
MAX_PACKAGES = 256
SDD3_SCOPE = "sdd3"  # update_catalog.scope of the administrators' SDD3 catalog (/sus/catalog.json)


def valid_component_name(value: str) -> bool:
    return bool(COMPONENT_RE.match(value))


def valid_package_path(p: str) -> bool:
    """Mirror of ``sus.rs::valid_package_path``."""
    return (
        0 < len(p) <= 512
        and "://" not in p
        and not p.startswith("//")
        and not any(ch in p for ch in "\\?#")
        and not any(c.isspace() or not c.isprintable() for c in p)
        and ".." not in p.split("/")
    )


def catalog_body(packages: list[dict[str, Any]], scope: dict[str, str] | None = None) -> bytes:
    """The canonical catalog body. ``scope`` (``{"arch", "ring"}``, the platform's per-arch catalogs, contract
    §8.4/§16 as agreed in round 2): the signed bytes say which (architecture, ring) they are for, so a catalog of
    one ring can never be replayed at another ring's URL; the SDD3 catalog has none."""
    if len(packages) > MAX_PACKAGES:
        raise ValueError(f"at most {MAX_PACKAGES} packages")
    names = [p["name"] for p in packages]
    if len(set(names)) != len(names):
        raise ValueError("one package per name")
    ordered = sorted(packages, key=lambda p: p["name"])
    doc: dict[str, Any] = {"packages": ordered}
    if scope is not None:
        doc["scope"] = {"arch": scope["arch"], "ring": scope["ring"]}
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def package_dir() -> Path:
    return Path(get_settings().package_dir)
