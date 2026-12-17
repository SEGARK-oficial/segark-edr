#!/usr/bin/env python3
"""Generate ``backend/openedr/data/attack_enterprise.json`` from MITRE's official ATT&CK STIX bundles.

The bundles are the authority (repository ``mitre-attack/attack-stix-data``, ``enterprise-attack/``): nothing in the
table is typed by hand. Download the two files to a directory OUTSIDE this repository and pass their paths:

* ``--bundle``: the version the platform speaks (``enterprise-attack-20.1.json``): the tactics in the matrix's order
  (id, official name), and every ACTIVE technique (neither ``revoked`` nor ``x_mitre_deprecated``) with its official
  name and the tactics of its ``kill_chain_phases``;
* ``--base``: the version the fleet spoke before (``enterprise-attack-18.1.json``). Every technique ACTIVE in the base
  and REVOKED in the bundle goes to ``revogadas`` (old id -> successor), following the bundle's ``revoked-by``
  relationships until an active technique; one ACTIVE in the base and DEPRECATED in the bundle (no successor) goes to
  ``descontinuadas`` and is never rewritten.

``openedr.attack`` reads the file (normalization of the ids the agents send: docs/AGENT_FEEDS.md, "ATT&CK ids").
``backend/tests/test_attack.py`` pins the console's map (``web/src/lib/mitre.ts``) to it.

usage (Python 3.12, from the repository root):
    backend/.venv/bin/python -I scripts/attack/build_attack_table.py \
        --bundle <dir>/enterprise-attack-20.1.json --base <dir>/enterprise-attack-18.1.json [--check]
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "backend" / "openedr" / "data" / "attack_enterprise.json"
REPOSITORY = "https://github.com/mitre-attack/attack-stix-data"
COPYRIGHT = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE "
    "Corporation."
)


def _external_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _state(obj: dict[str, Any]) -> str:
    if obj.get("revoked"):
        return "revoked"
    return "deprecated" if obj.get("x_mitre_deprecated") else "active"


class Bundle:
    def __init__(self, path: Path) -> None:
        raw = path.read_bytes()
        self.sha256 = hashlib.sha256(raw).hexdigest()
        self.file = path.name
        doc = json.loads(raw)
        objs = doc["objects"]
        self.by_ref = {o["id"]: o for o in objs}
        collection = next(o for o in objs if o["type"] == "x-mitre-collection")
        self.version = str(collection["x_mitre_version"])
        self.modified = collection["modified"]
        self.marking = next(
            (o["definition"]["statement"] for o in objs if o["type"] == "marking-definition" and o.get("definition")),
            "",
        )
        self.techniques: dict[str, dict[str, Any]] = {}
        for o in objs:
            if o["type"] == "attack-pattern" and (tid := _external_id(o)):
                if tid in self.techniques:
                    raise SystemExit(f"{self.file}: {tid} appears twice")
                self.techniques[tid] = o
        tactics = {o["id"]: o for o in objs if o["type"] == "x-mitre-tactic"}
        matrix = next(o for o in objs if o["type"] == "x-mitre-matrix")
        self.tactics = [(_external_id(tactics[ref]), tactics[ref]["name"]) for ref in matrix["tactic_refs"]]
        self.shortname = {
            tactics[ref]["x_mitre_shortname"]: _external_id(tactics[ref]) for ref in matrix["tactic_refs"]
        }
        self.revoked_by = {
            o["source_ref"]: o["target_ref"]
            for o in objs
            if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"
        }

    def active(self) -> dict[str, dict[str, Any]]:
        return {tid: o for tid, o in self.techniques.items() if _state(o) == "active"}

    def tactics_of(self, obj: dict[str, Any]) -> list[str]:
        order = [tid for tid, _ in self.tactics]
        phases = {
            self.shortname[p["phase_name"]]
            for p in obj.get("kill_chain_phases") or []
            if p.get("kill_chain_name") == "mitre-attack"
        }
        return [t for t in order if t in phases]

    def successor(self, tid: str) -> str:
        """The active technique that replaces ``tid`` (``revoked-by``, followed while the target is revoked too)."""
        obj, seen = self.techniques[tid], {tid}
        while _state(obj) == "revoked":
            target = self.by_ref.get(self.revoked_by.get(obj["id"], ""))
            if target is None:
                raise SystemExit(f"{self.file}: {tid} is revoked without a revoked-by target")
            obj = target
            nxt = _external_id(obj) or ""
            if nxt in seen:
                raise SystemExit(f"{self.file}: revoked-by cycle at {nxt}")
            seen.add(nxt)
        if _state(obj) != "active":
            raise SystemExit(f"{self.file}: {tid} ends at {_external_id(obj)}, which is not active")
        return _external_id(obj) or ""


def build(bundle: Bundle, base: Bundle) -> dict[str, Any]:
    revoked: dict[str, str] = {}
    deprecated: list[str] = []
    for tid in sorted(base.active()):
        obj = bundle.techniques.get(tid)
        if obj is None:
            raise SystemExit(f"{tid} is active in {base.file} and absent from {bundle.file}")
        state = _state(obj)
        if state == "revoked":
            revoked[tid] = bundle.successor(tid)
        elif state == "deprecated":
            deprecated.append(tid)
    return {
        "formato": 1,
        "dominio": "enterprise-attack",
        "versao": bundle.version,
        "origem": {
            "repositorio": REPOSITORY,
            "arquivo": f"enterprise-attack/{bundle.file}",
            "sha256": bundle.sha256,
            "modificado": bundle.modified,
        },
        "base": {
            "versao": base.version,
            "arquivo": f"enterprise-attack/{base.file}",
            "sha256": base.sha256,
            "modificado": base.modified,
        },
        "copyright": COPYRIGHT,
        "marcacao_do_bundle": bundle.marking,
        "licenca": f"ATT&CK Terms of Use (LICENSE.txt de {REPOSITORY}); aviso no NOTICE deste repositório",
        "gerado_por": "scripts/attack/build_attack_table.py",
        "conteudo": (
            "taticas: as táticas da matriz Enterprise (id e nome oficial, na ordem da matriz). tecnicas: cada técnica "
            "ATIVA da versao (nem revoked nem x_mitre_deprecated), com o nome oficial e as táticas das suas "
            "kill_chain_phases. revogadas: cada técnica ATIVA na base e REVOGADA na versao -> a técnica ativa que a "
            "substitui (revoked-by do bundle, seguido até uma ativa). descontinuadas: ativas na base e deprecated na "
            "versao (sem sucessora; nunca reescritas)."
        ),
        "taticas": [{"id": tid, "nome": name} for tid, name in bundle.tactics],
        "tecnicas": {
            tid: {"nome": o["name"], "taticas": bundle.tactics_of(o)} for tid, o in sorted(bundle.active().items())
        },
        "revogadas": revoked,
        "descontinuadas": deprecated,
    }


def render(table: dict[str, Any]) -> str:
    """One tactic, technique and revocation per line (readable diffs when the bundle moves)."""
    lines = ["{"]
    keys = list(table)
    for i, key in enumerate(keys):
        comma = "," if i < len(keys) - 1 else ""
        value = table[key]
        head = f" {json.dumps(key)}: "
        if key == "taticas":
            items = [f"  {json.dumps(v, ensure_ascii=False)}" for v in value]
            lines += [head + "[", ",\n".join(items), " ]" + comma]
        elif key in ("tecnicas", "revogadas") and value:
            items = [f"  {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}" for k, v in value.items()]
            lines += [head + "{", ",\n".join(items), " }" + comma]
        else:
            lines.append(head + json.dumps(value, ensure_ascii=False) + comma)
    lines.append("}")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bundle", type=Path, required=True, help="enterprise-attack-<version>.json the platform speaks")
    ap.add_argument("--base", type=Path, required=True, help="enterprise-attack-<version>.json the fleet spoke before")
    ap.add_argument("--check", action="store_true", help="fail if the committed table differs; write nothing")
    args = ap.parse_args()
    text = render(build(Bundle(args.bundle), Bundle(args.base)))
    json.loads(text)  # the renderer must produce valid JSON
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            print(f"{OUT.relative_to(ROOT)} differs from the bundles: regenerate it", file=sys.stderr)
            return 1
        print(f"{OUT.relative_to(ROOT)} matches the bundles")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
