#!/usr/bin/env python3
"""Build ``backend/openedr/data/live_discover_library.json``: the Live Discover system library.

Two sources:

* the agent's own 114-query default pack (``backend/openedr/data/agent_default_pack.json``,
  vendored from ``10_remote_actions_and_telemetry_pipeline/packs/default-pack.json``): the SQL,
  MITRE, cost and privilege are the agent's; this script adds the pt-BR title/description;
* curated hunting / incident-response queries (``curated.py``), written for the agent's 78 tables
  (no table the agent lacks).

Every query is compiled against the agent schema (``openedr.livediscover.lint``) here; the real
agent run is ``e2e/live_discover_validate.py``, whose per-query outcome
(``backend/openedr/data/live_discover_validation.json``) is merged in as ``validation`` when the
SQL it ran is still the SQL of the query.

usage: backend/.venv/bin/python scripts/live_discover/build_library.py [--check]
(``--check`` writes nothing and fails when the versioned JSON is not what this script builds)
"""

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from curated import CURATED  # noqa: E402
from pack_meta import CATEGORY_OF_PACK, LARGE_RESULT_NOTE, PACK_META, WINDOWED  # noqa: E402

from openedr import attack, livediscover  # noqa: E402
from openedr.http import ApiError  # noqa: E402

DATA = ROOT / "backend" / "openedr" / "data"
PACK = DATA / "agent_default_pack.json"
OUT = DATA / "live_discover_library.json"
VALIDATION = DATA / "live_discover_validation.json"

CATEGORIES = [
    (
        "triage",
        "Triagem e IOC",
        "Busca de indicadores (hash, IP, domínio, processo, arquivo) e coleta rápida de contexto.",
    ),
    ("execution", "Execução", "Processos e linhas de comando suspeitos."),
    ("persistence", "Persistência", "Mecanismos que fazem o atacante sobreviver a reinícios."),
    ("privilege", "Privilégio e contas", "Escalada de privilégio, contas e grupos."),
    ("credential_access", "Acesso a credenciais", "Tentativas de obter senhas, hashes e chaves."),
    ("evasion", "Evasão de defesa", "Ocultação, desativação de defesas e limpeza de rastros."),
    ("discovery", "Descoberta", "Reconhecimento do host e da rede."),
    ("lateral_movement", "Movimento lateral", "Acesso remoto a outros hosts (SSH, túneis, ferramentas)."),
    ("command_and_control", "Comando e controle", "Canais de C2: beaconing, DNS, proxies e protocolos incomuns."),
    ("network", "Rede", "Portas, conexões, rotas, DNS e interfaces."),
    ("containers", "Containers", "Runtimes, isolamento e atividade de containers."),
    ("vulnerability", "Vulnerabilidades", "Versões de pacotes ligados a CVEs conhecidas."),
    ("compliance", "Compliance e hardening", "Configuração segura do host."),
    ("inventory", "Inventário", "Sistema, hardware, pacotes e serviços."),
]
COSTS = {"low", "medium", "high"}
PRIVILEGES = {"none", "root_optional", "root_required"}


def sql_digest(sql: str) -> str:
    return hashlib.sha256(sql.encode()).hexdigest()


def check(entry: dict) -> list[str]:
    """Compile with every variable at its sample value, then with every optional one empty (NULL, "all") and every
    pattern one in each of its modes; check the variable shapes (``check_template``); return the tables used."""
    defs = [livediscover.VariableDef(**v) for v in entry["variables"]]
    samples = {v.name: v.default or entry.get("samples", {}).get(v.name, "") for v in defs}
    try:
        final, _ = livediscover.substitute(entry["sql"], defs, samples)
        tables = livediscover.lint(final).tables
        livediscover.check_template(entry["sql"], defs, tables)
        empty = {**samples, **{d.name: "" for d in defs if not d.required}}
        final, _ = livediscover.substitute(entry["sql"], defs, empty)
        livediscover.lint(final)
        for d in defs:
            for mode in d.modes():
                final, _ = livediscover.substitute(entry["sql"], defs, samples, {d.name: mode})
                livediscover.lint(final)
        return tables
    except ApiError as exc:
        raise SystemExit(f"{entry['id']}: {exc.code}: {exc.message}") from exc


def main(check_only: bool = False) -> int:
    """Write the library, or with ``check_only`` (``--check``) only compare it with the versioned file."""
    pack = json.loads(PACK.read_text())
    validation = json.loads(VALIDATION.read_text()) if VALIDATION.exists() else {"queries": {}}
    category_ids = {c[0] for c in CATEGORIES}
    out = []
    missing = [q["id"] for q in pack["queries"] if q["id"] not in PACK_META]
    if missing or len(PACK_META) != len(pack["queries"]):
        print(f"pack queries without pt-BR metadata: {missing}", file=sys.stderr)
        return 1
    for q in pack["queries"]:
        meta = PACK_META[q["id"]]
        entry = {
            "id": f"agent:{q['id']}",
            "source": "agent_pack",
            "engine": "endpoint",
            "pack_id": q["id"],
            "title": meta["title"],
            "description": meta.get("description") or q["description"],
            "category": CATEGORY_OF_PACK[q["category"]],
            # the pack is the agent's, in the ATT&CK it speaks; the console's library speaks v20.1 (openedr/attack.py)
            "mitre": attack.canonical_list(q["mitre"]),
            "cost": q["cost"],
            "privilege": q["privilege"],
            "sql": q["sql"].strip() + "\n",
            "variables": [],
            "references": [f"Agente (pacote padrão): {q['id']}"],
            "false_positives": meta.get("false_positives"),
            "notes": LARGE_RESULT_NOTE if meta.get("large") else meta.get("notes"),
        }
        windowed = WINDOWED.get(q["id"])
        if windowed:
            # The console's own version of an unbounded event query (pack_meta.WINDOWED): a window and a LIMIT.
            entry.update(
                sql=windowed["sql"].strip() + "\n",
                variables=windowed["variables"],
                description=windowed.get("description", entry["description"]),
                notes=None,
            )
            entry["references"].append("Versão da console com janela de tempo e limite (o pacote lê o EventStore inteiro)")
        out.append(entry)
    for c in CURATED:
        entry = {
            "id": f"hunt:{c['slug']}",
            "source": "curated",
            "engine": "endpoint",
            "title": c["title"],
            "description": c["description"],
            "category": c["category"],
            "mitre": attack.canonical_list(c.get("mitre", [])),
            "cost": c["cost"],
            "privilege": c["privilege"],
            "sql": c["sql"].strip() + "\n",
            "variables": c.get("variables", []),
            "references": c.get("references", []),
            "false_positives": c.get("false_positives"),
            "notes": c.get("notes"),
            "samples": c.get("samples", {}),
        }
        out.append(entry)
    ids = [e["id"] for e in out]
    if len(ids) != len(set(ids)):
        print("duplicate query ids", file=sys.stderr)
        return 1
    unknown = sorted(set(WINDOWED) - {q["id"] for q in pack["queries"]})
    if unknown:
        print(f"WINDOWED names queries the pack does not have: {unknown}", file=sys.stderr)
        return 1
    for e in out:
        assert e["category"] in category_ids, e["id"]
        assert e["cost"] in COSTS and e["privilege"] in PRIVILEGES, e["id"]
        for v in e["variables"]:
            livediscover.VariableDef(**v)
        tables = check(e)
        e["tables"] = sorted(tables)
        e["needs"] = livediscover.needs_for(tables, e["privilege"])
        samples = e.pop("samples", {})
        v = validation["queries"].get(e["id"])
        if v and v.get("sql_sha256") == sql_digest(e["sql"]):
            e["validation"] = {k: v.get(k) for k in ("status", "rows", "bytes", "message", "checked_at", "environment")}
        else:
            e["validation"] = {
                "status": "not_run",
                "rows": None,
                "bytes": None,
                "message": None,
                "checked_at": None,
                "environment": None,
            }
        if samples:
            e["samples"] = samples
    doc = {
        "format": "openedr-live-discover-library/1",
        "agent_commit": pack.get("agent_commit", "6d152ee"),
        "generated_by": "scripts/live_discover/build_library.py",
        "validated_at": validation.get("checked_at"),
        "validation_environment": validation.get("environment"),
        "categories": [{"id": i, "label": label, "description": d} for i, label, d in CATEGORIES],
        "queries": out,
    }
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    if check_only:
        if OUT.read_text() != text:
            print(f"{OUT.relative_to(ROOT)} is stale: run scripts/live_discover/build_library.py", file=sys.stderr)
            return 1
        print(f"{OUT.relative_to(ROOT)} is up to date ({len(out)} queries)")
        return 0
    OUT.write_text(text)
    counts: dict[str, int] = {}
    for e in out:
        counts[e["validation"]["status"]] = counts.get(e["validation"]["status"], 0) + 1
    print(f"{len(out)} queries ({len(pack['queries'])} agent pack, {len(CURATED)} curated) -> {OUT.relative_to(ROOT)}")
    print("validation:", ", ".join(f"{k}={n}" for k, n in sorted(counts.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main(check_only="--check" in sys.argv[1:]))
