"""Cadeia de suprimentos de IA (fase 5) na demo: DADOS FICTÍCIOS.

* um modelo pickle (``classificador-ficticio.pt``) cujo risco de carga subiu para alto: o pickle importa
  ``posix.system`` (``pickle_dangerous_import``), análise completa, hash calculado e procedência sem garantia;
* uma skill do projeto que passou a ter Unicode invisível (``invisible_unicode``), com o repositório e a revisão;
* a ferramenta MCP ``delete_branch`` do servidor fictício que mudou de descrição depois de aprovada por dois
  operadores: a linha ``invalidated`` com ``changed_fields = ["description"]`` reabre a avaliação, invalida a
  aprovação, marca a exceção fixada na identidade antiga e lista a sessão que usou a versão anterior.

Nada é carregado nem executado: são só as linhas que o agente mandaria (contrato do agente
``cadeia-suprimentos-ia.md``), com hashes e nomes inventados.
"""

import hashlib
import json
import time
from collections.abc import Callable
from typing import Any

import governance3a as g3
from demo_lib import HOSTS, AgentClient, item

REV = "demo-5.1"
TOOL = "delete_branch"


def _h(*parts: str) -> str:
    return hashlib.sha256(":".join(parts).encode()).hexdigest()


OLD_ID = g3._h("identidade", TOOL)
NEW_ID = _h("identidade", TOOL, "descricao-nova")


def _policy() -> dict[str, Any]:
    doc = json.loads(json.dumps(g3.POLICY))
    doc["rev"] = REV
    doc["governance"]["rules"].insert(
        0,
        {
            "id": "excecao-limpeza",
            "decision": "allow",
            "match": {"server": g3.SERVER, "tool": TOOL, "tool_identity": OLD_ID},
            "expires_at": "2027-02-28T23:59:59Z",
            "label": "limpeza de branches do projeto fictício",
            "exception": {
                "owner": "ana-ficticia",
                "justification": "limpeza semanal de branches antigos (fictício)",
                "ticket": "MUD-0042",
            },
        },
    )
    return doc


def _inventory(host: Any, asset: Callable[..., dict[str, str]], now: int) -> list[dict[str, Any]]:
    home = f"/home/{host.user}"
    proj = f"{home}/projetos/app-ficticio"
    model = asset(
        host,
        "model",
        "pytorch",
        "classificador-ficticio.pt",
        f"{home}/modelos/classificador-ficticio.pt",
        "high",
        f"model:user:{host.uid}",
        scope="user",
    )
    skill = asset(
        host,
        "instruction",
        "claude_code",
        "publicar-ficticio/SKILL.md",
        f"{proj}/.claude/skills/publicar-ficticio/SKILL.md",
        "high",
        f"instr:project:{proj}",
        scope=proj,
    )
    model_sha = _h("modelo", "classificador", "v2")
    skill_sha = _h("skill", "publicar", "v2")

    def row(a: dict[str, str], change: str, ts: int, fp: str, prev: str, **extra: str) -> dict[str, Any]:
        cols = {
            "consumer": "pack",
            "scan_id": f"s-{ts}",
            "change": change,
            **a,
            "fingerprint": fp,
            "previous_fingerprint": prev,
            "first_seen": str(now - 5 * 86400),
            "last_seen": str(ts),
            "source_status": "complete",
            "committed": "1",
            "_op": "added",
            **extra,
        }
        return item("inv_ai_asset_changes", cols, ts)

    model_prov = {
        "origin": "user_file",
        "integrity": "computed",
        "sha256": model_sha,
        "assurance": "unknown",
        "signature": "not_checked",
        "evidence": ["sha256:computed"],
        "version_of_rules": "provenance/1",
    }
    skill_prov = {
        "origin": "project_file",
        "repository": "https://git.exemplo-ficticio.com/acme/app-ficticio.git",
        "revision": _h("commit", "app-ficticio")[:40],
        "integrity": "computed",
        "sha256": skill_sha,
        "assurance": "pinned",
        "signature": "not_checked",
        "evidence": ["revision:HEAD"],
        "version_of_rules": "provenance/1",
    }
    common_model = {"analysis": "complete", "analyzer": "load_risk/2", "identity": "unknown"}
    return [
        row(
            model,
            "added",
            now - 5 * 86400,
            _h("fp", "modelo", "v1")[:16],
            "",
            signals="pickle",
            sha256=_h("modelo", "classificador", "v1"),
            provenance=json.dumps({**model_prov, "sha256": _h("modelo", "classificador", "v1")}),
            **common_model,
        ),
        row(
            model,
            "changed",
            now - 3 * 3600,
            _h("fp", "modelo", "v2")[:16],
            _h("fp", "modelo", "v1")[:16],
            changed_aspects="content,load_risk",
            signals="pickle_dangerous_import,pickle",
            sha256=model_sha,
            provenance=json.dumps(model_prov),
            **common_model,
        ),
        row(
            skill,
            "added",
            now - 4 * 86400,
            _h("fp", "skill", "v1")[:16],
            "",
            signals="",
            sha256=_h("skill", "publicar", "v1"),
            analysis="complete",
            analyzer="instruction_signals/2",
            identity="pinned",
            provenance=json.dumps({**skill_prov, "sha256": _h("skill", "publicar", "v1")}),
        ),
        row(
            skill,
            "changed",
            now - 2 * 3600,
            _h("fp", "skill", "v2")[:16],
            _h("fp", "skill", "v1")[:16],
            changed_aspects="content,signals",
            signals="invisible_unicode",
            sha256=skill_sha,
            analysis="complete",
            analyzer="instruction_signals/2",
            identity="pinned",
            provenance=json.dumps(skill_prov),
        ),
    ]


def seed(
    apis: dict[str, Any],
    devices: dict[str, Any],
    agents: dict[str, AgentClient],
    asset: Callable[..., dict[str, str]],
) -> None:
    host = g3.GOVERNED[0]
    device = devices[host.name]
    now = int(time.time())
    # inventário: o pickle de risco alto e a skill com Unicode invisível (no primeiro host Linux)
    linux = next(h for h in HOSTS if h.os == "linux")
    agents[linux.name].post_items(_inventory(linux, asset, now))
    # a política ganha uma exceção fixada na identidade atual da ferramenta
    apis["admin"].post("/api/ai/governance/policy", {"document": _policy(), "comment": "exceção de limpeza (fictícia)"})
    # uma sessão usa a ferramenta (identidade antiga) e uma chamada destrutiva fica retida e é aprovada por dois
    used = g3._row(
        host,
        device["device_id"],
        9001,
        now - 1800,
        tool=TOOL,
        tool_identity=OLD_ID,
        action="destructive",
        rule_id="excecao-limpeza",
        policy_rev=REV,
        arg_keys='["branch","repo"]',
    )
    held = g3.pending_row(host, device, 9002, now - 60)
    agents[host.name].post_items(
        [item("exec_ai_tool_calls", used, now - 1800), item("exec_ai_tool_calls", held, now - 60)]
    )
    body = {
        "device_id": device["device_id"],
        "pending_id": held["pending_id"],
        "verdict": "approve",
        "binding_hash": held["binding_hash"],
        "note": "limpeza aprovada (fictícia)",
    }
    apis["ana-ficticia"].post("/api/ai/governance/approvals", body)
    apis["bruno-ficticio"].post("/api/ai/governance/approvals", body)
    time.sleep(1.5)  # a mudança vem depois da aprovação
    later = int(time.time())
    changed = g3._row(
        host,
        device["device_id"],
        9003,
        later,
        session="",
        tool=TOOL,
        tool_identity=NEW_ID,
        action="unknown",
        decision="deny",
        effective="invalidated",
        reason="tool_identity_changed",
        forward_state="invalidated",
        result="",
        rule_id="",
        arg_keys="[]",
        arg_bytes="0",
        changed_fields='["description"]',
    )
    agents[host.name].post_items([item("exec_ai_tool_calls", changed, later)])
    got = apis["ana-ficticia"].get("/api/ai/supply-chain/assessments")
    print(
        f"demo: cadeia de suprimentos (fase 5): {got['counts']['open']} reavaliações abertas "
        "(pickle de risco alto, skill com Unicode invisível, ferramenta MCP com descrição nova)"
    )
