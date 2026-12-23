"""Confiança no exec (fase 4B) na demo: DADOS FICTÍCIOS.

* a política vira v3 pela API (administrador de demo), com a governança da 3A e ``exec_trust`` em aprendizado
  (instalador confiável ``dpkg``, decisão tardia ``contain``) e uma regra por ``script_sha256`` que os hosts antigos
  não recebem (cobertura reduzida visível);
* o conjunto aprendido (``inv_exec_trust_learned``) dos dois hosts que leem a v3: executáveis com hash, um script
  pelo interpretador, um binário grande sem hash (regra fraca), código em linha, o que já é confiável pela
  procedência e uma divergência entre a proposta do agente e a da plataforma;
* eventos ``app_control`` com as colunas novas: ``blocked`` (prevenção), ``contained`` (contenção, inclusive de script
  pelo interpretador), ``would_block`` (observação e contenção recusada) e permissões por exceção;
* exceções: uma vigente (pedida pela analista, aprovada pelo administrador), uma aguardando aprovação, uma vencida e uma
  recusada; e uma proposta de perfil estrito aguardando a aprovação de outra pessoa.

Nenhum dado real: hosts, usuários, caminhos e hashes são inventados.
"""

import hashlib
import json
import os
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

from demo_lib import HOST_BY_NAME, AgentClient, item

REV = "demo-4b.1"
LEARNERS = ("dev-ficticio-01", "ml-ficticio-02")
DAY = 86400


def _h(*parts: str) -> str:
    return hashlib.sha256(":".join(parts).encode()).hexdigest()


def _learned(path: str, now: int, **over: Any) -> dict[str, str]:
    sha = over.pop("sha256", _h("conteudo", path))
    kind = over.pop("kind", "exec")
    proposed = over.pop("proposed", "script_sha256" if kind == "script" else "sha256")
    match = {"script_sha256": sha} if proposed == "script_sha256" else {"sha256": sha} if proposed == "sha256" else {}
    if proposed == "path":
        match = {"path": path}
    row = {
        "key": f"sha256:{sha}" if sha else f"path:{path}",
        "kind": kind,
        "path": path,
        "sha256": sha,
        "size": "182044",
        "interpreter": "",
        "app_id": "",
        "name": path.rsplit("/", 1)[-1],
        "category": "",
        "provenance": "none",
        "uids": "1001",
        "first_seen": str(now - 6 * DAY),
        "last_seen": str(now - 900),
        "exec_count": "12",
        "would_block_count": "12",
        "proposed": proposed,
        "proposed_match": json.dumps(match) if match else "",
        "profile_rev": REV,
        "learned_since": str(now - 7 * DAY),
    }
    row.update({k: str(v) for k, v in over.items()})
    return row


def learned_rows(host: str, now: int) -> list[dict[str, str]]:
    user = HOST_BY_NAME[host].user
    rows = [
        _learned(f"/opt/ferramentas-ficticias/bin/{host}-coletor", now, exec_count=41, would_block_count=41),
        _learned("/opt/ferramentas-ficticias/bin/sincroniza", now, exec_count=9, would_block_count=9),
        _learned(
            f"/home/{user}/rotinas/relatorio.py",
            now,
            kind="script",
            interpreter="/usr/bin/python3",
            exec_count=17,
            would_block_count=17,
        ),
        _learned(
            "/opt/modelos-ficticios/bin/servidor-grande",
            now,
            sha256="",
            proposed="path",
            size="734003200",
            exec_count=3,
            would_block_count=3,
        ),
        _learned("", now, kind="inline", sha256="", proposed="inline", interpreter="/usr/bin/bash", exec_count=28),
        _learned("/usr/bin/rsync", now, provenance="installer:dpkg", proposed="none", would_block_count=0),
        _learned("/usr/bin/ls", now, provenance="trusted_base", proposed="none", exec_count=310, would_block_count=0),
    ]
    if host == "dev-ficticio-01":
        # o agente propôs por caminho, mas o hash existe: a plataforma recalcula e aponta a divergência
        rows.append(_learned("/opt/ferramentas-ficticias/bin/diverge", now, proposed="path", exec_count=2))
    return rows


def _av(host: str, n: int, at: int, event: str, enforcement: str, **over: str) -> dict[str, Any]:
    path = over.pop("path", "/srv/baixados-ficticios/ferramenta-remota")
    cols = {
        "event_id": f"app-4b-{_h(host, str(n))[:16]}",
        "kind": "app_control",
        "path": path,
        "sha256": _h("conteudo", path),
        "pid": str(7000 + n),
        "succeeded": "true",
        "result": event,
        "trigger": "exec",
        "event_ts": str(at),
        "app_event": event,
        "app_id": "",
        "app_name": path.rsplit("/", 1)[-1],
        "app_vendor": "",
        "app_category": "unknown",
        "app_group": "",
        "app_risk": "",
        "app_confidence": "",
        "app_source": "content_hash",
        "app_evidence": "",
        "app_action": "block",
        "app_decision_source": "strict_profile",
        "app_rule_id": "",
        "app_protected": "",
        "app_mode": "enforce",
        "app_policy_rev": REV,
        "app_uid": str(HOST_BY_NAME[host].uid),
        "app_package": "",
        "app_publisher": "",
        "app_trusted_base": "false",
        "app_profile": "learning",
        "app_provenance": "none",
        "app_subject": "exec",
        "app_interpreter": "",
        "app_enforcement": enforcement,
        "app_previous": "",
        "app_hash_state": "computed",
    }
    cols.update(over)
    return item("av_events", cols, at)


def av_events(host: str, now: int) -> list[dict[str, Any]]:
    h = HOST_BY_NAME[host]
    rows = [
        _av(host, 1, now - 2 * 3600, "blocked", "prevention", app_profile="strict"),
        _av(
            host,
            2,
            now - 5 * 3600,
            "blocked",
            "prevention",
            app_profile="strict",
            path="/srv/baixados-ficticios/copia-renomeada",
        ),
        _av(
            host,
            3,
            now - 26 * 3600,
            "contained",
            "containment",
            app_profile="strict",
            app_hash_state="background",
            path="/opt/ferramentas-ficticias/bin/baixado",
        ),
        _av(
            host,
            4,
            now - 30 * 3600,
            "contained",
            "containment",
            app_profile="strict",
            app_subject="script",
            app_interpreter="/usr/bin/python3",
            path=f"/home/{h.user}/baixados/instalador.py",
        ),
        _av(host, 5, now - 3 * DAY, "would_block", "observation", path="/opt/ferramentas-ficticias/bin/sincroniza"),
        _av(
            host,
            6,
            now - 3 * DAY - 600,
            "would_block",
            "observation",
            app_evidence="contencao_recusada:processo_saiu",
            path="/srv/baixados-ficticios/curto",
        ),
        _av(
            host,
            7,
            now - 40 * 60,
            "allowed_by_rule",
            "observation",
            app_action="allow",
            app_decision_source="exception",
            app_rule_id="exc-1",
            path=f"/home/{h.user}/bin/relatorio",
        ),
        _av(
            host,
            8,
            now - 4 * 3600,
            "reclassified",
            "",
            app_action="",
            app_decision_source="",
            app_previous="ferramenta/unknown",
            app_name="curl",
            app_id="curl",
            app_category="file_transfer",
            path="/srv/baixados-ficticios/ferramenta",
        ),
    ]
    return rows


def _v3(current: dict[str, Any]) -> dict[str, Any]:
    doc = json.loads(json.dumps(current))
    doc.update({"v": 3, "rev": REV})
    doc["rules"] = [
        *(doc.get("rules") or []),
        {
            "id": "r-rotina-ops",
            "action": "allow",
            "match": {"script_sha256": _h("conteudo", "/srv/ops-ficticio/rotina-noturna.sh")},
            "label": "/srv/ops-ficticio/rotina-noturna.sh",
        },
    ]
    doc["exec_trust"] = {
        "profile": "learning",
        "hash": {"max_bytes": 64 * 1024 * 1024, "budget_ms": 100, "unavailable": "fallback", "background": True},
        "interpreters": {"subject": "script"},
        "trusted_installers": ["dpkg"],
        "late": "contain",
    }
    return doc


def seed(state: Path, devices: dict[str, Any], agents: dict[str, AgentClient]) -> None:
    from seed import Api
    from sqlalchemy import update

    from openedr.db import session_scope
    from openedr.models import ExecTrustException
    from openedr.timeutil import utc_now

    base = os.environ["OPENEDR_DEMO_API"]
    admin = Api(base, state, "admin")
    ana = Api(base, state, "ana-ficticia")
    bruno = Api(base, state, "bruno-ficticio")
    now = int(time.time())

    current = admin.get("/api/ai/governance/policy")["current"]
    admin.post("/api/ai/governance/policy", {"document": _v3(current["document"]), "comment": "Fase 4B: aprendizado"})
    for host in LEARNERS:
        agents[host].post_items([item("inv_exec_trust_learned", r, now - 600) for r in learned_rows(host, now)])
        agents[host].post_items(av_events(host, now))
    # um host antigo (lê só a v1): só observa, sem a classe declarada (o agente anterior não a manda)
    old = "build-ficticio-03"
    agents[old].post_items(
        [_av(old, 20, now - 2 * DAY, "would_block", "", app_profile="", app_subject="", app_hash_state="")]
    )
    print("demo: política v3 em aprendizado, conjunto aprendido de 2 hosts e eventos de prevenção e contenção")

    def request(api: Any, path: str, reason: str, ticket: str | None, days: int, uids: list[int] | None) -> dict:
        body = {"match": {"path": path}, "reason": reason, "ticket": ticket, "valid_days": days, "uids": uids}
        return api.post("/api/ai/exec-trust/exceptions", body)

    vigente = request(ana, "/home/ana-ficticia/bin/relatorio", "fechamento do mês (fictício)", "CHG-1042", 21, [1001])
    admin.post(f"/api/ai/exec-trust/exceptions/{vigente['id']}/approve", {"note": "conferido com o chamado"})
    vencida = request(bruno, "/home/bruno-ficticio/bin/exportar", "migração pontual (fictícia)", "CHG-0990", 1, None)
    admin.post(f"/api/ai/exec-trust/exceptions/{vencida['id']}/approve", {})
    with session_scope() as db:
        db.execute(
            update(ExecTrustException)
            .where(ExecTrustException.exception_id == vencida["exception_id"])
            .values(expires_at=utc_now().replace(microsecond=0) - timedelta(hours=6))
        )
    recusada = request(bruno, "/srv/baixados-ficticios/qualquer", "teste sem chamado (fictício)", None, 30, None)
    admin.post(f"/api/ai/exec-trust/exceptions/{recusada['id']}/reject", {"note": "sem justificativa de negócio"})
    pendente = request(
        bruno, "/opt/modelos-ficticios/bin/servidor-grande", "piloto do modelo local (fictício)", "CHG-2001", 14, [1002]
    )
    print(f"demo: exceções vigente, vencida, recusada e aguardando ({pendente['exception_id']})")

    # a proposta por último: depois de cada exceção aprovada a revisão muda, e a proposta precisa da vigente
    prop = ana.post("/api/ai/exec-trust/proposals", {"include_weak": True, "comment": "sete dias de aprendizado"})
    print(f"demo: proposta de perfil estrito #{prop['sequence']} aguardando outra pessoa ({prop['new_rev']})")
