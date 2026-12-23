"""Saúde de um conector (contrato ``docs/features/identidade-agentes-ia.md`` §9.1), derivada do resultado da última
leitura de cada recurso e das datas; nunca guardada à parte.

Ordem: ``never`` (nenhuma tentativa) → ``no_permission`` (sem credencial, token recusado ou 401/403 num recurso
core) → ``degraded`` (algum recurso sem leitura completa) → ``delayed`` (a última leitura completa dos recursos core
passou do atraso máximo) → ``ok``.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from openedr.ai_identity.base import ConnectorSpec
from openedr.ai_identity.evaluate import Source
from openedr.models import AiConnector
from openedr.timeutil import to_utc

LABELS = {
    "ok": "em dia",
    "degraded": "degradado",
    "no_permission": "sem permissão",
    "delayed": "atrasado",
    "never": "aguardando a primeira sincronização",
}
RESOURCE_TEXT = {
    "partial": "leitura parcial",
    "forbidden": "sem permissão",
    "throttled": "limitado pelo provedor",
    "error": "falhou",
    "skipped": "desligado",
}


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return to_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


def resources(connector: AiConnector, spec: ConnectorSpec) -> list[dict[str, Any]]:
    state = connector.resources or {}
    out = []
    for r in spec.resources:
        s = state.get(r.name) or {}
        out.append(
            {
                "name": r.name,
                "label": r.label,
                "core": r.core,
                "status": s.get("status") or "never",
                "at": s.get("at"),
                "attempt_at": s.get("attempt_at"),
                "count": s.get("count"),
                "message": s.get("message") or None,
                "coverage_from": s.get("coverage_from"),
            }
        )
    return out


def health(connector: AiConnector, spec: ConnectorSpec, now: datetime) -> dict[str, Any]:
    res = resources(connector, spec)
    reasons: list[str] = []
    if connector.last_attempt_at is None:
        return {"status": "never", "reasons": ["Nenhuma sincronização ainda."], "resources": res}
    if not connector.enabled:
        reasons.append("Conector desabilitado: os dados param de ser atualizados.")
    core = [r for r in res if r["core"]]
    if connector.last_error_code in ("no_credential", "secret_unavailable", "forbidden"):
        reasons.insert(
            0,
            {
                "no_credential": "Sem credencial de leitura guardada.",
                "secret_unavailable": "A credencial guardada não abre (falta a chave de cifra da plataforma).",
            }.get(
                connector.last_error_code or "",
                f"O provedor recusou o token: {connector.last_error or 'credencial inválida'}.",
            ),
        )
        return {"status": "no_permission", "reasons": reasons, "resources": res}
    if any(r["status"] == "forbidden" for r in core):
        reasons += [f"{r['label']}: sem permissão." for r in core if r["status"] == "forbidden"]
        return {"status": "no_permission", "reasons": reasons, "resources": res}
    bad = [r for r in res if r["status"] in ("partial", "forbidden", "throttled", "error", "never")]
    if bad:
        reasons += [
            f"{r['label']}: {RESOURCE_TEXT.get(r['status'], 'sem leitura')}"
            + (f" ({r['message']})" if r["message"] else "")
            + "."
            for r in bad
        ]
        return {"status": "degraded", "reasons": reasons, "resources": res}
    lag = timedelta(minutes=connector.max_lag_min)
    oldest = [_when(r["at"]) for r in core]
    if any(t is None or now - t > lag for t in oldest):
        reasons.append(f"A última leitura completa passou do atraso máximo ({connector.max_lag_min} min).")
        return {"status": "delayed", "reasons": reasons, "resources": res}
    return {"status": "ok", "reasons": reasons, "resources": res}


def source(connector: AiConnector | None, spec: ConnectorSpec | None, name: str) -> Source:
    """A fonte ``name`` do conector para a avaliação (``missing`` sem conector ou recurso desligado)."""
    if connector is None or spec is None:
        return Source(name, "missing")
    s = (connector.resources or {}).get(name) or {}
    status = s.get("status") or "missing"
    if status == "skipped":
        status = "missing"
    if not connector.enabled and status == "complete":
        status = "complete"  # a atualidade (``at``) já diz que parou
    return Source(
        f"{connector.kind}:{name}",
        status,
        at=_when(s.get("at")),
        coverage_from=_when(s.get("coverage_from")),
        label=f"{connector.name} · {spec.label(name).lower()}",
    )
