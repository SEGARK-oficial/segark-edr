"""Sincronização incremental e idempotente de um conector (contrato ``docs/features/identidade-agentes-ia.md`` §4.2).

* Trava o conector (``FOR UPDATE SKIP LOCKED``): duas sincronizações do mesmo conector nunca correm juntas.
* Lê pelo conector (somente leitura) e aplica o lote por chave natural, com o resumo do conteúdo: repetir a mesma
  leitura não muda nada além de ``last_seen_at``.
* O cursor de cada recurso só avança quando o recurso foi lido por inteiro, na mesma transação dos dados.
* Remoção só por ``@removed``/``$deletedEntity`` ou ausência numa listagem completa; concessões e responsáveis só são
  substituídos para a identidade cuja leitura foi completa.
* O uso: ``summary`` (Graph: a última entrada mantida pelo provedor; ausente no relatório completo = nenhuma entrada
  registrada) ou ``events`` (transcrições: guarda o maior carimbo já visto; a cobertura é a retenção a partir da
  primeira leitura contínua). Uma identidade sem ``appId`` não pode ser casada com o relatório: o uso fica
  ``unattributable``, nunca "sem uso".
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from openedr.ai_identity import copilot_studio, entra, sealed, simulated
from openedr.ai_identity.base import Batch, Connector, ConnectorSpec, ResourceResult
from openedr.ai_identity.http import ProviderClient, ProviderError, TokenSource
from openedr.http import ApiError
from openedr.models import AiAgent, AiConnector, AiGrant, AiPrincipal
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

logger = logging.getLogger("openedr.ai_identity.sync")

REGISTRY: dict[str, Connector] = {
    "entra_id": entra.EntraConnector(),
    "copilot_studio": copilot_studio.CopilotStudioConnector(),
}
TOKEN_URL = {"entra_id": entra.token_url, "copilot_studio": copilot_studio.token_url}
BUDGET_S = 240.0
_PRINCIPAL_FIELDS = (
    "app_id",
    "display_name",
    "principal_type",
    "account_enabled",
    "publisher_tenant",
    "tags",
    "provider_created_at",
)
_AGENT_FIELDS = (
    "name",
    "schema_name",
    "state",
    "published_at",
    "auth_mode",
    "configured",
    "connections",
    "provider_created_at",
    "provider_modified_at",
)


def spec(kind: str) -> ConnectorSpec:
    return REGISTRY[kind].spec


def _plain(value: Any) -> str:
    # o banco devolve o instante no fuso da sessão: o resumo compara o instante, não a forma
    return iso(to_utc(value)) if isinstance(value, datetime) else str(value)


def _fields(row: Any, names: tuple[str, ...]) -> dict[str, Any]:
    """Os campos da linha como o banco os guardará: o padrão da coluna no lugar do ``None`` de uma linha nova."""
    out: dict[str, Any] = {}
    for name in names:
        value = getattr(row, name)
        default = type(row).__table__.c[name].default
        if value is None and default is not None:
            value = default.arg(None) if default.is_callable else default.arg
        out[name] = value
    return out


def _digest(values: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(values, sort_keys=True, default=_plain).encode()).hexdigest()


def _known(db: Session, conn: AiConnector) -> dict[str, dict[str, Any]]:
    principals = {
        p.external_id: {"principal_type": p.principal_type, "app_id": p.app_id}
        for p in db.execute(
            select(AiPrincipal).where(AiPrincipal.connector_id == conn.id, AiPrincipal.removed_at.is_(None))
        ).scalars()
    }
    agents = {
        a.external_id: dict(a.refs or {})
        for a in db.execute(
            select(AiAgent).where(AiAgent.connector_id == conn.id, AiAgent.removed_at.is_(None))
        ).scalars()
    }
    return {"principals": principals, "agents": agents}


def _client(
    db: Session, conn: AiConnector, transport: httpx.BaseTransport | None, now: datetime, sleep: Any
) -> ProviderClient | None:
    if conn.mode == "simulated":
        if get_settings().environment == "production":
            raise ApiError(409, "simulated_not_allowed", "simulated connectors are refused in production")
        from openedr.ai_identity.response import effects  # local: response imports this module's peers

        transport = transport or simulated.transport(
            simulated.dataset(
                now,
                str(conn.config.get("scenario") or "default"),
                response_scenario=str(conn.config.get("response_scenario") or "default"),
                effects=effects(db, conn),  # a resposta da 3C já aceita: a leitura seguinte a enxerga
            )
        )
        secret: str | None = "simulado"  # noqa: S105 - o provedor simulado não confere segredo
    else:
        secret = sealed.load(db, conn)
        if secret is None:
            return None
    http = httpx.Client(transport=transport, timeout=30.0, follow_redirects=False)
    tokens = TokenSource(TOKEN_URL[conn.kind](conn.config), str(conn.config.get("client_id")), secret or "")
    return ProviderClient(http, tokens, deadline=time.monotonic() + BUDGET_S, sleep=sleep)


def lock(db: Session, tenant_id: uuid.UUID, connector_id: uuid.UUID) -> AiConnector:
    conn = db.execute(
        select(AiConnector)
        .where(AiConnector.id == connector_id, AiConnector.tenant_id == tenant_id)
        .with_for_update(skip_locked=True)
    ).scalar_one_or_none()
    if conn is None:
        exists = db.execute(
            select(AiConnector.id).where(AiConnector.id == connector_id, AiConnector.tenant_id == tenant_id)
        ).scalar_one_or_none()
        if exists is None:
            raise ApiError(404, "not_found", "connector not found")
        raise ApiError(409, "sync_in_progress", "this connector is being synchronised now")
    return conn


def run(
    db: Session,
    conn: AiConnector,
    *,
    now: datetime | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Any = time.sleep,
) -> dict[str, Any]:
    """Sincroniza um conector já travado (:func:`lock`). Não faz commit: quem chama decide."""
    now = now or utc_now()
    impl = REGISTRY[conn.kind]
    conn.last_attempt_at = now
    conn.sync_seq += 1
    try:
        client = _client(db, conn, transport, now, sleep)
    except sealed.CredentialUnavailable as exc:  # sem a KEK ou a linha não abre: registra e segue o intervalo
        return _fail(conn, impl.spec, now, "secret_unavailable", exc.message)
    if client is None:
        return _fail(conn, impl.spec, now, "no_credential", "sem credencial de leitura")
    try:
        for scope in impl.scopes(dict(conn.config)).values():
            client.token(scope)  # token recusado: nada é lido e nada muda
        batch = impl.read(client, dict(conn.config), dict(conn.cursor or {}), now, _known(db, conn))  # type: ignore[call-arg]
    except ProviderError as exc:  # o token falhou: nada foi lido
        return _fail(conn, impl.spec, now, "forbidden" if exc.kind == "forbidden" else exc.kind, exc.text)
    finally:
        client.http.close()
    changes = _apply(db, conn, batch, now)
    _resources(conn, impl.spec, batch, now)
    core_ok = all(batch.resources.get(n, ResourceResult("error")).status == "complete" for n in impl.spec.core())
    if core_ok:
        conn.last_success_at, conn.last_error_code, conn.last_error = now, None, None
    else:
        worst = next(
            batch.resources[n]
            for n in impl.spec.core()
            if batch.resources.get(n, ResourceResult("error")).status != "complete"
        )
        conn.last_error_code = "core_" + worst.status
        conn.last_error = (worst.message or "")[:500] or None
    conn.updated_at = now
    db.flush()
    stats = {"requests": client.requests, "throttled": client.throttled, "waited_s": round(client.waited_s, 2)}
    logger.info("ai connector sync", extra={"connector_id": str(conn.id), "kind": conn.kind, **stats})
    return {
        "status": "complete"
        if core_ok and all(r.status in ("complete", "skipped") for r in batch.resources.values())
        else "partial",
        "resources": {
            k: {"status": v.status, "count": v.count, "message": v.message or None} for k, v in batch.resources.items()
        },
        "changes": changes,
        "stats": stats,
    }


def _fail(conn: AiConnector, sp: ConnectorSpec, now: datetime, code: str, message: str) -> dict[str, Any]:
    conn.last_error_code, conn.last_error = code, message[:500]
    state = dict(conn.resources or {})
    status = (
        "forbidden"
        if code in ("forbidden", "no_credential", "secret_unavailable")
        else ("throttled" if code == "throttled" else "error")
    )
    for r in sp.resources:
        prev = state.get(r.name) or {}
        state[r.name] = {**prev, "status": status, "attempt_at": iso(now), "message": message[:300]}
    conn.resources = state
    conn.updated_at = now
    return {
        "status": code,
        "resources": {r.name: {"status": status, "count": 0, "message": message} for r in sp.resources},
        "changes": {},
    }


def _resources(conn: AiConnector, sp: ConnectorSpec, b: Batch, now: datetime) -> None:
    state = dict(conn.resources or {})
    cursor = dict(conn.cursor or {})
    for name, rr in b.resources.items():
        prev = state.get(name) or {}
        st = {
            "status": rr.status,
            "attempt_at": iso(now),
            "count": rr.count,
            "message": rr.message[:300],
            "at": iso(now) if rr.status == "complete" else prev.get("at"),
            "coverage_from": prev.get("coverage_from"),
        }
        if rr.reset_cursor:
            cursor.pop(name, None)
        elif rr.status == "complete" and rr.cursor:
            cursor[name] = rr.cursor
        state[name] = st
    usage = "sign_in" if conn.kind == "entra_id" else "usage"
    u = state.get(usage)
    if u and u.get("status") == "complete":
        if sp.usage_semantics == "summary":
            declared = conn.config.get("usage_coverage_from")
            if declared:
                u["coverage_from"] = declared if "T" in declared else f"{declared}T00:00:00Z"
            elif not u.get("coverage_from"):
                u["coverage_from"] = iso(now)
        else:
            retention = timedelta(days=int(conn.config.get("transcript_retention_days", 30)))
            prev = (conn.resources or {}).get(usage) or {}
            last = prev.get("at")
            continuous = (
                last is not None and now - to_utc(datetime.fromisoformat(last.replace("Z", "+00:00"))) <= retention
            )
            if not (continuous and prev.get("coverage_from")):
                u["coverage_from"] = iso(now - retention)
    conn.resources = state
    conn.cursor = cursor


def _apply(db: Session, conn: AiConnector, b: Batch, now: datetime) -> dict[str, dict[str, int]]:
    counts = {k: {"added": 0, "updated": 0, "removed": 0} for k in ("principals", "agents", "grants")}
    principals = {
        p.external_id: p for p in db.execute(select(AiPrincipal).where(AiPrincipal.connector_id == conn.id)).scalars()
    }
    agents = {a.external_id: a for a in db.execute(select(AiAgent).where(AiAgent.connector_id == conn.id)).scalars()}

    # identidades
    for ext, rec in b.principals.items():
        row = principals.get(ext)
        if row is None:
            if "principal_type" not in rec:
                continue  # atualização parcial de algo que nunca listamos
            row = AiPrincipal(tenant_id=conn.tenant_id, connector_id=conn.id, external_id=ext, first_seen_at=now)
            db.add(row)
            principals[ext] = row
            counts["principals"]["added"] += 1
            before = None
        else:
            before = row.digest
        for key in _PRINCIPAL_FIELDS:
            if key in rec:
                setattr(row, key, rec[key])
        row.digest = _digest(_fields(row, _PRINCIPAL_FIELDS))
        if before is not None and (before != row.digest or row.removed_at is not None):
            counts["principals"]["updated"] += 1
        row.removed_at, row.last_seen_at = None, now
    gone = set(b.removed_principals)
    for ext, row in principals.items():
        if row.principal_type in b.principals_full_types and ext not in b.principals:
            gone.add(ext)
    for ext in gone:
        row = principals.get(ext)
        if row is not None and row.removed_at is None:
            row.removed_at = now
            counts["principals"]["removed"] += 1

    # agentes
    listed = {ext for ext, rec in b.agents.items() if "schema_name" in rec}
    for ext, rec in b.agents.items():
        row = agents.get(ext)
        if row is None:
            if ext not in listed:
                continue
            row = AiAgent(
                tenant_id=conn.tenant_id,
                connector_id=conn.id,
                external_id=ext,
                first_seen_at=now,
                environment=str(conn.config.get("environment_url", "")),
            )
            db.add(row)
            agents[ext] = row
            counts["agents"]["added"] += 1
            before = None
        else:
            before = row.digest
        for key in _AGENT_FIELDS:
            if key in rec:
                setattr(row, key, rec[key])
        refs = dict(row.refs or {})
        for key in ("owner_ref", "connection_ref"):
            if key in rec:
                refs[key] = rec[key]
        row.refs = refs
        row.digest = _digest(_fields(row, _AGENT_FIELDS))
        if before is not None and (before != row.digest or row.removed_at is not None) and ext in listed:
            counts["agents"]["updated"] += 1
        if ext in listed:
            row.removed_at, row.last_seen_at = None, now
    gone = set(b.removed_agents)
    if b.agents_full:
        gone |= {ext for ext in agents if ext not in listed}
    for ext in gone:
        row = agents.get(ext)
        if row is not None and row.removed_at is None:
            row.removed_at = now
            counts["agents"]["removed"] += 1

    subjects: dict[str, AiPrincipal | AiAgent] = {**principals, **agents}
    live = {ext: row for ext, row in subjects.items() if row.removed_at is None}

    # responsáveis: substituídos só para quem foi lido por inteiro
    owners_ran = b.resources.get("owners") is not None and b.resources["owners"].status != "skipped"
    for ext, row in live.items():
        if ext in b.owners:
            row.owners = b.owners[ext]
            row.owners_status, row.owners_observed_at = "complete", now
        elif owners_ran:
            row.owners_status = "unavailable"

    # concessões: o estado da leitura por identidade
    grants_ran = b.resources.get("grants") is not None and b.resources["grants"].status != "skipped"
    for ext, row in live.items():
        if not isinstance(row, AiPrincipal) or not grants_ran:
            continue
        if ext in b.grants:
            row.grants_status, row.grants_observed_at = "complete", now
        else:
            row.grants_status = "unavailable"
    if b.grants:
        existing: dict[tuple[str, str, str, str], AiGrant] = {
            (g.subject_external_id, g.kind, g.external_id, g.permission): g
            for g in db.execute(
                select(AiGrant).where(
                    AiGrant.connector_id == conn.id, or_(*[AiGrant.subject_external_id == s for s in b.grants])
                )
            ).scalars()
        }
        seen: set[tuple[str, str, str, str]] = set()
        for subject, rows in b.grants.items():
            for r in rows:
                key = (subject, r["kind"], r["external_id"], r["permission"])
                if key in seen:
                    continue
                seen.add(key)
                g = existing.get(key)
                if g is None:
                    g = AiGrant(
                        tenant_id=conn.tenant_id,
                        connector_id=conn.id,
                        subject_external_id=subject,
                        kind=r["kind"],
                        external_id=r["external_id"],
                        permission=r["permission"],
                    )
                    db.add(g)
                    counts["grants"]["added"] += 1
                elif g.removed_at is not None or (g.resource_name, g.consent_type, g.on_behalf_of) != (
                    r["resource_name"],
                    r["consent_type"],
                    r["on_behalf_of"],
                ):
                    counts["grants"]["updated"] += 1
                g.resource_id, g.resource_name = r["resource_id"], r["resource_name"]
                g.consent_type, g.on_behalf_of = r["consent_type"], r["on_behalf_of"]
                g.granted_at = r.get("granted_at") or g.granted_at
                g.observed_at, g.removed_at = now, None
        for key, g in existing.items():
            if key not in seen and g.removed_at is None:
                g.removed_at = now
                counts["grants"]["removed"] += 1

    # uso
    if b.usage_full or b.usage:
        for ext, row in live.items():
            hit = b.usage.get(ext)
            if isinstance(row, AiPrincipal):
                if not b.usage_full:
                    continue
                if not row.app_id:
                    row.sign_in = {"last_at": None, "kind": "sign_in", "observed_at": iso(now), "unattributable": True}
                else:
                    row.sign_in = {
                        "last_at": iso(hit["last_at"]) if hit else None,
                        "kind": "sign_in",
                        "observed_at": iso(now),
                    }
            else:
                prev = (row.usage or {}).get("last_at")
                new = iso(hit["last_at"]) if hit else None
                last = max([v for v in (prev, new) if v], default=None)
                row.usage = {"last_at": last, "kind": "conversation", "observed_at": iso(now)}
    return counts


def _due_one(c: AiConnector, now: datetime) -> list[tuple[uuid.UUID, uuid.UUID]]:
    if not c.enabled or (c.mode == "simulated" and get_settings().environment == "production"):
        return []
    if c.last_attempt_at is None or now - to_utc(c.last_attempt_at) >= timedelta(minutes=c.sync_interval_min):
        return [(c.tenant_id, c.id)]
    return []


def due(db: Session, now: datetime) -> list[tuple[uuid.UUID, uuid.UUID]]:
    rows = db.execute(select(AiConnector).where(AiConnector.enabled.is_(True))).scalars().all()
    return [key for c in rows for key in _due_one(c, now)]


def run_due() -> int:
    """O agendador (manutenção da API). Cada conector na sua transação; falha de um não para os outros."""
    from openedr.db import session_scope

    with session_scope() as db:
        pending = due(db, utc_now())
    done = 0
    for tenant_id, connector_id in pending:
        try:
            with session_scope() as db:
                conn = lock(db, tenant_id, connector_id)
                if (tenant_id, connector_id) not in _due_one(conn, utc_now()):
                    continue  # outra réplica da API acabou de sincronizar
                run(db, conn)
            done += 1
        except ApiError as exc:
            if exc.code != "sync_in_progress":
                logger.warning("ai connector sync refused", extra={"connector_id": str(connector_id), "code": exc.code})
        except Exception:
            logger.exception("ai connector sync failed", extra={"connector_id": str(connector_id)})
    return done
