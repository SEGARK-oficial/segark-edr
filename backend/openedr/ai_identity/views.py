"""As telas da console (contrato ``docs/features/identidade-agentes-ia.md`` §9): monta os sujeitos da avaliação a
partir das linhas do tenant e devolve a lista, o detalhe e os conectores com a saúde. Toda consulta filtra pelo
tenant."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr.ai_identity import evaluate as ev
from openedr.ai_identity import health as hl
from openedr.ai_identity import sealed
from openedr.ai_identity.sync import REGISTRY
from openedr.models import (
    AiAgent,
    AiApproval,
    AiConnector,
    AiEndpointLink,
    AiGrant,
    AiPrincipal,
    Device,
)
from openedr.timeutil import iso, to_utc

STATES = ("unapproved", "orphan", "dormant", "coverage_insufficient", "excessive", "removed")


class Snapshot:
    """Tudo o que a avaliação de um tenant precisa, lido uma vez por pedido."""

    def __init__(self, db: Session, tenant_id: uuid.UUID, now: datetime) -> None:
        self.now = now
        self.connectors = {
            c.id: c for c in db.execute(select(AiConnector).where(AiConnector.tenant_id == tenant_id)).scalars()
        }
        self.principals = {
            p.id: p for p in db.execute(select(AiPrincipal).where(AiPrincipal.tenant_id == tenant_id)).scalars()
        }
        self.agents = {a.id: a for a in db.execute(select(AiAgent).where(AiAgent.tenant_id == tenant_id)).scalars()}
        self.grants: dict[tuple[uuid.UUID, str], list[AiGrant]] = {}
        for g in db.execute(
            select(AiGrant).where(AiGrant.tenant_id == tenant_id, AiGrant.removed_at.is_(None))
        ).scalars():
            self.grants.setdefault((g.connector_id, g.subject_external_id), []).append(g)
        self.approvals = {
            (a.subject_kind, a.subject_id): a
            for a in db.execute(select(AiApproval).where(AiApproval.tenant_id == tenant_id)).scalars()
        }
        self.by_app: dict[str, list[AiPrincipal]] = {}
        for p in self.principals.values():
            if p.app_id and p.removed_at is None:
                self.by_app.setdefault(p.app_id, []).append(p)

    def spec(self, conn: AiConnector | None) -> Any:
        return REGISTRY[conn.kind].spec if conn is not None else None

    def ctx(self, conn: AiConnector | None) -> ev.Context:
        return ev.Context(
            now=self.now,
            dormancy_days=conn.dormancy_days if conn else 30,
            max_lag=timedelta(minutes=conn.max_lag_min if conn else 1440),
        )

    # ------------------------------------------------------------------ sujeitos

    def _approval(self, kind: str, sid: uuid.UUID) -> ev.Approval | None:
        a = self.approvals.get((kind, sid))
        return None if a is None else ev.Approval(a.status, tuple(a.allowed or ()), a.decided_at)

    @staticmethod
    def _owners(rows: list[dict[str, Any]]) -> tuple[ev.Owner, ...]:
        return tuple(
            ev.Owner(
                str(o.get("external_id", "")), str(o.get("kind", "unknown")), str(o.get("name", "")), o.get("active")
            )
            for o in rows or []
            if isinstance(o, dict)
        )

    def _owner_source(self, row: AiPrincipal | AiAgent, conn: AiConnector | None, agent_identity: bool) -> ev.Source:
        base = hl.source(conn, self.spec(conn), "owners")
        status = (
            "complete" if row.owners_status == "complete" else (base.status if base.status != "complete" else "error")
        )
        label = base.label
        if agent_identity and not any(o.get("active") is True for o in row.owners or [] if isinstance(o, dict)):
            status, label = "partial", f"{base.label} (patrocinadores não lidos: exigem permissão de escrita)"
        return ev.Source(base.name, status, at=row.owners_observed_at, label=label)

    def principal_model(self, p: AiPrincipal) -> ev.Principal:
        conn = self.connectors.get(p.connector_id)
        base = hl.source(conn, self.spec(conn), "grants")
        status = (
            "complete" if p.grants_status == "complete" else (base.status if base.status != "complete" else "error")
        )
        gsource = ev.Source(base.name, status, at=p.grants_observed_at, label=base.label)
        grants = tuple(
            ev.Grant(
                principal=p.external_id,
                kind=g.kind,
                resource_id=g.resource_id,
                resource_name=g.resource_name,
                permission=g.permission,
                consent_type=g.consent_type,
                on_behalf_of=g.on_behalf_of,
                expires_at=g.expires_at,
                observed_at=g.observed_at,
                external_id=g.external_id,
            )
            for g in self.grants.get((p.connector_id, p.external_id), [])
            if g.kind in ("app_role", "delegated")
        )
        return ev.Principal(
            external_id=p.external_id,
            name=p.display_name or p.external_id,
            app_id=p.app_id,
            enabled=p.account_enabled,
            grants_source=gsource,
            grants=grants,
            removed=p.removed_at is not None,
        )

    def subject_principal(self, p: AiPrincipal) -> ev.Subject:
        conn = self.connectors.get(p.connector_id)
        usage_src = hl.source(conn, self.spec(conn), "sign_in")
        sign_in = p.sign_in or {}
        if sign_in.get("unattributable"):
            usage_src = ev.Source(
                usage_src.name, "missing", label=f"{usage_src.label} (identidade sem appId no relatório)"
            )
        last = _when(sign_in.get("last_at"))
        return ev.Subject(
            kind="principal",
            id=str(p.id),
            name=p.display_name or p.external_id,
            created_at=p.provider_created_at,
            removed=p.removed_at is not None,
            owners=self._owners(p.owners),
            owners_source=self._owner_source(p, conn, p.principal_type == "agent_identity"),
            principals=(self.principal_model(p),),
            usage=ev.Usage(last, usage_src, "sign_in"),
            approval=self._approval("principal", p.id),
        )

    def run_as(self, a: AiAgent) -> tuple[list[AiPrincipal], list[str], list[dict[str, Any]]]:
        found: dict[uuid.UUID, AiPrincipal] = {}
        unresolved: list[str] = []
        shown: list[dict[str, Any]] = []
        for r in a.run_as or []:
            app = str(r.get("app_id") or "")
            hits = self.by_app.get(app, []) if app else []
            for p in hits:
                found[p.id] = p
                shown.append(_run_as_view(p, "exact_identifier", f"appId {app} declarado pelo provedor", None))
            if app and not hits:
                unresolved.append(app)
        for r in a.run_as_confirmed or []:
            try:
                pid = uuid.UUID(str(r.get("principal_id")))
            except ValueError:
                continue
            p = self.principals.get(pid)
            if p is not None and p.id not in found:
                found[p.id] = p
                shown.append(_run_as_view(p, "analyst_confirmed", str(r.get("evidence") or ""), r.get("at")))
        return list(found.values()), unresolved, shown

    def subject_agent(self, a: AiAgent) -> ev.Subject:
        conn = self.connectors.get(a.connector_id)
        principals, unresolved, _ = self.run_as(a)
        usage = a.usage or {}
        return ev.Subject(
            kind="agent",
            id=str(a.id),
            name=a.name or a.schema_name or a.external_id,
            created_at=a.provider_created_at,
            removed=a.removed_at is not None,
            owners=self._owners(a.owners),
            owners_source=self._owner_source(a, conn, False),
            principals=tuple(self.principal_model(p) for p in principals),
            run_as_unresolved=tuple(unresolved),
            configured=tuple(c for c in a.configured or [] if isinstance(c, dict)),
            configured_source=hl.source(conn, self.spec(conn), "components"),
            connections=tuple(
                ev.Connection(
                    str(c.get("connector", "")),
                    str(c.get("auth", "unknown")),
                    str(c.get("name", "")),
                    str(c.get("owner", "")),
                )
                for c in a.connections or []
                if isinstance(c, dict)
            ),
            usage=ev.Usage(_when(usage.get("last_at")), hl.source(conn, self.spec(conn), "usage"), "conversation"),
            approval=self._approval("agent", a.id),
        )

    def evaluate(self, kind: str, row: AiPrincipal | AiAgent) -> tuple[ev.Subject, dict[str, Any]]:
        subject = self.subject_agent(row) if kind == "agent" else self.subject_principal(row)  # type: ignore[arg-type]
        return subject, ev.evaluate(subject, self.ctx(self.connectors.get(row.connector_id)))

    def connector_brief(self, conn: AiConnector | None) -> dict[str, Any] | None:
        if conn is None:
            return None
        return {
            "id": str(conn.id),
            "name": conn.name,
            "kind": conn.kind,
            "health": hl.health(conn, self.spec(conn), self.now),
        }


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return to_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


def _run_as_view(p: AiPrincipal, basis: str, evidence: str, at: Any) -> dict[str, Any]:
    return {
        "principal_id": str(p.id),
        "external_id": p.external_id,
        "name": p.display_name,
        "app_id": p.app_id,
        "basis": basis,
        "evidence": evidence,
        "created_at": at if isinstance(at, str) else None,
    }


def _subtitle(kind: str, row: AiPrincipal | AiAgent) -> str:
    if kind == "principal":
        assert isinstance(row, AiPrincipal)
        return {
            "agent_identity": "Identidade de agente",
            "service_principal": "Service principal",
            "managed_identity": "Identidade gerenciada",
        }.get(row.principal_type, row.principal_type)
    assert isinstance(row, AiAgent)
    return "Agente do Copilot Studio" + (" (publicado)" if row.published_at else " (rascunho)")


def _row(snap: Snapshot, kind: str, row: AiPrincipal | AiAgent) -> dict[str, Any]:
    subject, result = snap.evaluate(kind, row)
    conn = snap.connectors.get(row.connector_id)
    return {
        "kind": kind,
        "id": str(row.id),
        "name": subject.name,
        "subtitle": _subtitle(kind, row),
        "external_id": row.external_id,
        "connector": {"id": str(conn.id), "name": conn.name, "kind": conn.kind} if conn else None,
        "states": [{"code": s["code"], "detail": s.get("detail")} for s in result["states"]],
        "risk": {"score": result["risk"]["score"], "confidence": result["risk"]["confidence"]},
        "authority": result["relations"]["authority"],
        "last_used_at": iso(subject.usage.last_at),
        "usage_source": {"status": subject.usage.source.status, "observed_at": iso(subject.usage.source.at)},
        "owners": [{"name": o.name, "kind": o.kind, "active": o.active} for o in subject.owners],
        "removed_at": iso(row.removed_at),
    }


def listing(
    db: Session, tenant_id: uuid.UUID, now: datetime, *, kind: str | None, state: str | None, q: str | None
) -> dict[str, Any]:
    snap = Snapshot(db, tenant_id, now)
    rows = [_row(snap, "agent", a) for a in snap.agents.values()] + [
        _row(snap, "principal", p) for p in snap.principals.values()
    ]
    needle = (q or "").strip().lower()

    def base(r: dict[str, Any]) -> bool:
        if kind and r["kind"] != kind:
            return False
        return not needle or any(needle in str(r.get(k) or "").lower() for k in ("name", "external_id", "subtitle"))

    universe = [r for r in rows if base(r)]

    def has(r: dict[str, Any], code: str) -> bool:
        return any(s["code"] == code for s in r["states"])

    current = [r for r in universe if not r["removed_at"]]
    by_state = {code: sum(1 for r in (universe if code == "removed" else current) if has(r, code)) for code in STATES}
    if state == "removed":
        shown = [r for r in universe if r["removed_at"]]
    elif state:
        shown = [r for r in current if has(r, state)]
    else:
        shown = current
    shown.sort(key=lambda r: (-r["risk"]["score"], r["name"].lower()))
    return {
        "items": shown,
        "total": len(shown),
        "counts": {
            "all": len(current),
            "by_kind": {k: sum(1 for r in current if r["kind"] == k) for k in ("agent", "principal")},
            "by_state": by_state,
        },
        "connectors": [snap.connector_brief(c) for c in snap.connectors.values()],
    }


def find(db: Session, tenant_id: uuid.UUID, kind: str, sid: uuid.UUID) -> AiPrincipal | AiAgent | None:
    model = AiAgent if kind == "agent" else AiPrincipal
    return db.execute(select(model).where(model.id == sid, model.tenant_id == tenant_id)).scalar_one_or_none()


def detail(
    db: Session,
    tenant_id: uuid.UUID,
    now: datetime,
    kind: str,
    row: AiPrincipal | AiAgent,
    names: dict[str, str],
    permissions: dict[str, bool],
) -> dict[str, Any]:
    snap = Snapshot(db, tenant_id, now)
    row = (snap.agents if kind == "agent" else snap.principals)[row.id]  # type: ignore[index]
    subject, result = snap.evaluate(kind, row)
    conn = snap.connectors.get(row.connector_id)
    involved = {row.connector_id}
    if isinstance(row, AiAgent):
        principals, _, run_as = snap.run_as(row)
        involved |= {p.connector_id for p in principals}
        facts: dict[str, Any] = {
            "environment": row.environment or None,
            "schema_name": row.schema_name or None,
            "state": row.state or None,
            "auth_mode": row.auth_mode or None,
            "published_at": iso(row.published_at),
            "created_at": iso(row.provider_created_at),
            "modified_at": iso(row.provider_modified_at),
        }
    else:
        run_as = []
        facts = {
            "principal_type": row.principal_type,
            "app_id": row.app_id or None,
            "enabled": row.account_enabled,
            "publisher_tenant": row.publisher_tenant or None,
            "created_at": iso(row.provider_created_at),
        }
    facts |= {
        "first_seen_at": iso(row.first_seen_at),
        "last_seen_at": iso(row.last_seen_at),
        "removed_at": iso(row.removed_at),
    }
    approval = snap.approvals.get((kind, row.id))
    links = db.execute(
        select(AiEndpointLink, Device.hostname)
        .join(Device, Device.id == AiEndpointLink.device_id)
        .where(
            AiEndpointLink.tenant_id == tenant_id,
            AiEndpointLink.subject_kind == kind,
            AiEndpointLink.subject_id == row.id,
            Device.visible(),
        )
        .order_by(AiEndpointLink.created_at)
    ).all()
    return {
        "kind": kind,
        "id": str(row.id),
        "name": subject.name,
        "subtitle": _subtitle(kind, row),
        "external_id": row.external_id,
        "connector": snap.connector_brief(conn),
        "facts": {k: v for k, v in facts.items() if v is not None},
        "owners": [
            {"external_id": o.external_id, "kind": o.kind, "name": o.name, "active": o.active} for o in subject.owners
        ],
        "owners_source": {
            "status": subject.owners_source.status,
            "observed_at": iso(subject.owners_source.at),
            "label": subject.owners_source.label,
        },
        "approval": None
        if approval is None
        else {
            "status": approval.status,
            "allowed": list(approval.allowed or []),
            "note": approval.note,
            "decided_at": iso(approval.decided_at),
            "decided_by": {"id": str(approval.decided_by), "name": names.get(str(approval.decided_by))}
            if approval.decided_by
            else None,
        },
        "relations": result["relations"],
        "states": result["states"],
        "risk": result["risk"],
        "links": [
            {
                "id": str(link.id),
                "device_id": str(link.device_id),
                "hostname": hostname,
                "asset_id": link.asset_id,
                "basis": link.basis,
                "evidence": link.evidence,
                "created_at": iso(link.created_at),
                "created_by": {"id": str(link.created_by), "name": names.get(str(link.created_by))}
                if link.created_by
                else None,
            }
            for link, hostname in links
        ],
        "run_as": run_as,
        "connectors": [snap.connector_brief(snap.connectors[c]) for c in involved if c in snap.connectors],
        "permissions": permissions,
    }


def connector_view(db: Session, conn: AiConnector, now: datetime, admin: bool) -> dict[str, Any]:
    spec = REGISTRY[conn.kind].spec

    def count(model: Any) -> int:
        return db.execute(
            select(func.count()).select_from(model).where(model.connector_id == conn.id, model.removed_at.is_(None))
        ).scalar_one()

    counts = {"principals": count(AiPrincipal), "agents": count(AiAgent), "grants": count(AiGrant)}
    out: dict[str, Any] = {
        "id": str(conn.id),
        "name": conn.name,
        "kind": conn.kind,
        "mode": conn.mode,
        "enabled": conn.enabled,
        "health": hl.health(conn, spec, now),
        "last_attempt_at": iso(conn.last_attempt_at),
        "last_success_at": iso(conn.last_success_at),
        "last_error_code": conn.last_error_code,
        "last_error": conn.last_error,
        "sync_interval_min": conn.sync_interval_min,
        "max_lag_min": conn.max_lag_min,
        "dormancy_days": conn.dormancy_days,
        "counts": counts,
    }
    if admin:
        out["config"] = dict(conn.config or {})
        out["credential"] = sealed.describe(db, conn)
    return out
