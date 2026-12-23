"""Cadeia de suprimentos de IA na console (governança de IA, fase 5).

Contrato do agente ``docs/contratos/cadeia-suprimentos-ia.md`` (segark-edr-agent, branch ``feat/governanca-ia-5``) e
``docs/features/cadeia-suprimentos-ia.md``. Três partes:

* **Reavaliação na mudança** (:func:`sync`, :func:`assessments`, :func:`decide`): cada mudança de ativo de IA que o
  agente reconciliou (``inv_ai_asset_changes``, ``change = changed``: dependência, permissões, conteúdo, sinais, risco
  de carga) e cada ferramenta MCP cuja identidade mudou (linha ``invalidated`` de ``ev_ai_tool_calls``, com os campos
  que mudaram: descrição, esquema, anotações) abre uma avaliação. Ao abrir, a plataforma invalida as aprovações da 3A
  da ferramenta ou do servidor (``ai_tool_approval.invalidated_*``), lista as exceções da política vigente que ficaram
  incompatíveis e as sessões que usaram a versão anterior. A sincronização é preguiçosa (na leitura) e idempotente
  (uma avaliação por evento do data lake).
* **AI-BOM** (:func:`aibom`): o inventário atual em CycloneDX 1.7 (esquema fixado na tag 1.7.2, sha256 abaixo), sem
  dados sensíveis (caminho relativo ao home, sem usuário, sem host salvo se pedido, sem valor de variável) e com
  dependência só quando a configuração a declara.
* **Mapeamento de controles** (:data:`CONTROLS`): qual evidência do produto ajuda em cada controle. Não certifica
  conformidade.
"""

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr import ai_governance_policy as gp
from openedr.http import ApiError
from openedr.models import AiControlMapping, AiGovernancePolicy, AiSupplyAssessment, AiToolApproval, Device
from openedr.timeutil import iso, to_utc, utc_now

# ----------------------------------------------------------------------------- constantes

SPEC_VERSION = "1.7"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.7.schema.json"
SCHEMA_SOURCE = "https://raw.githubusercontent.com/CycloneDX/specification/1.7.2/schema/bom-1.7.schema.json"
SCHEMA_SHA256 = "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce"
EXTENSIONS_VERSION = "1"
# As propriedades ``segark:*`` que a AI-BOM pode trazer (a lista vai em ``metadata.properties``).
EXTENSIONS = (
    "segark:extensions",
    "segark:extensions_version",
    "segark:scope",
    "segark:schema_sha256",
    "segark:device_id",
    "segark:hostname",
    "segark:asset_type",
    "segark:client",
    "segark:path",
    "segark:asset_scope",
    "segark:risk",
    "segark:identity",
    "segark:integrity",
    "segark:signature",
    "segark:signals",
    "segark:analysis",
    "segark:analyzer",
    "segark:origin",
    "segark:revision",
    "segark:permissions",
    "segark:declared_sha256",
    "segark:fingerprint",
    "segark:last_change_at",
    "segark:source_incomplete",
    "segark:assessment",
    "segark:dependency_origin",
)
STATUSES = ("open", "accepted", "accepted_with_exception", "rejected", "superseded")
DECISIONS = {"accept": "accepted", "accept_with_exception": "accepted_with_exception", "reject": "rejected"}
TRIGGERS = ("asset_changed", "tool_identity_changed")
TOOL_FIELDS = ("title", "description", "inputSchema", "outputSchema", "annotations")
SUMMARY_SYNC_MAX = 200  # a visão geral não espera por uma fila de milhares de avaliações novas
SYNC_DAYS = 30
BOM_MAX = 10_000  # ativos num documento AI-BOM
SYNC_MAX = 2000
SESSIONS_MAX = 50
APPROVALS_MAX = 100
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_TOKEN = re.compile(r"^[A-Za-z0-9_.:@/+-]{1,128}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HOME = re.compile(r"^(/(?:home|Users)/[^/]+|/root|/var/home/[^/]+)(?=/|$)")
_HOME_ANY = re.compile(r"/(home|Users|var/home)/[^/]+")

# ----------------------------------------------------------------------------- procedência (do agente)

_PROV_TEXT = ("origin", "publisher", "package", "version", "repository", "revision", "integrity", "assurance")


def redact_url(url: str) -> str:
    """URL sem usuário, senha, query nem fragmento (o agente já redige; a plataforma confere de novo)."""
    try:
        p = urlsplit(url)
    except ValueError:
        return ""
    if p.scheme not in ("https", "http", "ssh", "git") or not p.hostname:
        return ""
    host = p.hostname + (f":{p.port}" if p.port else "")
    return urlunsplit((p.scheme, host, p.path, "", ""))[:512]


def redact_path(path: str) -> str:
    """Caminho relativo ao home (``~/…``) e sem nome de usuário no meio."""
    path = _HOME.sub("~", path or "", count=1)
    return _HOME_ANY.sub("/~", path)[:1024]


def _short(v: Any, n: int = 256) -> str:
    return v[:n] if isinstance(v, str) and not _CONTROL.search(v) else ""


def clean_provenance(raw: str) -> dict[str, Any] | None:
    """A procedência que o agente mandou (JSON de ``app_control::provenance``), limitada e redigida de novo."""
    if not raw or not raw.startswith("{"):
        return None
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    out: dict[str, Any] = {k: _short(doc.get(k)) for k in _PROV_TEXT}
    out["repository"] = redact_url(out["repository"]) if out["repository"] else ""
    for k in ("sha256", "declared_sha256"):
        v = str(doc.get(k) or "").lower()
        out[k] = v if _HEX64.match(v) else ""
    out["signature"] = "not_checked"
    deps = doc.get("dependencies") if isinstance(doc.get("dependencies"), list) else []
    out["dependencies"] = [
        {
            "ecosystem": _short(d.get("ecosystem"), 32),
            "name": _short(d.get("name")),
            "version": _short(d.get("version"), 64),
            "origin": "config_args",
        }
        for d in deps[:32]
        if isinstance(d, dict) and d.get("origin") == "config_args" and _short(d.get("name"))
    ]
    perms = doc.get("permissions") if isinstance(doc.get("permissions"), list) else []
    out["permissions"] = [
        "fs:" + redact_path(_short(p)[3:]) if str(p).startswith("fs:") else _short(p) for p in perms[:32]
    ]
    out["permissions"] = [p for p in out["permissions"] if p]
    ev = doc.get("evidence") if isinstance(doc.get("evidence"), list) else []
    out["evidence"] = [e for e in (_short(x, 128) for x in ev[:16]) if e]
    out["rules"] = _short(doc.get("version_of_rules") or doc.get("rules"), 32)
    return out


# ----------------------------------------------------------------------------- reavaliação: sincronização


def _lake(tenant_id: str, sql: str, params: dict[str, Any]) -> Any:
    from openedr import clickhouse

    return clickhouse.tenant_query(tenant_id, sql, params).result_rows


def _known_devices(db: Session, tenant_id: uuid.UUID) -> dict[str, Device]:
    rows = db.execute(select(Device).where(Device.tenant_id == tenant_id, Device.visible())).scalars()
    return {str(d.id): d for d in rows}


def _asset_changes(tenant: str, since: datetime) -> list[dict[str, Any]]:
    from openedr.ai_inventory import _ASSET_COLUMNS, CHANGES_FEED, _asset
    from openedr.search import Query, clickhouse_db

    q = Query(tenant)
    q.where += [
        f"feed = '{CHANGES_FEED}'",
        f"observed_at >= {q.bind(since, 'DateTime')}",
        "columns['change'] = 'changed'",
        "columns['asset_id'] != ''",
    ]
    cols = ", ".join(f"columns['{c}']" for c in ("asset_id", *_ASSET_COLUMNS))
    sql = (
        f"SELECT observed_at, toString(event_id), device_id, {cols} FROM {clickhouse_db()}.events FINAL "  # noqa: S608
        f"WHERE {' AND '.join(q.where)} ORDER BY observed_at, event_id LIMIT {SYNC_MAX}"
    )
    out = []
    for observed_at, event_id, device, asset_id, *values in _lake(tenant, sql, q.params):
        item = _asset(dict(zip(_ASSET_COLUMNS, (str(v) for v in values), strict=True)))
        item.update(observed_at=observed_at, event_id=f"a:{event_id}"[:80], device_id=str(device))
        item["asset_id"] = str(asset_id)[:512]
        out.append(item)
    return out


def _tool_changes(tenant: str, since: datetime) -> list[dict[str, Any]]:
    from openedr.ai_governance import CALLS_TABLE, _names
    from openedr.search import Query, clickhouse_db

    q = Query(tenant)
    q.where += [
        f"observed_at >= {q.bind(since, 'DateTime')}",
        "forward_state = 'invalidated'",
        "reason = 'tool_identity_changed'",
    ]
    sql = (
        "SELECT observed_at, toString(event_id), device_id, server, server_version, tool, tool_identity, "  # noqa: S608
        f"changed_fields, session, instance FROM {clickhouse_db()}.{CALLS_TABLE} FINAL "
        f"WHERE {' AND '.join(q.where)} ORDER BY observed_at, event_id LIMIT {SYNC_MAX}"
    )
    out = []
    for observed_at, event_id, device, server, version, tool, identity, fields, session, instance in _lake(
        tenant, sql, q.params
    ):
        out.append(
            {
                "observed_at": observed_at,
                "event_id": f"t:{event_id}"[:80],
                "device_id": str(device),
                "server": _short(server, 64),
                "server_version": _short(version, 64),
                "tool": _short(tool, 128),
                "tool_identity": identity if _HEX64.match(str(identity or "")) else "",
                "changed_fields": [f for f in _names(str(fields or ""), 8) if f in TOOL_FIELDS],
                "session": _short(session, 128),
                "instance": _short(instance, 64),
            }
        )
    return out


def _sessions(
    tenant: str, device_id: str, server: str, tool: str | None, before: datetime, exclude_identity: str | None
) -> list[dict[str, Any]]:
    """Sessões que chamaram a ferramenta (ou o servidor) antes da mudança, com outra identidade."""
    from openedr.ai_governance import CALLS_TABLE
    from openedr.search import Query, clickhouse_db

    q = Query(tenant)
    q.where += [
        f"device_id = {q.bind(device_id, 'String')}",
        f"server = {q.bind(server, 'String')}",
        f"observed_at >= {q.bind(before - timedelta(days=SYNC_DAYS), 'DateTime')}",
        f"observed_at <= {q.bind(before, 'DateTime')}",
        "forward_state != 'invalidated'",
        "session != ''",
    ]
    if tool:
        q.where.append(f"tool = {q.bind(tool, 'String')}")
    if exclude_identity:
        q.where.append(f"tool_identity != {q.bind(exclude_identity, 'String')}")
    sql = (
        "SELECT session, any(instance), any(client), uniqExact(call_id), max(observed_at), "  # noqa: S608
        f"groupUniqArray(8)(tool_identity) FROM {clickhouse_db()}.{CALLS_TABLE} FINAL "
        f"WHERE {' AND '.join(q.where)} GROUP BY session ORDER BY max(observed_at) DESC LIMIT {SESSIONS_MAX}"
    )
    return [
        {
            "session": _short(s, 128),
            "instance": _short(i, 64),
            "client": _short(c, 64),
            "calls": int(n),
            "last_at": iso(to_utc(at) if at.tzinfo else at.replace(tzinfo=UTC)),
            "identities": [x for x in ids if _HEX64.match(str(x))][:8],
        }
        for s, i, c, n, at, ids in _lake(tenant, sql, q.params)
    ]


def _invalidate(
    db: Session,
    tenant_id: uuid.UUID,
    device_id: str,
    server: str,
    tool: str | None,
    new_identity: str | None,
    at: datetime,
    reason: str,
) -> list[AiToolApproval]:
    rows = db.execute(
        select(AiToolApproval)
        .where(
            AiToolApproval.tenant_id == tenant_id,
            AiToolApproval.device_id == uuid.UUID(device_id),
            AiToolApproval.invalidated_at.is_(None),
            AiToolApproval.verdict == "approve",  # recusa não libera nada: continua valendo
            AiToolApproval.created_at <= at,
        )
        .order_by(AiToolApproval.created_at.desc())
        .limit(APPROVALS_MAX)
        .with_for_update()
    ).scalars()
    hit = []
    for a in rows:
        b = a.binding or {}
        if b.get("server") != server or (tool and b.get("tool") != tool):
            continue
        if new_identity and b.get("toolIdentity") == new_identity:
            continue  # já é a identidade nova: a aprovação continua compatível
        a.invalidated_at, a.invalidated_reason = utc_now(), reason
        hit.append(a)
    return hit


def _exceptions(
    db: Session, tenant_id: uuid.UUID, server: str, tool: str | None, new_identity: str | None, trigger: str
) -> list[dict[str, Any]]:
    """Exceções (regras com ``exception``) da política vigente que cobrem o servidor ou a ferramenta que mudou."""
    from openedr.ai_governance import current_policy

    row: AiGovernancePolicy | None = current_policy(db, tenant_id)
    if row is None:
        return []
    try:
        policy = gp.validate(row.document)
    except gp.PolicyError:
        return []
    gov = policy.governance or {}
    out = []
    for r in gov.get("rules", []):
        if not r.get("exception"):
            continue
        m = r["match"]
        if m.get("server") != server:
            continue
        if tool and m.get("tool") not in (None, tool):
            continue
        pinned = m.get("tool_identity")
        if trigger == "tool_identity_changed":
            if pinned and pinned == new_identity:
                continue
            why = "pinned_to_old_identity" if pinned else "not_pinned"
        else:
            why = "server_changed"
        e = r["exception"]
        out.append(
            {
                "policy_rev": row.rev,
                "rule_id": r["id"],
                "decision": r["decision"],
                "owner": e.get("owner"),
                "ticket": e.get("ticket"),
                "expires_at": r.get("expires_at"),
                "why": why,
            }
        )
    return out


def _approval_brief(a: AiToolApproval) -> dict[str, Any]:
    b = a.binding or {}
    return {
        "approval_id": a.approval_id,
        "pending_id": a.pending_id,
        "server": b.get("server"),
        "tool": b.get("tool"),
        "verdict": a.verdict,
    }


def _supersede(db: Session, tenant_id: uuid.UUID, device_id: str, key: str) -> None:
    for old in db.execute(
        select(AiSupplyAssessment).where(
            AiSupplyAssessment.tenant_id == tenant_id,
            AiSupplyAssessment.device_id == uuid.UUID(device_id),
            AiSupplyAssessment.subject_key == key,
            AiSupplyAssessment.status == "open",
        )
    ).scalars():
        old.status = "superseded"


def _open(db: Session, tenant_id: uuid.UUID, **fields: Any) -> AiSupplyAssessment:
    _supersede(db, tenant_id, fields["device_id"], fields["subject_key"])
    a = AiSupplyAssessment(
        tenant_id=tenant_id, device_id=uuid.UUID(fields.pop("device_id")), opened_at=utc_now(), **fields
    )
    db.add(a)
    db.flush()
    return a


def _aware(at: datetime) -> datetime:
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at


def sync(db: Session, tenant_id: uuid.UUID) -> int:
    """Abre as avaliações das mudanças novas no data lake (idempotente). Devolve quantas abriu; levanta ``ApiError``
    503 quando o data lake falha (a leitura continua com o que já está no banco)."""
    return _sync(db, tenant_id)[0]


def _sync(db: Session, tenant_id: uuid.UUID, most: int | None = None) -> tuple[int, int]:
    """Abre as mais antigas primeiro, até ``most``: quantas abriu e quantas ficaram para a próxima leitura."""
    tenant = str(tenant_id)
    seen = set(
        db.execute(
            select(AiSupplyAssessment.source_event).where(
                AiSupplyAssessment.tenant_id == tenant_id,
                AiSupplyAssessment.observed_at >= utc_now() - timedelta(days=SYNC_DAYS + 1),
            )
        ).scalars()
    )
    since = utc_now() - timedelta(days=SYNC_DAYS)
    devices = _known_devices(db, tenant_id)
    events: list[tuple[datetime, str, dict[str, Any]]] = []
    events += [(_aware(c["observed_at"]), "asset", c) for c in _asset_changes(tenant, since)]
    events += [(_aware(t["observed_at"]), "tool", t) for t in _tool_changes(tenant, since)]
    events.sort(key=lambda e: (e[0], e[2]["event_id"]))
    opened = left = 0
    for at, kind, ev in events:
        if ev["event_id"] in seen or ev["device_id"] not in devices:
            continue
        seen.add(ev["event_id"])
        if most is not None and opened >= most:
            left += 1
            continue
        if kind == "tool":
            _open_tool(db, tenant_id, tenant, at, ev)
        else:
            _open_asset(db, tenant_id, tenant, at, ev)
        opened += 1
    return opened, left


def _open_tool(db: Session, tenant_id: uuid.UUID, tenant: str, at: datetime, ev: dict[str, Any]) -> None:
    server, tool, identity = ev["server"], ev["tool"], ev["tool_identity"] or None
    approvals = _invalidate(db, tenant_id, ev["device_id"], server, tool, identity, at, "tool_identity_changed")
    a = _open(
        db,
        tenant_id,
        device_id=ev["device_id"],
        source_event=ev["event_id"],
        subject_type="tool",
        subject_key=f"tool:{server}/{tool}"[:600],
        asset_type=None,
        name=tool,
        server=server,
        tool=tool,
        trigger="tool_identity_changed",
        changed=ev["changed_fields"],
        previous_fingerprint=None,
        fingerprint=identity,
        invalidated_approvals=[_approval_brief(x) for x in approvals],
        incompatible_exceptions=_exceptions(db, tenant_id, server, tool, identity, "tool_identity_changed"),
        impacted_sessions=_sessions(tenant, ev["device_id"], server, tool, at, identity),
        sessions_tracked=True,
        observed_at=at,
    )
    for x in approvals:
        x.invalidated_by = a.id


def _open_asset(db: Session, tenant_id: uuid.UUID, tenant: str, at: datetime, ev: dict[str, Any]) -> None:
    is_mcp = ev["asset_type"] == "mcp_server"
    aspects = ev["changed_aspects"]
    # MCP: dependência, permissões ou motivo desconhecido (agente anterior) atingem as aprovações do servidor
    touches = is_mcp and (not aspects or {"dependency", "permissions"} & set(aspects))
    server = ev["name"][:64]
    approvals = _invalidate(db, tenant_id, ev["device_id"], server, None, None, at, "asset_changed") if touches else []
    a = _open(
        db,
        tenant_id,
        device_id=ev["device_id"],
        source_event=ev["event_id"],
        subject_type="asset",
        subject_key=ev["asset_id"][:600],
        asset_type=ev["asset_type"] or None,
        name=ev["name"][:256],
        server=server if is_mcp else None,
        tool=None,
        trigger="asset_changed",
        changed=aspects,
        previous_fingerprint=ev["previous_fingerprint"] or None,
        fingerprint=ev["fingerprint"] or None,
        risk=ev["risk"],
        identity=ev["identity"],
        signals=ev["signals"],
        analysis=ev["analysis"],
        provenance=ev["provenance"],
        invalidated_approvals=[_approval_brief(x) for x in approvals],
        incompatible_exceptions=_exceptions(db, tenant_id, server, None, None, "asset_changed") if touches else [],
        impacted_sessions=_sessions(tenant, ev["device_id"], server, None, at, None) if is_mcp else [],
        sessions_tracked=is_mcp,
        observed_at=at,
    )
    for x in approvals:
        x.invalidated_by = a.id


# ----------------------------------------------------------------------------- reavaliação: leitura e decisão


def view(a: AiSupplyAssessment, names: dict[str, str], hosts: dict[str, str]) -> dict[str, Any]:
    decided = a.decided_at is not None
    return {
        "id": str(a.id),
        "device_id": str(a.device_id),
        "hostname": hosts.get(str(a.device_id)),
        "subject_type": a.subject_type,
        "subject_key": a.subject_key,
        "asset_type": a.asset_type,
        "name": a.name,
        "server": a.server,
        "tool": a.tool,
        "trigger": a.trigger,
        "changed": list(a.changed or []),
        "previous_fingerprint": a.previous_fingerprint,
        "fingerprint": a.fingerprint,
        "risk": a.risk,
        "identity": a.identity,
        "signals": list(a.signals or []),
        "analysis": a.analysis,
        "observed_at": iso(a.observed_at),
        "opened_at": iso(a.opened_at),
        "status": a.status,
        "decision": {
            "by": {"id": str(a.decided_by), "name": names.get(str(a.decided_by))} if a.decided_by else None,
            "at": iso(a.decided_at),
            "note": a.decision_note,
            "valid_until": iso(a.valid_until) if a.valid_until else None,
        }
        if decided
        else None,
        "invalidated_approvals": list(a.invalidated_approvals or []),
        "incompatible_exceptions": list(a.incompatible_exceptions or []),
        "impacted_sessions": list(a.impacted_sessions or []),
        "sessions_tracked": a.sessions_tracked,
        "provenance": a.provenance,
    }


def _context(db: Session, tenant_id: uuid.UUID, rows: list[AiSupplyAssessment]) -> tuple[dict, dict]:
    from openedr.ai_inventory import hostnames
    from openedr.api.people import user_names

    hosts = hostnames(db, tenant_id, {str(r.device_id) for r in rows})
    names = user_names(db, tenant_id, [r.decided_by for r in rows])
    return names, hosts


def open_summary(db: Session, tenant_id: uuid.UUID) -> tuple[int, datetime | None] | None:
    """Quantas reavaliações esperam decisão (o ``total`` de ``assessments(status="open")``) e desde quando a mais
    antiga; sincroniza antes, e levanta ``ApiError`` 503 quando o data lake falha. Abre até ``SUMMARY_SYNC_MAX`` por
    leitura: sobrando mudança por abrir (a primeira leitura de um parque grande), ``None``, e a próxima continua."""
    _opened, left = _sync(db, tenant_id, SUMMARY_SYNC_MAX)
    db.flush()
    if left:
        return None
    n, oldest = db.execute(
        select(func.count(), func.min(AiSupplyAssessment.opened_at)).where(
            AiSupplyAssessment.tenant_id == tenant_id, AiSupplyAssessment.status == "open"
        )
    ).one()
    return int(n), oldest


def assessments(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    status: str | None = None,
    device_id: str | None = None,
    subject_key: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    sync_state = "ok"
    try:
        sync(db, tenant_id)
        db.flush()
    except ApiError as exc:
        if exc.status != 503:
            raise
        sync_state = "unavailable"
    base = select(AiSupplyAssessment).where(AiSupplyAssessment.tenant_id == tenant_id)
    if device_id:
        base = base.where(AiSupplyAssessment.device_id == uuid.UUID(device_id))
    if subject_key:
        base = base.where(AiSupplyAssessment.subject_key == subject_key)
    every = list(db.execute(base).scalars())
    counts = {s: sum(1 for r in every if r.status == s) for s in STATUSES}
    shown = [r for r in every if not status or r.status == status]
    shown.sort(key=lambda r: (r.opened_at, r.observed_at), reverse=True)
    page = shown[offset : offset + max(1, min(limit, 200))]
    names, hosts = _context(db, tenant_id, page)
    return {
        "available": sync_state == "ok",
        "sync": sync_state,
        "total": len(shown),
        "counts": counts,
        "items": [view(r, names, hosts) for r in page],
    }


def _get(db: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID, lock: bool = False) -> AiSupplyAssessment:
    q = select(AiSupplyAssessment).where(
        AiSupplyAssessment.id == assessment_id, AiSupplyAssessment.tenant_id == tenant_id
    )
    a = db.execute(q.with_for_update() if lock else q).scalar_one_or_none()
    if a is None:
        raise ApiError(404, "not_found", "assessment not found")
    return a


def detail(db: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID) -> dict[str, Any]:
    a = _get(db, tenant_id, assessment_id)
    history = [
        h
        for h in db.execute(
            select(AiSupplyAssessment)
            .where(
                AiSupplyAssessment.tenant_id == tenant_id,
                AiSupplyAssessment.device_id == a.device_id,
                AiSupplyAssessment.subject_key == a.subject_key,
            )
            .order_by(AiSupplyAssessment.opened_at.desc())
            .limit(50)
        ).scalars()
        if h.id != a.id
    ]
    names, hosts = _context(db, tenant_id, [a, *history])
    return {**view(a, names, hosts), "history": [view(h, names, hosts) for h in history]}


def decide(
    db: Session,
    principal: Any,
    assessment_id: uuid.UUID,
    *,
    decision: str,
    note: str,
    valid_until: datetime | None,
    ip: str | None,
) -> AiSupplyAssessment:
    from openedr import audit

    tenant_id = principal.tenant_id
    a = _get(db, tenant_id, assessment_id, lock=True)
    if a.status != "open":
        raise ApiError(409, "already_decided", "this assessment is not open")
    if decision not in DECISIONS:
        raise ApiError(400, "invalid_request", "decision must be accept, accept_with_exception or reject")
    clean = (note or "").strip()
    if not 8 <= len(clean) <= 1000:
        raise ApiError(400, "invalid_request", "note must have 8 to 1000 characters")
    now = utc_now()
    if decision == "accept_with_exception":
        if valid_until is None or to_utc(valid_until) <= now or to_utc(valid_until) > now + timedelta(days=366):
            raise ApiError(400, "invalid_request", "an exception needs valid_until in the next 366 days")
    elif valid_until is not None:
        raise ApiError(400, "invalid_request", "valid_until only goes with accept_with_exception")
    a.status = DECISIONS[decision]
    a.decided_by, a.decided_at, a.decision_note = principal.user.id, now, clean
    a.valid_until = to_utc(valid_until) if valid_until else None
    audit.record(
        db,
        tenant_id=tenant_id,
        actor_type="user",
        actor_id=str(principal.user.id),
        action=f"ai_supply_assessment.{decision}",
        target_type="ai_supply_assessment",
        target_id=str(a.id),
        detail={"subject_key": a.subject_key[:200], "trigger": a.trigger, "changed": a.changed},
        ip=ip,
    )
    return a


# ----------------------------------------------------------------------------- AI-BOM (CycloneDX 1.7)


def _prop(name: str, value: Any) -> dict[str, str] | None:
    if value is None or value == "" or value == []:
        return None
    text = ",".join(map(str, value)) if isinstance(value, list) else str(value)
    return {"name": name, "value": text[:2048]}


def _purl(prov: dict[str, Any]) -> str | None:
    origin, pkg, ver = prov.get("origin"), prov.get("package") or "", prov.get("version") or ""
    if not pkg or not _TOKEN.match(pkg):
        return None
    exact = ver if ver and re.match(r"^[0-9A-Za-z.+_-]{1,64}$", ver) else ""
    suffix = f"@{quote(exact, safe='')}" if exact else ""
    if origin == "npm":
        name = "/".join(quote(p, safe="") for p in pkg.split("/", 1))
        return f"pkg:npm/{name}{suffix}"
    if origin == "pypi":
        return f"pkg:pypi/{quote(pkg.lower().replace('_', '-'), safe='')}{suffix}"
    if origin == "go":
        return f"pkg:golang/{pkg}{suffix}"
    if origin == "model_hub":
        return f"pkg:huggingface/{pkg}{suffix}"
    return None


_COMPONENT_TYPE = {"model": "machine-learning-model", "instruction": "file", "mcp_server": "application"}


def _component(item: dict[str, Any], ref: str, hostname: str | None) -> dict[str, Any]:
    prov = item.get("provenance") or {}
    c: dict[str, Any] = {
        "type": _COMPONENT_TYPE.get(item["asset_type"], "file"),
        "bom-ref": ref,
        "name": (item.get("name") or redact_path(item.get("path") or "") or ref)[:256],
    }
    if prov.get("version"):
        c["version"] = prov["version"][:64]
    if prov.get("publisher"):
        c["publisher"] = prov["publisher"][:128]
        c["group"] = prov["publisher"][:128]
    purl = _purl(prov)
    if purl:
        c["purl"] = purl
    if item.get("sha256"):
        c["hashes"] = [{"alg": "SHA-256", "content": item["sha256"]}]
    repo = redact_url(prov.get("repository") or "")
    if repo.startswith(("https://", "http://")):
        c["externalReferences"] = [{"type": "vcs", "url": repo}]
    props = [
        _prop("segark:device_id", item["device_id"]),
        _prop("segark:hostname", hostname),
        _prop("segark:asset_type", item["asset_type"]),
        _prop("segark:client", item.get("client")),
        _prop("segark:path", redact_path(item.get("path") or "")),
        _prop("segark:asset_scope", redact_path(item.get("scope") or "")),
        _prop("segark:risk", item.get("risk")),
        _prop("segark:identity", item.get("identity") or prov.get("assurance")),
        _prop("segark:integrity", prov.get("integrity")),
        _prop("segark:signature", "not_checked"),
        _prop("segark:signals", item.get("signals")),
        _prop("segark:analysis", item.get("analysis")),
        _prop("segark:analyzer", item.get("analyzer")),
        _prop("segark:origin", prov.get("origin")),
        _prop("segark:revision", prov.get("revision")),
        _prop("segark:permissions", prov.get("permissions")),
        _prop("segark:declared_sha256", prov.get("declared_sha256")),
        _prop("segark:fingerprint", item.get("fingerprint")),
        _prop("segark:last_change_at", item.get("last_change_at")),
        _prop("segark:source_incomplete", (item.get("source_incomplete") or {}).get("status")),
        _prop("segark:assessment", item.get("assessment")),
    ]
    c["properties"] = [p for p in props if p]
    return c


def aibom(
    db: Session, tenant_id: uuid.UUID, *, device_id: str | None = None, include_hostnames: bool = False
) -> dict[str, Any]:
    """O inventário atual em CycloneDX 1.7. Levanta ``ApiError`` 503 quando o data lake falha."""
    from openedr import __version__
    from openedr.ai_inventory import PAGE_MAX, assets

    # A lista vem em páginas; o que passar do teto sai declarado em ``segark:truncated``, nunca calado.
    found: list[dict[str, Any]] = []
    for offset in range(0, BOM_MAX, PAGE_MAX):
        inv = assets(db, tenant_id, device_id=device_id, sort="host", limit=PAGE_MAX, offset=offset)
        found += inv["items"]
        if offset + PAGE_MAX >= inv["total"]:
            break
    latest = {
        (str(a.device_id), a.subject_key): a.status
        for a in db.execute(
            select(AiSupplyAssessment)
            .where(AiSupplyAssessment.tenant_id == tenant_id)
            .order_by(AiSupplyAssessment.opened_at)
        ).scalars()
    }
    components: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    seen_deps: dict[str, dict[str, Any]] = {}
    for item in found:
        ref = item["bom_ref"]
        item["assessment"] = latest.get((item["device_id"], item["asset_id"]))
        c = _component(item, ref, item.get("hostname") if include_hostnames else None)
        components.append(c)
        deps = (item.get("provenance") or {}).get("dependencies") or []
        on = []
        for d in deps:
            dref = (
                "dep-" + hashlib.sha256(f"{d['ecosystem']}\x00{d['name']}\x00{d['version']}".encode()).hexdigest()[:24]
            )
            if dref not in seen_deps:
                dc: dict[str, Any] = {"type": "library", "bom-ref": dref, "name": d["name"][:256]}
                if d.get("version"):
                    dc["version"] = d["version"][:64]
                purl = _purl({"origin": d["ecosystem"], "package": d["name"], "version": d.get("version")})
                if purl:
                    dc["purl"] = purl
                dc["properties"] = [{"name": "segark:dependency_origin", "value": "config_args"}]
                seen_deps[dref] = dc
            on.append(dref)
        if on:
            dependencies.append({"ref": ref, "dependsOn": sorted(set(on))})
    components.extend(seen_deps.values())
    meta_props = [
        {"name": "segark:extensions", "value": ",".join(EXTENSIONS)},
        {"name": "segark:extensions_version", "value": EXTENSIONS_VERSION},
        {"name": "segark:scope", "value": f"device:{device_id}" if device_id else "organization"},
        {"name": "segark:schema_sha256", "value": SCHEMA_SHA256},
    ]
    if inv["total"] > BOM_MAX or inv["truncated"]:
        meta_props.append({"name": "segark:truncated", "value": f"{len(found)}/{inv['total']}"})
    doc: dict[str, Any] = {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "OpenEDR", "version": __version__}]},
            "properties": meta_props,
        },
        "components": components,
    }
    if dependencies:
        doc["dependencies"] = dependencies
    return doc


def aibom_summary(doc: dict[str, Any]) -> dict[str, Any]:
    return {
        "spec_version": doc["specVersion"],
        "schema_url": SCHEMA_URL,
        "schema_source": SCHEMA_SOURCE,
        "schema_sha256": SCHEMA_SHA256,
        "components": len(doc.get("components", [])),
        "services": len(doc.get("services", [])),
        "dependencies": len(doc.get("dependencies", [])),
        "extensions": list(EXTENSIONS),
        "generated_at": doc["metadata"]["timestamp"],
    }


# ----------------------------------------------------------------------------- mapeamento de controles

CONTROLS_VERSION = "2026-12-21"
DISCLAIMER = (
    "O mapeamento indica qual evidência do produto ajuda em cada controle. Não certifica conformidade, não substitui "
    "auditoria e não cobre o processo da organização."
)
FRAMEWORKS = (
    {"id": "nist_ai_rmf", "name": "NIST AI RMF", "version": "AI 100-1 (1.0, jan/2023) e AI 600-1 (jul/2024)",
     "verified": True, "note": "O rascunho SP 2400-101 (dez/2026) não é usado."},
    {"id": "iso_42001", "name": "ISO/IEC 42001", "version": "2023, Anexo A", "verified": False,
     "note": "Não verificado na fonte primária (norma paga): títulos por fonte secundária."},
    {"id": "owasp_llm", "name": "OWASP Top 10 for LLM Applications", "version": "2026 (04/08/2026)",
     "verified": True, "note": None},
    {"id": "owasp_agentic", "name": "OWASP Top 10 for Agentic Applications", "version": "2026 (09/12/2025)",
     "verified": True, "note": None},
    {"id": "mitre_atlas", "name": "MITRE ATLAS", "version": "v2026.11", "verified": True, "note": None},
    {"id": "mitre_attack", "name": "MITRE ATT&CK", "version": "v20.1", "verified": True, "note": None},
)  # fmt: skip
CONTROLS = (
    {
        "id": "sc-inventario",
        "title": "Inventário de ativos de IA com procedência",
        "evidence": "Ativos de IA por host com origem, garantia da identidade, hash e saúde da coleta.",
        "mappings": {
            "nist_ai_rmf": ["GOVERN 1.6"],
            "iso_42001": ["A.4.2–A.4.6", "A.7.5"],
            "owasp_llm": ["LLM04"],
            "owasp_agentic": ["ASI04"],
            "mitre_atlas": ["AML.T0010.002", "AML.T0010.003", "AML.T0010.005"],
            "mitre_attack": ["T1195.001", "T1195.002"],
        },
    },
    {
        "id": "sc-load-risk",
        "title": "Risco de carga do modelo",
        "evidence": (
            "load_risk estático (pickle, PyTorch ZIP, GGUF, ONNX, llamafile, código remoto) com análise visível."
        ),
        "mappings": {
            "nist_ai_rmf": ["MEASURE 2.7", "MANAGE 3.1"],
            "iso_42001": ["A.10.3"],
            "owasp_llm": ["LLM04", "LLM05"],
            "mitre_atlas": ["AML.T0011.000"],
        },
    },
    {
        "id": "sc-sinais",
        "title": "Sinais de instrução e skill",
        "evidence": (
            "Unicode invisível, ocultação, aprovação automática, segredo, download e execução, dados codificados."
        ),
        "mappings": {
            "nist_ai_rmf": ["MEASURE 2.7", "MAP 4.1"],
            "iso_42001": ["A.6.2.6"],
            "owasp_llm": ["LLM01"],
            "owasp_agentic": ["ASI01", "ASI06"],
            "mitre_atlas": ["AML.T0051.001", "AML.T0110.000"],
        },
    },
    {
        "id": "sc-reavaliacao",
        "title": "Reavaliação na mudança de ferramenta, dependência ou permissão",
        "evidence": "Avaliação aberta a cada mudança, com o motivo, a decisão e a validade.",
        "mappings": {
            "nist_ai_rmf": ["MANAGE 3.1", "MANAGE 3.2", "GOVERN 6.1"],
            "iso_42001": ["A.10.3", "A.6.2.6"],
            "owasp_agentic": ["ASI02", "ASI04"],
            "mitre_atlas": ["AML.T0109", "AML.T0110"],
        },
    },
    {
        "id": "sc-autorizacao",
        "title": "Autorização invalidada e sessões impactadas",
        "evidence": "Aprovações da governança ativa invalidadas e sessões que usaram a versão anterior.",
        "mappings": {
            "nist_ai_rmf": ["MANAGE 2.4", "MANAGE 4.1"],
            "iso_42001": ["A.6.2.8", "A.8.4"],
            "owasp_llm": ["LLM03"],
            "owasp_agentic": ["ASI03"],
            "mitre_atlas": ["AML.T0053"],
        },
    },
    {
        "id": "sc-aibom",
        "title": "AI-BOM exportável",
        "evidence": "CycloneDX 1.7 validado contra o esquema oficial, com referência a cada ativo.",
        "mappings": {
            "nist_ai_rmf": ["GOVERN 1.6", "GOVERN 6.1", "MAP 4.2"],
            "iso_42001": ["A.4.2–A.4.6", "A.10.3"],
            "owasp_llm": ["LLM04"],
        },
    },
    {
        "id": "sc-regressao",
        "title": "Regressão grave impede promoção",
        "evidence": "Corpus de desenvolvimento no CI do agente e conjunto selado fora do repositório.",
        "mappings": {"nist_ai_rmf": ["MEASURE 2.7", "MANAGE 4.3"], "iso_42001": ["A.6.2.6"]},
    },
)
_CONTROL_IDS = {c["id"] for c in CONTROLS}


def _control_status(row: AiControlMapping | None) -> str:
    if row is None or not (row.scope or "").strip():
        return "undefined"
    if row.valid_until is not None and to_utc(row.valid_until) <= utc_now():
        return "expired"
    return "valid"


def control_view(c: dict[str, Any], row: AiControlMapping | None, names: dict[str, str]) -> dict[str, Any]:
    return {
        "id": c["id"],
        "title": c["title"],
        "evidence": c["evidence"],
        "mappings": [{"framework": f, "refs": refs} for f, refs in c["mappings"].items()],
        "scope": row.scope if row else None,
        "exceptions": row.exceptions if row else None,
        "owner": row.owner if row else None,
        "valid_until": iso(row.valid_until) if row and row.valid_until else None,
        "status": _control_status(row),
        "updated_at": iso(row.updated_at) if row else None,
        "updated_by": {"id": str(row.updated_by), "name": names.get(str(row.updated_by))}
        if row and row.updated_by
        else None,
    }


def controls(db: Session, tenant_id: uuid.UUID) -> dict[str, Any]:
    from openedr.api.people import user_names

    rows = {
        r.control_id: r
        for r in db.execute(select(AiControlMapping).where(AiControlMapping.tenant_id == tenant_id)).scalars()
    }
    names = user_names(db, tenant_id, [r.updated_by for r in rows.values()])
    return {
        "catalog_version": CONTROLS_VERSION,
        "disclaimer": DISCLAIMER,
        "frameworks": [dict(f) for f in FRAMEWORKS],
        "items": [control_view(c, rows.get(c["id"]), names) for c in CONTROLS],
    }


def set_control(
    db: Session,
    principal: Any,
    control_id: str,
    *,
    scope: str | None,
    exceptions: str | None,
    owner: str | None,
    valid_until: datetime | None,
    ip: str | None,
) -> dict[str, Any]:
    from openedr import audit
    from openedr.api.people import user_names

    if control_id not in _CONTROL_IDS:
        raise ApiError(404, "not_found", "unknown control")
    tenant_id = principal.tenant_id
    row = db.execute(
        select(AiControlMapping)
        .where(AiControlMapping.tenant_id == tenant_id, AiControlMapping.control_id == control_id)
        .with_for_update()
    ).scalar_one_or_none()
    if row is None:
        row = AiControlMapping(tenant_id=tenant_id, control_id=control_id)
        db.add(row)

    def clean(v: str | None, n: int) -> str | None:
        v = (v or "").strip()
        if len(v) > n or _CONTROL.sub("", v.replace("\n", " ")) != v.replace("\n", " "):
            raise ApiError(400, "invalid_request", f"text up to {n} characters, no control characters")
        return v or None

    row.scope, row.exceptions, row.owner = clean(scope, 2000), clean(exceptions, 2000), clean(owner, 128)
    row.valid_until = to_utc(valid_until) if valid_until else None
    row.updated_by, row.updated_at = principal.user.id, utc_now()
    db.flush()
    audit.record(
        db,
        tenant_id=tenant_id,
        actor_type="user",
        actor_id=str(principal.user.id),
        action="ai_control_mapping.update",
        target_type="ai_control_mapping",
        target_id=control_id,
        detail={"valid_until": iso(row.valid_until) if row.valid_until else None},
        ip=ip,
    )
    catalog = next(c for c in CONTROLS if c["id"] == control_id)
    return control_view(catalog, row, user_names(db, tenant_id, [row.updated_by]))
