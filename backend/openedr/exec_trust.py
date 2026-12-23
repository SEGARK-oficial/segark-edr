"""Confiança no exec na console (fase 4B; contrato do agente ``docs/contratos/confianca-exec.md`` §4.3, §5, §6 e §10).

Três funções, todas pelo caminho normal da política ``app_control`` (``ai_governance.save_policy``: a revisão nova vai
ao compilador, o manifesto volta ao assinador e o agente só aplica o que estiver assinado):

* **Perfil proposto** (§4.3). O pacote agenda ``exec_trust_learned`` nos agentes que leem a v3 (feed
  :data:`LEARNED_FEED`). A plataforma dobra as linhas por ``(host, key)``, recalcula a proposta determinística do
  agente (:func:`propose`, a mesma de ``app_control::learn::propose``) e aponta quando a do agente diverge. Uma
  proposta (:class:`~openedr.models.ExecTrustProposal`) é a nova revisão v3 com ``profile: strict`` montada sobre a
  vigente, com o diff e o resumo (``digest``) do que o aprovador vê. A aprovação, por outra pessoa (quatro olhos),
  confere o resumo e a revisão base e publica. O agente nunca aplica a proposta sozinho.
* **Exceções temporárias** (§5). Pedido com justificativa, escopo (UIDs), chamado e validade (30 dias por padrão, 90 no
  máximo, contados da aprovação); quem pede não aprova; a aprovação publica uma nova revisão com o conjunto de exceções
  aprovadas e vigentes; revogar publica outra sem ela. :func:`check_document_exceptions` impede que uma revisão salva à
  mão leve uma exceção que não passou por esse fluxo.
* **Contenção × prevenção** (§6): por host, quantos exec foram negados antes de rodar (``blocked``), quantos rodaram e
  foram encerrados depois (``contained``) e quantos só foram observados (``would_block``). ``contained`` nunca entra na
  prevenção.

Data lake fora do ar: ``available: false``, nunca erro.
"""

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr import ai_governance as gov
from openedr import ai_governance_policy as gp
from openedr import audit, terminal
from openedr.ai_inventory import hostnames
from openedr.http import ApiError
from openedr.models import AiGovernancePolicy, ExecTrustException, ExecTrustProposal
from openedr.timeutil import iso, utc_now

LEARNED_FEED = "inv_exec_trust_learned"
WINDOW_DAYS = 90
SCAN_MAX = 50_000
DEFAULT_EXCEPTION_DAYS = 30
MAX_EXCEPTION_DAYS = 90
KINDS = ("exec", "script", "inline")
PROPOSED = ("none", "sha256", "script_sha256", "path", "inline")
TRUSTED_PROVENANCE = ("trusted_base",)
_LEARNED_COLUMNS = (
    "kind",
    "path",
    "sha256",
    "size",
    "interpreter",
    "app_id",
    "name",
    "category",
    "provenance",
    "uids",
    "first_seen",
    "last_seen",
    "exec_count",
    "would_block_count",
    "proposed",
    "proposed_match",
    "profile_rev",
    "learned_since",
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


# ----------------------------------------------------------------------------- proposta (pura)


def trusted(provenance: str) -> bool:
    """Procedência que o perfil estrito já confia (§4.2): ``trusted_base`` ou ``installer:<família>``."""
    return provenance in TRUSTED_PROVENANCE or provenance.startswith("installer:")


def learn_id(seed: str) -> str:
    """``learn-<12 hex>``: do hash do sujeito, ou do SHA-256 do caminho quando não há hash (§4.3)."""
    if _HEX64.match(seed):
        return f"learn-{seed[:12]}"
    return f"learn-{hashlib.sha256(seed.encode()).hexdigest()[:12]}"


def _label(path: str) -> str | None:
    """O rótulo é o caminho; o agente limita o rótulo a 256 bytes (o começo do caminho fica)."""
    raw = path.encode()
    if len(raw) <= 256:
        return path or None
    return raw[:253].decode(errors="ignore") + "..."


def propose(subject: dict[str, Any]) -> dict[str, Any]:
    """A proposta determinística de um sujeito aprendido (``app_control::learn::propose``):

    * confiável pela procedência → ``none``;
    * ``inline`` → nenhuma regra (fica no relatório);
    * com hash → ``allow`` por ``sha256`` (ou ``script_sha256`` no script);
    * sem hash → ``allow`` por ``path``, marcada fraca (``weak``: uma cópia diferente no mesmo caminho também passa).

    Devolve ``{"proposed", "match", "rule", "weak"}``; ``rule`` é ``None`` sem regra possível."""
    kind = subject.get("kind") or "exec"
    sha = subject.get("sha256") or ""
    path = subject.get("path") or ""
    if trusted(subject.get("provenance") or ""):
        return {"proposed": "none", "match": None, "rule": None, "weak": False}
    if kind == "inline":
        return {"proposed": "inline", "match": None, "rule": None, "weak": False}
    if _HEX64.match(sha):
        key = "script_sha256" if kind == "script" else "sha256"
        match = {key: sha}
        rule_id, weak = learn_id(sha), False
    elif path.startswith("/") and not _CONTROL.search(path) and len(path.encode()) <= gp.MAX_PATH:
        key, match = "path", {"path": path}
        rule_id, weak = learn_id(path), True
    else:
        return {"proposed": "inline", "match": None, "rule": None, "weak": False}
    rule: dict[str, Any] = {"id": rule_id, "action": "allow", "match": match}
    label = _label(path)
    if label:
        rule["label"] = label
    return {"proposed": key, "match": match, "rule": rule, "weak": weak}


def _same_match(a: Any, b: Any) -> bool:
    return isinstance(a, dict) and isinstance(b, dict) and gp._options(a) == gp._options(b)


def to_v3(document: dict[str, Any] | None) -> dict[str, Any]:
    """O documento vigente como v3 (a v1/v2 ganha ``v = 3``; ``governance`` e o resto ficam)."""
    doc = json.loads(json.dumps(document or {}))
    doc["v"] = 3
    if not isinstance(doc.get("exec_trust"), dict):
        doc["exec_trust"] = {}
    return doc


def build_proposal(
    current: dict[str, Any] | None,
    subjects: list[dict[str, Any]],
    exceptions: list[dict[str, Any]],
    *,
    include_weak: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """A nova revisão (sem ``rev``) e o diff contra a vigente: as regras de aprendizado novas no fim, ``profile:
    strict`` e as exceções aprovadas e vigentes. Pura: a mesma entrada dá o mesmo documento."""
    doc = to_v3(current)
    if "mode" not in doc:
        doc["mode"] = "enforce"
    rules = list(doc.get("rules") or [])
    by_id = {r.get("id"): r for r in rules if isinstance(r, dict)}
    added: list[dict[str, Any]] = []
    skipped: dict[str, list[dict[str, Any]]] = {
        "trusted": [],
        "inline": [],
        "covered": [],
        "conflict": [],
        "weak_excluded": [],
    }
    seen: set[str] = set()
    for s in sorted(subjects, key=lambda x: (x.get("path") or "", x.get("key") or "")):
        p = propose(s)
        brief = {"key": s.get("key"), "path": s.get("path"), "kind": s.get("kind"), "devices": s.get("devices", 1)}
        if p["proposed"] == "none":
            skipped["trusted"].append({**brief, "provenance": s.get("provenance")})
            continue
        if p["rule"] is None:
            skipped["inline"].append(brief)
            continue
        rule = p["rule"]
        if rule["id"] in seen:
            continue
        seen.add(rule["id"])
        same = next((r for r in rules if _same_match(r.get("match"), rule["match"])), None)
        if same is not None:
            target = "conflict" if same.get("action") == "block" else "covered"
            skipped[target].append({**brief, "rule_id": same.get("id"), "action": same.get("action")})
            continue
        if rule["id"] in by_id:
            skipped["conflict"].append({**brief, "rule_id": rule["id"], "action": by_id[rule["id"]].get("action")})
            continue
        if p["weak"] and not include_weak:
            skipped["weak_excluded"].append(brief)
            continue
        added.append({**rule, "weak": p["weak"], "subject": brief, "exec_count": s.get("exec_count", 0)})
    rules += [{k: v for k, v in r.items() if k not in ("weak", "subject", "exec_count")} for r in added]
    doc["rules"] = rules
    et = dict(doc.get("exec_trust") or {})
    before = et.get("profile", "standard")
    et["profile"] = "strict"
    et["exceptions"] = exceptions
    if not exceptions:
        et.pop("exceptions")
    doc["exec_trust"] = et
    diff = {
        "profile": {"from": before if isinstance(current, dict) and current.get("v") == 3 else None, "to": "strict"},
        "added": [
            {
                "id": r["id"],
                "match": r["match"],
                "label": r.get("label"),
                "weak": r["weak"],
                "kind": r["subject"]["kind"],
                "devices": r["subject"]["devices"],
                "exec_count": r["exec_count"],
            }
            for r in added
        ],
        "skipped": skipped,
        "rules_before": len(rules) - len(added),
        "rules_after": len(rules),
        "weak": sum(1 for r in added if r["weak"]),
    }
    return doc, diff


def digest_of(base_rev: str | None, document: dict[str, Any], diff: dict[str, Any]) -> str:
    text = gp.canonical_json({"base_rev": base_rev, "document": document, "diff": diff})
    return hashlib.sha256((text or "").encode()).hexdigest()


# ----------------------------------------------------------------------------- conjunto aprendido (data lake)


def _text(value: Any, limit: int = 4096) -> str:
    text = value if isinstance(value, str) else ""
    return "" if _CONTROL.search(text) else text[:limit]


def _uint(value: Any) -> int:
    text = str(value or "").strip()
    return int(text) if text.isdigit() and len(text) <= 19 else 0


def _ts(value: Any) -> str | None:
    n = _uint(value)
    return iso(datetime.fromtimestamp(n, tz=UTC)) if 0 < n < 2**33 else None


def _subject(columns: dict[str, str]) -> dict[str, Any]:
    kind = _text(columns.get("kind"), 16).lower()
    proposed = _text(columns.get("proposed"), 16).lower()
    sha = _text(columns.get("sha256"), 64).lower()
    try:
        agent_match = json.loads(columns.get("proposed_match") or "null")
    except ValueError:
        agent_match = None
    uids = sorted({int(u) for u in _text(columns.get("uids"), 256).split(",") if u.strip().isdigit()})[:16]
    return {
        "kind": kind if kind in KINDS else "exec",
        "path": _text(columns.get("path")),
        "sha256": sha if _HEX64.match(sha) else "",
        "size": _uint(columns.get("size")),
        "interpreter": _text(columns.get("interpreter")),
        "app_id": _text(columns.get("app_id"), 256),
        "name": _text(columns.get("name"), 256),
        "category": _text(columns.get("category"), 64).lower(),
        "provenance": _text(columns.get("provenance"), 64).lower() or "none",
        "uids": uids,
        "first_seen": _ts(columns.get("first_seen")),
        "last_seen": _ts(columns.get("last_seen")),
        "exec_count": _uint(columns.get("exec_count")),
        "would_block_count": _uint(columns.get("would_block_count")),
        "agent_proposed": proposed if proposed in PROPOSED else "",
        "agent_match": agent_match if isinstance(agent_match, dict) else None,
        "profile_rev": _text(columns.get("profile_rev"), 64),
        "learned_since": _ts(columns.get("learned_since")),
    }


def _lake(tenant_id: str, sql: str, params: dict[str, Any]) -> Any:
    from openedr import clickhouse

    return clickhouse.tenant_query(tenant_id, sql, params).result_rows


def learned_rows(tenant_id: str, device_id: str | None = None) -> tuple[list[dict[str, Any]], bool]:
    """A última linha de cada ``(host, key)`` do conjunto aprendido (o que saiu do conjunto, ``removed``, sai daqui
    também). Levanta ApiError quando o data lake falha."""
    from openedr.search import Query, clickhouse_db

    q = Query(tenant_id)
    since = utc_now() - timedelta(days=WINDOW_DAYS)
    q.where += [f"feed = '{LEARNED_FEED}'", f"observed_at >= {q.bind(since, 'DateTime')}", "columns['key'] != ''"]
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    picks = ", ".join(f"argMax(columns['{c}'], (observed_at, event_id))" for c in ("_op", *_LEARNED_COLUMNS))
    sql = (
        f"SELECT device_id, columns['key'] AS key, {picks}, max(observed_at) "  # noqa: S608
        f"FROM {clickhouse_db()}.events FINAL WHERE {' AND '.join(q.where)} "
        f"GROUP BY device_id, key ORDER BY max(observed_at) DESC LIMIT {SCAN_MAX + 1}"
    )
    rows = _lake(tenant_id, sql, q.params)
    out = []
    for device, key, op, *rest in rows[:SCAN_MAX]:
        if op == "removed":
            continue
        values, reported = rest[: len(_LEARNED_COLUMNS)], rest[len(_LEARNED_COLUMNS)]
        item = _subject(dict(zip(_LEARNED_COLUMNS, (str(v) for v in values), strict=True)))
        out.append({"device_id": str(device), "key": _text(key, 4200), "reported_at": iso(reported), **item})
    return out, len(rows) > SCAN_MAX


def aggregate(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Um sujeito por ``key`` na organização: hosts, execuções somadas, UIDs, primeira e última vez; a proposta da
    plataforma e se a do agente diverge dela (``divergent``)."""
    by_key: dict[str, dict[str, Any]] = {}
    for r in rows:
        cur = by_key.get(r["key"])
        if cur is None:
            cur = by_key[r["key"]] = {**r, "devices": 0, "device_ids": [], "exec_count": 0, "would_block_count": 0}
            cur["uids"] = []
        cur["devices"] += 1
        cur["device_ids"].append(r["device_id"])
        cur["exec_count"] += r["exec_count"]
        cur["would_block_count"] += r["would_block_count"]
        cur["uids"] = sorted(set(cur["uids"]) | set(r["uids"]))[:16]
        for k, pick in (("first_seen", min), ("last_seen", max)):
            values = [v for v in (cur.get(k), r.get(k)) if v]
            cur[k] = pick(values) if values else None
        if r["provenance"] != "none" and cur["provenance"] == "none":
            cur["provenance"] = r["provenance"]
    out = []
    for s in by_key.values():
        p = propose(s)
        agent = s.get("agent_proposed") or ""
        divergent = bool(agent) and (
            agent != p["proposed"] or (p["match"] is not None and not _same_match(s.get("agent_match"), p["match"]))
        )
        s.pop("device_id", None)
        out.append({**s, "proposal": p, "divergent": divergent})
    out.sort(key=lambda s: (-s["would_block_count"], -s["exec_count"], s["path"]))
    return out


# ----------------------------------------------------------------------------- revisões


def _new_rev(db: Session, tenant_id: uuid.UUID, kind: str, seq: int) -> str:
    base = f"{utc_now().strftime('%Y-%m-%d')}.{kind}-{seq}"
    rev, n = base, 1
    while db.execute(
        select(AiGovernancePolicy.id).where(AiGovernancePolicy.tenant_id == tenant_id, AiGovernancePolicy.rev == rev)
    ).first():
        n += 1
        rev = f"{base}.{n}"
    return rev[:64]


def _fmt_utc(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def exception_entry(row: ExecTrustException) -> dict[str, Any]:
    """A exceção como vai no documento (§5)."""
    out: dict[str, Any] = {
        "id": row.exception_id,
        "match": row.match,
        "expires_at": _fmt_utc(row.expires_at) if row.expires_at else "",
        "reason": row.reason,
        "requested_by": row.requested_by_name,
        "approved_by": [row.decided_by_name or ""],
    }
    if row.uids:
        out["scope"] = {"uids": list(row.uids)}
    if row.ticket:
        out["ticket"] = row.ticket
    return out


def active_exceptions(db: Session, tenant_id: uuid.UUID, now: datetime | None = None) -> list[ExecTrustException]:
    now = now or utc_now()
    return list(
        db.execute(
            select(ExecTrustException)
            .where(
                ExecTrustException.tenant_id == tenant_id,
                ExecTrustException.status == "approved",
                ExecTrustException.expires_at > now,
            )
            .order_by(ExecTrustException.sequence)
        )
        .scalars()
        .all()
    )


def _normalized_entry(x: dict[str, Any]) -> dict[str, Any]:
    """Para comparar: sem campos nulos, sem ``action`` (só existe ``allow``) e com o ``match`` sem seletores nulos."""
    out = {k: v for k, v in x.items() if v is not None and k != "action"}
    if isinstance(out.get("match"), dict):
        out["match"] = gp._options(out["match"])
    if isinstance(out.get("scope"), dict):
        out["scope"] = {k: v for k, v in out["scope"].items() if v is not None} or None
        if out["scope"] is None:
            out.pop("scope")
    return out


def check_document_exceptions(db: Session, tenant_id: uuid.UUID, policy: gp.Policy) -> None:
    """Cada exceção do documento tem de ser uma exceção aprovada aqui, com o mesmo conteúdo (§5: a plataforma só
    assina a política com a aprovação registrada). Uma revisão salva à mão não cria nem altera exceção."""
    items = (policy.exec_trust or {}).get("exceptions") or []
    if not items:
        return
    rows = {
        r.exception_id: r
        for r in db.execute(
            select(ExecTrustException).where(
                ExecTrustException.tenant_id == tenant_id,
                ExecTrustException.exception_id.in_([x["id"] for x in items]),
            )
        ).scalars()
    }
    raw = {x.get("id"): _normalized_entry(x) for x in policy.document.get("exec_trust", {}).get("exceptions", [])}
    for x in items:
        row = rows.get(x["id"])
        if row is None or row.status != "approved":
            raise ApiError(
                422,
                "exception_not_approved",
                f"exec_trust.exceptions: {x['id']} is not an approved exception (request it and have another person "
                "approve it)",
            )
        if gp.canonical_json(raw[x["id"]]) != gp.canonical_json(_normalized_entry(exception_entry(row))):
            raise ApiError(
                422,
                "exception_changed",
                f"exec_trust.exceptions: {x['id']} differs from what was approved (request a new exception)",
            )


def _audit(db: Session, principal: Any, ip: str | None, what: str, target_type: str, target_id: str, **detail: Any):
    audit.record(
        db,
        action=f"exec_trust.{what}",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type=target_type,
        target_id=target_id,
        ip=ip,
        detail=detail,
    )


# ----------------------------------------------------------------------------- propostas


def _next_seq(db: Session, model: Any, tenant_id: uuid.UUID) -> int:
    current = db.execute(select(func.max(model.sequence)).where(model.tenant_id == tenant_id)).scalar()
    return int(current or 0) + 1


def create_proposal(
    db: Session,
    principal: Any,
    subjects: list[dict[str, Any]],
    *,
    include_weak: bool,
    comment: str | None,
    source: dict[str, Any],
    ip: str | None,
) -> ExecTrustProposal:
    tenant_id = principal.tenant_id
    current = gov.current_policy(db, tenant_id)
    exceptions = [exception_entry(r) for r in active_exceptions(db, tenant_id)]
    doc, diff = build_proposal(current.document if current else None, subjects, exceptions, include_weak=include_weak)
    seq = _next_seq(db, ExecTrustProposal, tenant_id)
    doc["rev"] = _new_rev(db, tenant_id, "estrito", seq)
    try:
        gp.validate(doc)
    except gp.PolicyError as exc:
        raise ApiError(422, "invalid_policy", f"{exc.path}: {exc.message}") from exc
    base_rev = current.rev if current else None
    row = ExecTrustProposal(
        tenant_id=tenant_id,
        sequence=seq,
        status="pending",
        base_rev=base_rev,
        new_rev=doc["rev"],
        document=doc,
        diff=diff,
        source=source,
        digest=digest_of(base_rev, doc, diff),
        comment=(comment or "").strip()[:500] or None,
        created_by=principal.user.id,
    )
    db.add(row)
    db.flush()
    _audit(
        db,
        principal,
        ip,
        "proposal_create",
        "exec_trust_proposal",
        str(row.id),
        sequence=seq,
        base_rev=base_rev,
        new_rev=row.new_rev,
        added=len(diff["added"]),
        weak=diff["weak"],
    )
    return row


def approve_proposal(
    db: Session, principal: Any, row: ExecTrustProposal, digest: str, note: str | None, ip: str | None
) -> AiGovernancePolicy:
    """Quatro olhos: quem propõe não aprova. O resumo tem de ser o que o aprovador viu e a revisão vigente ainda a
    base da proposta; então a nova revisão é salva pelo caminho normal (compilador e assinador)."""
    from openedr.api.security import require_independent_approver

    if row.status != "pending":
        raise ApiError(409, "invalid_state", f"the proposal is {row.status}")
    if digest != row.digest:
        raise ApiError(409, "digest_mismatch", "the proposal changed since you opened it: reload and review again")
    current = gov.current_policy(db, principal.tenant_id)
    if (current.rev if current else None) != row.base_rev:
        raise ApiError(
            409, "stale", "the app_control policy changed since this proposal was made: generate a new proposal"
        )
    require_independent_approver(db, principal.user, row.created_by, row.created_at)
    comment = f"Perfil estrito aprovado (proposta #{row.sequence})" + (f": {note.strip()}" if note else "")
    policy_row = gov.save_policy(db, principal, row.document, comment[:500], ip)
    now = utc_now()
    row.status = "published"
    row.decided_by = principal.user.id
    row.decided_at = now
    row.decision_note = (note or "").strip()[:500] or None
    row.policy_id = policy_row.id
    for other in db.execute(
        select(ExecTrustProposal).where(
            ExecTrustProposal.tenant_id == principal.tenant_id,
            ExecTrustProposal.status == "pending",
            ExecTrustProposal.id != row.id,
        )
    ).scalars():
        other.status = "superseded"
    _audit(
        db,
        principal,
        ip,
        "proposal_publish",
        "exec_trust_proposal",
        str(row.id),
        sequence=row.sequence,
        rev=policy_row.rev,
        requested_by=str(row.created_by) if row.created_by else None,
        digest=row.digest,
    )
    return policy_row


def reject_proposal(db: Session, principal: Any, row: ExecTrustProposal, note: str | None, ip: str | None) -> None:
    if row.status != "pending":
        raise ApiError(409, "invalid_state", f"the proposal is {row.status}")
    row.status = "rejected"
    row.decided_by = principal.user.id
    row.decided_at = utc_now()
    row.decision_note = (note or "").strip()[:500] or None
    _audit(db, principal, ip, "proposal_reject", "exec_trust_proposal", str(row.id), sequence=row.sequence)


def proposal_view(
    row: ExecTrustProposal, names: dict[str, str], current_rev: str | None, *, full: bool = False
) -> dict[str, Any]:
    def who(uid: uuid.UUID | None) -> dict[str, Any] | None:
        return {"id": str(uid), "name": names.get(str(uid))} if uid else None

    out: dict[str, Any] = {
        "id": str(row.id),
        "sequence": row.sequence,
        "status": row.status,
        "stale": row.status == "pending" and row.base_rev != current_rev,
        "base_rev": row.base_rev,
        "new_rev": row.new_rev,
        "digest": row.digest,
        "comment": row.comment,
        "created_by": who(row.created_by),
        "created_at": iso(row.created_at),
        "decided_by": who(row.decided_by),
        "decided_at": iso(row.decided_at),
        "decision_note": row.decision_note,
        "summary": {
            "added": len(row.diff.get("added", [])),
            "weak": row.diff.get("weak", 0),
            "skipped": {k: len(v) for k, v in (row.diff.get("skipped") or {}).items()},
            "profile": row.diff.get("profile"),
        },
        "source": row.source,
    }
    if full:
        out["diff"] = row.diff
        out["document"] = row.document
    return out


# ----------------------------------------------------------------------------- exceções


def exception_state(row: ExecTrustException, now: datetime | None = None) -> str:
    """``pending``, ``rejected``, ``cancelled``, ``revoked``, ``active`` ou ``expired``."""
    if row.status != "approved":
        return row.status
    now = now or utc_now()
    return "active" if row.expires_at and row.expires_at > now else "expired"


def request_exception(
    db: Session,
    principal: Any,
    *,
    match: dict[str, Any],
    uids: list[int] | None,
    reason: str,
    ticket: str | None,
    valid_days: int,
    ip: str | None,
) -> ExecTrustException:
    if not 1 <= valid_days <= MAX_EXCEPTION_DAYS:
        raise ApiError(422, "invalid_validity", f"validity is 1 to {MAX_EXCEPTION_DAYS} days")
    try:
        clean = gp._validate_exec_match(match, "match", True)
    except gp.PolicyError as exc:
        raise ApiError(422, "invalid_match", f"{exc.path}: {exc.message}") from exc
    if not gp.text_ok(reason, 1, 256):
        raise ApiError(422, "invalid_reason", "reason: 1 to 256 characters, no control characters")
    if ticket is not None and ticket.strip() and not gp.text_ok(ticket, 1, 64):
        raise ApiError(422, "invalid_ticket", "ticket: up to 64 characters")
    if uids is not None and not 1 <= len(uids) <= gp.MAX_EXCEPTION_UIDS:
        raise ApiError(422, "invalid_scope", f"scope: 1 to {gp.MAX_EXCEPTION_UIDS} UIDs")
    seq = _next_seq(db, ExecTrustException, principal.tenant_id)
    row = ExecTrustException(
        tenant_id=principal.tenant_id,
        sequence=seq,
        exception_id=f"exc-{seq}",
        status="pending",
        match=clean,
        uids=sorted(set(uids)) if uids else None,
        reason=reason,
        ticket=(ticket or "").strip() or None,
        valid_days=valid_days,
        requested_by=principal.user.id,
        requested_by_name=terminal.operator_name(principal.user),
    )
    db.add(row)
    db.flush()
    _audit(
        db,
        principal,
        ip,
        "exception_request",
        "exec_trust_exception",
        str(row.id),
        exception_id=row.exception_id,
        valid_days=valid_days,
        ticket=row.ticket,
    )
    return row


def _publish_exceptions(db: Session, principal: Any, ip: str | None, comment: str, seq: int) -> AiGovernancePolicy:
    """Uma nova revisão sobre a vigente com o conjunto de exceções aprovadas e vigentes."""
    current = gov.current_policy(db, principal.tenant_id)
    if current is None:
        raise ApiError(409, "no_policy", "save an app_control policy before granting exceptions")
    doc = to_v3(current.document)
    entries = [exception_entry(r) for r in active_exceptions(db, principal.tenant_id)]
    et = dict(doc["exec_trust"])
    if entries:
        et["exceptions"] = entries
    else:
        et.pop("exceptions", None)
    doc["exec_trust"] = et
    doc["rev"] = _new_rev(db, principal.tenant_id, "excecao", seq)
    return gov.save_policy(db, principal, doc, comment[:500], ip)


def approve_exception(
    db: Session, principal: Any, row: ExecTrustException, note: str | None, ip: str | None
) -> AiGovernancePolicy:
    from openedr.api.security import require_independent_approver

    if row.status != "pending":
        raise ApiError(409, "invalid_state", f"the exception is {exception_state(row)}")
    require_independent_approver(db, principal.user, row.requested_by, row.created_at)
    now = utc_now()
    row.status = "approved"
    row.decided_by = principal.user.id
    row.decided_by_name = terminal.operator_name(principal.user)
    row.decided_at = now
    row.decision_note = (note or "").strip()[:500] or None
    row.expires_at = (now + timedelta(days=row.valid_days)).replace(microsecond=0)
    db.flush()
    policy_row = _publish_exceptions(
        db, principal, ip, f"Exceção {row.exception_id} aprovada (vence em {_fmt_utc(row.expires_at)})", row.sequence
    )
    row.policy_rev = policy_row.rev
    _audit(
        db,
        principal,
        ip,
        "exception_approve",
        "exec_trust_exception",
        str(row.id),
        exception_id=row.exception_id,
        requested_by=row.requested_by_name,
        approved_by=row.decided_by_name,
        rev=policy_row.rev,
        expires_at=_fmt_utc(row.expires_at),
    )
    return policy_row


def reject_exception(db: Session, principal: Any, row: ExecTrustException, note: str | None, ip: str | None) -> None:
    if row.status != "pending":
        raise ApiError(409, "invalid_state", f"the exception is {exception_state(row)}")
    row.status = "rejected"
    row.decided_by = principal.user.id
    row.decided_by_name = terminal.operator_name(principal.user)
    row.decided_at = utc_now()
    row.decision_note = (note or "").strip()[:500] or None
    _audit(db, principal, ip, "exception_reject", "exec_trust_exception", str(row.id), exception_id=row.exception_id)


def cancel_exception(db: Session, principal: Any, row: ExecTrustException, ip: str | None) -> None:
    if row.status != "pending":
        raise ApiError(409, "invalid_state", f"the exception is {exception_state(row)}")
    if row.requested_by != principal.user.id:
        raise ApiError(403, "not_requester", "only the requester cancels a pending exception")
    row.status = "cancelled"
    row.decided_at = utc_now()
    _audit(db, principal, ip, "exception_cancel", "exec_trust_exception", str(row.id), exception_id=row.exception_id)


def revoke_exception(
    db: Session, principal: Any, row: ExecTrustException, note: str | None, ip: str | None
) -> AiGovernancePolicy:
    """Revogar restringe (a exceção sai na próxima revisão): não pede segundo operador."""
    if exception_state(row) != "active":
        raise ApiError(409, "invalid_state", f"the exception is {exception_state(row)}")
    row.status = "revoked"
    row.revoked_by = principal.user.id
    row.revoked_at = utc_now()
    db.flush()
    comment = f"Exceção {row.exception_id} revogada" + (f": {note.strip()}" if note else "")
    policy_row = _publish_exceptions(db, principal, ip, comment, row.sequence)
    row.revoked_rev = policy_row.rev
    _audit(
        db,
        principal,
        ip,
        "exception_revoke",
        "exec_trust_exception",
        str(row.id),
        exception_id=row.exception_id,
        rev=policy_row.rev,
    )
    return policy_row


def exception_view(row: ExecTrustException, names: dict[str, str], now: datetime | None = None) -> dict[str, Any]:
    now = now or utc_now()

    def who(uid: uuid.UUID | None, fallback: str | None = None) -> dict[str, Any] | None:
        if uid is None and not fallback:
            return None
        return {"id": str(uid) if uid else None, "name": names.get(str(uid)) or fallback}

    state = exception_state(row, now)
    remaining = None
    if state == "active" and row.expires_at:
        remaining = max(0, int((row.expires_at - now).total_seconds() // 86400))
    return {
        "id": str(row.id),
        "exception_id": row.exception_id,
        "sequence": row.sequence,
        "state": state,
        "match": row.match,
        "uids": row.uids,
        "reason": row.reason,
        "ticket": row.ticket,
        "valid_days": row.valid_days,
        "requested_by": who(row.requested_by, row.requested_by_name),
        "requested_by_name": row.requested_by_name,
        "created_at": iso(row.created_at),
        "decided_by": who(row.decided_by, row.decided_by_name),
        "decided_at": iso(row.decided_at),
        "decision_note": row.decision_note,
        "expires_at": iso(row.expires_at),
        "days_left": remaining,
        "policy_rev": row.policy_rev,
        "revoked_by": who(row.revoked_by),
        "revoked_at": iso(row.revoked_at),
        "revoked_rev": row.revoked_rev,
    }


# ----------------------------------------------------------------------------- contenção × prevenção (§6)


ENFORCEMENT = ("prevention", "containment", "observation")


def enforcement_summary(
    db: Session, tenant_id: uuid.UUID, days: int = 7, device_id: str | None = None
) -> list[dict[str, Any]]:
    """Por host, no período: ``prevention`` = ``blocked`` (negado antes de o código rodar), ``containment`` =
    ``contained`` (rodou e foi encerrado depois), ``observation`` = ``would_block`` (só registrado), mais as recusas de
    contenção, os bloqueios do perfil estrito e as permissões por exceção. ``contained`` nunca entra na prevenção.
    ``mismatched`` conta eventos cuja classe declarada não bate com o evento (agente fora do contrato)."""
    from openedr.search import Query, clickhouse_db

    q = Query(str(tenant_id))
    q.where += [
        "kind = 'app_control'",
        f"observed_at >= {q.bind(utc_now() - timedelta(days=days), 'DateTime')}",
        "app_event IN ('blocked', 'contained', 'would_block', 'allowed_by_rule')",
    ]
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    sql = (
        "SELECT device_id, app_event, app_enforcement, app_decision_source, "  # noqa: S608
        "countIf(app_evidence LIKE 'contencao_recusada:%'), count(), max(observed_at) "
        f"FROM {clickhouse_db()}.ev_av FINAL WHERE {' AND '.join(q.where)} "
        "GROUP BY device_id, app_event, app_enforcement, app_decision_source LIMIT 20000"
    )
    rows = _lake(str(tenant_id), sql, q.params)
    expected = {"blocked": "prevention", "contained": "containment", "would_block": "observation"}
    per: dict[str, dict[str, Any]] = {}
    for device, event, enforcement, source, refused, n, last in rows:
        d = per.setdefault(
            str(device),
            {
                "device_id": str(device),
                "prevention": 0,
                "containment": 0,
                "observation": 0,
                "containment_refused": 0,
                "strict_profile": 0,
                "exception_allowed": 0,
                "mismatched": 0,
                "last_event_at": None,
            },
        )
        n = int(n)
        if event == "blocked":
            d["prevention"] += n
        elif event == "contained":
            d["containment"] += n
        elif event == "would_block":
            d["observation"] += n
            d["containment_refused"] += int(refused)
        if event == "allowed_by_rule" and source == "exception":
            d["exception_allowed"] += n
        if source == "strict_profile" and event in ("blocked", "contained"):
            d["strict_profile"] += n
        if event in expected and enforcement and enforcement != expected[event]:
            d["mismatched"] += n
        at = iso(last)
        if at and (d["last_event_at"] is None or at > d["last_event_at"]):
            d["last_event_at"] = at
    names = hostnames(db, tenant_id, set(per))
    out = [{**d, "hostname": names.get(d["device_id"])} for d in per.values()]
    out.sort(key=lambda d: (-(d["prevention"] + d["containment"] + d["observation"]), d["hostname"] or ""))
    return out
