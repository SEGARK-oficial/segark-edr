"""Navegador, rede e dados da governança de IA na plataforma (fase 4A).

Contrato do agente ``docs/contratos/navegador-rede-dados.md`` (segark-edr-agent, branch ``feat/governanca-ia-4a``). A
parte pura (esquema da política, decisão, cobertura) está em :mod:`openedr.browser_data_policy`; aqui ficam o banco, o
data lake, a ingestão da extensão e os artefatos de distribuição.

* **Política** (§2, §10). Cada revisão salva passa pelo esquema estrito da extensão; ``rev`` é única no cliente. A
  política não vai ao agente: a gestão do navegador (GPO, MDM, Google Admin, JSON no Linux) a entrega em
  ``storage.managed``. :func:`artifact` monta os arquivos de gestão com ``ExtensionSettings`` ``force_installed``, a
  política e o bloco ``report`` (URL e token de ingestão).
* **Token de ingestão** (§7). Um por organização, escopo ``browser_events:write``; só o ``sha256`` fica no banco, o
  texto aparece uma vez. Girar deixa o anterior valer até ``expires_at`` (o prazo para redistribuir).
* **Ingestão** (§7). :func:`parse_batch` é o esquema estrito do lote: campo desconhecido ou texto livre fora da tabela
  recusam o lote inteiro (400). O domínio da conta só passa com ``kind = corporate``. As decisões vão ao feed
  ``browser_data_events`` do data lake; o batimento atualiza ``browser_installation``.
* **Cobertura** (§6). Por instalação, derivada do batimento e da data; mais os dispositivos cujo inventário de pacotes
  mostra um navegador sem nenhuma instalação relatando (``no_extension``). Lacuna nunca é bloqueio.
* **Destinos de rede** (§8.2). As linhas do pacote ``linux/net_ai_attribution`` (tabela ``ai_network_attribution`` do
  agente), com a origem e a confiança de cada vínculo.

Data lake fora do ar: as leituras respondem ``available: false`` (nas rotas), nunca erro.
"""

import hashlib
import json
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr import ai_conversations, audit
from openedr import browser_data_policy as bp
from openedr.ai_inventory import _CONTROL, hostnames
from openedr.http import ApiError
from openedr.models import BrowserDataPolicy, BrowserIngestToken, BrowserInstallation, Device
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

EVENTS_FEED = "browser_data_events"
EVENTS_TABLE = "ev_browser_data_events"
NETWORK_FEED = "net_ai_attribution"
NETWORK_TABLE = "ev_ai_network"
MAX_BODY = 256 * 1024
MAX_EVENTS = 200
TOKEN_PREFIX = "oedrbx_"  # noqa: S105 - prefixo público do token, não um segredo
ROTATE_GRACE = timedelta(days=7)
SCAN_MAX = 20_000
PAGE_MAX = 500
INVENTORY_DAYS = 30
EVENT_ACTIONS = (*bp.ACTIONS, "navigate")
EFFECTIVE = (
    "allow",
    "report",
    "warn_confirmed",
    "warn_cancelled",
    "mask",
    "block",
    "would_warn",
    "would_mask",
    "would_block",
)
REASONS = (
    "rule",
    "default_detected",
    "default_clean",
    "unsupported",
    "app_blocked",
    "stream_report_only",
)
# Pacotes do inventário do agente que dizem "há um navegador neste dispositivo" (no_extension, §6).
BROWSER_PACKAGES = {
    "google-chrome-stable": "chrome",
    "google-chrome-beta": "chrome",
    "google-chrome-unstable": "chrome",
    "microsoft-edge-stable": "edge",
    "microsoft-edge-beta": "edge",
    "microsoft-edge-dev": "edge",
    "chromium": "chromium",
    "chromium-browser": "chromium",
    "firefox": "firefox",
    "firefox-esr": "firefox",
}
PACKAGE_FEEDS = ("inv_deb_packages", "inv_rpm_packages")

_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_UUIDISH = re.compile(r"^[0-9A-Za-z-]{8,64}$")
EXTENSION_ID = re.compile(r"^[a-p]{32}$")
_VERSION = re.compile(r"^[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}$")
_BROWSER = re.compile(r"^[a-z_]{1,32}$")
_EXT = re.compile(r"^[a-z0-9]{1,16}$")
_MIME = re.compile(r"^[a-z]{1,32}/[a-z0-9.+-]{1,64}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


# ============================================================================ política


def current_policy(db: Session, tenant_id: uuid.UUID) -> BrowserDataPolicy | None:
    return (
        db.execute(
            select(BrowserDataPolicy)
            .where(BrowserDataPolicy.tenant_id == tenant_id)
            .order_by(BrowserDataPolicy.created_at.desc(), BrowserDataPolicy.id.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )


def check_document(document: Any) -> bp.Policy:
    if len(json.dumps(document, ensure_ascii=False).encode()) > bp.MAX_POLICY_BYTES:
        raise ApiError(422, "invalid_policy", f"$: documento acima de {bp.MAX_POLICY_BYTES} bytes")
    try:
        return bp.validate(document)
    except bp.PolicyError as exc:
        raise ApiError(422, "invalid_policy", f"{exc.path}: {exc.message}") from exc


def save_policy(
    db: Session, principal: Any, document: dict[str, Any], comment: str | None, ip: str | None
) -> BrowserDataPolicy:
    policy = check_document(document)
    exists = db.execute(
        select(BrowserDataPolicy.id).where(
            BrowserDataPolicy.tenant_id == principal.tenant_id, BrowserDataPolicy.rev == policy.rev
        )
    ).first()
    if exists is not None:
        raise ApiError(409, "rev_exists", "esta rev já foi salva: cada mudança pede uma rev nova")
    row = BrowserDataPolicy(
        tenant_id=principal.tenant_id,
        rev=policy.rev,
        document=document,
        comment=(comment or "").strip()[:500] or None,
        created_by=principal.user.id,
    )
    db.add(row)
    db.flush()
    audit.record(
        db,
        action="browser_data.policy_save",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="browser_data_policy",
        target_id=str(row.id),
        ip=ip,
        detail={"rev": policy.rev, "mode": policy.mode, "rules": len(policy.rules)},
    )
    return row


def policy_summary(policy: bp.Policy) -> dict[str, Any]:
    doc = policy.document
    return {
        "rev": policy.rev,
        "mode": policy.mode,
        "corporate_domains": doc.get("corporateDomains", []),
        "custom_apps": [
            {"id": a["id"], "name": a["name"], "hosts": a["hosts"], **bp.custom_app_reach(a)}
            for a in doc.get("apps", {}).get("custom", [])
        ],
        "blocked_apps": doc.get("apps", {}).get("blocked", []),
        "classifiers": list(policy.classifier_ids),
        "rules": [
            {
                "id": r["id"],
                "decision": r["decision"],
                "specificity": bp.specificity(r),
                "match": {k: r[k] for k in ("apps", "account", "direction", "actions", "classifiers") if k in r},
                "message": r.get("message"),
            }
            for r in policy.rules
        ],
        "defaults": doc["defaults"],
        "unsupported": doc["unsupported"],
        "limits": bp.limits(policy),
    }


def policy_view(row: BrowserDataPolicy | None, names: dict[str, str]) -> dict[str, Any] | None:
    if row is None:
        return None
    try:
        summary: dict[str, Any] | None = policy_summary(bp.validate(row.document))
        valid = True
    except bp.PolicyError:
        summary, valid = None, False
    return {
        "id": str(row.id),
        "rev": row.rev,
        "valid": valid,
        "document": row.document,
        "summary": summary,
        "comment": row.comment,
        "created_at": iso(row.created_at),
        "created_by": {"id": str(row.created_by), "name": names.get(str(row.created_by))} if row.created_by else None,
    }


# ============================================================================ token de ingestão


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_token(
    db: Session, principal: Any, ip: str | None, grace: timedelta = ROTATE_GRACE
) -> tuple[BrowserIngestToken, str]:
    """Emite um token novo; os vigentes passam a vencer em ``grace`` (o prazo para redistribuir a política)."""
    now = utc_now()
    for old in db.execute(
        select(BrowserIngestToken).where(
            BrowserIngestToken.tenant_id == principal.tenant_id, BrowserIngestToken.revoked_at.is_(None)
        )
    ).scalars():
        if old.expires_at is None or to_utc(old.expires_at) > now + grace:
            old.expires_at = now + grace
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    row = BrowserIngestToken(
        tenant_id=principal.tenant_id,
        token_hash=_hash(raw),
        prefix=raw[: len(TOKEN_PREFIX) + 4],
        created_by=principal.user.id,
    )
    db.add(row)
    db.flush()
    audit.record(
        db,
        action="browser_data.token_issue",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="browser_ingest_token",
        target_id=str(row.id),
        ip=ip,
        detail={"prefix": row.prefix, "grace_s": int(grace.total_seconds())},
    )
    return row, raw


def revoke_token(db: Session, principal: Any, token_id: uuid.UUID, ip: str | None) -> BrowserIngestToken:
    row = db.execute(
        select(BrowserIngestToken).where(
            BrowserIngestToken.id == token_id, BrowserIngestToken.tenant_id == principal.tenant_id
        )
    ).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "not_found", "token não encontrado")
    if row.revoked_at is None:
        row.revoked_at = utc_now()
        audit.record(
            db,
            action="browser_data.token_revoke",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="browser_ingest_token",
            target_id=str(row.id),
            ip=ip,
            detail={"prefix": row.prefix},
        )
    return row


def token_state(row: BrowserIngestToken, now: datetime | None = None) -> str:
    now = now or utc_now()
    if row.revoked_at is not None:
        return "revoked"
    if row.expires_at is not None and to_utc(row.expires_at) <= now:
        return "expired"
    if row.expires_at is not None:
        return "expiring"
    return "active"


def token_view(row: BrowserIngestToken) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "prefix": row.prefix,
        "state": token_state(row),
        "created_at": iso(row.created_at),
        "expires_at": iso(row.expires_at) if row.expires_at else None,
        "revoked_at": iso(row.revoked_at) if row.revoked_at else None,
        "last_used_at": iso(row.last_used_at) if row.last_used_at else None,
    }


def tokens(db: Session, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = (
        db.execute(
            select(BrowserIngestToken)
            .where(BrowserIngestToken.tenant_id == tenant_id)
            .order_by(BrowserIngestToken.created_at.desc())
            .limit(20)
        )
        .scalars()
        .all()
    )
    return [token_view(r) for r in rows]


def authenticate(db: Session, authorization: str | None) -> BrowserIngestToken:
    """O token de ingestão do cabeçalho ``Authorization: Bearer``. Recusado, vencido ou desconhecido: 401."""
    scheme, _, raw = (authorization or "").partition(" ")
    raw = raw.strip()
    if scheme.lower() != "bearer" or not raw.startswith(TOKEN_PREFIX) or len(raw) > 128:
        raise ApiError(401, "unauthorized", "token de ingestão ausente ou inválido")
    row = db.execute(select(BrowserIngestToken).where(BrowserIngestToken.token_hash == _hash(raw))).scalar_one_or_none()
    if row is None or token_state(row) in ("revoked", "expired"):
        raise ApiError(401, "unauthorized", "token de ingestão ausente ou inválido")
    return row


# ============================================================================ ingestão (§7)


class BatchError(ValueError):
    def __init__(self, path: str, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message


def _keys(value: Any, path: str, allowed: tuple[str, ...], required: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BatchError(path, "deve ser um objeto")
    for k in value:
        if k not in allowed:
            raise BatchError(f"{path}.{k}", "campo desconhecido")
    for k in required:
        if k not in value:
            raise BatchError(f"{path}.{k}", "obrigatório")
    return value


def _match(value: Any, path: str, pattern: re.Pattern[str], nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise BatchError(path, "formato inválido")
    return value


def _one_of(value: Any, path: str, options: tuple[str, ...], nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if value not in options:
        raise BatchError(path, f"deve ser um de: {', '.join(options)}")
    return str(value)


def _count(value: Any, path: str, high: int = 2**53) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= high:
        raise BatchError(path, f"inteiro de 0 a {high}")
    return value


def _flag(value: Any, path: str) -> bool:
    if not isinstance(value, bool):
        raise BatchError(path, "deve ser booleano")
    return value


def _decision_event(e: dict[str, Any], p: str) -> dict[str, Any]:
    _keys(
        e,
        p,
        (
            "kind",
            "id",
            "at",
            "app",
            "host",
            "account",
            "direction",
            "action",
            "decision",
            "effective",
            "ruleId",
            "reason",
            "detections",
            "bytes",
            "file",
            "unsupported",
        ),
        ("kind", "id", "at", "app", "host", "account", "direction", "action", "decision", "effective", "reason"),
    )
    app = _keys(e["app"], f"{p}.app", ("id", "category"), ("id",))
    app_id = _match(app["id"], f"{p}.app.id", _ID)
    category = _match(app.get("category"), f"{p}.app.category", _ID, nullable=True)
    host = e["host"]
    if not isinstance(host, str) or not bp.valid_host(host):
        raise BatchError(f"{p}.host", "só o host, sem esquema, caminho, consulta nem porta")
    account = _keys(e["account"], f"{p}.account", ("kind", "domain"), ("kind",))
    kind = _one_of(account["kind"], f"{p}.account.kind", bp.ACCOUNTS)
    domain = None
    if "domain" in account and account["domain"] is not None:
        # Só o domínio da conta corporativa sai do navegador; de conta pessoal ou desconhecida, nunca (§1).
        if kind != "corporate":
            raise BatchError(f"{p}.account.domain", "só a conta corporativa leva o domínio")
        domain = _match(account["domain"], f"{p}.account.domain", _DOMAIN)
    detections: list[tuple[str, int]] = []
    for j, d in enumerate(e.get("detections") or []):
        if j >= 64:
            raise BatchError(f"{p}.detections", "no máximo 64")
        d = _keys(d, f"{p}.detections[{j}]", ("classifier", "count"), ("classifier", "count"))
        detections.append(
            (
                str(_match(d["classifier"], f"{p}.detections[{j}].classifier", _ID)),
                _count(d["count"], f"{p}.detections[{j}].count", 100_000),
            )
        )
    file_info = None
    if e.get("file") is not None:
        f = _keys(e["file"], f"{p}.file", ("ext", "mime", "bytes"), ("bytes",))
        file_info = {
            "ext": _match(f.get("ext") or None, f"{p}.file.ext", _EXT, nullable=True),
            "mime": _match(f.get("mime") or None, f"{p}.file.mime", _MIME, nullable=True),
            "bytes": _count(f["bytes"], f"{p}.file.bytes"),
        }
    return {
        "kind": "decision",
        "id": _match(e["id"], f"{p}.id", _UUIDISH),
        "at": _count(e["at"], f"{p}.at"),
        "app_id": app_id,
        "app_category": category,
        "host": host,
        "account_kind": kind,
        "account_domain": domain,
        "direction": _one_of(e["direction"], f"{p}.direction", bp.DIRECTIONS),
        "action": _one_of(e["action"], f"{p}.action", EVENT_ACTIONS),
        "decision": _one_of(e["decision"], f"{p}.decision", bp.DECISIONS),
        "effective": _one_of(e["effective"], f"{p}.effective", EFFECTIVE),
        "rule_id": _match(e.get("ruleId"), f"{p}.ruleId", _ID, nullable=True),
        "reason": _one_of(e["reason"], f"{p}.reason", REASONS),
        "detections": detections,
        "bytes": _count(e.get("bytes", 0), f"{p}.bytes"),
        "file": file_info,
        "unsupported": _one_of(e.get("unsupported"), f"{p}.unsupported", bp.UNSUPPORTED, nullable=True),
    }


# Nomes de campo da política (§2) que um motivo de recusa pode citar: o motivo só é guardado como o caminho do campo
# recusado (``rules[0].decision``), num conjunto fechado; a mensagem que vem depois dele nunca é guardada.
_POLICY_FIELDS = frozenset(
    {
        "schema", "rev", "mode", "corporateDomains", "apps", "custom", "blocked", "id", "name", "hosts", "category",
        "accountSelector", "composerSelector", "sendSelector", "responseSelector", "classifiers", "builtin",
        "keywords", "label", "pattern", "flags", "terms", "rules", "account", "direction", "actions", "decision",
        "message", "defaults", "detected", "clean", "unsupported", "format", "size", "language", "stream", "limits",
        "maxTextBytes", "maxFileBytes", "orgId", "deviceRef", "policy", "report", "url", "token", "heartbeatS",
        "conversationCapture", "maxContentBytes", "accounts", "sha256",
    }
)  # fmt: skip
_PATH_PART = re.compile(r"([A-Za-z][A-Za-z0-9]*)((?:\[\d{1,4}\])*)")


def policy_reason(text: str | None) -> str | None:
    """O motivo do batimento reduzido ao caminho do campo recusado (``$`` para o documento); fora do conjunto fechado,
    ``outro``. Nada do texto livre é guardado."""
    if not text:
        return None
    head = re.split(r"[:\s]", text.strip(), maxsplit=1)[0]
    head = head.removeprefix("policy.")  # a 0.6.0 cita o campo a partir da raiz do ``storage.managed``
    if head == "$":
        return "$"
    parts = head.split(".")
    if 0 < len(parts) <= 6 and all(
        (m := _PATH_PART.fullmatch(x)) is not None and m.group(1) in _POLICY_FIELDS for x in parts
    ):
        return head[:128]
    return "outro"


# ``state_reason`` guarda o campo recusado e, em ``policy_stale``, desde quando vale a política em uso: ``campo@ms``.
def pack_reason(field: str | None, since_ms: int | None) -> str | None:
    if since_ms is None:
        return field
    return f"{(field or '')[:112]}@{since_ms}"


def unpack_reason(text: str | None) -> tuple[str | None, datetime | None]:
    field, sep, ms = (text or "").rpartition("@")
    if not sep or not ms.isdigit():
        return text, None
    return field or None, datetime.fromtimestamp(int(ms) / 1000, UTC)


MAX_EPOCH_MS = 4_102_444_800_000  # 2100-01-01


def _heartbeat_event(e: dict[str, Any], p: str) -> dict[str, Any]:
    _keys(
        e,
        p,
        ("kind", "at", "state", "catalogRev", "reason", "counts", "heartbeatS", "policySince"),
        ("kind", "at", "state"),
    )
    counts = {"allow": 0}
    if e.get("counts") is not None:
        c = _keys(e["counts"], f"{p}.counts", ("allow",), ())
        counts["allow"] = _count(c.get("allow", 0), f"{p}.counts.allow")
    reason = e.get("reason")
    if reason is not None and not (isinstance(reason, str) and len(reason) <= 256 and not _CONTROL.search(reason)):
        raise BatchError(f"{p}.reason", "texto de até 256 caracteres, sem controle")
    heartbeat_s = None
    if e.get("heartbeatS") is not None:
        heartbeat_s = _count(e["heartbeatS"], f"{p}.heartbeatS", bp.HEARTBEAT_S[1])
        if heartbeat_s < bp.HEARTBEAT_S[0]:
            raise BatchError(f"{p}.heartbeatS", f"inteiro de {bp.HEARTBEAT_S[0]} a {bp.HEARTBEAT_S[1]}")
    return {
        "kind": "heartbeat",
        "at": _count(e["at"], f"{p}.at"),
        "state": _one_of(e["state"], f"{p}.state", bp.REPORTED_STATES),
        "catalog_rev": _match(e.get("catalogRev"), f"{p}.catalogRev", _ID, nullable=True),
        "reason": policy_reason(reason),
        "counts": counts,
        "heartbeat_s": heartbeat_s,
        "policy_since": None
        if e.get("policySince") is None
        else _count(e["policySince"], f"{p}.policySince", MAX_EPOCH_MS),
    }


def parse_batch(data: Any) -> dict[str, Any]:
    """O lote do §7, estrito. Qualquer campo fora da tabela (inclusive texto livre) recusa o lote inteiro."""
    b = _keys(
        data,
        "$",
        (
            "schema",
            "orgId",
            "deviceRef",
            "installId",
            "extension",
            "browser",
            "policyRev",
            "mode",
            "dropped",
            "events",
        ),
        ("schema", "orgId", "installId", "extension", "browser", "events"),
    )
    if b["schema"] != bp.EVENT_SCHEMA:
        raise BatchError("schema", f"deve ser {bp.EVENT_SCHEMA}")
    ext = _keys(b["extension"], "extension", ("id", "version"), ("id", "version"))
    browser = _keys(b["browser"], "browser", ("name", "version", "managed"), ("name", "version", "managed"))
    events = b["events"]
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise BatchError("events", f"lista de até {MAX_EVENTS}")
    out_events = []
    for i, e in enumerate(events):
        kind = e.get("kind") if isinstance(e, dict) else None
        if kind == "decision":
            out_events.append(_decision_event(e, f"events[{i}]"))
        elif kind == "heartbeat":
            out_events.append(_heartbeat_event(e, f"events[{i}]"))
        elif kind == "conversation":
            # investigação de conversas (§1.2): o único evento que leva texto, mascarado; armazenamento próprio
            try:
                conv = ai_conversations.parse_extension_event(e, f"events[{i}]", bp.valid_host, _DOMAIN)
            except ai_conversations.ConvError as exc:
                raise BatchError(exc.path, exc.message) from exc
            out_events.append({"kind": "conversation", **conv})
        else:
            raise BatchError(f"events[{i}].kind", "deve ser decision, heartbeat ou conversation")
    device_ref = b.get("deviceRef")
    if device_ref is not None and not (
        isinstance(device_ref, str) and 1 <= len(device_ref) <= 128 and not _CONTROL.search(device_ref)
    ):
        raise BatchError("deviceRef", "texto de 1 a 128 caracteres, sem controle")
    return {
        "org_id": _match(b["orgId"], "orgId", re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")),
        "device_ref": device_ref,
        "install_id": _match(b["installId"], "installId", _UUIDISH),
        "extension_id": _match(ext["id"], "extension.id", EXTENSION_ID),
        "extension_version": _match(ext["version"], "extension.version", _VERSION),
        "browser": _match(browser["name"], "browser.name", _BROWSER),
        "browser_version": _match(browser["version"], "browser.version", _VERSION),
        "managed": _flag(browser["managed"], "browser.managed"),
        "policy_rev": _match(b.get("policyRev"), "policyRev", _ID, nullable=True),
        "mode": _one_of(b.get("mode"), "mode", bp.MODES, nullable=True),
        "dropped": _count(b.get("dropped", 0), "dropped"),
        "events": out_events,
    }


def _device_for(db: Session, tenant_id: uuid.UUID, device_ref: str | None) -> Device | None:
    if not device_ref:
        return None
    return (
        db.execute(
            select(Device).where(
                Device.tenant_id == tenant_id,
                Device.visible(),
                func.lower(Device.hostname) == device_ref.strip().lower(),
            )
        )
        .scalars()
        .first()
    )


def _event_row(tenant: str, device: str, batch: dict[str, Any], e: dict[str, Any], received: datetime) -> list[Any]:
    from openedr.gateway.feeds import guard_time

    observed, raw, flag = guard_time(datetime.fromtimestamp(e["at"] / 1000, UTC), received)
    columns = {
        "install_id": batch["install_id"],
        "device_ref": batch["device_ref"] or "",
        "browser": batch["browser"],
        "browser_version": batch["browser_version"],
        "managed": "1" if batch["managed"] else "0",
        "extension_version": batch["extension_version"],
        "policy_rev": batch["policy_rev"] or "",
        "mode": batch["mode"] or "",
        "app_id": e["app_id"],
        "app_category": e["app_category"] or "",
        "host": e["host"],
        "account_kind": e["account_kind"],
        "account_domain": e["account_domain"] or "",
        "direction": e["direction"],
        "action": e["action"],
        "decision": e["decision"],
        "effective": e["effective"],
        "rule_id": e["rule_id"] or "",
        "reason": e["reason"],
        "detections": ",".join(f"{c}:{n}" for c, n in e["detections"]),
        "bytes": str(e["bytes"]),
        "file_ext": (e["file"] or {}).get("ext") or "",
        "file_mime": (e["file"] or {}).get("mime") or "",
        "file_bytes": str((e["file"] or {}).get("bytes") or 0),
        "unsupported": e["unsupported"] or "",
        "event_uuid": e["id"],
    }
    event_id = hashlib.sha256(f"{tenant}|{batch['install_id']}|{e['id']}".encode()).hexdigest()
    return [tenant, device, EVENTS_FEED, event_id, observed, raw, flag, received, 0, 0, columns]


def ingest(db: Session, token: BrowserIngestToken, batch: dict[str, Any]) -> dict[str, Any]:
    """Grava um lote já validado: as decisões no data lake e o batimento na instalação."""
    from openedr import clickhouse

    if batch["org_id"] != str(token.tenant_id):
        raise ApiError(403, "tenant_mismatch", "orgId não é a organização do token")
    tenant_id = token.tenant_id
    now = utc_now()
    token.last_used_at = now
    inst = db.execute(
        select(BrowserInstallation).where(
            BrowserInstallation.tenant_id == tenant_id, BrowserInstallation.install_id == batch["install_id"]
        )
    ).scalar_one_or_none()
    if inst is None:
        inst = BrowserInstallation(tenant_id=tenant_id, install_id=batch["install_id"], browser=batch["browser"])
        db.add(inst)
    device = _device_for(db, tenant_id, batch["device_ref"])
    inst.device_ref = batch["device_ref"]
    inst.device_id = device.id if device else None
    inst.browser = batch["browser"]
    inst.browser_version = batch["browser_version"]
    inst.managed = batch["managed"]
    inst.extension_version = batch["extension_version"]
    inst.policy_rev = batch["policy_rev"]
    inst.mode = batch["mode"]
    inst.dropped = int(inst.dropped or 0) + batch["dropped"]
    inst.last_seen_at = now
    accounts = dict(inst.accounts or {})
    decisions = [e for e in batch["events"] if e["kind"] == "decision"]
    for e in batch["events"]:
        if e["kind"] == "heartbeat":
            inst.reported_state = e["state"]
            inst.allowed = int(inst.allowed or 0) + e["counts"]["allow"]
            inst.state_reason = pack_reason(e["reason"], e["policy_since"] if e["state"] == "policy_stale" else None)
            if e["heartbeat_s"]:
                inst.heartbeat_s = e["heartbeat_s"]
            inst.catalog_rev = e["catalog_rev"] or inst.catalog_rev
            inst.last_heartbeat_at = now
        elif e["kind"] == "decision":
            accounts[e["account_kind"]] = int(accounts.get(e["account_kind"], 0)) + 1
    inst.accounts = accounts
    if inst.last_heartbeat_at is None:
        inst.last_heartbeat_at = now  # um lote de decisões também prova que a extensão está viva
    tenant = str(tenant_id)
    device_key = str(device.id) if device else f"browser:{batch['install_id']}"
    rows = [_event_row(tenant, device_key, batch, e, now) for e in decisions]
    if rows:
        body = json.dumps([r[3] for r in rows]).encode()
        clickhouse.insert_events(rows, f"browser:{tenant}:{hashlib.sha256(body).hexdigest()}")
    conversations = [e for e in batch["events"] if e["kind"] == "conversation"]
    if conversations:
        conv_rows = ai_conversations.rows(
            tenant, device_key, conversations, now, ai_conversations.retention_days(db, tenant_id)
        )
        digest = hashlib.sha256(json.dumps([r[3] for r in conv_rows]).encode()).hexdigest()
        ai_conversations.store(conv_rows, f"browser:{tenant}:{digest}")
    return {"accepted": len(batch["events"]), "decisions": len(rows), "conversations": len(conversations)}


# ============================================================================ leituras


def _lake(tenant_id: str, sql: str, params: dict[str, Any]) -> Any:
    from openedr import clickhouse

    return clickhouse.tenant_query(tenant_id, sql, params).result_rows


def _clean(value: Any, limit: int = 128) -> str:
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    return "" if _CONTROL.search(text) else text[:limit]


def _browsers_from_inventory(tenant_id: uuid.UUID) -> dict[str, set[str]]:
    """Dispositivo → navegadores que o inventário de pacotes do agente mostrou nos últimos 30 dias."""
    from openedr.search import Query, clickhouse_db

    q = Query(str(tenant_id))
    names = list(BROWSER_PACKAGES)
    q.where += [
        f"feed IN ({', '.join(q.bind(f, 'String') for f in PACKAGE_FEEDS)})",
        f"observed_at >= {q.bind(utc_now() - timedelta(days=INVENTORY_DAYS), 'DateTime')}",
        f"columns['name'] IN ({', '.join(q.bind(n, 'String') for n in names)})",
    ]
    sql = (
        f"SELECT DISTINCT device_id, columns['name'] FROM {clickhouse_db()}.events "  # noqa: S608
        f"WHERE {' AND '.join(q.where)} LIMIT {SCAN_MAX}"
    )
    out: dict[str, set[str]] = {}
    for device, name in _lake(str(tenant_id), sql, q.params):
        out.setdefault(device, set()).add(BROWSER_PACKAGES.get(name, name))
    return out


def coverage(db: Session, tenant_id: uuid.UUID, now: datetime | None = None, lake: bool = True) -> dict[str, Any]:
    """Cobertura por instalação (navegador e conta) e os dispositivos com navegador e sem extensão (§6)."""
    now = now or utc_now()
    ts = int(now.timestamp())
    rows = (
        db.execute(
            select(BrowserInstallation)
            .where(BrowserInstallation.tenant_id == tenant_id)
            .order_by(BrowserInstallation.last_seen_at.desc())
            .limit(PAGE_MAX)
        )
        .scalars()
        .all()
    )
    names = hostnames(db, tenant_id, {str(r.device_id) for r in rows if r.device_id})
    items = []
    for r in rows:
        last = r.last_heartbeat_at or r.last_seen_at
        state = bp.coverage_state(
            last_seen=int(to_utc(last).timestamp()) if last else None,
            now=ts,
            heartbeat_s=r.heartbeat_s,
            reported=r.reported_state,
            managed=r.managed,
            browser=r.browser,
            version=r.browser_version,
            mode=r.mode,
        )
        accounts = {k: int((r.accounts or {}).get(k, 0)) for k in bp.ACCOUNTS}
        field, since = unpack_reason(r.state_reason)
        items.append(
            {
                "install_id": r.install_id,
                "device_id": str(r.device_id) if r.device_id else None,
                "hostname": names.get(str(r.device_id)) if r.device_id else None,
                "device_ref": r.device_ref,
                "browser": r.browser,
                "browser_version": r.browser_version,
                "managed": r.managed,
                "extension_version": r.extension_version,
                "policy_rev": r.policy_rev,
                "mode": r.mode,
                "state": state,
                "covered": state not in bp.NO_COVERAGE,
                "state_reason": field,
                "policy_since": iso(since) if since else None,
                "heartbeat_s": r.heartbeat_s,
                "accounts": accounts,
                "unknown_account": accounts["unknown"] > 0 and accounts["corporate"] == 0 and accounts["personal"] == 0,
                "dropped": int(r.dropped or 0),
                "allowed": int(r.allowed or 0),
                "last_seen_at": iso(r.last_seen_at),
                "last_heartbeat_at": iso(r.last_heartbeat_at) if r.last_heartbeat_at else None,
            }
        )
    lake_ok = True
    gaps: list[dict[str, Any]] = []
    if lake:
        try:
            inventory = _browsers_from_inventory(tenant_id)
        except ApiError as exc:
            if exc.status != 503:
                raise
            inventory, lake_ok = {}, False
        reporting: dict[str, set[str]] = {}
        for i in items:
            if i["device_id"]:
                reporting.setdefault(i["device_id"], set()).add(i["browser"])
        gap_hosts = hostnames(db, tenant_id, set(inventory))
        for device, browsers in sorted(inventory.items()):
            if device not in gap_hosts:
                continue
            for browser in sorted(browsers):
                if browser in reporting.get(device, set()):
                    continue
                gaps.append(
                    {
                        "device_id": device,
                        "hostname": gap_hosts[device],
                        "browser": browser,
                        "state": "no_extension" if browser in bp.SUPPORTED_BROWSERS else "unsupported_browser",
                        "covered": False,
                    }
                )
    totals = {s: 0 for s in bp.COVERAGE_STATES}
    for i in items:
        totals[i["state"]] += 1
    for g in gaps:
        totals[g["state"]] += 1
    return {
        "available": True,
        "inventory_available": lake_ok,
        "items": items,
        "gaps": gaps[:PAGE_MAX],
        "totals": totals,
        "covered": sum(1 for i in items if i["covered"]),
        "not_covered": sum(1 for i in items if not i["covered"]) + len(gaps),
        # o que a extensão lê nos apps do catálogo: sem seletor conferido, a conta e a resposta não são lidas
        "catalog": {
            "apps": bp.CATALOG_APPS,
            "account": bp.CATALOG_ACCOUNT_APPS,
            "response": bp.CATALOG_RESPONSE_APPS,
        },
    }


_DEC_COLS = (
    "install_id",
    "browser",
    "policy_rev",
    "mode",
    "app_id",
    "app_category",
    "host",
    "account_kind",
    "account_domain",
    "direction",
    "action",
    "decision",
    "effective",
    "rule_id",
    "reason",
    "detections",
    "bytes",
    "file_ext",
    "file_mime",
    "file_bytes",
    "unsupported",
    "event_uuid",
)


def _detections(text: str) -> list[dict[str, Any]]:
    out = []
    for part in text.split(","):
        name, _, n = part.partition(":")
        if name and _ID.fullmatch(name) and n.isdigit():
            out.append({"classifier": name, "count": int(n)})
    return out[:64]


def decisions(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    days: int = 7,
    account: str | None = None,
    direction: str | None = None,
    action: str | None = None,
    effective: str | None = None,
    app: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """As decisões da extensão, mais novas primeiro, com as contagens por efeito, conta, direção e ação."""
    from openedr.search import Query, clickhouse_db

    q = Query(str(tenant_id))
    q.where.append(f"observed_at >= {q.bind(utc_now() - timedelta(days=days), 'DateTime')}")
    sql = (
        f"SELECT device_id, observed_at, {', '.join(_DEC_COLS)} FROM {clickhouse_db()}.{EVENTS_TABLE} FINAL "  # noqa: S608
        f"WHERE {' AND '.join(q.where)} ORDER BY observed_at DESC LIMIT {SCAN_MAX}"
    )
    rows = _lake(str(tenant_id), sql, q.params)
    items = []
    for r in rows:
        v = dict(zip(_DEC_COLS, r[2:], strict=True))
        observed = r[1].replace(tzinfo=UTC) if r[1].tzinfo is None else r[1]
        items.append(
            {
                "device_id": r[0],
                "at": iso(observed),
                **{k: _clean(v[k]) for k in _DEC_COLS if k not in ("bytes", "file_bytes", "detections")},
                "bytes": int(v["bytes"] or 0),
                "file_bytes": int(v["file_bytes"] or 0),
                "detections": _detections(_clean(v["detections"], 2048)),
            }
        )
    counts: dict[str, dict[str, int]] = {"effective": {}, "account_kind": {}, "direction": {}, "action": {}}
    for i in items:
        for k in counts:
            counts[k][i[k]] = counts[k].get(i[k], 0) + 1
    if account:
        items = [i for i in items if i["account_kind"] == account]
    if direction:
        items = [i for i in items if i["direction"] == direction]
    if action:
        items = [i for i in items if i["action"] == action]
    if effective:
        items = [i for i in items if i["effective"] == effective]
    if app:
        items = [i for i in items if i["app_id"] == app]
    devices = {i["device_id"] for i in items if not i["device_id"].startswith("browser:")}
    names = hostnames(db, tenant_id, devices)
    page = items[offset : offset + limit]
    for i in page:
        i["hostname"] = names.get(i["device_id"])
    return {
        "available": True,
        "items": page,
        "total": len(items),
        "counts": counts,
        "truncated": len(rows) >= SCAN_MAX,
        "days": days,
        "limit": limit,
        "offset": offset,
    }


_NET_TEXT = (
    "instance",
    "instance_app",
    "instance_category",
    "instance_source",
    "process_guid",
    "executable",
    "uid",
    "direction",
    "protocol",
    "remote_address",
    "remote_scope",
    "domain",
    "domain_source",
    "domain_confidence",
    "domain_candidates",
    "destination_app",
    "destination_category",
    "attribution",
    "attribution_confidence",
    "limits",
)
_NET_INT = ("window_start", "window_s", "pid", "remote_port", "connections", "bytes_sent", "bytes_received")


def network(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    days: int = 1,
    device_id: str | None = None,
    instance: str | None = None,
    confidence: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """Destinos de rede das instâncias de IA (``ai_network_attribution``): uma linha por janela, instância, processo,
    destino e nome, com a origem e a confiança de cada vínculo e os limites. Bytes não identificam conteúdo."""
    from openedr.search import Query, clickhouse_db

    q = Query(str(tenant_id))
    q.where.append(f"observed_at >= {q.bind(utc_now() - timedelta(days=days), 'DateTime')}")
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    if instance:
        q.where.append(f"instance = {q.bind(instance, 'String')}")
    cols = (*_NET_TEXT, *_NET_INT)
    sql = (
        f"SELECT device_id, observed_at, {', '.join(cols)} FROM {clickhouse_db()}.{NETWORK_TABLE} FINAL "  # noqa: S608
        f"WHERE {' AND '.join(q.where)} ORDER BY window_start DESC, bytes_sent DESC LIMIT {SCAN_MAX}"
    )
    rows = _lake(str(tenant_id), sql, q.params)
    items = []
    for r in rows:
        v = dict(zip(cols, r[2:], strict=True))
        item: dict[str, Any] = {"device_id": r[0]}
        item.update(
            {k: _clean(v[k], 512 if k in ("executable", "limits", "domain_candidates") else 256) for k in _NET_TEXT}
        )
        item.update({k: int(v[k] or 0) for k in _NET_INT})
        item["limits"] = [x for x in item["limits"].split(",") if x]
        item["domain_candidates"] = [x for x in item["domain_candidates"].split(",") if x][:5]
        item["window_start"] = iso(datetime.fromtimestamp(item["window_start"], UTC)) if item["window_start"] else None
        items.append(item)
    counts: dict[str, dict[str, int]] = {"attribution_confidence": {}, "domain_source": {}, "attribution": {}}
    for i in items:
        for k in counts:
            counts[k][i[k]] = counts[k].get(i[k], 0) + 1
    if confidence:
        items = [i for i in items if i["attribution_confidence"] == confidence]
    names = hostnames(db, tenant_id, {i["device_id"] for i in items})
    page = items[offset : offset + limit]
    for i in page:
        i["hostname"] = names.get(i["device_id"])
    instances = {i["instance"] for i in items if i["instance"]}
    return {
        "available": True,
        "items": page,
        "total": len(items),
        "counts": counts,
        "instances": len(instances),
        "bytes_sent": sum(i["bytes_sent"] for i in items),
        "bytes_received": sum(i["bytes_received"] for i in items),
        "truncated": len(rows) >= SCAN_MAX,
        "days": days,
        "limit": limit,
        "offset": offset,
    }


# ============================================================================ distribuição (§10)

ARTIFACT_FORMATS = ("linux_json", "chrome_reg", "edge_reg", "mobileconfig")
TOKEN_PLACEHOLDER = "COLE-AQUI-O-TOKEN-DE-INGESTAO"  # noqa: S105 - marcador
CHROME_STORE_UPDATE = "https://clients2.google.com/service/update2/crx"
EDGE_STORE_UPDATE = "https://edge.microsoft.com/extensionwebstorebase/v1/crx"


def managed_values(
    tenant_id: uuid.UUID, policy: dict[str, Any], report_url: str, token: str | None, heartbeat_s: int
) -> dict[str, Any]:
    """As chaves do ``storage.managed`` da extensão (§2): ``orgId``, ``policy`` e ``report``. ``deviceRef`` fica para a
    variável do MDM (série ou nome do dispositivo)."""
    return {
        "orgId": str(tenant_id),
        "policy": policy,
        "report": {"url": report_url, "token": token or TOKEN_PLACEHOLDER, "heartbeatS": heartbeat_s},
    }


def _reg_value(value: Any) -> str:
    if isinstance(value, bool):
        return f"dword:{1 if value else 0:08x}"
    if isinstance(value, int):
        return f"dword:{value:08x}"
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


_SETTINGS_KEY = re.compile(r"^(?:\*|update_url:\S{1,2048}|[a-p]{32}(?:,[a-p]{32})*)$")
MAX_SETTINGS_BYTES = 64 * 1024
# Nome do valor em ExtensionInstallForcelist: uma lista numerada, em que "1" é o que o cliente costuma já ter usado.
FORCELIST_VALUE = "9400"


def extension_settings(existing: dict[str, Any] | None, ext_id: str, update_url: str) -> dict[str, Any]:
    """``ExtensionSettings`` com a nossa extensão forçada. ``existing``: o que o cliente já tem, preservado: a política
    é um valor só, e gravar outro no lugar apagaria as regras das outras extensões."""
    if existing is None:
        existing = {}
    if len(json.dumps(existing, ensure_ascii=False).encode()) > MAX_SETTINGS_BYTES:
        raise ApiError(422, "invalid_extension_settings", f"ExtensionSettings acima de {MAX_SETTINGS_BYTES} bytes")
    for k, v in existing.items():
        if not _SETTINGS_KEY.fullmatch(k) or not isinstance(v, dict):
            raise ApiError(
                422,
                "invalid_extension_settings",
                f"ExtensionSettings: “{k[:64]}” não é um id de extensão com objeto",
            )
    own = {"installation_mode": "force_installed", "update_url": update_url}
    return {**existing, ext_id: {**existing.get(ext_id, {}), **own}}


def private_window_policies(browser: str) -> dict[str, Any]:
    """Janela anônima e modo convidado desligados: a extensão gerenciada não roda neles."""
    names = {"chrome": ["IncognitoModeAvailability"], "edge": ["InPrivateModeAvailability"]}
    keys = names.get(browser) or [*names["chrome"], *names["edge"]]
    return {**{k: 1 for k in keys}, "BrowserGuestModeEnabled": False}


def _reg(
    root: str,
    ext_id: str,
    update_url: str,
    values: dict[str, Any],
    existing: dict[str, Any] | None,
    extra: dict[str, Any],
) -> str:
    lines = [
        "Windows Registry Editor Version 5.00",
        "",
        "; Instalação forçada da extensão gerenciada e a política dela (storage.managed).",
        "; Objetos aninhados vão como texto JSON, que o navegador converte pelo esquema da extensão.",
        "; Não verificado num Windows real.",
    ]
    if existing is None:
        lines += [
            "; Pela lista ExtensionInstallForcelist, para não substituir o ExtensionSettings que já exista.",
            f"[{root}\\ExtensionInstallForcelist]",
            f'"{FORCELIST_VALUE}"={_reg_value(f"{ext_id};{update_url}")}',
        ]
    else:
        settings = extension_settings(existing, ext_id, update_url)
        lines += [
            "; ExtensionSettings: o que foi informado, com a extensão acrescentada.",
            f"[{root}]",
            f'"ExtensionSettings"={_reg_value(json.dumps(settings, ensure_ascii=False, separators=(",", ":")))}',
        ]
    if extra:
        lines += ["", "; Janela anônima e modo convidado desligados.", f"[{root}]"]
        lines += [f'"{k}"={_reg_value(v)}' for k, v in extra.items()]
    lines += ["", f"[{root}\\3rdparty\\extensions\\{ext_id}\\policy]"]
    for key, value in values.items():
        lines.append(f'"{key}"={_reg_value(value)}')
    return "\r\n".join(lines) + "\r\n"


def _plist(value: Any, indent: str) -> list[str]:
    if isinstance(value, bool):
        return [f"{indent}<{'true' if value else 'false'}/>"]
    if isinstance(value, int):
        return [f"{indent}<integer>{value}</integer>"]
    if isinstance(value, str):
        return [f"{indent}<string>{xml_escape(value)}</string>"]
    if isinstance(value, list):
        return [f"{indent}<array>", *[x for v in value for x in _plist(v, indent + "  ")], f"{indent}</array>"]
    out = [f"{indent}<dict>"]
    for k, v in value.items():
        out.append(f"{indent}  <key>{xml_escape(str(k))}</key>")
        out.extend(_plist(v, indent + "  "))
    out.append(f"{indent}</dict>")
    return out


def _mobileconfig(
    tenant_id: uuid.UUID, ext_id: str, settings: dict[str, Any], values: dict[str, Any], extra: dict[str, Any]
) -> str:
    """Dois payloads: ``ExtensionSettings`` do Chrome e o domínio ``com.google.Chrome.extensions.<id>`` com cada
    valor embrulhado em ``state``/``value`` (a forma do MCX que o Chrome lê no macOS)."""
    base = uuid.uuid5(uuid.NAMESPACE_URL, f"openedr:browser:{tenant_id}")
    wrapped = {k: {"state": "always", "value": v} for k, v in values.items()}
    payloads = [
        {
            "PayloadType": "com.google.Chrome",
            "PayloadIdentifier": f"com.segark.openedr.browser.chrome.{base}",
            "PayloadUUID": str(uuid.uuid5(base, "chrome")).upper(),
            "PayloadVersion": 1,
            "ExtensionSettings": settings,
            **extra,
        },
        {
            "PayloadType": "com.apple.ManagedClient.preferences",
            "PayloadIdentifier": f"com.segark.openedr.browser.policy.{base}",
            "PayloadUUID": str(uuid.uuid5(base, "policy")).upper(),
            "PayloadVersion": 1,
            "PayloadContent": {
                f"com.google.Chrome.extensions.{ext_id}": {"Forced": [{"mcx_preference_settings": wrapped}]}
            },
        },
    ]
    profile = {
        "PayloadType": "Configuration",
        "PayloadDisplayName": "OpenEDR: extensão de navegador (governança de IA)",
        "PayloadIdentifier": f"com.segark.openedr.browser.{base}",
        "PayloadUUID": str(base).upper(),
        "PayloadVersion": 1,
        "PayloadScope": "System",
        "PayloadContent": payloads,
    }
    head = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
    ]
    return "\n".join([*head, *_plist(profile, ""), "</plist>"]) + "\n"


def artifact(
    tenant_id: uuid.UUID,
    policy: dict[str, Any],
    fmt: str,
    report_url: str,
    token: str | None,
    heartbeat_s: int = bp.DEFAULT_HEARTBEAT_S,
    existing: dict[str, Any] | None = None,
    close_private: bool = False,
) -> tuple[str, str, str]:
    """(nome do arquivo, tipo, conteúdo) do artefato de gestão. Sem token, o marcador ``COLE-AQUI-…`` no lugar.
    ``existing``: o ``ExtensionSettings`` que o cliente já distribui, preservado. ``close_private``: desliga a janela
    anônima e o modo convidado."""
    s = get_settings()
    ext_id = s.browser_extension_id
    values = managed_values(tenant_id, policy, report_url, token, heartbeat_s)
    rev = re.sub(r"[^A-Za-z0-9_.-]", "_", str(policy.get("rev", "rev")))
    if fmt == "linux_json":
        doc = {
            "ExtensionSettings": extension_settings(existing, ext_id, s.browser_extension_update_url),
            **(private_window_policies("linux") if close_private else {}),
            "3rdparty": {"extensions": {ext_id: values}},
        }
        body = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
        return f"openedr-navegador-{rev}.json", "application/json", body
    if fmt == "chrome_reg":
        body = _reg(
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome",
            ext_id,
            s.browser_extension_update_url,
            values,
            existing,
            private_window_policies("chrome") if close_private else {},
        )
        return f"openedr-navegador-chrome-{rev}.reg", "text/plain", body
    if fmt == "edge_reg":
        body = _reg(
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge",
            ext_id,
            s.browser_extension_edge_update_url,
            values,
            existing,
            private_window_policies("edge") if close_private else {},
        )
        return f"openedr-navegador-edge-{rev}.reg", "text/plain", body
    if fmt == "mobileconfig":
        body = _mobileconfig(
            tenant_id,
            ext_id,
            extension_settings(existing, ext_id, s.browser_extension_update_url),
            values,
            private_window_policies("chrome") if close_private else {},
        )
        return f"openedr-navegador-{rev}.mobileconfig", "application/x-apple-aspen-config", body
    raise ApiError(400, "invalid_format", f"formato: {', '.join(ARTIFACT_FORMATS)}")


def check_token_text(db: Session, tenant_id: uuid.UUID, token: str) -> None:
    """O token colado no artefato precisa ser um token vigente desta organização."""
    row = db.execute(
        select(BrowserIngestToken).where(BrowserIngestToken.token_hash == _hash(token))
    ).scalar_one_or_none()
    if row is None or row.tenant_id != tenant_id or token_state(row) in ("revoked", "expired"):
        raise ApiError(422, "invalid_token", "o token não é um token de ingestão vigente desta organização")
