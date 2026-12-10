"""Casos automáticos: os alertas de um mesmo ataque num caso só, com o porquê de cada vínculo.

Lab, 2026-12-04: uma invasão por SSH no ``ubuntu24`` gerou dezenas de alertas soltos (força bruta, ``ld.so.preload``,
adulteração do agente, sensor silenciado), cada um sem os outros. A ingestão (:func:`openedr.alerts.ingest`) chama
:func:`correlate` depois de gravar os alertas do lote, na mesma transação, e:

* **abre** um caso automático para um alerta ``high``/``critical`` que não seja um sinal operacional
  (:data:`NEVER_OPENS`: janela de instalação, parada autorizada, sensor silenciado, descarte…), sem dono, com a
  prioridade da severidade;
* **junta** num caso aberto o alerta (``medium`` ou mais) que compartilha uma **chave** com os alertas do caso
  (:func:`correlation_keys`): o mesmo processo ou um ancestral da linhagem (``p:``; nunca as raízes do host,
  :func:`is_root`), a mesma sessão de login (``s:``), o mesmo executável fora dos diretórios do sistema (``x:``), o
  mesmo hash desse executável (``h:``, vale entre dispositivos) ou o mesmo endereço remoto público (``ip:``, idem). Sem
  chave em comum, junta num caso **automático** do mesmo dispositivo cujos alertas estão a até :data:`PROXIMITY`
  (ataque em andamento: o ``SENSOR-SILENCED`` logo depois do rootkit). A proximidade nunca junta outra sessão de
  login: um alerta de uma sessão conhecida, num caso que tem sessões e nenhuma em comum, é outro ator (lab,
  2026-12-05: o teste de um administrador entrou no caso de um invasor). Um alerta que entrou só por proximidade
  não ensina as chaves dele ao caso (``case_correlation.weak``), senão os vizinhos dele entrariam em cadeia. Um caso
  aberto por um analista recebe só por chave, nunca por proximidade;
* registra no caso um evento ``auto_linked`` por lote, com cada alerta e os motivos, e no ``created`` do caso
  automático ``detail.auto = true``; a abertura vai à trilha de auditoria (``case.auto_created``, ator ``system``).

Limites: só alertas sem caso criados há até :data:`RECENT` (o lote atual e os que ficaram esperando um alerta que
abrisse o caso), no máximo :data:`SCAN_LIMIT` por chamada; um caso aceita alertas até :data:`CASE_IDLE` depois do
último e no máximo :data:`MAX_ALERTS` (depois disso o próximo alerta abre outro caso); :data:`MAX_KEYS` chaves por
caso. Um alerta que o analista tirou de um caso (``alert.case_unlinked_at``) nunca volta sozinho, e as chaves do caso
são refeitas dos alertas que ficaram (:func:`forget`). Caso fechado ou excluído não recebe nada: o mesmo ataque depois
do fechamento abre um caso novo. Um ``pg_advisory_xact_lock`` por dispositivo impede dois lotes de abrirem dois casos
para o mesmo ataque. Desligável na instalação (``OPENEDR_AUTO_CASES_ENABLED=false``).
"""

import hashlib
import ipaddress
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, or_, select, text
from sqlalchemy.dialects.postgresql import array
from sqlalchemy.orm import Session

from openedr import audit
from openedr.models import (
    SEVERITY_RANK,
    Alert,
    CaseCorrelation,
    Device,
    InvestigationCase,
    InvestigationCaseEvent,
)
from openedr.search import GUID_RE
from openedr.settings import get_settings
from openedr.timeutil import iso, utc_now

log = logging.getLogger(__name__)

ACTOR = "SEGARK (correlação automática)"
RECENT = timedelta(hours=2)
CASE_IDLE = timedelta(hours=24)
PROXIMITY = timedelta(minutes=30)
SCAN_LIMIT = 500
MAX_ALERTS = 500
MAX_KEYS = 512
EVENT_ALERTS = 50
OPEN_RANK = SEVERITY_RANK["high"]
JOIN_RANK = SEVERITY_RANK["medium"]
OPEN_STATUSES = ("new", "in_progress")
CASE_PRIORITIES = ("critical", "high", "medium", "low")
PRIORITY_RANK = {p: SEVERITY_RANK[p] for p in CASE_PRIORITIES}

# Operational signals: they join a case (correlated or close in time) but never open one alone.
NEVER_OPENS = frozenset(
    {
        "SENSOR-INSTALL-WINDOW",
        "SENSOR-STOPPING",
        "SENSOR-SILENCED",
        "SENSOR-ALERTS-DROPPED",
        "SENSOR-DOWN",
        "device.possible_clone",
        "reputation.circuit_open",
        # Políticas de controle (docs/features/politicas-de-controle.md §4): o pedido de liberação e os low.
        "device_control.access_requested",
        "device_control.blocked",
        "device_control.write_denied",
    }
)
# Processes that are the ancestors of everything on the host (or of a whole user session on Windows): never a key,
# or every alert of the device would correlate.
ROOT_IMAGES = frozenset(
    {
        "init",
        "systemd",
        "kthreadd",
        "cron",
        "crond",
        "atd",
        "containerd",
        "containerd-shim",
        "containerd-shim-runc-v2",
        "dockerd",
        "runc",
        "snapd",
        "services.exe",
        "wininit.exe",
        "smss.exe",
        "csrss.exe",
        "winlogon.exe",
        "explorer.exe",
        "userinit.exe",
        "svchost.exe",
        "lsass.exe",
        "system",
        "wmiprvse.exe",
    }
)
ROOT_PIDS = frozenset({0, 1, 2, 4})
SYSTEM_PREFIXES = (
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib32/",
    "/lib64/",
    "/libx32/",
    "/opt/sensor-spl/",
    "/snap/",
    "c:\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "c:\\programdata\\microsoft\\",
)
REASONS = {
    "p": "mesmo processo ou linhagem",
    "s": "mesma sessão de login",
    "x": "mesmo executável",
    "h": "mesmo hash",
    "ip": "mesmo endereço remoto",
    "g": "mesmo grupo de alertas do agente",
}
# The agent's alert group (sensor rules/shaping.rs: ``groupingScope``, ``propagatingAlertGroup``,
# ``associateWithIncident``): a random hex id per group, carried in the alert's ``group_key``; other group keys
# (``policy:…``, rule ids) never are.
_AGENT_GROUP = re.compile(r"[0-9a-f]{16,64}")
PROXIMITY_REASON = "mesmo dispositivo, até 30 min"
OPENED_REASON = "abriu o caso"


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _guid(value: Any) -> str:
    s = str(value or "").strip()
    return s if GUID_RE.fullmatch(s) else ""


def _image(node: dict[str, Any]) -> str:
    exe = str(node.get("exe") or "").strip()
    if not exe:
        exe = str(node.get("cmdline") or "").strip().split(" ", 1)[0]
    return exe.replace("\\", "/").rsplit("/", 1)[-1].lower()


def is_root(node: dict[str, Any]) -> bool:
    """A lineage node that is an ancestor of the whole host (init, the SSH listener, cron, the Windows session…)."""
    pid, ppid = _int(node.get("pid")), _int(node.get("ppid"))
    if pid in ROOT_PIDS:
        return True
    image = _image(node)
    if image in ROOT_IMAGES:
        return True
    cmdline = str(node.get("cmdline") or "")
    if cmdline.startswith("sshd:") and "[listener]" in cmdline:
        return True
    if image == "sshd" and ppid in ROOT_PIDS:
        return True  # the listener started by init; the per-connection sshd (its child) is the session
    return str(node.get("exe") or "").startswith("/opt/sensor-spl/")


def foreign_image(path: str) -> bool:
    """An executable outside the system directories (``/root/.16``, ``/tmp/x``, ``C:\\Users\\…``)."""
    p = (path or "").strip()
    if not p or p == "-" or not (p.startswith("/") or (len(p) > 2 and p[1] == ":")):
        return False
    return not p.lower().startswith(SYSTEM_PREFIXES)


def _public_ip(value: Any) -> str:
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return ""
    return str(ip) if ip.is_global else ""


def _details_kv(details: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for token in (details or "").split():
        k, sep, v = token.partition("=")
        if sep and k and k not in out:
            out[k] = v
    return out


def correlation_keys(alert: Alert) -> dict[str, str]:
    """The keys of one alert, each with its kind (``p``, ``s``, ``x``, ``h``, ``ip``, ``g``)."""
    dev = str(alert.device_id)
    s = alert.summary if isinstance(alert.summary, dict) else {}
    ctx = s.get("context") if isinstance(s.get("context"), dict) else {}
    process = ctx.get("process") if isinstance(ctx.get("process"), dict) else {}
    user = ctx.get("user") if isinstance(ctx.get("user"), dict) else {}
    keys: dict[str, str] = {}

    def add(kind: str, value: str) -> None:
        keys[f"{kind}:{value}"] = kind

    kv = _details_kv(str(s.get("details") or ""))
    guids = [g for g in (_guid(s.get("process_guid")), _guid(process.get("guid")), _guid(kv.get("guid"))) if g]
    lineage = ctx.get("lineage") if isinstance(ctx.get("lineage"), list) else []
    for i, node in enumerate(lineage[:32]):
        if isinstance(node, dict) and (g := _guid(node.get("guid"))) and (i == 0 or not is_root(node)):
            guids.append(g)
    parent = _guid(s.get("parent_guid"))
    if parent and not lineage and (_int(parent.split(":")[1]) not in ROOT_PIDS):
        guids.append(parent)
    for g in dict.fromkeys(guids):
        add("p", f"{dev}:{g}")
    session = str(s.get("session_id") or user.get("session_id") or "").strip()
    boot = guids[0].split(":", 1)[0] if guids else ""
    if session.isdigit() and session not in ("0", "4294967295") and boot and boot != "win":
        add("s", f"{dev}:{boot}:{session}")
    exe = str(s.get("exe") or process.get("exe") or "").strip()
    if foreign_image(exe):
        add("x", f"{dev}:{exe}")
        sha = str(s.get("sha256") or process.get("sha256") or "").strip().lower()
        if len(sha) == 64 and all(c in "0123456789abcdef" for c in sha):
            add("h", sha)
    rg = s.get("ransomware") if isinstance(s.get("ransomware"), dict) else {}
    for p in rg.get("processes") or []:
        if isinstance(p, dict) and foreign_image(str(p.get("image") or "")):
            add("x", f"{dev}:{p['image']}")
    for value in (s.get("source_ip"), s.get("target_address"), s.get("remote_address")):
        if ip := _public_ip(value):
            add("ip", ip)
    group = str(alert.group_key or "")
    if _AGENT_GROUP.fullmatch(group):
        add("g", f"{dev}:{group}")
    return keys


@dataclass
class _Case:
    case: InvestigationCase
    corr: CaseCorrelation
    keys: set[str]
    devices: set[str]
    weak: set[str] = field(default_factory=set)
    linked: list[dict[str, Any]] = field(default_factory=list)
    created: bool = False

    def near(self, device_id: str, at: datetime) -> bool:
        return (
            self.corr.auto
            and device_id in self.devices
            and self.corr.first_alert_at - PROXIMITY <= at <= self.corr.last_alert_at + PROXIMITY
        )


def _lock_key(tenant_id: uuid.UUID, device_id: uuid.UUID) -> int:
    digest = hashlib.sha256(f"auto-case:{tenant_id}:{device_id}".encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def opens(alert: Alert) -> bool:
    return alert.severity_rank >= OPEN_RANK and alert.policy_id not in NEVER_OPENS


def _open_cases(db: Session, tenant_id: uuid.UUID, device_id: str, keys: list[str], now: datetime) -> list[_Case]:
    match = [CaseCorrelation.auto.is_(True) & CaseCorrelation.devices.contains([device_id])]
    if keys:
        match.append(CaseCorrelation.keys.has_any(array(keys)))
    rows = db.execute(
        select(InvestigationCase, CaseCorrelation)
        .join(CaseCorrelation, CaseCorrelation.case_id == InvestigationCase.id)
        .where(
            InvestigationCase.tenant_id == tenant_id,
            CaseCorrelation.tenant_id == tenant_id,
            InvestigationCase.status == "open",
            InvestigationCase.deleted_at.is_(None),
            CaseCorrelation.last_alert_at >= now - CASE_IDLE,
            or_(*match),
        )
        .order_by(CaseCorrelation.last_alert_at.desc())
        .limit(50)
        .with_for_update(of=CaseCorrelation)
    ).all()
    return [
        _Case(case, corr, set(corr.keys or []), set(corr.devices or []), set(corr.weak or [])) for case, corr in rows
    ]


def _title(alert: Alert, hostname: str) -> str:
    return f"{alert.title} em {hostname}"[:160] if hostname else alert.title[:160]


def _priority(severity: str) -> str:
    return severity if severity in CASE_PRIORITIES else "medium"


def _event(db: Session, case: InvestigationCase, kind: str, detail: dict[str, Any], at: datetime) -> None:
    db.add(
        InvestigationCaseEvent(
            tenant_id=case.tenant_id, case_id=case.id, actor_id=None, actor_name=ACTOR, kind=kind, at=at, detail=detail
        )
    )


def _new_case(db: Session, alert: Alert, hostname: str, now: datetime) -> _Case:
    case = InvestigationCase(
        tenant_id=alert.tenant_id,
        title=_title(alert, hostname),
        priority=_priority(alert.severity),
        status="open",
        assignee_id=None,
        created_at=now,
        updated_at=now,
    )
    db.add(case)
    db.flush()
    corr = CaseCorrelation(
        case_id=case.id,
        tenant_id=alert.tenant_id,
        auto=True,
        keys=[],
        devices=[],
        weak=[],
        alert_count=0,
        first_alert_at=alert.observed_at,
        last_alert_at=alert.observed_at,
        created_at=now,
    )
    db.add(corr)
    _event(
        db,
        case,
        "created",
        {"auto": True, "alert_id": str(alert.id), "title": alert.title, "device_id": str(alert.device_id)},
        now,
    )
    audit.record(
        db,
        action="case.auto_created",
        actor_type="system",
        actor_id=None,
        tenant_id=alert.tenant_id,
        target_type="case",
        target_id=str(case.id),
        detail={"alert_id": str(alert.id), "device_id": str(alert.device_id), "severity": alert.severity},
    )
    return _Case(case, corr, set(), set(), created=True)


def _join(c: _Case, alert: Alert, keys: dict[str, str], reasons: list[str]) -> None:
    alert.case_id = c.case.id
    alert.left_case_id = None
    if reasons == [PROXIMITY_REASON]:
        # in the case, but its process and session are not the case's: they must not pull their neighbours in
        if len(c.weak) < MAX_ALERTS:
            c.weak.add(str(alert.id))
    else:
        for k in keys:
            if len(c.keys) >= MAX_KEYS:
                break
            c.keys.add(k)
    c.devices.add(str(alert.device_id))
    c.corr.alert_count += 1
    c.corr.first_alert_at = min(c.corr.first_alert_at, alert.observed_at)
    c.corr.last_alert_at = max(c.corr.last_alert_at, alert.observed_at)
    if c.corr.auto and SEVERITY_RANK.get(alert.severity, 0) > PRIORITY_RANK.get(c.case.priority, 0):
        c.case.priority = _priority(alert.severity)
    c.linked.append(
        {
            "id": str(alert.id),
            "title": alert.title,
            "severity": alert.severity,
            "device_id": str(alert.device_id),
            "observed_at": iso(alert.observed_at),
            "reasons": reasons,
        }
    )


def _match(cases: list[_Case], alert: Alert, keys: dict[str, str]) -> tuple[_Case | None, list[str]]:
    best: tuple[int, datetime, _Case, set[str]] | None = None
    for c in cases:
        if c.corr.alert_count >= MAX_ALERTS:
            continue
        shared = keys.keys() & c.keys
        if shared and (best is None or (len(shared), c.corr.last_alert_at) > best[:2]):
            best = (len(shared), c.corr.last_alert_at, c, shared)
    if best is not None:
        return best[2], sorted({REASONS[keys[k]] for k in best[3]})
    device = str(alert.device_id)
    near = [
        c
        for c in cases
        if c.corr.alert_count < MAX_ALERTS and c.near(device, alert.observed_at) and not _other_session(c, keys)
    ]
    if near:
        return max(near, key=lambda c: c.corr.last_alert_at), [PROXIMITY_REASON]
    return None, []


def _other_session(c: _Case, keys: dict[str, str]) -> bool:
    """The alert comes from a known login session and the case has sessions, none of them this one: another actor
    (an administrator testing the host while an intrusion is open), never joined by time proximity."""
    mine = {k for k, kind in keys.items() if kind == "s"}
    theirs = {k for k in c.keys if k.startswith("s:")}
    return bool(mine) and bool(theirs) and not (mine & theirs)


def correlate(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, now: datetime | None = None) -> int:
    """Link the device's recent alerts without a case to the cases of their attack (opening one when needed).
    Returns how many alerts were linked. Runs in the caller's transaction."""
    if not get_settings().auto_cases_enabled:
        return 0
    now = now or utc_now()
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _lock_key(tenant_id, device_id)})
    pending = db.scalars(
        select(Alert)
        .where(
            Alert.tenant_id == tenant_id,
            Alert.device_id == device_id,
            Alert.case_id.is_(None),
            Alert.deleted_at.is_(None),
            Alert.case_unlinked_at.is_(None),
            Alert.status.in_(OPEN_STATUSES),
            Alert.severity_rank >= JOIN_RANK,
            Alert.created_at >= now - RECENT,
        )
        .order_by(Alert.observed_at, Alert.id)
        .limit(SCAN_LIMIT)
        .with_for_update(skip_locked=True)
    ).all()
    if not pending:
        return 0
    keyed = [(a, correlation_keys(a)) for a in pending]
    cases = _open_cases(db, tenant_id, str(device_id), sorted({k for _, ks in keyed for k in ks}), now)
    hostname = db.scalar(select(Device.hostname).where(Device.id == device_id)) or ""
    waiting = keyed
    for _ in range(3):  # a medium alert before the high one that opens the case joins on the next pass
        left: list[tuple[Alert, dict[str, str]]] = []
        for alert, keys in waiting:
            c, reasons = _match(cases, alert, keys)
            if c is None and opens(alert):
                c, reasons = _new_case(db, alert, hostname, now), [OPENED_REASON]
                cases.append(c)
            if c is None:
                left.append((alert, keys))
                continue
            _join(c, alert, keys, reasons)
        if len(left) == len(waiting):
            break
        waiting = left
    linked = 0
    for c in cases:
        if not c.linked:
            continue
        linked += len(c.linked)
        c.corr.keys = sorted(c.keys)
        c.corr.devices = sorted(c.devices)
        c.corr.weak = sorted(c.weak)
        c.case.updated_at = now
        _event(db, c.case, "auto_linked", {"alerts": c.linked[:EVENT_ALERTS], "total": len(c.linked)}, now)
    if linked:
        log.info("auto cases: %d alert(s) of device %s linked", linked, device_id)
    return linked


def remember(db: Session, case: InvestigationCase, alert: Alert) -> None:
    """An analyst linked ``alert`` to ``case``: the case learns its keys, so a later alert of the same process or
    session joins it too (an analyst's case never takes alerts by time proximity)."""
    if not get_settings().auto_cases_enabled:
        return
    keys = correlation_keys(alert)
    corr = db.scalar(select(CaseCorrelation).where(CaseCorrelation.case_id == case.id).with_for_update())
    if corr is None:
        corr = CaseCorrelation(
            case_id=case.id,
            tenant_id=case.tenant_id,
            auto=False,
            keys=[],
            devices=[],
            weak=[],
            alert_count=0,
            first_alert_at=alert.observed_at,
            last_alert_at=alert.observed_at,
            created_at=utc_now(),
        )
        db.add(corr)
    merged = list(dict.fromkeys([*(corr.keys or []), *keys]))[:MAX_KEYS]
    corr.keys = merged
    corr.devices = sorted({*(corr.devices or []), str(alert.device_id)})
    corr.alert_count = (corr.alert_count or 0) + 1
    corr.first_alert_at = min(corr.first_alert_at, alert.observed_at)
    corr.last_alert_at = max(corr.last_alert_at, alert.observed_at, utc_now())


def forget(db: Session, case: InvestigationCase, leaving: uuid.UUID) -> None:
    """An alert left ``case``: its keys are rebuilt from the alerts that stay (the removed one must not keep pulling
    its siblings in)."""
    corr = db.scalar(select(CaseCorrelation).where(CaseCorrelation.case_id == case.id).with_for_update())
    if corr is None:
        return
    alerts = db.scalars(
        select(Alert)
        .where(
            and_(
                Alert.tenant_id == case.tenant_id,
                Alert.case_id == case.id,
                Alert.id != leaving,
                Alert.deleted_at.is_(None),
            )
        )
        .order_by(Alert.observed_at)
        .limit(MAX_ALERTS)
    ).all()
    weak = {w for w in (corr.weak or []) if w != str(leaving)}
    keys: dict[str, None] = {}
    for a in alerts:
        if str(a.id) in weak:
            continue  # linked by proximity only: its keys were never the case's
        for k in correlation_keys(a):
            keys.setdefault(k)
    corr.keys = list(keys)[:MAX_KEYS]
    corr.weak = sorted(weak)
    corr.devices = sorted({str(a.device_id) for a in alerts})
    corr.alert_count = len(alerts)


def is_auto(db: Session, case_id: uuid.UUID) -> bool:
    return bool(db.scalar(select(CaseCorrelation.auto).where(CaseCorrelation.case_id == case_id)))


def attach(db: Session, case_id: uuid.UUID, alert: Alert, reason: str) -> bool:
    """Put ``alert`` in the case of the incident it aggravates (the sensor out during a ransomware or tamper incident,
    ``openedr.alerts``), with the reason as the link's: an open, visible case only, never one the analyst took the alert
    out of. Unlike :func:`correlate` it needs no shared key nor time proximity: the platform knows the link."""
    case = db.get(InvestigationCase, case_id)
    if case is None or case.status != "open" or case.deleted_at is not None or alert.case_unlinked_at is not None:
        return False
    alert.case_id, alert.left_case_id = case.id, None
    corr = db.scalar(select(CaseCorrelation).where(CaseCorrelation.case_id == case.id).with_for_update())
    if corr is not None:
        corr.alert_count = (corr.alert_count or 0) + 1
        corr.devices = sorted({*(corr.devices or []), str(alert.device_id)})
        corr.first_alert_at = min(corr.first_alert_at, alert.observed_at)
        corr.last_alert_at = max(corr.last_alert_at, alert.observed_at)
    now = utc_now()
    case.updated_at = now
    linked = {
        "id": str(alert.id),
        "title": alert.title,
        "severity": alert.severity,
        "device_id": str(alert.device_id),
        "observed_at": iso(alert.observed_at),
        "reasons": [reason],
    }
    _event(db, case, "auto_linked", {"alerts": [linked], "total": 1}, now)
    return True


def escalate(db: Session, alert: Alert, kind: str, detail: dict[str, Any], at: datetime) -> None:
    """An alert of a case got worse (a ransomware containment that failed, the sensor out during an incident): the case
    gets an event ``kind`` with ``detail`` and, when it is automatic, a priority no lower than the alert's severity (an
    analyst's case keeps the priority the analyst chose; the event tells them)."""
    if alert.case_id is None:
        return
    case = db.get(InvestigationCase, alert.case_id)
    if case is None or case.deleted_at is not None:
        return
    _event(db, case, kind, detail, at)
    case.updated_at = utc_now()
    if is_auto(db, case.id) and SEVERITY_RANK.get(alert.severity, 0) > PRIORITY_RANK.get(case.priority, 0):
        case.priority = _priority(alert.severity)
        _event(db, case, "priority_changed", {"priority": case.priority, "alert_id": str(alert.id)}, at)
