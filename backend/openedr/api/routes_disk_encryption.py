"""Painel da frota da criptografia de disco (docs/features/politicas-de-controle.md §3 e §5).

``GET /api/disk-encryption/devices`` (mesmo papel da lista de dispositivos): um item por dispositivo ativo do
tenant, com o estado normalizado do ``diskEncryption`` do último status e o resumo da frota.

Por que no Python e não em SQL: o estado normalizado e o "atenção" leem texto ou booleano (gateways antigos deixam o
texto), listas de volumes e regras que um JSONPATH só repetiria. O estado vem de UMA função pura
(:func:`posture`), usada pelo resumo e pelo filtro, então um total clicável abre exatamente a lista que ele conta.
O custo: o tenant inteiro é lido numa consulta, só com as colunas e o subdocumento ``diskEncryption`` (não o
snapshot todo); acima de :data:`MAX_FLEET` dispositivos o pedido é recusado (413) em vez de truncar o resumo.
``os`` e ``q`` filtram em SQL; ``device_type`` no Python (a classe vem de duas fontes, como em silence.py).

Cursor: chave de ordenação ``(atenção, gravidade do estado, hostname minúsculo, id)``, os quatro como texto
(``paging.encode_cursor``). A lista de dispositivos usa offset; aqui o cursor é por chave porque o estado muda entre
uma página e outra e um offset pularia ou repetiria dispositivos.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr.api.paging import decode_cursor, encode_cursor
from openedr.api.routes_devices import _online_expr
from openedr.api.security import Principal, current_principal
from openedr.db import get_db
from openedr.http import ApiError
from openedr.models import Device, DeviceState, RecoveryKey
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api", tags=["disk-encryption"])

MAX_FLEET = 20_000
MAX_VOLUMES = 32  # o gateway já limita; aqui é só cinto de segurança na resposta
AGENT_STATES = ("protected", "pending", "unprotected", "not_supported")
STATES = (*AGENT_STATES, "not_reported", "attention")
# Gravidade para ordenar: o que pede ação primeiro.
_RANK = {"unprotected": 0, "pending": 1, "not_reported": 2, "protected": 3, "not_supported": 4}
# Um texto de erro presente: nem vazio, nem "false"/"0" (um atributo que o agente zera). Igual a device_health.
_NO_ERROR = ("", "false", "0")
# Capacidades em que a ausência do BitLocker é esperada (Windows Server sem o recurso, Windows Home), contrato do
# agente criptografia-disco.md §3.2: o ``error`` não é falha. Agentes até 3.3.0-dev.962 mandavam nele o HRESULT do
# WMI (ex.: ``0x8004100e``, namespace inexistente) e o host aparecia com problema.
UNSUPPORTED_CAPABILITIES = frozenset({"server_feature_missing", "edition_unsupported"})
# Motivos (``reason``/``blocked`` do volume) com que o agente Windows não arma o volume do sistema por causa da
# configuração de boot (contrato do agente criptografia-disco.md §3.3.1): ``boot_config_locate`` (a BCD acha o
# Windows por ``locate``; ``bcdboot C:\Windows`` resolve) e ``boot_config_unknown`` (BCD não confirmada). O host fica
# desprotegido até o operador agir, então pede atenção. ``bootDetail`` do volume diz o que a leitura achou.
BOOT_CONFIG_PREFIX = "boot_config_"

StateFilter = Literal["protected", "pending", "unprotected", "not_supported", "not_reported", "attention"]


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _flag(value: Any) -> bool | None:
    """``true``/``"true"``/``1`` -> True, ``false``/``"false"``/``0`` -> False, o resto -> None (hostControls.ts)."""
    text = _text(value).lower()
    if text in ("true", "1"):
        return True
    if text in ("false", "0"):
        return False
    return None


def _num(value: Any) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return value
    text = _text(value)
    try:
        return float(text) if "." in text else int(text)
    except ValueError:
        return None


def _error(value: Any) -> str | None:
    text = _text(value)
    return None if text in _NO_ERROR else text


def boot_block(volume: Any) -> str | None:
    """O ``boot_config_*`` (``reason`` ou ``blocked``) de um volume do sistema; ``None`` nos outros casos. Pura."""
    if not isinstance(volume, dict) or _text(volume.get("kind")).lower() != "os":
        return None
    for key in ("reason", "blocked"):
        text = _text(volume.get(key)).lower()
        if text.startswith(BOOT_CONFIG_PREFIX):
            return text
    return None


@dataclass(frozen=True)
class Posture:
    state: str  # protected | pending | unprotected | not_supported | not_reported
    attention: bool
    reasons: tuple[str, ...] = field(default_factory=tuple)


def posture(raw: Any, reported: bool = True) -> Posture:
    """Estado normalizado e atenção de um ``diskEncryption``. Pura.

    * ``not_reported``: sem status, sem o elemento ``diskEncryption`` (ou não objeto).
    * Senão, o ``state`` do agente (``protected|pending|unprotected|not_supported``).
    * ``state`` ausente ou desconhecido (um agente mais novo, um gateway com texto estranho): ``unprotected`` só se
      ``compliant`` for explicitamente falso (o agente diz que o host está fora da política, então não esconder);
      senão ``not_reported`` (não inventar uma proteção que ninguém afirmou).
    * ``attention`` (independe do estado; sem elemento não há razão): ``error`` (salvo ``capability`` de ausência
      esperada, ``UNSUPPORTED_CAPABILITIES``), ``policyError``,
      ``escrowVerify == "error"``, volume com ``protection == "on"`` e ``escrowed`` falso, ``stale`` verdadeiro ou
      ``tamper`` presente, ``rebootPending`` verdadeiro, volume do sistema com ``reason``/``blocked`` em
      ``boot_config_*`` (o motivo vai como está: ``boot_config_locate`` ou ``boot_config_unknown``). ``escrowed``
      ausente não conta (o Linux não o manda).
    """
    if not reported or not isinstance(raw, dict):
        return Posture("not_reported", False)
    state = _text(raw.get("state")).lower()
    if state not in AGENT_STATES:
        state = "unprotected" if _flag(raw.get("compliant")) is False else "not_reported"
    reasons: list[str] = []
    if _error(raw.get("error")) and _text(raw.get("capability")) not in UNSUPPORTED_CAPABILITIES:
        reasons.append("error")
    if _error(raw.get("policyError")):
        reasons.append("policy_error")
    if _text(raw.get("escrowVerify")).lower() == "error":
        reasons.append("escrow_error")
    volumes = raw.get("volumes")
    if isinstance(volumes, list) and any(
        isinstance(v, dict) and _text(v.get("protection")).lower() == "on" and _flag(v.get("escrowed")) is False
        for v in volumes
    ):
        reasons.append("escrow_missing")
    if isinstance(volumes, list):
        for b in (boot_block(v) for v in volumes):
            if b and b not in reasons:
                reasons.append(b)
    if _flag(raw.get("stale")) is True:
        reasons.append("stale")
    if _error(raw.get("tamper")):
        reasons.append("tamper")
    if _flag(raw.get("rebootPending")) is True:
        reasons.append("reboot_pending")
    return Posture(state, bool(reasons), tuple(reasons))


def device_type(is_server: Any, snapshot_is_server: Any) -> str:
    """``server`` | ``workstation``: a coluna do dispositivo, senão o ``isServer`` do status; sem nenhum, ``server``
    (o mesmo padrão de silence.py e das políticas)."""
    flag = is_server if isinstance(is_server, bool) else _flag(snapshot_is_server)
    return "workstation" if flag is False else "server"


def _volume(v: Any) -> dict[str, Any] | None:
    if not isinstance(v, dict):
        return None
    return {
        "mount": _text(v.get("mount")) or None,
        "kind": _text(v.get("kind")) or None,
        "protection": _text(v.get("protection")) or None,
        "conversion": _text(v.get("conversion")) or None,
        "percent": _num(v.get("percent")),
        "escrowed": _flag(v.get("escrowed")),
        # Por que o agente não age no volume (ex.: ``boot_config_unknown``) e, com ``boot_config_*``, o que a
        # leitura da BCD achou (``bootDetail``, agente 3.3.0-dev.982+).
        "reason": _text(v.get("reason")) or None,
        "blocked": _text(v.get("blocked")) or None,
        "boot_detail": _text(v.get("bootDetail")) or None,
    }


@dataclass
class Row:
    device_id: uuid.UUID
    hostname: str
    os: str
    os_name: str | None
    kind: str
    online: bool
    last_status_at: datetime | None
    raw: Any
    posture: Posture

    @property
    def sort_key(self) -> tuple[str, str, str, str]:
        return (
            "1" if not self.posture.attention else "0",
            str(_RANK[self.posture.state]),
            self.hostname.lower(),
            str(self.device_id),
        )

    def matches(self, state: str | None) -> bool:
        """O predicado do filtro ``state``; o resumo conta com este mesmo método."""
        if state is None:
            return True
        return self.posture.attention if state == "attention" else self.posture.state == state


def _load(db: Session, tenant_id: uuid.UUID, os_: str | None, q: str | None, kind: str | None) -> list[Row]:
    now = utc_now()
    query = (
        select(
            Device.id,
            Device.hostname,
            Device.os,
            Device.os_name,
            Device.is_server,
            Device.last_status_at,
            Device.status_snapshot["diskEncryption"].label("de"),
            Device.status_snapshot["isServer"].label("snap_server"),
            _online_expr(now).label("online"),
        )
        .where(
            Device.tenant_id == tenant_id,
            Device.visible(),
            Device.superseded_by.is_(None),
            Device.state == DeviceState.ACTIVE.value,
        )
        .limit(MAX_FLEET + 1)
    )
    if os_:
        query = query.where(Device.os == os_)
    if q:
        needle = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(Device.hostname.ilike(f"%{needle}%", escape="\\"))
    found = db.execute(query).all()
    if len(found) > MAX_FLEET:
        raise ApiError(413, "fleet_too_large", f"more than {MAX_FLEET} devices: narrow with os or q")
    rows = []
    for r in found:
        k = device_type(r.is_server, r.snap_server)
        if kind and k != kind:
            continue
        rows.append(
            Row(
                r.id,
                r.hostname,
                r.os,
                r.os_name,
                k,
                bool(r.online),
                r.last_status_at,
                r.de,
                posture(r.de, r.last_status_at is not None),
            )
        )
    return rows


def _summary(rows: list[Row]) -> dict[str, int]:
    out = {"total": len(rows)}
    for state in STATES:
        out[state] = sum(1 for r in rows if r.matches(state))
    out["escrow_missing"] = sum(1 for r in rows if "escrow_missing" in r.posture.reasons)
    return out


def _item(r: Row, keys: int) -> dict[str, Any]:
    raw = r.raw if isinstance(r.raw, dict) else {}
    volumes = raw.get("volumes")
    return {
        "device_id": str(r.device_id),
        "hostname": r.hostname,
        "os": r.os,
        "os_name": r.os_name,
        "device_type": r.kind,
        "online": r.online,
        "last_status_at": iso(r.last_status_at),
        "state": r.posture.state,
        "attention": r.posture.attention,
        "reasons": list(r.posture.reasons),
        "mode": _text(raw.get("mode")) or None,
        "compliant": _flag(raw.get("compliant")),
        "tpm": _text(raw.get("tpm")) or None,
        "managed_by": _text(raw.get("managedBy")) or None,
        "escrow_verify": _text(raw.get("escrowVerify")) or None,
        "reboot_pending": _flag(raw.get("rebootPending")),
        "error": None if _text(raw.get("capability")) in UNSUPPORTED_CAPABILITIES else _error(raw.get("error")),
        "policy_error": _error(raw.get("policyError")),
        "volumes": [
            v
            for v in (_volume(x) for x in (volumes[:MAX_VOLUMES] if isinstance(volumes, list) else []))
            if v is not None
        ],
        "recovery_keys": keys,
    }


def _key_counts(db: Session, tenant_id: uuid.UUID, device_ids: list[uuid.UUID]) -> dict[uuid.UUID, int]:
    """Senhas de recuperação ativas por dispositivo (só a contagem; o segredo nunca é lido)."""
    if not device_ids:
        return {}
    rows = db.execute(
        select(RecoveryKey.device_id, func.count())
        .where(RecoveryKey.tenant_id == tenant_id, RecoveryKey.device_id.in_(device_ids), RecoveryKey.state == "active")
        .group_by(RecoveryKey.device_id)
    )
    return {d: n for d, n in rows}


@router.get("/disk-encryption/devices")
def fleet(
    state: Annotated[StateFilter | None, Query()] = None,
    device_type: Annotated[Literal["server", "workstation"] | None, Query()] = None,
    os: Annotated[Literal["linux", "windows"] | None, Query()] = None,
    q: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    cursor: str | None = None,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    after = decode_cursor(cursor, 4)
    rows = _load(db, principal.tenant_id, os, (q or "").strip() or None, device_type)
    summary = _summary(rows)  # sem ``state``: o resumo é a frota dentro de device_type/os/q
    listed = sorted((r for r in rows if r.matches(state)), key=lambda r: r.sort_key)
    if after is not None:
        listed = [r for r in listed if r.sort_key > tuple(after)]
    page = listed[:limit]
    keys = _key_counts(db, principal.tenant_id, [r.device_id for r in page])
    last = page[-1] if len(listed) > limit else None
    return {
        "summary": summary,
        "items": [_item(r, keys.get(r.device_id, 0)) for r in page],
        "next_cursor": encode_cursor(*last.sort_key) if last else None,
    }
