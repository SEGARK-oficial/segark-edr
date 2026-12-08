"""Guarda das senhas de recuperação do BitLocker (contrato do agente §26, docs/features/politicas-de-controle.md §5).

O agente Windows só cifra um volume depois de a plataforma confirmar que guardou a senha de recuperação dele:

* ``POST /devices/{id}/recovery-keys`` (gateway, openedr/gateway/recovery_keys.py): upsert idempotente por
  (dispositivo, volume, protetor); o 2xx sai só depois do commit, com o eco do ``protector_id``.
* ``GET /devices/{id}/recovery-keys/ids``: todos os protetores guardados do dispositivo (ativos, revelados e
  substituídos); o agente reenvia o que não aparecer.

Cifra de envelope por tenant: a chave da instalação (KEK, ``OPENEDR_RECOVERY_KEK``, 32 bytes em base64) cifra a
chave de dados de cada tenant (DEK, 32 bytes aleatórios, tabela ``tenant_data_key``); a DEK cifra cada senha
(AES-256-GCM, nonce de 12 bytes, AAD = tenant, dispositivo, volume e protetor: uma linha copiada para outro
dispositivo ou protetor não abre). O segredo nunca vai a log, trilha de auditoria, fila nem resposta, exceto a da
revelação (openedr/api/routes_recovery_keys.py).

Sem a KEK, a guarda e a revelação respondem 503 ``recovery_keys_unavailable``; a lista e a verificação dos ids, que
não abrem segredo, continuam.
"""

import base64
import binascii
import hashlib
import re
import secrets
import uuid
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr.http import ApiError
from openedr.models import Device, RecoveryKey, TenantDataKey
from openedr.settings import get_settings
from openedr.timeutil import utc_now

KIND = "bitlocker_numerical_password"
MAX_IDS = 1024  # contrato §26.2: até 1024 ids
_DEK_AAD = b"openedr-recovery-dek|"
# Formato da senha numérica (agente 26_disk_encryption/secret.rs ``valid_format``): 8 blocos de 6 dígitos, cada um
# múltiplo de 11 e menor que 720896.
_SECRET = re.compile(r"^[0-9]{6}(?:-[0-9]{6}){7}$")
# Chave do volume (agente model.rs ``volume_key``): o GUID minúsculo ou o nome filtrado, até 64.
_VOLUME = re.compile(r"^[A-Za-z0-9{}_-]{1,64}$")
_GUID = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")
_MOUNT = re.compile(r"^(?:[A-Za-z]:)?$")
_KEY_ID = re.compile(r"^[0-9A-Fa-f]{8}$")


class Unavailable(ApiError):
    def __init__(self) -> None:
        super().__init__(
            503,
            "recovery_keys_unavailable",
            "recovery key escrow is not configured (OPENEDR_RECOVERY_KEK)",
            headers={"Retry-After": "300"},
        )


def kek() -> bytes | None:
    """A KEK da instalação, ou None sem ela (ou inválida: base64 de exatamente 32 bytes, não constante)."""
    value = get_settings().recovery_kek
    if value is None:
        return None
    try:
        raw = base64.b64decode(value.get_secret_value().strip(), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 32 or len(set(raw)) < 8:
        return None
    return raw


def require_kek() -> bytes:
    key = kek()
    if key is None:
        raise Unavailable()
    return key


def kek_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:16]


def valid_secret(secret: str) -> bool:
    if not _SECRET.match(secret):
        return False
    return all(int(b) % 11 == 0 and int(b) < 720_896 for b in secret.split("-"))


def normal_protector(protector_id: str) -> str:
    return protector_id.strip().lower()


def key_id_of(protector_id: str) -> str:
    """A "ID da chave" da tela de recuperação do Windows: os 8 primeiros hexadecimais do protetor."""
    return protector_id.strip("{}").replace("-", "")[:8].upper()


def valid_key_id(value: str) -> bool:
    return bool(_KEY_ID.match(value))


def _aad(tenant_id: uuid.UUID, device_id: uuid.UUID, volume_id: str, protector_id: str) -> bytes:
    return f"{tenant_id}|{device_id}|{volume_id}|{protector_id}".encode()


def tenant_dek(db: Session, tenant_id: uuid.UUID, key: bytes) -> tuple[uuid.UUID, bytes]:
    """A DEK do tenant (criada na primeira guarda; corrida entre workers resolvida pela unicidade do tenant)."""
    row = db.execute(select(TenantDataKey).where(TenantDataKey.tenant_id == tenant_id)).scalar_one_or_none()
    if row is None:
        dek = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        wrapped = nonce + AESGCM(key).encrypt(nonce, dek, _DEK_AAD + tenant_id.bytes)
        db.execute(
            pg_insert(TenantDataKey)
            .values(id=uuid.uuid4(), tenant_id=tenant_id, wrapped_key=wrapped, kek_id=kek_id(key), created_at=utc_now())
            .on_conflict_do_nothing(constraint="uq_tenant_data_key_tenant")
        )
        row = db.execute(select(TenantDataKey).where(TenantDataKey.tenant_id == tenant_id)).scalar_one()
    if row.kek_id != kek_id(key):
        # A KEK mudou sem a rotação das DEKs: nada se abre (nem se grava com outra chave).
        raise ApiError(503, "recovery_keys_unavailable", "the recovery key KEK does not match the stored data keys")
    try:
        dek = AESGCM(key).decrypt(row.wrapped_key[:12], row.wrapped_key[12:], _DEK_AAD + tenant_id.bytes)
    except InvalidTag as exc:
        raise ApiError(503, "recovery_keys_unavailable", "the tenant data key cannot be unwrapped") from exc
    return row.id, dek


def parse_escrow(body: Any) -> dict[str, Any]:
    """O corpo do agente (§26.1), conferido sem nunca citar valores na mensagem de erro (a senha está nele)."""
    if not isinstance(body, dict):
        raise ApiError(400, "invalid_body", "body must be a JSON object")

    def text(name: str) -> str:
        value = body.get(name)
        if not isinstance(value, str):
            raise ApiError(400, "invalid_body", f"{name} must be a string")
        return value

    volume_id, mount, protector_id, kind, secret = (
        text("volume_id"),
        text("mount_point"),
        text("protector_id"),
        text("kind"),
        text("secret"),
    )
    created = body.get("created_at")
    if not _VOLUME.match(volume_id):
        raise ApiError(400, "invalid_body", "volume_id")
    if not _MOUNT.match(mount):
        raise ApiError(400, "invalid_body", "mount_point")
    if not _GUID.match(protector_id):
        raise ApiError(400, "invalid_body", "protector_id")
    if kind != KIND:
        raise ApiError(400, "invalid_body", "kind")
    if not valid_secret(secret):
        raise ApiError(400, "invalid_body", "secret")
    if isinstance(created, bool) or not isinstance(created, int) or not 0 <= created < 2**40:
        raise ApiError(400, "invalid_body", "created_at")
    return {
        "volume_id": volume_id,
        "mount": mount.upper(),
        "protector_id": protector_id,
        "secret": secret,
        "created_at": datetime.fromtimestamp(created, UTC) if created else None,
    }


def escrow(db: Session, device: Device, body: dict[str, Any], key: bytes) -> tuple[RecoveryKey, bool]:
    """Grava (ou regrava) a senha de um protetor. Devolve a linha e se ela é nova. O estado não regride: um protetor
    revelado continua ``revealed``; um substituído que volta a ser reenviado continua no dispositivo, ``active``."""
    protector = normal_protector(body["protector_id"])
    volume_id = body["volume_id"]
    dek_id, dek = tenant_dek(db, device.tenant_id, key)
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(dek).encrypt(
        nonce, body["secret"].encode(), _aad(device.tenant_id, device.id, volume_id, protector)
    )
    now = utc_now()
    row = db.execute(
        select(RecoveryKey)
        .where(
            RecoveryKey.device_id == device.id,
            RecoveryKey.volume_id == volume_id,
            RecoveryKey.protector_id == protector,
        )
        .with_for_update()
    ).scalar_one_or_none()
    created = row is None
    if row is None:
        row = RecoveryKey(
            tenant_id=device.tenant_id,
            device_id=device.id,
            volume_id=volume_id,
            protector_id=protector,
            key_id=key_id_of(protector),
            kind=KIND,
            escrowed_at=now,
        )
        db.add(row)
    elif row.state == "superseded":
        row.state, row.superseded_at = ("revealed" if row.revealed_at else "active"), None
    row.mount = body["mount"]
    row.created_at = body["created_at"] or row.created_at
    row.dek_id, row.nonce, row.ciphertext, row.updated_at = dek_id, nonce, sealed, now
    db.flush()
    return row, created


def escrowed_ids(db: Session, device: Device) -> list[str]:
    """Todos os protetores guardados deste dispositivo (§26.2), os mais recentes primeiro, até ``MAX_IDS``."""
    return list(
        db.execute(
            select(RecoveryKey.protector_id)
            .where(RecoveryKey.device_id == device.id)
            .order_by(RecoveryKey.escrowed_at.desc(), RecoveryKey.protector_id)
            .limit(MAX_IDS)
        ).scalars()
    )


def open_secret(db: Session, row: RecoveryKey, key: bytes) -> str:
    _, dek = tenant_dek(db, row.tenant_id, key)
    try:
        plain = AESGCM(dek).decrypt(
            row.nonce, row.ciphertext, _aad(row.tenant_id, row.device_id, row.volume_id, row.protector_id)
        )
    except InvalidTag as exc:
        raise ApiError(500, "recovery_key_corrupt", "the stored recovery key cannot be opened") from exc
    return plain.decode()


def supersede_from_status(db: Session, device: Device, snapshot: dict[str, Any]) -> int:
    """Marca ``superseded`` os protetores guardados que sumiram do ``recoveryKeyIds`` de um volume do
    ``<diskEncryption>`` (§26.3 item 4); o que reaparece volta a valer. Só os volumes que o status traz, e só com o
    atributo presente (o parser descarta inteira uma lista longa demais: nunca uma lista cortada)."""
    section = snapshot.get("diskEncryption")
    volumes = section.get("volumes") if isinstance(section, dict) else None
    if not isinstance(volumes, list):
        return 0
    reported: dict[str, set[str]] = {}
    for v in volumes:
        if isinstance(v, dict) and isinstance(v.get("id"), str) and isinstance(v.get("recoveryKeyIds"), str):
            ids = {normal_protector(i) for i in v["recoveryKeyIds"].split(",") if i.strip()}
            reported[v["id"]] = ids
    if not reported:
        return 0
    rows = db.execute(
        select(RecoveryKey).where(RecoveryKey.device_id == device.id, RecoveryKey.volume_id.in_(list(reported)))
    ).scalars()
    now, changed = utc_now(), 0
    for row in rows:
        present = row.protector_id in reported[row.volume_id]
        if not present and row.state != "superseded":
            row.state, row.superseded_at, row.updated_at = "superseded", now, now
            changed += 1
        elif present and row.state == "superseded":
            row.state, row.superseded_at, row.updated_at = ("revealed" if row.revealed_at else "active"), None, now
            changed += 1
    return changed
