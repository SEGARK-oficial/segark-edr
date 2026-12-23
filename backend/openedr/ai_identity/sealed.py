"""A credencial de um conector, cifrada por tenant (contrato ``docs/features/identidade-agentes-ia.md`` §4.3).

O padrão é o envelope que a guarda das senhas de recuperação já usa (``openedr/recovery_keys.py``): a chave da
instalação (``OPENEDR_RECOVERY_KEK``) cifra a DEK de cada tenant (``tenant_data_key``) e a DEK cifra o segredo com
AES-256-GCM. A AAD amarra o segredo ao tenant, ao conector e à finalidade: a linha copiada para outro conector, para
outro tenant ou de ``read`` para ``response`` não abre.

* ``read``: a única finalidade aceita na fase 3B (somente leitura).
* ``response``: a da fase 3C (suspender a identidade dedicada, revogar uma concessão), com credencial e permissões
  próprias, nunca a de leitura. :func:`store` a recusa enquanto ``OPENEDR_AI_IDENTITY_RESPONSE_ENABLED`` estiver
  desligada (``409 response_not_enabled``).

O segredo nunca vai a log, auditoria, exceção ou resposta da API: ``hint`` guarda só os 4 últimos caracteres.
"""

import secrets
import uuid
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import recovery_keys
from openedr.http import ApiError
from openedr.models import AiConnector, AiConnectorCredential
from openedr.timeutil import iso, utc_now

PURPOSES = ("read", "response")


def response_enabled() -> bool:
    """A camada de identidade da resposta coordenada (fase 3C) está ligada nesta instalação."""
    from openedr.settings import get_settings

    return bool(get_settings().ai_identity_response_enabled)


MAX_SECRET = 4096
_AAD = "openedr-ai-connector|"


class CredentialUnavailable(ApiError):
    def __init__(self, message: str = "connector secret storage is not configured (OPENEDR_RECOVERY_KEK)") -> None:
        super().__init__(503, "connector_secret_unavailable", message, headers={"Retry-After": "300"})


def _aad(tenant_id: uuid.UUID, connector_id: uuid.UUID, purpose: str) -> bytes:
    return f"{_AAD}{tenant_id}|{connector_id}|{purpose}".encode()


def _dek(db: Session, tenant_id: uuid.UUID) -> tuple[uuid.UUID, bytes]:
    key = recovery_keys.kek()
    if key is None:
        raise CredentialUnavailable()
    try:
        return recovery_keys.tenant_dek(db, tenant_id, key)
    except ApiError as exc:  # a KEK que não abre a DEK do tenant: o mesmo 503, com o nosso código
        raise CredentialUnavailable("the tenant data key cannot be opened with the configured KEK") from exc


def store(
    db: Session,
    connector: AiConnector,
    purpose: str,
    secret: str,
    *,
    user_id: uuid.UUID | None,
    expires_at: datetime | None = None,
) -> AiConnectorCredential:
    """Guarda (ou troca) o segredo da finalidade. O texto do erro nunca cita o valor."""
    if purpose not in PURPOSES:
        raise ApiError(400, "invalid_purpose", "purpose must be 'read'")
    if purpose == "response" and not response_enabled():
        raise ApiError(409, "response_not_enabled", "response credentials are accepted only with the response enabled")
    if not secret or len(secret) > MAX_SECRET or secret != secret.strip():
        raise ApiError(400, "invalid_secret", "the secret is empty, too long or has surrounding whitespace")
    dek_id, dek = _dek(db, connector.tenant_id)
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(dek).encrypt(nonce, secret.encode(), _aad(connector.tenant_id, connector.id, purpose))
    row = db.execute(
        select(AiConnectorCredential)
        .where(AiConnectorCredential.connector_id == connector.id, AiConnectorCredential.purpose == purpose)
        .with_for_update()
    ).scalar_one_or_none()
    if row is None:
        row = AiConnectorCredential(tenant_id=connector.tenant_id, connector_id=connector.id, purpose=purpose)
        db.add(row)
    row.dek_id, row.nonce, row.ciphertext = dek_id, nonce, sealed
    row.hint = secret[-4:] if len(secret) >= 12 else ""
    row.expires_at, row.set_by, row.set_at = expires_at, user_id, utc_now()
    db.flush()
    return row


def load(db: Session, connector: AiConnector, purpose: str = "read") -> str | None:
    """O segredo em claro, só para o cliente HTTP do conector (nunca para a API). None: não há credencial."""
    row = db.execute(
        select(AiConnectorCredential).where(
            AiConnectorCredential.connector_id == connector.id, AiConnectorCredential.purpose == purpose
        )
    ).scalar_one_or_none()
    if row is None:
        return None
    dek_id, dek = _dek(db, connector.tenant_id)
    if row.dek_id != dek_id:
        raise CredentialUnavailable("the credential was sealed with another tenant data key")
    try:
        plain = AESGCM(dek).decrypt(row.nonce, row.ciphertext, _aad(connector.tenant_id, connector.id, purpose))
    except InvalidTag as exc:
        raise CredentialUnavailable("the stored credential cannot be opened (moved or tampered)") from exc
    return plain.decode()


def describe(db: Session, connector: AiConnector) -> dict[str, dict[str, object] | None]:
    """O que a console mostra de cada finalidade: se existe, quando foi trocada e a dica. Nunca o segredo."""
    rows = {
        r.purpose: r
        for r in db.execute(
            select(AiConnectorCredential).where(AiConnectorCredential.connector_id == connector.id)
        ).scalars()
    }
    out: dict[str, dict[str, object] | None] = {}
    for purpose in PURPOSES:
        r = rows.get(purpose)
        out[purpose] = (
            None
            if r is None
            else {
                "set_at": iso(r.set_at),
                "hint": r.hint,
                "expires_at": iso(r.expires_at),
            }
        )
    return out
