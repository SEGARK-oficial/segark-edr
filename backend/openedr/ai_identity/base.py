"""A interface comum dos conectores (contrato ``docs/features/identidade-agentes-ia.md`` §4.1 e §7).

Um conector declara o que enxerga e como (``ConnectorSpec``) e, a cada sincronização, devolve um ``Batch``
normalizado: objetos, concessões, responsáveis e uso, o estado de cada recurso lido e os cursores novos. O conector
não toca o banco; ``sync.py`` aplica o lote de forma idempotente.

``ResponseRequest`` e ``ResponseReceipt`` fixam a interface da ação de resposta da fase 3C (suspender a identidade
dedicada, revogar uma concessão específica). O executor está em ``ai_identity/response.py`` e só age com
``OPENEDR_AI_IDENTITY_RESPONSE_ENABLED`` ligada e conector simulado (contrato ``resposta-coordenada-ia.md`` §6).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Protocol

from openedr.ai_identity.http import ProviderClient

RESOURCE_STATUSES = ("complete", "partial", "forbidden", "throttled", "error", "skipped")


@dataclass(frozen=True)
class Resource:
    name: str
    label: str
    core: bool


@dataclass(frozen=True)
class Permission:
    resource: str
    permission: str
    optional: bool = False
    note: str = ""


@dataclass(frozen=True)
class ResponsePermission:
    action: str
    permission: str


@dataclass(frozen=True)
class ConfigField:
    key: str
    label: str
    type: str  # text | list | date | number | bool
    required: bool = False
    help: str = ""


@dataclass(frozen=True)
class ConnectorSpec:
    kind: str
    title: str
    native_scope: str
    owners: str
    execution_identity: str
    linked_connectors: str
    usage_events: str
    usage_semantics: str  # summary | events
    pagination: str
    cursor: str
    rate_limits: str
    exclusions: tuple[str, ...]
    read_permissions: tuple[Permission, ...]
    response_permissions: tuple[ResponsePermission, ...]
    failures: str
    max_lag_default_min: int
    config_fields: tuple[ConfigField, ...]
    resources: tuple[Resource, ...]

    def view(self) -> dict[str, Any]:
        out = asdict(self)
        out["exclusions"] = list(self.exclusions)
        return out

    def core(self) -> tuple[str, ...]:
        return tuple(r.name for r in self.resources if r.core)

    def label(self, name: str) -> str:
        return next((r.label for r in self.resources if r.name == name), name)


@dataclass
class ResourceResult:
    status: str
    count: int = 0
    message: str = ""
    cursor: str | None = None  # novo cursor (só gravado quando ``status == complete``)
    reset_cursor: bool = False  # o provedor recusou o cursor: zerar
    full: bool = False  # listagem completa (ausentes podem ser removidos)


@dataclass
class Batch:
    """O que uma sincronização leu. Chaves são ids externos; nenhum valor de segredo entra aqui."""

    principals: dict[str, dict[str, Any]] = field(default_factory=dict)
    removed_principals: set[str] = field(default_factory=set)
    principals_full_types: set[str] = field(default_factory=set)  # tipos listados por inteiro nesta leitura
    agents: dict[str, dict[str, Any]] = field(default_factory=dict)
    removed_agents: set[str] = field(default_factory=set)
    agents_full: bool = False
    grants: dict[str, list[dict[str, Any]]] = field(default_factory=dict)  # por sujeito, só os lidos por inteiro
    owners: dict[str, list[dict[str, Any]]] = field(default_factory=dict)  # por sujeito, só os lidos por inteiro
    usage: dict[str, dict[str, Any]] = field(default_factory=dict)  # por sujeito: {last_at, kind}
    usage_full: bool = False  # a fonte de uso foi lida por inteiro: sujeito ausente = sem uso registrado
    resources: dict[str, ResourceResult] = field(default_factory=dict)


class Connector(Protocol):
    spec: ConnectorSpec

    def scopes(self, config: dict[str, Any]) -> dict[str, str]:
        """A audiência (``scope`` do token) de cada host lido."""
        ...

    def read(self, client: ProviderClient, config: dict[str, Any], cursor: dict[str, Any], now: datetime) -> Batch: ...


# ----------------------------------------------------------------------------- resposta (fase 3C, atrás da opção)

RESPONSE_ACTIONS = ("disable_identity", "revoke_delegated_grant", "remove_app_role_assignment")
# A liberação (nova ordem autorizada): só a suspensão tem inversa. Concessão revogada não volta pela plataforma.
RELEASE_ACTIONS = ("enable_identity",)
RECEIPT_STATES = ("pending", "accepted", "confirmed", "failed", "expired", "unsupported")


@dataclass(frozen=True)
class ResponseRequest:
    """O pedido da camada "Identidade e SaaS" do kill switch (plano §12.1; contrato §7.1)."""

    order_id: str
    tenant_id: str
    connector_id: str
    action: str  # RESPONSE_ACTIONS
    principal_external_id: str
    grant_external_id: str | None
    resource_id: str | None
    expected: dict[str, Any]  # o que o executor confere ao reler o alvo antes de agir (``target_changed`` se mudou)
    shared_impact: tuple[str, ...]  # os outros agentes que usam a mesma identidade
    reason: str
    requested_by: str
    approved_by: str
    expires_at: datetime


@dataclass(frozen=True)
class ResponseReceipt:
    """O recibo por ação (contrato §7.2). ``confirmed`` só depois de reler o provedor; ``residual_validity`` em ISO
    8601 (``PT90M`` sem CAE, ``PT24H`` com CAE sem evento de revogação)."""

    order_id: str
    state: str  # RECEIPT_STATES
    provider_request_id: str | None
    confirmed_by: str | None
    residual_validity: str
    still_possible: tuple[str, ...]
    at: datetime
    latency_ms: int | None


class ResponseNotEnabled(RuntimeError):
    pass


def execute_response(_request: ResponseRequest) -> ResponseReceipt:
    """A porta antiga da 3B: continua recusando. O executor da 3C (``ai_identity.response.execute``) precisa do
    banco, do conector e da opção ``OPENEDR_AI_IDENTITY_RESPONSE_ENABLED``; nada passa por aqui."""
    raise ResponseNotEnabled("identity response actions run through openedr.ai_identity.response (phase 3C)")
