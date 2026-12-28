"""Effective policy per device and the pending manifest the signer turns into a signed document.

Resolution, per policy type ("first match wins"): only the policies for the device's type count
(``server`` or ``workstation``, ``groups.device_type_of``: separate server and workstation policies); they are
ordered by ``priority`` (1 = top); the first one that is enabled, published, not archived and has a
target matching the device (``all`` devices of that type, its ``device`` id, a ``group`` it belongs to — static
by ``device.group_name``, dynamic by the group's rule —, a ``tag`` ``key`` or ``key:value``) wins; otherwise
the base policy of the type and device type applies. Policy types map to the agent's chunk
kinds (``types.TYPE_CHUNKS``); ``feature_flags`` is the union of the threat protection and data
collection flags (disjoint keys). Only kinds the device announces in ``<policy chunkKinds>`` are sent.

``av_blocklist`` is not a policy type: it is compiled per device from the tenant's active block entries
(``hash_list_entry``) minus the hashes that device's effective exclusions policy allows
(``allowlists.sha256_allow``), so a manifest never allows and blocks the same hash (agentd refuses
such a policy, contract §7.4). It is capped at 10 000 entries and 1 MiB, keeping the newest.

``allowlists`` also carries the tenant's "Restaurar e permitir" hashes (docs/features/quarentena.md): the active,
unexpired allow entries of ``hash_list_entry`` marked ``policy_allow`` whose scope (``tenant``, a ``group`` the device
is in, the ``device`` itself) covers the device are appended to the effective exclusions policy's ``sha256_allow``
(``with_hash_allows``) before the chunks are built, so ``av_blocklist`` leaves them out too. Whatever exclusions
policy wins on the device (first match), the hash reaches it; the stored policy never changes. Expiry: the entry
leaves the list (``reputation.expire_due``, the API's maintenance loop) and the tenant is recompiled.

``av_suppress`` (K3 §7, the AV kill-switch) is not a policy type either: it is the union of the platform-wide
(``tenant_id`` NULL: a platform administrator or the content auto-rollback) and the tenant's live
``av_suppression`` rows, sent only to agents that announce it, always (empty when nothing is suppressed, so the
last removal also reaches them).

``tls_pins`` is not a policy type either: it carries the site's SPKI pins (``OPENEDR_SPKI_PINS``, the
current and the reserve, agent contract §17.1) to every device that announces the kind, so a certificate
rotation reaches the fleet without reinstalling. Changing the pins (or ``OPENEDR_TLS_PINS_NOT_BEFORE``)
changes every desired manifest; the next compile of each device (status report, policy publication)
queues it.

``updating`` (contract §11) is the policy's product schedule (schema 1) for every agent; to an agent that
announces ``<update updatingSchema="2">`` (contract §16) it goes as schema 2 with the device's release ring
and, while its ring is pinned with a downgrade authorisation, ``allow_downgrade_to``/``allow_downgrade_until``
(contract §8.8, openedr/release_rings.py). An older agent never receives those keys (it would refuse the
chunk: strict schema).

``self_protection`` (contract §15.1) goes to every agent that announces it with its §15.1 keys only; an agent that
announces ``<selfHeal policySchema="2">`` (agent K5, docs/contratos/autorreparo-autoprotecao.md §3) gets the whole
section, with ``integrity_self_heal``, ``integrity_self_heal_max_per_24h`` and ``mode``. An older agent never
receives those keys (strict schema: it would refuse the chunk and its uninstall would then demand a token).
``preload_guard`` (agent contract §25.5, the kernel guard of /etc/ld.so.preload) goes only to agents that announce
``policySchema="3"``; a schema-2 agent gets the K5 section without it.

``ransomguard`` (agent contract ``docs/contratos/ransomguard.md`` §1) comes from the threat protection policy (block
with rollback in the secure defaults, migration 0042) and reaches only agents that announce it, like every kind
added after the first agents shipped. The signer must know the kind (its vendored ``sensor_wire``) before such an
agent exists. Block is gated per device (contract §1.1): a Linux agent that does not announce
``<policy ransomguardSafe="2">`` (the engine that never contains or rolls back package managers and never touches
system paths) gets the policy's chunk with ``mode=block`` turned into ``mode=audit`` and ``rollback=false``
(``gate_ransomguard``): it only alerts until it is updated. The downgrade happens when the device's manifest is
built (``compile_device``), never in the stored policy: chunks are content-addressed and shared, so the gated
chunk is just another CAS entry, and the device moves to block in the same status report that first announces
the safe engine (the gateway recompiles when the gate changes, like when the announced kinds change).

``behavior`` (agent contract ``docs/contratos/comportamental.md`` §1) comes from the threat protection policy too
(``off`` by default; ``shadow`` and the per-rule kill-switch ``disabled_rules`` set per policy) and reaches only agents
that announce it. Its observations never become alerts (``alerts.BEHAVIOR_OBSERVATION``). Its version is rebaixada
per device to what the agent announces in ``<policy behaviorPolicyVersions>`` (``_behavior_downgraded_ref``): the v3
response (``rules.<id>.response`` and the ``response`` latch) only to an agent that announces ``3``, the v2
per-rule modes only to one that announces ``2``; the gateway recompiles when the announcement changes.

``antimalware``: os membros Windows da varredura agendada ``scan_memory``/``scan_boot`` (PR #137 do agente) nunca vão
no chunk compartilhado (o agente Linux e os Windows anteriores recusam campos desconhecidos). Um agente Windows que
anuncia ``scanMemory``/``scanBoot`` em ``<capabilities schema="1">`` recebe um chunk próprio com os membros que a
política liga (``antimalware_ref``, só ``true``: falso é a forma antiga); o gateway recompila quando o anúncio muda.
O modo do ML (agent PR #112) segue a mesma via: ``ml.elf`` só a um Linux e ``ml.pe`` só a um Windows que anunciam o
tipo em ``<policy antimalwareMl>`` (``ml_kinds_announced``); o chunk compartilhado nunca leva ``ml``.

Políticas de controle (docs/features/politicas-de-controle.md; contratos do agente controle-dispositivos.md,
firewall-politica.md e criptografia-disco.md): ``device_control``, ``firewall_rules`` e ``disk_encryption``, os três
últimos tipos da ordem de assinatura do agente (depois de ``behavior``), Windows e Linux, só a quem os anuncia. A
política guarda a v2 de ``device_control`` e de ``disk_encryption``; um agente que não anuncia ``2`` em
``<capabilities deviceControlPolicyVersions>`` / ``<policy diskEncryptionPolicyVersions>`` recebe a v1
(``device_control.for_v1`` / ``disk_encryption.for_v1``; um campo da v2 recusaria o chunk inteiro). Tirar exceções da
v2 pode deixar a política mais restritiva nesses agentes: ``effective_breakdown`` e a API de impacto contam os
dispositivos que recebem a versão reduzida (``control_reduced``). O gateway recompila quando o anúncio muda.

Bloqueio de rede por IOC (contrato do agente ``docs/contratos/bloqueio-rede.md`` §1): ``network_block``, o último
tipo da ordem de assinatura (depois de ``disk_encryption``), da política do tipo ``network_block`` (desligada nos
valores recomendados), Windows e Linux, só a quem o anuncia em ``chunkKinds``: um agente antigo recusaria o manifesto
inteiro. Desligado, o chunk vai mesmo assim (``mode=off``) a quem anuncia: a ausência do chunk depois de uma política
ligada é tratada pelo vigia do agente como regressão e mantém o aplicado.

Controle de aplicativos e governança ativa de IA (contratos do agente ``controle-aplicativos.md`` §4 e
``governanca-ativa.md`` §2 e §13): ``app_control``, o último tipo da ordem de assinatura (depois de ``network_block``),
da revisão vigente da política do cliente (``ai_governance_policy``, a mais recente; ``openedr/ai_governance.py``), só a
quem o anuncia em ``chunkKinds``. A v2 (com ``governance``) só vai a quem anuncia ``2`` em
``<policy appControlPolicyVersions>``; quem anuncia só ``1`` recebe a projeção v1 (o documento sem ``governance``) e a
console mostra a governança como não aplicável naquele host (``ai_governance_policy.delivery_for``). Sem política salva,
nada vai (o agente fica sem o chunk: governança desligada). O gateway recompila quando o anúncio muda, e salvar uma
revisão recompila o cliente.

Consultas agendadas com porta (``pack.GATED_TABLES``): o ``telemetry_pack`` de um Linux deixa de fora as consultas (do
pacote padrão ou próprias) que leem uma tabela que o agente não anuncia ter (``pack.pack_gates``); um agente anterior
recebe os mesmos bytes de antes.

``telemetry_pack`` is built per OS (``pack.build_telemetry_pack``): a Windows device that announces it gets the
Windows pack (the Windows agent's default pack plus the policy's Windows custom queries), never the Linux one,
and a Linux device never gets a Windows entry (the Linux agent schedules every entry whatever its platform and
would refuse the whole policy). In ``agent_default`` mode neither OS receives one.
The pack's ``format`` follows the agent (``pack.pack_format_for``): ``openedr-pack/1`` to an agent that announces
``<policy packFormat="openedr-pack/1">``, the name before the rename to every other agent (it is the only one an
older agent reads, and its chunk bytes stay the same).

The compiler never signs. It writes the chunk bytes to the content-addressed store and a
``device_policy`` row in ``pending`` state, then ``NOTIFY openedr_sign``.
"""

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr import (
    ai_conversation_policy,
    ai_governance_policy,
    app_control_native,
    release_rings,
    vendor_revocations,
)
from openedr.models import (
    AiGovernancePolicy,
    AvSuppression,
    Device,
    DevicePolicy,
    HashListEntry,
    IntelFeedEntry,
    IntelFeedState,
    Policy,
    PolicyAssignment,
    PolicyChunk,
    PolicyVersion,
)
from openedr.policy import behavior, device_control, disk_encryption, pack
from openedr.policy.groups import device_type_of, dynamic_rules, in_group
from openedr.policy.schemas import (
    ALLOWLIST_MAX,
    AV_CHUNK_MAX_BYTES,
    BLOCKED_BY_ADMINISTRATOR,
    MAX_BLOCKLIST_ENTRIES,
    MAX_SUPPRESS_HASHES,
    MAX_SUPPRESS_RULES,
    TLS_PINS_MAX,
    no_control,
    normalise,
    valid_spki_pin,
)
from openedr.policy.types import (
    EXEC_GATE_DEFAULT,
    INTEL_PREVENTION,
    PREVENTION_OPT_IN,
    SCHEDULED_WINDOWS_OPTIONS,
    TYPE_ORDER,
    chunks_for,
    self_protection_full,
)
from openedr.reputation import covers
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now

logger = logging.getLogger("openedr.policy")

# Chunk kinds the platform produces (never sensor_rules: rules.yaml ships signed in the agent package).
SUPPORTED_KINDS = (
    "telemetry_pack",
    "isolation_exceptions",
    "allowlists",
    "feature_flags",
    "data_collection",
    "antimalware",
    "av_reputation",  # W3.7, only to agents that announce it
    "av_blocklist",
    "av_suppress",  # K3 §7 (AV kill-switch), only to agents that announce it
    "updating",  # agent contract §11 (Onda 4), only to agents that announce it
    "tls_pins",  # agent contract §17.1 (Onda 4 round 2), only to agents that announce it
    "self_protection",  # agent contract §15.1 (Onda 4 round 2), only to agents that announce it
    "vendor_revocations",  # Windows only, explicit capability; append-only supplier denylist
    "windows_scan_exclusions",  # Windows only; on-demand/scheduled scan exclusions (sensor_wire grammar)
    "fim",  # Windows Server only; File Integrity Monitoring rules (sensor_wire::fim, agent crate 24)
    # Anti-ransomware engine (agent contract docs/contratos/ransomguard.md §1): the 16th kind, last in the agent's
    # signing order (after fim). Only to agents that announce it: an agent that does not know a kind refuses the
    # whole policy. Linux and Windows.
    "ransomguard",
    # Behavioural engine in shadow mode (agent contract docs/contratos/comportamental.md §1): the 17th kind, last in
    # the agent's signing order (after ransomguard). Only to agents that announce it (the Linux agentd does).
    "behavior",
    # Políticas de controle (docs/features/politicas-de-controle.md): os três últimos da ordem de assinatura do agente
    # (depois de behavior), Windows e Linux, só a quem os anuncia; o assinador vendorizado precisa conhecê-los antes.
    "device_control",
    "firewall_rules",
    "disk_encryption",
    # Bloqueio de rede por IOC (contrato do agente bloqueio-rede.md §1): o último da ordem de assinatura (depois de
    # disk_encryption), Windows e Linux, só a quem o anuncia: um tipo desconhecido invalida o manifesto INTEIRO num
    # agente antigo. O agente Windows só o anuncia quando o valida (WINDOWS_CHUNK_KINDS).
    "network_block",
    # Controle de aplicativos e governança ativa de IA (contratos do agente controle-aplicativos.md §4 e
    # governanca-ativa.md §2): o último da ordem de assinatura (depois de network_block), só a quem o anuncia; a v2 só a
    # quem anuncia appControlPolicyVersions com 2 (os demais recebem a projeção v1, §13).
    "app_control",
)
# Kinds no Linux agent may receive, whatever it announces.
WINDOWS_ONLY_KINDS = ("vendor_revocations", "windows_scan_exclusions", "fim")
# Kinds only a Windows SERVER receives (``is_server`` reported true): FIM is server-only, as in the reference
# (``identity_deviceType == "server"``); a workstation, or a device that never reported, never gets it.
WINDOWS_SERVER_ONLY_KINDS = ("fim",)


@dataclass
class LoadedPolicy:
    id: uuid.UUID
    name: str
    type: str
    is_base: bool
    priority: int
    enabled: bool
    published_version: int | None
    content: dict[str, Any] | None
    targets: list[tuple[str, str]] = field(default_factory=list)
    device_type: str = "server"
    # The tenant's dynamic group rules (name -> rule), shared by every policy of one load.
    groups: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class Resolved:
    type: str
    policy_id: uuid.UUID
    policy_name: str
    is_base: bool
    version: int
    content: dict[str, Any]
    matched: tuple[str, str] | None
    skipped: list[tuple[uuid.UUID, str, str]] = field(default_factory=list)


def canonical_bytes(content: dict[str, Any]) -> bytes:
    return json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


# Chunks agentd applies only after the eBPF sensor acknowledges them over its control channel; while it
# cannot, agentd defers the WHOLE manifest (agent 14_agent_daemon/policy.rs:519-521, 725-734).
SENSOR_KINDS = ("feature_flags",)


def sensor_configured(device: Device) -> bool:
    """agentd has an eBPF sensor configured: it then reports <sensorHealth> (crate 14 omits it when the
    integration is disabled), connected or not."""
    return bool((device.status_snapshot or {}).get("sensorHealth"))


def announced_kinds(device: Device) -> list[str]:
    """The chunk kinds this device can apply: those its agent announces, minus the sensor's when the host
    has no sensor configured — sending them would hold back every other setting forever. A configured
    sensor that is only down still gets them (the policy waits for it, as it should)."""
    raw = (device.status_snapshot or {}).get("policy", {}).get("chunkKinds", "")
    kinds = [k.strip() for k in str(raw).split(",") if k.strip()]
    kinds = [k for k in kinds if k in SUPPORTED_KINDS]
    if device.os != "windows":
        kinds = [k for k in kinds if k not in WINDOWS_ONLY_KINDS]
    if not (device.os == "windows" and device.is_server is True):
        kinds = [k for k in kinds if k not in WINDOWS_SERVER_ONLY_KINDS]
    if not sensor_configured(device):
        kinds = [k for k in kinds if k not in SENSOR_KINDS]
    return kinds


def load_policies(db: Session, tenant_id: uuid.UUID) -> dict[str, list[LoadedPolicy]]:
    """The tenant's non-archived policies per type (both device types), in evaluation order (bases last)."""
    rows = db.execute(
        select(Policy, PolicyVersion.content)
        .outerjoin(
            PolicyVersion, (PolicyVersion.policy_id == Policy.id) & (PolicyVersion.version == Policy.published_version)
        )
        .where(Policy.tenant_id == tenant_id, Policy.archived_at.is_(None))
        .order_by(Policy.is_base, Policy.priority, Policy.created_at, Policy.id)
    ).all()
    targets: dict[uuid.UUID, list[tuple[str, str]]] = {}
    for a in db.execute(select(PolicyAssignment).where(PolicyAssignment.tenant_id == tenant_id)).scalars():
        targets.setdefault(a.policy_id, []).append((a.scope, a.target))
    groups = dynamic_rules(db, tenant_id)
    out: dict[str, list[LoadedPolicy]] = {t: [] for t in TYPE_ORDER}
    for policy, content in rows:
        out.setdefault(policy.type, []).append(
            LoadedPolicy(
                id=policy.id,
                name=policy.name,
                type=policy.type,
                is_base=policy.is_base,
                priority=policy.priority,
                enabled=policy.enabled,
                published_version=policy.published_version,
                content=content,
                targets=sorted(targets.get(policy.id, [])),
                device_type=policy.device_type,
                groups=groups,
            )
        )
    return out


def target_matches(scope: str, target: str, device: Device, groups: dict[str, dict[str, Any]] | None = None) -> bool:
    """``groups``: the tenant's dynamic group rules (a group not in it is static: ``device.group_name``)."""
    if scope == "all":
        return True
    if scope == "device":
        return target == str(device.id)
    if scope == "group":
        return in_group(target, device, groups or {})
    if scope == "tag":
        tags = device.tags or {}
        key, sep, value = target.partition(":")
        if not sep:
            return key in tags
        return key in tags and str(tags[key]) == value
    return False


def resolve_loaded(loaded: dict[str, list[LoadedPolicy]], device: Device) -> dict[str, Resolved]:
    result: dict[str, Resolved] = {}
    device_type = device_type_of(device)
    for policy_type, policies in loaded.items():
        skipped: list[tuple[uuid.UUID, str, str]] = []
        for p in policies:
            if p.device_type != device_type:
                continue  # a server policy never applies to a workstation, nor the reverse
            if p.is_base:
                if p.published_version is not None and p.content is not None:
                    result[policy_type] = Resolved(
                        policy_type, p.id, p.name, True, p.published_version, p.content, None, skipped
                    )
                break
            match = next((t for t in p.targets if target_matches(t[0], t[1], device, p.groups)), None)
            if match is None:
                skipped.append((p.id, p.name, "no_match"))
            elif not p.enabled:
                skipped.append((p.id, p.name, "disabled"))
            elif p.published_version is None or p.content is None:
                skipped.append((p.id, p.name, "not_published"))
            else:
                result[policy_type] = Resolved(
                    policy_type, p.id, p.name, False, p.published_version, p.content, match, skipped
                )
                break
    return result


def resolve(db: Session, device: Device) -> dict[str, Resolved]:
    """Effective published policy per type for this device."""
    return resolve_loaded(load_policies(db, device.tenant_id), device)


@dataclass(frozen=True)
class BlockEntry:
    sha256: str
    name: str | None
    created_at: datetime
    # Proveniência, só na plataforma (o chunk leva hash e nome): ``tenant`` (entrada de bloqueio do administrador) ou
    # ``intel_feed`` (pacote global da SEGARK, aplicado com ``reputation.intel_prevention``).
    source: str = "tenant"


@dataclass(frozen=True)
class HashAllow:
    """An allow entry that travels in the signed ``allowlists.sha256_allow`` ("Restaurar e permitir")."""

    sha256: str
    scope: str  # tenant | group | device
    target: str | None
    created_at: datetime


@dataclass(frozen=True)
class Blocklist:
    """A tenant's effective block entries, newest first, and a digest of them (part of the chunk cache key).
    ``feed``: the ``malware`` entries of the SEGARK global feed (newest first), sent only to devices whose threat
    protection policy turns on ``intel_prevention``; ``allowed``: the tenant's active allow entries of the whole tenant,
    the tenant's exception to the feed (its own block entries never share a hash with them:
    ``uq_hash_list_entry_live``). ``allows``: the allow entries sent in ``allowlists`` (``policy_allow``), newest first,
    and ``groups`` the tenant's dynamic group rules when one of them names a group (``device_allows``)."""

    entries: tuple[BlockEntry, ...] = ()
    digest: str = hashlib.sha256(b"").hexdigest()
    feed: tuple[BlockEntry, ...] = ()
    allowed: frozenset[str] = frozenset()
    allows: tuple[HashAllow, ...] = ()
    groups: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class BlocklistStats:
    entries: int = 0
    excluded_by_allowlist: int = 0
    capped: int = 0
    # Do pacote global da SEGARK: enviadas e deixadas de fora por exceção do tenant (entrada de permissão).
    from_intel_feed: int = 0
    intel_feed_excepted: int = 0


# Do pacote global, no máximo isto é lido por compilação (o teto do chunk é 10 000; a folga cobre as exceções).
FEED_BLOCK_READ_LIMIT = MAX_BLOCKLIST_ENTRIES + 5000


def _clean_feed_name(name: str | None) -> str | None:
    """O nome do feed como nome de detecção no agente: sem caractere de controle, até 128 (o feed garante até 120)."""
    if not name or not no_control(name):
        return None
    return name[:128]


def load_feed_blocks(db: Session) -> tuple[BlockEntry, ...]:
    """As entradas ``malware`` do pacote global da SEGARK que podem prevenir: o feed ligado
    (``OPENEDR_INTEL_FEED_ENABLED``) e usável (aplicado, não suspenso, manifesto ainda válido, como
    ``intel.feed.usable``), entradas não expiradas, as mais novas primeiro (até ``FEED_BLOCK_READ_LIMIT``). ``pua``
    nunca entra na lista de bloqueio."""
    if not get_settings().intel_feed_enabled:
        return ()
    now = utc_now()
    state = db.get(IntelFeedState, 1)
    usable = (
        state is not None
        and state.seq is not None
        and not state.suspended
        and state.expires_at is not None
        and to_utc(state.expires_at) > now
    )
    if not usable:
        return ()
    rows = db.execute(
        select(IntelFeedEntry.sha256, IntelFeedEntry.name, IntelFeedEntry.published_at)
        .where(IntelFeedEntry.verdict == "malware", IntelFeedEntry.expires_at > now)
        .order_by(IntelFeedEntry.published_at.desc(), IntelFeedEntry.sha256)
        .limit(FEED_BLOCK_READ_LIMIT)
    ).all()
    return tuple(BlockEntry(sha, _clean_feed_name(name), at, "intel_feed") for sha, name, at in rows)


def feed_blocks_digest(feed: tuple[BlockEntry, ...]) -> str:
    """Resumo do que o pacote global põe nas listas de bloqueio (``intel.feed.refresh_blocklists`` o compara)."""
    return hashlib.sha256("\n".join(f"{e.sha256}|{e.name or ''}" for e in feed).encode()).hexdigest()


def load_blocklist(db: Session, tenant_id: uuid.UUID, feed: tuple[BlockEntry, ...] | None = None) -> Blocklist:
    """The tenant's effective block entries (active, not expired), newest first, plus the SEGARK feed's malware
    entries (``load_feed_blocks``; pass ``feed`` to share one read among tenants) and the tenant's allow entries."""
    now = utc_now()
    rows = db.execute(
        select(HashListEntry.sha256, HashListEntry.name, HashListEntry.created_at)
        .where(
            HashListEntry.tenant_id == tenant_id,
            HashListEntry.list == "block",
            HashListEntry.state == "active",
            (HashListEntry.expires_at.is_(None)) | (HashListEntry.expires_at > now),
        )
        .order_by(HashListEntry.created_at.desc(), HashListEntry.sha256)
    ).all()
    entries = tuple(BlockEntry(sha, name, created) for sha, name, created in rows)
    if feed is None:
        feed = load_feed_blocks(db)
    allowed: frozenset[str] = frozenset()
    if feed:
        allowed = frozenset(
            db.execute(
                select(HashListEntry.sha256).where(
                    HashListEntry.tenant_id == tenant_id,
                    HashListEntry.list == "allow",
                    HashListEntry.state == "active",
                    # A group or device allow excepts the feed only where it applies (``with_hash_allows``).
                    HashListEntry.scope == "tenant",
                    (HashListEntry.expires_at.is_(None)) | (HashListEntry.expires_at > now),
                )
            ).scalars()
        )
    allows = tuple(
        HashAllow(sha, scope, target, created)
        for sha, scope, target, created in db.execute(
            select(HashListEntry.sha256, HashListEntry.scope, HashListEntry.scope_target, HashListEntry.created_at)
            .where(
                HashListEntry.tenant_id == tenant_id,
                HashListEntry.list == "allow",
                HashListEntry.state == "active",
                HashListEntry.policy_allow.is_(True),
                (HashListEntry.expires_at.is_(None)) | (HashListEntry.expires_at > now),
            )
            .order_by(HashListEntry.created_at.desc(), HashListEntry.sha256)
        ).all()
    )
    groups = dynamic_rules(db, tenant_id) if any(a.scope == "group" for a in allows) else {}
    text_ = "\n".join(f"{e.sha256}|{e.name or ''}" for e in entries)
    if feed:
        text_ += f"\nfeed:{feed_blocks_digest(feed)}\nallow:{','.join(sorted(allowed))}"
    return Blocklist(entries, hashlib.sha256(text_.encode()).hexdigest(), feed, allowed, allows, groups)


def device_allows(blocklist: Blocklist, device: Device) -> tuple[str, ...]:
    """The "Restaurar e permitir" hashes whose scope covers ``device``, newest first, without repeats."""
    out: list[str] = []
    for a in blocklist.allows:
        if a.sha256 not in out and covers(a.scope, a.target, device, blocklist.groups):
            out.append(a.sha256)
    return tuple(out)


def with_hash_allows(resolved: dict[str, Resolved], extra: tuple[str, ...]) -> dict[str, Resolved]:
    """``resolved`` with ``extra`` appended to the effective exclusions policy's ``allowlists.sha256_allow`` (the
    policy's own hashes first, no repeats). Over the chunk's cap the newest extra hashes are kept (logged). Without an
    exclusions policy (no base yet) nothing is added: the base appears with the tenant's first policy list."""
    r = resolved.get("exclusions")
    if not extra or r is None or not isinstance(r.content, dict):
        if extra and r is None:
            logger.warning("no exclusions policy resolved: %d allowed hash(es) not sent", len(extra))
        return resolved
    allowlists = dict(r.content.get("allowlists") or {})
    own = list(allowlists.get("sha256_allow") or [])
    added = [h for h in extra if h not in own]
    room = max(0, ALLOWLIST_MAX - len(own))
    if len(added) > room:
        dropped = len(added) - room
        logger.warning("allowlists.sha256_allow over %d entries: %d allowed hash(es) not sent", ALLOWLIST_MAX, dropped)
        added = added[:room]
    if not added:
        return resolved
    allowlists["sha256_allow"] = own + sorted(added)
    merged = Resolved(
        r.type,
        r.policy_id,
        r.policy_name,
        r.is_base,
        r.version,
        {**r.content, "allowlists": allowlists},
        r.matched,
        r.skipped,
    )
    return {**resolved, "exclusions": merged}


def _block_item(entry: BlockEntry) -> dict[str, str]:
    # `comment` is audit-only (contract §7.4) and stays on the platform: the 1 MiB budget goes to hashes.
    item = {"sha256": entry.sha256}
    if entry.name and entry.name != BLOCKED_BY_ADMINISTRATOR:
        item["name"] = entry.name
    return item


def intel_prevention_on(resolved: dict[str, Resolved]) -> bool:
    """A política de proteção efetiva liga ``reputation.intel_prevention`` (C10; ausente = desligado)."""
    r = resolved.get("threat_protection")
    section = r.content.get("reputation") if r is not None and isinstance(r.content, dict) else None
    return isinstance(section, dict) and section.get(INTEL_PREVENTION) is True


def blocklist_chunk(blocklist: Blocklist, resolved: dict[str, Resolved]) -> tuple[dict[str, Any], BlocklistStats]:
    """The device's ``av_blocklist``: the tenant's block entries, then (when its threat protection policy applies the
    SEGARK intelligence in prevention, ``intel_prevention_on``) the feed's malware entries; minus its effective
    ``sha256_allow`` and, for the feed, the tenant's allow entries. Newest first (the tenant's own before the feed's) up
    to 10 000 entries and 1 MiB, sorted by hash (the same list gives the same chunk on every device)."""
    exclusions = resolved.get("exclusions")
    allowed = set(((exclusions.content if exclusions else {}).get("allowlists") or {}).get("sha256_allow") or [])
    stats = BlocklistStats()
    kept: list[dict[str, str]] = []
    seen: set[str] = set()
    size = len(canonical_bytes({"v": 1, "sha256_block": []}))
    feed = blocklist.feed if intel_prevention_on(resolved) else ()
    for entry in (*blocklist.entries, *feed):
        if entry.sha256 in seen:
            continue  # o tenant já bloqueia o hash: vale a entrada (e o nome) dele
        if entry.sha256 in allowed:
            stats.excluded_by_allowlist += 1
            continue
        if entry.source == "intel_feed" and entry.sha256 in blocklist.allowed:
            stats.intel_feed_excepted += 1
            continue
        item = _block_item(entry)
        cost = len(canonical_bytes(item)) + 1  # the separating comma
        if len(kept) >= MAX_BLOCKLIST_ENTRIES or size + cost > AV_CHUNK_MAX_BYTES:
            stats.capped += 1
            continue
        kept.append(item)
        seen.add(entry.sha256)
        size += cost
        if entry.source == "intel_feed":
            stats.from_intel_feed += 1
    stats.entries = len(kept)
    return {"v": 1, "sha256_block": sorted(kept, key=lambda i: i["sha256"])}, stats


def load_suppression(db: Session, tenant_id: uuid.UUID) -> dict[str, Any]:
    """The tenant's ``av_suppress`` chunk: its live entries plus the platform-wide ones (sorted, unique). Over the
    agent's caps the oldest entries are left out (logged): the newest suppression is the one an incident needs."""
    rows = db.execute(
        select(AvSuppression.kind, AvSuppression.value)
        .where(
            AvSuppression.removed_at.is_(None),
            (AvSuppression.tenant_id.is_(None)) | (AvSuppression.tenant_id == tenant_id),
        )
        .order_by(AvSuppression.created_at.desc(), AvSuppression.value)
    ).all()
    rules: list[str] = []
    hashes: list[str] = []
    for kind, value in rows:
        bucket, cap = (rules, MAX_SUPPRESS_RULES) if kind == "rule" else (hashes, MAX_SUPPRESS_HASHES)
        if value not in bucket and len(bucket) < cap:
            bucket.append(value)
    if len(rows) > len(rules) + len(hashes):
        dropped = len(rows) - len(rules) - len(hashes)
        logger.warning("av_suppress over its caps or with repeated entries: %d entries not sent", dropped)
    return {"v": 1, "suppress_rules": sorted(rules), "suppress_hashes": sorted(hashes)}


def _suppress_ref(db: Session, tenant_id: uuid.UUID, cache: "ChunkCache | None") -> tuple[str, str, int]:
    key = ("av_suppress", str(tenant_id))
    if cache is not None and key in cache:
        return cache[key][0]
    blob = canonical_bytes(normalise("av_suppress", load_suppression(db, tenant_id)))
    digest = hashlib.sha256(blob).hexdigest()
    db.execute(
        pg_insert(PolicyChunk)
        .values(sha256=digest, kind="av_suppress", size=len(blob), content=blob)
        .on_conflict_do_nothing(index_elements=["sha256"])
    )
    ref = ("av_suppress", digest, len(blob))
    if cache is not None:
        cache[key] = [ref]
    return ref


def tls_pins_chunk() -> dict[str, Any] | None:
    """The site's ``tls_pins`` chunk (agent contract §17.1), or None when the configured pins cannot make a
    valid one (none, more than 8, malformed): the agent then keeps the pins it has."""
    settings = get_settings()
    pins = list(dict.fromkeys(p.strip() for p in settings.spki_pins if p.strip()))
    if not pins:
        return None
    if len(pins) > TLS_PINS_MAX or not all(valid_spki_pin(p) for p in pins):
        logger.warning("OPENEDR_SPKI_PINS is not 1 to %d lowercase hex SPKI pins: tls_pins not sent", TLS_PINS_MAX)
        return None
    return {"v": 1, "pins": pins, "not_before": settings.tls_pins_not_before}


def _policy_chunks(resolved: dict[str, Resolved]) -> dict[str, dict[str, Any]]:
    chunks: dict[str, dict[str, Any]] = {}
    flags: dict[str, bool] = {}
    for policy_type in TYPE_ORDER:
        r = resolved.get(policy_type)
        if r is None:
            continue
        for kind, content in chunks_for(policy_type, r.content, f"openedr policy {r.policy_id} v{r.version}").items():
            if kind == "feature_flags":
                flags.update(content)
            else:
                chunks[kind] = content
    if flags:
        chunks["feature_flags"] = flags
    return chunks


def desired_chunks(resolved: dict[str, Resolved], blocklist: Blocklist | None = None) -> dict[str, dict[str, Any]]:
    """Every chunk the effective policies (and the tenant's block list) produce, before filtering by the
    announced kinds. ``av_blocklist`` is always produced, empty when nothing is blocked, so removing the
    last entry also reaches the agent."""
    chunks = _policy_chunks(resolved)
    chunks["av_blocklist"] = blocklist_chunk(blocklist or Blocklist(), resolved)[0]
    pins = tls_pins_chunk()
    if pins is not None:
        chunks["tls_pins"] = pins
    return chunks


ChunkCache = dict[tuple[Any, ...], list[tuple[str, str, int]]]


def _chunk_refs(
    db: Session,
    resolved: dict[str, Resolved],
    blocklist: Blocklist,
    cache: ChunkCache | None,
    allows: tuple[str, ...] = (),
) -> list[tuple[str, str, int]]:
    """(kind, sha256, size) of every chunk the effective policies produce, stored in the CAS once. ``allows``: the
    device's "Restaurar e permitir" hashes (``device_allows``), merged into its exclusions policy."""
    pins = tls_pins_chunk()
    key = (
        *sorted((t, str(r.policy_id), r.version) for t, r in resolved.items()),
        blocklist.digest,
        canonical_bytes(pins or {}),
        ("allows", *allows),
    )
    if cache is not None and key in cache:
        return cache[key]
    resolved = with_hash_allows(resolved, allows)
    chunks = _policy_chunks(resolved)
    chunks["av_blocklist"], stats = blocklist_chunk(blocklist, resolved)
    if pins is not None:
        chunks["tls_pins"] = pins
    if stats.capped:
        logger.warning(
            "av_blocklist over %d entries or %d bytes: the %d oldest block entries are not sent",
            MAX_BLOCKLIST_ENTRIES,
            AV_CHUNK_MAX_BYTES,
            stats.capped,
        )
    refs: list[tuple[str, str, int]] = []
    for kind, raw in sorted(chunks.items()):
        blob = canonical_bytes(normalise(kind, raw))
        digest = hashlib.sha256(blob).hexdigest()
        db.execute(
            pg_insert(PolicyChunk)
            .values(sha256=digest, kind=kind, size=len(blob), content=blob)
            .on_conflict_do_nothing(index_elements=["sha256"])
        )
        refs.append((kind, digest, len(blob)))
    if cache is not None:
        cache[key] = refs
    return refs


def _updating_ring_ref(
    db: Session,
    device: Device,
    resolved: dict[str, Resolved],
    rings: release_rings.RingContext,
    cache: ChunkCache | None,
) -> tuple[str, str, int] | None:
    """The schema-2 ``updating`` chunk of this device (contract §16): the policy's schedule plus its ring and,
    while authorised, the downgrade (§8.8). None when the effective policies produce no ``updating``."""
    key = ("updating", *sorted((t, str(r.policy_id), r.version) for t, r in resolved.items()), rings.key(device))
    if cache is not None and key in cache:
        return cache[key][0]
    base = _policy_chunks(resolved).get("updating")
    if base is None:
        return None
    content = {**base, "schema": release_rings.UPDATING_SCHEMA_RINGS, **rings.updating_fields(device)}
    blob = canonical_bytes(normalise("updating", content))
    digest = hashlib.sha256(blob).hexdigest()
    db.execute(
        pg_insert(PolicyChunk)
        .values(sha256=digest, kind="updating", size=len(blob), content=blob)
        .on_conflict_do_nothing(index_elements=["sha256"])
    )
    ref = ("updating", digest, len(blob))
    if cache is not None:
        cache[key] = [ref]
    return ref


# Agent contract docs/contratos/ransomguard.md §1.1: ``<policy ransomguardSafe="2">`` = the RansomGuard engine that
# never contains nor rolls back package managers and maintenance tools and never restores or deletes system paths.
RANSOMGUARD_SAFE_ENGINE = 2


def ransomguard_safe(device: Device) -> int:
    """The RansomGuard engine generation the device's agent announces (``<policy ransomguardSafe>``; absent or
    unreadable = 0, the old engine). Tolerant: surrounding blanks are ignored, anything but 1-3 ASCII digits is 0."""
    policy = (device.status_snapshot or {}).get("policy")
    raw = policy.get("ransomguardSafe") if isinstance(policy, dict) else None
    raw = raw.strip() if isinstance(raw, str) else ""
    return int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 3 else 0


def ransomguard_gated(device: Device) -> bool:
    """Block is withheld from this device: a Linux agent without the safe engine. (The Windows agent has its own
    engine and contract; the gate is the Linux agent's.)"""
    return device.os != "windows" and ransomguard_safe(device) < RANSOMGUARD_SAFE_ENGINE


def gate_ransomguard(chunk: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """The chunk an agent without the safe engine receives: ``block`` becomes ``audit`` without rollback (alert
    only); ``off`` and ``audit`` are sent as they are (rollback has no effect outside block). Returns the chunk and
    whether it was downgraded."""
    if chunk.get("mode") != "block":
        return chunk, False
    return {**chunk, "mode": "audit", "rollback": False}, True


# Agent contract docs/contratos/comportamental.md §1.2 to §1.4: ``<policy behaviorPolicyVersions="1,2,3,4">``.
BEHAVIOR_VERSIONS = ("2", "3", "4")


def behavior_versions_announced(device: Device) -> frozenset[int]:
    """The ``behavior`` chunk versions the device's agent reads (``<policy behaviorPolicyVersions>``). Absent or
    unreadable = v1 only (every agent that announces the chunk reads v1)."""
    policy = (device.status_snapshot or {}).get("policy")
    raw = policy.get("behaviorPolicyVersions") if isinstance(policy, dict) else None
    tokens = [v.strip() for v in raw.split(",")] if isinstance(raw, str) else []
    return frozenset({behavior.VERSION_V1} | {int(t) for t in tokens if t in BEHAVIOR_VERSIONS})


def behavior_v2_announced(device: Device) -> bool:
    """The device's agent reads the ``behavior`` chunk v2 (per-rule modes): it announces ``2`` in
    ``<policy behaviorPolicyVersions>``. Absent or unreadable = v1 only."""
    return behavior.VERSION_RULES in behavior_versions_announced(device)


def behavior_v3_announced(device: Device) -> bool:
    """The device's agent reads the ``behavior`` chunk v3 (response permission per rule and version, the response
    latch): it announces ``3``. Only then a response reaches it; otherwise it gets the v2 (or v1) chunk."""
    return behavior.VERSION_RESPONSE in behavior_versions_announced(device)


def behavior_v4_announced(device: Device) -> bool:
    """The device's agent reads the ``behavior`` chunk v4 (``contain_ai_instance``): it announces ``4``. The others
    receive the chunk without that action."""
    return behavior.VERSION_CONTAIN in behavior_versions_announced(device)


def behavior_wire_version(device: Device) -> int:
    """The highest ``behavior`` chunk version the platform sends this device (4 to 1)."""
    return max(behavior_versions_announced(device))


def _behavior_downgraded_ref(
    db: Session, resolved: dict[str, "Resolved"], cache: ChunkCache | None, versions: frozenset[int]
) -> tuple[str, str, int] | None:
    """The ``behavior`` chunk of the effective threat protection policy rebaixado to what the agent reads
    (``behavior.for_versions``: v4 without the containment = v3, without any response = v2, without per-rule modes =
    v1), or None when the shared
    chunk already fits."""
    r = resolved.get("threat_protection")
    target = max(versions)
    key = (f"behavior:v{target}", None if r is None else (str(r.policy_id), r.version))
    if cache is not None and key in cache:
        cached = cache[key]
        return cached[0] if cached else None
    ref = None
    chunk = _policy_chunks(resolved).get("behavior") if r is not None else None
    if chunk is not None:
        down, changed = behavior.for_versions(chunk, versions)
        if changed:
            blob = canonical_bytes(normalise("behavior", down))
            digest = hashlib.sha256(blob).hexdigest()
            db.execute(
                pg_insert(PolicyChunk)
                .values(sha256=digest, kind="behavior", size=len(blob), content=blob)
                .on_conflict_do_nothing(index_elements=["sha256"])
            )
            ref = ("behavior", digest, len(blob))
    if cache is not None:
        cache[key] = [ref] if ref is not None else []
    return ref


def ransomguard_downgraded(device: Device, resolved: dict[str, "Resolved"]) -> bool:
    """The device announces ``ransomguard``, its effective policy asks for block, and its agent does not have the
    safe engine: it receives audit ("Bloqueio desativado neste host até atualizar o agente")."""
    if "ransomguard" not in announced_kinds(device) or not ransomguard_gated(device):
        return False
    r = resolved.get("threat_protection")
    # Stored content is explicit; a version without the section compiles to the off chunk (never downgraded).
    section = r.content.get("ransomguard") if r is not None and isinstance(r.content, dict) else None
    return isinstance(section, dict) and gate_ransomguard(section)[1]


def _ransomguard_gated_ref(
    db: Session, resolved: dict[str, Resolved], cache: ChunkCache | None
) -> tuple[str, str, int] | None:
    """The gated ``ransomguard`` chunk of the effective threat protection policy, or None when nothing changes
    (no block, or no such policy)."""
    r = resolved.get("threat_protection")
    key = ("ransomguard:gated", None if r is None else (str(r.policy_id), r.version))
    if cache is not None and key in cache:
        cached = cache[key]
        return cached[0] if cached else None
    ref = None
    chunk = _policy_chunks(resolved).get("ransomguard") if r is not None else None
    if chunk is not None:
        gated, downgraded = gate_ransomguard(chunk)
        if downgraded:
            blob = canonical_bytes(normalise("ransomguard", gated))
            digest = hashlib.sha256(blob).hexdigest()
            db.execute(
                pg_insert(PolicyChunk)
                .values(sha256=digest, kind="ransomguard", size=len(blob), content=blob)
                .on_conflict_do_nothing(index_elements=["sha256"])
            )
            ref = ("ransomguard", digest, len(blob))
    if cache is not None:
        cache[key] = [ref] if ref is not None else []
    return ref


# Políticas de controle: as versões do chunk que o agente anuncia (contrato do agente §19 e §26.3 item 6).
DEVICE_CONTROL_V2 = "2"
DISK_ENCRYPTION_V2 = "2"


def _versions(raw: Any, v2: str) -> frozenset[int]:
    """``"1,2"`` -> {1, 2}; ausente ou ilegível = só a v1 (todo agente que anuncia o chunk lê a v1)."""
    tokens = {t.strip() for t in raw.split(",")} if isinstance(raw, str) and len(raw) <= 64 else set()
    return frozenset({1} | ({2} if v2 in tokens else set()))


def device_control_versions_announced(device: Device) -> frozenset[int]:
    """As versões do chunk ``device_control`` que o agente lê (``<capabilities deviceControlPolicyVersions>``)."""
    caps = (device.status_snapshot or {}).get("capabilities")
    return _versions(caps.get("deviceControlPolicyVersions") if isinstance(caps, dict) else None, DEVICE_CONTROL_V2)


def disk_encryption_versions_announced(device: Device) -> frozenset[int]:
    """As versões do chunk ``disk_encryption`` que o agente lê (``<policy diskEncryptionPolicyVersions>``)."""
    policy = (device.status_snapshot or {}).get("policy")
    raw = policy.get("diskEncryptionPolicyVersions") if isinstance(policy, dict) else None
    return _versions(raw, DISK_ENCRYPTION_V2)


# tipo de política -> (chunk, versões anunciadas, rebaixamento para a v1)
CONTROL_VERSIONED = {
    "device_control": ("device_control", device_control_versions_announced, device_control.for_v1),
    "disk_encryption": ("disk_encryption", disk_encryption_versions_announced, disk_encryption.for_v1),
}


def control_reduced(device: Device, resolved: dict[str, "Resolved"]) -> dict[str, bool]:
    """Por tipo versionado (``device_control``, ``disk_encryption``): o dispositivo anuncia o chunk, não anuncia a v2 e
    a política efetiva tem algo que só a v2 entende: ele recebe a versão reduzida (a console avisa)."""
    kinds = announced_kinds(device)
    out: dict[str, bool] = {}
    for policy_type, (kind, announced, for_v1) in CONTROL_VERSIONED.items():
        r = resolved.get(policy_type)
        section = r.content.get(kind) if r is not None and isinstance(r.content, dict) else None
        out[policy_type] = (
            kind in kinds
            and 2 not in announced(device)
            and isinstance(section, dict)
            and section.get("v") == 2
            and for_v1(section)[1]
        )
    return out


def _control_v1_ref(
    db: Session, resolved: dict[str, Resolved], cache: ChunkCache | None, policy_type: str
) -> tuple[str, str, int] | None:
    """O chunk v1 da política efetiva de ``policy_type`` (``device_control`` ou ``disk_encryption``), ou None quando o
    chunk compartilhado já é v1 (ou não há a política)."""
    kind, _, for_v1 = CONTROL_VERSIONED[policy_type]
    r = resolved.get(policy_type)
    key = (f"{kind}:v1", None if r is None else (str(r.policy_id), r.version))
    if cache is not None and key in cache:
        cached = cache[key]
        return cached[0] if cached else None
    ref = None
    chunk = _policy_chunks(resolved).get(kind) if r is not None else None
    if isinstance(chunk, dict) and chunk.get("v") != 1:
        blob = canonical_bytes(normalise(kind, for_v1(chunk)[0]))
        digest = hashlib.sha256(blob).hexdigest()
        db.execute(
            pg_insert(PolicyChunk)
            .values(sha256=digest, kind=kind, size=len(blob), content=blob)
            .on_conflict_do_nothing(index_elements=["sha256"])
        )
        ref = (kind, digest, len(blob))
    if cache is not None:
        cache[key] = [ref] if ref is not None else []
    return ref


# PR #137 do agente: os membros Windows da varredura agendada e o atributo de ``<capabilities schema="1">`` de cada um.
SCAN_OPTION_CAPABILITY = {"scan_memory": "scanMemory", "scan_boot": "scanBoot"}


def scan_options_announced(device: Device) -> tuple[str, ...]:
    """Os membros da varredura agendada (``scan_memory``, ``scan_boot``) que o agente do dispositivo aceita: um agente
    Windows que anuncia ``scanMemory``/``scanBoot`` em ``<capabilities schema="1">``. Qualquer outro os recusa
    (esquema estrito: a política inteira seria recusada)."""
    caps = (device.status_snapshot or {}).get("capabilities")
    if device.os != "windows" or not isinstance(caps, dict) or caps.get("schema") != "1":
        return ()
    return tuple(k for k in SCHEDULED_WINDOWS_OPTIONS if caps.get(SCAN_OPTION_CAPABILITY[k]) == "true")


# Agent PR #112 (contratos ml-elf.md §2 e ml-pe.md §2.2): o tipo de ML que cada sistema aplica, se o agente o anuncia
# em ``<policy antimalwareMl>``. O Linux nunca recebe ``pe`` nem o Windows ``elf``, anuncie o que anunciar.
ML_KIND_FOR_OS = {"linux": "elf", "windows": "pe"}


def ml_kinds_announced(device: Device) -> tuple[str, ...]:
    """Os tipos de ``antimalware.ml`` que o agente do dispositivo aplica: o do sistema dele, se anunciado em
    ``<policy antimalwareMl>``. Um agente sem o atributo recusaria o chunk inteiro pela chave (esquema estrito)."""
    policy = (device.status_snapshot or {}).get("policy")
    raw = policy.get("antimalwareMl") if isinstance(policy, dict) else None
    kind = ML_KIND_FOR_OS.get(device.os or "")
    if not isinstance(raw, str) or kind is None or len(raw) > 64:
        return ()
    return (kind,) if kind in {k.strip() for k in raw.split(",")} else ()


def prevention_opt_in(content: Any) -> bool:
    """O aceite de prevenção (``prevention.opt_in``) que a política de proteção manda ao agente: o da versão, ou
    ``true`` numa versão guardada antes da flag (``types.chunks_for`` a compila com o aceite)."""
    flags = content.get("flags") if isinstance(content, dict) else None
    if not isinstance(flags, dict):
        return True
    return flags.get(PREVENTION_OPT_IN, True) is True


def _ml_members(stored: Any, kinds: tuple[str, ...], opt_in: bool = True) -> dict[str, Any]:
    """O ``ml`` do chunk para os tipos anunciados. ELF só quando ligado (ausente = desligado no agente); ``block`` só
    com o aceite de prevenção da mesma política, senão vai ``alert`` (o agente rebaixaria do mesmo jeito; mandar o modo
    efetivo deixa o manifesto e a console honestos). PE sempre explícito, inclusive ``off``: no Windows a ausência
    devolve o modo ao valor local do registro (GPO/MDM), e a política deve mandar. Uma versão guardada antes do campo
    (sem ``ml``) não manda nada."""
    ml = stored.get("ml") if isinstance(stored, dict) else None
    if not isinstance(ml, dict):
        return {}
    out: dict[str, Any] = {}
    elf, pe = ml.get("elf"), ml.get("pe")
    if "elf" in kinds and isinstance(elf, dict) and elf.get("mode", "off") != "off":
        mode = elf["mode"]
        if mode == "block" and not opt_in:
            mode = "alert"
        out["elf"] = {"mode": mode, "features": bool(elf.get("features", False))}
    if "pe" in kinds and isinstance(pe, dict):
        out["pe"] = {"mode": pe.get("mode", "off")}
    return out


# PR D do agente (segark-edr-agent #225, docs/contratos/exec-elf-novo.md §2): o agentd anuncia em ``<policy execGate>``
# a versão do ``antimalware.exec_gate`` que aplica; só ``1`` ou mais recebe a chave (esquema estrito: um agente anterior
# recusaria o chunk ``antimalware`` inteiro).
EXEC_GATE_ATTR = "execGate"
EXEC_GATE_VERSION = 1


def exec_gate_announced(device: Device) -> bool:
    """O agente Linux do dispositivo aplica ``antimalware.exec_gate`` (``<policy execGate="1">`` ou mais)."""
    policy = (device.status_snapshot or {}).get("policy")
    raw = policy.get(EXEC_GATE_ATTR) if isinstance(policy, dict) else None
    text = raw.strip() if isinstance(raw, str) else ""
    return device.os == "linux" and text.isdigit() and len(text) <= 4 and int(text) >= EXEC_GATE_VERSION


def _exec_gate_member(stored: Any) -> dict[str, Any] | None:
    """O ``exec_gate`` do chunk de quem o anuncia, só quando difere do padrão (ausente = ``auto`` no agente: o
    chunk fica igual ao de antes)."""
    gate = stored.get("exec_gate") if isinstance(stored, dict) else None
    if not isinstance(gate, dict):
        return None
    member = {k: gate.get(k, v) for k, v in EXEC_GATE_DEFAULT.items()}
    return None if member == EXEC_GATE_DEFAULT else member


def exec_gate_effective(mode: str, opt_in: bool) -> str:
    """O modo que o agente aplica (``ExecGateMode::effective``): ``auto`` = ``block_on_malicious`` com o aceite de
    prevenção e ``off`` sem; os modos que negam viram ``alert`` sem o aceite."""
    if mode == "auto":
        return "block_on_malicious" if opt_in else "off"
    if mode in ("block_on_malicious", "block_unknown_new") and not opt_in:
        return "alert"
    return mode


def antimalware_ref(
    db: Session,
    resolved: dict[str, Resolved],
    announced: tuple[str, ...],
    cache: ChunkCache | None,
    ml_kinds: tuple[str, ...] = (),
    exec_gate: bool = False,
) -> tuple[str, str, int] | None:
    """O chunk ``antimalware`` do dispositivo: o compartilhado mais o que só ele aceita. Os membros da agenda que a
    política liga e o agente anuncia (``scan_memory``/``scan_boot``, só ``true``: falso é a forma antiga), o modo do
    ML dos tipos que ele anuncia (``_ml_members``) e, a quem anuncia (``exec_gate_announced``), o ``exec_gate``. None
    quando nada muda em relação ao chunk compartilhado."""
    r = resolved.get("threat_protection")
    if r is None or not (announced or ml_kinds or exec_gate):
        return None
    stored = r.content.get("antimalware") if isinstance(r.content, dict) else None
    scheduled = stored.get("scheduled") if isinstance(stored, dict) else None
    wanted = tuple(k for k in announced if isinstance(scheduled, dict) and scheduled.get(k) is True)
    ml = _ml_members(stored, ml_kinds, prevention_opt_in(r.content))
    gate = _exec_gate_member(stored) if exec_gate else None
    if not wanted and not ml and gate is None:
        return None
    key = (
        "antimalware:device",
        str(r.policy_id),
        r.version,
        wanted,
        json.dumps(ml, sort_keys=True),
        json.dumps(gate, sort_keys=True),
    )
    if cache is not None and key in cache:
        return cache[key][0]
    chunk = _policy_chunks(resolved).get("antimalware")
    if not isinstance(chunk, dict):
        return None
    content = dict(chunk)
    if wanted and isinstance(chunk.get("scheduled"), dict):
        content["scheduled"] = {**chunk["scheduled"], **dict.fromkeys(wanted, True)}
    if ml:
        content["ml"] = ml
    if gate is not None:
        content["exec_gate"] = gate
    if content == chunk:
        return None
    blob = canonical_bytes(normalise("antimalware", content))
    digest = hashlib.sha256(blob).hexdigest()
    db.execute(
        pg_insert(PolicyChunk)
        .values(sha256=digest, kind="antimalware", size=len(blob), content=blob)
        .on_conflict_do_nothing(index_elements=["sha256"])
    )
    ref = ("antimalware", digest, len(blob))
    if cache is not None:
        cache[key] = [ref]
    return ref


# Agent K5: the ``self_protection`` chunk schema an agent announces in ``<selfHeal policySchema>`` (absent = 1).
SELF_PROTECTION_SCHEMA_K5 = 2
# Agent contract §25.5: ``preload_guard`` (the kernel guard of /etc/ld.so.preload) from schema 3.
SELF_PROTECTION_SCHEMA_PRELOAD = 3


def self_protection_schema(device: Device) -> int:
    """The highest ``self_protection`` schema the device's agent accepts (``<selfHeal policySchema>``; absent = 1)."""
    sh = (device.status_snapshot or {}).get("selfHeal")
    raw = sh.get("policySchema") if isinstance(sh, dict) else None
    return int(raw) if isinstance(raw, str) and raw.isascii() and raw.isdigit() and len(raw) <= 3 else 1


def _self_protection_k5_ref(
    db: Session, resolved: dict[str, Resolved], cache: ChunkCache | None, schema: int = SELF_PROTECTION_SCHEMA_K5
) -> tuple[str, str, int] | None:
    """The ``self_protection`` section of the effective threat protection policy for an agent of ``schema`` (K5
    chunk; the §25.5 keys only from schema 3). None without a threat protection policy."""
    r = resolved.get("threat_protection")
    schema = min(schema, SELF_PROTECTION_SCHEMA_PRELOAD)
    key = (f"self_protection:k5:{schema}", None if r is None else (str(r.policy_id), r.version))
    if cache is not None and key in cache:
        cached = cache[key]
        return cached[0] if cached else None
    ref = None
    if r is not None:
        blob = canonical_bytes(normalise("self_protection", self_protection_full(r.content, schema)))
        digest = hashlib.sha256(blob).hexdigest()
        db.execute(
            pg_insert(PolicyChunk)
            .values(sha256=digest, kind="self_protection", size=len(blob), content=blob)
            .on_conflict_do_nothing(index_elements=["sha256"])
        )
        ref = ("self_protection", digest, len(blob))
    if cache is not None:
        cache[key] = [ref] if ref is not None else []
    return ref


def _telemetry_pack_ref(
    db: Session,
    resolved: dict[str, Resolved],
    cache: ChunkCache | None,
    os_name: str,
    fmt: str,
    gates: frozenset[str] = pack.ALL_GATES,
) -> tuple[str, str, int] | None:
    """The ``telemetry_pack`` of ``os_name`` for the effective data collection policy (that OS's default pack with
    the overrides plus its custom queries of that OS), in pack format ``fmt``, without the queries that read a table
    the agent does not have (``gates``). None in ``agent_default`` mode or without such a policy. The Linux one in
    FORMAT with every gate is the chunk ``chunks_for`` already produces."""
    r = resolved.get("data_collection")
    key = (
        f"telemetry_pack:{os_name}:{fmt}:{','.join(sorted(gates))}",
        None if r is None else (str(r.policy_id), r.version),
    )
    if cache is not None and key in cache:
        cached = cache[key]
        return cached[0] if cached else None
    content = (
        None
        if r is None
        else pack.build_telemetry_pack(
            r.content["scheduled_queries"], f"openedr policy {r.policy_id} v{r.version}", os_name, fmt, gates
        )
    )
    ref = None
    if content is not None:
        blob = canonical_bytes(normalise("telemetry_pack", content))
        digest = hashlib.sha256(blob).hexdigest()
        db.execute(
            pg_insert(PolicyChunk)
            .values(sha256=digest, kind="telemetry_pack", size=len(blob), content=blob)
            .on_conflict_do_nothing(index_elements=["sha256"])
        )
        ref = ("telemetry_pack", digest, len(blob))
    if cache is not None:
        cache[key] = [ref] if ref is not None else []
    return ref


# Contrato do agente governanca-ativa.md §13: ``<policy appControlPolicyVersions="1,2">``.
APP_CONTROL_VERSIONS_ATTR = "appControlPolicyVersions"


def app_control_versions_announced(device: Device) -> frozenset[int]:
    """As versões do chunk ``app_control`` que o agente lê (``<policy appControlPolicyVersions>``). Ausente ou ilegível
    = nenhuma: sem o anúncio, a plataforma não sabe que versão mandar."""
    policy = (device.status_snapshot or {}).get("policy")
    raw = policy.get(APP_CONTROL_VERSIONS_ATTR) if isinstance(policy, dict) else None
    if not isinstance(raw, str) or len(raw) > 64:
        return frozenset()
    known = app_control_native.VERSIONS if app_control_native.announced(device) else {1, 2, 3}
    return frozenset(v for v in ai_governance_policy.announced_versions(raw) if v in known)


# Contrato do agente governanca-ativa.md §15.6: ``<policy aiGovernanceRisk="1">``.
RISK_ATTR = "aiGovernanceRisk"


def risk_announced(device: Device) -> bool:
    """O agente lê ``governance.risk`` e ``managed_config.<cliente>.forbid_bypass`` (``aiGovernanceRisk`` 1 ou mais).
    Sem o anúncio os dois saem do documento antes de assinar: o esquema estrito de um agente anterior recusaria a
    política inteira."""
    policy = (device.status_snapshot or {}).get("policy")
    raw = policy.get(RISK_ATTR) if isinstance(policy, dict) else None
    return isinstance(raw, str) and raw.isdecimal() and len(raw) <= 3 and int(raw) >= 1


def current_app_control(db: Session, tenant_id: uuid.UUID) -> AiGovernancePolicy | None:
    """A revisão vigente da política ``app_control`` do cliente (a mais recente salva), ou None."""
    return (
        db.execute(
            select(AiGovernancePolicy)
            .where(AiGovernancePolicy.tenant_id == tenant_id)
            .order_by(AiGovernancePolicy.created_at.desc(), AiGovernancePolicy.id.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )


def app_control_chunk(
    document: dict[str, Any],
    versions: frozenset[int],
    capture: dict[str, Any] | None = None,
    at_risk: bool = False,
) -> dict[str, Any] | None:
    """O chunk ``app_control`` de um agente que anuncia ``versions``: a v3 (``exec_trust``) só a quem anuncia 3, a v2 a
    quem anuncia 2, a projeção v1 a quem anuncia só 1, nada a quem não anuncia (``ai_governance_policy.delivery_for``).
    O documento passa de novo pelo esquema estrito do agente (o assinador o recusaria pelo mesmo motivo); inválido =
    nada, com aviso no log. ``at_risk`` (:func:`risk_announced`): sem ele, a prevenção com risco fica de fora.

    Captura de conversas (investigação de conversas, §5): ``governance.conversation_capture`` sai do documento e volta
    só como ``capture``, já resolvida para o dispositivo por ``conversation_capture_for`` (``None``: o agente não a
    anuncia e o parser dele recusaria o chunk inteiro). ``conversation_capture_groups`` é da plataforma e nunca vai."""
    delivered = ai_governance_policy.delivery_for(document, versions, at_risk)["document"]
    if delivered is None:
        return None
    delivered = {k: v for k, v in delivered.items() if k != ai_conversation_policy.GROUPS}
    if isinstance(delivered.get("governance"), dict):
        gov = {k: v for k, v in delivered["governance"].items() if k != ai_conversation_policy.SECTION}
        if capture is not None:
            gov[ai_conversation_policy.SECTION] = capture
        delivered["governance"] = gov
    try:
        ai_governance_policy.validate(delivered)
    except ai_governance_policy.PolicyError as exc:
        logger.warning("app_control rev %r not sent: %s: %s", document.get("rev"), exc.path, exc.message)
        return None
    return delivered


# Contrato do agente conversas-ia.md §4.1: ``<policy aiConversationCapture="1" aiConversationSources="…">``.
CONVERSATION_CAPTURE_ATTR = "aiConversationCapture"
CONVERSATION_SOURCES_ATTR = "aiConversationSources"


def conversation_capture_announced(device: Device) -> bool:
    """O agente lê ``governance.conversation_capture`` (``aiConversationCapture="1"``). Sem o anúncio, a seção nunca
    vai: o esquema estrito da v2 de um agente anterior recusaria a política inteira."""
    policy = (device.status_snapshot or {}).get("policy")
    raw = policy.get(CONVERSATION_CAPTURE_ATTR) if isinstance(policy, dict) else None
    return isinstance(raw, str) and raw.strip() == "1"


# Contrato C1 (agente Windows): ``<policy aiConversationPolicy="1">`` sem ``appControlPolicyVersions``. O agente lê do
# ``app_control`` só a captura das conversas; controle de aplicativos, ganchos, gateway e trava não existem nele.
CONVERSATION_POLICY_ATTR = "aiConversationPolicy"


def _conversation_policy_announced(device: Device) -> bool:
    policy = (device.status_snapshot or {}).get("policy")
    raw = policy.get(CONVERSATION_POLICY_ATTR) if isinstance(policy, dict) else None
    return isinstance(raw, str) and raw.strip() == "1"


def conversation_policy_only(device: Device) -> bool:
    """O agente aplica a política de captura e nada mais do ``app_control``: recebe :func:`conversation_only_chunk`."""
    return _conversation_policy_announced(device) and not app_control_versions_announced(device)


def conversation_policy_native(device: Device) -> bool:
    """O Windows com o controle de aplicativos nativo (``appControlNative="1"``) recebe o documento inteiro, e a captura
    vai dentro dele: esse agente anuncia ``aiConversationPolicy``, não ``aiConversationCapture``."""
    return (
        app_control_native.announced(device)
        and _conversation_policy_announced(device)
        and 2 in app_control_versions_announced(device)
    )


def conversation_policy_supported(device: Device) -> bool:
    """O agente obedece à política de captura: a seção dentro da v2/v3 que ele já lê (``aiConversationCapture``, ou
    :func:`conversation_policy_native`) ou o documento reduzido."""
    if conversation_policy_only(device) or conversation_policy_native(device):
        return True
    return conversation_capture_announced(device) and bool(app_control_versions_announced(device) & {2, 3})


def conversation_only_chunk(rev: str, capture: dict[str, Any]) -> dict[str, Any]:
    """O ``app_control`` de quem só aplica a captura: uma v2 válida no esquema de hoje, toda em ``off`` e sem regra,
    com a captura já resolvida para o host. Nada nele impõe, mesmo se um agente que impõe o recebesse."""
    channels = ai_governance_policy.CHANNELS
    document = {
        "v": 2,
        "rev": rev,
        "mode": "off",
        "governance": {
            "mode": "off",
            "unknown": {c: "allow" for c in channels},
            "contingency": {c: {"low": "allow", "high": "allow"} for c in channels},
            ai_conversation_policy.SECTION: capture,
        },
    }
    ai_governance_policy.validate(document)
    return document


def _with_capture(document: dict[str, Any], capture: dict[str, Any]) -> dict[str, Any]:
    """Uma v1 que precisa levar a captura (só existe na v2): as regras de aplicativos dela com a governança neutra."""
    neutral = conversation_only_chunk(document["rev"], capture)["governance"]
    return {**document, "v": 2, "governance": neutral}


def conversation_sources_announced(device: Device) -> frozenset[str]:
    """As fontes que o agente diz capturar (``aiConversationSources="transcript,hook,gateway"``)."""
    policy = (device.status_snapshot or {}).get("policy")
    raw = policy.get(CONVERSATION_SOURCES_ATTR) if isinstance(policy, dict) else None
    if not isinstance(raw, str) or len(raw) > 256:
        return frozenset()
    return frozenset(s.strip() for s in raw.split(",") if s.strip() in ai_conversation_policy.SOURCES)


def conversation_capture_for(db: Session, device: Device, document: dict[str, Any]) -> dict[str, Any] | None:
    """``governance.conversation_capture`` resolvida para ``device`` (o modo reduzido pelos grupos dele), ou None
    quando não vai: o agente não a anuncia, o assinador ainda não a conhece (``conversation_capture_signed``: o parser
    vendorizado do agente recusaria o chunk) ou o documento não tem ``governance`` (v1: vale o padrão do agente; o
    documento reduzido de ``conversation_policy_only`` e o do Windows com o mecanismo nativo levam a seção assim mesmo,
    com as reduções por grupo)."""
    only = conversation_policy_only(device) or conversation_policy_native(device)
    if not get_settings().conversation_capture_signed or not (only or conversation_capture_announced(device)):
        return None
    if not only and not isinstance(document.get("governance"), dict):
        return None
    try:
        section, groups, _ = ai_conversation_policy.section_of(document)
    except ai_conversation_policy.CaptureError:
        return None
    names: set[str] = set()
    if groups:
        dynamic = dynamic_rules(db, device.tenant_id)
        names = {g for g in dynamic if in_group(g, device, dynamic)}
        if device.group_name:
            names.add(device.group_name)
    return ai_conversation_policy.for_device(section, groups, names)


def _chunk_with_capture(db: Session, chunks: Any) -> bool:
    sha = next((c.get("sha256") for c in chunks or [] if c.get("kind") == "app_control"), None)
    row = db.get(PolicyChunk, sha) if sha else None
    if row is None:
        return False
    governance = json.loads(bytes(row.content)).get("governance")
    return isinstance(governance, dict) and ai_conversation_policy.SECTION in governance


def capture_policy_waits(db: Session, device: Device, manifest: DevicePolicy) -> bool:
    """O manifesto que traz a captura ainda não está assinado, e o agente ainda não tem nenhuma: "nada mudou" o faria
    capturar no padrão. Quem só lê a captura (Windows) diz se tem política (``<aiConversations policy>``); o que lê a
    v2/v3 inteira (Linux) não diz, e aí vale o último manifesto assinado para ele: se já trazia a captura, a última
    válida continua, e "nada mudou" é a resposta certa."""
    if manifest.status == "signed":
        return False
    if not (conversation_policy_only(device) or conversation_policy_native(device)):
        if not conversation_policy_supported(device) or not _chunk_with_capture(db, manifest.chunks):
            return False
        signed = manifest.document if isinstance(manifest.document, dict) else {}
        return not _chunk_with_capture(db, (signed.get("manifest") or {}).get("chunks"))
    reported = (device.status_snapshot or {}).get("aiConversations")
    state = reported.get("policy") if isinstance(reported, dict) else None
    return state not in ("signed", "default") and any(c.get("kind") == "app_control" for c in manifest.chunks or [])


def _app_control_ref(db: Session, device: Device, cache: ChunkCache | None) -> tuple[str, str, int] | None:
    """O chunk ``app_control`` deste dispositivo (``app_control_chunk``), no CAS uma vez por revisão e versão."""
    versions = app_control_versions_announced(device)
    row = current_app_control(db, device.tenant_id)
    capture = conversation_capture_for(db, device, row.document) if row is not None else None
    only = conversation_policy_only(device)
    at_risk = risk_announced(device)
    key = (
        "app_control",
        str(device.tenant_id),
        only,
        at_risk,
        tuple(sorted(versions)),
        json.dumps(capture, sort_keys=True),
    )
    if cache is not None and key in cache:
        cached = cache[key]
        return cached[0] if cached else None
    if row is None:
        content = None
    elif only:
        content = conversation_only_chunk(row.rev, capture) if capture is not None else None
    else:
        content = app_control_chunk(row.document, versions, capture, at_risk)
        if content is not None and capture is not None and "governance" not in content:
            content = _with_capture(content, capture)
    ref = None
    if content is not None:
        blob = canonical_bytes(content)
        digest = hashlib.sha256(blob).hexdigest()
        db.execute(
            pg_insert(PolicyChunk)
            .values(sha256=digest, kind="app_control", size=len(blob), content=blob)
            .on_conflict_do_nothing(index_elements=["sha256"])
        )
        ref = ("app_control", digest, len(blob))
    if cache is not None:
        cache[key] = [ref] if ref is not None else []
    return ref


def compile_inputs(device: Device) -> tuple[Any, ...]:
    """O que, no anúncio do agente, muda o manifesto que ele recebe: o gateway recompila o dispositivo quando muda (um
    tipo de chunk novo, o ``updating`` v2, o motor seguro do RansomGuard, as versões do ``behavior``, das políticas de
    controle e do ``app_control``, as tabelas com porta do pacote agendado...)."""
    return (
        announced_kinds(device),
        release_rings.updating_schema(device),
        ransomguard_gated(device),
        scan_options_announced(device),
        behavior_v2_announced(device),
        behavior_v3_announced(device),
        behavior_v4_announced(device),
        ml_kinds_announced(device),
        exec_gate_announced(device),
        device_control_versions_announced(device),
        disk_encryption_versions_announced(device),
        app_control_versions_announced(device),
        pack.pack_gates(device.status_snapshot),
        conversation_capture_announced(device),
        conversation_policy_only(device),
        risk_announced(device),
        app_control_native.announced(device),
    )


def compile_device(
    db: Session,
    device: Device,
    loaded: dict[str, list[LoadedPolicy]] | None = None,
    cache: ChunkCache | None = None,
    blocklist: Blocklist | None = None,
    rings: release_rings.RingContext | None = None,
    vendor_keys: list[str] | None = None,
) -> DevicePolicy | None:
    """Recompute the desired manifest; write a pending row only when it changed. Callers compiling many
    devices pass ``loaded``, ``blocklist``, ``rings`` and a shared ``cache``, loaded once for the batch."""
    kinds = announced_kinds(device)
    if conversation_policy_only(device) and "app_control" not in kinds:
        kinds = [*kinds, "app_control"]  # o anúncio próprio basta (C1): sem ele, a captura ficaria no padrão
    resolved = resolve_loaded(loaded if loaded is not None else load_policies(db, device.tenant_id), device)
    if blocklist is None:
        wanted = "av_blocklist" in kinds or "allowlists" in kinds
        blocklist = load_blocklist(db, device.tenant_id) if wanted else Blocklist()
    refs = _chunk_refs(db, resolved, blocklist, cache, device_allows(blocklist, device))
    if "updating" in kinds and release_rings.updating_schema(device) >= release_rings.UPDATING_SCHEMA_RINGS:
        if rings is None:
            rings = release_rings.ring_context(db, device.tenant_id)
        ring_ref = _updating_ring_ref(db, device, resolved, rings, cache)
        if ring_ref is not None:
            refs = [r for r in refs if r[0] != "updating"] + [ring_ref]
    sp_schema = self_protection_schema(device)
    if "self_protection" in kinds and sp_schema >= SELF_PROTECTION_SCHEMA_K5:
        k5_ref = _self_protection_k5_ref(db, resolved, cache, sp_schema)
        if k5_ref is not None:
            refs = [r for r in refs if r[0] != "self_protection"] + [k5_ref]
    announced, ml_kinds, gate = scan_options_announced(device), ml_kinds_announced(device), exec_gate_announced(device)
    if "antimalware" in kinds and (announced or ml_kinds or gate):
        am_ref = antimalware_ref(db, resolved, announced, cache, ml_kinds, gate)
        if am_ref is not None:
            refs = [r for r in refs if r[0] != "antimalware"] + [am_ref]
    if "ransomguard" in kinds and ransomguard_gated(device):
        gated_ref = _ransomguard_gated_ref(db, resolved, cache)
        if gated_ref is not None:
            refs = [r for r in refs if r[0] != "ransomguard"] + [gated_ref]
    if "behavior" in kinds and not behavior_v4_announced(device):
        # Never the containment to an agent without v4, a response without v3, nor per-rule modes without v2.
        down_ref = _behavior_downgraded_ref(db, resolved, cache, behavior_versions_announced(device))
        if down_ref is not None:
            refs = [r for r in refs if r[0] != "behavior"] + [down_ref]
    for policy_type, (kind, announced, _) in CONTROL_VERSIONED.items():
        if kind in kinds and 2 not in announced(device):
            # Nunca um campo da v2 a quem não a anuncia: recusaria o chunk (e a política) inteiro.
            v1_ref = _control_v1_ref(db, resolved, cache, policy_type)
            if v1_ref is not None:
                refs = [r for r in refs if r[0] != kind] + [v1_ref]
    fmt = pack.pack_format_for(device.status_snapshot)
    if device.os == "windows":
        # The Linux pack is never sent to a Windows agent; it gets the one built from the Windows default pack.
        refs = [r for r in refs if r[0] != "telemetry_pack"]
        if "telemetry_pack" in kinds:
            pack_ref = _telemetry_pack_ref(db, resolved, cache, "windows", fmt)
            if pack_ref is not None:
                refs = [*refs, pack_ref]
    else:
        gates = pack.pack_gates(device.status_snapshot)
        if (fmt != pack.FORMAT or gates != pack.ALL_GATES) and any(r[0] == "telemetry_pack" for r in refs):
            # An agent that does not announce the renamed pack format reads only the name before the rename; one
            # without the app control and AI governance tables would refuse the whole policy over a query on them.
            pack_ref = _telemetry_pack_ref(db, resolved, cache, "linux", fmt, gates)
            refs = [r for r in refs if r[0] != "telemetry_pack"] + ([pack_ref] if pack_ref is not None else [])
    if "app_control" in kinds:
        ac_ref = _app_control_ref(db, device, cache)
        if ac_ref is not None:
            refs = [*refs, ac_ref]
    if "av_suppress" in kinds:
        refs = [*refs, _suppress_ref(db, device.tenant_id, cache)]
    if "vendor_revocations" in kinds:
        keys = (
            vendor_keys if vendor_keys is not None else vendor_revocations.authorized_fingerprints(db, device.tenant_id)
        )
        key = ("vendor_revocations", *keys)
        cached = cache.get(key) if cache is not None else None
        if cached is None:
            blob = canonical_bytes({"schema": 1, "revoked_key_sha256": keys})
            digest = hashlib.sha256(blob).hexdigest()
            db.execute(
                pg_insert(PolicyChunk)
                .values(sha256=digest, kind="vendor_revocations", size=len(blob), content=blob)
                .on_conflict_do_nothing(index_elements=["sha256"])
            )
            cached = [("vendor_revocations", digest, len(blob))]
            if cache is not None:
                cache[key] = cached
        refs = refs + cached
    chunks = [
        {"kind": kind, "name": f"{kind.replace('_', '-')}.json", "sha256": digest, "size": size}
        for kind, digest, size in sorted(refs)
        if kind in kinds
    ]
    desired_hash = hashlib.sha256(canonical_bytes({"chunks": chunks})).hexdigest()
    existing = db.get(DevicePolicy, device.id, with_for_update=True)
    if existing is not None and existing.desired_hash == desired_hash and existing.status != "failed":
        return existing
    if not chunks and existing is None:
        return None
    values = {
        "tenant_id": device.tenant_id,
        "status": "pending",
        "chunks": chunks,
        "desired_hash": desired_hash,
        "error": None,
        "requested_at": utc_now(),
    }
    if existing is None:
        existing = DevicePolicy(device_id=device.id, **values)
        db.add(existing)
    else:
        for key, value in values.items():
            setattr(existing, key, value)
    db.flush()
    db.execute(text("SELECT pg_notify('openedr_sign', 'policy')"))
    return existing


def active_devices(db: Session, tenant_id: uuid.UUID) -> list[Device]:
    return list(
        db.execute(select(Device).where(Device.tenant_id == tenant_id, Device.state == "active")).scalars().all()
    )


def compile_tenant(db: Session, tenant_id: uuid.UUID, feed: tuple[BlockEntry, ...] | None = None) -> int:
    """Recompile every active device of the tenant; returns how many desired manifests changed. ``feed``: the SEGARK
    feed's block entries already read (``load_feed_blocks``), when many tenants are recompiled at once."""
    loaded = load_policies(db, tenant_id)
    blocklist = load_blocklist(db, tenant_id, feed)
    rings = release_rings.ring_context(db, tenant_id)
    vendor_keys = vendor_revocations.authorized_fingerprints(db, tenant_id)
    cache: ChunkCache = {}
    changed = 0
    for device in active_devices(db, tenant_id):
        before = db.get(DevicePolicy, device.id)
        before_hash = before.desired_hash if before else None
        after = compile_device(db, device, loaded, cache, blocklist, rings, vendor_keys)
        if after is not None and after.desired_hash != before_hash:
            changed += 1
    return changed


def effective_counts(db: Session, tenant_id: uuid.UUID) -> dict[uuid.UUID, int]:
    """Active devices for which each policy is the effective one of its type."""
    return {pid: c["total"] for pid, c in effective_breakdown(db, tenant_id).items()}


def effective_breakdown(db: Session, tenant_id: uuid.UUID) -> dict[uuid.UUID, dict[str, int]]:
    """Per policy, the active devices for which it is the effective one of its type: ``total``, ``linux`` and
    ``windows`` (the console's "Esta política se aplica a ... (X Linux / Y Windows)"), and
    ``ransomguard_downgraded``: of those, the Linux hosts that receive audit instead of the policy's RansomGuard
    block because their agent lacks the safe engine (``ransomguard_downgraded``), and ``control_reduced``: os que
    recebem a v1 reduzida da política de dispositivos ou de criptografia (``control_reduced``)."""
    loaded = load_policies(db, tenant_id)
    counts: dict[uuid.UUID, dict[str, int]] = {}
    for device in active_devices(db, tenant_id):
        os_name = "windows" if device.os == "windows" else "linux"
        resolved = resolve_loaded(loaded, device)
        downgraded = ransomguard_downgraded(device, resolved)
        reduced = control_reduced(device, resolved)
        for policy_type, r in resolved.items():
            c = counts.setdefault(
                r.policy_id,
                {"total": 0, "linux": 0, "windows": 0, "ransomguard_downgraded": 0, "control_reduced": 0},
            )
            c["total"] += 1
            c[os_name] += 1
            if downgraded and policy_type == "threat_protection":
                c["ransomguard_downgraded"] += 1
            if reduced.get(policy_type):
                c["control_reduced"] += 1
    return counts
