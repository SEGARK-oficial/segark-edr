"""User-facing policy types mapped onto the agent's chunk kinds.

* ``threat_protection``: ``flags`` (protection flags, prevention acceptance), ``antimalware``, ``reputation``,
  ``updating`` and ``self_protection`` -> ``feature_flags`` (merged), ``antimalware``, ``av_reputation`` (cloud
  lookup, W3.7),
  ``updating`` (when the agent checks its own payload, agent contract §11, Onda 4) and ``self_protection``
  (uninstall needs a maintenance token, agent contract §15, Onda 4 round 2), and ``ransomguard`` -> ``ransomguard``
  (anti-ransomware engine of the on-access service, agent contract ``docs/contratos/ransomguard.md`` §1; on, in
  block mode with rollback, since migration 0042; sent only to agents that announce the kind, and block only to a
  Linux agent that announces the safe engine, ``compiler.gate_ransomguard``), and ``behavior`` -> ``behavior`` (the
  agent's behavioural engine in shadow mode, agent contract ``docs/contratos/comportamental.md`` §1: ``off`` or
  ``shadow`` and the per-rule kill-switch ``disabled_rules``; shadow in the recommended values since 2026-11-29, off
  in a version stored before that or without the section; sent only to agents that announce the kind; an
  observation never becomes an alert, ``alerts.BEHAVIOR_OBSERVATION``);
* ``data_collection``: ``flags`` (3 telemetry flags), ``collection`` and ``scheduled_queries`` ->
  ``feature_flags`` (merged), ``data_collection`` and ``telemetry_pack`` (custom mode only);
* ``exclusions``: ``allowlists`` -> ``allowlists``;
* ``isolation``: ``isolation_exceptions`` -> ``isolation_exceptions``;
* ``file_integrity``: ``fim`` -> ``fim`` (Windows Server File Integrity Monitoring, crate 24 of the Windows agent;
  compiled only for Windows servers that announce it, ``compiler.WINDOWS_SERVER_ONLY_KINDS``);
* políticas de controle (docs/features/politicas-de-controle.md), Windows e Linux, desligadas nos valores
  recomendados: ``device_control``: ``device_control`` -> ``device_control`` (v2 guardada; o compilador manda a v1 a
  quem não anuncia a v2), ``firewall``: ``firewall_rules`` -> ``firewall_rules`` e ``disk_encryption``:
  ``disk_encryption`` -> ``disk_encryption`` (v2 guardada, idem);
* ``network_block``: ``network_block`` -> ``network_block`` (lista de bloqueio de rede por IOC, contrato do agente
  ``docs/contratos/bloqueio-rede.md`` §1; desligada nos valores recomendados: prevenção de rede exige aceite explícito,
  e os bloqueios por detecção começam em auditoria; só a quem anuncia o tipo).

Content is stored fully explicit: :func:`normalise_content` overlays what the caller sends on the
recommended values (dicts merge, lists and scalars replace; ``null`` removes an optional limit) and
validates every part with the chunk mirrors of ``schemas.py`` and the pack rules of ``pack.py``.
The two types' flag sets are disjoint, so the device's ``feature_flags`` chunk is their union.

Field metadata (``GET /api/policy-types``) drives the console forms: label and help in pt-BR, input
type, recommended value, whether a deviation is "não recomendado" (``advisory``), whether a change
weakens protection or opens a blind spot (``risky``: always audited with the diff; it needs a second
administrator only when the tenant turned that on), which agent component the setting needs (``requires``)
and which systems apply it (``platforms``: ``linux``, ``windows``).

Secure by default (migration 0042): the recommended values, which every base policy and every new policy
start from, turn on every protection that is safe on a fleet; the few kept off are listed in
``docs/features/policies.md`` ("Padrões seguros") with the reason.
"""

import copy
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from openedr.policy import (
    behavior,
    device_control,
    disk_encryption,
    fim,
    firewall,
    network_block,
    pack,
    ransomguard,
    windows_scan_exclusions,
)
from openedr.policy.schemas import KNOWN_FLAGS, SELF_HEAL_MAX_PER_24H, UPDATING_DAYS, PolicyContentError, normalise

PolicyType = Literal[
    "threat_protection",
    "data_collection",
    "exclusions",
    "isolation",
    "file_integrity",
    "device_control",
    "firewall",
    "disk_encryption",
    "network_block",
]
TYPE_ORDER: tuple[str, ...] = (
    "threat_protection",
    "data_collection",
    "exclusions",
    "isolation",
    "file_integrity",
    "device_control",
    "firewall",
    "disk_encryption",
    "network_block",
)
TYPE_LABEL = {
    "threat_protection": "Proteção contra ameaças",
    "data_collection": "Coleta de dados e investigação",
    "exclusions": "Exclusões",
    "isolation": "Isolamento",
    "file_integrity": "Integridade de arquivos (FIM)",
    "device_control": "Controle de dispositivos",
    "firewall": "Firewall do host",
    "disk_encryption": "Criptografia de disco",
    "network_block": "Bloqueio de rede",
}
TYPE_DESCRIPTION = {
    "threat_protection": "Varredura em tempo real, resposta automática do sensor, varredura agendada, PUA, "
    "reputação na nuvem, atualização do agente e proteção contra ransomware.",
    "data_collection": "Telemetria enviada ao Data Lake, limites de dados e consultas agendadas.",
    "exclusions": "Caminhos, executáveis e hashes que a proteção ou a telemetria ignoram.",
    "isolation": "Destinos de rede que continuam acessíveis quando o dispositivo é isolado.",
    "file_integrity": "Servidores Windows: mudanças em arquivos, pastas e chaves do registro monitorados, com quem "
    "e qual processo mudou quando o agente sabe.",
    "device_control": "Acesso a pendrives, discos externos, unidades ópticas, celulares, Bluetooth e outros "
    "periféricos, por categoria, com exceções por identidade do hardware.",
    "firewall": "Padrões de entrada e saída e regras de rede impostas pelo agente (firewall nativo no Windows, "
    "nftables no Linux).",
    "disk_encryption": "BitLocker no Windows (com a guarda da senha de recuperação na plataforma) e conformidade "
    "LUKS no Linux.",
    "network_block": "Endereços e domínios maliciosos (IOC) que o agente bloqueia na rede, redes que nunca são "
    "bloqueadas e os limites dos bloqueios pedidos por detecção (Windows e Linux).",
}
# Server and workstation policies: each policy is for one kind of device (``compiler.device_type_of``).
DEVICE_TYPES: tuple[str, ...] = ("server", "workstation")
DEVICE_TYPE_LABEL = {"server": "Servidores", "workstation": "Estações de trabalho"}
# The device types each policy type exists for: FIM is a Windows Server feature
# (``compiler.WINDOWS_SERVER_ONLY_KINDS``).
TYPE_DEVICE_TYPES: dict[str, tuple[str, ...]] = {
    "threat_protection": DEVICE_TYPES,
    "data_collection": DEVICE_TYPES,
    "exclusions": DEVICE_TYPES,
    "isolation": DEVICE_TYPES,
    "file_integrity": ("server",),
    "device_control": DEVICE_TYPES,
    "firewall": DEVICE_TYPES,
    "disk_encryption": DEVICE_TYPES,
    "network_block": DEVICE_TYPES,
}
TYPE_CHUNKS = {
    "threat_protection": (
        "feature_flags",
        "antimalware",
        "av_reputation",
        "updating",
        "self_protection",
        "windows_scan_exclusions",
        "ransomguard",
        "behavior",
    ),
    "data_collection": ("feature_flags", "data_collection", "telemetry_pack"),
    "exclusions": ("allowlists",),
    "isolation": ("isolation_exceptions",),
    "file_integrity": ("fim",),
    "device_control": ("device_control",),
    "firewall": ("firewall_rules",),
    "disk_encryption": ("disk_encryption",),
    "network_block": ("network_block",),
}
CONTENT_KEYS = {
    "threat_protection": (
        "flags",
        "antimalware",
        "reputation",
        "updating",
        "self_protection",
        "ransomguard",
        "behavior",
    ),
    "data_collection": ("flags", "collection", "scheduled_queries"),
    "exclusions": ("allowlists",),
    "isolation": ("isolation_exceptions",),
    "file_integrity": ("fim",),
    "device_control": ("device_control",),
    "firewall": ("firewall_rules",),
    "disk_encryption": ("disk_encryption",),
    "network_block": ("network_block",),
}
TYPE_FLAGS = {
    "threat_protection": (
        "prevention.opt_in",
        "onaccess.enabled",
        "onaccess.block",
        "onaccess.process_termination",
        "response.kill_enabled",
        "response.kill_enforce",
        "isolation.auto_enabled",
        "response.container_isolation_enabled",
        "response.container_isolation_enforce",
        "response.network_block_enabled",
        "response.network_block_enforce",
        "response.process_isolation_enabled",
        "response.process_isolation_enforce",
        "windows.quarantine.auto",
        "amsi.enabled",
        "amsi.block",
    ),
    "data_collection": (
        "telemetry.tables.file_events",
        "telemetry.tables.network_connections",
        "telemetry.tables.dns_events",
    ),
}
# Membros Windows da varredura agendada (PR #137 do agente): guardados com a agenda, nunca no chunk antimalware
# compartilhado (um agente anterior recusa campos desconhecidos); ``compiler.antimalware_ref`` põe os ligados.
SCHEDULED_WINDOWS_OPTIONS = ("scan_memory", "scan_boot")
# Windows flags that versions stored before them do not carry (see ``normalise_content``).
WINDOWS_LATER_FLAGS = ("windows.quarantine.auto", "amsi.enabled", "amsi.block")
# Automatic containment of ONE container (Linux agent, ``isolate-container`` action of the rules; agent contract
# ``sensor_wire::container_isolation``): off by default in the agent too, so a version stored before them keeps
# omitting them (``normalise_content``) and compiles to the same chunk.
CONTAINER_LATER_FLAGS = ("response.container_isolation_enabled", "response.container_isolation_enforce")
# Resposta de rede das regras (contrato do agente bloqueio-rede.md §2.1: ``block-remote-ip``, PR #236; e
# ``isolate-process-network``, PR #238): desligadas no agente também, então uma versão guardada antes delas continua sem
# elas (``normalise_content``) e compila no mesmo chunk. A flag ``_enabled`` sozinha é a auditoria; a ``_enforce`` é de
# prevenção (exige ``prevention.opt_in``, ``openedr.prevention.PREVENTION_FLAGS``).
NETWORK_RESPONSE_LATER_FLAGS = (
    "response.network_block_enabled",
    "response.network_block_enforce",
    "response.process_isolation_enabled",
    "response.process_isolation_enforce",
)
# Agents from the integration of 2026-11-01 act on onaccess.block, response.kill_enforce,
# onaccess.process_termination and isolation.auto_enabled only when this flag is true in the same signed
# chunk; without it they detect and report. Versions stored before it existed already asked for whatever
# prevention they turn on, so they compile with the acceptance (``chunks_for``) and nothing is weakened.
PREVENTION_OPT_IN = "prevention.opt_in"
# SEGARK Labs phase 2 (contract C10): "Aplicar a inteligência da SEGARK na prevenção". Stored in the ``reputation``
# section, read by the platform's lookup only (``openedr.intel.feed.prevention_on``); the ``av_reputation`` chunk never
# carries it (the agent's schema is strict). Migration 0064 stored it off in every existing version; raw content
# without it reads as off.
INTEL_PREVENTION = "intel_prevention"
# Package defaults of release/flags-default.json (agent 6d152ee): "always" cannot be turned off by the
# cloud; "true" is on only when the cloud says true.
AGENT_FLAG_DEFAULTS = {
    "onaccess.enabled": "always",
    "telemetry.tables.process_events": "always",
    "telemetry.tables.account_events": "always",
    "telemetry.tables.security_policy_events": "always",
    "telemetry.tables.container_events": "always",
}
REQUIRES_LABEL = {"sensor": "Sensor eBPF", "onaccess": "Serviço on-access", "av": "Motor antivírus"}
# Contract §11 (chunk ``updating``): the agent's own day tokens.
UPDATING_WEEKDAYS = tuple(zip(UPDATING_DAYS, ("Dom", "Seg", "Ter", "Qua", "Qui", "Sex", "Sáb"), strict=True))
UPDATING_MODES = (("auto", "Automática"), ("scheduled", "Agendada"), ("paused", "Pausada"))
RANSOMGUARD_MODES = (
    ("off", "Desligado"),
    ("audit", "Auditar (audit): só alerta"),
    ("block", "Bloquear (block): contém o ataque"),
)
# Motor comportamental (agent contract comportamental.md §1): ``alert`` is reserved (phase L2/W2) and not offered.
BEHAVIOR_MODES = (
    ("off", "Desligado"),
    ("shadow", "Sombra (shadow): só observação, sem alerta nem resposta"),
)
# ML estático de ELF (Linux) e de PE (Windows), agent contracts ml-elf.md §2 e ml-pe.md §2.2. O PE não tem ``block``
# (o agente Windows recusaria o chunk). O ELF tem desde o incidente do Gunra (lab, 2026-12-09: o chunk sem ``ml`` deixou
# o ML desligado no host): ``block`` nega o exec só com o aceite de prevenção (sem ele o compilador manda ``alert``,
# ``compiler._ml_members``) e só quando o modelo assinado declara a faixa de bloqueio medida
# (``operating_points.block_measurable``); com o modelo publicado hoje (``block_measurable: false``) o agente alerta.
ML_MODES = (
    ("off", "Desligado"),
    ("report", "Relatório (report): calcula e registra, sem detecção"),
    ("alert", "Alerta (alert): detecção só de alerta, sem ação no host"),
)
ML_ELF_MODES = (
    *ML_MODES,
    (
        "block",
        "Bloqueio (block): nega o exec com o aceite de prevenção e um modelo com bloqueio medido; senão, alerta",
    ),
)
ML_MODE_VALUES = tuple(v for v, _ in ML_MODES)
# Os modos aceitos por tipo (o ELF tem ``block``; o PE nunca).
ML_MODES_BY_KIND = {"elf": tuple(v for v, _ in ML_ELF_MODES), "pe": ML_MODE_VALUES}
# O que cada sistema anuncia em ``<policy antimalwareMl>`` e a chave do chunk que ele aplica.
ML_KINDS = ("elf", "pe")
# PR D do agente (segark-edr-agent #225, docs/contratos/exec-elf-novo.md): ``antimalware.exec_gate``, o exec de um ELF
# novo e desconhecido espera um veredito (ML e reputação da nuvem, com prazo). Só vai no chunk de um agente que anuncia
# ``<policy execGate="1">`` (``compiler.exec_gate_announced``: o esquema do agente é estrito) e só quando difere do
# padrão (ausente = ``auto`` no agente). Modo efetivo no agente: ``auto`` = ``block_on_malicious`` com
# ``prevention.opt_in`` e ``off`` sem; os modos que bloqueiam viram ``alert`` sem o aceite.
EXEC_GATE_MODES = (
    ("auto", "Automático (recomendado): com o aceite de prevenção, nega o ELF novo que alguma fonte condena"),
    ("off", "Desligado: o exec não espera veredito"),
    ("alert", "Avaliação: só alerta o que o modo estrito negaria"),
    ("block_on_malicious", "Negar o condenado: o ELF novo desconhecido roda e é observado"),
    (
        "block_unknown_new",
        "Estrito (servidor endurecido, binários fechados): nega também o ELF novo que ninguém conhece",
    ),
)
EXEC_GATE_MODE_VALUES = tuple(v for v, _ in EXEC_GATE_MODES)
EXEC_GATE_ON_TIMEOUT = (
    ("allow", "Liberar e alertar (recomendado)"),
    ("block", "Negar (fail-closed): com a nuvem fora do ar nenhum ELF novo roda"),
)
EXEC_GATE_ON_TIMEOUT_VALUES = tuple(v for v, _ in EXEC_GATE_ON_TIMEOUT)
EXEC_GATE_NEW_WINDOW_S = (60, 604_800)
EXEC_GATE_CLOUD_TIMEOUT_MS = (100, 3000)
EXEC_GATE_DEFAULT = {"mode": "auto", "new_window_s": 3600, "cloud_timeout_ms": 1500, "on_timeout": "allow", "ml": True}
WEEKDAYS = (
    ("sunday", "Dom"),
    ("monday", "Seg"),
    ("tuesday", "Ter"),
    ("wednesday", "Qua"),
    ("thursday", "Qui"),
    ("friday", "Sex"),
    ("saturday", "Sáb"),
)
# (name, label, help, aggregated, default rate, default window) — 17_sensor_wire/data_collection.rs:44-100
TABLES: tuple[tuple[str, str, str, bool, int, int | None], ...] = (
    (
        "process_events",
        "Execuções de processo",
        "Cada execução, com linha de comando, usuário e pai.",
        False,
        200,
        None,
    ),
    ("file_events", "Atividade de arquivo", "Escrita, renomeação e remoção nos diretórios observados.", True, 200, 10),
    ("network_connections", "Conexões de rede", "Conexões TCP com destino e SNI do TLS (agregadas).", True, 200, 30),
    ("dns_events", "Consultas DNS", "Nomes consultados e respostas (agregadas).", True, 200, 10),
    ("account_events", "Contas locais", "Usuários e grupos locais criados ou removidos.", False, 50, None),
    ("security_policy_events", "Política de segurança", "Mudanças de SELinux e AppArmor.", False, 50, None),
    ("container_events", "Contêineres", "Contêineres iniciados ou vistos.", False, 50, None),
)
DEFAULT_FILE_PATHS = [
    "/etc/",
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
    "/lib/systemd/",
    "/usr/lib/systemd/",
    "/boot/",
    "/root/",
    "/var/spool/cron/",
    "/home/*/.ssh/",
]


def _recommended_tables() -> dict[str, dict[str, Any]]:
    tables: dict[str, dict[str, Any]] = {}
    for name, _label, _help, aggregated, rate, window in TABLES:
        cfg: dict[str, Any] = {"enabled": True, "datafeed": True, "max_rate_per_sec": rate}
        if aggregated:
            cfg["window_secs"] = window
        if name == "file_events":
            cfg["paths"] = list(DEFAULT_FILE_PATHS)
        tables[name] = cfg
    return tables


RECOMMENDED: dict[str, dict[str, Any]] = {
    "threat_protection": {
        "flags": {
            PREVENTION_OPT_IN: True,
            "onaccess.enabled": True,
            "onaccess.block": True,
            "onaccess.process_termination": True,
            "response.kill_enabled": True,
            "response.kill_enforce": True,
            # Off: no agent consumes it yet, and isolating a server on a false positive takes it off the network.
            "isolation.auto_enabled": False,
            # Off: containing a container on a false positive takes a service off the network; turn on the audit
            # first (what it would isolate), then enforce.
            "response.container_isolation_enabled": False,
            "response.container_isolation_enforce": False,
            # Off: bloquear o IP remoto ou cortar a rede do processo por um falso positivo derruba um serviço; nenhuma
            # regra do catálogo declara essas ações ainda. Comece pela auditoria (o que bloquearia ou isolaria).
            "response.network_block_enabled": False,
            "response.network_block_enforce": False,
            "response.process_isolation_enabled": False,
            "response.process_isolation_enforce": False,
            # On (0042): a malware file is moved to the encrypted vault (recoverable) after re-checking it.
            "windows.quarantine.auto": True,
            # AMSI on and blocking, as in the reference (Windows agents only; Linux ignores them).
            "amsi.enabled": True,
            "amsi.block": True,
        },
        "antimalware": {
            "v": 1,
            "scheduled": {
                "enabled": False,
                "name": "scheduled",
                "days": ["saturday"],
                "time": "02:00",
                "paths": ["/"],
                "exclusions": [],
                "scan_archives": False,
                "detect_puas": True,
                # Windows (PR #137 do agente): desligados; memória e boot só quando pedidos.
                "scan_memory": False,
                "scan_boot": False,
            },
            "on_demand_exclusions": [],
            "windows_on_demand_exclusions": [],
            "pua": {"enabled": True, "approved": []},
            # ML de ELF em bloqueio (incidente do Gunra, 2026-12-09; migração 0073 nas bases que estavam no padrão
            # antigo): nega o exec só com o aceite de prevenção e um modelo com faixa de bloqueio medida, senão alerta
            # (``ML_ELF_MODES``). O de PE continua desligado: ligar é decisão do administrador (report antes de alert).
            "ml": {"elf": {"mode": "block", "features": False}, "pe": {"mode": "off"}},
            # PR D do agente: guardado, nunca no chunk até o agente anunciar (``EXEC_GATE_MODES``).
            "exec_gate": dict(EXEC_GATE_DEFAULT),
        },
        # Cloud lookup ON, as in the reference: only SHA-256 hashes leave the host (contract §7.3).
        # ``intel_prevention`` (SEGARK Labs phase 2, C10; platform-only, never in the chunk): the SEGARK global feed
        # answers with a malware or PUA score instead of only alerting. On in new policies; versions stored before it
        # have it off (migration 0064).
        "reputation": {
            "v": 1,
            "lookup": {"enabled": True, "timeout_ms": 10_000, "max_lookups_per_sec": 50, "cache_entries": 10_000},
            INTEL_PREVENTION: True,
        },
        # As in the reference: the product is checked on every (hourly) run; content always is.
        "updating": {"schema": 1, "product": {"mode": "auto", "days": list(UPDATING_DAYS), "time": "03:00"}},
        # Tamper protection on (0042, secure default): uninstalling needs a maintenance token issued in the
        # console, and the kernel anti-tamper blocks (K5, agent docs/contratos/autorreparo-autoprotecao.md §3);
        # self-heal on (at most 1 per 24 h). Only agents that announce <selfHeal policySchema="2"> receive the last
        # three.
        "self_protection": {
            "v": 1,
            "uninstall_requires_token": True,
            "integrity_self_heal": True,
            "integrity_self_heal_max_per_24h": 1,
            "mode": "enforce",
            # agent contract §25.5: only agents announcing <selfHeal policySchema="3"> receive it
            "preload_guard": "enforce",
        },
        # On, blocking with rollback (0042, secure default); preventive snapshots stay off (disk/I/O).
        # Linux: block and rollback reach only agents with the safe engine (<policy ransomguardSafe="2">: package
        # managers never contained, system paths never rolled back); older agents get audit (compiler).
        "ransomguard": {**ransomguard.default(), "mode": "block", "rollback": True},
        # Shadow (owner's decision, 2026-11-29: "habilitar o behavior por padrão"): a new policy evaluates the rules
        # and reports observations, never an alert nor a response. Why: an exposed Linux honeypot went through SSH
        # brute force, cron/systemd/user/SSH-key persistence and the agent killed while the rules that cover all of
        # it sat off. Not alert: the engine-wide mode offers only off|shadow, and a rule reaches alert only by its
        # own promotion (routes_behavior_policy). Stored versions keep what they hold (migration 0051 froze off),
        # and a version without the section still means off (LEGACY_SECTIONS: the agent without the chunk).
        "behavior": {**behavior.default(), "mode": "shadow"},
    },
    "data_collection": {
        "flags": {
            "telemetry.tables.file_events": True,
            "telemetry.tables.network_connections": True,
            "telemetry.tables.dns_events": True,
        },
        "collection": {"v": 1, "tables": _recommended_tables()},
        "scheduled_queries": {"mode": "agent_default", "overrides": {}, "custom": []},
    },
    "exclusions": {
        "allowlists": {
            "v": 1,
            "onaccess_path_exclusions": [],
            "sha256_allow": [],
            "path_allow": [],
            "collection_exclusions": {"processes": [], "paths": []},
        }
    },
    "isolation": {"isolation_exceptions": {"v": 1, "exclusions": []}},
    # On (0042) with the agent's default rules: only Windows servers receive it (server policies only).
    "file_integrity": {
        "fim": {
            "v": 1,
            "enabled": True,
            "default_rules": True,
            "include": [],
            "exclude": [],
            "limits": dict(fim.DEFAULT_LIMITS),
        }
    },
    # Políticas de controle: desligadas (impor exige conhecer o parque: comece por audit num grupo piloto). Guardadas na
    # versão mais nova do esquema; o compilador rebaixa a quem não anuncia (compiler.device_control_ref/disk_...).
    "device_control": {"device_control": device_control.default()},
    "firewall": {"firewall_rules": firewall.default()},
    "disk_encryption": {"disk_encryption": disk_encryption.default()},
    # Bloqueio de rede (contrato do agente bloqueio-rede.md): desligado, sem entradas e com os bloqueios por detecção
    # desligados. Prevenção de rede é decisão explícita do administrador: comece em auditoria num grupo piloto (e os
    # bloqueios dinâmicos em auditoria antes de impor).
    "network_block": {"network_block": network_block.default()},
}
# Políticas de controle (docs/features/politicas-de-controle.md): uma seção cada, que é o chunk do agente.
CONTROL_TYPES = ("device_control", "firewall", "disk_encryption", "network_block")
# Optional numeric limits: absent = the agent's own configuration.
NULLABLE_PATHS = {("collection", "daily_upload_limit_mb"), ("collection", "journal_size_limit_mb")}


def recommended(policy_type: str) -> dict[str, Any]:
    return copy.deepcopy(RECOMMENDED[policy_type])


# What a stored version that predates a section means: the agent's behaviour without the chunk (frozen; the
# recommended values above may be stricter). ``chunks_for`` compiles a missing section to these.
LEGACY_SECTIONS: dict[str, dict[str, Any]] = {
    "reputation": {
        "v": 1,
        "lookup": {"enabled": True, "timeout_ms": 10_000, "max_lookups_per_sec": 50, "cache_entries": 10_000},
    },
    "updating": {"schema": 1, "product": {"mode": "auto", "days": list(UPDATING_DAYS), "time": "03:00"}},
    "self_protection": {
        "v": 1,
        "uninstall_requires_token": False,
        "integrity_self_heal": True,
        "integrity_self_heal_max_per_24h": 1,
        "mode": "audit",
    },
    "ransomguard": ransomguard.default(),
    "behavior": behavior.default(),
}


def legacy_section(name: str) -> dict[str, Any]:
    return copy.deepcopy(LEGACY_SECTIONS[name])


# ------------------------------------------------------------------------------ field metadata

_RISK_PROTECTION = (
    "Muda o que o agente faz nos dispositivos: a mudança fica na auditoria e, se a empresa exigir um segundo "
    "administrador, publicar espera a aprovação dele."
)
_RISK_BLIND = (
    "Cria pontos cegos: a inclusão fica na auditoria e, se a empresa exigir um segundo administrador, publicar "
    "espera a aprovação dele."
)
_RISK_ISOLATION = (
    "Abre caminhos de rede durante o isolamento: fica na auditoria e, se a empresa exigir um segundo "
    "administrador, publicar espera a aprovação dele."
)


def _f(path: list[str], label: str, help_: str, type_: str, **extra: Any) -> dict[str, Any]:
    field = {
        "path": path,
        "label": label,
        "help": help_,
        "type": type_,
        "advisory": False,
        "risky": False,
        "risky_note": None,
        "requires": [],
    }
    field.update(extra)
    return field


def _path_list(path: list[str], label: str, help_: str, max_items: int, **extra: Any) -> dict[str, Any]:
    extra.setdefault("placeholder", "/caminho/absoluto")
    return _f(path, label, help_, "path_list", max_items=max_items, **extra)


# K5 (agent docs/contratos/autorreparo-autoprotecao.md §3): the kernel anti-tamper modes.
TAMPER_MODES = (("audit", "Auditoria (só alerta)"), ("enforce", "Bloqueio"), ("off", "Desligada"))
# `no_effect` is what the operator reads next to a setting the agents of the fleet do not apply. It speaks of agent
# versions the operator can see on the device page, never of internal milestones, PRs, commits or wire names. A
# capability every supported agent has (from 3.2.0-dev.574, the minimum of platform 1.0.0: reputation, update
# schedule, self-protection and self-heal, RansomGuard, the behaviour engine on Linux and Windows, the ML mode, the
# Windows memory/boot scan and scan exclusions) has no note: a host that still lacks one shows it on its own policy
# page ("não anunciado"). Checked against the agent repository on 10/12/2026.
_NO_EFFECT_PRELOAD = (
    "Exige o agente 3.3.0-dev.745 ou mais novo (Linux). Os anteriores não protegem o arquivo; atualize o agente para "
    "aplicar."
)
# The exec gate reached the Linux agent in 3.3.0-dev.870 (commit eccba86, `<policy execGate="1">`); checked against the
# agent's origin/main on 10/12/2026.
_NO_EFFECT_EXEC_GATE = (
    "Exige o agente Linux 3.3.0-dev.870 ou mais novo. Os anteriores executam o ELF novo sem esperar o veredito; "
    "atualize o agente para aplicar."
)
_EXEC_GATE_RISKY_NOTE = (
    "O estrito nega todo ELF novo (até 1 h por padrão) que nenhuma fonte conhece como bom e que não seja de pacote do "
    "sistema: use só em servidores com binários fechados, depois de alguns dias em Avaliação, com a consulta "
    "de reputação ligada e exceções (sha256_allow, exclusões do on-access) para diretórios de deploy e CI."
)
_EXEC_GATE_FAIL_CLOSED_NOTE = (
    "Fail-closed: se a nuvem não responder no prazo (fora do ar, rede cortada), nenhum ELF novo roda no host. É um "
    "segundo aceite, além do modo estrito: confirme que o host tolera isso."
)
_ML_RISKY_NOTE = (
    "Em alerta, cada arquivo que o modelo julgar malicioso vira uma detecção; em bloqueio (só ELF, com o aceite de "
    "prevenção), o exec dele pode ser negado. Acompanhe o falso positivo num grupo piloto antes de ampliar."
)


def _sections() -> dict[str, list[dict[str, Any]]]:
    self_heal_on = {"path": ["self_protection", "integrity_self_heal"], "value": True}
    scheduled_on = {"path": ["antimalware", "scheduled", "enabled"], "value": True}
    reputation_on = {"path": ["reputation", "lookup", "enabled"], "value": True}
    updating_scheduled = {"path": ["updating", "product", "mode"], "value": "scheduled"}
    remote_on = {"path": ["ransomguard", "remote", "enabled"], "value": True}
    return {
        "threat_protection": [
            {
                "id": "onaccess",
                "label": "Varredura em tempo real (on-access)",
                "help": "O serviço on-access examina os arquivos quando são abertos, executados ou gravados, com o "
                "motor antivírus do agente.",
                "fields": [
                    _f(
                        ["flags", PREVENTION_OPT_IN],
                        "Prevenção ativa (aceite do cliente)",
                        "Ligado, o agente aplica o que esta política pede de prevenção: bloqueio on-access, kill das "
                        "regras, término de processo e isolamento automático. Desligado, as mesmas detecções só "
                        "geram alertas (modo detecção), útil para medir falsos positivos antes de bloquear. "
                        "Agentes anteriores a 01/11/2026 ignoram esta opção e seguem as demais.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        absent=True,
                    ),
                    _f(
                        ["flags", "onaccess.enabled"],
                        "Varredura em tempo real",
                        "O pacote do agente mantém o serviço on-access sempre ligado; a nuvem não consegue desligá-lo.",
                        "bool",
                        locked=True,
                        requires=["onaccess"],
                    ),
                    _f(
                        ["flags", "onaccess.block"],
                        "Bloquear o acesso a arquivos maliciosos",
                        "Ligado, o on-access responde aos eventos de permissão e impede a abertura do arquivo "
                        "detectado (libera se a análise passar do tempo limite). Desligado, só registra a detecção.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["onaccess", "av"],
                    ),
                    _f(
                        ["flags", "windows.quarantine.auto"],
                        "Windows: colocar malware em quarentena automaticamente",
                        "Após uma detecção de malware, confirma novamente a identidade, o hash e a análise com "
                        "conteúdo assinado antes de mover o arquivo para o cofre cifrado (recuperável). Ligado por "
                        "padrão; não arma o portão de arquivos. "
                        "Requer agente Windows com capacidade de quarentena; não tem efeito no Linux.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note="A captura remove arquivos detectados após confirmar uma cópia cifrada recuperável.",
                        absent=False,
                    ),
                    _f(
                        ["flags", "amsi.enabled"],
                        "Windows: analisar scripts pelo AMSI",
                        "O provedor AMSI do agente analisa, com o conteúdo antivírus assinado, os scripts que o "
                        "Windows entrega antes de executar (PowerShell, VBScript/JScript, macros VBA do Office, "
                        ".NET em memória), em processos de 64 e de 32 bits. Desligado, o provedor responde sem "
                        "analisar. Não tem efeito no Linux.",
                        "bool",
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        absent=True,
                    ),
                    _f(
                        ["flags", "amsi.block"],
                        "Windows: bloquear scripts maliciosos detectados pelo AMSI",
                        "Ligado, o script detectado não executa. Desligado, só registra a detecção (o script "
                        "roda). Um script que não pôde ser analisado nunca é dado como limpo nem bloqueado.",
                        "bool",
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        depends_on={"path": ["flags", "amsi.enabled"], "value": True},
                        absent=True,
                    ),
                    _f(
                        ["flags", "onaccess.process_termination"],
                        "Encerrar o processo ligado a uma detecção em tempo real",
                        "Quando o on-access detecta um arquivo malicioso, o sensor encerra o processo que o abriu ou "
                        "executou.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["onaccess", "sensor"],
                    ),
                ],
            },
            {
                "id": "runtime",
                "label": "Resposta automática do sensor",
                "help": "Ações que o sensor eBPF executa sozinho quando uma regra de comportamento dispara "
                "(por exemplo, reverse shell).",
                "fields": [
                    _f(
                        ["flags", "response.kill_enabled"],
                        "Executar as ações de encerramento das regras",
                        "Permite ao sensor executar as ações kill e kill-parent-tree definidas nas regras de detecção.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["sensor"],
                    ),
                    _f(
                        ["flags", "response.kill_enforce"],
                        "Encerrar de verdade (desligado = modo auditoria)",
                        "Ligado, o processo é encerrado. Desligado, o sensor só registra o que teria encerrado: use "
                        "para validar as regras antes de aplicar.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["sensor"],
                        depends_on={"path": ["flags", "response.kill_enabled"], "value": True},
                    ),
                    _f(
                        ["flags", "isolation.auto_enabled"],
                        "Isolar o dispositivo automaticamente em uma detecção (exige o aceite de prevenção)",
                        "Ligado, o agente isola o host sozinho só quando dispara uma regra de detecção que declara a "
                        "ação isolate-host (nenhuma regra do catálogo declara ainda). Vale o mesmo isolamento da ação "
                        "Isolar host da rede, com as mesmas exceções (as do dispositivo e as da política de "
                        "Isolamento). Depois de um isolamento automático, o agente espera 10 minutos antes de outro, "
                        "para não reisolar em laço o host que o operador liberou. Sem o aceite de prevenção, só "
                        "registra o que isolaria. A liberação é pela ação Liberar isolamento na página do dispositivo.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["sensor"],
                        no_effect="Os agentes anteriores à versão com o isolamento automático ignoram esta opção. "
                        "Para isolar um host nesses agentes, use a ação Isolar host da rede na página do dispositivo.",
                    ),
                    _f(
                        ["flags", "response.container_isolation_enabled"],
                        "Isolar automaticamente o contêiner do processo detectado (auditoria: registra o que isolaria)",
                        "Quando uma regra com a ação isolate-container dispara dentro de um contêiner, o sensor "
                        "registra o contêiner que isolaria. Só o host Linux com cgroup v2 atende. Para isolar de "
                        "verdade, ligue também a opção abaixo.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["sensor"],
                        absent=False,
                    ),
                    _f(
                        ["flags", "response.container_isolation_enforce"],
                        "Isolar de fato (exige o aceite de prevenção)",
                        "Ligado, o contêiner perde a rede (exceto loopback); o host e os outros contêineres não são "
                        "afetados. No Kubernetes o orquestrador pode recriar o pod, e a réplica nova não herda o "
                        "isolamento. A liberação é pela console (aba Contêineres do dispositivo).",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["sensor"],
                        absent=False,
                        depends_on={"path": ["flags", "response.container_isolation_enabled"], "value": True},
                    ),
                    _f(
                        ["flags", "response.network_block_enabled"],
                        "Bloquear o IP remoto da conexão detectada (auditoria: registra o que bloquearia)",
                        "Quando uma regra com a ação block-remote-ip dispara, o sensor registra o IP remoto que "
                        "bloquearia. Nenhuma regra do catálogo declara essa ação ainda: ligada, esta opção só age nas "
                        "regras que a declararem. Para bloquear de verdade, ligue também a opção abaixo.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["sensor"],
                        absent=False,
                    ),
                    _f(
                        ["flags", "response.network_block_enforce"],
                        "Bloquear de fato (exige o aceite de prevenção)",
                        "Ligado, o sensor pede o bloqueio do IP ao agente, com prazo, pela política de Bloqueio de "
                        "rede: vale o modo dos bloqueios por detecção dela (desligado ou em auditoria, nada é "
                        "bloqueado) e as redes que ela nunca bloqueia. O canal com a plataforma, o DNS e o próprio "
                        "host nunca são bloqueados. A liberação é pela ação Desbloquear IP na página do dispositivo.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["sensor"],
                        absent=False,
                        depends_on={"path": ["flags", "response.network_block_enabled"], "value": True},
                    ),
                    _f(
                        ["flags", "response.process_isolation_enabled"],
                        "Isolar a rede do processo detectado (auditoria: registra o que isolaria)",
                        "Quando uma regra com a ação isolate-process-network dispara, o sensor registra o grupo de "
                        "processos (cgroup v2: a unidade do systemd ou o escopo da sessão) cuja rede cortaria. Só o "
                        "host Linux atende. Nenhuma regra do catálogo declara essa ação ainda: ligada, esta opção só "
                        "age nas regras que a declararem. Para isolar de verdade, ligue também a opção abaixo.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["sensor"],
                        absent=False,
                    ),
                    _f(
                        ["flags", "response.process_isolation_enforce"],
                        "Isolar de fato (exige o aceite de prevenção)",
                        "Ligado, o grupo de processos perde a rede (o resto do host segue normal); o canal do agente "
                        "com a plataforma nunca é cortado.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["sensor"],
                        absent=False,
                        depends_on={"path": ["flags", "response.process_isolation_enabled"], "value": True},
                    ),
                ],
            },
            {
                "id": "scheduled",
                "label": "Varredura agendada",
                "help": "Varredura do disco no horário local do servidor, em prioridade ociosa de CPU e de disco, uma "
                "por vez; retoma depois de uma reinicialização. Início e fim aparecem no feed de varreduras.",
                "fields": [
                    _f(
                        ["antimalware", "scheduled", "enabled"],
                        "Fazer varredura agendada",
                        "Desligada por padrão: a varredura em tempo real e a reputação na nuvem já examinam cada "
                        "arquivo usado, e uma varredura completa pesa em disco e CPU dos servidores. Ligue em "
                        "estações ou em servidores com janela de manutenção. Desligada, a varredura fica suspensa "
                        "sem perder a configuração.",
                        "bool",
                        requires=["onaccess", "av"],
                    ),
                    _f(
                        ["antimalware", "scheduled", "days"],
                        "Dias da semana",
                        "Pelo menos um dia.",
                        "weekdays",
                        options=[{"value": v, "label": label} for v, label in WEEKDAYS],
                        depends_on=scheduled_on,
                    ),
                    _f(
                        ["antimalware", "scheduled", "time"],
                        "Horário",
                        "Hora local do servidor (HH:MM).",
                        "time",
                        depends_on=scheduled_on,
                    ),
                    _path_list(
                        ["antimalware", "scheduled", "paths"],
                        "Caminhos varridos",
                        "Caminhos absolutos; / varre o sistema inteiro.",
                        256,
                        depends_on=scheduled_on,
                    ),
                    _path_list(
                        ["antimalware", "scheduled", "exclusions"],
                        "Caminhos excluídos da varredura agendada",
                        "Caminhos absolutos que a varredura agendada não examina.",
                        256,
                        depends_on=scheduled_on,
                    ),
                    _f(
                        ["antimalware", "scheduled", "scan_archives"],
                        "Examinar o conteúdo de arquivos compactados",
                        "Mais completo e mais lento.",
                        "bool",
                        depends_on=scheduled_on,
                    ),
                    _f(
                        ["antimalware", "scheduled", "detect_puas"],
                        "Detectar PUAs na varredura agendada",
                        "Aplicativos potencialmente indesejados também são reportados nesta varredura.",
                        "bool",
                        depends_on=scheduled_on,
                    ),
                    _f(
                        ["antimalware", "scheduled", "scan_memory"],
                        "Windows: varrer também a memória dos processos",
                        "Antes dos arquivos, examina as regiões executáveis da memória de cada processo com o mesmo "
                        "motor e conteúdo antivírus (processos protegidos do sistema são pulados). Uma detecção na "
                        "memória é reportada; o processo não é encerrado. Não tem efeito no Linux.",
                        "bool",
                        depends_on=scheduled_on,
                        absent=False,
                    ),
                    _f(
                        ["antimalware", "scheduled", "scan_boot"],
                        "Windows: varrer também os setores de boot",
                        "Lê, só para leitura, o MBR (ou o MBR protetor e o cabeçalho GPT) e os setores iniciais das "
                        "partições de cada disco físico e os examina com o mesmo motor. Não tem efeito no Linux.",
                        "bool",
                        depends_on=scheduled_on,
                        absent=False,
                    ),
                ],
            },
            {
                "id": "pua",
                "label": "Aplicativos potencialmente indesejados (PUA)",
                "help": "Ferramentas legítimas que também servem a atacantes (scanners, mineradores, acesso remoto).",
                "fields": [
                    _f(
                        ["antimalware", "pua", "enabled"],
                        "Detectar PUAs",
                        "Liga a detecção de PUA no acesso e nas varreduras. Mudar esta opção esvazia o cache de "
                        "vereditos do agente.",
                        "bool",
                        advisory=True,
                        requires=["onaccess", "av"],
                    ),
                    _f(
                        ["antimalware", "pua", "approved"],
                        "PUAs autorizados",
                        "Nomes exatos de detecção que não devem ser reportados (até 256).",
                        "string_list",
                        max_items=256,
                        placeholder="Nome exato da detecção",
                    ),
                ],
            },
            {
                "id": "ml",
                "label": "Aprendizado de máquina (ML estático)",
                "help": "Um modelo assinado, entregue pelo canal de conteúdo, dá uma nota a cada executável que o "
                "motor examina. O ML nunca encerra processo nem põe em quarentena. No Linux, em Bloqueio, o exec de "
                "um ELF na faixa de bloqueio do modelo é negado, mas só com o aceite de prevenção desta política e "
                "só quando o modelo publicado declara essa faixa como medida; fora disso a nota vira detecção só de "
                "alerta (o modelo publicado hoje não declara: na prática, alerta). As exceções são as do antivírus "
                "(lista de permissão por SHA-256 e exclusões de caminho).",
                "fields": [
                    _f(
                        ["antimalware", "ml", "elf", "mode"],
                        "Linux: ML de executáveis ELF",
                        "Desligado: nada é calculado. Relatório: a nota vai como observação, sem detecção (use para "
                        "medir o falso positivo). Alerta: a nota acima do limiar do modelo vira detecção só de alerta "
                        "(o acesso é liberado). Bloqueio (recomendado): com o aceite de prevenção, o agente recebe "
                        "bloqueio e nega o exec na faixa de bloqueio do modelo, quando o modelo a declara medida; sem "
                        "o aceite, o agente recebe alerta.",
                        "enum",
                        options=[{"value": v, "label": label} for v, label in ML_ELF_MODES],
                        requires=["onaccess", "av"],
                        absent="off",
                        advisory=True,
                        risky=True,
                        risky_note=_ML_RISKY_NOTE,
                    ),
                    _f(
                        ["antimalware", "ml", "pe", "mode"],
                        "Windows: ML de executáveis PE",
                        "Desligado: o ML de PE não roda. Relatório: o serviço de decisão registra a nota no log do "
                        "agente, sem detecção. Alerta: a nota na faixa de alerta do modelo vira detecção só de alerta "
                        "(Windows/ML.Generic). Com a política em Desligado, o valor local do registro deixa de valer.",
                        "enum",
                        options=[{"value": v, "label": label} for v, label in ML_MODES],
                        requires=["av"],
                        absent="off",
                        risky=True,
                        risky_note=_ML_RISKY_NOTE,
                    ),
                    _f(
                        ["antimalware", "exec_gate", "mode"],
                        "Linux: ELF novo e desconhecido espera o veredito antes de executar",
                        "Um ELF gravado há pouco (fora de pacote do sistema) espera o ML e a reputação da nuvem antes "
                        "de rodar. Automático: com o aceite de prevenção, o que alguma fonte condena é negado; o "
                        "desconhecido roda e é observado. Avaliação: só alerta. Estrito: o desconhecido também é "
                        "negado — é o que barra uma amostra nova que ninguém conhece (o ML de ELF sozinho ainda não "
                        "bloqueia: o modelo publicado não tem faixa de bloqueio medida). Sem o aceite de prevenção, "
                        "os modos que negam só alertam.",
                        "enum",
                        options=[{"value": v, "label": label} for v, label in EXEC_GATE_MODES],
                        requires=["onaccess", "av"],
                        absent="auto",
                        risky=True,
                        risky_note=_EXEC_GATE_RISKY_NOTE,
                        no_effect=_NO_EFFECT_EXEC_GATE,
                    ),
                    _f(
                        ["antimalware", "exec_gate", "new_window_s"],
                        'Janela de "novo"',
                        "Idade máxima (maior entre mtime e ctime) para um ELF contar como novo.",
                        "int",
                        min=EXEC_GATE_NEW_WINDOW_S[0],
                        max=EXEC_GATE_NEW_WINDOW_S[1],
                        unit="s",
                        absent=EXEC_GATE_DEFAULT["new_window_s"],
                        no_effect=_NO_EFFECT_EXEC_GATE,
                    ),
                    _f(
                        ["antimalware", "exec_gate", "cloud_timeout_ms"],
                        "Prazo da reputação no exec",
                        "Quanto o exec do ELF novo espera a resposta da nuvem.",
                        "int",
                        min=EXEC_GATE_CLOUD_TIMEOUT_MS[0],
                        max=EXEC_GATE_CLOUD_TIMEOUT_MS[1],
                        unit="ms",
                        absent=EXEC_GATE_DEFAULT["cloud_timeout_ms"],
                        no_effect=_NO_EFFECT_EXEC_GATE,
                    ),
                    _f(
                        ["antimalware", "exec_gate", "on_timeout"],
                        "Sem veredito no prazo",
                        "O que fazer quando a nuvem não responde no prazo. Negar só vale no modo estrito.",
                        "enum",
                        options=[{"value": v, "label": label} for v, label in EXEC_GATE_ON_TIMEOUT],
                        absent="allow",
                        risky=True,
                        risky_note=_EXEC_GATE_FAIL_CLOSED_NOTE,
                        no_effect=_NO_EFFECT_EXEC_GATE,
                    ),
                    _f(
                        ["antimalware", "exec_gate", "ml"],
                        "ML de ELF antes do exec do novo",
                        "O ML de ELF roda no exec do ELF novo mesmo com o ML da política desligado.",
                        "bool",
                        absent=True,
                        no_effect=_NO_EFFECT_EXEC_GATE,
                    ),
                ],
            },
            {
                "id": "reputation",
                "label": "Reputação na nuvem",
                "help": "O agente consulta a plataforma sobre os arquivos executáveis e scripts que o motor examina: "
                "listas de bloqueio e permissão do administrador e detecções da frota. Só o SHA-256 sai do "
                "dispositivo (nunca caminho, nome, usuário ou processo). O acesso nunca espera a nuvem: um "
                "veredito de malware que chega depois gera a detecção e a quarentena em seguida.",
                "fields": [
                    _f(
                        ["reputation", "lookup", "enabled"],
                        "Consultar a reputação dos arquivos na nuvem",
                        "Desligado, o agente decide só com o motor local e com o bloqueio por hash da política.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["onaccess", "av"],
                    ),
                    _f(
                        ["reputation", "lookup", "timeout_ms"],
                        "Prazo de cada consulta",
                        "Varreduras agendadas e sob demanda esperam até este prazo; o acesso em tempo real nunca "
                        "espera.",
                        "int",
                        min=1000,
                        max=10_000,
                        unit="ms",
                        depends_on=reputation_on,
                    ),
                    _f(
                        ["reputation", "lookup", "max_lookups_per_sec"],
                        "Máximo de consultas por segundo",
                        "Teto por dispositivo; acima dele o agente decide só com o veredito local.",
                        "int",
                        min=1,
                        max=1000,
                        unit="consultas/s",
                        depends_on=reputation_on,
                    ),
                    _f(
                        ["reputation", "lookup", "cache_entries"],
                        "Hashes guardados no cache do agente",
                        "Cada veredito vale pelo prazo (TTL) que a plataforma devolve; 0 desliga o cache.",
                        "int",
                        min=0,
                        max=100_000,
                        unit="hashes",
                        depends_on=reputation_on,
                    ),
                    _f(
                        ["reputation", INTEL_PREVENTION],
                        "Aplicar a inteligência da SEGARK na prevenção",
                        "Ligado, um arquivo do pacote global de reputação da SEGARK (malware ou PUA confirmados "
                        "por um revisor do SEGARK Labs) recebe a nota de malware (10) ou de PUA (25) na consulta de "
                        "reputação, e o agente detecta e remedia como faz com as outras fontes da nuvem. Desligado, "
                        "ou com o pacote suspenso pela SEGARK, o pacote só gera alerta na plataforma. A permissão do "
                        "administrador sempre vence; em caminho de sistema o agente fica em somente detecção e o "
                        "disjuntor de quarentenas continua valendo.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        absent=False,
                        requires=["onaccess", "av"],
                        depends_on=reputation_on,
                    ),
                ],
            },
            {
                "id": "updating",
                "label": "Atualização do agente",
                "help": "O agente confere a atualização de hora em hora. O conteúdo antimalware (assinaturas, "
                "hashes, reputação, modelo) é atualizado em toda verificação, em qualquer modo; esta agenda vale "
                "só para a versão do próprio agente. O botão Atualizar agora, no dispositivo, antecipa a "
                "verificação e, no modo agendado, inclui a versão do agente.",
                "fields": [
                    _f(
                        ["updating", "product", "mode"],
                        "Atualização da versão do agente",
                        "Automática: confere a versão em toda verificação, como a referência. Agendada: só nos dias "
                        "e no horário abaixo (um horário perdido com o servidor desligado é cumprido na verificação "
                        "seguinte). Pausada: o agente fica na versão atual até a política mudar.",
                        "enum",
                        advisory=True,
                        options=[{"value": v, "label": label} for v, label in UPDATING_MODES],
                    ),
                    _f(
                        ["updating", "product", "days"],
                        "Dias da semana",
                        "Pelo menos um dia.",
                        "weekdays",
                        options=[{"value": v, "label": label} for v, label in UPDATING_WEEKDAYS],
                        depends_on=updating_scheduled,
                    ),
                    _f(
                        ["updating", "product", "time"],
                        "A partir de",
                        "Hora local do servidor (HH:MM). A versão é conferida na primeira verificação a partir deste "
                        "horário.",
                        "time",
                        depends_on=updating_scheduled,
                    ),
                ],
            },
            {
                "id": "self_protection",
                "label": "Autoproteção",
                "help": "Proteção contra adulteração: impede que o agente seja removido, parado ou alterado sem "
                "autorização (ligada por padrão).",
                "fields": [
                    _f(
                        ["self_protection", "uninstall_requires_token"],
                        "Exigir token para desinstalar",
                        "Ligado, o sensor-installer uninstall só remove o agente com um token de manutenção emitido "
                        "na console (página do dispositivo, só administradores, com MFA), válido por até 24 h e para "
                        "aquele dispositivo. Sem o token, a desinstalação sai sem mudar nada. Um usuário root ainda "
                        "consegue apagar os arquivos à mão; a remoção aparece como agente parado na console.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                    ),
                    _f(
                        ["self_protection", "integrity_self_heal"],
                        "Autorreparo",
                        "Ligado, quando a verificação de integridade (de hora em hora) acha um binário, unit ou "
                        "drop-in do agente adulterado, o agente se reinstala a partir do pacote assinado que guardou "
                        "na instalação (nunca do disco adulterado) e reinicia os serviços. Gera o alerta "
                        "SENSOR-SELF-HEALED (ou SENSOR-SELF-HEAL-FAILED). Configurações do administrador e do site "
                        "não são tocadas. Em hosts com atualização pelo gerenciador de pacotes (modo package), o "
                        "autorreparo não roda.",
                        "bool",
                        advisory=True,
                    ),
                    _f(
                        ["self_protection", "integrity_self_heal_max_per_24h"],
                        "Máximo de reparos em 24 horas",
                        "Cada reparo reinicia o agente; o teto evita laço de reinstalação. 0 desliga o autorreparo.",
                        "int",
                        min=0,
                        max=SELF_HEAL_MAX_PER_24H,
                        unit="reparos",
                        depends_on=self_heal_on,
                    ),
                    _f(
                        ["self_protection", "mode"],
                        "Proteção dos arquivos e processos do agente",
                        "Auditoria: registra e alerta (SENSOR-TAMPER-BLOCKED) quando outro processo tenta alterar, "
                        "apagar ou renomear arquivos do agente ou matá-lo, sem impedir. Bloqueio: nega essas "
                        "operações (no kernel, com BPF-LSM; sem ele, só a escrita pelo fanotify). Desligada: nada é "
                        "carregado. Um root com acesso ao kernel (módulo, desligar o LSM no boot) sempre consegue "
                        "contornar; o modelo de ameaça está na documentação.",
                        "enum",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        options=[{"value": v, "label": label} for v, label in TAMPER_MODES],
                    ),
                    _f(
                        ["self_protection", "preload_guard"],
                        "Proteção do /etc/ld.so.preload",
                        "O /etc/ld.so.preload faz toda execução do host carregar uma biblioteca: é a porta dos "
                        "rootkits de userland. Bloqueio: o kernel nega criar, escrever, trocar ou montar por cima "
                        "dele (vale só com a proteção acima também em Bloqueio); os gerenciadores de pacote passam e "
                        'geram o alerta baixo "Exceção da autoproteção usada"; apagar o arquivo sempre passa. Use '
                        "Auditoria nos hosts com ferramentas que gravam o arquivo fora dos pacotes (agentes de APM "
                        "como Dynatrace ou Datadog, automação com Ansible), ou emita um token de manutenção para a "
                        "janela da mudança.",
                        "enum",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        options=[{"value": v, "label": label} for v, label in TAMPER_MODES],
                        no_effect=_NO_EFFECT_PRELOAD,
                    ),
                ],
            },
            {
                "id": "ransomguard",
                "label": "Proteção contra ransomware (RansomGuard)",
                "help": "O serviço on-access reconhece um programa (ou um cliente de compartilhamento SMB) cifrando ou "
                "destruindo arquivos em sequência, guarda cópias dos arquivos antes de cada alteração e, no modo "
                "bloquear, contém o ataque e desfaz as alterações. Ligado por padrão em bloquear, com rollback. No "
                "Linux, bloquear só vale para agentes com o motor seguro (que anunciam ransomguardSafe=2): agente "
                'anterior recebe auditar, sem rollback, até ser atualizado ("Bloqueio desativado neste host até '
                'atualizar o agente" na página do dispositivo).',
                "fields": [
                    _f(
                        ["ransomguard", "mode"],
                        "Modo",
                        "Desligado: o motor não avalia nada. Auditar: detecta e alerta, sem contenção. Bloquear: "
                        "contém o grupo de ataque (e o cliente remoto) e, com o rollback ligado, restaura os arquivos. "
                        "Recomendado: bloquear. Para só alertar nesta política (por exemplo, num grupo piloto ou "
                        "onde houver programa legítimo que reescreve arquivos em massa ainda sem exclusão), escolha "
                        "auditar. Gerenciadores de pacotes e ferramentas de manutenção do sistema (dpkg, apt, rpm, "
                        "dnf, yum, zypper, pacman, snap, flatpak e afins) nunca são contidos.",
                        "enum",
                        advisory=True,
                        options=[{"value": v, "label": label} for v, label in RANSOMGUARD_MODES],
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                        requires=["onaccess"],
                    ),
                    _f(
                        ["ransomguard", "rollback"],
                        "Desfazer as alterações (rollback)",
                        "No modo bloquear, depois da contenção restaura os arquivos alterados a partir das cópias e "
                        "remove os que o ataque criou. Sem efeito em auditar. No Linux só restaura dados de usuário: "
                        "nunca toca caminhos do sistema (/usr, /lib*, /bin, /sbin, /boot, /etc, /var/lib/dpkg, "
                        "/var/lib/apt, /var/lib/rpm e afins, /var/cache, /var/tmp/dracut*, árvores de sistema de "
                        "contêineres) nem o que um gerenciador de pacotes escreveu.",
                        "bool",
                        advisory=True,
                        risky=True,
                        risky_note=_RISK_PROTECTION,
                    ),
                    _f(
                        ["ransomguard", "windows", "short_files"],
                        "Janela curta: arquivos",
                        "Arquivos transformados dentro da janela curta que confirmam o ataque.",
                        "int",
                        min=1,
                        max=1000,
                        unit="arquivos",
                    ),
                    _f(
                        ["ransomguard", "windows", "short_secs"],
                        "Janela curta: duração",
                        "Duração da janela curta.",
                        "int",
                        min=1,
                        max=3600,
                        unit="s",
                    ),
                    _f(
                        ["ransomguard", "windows", "long_files"],
                        "Janela longa: arquivos",
                        "Arquivos transformados dentro da janela longa que confirmam um ataque lento. No mínimo o "
                        "número da janela curta.",
                        "int",
                        min=1,
                        max=100_000,
                        unit="arquivos",
                    ),
                    _f(
                        ["ransomguard", "windows", "long_hours"],
                        "Janela longa: duração",
                        "Duração da janela longa (até 7 dias); não pode ser menor que a janela curta.",
                        "int",
                        min=1,
                        max=168,
                        unit="h",
                    ),
                    _f(
                        ["ransomguard", "backup", "max_file_mb"],
                        "Cópia: tamanho máximo por arquivo",
                        "Arquivos maiores não ganham cópia e não podem ser restaurados.",
                        "int",
                        min=1,
                        max=16384,
                        unit="MiB",
                    ),
                    _f(
                        ["ransomguard", "backup", "ttl_min"],
                        "Cópia: tempo de vida",
                        "Por quanto tempo uma cópia fica guardada sem detecção (as de uma detecção ficam até a "
                        "liberação).",
                        "int",
                        min=1,
                        max=1440,
                        unit="min",
                    ),
                    _f(
                        ["ransomguard", "backup", "quota_permille"],
                        "Cópia: cota do sistema de arquivos",
                        "Teto das cópias em milésimos do sistema de arquivos; vale o menor entre este e o teto em GiB.",
                        "int",
                        min=1,
                        max=500,
                        unit="‰",
                    ),
                    _f(
                        ["ransomguard", "backup", "quota_max_gb"],
                        "Cópia: teto absoluto",
                        "Teto das cópias em GiB; vale o menor entre este e a cota em ‰.",
                        "int",
                        min=1,
                        max=4096,
                        unit="GiB",
                    ),
                    _f(
                        ["ransomguard", "backup", "memory_mb"],
                        "Cópia: buffer em memória (Windows)",
                        "Memória usada para as cópias antes de irem ao disco. Só agentes Windows.",
                        "int",
                        min=16,
                        max=4096,
                        unit="MiB",
                    ),
                    _f(
                        ["ransomguard", "backup", "preventive_snapshot"],
                        "Snapshot preventivo",
                        "Ao virar suspeito, tira um snapshot do volume (btrfs/ZFS no Linux, VSS no Windows) quando o "
                        "sistema de arquivos permite.",
                        "bool",
                    ),
                    _path_list(
                        ["ransomguard", "exclusions", "path_prefixes"],
                        "Caminhos excluídos",
                        "Prefixos absolutos que a proteção ignora (ex.: o destino de um backup que cifra). Nunca a "
                        "raiz; sem '..'.",
                        ransomguard.MAX_PATH_PREFIXES,
                        placeholder="/srv/backup/",
                        risky=True,
                        risky_note=_RISK_BLIND,
                    ),
                    _f(
                        ["ransomguard", "exclusions", "allow_thumbprints"],
                        "Programas liberados (thumbprints)",
                        'A "segunda chance" de um falso positivo: o thumbprint (SHA-256 em hex minúsculo) de um '
                        "programa liberado. Uma detecção só é suprimida quando todos os programas do grupo estão "
                        "liberados.",
                        "sha256_list",
                        max_items=ransomguard.MAX_THUMBPRINTS,
                        risky=True,
                        risky_note=_RISK_BLIND,
                    ),
                    _path_list(
                        ["ransomguard", "canary_dirs"],
                        "Diretórios com arquivos-isca",
                        "Diretórios absolutos onde o agente semeia arquivos-isca: qualquer alteração neles confirma o "
                        "ataque na hora.",
                        ransomguard.MAX_CANARY_DIRS,
                        placeholder="/srv/compartilhado",
                    ),
                    _f(
                        ["ransomguard", "remote", "enabled"],
                        "Atribuir ao cliente remoto",
                        "Atribui a escrita feita pelo servidor de arquivos (SMB/Samba) ao endereço do cliente, que "
                        "passa a ser o grupo de ataque.",
                        "bool",
                    ),
                    _f(
                        ["ransomguard", "remote", "block_ip"],
                        "Bloquear o IP do cliente",
                        "No modo bloquear, bloqueia o endereço do cliente no host (Linux: pelo serviço de isolamento).",
                        "bool",
                        depends_on=remote_on,
                    ),
                    _f(
                        ["ransomguard", "remote", "drop_session"],
                        "Derrubar a sessão do cliente",
                        "No modo bloquear, encerra a sessão de compartilhamento do cliente.",
                        "bool",
                        depends_on=remote_on,
                    ),
                    _f(
                        ["ransomguard", "remote", "block_ttl_min"],
                        "Duração do bloqueio do IP",
                        "Depois deste prazo a regra sai sozinha; a ação Liberar, no alerta, tira antes.",
                        "int",
                        min=1,
                        max=43200,
                        unit="min",
                        depends_on=remote_on,
                    ),
                    _f(
                        ["ransomguard", "remote", "never_block"],
                        "Endereços nunca bloqueados",
                        "IPs ou redes (CIDR) que nunca são bloqueados: servidores de backup, a própria plataforma.",
                        "ip_list",
                        max_items=ransomguard.MAX_NEVER_BLOCK,
                        placeholder="10.0.0.0/8",
                        risky=True,
                        risky_note=_RISK_BLIND,
                        depends_on=remote_on,
                    ),
                ],
            },
            {
                "id": "behavior",
                "label": "Motor comportamental (modo sombra)",
                "help": "O agente reconhece sequências de comportamento suspeito no host (por exemplo, um arquivo "
                "baixado, tornado executável e executado) com o pacote de regras assinado que vai no agente. No modo "
                "sombra cada detecção chega como observação, só para medir o falso positivo de cada regra: nunca "
                "abre detecção, caso nem incidente e nada é feito no host (sem encerrar processo, bloquear ou pôr em "
                "quarentena). As observações aparecem no dispositivo (aba Eventos) com a regra, a gravidade, a "
                "confiança, o ATT&CK e a cadeia passo a passo.",
                "fields": [
                    _f(
                        ["behavior", "mode"],
                        "Modo",
                        "Desligado: o motor não avalia nada (custo zero no sensor). Sombra: avalia e relata "
                        "observações, sem alerta e sem resposta. Recomendado: sombra (padrão das políticas novas desde "
                        "29/11/2026); acompanhe a contagem por regra e cale uma regra ruidosa pelo kill-switch abaixo "
                        "antes de promovê-la a alerta.",
                        "enum",
                        # Advisory since shadow is the recommended value: a policy left off shows "Não recomendado"
                        # (with "Restaurar recomendado"). Not risky: the shadow only observes (no second approval).
                        advisory=True,
                        options=[{"value": v, "label": label} for v, label in BEHAVIOR_MODES],
                        requires=["sensor"],
                    ),
                    _f(
                        ["behavior", "disabled_rules"],
                        "Regras desligadas (kill-switch)",
                        "Ids das regras que o motor ignora, sem pacote novo (OEDR-BHV-0001 a OEDR-BHV-9999, até "
                        f"{behavior.MAX_DISABLED_RULES}). Use para calar uma regra ruidosa: ela deixa de alimentar "
                        "estado e de emitir na próxima política aplicada. Um id que o pacote do agente não tem é "
                        "aceito e contado no status.",
                        "string_list",
                        max_items=behavior.MAX_DISABLED_RULES,
                        placeholder="OEDR-BHV-0001",
                        requires=["sensor"],
                    ),
                ],
            },
            {
                "id": "on_demand",
                "label": "Varredura sob demanda",
                "help": "Varreduras pedidas pela console (ação Varrer agora).",
                "fields": [
                    _path_list(
                        ["antimalware", "on_demand_exclusions"],
                        "Caminhos excluídos da varredura sob demanda",
                        "Caminhos absolutos; diretórios de sistema (/, /usr, /etc…) são recusados.",
                        256,
                    ),
                    _f(
                        ["antimalware", "windows_on_demand_exclusions"],
                        "Exclusões da varredura sob demanda (Windows)",
                        "Valem para as varreduras sob demanda e agendadas dos agentes Windows. C:\\Pasta\\ (com \\ "
                        "final) exclui um diretório; D:\\db\\dados.mdf, um arquivo; *.vhdx, um nome em qualquer pasta. "
                        "Aceita %ProgramData%, %ProgramFiles%, %SystemRoot% e outras variáveis da máquina, e * e ? "
                        "dentro de um nível. São recusados a raiz do drive, Windows, System32, Tasks, Program Files, "
                        "ProgramData, Users, cada perfil e suas pastas (AppData, Temp, Inicializar, Downloads…), "
                        "curingas nessas pastas ou no lugar delas, curingas de nome sem extensão literal e "
                        "executáveis ou scripts (*.exe, *.py, explorer.exe; o arquivo de paginação vai pelo caminho, "
                        "C:\\pagefile.sys).",
                        "windows_path_list",
                        max_items=windows_scan_exclusions.MAX_PATTERNS,
                        placeholder="C:\\Pasta\\ ou *.vhdx",
                        risky=True,
                        risky_note=_RISK_BLIND,
                    ),
                ],
            },
        ],
        "data_collection": [
            {
                "id": "telemetry",
                "label": "Telemetria para o Data Lake",
                "help": "Cada tabela só sai do sensor se a unidade local, a flag e esta configuração deixarem.",
                "fields": [
                    *(
                        _f(
                            ["flags", f"telemetry.tables.{name}"],
                            f"Liberar: {label.lower()}",
                            f"Flag verificada que deixa a tabela {name} sair do sensor. Desligada, a tabela não sai "
                            "mesmo que esteja ativa abaixo.",
                            "bool",
                            advisory=True,
                            requires=["sensor"],
                        )
                        for name, label, *_ in TABLES
                        if name in ("file_events", "network_connections", "dns_events")
                    ),
                    _f(
                        ["collection", "tables"],
                        "Tabelas de telemetria",
                        "Ativa = a tabela é coletada (desligar não liga o que outra camada desligou). Enviar ao Data "
                        "Lake desligado mantém a tabela só no dispositivo (journal e Live Discover). Taxa = teto de "
                        "linhas por segundo; janela = agregação em segundos.",
                        "telemetry_tables",
                        advisory=True,
                        requires=["sensor"],
                        tables=[
                            {
                                "name": name,
                                "label": label,
                                "help": help_,
                                "aggregated": aggregated,
                                "default_rate": rate,
                                "default_window_secs": window,
                                "has_paths": name == "file_events",
                                "flag": f"telemetry.tables.{name}",
                                "flag_default": AGENT_FLAG_DEFAULTS.get(f"telemetry.tables.{name}", "true"),
                            }
                            for name, label, help_, aggregated, rate, window in TABLES
                        ],
                    ),
                    _path_list(
                        ["collection", "tables", "file_events", "paths"],
                        "Diretórios observados (atividade de arquivo)",
                        "Prefixos de diretório (terminados em /) ou caminhos absolutos; * casa um componente "
                        "(/home/*/.ssh/). Até 128.",
                        128,
                        requires=["sensor"],
                    ),
                ],
            },
            {
                "id": "limits",
                "label": "Limites de dados",
                "help": "Tetos aplicados pelo próprio agente.",
                "fields": [
                    _f(
                        ["collection", "daily_upload_limit_mb"],
                        "Cota diária de envio",
                        "A telemetria para ao atingir a cota (menos a reserva para alertas). Vazio = valor do "
                        "agentd.json do dispositivo.",
                        "int",
                        nullable=True,
                        min=100,
                        max=4_000_000,
                        unit="MB",
                    ),
                    _f(
                        ["collection", "journal_size_limit_mb"],
                        "Tamanho máximo do journal local por tabela",
                        "Histórico guardado no dispositivo para o Live Discover. Vazio = valor do agentd.json (1 GiB).",
                        "int",
                        nullable=True,
                        min=64,
                        max=65_536,
                        unit="MB",
                    ),
                ],
            },
            {
                "id": "queries",
                "label": "Consultas agendadas",
                "help": "O agente Linux traz 109 consultas (persistência, execução, rede, privilégios, evasão, "
                "inventário, conformidade, contêineres) e o agente Windows traz 12 (persistência no registro, "
                "serviços, tarefas agendadas e WMI, programas instalados, sessões), com resultado no Data Lake.",
                "fields": [
                    _f(
                        ["scheduled_queries"],
                        "Pacote de consultas agendadas",
                        "Pacote padrão do agente: nada é enviado e cada agente roda o pacote embutido. Personalizado: "
                        "a plataforma envia a cada dispositivo o pacote do seu sistema (Linux ou Windows) com as suas "
                        "escolhas (ativar, intervalo) e as consultas próprias daquele sistema, até "
                        f"{pack.MAX_PACK_QUERIES} por sistema. O agente confere cada SQL; se recusar uma, a política "
                        "inteira é rejeitada e o dispositivo continua na anterior.",
                        "scheduled_queries",
                    )
                ],
            },
        ],
        "exclusions": [
            {
                "id": "onaccess",
                "label": "Exclusões da proteção",
                "help": "O que a varredura em tempo real não examina ou sempre permite.",
                "fields": [
                    _path_list(
                        ["allowlists", "onaccess_path_exclusions"],
                        "Diretórios ignorados pela varredura em tempo real",
                        "Prefixos de diretório: /opt/app cobre /opt/app/…, não /opt/app2. Diretórios de sistema "
                        "(/, /usr, /etc, /tmp…) são recusados.",
                        4096,
                        risky=True,
                        risky_note=_RISK_BLIND,
                        requires=["onaccess"],
                    ),
                    _path_list(
                        ["allowlists", "path_allow"],
                        "Arquivos permitidos (caminho exato)",
                        "O on-access permite estes arquivos, mesmo que a reputação diga o contrário.",
                        4096,
                        risky=True,
                        risky_note=_RISK_BLIND,
                        requires=["onaccess"],
                    ),
                    _f(
                        ["allowlists", "sha256_allow"],
                        "Arquivos permitidos (SHA-256)",
                        "Hashes SHA-256 em hexadecimal minúsculo; vencem a reputação.",
                        "sha256_list",
                        max_items=4096,
                        risky=True,
                        risky_note=_RISK_BLIND,
                        requires=["onaccess"],
                        placeholder="64 caracteres hexadecimais",
                    ),
                ],
            },
            {
                "id": "collection",
                "label": "Exclusões da telemetria",
                "help": "O sensor não exporta telemetria destes itens; a detecção continua vendo tudo.",
                "fields": [
                    _f(
                        ["allowlists", "collection_exclusions", "processes"],
                        "Executáveis sem telemetria",
                        "Caminho exato do executável (por exemplo /usr/sbin/backup-agent).",
                        "string_list",
                        max_items=4096,
                        risky=True,
                        risky_note=_RISK_BLIND,
                        requires=["sensor"],
                        placeholder="/usr/sbin/programa",
                    ),
                    _path_list(
                        ["allowlists", "collection_exclusions", "paths"],
                        "Caminhos sem telemetria",
                        "Prefixos de diretório cuja atividade não é exportada.",
                        4096,
                        risky=True,
                        risky_note=_RISK_BLIND,
                        requires=["sensor"],
                    ),
                ],
            },
        ],
        "isolation": [
            {
                "id": "exceptions",
                "label": "Exceções de isolamento",
                "help": "Somam-se às exceções do isolation.json do dispositivo e às da ação de isolamento.",
                "fields": [
                    _f(
                        ["isolation_exceptions", "exclusions"],
                        "Destinos permitidos com o dispositivo isolado",
                        "CIDR com prefixo mínimo /16 (IPv4) ou /48 (IPv6), sem faixas reservadas; direção e portas "
                        "TCP/UDP opcionais (sem portas = todas). Até 512 regras e 64 portas por regra.",
                        "isolation_rules",
                        max_items=512,
                        risky=True,
                        risky_note=_RISK_ISOLATION,
                        options=[
                            {"value": "both", "label": "Entrada e saída"},
                            {"value": "inbound", "label": "Entrada"},
                            {"value": "outbound", "label": "Saída"},
                        ],
                    )
                ],
            }
        ],
        "file_integrity": _fim_sections(),
        "device_control": _device_control_sections(),
        "firewall": _firewall_sections(),
        "disk_encryption": _disk_encryption_sections(),
        "network_block": _network_block_sections(),
    }


_FIM_RULE_HELP = (
    "Arquivo: C:\\Pasta, %SystemRoot%\\System32\\drivers ou %UserProfile%\\… (todos os perfis); * e ? valem "
    "dentro de um nível. Registro: HKLM\\…, HKCU\\… (todos os usuários), HKU\\<SID>\\… ou HKCR\\…, com nomes "
    "literais. Recursivo inclui as subpastas/subchaves; sem recursão, só o item e os filhos diretos. A regra mais "
    "específica vence; no empate, a exclusão."
)


def _fim_sections() -> list[dict[str, Any]]:
    on = {"path": ["fim", "enabled"], "value": True}
    return [
        {
            "id": "fim",
            "label": "Monitoramento de integridade (FIM)",
            "help": "Só em servidores Windows (Windows Server e controladores de domínio): o agente lê o diário USN do "
            "NTFS e as notificações do registro, grava cada mudança localmente e envia ao feed fim_events. Estações "
            "de trabalho não recebem esta política.",
            "fields": [
                _f(
                    ["fim", "enabled"],
                    "Monitorar a integridade de arquivos e do registro",
                    "Ligado por padrão: o agente monitora as regras padrão (se marcadas) e as inclusões abaixo, "
                    "dentro dos limites de eventos por segundo.",
                    "bool",
                    advisory=True,
                ),
                _f(
                    ["fim", "default_rules"],
                    "Usar as regras padrão do agente",
                    "Binários e drivers do sistema, inicialização (BCD), serviços, chaves Run/RunOnce, tarefas "
                    "agendadas, Winlogon/LSA/AppInit/IFEO, hosts, scripts de GPO e raízes do IIS.",
                    "bool",
                    advisory=True,
                    depends_on=on,
                ),
                _f(
                    ["fim", "include"],
                    "Inclusões",
                    _FIM_RULE_HELP + " Alertar marca os registros da regra como alerta.",
                    "fim_rules",
                    max_items=fim.MAX_INCLUDE,
                    allow_alert=True,
                    depends_on=on,
                ),
                _f(
                    ["fim", "exclude"],
                    "Exclusões",
                    _FIM_RULE_HELP,
                    "fim_rules",
                    max_items=fim.MAX_EXCLUDE,
                    allow_alert=False,
                    depends_on=on,
                ),
                _f(
                    ["fim", "limits", "max_events_per_sec"],
                    "Máximo de eventos por segundo",
                    "Acima do teto o agente resume o excesso num registro fim_overflow em vez de gravar cada mudança.",
                    "int",
                    min=fim.EVENTS_PER_SEC_RANGE[0],
                    max=fim.EVENTS_PER_SEC_RANGE[1],
                    unit="eventos/s",
                    depends_on=on,
                ),
                _f(
                    ["fim", "limits", "hash_max_bytes"],
                    "Tamanho máximo para calcular o SHA-256",
                    "Arquivos até este tamanho recebem o SHA-256 depois da mudança; 0 desliga o hash.",
                    "int",
                    min=0,
                    max=fim.HASH_MAX_BYTES_CAP,
                    unit="bytes",
                    depends_on=on,
                ),
                _f(
                    ["fim", "limits", "store_max_records"],
                    "Registros guardados no dispositivo",
                    "Teto do banco local; os registros mais antigos já enviados saem primeiro.",
                    "int",
                    min=fim.STORE_RECORDS_RANGE[0],
                    max=fim.STORE_RECORDS_RANGE[1],
                    unit="registros",
                    depends_on=on,
                ),
            ],
        }
    ]


# ------------------------------------------------------------------------------ políticas de controle
# docs/features/politicas-de-controle.md §2: tipos compostos novos dos formulários (device_exceptions,
# device_category_defaults, firewall_rules_list, localized_messages); os nomes dos campos são os do chunk do agente.

_RISK_DEVICE = (
    "Muda o acesso a periféricos nos dispositivos (pode bloquear pendrives e celulares em uso ou liberar o que estava "
    "bloqueado): fica na auditoria e, se a empresa exigir um segundo administrador, publicar espera a aprovação dele."
)
_RISK_FIREWALL = (
    "Muda o que a rede dos dispositivos aceita (uma regra errada derruba serviços; o canal do agente com a "
    "plataforma nunca é bloqueado): fica na auditoria e, se a empresa exigir um segundo administrador, publicar "
    "espera a aprovação dele."
)
_RISK_DISK = (
    "Liga ou muda a criptografia dos discos (o agente só cifra depois de guardar a senha de recuperação na "
    "plataforma): fica na auditoria e, se a empresa exigir um segundo administrador, publicar espera a aprovação dele."
)
DEVICE_CATEGORY_LABEL = {
    "removable_storage": "Armazenamento removível (pendrive, cartão SD, disco USB)",
    "optical": "Unidades ópticas e de disquete",
    "portable_devices": "Dispositivos portáteis (celulares e câmeras, MTP/PTP)",
    "bluetooth": "Adaptadores e periféricos Bluetooth",
    "wireless_network": "Adaptadores de rede sem fio adicionais e modems USB",
    "bluetooth_file_transfer": "Bluetooth: troca de arquivos e rede pessoal (OBEX, PAN)",
    "usb_other": "Outras interfaces USB (nunca teclado, mouse ou hub)",
    "printer": "Impressoras locais (USB)",
    "imaging": "Captura de imagem (scanner, webcam)",
    "encrypted_removable_storage": "Armazenamento removível criptografado (BitLocker To Go / LUKS)",
}
DEVICE_ACCESS_OPTIONS = [
    {"value": "allow", "label": "Permitir"},
    {"value": "read_only", "label": "Somente leitura"},
    {"value": "block", "label": "Bloquear"},
]
# The v2 schemas reached the agent in 3.3.0-dev.819 (device_control) and 3.3.0-dev.817 (disk_encryption); checked in
# the agent repository on 10/12/2026 (commits 1f500a5 and 3a56ab2).
_DC_NO_V2 = (
    "Exige o agente Windows 3.3.0-dev.819 ou mais novo. No Linux e nos anteriores, a política chega sem as categorias "
    "novas, sem as exceções por padrão de série, classe USB, endereço Bluetooth ou prazo e sem os textos por idioma "
    "(nesses itens ela pode ficar mais restritiva)."
)
_DE_NO_V2 = "Exige o agente 3.3.0-dev.817 ou mais novo (Windows). Os anteriores aplicam a política sem esta opção."
LANGUAGES = [
    {"value": "pt-BR", "label": "Português"},
    {"value": "en", "label": "Inglês"},
    {"value": "es", "label": "Espanhol"},
]


def _device_categories(defaults: bool) -> list[dict[str, Any]]:
    """As categorias do campo (``v2``: só agentes que anunciam a v2 aplicam; ``read_only``: o nível existe). Nos
    padrões entra também ``encrypted_removable_storage`` (v2), que não é categoria de exceção."""
    keys = [*device_control.CATEGORIES, *(("encrypted_removable_storage",) if defaults else ())]
    return [
        {
            "value": c,
            "label": DEVICE_CATEGORY_LABEL[c],
            "v2": c not in device_control.CATEGORIES_V1,
            "read_only": c in device_control.READ_ONLY_CATEGORIES or c == "encrypted_removable_storage",
        }
        for c in keys
    ]


def _device_control_sections() -> list[dict[str, Any]]:
    return [
        {
            "id": "device_control",
            "label": "Controle de dispositivos",
            "help": "O mesmo esquema vale no Windows e no Linux; cada agente informa no status o que consegue impor "
            "e o que fica só em auditoria. Categoria sem valor = permitir.",
            "fields": [
                _f(
                    ["device_control", "mode"],
                    "Modo",
                    "Auditoria só reporta o que seria bloqueado (eventos would_block); Impor bloqueia de verdade. "
                    "Comece pela auditoria num grupo piloto.",
                    "enum",
                    options=[
                        {"value": "off", "label": "Desligado"},
                        {"value": "audit", "label": "Auditoria (audit): só reporta"},
                        {"value": "enforce", "label": "Impor (enforce)"},
                    ],
                    risky=True,
                    risky_note=_RISK_DEVICE,
                ),
                _f(
                    ["device_control", "defaults"],
                    "Acesso padrão por categoria",
                    "Somente leitura vale só para armazenamento removível, unidades ópticas e dispositivos portáteis. "
                    "Teclado, mouse e hubs nunca são controlados.",
                    "device_category_defaults",
                    categories=_device_categories(defaults=True),
                    options=DEVICE_ACCESS_OPTIONS,
                    risky=True,
                    risky_note=_RISK_DEVICE,
                ),
                _f(
                    ["device_control", "exceptions"],
                    "Exceções por dispositivo",
                    "A exceção mais específica que casa vence (ID de instância ou endereço Bluetooth > VID+PID+série > "
                    "VID+PID+padrão de série > VID+PID > VID > classe USB); no empate, a mais branda. VID/PID com 4 "
                    "dígitos hex; série e padrão de série exigem VID e PID; validade em segundos Unix. " + _DC_NO_V2,
                    "device_exceptions",
                    max_items=device_control.MAX_EXCEPTIONS,
                    categories=_device_categories(defaults=False),
                    options=DEVICE_ACCESS_OPTIONS,
                    v2_fields=["serial_pattern", "usb_class", "bt_address", "expires_at"],
                    risky=True,
                    risky_note=_RISK_DEVICE,
                ),
                _f(
                    ["device_control", "notify_user"],
                    "Avisar o usuário no bloqueio",
                    "Windows: notificação na sessão do usuário, com o botão Solicitar liberação. Linux: só o evento.",
                    "bool",
                ),
                _f(
                    ["device_control", "portable_read_only_fallback"],
                    "Celulares em somente leitura que o agente não consegue impor",
                    "Windows: a política nativa de dispositivos portáteis é por classe; quando uma exceção impede o "
                    "somente leitura, bloquear o dispositivo ou só reportar. " + _DC_NO_V2,
                    "enum",
                    options=[{"value": "audit", "label": "Só reportar"}, {"value": "block", "label": "Bloquear"}],
                ),
                _f(
                    ["device_control", "messages"],
                    "Texto do aviso por idioma",
                    "Substitui o texto padrão do aviso no idioma do usuário (até 512 caracteres). " + _DC_NO_V2,
                    "localized_messages",
                    languages=LANGUAGES,
                    max_chars=device_control.MAX_MESSAGE,
                ),
            ],
        }
    ]


def _firewall_sections() -> list[dict[str, Any]]:
    return [
        {
            "id": "firewall",
            "label": "Firewall do host",
            "help": "O agente garante, independentemente da política, o canal com a plataforma, o loopback e as "
            "conexões já estabelecidas. O isolamento de rede, quando ativo, prevalece. Regra que o sistema não suporta "
            "(programa no Linux) é ignorada e reportada.",
            "fields": [
                _f(
                    ["firewall_rules", "mode"],
                    "Modo",
                    "Auditoria reporta a divergência e o que seria bloqueado, sem bloquear; Impor aplica as regras.",
                    "enum",
                    options=[
                        {"value": "off", "label": "Desligado"},
                        {"value": "audit", "label": "Auditoria (audit): só reporta"},
                        {"value": "enforce", "label": "Impor (enforce)"},
                    ],
                    risky=True,
                    risky_note=_RISK_FIREWALL,
                ),
                _f(
                    ["firewall_rules", "inbound_default"],
                    "Padrão de entrada",
                    "Sem regra que case, vale o padrão. Bloquear tudo ignora também as regras que permitem entrada.",
                    "enum",
                    options=[
                        {"value": "allow", "label": "Permitir"},
                        {"value": "block", "label": "Bloquear"},
                        {"value": "block_all", "label": "Bloquear tudo (ignora as permissões de entrada)"},
                    ],
                    risky=True,
                    risky_note=_RISK_FIREWALL,
                ),
                _f(
                    ["firewall_rules", "outbound_default"],
                    "Padrão de saída",
                    "Sem regra que case, vale o padrão.",
                    "enum",
                    options=[{"value": "allow", "label": "Permitir"}, {"value": "block", "label": "Bloquear"}],
                    risky=True,
                    risky_note=_RISK_FIREWALL,
                ),
                _f(
                    ["firewall_rules", "rules"],
                    "Regras",
                    'Bloquear vence permitir quando as duas casam. Portas ("443" ou "1000-2000") só com TCP ou '
                    "UDP; endereços IP ou CIDR de rede; programa (caminho absoluto Windows) e perfis valem só no "
                    "Windows.",
                    "firewall_rules_list",
                    max_items=firewall.MAX_RULES,
                    max_ports=firewall.MAX_PORTS_PER_RULE,
                    max_addresses=firewall.MAX_ADDRESSES_PER_RULE,
                    options=[
                        {"value": "in", "label": "Entrada"},
                        {"value": "out", "label": "Saída"},
                    ],
                    actions=[{"value": "allow", "label": "Permitir"}, {"value": "block", "label": "Bloquear"}],
                    protocols=[
                        {"value": p, "label": p.upper() if p != "any" else "Qualquer"} for p in firewall.PROTOCOLS
                    ],
                    profiles=[
                        {"value": "domain", "label": "Domínio"},
                        {"value": "private", "label": "Privado"},
                        {"value": "public", "label": "Público"},
                    ],
                    risky=True,
                    risky_note=_RISK_FIREWALL,
                ),
            ],
        }
    ]


_RISK_NETWORK_BLOCK = (
    "Muda o que os dispositivos conseguem alcançar na rede (uma entrada errada derruba um serviço; o canal do agente "
    "com a plataforma, o loopback, DHCP/NDP, os servidores DNS e DHCP configurados e os endereços do próprio host "
    "nunca são bloqueados): fica na auditoria e, se a empresa exigir um segundo administrador, publicar espera a "
    "aprovação dele."
)
_NB_MODES = [
    {"value": "off", "label": "Desligado"},
    {"value": "audit", "label": "Auditoria (audit): só conta o que seria bloqueado"},
    {"value": "enforce", "label": "Impor (enforce)"},
]


def _network_block_sections() -> list[dict[str, Any]]:
    dynamic_help = (
        "Os bloqueios que as regras de detecção pedem (ação block-remote-ip) entram com prazo e somem sozinhos. O modo "
        "dinâmico nunca é mais forte que o da política (impor sob uma política em auditoria vira auditoria)."
    )
    return [
        {
            "id": "network_block",
            "label": "Bloqueio de rede",
            "help": "Lista de IOC de rede, igual no Windows e no Linux. O bloqueio vale também para conexões já "
            "abertas (um C2 aberto cai no próximo pacote). O agente garante, qualquer que seja a lista, o canal com a "
            "plataforma, o loopback, DHCP/NDP, os servidores DNS e DHCP configurados, os endereços do próprio host e "
            "as redes que nunca são bloqueadas; a entrada que as toca é ignorada e aparece no status do host. O "
            "isolamento de rede, quando ativo, prevalece.",
            "fields": [
                _f(
                    ["network_block", "mode"],
                    "Modo",
                    "Auditoria conta e reporta o que seria bloqueado, sem bloquear; Impor descarta o tráfego. Comece "
                    "pela auditoria num grupo piloto.",
                    "enum",
                    options=_NB_MODES,
                    risky=True,
                    risky_note=_RISK_NETWORK_BLOCK,
                ),
                _f(
                    ["network_block", "entries"],
                    "Endereços e domínios bloqueados",
                    "Endereço: IP ou CIDR de rede (no máximo /8 em IPv4 e /16 em IPv6; nunca loopback, multicast, "
                    "link-local ou faixas reservadas), com o sentido. Domínio: minúsculas, IDN em punycode, sem ponto "
                    "final; o agente bloqueia a SAÍDA para os IPs que o domínio resolve, pelo prazo do DNS. Validade "
                    "opcional: depois dela a entrada deixa de valer sozinha. Identificador: letras, dígitos e . _ : -.",
                    "network_block_entries",
                    max_address_entries=network_block.MAX_ADDRESS_ENTRIES,
                    max_domain_entries=network_block.MAX_DOMAIN_ENTRIES,
                    max_reason=network_block.MAX_REASON,
                    directions=[
                        {"value": "in", "label": "Entrada"},
                        {"value": "out", "label": "Saída"},
                        {"value": "both", "label": "Os dois sentidos"},
                    ],
                    presets=[
                        {
                            "id": "public_doh",
                            "label": "Bloquear resolvedores DoH públicos",
                            "help": "Opcional. Acrescenta os endereços dos resolvedores DNS públicos que servem DNS "
                            "cifrado (DoH/DoT), só na saída: impede que um programa resolva nomes fora do DNS da "
                            "empresa (e escape do bloqueio por domínio).",
                            "warning": network_block.PUBLIC_DOH_WARNING,
                            "entries": network_block.public_doh_entries(),
                        }
                    ],
                    risky=True,
                    risky_note=_RISK_NETWORK_BLOCK,
                ),
                _f(
                    ["network_block", "never_block"],
                    "Redes que nunca são bloqueadas",
                    "IPs ou redes (CIDR) que nenhum bloqueio atinge, nem da lista, nem por detecção, nem por domínio: "
                    "controladores de domínio, gateway, servidores de gestão e de backup.",
                    "ip_list",
                    max_items=network_block.MAX_NEVER_BLOCK,
                    placeholder="10.0.0.0/8",
                    risky=True,
                    risky_note=_RISK_NETWORK_BLOCK,
                ),
                _f(
                    ["network_block", "dynamic", "mode"],
                    "Bloqueios por detecção",
                    dynamic_help,
                    "enum",
                    options=_NB_MODES,
                    risky=True,
                    risky_note=_RISK_NETWORK_BLOCK,
                ),
                _f(
                    ["network_block", "dynamic", "default_ttl_secs"],
                    "Prazo padrão de um bloqueio por detecção",
                    "Quando a regra não pede outro prazo.",
                    "int",
                    min=network_block.MIN_DYNAMIC_TTL_SECS,
                    max=network_block.MAX_DYNAMIC_TTL_SECS,
                    unit="s",
                ),
                _f(
                    ["network_block", "dynamic", "max_ttl_secs"],
                    "Prazo máximo de um bloqueio por detecção",
                    "Um pedido maior é preso neste prazo (até 30 dias).",
                    "int",
                    min=network_block.MIN_DYNAMIC_TTL_SECS,
                    max=network_block.MAX_DYNAMIC_TTL_SECS,
                    unit="s",
                ),
                _f(
                    ["network_block", "dynamic", "max_entries"],
                    "Máximo de bloqueios por detecção ao mesmo tempo",
                    "Atingido o teto, os pedidos novos são recusados (e contados no status do host).",
                    "int",
                    min=1,
                    max=network_block.MAX_DYNAMIC_ENTRIES,
                ),
                _f(
                    ["network_block", "dynamic", "max_per_minute"],
                    "Máximo de bloqueios novos por minuto",
                    "Limita uma enxurrada de detecções; renovar um IP já bloqueado não conta.",
                    "int",
                    min=1,
                    max=network_block.MAX_DYNAMIC_PER_MINUTE,
                    unit="/min",
                ),
            ],
        }
    ]


def _disk_encryption_sections() -> list[dict[str, Any]]:
    tpm_pin = {"path": ["disk_encryption", "os_volume", "protector"], "value": "tpm_pin"}
    return [
        {
            "id": "disk_encryption",
            "label": "Criptografia de disco",
            "help": "Windows: o agente gere o BitLocker e só cifra um volume depois de a plataforma confirmar que "
            "guardou a senha de recuperação. Linux: só conformidade LUKS (impor vale como auditoria; o agente não "
            "cifra disco).",
            "fields": [
                _f(
                    ["disk_encryption", "mode"],
                    "Modo",
                    "Auditoria só reporta a conformidade; Impor cifra os volumes exigidos (Windows).",
                    "enum",
                    options=[
                        {"value": "off", "label": "Desligado"},
                        {"value": "audit", "label": "Auditoria (audit): só reporta"},
                        {"value": "enforce", "label": "Impor (enforce)"},
                    ],
                    risky=True,
                    risky_note=_RISK_DISK,
                ),
                _f(
                    ["disk_encryption", "os_volume", "require"],
                    "Exigir o volume do sistema cifrado",
                    "Windows: BitLocker no volume do sistema. Linux: raiz sobre LUKS.",
                    "bool",
                    risky=True,
                    risky_note=_RISK_DISK,
                ),
                _f(
                    ["disk_encryption", "os_volume", "protector"],
                    "Protetor de inicialização",
                    "Só TPM (sem interação no boot) ou TPM + PIN (exige a política do sistema que permite PIN).",
                    "enum",
                    options=[{"value": "tpm", "label": "Só TPM"}, {"value": "tpm_pin", "label": "TPM + PIN"}],
                ),
                _f(
                    ["disk_encryption", "os_volume", "method"],
                    "Algoritmo",
                    "XTS-AES de 128 ou 256 bits.",
                    "enum",
                    options=[
                        {"value": "xts_aes_128", "label": "XTS-AES 128"},
                        {"value": "xts_aes_256", "label": "XTS-AES 256"},
                    ],
                ),
                _f(
                    ["disk_encryption", "os_volume", "used_space_only"],
                    "Cifrar só o espaço usado",
                    "Mais rápido; recomendado para disco novo.",
                    "bool",
                ),
                _f(
                    ["disk_encryption", "fixed_data_volumes", "require"],
                    "Exigir os volumes fixos de dados cifrados",
                    "Exige também o volume do sistema; o desbloqueio automático precisa ficar ligado.",
                    "bool",
                    risky=True,
                    risky_note=_RISK_DISK,
                ),
                _f(
                    ["disk_encryption", "fixed_data_volumes", "auto_unlock"],
                    "Desbloqueio automático dos volumes de dados",
                    "Desbloqueia os volumes de dados quando o do sistema está desbloqueado.",
                    "bool",
                ),
                _f(
                    ["disk_encryption", "recovery", "rotate_after_use"],
                    "Trocar a senha de recuperação depois de revelada",
                    "Depois que alguém revela a senha na console, o agente cria outra e guarda na plataforma.",
                    "bool",
                ),
                _f(
                    ["disk_encryption", "recovery", "rotate_days"],
                    "Troca periódica da senha de recuperação",
                    "Em dias (30 a 3650); vazio = sem troca periódica.",
                    "int",
                    min=disk_encryption.ROTATE_DAYS[0],
                    max=disk_encryption.ROTATE_DAYS[1],
                    unit="dias",
                    nullable=True,
                ),
                _f(
                    ["disk_encryption", "recovery", "escrow_in_audit"],
                    "Guardar em auditoria as senhas que já existem",
                    "Só leitura e envio à plataforma; nada é escrito no volume. " + _DE_NO_V2,
                    "bool",
                    absent=True,
                ),
                _f(
                    ["disk_encryption", "os_volume", "pin", "enroll"],
                    "Pedir o PIN de inicialização ao usuário",
                    "O agente pede o PIN na sessão do usuário; o PIN nunca sai da máquina. " + _DE_NO_V2,
                    "enum",
                    options=[{"value": "prompt", "label": "Pedir ao usuário"}, {"value": "off", "label": "Não pedir"}],
                    depends_on=tpm_pin,
                ),
                _f(
                    ["disk_encryption", "skip_hardware_test"],
                    "Pular o teste de hardware antes de cifrar",
                    "O teste reinicia uma vez e evita cifrar uma máquina cujo TPM não desbloqueia.",
                    "bool",
                    advisory=True,
                ),
            ],
        }
    ]


def get_path(content: Any, path: list[str] | tuple[str, ...]) -> Any:
    node = content
    for key in path:
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


# Which systems apply a setting (the console marks them with the Linux/Windows icons). Everything that needs the
# eBPF sensor is Linux; the rest follows the agents' contracts.
PLATFORMS: tuple[str, ...] = ("linux", "windows")
PLATFORM_LABEL = {"linux": "Linux", "windows": "Windows"}
_WINDOWS_ONLY_PATHS = {
    ("flags", "windows.quarantine.auto"),
    ("flags", "amsi.enabled"),
    ("flags", "amsi.block"),
    ("antimalware", "windows_on_demand_exclusions"),
    ("antimalware", "scheduled", "scan_memory"),
    ("antimalware", "scheduled", "scan_boot"),
    ("antimalware", "ml", "pe", "mode"),
    ("ransomguard", "backup", "memory_mb"),
    # Políticas de controle: o aviso ao usuário e o que só o BitLocker tem.
    ("device_control", "portable_read_only_fallback"),
    ("device_control", "messages"),
    ("disk_encryption", "os_volume", "protector"),
    ("disk_encryption", "os_volume", "method"),
    ("disk_encryption", "os_volume", "used_space_only"),
    ("disk_encryption", "os_volume", "pin", "enroll"),
    ("disk_encryption", "fixed_data_volumes", "auto_unlock"),
    ("disk_encryption", "recovery", "rotate_after_use"),
    ("disk_encryption", "recovery", "rotate_days"),
    ("disk_encryption", "recovery", "escrow_in_audit"),
    ("disk_encryption", "skip_hardware_test"),
}
_LINUX_ONLY_PATHS = {
    ("antimalware", "ml", "elf", "mode"),
    ("antimalware", "on_demand_exclusions"),
    ("antimalware", "scheduled", "paths"),
    ("antimalware", "scheduled", "exclusions"),
    ("self_protection", "integrity_self_heal"),
    ("self_protection", "integrity_self_heal_max_per_24h"),
    ("self_protection", "mode"),
    ("allowlists", "onaccess_path_exclusions"),
    ("allowlists", "path_allow"),
    ("ransomguard", "exclusions", "path_prefixes"),
    ("ransomguard", "canary_dirs"),
    ("collection", "daily_upload_limit_mb"),
    ("collection", "journal_size_limit_mb"),
}


def field_platforms(policy_type: str, field: dict[str, Any]) -> list[str]:
    if policy_type == "file_integrity":
        return ["windows"]
    path = tuple(field["path"])
    if path in _WINDOWS_ONLY_PATHS:
        return ["windows"]
    if path in _LINUX_ONLY_PATHS or "sensor" in field["requires"]:
        return ["linux"]
    return list(PLATFORMS)


def _with_recommended(policy_type: str, sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rec = RECOMMENDED[policy_type]
    for section in sections:
        seen: set[str] = set()
        for field in section["fields"]:
            field["recommended"] = copy.deepcopy(get_path(rec, field["path"]))
            field["platforms"] = field_platforms(policy_type, field)
            seen.update(field["platforms"])
        section["platforms"] = [p for p in PLATFORMS if p in seen]
    return sections


def type_metadata() -> dict[str, Any]:
    sections = _sections()
    return {
        "types": [
            {
                "type": t,
                "label": TYPE_LABEL[t],
                "description": TYPE_DESCRIPTION[t],
                "chunks": list(TYPE_CHUNKS[t]),
                "device_types": list(TYPE_DEVICE_TYPES[t]),
                "recommended": recommended(t),
                "sections": _with_recommended(t, sections[t]),
            }
            for t in TYPE_ORDER
        ],
        "requires": REQUIRES_LABEL,
        "device_types": [{"value": d, "label": DEVICE_TYPE_LABEL[d]} for d in DEVICE_TYPES],
        "platforms": [{"value": p, "label": PLATFORM_LABEL[p]} for p in PLATFORMS],
    }


def fields(policy_type: str) -> list[dict[str, Any]]:
    return [f for s in _with_recommended(policy_type, _sections()[policy_type]) for f in s["fields"]]


# ------------------------------------------------------------------------------ normalisation


class _Override(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    interval: int | None = None


class _CustomQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=64)
    sql: str = Field(min_length=1, max_length=pack.MAX_SQL_BYTES)
    interval: int
    snapshot: bool = False
    description: str = Field(default="", max_length=500)
    category: str = "custom"
    # Which agent runs it; "linux" is the default and is never stored (versions saved before Windows packs
    # keep their exact shape).
    platform: Literal["linux", "windows"] = "linux"

    def stored(self) -> dict[str, Any]:
        dumped = self.model_dump()
        if dumped["platform"] == "linux":
            del dumped["platform"]
        return dumped


class _ScheduledQueries(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["agent_default", "custom"]
    overrides: dict[str, _Override] = Field(default_factory=dict)
    custom: list[_CustomQuery] = Field(default_factory=list, max_length=pack.MAX_PACK_QUERIES)


def _overlay(base: Any, update: Any, path: tuple[str, ...] = ()) -> Any:
    if isinstance(base, dict) and isinstance(update, dict):
        merged = dict(base)
        for key, value in update.items():
            if value is None and (*path, key) in NULLABLE_PATHS:
                merged.pop(key, None)
            elif key in base:
                merged[key] = _overlay(base[key], value, (*path, key))
            else:
                merged[key] = value
        return merged
    return copy.deepcopy(update)


def _scheduled_queries(value: Any) -> dict[str, Any]:
    try:
        model = _ScheduledQueries.model_validate(value)
    except ValidationError as exc:
        reasons = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:5])
        raise PolicyContentError(f"scheduled_queries: {reasons}") from exc
    if any(q.category not in pack.CATEGORIES for q in model.custom):
        raise PolicyContentError(f"scheduled_queries: category must be one of {', '.join(pack.CATEGORIES)}")
    try:
        # A former query name (the agent renamed 14 queries) is stored under the current one.
        overrides = pack.canonical_overrides(model.overrides)
    except ValueError as exc:
        raise PolicyContentError(str(exc)) from exc
    out = {
        "mode": model.mode,
        "overrides": {
            name: dumped for name, o in sorted(overrides.items()) if (dumped := o.model_dump(exclude_none=True))
        },
        "custom": [q.stored() for q in model.custom],
    }
    try:
        pack.validate_scheduled_queries(out)
    except ValueError as exc:
        raise PolicyContentError(str(exc)) from exc
    return out


def exec_gate_section(value: Any) -> dict[str, Any]:
    """``antimalware.exec_gate`` validado com as faixas do agente (docs/contratos/exec-elf-novo.md §2 do agente):
    ausente = os padrões (``auto``); ``on_timeout=block`` só com ``block_unknown_new`` (o agente recusaria o chunk)."""
    if value is None:
        return dict(EXEC_GATE_DEFAULT)
    if not isinstance(value, dict):
        raise PolicyContentError("antimalware.exec_gate must be an object")
    unknown = set(value) - set(EXEC_GATE_DEFAULT)
    if unknown:
        raise PolicyContentError(f"antimalware.exec_gate: unknown field(s) {', '.join(sorted(unknown))}")
    out = {**EXEC_GATE_DEFAULT, **value}
    if out["mode"] not in EXEC_GATE_MODE_VALUES:
        raise PolicyContentError(
            f"antimalware.exec_gate.mode: {out['mode']!r} is not offered (use {', '.join(EXEC_GATE_MODE_VALUES)})"
        )
    ranges = (("new_window_s", EXEC_GATE_NEW_WINDOW_S), ("cloud_timeout_ms", EXEC_GATE_CLOUD_TIMEOUT_MS))
    for key, (low, high) in ranges:
        v = out[key]
        if isinstance(v, bool) or not isinstance(v, int) or not low <= v <= high:
            raise PolicyContentError(f"antimalware.exec_gate.{key} must be an integer from {low} to {high}")
    if out["on_timeout"] not in EXEC_GATE_ON_TIMEOUT_VALUES:
        raise PolicyContentError("antimalware.exec_gate.on_timeout must be allow or block")
    if out["on_timeout"] == "block" and out["mode"] != "block_unknown_new":
        raise PolicyContentError("antimalware.exec_gate.on_timeout=block needs mode block_unknown_new")
    if not isinstance(out["ml"], bool):
        raise PolicyContentError("antimalware.exec_gate.ml must be true or false")
    return out


def normalise_content(policy_type: str, content: Any) -> dict[str, Any]:
    """Validate and return the explicit content stored for a version (raises ``PolicyContentError``)."""
    if policy_type not in RECOMMENDED:
        raise PolicyContentError(f"unknown policy type {policy_type!r}")
    if not isinstance(content, dict):
        raise PolicyContentError("content must be a JSON object")
    unknown = set(content) - set(CONTENT_KEYS[policy_type])
    if unknown:
        allowed = ", ".join(CONTENT_KEYS[policy_type])
        raise PolicyContentError(f"{policy_type} content accepts only {allowed} (got {', '.join(sorted(unknown))})")
    merged = _overlay(RECOMMENDED[policy_type], content)
    out: dict[str, Any] = {}
    if "flags" in CONTENT_KEYS[policy_type]:
        flags = merged["flags"]
        if not isinstance(flags, dict):
            raise PolicyContentError("flags must be an object of booleans")
        allowed = TYPE_FLAGS[policy_type]
        for key, value in flags.items():
            if key not in allowed:
                hint = " (belongs to another policy type)" if key in KNOWN_FLAGS else ""
                raise PolicyContentError(f"flag {key!r} is not a {policy_type} setting{hint}")
            if not isinstance(value, bool):
                raise PolicyContentError(f"flag {key!r} must be true or false")
        out["flags"] = {key: flags[key] for key in allowed}
        # Windows-only flags added after versions were already stored: an absent key keeps its agent default
        # (quarantine off; AMSI on and blocking), so legacy saved versions normalise to themselves and the
        # compiled chunk simply omits the key.
        if policy_type == "threat_protection" and isinstance(content.get("flags"), dict):
            for key in (*WINDOWS_LATER_FLAGS, *CONTAINER_LATER_FLAGS, *NETWORK_RESPONSE_LATER_FLAGS, PREVENTION_OPT_IN):
                if key not in content["flags"]:
                    out["flags"].pop(key, None)
    if policy_type == "threat_protection":
        # The Windows patterns are stored with the antimalware settings (one console section) but validated
        # and shipped as their own chunk: the antimalware chunk keeps exactly what Linux agents parse.
        antimalware = merged["antimalware"]
        windows: Any = []
        exec_gate: Any = None
        if isinstance(antimalware, dict):
            antimalware = dict(antimalware)
            windows = antimalware.pop("windows_on_demand_exclusions", [])
            # PR D do agente: a plataforma guarda, o chunk nunca leva (``exec_gate_section``).
            exec_gate = antimalware.pop("exec_gate", None)
        out["antimalware"] = normalise("antimalware", antimalware)
        if not isinstance(windows, list):
            raise PolicyContentError("antimalware.windows_on_demand_exclusions must be a list")
        try:
            chunk = normalise("windows_scan_exclusions", windows_scan_exclusions.chunk(windows))
        except PolicyContentError as exc:
            raise PolicyContentError(f"antimalware.windows_on_demand_exclusions: {exc}") from exc
        # Like the Windows quarantine opt-in: a saved version whose antimalware section predates the field keeps
        # its shape (normalising stored content is a fixed point); absent ships as an empty Windows chunk.
        legacy = isinstance(content.get("antimalware"), dict) and (
            "windows_on_demand_exclusions" not in content["antimalware"]
        )
        if not legacy:
            out["antimalware"]["windows_on_demand_exclusions"] = chunk["on_demand"]
        # Windows: memória e boot na varredura agendada. O chunk omite falso (a forma antiga); o conteúdo guardado
        # os traz explícitos, menos numa versão salva antes deles (ponto fixo, como acima: ausente = falso).
        scheduled = out["antimalware"].get("scheduled")
        sent = content.get("antimalware")
        sent_scheduled = sent.get("scheduled") if isinstance(sent, dict) else None
        legacy_scheduled = isinstance(sent_scheduled, dict) and not any(
            k in sent_scheduled for k in SCHEDULED_WINDOWS_OPTIONS
        )
        if isinstance(scheduled, dict) and not legacy_scheduled:
            for key in SCHEDULED_WINDOWS_OPTIONS:
                scheduled.setdefault(key, False)
        # ML (agent PR #112): guardado explícito, com os dois tipos. ``block`` só no ELF (o agente Windows recusaria o
        # chunk do PE). Sem ``ml`` no que foi enviado vale o recomendado (ELF em bloqueio), como em qualquer chave: um
        # cliente que manda só parte de ``antimalware`` nunca desliga o ML sem querer. Por isso uma versão guardada
        # antes do campo (ausente = desligado no agente, ``compiler._ml_members``) deixa de ser ponto fixo: reenviada
        # pela console, ganha o ML recomendado, que aparece como mudança de risco (diff auditado) antes de publicar.
        ml = out["antimalware"].get("ml") or {}
        elf = {"mode": "off", "features": False, **(ml.get("elf") or {})}
        pe = {"mode": "off", **(ml.get("pe") or {})}
        for kind, section in (("elf", elf), ("pe", pe)):
            offered = ML_MODES_BY_KIND[kind]
            if section["mode"] not in offered:
                raise PolicyContentError(
                    f"antimalware.ml.{kind}.mode: {section['mode']!r} is not offered (use {', '.join(offered)})"
                )
        out["antimalware"]["ml"] = {"elf": elf, "pe": pe}
        # PR D do agente (``exec_gate``): guardado explícito; uma versão salva antes do campo continua igual (ponto
        # fixo; ausente = ``auto`` no agente).
        if not (isinstance(sent, dict) and "exec_gate" not in sent):
            out["antimalware"]["exec_gate"] = exec_gate_section(exec_gate)
        # ``intel_prevention`` is the platform's (C10), not the agent's: validated here, kept out of the chunk mirror.
        # Stored explicit like every setting: migration 0064 wrote ``false`` into every version stored before it, so a
        # partial ``reputation`` sent now takes the recommended value, as any other key does.
        reputation = merged["reputation"]
        intel_prevention: Any = None
        if isinstance(reputation, dict):
            reputation = dict(reputation)
            intel_prevention = reputation.pop(INTEL_PREVENTION, None)
        out["reputation"] = normalise("av_reputation", reputation)
        if not isinstance(intel_prevention, bool):
            raise PolicyContentError("reputation.intel_prevention must be true or false")
        # Contrato exec-elf-novo §5/§9: o estrito com a nuvem desligada nega todo ELF novo fora de pacote.
        gate = out["antimalware"].get("exec_gate")
        lookup = out["reputation"].get("lookup") if isinstance(out["reputation"].get("lookup"), dict) else {}
        if isinstance(gate, dict) and gate.get("mode") == "block_unknown_new" and not lookup.get("enabled"):
            raise PolicyContentError(
                "antimalware.exec_gate.mode block_unknown_new needs reputation.lookup.enabled (cloud lookup on)"
            )
        out["reputation"][INTEL_PREVENTION] = intel_prevention
        out["updating"] = normalise("updating", merged["updating"])
        out["self_protection"] = normalise("self_protection", merged["self_protection"])
        # Agent contract §25.5: a saved version whose section predates ``preload_guard`` keeps its shape (fixed
        # point); absent, the agent applies its own default (enforce, only with ``mode`` enforce too).
        sent_sp = content.get("self_protection")
        if isinstance(sent_sp, dict) and "preload_guard" not in sent_sp:
            out["self_protection"].pop("preload_guard", None)
        try:
            out["ransomguard"] = normalise("ransomguard", merged["ransomguard"])
        except PolicyContentError as exc:
            raise PolicyContentError(f"ransomguard: {exc}") from exc
        try:
            out["behavior"] = normalise("behavior", merged["behavior"])
        except PolicyContentError as exc:
            raise PolicyContentError(f"behavior: {exc}") from exc
        if out["updating"].get("schema") != 1 or set(out["updating"]) != {"schema", "product"}:
            # Contract §16: the ring and the downgrade come from the release rings, per device, never from a policy.
            raise PolicyContentError("updating: schema 1 with product only (rings and downgrades are set per ring)")
    elif policy_type == "data_collection":
        out["collection"] = normalise("data_collection", merged["collection"])
        out["scheduled_queries"] = _scheduled_queries(merged["scheduled_queries"])
    elif policy_type == "exclusions":
        out["allowlists"] = normalise("allowlists", merged["allowlists"])
    elif policy_type == "file_integrity":
        try:
            out["fim"] = normalise("fim", merged["fim"])
        except PolicyContentError as exc:
            raise PolicyContentError(f"fim: {exc}") from exc
    elif policy_type in CONTROL_TYPES:
        # Políticas de controle: uma seção, o chunk do agente como está (espelho estrito, schemas.VALIDATORS).
        (key,) = CONTENT_KEYS[policy_type]
        try:
            out[key] = normalise(key, merged[key])
        except PolicyContentError as exc:
            raise PolicyContentError(f"{key}: {exc}") from exc
    else:
        out["isolation_exceptions"] = normalise("isolation_exceptions", merged["isolation_exceptions"])
    return out


# The ``self_protection`` keys every agent since contract §15.1 accepts; K5 added integrity_self_heal,
# integrity_self_heal_max_per_24h and mode, which only agents announcing <selfHeal policySchema="2"> may receive.
SELF_PROTECTION_V1_KEYS = ("v", "uninstall_requires_token")


def self_protection_v1(section: dict[str, Any]) -> dict[str, Any]:
    """The contract §15.1 chunk of a ``self_protection`` section (the K5 keys left out)."""
    return {k: copy.deepcopy(section[k]) for k in SELF_PROTECTION_V1_KEYS if k in section}


# Agent contract §25.5: keys an agent accepts only from <selfHeal policySchema="3">.
SELF_PROTECTION_V3_KEYS = ("preload_guard",)


def self_protection_full(content: dict[str, Any], schema: int = 3) -> dict[str, Any]:
    """The ``self_protection`` section of a threat protection content for an agent of ``policySchema`` ``schema``
    (2 = K5, without the §25.5 keys; 3 = the whole section)."""
    section = copy.deepcopy(content.get("self_protection") or legacy_section("self_protection"))
    if schema < 3:
        for key in SELF_PROTECTION_V3_KEYS:
            section.pop(key, None)
    return section


def chunks_for(policy_type: str, content: dict[str, Any], source: str = "") -> dict[str, Any]:
    """Agent chunks a (normalised) content produces; ``feature_flags`` holds only this type's flags."""
    if policy_type == "threat_protection":
        # A version stored before migration 0015 has no "reputation": the recommended section applies.
        reputation = dict(content.get("reputation") or legacy_section("reputation"))
        # The platform's own switch (C10): the agent's av_reputation schema is strict.
        reputation.pop(INTEL_PREVENTION, None)
        # Likewise a version stored before migration 0019 has no "updating": automatic, as the agent does
        # without the chunk.
        updating = content.get("updating") or legacy_section("updating")
        # ...and one stored before migration 0024 has no "self_protection": no token required (D16). The chunk
        # every agent gets is the contract §15.1 one (an agent before K5 refuses the new keys: strict schema); the
        # compiler swaps in the full section (self_protection_full) for agents that announce policySchema 2.
        self_protection = self_protection_v1(content.get("self_protection") or legacy_section("self_protection"))
        # ...and one stored before the RansomGuard existed has no "ransomguard": off, as the agent is without it.
        ransom = content.get("ransomguard") or legacy_section("ransomguard")
        # ...and one stored before the behavioural engine has no "behavior": off (the agent without the chunk).
        behavior_section = content.get("behavior") or legacy_section("behavior")
        # The Windows patterns travel in their own chunk: the antimalware chunk keeps exactly the fields Linux
        # agents parse (strictly), and versions stored before the field existed simply produce an empty list.
        antimalware = dict(content["antimalware"])
        windows_exclusions = antimalware.pop("windows_on_demand_exclusions", None) or []
        if isinstance(antimalware.get("scheduled"), dict):
            # O chunk compartilhado mantém a forma antiga; memória/boot só para quem os anuncia (compiler).
            antimalware["scheduled"] = {
                k: v for k, v in antimalware["scheduled"].items() if k not in SCHEDULED_WINDOWS_OPTIONS
            }
        # O ML vai só no chunk de quem anuncia ``<policy antimalwareMl>`` (``compiler.antimalware_ref``).
        antimalware.pop("ml", None)
        # O ``exec_gate`` (PR D do agente) é só da plataforma até o agente anunciar (``compiler.exec_gate_announced``).
        antimalware.pop("exec_gate", None)
        flags = dict(content["flags"])
        # A version stored before the acceptance flag existed keeps the prevention it asks for.
        flags.setdefault(PREVENTION_OPT_IN, True)
        return {
            "feature_flags": flags,
            "antimalware": antimalware,
            "windows_scan_exclusions": windows_scan_exclusions.chunk(windows_exclusions),
            "av_reputation": copy.deepcopy(reputation),
            "updating": copy.deepcopy(updating),
            "self_protection": copy.deepcopy(self_protection),
            "ransomguard": copy.deepcopy(ransom),
            "behavior": copy.deepcopy(behavior_section),
        }
    if policy_type == "data_collection":
        chunks: dict[str, Any] = {"feature_flags": dict(content["flags"]), "data_collection": content["collection"]}
        telemetry_pack = pack.build_telemetry_pack(content["scheduled_queries"], source)
        if telemetry_pack is not None:
            chunks["telemetry_pack"] = telemetry_pack
        return chunks
    if policy_type == "exclusions":
        return {"allowlists": content["allowlists"]}
    if policy_type == "file_integrity":
        return {"fim": content["fim"]}
    if policy_type in CONTROL_TYPES:
        (key,) = CONTENT_KEYS[policy_type]
        return {key: content[key]}
    return {"isolation_exceptions": content["isolation_exceptions"]}


# ------------------------------------------------------------------------------ risk and deviations


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _effective(content: Any, field: dict[str, Any]) -> Any:
    """The field's value, or what the agent applies when the key is absent (``absent``: flags added after
    versions were stored, see ``WINDOWS_LATER_FLAGS``)."""
    value = get_path(content, field["path"])
    return field.get("absent") if value is None else value


RISK_BEHAVIOR_LATCH = "Resposta automática do motor comportamental: trava global ligada"
RISK_BEHAVIOR_DRY_RUN = "Resposta automática do motor comportamental: fora do dry-run (age de verdade)"
RISK_BEHAVIOR_ALERT = "Regra comportamental {rule} v{version} passa a alertar (promoção a alerta)"


def _behavior_section(content: Any) -> dict[str, Any]:
    section = content.get("behavior") if isinstance(content, dict) else None
    return section if isinstance(section, dict) else {}


def _latch(section: dict[str, Any]) -> dict[str, Any]:
    try:
        return behavior.response_latch(section)
    except ValidationError:  # a reference stored before the strict v3 schema: read as the safe default
        return behavior.response_latch({})


def _behavior_risky(reference: Any, after: Any) -> list[dict[str, Any]]:
    """The behavioural engine's response (v3, contract §1.3) is prevention: an automatic action can end a legitimate
    process. Risky: turning the latch on, leaving the dry-run, and every action a rule gains permission for in a
    version (a rule moving to another version gains it anew). Turning any of them off only narrows the response.

    A rule raised to ``alert`` in a version (from absent/off/shadow, or to another version of the rule) is risky too:
    it starts raising alerts on every device of the policy. Only the promotion flow writes it
    (``routes_policies._require_no_promotion``); marking it here as well puts every such publication, a rollback to an
    old version included, in the audit trail with the diff and before the second administrator when the tenant
    requires one. Lowering a rule's mode is not risky."""
    old, new = _behavior_section(reference), _behavior_section(after)
    latch_old, latch_new = _latch(old), _latch(new)
    changes: list[dict[str, Any]] = []
    if latch_new["enabled"] and not latch_old["enabled"]:
        changes.append(
            {"path": ["behavior", "response", "enabled"], "label": RISK_BEHAVIOR_LATCH, "before": False, "after": True}
        )
    if not latch_new["dry_run"] and latch_old["dry_run"]:
        changes.append(
            {
                "path": ["behavior", "response", "dry_run"],
                "label": RISK_BEHAVIOR_DRY_RUN,
                "before": True,
                "after": False,
            }
        )
    promoted_old = behavior.promoted(old)
    for rule, version in sorted(behavior.promoted(new).items()):
        if promoted_old.get(rule) != version:
            prior = (old.get("rules") or {}).get(rule)
            changes.append(
                {
                    "path": ["behavior", "rules", rule, "mode"],
                    "label": RISK_BEHAVIOR_ALERT.format(rule=rule, version=version),
                    "before": prior if isinstance(prior, dict) else None,
                    "after": {"mode": "alert", "version": version},
                }
            )
    granted_old, granted_new = behavior.permitted(old), behavior.permitted(new)
    for rule, grant in sorted(granted_new.items()):
        prior = granted_old.get(rule)
        kept = prior["actions"] if prior and prior["version"] == grant["version"] else []
        added = [a for a in grant["actions"] if a not in kept]
        if added:
            changes.append(
                {
                    "path": ["behavior", "rules", rule, "response"],
                    "label": f"Permissão de resposta automática da regra {rule} v{grant['version']}",
                    "before": kept,
                    "after": added,
                }
            )
    return changes


def risky_changes(policy_type: str, before: dict[str, Any] | None, after: dict[str, Any]) -> list[dict[str, Any]]:
    """Risky settings ``after`` changes relative to ``before`` (the published content or the base policy).

    Protection flags: any change. Exclusion lists and isolation rules: entries added (removing one only
    narrows the blind spot). The behavioural engine (``_behavior_risky``, outside the form): a rule raised to alert in
    a version, the response latch turned on, the dry-run left, an action permitted to a rule in a version."""
    reference = before if before is not None else RECOMMENDED[policy_type]
    changes: list[dict[str, Any]] = []
    if policy_type == "threat_protection":
        changes += _behavior_risky(reference, after)
    for field in fields(policy_type):
        if not field["risky"]:
            continue
        old, new = _effective(reference, field), _effective(after, field)
        if field["type"] in ("bool", "enum"):
            if (bool(old) != bool(new)) if field["type"] == "bool" else (old != new):
                changes.append({"path": field["path"], "label": field["label"], "before": old, "after": new})
            continue
        if field["type"] in OBJECT_FIELD_TYPES:
            # Um objeto (padrões por categoria): afrouxar abre ponto cego, apertar pode bloquear o que está em uso.
            if (old or {}) != (new or {}):
                changes.append({"path": field["path"], "label": field["label"], "before": old, "after": new})
            continue
        added = [item for item in _items(new) if item not in _items(old)]
        if added:
            changes.append({"path": field["path"], "label": field["label"], "before": old, "after": added})
    return changes


AUDIT_DIFF_MAX_ITEMS = 20
# Campos compostos cujo valor é um objeto (docs/features/politicas-de-controle.md §2).
OBJECT_FIELD_TYPES = ("device_category_defaults", "localized_messages")


def audit_diff(policy_type: str, before: dict[str, Any] | None, after: dict[str, Any]) -> list[dict[str, Any]]:
    """What a publication changes, field by field, for the audit trail (bounded): scalars with before/after,
    lists with the entries added and removed (first ``AUDIT_DIFF_MAX_ITEMS`` of each, plus the counts)."""
    reference = before if before is not None else RECOMMENDED[policy_type]
    out: list[dict[str, Any]] = []
    for field in fields(policy_type):
        old, new = get_path(reference, field["path"]), get_path(after, field["path"])
        if old == new:
            continue
        entry: dict[str, Any] = {"path": ".".join(field["path"])}
        if isinstance(old, list) or isinstance(new, list):
            o, n = _items(old), _items(new)
            added = [i for i in n if i not in o]
            removed = [i for i in o if i not in n]
            entry.update(
                added=added[:AUDIT_DIFF_MAX_ITEMS],
                removed=removed[:AUDIT_DIFF_MAX_ITEMS],
                added_count=len(added),
                removed_count=len(removed),
            )
        else:
            entry.update(before=old, after=new)
        out.append(entry)
    if policy_type == "threat_protection":
        out += _behavior_audit_diff(reference, after)
    return out


def _behavior_audit_diff(reference: Any, after: Any) -> list[dict[str, Any]]:
    """The parts of ``behavior`` the form does not edit (the per-rule modes and permissions, v2/v3, and the response
    latch, v3), for the audit trail: the latch before/after and the rules that changed (first
    ``AUDIT_DIFF_MAX_ITEMS``, plus the count)."""
    old, new = _behavior_section(reference), _behavior_section(after)
    out: list[dict[str, Any]] = []
    if old.get("response") != new.get("response"):
        out.append({"path": "behavior.response", "before": old.get("response"), "after": new.get("response")})
    rules_old, rules_new = old.get("rules") or {}, new.get("rules") or {}
    changed = [
        {"rule": r, "before": rules_old.get(r), "after": rules_new.get(r)}
        for r in sorted(set(rules_old) | set(rules_new))
        if rules_old.get(r) != rules_new.get(r)
    ]
    if changed:
        out.append({"path": "behavior.rules", "changed": changed[:AUDIT_DIFF_MAX_ITEMS], "changed_count": len(changed)})
    return out


def deviations(policy_type: str, content: dict[str, Any] | None) -> int:
    """Advisory settings that differ from the recommended values (the "Não recomendado" markers)."""
    if content is None:
        return 0
    count = 0
    for field in fields(policy_type):
        if not field["advisory"]:
            continue
        value = _effective(content, field)
        if field["type"] == "telemetry_tables":
            rec_tables = field["recommended"] or {}
            tables = value or {}
            for name, rec in rec_tables.items():
                cfg = tables.get(name, {})
                if any(cfg.get(k, rec.get(k)) != rec.get(k) for k in ("enabled", "datafeed")):
                    count += 1
        elif value != field["recommended"]:
            count += 1
    return count
