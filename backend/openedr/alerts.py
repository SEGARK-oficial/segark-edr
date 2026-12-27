"""Alerts from the agent's high-priority feeds (14_agent_daemon/sensor_alerts.rs).

* ``detections``: one alert per ``alert_id`` (``<sensor_boot_id>-<seq>``). Severity, MITRE techniques,
  process context and the incident grouping (``incident_id`` / ``alert_group_id``) come from the row.
* ``av_events``: ``clean`` (quarantine) and ``process_anomaly`` become alerts; ``restore`` is an
  operator action, not a threat, and stays in the data lake only.
* ``av_events`` ``clean`` with ``trigger=amsi`` (Windows AMSI provider): a malicious script blocked before it ran
  (``succeeded=true``, ``result=blocked``: HIGH) or, with ``amsi.block`` off, one that ran and was only reported
  (CRITICAL). It names the script, never a file, and carries no ``quarantine_id`` (not a vault entry). The periodic
  ``amsi_summary`` rows (scan counters) are telemetry only and never become alerts. AMSI alerts (detections
  and ``process_anomaly`` abuse/tamper signals) are keyed by (kind, image path, threat) per 10 min, not by the
  agent's event id or PID, and at most ``AMSI_ALERTS_PER_MINUTE`` new ones per device and minute come from one
  batch: a forged or compromised agent cannot flood the console.
* ``av_events`` ``reputation_circuit_open`` (W3.7): the on-access breaker of cloud-only remediations
  opened (more than ``--reputation-max-quarantines-per-min``, default 10, in 60 s; the rest of the
  window is detect-only). A MEDIUM alert "Disjuntor de reputação aberto": a real outbreak, or a
  compromised agentd feeding bad scores. The agent sends at most one per window; the platform keeps
  one alert per device and minute (``external_id``), so a redelivery or a second report of the same
  window never doubles it.
* ``detections`` ``SENSOR-ALERTS-DROPPED`` (contract §12.4, W4.8): the sensor's own health alert, sent at
  most every 5 min when it dropped alerts (a rule's budget, the global ceiling or a full queue). One HIGH
  alert "Sensor descartou alertas" per device and hour (``external_id``), grouped under the policy id,
  with the counts and the most dropped rules in ``summary`` (``dropped``, ``dropped_high``,
  ``dropped_rules``). It never carries process context worth hunting: the process is the sensor.
* ``detections`` ``SENSOR-STOPPING``, ``SENSOR-DOWN`` and ``SENSOR-TAMPER-INTEGRITY`` (contract §14.4, Onda 4 W4.1):
  the agent's self-protection alerts. ``SENSOR-STOPPING``: the sensor got SIGTERM (who sent it, ``via_systemd``
  for ``systemctl stop``); ``SENSOR-DOWN``: agentd saw the sensor silent for more than 30 s and read why from
  systemd (``stopped``, ``killed``, ``failed``, ``start-limit-hit``, ``unresponsive``, ``unknown``);
  ``SENSOR-TAMPER-INTEGRITY``: the hourly verify found the installed files differ from the signed manifest. One
  HIGH alert per device and window (``external_id``): 10 min for the first two (a stop and the outage it causes
  are two alerts, a redelivery or a restart loop in the same window is one), and per manifest version and day
  for the integrity one. The parsed fields go to ``summary``. A **new** tamper in the same manifest and day is
  never swallowed (audit M5): the alert is upserted (``ON CONFLICT DO UPDATE``), takes the latest details and
  ``last_seen``, counts ``summary.occurrences`` and, if an analyst had closed it (resolved or false positive), is
  reopened (``new``, audited ``alert.reopen``). A redelivered batch (same event id) changes nothing.
* Anti-tamper (agent branch ``feat/anti-tamper-pacote``; docs/features/sensor-silenciado.md): ``SENSOR-STOPPING`` may
  carry ``authorized`` (bool: the stop came with a valid maintenance authorization), ``requestedBy`` ({``uid``,
  ``user``, ``tty``, ``pid``, ``comm``, ``cmdline``}, a JSON object or its text, or flattened ``requestedBy.<k>`` /
  ``requested_by_<k>`` columns or ``details`` tokens) and ``component`` (which service). ``authorized=false`` (or any
  value that is not a clear true: fail closed) is a CRITICAL "Parada não autorizada do agente" with the requester;
  ``authorized=true`` is informational. Without the field (older agents) nothing changes. The same fields are read
  from ``SENSOR-DOWN``. Every other ``SENSOR-TAMPER-*`` rule (tamper intent: stop, mask, chmod… of the agent) is a
  HIGH (CRITICAL when the row says so) alert "Adulteração do agente: …", T1685, one per (rule, operation, target,
  who) and 10 min, "who" being the requester's login uid/session/terminal (else its pid): the same action reported
  twice (``sudo`` + the command, an older agent's duplicate) is one alert with ``occurrences``, and two different
  targets in the window are two alerts. The summary carries ``rule_id`` (the policy), the requester and the detection
  context; the context's login user, session and terminal fall back to the requester's when the actor is the
  requester (agents before PR #117 of the archived Linux-Agent left them empty). :func:`alert_category` puts all of
  them,
  ``SENSOR-SILENCED`` and the self-protection/self-heal alerts in the console category ``agent_tamper``
  ("Adulteração do agente").
* Settling after an update: a ``SENSOR-TAMPER-STOP`` of the agent's unit watch (``via=systemd``) for an error exit, a
  systemd watchdog kill or an OOM kill is "Componente do agente terminou sem aviso (<comp>): …", MEDIUM for the first
  two (the agent's own severity; ``UNIT_DEATH_*``); a death by signal stays a tamper intent. Within
  ``UPDATE_SETTLE_WINDOW`` (15 min) after a stop the platform confirmed as its own update (``platform_update``), the
  sensor-down and ``SENSOR-TAMPER-*`` alerts carry ``summary.after_platform_update`` and the title suffix "(logo após
  atualização publicada)", and a sensor down is MEDIUM at most; a confirmation that arrives later labels the stored
  alerts of its window, with the change in their history (``system:update-settle``). Nothing is dropped.
* Repeated detections (docs/features/alertas-agrupados.md; lab 18/12/2026, 14 alerts per host per agent update): the
  same rule on the same device from the same parent process (and the same disposition: open, closed by the same
  exception, or authorized as the agent's update), within ``REPEAT_FOLD_WINDOW`` (10 min) of the group's first
  occurrence, is one alert with ``summary.occurrences``, ``first_seen``/``last_seen`` and ``summary.repeat_targets``
  (:func:`_fold_repeats`). A more severe occurrence is its own alert; ``SENSOR-*``, malware, ransomware and response
  alerts are never grouped; a closed alert never takes a new occurrence. The rows stay in the data lake.
* The agent's own update (agents before 3.3.0-dev.981, which drop it at the source): an ``OEDR-LNX-0108``/``0114``
  whose ancestry holds the agent's installer while the platform has an update of the agent in progress on that
  device (an "update now" sent, a published version announced or confirmed, :func:`agent_update_in_progress`) is
  stored informational and resolved with the reason (``summary.update_authorized``); when the new version is
  confirmed after the alerts, they are relabelled (:func:`authorize_stored_agent_update`, ``system:agent-update``).
* Lifecycle notices are the device's activity, not alerts (lab 19/12/2026: 7 informational alerts per host per agent
  update; openedr/device_activity.py, :func:`lifecycle_kind`): the install window opened/closed
  (``SENSOR-INSTALL-WINDOW`` informational, ``estado=aberta|fechada``) and a ``SENSOR-STOPPING`` with
  ``authorized=true`` the platform confirmed (``platform_update``/``platform_token``) go to ``device_activity`` and
  create no alert. They still anchor the settling window of a published update. A stop the platform confirms only
  after it was stored (:func:`confirm_update_stops`) gets its activity row and, while ``new``, is resolved with the
  reason. Unauthorized, host-only ("autorizada localmente"), host-shutdown and badly signed stops, the sensor down,
  every ``SENSOR-TAMPER-*`` and a window in any other state stay alerts with their severity.
* Detect-only detections (W3.7): a cloud-only verdict on a system path (``/usr``, ``/bin``, ``/sbin``,
  ``/lib*``, ``/boot``, ``/etc``) or with the breaker open. The sensor runs no killing policy and the
  on-access neither blocks nor quarantines; ``details`` says ``detectOnly=true``. The alert says so
  (``summary.detect_only``, ``detect_only_reason`` ``system_path``/``circuit_open``, the title) and
  never claims a remediation.
* Platform alerts (``source='platform'``, review item 1 of Onda 4): what the platform itself sees, not an agent
  row. ``device.possible_clone``: a device enrolled with the ``machine_id`` of an active record of the same
  tenant that is still talking (a cloned image, or a forged ``machine_id``: the value comes from the client).
  Both records stay active (contract §10, ``openedr/gateway/app.py``); one MEDIUM alert per pair.
* ATT&CK (``openedr/attack.py``): ``mitre`` holds the techniques in ATT&CK v20.1, whatever version the agent speaks.
  An id revoked since v18.1 becomes its successor (``T1562.001`` -> ``T1685``), repeats fold, and the list as the agent
  sent it goes to ``summary.mitre_received`` when that changed anything (the data lake keeps the row as received). The
  platform's own alerts about the agent stopped, silenced or tampered with cite ``T1685`` (Disable or Modify Tools).
* Detection origin (contract §7.6, W3.7): ``threat_source``, ``threat_type``, ``rule_id``,
  ``reputation_score``, ``reputation_origin``, ``engine_generation`` and ``scan_type`` are copied into
  ``summary`` (``""`` when the agent did not send them: they are optional).
* Detection context (contract ``deteccao-contexto``): ``process_guid``, ``parent_guid``, the effective/login user,
  ``tty``, the target (``target_kind``/``target_path``/``target_address``/``target_port``) and ``context_source`` are
  copied into ``summary``; ``summary.context`` holds the parsed block (process, parent, ``lineage`` [0] = the process,
  user, target, container), built from the legacy columns for older agents (``source`` = ``legacy``). Invalid
  ``lineage`` JSON yields an empty list, never an error. Only the alert detail serves ``context``.
* ``av_events`` ``ransomware_*`` (agent contract ``docs/contratos/ransomguard.md`` §2 and §4): one alert per
  ``(device, rg_detection_id)``, created by ``ransomware_detected`` under ``external_id``
  ``ransomware:<rg_detection_id>``.
  ``result=contain`` is the agent ASKING for containment, never "contido" (lab ubuntu24, 2026-12-09: the console said
  "contido / rolled_back" with no process killed). The state, the title and the severity are assessed by
  :func:`ransom_assess` from what came after, every time something arrives, in any order: the sensor's kill report
  (``detections`` ``RESPONSE:openedr.ransomguard``, linked by :func:`ransom_link_kills`), the on-access response
  (``rg_killed``, ``rg_kill_failed``, the "já tinham saído" warning, the rollback counters) and the group's activity
  after the kill (``ransomware_extended``): ``detected`` (block asked, nothing confirmed), ``containment_failed``,
  ``containment_partial``, ``contained``, ``rolled_back``, ``partially_rolled_back``, ``irreversible``, ``audit``,
  ``suppressed``. Failed/partial containment and irreversible damage are CRITICAL (raised, never lowered by itself) and
  the alert's case hears about it (:func:`openedr.auto_cases.escalate`). Every ``RESPONSE:<rule>`` alert says what the
  response did (``mortos=[]`` with every target ``gone`` is "Resposta ativa falhou", never a success).
  ``ransomware_extended`` (new files after the
  confirmation), ``ransomware_suppressed``, ``ransomware_cleared`` and ``ransomware_response`` (rollback result)
  update THAT alert (``summary.ransomware``, ``last_seen``, a history entry). ``extended`` reopens a closed alert (the
  attack goes on). An ``extended`` whose detection has no visible alert opens one (:func:`_ransom_continues`): under
  ``ransomware:<id>`` when the detection never had an alert (its ``detected`` row was lost), under
  ``ransomware:<id>~<deleted alert id>`` when the analyst deleted it while the attack went on (lab, 2026-12-04: the
  second run of the Gunra encrypted the host and every update fell on the deleted alert); later updates of the
  detection follow that alert. The other updates of a detection without a visible alert stay in the data lake
  (logged). ``ransomware_suspect`` never becomes an alert (searchable event only). A redelivered event (same agent
  ``event_id``) changes nothing: the alert keeps the ids it applied (``summary.ransomware.events``). The ``rg_*``
  columns are parsed and bounded (16 processes, 16 files, 16 rollback steps) and the detection context
  (``process_guid``, ``lineage``…) of the attack's main process is kept like any detection's.
* ``av_events`` ``behavior_observation`` (agent contract ``docs/contratos/comportamental.md`` §3): an observation of the
  agent's behavioural engine in SHADOW mode (``mode=shadow``, ``action=observed``, ``blocked=false``), the base of the
  per-rule false-positive measurement. It **never** becomes an alert, a case or an incident, whatever its
  ``severity``: :func:`candidates` skips it before any other rule, so a later change of ``AV_ALERT_KINDS`` cannot
  turn it into one. It stays in the data lake (``ev_av``); the console reads it there (``openedr/behavior.py``).
* **Silent detections never become alerts** (DESIGN item 5): an engine detection the cloud silenced
  (reputation >= 70) is telemetry only on the agent (no kill, no quarantine), so it must not open an
  alert either. Whatever channel the agent uses — an ``av_events`` row of kind ``silent_detection``, or a
  ``detections`` row with ``action``/``actions`` ``silent`` or an identity detection carrying a reputation
  score of 70 or more — the row stays in the data lake (``ev_detection``/``ev_av``, Data Lake search) and
  no alert is created.

The gateway calls :func:`ingest` in the transaction that records the batch, after the rows are durable
in ClickHouse. After the inserts, :func:`openedr.auto_cases.correlate` groups the device's recent alerts without a
case into the cases of their attack (automatic cases, with the reason of each link). A redelivered batch, or the
same agent alert in two batches, never creates a second alert: ``(tenant, device, source, external_id)`` is unique
and the insert does nothing on conflict.

Logical delete (openedr/deletion.py): the ingest neither resurrects nor feeds a deleted alert. A redelivery of a
deleted alert's external id does nothing (it stays deleted); a new occurrence has its own external id and so its own,
visible alert; the upserted windows (tamper) give a new occurrence its own alert instead of updating the deleted one
(:func:`_past_deleted`). A RansomGuard ``ransomware_extended`` of a deleted detection opens the detection's next
alert (``ransomware:<id>~<deleted alert id>``, :func:`_ransom_continues`); its other updates go to that alert when it
exists and stay in the data lake otherwise.
"""

import hashlib
import ipaddress
import json
import logging
import re
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import Integer, String, and_, case, cast, func, literal_column, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr import attack, audit, auto_cases, detection_exceptions, device_activity
from openedr import behavior as behavior_rules
from openedr.metrics import ALERTS_CREATED
from openedr.models import (
    ALERT_SEVERITIES,
    INCLUDE_DELETED,
    SEVERITY_RANK,
    Action,
    AgentRelease,
    Alert,
    AlertHistory,
    Device,
    DeviceActivity,
    DeviceIdentity,
    DeviceUpdateStatus,
    MaintenanceToken,
)
from openedr.timeutil import iso, to_utc, utc_now

log = logging.getLogger(__name__)

# security_policy_events e device_control: só as linhas das políticas de controle que viram alerta
# (_from_policy_event; docs/features/politicas-de-controle.md §4).
ALERT_FEEDS = {"detections", "av_events", "security_policy_events", "device_control"}
CIRCUIT_OPEN = "reputation_circuit_open"
AV_ALERT_KINDS = {"clean", "process_anomaly", CIRCUIT_OPEN}
# Motor comportamental em sombra: never an alert (see the module docstring).
BEHAVIOR_OBSERVATION = "behavior_observation"
CIRCUIT_WINDOW_S = 60
# AMSI (Windows) alerts are keyed by what ran and what was found, not by the agent's event id: repeated rows of
# the same (image path, image sha256, threat) in one window are one alert (the agent dedups the same way, per
# 10 min; a forged or compromised agent cannot multiply alerts by changing event ids or PIDs).
AMSI_WINDOW_S = 600
# At most this many NEW AMSI-origin alerts per device and minute from one ingest batch; the excess is dropped
# (logged), never an error. Non-AMSI alerts are not affected.
AMSI_ALERTS_PER_MINUTE = 20
# The sensor's own health alert (01_ebpf_sensor/export.rs): alerts it dropped (per-rule budget or full queue).
SENSOR_ALERTS_DROPPED = "SENSOR-ALERTS-DROPPED"
SENSOR_DROPPED_WINDOW_S = 3600
# The agent's self-protection alerts (contract §14.4): one per device and window.
SENSOR_STOPPING = "SENSOR-STOPPING"
SENSOR_DOWN = "SENSOR-DOWN"
SENSOR_TAMPER_INTEGRITY = "SENSOR-TAMPER-INTEGRITY"
SELF_PROTECTION_WINDOW_S = 600
TAMPER_WINDOW_S = 86400
# Agent K5 (docs/contratos/autorreparo-autoprotecao.md §1.5, §2.2): the self-heal outcome (one per repair attempt)
# and the kernel anti-tamper (one per operation, target and process per 10 min, as the agent rate-limits it).
SENSOR_SELF_HEALED = "SENSOR-SELF-HEALED"
SENSOR_SELF_HEAL_FAILED = "SENSOR-SELF-HEAL-FAILED"
SENSOR_TAMPER_BLOCKED = "SENSOR-TAMPER-BLOCKED"
# Anti-tamper (agent feat/anti-tamper-pacote): tamper-intent rules share this prefix; the platform's own dead-man's
# switch (openedr/silence.py) raises SENSOR-SILENCED. All of them, plus the self-protection and self-heal alerts,
# are the console category "Adulteração do agente" (alert_category).
SENSOR_TAMPER_PREFIX = "SENSOR-TAMPER-"
SENSOR_SILENCED = "SENSOR-SILENCED"
# Agent contract §25.3: the gateway's name stopped resolving and the agent connected through the last good address,
# a device-health signal that usually means the resolver was tampered with (§25.4 RULE-LINUX-RESOLVER-TAMPER).
SENSOR_GATEWAY_DNS_FALLBACK = "SENSOR-GATEWAY-DNS-FALLBACK"
AGENT_TAMPER = "agent_tamper"
AGENT_TAMPER_POLICIES = frozenset(
    {
        SENSOR_SILENCED,
        SENSOR_STOPPING,
        SENSOR_DOWN,
        SENSOR_SELF_HEALED,
        SENSOR_SELF_HEAL_FAILED,
        SENSOR_GATEWAY_DNS_FALLBACK,
        # The sensor's planned restart that did not come back (agent PR A) and the platform's own alert of the sensor
        # out while an incident is open (sensor_out_from_status).
        "SENSOR-RESTART-FAILED",
        "SENSOR-OUT-DURING-INCIDENT",
    }
)
# Políticas de controle (docs/features/politicas-de-controle.md §4): por policy_id conhecido (CONTROL_POLICY_IDS).
ALERT_CATEGORIES = (AGENT_TAMPER, "device_control", "disk_encryption", "firewall", "network_block")
# Who asked for / did it (agent contract §18.6 ``requester_*`` columns; ``user`` only from the legacy ``requestedBy``).
REQUESTER_KEYS = ("uid", "user", "loginuid", "session", "tty", "pid", "comm", "exe", "cmdline", "source", "age_ms")
# §18.1 ``details`` tokens of the same fields (Portuguese).
_REQUESTER_TOKENS = {
    "pid": "solicitante_pid",
    "uid": "solicitante_uid",
    "loginuid": "solicitante_loginuid",
    "session": "solicitante_sessao",
    "tty": "solicitante_tty",
    "comm": "solicitante_comm",
    "source": "solicitante_fonte",
}
AUTH_BASES = ("token", "installer", "none")  # authorized_by / base=
AUTH_KINDS = ("maintenance", "update", "uninstall", "repair", "install", "promote")  # authorization / autorizacao=
TAMPER_CATEGORIES = (
    "stop",
    "unit",
    "file",
    "bpf",
    "inject",
    "preload",
    "netblock",
    "freeze",
    "clock",
    "stopping",
    # agent PR A (SENSOR-TAMPER-POLICY): the agent's policy or state files renamed, removed or rewritten
    "policy",
    "state",
)
# Contract §18.1: the tamper-intent rules (HIGH, before the service goes down) and their titles.
TAMPER_INTENT_LABEL = {
    "SENSOR-TAMPER-STOP": "tentativa de parar o agente",
    "SENSOR-TAMPER-UNIT": "unit do systemd do agente alterada",
    "SENSOR-TAMPER-FILE": "arquivos do agente adulterados",
    "SENSOR-TAMPER-BPF": "programas eBPF do agente desanexados ou removidos",
    "SENSOR-TAMPER-INJECT": "injeção ou depuração no processo do agente",
    "SENSOR-TAMPER-PRELOAD": "pré-carregamento de biblioteca (ld.so.preload / LD_PRELOAD)",
    "SENSOR-TAMPER-NETBLOCK": "bloqueio de rede para a plataforma",
    "SENSOR-TAMPER-FREEZE": "agente congelado (SIGSTOP / cgroup freeze)",
    "SENSOR-TAMPER-CLOCK": "relógio do sistema alterado",
    # Agent PR A (lab 2026-12-09: the policy chunks, keys and state of the agent renamed by the ransomware, which left
    # the on-access with "política (nenhuma)"): CRITICAL, the protection may be off.
    "SENSOR-TAMPER-POLICY": "política ou estado do agente adulterados (a proteção pode estar desligada)",
}
SENSOR_TAMPER_POLICY = "SENSOR-TAMPER-POLICY"
SENSOR_TAMPER_STOP = "SENSOR-TAMPER-STOP"
# Agent unit watch (contract §18.10, ``via=systemd``): a component that ended without its last gasp. An error exit, a
# hang the systemd watchdog killed or the kernel's OOM killer are the component failing, not someone stopping the
# agent: the agent names them "Componente do agente terminou sem aviso" and sends the first two MEDIUM. The platform
# keeps that (it used to raise them to HIGH "tentativa de parar o agente"). ``died_signal`` / ``died_unknown`` stay
# tamper intents (the honeypot's ``kill -9`` loop of 29/11/2026).
UNIT_DEATH_TITLE = "Componente do agente terminou sem aviso"
UNIT_DEATH_LABEL = {
    "died_exit": "saiu com erro",
    "died_watchdog": "travou (watchdog do systemd)",
    "died_oom": "morto por falta de memória (OOM)",
}
UNIT_DEATH_MEDIUM = ("died_exit", "died_watchdog")
# After a published update the new version settles: a component that hangs or exits, the sensor silent while it
# loads its programs, a protected path touched right after the installer's window closed (lab-linux-01, 29–30/11/2026:
# 5 of 8 updates left HIGH self-protection alerts 80 s to 9 min after the confirmed stops; the agent's settle window
# is fix/acomodacao-pos-atualizacao). Within this window after a stop the platform confirmed as its own update, the
# agent's self-protection alerts say so and the sensor-down ones drop to MEDIUM. Nothing is dropped and every other
# alert keeps its severity: an attacker who waits for an update is still seen, with the context on the alert.
UPDATE_SETTLE_WINDOW = timedelta(minutes=15)
AFTER_UPDATE_SUFFIX = " (logo após atualização publicada)"
AFTER_UPDATE_ACTOR = "system:update-settle"
UNVERIFIED_STOP_TITLE = "Parada autorizada localmente (não verificada pela plataforma)"
CONFIRMED_STOP_TITLE = "Parada autorizada do agente"
# The agent's authorized install window (17_sensor_wire/install_window.rs): it sends the opening and the closing as
# informational notices (a refused request is only logged on the host).
SENSOR_INSTALL_WINDOW = "SENSOR-INSTALL-WINDOW"
INSTALL_WINDOW_STATES = ("aberta", "fechada")
# Lifecycle notices (lab 19/12/2026, openedr/device_activity.py): the device's activity, never an alert. A stop the
# platform confirms only after it was stored as an alert is resolved with this reason.
LIFECYCLE_RESOLUTION = (
    "Resolvido automaticamente: parada autorizada confirmada pela plataforma ({check}), registrada na atividade do "
    "dispositivo."
)
LIFECYCLE_CHECK_LABEL = {
    "platform_update": "atualização publicada",
    "platform_token": "janela de manutenção emitida pela console",
}
# The installer's own kinds of authorization for an update of the agent (contract §18.2): ``promote`` is what the
# self-update writes, ``update`` an operator-driven upgrade, ``repair`` a reinstall of the same version.
UPDATE_AUTH_KINDS = ("update", "promote", "repair")
# How far from the stop the version change may be seen (the agent queues its last gasp and reports the new version
# after the restart; a slow host or a long download stays well inside it).
UPDATE_CONFIRM_WINDOW = timedelta(hours=2)
# The agent stopped because the host is shutting down or rebooting (``estado_sistema=desligando``, agent PR
# fix/fp-atualizacao-e-argv): reported, never dropped, but not a critical tamper.
HOST_SHUTDOWN_STATE = "desligando"
HOST_SHUTDOWN_TITLE = "Agente parado pelo desligamento do host"
# One host shutdown = one alert (lab 2026-12-15: 7+ LOW alerts per reboot, one per component): the stops with
# ``host_shutdown`` no more than this apart are one shutdown (:func:`_fold_host_shutdowns`). The shutdown is then
# checked after the fact by the kernel ``boot_id`` (openedr/silence.py ``verify_shutdowns``): ``pending`` until the
# device proves its boot again, ``rebooted`` (boot changed), ``forged`` (same boot: the host never went down, the
# shutdown was faked to stop the agent) or ``unverified`` (no boot to compare: treated as an unauthorized stop).
HOST_SHUTDOWN_GAP = timedelta(minutes=10)
SHUTDOWN_PENDING, SHUTDOWN_REBOOTED, SHUTDOWN_FORGED, SHUTDOWN_UNVERIFIED = (
    "pending",
    "rebooted",
    "forged",
    "unverified",
)
SHUTDOWN_REMOVED = "device_removed"
HOST_SHUTDOWN_FORGED_TITLE = "Parada com desligamento forjado: o host não reiniciou"
HOST_SHUTDOWN_UNVERIFIED_TITLE = "Parada no desligamento do host sem confirmação de reinício"
HOST_SHUTDOWN_LOCK = 0x5348_5554  # "SHUT": one ingest at a time folds a device's shutdown stops
# §18.6: the device signs its anti-tamper alerts with the key of its proof of possession (device_identity).
DEVICE_SIG_DOMAIN = "openedr-tamper-alert-v1"
SIGNATURE_STATES = ("verified", "invalid", "key_mismatch", "no_registered_key", "absent")


def alert_category(policy_id: str | None) -> str | None:
    """The console category of an alert (``agent_tamper`` = "Adulteração do agente"; ``device_control``,
    ``disk_encryption``, ``firewall`` e ``network_block`` = as políticas de controle), None for the others."""
    policy = policy_id or ""
    if policy in AGENT_TAMPER_POLICIES or policy.startswith(SENSOR_TAMPER_PREFIX):
        return AGENT_TAMPER
    for category, ids in CONTROL_POLICY_IDS.items():
        if policy in ids:
            return category
    return None


# Where a cloud-only verdict never remediates (02_fanotify_on_access/reputation_link.rs SYSTEM_ROOTS).
SYSTEM_ROOTS = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/etc")
# Detection origin columns (contract §7.6), kept in the alert summary.
ORIGIN_KEYS = (
    "threat_source",
    "threat_type",
    "rule_id",
    "reputation_score",
    "reputation_origin",
    "engine_generation",
    "scan_type",
)
ORIGIN_LIMIT = 160
SILENT_SCORE = 70
# The engine wire says `signature`/`heuristic`; the feed contract says `rules` (DESIGN item 4).
_SOURCE_ALIASES = {"signature": "rules", "heuristic": "rules"}
# Sources whose detection a reputation >= 70 silences (the block list and the cloud's own verdicts never are).
_SILENCEABLE = {"vdl", "rules", "hash", "ml", ""}
SUMMARY_LIMIT = 1024
# A command line is kept whole up to the column bound (agent contract §24, 30/11/2026): the gateway already
# refuses a column above 64 KiB (``gateway.feeds.MAX_VALUE_BYTES``), and cutting it at the summary limit hid the
# evidence (a long bash or PowerShell script showed only its first KiB).
CMDLINE_LIMIT = 64 * 1024
CMDLINE_KEYS = frozenset({"cmdline", "parent_cmdline"})
# Detection context (contract deteccao-contexto): flat columns kept in `summary`, the parsed block in
# `summary.context` (served by the alert detail only). The lineage is at most 32 nodes from a ≤ 48 KiB column.
CONTEXT_KEYS = (
    "process_guid",
    "parent_guid",
    "process_start",
    "parent_cmdline",
    "euid",
    "euser",
    "gid",
    "loginuid",
    "login_user",
    "session_id",
    "tty",
    "target_kind",
    "target_path",
    "target_address",
    "target_port",
    "context_source",
)
CONTEXT_SOURCES = {"engine", "proc", "partial"}
TARGET_KINDS = {"file", "mount", "network", "process", "boot"}
# Varredura do Windows com memória/boot (agent PR #137): ``scan_type`` memory|boot, ``region`` = endereço da região
# (memória) ou ``mbr``/``vbr<N>@<lba>`` (boot), ``pid`` = o processo varrido. Linhas de arquivo não mudam.
SCAN_TARGET_TYPES = {"memory": "process", "boot": "boot"}
REGION_LIMIT = 64
LINEAGE_NODES = 32
LINEAGE_RAW_LIMIT = 64 * 1024
LINEAGE_PATH_LIMIT = 512
LINEAGE_CMDLINE_LIMIT = CMDLINE_LIMIT
# Linux `<kboot8>:<pid>:<start_ticks>`; Windows `win:<pid>:<CreateTime FILETIME>` (contract §2).
GUID_RE = re.compile(r"(?:[0-9a-f]{1,16}|win):[0-9]{1,10}:[0-9]{1,20}")
SHA256_RE = re.compile(r"[0-9A-Fa-f]{64}")
# RansomGuard (agent contract docs/contratos/ransomguard.md): the alert of a detection and the events that update it.
RANSOM_DETECTED = "ransomware_detected"
# Agente: execução de binário de ransomware confirmado negada (lista de bloqueados, ``process_anomaly``).
RANSOM_EXEC_BLOCKED = "OpenEDR.Ransom.ExecBlocked"
RANSOM_SUSPECT = "ransomware_suspect"
RANSOM_UPDATES = ("ransomware_extended", "ransomware_suppressed", "ransomware_cleared", "ransomware_response")
RANSOM_KINDS = (RANSOM_SUSPECT, RANSOM_DETECTED, *RANSOM_UPDATES)
RANSOM_EXTERNAL_PREFIX = "ransomware:"
RANSOM_MAX_ID = 2**64 - 1  # the agent's u64
RANSOM_MAX_PROCESSES = 16
RANSOM_MAX_FILES = 16
RANSOM_MAX_FILES_KEPT = 64  # detected + extended, on the alert
RANSOM_MAX_STEPS = 16
RANSOM_MAX_LINES = 16  # warnings, kill/block failures
RANSOM_MAX_ALGORITHMS = 12
RANSOM_MAX_REMOTES = 8
RANSOM_MAX_RESPONSES = 8  # one per rollback (the console may redo it)
RANSOM_MAX_EVENTS = 256  # applied event ids (idempotency)
RANSOM_PATH_LIMIT = 1024
_RANSOM_TOKEN = re.compile(r"[A-Za-z0-9_.:\-]{1,32}")
# Honest containment (lab ubuntu24, Gunra Linux, 2026-12-09: the console said "contido / rolled_back" with no process
# killed, 50 "already exited" and every rollback step skipped). ``result=contain`` is the agent's INTENT; the state of a
# detection is assessed from what came after it (:func:`ransom_assess`): the sensor's kill report
# (``RESPONSE:openedr.ransomguard``, ``mortos=[…] recusados=[pid:motivo…]``), the on-access response (``rg_killed``,
# ``rg_kill_failed``, ``rg_warnings`` "N processo(s) … já tinham saído", the rollback counters) and the group's activity
# afterwards (``ransomware_extended``).
RANSOM_POLICY = "openedr.ransomguard"
RESPONSE_PREFIX = "RESPONSE:"  # sensor_ingest.rs response_alert: the sensor's active-response report as a detection
RANSOM_KILL_POLICY = f"{RESPONSE_PREFIX}{RANSOM_POLICY}"
RANSOM_REKILL = "OpenEDR.Ransom.Rekill"  # agent PR B: the watch kills an actor again (an extra containment attempt)
# Activity of the group up to this long after a confirmed kill is the kill itself (second-resolution timestamps).
RANSOM_GRACE_S = 5
# Activity this long after the detection without any containment evidence: the containment did not happen.
RANSOM_UNCONFIRMED_S = 30
RANSOM_MAX_KILLS = 16  # sensor kill reports kept on the alert
RANSOM_MAX_PIDS = 256  # pids of one kill report, and actor pids remembered to match later reports
RANSOM_LINK_WINDOW = timedelta(hours=1)  # a kill report follows its detection within this
RANSOM_LINK_SKEW = timedelta(seconds=60)
# summary.ransomware.state: the honest composite (console labels in web/src/pages/alerts/RansomwareCard.tsx).
RANSOM_TITLE = {
    "audit": "Ransomware detectado (só auditoria)",
    "detected": "Ransomware detectado: bloqueio pedido, contenção não confirmada",
    "containment_failed": "Ransomware: contenção falhou",
    "containment_partial": "Ransomware: contenção parcial",
    "contained": "Ransomware contido",
    "rolled_back": "Ransomware contido e revertido",
    "partially_rolled_back": "Ransomware contido, revertido parcialmente",
    "irreversible": "Ransomware contido, com dano irreversível",
    "suppressed": "Ransomware suprimido (programas liberados)",
}
RANSOM_STATES = tuple(RANSOM_TITLE)
RANSOM_CRITICAL_STATES = ("containment_failed", "containment_partial", "irreversible")
# Refusals of a kill that mean the process is not there any more (17_sensor_wire/response.rs reasons).
# ``alive_after_kill`` (agent PR B): the signal was sent and the process is still there — alive.
KILL_GONE_REASONS = ("gone", "reused")
KILL_SKIPPED_REASONS = ("init_or_invalid",)
_GONE_WARNING = re.compile(r"(\d{1,6})\s+processo\(s\) da detec\w+ j\w tinham sa\w+")
_SYSTEM_DESTROYED = re.compile(r"(\d{1,9})\s+arquivo\(s\) de sistema destru\w+")
# Agent PR B (#226): the containment list of a detection goes in batches, each a ``ransomware_extended`` of the same
# detection with ``rg_reason`` "lista de contenção da detecção N: lote i/n" — more ACTORS to contain, not activity.
_CONTAINMENT_BATCH = re.compile(r"lista de conten\w+ da detec\w+ \d+: lote (\d{1,6})/(\d{1,6})")
_RESPONSE_LIST = re.compile(r"\b([a-z_]{1,32})=\[([^\]]{0,65536})\]")
PLATFORM_SOURCE = "platform"
POSSIBLE_CLONE = "device.possible_clone"
INSERT_CHUNK = 500  # rows per INSERT (each row binds ~20 parameters)


@dataclass(frozen=True)
class FeedRow:
    feed: str
    columns: dict[str, str]
    event_id: str
    observed_at: datetime


def _clip(value: str | None, limit: int = SUMMARY_LIMIT) -> str:
    return (value or "")[:limit]


def _clip_key(key: str, value: str | None) -> str:
    """`_clip` with the limit of the column: a command line whole (``CMDLINE_LIMIT``), the rest the summary limit."""
    return _clip(value, CMDLINE_LIMIT if key in CMDLINE_KEYS else SUMMARY_LIMIT)


def _title_text(value: str | None, limit: int = 200) -> str:
    """Agent-supplied text for an alert title (threat names, findings): untrusted. Control and format
    characters (newlines, bidi overrides) become spaces, whitespace runs collapse, and the result is clipped."""
    cleaned = "".join(" " if unicodedata.category(ch)[0] in ("C", "Z") else ch for ch in (value or "")[: limit * 4])
    return " ".join(cleaned.split())[:limit]


def _severity(value: str | None) -> str:
    v = (value or "").strip().lower()
    return v if v in ALERT_SEVERITIES else "unknown"


def techniques(c: dict[str, str], *own: str) -> tuple[list[str], dict[str, list[str]]]:
    """The ATT&CK ids of a row for ``Alert.mitre``: the platform's ``own`` first, then the row's (comma-separated,
    at most 16), all in v20.1 (:func:`openedr.attack.canonical_list`); and ``{"mitre_received": <the row's ids as
    sent>}`` for the summary when normalization changed any of them (evidence), ``{}`` otherwise."""
    received = [m for m in (c.get("mitre") or "").split(",") if m][: attack.MAX_TECHNIQUES]
    changed = any(attack.canonical(m) != m for m in received)
    return attack.canonical_list([*own, *received]), ({"mitre_received": received} if changed else {})


_AV_DETAIL = re.compile(r"(\w+)=(\S+)")
_AV_SEVERITY = {"1": "informational", "2": "low", "3": "medium", "4": "high", "5": "critical"}


def _av_forwarded(c: dict[str, str]) -> dict[str, str] | None:
    """Detections the sensor forwards from the on-access engine carry the AV verdict only in
    `details` ("detectionName=… avSeverity=… bloqueado=… sha256=<hex|-> id=…", 01_ebpf_sensor/
    av_ingest.rs). Their policy priority is `info` in analytics.yaml, which says nothing about the
    threat (R3-04)."""
    details = c.get("details") or ""
    if "detectionName=" not in details:
        return None
    return dict(_AV_DETAIL.findall(details))


def _under_system_roots(path: str) -> bool:
    return any(path == root or path.startswith(root + "/") for root in SYSTEM_ROOTS)


def detected_file(c: dict[str, str]) -> str:
    """The file an antimalware detection names. Agents with the detection context (contract deteccao-contexto) send
    the process that opened it in ``exe`` and the file in ``target_path``; older ones sent the file in ``exe`` (or
    ``subject``). Read in that order, so both work."""
    return (c.get("target_path") or c.get("subject") or c.get("exe") or "").strip()


def detect_only_reason(path: str) -> str:
    """Why a detect-only detection was not remediated. The detection does not say; the agent's rule is:
    cloud-only on a system path, otherwise the breaker was open."""
    return "system_path" if _under_system_roots(path) else "circuit_open"


def origin(c: dict[str, str]) -> dict[str, str]:
    """The §7.6 columns of a row, normalised (absent = "")."""
    out = {k: _clip((c.get(k) or "").strip(), ORIGIN_LIMIT) for k in ORIGIN_KEYS}
    source = out["threat_source"].lower()
    out["threat_source"] = _SOURCE_ALIASES.get(source, source)
    out["threat_type"] = out["threat_type"].lower()
    return out


def scan_target(c: dict[str, str]) -> str | None:
    """``memory`` ou ``boot`` numa detecção da varredura do Windows com esses membros (agent PR #137): o
    ``scan_type`` e o ``target_kind`` que o agente manda juntos (memory/process, boot/boot); None nas demais."""
    scan_type = (c.get("scan_type") or "").strip().lower()
    kind = (c.get("target_kind") or "").strip().lower()
    return scan_type if SCAN_TARGET_TYPES.get(scan_type) == kind and kind else None


def ml_block(c: dict[str, str]) -> dict[str, Any] | None:
    """Contract K6: the opaque ML block the gateway already normalized (JSON object, <= 8 KiB). Kept whole in
    the alert summary for the intel exporter (``raw`` clips values); never shown as text to the analyst."""
    text = c.get("ml") or ""
    if not text:
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


BEHAVIOR_ALERT_KEYS = (
    "rule_version",
    "rule_title",
    "confidence",
    "mitre_tactics",
    "detection_id",
    "behavior_scope",
    "behavior_first_ts",
    "behavior_last_ts",
    "behavior_pack",
    "behavior_suppressed_count",
    # fase 2B (aditivo): a raiz da instância do agente de IA nas regras ``mark_origin``, alvo da contenção
    "behavior_ai_instance",
)


def behavior_alert_block(c: dict[str, str]) -> dict[str, Any] | None:
    """Agent contract docs/contratos/comportamental.md §3.4: the rule and the explainable chain of an L2 alert (a
    behavioral rule promoted to alert in its version). Only for ``threat_source=behavioral`` with ``mode=alert``;
    the chain is re-validated (``behavior.parse_chain``) and dropped when invalid, the alert stays."""
    if c.get("threat_source") != "behavioral" or c.get("mode") != "alert":
        return None
    out: dict[str, Any] = {k: _clip(c.get(k), 200) for k in BEHAVIOR_ALERT_KEYS if c.get(k)}
    out["mode"] = "alert"
    chain = behavior_rules.parse_chain(c.get("behavior_chain"))
    if chain is not None:
        out["chain"] = chain
    return out


def _uint(value: Any) -> int | None:
    """A non-negative integer from an agent value (number or text); None when absent or invalid."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value < 2**63 else None
    text = str(value or "").strip()
    return int(text) if text.isdigit() and len(text) <= 19 else None


def _guid(value: Any) -> str:
    text = str(value or "").strip()
    return text if GUID_RE.fullmatch(text) else ""


def _lineage_node(node: Any) -> dict[str, Any] | None:
    """One ancestry node of the agent's `lineage` JSON, typed and clipped; None when it is not an object."""
    if not isinstance(node, dict):
        return None
    out: dict[str, Any] = {}
    if guid := _guid(node.get("guid")):
        out["guid"] = guid
    for key in ("pid", "ppid", "uid", "euid", "start"):
        n = _uint(node.get(key))
        if n is not None:
            out[key] = n
    for key, limit in (
        ("exe", LINEAGE_PATH_LIMIT),
        ("cmdline", LINEAGE_CMDLINE_LIMIT),
        ("user", 128),
        # Windows agent (contract §8)
        ("user_sid", 184),
        ("integrity", 16),
    ):
        text = node.get(key)
        if isinstance(text, str) and text:
            out[key] = text[:limit]
    return out or None


def lineage(raw: str | None) -> list[dict[str, Any]]:
    """The agent's `lineage` column ([0] = the process, [1] = its parent, ...), parsed defensively: invalid
    JSON, a non-list or non-object nodes give what could be read (never an error), at most LINEAGE_NODES."""
    if not raw:
        return []
    try:
        value = json.loads(raw[:LINEAGE_RAW_LIMIT])
    except ValueError:
        return []
    if not isinstance(value, list):
        return []
    nodes = (_lineage_node(n) for n in value[:LINEAGE_NODES])
    return [n for n in nodes if n is not None]


def context(c: dict[str, str], sha256: str = "") -> dict[str, Any]:
    """The structured detection context (contract deteccao-contexto §3–4): the process that fired, its parent,
    the ancestry, the user and the target. Older agents send none of the new columns: the block is built from
    what they do send (pid, exe, cmdline, parent_exe, user), with `source` = "legacy"."""

    def col(key: str, limit: int = SUMMARY_LIMIT) -> str:
        return _clip((c.get(key) or "").strip(), limit)

    chain = lineage(c.get("lineage"))
    me = chain[0] if chain else {}
    up = chain[1] if len(chain) > 1 else {}
    # Na varredura de memória o `pid` é o processo VARRIDO (o alvo), não um ator: vai em `target.pid`.
    scan = scan_target(c)
    process = {
        "guid": _guid(c.get("process_guid")) or me.get("guid", ""),
        "pid": (None if scan else _uint(c.get("pid"))) or me.get("pid"),
        "ppid": _uint(c.get("ppid")) or me.get("ppid"),
        # `process_path`: the Windows AMSI row names its caller there
        "exe": col("exe") or col("process_path") or me.get("exe", ""),
        "cmdline": col("cmdline", CMDLINE_LIMIT) or me.get("cmdline", ""),
        "start": _uint(c.get("process_start")) or me.get("start"),
        "sha256": sha256.lower() if SHA256_RE.fullmatch(sha256) else "",
    }
    parent = {
        "guid": _guid(c.get("parent_guid")) or up.get("guid", ""),
        "pid": process["ppid"] or up.get("pid"),
        "exe": col("parent_exe") or up.get("exe", ""),
        "cmdline": col("parent_cmdline", CMDLINE_LIMIT) or up.get("cmdline", ""),
        "user": up.get("user", ""),
    }
    user = {
        "uid": col("uid", 16),
        "user": col("user", 128),
        "euid": col("euid", 16),
        "euser": col("euser", 128),
        "gid": col("gid", 16),
        "loginuid": col("loginuid", 16),
        "login_user": col("login_user", 128),
        "session_id": col("session_id", 16),
        "tty": col("tty", 32),
        # Windows agent (contract §8): SID, mandatory integrity level, elevated token
        "user_sid": col("user_sid", 184),
        "integrity": col("integrity", 16),
        "elevated": col("elevated", 8),
        "elevation_type": col("elevation_type", 16),
    }
    kind = col("target_kind", 16).lower()
    target: dict[str, Any] = {
        "kind": kind if kind in TARGET_KINDS else "",
        "path": col("target_path"),
        "address": col("target_address", 256),
        "port": col("target_port", 8),
    }
    # A varredura de memória/boot do Windows: a região e, na memória, o processo varrido (só quando vierem).
    if scan is not None:
        if region := col("region", REGION_LIMIT):
            target["region"] = region
        if scan == "memory" and (pid := _uint(c.get("pid"))):
            target["pid"] = pid
    container = {
        "id": col("container_id", 128),
        "image": col("image_name", 256),
        "name": col("container_name", 256),
        "pod": col("pod_name", 256),
        "namespace": col("namespace", 256),
    }
    source = col("context_source", 16).lower()
    return {
        "source": source if source in CONTEXT_SOURCES else "legacy",
        "process": process,
        "parent": parent,
        "lineage": chain,
        "user": user,
        "target": target if any(target.values()) else None,
        "container": container if container["id"] else None,
    }


def silent(c: dict[str, str]) -> bool:
    """A detection the agent only reports (reputation >= 70 silenced it): telemetry, not an alert."""
    if (c.get("action") or "").strip().lower() == "silent":
        return True
    if "silent" in {a.strip().lower() for a in (c.get("actions") or "").split(",")}:
        return True
    o = origin(c)
    try:
        score = int(o["reputation_score"])
    except ValueError:
        return False
    return score >= SILENT_SCORE and o["threat_source"] in _SILENCEABLE


_DROPPED_NUMBER = re.compile(r"\b(descartados|altos|desde|periodo_s)=([0-9]{1,18})\b")
_DROPPED_RULE = re.compile(r"([0-9]{1,18}) (\S.{0,159})")


def dropped_rules(details: str) -> list[tuple[str, int]]:
    """``(rule, count)`` from the ``details`` of a ``SENSOR-ALERTS-DROPPED`` (contract §12.4:
    ``… regras: <n> <rule>; <n> <rule>``). Anything that does not parse is skipped."""
    _, sep, tail = details.partition("regras:")
    if not sep:
        return []
    out: list[tuple[str, int]] = []
    for part in tail.split(";")[:20]:
        m = _DROPPED_RULE.fullmatch(part.strip())
        if m:
            out.append((m.group(2).strip(), int(m.group(1))))
    return out


def _sensor_dropped(c: dict[str, str], row: FeedRow) -> dict[str, Any]:
    """Contract §12.4: one alert per device and hour, whatever the sensor sent in between."""
    details = c.get("details") or ""
    numbers = dict(_DROPPED_NUMBER.findall(details))
    rules = dropped_rules(details)
    bucket = int(row.observed_at.timestamp()) // SENSOR_DROPPED_WINDOW_S
    return {
        "source": "detection",
        "external_id": f"{SENSOR_ALERTS_DROPPED}:{bucket}",
        "group_key": SENSOR_ALERTS_DROPPED,
        "severity": "high",
        "title": "Sensor descartou alertas",
        "policy_id": SENSOR_ALERTS_DROPPED,
        "mitre": [],
        "summary": {
            "dropped": numbers.get("descartados", ""),
            "dropped_high": numbers.get("altos", ""),
            "dropped_since": numbers.get("desde", ""),
            "dropped_rules": _clip("; ".join(f"{n} {rule}" for rule, n in rules)),
            "subject": _clip(c.get("subject")),
            "details": _clip(details),
            "exe": _clip(c.get("exe")),
            "pid": _clip(c.get("pid")),
        },
    }


_KV = re.compile(r"\b([a-z_]{1,32})=([^\s;]{1,200})")
_TAMPER_PATHS = re.compile(r"caminhos:\s*(.*)$")
_TOKEN = re.compile(r"[A-Za-z0-9._+@-]{1,64}")
DOWN_REASON_LABEL = {
    "stopped": "parado",
    "killed": "morto por sinal",
    "failed": "falhou",
    "start-limit-hit": "desistência do systemd",
    "unresponsive": "travado (sem resposta)",
    # agent PR A (#227): the planned restart could not run the binary again (lab 2026-12-09: loader renamed)
    "reexec_failed": "reinício planejado falhou (re-exec)",
    "exec_failed": "não conseguiu executar o binário",
    "spawn_failed": "o systemd não conseguiu iniciar o processo",
    "unknown": "motivo desconhecido",
}


def _kv(details: str) -> dict[str, str]:
    """``key=value`` tokens of a self-protection alert's ``details`` (contract §14.4); values are tokens only."""
    return {k: v for k, v in _KV.findall(details) if _TOKEN.fullmatch(v)}


_TRUE = {"true", "1", "yes", "sim"}
_COMPONENT = re.compile(r"[A-Za-z0-9._@-]{1,64}")
_WORD = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_UNKNOWN = {"?", "-"}
# ``details`` tokens of the anti-tamper rows (§18.1/§18.3): any non-blank value, cleaned by :func:`_plain`.
_DETAIL_TOKEN = re.compile(r"\b([a-z_]{1,32})=([^\s;]{1,240})")
_HEX = re.compile(r"[0-9a-fA-F]+")


def _plain(value: Any, limit: int) -> str:
    """A requester field as single-line text: scalars only, control characters become spaces, clipped."""
    if value is None or isinstance(value, dict | list):
        return ""
    text = ("true" if value else "false") if isinstance(value, bool) else str(value)
    return "".join(" " if unicodedata.category(ch)[0] == "C" else ch for ch in text[: limit * 2]).strip()[:limit]


def _detail_tokens(details: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in _DETAIL_TOKEN.findall(details):
        out.setdefault(k, v)
    return out


def _first(*values: Any) -> Any:
    return next((v for v in values if v not in (None, "") and str(v).strip() not in _UNKNOWN), "")


def authorization(c: dict[str, str], kv: dict[str, str]) -> str:
    """``authorized`` of an anti-tamper row: ``true``, ``false`` or ``""`` (not sent: an older agent). A value that
    is present but not a clear true is ``false`` (fail closed: a garbled field never makes a stop look authorized)."""
    for value in (c.get("authorized"), kv.get("authorized"), kv.get("autorizado")):
        if value is None or str(value).strip() == "":
            continue
        return "true" if str(value).strip().lower() in _TRUE else "false"
    return ""


def requester(c: dict[str, str], kv: dict[str, str]) -> dict[str, str]:
    """Who asked: the §18.6 ``requester_*`` columns, else the legacy ``requestedBy`` (a JSON object or its text,
    flattened ``requestedBy.<k>`` / ``requested_by_<k>`` columns), else the ``solicitante_*`` / ``requested_by_*``
    tokens of ``details``. ``?`` and ``-`` (unknown) are ``""``; keys absent are ``""``."""
    obj: dict[str, Any] = {}
    raw = c.get("requestedBy") or c.get("requested_by") or ""
    if raw and len(raw) <= 8192:
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            obj = parsed
    tokens = _detail_tokens(c.get("details") or "")
    out: dict[str, str] = {}
    for key in REQUESTER_KEYS:
        value = _first(
            c.get(f"requester_{key}"),
            obj.get(key),
            c.get(f"requestedBy.{key}"),
            c.get(f"requested_by_{key}"),
            c.get(f"requestedBy_{key}"),
            tokens.get(_REQUESTER_TOKENS.get(key, "")),
            kv.get(f"requested_by_{key}"),
        )
        out[key] = _plain(value, CMDLINE_LIMIT if key == "cmdline" else 1024 if key == "exe" else 128)
    return out


def component(c: dict[str, str], kv: dict[str, str]) -> str:
    """Which agent service (``component``/``componente``): a token, ``""`` otherwise."""
    for value in (c.get("component"), kv.get("component"), kv.get("componente")):
        text = (value or "").strip()
        if text:
            return text if _COMPONENT.fullmatch(text) else ""
    return ""


def _choice(value: Any, allowed: tuple[str, ...]) -> str:
    text = str(value or "").strip().lower()
    return text if text in allowed else ""


def _anti_tamper_summary(c: dict[str, str], kv: dict[str, str]) -> dict[str, str]:
    """The §18.6 fields of an anti-tamper row (columns first, the Portuguese ``details`` tokens otherwise)."""
    tokens = _detail_tokens(c.get("details") or "")
    target = _first(c.get("tamper_target"), c.get("target_path"), tokens.get("alvo"))
    operation = _first(c.get("tamper_operation"), tokens.get("operacao"))
    via = _first(c.get("tamper_via"), tokens.get("via"))
    return {
        "authorized": authorization(c, kv),
        "authorized_by": _choice(_first(c.get("authorized_by"), tokens.get("base")), AUTH_BASES),
        "authorization": _choice(_first(c.get("authorization"), tokens.get("autorizacao")), AUTH_KINDS),
        "authorization_note": _plain(_first(c.get("authorization_note"), tokens.get("nota")), 160),
        "component": component(c, kv),
        "tamper_category": _choice(_first(c.get("tamper_category"), tokens.get("categoria")), TAMPER_CATEGORIES),
        "tamper_operation": str(operation) if _WORD.fullmatch(str(operation)) else "",
        "tamper_target": _plain(target, 512),
        "tamper_via": str(via) if _WORD.fullmatch(str(via)) else "",
        **{f"requested_by_{k}": v for k, v in requester(c, kv).items()},
    }


def _requester_label(summary: dict[str, Any]) -> str:
    """Who asked, for a title: the user name, else ``uid N``, else the process name."""
    if summary.get("requested_by_user"):
        return _title_text(summary["requested_by_user"], 64)
    if summary.get("requested_by_uid"):
        return f"uid {_title_text(summary['requested_by_uid'], 16)}"
    return _title_text(summary.get("requested_by_comm"), 64)


def signature_material(c: dict[str, str]) -> dict[str, str] | None:
    """§18.6: the device's signature of an anti-tamper row and the canonical message it signs
    (``openedr-tamper-alert-v1\n<alert_id>\n<policy_id>\n<event_ts>\n<sha256 hex of details>\n<authorized>``).
    None when the row carries no ``device_sig``. Checked against the device's registered key in :func:`ingest`."""
    sig = (c.get("device_sig") or "").strip()
    if not sig:
        return None
    digest = hashlib.sha256((c.get("details") or "").encode()).hexdigest()
    authorized = "true" if (c.get("authorized") or "").strip().lower() == "true" else "false"
    message = (
        f"{DEVICE_SIG_DOMAIN}\n{c.get('alert_id') or ''}\n{c.get('policy_id') or ''}\n{c.get('event_ts') or ''}\n"
        f"{digest}\n{authorized}"
    )
    return {"sig": sig[:256], "key": (c.get("device_key") or "").strip().lower()[:128], "message": message}


def verify_device_signature(material: dict[str, str] | None, registered_key: str | None) -> str:
    """``verified`` | ``invalid`` | ``key_mismatch`` (signed by another key than the registered one) |
    ``no_registered_key`` (legacy device: nothing to check against) | ``absent`` (no signature on the row)."""
    if material is None:
        return "absent"
    if not registered_key:
        return "no_registered_key"
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(registered_key)).verify(
            bytes.fromhex(material["sig"]) if _HEX.fullmatch(material["sig"]) else b"", material["message"].encode()
        )
    except (InvalidSignature, ValueError):
        if material["key"] and material["key"] != registered_key.lower():
            return "key_mismatch"
        return "invalid"
    return "verified"


def _sensor_self(policy: str, c: dict[str, str], row: FeedRow) -> dict[str, Any]:
    """Contract §14.4: SENSOR-STOPPING / SENSOR-DOWN / SENSOR-TAMPER-INTEGRITY, one per device and window."""
    details = c.get("details") or ""
    kv = _kv(details)
    observed = int(row.observed_at.timestamp())
    summary: dict[str, str] = {
        "subject": _clip(c.get("subject")),
        "details": _clip(details),
        "exe": _clip(c.get("exe")),
        "pid": _clip(c.get("pid")),
        "rule_id": policy,
    }
    severity = "high"
    if policy == SENSOR_STOPPING:
        via_systemd = kv.get("via_systemd") == "true"
        summary.update(
            sender_pid=kv.get("remetente_pid", ""),
            sender_uid=kv.get("remetente_uid", ""),
            sender_comm=kv.get("comm", ""),
            sender_exe=_clip(c.get("parent_exe")),
            via_systemd="true" if via_systemd else "false",
        )
        title = "Sensor parando" + (
            " (systemctl stop ou desligamento)" if via_systemd else " (sinal de outro processo)"
        )
        external_id = f"{SENSOR_STOPPING}:{observed // SELF_PROTECTION_WINDOW_S}"
        if authorization(c, kv):
            # Anti-tamper agent (§18.3): every component reports its stop, authorized or not, per window. An
            # authorized stop stays MEDIUM until ingest() matches it with something the platform issued.
            summary.update(_anti_tamper_summary(c, kv))
            comp = summary["component"]
            who = _requester_label(summary) or _title_text(kv.get("comm"), 64)
            shutdown = summary["authorized"] == "false" and kv.get("estado_sistema") == HOST_SHUTDOWN_STATE
            if shutdown:
                # systemd was stopping the whole host (reboot or power-off): LOW, its own title and key, so a
                # reboot never reads as tampering and a real unauthorized stop is never grouped with it.
                summary["host_shutdown"] = "true"
                severity, title = "low", HOST_SHUTDOWN_TITLE
            elif summary["authorized"] == "false":
                severity, title = "critical", "Parada não autorizada do agente"
            else:
                severity, title = "medium", UNVERIFIED_STOP_TITLE
            title += (f": {comp}" if comp else "") + ("" if shutdown else (f" por {who}" if who else ""))
            state = "shutdown" if shutdown else "unauthorized" if summary["authorized"] == "false" else "authorized"
            # A shutdown stop keeps its own second: two stops of one component are two shutdowns (the component
            # was started again in between), folded per shutdown by _fold_host_shutdowns.
            bucket = observed if shutdown else observed // SELF_PROTECTION_WINDOW_S
            external_id = f"{SENSOR_STOPPING}:{state}:{comp or '-'}:{bucket}"
    elif policy == SENSOR_DOWN:
        reason = kv.get("motivo", "unknown")
        reason = reason if reason in DOWN_REASON_LABEL else "unknown"
        summary.update(
            down_reason=reason,
            unit=kv.get("unit", ""),
            silent_s=kv.get("calado_s", ""),
            systemd_result=kv.get("resultado", ""),
            systemd_state=kv.get("ativo", ""),
        )
        title = f"Sensor fora do ar: {DOWN_REASON_LABEL[reason]}"
        external_id = f"{SENSOR_DOWN}:{observed // SELF_PROTECTION_WINDOW_S}"
        if authorization(c, kv):
            summary.update(_anti_tamper_summary(c, kv))
            if summary["authorized"] == "true":
                severity = "medium"  # informational once ingest() confirms the authorization
                title += " (parada autorizada localmente, não verificada)"
    else:
        version = kv.get("manifesto", "-")
        paths = _TAMPER_PATHS.search(details)
        summary.update(
            integrity_state=kv.get("estado", ""),
            manifest_version=version,
            deviations=kv.get("desvios", ""),
            integrity_error=kv.get("erro", ""),
            deviated_paths=_clip(paths.group(1) if paths else ""),
        )
        summary["occurrences"] = "1"
        title = "Integridade do agente violada" + (f" ({kv['desvios']} arquivo(s))" if kv.get("desvios") else "")
        external_id = f"{SENSOR_TAMPER_INTEGRITY}:{version}:{observed // TAMPER_WINDOW_S}"
    return {
        "source": "detection",
        "external_id": _clip(external_id, 160),
        "group_key": policy,
        "severity": severity,
        "title": _clip(title, 300),
        "policy_id": policy,
        "mitre": [attack.DISABLE_OR_MODIFY_TOOLS],
        "summary": summary,
    }


SELF_PROTECTION_POLICIES = (SENSOR_STOPPING, SENSOR_DOWN, SENSOR_TAMPER_INTEGRITY)
SELF_HEAL_RESULT_LABEL = {
    "healed": "reparado",
    "failed": "reparo falhou",
    "payload_invalid": "pacote retido inválido",
    "no_payload": "sem pacote retido",
    "interrupted": "reparo interrompido",
}
# Agent 17_sensor_wire/anti_tamper.rs TamperOp: every token it sends (an unknown one shows as "operação").
TAMPER_OPERATIONS = {
    "write": "escrita",
    "unlink": "remoção",
    "rename": "renomeação",
    "setattr": "troca de atributos",
    "create": "criação",
    "kill": "sinal fatal",
    "mount": "montagem por cima",
    "prctl": "prctl",
    "bpf": "operação eBPF",
    "ptrace": "depuração (ptrace)",
    "taint": "processo contaminado",
    "config": "configuração",
    "rlimit": "troca de limites (setrlimit)",
}
# Agent §25.5: an ld.so.preload write a package manager made under the exemption (``acao=permitida``).
TAMPER_PERMITTED_REASONS = {"gerenciador_de_pacotes": "gerenciador de pacotes"}
# Agent contract §25.5: the kernel also denies writes to /etc/ld.so.preload (not an agent file: the rootkit's door).
LD_SO_PRELOAD = "/etc/ld.so.preload"
# Agent contract §25.5: a library injected into the agent's own process (read from /proc/self/maps).
INJECTED_LIBRARY = "biblioteca_injetada"
INJECTED_LIBRARY_TITLE = "Biblioteca injetada no processo do agente (rootkit de userland)"
_COUNT_24H = re.compile(r"\bcontagem_24h=([0-9]{1,4})/([0-9]{1,4})\b")
_TAMPER_TARGET = re.compile(r"\balvo=([^\s;]{1,240})")
_PARENT_EXE = re.compile(r"\bpai_exe=([^\s;]{1,240})")
_SAFE_TARGET = re.compile(r"[\x21-\x7e]{1,240}")


def _sensor_self_heal(policy: str, c: dict[str, str], row: FeedRow) -> dict[str, Any]:
    """Agent K5 §1.5: SENSOR-SELF-HEALED (medium) / SENSOR-SELF-HEAL-FAILED (high). One alert per device and repair
    attempt (``tentativa``, the root's counter) of a version and day: a redelivery, or agentd re-reading the same
    result after a restart, is the same alert; a counter that restarted after a purge and reinstall is a new one
    the next day at the latest. Without ``tentativa`` (malformed), the agent's ``alert_id`` keys it."""
    details = c.get("details") or ""
    kv = _kv(details)
    observed = int(row.observed_at.timestamp())
    healed = policy == SENSOR_SELF_HEALED
    result = kv.get("resultado", "healed" if healed else "failed")
    result = result if result in SELF_HEAL_RESULT_LABEL else ("healed" if healed else "failed")
    count = _COUNT_24H.search(details)
    paths = _TAMPER_PATHS.search(details)
    attempt = kv.get("tentativa", "")
    version = kv.get("versao", "-")
    summary: dict[str, str] = {
        "subject": _clip(c.get("subject")),
        "details": _clip(details),
        "exe": _clip(c.get("exe")),
        "pid": _clip(c.get("pid")),
        "self_heal_result": result,
        "self_heal_reason": kv.get("motivo", ""),
        "self_heal_attempt": attempt if attempt.isdigit() else "",
        "manifest_version": version,
        "repaired": kv.get("reparados", ""),
        "count_24h": count.group(1) if count else "",
        "max_24h": count.group(2) if count else "",
        "deviated_paths": _clip(paths.group(1) if paths else ""),
    }
    if attempt.isdigit():
        external_id = f"{policy}:{version}:{attempt}:{observed // TAMPER_WINDOW_S}"
    else:
        external_id = f"{policy}:{c.get('alert_id') or row.event_id}"
    title = (
        "Agente reparado automaticamente"
        if healed
        else f"Autorreparo do agente falhou: {SELF_HEAL_RESULT_LABEL[result]}"
    )
    if summary["repaired"].isdigit():
        title += f" ({summary['repaired']} arquivo(s))"
    return {
        "source": "detection",
        "external_id": _clip(external_id, 160),
        "group_key": policy,
        "severity": "medium" if healed else "high",
        "title": _clip(title, 300),
        "policy_id": policy,
        "mitre": [attack.DISABLE_OR_MODIFY_TOOLS],
        "summary": summary,
    }


def _sensor_tamper_blocked(c: dict[str, str], row: FeedRow) -> dict[str, Any]:
    """Agent K5 §2.2: SENSOR-TAMPER-BLOCKED, high when denied (``enforce``), medium when only audited. The agent
    sends at most one per (operation, target, process) every 10 min; the platform keeps one per the same key and
    window (a redelivery, or a second report in the window, never doubles it)."""
    details = c.get("details") or ""
    kv = _kv(details)
    observed = int(row.observed_at.timestamp())
    denied = kv.get("acao") == "negada"
    permitted = kv.get("acao") == "permitida"
    operation = kv.get("operacao", "")
    operation = operation if operation in TAMPER_OPERATIONS else ""
    target_match = _TAMPER_TARGET.search(details)
    target = target_match.group(1) if target_match and _SAFE_TARGET.fullmatch(target_match.group(1)) else ""
    comm = kv.get("comm", "")
    # §25.2: exe, cmdline and parent come from the exec the engine saw (``pai_exe=`` in the details).
    parent_match = _PARENT_EXE.search(details)
    parent_exe = _first(c.get("parent_exe"), parent_match.group(1) if parent_match else "")
    parent_exe = parent_exe if _SAFE_TARGET.fullmatch(parent_exe or "-") and parent_exe != "-" else ""
    summary: dict[str, str] = {
        "subject": _clip(c.get("subject")),
        "details": _clip(details),
        "exe": _clip(c.get("exe")),
        "cmdline": _clip(c.get("cmdline")),
        "parent_exe": _clip(parent_exe),
        "pid": _clip(c.get("pid")),
        "rule_id": SENSOR_TAMPER_BLOCKED,
        "tamper_action": "denied" if denied else "permitted" if permitted else "audited",
        "tamper_reason": kv.get("motivo", "") if permitted else "",
        "tamper_operation": operation,
        "tamper_target": _clip(target),
        "tamper_signal": kv.get("sinal", ""),
        "actor_pid": kv.get("pid", ""),
        "actor_uid": kv.get("uid", ""),
        "actor_comm": comm,
        "suppressed": kv.get("suprimidos", ""),
    }
    # a permitted use never folds into a denial of the same operation, target and process (nor the other way)
    key = hashlib.sha256(f"{'permitida|' if permitted else ''}{operation}|{target}|{comm}".encode()).hexdigest()[:24]
    what = TAMPER_OPERATIONS.get(operation, "operação")
    if permitted:
        why = TAMPER_PERMITTED_REASONS.get(kv.get("motivo", ""), "exceção")
        title = f"Exceção da autoproteção usada ({why}): {what}" + (f" em {target}" if target else "")
    elif target == LD_SO_PRELOAD:
        title = (
            f"Pré-carregamento de biblioteca bloqueado: {what} em {LD_SO_PRELOAD}"
            if denied
            else f"Pré-carregamento de biblioteca (auditoria): {what} em {LD_SO_PRELOAD}"
        )
    else:
        title = (
            f"Adulteração do agente bloqueada: {what}"
            if denied
            else f"Tentativa de adulteração do agente (auditoria): {what}"
        )
    if comm:
        title += f" por {comm}"
    return {
        "source": "detection",
        "external_id": _clip(f"{SENSOR_TAMPER_BLOCKED}:{key}:{observed // SELF_PROTECTION_WINDOW_S}", 160),
        "group_key": SENSOR_TAMPER_BLOCKED,
        "severity": "high" if denied else "low" if permitted else "medium",
        "title": _clip(title, 300),
        "policy_id": SENSOR_TAMPER_BLOCKED,
        "mitre": [attack.DISABLE_OR_MODIFY_TOOLS],
        "summary": summary,
    }


# The context columns that fall back to the requester's (§18.6) when the actor is the requester.
_CONTEXT_FROM_REQUESTER = {"loginuid": "loginuid", "session_id": "session", "tty": "tty"}


def _tamper_who(fields: dict[str, Any]) -> str:
    """Who did it, for the dedup key: login uid, session and terminal (the same person in the same terminal, whatever
    the pid: ``sudo`` and the command it runs), else the pid, else uid and process name."""
    login = [str(fields.get(f"requested_by_{k}") or "") for k in ("loginuid", "session", "tty")]
    if any(login):
        return "l" + "|".join(login)
    if fields.get("requested_by_pid"):
        return f"p{fields['requested_by_pid']}"
    return f"u{fields.get('requested_by_uid') or ''}|{fields.get('requested_by_comm') or ''}"


def _sensor_tamper_intent(policy: str, c: dict[str, str], row: FeedRow) -> dict[str, Any]:
    """Contract §18.1: a ``SENSOR-TAMPER-<CATEGORIA>`` intent alert, HIGH (CRITICAL when the row says so), T1685
    plus the row's techniques (:func:`techniques`), with the rule id, the requester, the operation, the target and the
    detection context. One alert per device, rule, operation, target and who (:func:`_tamper_who`) in 10 min (§18.8):
    a redelivery, the same action seen twice (``sudo`` and the command) or repeated never multiplies it
    (``occurrences`` counts), and two different targets are two alerts."""
    details = c.get("details") or ""
    kv = _kv(details)
    observed = int(row.observed_at.timestamp())
    fields = _anti_tamper_summary(c, kv)
    # the actor is the requester (exec, file, syscall): the context's login user, session and terminal, and the
    # requester's user name, from each other when one side came empty
    same = bool(fields["requested_by_pid"]) and fields["requested_by_pid"] == (c.get("pid") or "").strip()
    if same:
        c = dict(c)
        for col, key in _CONTEXT_FROM_REQUESTER.items():
            if not (c.get(col) or "").strip() and fields[f"requested_by_{key}"]:
                c[col] = fields[f"requested_by_{key}"]
        if not fields["requested_by_user"] and (c.get("user") or "").strip():
            fields["requested_by_user"] = _plain(c.get("user"), 128)
    name = _title_text(c.get("name"), 120)
    what = TAMPER_INTENT_LABEL.get(policy) or (name if name and name != policy else policy)
    who = _requester_label(fields)
    comp = fields["component"]
    title = f"Adulteração do agente: {what}" + (f" ({comp})" if comp else "") + (f" por {who}" if who else "")
    if fields["tamper_operation"] == INJECTED_LIBRARY:
        title = INJECTED_LIBRARY_TITLE + (f" ({comp})" if comp else "")
    severity = "critical" if _severity(c.get("severity")) == "critical" or policy == SENSOR_TAMPER_POLICY else "high"
    death = fields["tamper_operation"] if policy == SENSOR_TAMPER_STOP and fields["tamper_via"] == "systemd" else ""
    if death in UNIT_DEATH_LABEL:
        title = UNIT_DEATH_TITLE + (f" ({comp})" if comp else "") + f": {UNIT_DEATH_LABEL[death]}"
        severity = "medium" if death in UNIT_DEATH_MEDIUM else "high"
    mitre, received = techniques(c, attack.DISABLE_OR_MODIFY_TOOLS)
    summary: dict[str, Any] = {
        **{k: _clip_key(k, c.get(k)) for k in ("pid", "ppid", "exe", "parent_exe", "cmdline", "user", "subject")},
        "details": _clip(details),
        **{k: v for k, v in origin(c).items() if v},
        "rule_id": _clip(policy, ORIGIN_LIMIT),
        **fields,
        # §25.5: repeats of the same actor on the same target folded by the agent into this alert
        "repetitions": kv.get("repeticoes", "") if kv.get("repeticoes", "").isdigit() else "",
        **{k: _clip_key(k, (c.get(k) or "").strip()) for k in CONTEXT_KEYS},
        "context": context(c, c.get("sha256") or ""),
        **received,
    }
    key = hashlib.sha256(
        "|".join((fields["tamper_operation"], fields["tamper_target"], _tamper_who(fields))).encode()
    ).hexdigest()[:24]
    return {
        "source": "detection",
        "external_id": _clip(f"{policy}:{key}:{observed // SELF_PROTECTION_WINDOW_S}", 160),
        "group_key": _clip(policy, 200),
        "severity": severity,
        "title": _clip(title, 300),
        "policy_id": policy,
        "mitre": mitre,
        "summary": summary,
    }


# Agent PR D (segark-edr-agent #225, docs/contratos/exec-elf-novo.md §6): the exec gate's own detections. Policy
# signals about a NEW ELF nobody knows (``rule_id`` ``exec_gate:*``, ``threat_source=rules``, ``detect_only``), not
# confirmed malware: medium when the exec was denied, low when it ran without a verdict.
EXEC_GATE_PREFIX = "ExecGate/"
EXEC_GATE_NEW_UNKNOWN = "ExecGate/NewUnknown-ELF"
EXEC_GATE_UNVERIFIED = "ExecGate/Unverified-ELF"


def _exec_gate_title(name: str, blocked: bool) -> tuple[str, str]:
    if name == EXEC_GATE_NEW_UNKNOWN:
        what = "ELF novo e desconhecido negado (modo estrito)" if blocked else "ELF novo e desconhecido"
    elif name == EXEC_GATE_UNVERIFIED:
        what = (
            "ELF novo negado: sem veredito no prazo (fail-closed)"
            if blocked
            else "ELF novo executado sem veredito no prazo"
        )
    else:
        what = _title_text(name.removeprefix(EXEC_GATE_PREFIX), 120) + (" (negado)" if blocked else "")
    return ("medium" if blocked else "low"), f"Portão de execução: {what}"


def _from_detection(c: dict[str, str], row: FeedRow) -> dict[str, Any] | None:
    if silent(c):
        return None
    policy = _clip(c.get("policy_id"), 160)
    if policy == SENSOR_ALERTS_DROPPED:
        return _sensor_dropped(c, row)
    if policy in SELF_PROTECTION_POLICIES:
        return _sensor_self(policy, c, row)
    if policy in (SENSOR_SELF_HEALED, SENSOR_SELF_HEAL_FAILED):
        return _sensor_self_heal(policy, c, row)
    if policy == SENSOR_RESTART_FAILED:
        return _sensor_restart_failed(c, row)
    if policy == SENSOR_TAMPER_BLOCKED:
        return _sensor_tamper_blocked(c, row)
    if policy.startswith(SENSOR_TAMPER_PREFIX):
        return _sensor_tamper_intent(policy, c, row)
    group = c.get("incident_id") or c.get("alert_group_id") or f"policy:{policy}"
    severity, title = _severity(c.get("severity")), c.get("name") or policy or "Detecção"
    av = _av_forwarded(c)
    detect_only = av is not None and av.get("detectOnly", "").lower() == "true"
    blocked = False
    gate = False
    if av is not None:
        blocked = av.get("bloqueado", "").lower() in {"true", "sim", "1", "yes"}
        # The engine's own severity (02_fanotify_on_access/engine_link.rs av_severity: 2 low ..
        # 5 critical); a detection without one is still malware.
        severity = _AV_SEVERITY.get(av.get("avSeverity", ""), "high")
        name = av.get("detectionName", "ameaça")
        if detect_only and blocked:
            # Agent PR D (exec-elf-novo.md §5): the exec was denied, with no quarantine nor kill.
            suffix = " (exec negado, sem remediação)"
        else:
            suffix = " (somente detecção)" if detect_only else "" if blocked else " (não bloqueado)"
        title = f"Malware: {name}{suffix}"
        gate = name.startswith(EXEC_GATE_PREFIX) or (c.get("rule_id") or "").startswith("exec_gate:")
        if gate:
            # A prevention policy signal (the ELF is new and nobody knows it), never confirmed malware.
            severity, title = _exec_gate_title(name, blocked)
    sha256 = (c.get("sha256") or "").lower()
    if not sha256 and av is not None and re.fullmatch(r"[0-9A-Fa-f]{64}", av.get("sha256", "")):
        sha256 = av["sha256"].lower()
    mitre, received = techniques(c)
    out = {
        "source": "detection",
        "external_id": _clip(c.get("alert_id") or row.event_id, 160),
        "group_key": _clip(group, 200),
        "severity": severity,
        "title": _clip(title, 300),
        "policy_id": policy,
        "mitre": mitre,
        "summary": {
            **{
                k: _clip_key(k, c.get(k))
                for k in (
                    "pid",
                    "ppid",
                    "exe",
                    "parent_exe",
                    "cmdline",
                    "user",
                    "subject",
                    "details",
                    "container_id",
                    "image_name",
                    "container_name",
                    "pod_name",
                    "namespace",
                )
            },
            "sha256": sha256,
            **{k: _clip_key(k, (c.get(k) or "").strip()) for k in CONTEXT_KEYS},
            "context": context(c, sha256),
            **(
                {
                    "threat_name": _clip(av.get("detectionName"), 200),
                    "blocked": av.get("bloqueado", ""),
                    "path": _clip(detected_file(c)),
                }
                if av is not None
                else {}
            ),
            **(
                {
                    # nothing was killed or quarantined; the exec may have been denied (agent PR D)
                    "blocked": "true" if blocked else "false",
                    "detect_only": "true",
                    "detect_only_reason": "exec_gate" if gate else detect_only_reason(detected_file(c)),
                }
                if detect_only
                else {}
            ),
            **origin(c),
            **({"ml": ml} if (ml := ml_block(c)) else {}),
            **({"behavior": b} if (b := behavior_alert_block(c)) else {}),
            **received,
        },
    }
    if policy.startswith(RESPONSE_PREFIX):
        return _response_alert(policy, c, row, out)
    return out


# ------------------------------------------------------------------------------ RansomGuard


def ransom_detection_id(c: dict[str, str]) -> int | None:
    """``rg_detection_id`` as an integer 1..2^64-1 (the agent's u64), None when absent or invalid."""
    text = (c.get("rg_detection_id") or "").strip()
    if not text.isdigit() or len(text) > 20:
        return None
    value = int(text)
    return value if 0 < value <= RANSOM_MAX_ID else None


def ransom_external_id(detection_id: int) -> str:
    return f"{RANSOM_EXTERNAL_PREFIX}{detection_id}"


def _lines(value: str | None, limit: int, chars: int = RANSOM_PATH_LIMIT) -> list[str]:
    """Non-empty lines of an agent column (``\n``-separated), each clipped, at most ``limit``."""
    out = [_clip(line.strip("\r"), chars) for line in (value or "").split("\n")]
    return [line for line in out if line.strip()][:limit]


def _csv_tokens(value: str | None, limit: int, chars: int = 64) -> list[str]:
    return [_clip(v.strip(), chars) for v in (value or "").split(",") if v.strip()][:limit]


def _count(value: str | None) -> int | None:
    n = _uint(value)
    return n if n is not None and n <= 2**32 else None


def ransom_processes(value: str | None) -> list[dict[str, Any]]:
    """``rg_processes``: one ``pid:start_ticks:image`` per line (the image may contain ``:``)."""
    out: list[dict[str, Any]] = []
    for line in _lines(value, RANSOM_MAX_PROCESSES):
        pid, _, rest = line.partition(":")
        start, _, image = rest.partition(":")
        out.append({"pid": _uint(pid), "start": _uint(start), "image": _clip(image, RANSOM_PATH_LIMIT)})
    return out


def ransom_steps(value: str | None) -> list[dict[str, str]]:
    """``rg_rollback_steps``: one ``step<TAB>path<TAB>result`` per line. Each field is clipped on its own, so a
    long path never hides the result."""
    out: list[dict[str, str]] = []
    for line in (value or "").split("\n"):
        if len(out) >= RANSOM_MAX_STEPS:
            break
        parts = line.strip("\r").split("\t")
        if not any(p.strip() for p in parts):
            continue
        step = parts[0]
        result = parts[-1] if len(parts) >= 3 else ""
        path = "\t".join(parts[1:-1]) if len(parts) >= 3 else (parts[1] if len(parts) == 2 else "")
        out.append(
            {
                "step": _clip(step, 64),
                "path": _clip(path, RANSOM_PATH_LIMIT),
                "result": _clip(result, RANSOM_PATH_LIMIT),
            }
        )
    return out


def ransom_detail(c: dict[str, str]) -> dict[str, Any]:
    """The group of a ``ransomware_*`` row (``rg_*`` columns), typed and bounded."""
    tokens = _csv_tokens(c.get("rg_algorithms"), RANSOM_MAX_ALGORITHMS, 32)
    algorithms = [a for a in tokens if _RANSOM_TOKEN.fullmatch(a)]
    files = _lines(c.get("rg_files"), RANSOM_MAX_FILES)
    total = _count(c.get("rg_files_total"))
    mode = (c.get("rg_mode") or "").strip().lower()
    return {
        "detection_id": str(ransom_detection_id(c) or ""),
        "group": _clip((c.get("rg_group") or "").strip(), 32),
        "mode": mode if mode in ("off", "audit", "block") else "",
        "algorithms": algorithms,
        "processes": ransom_processes(c.get("rg_processes")),
        "files": files,
        "files_total": max(total or 0, len(files)),
        "remote_clients": _csv_tokens(c.get("rg_remote_clients"), RANSOM_MAX_REMOTES),
        "reason": _title_text(c.get("rg_reason"), 256),
    }


RANSOM_COUNTS = ("killed", "restored", "removed", "conflicts", "unrecoverable", "restore_failed", "sessions_dropped")
_TRUTHY = ("true", "yes", "1", "sim")


def ransom_response(c: dict[str, str], row: FeedRow) -> dict[str, Any]:
    """What a ``ransomware_response`` reports: containment observed and the rollback (``rg_*`` R4/R5 columns).

    ``gone``: the detection's processes that had already exited when the response began (they are not kills), read
    from the agent's warning "N processo(s) da detecção já tinham saído" (there is no column for it)."""
    result = (c.get("result") or "").strip().lower()
    warnings = _lines(c.get("rg_warnings"), RANSOM_MAX_LINES, 600)
    gone = sum(int(m.group(1)) for w in warnings if (m := _GONE_WARNING.search(w)))
    return {
        "event_id": row.event_id,
        "at": iso(row.observed_at),
        "result": result if result in ("done", "partial", "failed") else _clip(result, 32),
        "succeeded": (c.get("succeeded") or "").strip().lower() == "true",
        "rollback": (c.get("rg_rollback") or "").strip().lower() == "yes",
        **{k: _count(c.get(f"rg_{k}")) for k in RANSOM_COUNTS},
        "gone": gone,
        "kill_failed": _lines(c.get("rg_kill_failed"), RANSOM_MAX_LINES, 256),
        "steps": ransom_steps(c.get("rg_rollback_steps")),
        "warnings": warnings,
        "blocked_ips": _csv_tokens(c.get("rg_blocked_ips"), RANSOM_MAX_LINES),
        "block_failed": _lines(c.get("rg_block_failed"), RANSOM_MAX_LINES, 256),
    }


def _pids(text: str) -> list[int]:
    out = [int(p) for p in text.split(",") if p.strip().isdigit() and len(p.strip()) <= 10]
    return list(dict.fromkeys(out))[:RANSOM_MAX_PIDS]


# Resposta de rede (contrato do agente bloqueio-rede.md §2.1, aditivo desde 11/12/2026): o ``ResponseReport`` traz
# ``ip_remoto=`` (``block-remote-ip``) ou ``cgroup=`` (``isolate-process-network``); nenhuma delas mata processo, então
# o desfecho sai das recusas (:func:`response_outcome`), nunca de ``mortos=[]``.
NETWORK_RESPONSE_ACTIONS = ("block-remote-ip", "isolate-host", "isolate-process-network")
_RESPONSE_REMOTE_IP = re.compile(r"\bip_remoto=([0-9A-Fa-f:.]{2,45})(?=\s|$)")
_RESPONSE_CGROUP = re.compile(r"\bcgroup=(/[A-Za-z0-9._@:+=,/-]{0,255})(?=\s|$)")


# Contenção da instância de IA pedida pelo motor comportamental (contrato do agente comportamental.md §3.5): dois
# relatórios com a mesma ``detection_id``, o do sensor (``ordered``: ordem entregue, nada contido ainda) e o do
# responder (``done``, com a conta dos processos, ou ``refused``). Em ``audit`` só há o do sensor.
CONTAIN_AI_INSTANCE_ACTION = "contain-ai-instance"
CONTAINMENT_STAGES = ("audit", "ordered", "done", "refused")
_RESPONSE_INSTANCE = re.compile(r"\binstancia=([0-9a-f]{8}:[0-9]{1,10}:[0-9]{1,20})(?=\s|$)")


def _containment(kv: dict[str, str], details: str) -> dict[str, Any] | None:
    stage = kv.get("etapa", "")
    if stage not in CONTAINMENT_STAGES:
        return None
    instance = _RESPONSE_INSTANCE.search(details)
    detection = kv.get("detection_id", "")
    return {
        "stage": stage,
        "instance": instance.group(1) if instance else "",
        "detection_id": detection if _WORD.fullmatch(detection) else "",
        "total": _count(kv.get("total")),
        "confirmed": _count(kv.get("confirmados")),
        "spared": _count(kv.get("poupados")),
        "alive": _count(kv.get("vivos")),
        "complete": kv.get("completa") == "true",
    }


def _containment_outcome(report: dict[str, Any]) -> str:
    """``audit``, ``ordered`` (em andamento), ``refused``, ``contained`` (instância inteira), ``partial`` ou
    ``failed``."""
    c = report["containment"]
    if c["stage"] != "done":
        return str(c["stage"])
    if c["complete"] and not c["alive"]:
        return "contained"
    return "partial" if c["confirmed"] else "failed"


def _response_ip(details: str) -> str:
    m = _RESPONSE_REMOTE_IP.search(details or "")
    if m is None:
        return ""
    try:
        ip = ipaddress.ip_address(m.group(1))
    except ValueError:
        return ""
    # IPv4 mapeado vira IPv4 (como o `canonical()` do agente): o texto de `::ffff:a.b.c.d` muda entre versões do Python
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


def response_report(details: str) -> dict[str, Any]:
    """The sensor's active-response report (``response`` v2, 14_agent_daemon/sensor_ingest.rs ``response_alert``):
    ``acao=… modo=… mortos=[…] auditados=[…] recusados=[pid:motivo(errno),…] truncado=… cap_kill=…`` and, since agent
    PR B (#226), ``contidos_no_kernel=[…]`` (denied by the kernel before the kill). Tolerant: an absent field is empty,
    an unknown one ignored (an older agent has no ``contidos_no_kernel``)."""
    lists = {k: v for k, v in _RESPONSE_LIST.findall(details or "")}
    kv = _kv(_RESPONSE_LIST.sub(" ", details or ""))
    refused: list[dict[str, Any]] = []
    for item in lists.get("recusados", "").split(","):
        pid, _, reason = item.strip().partition(":")
        if not pid.isdigit() or len(pid) > 10 or len(refused) >= RANSOM_MAX_PIDS:
            continue
        reason = reason.split("(", 1)[0].strip()
        refused.append({"pid": int(pid), "reason": reason if _WORD.fullmatch(reason or "-") else "other"})
    mode = kv.get("modo", "")
    truncated = kv.get("truncado")
    return {
        "action": kv.get("acao", ""),
        "mode": mode if mode in ("off", "audit", "enforce") else "",
        "killed": _pids(lists.get("mortos", "")),
        "would_kill": _pids(lists.get("auditados", "")),
        "refused": refused,
        "gone": sum(1 for r in refused if r["reason"] in KILL_GONE_REASONS),
        "truncated": None if truncated is None else truncated.lower() in _TRUTHY,
        "cap_kill": kv.get("cap_kill", ""),
        "kernel_contained": _pids(lists.get("contidos_no_kernel", "")),
        "remote_ip": _response_ip(details),
        "cgroup": m.group(1) if (m := _RESPONSE_CGROUP.search(details or "")) else "",
        "containment": _containment(kv, details) if kv.get("acao") == CONTAIN_AI_INSTANCE_ACTION else None,
    }


def response_outcome(report: dict[str, Any]) -> str:
    """``killed`` (every target ended), ``partial`` (some ended, some refused while still alive), ``failed`` (an
    enforced kill that ended nobody: every target had exited, was refused or was the wrong process), ``audit``
    (dry run) or ``off``. The network responses (:data:`NETWORK_RESPONSE_ACTIONS`) end ``applied`` or ``refused``; the
    containment of an AI instance follows its stage (:func:`_containment_outcome`)."""
    if report["containment"] is not None:
        return _containment_outcome(report)
    if report["mode"] == "audit":
        return "audit"
    if report["mode"] == "off":
        return "off"
    if report["action"] in NETWORK_RESPONSE_ACTIONS:
        # ``applied`` (o IP bloqueado, o host ou o cgroup isolado) ou ``refused`` (o motivo em ``refused``)
        return "refused" if report["refused"] else "applied"
    alive = [r for r in report["refused"] if r["reason"] not in (*KILL_GONE_REASONS, *KILL_SKIPPED_REASONS)]
    if not report["killed"]:
        return "failed"
    return "partial" if alive or report["truncated"] else "killed"


def _response_alert(policy: str, c: dict[str, str], row: FeedRow, base: dict[str, Any]) -> dict[str, Any]:
    """A ``RESPONSE:<rule>`` row says what the active response DID, never a success by itself: ``mortos=[]`` with
    every target ``gone`` is a failed containment (lab 2026-12-09: the console showed "Resposta ativa (enforce)" as
    if the ransomware had been stopped)."""
    report = response_report(c.get("details") or "")
    outcome = response_outcome(report)
    rule = _title_text(c.get("name"), 200)
    rule = rule.split(": ", 1)[1] if rule.startswith("Resposta ativa") and ": " in rule else rule
    rule = rule or policy.removeprefix(RESPONSE_PREFIX)
    ransom = policy == RANSOM_KILL_POLICY
    severity = base["severity"] if base["severity"] in ALERT_SEVERITIES and base["severity"] != "unknown" else "high"
    if report["action"] in NETWORK_RESPONSE_ACTIONS:
        title = _network_response_title(report, outcome, rule)
        summary = dict(base["summary"])
        summary["response"] = report
        summary["response_outcome"] = outcome
        summary["rule"] = _clip(rule, 200)
        if report["remote_ip"]:
            summary["remote_ip"] = report["remote_ip"]
        return {**base, "severity": severity, "title": _clip(title, 300), "summary": summary}
    if report["containment"] is not None:
        if outcome in ("partial", "failed"):
            severity = _max_severity(severity, "high")
        summary = {**base["summary"], "response": report, "response_outcome": outcome, "rule": _clip(rule, 200)}
        title = _containment_title(report, outcome, rule)
        return {**base, "severity": severity, "title": _clip(title, 300), "summary": summary}
    alive = sum(1 for r in report["refused"] if r["reason"] not in (*KILL_GONE_REASONS, *KILL_SKIPPED_REASONS))
    if outcome == "failed":
        extra = []
        if report["gone"]:
            extra.append(f"{report['gone']} já tinham saído")
        if alive:
            extra.append(f"{alive} recusado(s)")
        title = f"Resposta ativa falhou: nenhum processo encerrado ({rule})" + (
            f" — {', '.join(extra)}" if extra else ""
        )
        severity = "critical" if ransom else _max_severity(severity, "high")
    elif outcome == "partial":
        title = (
            f"Resposta ativa parcial: {len(report['killed'])} processo(s) encerrado(s), {alive} ainda vivo(s) ({rule})"
        )
        if report["truncated"]:
            title = f"Resposta ativa parcial: lista de processos truncada ({rule})"
        severity = "critical" if ransom else _max_severity(severity, "high")
    elif outcome == "killed":
        title = f"Resposta ativa: {len(report['killed'])} processo(s) encerrado(s) ({rule})"
    elif outcome == "audit":
        title = f"Resposta ativa em auditoria: {len(report['would_kill'])} processo(s) seriam encerrados ({rule})"
    else:
        title = f"Resposta ativa desligada ({rule})"
    summary = dict(base["summary"])
    summary["response"] = report
    summary["response_outcome"] = outcome
    summary["rule"] = _clip(rule, 200)
    return {**base, "severity": severity, "title": _clip(title, 300), "summary": summary}


# Motivo da recusa de uma resposta de rede (17_sensor_wire/response.rs REFUSE_REASONS) em texto.
NETWORK_REFUSAL_TEXT = {
    "no_target": "o alerta não tinha IP remoto",
    "not_blockable": "endereço não bloqueável",
    "protected": "endereço protegido (gerência, never_block, DNS/DHCP ou o próprio host)",
    "disabled": "bloqueio dinâmico desligado na política",
    "full": "teto de bloqueios atingido",
    "rate_limited": "limite de bloqueios por minuto atingido",
    "channel_error": "falha no canal com o serviço de isolamento",
    "bad_request": "pedido inválido",
    "already_isolated": "o host já estava isolado",
    "cooldown": "outro auto-isolamento há menos de 10 minutos",
}


# Por que a instância de IA não foi contida (17_sensor_wire/response.rs REFUSE_REASONS), em texto.
CONTAINMENT_REFUSAL_TEXT = {
    "policy_unverified": "a política assinada não pôde ser conferida no host",
    "stale_order": "o pedido venceu antes de ser executado",
    "not_ai_instance": "a raiz não é um agente de IA do catálogo",
    "not_instance": "a detecção não identifica uma instância de agente de IA",
    "unattributed": "a detecção não tem regra e versão conferidas",
    "not_alert": "a regra não está em alerta na política do host",
    "not_permitted": "a política do host não permite esta ação para a regra",
    "latch_off": "a trava global da resposta está desligada",
    "disabled": "o aceite de prevenção não está ligado na política do host",
    "breaker_open": "o disjuntor da resposta está aberto",
    "rate_limited": "o limite de ações por minuto foi atingido",
    "cooldown": "a instância já foi contida há menos de 10 minutos",
    "critical": "o processo é protegido",
    "gone": "o processo já tinha saído",
    "reused": "o PID já era de outro processo",
    "identity_unknown": "a identidade do processo não pôde ser conferida",
    "hash_unknown": "a detecção não trouxe o hash do executável",
    "hash_unavailable": "o hash do executável não pôde ser lido",
    "hash_mismatch": "o executável mudou depois da detecção",
    "no_executor": "este agente não executa a ação",
    "executor_failed": "a execução falhou no host",
}


def _containment_title(report: dict[str, Any], outcome: str, rule: str) -> str:
    c = report["containment"]
    if outcome == "audit":
        return f"Contenção do agente de IA em simulação: nada foi encerrado ({rule})"
    if outcome == "ordered":
        return f"Contenção do agente de IA em andamento ({rule})"
    if outcome == "refused":
        reason = report["refused"][0]["reason"] if report["refused"] else "other"
        return f"Contenção do agente de IA recusada: {CONTAINMENT_REFUSAL_TEXT.get(reason, reason)} ({rule})"
    if outcome == "contained":
        return f"Agente de IA contido: {c['confirmed'] or 0} processo(s) encerrado(s) ({rule})"
    if outcome == "partial":
        return (
            f"Contenção parcial do agente de IA: {c['confirmed']} processo(s) encerrado(s), "
            f"{c['alive'] or 0} ainda vivo(s) ({rule})"
        )
    return f"Contenção do agente de IA falhou: nenhum processo encerrado ({rule})"


def _network_response_title(report: dict[str, Any], outcome: str, rule: str) -> str:
    """O título de uma resposta de rede: o que foi (ou seria) feito, ou por que não foi."""
    action, ip, cgroup = report["action"], report["remote_ip"], report["cgroup"]
    target = {
        "block-remote-ip": f"IP remoto {ip}" if ip else "IP remoto",
        "isolate-host": "host",
        "isolate-process-network": f"rede do processo ({cgroup})" if cgroup else "rede do processo",
    }[action]
    if outcome == "audit":
        verb = {
            "block-remote-ip": "bloquearia o",
            "isolate-host": "isolaria o",
            "isolate-process-network": "cortaria a",
        }
        return f"Resposta de rede em auditoria: {verb[action]} {target} ({rule})"
    if outcome == "off":
        return f"Resposta de rede desligada ({rule})"
    if outcome == "refused":
        reason = report["refused"][0]["reason"] if report["refused"] else "other"
        why = NETWORK_REFUSAL_TEXT.get(reason, reason)
        return f"Resposta de rede não aplicada: {target} — {why} ({rule})"
    done = {"block-remote-ip": "bloqueado", "isolate-host": "isolado", "isolate-process-network": "isolada"}
    return f"Resposta de rede: {target} {done[action]} ({rule})"


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


def _ransom_name(c: dict[str, str], detail: dict[str, Any]) -> str:
    algorithm = detail["algorithms"][0] if detail["algorithms"] else ""
    return _title_text(c.get("threat_name")) or (f"OpenEDR.Ransom.{algorithm}" if algorithm else "ransomware")


def containment_batch(reason: str) -> bool:
    """A ``ransomware_extended`` that only carries more actors of the containment list (agent PR B), not activity."""
    return _CONTAINMENT_BATCH.search(reason or "") is not None


def _ransom_facts(rg: dict[str, Any], c: dict[str, str], detail: dict[str, Any]) -> None:
    """What a ``ransomware_detected|extended`` row adds to the facts the state is assessed from (in place). Since
    agent PR B the ``processes`` of a detection are only its actors (the trigger first) and the event ``pid`` is the
    one that closed the trigger; an older agent's list may hold bystanders (the lab's 16 setup writers)."""
    pids = [p["pid"] for p in detail["processes"] if p.get("pid")]
    if c.get("kind") == RANSOM_DETECTED and (trigger := _uint(c.get("pid"))):
        pids.append(trigger)
        image = next((p["image"] for p in detail["processes"] if p.get("pid") == trigger), "")
        rg["actor"] = {"pid": trigger, "start": _uint(c.get("pid_start_ticks")), "image": image}
    rg["actor_pids"] = list(dict.fromkeys([*(rg.get("actor_pids") or []), *pids]))[-RANSOM_MAX_PIDS:]
    if containment_batch(detail["reason"]):
        return  # more actors to contain, never destruction
    destroyed = _SYSTEM_DESTROYED.search(detail["reason"])
    if destroyed:
        rg["system_destroyed"] = int(rg.get("system_destroyed") or 0) + int(destroyed.group(1))


def _ransom_alert(c: dict[str, str], row: FeedRow) -> dict[str, Any] | None:
    """The alert of a ``ransomware_detected`` row (None without a valid ``rg_detection_id``). ``result=contain`` is
    the agent asking for containment: the state is ``detected`` until the kill is confirmed (:func:`ransom_assess`)."""
    detection_id = ransom_detection_id(c)
    if detection_id is None:
        log.warning("ransomware_detected without a valid rg_detection_id: no alert (event %s)", row.event_id)
        return None
    detail = ransom_detail(c)
    requested = (c.get("result") or "").strip().lower() == "contain"
    name = _ransom_name(c, detail)
    summary: dict[str, Any] = {
        k: _clip_key(k, c.get(k)) for k in ("kind", "threat_name", "threat_type", "path", "result", "trigger", "pid")
    }
    summary.update(
        rg_detection_id=detail["detection_id"],
        rg_mode=detail["mode"],
        rg_algorithms=",".join(detail["algorithms"]),
        rg_files_total=str(detail["files_total"]),
        rg_remote_clients=",".join(detail["remote_clients"]),
        rg_reason=detail["reason"],
        rg_requested="true" if requested else "false",
        **{k: _clip_key(k, (c.get(k) or "").strip()) for k in CONTEXT_KEYS},
    )
    if any(c.get(k) for k in ("process_guid", "lineage", "target_kind")):
        summary["context"] = context(c, c.get("sha256") or "")
    rg: dict[str, Any] = {
        **detail,
        "name": name,
        "requested": requested,
        "detected_at": iso(row.observed_at),
        "updates": [],
        "responses": [],
        "kills": [],
        "events": [row.event_id],
    }
    _ransom_facts(rg, c, detail)
    rg.update(ransom_assess(rg))
    summary["ransomware"] = rg
    _ransom_flat(summary, rg)
    group = detail["group"]
    return {
        "source": "av",
        "external_id": ransom_external_id(detection_id),
        "group_key": _clip(f"ransomware:{group}" if group else f"ransomware:{detection_id}", 200),
        "severity": rg["severity"],
        "title": _clip(f"{RANSOM_TITLE[rg['state']]}: {name}", 300),
        "policy_id": RANSOM_POLICY,
        "mitre": ["T1486"],
        "summary": summary,
    }


def _ransom_flat(summary: dict[str, Any], rg: dict[str, Any]) -> None:
    """The flat summary columns the alert list and the SIEM read (the detail is ``summary.ransomware``)."""
    summary["rg_state"] = rg["state"]
    summary["rg_containment"] = rg["containment"]
    summary["rg_recovery"] = rg["recovery"]
    summary["contained"] = "true" if rg["containment"] == "contained" else "false"


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return to_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


def ransom_assess(rg: dict[str, Any]) -> dict[str, Any]:
    """The honest state of a RansomGuard detection from the facts stored on its alert (pure, order-independent: a
    kill report, a response and the group's later activity may arrive in any order and in any batch).

    * ``containment``: ``audit`` (the policy only audits), ``requested`` (block asked, nothing confirmed yet),
      ``failed`` (no process of the attack ended — the targets had exited, were refused, or the kill was not
      allowed —, or the group acted after the kill, or kept acting with no containment evidence),
      ``partial`` (some ended, some stayed alive, or the agent's list was truncated) or ``contained`` (at least one
      process ended, none alive, and no activity of the group after the kill).
    * ``recovery``: ``none``, ``rolled_back`` (restored, nothing failed or lost), ``partial`` (restored some) or
      ``irreversible`` (nothing restored and something lost: unrecoverable files, failed or skipped steps, system
      files destroyed without a copy).
    * ``state``: the composite (:data:`RANSOM_TITLE`), ``severity`` (critical when containment failed or was partial,
      or the damage is irreversible) and ``why`` (short reasons in pt-BR for the console)."""
    requested = bool(rg.get("requested"))
    kills = [k for k in rg.get("kills") or [] if isinstance(k, dict)]
    responses = [r for r in rg.get("responses") or [] if isinstance(r, dict)]
    enforced = [k for k in kills if k.get("mode") == "enforce"]
    killed_pids = sorted({p for k in enforced for p in k.get("killed") or []})
    response_killed = max((r.get("killed") or 0 for r in responses), default=0)
    kill_times = [t for k in enforced if k.get("killed") and (t := _ts(k.get("at")))]
    kill_times += [t for r in responses if (r.get("killed") or 0) > 0 and (t := _ts(r.get("at")))]
    kill_at = max(kill_times) if kill_times else None
    alive_refused = {
        r["pid"]
        for k in enforced
        for r in k.get("refused") or []
        if isinstance(r, dict) and r.get("reason") not in (*KILL_GONE_REASONS, *KILL_SKIPPED_REASONS)
    } - set(killed_pids)
    latest = responses[-1] if responses else None
    alive_after = len((latest or {}).get("kill_failed") or [])
    gone = max(
        sum(int(k.get("gone") or 0) for k in enforced), max((int(r.get("gone") or 0) for r in responses), default=0)
    )
    audit_only = [k for k in kills if k.get("mode") in ("audit", "off")]
    attempted = bool(kills) or any(
        (r.get("killed") or 0) > 0 or r.get("kill_failed") or (r.get("gone") or 0) > 0 for r in responses
    )
    # the latest report says whether its list was cut (the later batches of agent PR B complete an earlier one)
    truncated = bool(enforced) and bool(enforced[-1].get("truncated"))
    last_activity = _ts(rg.get("last_activity_at"))
    detected_at = _ts(rg.get("detected_at"))
    system_destroyed = int(rg.get("system_destroyed") or 0)
    why: list[str] = []

    if not requested:
        containment = "audit"
        why.append("A política só audita: nenhum processo é encerrado.")
    elif not attempted:
        late = (
            last_activity is not None
            and detected_at is not None
            and last_activity > detected_at + timedelta(seconds=RANSOM_UNCONFIRMED_S)
        )
        if late:
            containment = "failed"
            why.append(
                f"O ataque continuou {int((last_activity - detected_at).total_seconds())} s depois da detecção sem "
                "nenhuma confirmação de encerramento."
            )
        else:
            containment = "requested"
            why.append("Bloqueio pedido; o agente ainda não confirmou o encerramento de nenhum processo.")
    elif not killed_pids and response_killed == 0:
        containment = "failed"
        why.append("Nenhum processo do ataque foi encerrado.")
        if gone:
            why.append(f"{gone} processo(s) da lista de contenção já tinham saído (não eram o atacante ativo).")
        if alive_refused or alive_after:
            why.append(f"{max(len(alive_refused), alive_after)} processo(s) seguiram vivos (recusa ou falha do kill).")
        if audit_only and not enforced:
            why.append("O agente só auditou o encerramento (sem aceite de prevenção ou resposta ativa desligada).")
    elif (
        last_activity is not None
        and kill_at is not None
        and last_activity > kill_at + timedelta(seconds=RANSOM_GRACE_S)
    ):
        containment = "failed"
        after = int((last_activity - kill_at).total_seconds())
        why.append(f"O ataque continuou depois do encerramento: atividade do grupo {after} s após o último encerrado.")
    elif alive_refused or alive_after or truncated:
        containment = "partial"
        if alive_refused or alive_after:
            why.append(f"{max(len(alive_refused), alive_after)} processo(s) do ataque seguiram vivos.")
        if truncated:
            why.append("A lista de processos do agente foi truncada: nem todos os atores foram alvo.")
    else:
        containment = "contained"
        n = max(len(killed_pids), response_killed)
        why.append(f"{n} processo(s) encerrado(s) e nenhuma atividade do grupo depois.")

    rollbacks = [r for r in responses if r.get("rollback")]
    recovery = "none"
    if rollbacks:
        r = rollbacks[-1]
        restored = r.get("restored") or 0
        lost = (r.get("unrecoverable") or 0) + (r.get("restore_failed") or 0) + (r.get("conflicts") or 0)
        bad_steps = [s for s in r.get("steps") or [] if str(s.get("result", "")).split(":", 1)[0] != "done"]
        if restored > 0 and not lost and not bad_steps and r.get("result") == "done" and not system_destroyed:
            recovery = "rolled_back"
            why.append(f"Rollback restaurou {restored} arquivo(s) sem falhas.")
        elif restored > 0:
            recovery = "partial"
            why.append(f"Rollback restaurou {restored} arquivo(s), com perdas ou falhas.")
        elif lost or bad_steps or system_destroyed or r.get("result") in ("partial", "failed"):
            recovery = "irreversible"
            why.append("O rollback não restaurou nenhum arquivo.")
    if system_destroyed:
        if recovery == "none":
            recovery = "irreversible"
        why.append(
            f"{system_destroyed} arquivo(s) de sistema destruído(s) sem cópia: o host pode precisar de restauração."
        )

    if rg.get("lifecycle") == "suppressed":
        state = "suppressed"
    elif containment == "audit":
        state = "audit"
    elif containment == "requested":
        state = "detected"
    elif containment == "failed":
        state = "containment_failed"
    elif containment == "partial":
        state = "containment_partial"
    else:
        state = {"rolled_back": "rolled_back", "partial": "partially_rolled_back", "irreversible": "irreversible"}.get(
            recovery, "contained"
        )
    critical = state in RANSOM_CRITICAL_STATES or recovery == "irreversible" or system_destroyed > 0
    return {
        "state": state,
        "containment": containment,
        "recovery": recovery,
        "severity": "critical" if critical and state != "suppressed" else "high",
        "why": why[:8],
        "killed_pids": killed_pids[:RANSOM_MAX_PIDS],
        "gone": gone,
        "kill_at": iso(kill_at) if kill_at else None,
        "kernel_contained": sorted({p for k in enforced for p in k.get("kernel_contained") or []})[:RANSOM_MAX_PIDS],
    }


RANSOM_LIFECYCLE = {
    "ransomware_suppressed": "suppressed",
    "ransomware_cleared": "cleared",
}


def _apply_ransom_update(rg: dict[str, Any], c: dict[str, str], row: FeedRow) -> dict[str, Any]:
    """``summary.ransomware`` after one update row (pure). The history entry it produces is returned in
    ``rg["_change"]`` (removed by the caller)."""
    kind = c.get("kind", "")
    out = dict(rg)
    change: dict[str, Any] = {"ransomware": kind.removeprefix("ransomware_")}
    if kind == "ransomware_extended":
        detail = ransom_detail(c)
        files = list(out.get("files") or [])
        files += [f for f in detail["files"] if f not in files]
        out["files"] = files[:RANSOM_MAX_FILES_KEPT]
        out["files_total"] = max(int(out.get("files_total") or 0), detail["files_total"], len(out["files"]))
        procs = list(out.get("processes") or [])
        procs += [p for p in detail["processes"] if p not in procs]
        out["processes"] = procs[:RANSOM_MAX_PROCESSES]
        out["algorithms"] = list(dict.fromkeys([*(out.get("algorithms") or []), *detail["algorithms"]]))[
            :RANSOM_MAX_ALGORITHMS
        ]
        out["remote_clients"] = list(dict.fromkeys([*(out.get("remote_clients") or []), *detail["remote_clients"]]))[
            :RANSOM_MAX_REMOTES
        ]
        batch = _CONTAINMENT_BATCH.search(detail["reason"])
        if batch:
            # Agent PR B: another batch of the containment list (same detection), not the group acting.
            out["containment_batches"] = max(int(out.get("containment_batches") or 0), int(batch.group(2)))
            change["batch"] = f"{batch.group(1)}/{batch.group(2)}"
        else:
            previous = _ts(out.get("last_activity_at"))
            if previous is None or row.observed_at > previous:
                out["last_activity_at"] = iso(row.observed_at)
            out["activity_count"] = int(out.get("activity_count") or 0) + 1
        _ransom_facts(out, c, detail)
        change["files_total"] = out["files_total"]
    elif kind == "ransomware_response":
        response = ransom_response(c, row)
        out["responses"] = [*(out.get("responses") or []), response][-RANSOM_MAX_RESPONSES:]
        out["response"] = response
        change.update(result=response["result"], rollback=response["rollback"])
    else:
        out["lifecycle"] = RANSOM_LIFECYCLE[kind]
    entry = {"kind": kind, "at": iso(row.observed_at), "event_id": row.event_id}
    out["updates"] = [*(out.get("updates") or []), entry][-RANSOM_MAX_EVENTS:]
    out["events"] = [*(out.get("events") or []), row.event_id][-RANSOM_MAX_EVENTS:]
    out["_change"] = change
    return out


def apply_kill_report(rg: dict[str, Any], report: dict[str, Any], event_id: str, at: datetime) -> dict[str, Any]:
    """``summary.ransomware`` with one sensor kill report (``RESPONSE:openedr.ransomguard``) added (pure)."""
    out = dict(rg)
    entry = {**report, "event_id": event_id, "at": iso(at)}
    out["kills"] = [*(out.get("kills") or []), entry][-RANSOM_MAX_KILLS:]
    out["events"] = [*(out.get("events") or []), event_id][-RANSOM_MAX_EVENTS:]
    return out


def _legacy_requested(rg: dict[str, Any], summary: dict[str, Any]) -> bool:
    """An alert stored before the honest states: ``result=contain`` was saved as ``state=contained`` and
    ``summary.contained=true`` (both meant "asked", never "done")."""
    if "requested" in rg:
        return bool(rg["requested"])
    if summary.get("rg_requested") in ("true", "false"):
        return summary["rg_requested"] == "true"
    return summary.get("contained") == "true" or rg.get("state") in ("contained", "responded", "rolled_back")


def _ransom_commit(
    db: Session, alert: Alert, summary: dict[str, Any], rg: dict[str, Any], change: dict[str, Any], at: datetime
) -> None:
    """Re-assess the detection after new facts and write it back: state, title, severity (never lowered), the flat
    columns, a history entry and, when it got worse, the case."""
    rg["requested"] = _legacy_requested(rg, summary)
    previous = rg.get("state") if rg.get("containment") else None  # legacy alerts had no assessment
    rg.update(ransom_assess(rg))
    summary["ransomware"] = rg
    _ransom_flat(summary, rg)
    if "response" in rg:
        summary["rg_rollback"] = "yes" if rg["response"]["rollback"] else "no"
        summary["rg_response"] = rg["response"]["result"]
    summary["rg_files_total"] = str(rg.get("files_total", ""))
    alert.summary = summary
    alert.last_seen = max(to_utc(alert.last_seen), at)
    alert.updated_at = utc_now()
    if rg["state"] != previous:
        change["state"] = [previous, rg["state"]]
        change["why"] = rg["why"]
    if not summary.get("rg_continues"):
        name = rg.get("name") or _title_text(summary.get("threat_name")) or "ransomware"
        alert.title = _clip(f"{RANSOM_TITLE[rg['state']]}: {name}", 300)
    escalated = SEVERITY_RANK.get(rg["severity"], 0) > SEVERITY_RANK.get(alert.severity, 0)
    if escalated:
        change["severity"] = [alert.severity, rg["severity"]]
        alert.severity, alert.severity_rank = rg["severity"], SEVERITY_RANK[rg["severity"]]
    if rg["state"] != previous and (escalated or rg["state"] in RANSOM_CRITICAL_STATES):
        auto_cases.escalate(
            db,
            alert,
            "containment_changed",
            {"alert_id": str(alert.id), "title": alert.title, "state": rg["state"], "why": rg["why"]},
            utc_now(),
        )


def _ransom_alert_of(
    db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, detection_id: int
) -> tuple[Alert | None, str, bool]:
    """The visible alert of a RansomGuard detection (locked), following the alerts opened after a delete
    (``ransomware:<id>~<deleted alert id>``, at most ``DELETED_HOPS``). Also returns the external id a NEW alert of
    the detection takes (the base one, or the successor of the last deleted alert) and whether one was deleted."""
    base = ransom_external_id(detection_id)
    external_id, deleted = base, False
    for _ in range(DELETED_HOPS + 1):
        alert = db.execute(
            select(Alert)
            .where(
                Alert.tenant_id == tenant_id,
                Alert.device_id == device_id,
                Alert.source == "av",
                Alert.external_id == external_id,
            )
            .with_for_update()
        ).scalar_one_or_none()
        if alert is not None:
            return alert, external_id, deleted
        gone = db.execute(
            select(Alert.id)
            .where(
                Alert.tenant_id == tenant_id,
                Alert.device_id == device_id,
                Alert.source == "av",
                Alert.external_id == external_id,
                Alert.deleted_at.is_not(None),
            )
            .execution_options(**INCLUDE_DELETED)
        ).first()
        if gone is None:
            return None, external_id, deleted
        external_id, deleted = f"{_clip(base, 140)}~{gone.id.hex[:12]}", True
    log.warning("detection %d: %d deleted alerts in a row, no new alert", detection_id, DELETED_HOPS)
    return None, "", deleted


def _ransom_continues(
    db: Session,
    tenant_id: uuid.UUID,
    device_id: uuid.UUID,
    row: FeedRow,
    detection_id: int,
    external_id: str,
    deleted: bool,
) -> bool:
    """A ``ransomware_extended`` of a detection without a visible alert: the attack goes on, so it gets its own
    alert (the files and new processes of the row; the ones of the original detection are in the data lake).
    True when it was created."""
    if not external_id:
        return False
    c = row.columns
    detail = ransom_detail(c)
    requested = (c.get("result") or "").strip().lower() == "contain"
    why = "o alerta anterior foi excluído" if deleted else "sem o alerta da detecção"
    title = f"Ransomware: o ataque continua na detecção {detection_id} ({why})"
    summary: dict[str, Any] = {
        k: _clip_key(k, c.get(k)) for k in ("kind", "threat_name", "threat_type", "path", "result", "trigger", "pid")
    }
    summary.update(
        rg_detection_id=detail["detection_id"],
        rg_mode=detail["mode"],
        rg_algorithms=",".join(detail["algorithms"]),
        rg_files_total=str(detail["files_total"]),
        rg_remote_clients=",".join(detail["remote_clients"]),
        rg_reason=detail["reason"],
        rg_requested="true" if requested else "false",
        rg_continues="after_delete" if deleted else "without_alert",
        **{k: _clip_key(k, (c.get(k) or "").strip()) for k in CONTEXT_KEYS},
    )
    at = iso(row.observed_at)
    entry = {"kind": c.get("kind", ""), "at": at, "event_id": row.event_id}
    rg: dict[str, Any] = {
        **detail,
        "name": _ransom_name(c, detail),
        "requested": requested,
        "detected_at": at,
        "last_activity_at": at,
        "activity_count": 1,
        "updates": [entry],
        "responses": [],
        "kills": [],
        "events": [row.event_id],
    }
    _ransom_facts(rg, c, detail)
    rg.update(ransom_assess(rg))
    summary["ransomware"] = rg
    _ransom_flat(summary, rg)
    group = detail["group"]
    values = {
        "tenant_id": tenant_id,
        "device_id": device_id,
        "source": "av",
        "external_id": external_id,
        "group_key": _clip(f"ransomware:{group}" if group else f"ransomware:{detection_id}", 200),
        "severity": rg["severity"],
        "severity_rank": SEVERITY_RANK[rg["severity"]],
        "title": _clip(title, 300),
        "policy_id": RANSOM_POLICY,
        "mitre": ["T1486"],
        "summary": summary,
        "event_id": row.event_id,
        "observed_at": row.observed_at,
        "first_seen": row.observed_at,
        "last_seen": row.observed_at,
        "raw": {k: _clip(v, 2048) for k, v in list(c.items())[:64]},
    }
    created = db.execute(
        pg_insert(Alert).values(**values).on_conflict_do_nothing(constraint="uq_alert_external").returning(Alert.id)
    ).first()
    if created is None:
        return False
    log.warning("detection %d goes on without a visible alert (%s): alert %s opened", detection_id, why, created.id)
    ALERTS_CREATED.inc()
    return True


def ransom_update(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, row: FeedRow) -> bool:
    """Apply a ``ransomware_extended|suppressed|cleared|response`` row to the alert of its detection (or, for an
    ``extended`` of a detection without a visible alert, open one: :func:`_ransom_continues`); the same event twice
    changes nothing. True when an alert changed or was created."""
    c = row.columns
    detection_id = ransom_detection_id(c)
    if detection_id is None:
        log.warning("%s without a valid rg_detection_id: ignored (event %s)", c.get("kind"), row.event_id)
        return False
    alert, successor, deleted = _ransom_alert_of(db, tenant_id, device_id, detection_id)
    if alert is None:
        if c.get("kind") == "ransomware_extended":
            return _ransom_continues(db, tenant_id, device_id, row, detection_id, successor, deleted)
        log.info("%s for detection %d without its alert: kept in the data lake only", c.get("kind"), detection_id)
        return False
    summary = dict(alert.summary or {})
    rg = dict(summary.get("ransomware") or {})
    if row.event_id in (rg.get("events") or []):
        return False  # redelivered
    rg = _apply_ransom_update(rg, c, row)
    change = rg.pop("_change")
    _ransom_commit(db, alert, summary, rg, change, row.observed_at)
    if c.get("kind") == "ransomware_extended" and alert.status in CLOSED_STATUSES:
        previous = alert.status
        alert.status, alert.closed_at, alert.closed_by = "new", None, None
        change["status"] = [previous, "new"]
        audit.record(
            db,
            action="alert.reopen",
            actor_type="system",
            actor_id="alerts",
            tenant_id=tenant_id,
            target_type="alert",
            target_id=str(alert.id),
            detail={"policy_id": RANSOM_POLICY, "previous_status": previous, "event_id": row.event_id},
        )
    db.add(AlertHistory(alert_id=alert.id, tenant_id=tenant_id, actor="agent", change=change))
    return True


def _ransom_alert_for_kill(db: Session, kill: Alert) -> Alert | None:
    """The ransomware alert a sensor kill report belongs to (locked): a detection of the same device seen up to
    :data:`RANSOM_LINK_WINDOW` before whose actors include the report's pid (the sensor reports the first process it
    was given), else the latest one with the same threat; the watch's re-kill (``OpenEDR.Ransom.Rekill``, agent PR B)
    goes to the latest detection of the device."""
    s = kill.summary or {}
    at = to_utc(kill.observed_at)
    query = (
        select(Alert)
        .where(
            Alert.tenant_id == kill.tenant_id,
            Alert.device_id == kill.device_id,
            Alert.source == "av",
            Alert.policy_id == RANSOM_POLICY,
            Alert.observed_at >= at - RANSOM_LINK_WINDOW,
            Alert.observed_at <= at + RANSOM_LINK_SKEW,
        )
        .order_by(Alert.observed_at.desc())
        .limit(20)
        .with_for_update()
    )
    candidates_ = db.execute(query).scalars().all()
    if not candidates_:
        return None
    pid = _uint(s.get("pid"))
    if pid:
        for a in candidates_:
            rg = (a.summary or {}).get("ransomware") or {}
            pids = set(rg.get("actor_pids") or []) | {
                p.get("pid") for p in rg.get("processes") or [] if isinstance(p, dict)
            }
            if pid in pids:
                return a
    rule = str(s.get("rule") or "")
    for a in candidates_:
        if rule and rule == (a.summary or {}).get("threat_name"):
            return a
    return candidates_[0] if rule == RANSOM_REKILL else None


def ransom_link_kills(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, now: datetime | None = None) -> int:
    """Attach the device's recent sensor kill reports (``RESPONSE:openedr.ransomguard`` alerts not linked yet) to their
    ransomware alert and re-assess it. Run after every batch that carried either side: the kill report (feed
    ``detections``) and the detection (feed ``av_events``) travel in different batches, in any order. Returns how
    many were linked."""
    now = now or utc_now()
    pending = (
        db.execute(
            select(Alert)
            .where(
                Alert.tenant_id == tenant_id,
                Alert.device_id == device_id,
                Alert.policy_id == RANSOM_KILL_POLICY,
                Alert.created_at >= now - RANSOM_LINK_WINDOW * 2,
                Alert.summary["ransomware_alert_id"].astext.is_(None),
            )
            .order_by(Alert.observed_at)
            .limit(64)
            .with_for_update(skip_locked=True)
        )
        .scalars()
        .all()
    )
    linked = 0
    for kill in pending:
        target = _ransom_alert_for_kill(db, kill)
        if target is None:
            continue
        summary = dict(target.summary or {})
        rg = dict(summary.get("ransomware") or {})
        kill_summary = dict(kill.summary or {})
        kill_summary["ransomware_alert_id"] = str(target.id)
        kill.summary = kill_summary
        linked += 1
        if kill.event_id in (rg.get("events") or []):
            continue
        report = kill_summary.get("response") if isinstance(kill_summary.get("response"), dict) else {}
        rg = apply_kill_report(rg, report, kill.event_id or str(kill.id), to_utc(kill.observed_at))
        change: dict[str, Any] = {
            "ransomware": "kill_report",
            "outcome": kill_summary.get("response_outcome", ""),
            "killed": len(report.get("killed") or []),
            "alert_id": str(kill.id),
        }
        _ransom_commit(db, target, summary, rg, change, to_utc(kill.observed_at))
        db.add(AlertHistory(alert_id=target.id, tenant_id=tenant_id, actor="agent", change=change))
    return linked


# ------------------------------------------------------------------------------ the sensor during an incident

# Lab 2026-12-09: the Gunra renamed the dynamic loader; the sensor's planned restart (to apply the policy) never came
# back, and the platform only showed a SENSOR-DOWN 5 min later, as a separate HIGH alert. While a ransomware or tamper
# incident is open, the sensor going down is the incident getting worse: CRITICAL, at once, in the incident's case.
SENSOR_RESTART_FAILED = "SENSOR-RESTART-FAILED"  # agent PR A: the planned restart did not come back
SENSOR_OUT_DURING_INCIDENT = "SENSOR-OUT-DURING-INCIDENT"  # platform alert from the computerStatus
INCIDENT_WINDOW = timedelta(hours=6)
INCIDENT_SUFFIX = " — durante incidente aberto"
SENSOR_OUT_STATES = ("disconnected", "never_connected")


def open_incident(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, at: datetime) -> Alert | None:
    """The device's open incident a sensor outage aggravates: its worst open (``new``/``in_progress``) ransomware or
    agent-tamper alert of HIGH or more seen in the last :data:`INCIDENT_WINDOW`, None without one."""
    return db.execute(
        select(Alert)
        .where(
            Alert.tenant_id == tenant_id,
            Alert.device_id == device_id,
            Alert.status.in_(("new", "in_progress")),
            Alert.severity_rank >= SEVERITY_RANK["high"],
            Alert.last_seen >= at - INCIDENT_WINDOW,
            # the settling of a published update (UPDATE_SETTLE_WINDOW) is not an incident
            Alert.summary["after_platform_update"].astext.is_(None),
            or_(
                Alert.policy_id.in_((RANSOM_POLICY, RANSOM_KILL_POLICY)),
                Alert.policy_id.like(f"{SENSOR_TAMPER_PREFIX}%"),
            ),
        )
        .order_by(Alert.severity_rank.desc(), Alert.last_seen.desc())
        .limit(1)
    ).scalar_one_or_none()


def _incident_kind(alert: Alert) -> str:
    return "ransomware" if alert.policy_id in (RANSOM_POLICY, RANSOM_KILL_POLICY) else "adulteração do agente"


def _aggravates(v: dict[str, Any]) -> bool:
    policy, s = v["policy_id"], v["summary"]
    if policy in (SENSOR_DOWN, SENSOR_RESTART_FAILED):
        return s.get("authorized") != "true"
    return policy == SENSOR_STOPPING and s.get("authorized") == "false" and s.get("host_shutdown") != "true"


def _during_incident(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, values: list[dict[str, Any]]) -> None:
    """A SENSOR-DOWN, SENSOR-RESTART-FAILED or unauthorized SENSOR-STOPPING while an incident is open: CRITICAL, the
    title says so and the summary names the incident (``incident_alert_id``; :func:`_attach_to_incident` puts it in
    the incident's case after the insert)."""
    targets = [v for v in values if _aggravates(v)]
    if not targets:
        return
    incident = open_incident(db, tenant_id, device_id, max(v["observed_at"] for v in targets))
    if incident is None:
        return
    for v in targets:
        v["severity"], v["severity_rank"] = "critical", SEVERITY_RANK["critical"]
        if not v["title"].endswith(INCIDENT_SUFFIX):
            v["title"] = _clip(v["title"], 300 - len(INCIDENT_SUFFIX)) + INCIDENT_SUFFIX
        v["summary"] = {
            **v["summary"],
            "incident_alert_id": str(incident.id),
            "incident_title": _clip(incident.title, 300),
            "incident_kind": _incident_kind(incident),
        }


def _attach_to_incident(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, values: list[dict[str, Any]]) -> None:
    """After the insert: the alerts :func:`_during_incident` marked join the incident's case (when it has one), and
    the incident alert records the outage (``summary.sensor_out_*``, a history entry)."""
    for v in values:
        incident_id = v["summary"].get("incident_alert_id")
        if not incident_id:
            continue
        alert = db.execute(
            select(Alert).where(
                Alert.tenant_id == tenant_id,
                Alert.device_id == device_id,
                Alert.source == v["source"],
                Alert.external_id == v["external_id"],
            )
        ).scalar_one_or_none()
        incident = db.get(Alert, uuid.UUID(incident_id))
        if alert is None or incident is None:
            continue
        _mark_sensor_out(db, incident, alert, v["observed_at"])


def _mark_sensor_out(db: Session, incident: Alert, alert: Alert, at: datetime) -> None:
    """The incident alert records the outage; the outage joins the incident's case, whose priority follows."""
    summary = dict(incident.summary or {})
    if summary.get("sensor_out_alert_id") == str(alert.id):
        return
    summary.update(sensor_out_at=iso(at), sensor_out_alert_id=str(alert.id), sensor_out_title=_clip(alert.title, 300))
    incident.summary = summary
    incident.updated_at = utc_now()
    db.add(
        AlertHistory(
            alert_id=incident.id,
            tenant_id=incident.tenant_id,
            actor="system:incident",
            change={"sensor": "out", "alert_id": str(alert.id), "title": alert.title},
        )
    )
    if incident.case_id is not None and alert.case_id is None:
        auto_cases.attach(db, incident.case_id, alert, "sensor fora durante o incidente")
    auto_cases.escalate(db, alert, "sensor_out", {"alert_id": str(alert.id), "title": alert.title}, at)


def sensor_out_from_status(
    db: Session, device: Device, before: dict[str, Any], snapshot: dict[str, Any], now: datetime | None = None
) -> bool:
    """The gateway's ``computerStatus``: the sensor reported ``disconnected`` (or the agent announced/performed a
    planned restart) while an incident is open on the device. A platform alert at once (CRITICAL when the sensor is
    out, HIGH for a planned restart that came back), one per incident, sensor boot and kind,
    in the incident's case. The agent's own SENSOR-DOWN comes 30 s to 5 min later (after the planned-restart window),
    if the agentd still talks. True when it was created.

    Planned restart: ``services@sensorPlannedRestarts`` went up since the previous status."""
    now = now or utc_now()
    sh = snapshot.get("sensorHealth") if isinstance(snapshot.get("sensorHealth"), dict) else {}
    services = snapshot.get("services") if isinstance(snapshot.get("services"), dict) else {}
    old_services = before.get("services") if isinstance(before.get("services"), dict) else {}
    state = str(sh.get("state") or "")
    restarts = _uint(services.get("sensorPlannedRestarts")) or 0
    planned = restarts > (_uint(old_services.get("sensorPlannedRestarts")) or 0)
    out = state in SENSOR_OUT_STATES
    if not (out or planned):
        return False
    incident = open_incident(db, device.tenant_id, device.id, now)
    if incident is None:
        return False
    kind = "out" if out else "planned"
    severity = "critical" if out else "high"
    what = _incident_kind(incident)
    if out:
        title = f"Sensor fora durante incidente aberto ({what}): o host está sem detecção nem contenção"
        details = (
            "O agente informou o sensor desconectado enquanto há um incidente aberto neste dispositivo. Sem o sensor "
            "não há detecção, contenção nem rollback. Verifique o host pela console (isolamento, resposta remota) "
            "ou fisicamente: o ataque pode ter danificado dependências do agente."
        )
    else:
        title = f"Sensor em reinício planejado durante incidente aberto ({what}): proteção interrompida"
        details = (
            "O sensor reiniciou (ou anunciou que vai reiniciar) para aplicar a política enquanto há um incidente "
            "aberto. Durante o reinício não há detecção nem contenção; confirme que ele voltou."
        )
    boot = _clip(str(sh.get("bootId") or "-"), 40)
    values = {
        "tenant_id": device.tenant_id,
        "device_id": device.id,
        "source": PLATFORM_SOURCE,
        "external_id": _clip(f"{SENSOR_OUT_DURING_INCIDENT}:{incident.id.hex[:12]}:{kind}:{boot}", 160),
        "group_key": _clip(incident.group_key or f"policy:{SENSOR_OUT_DURING_INCIDENT}", 200),
        "severity": severity,
        "severity_rank": SEVERITY_RANK[severity],
        "title": _clip(title, 300),
        "policy_id": SENSOR_OUT_DURING_INCIDENT,
        "mitre": [attack.DISABLE_OR_MODIFY_TOOLS],
        "summary": {
            "hostname": _clip(device.hostname, 255),
            "sensor_state": _clip(state, 32),
            "planned_restart": "true" if planned else "false",
            "incident_alert_id": str(incident.id),
            "incident_title": _clip(incident.title, 300),
            "incident_kind": what,
            "details": details,
        },
        "raw": {},
        "event_id": "",
        "observed_at": now,
        "first_seen": now,
        "last_seen": now,
    }
    created = db.execute(
        pg_insert(Alert).values(**values).on_conflict_do_nothing(constraint="uq_alert_external").returning(Alert.id)
    ).first()
    if created is None:
        return False
    ALERTS_CREATED.inc()
    alert = db.get(Alert, created.id)
    if alert is not None:
        _mark_sensor_out(db, incident, alert, now)
    log.warning(
        "sensor %s during the open incident %s on device %s: alert %s", kind, incident.id, device.id, created.id
    )
    return True


def _sensor_restart_failed(c: dict[str, str], row: FeedRow) -> dict[str, Any]:
    """Agent PR A: ``SENSOR-RESTART-FAILED``, the sensor's planned restart did not come back (lab 2026-12-09: the
    re-exec failed because the attack renamed the dynamic loader). CRITICAL, one per device, component and 10 min."""
    details = c.get("details") or ""
    kv = _detail_tokens(details)
    reason = _title_text(kv.get("motivo") or kv.get("erro") or "", 120)
    comp = _title_text(kv.get("componente") or kv.get("component") or "", 64)
    observed = int(row.observed_at.timestamp())
    title = (
        "Sensor não voltou do reinício planejado" + (f" ({comp})" if comp else "") + (f": {reason}" if reason else "")
    )
    return {
        "source": "detection",
        "external_id": _clip(f"{SENSOR_RESTART_FAILED}:{comp or '-'}:{observed // SELF_PROTECTION_WINDOW_S}", 160),
        "group_key": SENSOR_RESTART_FAILED,
        "severity": "critical",
        "title": _clip(title, 300),
        "policy_id": SENSOR_RESTART_FAILED,
        "mitre": [attack.DISABLE_OR_MODIFY_TOOLS],
        "summary": {
            "details": _clip(details),
            "rule_id": SENSOR_RESTART_FAILED,
            "component": comp,
            "restart_error": reason,
            "pid": _clip(c.get("pid")),
            "exe": _clip(c.get("exe")),
        },
    }


def is_amsi(row: FeedRow) -> bool:
    """An AMSI-origin AV row that can become an alert (a script detection or an abuse/tamper signal)."""
    c = row.columns
    return row.feed == "av_events" and c.get("trigger") == "amsi" and c.get("kind") in ("clean", "process_anomaly")


def amsi_external_id(c: dict[str, str], row: FeedRow) -> str:
    """Stable id of an AMSI alert: kind, image path (the script host) and threat, per ``AMSI_WINDOW_S``. The
    buffer hash (``sha256``) and the PID are deliberately out of the key: they change per script and per process,
    so keying on them would let a forged agent multiply alerts — exactly what this guards against."""
    key = "\x1f".join((c.get("kind", ""), (c.get("process_path") or "").lower(), c.get("threat_name", "")))
    digest = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:32]
    return f"amsi:{digest}:{int(row.observed_at.timestamp()) // AMSI_WINDOW_S}"


def _from_av(c: dict[str, str], row: FeedRow) -> dict[str, Any] | None:
    kind = c.get("kind", "")
    if kind not in AV_ALERT_KINDS or (kind != CIRCUIT_OPEN and silent(c)):
        return None
    threat = _title_text(c.get("threat_name"))
    external_id = _clip(c.get("event_id") or row.event_id, 160)
    group_key = _clip(c.get("correlation_id") or f"av:{threat or kind}", 200)
    if kind == CIRCUIT_OPEN:
        # Possible outbreak, or a compromised agentd feeding bad scores: worth a look, not an incident.
        severity, title = "medium", "Disjuntor de reputação aberto"
        bucket = int(row.observed_at.timestamp()) // CIRCUIT_WINDOW_S
        external_id, group_key = f"{CIRCUIT_OPEN}:{bucket}", CIRCUIT_OPEN
    elif kind == "clean" and c.get("trigger") == "amsi":
        # Windows AMSI: a script stopped before it ran (``result=blocked``: the verdict reached the script host
        # in time), one the policy only reports (``amsi.block`` off) that did run, or a block verdict that did
        # not reach the host before its deadline (``detected_not_delivered``: the script most likely ran).
        # Never a file and never a quarantine entry. ``path``/``app_name`` come from the script host: never in
        # the title.
        result = c.get("result", "")
        blocked = result == "blocked" and c.get("succeeded") == "true"
        severity = "high" if blocked else "critical"
        if blocked:
            what = "Script malicioso bloqueado (AMSI)"
        elif result == "detected_not_delivered":
            what = "Script malicioso executado (AMSI, veredito não entregue)"
        else:
            what = "Script malicioso executado (AMSI, só reportado)"
        title = f"{what}: {threat or 'ameaça'}"
    elif kind == "clean" and (scan := scan_target(c)) is not None:
        # Varredura do Windows com memória/boot: reportada, nada removido (o processo segue rodando; o setor fica).
        severity = "critical"
        where = "na memória de um processo" if scan == "memory" else "no setor de boot"
        title = f"Malware {where}: {threat or 'ameaça'}"
    elif kind == "clean":
        # A file that could not be quarantined is still on disk.
        severity = "high" if c.get("succeeded") == "true" else "critical"
        title = f"Malware: {threat or 'ameaça'}" + ("" if c.get("succeeded") == "true" else " (não removido)")
    elif threat == RANSOM_EXEC_BLOCKED:
        # RansomGuard: o binário de um ransomware confirmado tentou rodar de novo (lista de bloqueados do agente).
        severity = "high"
        blocked = c.get("result") == "blocked" and c.get("succeeded") == "true"
        title = "Execução de ransomware bloqueada" if blocked else "Execução de ransomware detectada (não bloqueada)"
    else:
        severity = _severity(c.get("severity"))
        severity = severity if severity != "unknown" else "medium"
        title = f"Anomalia de processo: {_title_text(c.get('findings')) or threat or 'processo suspeito'}"
    out: dict[str, Any] = {
        "source": "av",
        "external_id": external_id,
        "group_key": group_key,
        "severity": severity,
        "title": _clip(title, 300),
        "policy_id": "",
        "mitre": [],
        "summary": {
            k: _clip_key(k, c.get(k))
            for k in (
                "kind",
                "threat_name",
                "threat_type",
                "path",
                "sha256",
                "succeeded",
                "result",
                "trigger",
                "quarantine_id",
                "correlation_id",
                "pid",
                "findings",
            )
        },
    }
    # An AV event may carry the §7.6 origin too (a post-hoc cloud verdict, a block-list hit).
    out["summary"].update({k: v for k, v in origin(c).items() if k != "threat_type" and v})
    if (ml := ml_block(c)) is not None:
        out["summary"]["ml"] = ml
    # Detection context (contract deteccao-contexto): the Windows agent names who called AMSI (guid, user,
    # lineage) and the scanned file as the target. Only when the agent sent it: an AV row without context
    # carries no process of its own (a scheduled scan has no actor).
    if any(c.get(k) for k in ("process_guid", "lineage", "target_kind")):
        out["summary"]["context"] = context(c, c.get("sha256") or "")
    if scan_target(c) is not None:
        # Memória/boot (agent PR #137): o alvo e a região também no resumo, para a lista de detecções.
        out["summary"]["target_kind"] = _clip((c.get("target_kind") or "").strip().lower(), 16)
        out["summary"]["region"] = _clip((c.get("region") or "").strip(), REGION_LIMIT)
    if is_amsi(row):
        out["external_id"] = amsi_external_id(c, row)
    return out


def candidates(rows: list[FeedRow]) -> list[dict[str, Any]]:
    """Alert values for the rows of one batch (pure; no database access)."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    amsi_per_minute: dict[int, int] = {}
    amsi_dropped = 0
    for row in rows:
        if row.feed == "av_events" and row.columns.get("kind") == BEHAVIOR_OBSERVATION:
            continue  # shadow-mode observation: data lake only, never an alert, a case or an incident
        if row.feed == "detections":
            alert = _from_detection(row.columns, row)
        elif row.feed == "av_events" and row.columns.get("kind") == RANSOM_DETECTED:
            alert = _ransom_alert(row.columns, row)
        elif row.feed == "av_events":
            alert = _from_av(row.columns, row)
        elif row.feed in ("security_policy_events", "device_control"):
            alert = _from_policy_event(row)
        else:
            continue
        if alert is None:
            continue
        alert.update(
            event_id=row.event_id,
            observed_at=row.observed_at,
            first_seen=row.observed_at,
            last_seen=row.observed_at,
            severity_rank=SEVERITY_RANK[alert["severity"]],
            raw={k: _clip(v, 2048) for k, v in list(row.columns.items())[:64]},
        )
        if row.feed == "detections" and (
            alert["summary"].get("authorized") in ("true", "false") or row.columns.get("device_sig")
        ):
            # §18.6: checked against the device's registered key in ingest() (needs the database).
            alert["_signature"] = signature_material(row.columns)
            alert["summary"]["device_signature"] = "absent" if alert["_signature"] is None else "unchecked"
        key = (alert["source"], alert["external_id"])
        if is_amsi(row) and key not in out:
            minute = int(row.observed_at.timestamp()) // 60
            if amsi_per_minute.get(minute, 0) >= AMSI_ALERTS_PER_MINUTE:
                amsi_dropped += 1
                continue
            amsi_per_minute[minute] = amsi_per_minute.get(minute, 0) + 1
        prev = out.get(key)
        if prev is not None and _counted(alert["policy_id"]):
            out[key] = _merge_tamper(prev, alert)  # audit M5: every tamper of the batch counts
        else:
            out.setdefault(key, alert)
    if amsi_dropped:
        log.warning(
            "AMSI alert rate limit: dropped %d alert(s) above %d/min in one batch", amsi_dropped, AMSI_ALERTS_PER_MINUTE
        )
    return list(out.values())


def _counted(policy: str) -> bool:
    """Alerts kept once per key and window that count repeats (``occurrences``), take the latest details and reopen
    when closed: ``SENSOR-TAMPER-INTEGRITY`` (audit M5) and the tamper-intent rules (§18.1; the same action seen twice
    by the agent, or by an older agent that did not dedupe it, is one alert)."""
    return policy == SENSOR_TAMPER_INTEGRITY or (
        policy.startswith(SENSOR_TAMPER_PREFIX) and policy != SENSOR_TAMPER_BLOCKED
    )


def _occurrences(alert: dict[str, Any]) -> int:
    value = alert["summary"].get("occurrences", "1")
    return int(value) if isinstance(value, str) and value.isdigit() else 1


def _merge_tamper(prev: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Two tampers of the same manifest and day in one batch: the latest details, both counted."""
    latest = new if new["observed_at"] >= prev["observed_at"] else prev
    merged = {**latest, "first_seen": min(prev["first_seen"], new["first_seen"])}
    merged["summary"] = {**latest["summary"], "occurrences": str(_occurrences(prev) + _occurrences(new))}
    return merged


CLOSED_STATUSES = ("resolved", "false_positive")
DELETED_HOPS = 4  # deleted alerts in a row under one window before a new occurrence is dropped (logged)


def _past_deleted(db: Session, v: dict[str, Any]) -> dict[str, Any] | None:
    """Logical delete (openedr/deletion.py): a NEW occurrence must not be swallowed by a deleted alert of the same
    window (it would stay hidden), so it gets its own alert under ``<external_id>~<deleted alert id>``; the event the
    deleted alert already holds (a redelivery) stays deduplicated and deleted (None)."""
    base = v["external_id"]
    for _ in range(DELETED_HOPS):
        gone = db.execute(
            select(Alert.id, Alert.event_id)
            .where(
                Alert.tenant_id == v["tenant_id"],
                Alert.device_id == v["device_id"],
                Alert.source == v["source"],
                Alert.external_id == v["external_id"],
                Alert.deleted_at.is_not(None),
            )
            .execution_options(**INCLUDE_DELETED)
        ).first()
        if gone is None:
            return v
        if gone.event_id == v["event_id"]:
            return None
        v = {**v, "external_id": f"{_clip(base, 140)}~{gone.id.hex[:12]}"}
    log.warning("new occurrence of %s dropped: %d deleted alerts in its window", base, DELETED_HOPS)
    return None


def _upsert_tamper(db: Session, values: list[dict[str, Any]]) -> int:
    """Audit M5 (and the tamper intents, :func:`_counted`): ``SENSOR-TAMPER-INTEGRITY`` keeps one alert per device,
    manifest and day, but a new tamper in it
    updates the alert (latest details, ``last_seen``, ``occurrences``) and reopens it when it was closed. The
    same event delivered again (a redelivered batch) changes nothing. Returns the alerts created. A deleted alert of
    the window never takes the new tamper (:func:`_past_deleted`)."""
    created = 0
    for original in values:
        v = _past_deleted(db, original)
        if v is None:
            continue
        closed = db.execute(
            select(Alert.id, Alert.status).where(
                Alert.tenant_id == v["tenant_id"],
                Alert.device_id == v["device_id"],
                Alert.source == v["source"],
                Alert.external_id == v["external_id"],
                Alert.status.in_(CLOSED_STATUSES),
            )
        ).first()
        stmt = pg_insert(Alert).values(v)
        new = stmt.excluded
        old_count = func.coalesce(
            case(
                (
                    Alert.summary["occurrences"].astext.op("~")("^[0-9]{1,9}$"),
                    cast(Alert.summary["occurrences"].astext, Integer),
                )
            ),
            1,
        )
        new_count = func.coalesce(
            case(
                (
                    new.summary["occurrences"].astext.op("~")("^[0-9]{1,9}$"),
                    cast(new.summary["occurrences"].astext, Integer),
                )
            ),
            1,
        )
        reopen = Alert.status.in_(CLOSED_STATUSES)
        stmt = stmt.on_conflict_do_update(
            constraint="uq_alert_external",
            set_={
                "summary": new.summary.op("||")(
                    func.jsonb_build_object("occurrences", cast(old_count + new_count, String))
                ),
                "title": new.title,
                "raw": new.raw,
                "event_id": new.event_id,
                "observed_at": func.greatest(Alert.observed_at, new.observed_at),
                "last_seen": func.greatest(Alert.last_seen, new.last_seen),
                "status": case((reopen, "new"), else_=Alert.status),
                "closed_at": case((reopen, None), else_=Alert.closed_at),
                "closed_by": case((reopen, None), else_=Alert.closed_by),
                "updated_at": func.now(),
            },
            where=Alert.event_id != new.event_id,
        ).returning(Alert.id, literal_column("(xmax = 0)"))
        row = db.execute(stmt).first()
        if row is None:
            continue  # the same event again: nothing changed
        if row[1]:
            created += 1
        elif closed is not None and row[0] == closed[0]:
            audit.record(
                db,
                action="alert.reopen",
                actor_type="system",
                actor_id="alerts",
                tenant_id=v["tenant_id"],
                target_type="alert",
                target_id=str(row[0]),
                detail={"policy_id": v["policy_id"], "previous_status": closed[1], "event_id": v["event_id"]},
            )
    return created


AUTH_SLACK = timedelta(seconds=300)  # the agent's clock tolerance for a maintenance token (§15.2)


def confirm_authorization(
    db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, summary: dict[str, Any], at: datetime
) -> str:
    """Contract §18.2/§18.8: only the platform can vouch for an authorized stop (root on the host can forge the
    ``installer`` base, and a compromised agent can claim ``token``). ``platform_token`` = a maintenance token this
    platform signed for the device covers ``at``; ``platform_update`` = an ``installer`` stop for an ``update`` while
    the device reports an update the platform published (pending version or update-now); else ``unverified``. A
    row whose device signature is invalid or made with another key is never confirmed."""
    if summary.get("device_signature") in ("invalid", "key_mismatch"):
        return "unverified"
    token = db.execute(
        select(MaintenanceToken.id)
        .where(
            MaintenanceToken.tenant_id == tenant_id,
            MaintenanceToken.device_id == device_id,
            MaintenanceToken.state == "signed",
            MaintenanceToken.not_before <= at + AUTH_SLACK,
            MaintenanceToken.not_after >= at - AUTH_SLACK,
        )
        .limit(1)
    ).first()
    if token is not None:
        return "platform_token"
    if summary.get("authorized_by") == "installer" and summary.get("authorization") in UPDATE_AUTH_KINDS:
        status = db.get(DeviceUpdateStatus, device_id)
        if status is not None and _update_vouches(status, at):
            return "platform_update"
    return "unverified"


def _update_vouches(status: DeviceUpdateStatus, at: datetime) -> bool:
    """Whether the device's update status vouches for an installer stop at ``at``: an update the platform published
    is staged or forced (``pending_version``, ``update_now``), or the installed version changed close to the stop
    (the self-update came back with the new version; ``version_changed_at`` from the status, migration 0055)."""
    if status.pending_version or status.update_now in ("pending", "done"):
        return True
    changed = status.version_changed_at
    return changed is not None and abs(changed - at) <= UPDATE_CONFIRM_WINDOW


def _confirmed_title(policy_id: str, title: str, check: str) -> str:
    if policy_id == SENSOR_STOPPING:
        title = CONFIRMED_STOP_TITLE + title.removeprefix(UNVERIFIED_STOP_TITLE)
    else:
        title = title.replace(" (parada autorizada localmente, não verificada)", " (parada autorizada)")
    return _clip(title + _CONFIRMED_SUFFIX[check], 300)


CONFIRM_ACTOR = "system:update-confirmation"


def confirm_update_stops(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, now: datetime) -> int:
    """The device just reported a new agent version: its installer stops of the last ``UPDATE_CONFIRM_WINDOW`` that
    are still unverified become informational (the same outcome as when the status arrives first), with the change
    in the alert's history. A stop with a bad device signature is never confirmed."""
    rows = (
        db.execute(
            select(Alert).where(
                Alert.tenant_id == tenant_id,
                Alert.device_id == device_id,
                Alert.policy_id.in_((SENSOR_STOPPING, SENSOR_DOWN)),
                Alert.observed_at >= now - UPDATE_CONFIRM_WINDOW,
                Alert.summary["authorization_check"].astext == "unverified",
                Alert.summary["authorized_by"].astext == "installer",
                Alert.summary["authorization"].astext.in_(UPDATE_AUTH_KINDS),
            )
        )
        .scalars()
        .all()
    )
    done = 0
    activity: list[dict[str, Any]] = []
    for alert in rows:
        if alert.summary.get("device_signature") in ("invalid", "key_mismatch"):
            continue
        before = {"severity": alert.severity, "title": alert.title}
        alert.summary = {**alert.summary, "authorization_check": "platform_update"}
        alert.severity, alert.severity_rank = "informational", SEVERITY_RANK["informational"]
        alert.title = _confirmed_title(alert.policy_id, alert.title, "platform_update")
        alert.updated_at = now
        change: dict[str, Any] = {"confirmed": "platform_update", "severity": [before["severity"], alert.severity]}
        kind = lifecycle_kind(alert.policy_id, alert.severity, alert.summary)
        if kind:
            # Now a lifecycle notice: the device's activity, and the alert (kept for its history) leaves the queue.
            activity.append(device_activity.from_alert(alert, kind))
            change["moved_to"] = "device_activity"
            if alert.status == "new":
                change["status"] = [alert.status, "resolved"]
                alert.status, alert.closed_at, alert.closed_by = "resolved", now, None
                alert.resolution = LIFECYCLE_RESOLUTION.format(check=LIFECYCLE_CHECK_LABEL["platform_update"])
        db.add(AlertHistory(alert_id=alert.id, tenant_id=tenant_id, actor=CONFIRM_ACTOR, change=change))
        done += 1
    device_activity.record(db, activity)
    anchors = [a.observed_at for a in rows if a.policy_id == SENSOR_STOPPING and _is_update_stop(a.summary)]
    _label_stored_after_update(db, tenant_id, device_id, anchors, now)
    # The installer's own ``systemctl`` alerts of this update, when they arrived before the new version (older agents).
    authorize_stored_agent_update(db, tenant_id, device_id, now)
    return done


def _settles(policy_id: str) -> bool:
    """A self-protection alert a settling update can explain: the sensor down and the ``SENSOR-TAMPER-*`` ones (never
    the integrity check, which is per signed manifest, nor the stops, which the update itself confirms)."""
    return policy_id == SENSOR_DOWN or (
        policy_id.startswith(SENSOR_TAMPER_PREFIX) and policy_id != SENSOR_TAMPER_INTEGRITY
    )


def _is_update_stop(summary: dict[str, Any]) -> bool:
    return summary.get("authorization_check") == "platform_update"


def _after_update(
    policy_id: str, summary: dict[str, Any], title: str, severity: str, anchor: datetime
) -> tuple[dict[str, Any], str, str]:
    """The alert labelled as seen right after a published update: ``after_platform_update`` (the confirmed stop's
    instant), the title suffix and, for the sensor down, MEDIUM at most."""
    summary = {**summary, "after_platform_update": iso(anchor)}
    if not title.endswith(AFTER_UPDATE_SUFFIX):
        title = _clip(title, 300 - len(AFTER_UPDATE_SUFFIX)) + AFTER_UPDATE_SUFFIX
    if policy_id == SENSOR_DOWN and SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK["medium"]:
        severity = "medium"
    return summary, title, severity


def _settle_anchor(anchors: list[datetime], at: datetime) -> datetime | None:
    """The latest confirmed update stop at most :data:`UPDATE_SETTLE_WINDOW` before ``at``."""
    near = [a for a in anchors if at - UPDATE_SETTLE_WINDOW <= a <= at]
    return max(near) if near else None


def _activity_anchors(
    db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, lo: datetime, hi: datetime
) -> list[datetime]:
    """The update stops the platform confirmed that went to the device's activity (not alerts) between ``lo`` and
    ``hi``: they anchor the settling window like the stored stop alerts did."""
    return list(
        db.execute(
            select(DeviceActivity.observed_at).where(
                DeviceActivity.tenant_id == tenant_id,
                DeviceActivity.device_id == device_id,
                DeviceActivity.kind == device_activity.AUTHORIZED_STOP,
                DeviceActivity.summary["authorization_check"].astext == "platform_update",
                DeviceActivity.observed_at >= lo,
                DeviceActivity.observed_at <= hi,
            )
        )
        .scalars()
        .all()
    )


def lifecycle_kind(policy_id: str, severity: str, summary: dict[str, Any]) -> str:
    """The device-activity kind of an agent notice that is not an alert (openedr/device_activity.py), ``""`` for an
    alert. Needs the platform's checks done (:func:`_platform_checks`): ``authorization_check`` and the device
    signature. Fail closed: anything unexpected stays an alert."""
    if summary.get("device_signature") in _BAD_SIGNATURES:
        return ""
    if policy_id == SENSOR_INSTALL_WINDOW:
        state = device_activity.window_fields(str(summary.get("details") or "")).get("state")
        if severity == "informational" and state in INSTALL_WINDOW_STATES:
            return device_activity.INSTALL_WINDOW
        return ""
    if (
        policy_id == SENSOR_STOPPING
        and summary.get("authorized") == "true"
        and summary.get("authorization_check") in LIFECYCLE_CHECK_LABEL
        and summary.get("host_shutdown") != "true"
    ):
        return device_activity.AUTHORIZED_STOP
    return ""


def _divert_lifecycle(
    db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, values: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The batch's lifecycle notices go to the device's activity (written once per agent event) instead of becoming
    alerts. Returns the values that are still alerts."""
    keep: list[dict[str, Any]] = []
    moved: list[dict[str, Any]] = []
    kinds: list[str] = []
    for v in values:
        kind = "" if v["source"] != "detection" else lifecycle_kind(v["policy_id"], v["severity"], v["summary"])
        if not kind:
            keep.append(v)
            continue
        if kind == device_activity.INSTALL_WINDOW:
            # Whether the platform had an update of the agent in progress then ("" = a repair, or worth a look).
            evidence = agent_update_in_progress(db, tenant_id, device_id, v["observed_at"])
            v["summary"] = {**v["summary"], "update_in_progress": evidence}
        moved.append(v)
        kinds.append(kind)
    device_activity.record(db, device_activity.from_values(moved, kinds))
    return keep


def _label_after_update(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, values: list[dict[str, Any]]) -> None:
    """The batch's self-protection alerts within :data:`UPDATE_SETTLE_WINDOW` after a stop the platform confirmed as
    its own update (stored, or in this same batch) are labelled (:func:`_after_update`)."""
    targets = [v for v in values if _settles(v["policy_id"])]
    if not targets:
        return
    lo = min(v["observed_at"] for v in targets) - UPDATE_SETTLE_WINDOW
    hi = max(v["observed_at"] for v in targets)
    anchors = [v["observed_at"] for v in values if v["policy_id"] == SENSOR_STOPPING and _is_update_stop(v["summary"])]
    anchors += (
        db.execute(
            select(Alert.observed_at).where(
                Alert.tenant_id == tenant_id,
                Alert.device_id == device_id,
                Alert.policy_id == SENSOR_STOPPING,
                Alert.summary["authorization_check"].astext == "platform_update",
                Alert.observed_at >= lo,
                Alert.observed_at <= hi,
            )
        )
        .scalars()
        .all()
    )
    anchors += _activity_anchors(db, tenant_id, device_id, lo, hi)
    for v in targets:
        anchor = _settle_anchor(anchors, v["observed_at"])
        if anchor is not None:
            v["summary"], v["title"], v["severity"] = _after_update(
                v["policy_id"], v["summary"], v["title"], v["severity"], anchor
            )
            v["severity_rank"] = SEVERITY_RANK[v["severity"]]


def _label_stored_after_update(
    db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, anchors: list[datetime], now: datetime
) -> int:
    """A confirmation that came after the alerts it explains (the stop's batch late, or the version change confirming
    it afterwards): the stored self-protection alerts of the window are labelled too, with the change in their
    history. Returns how many."""
    done = 0
    for anchor in sorted(set(anchors)):
        rows = (
            db.execute(
                select(Alert).where(
                    Alert.tenant_id == tenant_id,
                    Alert.device_id == device_id,
                    Alert.observed_at >= anchor,
                    Alert.observed_at <= anchor + UPDATE_SETTLE_WINDOW,
                    or_(
                        Alert.policy_id == SENSOR_DOWN,
                        and_(
                            Alert.policy_id.startswith(SENSOR_TAMPER_PREFIX),
                            Alert.policy_id != SENSOR_TAMPER_INTEGRITY,
                        ),
                    ),
                    Alert.summary["after_platform_update"].astext.is_(None),
                )
            )
            .scalars()
            .all()
        )
        for alert in rows:
            before = alert.severity
            alert.summary, alert.title, alert.severity = _after_update(
                alert.policy_id, alert.summary, alert.title, alert.severity, anchor
            )
            alert.severity_rank = SEVERITY_RANK[alert.severity]
            alert.updated_at = now
            change = {"after_platform_update": iso(anchor), "severity": [before, alert.severity]}
            db.add(AlertHistory(alert_id=alert.id, tenant_id=tenant_id, actor=AFTER_UPDATE_ACTOR, change=change))
            done += 1
    return done


_CONFIRMED_SUFFIX = {
    "platform_token": " (janela de manutenção emitida pela console)",
    "platform_update": " (atualização publicada pela plataforma)",
}


def _platform_checks(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, values: list[dict[str, Any]]) -> None:
    """The device signature of every anti-tamper alert (§18.6) and the platform's confirmation of an authorized
    stop: confirmed = informational, otherwise it stays MEDIUM "autorizada localmente (não verificada)"."""
    anti = [v for v in values if "_signature" in v]
    if not anti:
        return
    ident = db.get(DeviceIdentity, device_id)
    key = ident.public_key if ident is not None else None
    for v in anti:
        v["summary"]["device_signature"] = verify_device_signature(v.pop("_signature"), key)
        if v["policy_id"] not in (SENSOR_STOPPING, SENSOR_DOWN) or v["summary"].get("authorized") != "true":
            continue
        check = confirm_authorization(db, tenant_id, device_id, v["summary"], v["observed_at"])
        v["summary"]["authorization_check"] = check
        if check == "unverified":
            continue
        v["severity"], v["severity_rank"] = "informational", SEVERITY_RANK["informational"]
        v["title"] = _confirmed_title(v["policy_id"], v["title"], check)


LINEAGE_FOLD_WINDOW = timedelta(minutes=10)
LINEAGE_FOLD_LISTED = 16  # processes named in ``chain_repeats``
LINEAGE_FOLD_GUIDS = 64  # guids remembered in ``chain_guids`` (a redelivery never counts twice)


def _chain_foldable(v: dict[str, Any]) -> bool:
    """A rule alert of one process (the agent's ``RULE-*``, behavior rules, the tamper intents), never malware, a
    ransomware attack, the kernel's own denial (``SENSOR-TAMPER-BLOCKED``) or another ``SENSOR-*`` health signal."""
    policy = str(v.get("policy_id") or "")
    summary = v["summary"]
    if v["source"] != "detection" or not policy or summary.get("threat_name") or not summary.get("process_guid"):
        return False
    if str(v["external_id"]).startswith("ransomware:"):
        return False
    if policy.startswith(SENSOR_TAMPER_PREFIX):
        return policy not in (SENSOR_TAMPER_BLOCKED, SENSOR_TAMPER_INTEGRITY)
    return not policy.startswith("SENSOR-")


def _chain_ancestors(summary: dict[str, Any]) -> list[str]:
    """The guids above the process: its parent, then the agent's lineage ([0] is the process itself)."""
    ctx = summary.get("context") if isinstance(summary.get("context"), dict) else {}
    chain = ctx.get("lineage") if isinstance(ctx.get("lineage"), list) else []
    out = [str(summary.get("parent_guid") or "")]
    out += [str(n.get("guid") or "") for n in chain[1:] if isinstance(n, dict)]
    return [g for g in dict.fromkeys(out) if g]


def _chain_absorb(summary: dict[str, Any], v: dict[str, Any]) -> dict[str, Any]:
    """``summary`` of the alert that keeps the chain, with ``v`` counted and named; unchanged for a redelivery."""
    guid = str(v["summary"].get("process_guid") or "")
    seen = str(summary.get("chain_guids") or "").split()
    if guid in seen or guid == summary.get("process_guid"):
        return summary
    occurrences = _occurrences({"summary": summary}) + _occurrences(v)
    listed = [line for line in str(summary.get("chain_repeats") or "").split("\n") if line]
    if len(listed) < LINEAGE_FOLD_LISTED:
        exe = str(v["summary"].get("exe") or "?")
        cmdline = str(v["summary"].get("cmdline") or "")
        listed.append(_clip(f"{exe} (pid {v['summary'].get('pid') or '?'}): {cmdline}", 400))
    return {
        **summary,
        "occurrences": str(occurrences),
        "chain_repeats": "\n".join(listed),
        "chain_guids": " ".join([*seen, guid][-LINEAGE_FOLD_GUIDS:]),
    }


def _fold_chains(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, values: list[dict[str, Any]]) -> list:
    """Lab, 2026-12-05: one command (``bash -c "sudo sh -c ': >> /etc/ld.so.preload'"``) raised the same rule once per
    process of the chain (bash, sudo, sh): 4 critical alerts, plus 2 tamper intents, for a write the kernel denied.
    An alert of a rule whose process descends from a process that already has an open alert of the same rule on the
    device (this batch, or stored and seen in the last :data:`LINEAGE_FOLD_WINDOW`) is one more occurrence of that
    alert: ``occurrences`` counts, ``chain_repeats`` names the processes, ``last_seen`` moves. A closed or deleted
    alert never takes it (a new occurrence after the analyst closed it is a new alert)."""
    foldable = [v for v in values if _chain_foldable(v)]
    if not foldable:
        return values
    since = min(v["observed_at"] for v in foldable) - LINEAGE_FOLD_WINDOW
    stored = db.scalars(
        select(Alert)
        .where(
            Alert.tenant_id == tenant_id,
            Alert.device_id == device_id,
            Alert.source == "detection",
            Alert.policy_id.in_(sorted({v["policy_id"] for v in foldable})),
            Alert.last_seen >= since,
            Alert.status.not_in(CLOSED_STATUSES),
            Alert.deleted_at.is_(None),
        )
        .order_by(Alert.first_seen)
        .limit(500)
        .with_for_update(skip_locked=True)
    ).all()
    holders: dict[tuple[str, str], Any] = {}
    for a in stored:
        guid = str((a.summary or {}).get("process_guid") or "")
        if guid:
            holders.setdefault((a.policy_id, guid), a)
    folded: set[int] = set()
    for v in sorted(foldable, key=lambda v: (v["observed_at"], len(_chain_ancestors(v["summary"])))):
        policy, guid = v["policy_id"], str(v["summary"]["process_guid"])
        holder = None
        for ancestor in _chain_ancestors(v["summary"]):
            h = holders.get((policy, ancestor))
            if h is None:
                continue
            last = h["last_seen"] if isinstance(h, dict) else h.last_seen
            if last >= v["observed_at"] - LINEAGE_FOLD_WINDOW:
                holder = h
                break
        if holder is None:
            holders.setdefault((policy, guid), v)
            continue
        folded.add(id(v))
        holders.setdefault((policy, guid), holder)  # its own descendants fold into the same alert
        if isinstance(holder, dict):
            holder["summary"] = _chain_absorb(holder["summary"], v)
            holder["last_seen"] = max(holder["last_seen"], v["last_seen"])
        else:
            holder.summary = _chain_absorb(dict(holder.summary or {}), v)
            holder.last_seen = max(holder.last_seen, v["last_seen"])
    if folded:
        log.info("alerts: %d rule alert(s) of device %s folded into their process chain", len(folded), device_id)
    return [v for v in values if id(v) not in folded]


# ------------------------------------------------------------------------- repeated detections (one alert per burst)

REPEAT_FOLD_WINDOW = timedelta(minutes=10)  # the whole span of one grouped alert (first to last occurrence)
REPEAT_FOLD_TARGETS = 16  # distinct targets listed in ``repeat_targets`` (the rest is counted)
REPEAT_FOLD_IDS = 128  # external ids remembered in ``repeat_ids`` (a redelivery never counts twice)
REPEAT_TARGET_LIMIT = 300
REPEAT_FOLD_LOCK = 0x5245_5054  # "REPT": one ingest at a time groups a device's repeats


def _repeat_foldable(v: dict[str, Any]) -> bool:
    """A rule alert of the agent (``detections``) that a burst may repeat: never malware (``threat_name``), a
    ransomware attack, an active-response report (each says what one response did) or any ``SENSOR-*`` alert (the
    self-protection, silence and tamper alerts keep their own rules: :func:`_counted`, :func:`_fold_host_shutdowns`)."""
    policy = str(v.get("policy_id") or "")
    if v["source"] != "detection" or not policy or v["summary"].get("threat_name"):
        return False
    if str(v["external_id"]).startswith(RANSOM_EXTERNAL_PREFIX) or policy in (RANSOM_POLICY, RANSOM_EXEC_BLOCKED):
        return False
    return not (policy.upper().startswith("SENSOR-") or policy.startswith(RESPONSE_PREFIX) or _counted(policy))


def _repeat_root(summary: dict[str, Any]) -> str:
    """Who ran the process: the parent's guid (contract deteccao-contexto), else its pid and executable (older
    agents), else nothing (the device and the rule alone)."""
    ctx = summary.get("context") if isinstance(summary.get("context"), dict) else {}
    parent = ctx.get("parent") if isinstance(ctx.get("parent"), dict) else {}
    guid = str(summary.get("parent_guid") or parent.get("guid") or "")
    if guid:
        return f"guid:{guid}"
    ppid = str(summary.get("ppid") or parent.get("pid") or "")
    exe = str(summary.get("parent_exe") or parent.get("exe") or "")
    return f"proc:{ppid}:{exe}" if ppid or exe else ""


def _disposition(v: dict[str, Any]) -> str:
    """Why an alert is (or is not) already closed as it arrives: an exception, the agent's update, or open. Only
    alerts of the same disposition group (a burst never hides an open occurrence under an auto-closed alert)."""
    summary = v["summary"] if isinstance(v, dict) else (v.summary or {})
    if summary.get("suppressed_by"):
        return f"exception:{summary['suppressed_by']}"
    if summary.get("update_authorized"):
        return "agent_update"
    return "open"


def _repeat_key(v: Any) -> tuple[str, str, str]:
    if isinstance(v, dict):
        return (v["policy_id"], _repeat_root(v["summary"]), _disposition(v))
    return (v.policy_id, _repeat_root(v.summary or {}), _disposition({"summary": v.summary or {}}))


def _repeat_target(summary: dict[str, Any]) -> str:
    """What one occurrence acted on, as the analyst reads it: the command line, else the target, else the program."""
    text = summary.get("cmdline") or summary.get("target_path") or summary.get("target_address") or summary.get("exe")
    return _clip(str(text or "").strip(), REPEAT_TARGET_LIMIT)


def _repeat_absorb(summary: dict[str, Any], v: dict[str, Any]) -> dict[str, Any]:
    """``summary`` of the grouped alert with ``v`` counted: ``occurrences``, the distinct targets (``repeat_targets``,
    at most :data:`REPEAT_FOLD_TARGETS`, ``repeat_targets_omitted`` the others) and the ids it took."""
    targets = [str(t) for t in summary.get("repeat_targets") or []] or [t for t in [_repeat_target(summary)] if t]
    omitted = int(str(summary.get("repeat_targets_omitted") or "0") or 0)
    target = _repeat_target(v["summary"])
    if target and target not in targets:
        if len(targets) < REPEAT_FOLD_TARGETS:
            targets.append(target)
        else:
            omitted += 1
    ids = [str(i) for i in summary.get("repeat_ids") or []]
    if len(ids) < REPEAT_FOLD_IDS:
        ids.append(str(v["external_id"]))
    return {
        **summary,
        "occurrences": str(_occurrences({"summary": summary}) + _occurrences(v)),
        "repeat_targets": targets,
        "repeat_targets_omitted": str(omitted),
        "repeat_ids": ids,
        "repeat_window_s": str(int(REPEAT_FOLD_WINDOW.total_seconds())),
    }


def _fold_span(first: datetime, last: datetime, at: datetime) -> bool:
    return max(last, at) - min(first, at) <= REPEAT_FOLD_WINDOW


def _fold_repeats(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, values: list[dict[str, Any]]) -> list:
    """Lab, 18/12/2026: the agent's automatic update ran 7 ``systemctl`` commands and each raised ``OEDR-LNX-0108`` and
    ``OEDR-LNX-0114``: 14 alerts per host, 28 thousand per round on a fleet of 2 000. The same rule on the same device,
    from the same parent process (:func:`_repeat_root`) and with the same disposition, within
    :data:`REPEAT_FOLD_WINDOW` of the group's first occurrence, is ONE alert: ``occurrences`` counts, ``first_seen`` /
    ``last_seen`` bound it, ``repeat_targets`` lists what each one acted on. The rows stay in the data lake (only the
    alert is grouped).

    What it never hides: an occurrence MORE severe than the alert it would join is its own alert (a new alert notifies,
    exports and correlates; raising a stored alert in place would not), and later occurrences of that severity join it;
    a closed or deleted alert never takes a new occurrence (unless it was closed by the same exception or the agent's
    update as it arrived); the ``SENSOR-*``, malware, ransomware and response alerts are never grouped
    (:func:`_repeat_foldable`). A redelivered occurrence (its id is the alert's or in ``repeat_ids``) counts once."""
    foldable = sorted((v for v in values if _repeat_foldable(v)), key=lambda v: v["observed_at"])
    if not foldable:
        return values
    db.execute(select(func.pg_advisory_xact_lock(REPEAT_FOLD_LOCK, func.hashtext(str(device_id)))))
    since = foldable[0]["observed_at"] - REPEAT_FOLD_WINDOW
    stored = db.scalars(
        select(Alert)
        .where(
            Alert.tenant_id == tenant_id,
            Alert.device_id == device_id,
            Alert.source == "detection",
            Alert.policy_id.in_(sorted({v["policy_id"] for v in foldable})),
            Alert.first_seen >= since - REPEAT_FOLD_WINDOW,
        )
        .order_by(Alert.first_seen)
        .limit(500)
    ).all()
    holders: dict[tuple[str, str, str], list[Any]] = {}
    known: dict[str, Any] = {}  # external id (own or taken) -> the alert that holds it
    for a in stored:
        summary = a.summary or {}
        known[a.external_id] = a
        for taken in summary.get("repeat_ids") or []:
            known.setdefault(str(taken), a)
        auto_closed = _disposition({"summary": summary}) != "open"
        if a.status not in CLOSED_STATUSES or auto_closed:
            holders.setdefault(_repeat_key(a), []).append(a)
    dropped: set[int] = set()
    for v in foldable:
        seen = known.get(str(v["external_id"]))
        if seen is not None:
            if isinstance(seen, dict) or seen.external_id != v["external_id"]:
                dropped.add(id(v))  # already counted in a grouped alert: a redelivery
            continue  # the alert itself again: the insert does nothing
        key = _repeat_key(v)
        holder = None
        for h in reversed(holders.get(key, [])):
            first, last, rank = (
                (h["first_seen"], h["last_seen"], h["severity_rank"])
                if isinstance(h, dict)
                else (to_utc(h.first_seen), to_utc(h.last_seen), h.severity_rank)
            )
            if rank >= v["severity_rank"] and _fold_span(first, last, v["observed_at"]):
                holder = h
                break
        if holder is None:
            holders.setdefault(key, []).append(v)
            known[str(v["external_id"])] = v
            continue
        dropped.add(id(v))
        known[str(v["external_id"])] = holder
        if isinstance(holder, dict):
            holder["summary"] = _repeat_absorb(holder["summary"], v)
            holder["first_seen"] = min(holder["first_seen"], v["first_seen"])
            holder["last_seen"] = max(holder["last_seen"], v["last_seen"])
        else:
            holder.summary = _repeat_absorb(dict(holder.summary or {}), v)
            holder.first_seen = min(to_utc(holder.first_seen), v["first_seen"])
            holder.last_seen = max(to_utc(holder.last_seen), v["last_seen"])
            holder.updated_at = utc_now()
    if dropped:
        log.info("alerts: %d repeated detection(s) of device %s grouped into their alert", len(dropped), device_id)
    return [v for v in values if id(v) not in dropped]


# -------------------------------------------------------------- the agent's own update (agents before 3.3.0-dev.981)

# The rules the agent's installer trips when it restarts the agent's units during a promotion (lab, 18/12/2026:
# ``systemctl restart sensor-responder.service``, ``stop sensor-fanotify.service``...). Agent 3.3.0-dev.981 drops them
# at the source (``01_ebpf_sensor/agent_window.rs``: the trusted install window); older agents keep sending them.
AGENT_UPDATE_RULES = frozenset({"OEDR-LNX-0108", "OEDR-LNX-0114"})
# The installer's executable as the sensor names it (agent contract): the installed prefix, the previous prefix
# during a promotion (the new sensor names the running installer after the renamed directory), and the package's.
AGENT_INSTALLERS = frozenset(
    {
        "/opt/sensor-spl/bin/sensor-installer",
        "/opt/sensor-spl.previous/bin/sensor-installer",
        "/usr/lib/openedr-agent/sensor-installer",
    }
)
# An update in progress, as the platform recorded it: at most this long after the "update now" it sent, the staged
# version it saw announced, or before the new version it saw confirmed (the agent's install window lasts 15 min too).
AGENT_UPDATE_WINDOW = timedelta(minutes=15)
AGENT_UPDATE_ACTOR = "system:agent-update"
AGENT_UPDATE_SUFFIX = " (autorizado: atualização do agente)"
AGENT_UPDATE_RESOLUTION = "Autorizado: atualização do agente emitida pela plataforma ({evidence}; instalador {path})"
AGENT_UPDATE_EVIDENCE = {
    "update_now": "pedido \u201cAtualizar agora\u201d da console",
    "pending_version": "versão publicada em instalação",
    "version_confirmed": "nova versão publicada confirmada",
}


def agent_installer(summary: dict[str, Any]) -> str:
    """The agent's installer in the process's ancestry (the parent, then the lineage the agent sent), else ``""``."""
    for path in detection_exceptions.ancestors_of(summary):
        if path in AGENT_INSTALLERS:
            return path
    return ""


def _published(db: Session, version: str | None) -> bool:
    """A version the platform offers (a stored, not withdrawn release): what the update client may install."""
    if not version:
        return False
    found = db.execute(
        select(AgentRelease.id).where(AgentRelease.version == version, AgentRelease.withdrawn_at.is_(None)).limit(1)
    ).first()
    return found is not None


def agent_update_in_progress(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, at: datetime) -> str:
    """Whether the platform has an update of the agent in progress on the device at ``at`` (the agent's clock, within
    :data:`AUTH_SLACK`), and by which record: ``update_now`` (a "Atualizar agora" sent at most
    :data:`AGENT_UPDATE_WINDOW` before), ``version_confirmed`` (the device reported a published version as installed at
    most that long after), ``pending_version`` (the device announced a published version staged, in a report at most
    that long away, and nothing defers it); ``""`` otherwise."""
    lo, hi = at - AGENT_UPDATE_WINDOW, at + AUTH_SLACK
    sent = func.coalesce(Action.delivered_at, Action.created_at)
    order = db.execute(
        select(Action.id)
        .where(
            Action.tenant_id == tenant_id,
            Action.device_id == device_id,
            Action.app_id == "CORE",
            Action.kind == "UpdateNow",
            Action.state.not_in(("requested", "rejected", "cancelled", "expired")),
            sent >= lo,
            sent <= hi,
        )
        .limit(1)
    ).first()
    if order is not None:
        return "update_now"
    # Read again (``populate_existing``): the gateway upserts the status with a core statement right before calling
    # :func:`authorize_stored_agent_update`, and the session may still hold the row it loaded before that.
    status = db.scalars(
        select(DeviceUpdateStatus)
        .where(DeviceUpdateStatus.device_id == device_id, DeviceUpdateStatus.tenant_id == tenant_id)
        .execution_options(populate_existing=True)
    ).first()
    if status is None:
        return ""
    changed = to_utc(status.version_changed_at) if status.version_changed_at else None
    if (
        changed is not None
        and at - AUTH_SLACK <= changed <= at + AGENT_UPDATE_WINDOW
        and _published(db, status.installed_version)
    ):
        return "version_confirmed"
    reported = to_utc(status.reported_at) if status.reported_at else None
    if (
        status.pending_version
        and not status.product_deferred
        and reported is not None
        and abs(reported - at) <= AGENT_UPDATE_WINDOW
        and _published(db, status.pending_version)
    ):
        return "pending_version"
    return ""


def _mark_agent_update(v: dict[str, Any], installer: str, evidence: str, now: datetime) -> None:
    v["summary"] = {**v["summary"], "update_authorized": evidence, "update_installer": installer}
    v["severity"], v["severity_rank"] = "informational", SEVERITY_RANK["informational"]
    if not v["title"].endswith(AGENT_UPDATE_SUFFIX):
        v["title"] = _clip(v["title"], 300 - len(AGENT_UPDATE_SUFFIX)) + AGENT_UPDATE_SUFFIX
    v["status"], v["closed_at"] = "resolved", now
    v["resolution"] = AGENT_UPDATE_RESOLUTION.format(evidence=AGENT_UPDATE_EVIDENCE[evidence], path=installer)


def _authorize_agent_update(
    db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, values: list[dict[str, Any]], now: datetime
) -> int:
    """The safety net for agents before 3.3.0-dev.981: an ``OEDR-LNX-0108``/``0114`` whose process descends from the
    agent's installer (:data:`AGENT_INSTALLERS`) WHILE the platform has an update of the agent in progress on that
    device (:func:`agent_update_in_progress`) is stored informational and resolved, the reason in ``resolution`` and
    ``summary.update_authorized``. Any other rule, any other ancestry, or no update in progress: the normal alert (a
    path is not an identity: root can create ``/opt/sensor-spl.previous``; the platform's own record of the update is
    what bounds it to minutes). Returns how many."""
    done = 0
    for v in values:
        if v["source"] != "detection" or v["policy_id"] not in AGENT_UPDATE_RULES:
            continue
        installer = agent_installer(v["summary"])
        if not installer:
            continue
        evidence = agent_update_in_progress(db, tenant_id, device_id, v["observed_at"])
        if evidence:
            _mark_agent_update(v, installer, evidence, now)
            done += 1
    return done


def authorize_stored_agent_update(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, now: datetime) -> int:
    """The device just confirmed a new version: its ``OEDR-LNX-0108``/``0114`` alerts of the installer that arrived
    first (within :data:`AGENT_UPDATE_WINDOW`) and are still new become what :func:`_authorize_agent_update` makes
    them, with the change in their history (``system:agent-update``). Returns how many."""
    rows = db.scalars(
        select(Alert).where(
            Alert.tenant_id == tenant_id,
            Alert.device_id == device_id,
            Alert.source == "detection",
            Alert.policy_id.in_(sorted(AGENT_UPDATE_RULES)),
            Alert.status == "new",
            Alert.observed_at >= now - AGENT_UPDATE_WINDOW - AUTH_SLACK,
            Alert.observed_at <= now + AUTH_SLACK,
            Alert.summary["update_authorized"].astext.is_(None),
        )
    ).all()
    done = 0
    for alert in rows:
        summary = dict(alert.summary or {})
        installer = agent_installer(summary)
        if not installer:
            continue
        evidence = agent_update_in_progress(db, tenant_id, device_id, to_utc(alert.observed_at))
        if not evidence:
            continue
        v = {"summary": summary, "title": alert.title, "severity": alert.severity}
        before = {"severity": alert.severity, "status": alert.status}
        _mark_agent_update(v, installer, evidence, now)
        alert.summary, alert.title = v["summary"], v["title"]
        alert.severity, alert.severity_rank = v["severity"], v["severity_rank"]
        alert.status, alert.closed_at, alert.resolution = v["status"], v["closed_at"], v["resolution"]
        alert.updated_at = now
        change = {
            "update_authorized": evidence,
            "severity": [before["severity"], alert.severity],
            "status": [before["status"], alert.status],
        }
        db.add(AlertHistory(alert_id=alert.id, tenant_id=tenant_id, actor=AGENT_UPDATE_ACTOR, change=change))
        done += 1
    return done


SHUTDOWN_MAX_EVENTS = 32  # stop events kept on a shutdown alert (a redelivery is recognised by its event id)
_BAD_SIGNATURES = ("invalid", "key_mismatch")


def is_host_shutdown(policy_id: str, summary: dict[str, Any]) -> bool:
    """A ``SENSOR-STOPPING`` sent while systemd was taking the whole host down (``estado_sistema=desligando``)."""
    return policy_id == SENSOR_STOPPING and summary.get("host_shutdown") == "true"


def _shutdown_components(summary: dict[str, Any]) -> set[str]:
    return {c for c in str(summary.get("components") or "").split(",") if c}


def _stop_key(v: dict[str, Any]) -> tuple[str, str]:
    """Which process stopped: (component, pid)."""
    return (v["summary"].get("component") or "-", str(v["summary"].get("pid") or ""))


def _stopped(summary: dict[str, Any]) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for item in summary.get("stopped") or []:
        comp, _, pid = str(item).rpartition(":")
        out.add((comp or "-", pid))
    return out


def _restarted(seen: set[tuple[str, str]], key: tuple[str, str]) -> bool:
    """The same component stopping again from another process: it was started again in between, so this stop is the
    next shutdown (a forged one right after a real reboot is never folded into it). A stop without a component or a
    pid cannot tell and stays with the shutdown (a duplicate report of the same process does too)."""
    comp, pid = key
    return comp != "-" and bool(pid) and any(c == comp and p and p != pid for c, p in seen)


def _shutdown_title(components: set[str]) -> str:
    names = ", ".join(sorted(c for c in components if c != "-"))
    return _clip(HOST_SHUTDOWN_TITLE + (f": {names}" if names else ""), 300)


def _shutdown_merge(summary: dict[str, Any], group: list[dict[str, Any]]) -> dict[str, Any]:
    """The shutdown alert's summary with the stops of ``group``: the components (``components``, comma-separated;
    ``component`` for the console), the processes (``stopped``, ``component:pid``), the stop events and the worst
    device signature (a forged one stays visible)."""
    out = dict(summary)
    components = _shutdown_components(out)
    stopped = _stopped(out)
    events = [str(e) for e in out.get("stop_events") or []]
    signature = str(out.get("device_signature") or "")
    for v in group:
        components.add(_stop_key(v)[0])
        if len(stopped) < SHUTDOWN_MAX_EVENTS:
            stopped.add(_stop_key(v))
        if v["event_id"] not in events and len(events) < SHUTDOWN_MAX_EVENTS:
            events.append(v["event_id"])
        own = str(v["summary"].get("device_signature") or "")
        if own in _BAD_SIGNATURES and signature not in _BAD_SIGNATURES:
            signature = own
    out.update(
        components=",".join(sorted(components)),
        component=_clip(", ".join(sorted(c for c in components if c != "-")), 200),
        stopped=sorted(f"{c}:{p}" for c, p in stopped),
        stop_events=events,
        stops=str(len(events)),
        device_signature=signature,
    )
    return out


def _boot_before(db: Session, device_id: uuid.UUID, at: datetime) -> dict[str, str]:
    """The kernel ``boot_id`` the device proved last before the shutdown began (session proof of possession,
    ``device_identity.last_boot_id``: ``/proc/sys/kernel/random/boot_id``, signed by the device key). A proof after
    ``at`` (the stops arrived late, after the return) says nothing about the boot that shut down: unknown here, the
    silence episode's snapshot may still tell (openedr/silence.py)."""
    ident = db.get(DeviceIdentity, device_id)
    if ident is not None and ident.last_boot_id and ident.last_pop_at and to_utc(ident.last_pop_at) <= at:
        return {"shutdown_boot_id": ident.last_boot_id, "shutdown_boot_seen_at": iso(ident.last_pop_at) or ""}
    return {"shutdown_boot_id": "", "shutdown_boot_seen_at": ""}


def _fold_host_shutdowns(
    db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, values: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], int]:
    """One alert per host shutdown, not per component: the ``SENSOR-STOPPING`` with ``host_shutdown`` of one
    shutdown (stops at most :data:`HOST_SHUTDOWN_GAP` apart; a component stopping again from another process was
    started again, so it is the next shutdown) go to one LOW alert that lists the components and waits for the
    ``boot_id`` check (``shutdown_state=pending``). Returns the other values and the alerts created."""
    stops = sorted(
        (v for v in values if is_host_shutdown(v["policy_id"], v["summary"])), key=lambda v: v["observed_at"]
    )
    if not stops:
        return values, 0
    db.execute(select(func.pg_advisory_xact_lock(HOST_SHUTDOWN_LOCK, func.hashtext(str(device_id)))))
    groups: list[list[dict[str, Any]]] = []
    for v in stops:
        group = groups[-1] if groups else None
        if (
            group is None
            or v["observed_at"] - group[-1]["observed_at"] > HOST_SHUTDOWN_GAP
            or _restarted({_stop_key(g) for g in group}, _stop_key(v))
        ):
            groups.append([v])
        else:
            group.append(v)
    created = sum(_record_host_shutdown(db, tenant_id, device_id, g) for g in groups)
    return [v for v in values if not is_host_shutdown(v["policy_id"], v["summary"])], created


def _record_host_shutdown(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, group: list[dict[str, Any]]) -> int:
    first, last = group[0]["observed_at"], group[-1]["observed_at"]
    existing = db.execute(
        select(Alert)
        .where(
            Alert.tenant_id == tenant_id,
            Alert.device_id == device_id,
            Alert.source == group[0]["source"],
            Alert.policy_id == SENSOR_STOPPING,
            Alert.summary["host_shutdown"].astext == "true",
            Alert.first_seen <= last + HOST_SHUTDOWN_GAP,
            Alert.last_seen >= first - HOST_SHUTDOWN_GAP,
        )
        .order_by(Alert.last_seen.desc())
        .limit(1)
    ).scalar_one_or_none()
    if existing is not None:
        summary = existing.summary or {}
        known = {str(e) for e in summary.get("stop_events") or []}
        fresh = [v for v in group if v["event_id"] not in known]
        if not fresh:
            return 0  # a redelivery
        if not any(_restarted(_stopped(summary), _stop_key(v)) for v in fresh):
            merged = _shutdown_merge(summary, fresh)
            existing.summary = merged
            if merged.get("shutdown_state") in (None, "", SHUTDOWN_PENDING):
                existing.title = _shutdown_title(_shutdown_components(merged))
            existing.first_seen = min(to_utc(existing.first_seen), first)
            existing.last_seen = max(to_utc(existing.last_seen), last)
            existing.observed_at = max(to_utc(existing.observed_at), last)
            existing.updated_at = utc_now()
            return 0
        group = fresh  # a component stopped again from a new process: the next shutdown
        first = group[0]["observed_at"]
    v = dict(group[0])
    summary = _shutdown_merge({**v["summary"], "stop_events": [], "components": "", "stopped": []}, group)
    summary.update(shutdown_state=SHUTDOWN_PENDING, **_boot_before(db, device_id, first))
    v.update(
        summary=summary,
        title=_shutdown_title(_shutdown_components(summary)),
        external_id=_clip(f"{SENSOR_STOPPING}:shutdown:{int(first.timestamp())}", 160),
        first_seen=first,
        last_seen=group[-1]["observed_at"],
        observed_at=group[-1]["observed_at"],
    )
    result = db.execute(
        pg_insert(Alert).values(v).on_conflict_do_nothing(constraint="uq_alert_external").returning(Alert.id)
    )
    return len(result.fetchall())


def ingest(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, rows: list[FeedRow]) -> int:
    values = candidates(rows)
    _platform_checks(db, tenant_id, device_id, values)
    _label_after_update(db, tenant_id, device_id, values)
    anchors = [v["observed_at"] for v in values if v["policy_id"] == SENSOR_STOPPING and _is_update_stop(v["summary"])]
    updates = [r for r in rows if r.feed == "av_events" and r.columns.get("kind") in RANSOM_UPDATES]
    # Either side of a sensor kill report (the report, a detection or its later events) may complete the pair.
    kills = bool(updates) or any(v["policy_id"] in (RANSOM_POLICY, RANSOM_KILL_POLICY) for v in values)
    if not values:
        for row in sorted(updates, key=lambda r: r.observed_at):
            ransom_update(db, tenant_id, device_id, row)
        if updates:
            ransom_link_kills(db, tenant_id, device_id)
            auto_cases.correlate(db, tenant_id, device_id)  # an update may have opened the detection's next alert
        return 0
    for v in values:
        v.update(tenant_id=tenant_id, device_id=device_id)
    # The install window and the stops the platform confirmed are the device's activity, not alerts (lab 19/12/2026).
    values = _divert_lifecycle(db, tenant_id, device_id, values)
    # One alert per host shutdown (not one per component), checked later by the kernel boot_id (silence.py).
    values, shutdowns = _fold_host_shutdowns(db, tenant_id, device_id, values)
    # The sensor going down (or failing to come back) while a ransomware or tamper incident is open: critical.
    _during_incident(db, tenant_id, device_id, values)
    # The same rule on a process and on its children (``bash`` → ``sudo`` → ``sh``) is one alert of the chain.
    values = _fold_chains(db, tenant_id, device_id, values)
    tamper = [v for v in values if _counted(v["policy_id"])]
    values = [v for v in values if not _counted(v["policy_id"])]
    now = utc_now()
    # The agent's installer restarting its units during an update the platform recorded (agents before 3.3.0-dev.981).
    _authorize_agent_update(db, tenant_id, device_id, values, now)
    # Known-benign detections an administrator scoped (never the agent's own SENSOR-* alerts): stored, already closed.
    detection_exceptions.apply(db, tenant_id, device_id, values, now)
    # A burst of the same rule from the same parent (7 ``systemctl`` of one script) is one alert with its count.
    values = _fold_repeats(db, tenant_id, device_id, values)
    created = shutdowns + (_upsert_tamper(db, tamper) if tamper else 0)
    # PostgreSQL takes at most 65 535 bind parameters per statement; an agent batch can carry up to
    # 5 000 alerts (batch_items), and a refused statement would block that device's queue (R3-02).
    for start in range(0, len(values), INSERT_CHUNK):
        result = db.execute(
            pg_insert(Alert)
            .values(values[start : start + INSERT_CHUNK])
            .on_conflict_do_nothing(constraint="uq_alert_external")
            .returning(Alert.id)
        )
        created += len(result.fetchall())
    # After the inserts: a detection and its update in the same batch both apply, in the agent's order.
    for row in sorted(updates, key=lambda r: r.observed_at):
        ransom_update(db, tenant_id, device_id, row)
    if kills:
        ransom_link_kills(db, tenant_id, device_id)
    _attach_to_incident(db, tenant_id, device_id, values)
    # The stops confirmed in this batch also explain what was already stored in their window (a late batch).
    _label_stored_after_update(db, tenant_id, device_id, anchors, utc_now())
    # The alerts of one attack in one case, with the reason of each link (openedr/auto_cases.py).
    auto_cases.correlate(db, tenant_id, device_id)
    if created:
        ALERTS_CREATED.inc(created)
    return created


def possible_clone(db: Session, device: Device, other: Device, other_contact: datetime | None) -> bool:
    """A ``device.possible_clone`` platform alert on ``device`` (it enrolled with the ``machine_id`` of ``other``,
    which is still talking). One per (device, other): a repeat does nothing. True when it was created."""
    now = utc_now()
    created = db.execute(
        pg_insert(Alert)
        .values(
            tenant_id=device.tenant_id,
            device_id=device.id,
            source=PLATFORM_SOURCE,
            external_id=f"{POSSIBLE_CLONE}:{other.id}",
            group_key=f"policy:{POSSIBLE_CLONE}",
            severity="medium",
            severity_rank=SEVERITY_RANK["medium"],
            title="Possível clone: outro dispositivo ativo tem o mesmo machine-id",
            policy_id=POSSIBLE_CLONE,
            mitre=[],
            summary={
                "possible_clone_of": str(other.id),
                "other_hostname": _clip(other.hostname, 255),
                "hostname": _clip(device.hostname, 255),
                "other_last_contact": iso(other_contact) or "",
                # Shown by the console as it is (pt-BR, like the titles).
                "details": "Os dois registros continuam ativos. Um clone precisa de um machine-id novo "
                "(systemd-machine-id-setup) e de um novo registro; um machine-id forjado indica que o token "
                "de registro vazou.",
            },
            raw={},
            event_id="",
            observed_at=now,
            first_seen=now,
            last_seen=now,
        )
        .on_conflict_do_nothing(constraint="uq_alert_external")
        .returning(Alert.id)
    ).first()
    if created is not None:
        ALERTS_CREATED.inc()
    return created is not None


IDENTITY_CHANGED = "device.identity_changed"
IDENTITY_CLONED = "device.identity_cloned"
IDENTITY_KEY_MISMATCH = "device.identity_key_mismatch"
IDENTITY_ROLLBACK = "device.identity_rollback"
DEREGISTER_REQUESTED = "device.deregister_requested"
_IDENTITY_ALERTS = {
    DEREGISTER_REQUESTED: (
        "high",
        "O agente pediu para sair da plataforma sem comprovação",
        "O agente chamou o desregistro só com a credencial de sessão: sem prova de posse da chave do dispositivo e "
        "sem autorização de desinstalação (token de manutenção) aberta na plataforma. Nada foi revogado: o "
        "dispositivo continua ativo. Se foi uma desinstalação planejada, confirme na página do dispositivo; se não "
        "foi, é possível que um processo com privilégio de root esteja tentando silenciar o sensor: investigue o host.",
    ),
    IDENTITY_CHANGED: (
        "medium",
        "Impressão digital do dispositivo mudou",
        "A prova de posse é válida, mas o hardware (machine-id, product_uuid ou todas as placas de rede) não é o da "
        "linha de base. Troca de hardware: aceite a nova linha de base na página do dispositivo. Se a linha de "
        "base voltar a aparecer, são duas cópias vivas (clone).",
    ),
    IDENTITY_CLONED: (
        "high",
        "Clone: duas cópias vivas com a mesma credencial e impressões digitais diferentes",
        "Uma imagem copiada depois do registro leva a chave e a credencial do dispositivo. A cópia com a "
        "impressão diferente recebe 410 cloned (o agente descarta a chave e precisa de um token novo); a "
        "original segue. Prepare imagens-modelo sem registrar o agente.",
    ),
    IDENTITY_ROLLBACK: (
        "low",
        "Dispositivo voltou a um estado anterior (snapshot ou backup restaurado)",
        "O agente apresentou uma credencial antiga dele mesmo, com a chave do dispositivo e o mesmo hardware, depois "
        "que a credencial mais nova parou de ser usada: o host foi restaurado de um snapshot ou backup. A sessão "
        "foi renovada. Confira se a restauração foi planejada: ela também desfaz o que foi feito no host depois do "
        "snapshot (uma limpeza, por exemplo).",
    ),
    IDENTITY_KEY_MISMATCH: (
        "high",
        "Credencial do dispositivo usada com outra chave",
        "Um refresh de sessão com credencial válida trouxe uma prova de posse de outra chave (ou nenhuma): a "
        "credencial foi copiada para outro host, ou o host perdeu a chave. A sessão não foi renovada. Se o host "
        "perdeu a chave, redefina a identidade na página do dispositivo.",
    ),
}


def identity_alert(db: Session, device: Device, kind: str, key: str, detail: dict[str, str]) -> bool:
    """A ``device.identity_*`` (or ``device.deregister_requested``) platform alert on ``device``, one per (device,
    kind, key): a repeat does nothing. True when it was created (docs/features/device-identity.md)."""
    severity, title, details = _IDENTITY_ALERTS[kind]
    now = utc_now()
    created = db.execute(
        pg_insert(Alert)
        .values(
            tenant_id=device.tenant_id,
            device_id=device.id,
            source=PLATFORM_SOURCE,
            external_id=f"{kind}:{key}"[:160],
            group_key=f"policy:{kind}",
            severity=severity,
            severity_rank=SEVERITY_RANK[severity],
            title=title,
            policy_id=kind,
            mitre=[],
            summary={"hostname": _clip(device.hostname, 255), **detail, "details": details},
            raw={},
            event_id="",
            observed_at=now,
            first_seen=now,
            last_seen=now,
        )
        .on_conflict_do_nothing(constraint="uq_alert_external")
        .returning(Alert.id)
    ).first()
    if created is not None:
        ALERTS_CREATED.inc()
    return created is not None


INTEL_REPUTATION_POLICY = "intel.global_reputation"


def intel_reputation_alert(
    db: Session,
    device: Device,
    sha256: str,
    category: str | None,
    name: str | None,
    *,
    first_observed: datetime | None = None,
    origin: str = "intel",
) -> bool:
    """A platform alert for a file the agent looked up that the SEGARK intel condemns (``known``, approved by its
    analysts): one per (device, hash), a repeat does nothing. Security review A3 (05/11/2026): a global verdict
    alerts, it never blocks (the agent got an unclassified score). True when it was created.

    ``first_observed`` (SEGARK Labs phase 1, C6): the hash was condemned AFTER this device saw it (an alert, an AV
    event, a detection or an execution in the data lake). The same alert (same key: never a second one for that
    device and hash), marked ``retrospective`` with the first observation.

    ``origin`` (``summary.intel_origin``): ``intel`` (the K7 verdict cache) or ``intel_feed`` (the signed global feed of
    SEGARK Labs phase 2, contract C10: the lookup only alerts when the policy does not apply it in prevention or the
    feed is suspended; a new entry is correlated retrospectively in every tenant)."""
    now = utc_now()
    pua = category == "pua"
    severity = "medium" if pua else "high"
    what = "PUA" if pua else "malware"
    if first_observed is None:
        title = f"Arquivo condenado pela inteligência global ({what})"
        details = (
            "O agente consultou a reputação deste arquivo e a inteligência global da SEGARK o condena. Nada foi "
            "bloqueado por isso: confirme e, se for o caso, inclua o hash na lista de bloqueio ou responda no host."
        )
        if origin == "intel_feed":
            details = (
                "O agente consultou a reputação deste arquivo e o pacote global de reputação da SEGARK o condena. Nada "
                "foi bloqueado por isso (a política não aplica a inteligência da SEGARK na prevenção, ou o pacote está "
                "suspenso): confirme e, se for o caso, inclua o hash na lista de bloqueio ou responda no host."
            )
        extra: dict[str, Any] = {}
    else:
        first = to_utc(first_observed)
        title = f"Arquivo já visto no host condenado depois pela inteligência global ({what})"
        details = (
            "A inteligência global da SEGARK passou a condenar este arquivo, que este host já tinha visto (primeira "
            f"observação em {first.strftime('%d/%m/%Y %H:%M')} UTC). Detecção retrospectiva: nada foi bloqueado. "
            "Confira se o arquivo ainda está no host e se rodou e, se for o caso, inclua o hash na lista de "
            "bloqueio ou responda no host."
        )
        extra = {"retrospective": True, "first_observed_at": iso(first)}
    extra["intel_origin"] = origin
    created = db.execute(
        pg_insert(Alert)
        .values(
            tenant_id=device.tenant_id,
            device_id=device.id,
            source=PLATFORM_SOURCE,
            external_id=f"intel:{sha256}"[:160],
            group_key=f"policy:{INTEL_REPUTATION_POLICY}",
            severity=severity,
            severity_rank=SEVERITY_RANK[severity],
            title=title,
            policy_id=INTEL_REPUTATION_POLICY,
            mitre=[],
            summary={
                "hostname": _clip(device.hostname, 255),
                "sha256": sha256,
                "threat_name": _clip(name, 200) if name else "",
                "category": "pua" if pua else "malware",
                **extra,
                "details": details,
            },
            raw={},
            event_id="",
            observed_at=to_utc(first_observed) if first_observed is not None else now,
            first_seen=to_utc(first_observed) if first_observed is not None else now,
            last_seen=now,
        )
        .on_conflict_do_nothing(constraint="uq_alert_external")
        .returning(Alert.id)
    ).first()
    if created is not None:
        ALERTS_CREATED.inc()
    return created is not None


# ------------------------------------------------------------------------------ políticas de controle
# docs/features/politicas-de-controle.md §4. Windows: feed ``security_policy_events`` com ``module`` =
# ``device_control`` | ``disk_encryption`` (``action`` = o evento); Linux: feed ``device_control`` (``event_type``).
# Fonte ``policy``, ``policy_id`` = ``<módulo>.<evento>``; o resto (would_*, connected, allowed_by_exception…) fica só
# no data lake. Os ``low`` de controle de dispositivo deduplicam por dispositivo + instância + revisão em 1 h.
POLICY_SOURCE = "policy"
DEVICE_CONTROL = "device_control"
DISK_ENCRYPTION = "disk_encryption"
FIREWALL = "firewall"
NETWORK_BLOCK = "network_block"
POLICY_EVENT_SEVERITY = {
    DEVICE_CONTROL: {"access_requested": "medium", "blocked": "low", "write_denied": "low"},
    DISK_ENCRYPTION: {
        "decryption_started": "high",
        "protection_disabled": "high",
        "protector_removed_externally": "high",
        "unknown_recovery_password": "critical",
        "escrow_missing_on_platform": "medium",
        # O agente não arma o volume do sistema: a BCD acha o Windows por `locate` (armado, o reinício cai no
        # reparo automático) ou não pôde ser lida. A correção (`bcdboot`) é do operador: vem no `detail`.
        "encryption_blocked_by_boot_config": "medium",
    },
}
POLICY_EVENT_TITLE = {
    "device_control.access_requested": "Pedido de liberação de dispositivo",
    "device_control.blocked": "Dispositivo bloqueado",
    "device_control.write_denied": "Escrita negada em dispositivo somente leitura",
    "disk_encryption.decryption_started": "Descriptografia de disco iniciada fora do agente",
    "disk_encryption.protection_disabled": "Proteção da criptografia de disco desligada",
    "disk_encryption.protector_removed_externally": "Protetor da criptografia de disco removido fora do agente",
    "disk_encryption.unknown_recovery_password": "Senha de recuperação desconhecida num volume gerido",
    "disk_encryption.escrow_missing_on_platform": "Senha de recuperação não estava guardada na plataforma",
    "disk_encryption.encryption_blocked_by_boot_config": "Criptografia do sistema segurada pela BCD (boot)",
}
# Alertas da plataforma derivados do status do firewall (não há feed de firewall na v1): firewall_status_alerts.
FIREWALL_ALERTS = {
    "firewall.error": "Política de firewall com erro no dispositivo",
    "firewall.stale": "Política de firewall sem atualização no dispositivo",
    "firewall.conflicts": "Política de firewall em conflito com regras locais",
}
# Bloqueio de rede (contrato do agente bloqueio-rede.md §3): o mesmo, derivado do <networkBlock> do status.
NETWORK_BLOCK_ALERTS = {
    "network_block.error": "Bloqueio de rede com erro no dispositivo",
    "network_block.stale": "Bloqueio de rede sem atualização no dispositivo",
}
CONTROL_POLICY_IDS = {
    DEVICE_CONTROL: frozenset(f"{DEVICE_CONTROL}.{a}" for a in POLICY_EVENT_SEVERITY[DEVICE_CONTROL]),
    DISK_ENCRYPTION: frozenset(f"{DISK_ENCRYPTION}.{a}" for a in POLICY_EVENT_SEVERITY[DISK_ENCRYPTION]),
    FIREWALL: frozenset(FIREWALL_ALERTS),
    NETWORK_BLOCK: frozenset(NETWORK_BLOCK_ALERTS),
}
POLICY_DEDUP_WINDOW_S = 3600
# O evento como veio vai no alerta (alert.details.event), limitado.
POLICY_EVENT_MAX_COLUMNS = 48
POLICY_EVENT_VALUE_LIMIT = 512
# Linux (feed device_control) -> o nome da coluna do Windows, para o card da console ler um só vocabulário.
_LINUX_DEVICE_COLUMNS = {
    "category": "device_category",
    "vendor_id": "device_vid",
    "product_id": "device_pid",
    "serial": "device_serial",
    "instance_id": "device_instance_id",
    "name": "device_name",
    "exception_id": "device_exception",
    "layer": "device_layer",
    "policy_rev": "device_policy_rev",
}


def policy_module_action(row: FeedRow) -> tuple[str, str] | None:
    """(módulo, evento) de uma linha das políticas de controle, ou None."""
    c = row.columns
    if row.feed == "security_policy_events" and c.get("module") in (DEVICE_CONTROL, DISK_ENCRYPTION):
        return c["module"], (c.get("action") or "").strip()
    if row.feed == DEVICE_CONTROL:
        return DEVICE_CONTROL, (c.get("event_type") or "").strip()
    return None


def _from_policy_event(row: FeedRow) -> dict[str, Any] | None:
    found = policy_module_action(row)
    if found is None:
        return None
    module, action = found
    severity = POLICY_EVENT_SEVERITY[module].get(action)
    if severity is None:
        return None  # só data lake
    c = row.columns
    event = {k: _clip(v, POLICY_EVENT_VALUE_LIMIT) for k, v in list(c.items())[:POLICY_EVENT_MAX_COLUMNS]}
    if row.feed == DEVICE_CONTROL:
        for linux, windows in _LINUX_DEVICE_COLUMNS.items():
            if c.get(linux) and windows not in event:
                event[windows] = _clip(c[linux], POLICY_EVENT_VALUE_LIMIT)
        event.setdefault("module", DEVICE_CONTROL)
        event.setdefault("action", action)
    policy_id = f"{module}.{action}"
    if module == DEVICE_CONTROL:
        what = event.get("device_name") or event.get("device_category") or ""
        instance = event.get("device_instance_id") or ":".join(
            event.get(k, "") for k in ("device_vid", "device_pid", "device_serial")
        )
    else:
        what = event.get("disk_mount") or event.get("disk_volume_id") or ""
        instance = event.get("disk_volume_id") or ""
    title = POLICY_EVENT_TITLE[policy_id] + (f": {_title_text(what)}" if _title_text(what) else "")
    if severity == "low":
        bucket = int(row.observed_at.timestamp()) // POLICY_DEDUP_WINDOW_S
        rev = event.get("device_policy_rev", "")
        external_id = _clip(f"{policy_id}:{instance}:{rev}:{bucket}", 160)
    else:
        external_id = _clip(f"{policy_id}:{row.event_id}", 160)
    return {
        "source": POLICY_SOURCE,
        "external_id": external_id,
        "group_key": _clip(f"policy:{policy_id}:{instance}", 200),
        "severity": severity,
        "title": _clip(title, 300),
        "policy_id": policy_id,
        "mitre": [],
        "summary": {"module": module, "action": action, "event": event},
    }


def firewall_problems(snapshot: Any) -> set[str]:
    """Os alertas de firewall que o ``<firewallPolicy>`` do status pede (o mesmo critério de
    ``device_health.firewall_check``): erro, status velho e conflitos."""
    fw = snapshot.get("firewallPolicy") if isinstance(snapshot, dict) else None
    if not isinstance(fw, dict) or fw.get("state") in ("unavailable", "off") or fw.get("mode") == "off":
        return set()
    out = set()
    if fw.get("state") == "error" or fw.get("hasError") is True:
        out.add("firewall.error")
    if fw.get("state") == "stale":
        out.add("firewall.stale")
    conflicts = fw.get("conflicts")
    if conflicts not in (None, "", "0", 0, False):
        out.add("firewall.conflicts")
    return out


def network_block_problems(snapshot: Any) -> set[str]:
    """Os alertas do bloqueio de rede que o ``<networkBlock>`` do status pede (o mesmo critério de
    ``device_health.network_block_check``): erro (``state=error`` ou ``lastError``) e status velho."""
    nb = snapshot.get("networkBlock") if isinstance(snapshot, dict) else None
    if not isinstance(nb, dict) or nb.get("state") in ("unavailable", "off") or nb.get("mode") == "off":
        return set()
    out = set()
    if nb.get("state") == "error" or nb.get("lastError") not in (None, "", "false", "0"):
        out.add("network_block.error")
    if nb.get("state") == "stale":
        out.add("network_block.stale")
    return out


def firewall_status_alerts(db: Session, device: Device, previous: Any, current: Any) -> int:
    """Alertas ``platform`` medium quando o firewall do dispositivo ENTRA num problema (erro, status velho,
    conflitos); o mesmo problema nos status seguintes não repete. Devolve quantos foram criados."""
    return _control_status_alerts(
        db,
        device,
        firewall_problems(current) - firewall_problems(previous),
        current.get("firewallPolicy") or {},
        FIREWALL,
        FIREWALL_ALERTS,
        ("state", "mode", "rev", "conflicts", "lastError", "hasError", "unsupportedRules"),
    )


def network_block_status_alerts(db: Session, device: Device, previous: Any, current: Any) -> int:
    """Alertas ``platform`` medium quando o bloqueio de rede do dispositivo ENTRA num problema (erro ou status velho),
    como os do firewall; o mesmo problema nos status seguintes não repete. Devolve quantos foram criados."""
    return _control_status_alerts(
        db,
        device,
        network_block_problems(current) - network_block_problems(previous),
        current.get("networkBlock") or {},
        NETWORK_BLOCK,
        NETWORK_BLOCK_ALERTS,
        ("state", "mode", "dynamicMode", "rev", "lastError", "updatedAt"),
    )


def _control_status_alerts(
    db: Session,
    device: Device,
    new: set[str],
    fw: dict[str, Any],
    module: str,
    titles: dict[str, str],
    keys: tuple[str, ...],
) -> int:
    if not new:
        return 0
    now = utc_now()
    created = 0
    for policy_id in sorted(new):
        row = db.execute(
            pg_insert(Alert)
            .values(
                tenant_id=device.tenant_id,
                device_id=device.id,
                source=PLATFORM_SOURCE,
                external_id=_clip(f"{policy_id}:{fw.get('rev') or ''}:{int(now.timestamp() * 1000)}", 160),
                group_key=f"policy:{policy_id}",
                severity="medium",
                severity_rank=SEVERITY_RANK["medium"],
                title=titles[policy_id],
                policy_id=policy_id,
                mitre=[],
                summary={
                    "module": module,
                    "action": policy_id.split(".", 1)[1],
                    "event": {k: _clip(str(v), POLICY_EVENT_VALUE_LIMIT) for k, v in fw.items() if k in keys},
                },
                raw={},
                event_id="",
                observed_at=now,
                first_seen=now,
                last_seen=now,
            )
            .on_conflict_do_nothing(constraint="uq_alert_external")
            .returning(Alert.id)
        ).first()
        if row is not None:
            created += 1
            ALERTS_CREATED.inc()
    return created
