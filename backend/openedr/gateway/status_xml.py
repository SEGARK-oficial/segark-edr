"""Parser for the agent's ``computerStatus`` document (crate 09 ``mcs_protocol.rs`` and the
``sensorHealth``/``logSources``/``policy``/``datafeed``/``update``/``responder``/``integrity``/``services``/
``tlsPins``/``crashes``/``sensorMode``/``selfHeal``/``antiTamper``/``behavior`` extensions written by crate 14, and the
Windows cloud agent's ``isolation``).

Security properties: no DTD, no entities, no external references (defusedxml), UTF-8 only,
bounded field sizes. Unknown attribute-only elements are kept (bounded) so newer agents do not
lose data; unknown text elements are ignored.
"""

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from xml.etree.ElementTree import Element

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import fromstring

from openedr import app_control_native

STATUS_NS = "urn:agent-sensor:mcs:computerstatus:1"
ROOT_TAG = f"{{{STATUS_NS}}}computerStatus"
MAX_TEXT = 512
MAX_LIST = 64
# A Linux agent sends up to ~16 extension elements (K5 added selfHeal and antiTamper), the control policies three
# more (deviceControl, firewallPolicy, diskEncryption): room for more.
MAX_EXTENSIONS = 32
MAX_ATTRS = 32
# ``<behavior>`` carries ~60 attributes (agent contract comportamental.md §4, additive since v1: v2/L2, the
# ``behavior-rules`` channel, the v3 response gate, the Windows ETW sources), so the first 32 would drop everything
# after ``execIdentityKernel``; ``parse_behavior`` keeps only what it recognises. Every other extension stays at 32.
EXTENSION_MAX_ATTRS = {"behavior": 96}
# Contract §12.1: the agent sends at most 32 addresses of each kind.
MAX_ADDRESSES = 32
MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")

KNOWN_EXTENSIONS = (
    "capabilities",
    "sensorHealth",
    "logSources",
    "policy",
    "update",
    "datafeed",
    "responder",
    "integrity",
    "services",
    "tlsPins",
    "isolation",
    "fim",
    "crashes",
    "sensorMode",
    "selfHeal",
    "antiTamper",
    "behavior",
    "containerIsolation",
    "telemetryLoss",
    # Políticas de controle (docs/features/politicas-de-controle.md §3).
    "deviceControl",
    "firewallPolicy",
    "diskEncryption",
    # Bloqueio de rede (contrato do agente bloqueio-rede.md §3).
    "networkBlock",
)
# Snapshot keys the platform derives itself (``sensor_window.WINDOW``, ``device_health.CLOCK``,
# ``loss_history.STATE``): an element with
# that name from the agent is ignored, so it can never pose as the platform's own view.
RESERVED_EXTENSIONS = ("sensorWindow", "platformClock", "isolationMismatch", "crashNew", "lossHistory", "lossWindow")


class StatusXmlError(ValueError):
    pass


@dataclass
class StatusReport:
    timestamp: str = ""
    software_version: str = ""
    computer_name: str = ""
    is_server: bool = False
    operating_system: str = ""
    kernel_version: str = ""
    architecture: str = ""
    # Contract C4 (Windows agent): optional ``<osVersion>`` and ``<osProductType>``; ``is_server_reported`` says
    # whether ``<isServer>`` was there at all (absent: the device keeps what it had).
    os_version: str = ""
    os_product_type: str = ""
    is_server_reported: bool = False
    device_id: str = ""
    tenant_id: str = ""
    ip_addresses: list[str] = field(default_factory=list)
    mac_addresses: list[str] = field(default_factory=list)
    products: list[str] = field(default_factory=list)
    extensions: dict[str, dict[str, str]] = field(default_factory=dict)
    # Linux ``<containerIsolation>`` with its children (the snapshot keeps only the summary: the containers go to
    # the ``container_isolation`` table). None = absent.
    container_isolation: "ContainerIsolationReport | None" = None
    # ``<telemetryLoss>`` (agent contract telemetria-perdas §4): the counters in the snapshot, the gaps here
    # (openedr/loss_history.py stores them). None = absent.
    telemetry_loss: "TelemetryLossReport | None" = None

    @property
    def chunk_kinds(self) -> list[str]:
        raw = self.extensions.get("policy", {}).get("chunkKinds", "")
        return [k for k in (part.strip() for part in raw.split(",")) if k]

    def snapshot(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "softwareVersion": self.software_version,
            "computerName": self.computer_name,
            "isServer": self.is_server,
            "operatingSystem": self.operating_system,
            "kernelVersion": self.kernel_version,
            "processorArchitecture": self.architecture,
            "ipAddresses": self.ip_addresses,
            "macAddresses": self.mac_addresses,
            "products": self.products,
            **({"osVersion": self.os_version} if self.os_version else {}),
            **({"osProductType": self.os_product_type} if self.os_product_type else {}),
            **self.extensions,
        }


def _local(tag: str) -> str:
    return tag.split("}", 1)[1] if tag.startswith("{") else tag


def _text(el: Element | None) -> str:
    if el is None or el.text is None:
        return ""
    return el.text.strip()[:MAX_TEXT]


def _child(root: Element, name: str) -> Element | None:
    # Children are written without a prefix; accept the namespaced form too.
    found = root.find(name)
    return found if found is not None else root.find(f"{{{STATUS_NS}}}{name}")


def _items(root: Element, container: str, item: str) -> list[str]:
    parent = _child(root, container)
    if parent is None:
        return []
    out = []
    for el in list(parent)[:MAX_LIST]:
        if _local(el.tag) == item:
            value = _text(el)
            if value:
                out.append(value)
    return out


def _ip_addresses(values: list[str]) -> list[str]:
    """Contract §12.1: valid IPv4/IPv6 addresses only (normalised, no duplicates, at most 32). An IPv6
    address with a scope id (``fe80::1%eth0``) is refused: the agent never sends one (link-local is
    excluded) and the scope is the host's interface name, free text the console would show."""
    out: list[str] = []
    for value in values:
        if "%" in value:
            continue
        try:
            ip = str(ipaddress.ip_address(value))
        except ValueError:
            continue
        if ip not in out:
            out.append(ip)
    return out[:MAX_ADDRESSES]


def _mac_addresses(values: list[str]) -> list[str]:
    """Contract §12.1: ``aa:bb:cc:dd:ee:ff`` (lower case), not all zero, no duplicates, at most 32."""
    out: list[str] = []
    for value in values:
        mac = value.strip().lower()
        if MAC.fullmatch(mac) and mac != "00:00:00:00:00:00" and mac not in out:
            out.append(mac)
    return out[:MAX_ADDRESSES]


def parse_status(body: bytes) -> StatusReport:
    if body[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\x00" in body:
        raise StatusXmlError("status must be UTF-8")
    head = body[:100].lower()
    if head.startswith(b"<?xml") and b"encoding=" in head and b"utf-8" not in head:
        raise StatusXmlError("status must declare UTF-8")
    try:
        root = fromstring(body, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as exc:
        raise StatusXmlError("DTD, entities and external references are not allowed") from exc
    except Exception as exc:
        raise StatusXmlError("malformed XML") from exc
    if root.tag != ROOT_TAG:
        raise StatusXmlError("root element must be cs:computerStatus")

    meta = _child(root, "meta")
    report = StatusReport(
        timestamp=(meta.get("timestamp", "") if meta is not None else "")[:64],
        software_version=(meta.get("softwareVersion", "") if meta is not None else "")[:64],
        computer_name=_text(_child(root, "computerName"))[:255],
        is_server=_text(_child(root, "isServer")).lower() == "true",
        operating_system=_text(_child(root, "operatingSystem"))[:255],
        kernel_version=_text(_child(root, "kernelVersion"))[:128],
        architecture=_text(_child(root, "processorArchitecture"))[:32],
        os_version=_text(_child(root, "osVersion"))[:64],
        os_product_type=_text(_child(root, "osProductType"))[:32],
        is_server_reported=_child(root, "isServer") is not None,
        device_id=_text(_child(root, "deviceId"))[:64],
        tenant_id=_text(_child(root, "tenantId"))[:64],
        ip_addresses=_ip_addresses(_items(root, "ipAddresses", "ip")),
        mac_addresses=_mac_addresses(_items(root, "macAddresses", "mac")),
        products=_items(root, "products", "product"),
    )
    simple = {
        "meta",
        "computerName",
        "isServer",
        "osVersion",
        "osProductType",
        "operatingSystem",
        "kernelVersion",
        "processorArchitecture",
        "deviceId",
        "tenantId",
        "ipAddresses",
        "macAddresses",
        "products",
    }
    # Capability gates must survive extension-budget pressure from optional status modules.
    for el in sorted(root, key=lambda e: _local(e.tag) != "capabilities"):
        name = _local(el.tag)
        if name in simple or name in RESERVED_EXTENSIONS or not el.attrib or len(report.extensions) >= MAX_EXTENSIONS:
            continue
        attrs = dict(list(el.attrib.items())[: EXTENSION_MAX_ATTRS.get(name, MAX_ATTRS)])
        report.extensions[name[:64]] = {k[:64]: str(v)[:MAX_TEXT] for k, v in attrs.items()}
    if "policy" in report.extensions:
        app_control_native.clean(report.extensions["policy"])
    # Contract §13.3: <responder> is stored with its recognised tokens only (device_health reads them).
    responder = parse_responder(report.extensions.get("responder"))
    if responder is not None:
        report.extensions["responder"] = responder.snapshot()
    # Contract §14.2: <integrity> and <services> are stored with their recognised tokens and numbers only.
    integrity = parse_integrity(report.extensions.get("integrity"))
    if integrity is not None:
        report.extensions["integrity"] = integrity.snapshot()
    services = parse_services(report.extensions.get("services"))
    if services is not None:
        report.extensions["services"] = services.snapshot()
    # Contract §17.4: <tlsPins> likewise (device_health shows it).
    if "tlsPins" in report.extensions:
        report.extensions["tlsPins"] = parse_tls_pins(report.extensions["tlsPins"])
    # Windows <isolation>: requested vs enforced, backend, lease and expiry (device_health, isolation sync).
    if "isolation" in report.extensions:
        report.extensions["isolation"] = parse_isolation(report.extensions["isolation"]).snapshot()
    # Windows Server <fim>: state, sources and counters (device_health, device page).
    if "fim" in report.extensions:
        report.extensions["fim"] = parse_fim(report.extensions["fim"]).snapshot()
    # Agent crash reporting (docs/contratos/crash-reporting.md): recognised attributes only.
    if "crashes" in report.extensions:
        report.extensions["crashes"] = parse_crashes(report.extensions["crashes"])
    # Agent contract §14.2: <sensorMode> (installed with --allow-degraded), recognised tokens only.
    if "sensorMode" in report.extensions:
        report.extensions["sensorMode"] = parse_sensor_mode(report.extensions["sensorMode"])
    # Agent K5 (docs/contratos/autorreparo-autoprotecao.md §1.4, §2.2): self-heal and kernel anti-tamper.
    if "selfHeal" in report.extensions:
        report.extensions["selfHeal"] = parse_self_heal(report.extensions["selfHeal"])
    if "antiTamper" in report.extensions:
        report.extensions["antiTamper"] = parse_anti_tamper(report.extensions["antiTamper"])
    # Motor comportamental (agent docs/contratos/comportamental.md §4): modes, identifiers and counters only.
    if "behavior" in report.extensions:
        report.extensions["behavior"] = parse_behavior(report.extensions["behavior"])
    # Container isolation (agent contract sensor_wire::container_isolation): the summary in the snapshot, the
    # isolated containers on the report (openedr/container_isolation.py reconciles them).
    report.extensions.pop("containerIsolation", None)
    report.container_isolation = parse_container_isolation(_child(root, "containerIsolation"))
    if report.container_isolation is not None:
        report.extensions["containerIsolation"] = report.container_isolation.snapshot()
    # Políticas de controle (docs/features/politicas-de-controle.md §3): atributos convertidos e filhos em listas.
    for name in CONTROL_ELEMENTS:
        report.extensions.pop(name, None)
        if len(report.extensions) >= MAX_EXTENSIONS:
            continue
        control = parse_control_element(_child(root, name))
        if control is not None:
            report.extensions[name] = control
    # Bloqueio de rede (contrato do agente bloqueio-rede.md §3): só o reconhecido, com os bloqueios recentes.
    report.extensions.pop("networkBlock", None)
    if len(report.extensions) < MAX_EXTENSIONS:
        network_block = parse_network_block(_child(root, "networkBlock"))
        if network_block is not None:
            report.extensions["networkBlock"] = network_block
    # Telemetry losses (agent contract telemetria-perdas §4–§9): the counters in the snapshot, the gaps on the report.
    report.extensions.pop("telemetryLoss", None)
    report.telemetry_loss = parse_telemetry_loss(_child(root, "telemetryLoss"))
    if report.telemetry_loss is not None:
        report.extensions["telemetryLoss"] = report.telemetry_loss.snapshot()
    return report


# ----------------------------------------------------------------------------- <update> (contract §8.6)

VERSION_TOKEN = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
CODE_TOKEN = re.compile(r"^[a-z0-9_]{1,48}$")
CHANNEL_TOKEN = re.compile(r"^[a-z0-9_-]{1,32}$")
# 9999-12-31T23:59:59Z: the last second ``datetime`` (and so the gateway's conversion) can represent.
MAX_UNIX = 253402300799
# The Linux agent reports 7 slots today (signatures, signatures-feeds, hashes, hashes-feeds, reputation, model,
# model-elf); com `model-pe` (Fase 3, Windows) o formato tem 8 vagas. 16 leaves room for new slots without
# dropping any silently.
MAX_CONTENT_CHANNELS = 16
# Contract §8.6 (Onda 4 review): why the product was deferred in the last run, and the state of the last
# "Atualizar agora" (UpdateNow, §11.2). Optional: an older agent does not send them (= unknown, None). The same
# tokens as the agent's sensor_wire::update::ProductDeferral and UpdateNowState (signer/vendor/sensor_wire).
PRODUCT_DEFERRED = ("window", "paused", "scheduled")
UPDATE_NOW_STATES = ("pending", "done", "coalesced", "paused", "expired")
RING_TOKEN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
SCHEMA_DIGITS = re.compile(r"[0-9]{1,3}")
# ASCII digits only: ``str.isdigit`` also accepts "²" or "١", which ``int`` then refuses (or reads).
UNIX_DIGITS = re.compile(r"[0-9]{1,12}")
SEQ_DIGITS = re.compile(r"[0-9]{1,18}")


@dataclass
class UpdateReport:
    """The agent's ``<update>`` element. ``None`` / empty = unknown or never (the agent writes empty
    text or ``0``, and empties any value that is not a token)."""

    agent_version: str | None = None
    pending_version: str | None = None
    content_sequence: int | None = None
    content: dict[str, int] = field(default_factory=dict)
    last_check: int | None = None
    last_result: str | None = None
    last_error: str | None = None
    last_error_at: int | None = None
    product_deferred: str | None = None  # productDeferred: window | paused | scheduled
    update_now: str | None = None  # updateNow: pending | done | coalesced | paused | expired
    # Onda 4 round 2 (contract §8.6, §16): the ring whose catalog the agent last read (None: the ring-less URL,
    # or an agent that does not send it) and the highest ``updating`` schema it accepts (absent = 1).
    ring: str | None = None
    updating_schema: int = 1


def _one_of(value: str | None, allowed: tuple[str, ...]) -> str | None:
    value = (value or "").strip()
    return value if value in allowed else None


def _token(value: str | None, pattern: re.Pattern[str]) -> str | None:
    value = (value or "").strip()
    return value if pattern.fullmatch(value) else None


def _unix(value: str | None) -> int | None:
    """Seconds since the epoch in ``1..MAX_UNIX``; anything else (``0`` = never, negative, not ASCII
    digits, past year 9999) is unknown."""
    value = (value or "").strip()
    if not UNIX_DIGITS.fullmatch(value):
        return None
    n = int(value)
    return n if 0 < n <= MAX_UNIX else None


def _sequence(value: str | None) -> int | None:
    value = (value or "").strip()
    return int(value) if SEQ_DIGITS.fullmatch(value) else None


def _result(value: str | None) -> str | None:
    value = (value or "").strip()
    if value in ("ok", "no_change"):
        return value
    prefix, sep, code = value.partition(":")
    if prefix == "failed" and sep and CODE_TOKEN.fullmatch(code):
        return value
    return None


def parse_update(attrs: dict[str, str] | None) -> UpdateReport | None:
    """Validate the ``<update>`` attributes kept by ``parse_status`` (``extensions["update"]``). Anything
    malformed is treated as unknown, never as an error: the rest of the status still counts."""
    if not attrs:
        return None
    content: dict[str, int] = {}
    for part in (attrs.get("content") or "").split(",")[:MAX_CONTENT_CHANNELS]:
        channel, sep, seq = part.strip().partition(":")
        value = _sequence(seq) if sep and CHANNEL_TOKEN.fullmatch(channel) else None
        if value is not None:
            content[channel] = value
    sequence = _sequence(attrs.get("contentSequence"))
    return UpdateReport(
        agent_version=_token(attrs.get("agentVersion"), VERSION_TOKEN),
        pending_version=_token(attrs.get("pendingVersion"), VERSION_TOKEN),
        content_sequence=sequence if sequence else None,
        content=content,
        last_check=_unix(attrs.get("lastCheck")),
        last_result=_result(attrs.get("lastResult")),
        last_error=_token(attrs.get("lastError"), CODE_TOKEN),
        last_error_at=_unix(attrs.get("lastErrorAt")),
        product_deferred=_one_of(attrs.get("productDeferred"), PRODUCT_DEFERRED),
        update_now=_one_of(attrs.get("updateNow"), UPDATE_NOW_STATES),
        ring=_token(attrs.get("ring"), RING_TOKEN),
        updating_schema=int(raw) if SCHEMA_DIGITS.fullmatch(raw := (attrs.get("updatingSchema") or "").strip()) else 1,
    )


# ----------------------------------------------------------------------------- <sensorHealth> (contract §12.2)

BOOT_ID = re.compile(r"[0-9a-f]{1,64}")


@dataclass(frozen=True)
class SensorCounters:
    """The lifetime drop counters of ``<sensorHealth>`` (since the sensor started). ``split`` = the agent
    reports alert and event drops separately (contract §12.2); an older agent only has ``exportDropped``.
    Absent or malformed counters are 0; a malformed ``uptimeSeconds``/``bootId`` is unknown (``None``)."""

    split: bool = False
    alerts_dropped: int = 0
    alerts_dropped_high: int = 0
    events_dropped: int = 0
    export_dropped: int = 0
    lost_samples: int = 0
    uptime: int | None = None
    boot_id: str | None = None

    def counters(self) -> tuple[int, ...]:
        return (
            self.alerts_dropped,
            self.alerts_dropped_high,
            self.events_dropped,
            self.export_dropped,
            self.lost_samples,
        )


def _count(value: Any) -> int:
    text = str(value).strip() if value is not None else ""
    return int(text) if SEQ_DIGITS.fullmatch(text) else 0


def parse_sensor_counters(attrs: Any) -> SensorCounters | None:
    """Validate the ``<sensorHealth>`` attributes kept by ``parse_status`` (``extensions["sensorHealth"]``).
    ``None`` = no ``<sensorHealth>`` (the eBPF integration is off in agentd)."""
    if not isinstance(attrs, dict):
        return None
    uptime = str(attrs.get("uptimeSeconds", "")).strip()
    boot_id = str(attrs.get("bootId", "")).strip().lower()
    alerts = _count(attrs.get("alertsDropped"))
    return SensorCounters(
        split="alertsDropped" in attrs,
        alerts_dropped=alerts,
        alerts_dropped_high=min(_count(attrs.get("alertsDroppedHigh")), alerts),
        events_dropped=sum(
            _count(attrs.get(k)) for k in ("eventsDroppedRate", "eventsDroppedQueue", "eventsDroppedDisconnected")
        ),
        export_dropped=_count(attrs.get("exportDropped")),
        lost_samples=_count(attrs.get("lostSamples")),
        uptime=int(uptime) if SEQ_DIGITS.fullmatch(uptime) else None,
        boot_id=boot_id if BOOT_ID.fullmatch(boot_id) else None,
    )


# ----------------------------------------------------------------------------- <responder> (contract §13.3)

# Where the agent runs the response actions that touch the host (LiveTerminal, LiveQuery, file upload and
# download, RunCommands) and whether its last exchange with that executor worked. ``responder`` = the root
# service ``sensor-responder``; ``in_process`` = agentd itself, without privilege (the responder is not
# enabled: no ``response`` section in agentd.json, an explicit opt-in for older hosts; ``state`` is then always
# ``unavailable``). ``binding_mismatch`` = the tenant/device binding the root pinned in the responder differs
# from the agent's current identity (e.g. after a re-enrollment): the responder refuses every response action
# until root runs ``sensor-responder rebind`` (the installer does). The element is optional: an older agent
# does not send it (absent).
RESPONDER_STATES = ("connected", "unavailable", "binding_mismatch")
RESPONDER_MODES = ("responder", "in_process")


@dataclass(frozen=True)
class ResponderReport:
    """The agent's ``<responder>`` element. ``None`` = a value outside the contract's tokens (unknown)."""

    state: str | None = None  # connected | unavailable | binding_mismatch
    mode: str | None = None  # responder | in_process

    def snapshot(self) -> dict[str, str]:
        """What the status snapshot keeps: the recognised tokens only (strings, like every other element);
        an unknown value is left out, so it reads as unknown, never as the agent's free text."""
        return {k: v for k, v in (("state", self.state), ("mode", self.mode)) if v is not None}


def parse_responder(attrs: Any) -> ResponderReport | None:
    """Validate the ``<responder>`` attributes kept by ``parse_status``. ``None`` = no element (an agent
    before contract §13); anything malformed is unknown, never an error."""
    if not isinstance(attrs, dict):
        return None
    state, mode = attrs.get("state"), attrs.get("mode")
    return ResponderReport(
        state=_one_of(state, RESPONDER_STATES) if isinstance(state, str) else None,
        mode=_one_of(mode, RESPONDER_MODES) if isinstance(mode, str) else None,
    )


# ----------------------------------------------------------------------------- <integrity>/<services> (contract §14)

# The hourly ``sensor-installer verify --signed`` (root) checks the installed payload against the signed manifest
# kept at install/promote time; agentd reads its result and reports it. ``unknown`` = no result yet (the first
# 15 min after boot) or unreadable: never "ok". ``error`` carries one of the codes below.
INTEGRITY_STATES = ("ok", "deviated", "error", "unknown")
INTEGRITY_ERRORS = (
    "not_installed",
    "manifest_missing",
    "manifest_invalid",
    "key_missing",
    "record_invalid",
    "state_unsafe",
    "io",
)
# Why the sensor went down, as agentd read it from systemd (contract §14.4, the SENSOR-DOWN alert).
DOWN_REASONS = (
    "stopped",
    "killed",
    "failed",
    "start-limit-hit",
    "unresponsive",
    # agent PR A (#227): the sensor could not be started again (re-exec of a planned restart, exec, systemd spawn)
    "reexec_failed",
    "exec_failed",
    "spawn_failed",
    "unknown",
)


@dataclass(frozen=True)
class IntegrityReport:
    """The agent's ``<integrity>`` element. ``None`` = absent or malformed (unknown)."""

    state: str | None = None
    checked_at: int | None = None
    deviations: int | None = None
    manifest_version: str | None = None
    error: str | None = None
    # Round 2 contract with the agent: the sha256 of the retained signed manifest (lowercase hex), compared with
    # the manifests of the releases the platform published (device_health ``integrity_unknown_manifest``).
    manifest_sha256: str | None = None

    def snapshot(self) -> dict[str, str]:
        """Strings, like every other element; an unrecognised value is left out (it reads as unknown)."""
        values = (
            ("state", self.state),
            ("checkedAt", None if self.checked_at is None else str(self.checked_at)),
            ("deviations", None if self.deviations is None else str(self.deviations)),
            ("manifestVersion", self.manifest_version),
            ("manifestSha256", self.manifest_sha256),
            ("error", self.error),
        )
        return {k: v for k, v in values if v is not None}


def parse_integrity(attrs: Any) -> IntegrityReport | None:
    """Validate the ``<integrity>`` attributes kept by ``parse_status``. ``None`` = no element (an agent before
    contract §14); anything malformed is unknown, never an error."""
    if not isinstance(attrs, dict):
        return None
    state = attrs.get("state")
    state = _one_of(state, INTEGRITY_STATES) if isinstance(state, str) else None
    error = attrs.get("error")
    return IntegrityReport(
        state=state,
        checked_at=_unix(attrs.get("checkedAt")),
        deviations=_sequence(attrs.get("deviations")),
        manifest_version=_token(attrs.get("manifestVersion"), VERSION_TOKEN),
        error=_one_of(error, INTEGRITY_ERRORS) if isinstance(error, str) and state == "error" else None,
        manifest_sha256=_token(attrs.get("manifestSha256"), SHA256_HEX),
    )


@dataclass(frozen=True)
class ServicesReport:
    """The agent's ``<services>`` element: sensor restarts agentd saw in the last hour and the last outage.
    ``sensor_planned_restarts`` (agent pacote 5, absent in older agents): restarts the sensor announced
    (``SENSOR-PLANNED-RESTART``, back within 300 s to attach content sensors the policy asked for); they are not in
    ``sensorRestarts`` and raise no SENSOR-DOWN: information, never a failure."""

    sensor_restarts: int | None = None
    last_sensor_down: int | None = None
    last_down_reason: str | None = None
    sensor_planned_restarts: int | None = None

    def snapshot(self) -> dict[str, str]:
        values = (
            ("sensorRestarts", None if self.sensor_restarts is None else str(self.sensor_restarts)),
            (
                "sensorPlannedRestarts",
                None if self.sensor_planned_restarts is None else str(self.sensor_planned_restarts),
            ),
            ("lastSensorDown", None if self.last_sensor_down is None else str(self.last_sensor_down)),
            ("lastDownReason", self.last_down_reason),
        )
        return {k: v for k, v in values if v is not None}


def parse_services(attrs: Any) -> ServicesReport | None:
    if not isinstance(attrs, dict):
        return None
    reason = attrs.get("lastDownReason")
    return ServicesReport(
        sensor_restarts=_sequence(attrs.get("sensorRestarts")),
        sensor_planned_restarts=_sequence(attrs.get("sensorPlannedRestarts")),
        last_sensor_down=_unix(attrs.get("lastSensorDown")),
        last_down_reason=_one_of(reason, DOWN_REASONS) if isinstance(reason, str) else None,
    )


# ----------------------------------------------------------------------------- <tlsPins> (contract §17.4)

# The backend SPKI pins the agent's TLS client accepts: ``config`` = only the agentd.json ones, ``policy`` =
# some came from the ``tls_pins`` chunk; ``active`` pins accepted now, ``retiring`` waiting for the chunk's
# ``not_before`` or a full handshake with a listed pin before they are dropped. Optional (an agent before
# Onda 4 round 2 does not send it).
TLS_PINS_SOURCES = ("config", "policy")
TLS_PINS_MAX_ACCEPTED = 16
POLICY_REV = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


def parse_tls_pins(attrs: Any) -> dict[str, str]:
    """The recognised ``<tlsPins>`` attributes only (strings, like every element); anything else is dropped."""
    if not isinstance(attrs, dict):
        return {}
    out: dict[str, str] = {}
    source = attrs.get("source")
    if isinstance(source, str) and source in TLS_PINS_SOURCES:
        out["source"] = source
    for key in ("active", "retiring"):
        value = attrs.get(key)
        if isinstance(value, str) and UNIX_DIGITS.fullmatch(value) and int(value) <= TLS_PINS_MAX_ACCEPTED:
            out[key] = str(int(value))
    rev = attrs.get("policyRev")
    if isinstance(rev, str) and POLICY_REV.fullmatch(rev):
        out["policyRev"] = rev
    return out


# ----------------------------------------------------------------------------- <isolation> (Windows cloud agent)

# ``state``: ``isolated`` only when the agent asked for isolation AND a backend confirmed it (COM firewall rules
# or the WFP driver lease); ``not_enforced`` = asked, no backend confirmed; ``release_pending`` = rejoin asked
# while a layer still blocks; ``not_isolated``. ``backend`` = the layers enforcing now: ``wfp`` is the lab kernel
# driver's callout, ``wfpu`` the agent's own user-mode WFP filters (no driver, the production case), ``com`` the
# Windows Firewall rules. ``layer`` = the strongest layer the agent selected (``kernel`` | ``wfp-user`` |
# ``firewall`` | ``none``) and ``wfpUser`` its user-mode WFP status code. An older Windows agent only sends
# ``state``/``since``/``healthy``.
ISOLATION_STATES = ("isolated", "not_isolated", "not_enforced", "release_pending")
ISOLATION_BACKENDS = ("wfp+com", "wfp", "wfpu+com", "wfpu", "com", "none")
ISOLATION_LAYERS = ("kernel", "wfp-user", "firewall", "none")
ISOLATION_CHANGES = ("isolated", "rejoined", "expired")


@dataclass(frozen=True)
class IsolationReport:
    """The agent's ``<isolation>`` element. ``None`` = absent or not a recognised token (unknown)."""

    state: str | None = None
    requested: bool | None = None
    enforced: bool | None = None
    backend: str | None = None
    degraded: bool | None = None
    healthy: bool | None = None
    wfp: str | None = None
    since: int | None = None
    expires_at: int | None = None
    lease_expires_at: int | None = None
    last_change: str | None = None
    changed_at: int | None = None
    # Monotonic per-device intent sequence (the agent's own fact): orders agent-side changes against the
    # last confirmed action without comparing clocks.
    seq: int | None = None
    # Policy exceptions the agent left out (port or one-way: COM opens whole CIDRs only). Informational.
    policy_rejected: int | None = None
    error: str | None = None
    layer: str | None = None
    wfp_user: str | None = None

    def snapshot(self) -> dict[str, str]:
        def b(v: bool | None) -> str | None:
            return None if v is None else ("true" if v else "false")

        def n(v: int | None) -> str | None:
            return None if v is None else str(v)

        values = (
            ("state", self.state),
            ("requested", b(self.requested)),
            ("enforced", b(self.enforced)),
            ("backend", self.backend),
            ("degraded", b(self.degraded)),
            ("healthy", b(self.healthy)),
            ("wfp", self.wfp),
            ("since", n(self.since)),
            ("expiresAt", n(self.expires_at)),
            ("leaseExpiresAt", n(self.lease_expires_at)),
            ("lastChange", self.last_change),
            ("changedAt", n(self.changed_at)),
            ("seq", n(self.seq)),
            ("policyRejected", n(self.policy_rejected)),
            ("error", self.error),
            ("layer", self.layer),
            ("wfpUser", self.wfp_user),
        )
        return {k: v for k, v in values if v is not None}


def _bool(value: Any) -> bool | None:
    if value == "true":
        return True
    if value == "false":
        return False
    return None


def parse_isolation(attrs: Any) -> IsolationReport:
    """Validate the ``<isolation>`` attributes kept by ``parse_status`` (or a stored snapshot): recognised tokens
    and bounded numbers only; anything else is unknown, never an error."""
    if not isinstance(attrs, dict):
        return IsolationReport()

    def tok(key: str, allowed: tuple[str, ...]) -> str | None:
        value = attrs.get(key)
        return _one_of(value, allowed) if isinstance(value, str) else None

    def code(key: str) -> str | None:
        value = attrs.get(key)
        return _token(value, CODE_TOKEN) if isinstance(value, str) else None

    def unix(key: str) -> int | None:
        value = attrs.get(key)
        return _unix(value) if isinstance(value, str) else None

    return IsolationReport(
        state=tok("state", ISOLATION_STATES),
        requested=_bool(attrs.get("requested")),
        enforced=_bool(attrs.get("enforced")),
        backend=tok("backend", ISOLATION_BACKENDS),
        degraded=_bool(attrs.get("degraded")),
        healthy=_bool(attrs.get("healthy")),
        wfp=code("wfp"),
        since=unix("since"),
        expires_at=unix("expiresAt"),
        lease_expires_at=unix("leaseExpiresAt"),
        last_change=tok("lastChange", ISOLATION_CHANGES),
        changed_at=unix("changedAt"),
        seq=_sequence(attrs.get("seq")) if isinstance(attrs.get("seq"), str) else None,
        policy_rejected=_sequence(attrs.get("policyRejected"))
        if isinstance(attrs.get("policyRejected"), str)
        else None,
        error=code("error"),
        layer=tok("layer", ISOLATION_LAYERS),
        wfp_user=code("wfpUser"),
    )


# ----------------------------------------------------------------------------- <fim> (Windows cloud agent, crate 24)

# ``state``: ``active`` (sources running), ``disabled`` (policy off or no chunk), ``not_applicable`` (workstation:
# FIM is server-only), ``starting``, ``degraded`` (a source failed, the others run) and ``error``.
FIM_STATES = ("active", "disabled", "not_applicable", "starting", "degraded", "error")
FIM_SOURCES = ("usn", "registry", "kernel")
FIM_ERROR = re.compile(r"^[a-z0-9_]{1,64}$")
FIM_COUNTERS = (
    ("volumes", "volumes"),
    ("fileRules", "file_rules"),
    ("registryRules", "registry_rules"),
    ("registryWatches", "registry_watches"),
    ("recorded", "recorded"),
    ("uploaded", "uploaded"),
    ("pending", "pending"),
    ("suppressed", "suppressed"),
    ("dropped", "dropped"),
    ("rescans", "rescans"),
    # Robustness counters (agent review round): absent = 0.
    ("truncatedWatches", "truncated_watches"),
    ("deadWatches", "dead_watches"),
    ("pendingWatches", "pending_watches"),
    ("journalErrors", "journal_errors"),
    ("unresolved", "unresolved"),
    ("hashSkipped", "hash_skipped"),
    ("parseErrors", "parse_errors"),
    # Second review round: upload passes deferred to protect the agent's queue (rows stay in the local FIM
    # store), and include roots whose walk hit the 200k cap.
    ("uploadPaused", "upload_paused"),
    ("truncatedRoots", "truncated_roots"),
)


@dataclass(frozen=True)
class FimReport:
    """The agent's ``<fim>`` element. ``None`` = absent or not a recognised token/number (unknown)."""

    state: str | None = None
    applicable: bool | None = None
    enabled: bool | None = None
    sources: tuple[str, ...] | None = None
    counters: dict[str, int] = field(default_factory=dict)
    last_event_at: int | None = None
    last_error: str | None = None

    def snapshot(self) -> dict[str, str]:
        out: dict[str, str] = {}
        if self.state is not None:
            out["state"] = self.state
        for key, value in (("applicable", self.applicable), ("enabled", self.enabled)):
            if value is not None:
                out[key] = "true" if value else "false"
        if self.sources is not None:
            out["sources"] = ",".join(self.sources)
        for attr, key in FIM_COUNTERS:
            if key in self.counters:
                out[attr] = str(self.counters[key])
        if self.last_event_at is not None:
            out["lastEventAt"] = str(self.last_event_at)
        if self.last_error is not None:
            out["lastError"] = self.last_error
        return out


def parse_fim(attrs: Any) -> FimReport:
    """Validate the ``<fim>`` attributes kept by ``parse_status`` (or a stored snapshot): recognised tokens and
    bounded numbers only; anything else is unknown, never an error. An empty ``lastError`` means no error."""
    if not isinstance(attrs, dict) or attrs.get("schema", "1") != "1":
        return FimReport()
    state = attrs.get("state")
    sources: tuple[str, ...] | None = None
    raw_sources = attrs.get("sources")
    if isinstance(raw_sources, str):
        items = [x for x in raw_sources.split(",") if x]
        if len(items) <= len(FIM_SOURCES) and all(x in FIM_SOURCES for x in items) and len(set(items)) == len(items):
            sources = tuple(x for x in FIM_SOURCES if x in items)
    counters: dict[str, int] = {}
    for attr, key in FIM_COUNTERS:
        value = attrs.get(attr)
        number = _sequence(value) if isinstance(value, str) else None
        if number is not None:
            counters[key] = number
    last_event = attrs.get("lastEventAt")
    error = attrs.get("lastError")
    return FimReport(
        state=_one_of(state, FIM_STATES) if isinstance(state, str) else None,
        applicable=_bool(attrs.get("applicable")),
        enabled=_bool(attrs.get("enabled")),
        sources=sources,
        counters=counters,
        last_event_at=_unix(last_event) if isinstance(last_event, str) else None,
        last_error=_token(error, FIM_ERROR) if isinstance(error, str) else None,
    )


# ----------------------------------------------------------------------------- <crashes> (agent crash reporting)

# Agent contract docs/contratos/crash-reporting.md (Linux agent, pacote I): ``<crashes count lastAt lastComponent
# lastVersion lastLocation/>`` in every status; ``count`` = panic records kept on the host (the agent keeps at most
# the 20 newest), the ``last*`` attributes describe the newest one (absent when ``count`` is 0). The panic message
# and backtrace never leave the host. Unknown attributes are dropped (the element may grow fields).
CRASH_COMPONENT = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# ``file:line:column`` of the panic in the source: printable ASCII only (the agent writes at most 256 characters,
# no control characters); a path from the cargo registry is absolute.
CRASH_LOCATION = re.compile(r"^[\x21-\x7e](?:[\x20-\x7e]{0,254}[\x21-\x7e])?$")
CRASH_COUNT_MAX = 1_000_000


def parse_crashes(attrs: Any) -> dict[str, str]:
    """The recognised ``<crashes>`` attributes only (strings, like every element). A ``count`` that is not a
    number drops the element's content (an empty dict: reported, nothing readable)."""
    if not isinstance(attrs, dict):
        return {}
    count = attrs.get("count")
    if not isinstance(count, str) or not UNIX_DIGITS.fullmatch(count.strip()) or int(count) > CRASH_COUNT_MAX:
        return {}
    out = {"count": str(int(count))}
    if int(count) == 0:
        return out
    last_at = _unix(attrs.get("lastAt")) if isinstance(attrs.get("lastAt"), str) else None
    if last_at is not None:
        out["lastAt"] = str(last_at)
    for key, pattern in (
        ("lastComponent", CRASH_COMPONENT),
        ("lastVersion", VERSION_TOKEN),
        ("lastLocation", CRASH_LOCATION),
    ):
        value = attrs.get(key)
        token = _token(value, pattern) if isinstance(value, str) else None
        if token is not None:
            out[key] = token
    return out


# ----------------------------------------------------------------------------- <sensorMode> (contract §14.2)

# ``<sensorMode state="degraded" reasons="kernel_btf,lockdown" since="…"/>``: the host was installed with
# ``sensor-installer install --allow-degraded`` on a kernel without the eBPF sensor's minimum (agent
# docs/COMPATIBILIDADE_KERNEL.md §1), so the sensor is off on purpose and agentd raises no SENSOR-DOWN for it.
# Present only with the installer's mark; absent = normal mode. ``reasons``: the preflight checks that failed
# (``kernel_ebpf``, ``kernel_btf``, ``lockdown`` today; other tokens are kept, the list may grow).
SENSOR_MODES = ("degraded",)
SENSOR_MODE_REASON = re.compile(r"^[a-z0-9_]{1,32}$")
SENSOR_MODE_MAX_REASONS = 8


def parse_sensor_mode(attrs: Any) -> dict[str, str]:
    """The recognised ``<sensorMode>`` attributes; an unknown ``state`` drops the content (an empty dict reads
    as the normal mode)."""
    if not isinstance(attrs, dict):
        return {}
    state = attrs.get("state")
    if not isinstance(state, str) or _one_of(state, SENSOR_MODES) is None:
        return {}
    out = {"state": state.strip()}
    raw = attrs.get("reasons")
    if isinstance(raw, str):
        reasons = list(dict.fromkeys(r.strip() for r in raw.split(",") if SENSOR_MODE_REASON.fullmatch(r.strip())))
        if reasons:
            out["reasons"] = ",".join(reasons[:SENSOR_MODE_MAX_REASONS])
    since = _unix(attrs.get("since")) if isinstance(attrs.get("since"), str) else None
    if since is not None:
        out["since"] = str(since)
    return out


# ----------------------------------------------------------------------------- <selfHeal>/<antiTamper> (agent K5)

# ``<selfHeal enabled last result count24h max24h policySchema/>`` (agent docs/contratos/autorreparo-autoprotecao.md
# §1.4): the last decision of ``sensor-installer repair`` (root), which reinstalls the agent from the signed payload
# kept at install/promote time when the hourly verify finds a deviation. ``policySchema`` = the highest
# ``self_protection`` chunk schema the agent accepts (2 = it takes ``integrity_self_heal``,
# ``integrity_self_heal_max_per_24h`` and ``mode``; absent = 1, the chunk of contract §15.1 only).
SELF_HEAL_RESULTS = (
    "none",
    "not_needed",
    "healed",
    "failed",
    "payload_invalid",
    "no_payload",
    "interrupted",
    "vetoed_package",
    "vetoed_local",
    "vetoed_policy",
    "rate_limited",
)
# The agent's teto (sensor_wire::maintenance::MAX_SELF_HEAL_PER_24H); a count may exceed it (the window is the root's).
SELF_HEAL_MAX_PER_24H = 4
COUNT_DIGITS = re.compile(r"[0-9]{1,4}")


def parse_self_heal(attrs: Any) -> dict[str, str]:
    """The recognised ``<selfHeal>`` attributes only (strings, like every element); anything else is dropped."""
    if not isinstance(attrs, dict):
        return {}
    out: dict[str, str] = {}
    enabled = attrs.get("enabled")
    if isinstance(enabled, str) and enabled.strip() in ("true", "false"):
        out["enabled"] = enabled.strip()
    result = attrs.get("result")
    if isinstance(result, str) and _one_of(result, SELF_HEAL_RESULTS) is not None:
        out["result"] = result.strip()
    last = _unix(attrs.get("last")) if isinstance(attrs.get("last"), str) else None
    if last is not None:
        out["last"] = str(last)
    for key in ("count24h", "max24h"):
        value = attrs.get(key)
        if isinstance(value, str) and COUNT_DIGITS.fullmatch(value.strip()):
            out[key] = str(int(value.strip()))
    schema = attrs.get("policySchema")
    if isinstance(schema, str) and SCHEMA_DIGITS.fullmatch(schema.strip()):
        out["policySchema"] = str(int(schema.strip()))
    return out


# ``<antiTamper mode mechanism state denied24h audited24h/>`` (K5 §2.2): the kernel self-protection of the agent's
# files and processes (BPF-LSM, else fanotify permission events, else detection only).
ANTI_TAMPER_MODES = ("off", "audit", "enforce")
ANTI_TAMPER_MECHANISMS = ("bpf_lsm", "fanotify", "none")
ANTI_TAMPER_STATES = ("active", "unavailable", "error", "off")


def parse_anti_tamper(attrs: Any) -> dict[str, str]:
    """The recognised ``<antiTamper>`` attributes only; an unknown token is dropped (reads as unknown)."""
    if not isinstance(attrs, dict):
        return {}
    out: dict[str, str] = {}
    for key, allowed in (
        ("mode", ANTI_TAMPER_MODES),
        ("mechanism", ANTI_TAMPER_MECHANISMS),
        ("state", ANTI_TAMPER_STATES),
    ):
        value = attrs.get(key)
        if isinstance(value, str) and _one_of(value, allowed) is not None:
            out[key] = value.strip()
    for key in ("denied24h", "audited24h"):
        value = attrs.get(key)
        if isinstance(value, str) and SEQ_DIGITS.fullmatch(value.strip()):
            out[key] = str(int(value.strip()))
    return out


# ----------------------------------------------------------------------------- <behavior> (motor comportamental)

# ``<behavior mode policyMode policyRev policySeq policyRefused pack rulesLoaded … maxEventMicros/>`` (agent
# docs/contratos/comportamental.md §4): the health of the behavioural engine, sent only when the sensor has it
# configured. Effective mode (off/shadow) and the policy's (off/shadow/alert), the applied policy, the rule pack and
# counters since the sensor started (its ``bootId`` changes when it restarts).
BEHAVIOR_MODES = ("off", "shadow")
BEHAVIOR_POLICY_MODES = ("off", "shadow", "alert")
BEHAVIOR_TOKEN = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
# ``packWeights`` (agent contract §2.1, additive): the first 12 lowercase hex of the SHA-256 of the pack's
# ``weights.json`` (the measured weights of the marks); omitted when the pack has none (every mark weighs 1).
BEHAVIOR_PACK_WEIGHTS = re.compile(r"[0-9a-f]{12}")
BEHAVIOR_COUNTERS = (
    "policySeq",
    "policyRefused",
    "rulesLoaded",
    "rulesDisabled",
    "rulesDisabledUnknown",
    "eventsOffered",
    "eventsDroppedQueue",
    "eventsEvaluated",
    "eventsLate",
    "eventsWithoutIdentity",
    "observations",
    "observationsDropped",
    "detectionsSuppressed",
    "statesLive",
    "statesEvicted",
    "partialsEvicted",
    "treeEvicted",
    "bytesInUse",
    "memoryBudgetBytes",
    "engineFailures",
    "slowEvents",
    "maxEventMicros",
    # v2/L2 (agent contract §4, additive): chunk version applied, rules promoted to alert, overrides pinned to
    # another rule version, L2 alerts emitted and dropped by the per-minute caps
    "policyVersion",
    "rulesAlert",
    "rulesOverrideStale",
    "alerts",
    "alertsDropped",
    # the ``behavior-rules`` content channel (agent contract §2 and §4, additive): the channel pack's sequence, hot
    # swaps, channel packs refused, fallbacks (to the channel's N-1 or the built-in) and partial state dropped by swaps
    "packSequence",
    "packSwaps",
    "packRefused",
    "packFallbacks",
    "partialsDroppedSwap",
    # v3, the engine's response gate (agent contract §4, MOTOR_COMPORTAMENTAL.md §13.1; additive): the cap in force,
    # rules with a valid permission in the loaded version, proposed/refused actions, actions that WOULD be done
    # (dry-run), executed ones (0 in this agent version: no executor) and breaker trips.
    # ``responseProposed = responseRefused + responseDryRunActions + responseExecuted``.
    "responseMaxPerMin",
    "responseRulesPermitted",
    "responseProposed",
    "responseRefused",
    "responseDryRunActions",
    "responseExecuted",
    "responseBreakerTrips",
    # Windows ETW sources of the engine (additive): events filtered on purpose by the cost filter and lost; Linux: 0
    "sourceEventsFiltered",
    "sourceEventsDropped",
)
# Closed vocabularies of the additive attributes: where the pack came from (empty = none), and the v3 gate's latch,
# dry-run and breaker.
BEHAVIOR_ENUMS = (
    ("mode", BEHAVIOR_MODES),
    ("policyMode", BEHAVIOR_POLICY_MODES),
    ("packSource", ("builtin", "channel")),
    ("responseLatch", ("on", "off")),
    ("responseDryRun", ("true", "false")),
    ("responseBreaker", ("closed", "open")),
)
# The agent's ``RESPONSE_REFUSALS`` (``behavior_engine::response::Refusal``): ``responseRefusedBy`` = ``code=n,…``.
BEHAVIOR_RESPONSE_REFUSALS = (
    "unattributed",
    "not_alert",
    "not_permitted",
    "latch_off",
    "not_instance",
    "breaker_open",
    "rate_limited",
    "identity_unknown",
    "gone",
    "reused",
    "critical",
    "hash_unknown",
    "hash_unavailable",
    "hash_mismatch",
    "no_executor",
    "executor_failed",
)


def parse_refused_by(value: Any) -> dict[str, int]:
    """``responseRefusedBy`` (``code=n,…``) as ``{code: n}``: only codes of the agent's vocabulary with a positive
    count; a malformed pair is dropped, the rest kept."""
    out: dict[str, int] = {}
    if not isinstance(value, str):
        return out
    for pair in value.split(",")[: len(BEHAVIOR_RESPONSE_REFUSALS)]:
        code, sep, count = pair.strip().partition("=")
        if sep and code in BEHAVIOR_RESPONSE_REFUSALS and SEQ_DIGITS.fullmatch(count) and int(count) > 0:
            out[code] = int(count)
    return out


def parse_behavior(attrs: Any) -> dict[str, str]:
    """The recognised ``<behavior>`` attributes only (modes and other closed vocabularies, validated identifiers,
    non-negative integers); an unknown token or a malformed number is dropped (reads as unknown). An attribute an
    older agent does not send is simply absent."""
    if not isinstance(attrs, dict):
        return {}
    out: dict[str, str] = {}
    for key, allowed in BEHAVIOR_ENUMS:
        value = attrs.get(key)
        if isinstance(value, str) and _one_of(value, allowed) is not None:
            out[key] = value.strip()
    refused_by = parse_refused_by(attrs.get("responseRefusedBy"))
    if "responseRefusedBy" in attrs:
        out["responseRefusedBy"] = ",".join(f"{code}={n}" for code, n in sorted(refused_by.items()))
    for key, limit in (("policyRev", 128), ("pack", 96), ("packError", 64)):
        value = attrs.get(key)
        if isinstance(value, str) and len(value.strip()) <= limit and BEHAVIOR_TOKEN.fullmatch(value.strip()):
            out[key] = value.strip()
    weights = attrs.get("packWeights")
    if isinstance(weights, str) and BEHAVIOR_PACK_WEIGHTS.fullmatch(weights.strip()):
        out["packWeights"] = weights.strip()
    for key in BEHAVIOR_COUNTERS:
        value = attrs.get(key)
        if isinstance(value, str) and SEQ_DIGITS.fullmatch(value.strip()):
            out[key] = str(int(value.strip()))
    return out


# ----------------------------------------------------------------------- <containerIsolation> (Linux agent, cgroup v2)

# Agent contract ``sensor_wire::container_isolation`` (22/11/2026): the containers this host keeps isolated, one
# ``<container>`` child each (``IsolatedContainer``). Without support: ``supported="false" reason="..."`` and no
# children. The platform reconciles its ``container_isolation`` table from it (openedr/container_isolation.py).
CONTAINER_ISOLATION_MAX = 256  # the agent's MAX_ISOLATED
CONTAINER_ID_OCI = re.compile(r"[0-9a-f]{12,64}")
CONTAINER_ID_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
CONTAINER_RUNTIME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,31}")
CONTAINER_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
CONTAINER_SOURCES = ("console", "policy")
CONTAINER_PERSISTENCE = ("pinned", "legacy", "memory")
# Free text of the agent ("cgroup v1", "registro ilegível: …"): printable, no control characters.
CONTAINER_REASON = re.compile(r"[^\x00-\x1f\x7f-\x9f]{1,256}")
LOWER_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_COUNTER_MAX = 2**63 - 1


def container_id_ok(value: str) -> bool:
    """A container id as the agent reports or accepts it: an OCI id (12 to 64 lowercase hex) or an LXC/nspawn name
    that is not short hex (``container_isolation::parse_selector``)."""
    if CONTAINER_ID_OCI.fullmatch(value):
        return True
    return bool(CONTAINER_ID_NAME.fullmatch(value)) and not re.fullmatch(r"[0-9a-f]+", value)


@dataclass(frozen=True)
class ReportedContainer:
    container_id: str
    runtime: str | None = None
    cgroup: str | None = None
    source: str = "console"
    action_id: str | None = None
    rule: str | None = None
    since: int | None = None
    expires_at: int | None = None
    persistence: str | None = None
    dropped_egress: int | None = None
    dropped_ingress: int | None = None
    exclusions: tuple[str, ...] = ()
    # ``enforced="false"``: the registry says isolate, but the attachment is not in the kernel now (the sensor is
    # reapplying, or the container is restarting). Absent = true.
    enforced: bool = True
    # ``waiting="<unix s>"``: the container's cgroup vanished then; the sensor waits (up to 10 min) for the same id to
    # come back and isolates it again, else it leaves the list with ``isolation_container_gone``.
    waiting: int | None = None


@dataclass(frozen=True)
class ContainerIsolationReport:
    """``<containerIsolation>``: whether the host supports it and the containers it keeps isolated.

    ``complete`` (the platform may end an isolation because its container is missing from the list) only when the
    agent says ``supported="true"``, is not ``locked``, and gives a ``count`` equal to the children it sent, each
    one read. ``locked="true"``: the sensor's state file is unreadable (``reason``); it refuses to isolate or release
    until it is fixed, and the platform reconciles nothing from that report."""

    supported: bool | None = None
    reason: str | None = None
    count: int | None = None
    containers: tuple[ReportedContainer, ...] = ()
    complete: bool = False
    locked: bool = False

    def snapshot(self) -> dict[str, str]:
        out = {"schema": "1"}
        if self.supported is not None:
            out["supported"] = "true" if self.supported else "false"
        if self.reason:
            out["reason"] = self.reason
        if self.locked:
            out["locked"] = "true"
        out["count"] = str(self.count if self.count is not None else len(self.containers))
        return out


def _counter(value: Any) -> int | None:
    if not isinstance(value, str) or not SEQ_DIGITS.fullmatch(value.strip()):
        return None
    return min(int(value.strip()), _COUNTER_MAX)


def _container_exclusions(value: Any) -> tuple[str, ...]:
    if not isinstance(value, str) or not value.strip():
        return ()
    out: list[str] = []
    for part in value.split(",")[:64]:
        try:
            net = str(ipaddress.ip_network(part.strip(), strict=True))
        except ValueError:
            continue
        if net not in out:
            out.append(net)
    return tuple(out)


def parse_reported_container(attrs: dict[str, str]) -> ReportedContainer | None:
    """One ``<container>`` child; ``None`` when its id is not a container id (the rest is dropped field by field)."""
    cid = (attrs.get("id") or "").strip()
    if not container_id_ok(cid):
        return None
    cgroup = (attrs.get("cgroup") or "").strip()
    action_id = (attrs.get("actionId") or "").strip()
    return ReportedContainer(
        container_id=cid,
        runtime=_token(attrs.get("runtime"), CONTAINER_RUNTIME),
        cgroup=cgroup if cgroup.startswith("/") and re.fullmatch(r"[\x21-\x7e]{1,512}", cgroup) else None,
        source=_one_of(attrs.get("source"), CONTAINER_SOURCES) or "console",
        action_id=action_id if LOWER_UUID.fullmatch(action_id) else None,
        rule=_token(attrs.get("rule"), CONTAINER_RULE),
        since=_unix(attrs.get("since")),
        expires_at=_unix(attrs.get("expiresAt")),
        persistence=_one_of(attrs.get("persistence"), CONTAINER_PERSISTENCE),
        dropped_egress=_counter(attrs.get("droppedEgress")),
        dropped_ingress=_counter(attrs.get("droppedIngress")),
        exclusions=_container_exclusions(attrs.get("exclusions")),
        enforced=_bool((attrs.get("enforced") or "").strip()) is not False,
        waiting=_unix(attrs.get("waiting")),
    )


def parse_container_isolation(el: Element | None) -> ContainerIsolationReport | None:
    """The ``<containerIsolation schema="1">`` element with its ``<container>`` children (at most
    ``CONTAINER_ISOLATION_MAX``, first occurrence of an id wins). ``None`` when absent or of another schema."""
    if el is None or (el.get("schema") or "").strip() != "1":
        return None
    reason = (el.get("reason") or "").strip()
    count = _counter(el.get("count"))
    containers: list[ReportedContainer] = []
    seen: set[str] = set()
    children = [c for c in el if _local(c.tag) == "container"]
    unreadable = 0
    for child in children[:CONTAINER_ISOLATION_MAX]:
        attrs = {k[:64]: str(v)[:MAX_TEXT] for k, v in list(child.attrib.items())[:MAX_ATTRS]}
        parsed = parse_reported_container(attrs)
        if parsed is None:
            unreadable += 1
            continue
        if parsed.container_id in seen:
            continue
        seen.add(parsed.container_id)
        containers.append(parsed)
    supported = _bool((el.get("supported") or "").strip())
    locked = _bool((el.get("locked") or "").strip()) is True
    complete = (
        supported is True
        and not locked
        and count is not None
        and count == len(children)
        and len(children) <= CONTAINER_ISOLATION_MAX
        and unreadable == 0
    )
    return ContainerIsolationReport(
        supported=supported,
        reason=reason if CONTAINER_REASON.fullmatch(reason) else None,
        count=count,
        containers=tuple(containers),
        complete=complete,
        locked=locked,
    )


# ------------------------------------------------------------- <telemetryLoss> (agent contract telemetria-perdas §4–§9)

# What the sensor drops that ``<sensorHealth>`` does not carry, with the intervals of the losses (``<gap>``). Counters
# are since the sensor started (``bootId`` changed or a lower value = base zero, like ``<sensorHealth>``). The
# snapshot keeps the recognised counters and a summary of ``<table>``/``<limit>``; the gaps go to ``device_loss_gap``
# (openedr/loss_history.py). Anything malformed is dropped attribute by attribute, never an error.
TELEMETRY_LOSS_COUNTERS = (
    "readyAt",
    "ringbufDropped",
    "ringbufRecords",
    "lifecycleRingDropped",
    "perfLost",
    "perfRecords",
    "forkLost",
    "execLost",
    "exitLost",
    "kernelRateDropped",
    "kernelPressureDropped",
    "kernelLimitTableFull",
    "fileFiltered",
    "engineQueueDropped",
    "tablesRateLimited",
    "eventsNacked",
    "eventsDroppedSampling",
    "gapsClosed",
    "gapsEvicted",
    "gapsPending",
)
# §5.3: at most 32 gaps per status; §4.2/§4.3: at most 16 tables and 16 limits. A little slack, never unbounded.
TELEMETRY_LOSS_MAX_GAPS = 64
TELEMETRY_LOSS_MAX_ROWS = 32
GAP_ID = re.compile(r"[0-9a-f]{1,64}:[0-9]{1,18}")
GAP_SOURCE = re.compile(r"[a-z0-9_]{1,32}")
GAP_DETAIL = re.compile(r"[a-z0-9_.-]{1,64}")
# §5: letters, digits and ``_ . - / : @``, up to 160 characters.
GAP_SCOPE = re.compile(r"[A-Za-z0-9_./:@-]{1,160}")
LOSS_NAME = re.compile(r"[a-z0-9_]{1,48}")
MS_DIGITS = re.compile(r"[0-9]{1,15}")
MAX_UNIX_MS = MAX_UNIX * 1000


@dataclass(frozen=True)
class LossGap:
    """One ``<gap>``: an interval (milliseconds, ``start_ms <= end_ms``) in which ``source`` lost ``count`` events."""

    gap_id: str
    source: str
    start_ms: int
    end_ms: int
    count: int
    detail: str | None = None
    scope: str | None = None


@dataclass(frozen=True)
class TelemetryLossReport:
    boot_id: str | None = None
    counters: dict[str, int] = field(default_factory=dict)
    # (table, rateLimited) and (type, ratePerSec, procRatePerSec, rateDropped, pressureDropped).
    tables: tuple[tuple[str, int], ...] = ()
    limits: tuple[tuple[str, int | None, int | None, int, int], ...] = ()
    gaps: tuple[LossGap, ...] = ()

    def snapshot(self) -> dict[str, str]:
        out = {"schema": "1"}
        if self.boot_id:
            out["bootId"] = self.boot_id
        out.update({k: str(v) for k, v in self.counters.items()})
        if self.tables:
            out["tables"] = ",".join(f"{name}:{n}" for name, n in self.tables)[:MAX_TEXT]
        if self.limits:
            out["limits"] = ",".join(
                f"{kind}:{rate if rate is not None else ''}:{proc if proc is not None else ''}:{dropped}:{pressure}"
                for kind, rate, proc, dropped, pressure in self.limits
            )[:MAX_TEXT]
        return out


def _ms(value: Any) -> int | None:
    if not isinstance(value, str) or not MS_DIGITS.fullmatch(value.strip()):
        return None
    n = int(value.strip())
    return n if 0 < n <= MAX_UNIX_MS else None


def parse_loss_gap(attrs: dict[str, str]) -> LossGap | None:
    """One ``<gap>``; ``None`` without a valid id, source and interval (a gap without "when" says nothing)."""
    gap_id = (attrs.get("id") or "").strip()
    source = (attrs.get("source") or "").strip()
    start, end = _ms(attrs.get("startMs")), _ms(attrs.get("endMs"))
    if not GAP_ID.fullmatch(gap_id) or not GAP_SOURCE.fullmatch(source) or start is None or end is None:
        return None
    if start > end:
        return None
    count = _counter(attrs.get("count"))
    return LossGap(
        gap_id=gap_id,
        source=source,
        start_ms=start,
        end_ms=end,
        count=count if count is not None else 0,
        detail=_token(attrs.get("detail"), GAP_DETAIL),
        scope=_token(attrs.get("scope"), GAP_SCOPE),
    )


def parse_telemetry_loss(el: Element | None) -> TelemetryLossReport | None:
    """The ``<telemetryLoss schema="1">`` element with its ``<table>``, ``<limit>`` and ``<gap>`` children. ``None``
    when absent or of another schema. A gap id seen twice in one status keeps the first."""
    if el is None or (el.get("schema") or "").strip() != "1":
        return None
    boot = (el.get("bootId") or "").strip()
    counters: dict[str, int] = {}
    for name in TELEMETRY_LOSS_COUNTERS:
        value = _counter(el.get(name))
        if value is not None:
            counters[name] = value
    tables: list[tuple[str, int]] = []
    limits: list[tuple[str, int | None, int | None, int, int]] = []
    gaps: list[LossGap] = []
    seen: set[str] = set()
    for child in el:
        name = _local(child.tag)
        attrs = {k[:64]: str(v)[:MAX_TEXT] for k, v in list(child.attrib.items())[:MAX_ATTRS]}
        if name == "gap" and len(gaps) < TELEMETRY_LOSS_MAX_GAPS:
            gap = parse_loss_gap(attrs)
            if gap is not None and gap.gap_id not in seen:
                seen.add(gap.gap_id)
                gaps.append(gap)
        elif name == "table" and len(tables) < TELEMETRY_LOSS_MAX_ROWS:
            table = _token(attrs.get("name"), LOSS_NAME)
            limited = _counter(attrs.get("rateLimited"))
            if table and limited is not None:
                tables.append((table, limited))
        elif name == "limit" and len(limits) < TELEMETRY_LOSS_MAX_ROWS:
            kind = _token(attrs.get("type"), LOSS_NAME)
            if kind:
                limits.append(
                    (
                        kind,
                        _counter(attrs.get("ratePerSec")),
                        _counter(attrs.get("procRatePerSec")),
                        _counter(attrs.get("rateDropped")) or 0,
                        _counter(attrs.get("pressureDropped")) or 0,
                    )
                )
    return TelemetryLossReport(
        boot_id=boot if BOOT_ID.fullmatch(boot) else None,
        counters=counters,
        tables=tuple(tables),
        limits=tuple(limits),
        gaps=tuple(gaps),
    )


# ----------------------------------------------------------------------------- políticas de controle
# docs/features/politicas-de-controle.md §3: ``<deviceControl>`` (Windows e Linux), ``<firewallPolicy>`` (com
# ``<hit>``) e ``<diskEncryption>`` (com ``<volume>``). Regra única de conversão: o nome do atributo fica (camelCase),
# ``"true"``/``"false"`` viram booleano, inteiros viram número (menos os identificadores, que ficam texto), o resto
# fica texto e atributo desconhecido é mantido (limitado); os filhos viram listas.

CONTROL_ELEMENTS = ("deviceControl", "firewallPolicy", "diskEncryption")
# elemento -> (filho, chave da lista no snapshot, máximo de filhos)
CONTROL_CHILDREN = {"firewallPolicy": ("hit", "hits", 64), "diskEncryption": ("volume", "volumes", 64)}
# Identificadores que só parecem números às vezes (uma revisão "42", um id de regra "22") e listas: sempre texto.
CONTROL_TEXT_ATTRS = frozenset({"rev", "id", "rule", "mount", "recoveryKeyIds", "unsupportedRules", "conflicts"})
# Os ids dos protetores (até 64 caracteres cada, vírgula): a plataforma marca como substituída a senha que some
# daqui, então o atributo nunca é cortado: comprido demais, sai (= desconhecido, nada é substituído).
RECOVERY_KEY_IDS_MAX = 4096
CONTROL_INT = re.compile(r"-?[0-9]{1,18}")


def _control_value(name: str, value: str) -> Any:
    if value in ("true", "false"):
        return value == "true"
    if name not in CONTROL_TEXT_ATTRS and CONTROL_INT.fullmatch(value):
        return int(value)
    return value


def _control_attrs(el: Element) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, raw in list(el.attrib.items())[:MAX_ATTRS]:
        name, value = _local(key)[:64], str(raw).strip()
        if name == "recoveryKeyIds":
            if len(value) > RECOVERY_KEY_IDS_MAX:
                continue
        else:
            value = value[:MAX_TEXT]
        out[name] = _control_value(name, value)
    return out


def parse_control_element(el: Element | None) -> dict[str, Any] | None:
    """Um elemento das políticas de controle para o snapshot (None quando ausente). ``conflicts`` fica texto: o
    Windows manda uma lista de tokens e o Linux ``"0"`` (``device_health`` lê os dois)."""
    if el is None:
        return None
    name = _local(el.tag)
    out = _control_attrs(el)
    child = CONTROL_CHILDREN.get(name)
    if child is not None:
        tag, key, limit = child
        items = [_control_attrs(c) for c in el if _local(c.tag) == tag]
        if items:
            out[key] = items[:limit]
            if len(items) > limit:
                out[f"{key}Truncated"] = True
    return out


# ----------------------------------------------------------------------------- <networkBlock> (bloqueio de rede)
# Contrato do agente ``docs/contratos/bloqueio-rede.md`` §3 (Linux: ``04_device_isolation_netfilter/netblock.rs``
# ``NetblockStatus::xml``; Windows: ``13_cloud_agent/netblock.rs``, sem os contadores de pacotes e com ``filters`` e
# ``audited``): o estado da lista de bloqueio, os contadores, as recusas dos pedidos dinâmicos, as ações que o agente
# executa pela console (``consoleActions``) e os bloqueios mais novos (``<recent>``, até 16). Só o reconhecido fica:
# vocabulário fechado, identificadores validados, inteiros não negativos, IPs que conferem, textos limitados e sem
# controle; atributo desconhecido sai.
NETWORK_BLOCK_STATES = ("applied", "off", "error", "pending", "stale", "unavailable")
NETWORK_BLOCK_MODES = ("off", "audit", "enforce")
NETWORK_BLOCK_COUNTERS = (
    "addresses",
    "domains",
    "expired",
    "overridden",
    "dynamic",
    "resolved",
    "reimposed",
    "filters",
    "audited",
    "blockedPolicy",
    "blockedDynamic",
    "blockedDomain",
    "wouldBlockPolicy",
    "wouldBlockDynamic",
    "wouldBlockDomain",
    "countersSince",
    "updatedAt",
)
NETWORK_BLOCK_CONSOLE_OPS = ("block", "unblock")
NETWORK_BLOCK_ORIGINS = ("dynamic", "domain", "console")
NETWORK_BLOCK_MAX_RECENT = 16  # o agente manda os 16 mais novos
NETWORK_BLOCK_MAX_OVERRIDDEN = 32  # o agente lista até 32 ids
NETWORK_BLOCK_MAX_REFUSED = 16
NETWORK_BLOCK_ID = re.compile(r"[A-Za-z0-9._:-]{1,64}")
NETWORK_BLOCK_REV = re.compile(r"[A-Za-z0-9._:+-]{1,128}")
NETWORK_BLOCK_REASON = re.compile(r"[a-z0-9_]{1,32}")
# ``source`` de um bloqueio (``rule:<id>``, ``behavior:<id>``, ``domain:<entrada>``, ``console:<x>``,
# ``ransomguard:<x>``) e a detecção: texto imprimível, sem controle (o agente limita a 128).
NETWORK_BLOCK_TEXT = re.compile(r"[^\x00-\x1f\x7f-\x9f]{1,128}")
NETWORK_BLOCK_ERROR = re.compile(r"[^\x00-\x1f\x7f-\x9f]{1,512}")


def _nb_uint(value: str | None) -> int | None:
    if value is None:
        return None
    value = value.strip()
    if not SEQ_DIGITS.fullmatch(value):
        return None
    n = int(value)
    return n if n <= _COUNTER_MAX else None


def _nb_ip(value: str | None) -> str | None:
    """Um endereço IP (sem zona), na forma canônica do Python."""
    if not value or "%" in value or len(value) > 64:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _nb_text(value: str | None, pattern: re.Pattern[str]) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value if pattern.fullmatch(value) else None


def parse_network_block(el: Element | None) -> dict[str, Any] | None:
    """``<networkBlock>`` para o snapshot (None quando ausente). ``state`` fora do vocabulário vira ``unknown``."""
    if el is None:
        return None
    a = el.attrib
    state = (a.get("state") or "").strip()
    out: dict[str, Any] = {"state": state if state in NETWORK_BLOCK_STATES else "unknown"}
    for key in ("mode", "dynamicMode"):
        mode = (a.get(key) or "").strip()
        if mode in NETWORK_BLOCK_MODES:
            out[key] = mode
    if (rev := _nb_text(a.get("rev"), NETWORK_BLOCK_REV)) is not None:
        out["rev"] = rev
    for key in NETWORK_BLOCK_COUNTERS:
        if (n := _nb_uint(a.get(key))) is not None:
            out[key] = n
    raw_ids = (a.get("overriddenEntries") or "").split(",")[: NETWORK_BLOCK_MAX_OVERRIDDEN * 2]
    ids = [i.strip() for i in raw_ids if NETWORK_BLOCK_ID.fullmatch(i.strip())]
    if ids:
        out["overriddenEntries"] = list(dict.fromkeys(ids))[:NETWORK_BLOCK_MAX_OVERRIDDEN]
    refused: dict[str, int] = {}
    for item in (a.get("refused") or "").split(",")[: NETWORK_BLOCK_MAX_REFUSED * 2]:
        code, sep, count = item.strip().partition(":")
        n = _nb_uint(count) if sep else None
        if NETWORK_BLOCK_REASON.fullmatch(code) and n is not None and len(refused) < NETWORK_BLOCK_MAX_REFUSED:
            refused[code] = n
    if refused:
        out["refused"] = refused
    ops = [op.strip() for op in (a.get("consoleActions") or "").split(",")[:8]]
    console = [op for op in NETWORK_BLOCK_CONSOLE_OPS if op in ops]
    if console:
        out["consoleActions"] = console
    if (error := _nb_text((a.get("lastError") or "")[:512], NETWORK_BLOCK_ERROR)) is not None:
        out["lastError"] = error
    recent: list[dict[str, Any]] = []
    total = 0
    for child in el:
        if _local(child.tag) != "recent":
            continue
        total += 1
        if len(recent) >= NETWORK_BLOCK_MAX_RECENT:
            continue
        c = child.attrib
        ip = _nb_ip(c.get("ip"))
        if ip is None:
            continue
        origin = (c.get("origin") or "").strip()
        item: dict[str, Any] = {"ip": ip, "origin": origin if origin in NETWORK_BLOCK_ORIGINS else "other"}
        if (source := _nb_text(c.get("source"), NETWORK_BLOCK_TEXT)) is not None:
            item["source"] = source
        if (expires := _nb_uint(c.get("expiresAt"))) is not None:
            item["expiresAt"] = expires
        if (detection := _nb_text(c.get("detection"), NETWORK_BLOCK_TEXT)) is not None:
            item["detection"] = detection
        recent.append(item)
    if recent:
        out["recent"] = recent
    if total > NETWORK_BLOCK_MAX_RECENT:
        out["recentTruncated"] = True
    return out
