"""Peças comuns da demo local (scripts/demo): a guarda do ambiente, a frota FICTÍCIA e o cliente que fala com o
gateway como o agente fala (mesmas rotas e formatos: ``/enroll``, ``/devices/{id}/status``,
``/devices/{id}/feeds/...`` com lote zlib). Ferramenta de desenvolvimento; não entra no build.

Tudo aqui é inventado: hosts ``*-ficticio-*``, usuários ``ana-ficticia``/``bruno-ficticio``…, caminhos sob esses
homes, endereços de documentação (198.51.100.0/24, 203.0.113.0/24) e domínios ``example.net``.
"""

import hashlib
import json
import os
import sys
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent.parent / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

DEMO_DB = "openedr_demo"
TENANT_SLUG = "demo-ficticia"


def guard() -> None:
    """Recusa rodar fora do ambiente da demo: o seed e o agente simulado escrevem direto no banco (owner)."""
    url = os.environ.get("OPENEDR_DATABASE_URL", "")
    parts = urlsplit(url.replace("postgresql+psycopg", "postgresql", 1))
    problems = []
    if os.environ.get("OPENEDR_DEMO") != "1":
        problems.append("OPENEDR_DEMO=1 ausente (rode por scripts/demo/up.sh)")
    if os.environ.get("OPENEDR_ENVIRONMENT") != "development":
        problems.append("OPENEDR_ENVIRONMENT precisa ser 'development'")
    if parts.path.rsplit("/", 1)[-1] != DEMO_DB:
        problems.append(f"o banco PostgreSQL precisa se chamar {DEMO_DB}")
    if parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        problems.append("o PostgreSQL precisa ser local (127.0.0.1)")
    if os.environ.get("OPENEDR_CLICKHOUSE_DATABASE") != DEMO_DB:
        problems.append(f"o banco ClickHouse precisa se chamar {DEMO_DB}")
    if urlsplit(os.environ.get("OPENEDR_CLICKHOUSE_URL", "")).hostname not in ("127.0.0.1", "localhost", "::1"):
        problems.append("o ClickHouse precisa ser local (127.0.0.1)")
    if problems:
        raise SystemExit("demo: recusado, este não é o banco da demo: " + "; ".join(problems))


def private_write(path: Path, text: str) -> None:
    path.write_text(text)
    os.chmod(path, 0o600)


# ----------------------------------------------------------------------------- a frota fictícia


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    comm: str
    start: int
    exe: str


@dataclass(frozen=True)
class Instance:
    """Uma instância de agente de IA num host: a raiz (alvo da contenção) e a árvore dela."""

    key: str
    host: str
    boot: str
    procs: tuple[Proc, ...]
    app: dict[str, str]
    rule: str
    # "observation" (modo sombra, vai para a fila de instâncias) e/ou "alert" (regra promovida: alerta com o grafo)
    sources: tuple[str, ...] = ("observation",)
    # o agente simulado: "ok" confirma tudo; "survivor" deixa um processo vivo na primeira execução
    behaviour: str = "ok"
    # o agente recusa a simulação (a raiz não é agente de IA pelo catálogo)
    refuse: str = ""

    @property
    def root(self) -> Proc:
        return self.procs[0]

    @property
    def instance(self) -> str:
        if self.boot == "win":
            return f"win:{self.root.pid}:{self.root.start}"
        return f"{self.boot}:{self.root.pid}:{self.root.start}"

    def guid(self, p: Proc) -> str:
        return f"{self.boot}:{p.pid}:{p.start}"

    def detection_id(self, salt: str = "") -> str:
        return "bhv-" + hashlib.sha256(f"{self.key}:{salt}".encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Host:
    name: str
    user: str
    uid: int
    os: str = "linux"
    os_name: str = "Ubuntu 24.04.1 LTS"
    kernel: str = "6.8.0-49-generic"
    version: str = "4.6.0"
    containment: bool = True  # anuncia aiInstanceContainment="1"
    governance: bool = False  # governança ativa (3A): appControlPolicyVersions="1,2", aiGovernance, aiGatewayLock
    exec_trust: bool = False  # confiança no exec (4B): appControlPolicyVersions="1,2,3" (lê a v3 com exec_trust)
    responder: str = "connected"  # connected | unavailable
    offline: bool = False  # parou de falar depois da autorização (a ordem fica pendente)
    server: bool = False
    group: str = "estacoes"
    tags: dict[str, str] = field(default_factory=dict)


HOSTS: tuple[Host, ...] = (
    Host("dev-ficticio-01", "ana-ficticia", 1001, governance=True, exec_trust=True),
    Host("ml-ficticio-02", "bruno-ficticio", 1002, kernel="6.8.0-45-generic", governance=True, exec_trust=True),
    Host(
        "build-ficticio-03",
        "ci-ficticio",
        1010,
        os_name="Debian GNU/Linux 12 (bookworm)",
        kernel="6.1.0-28-amd64",
        server=True,
        group="servidores",
    ),
    Host(
        "web-ficticio-04",
        "deploy-ficticio",
        1020,
        os_name="Ubuntu 22.04.5 LTS",
        kernel="5.15.0-126-generic",
        version="4.4.0",
        containment=False,
        server=True,
        group="servidores",
    ),
    Host(
        "dados-ficticio-05",
        "dados-ficticia",
        1030,
        os_name="Rocky Linux 9.5 (Blue Onyx)",
        kernel="5.14.0-503.14.1.el9_5.x86_64",
        responder="unavailable",
        server=True,
        group="servidores",
    ),
    Host("notebook-ficticio-06", "carla-ficticia", 1040, offline=True),
    Host(
        "win-ficticio-07",
        "joao-ficticio",
        0,
        os="windows",
        os_name="Windows 11 Pro 23H2",
        kernel="10.0.22631",
        version="2.3.0",
    ),
)
HOST_BY_NAME = {h.name: h for h in HOSTS}

R0422 = ("OEDR-BHV-0422", "Agente de IA transfere dados para fora (fictício)")
R0427 = ("OEDR-BHV-0427", "Agente de IA lê credenciais do usuário (fictício)")
RULES = dict((R0422, R0427))

CLAUDE = {"name": "Claude Code", "category": "ai_agent", "appId": "claude-code"}
CODEX = {"name": "Codex CLI", "category": "ai_agent", "appId": "openai-codex"}
CURSOR = {"name": "Cursor Agent", "category": "ai_agent", "appId": "cursor-agent"}
GEMINI = {"name": "Gemini CLI", "category": "ai_agent", "appId": "gemini-cli"}
OLLAMA = {"name": "Ollama", "category": "ai_local_runtime", "appId": "ollama"}
MCP_SRV = {"name": "Servidor MCP fictício", "category": "ai_mcp_server", "appId": "mcp-ficticio"}


def _p(pid: int, ppid: int, comm: str, start: int, exe: str) -> Proc:
    return Proc(pid, ppid, comm, start, exe)


INSTANCES: tuple[Instance, ...] = (
    # dev-ficticio-01: a ordem confirmada, a instância livre do alerta com o grafo (clicar o fluxo) e uma cancelada
    Instance(
        "confirmada",
        "dev-ficticio-01",
        "3f9a1c27",
        (
            _p(48211, 2210, "claude", 812345, "/home/ana-ficticia/.local/bin/claude"),
            _p(48230, 48211, "node", 812390, "/usr/bin/node"),
            _p(48244, 48230, "curl", 812455, "/usr/bin/curl"),
        ),
        CLAUDE,
        R0422[0],
    ),
    Instance(
        "grafo",
        "dev-ficticio-01",
        "3f9a1c27",
        (
            _p(51002, 2210, "codex", 905512, "/home/ana-ficticia/.npm-global/bin/codex"),
            _p(51019, 51002, "bash", 905540, "/usr/bin/bash"),
            _p(51027, 51019, "cat", 905561, "/usr/bin/cat"),
            _p(51033, 51019, "curl", 905580, "/usr/bin/curl"),
        ),
        CODEX,
        R0427[0],
        sources=("observation", "alert"),
    ),
    Instance(
        "cancelada",
        "dev-ficticio-01",
        "3f9a1c27",
        (
            _p(39120, 2210, "gemini", 700120, "/home/ana-ficticia/.npm-global/bin/gemini"),
            _p(39131, 39120, "node", 700150, "/usr/bin/node"),
        ),
        GEMINI,
        R0422[0],
    ),
    # ml-ficticio-02: parcial com recibo, simulação recusada e uma instância "teimosa" (sobra um processo na 1ª vez)
    Instance(
        "parcial",
        "ml-ficticio-02",
        "8b04e5d2",
        (
            _p(22410, 1990, "cursor-agent", 455001, "/opt/cursor-agent/cursor-agent"),
            _p(22433, 22410, "python3", 455090, "/usr/bin/python3.12"),
            _p(22451, 22433, "rsync", 455120, "/usr/bin/rsync"),
        ),
        CURSOR,
        R0422[0],
    ),
    Instance(
        "recusada",
        "ml-ficticio-02",
        "8b04e5d2",
        (
            _p(20990, 1990, "bash", 430010, "/usr/bin/bash"),
            _p(21004, 20990, "curl", 430055, "/usr/bin/curl"),
        ),
        {"name": "bash", "category": "shell", "appId": "bash"},
        R0422[0],
        refuse="recusado: o alvo não é instância de agente de IA (bash, categoria shell)",
    ),
    Instance(
        "teimosa",
        "ml-ficticio-02",
        "8b04e5d2",
        (
            _p(30500, 1, "ollama", 600010, "/usr/local/bin/ollama"),
            _p(
                30544,
                30500,
                "ollama_llama_server",
                600100,
                "/usr/local/lib/ollama/runners/cpu_avx2/ollama_llama_server",
            ),
            _p(30561, 30500, "python3", 600180, "/usr/bin/python3.12"),
        ),
        OLLAMA,
        R0427[0],
        sources=("observation", "alert"),
        behaviour="survivor",
    ),
    # build-ficticio-03: aguardando autorização e autorizada (os relógios de 15 min: scripts/demo/refresh.sh)
    Instance(
        "aguardando",
        "build-ficticio-03",
        "c71d0e9f",
        (
            _p(7310, 7001, "claude", 120400, "/opt/ci-ficticio/bin/claude"),
            _p(7322, 7310, "node", 120450, "/usr/bin/node"),
            _p(7340, 7322, "scp", 120510, "/usr/bin/scp"),
        ),
        CLAUDE,
        R0422[0],
    ),
    Instance(
        "autorizada",
        "build-ficticio-03",
        "c71d0e9f",
        (
            _p(8120, 7001, "codex", 131000, "/opt/ci-ficticio/bin/codex"),
            _p(8134, 8120, "mcp-ficticio", 131050, "/opt/ci-ficticio/mcp/mcp-ficticio"),
        ),
        CODEX,
        R0427[0],
    ),
    # web-ficticio-04: agente antigo (sem aiInstanceContainment): a console explica por que não oferece
    Instance(
        "agente-antigo",
        "web-ficticio-04",
        "5d2e7a10",
        (
            _p(15020, 1, "mcp-ficticio", 250300, "/usr/local/bin/mcp-ficticio"),
            _p(15044, 15020, "curl", 250390, "/usr/bin/curl"),
        ),
        MCP_SRV,
        R0422[0],
    ),
    # dados-ficticio-05: responder indisponível
    Instance(
        "sem-responder",
        "dados-ficticio-05",
        "a4c3b2e1",
        (
            _p(9811, 9500, "claude", 98110, "/home/dados-ficticia/.local/bin/claude"),
            _p(9820, 9811, "psql", 98150, "/usr/bin/psql"),
        ),
        CLAUDE,
        R0427[0],
        sources=("observation", "alert"),
    ),
    # notebook-ficticio-06: autorizada e executada com o host offline: pendente
    Instance(
        "pendente",
        "notebook-ficticio-06",
        "e81f6a33",
        (
            _p(26102, 2400, "cursor-agent", 330200, "/home/carla-ficticia/.local/bin/cursor-agent"),
            _p(26118, 26102, "node", 330260, "/usr/bin/node"),
        ),
        CURSOR,
        R0422[0],
    ),
    # resposta coordenada (fase 3C, scripts/demo/response3c.py): confirmada nas três camadas (dev), parcial com o
    # host offline (notebook) e aguardando autorização (ml)
    Instance(
        "coordenada",
        "dev-ficticio-01",
        "3f9a1c27",
        (
            _p(52410, 2210, "claude", 915020, "/home/ana-ficticia/.local/bin/claude"),
            _p(52433, 52410, "node", 915070, "/usr/bin/node"),
            _p(52447, 52433, "mcp-planilhas", 915110, "/home/ana-ficticia/.local/bin/mcp-planilhas"),
        ),
        CLAUDE,
        R0422[0],
    ),
    Instance(
        "rc-offline",
        "notebook-ficticio-06",
        "e81f6a33",
        (
            _p(27805, 2400, "codex", 341200, "/home/carla-ficticia/.npm-global/bin/codex"),
            _p(27821, 27805, "curl", 341260, "/usr/bin/curl"),
        ),
        CODEX,
        R0422[0],
    ),
    Instance(
        "rc-aguardando",
        "ml-ficticio-02",
        "8b04e5d2",
        (
            _p(33120, 1990, "gemini", 612400, "/home/bruno-ficticio/.npm-global/bin/gemini"),
            _p(33141, 33120, "python3", 612455, "/usr/bin/python3.12"),
            _p(33160, 33141, "rclone", 612490, "/usr/bin/rclone"),
        ),
        GEMINI,
        R0427[0],
    ),
    # win-ficticio-07: instância no Windows (a contenção é da fase 4)
    Instance(
        "windows",
        "win-ficticio-07",
        "win",
        (
            _p(
                6420,
                5120,
                "claude.exe",
                133795872000000000,
                "C:\\Users\\joao-ficticio\\AppData\\Local\\claude\\claude.exe",
            ),
            _p(6488, 6420, "node.exe", 133795872100000000, "C:\\Program Files\\nodejs\\node.exe"),
        ),
        CLAUDE,
        R0422[0],
    ),
)
INSTANCE_BY_KEY = {i.key: i for i in INSTANCES}
INSTANCE_BY_ID = {i.instance: i for i in INSTANCES}


# ----------------------------------------------------------------------------- linhas do agente


def item(feed: str, columns: dict[str, str], ts: int | None = None) -> dict[str, Any]:
    return {"query": feed, "timestamp": ts or int(time.time()), "columns": columns}


def rfc3339_ns(ts: float) -> str:
    whole = int(ts)
    frac = round((ts - whole) * 1e9)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(whole)) + f".{frac:09d}Z"


def chain(inst: Instance, ts: int) -> dict[str, Any]:
    """A cadeia explicável (contrato comportamental §3.3) dos processos da instância que herdaram a marca."""
    steps: list[dict[str, Any]] = []
    seq = 70000 + inst.root.pid % 1000
    rule = inst.rule
    for n, p in enumerate(inst.procs[1:], start=1):
        step: dict[str, Any] = {
            "n": n,
            "step": f"passo{n}",
            "seq": seq + n * 7,
            "ts": rfc3339_ns(ts + n * 0.2),
            "process_guid": inst.guid(p),
            "parent_guid": inst.guid(next((q for q in inst.procs if q.pid == p.ppid), inst.root)),
            "pid": p.pid,
            "count": 1,
        }
        last = n == len(inst.procs) - 1
        if rule == R0427[0] and not last:
            step.update(
                kind="file_read",
                evidence={"image": p.exe, "path": f"/home/{HOST_BY_NAME[inst.host].user}/.ssh/id_ed25519"},
            )
        elif last:
            step.update(kind="net_connect", evidence={"image": p.exe, "remote_ip": "198.51.100.23", "remote_port": 443})
        else:
            step.update(kind="process_start", evidence={"image": p.exe, "cmdline": f"{p.comm} --ficticio"})
        steps.append(step)
    return {"v": 1, "truncated": False, "steps_total": len(steps), "steps": steps}


def observation(inst: Instance, seq: int, ts: int, salt: str = "") -> dict[str, Any]:
    """Uma observação em modo sombra (``av_events`` ``behavior_observation``) com ``behavior_ai_instance``."""
    rule_id = inst.rule
    last = inst.procs[-1]
    return item(
        "av_events",
        {
            "event_id": f"{inst.boot}-{seq}",
            "schema": "1",
            "kind": "behavior_observation",
            "threat_name": rule_id,
            "path": last.exe,
            "succeeded": "true",
            "result": "observed",
            "trigger": "behavioral",
            "event_ts": str(ts),
            "received_ts": str(ts),
            "sensor_boot_id": inst.boot,
            "sensor_seq": str(seq),
            "threat_source": "behavioral",
            "rule_id": rule_id,
            "rule_version": "1",
            "rule_title": RULES[rule_id],
            "severity": "high",
            "confidence": "medium",
            "mitre": "T1041" if rule_id == R0422[0] else "T1552.004",
            "mitre_primary": "T1041" if rule_id == R0422[0] else "T1552.004",
            "mitre_tactics": "TA0010" if rule_id == R0422[0] else "TA0006",
            "detection_id": inst.detection_id(salt),
            "mode": "shadow",
            "action": "observed",
            "blocked": "false",
            "behavior_scope": "mark_origin",
            "behavior_first_ts": rfc3339_ns(ts),
            "behavior_last_ts": rfc3339_ns(ts + 0.8),
            "behavior_pack": "builtin:ficticio0422",
            "behavior_chain": json.dumps(chain(inst, ts), separators=(",", ":")),
            "behavior_ai_instance": inst.instance,
            "process_guid": inst.guid(last),
            "parent_guid": inst.guid(inst.procs[-2] if len(inst.procs) > 1 else inst.root),
            "context_source": "engine",
        },
        ts,
    )


def alert_detection(inst: Instance, seq: int, ts: int) -> dict[str, Any]:
    """Uma detecção de regra promovida a alerta (``detections``, ``mode=alert``): vira alerta com a cadeia e o grafo."""
    rule_id = inst.rule
    last = inst.procs[-1]
    host = HOST_BY_NAME[inst.host]
    return item(
        "detections",
        {
            "alert_id": f"{inst.boot}-a-{seq}",
            "policy_id": rule_id,
            "name": RULES[rule_id],
            "severity": "high",
            "mitre": "T1552.004,T1041" if rule_id == R0427[0] else "T1041",
            "pid": str(last.pid),
            "ppid": str(last.ppid),
            "exe": last.exe,
            "parent_exe": next((q.exe for q in inst.procs if q.pid == last.ppid), inst.root.exe),
            "cmdline": f"{last.comm} https://coleta.example.net/upload",
            "user": host.user,
            "event_ts": str(ts),
            "threat_source": "behavioral",
            "rule_id": rule_id,
            "rule_version": "2",
            "rule_title": RULES[rule_id],
            "confidence": "high",
            "mitre_tactics": "TA0006,TA0010" if rule_id == R0427[0] else "TA0010",
            "detection_id": inst.detection_id("alerta"),
            "mode": "alert",
            "behavior_scope": "mark_origin",
            "behavior_first_ts": rfc3339_ns(ts),
            "behavior_last_ts": rfc3339_ns(ts + 0.9),
            "behavior_pack": "builtin:ficticio0427",
            "behavior_chain": json.dumps(chain(inst, ts), separators=(",", ":")),
            "behavior_ai_instance": inst.instance,
            "process_guid": inst.guid(last),
            "parent_guid": inst.guid(next((q for q in inst.procs if q.pid == last.ppid), inst.root)),
            "context_source": "engine",
        },
        ts,
    )


def kill_data(inst: Instance, order_id: str, *, dry_run: bool, survivors: int = 0) -> dict[str, Any]:
    """O ``data`` do ``KillProcess`` com ``scope: ai_instance`` (resposta-remota.md §2.1 e §2.1.1)."""
    procs = []
    for i, p in enumerate(inst.procs):
        entry: dict[str, Any] = {
            "pid": p.pid,
            "ppid": p.ppid,
            "comm": p.comm,
            "startTime": p.start,
            "exe": p.exe,
            "killed": False,
        }
        if not dry_run:
            alive = i >= len(inst.procs) - survivors
            entry.update(killed=True, via="pidfd", confirmed=not alive)
            if alive:
                entry["error"] = "ainda vivo após 1 s"
        procs.append(entry)
    data: dict[str, Any] = {
        "dryRun": dry_run,
        "tree": True,
        "executed": not dry_run,
        "processes": procs,
        "scope": "ai_instance",
        "instance": inst.instance,
        "app": inst.app,
        "orderId": order_id,
    }
    if not dry_run:
        data["confirmed"] = len(procs) - survivors
    return data


def action_result(action_id: str, status: str, data: Any, message: str = "", reason: str = "") -> dict[str, Any]:
    """Uma linha ``action_result`` (14_agent_daemon/sink.rs)."""
    now = int(time.time())
    return item(
        "action_result",
        {
            "command_id": action_id,
            "action_id": action_id,
            "status": status,
            "reason": reason if status != "success" else "",
            "message": message,
            "started_at": str(now - 1),
            "finished_at": str(now),
            "from_cache": "false",
            "data": json.dumps(data, ensure_ascii=False) if data is not None else "",
            "data_truncated": "false",
        },
        now,
    )


def status_xml(host: Host, device_id: str, tenant_id: str, rev_applied: str = "5-abc") -> str:
    """O ``cs:computerStatus`` do agente (crate 09 mcs_protocol.rs + extensões do crate 14), com o estado da
    política que anuncia o controle de aplicativos, o ABI das regras e, no agente novo, a contenção da instância.
    ``rev_applied``: a revisão do manifesto assinado que o agente aplicou (:meth:`AgentClient.apply_policy`)."""
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    kinds = "sensor_rules,telemetry_pack,isolation_exceptions,allowlists,feature_flags,data_collection,antimalware"
    if host.os == "linux":
        kinds += ",app_control"  # o agente Linux com controle de aplicativos (o Windows não tem o tipo)
    policy_extra = 'appControlPolicyVersions="1" behaviorRulesAbi="3"'
    if host.containment:
        policy_extra += ' aiInstanceContainment="1"'
    if host.governance:
        policy_extra = policy_extra.replace('appControlPolicyVersions="1"', 'appControlPolicyVersions="1,2"')
        channels = "hook_claude_code,hook_codex,mcp_stdio"
        policy_extra += f' aiGovernance="1" aiGovernanceChannels="{channels}" aiGatewayLock="1"'
        # fase 4A: a atribuição de rede das instâncias de IA (pacote net_ai_attribution)
        policy_extra += ' aiNetworkAttribution="1"'
        # conversas de IA: o agente recebe governance.conversation_capture (contrato do agente conversas-ia.md §4)
        policy_extra += ' aiConversationCapture="1" aiConversationSources="transcript,hook,gateway"'
    if host.exec_trust:
        policy_extra = policy_extra.replace('appControlPolicyVersions="1,2"', 'appControlPolicyVersions="1,2,3"')
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f'<meta timestamp="{now}" softwareVersion="{host.version}"/>'
        f"<computerName>{host.name}</computerName><isServer>{str(host.server).lower()}</isServer>"
        f"<operatingSystem>{host.os_name}</operatingSystem><kernelVersion>{host.kernel}</kernelVersion>"
        f"<processorArchitecture>x86_64</processorArchitecture><deviceId>{device_id}</deviceId>"
        f"<tenantId>{tenant_id}</tenantId><ipAddresses></ipAddresses><macAddresses></macAddresses>"
        "<products><product>sensor-agentd</product><product>sensor-ebpf</product></products>"
        '<sensorHealth state="running" programsLoaded="179" programsAttached="159" lostSamples="0" '
        'decodeErrors="0" rulesLoaded="133" uptimeSeconds="86400" alertsReceived="4" alertsPendingInJournal="0" '
        'exportDropped="0"/>'
        '<logSources sources="3" active="3" linesRead="100" eventsEmitted="10" dropped="0" parseErrors="0"/>'
        f'<policy revApplied="{rev_applied}" revAvailable="{rev_applied}" lastCheck="{int(time.time())}" '
        f'hasError="false" chunksDownloaded="2" bytesSaved="0" rollbacks="0" {policy_extra} chunkKinds="{kinds}"/>'
        f'<responder mode="responder" state="{host.responder}"/>'
        '<datafeed enabled="true" dailyLimitBytes="524288000" telemetryLimitBytes="471859200" usedBytes="69701" '
        'dailyDataLimitExceeded="false" pendingBatches="0" bufferedRows="0" droppedRows="0"/>'
        "</cs:computerStatus>"
    )


# ----------------------------------------------------------------------------- o "agente" no gateway

# A ordem dos tipos de chunk no agente (``ChunkKind::ALL`` do sensor_wire em f8f8f0e): a dos bytes de assinatura.
AGENT_KIND_ORDER = (
    "sensor_rules",
    "telemetry_pack",
    "isolation_exceptions",
    "allowlists",
    "feature_flags",
    "data_collection",
    "antimalware",
    "av_reputation",
    "av_blocklist",
    "updating",
    "tls_pins",
    "self_protection",
    "vendor_revocations",
    "windows_scan_exclusions",
    "fim",
    "av_suppress",
    "ransomguard",
    "behavior",
    "device_control",
    "firewall_rules",
    "disk_encryption",
    "network_block",
    "app_control",
)


class AgentClient:
    """Fala com o gateway como o agente: lote zlib com os cabeçalhos do contrato, status em XML."""

    def __init__(self, gateway: str, device: dict[str, Any]) -> None:
        import httpx

        self.http = httpx.Client(base_url=gateway, timeout=30)
        self.device = device
        self.batch = 0
        self.rev_applied = "5-abc"
        self.etag: str | None = None

    @property
    def auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.device['session_bearer']}"}

    def post_items(self, items: list[dict[str, Any]], feed: str = "scheduled_query") -> None:
        if not items:
            return
        # Lote único por host mesmo com dois processos (seed e agente simulado): o relógio em milissegundos.
        self.batch = max(self.batch + 1, int(time.time() * 1000))
        raw = json.dumps({"batchId": self.batch, "items": items}).encode()
        headers = {
            **self.auth,
            "Content-Type": "application/json",
            "Content-Encoding": "deflate",
            "X-Device-Id": self.device["device_id"],
            "X-Tenant-Id": self.device["tenant_id"],
            "X-Batch-Id": str(self.batch),
            "X-Uncompressed-Length": str(len(raw)),
        }
        r = self.http.post(
            f"/devices/{self.device['device_id']}/feeds/{feed}", content=zlib.compress(raw), headers=headers
        )
        if r.status_code != 202:
            raise RuntimeError(f"feed {feed} recusado ({r.status_code}): {r.text[:300]}")

    def apply_policy(self, public_key: bytes, key_id: str) -> str | None:
        """Busca o manifesto assinado no gateway como o agente, confere a assinatura Ed25519 sobre os bytes de
        assinatura (``PolicyManifest::signing_bytes``), baixa o chunk ``app_control`` e confere o SHA-256; só então
        passa a informar a revisão como aplicada. Devolve uma linha de log quando aplica uma revisão nova."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        headers = dict(self.auth)
        if self.etag:
            headers["If-None-Match"] = self.etag
        r = self.http.get(f"/devices/{self.device['device_id']}/policy", headers=headers)
        if r.status_code == 304 or r.status_code != 200:
            return None
        doc = r.json()
        if "manifest" not in doc:
            return None  # nada assinado ainda
        m, sig = doc["manifest"], doc["signature"]
        if sig.get("key_id") != key_id or m.get("device_id") != self.device["device_id"]:
            return f"{self.device['device_id']}: manifesto com chave ou dispositivo inesperado, recusado"
        chunks = sorted(m["chunks"], key=lambda c: (AGENT_KIND_ORDER.index(c["kind"]), c["name"]))
        text = f"rev={m['rev']}\nseq={m['seq']}\ndevice={m['device_id']}\nnbf={m['not_before']}\nnaf={m['not_after']}\n"
        text += "".join(f"chunk={c['kind']}|{c['name']}|{c['sha256']}|{c['size']}\n" for c in chunks)
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(sig["sig"]), b"sensor-policy-v1\0" + text.encode()
        )
        summary = ""
        for c in chunks:
            if c["kind"] != "app_control":
                continue
            body = self.http.get(f"/policy/chunks/{c['sha256']}", headers=self.auth)
            if body.status_code != 200 or hashlib.sha256(body.content).hexdigest() != c["sha256"]:
                return f"{self.device['device_id']}: chunk app_control não confere, manifesto recusado"
            ac = json.loads(body.content)
            summary = f", app_control v{ac.get('v')} rev {ac.get('rev')}"
        self.etag = r.headers.get("ETag")
        if str(m["rev"]) == self.rev_applied:
            return None
        self.rev_applied = str(m["rev"])
        return f"aplicou o manifesto {m['rev']} assinado (assinatura conferida{summary})"

    def post_status(self, host: Host) -> None:
        xml = status_xml(host, self.device["device_id"], self.device["tenant_id"], self.rev_applied)
        r = self.http.post(
            f"/devices/{self.device['device_id']}/status",
            content=xml,
            headers={**self.auth, "Content-Type": "application/xml"},
        )
        if r.status_code != 200:
            raise RuntimeError(f"status recusado ({r.status_code}): {r.text[:300]}")


def load_devices(state: Path) -> dict[str, dict[str, Any]]:
    return json.loads((state / "devices.json").read_text())


def save_devices(state: Path, devices: dict[str, dict[str, Any]]) -> None:
    private_write(state / "devices.json", json.dumps(devices, indent=2))
