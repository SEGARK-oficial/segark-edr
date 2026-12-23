"""Seed da demo local (scripts/demo/up.sh): tenant, usuários, licença e a frota FICTÍCIA da governança de IA.

    keys     o par Ed25519 da licença de demo (a privada fica em .state, 0600; a pública vai ao ambiente)
    users    usuários de demo (admin, dois analistas com papel responder, um viewer), sem troca de senha nem MFA
             (só neste tenant descartável), e a licença de demo assinada pela chave acima
    seed     a frota: 6 hosts Linux e 1 Windows inscritos pelo gateway, status com o estado da política, inventário
             de IA e saúde das fontes (feeds do agente, espalhados em dias), detecções comportamentais com a
             instância de IA e as ordens de contenção em vários estados, pelo fluxo real da API
             e os conectores SIMULADOS de identidade e SaaS (Entra ID e Copilot Studio, fase 3B) e as ordens da
             resposta coordenada (fase 3C: confirmada nas três camadas, parcial com host offline, aguardando) e a
             cadeia de suprimentos (fase 5: pickle de risco alto, skill com Unicode invisível, ferramenta MCP com
             descrição nova que invalidou uma aprovação)
    refresh  renova as ordens que vencem sozinhas (aguardando autorização, autorizada e pendente, e a ordem
             coordenada aguardando da 3C) e põe uma chamada de ferramenta retida nova na caixa de aprovações da
             governança ativa (3A)

Recusa rodar fora da demo (``demo_lib.guard``). Tudo é fictício.
"""

import argparse
import hashlib
import json
import os
import sys
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from demo_lib import (
    HOST_BY_NAME,
    HOSTS,
    INSTANCE_BY_KEY,
    INSTANCES,
    TENANT_SLUG,
    AgentClient,
    Host,
    alert_detection,
    guard,
    item,
    load_devices,
    observation,
    private_write,
    save_devices,
)

LICENSE_KID = "demo-ficticia"
DAY = 86400
# Logins de DEMO (fictícios, só deste ambiente descartável; nunca use fora dele).
DEMO_LOGINS = (
    # (nome, papel, nome completo, descrição)
    ("admin", "admin", "Admin Fictício (demo)", "administrador"),
    ("ana-ficticia", "responder", "Ana Fictícia (analista)", "analista 1 (papel responder): pede a contenção"),
    (
        "bruno-ficticio",
        "responder",
        "Bruno Fictício (analista)",
        "analista 2 (papel responder): autoriza (quatro olhos)",
    ),
    ("vitor-ficticio", "viewer", "Vitor Fictício (leitura)", "viewer: só leitura, sem o inventário de IA"),
)


def demo_secret(name: str) -> str:
    return f"demo-{name}-2026"


def qualified(name: str) -> str:
    return f"{name}@{TENANT_SLUG}"


# ----------------------------------------------------------------------------- keys


def cmd_keys(state: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    (state / "license.key").write_bytes(pem)
    os.chmod(state / "license.key", 0o600)
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    # aspas simples: o shell mantém os escapes do JSON, as settings os decodificam
    private_write(
        state / "license.env", "OPENEDR_LICENSE_PUBLIC_KEYS='" + json.dumps({LICENSE_KID: public.decode()}) + "'\n"
    )


# ----------------------------------------------------------------------------- users


def cmd_users(state: Path) -> None:
    import jwt
    from cryptography.hazmat.primitives import serialization
    from sqlalchemy import select
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from openedr.api.security import hash_password
    from openedr.db import session_scope
    from openedr.models import PlatformLicense, Tenant, User
    from openedr.timeutil import utc_now

    guard()
    now = utc_now()
    lines = []
    with session_scope() as db:
        tenant = db.execute(select(Tenant).where(Tenant.slug == TENANT_SLUG)).scalar_one()
        tenant.mfa_min_role = None  # demo: sem MFA (produção: a partir de viewer)
        for name, role, full, what in DEMO_LOGINS:
            username = qualified(name)
            user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
            if user is None:
                user = User(tenant_id=tenant.id, username=username, role=role)
                db.add(user)
            user.full_name = full
            user.email = f"{name}@example.net"
            user.password_hash = hash_password(demo_secret(name))
            user.must_change_password = False
            user.password_changed_at = now
            user.created_at = now - timedelta(days=30)
            lines.append(f"  {what:<55} {username:<32} senha de demo: {demo_secret(name)}")
        key = serialization.load_pem_private_key((state / "license.key").read_bytes(), password=None)
        iat = int(time.time())
        token = jwt.encode(
            {
                "sub": "cus_demo_ficticio",
                "plan": "demo",
                "product": "edr",
                "seats": 100,
                "iat": iat,
                "exp": iat + 30 * DAY,
            },
            key,
            algorithm="EdDSA",
            headers={"kid": LICENSE_KID},
        )
        values = {"token": token, "kid": LICENSE_KID, "subject": "cus_demo_ficticio", "updated_at": now}
        db.execute(
            pg_insert(PlatformLicense)
            .values(id=1, **values)
            .on_conflict_do_update(index_elements=[PlatformLicense.id], set_=values)
        )
    private_write(state / "logins.txt", "\n".join(lines) + "\n")
    private_write(
        state / "logins.json",
        json.dumps({name: {"username": qualified(name), "secret": demo_secret(name)} for name, *_ in DEMO_LOGINS}),
    )
    print("demo: usuários de demo e licença de demo prontos")


# ----------------------------------------------------------------------------- API


class Api:
    def __init__(self, base: str, state: Path, who: str) -> None:
        import httpx

        logins = json.loads((state / "logins.json").read_text())
        self.http = httpx.Client(base_url=base, timeout=30)
        r = self.http.post(
            "/api/auth/login", json={"username": logins[who]["username"], "password": logins[who]["secret"]}
        )
        r.raise_for_status()
        self.http.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        self.who = who

    def get(self, path: str, **params: Any) -> Any:
        r = self.http.get(path, params=params)
        r.raise_for_status()
        return r.json()

    def post(self, path: str, body: dict[str, Any] | None = None) -> Any:
        return self.send("POST", path, body)

    def send(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        r = self.http.request(method, path, json=body or {})
        if r.status_code >= 400:
            raise RuntimeError(f"{self.who}: {method} {path} -> {r.status_code}: {r.text[:400]}")
        return r.json()


# ----------------------------------------------------------------------------- inventário de IA


def _fp(*parts: str) -> str:
    return hashlib.sha256(":".join(parts).encode()).hexdigest()[:16]


def _asset(host: Host, kind: str, client: str, name: str, path: str, risk: str, source: str, scope: str = "global"):
    if kind == "mcp_server":
        asset_id = f"mcp:{client}:{path}:{name}"
    elif kind == "instruction":
        asset_id = f"instr:{path}"
    else:
        asset_id = f"model:{path}"
    return {
        "asset_id": asset_id,
        "asset_type": kind,
        "client": client,
        "name": name,
        "path": path,
        "scope": scope,
        "uid": str(host.uid),
        "user": host.user,
        "risk": risk,
        "source": source,
    }


def _change(asset: dict[str, str], change: str, ts: int, first: int, fp: str, prev: str = "") -> dict[str, Any]:
    cols = {
        "consumer": "pack",
        "scan_id": f"s-{ts}",
        "change": change,
        **asset,
        "fingerprint": fp,
        "previous_fingerprint": prev,
        "first_seen": str(first),
        "last_seen": str(ts),
        "source_status": "complete",
        "committed": "1",
        "_op": "added",
    }
    return item("inv_ai_asset_changes", cols, ts)


def inventory(host: Host, index: int, now: int) -> list[dict[str, Any]]:
    """O inventário reconciliado no agente (``inv_ai_asset_changes``): adições, mudanças e remoções ao longo de duas
    semanas. Os ativos variam um pouco por host."""
    home = f"/home/{host.user}"
    u = host.uid
    proj = f"{home}/projetos/app-ficticio"
    legacy = f"{home}/projetos/legado-ficticio"
    a = {
        "github": _asset(
            host, "mcp_server", "claude_code", "github-ficticio", f"{home}/.claude.json", "high", f"mcp:user:{u}"
        ),
        "banco": _asset(
            host, "mcp_server", "cursor", "banco-ficticio", f"{home}/.cursor/mcp.json", "medium", f"mcp:user:{u}"
        ),
        "docs": _asset(
            host, "mcp_server", "codex", "docs-ficticio", f"{home}/.codex/config.toml", "low", f"mcp:user:{u}"
        ),
        "planilhas": _asset(
            host,
            "mcp_server",
            "claude_code",
            "planilhas-ficticio",
            f"{proj}/.mcp.json",
            "high",
            f"mcp:project:{proj}",
            scope=proj,
        ),
        "codex_proj": _asset(
            host,
            "mcp_server",
            "codex",
            "busca-ficticia",
            f"{proj}/.codex/config.toml",
            "medium",
            f"mcp:project:{proj}",
            scope=proj,
        ),
        "claude_md": _asset(
            host,
            "instruction",
            "claude_code",
            "CLAUDE.md",
            f"{home}/.claude/CLAUDE.md",
            "none",
            f"instr:user:{u}",
            scope="user",
        ),
        "agents_md": _asset(
            host,
            "instruction",
            "agents_md",
            "AGENTS.md",
            f"{legacy}/AGENTS.md",
            "medium",
            f"instr:project:{legacy}",
            scope=legacy,
        ),
        "skill": _asset(
            host,
            "instruction",
            "claude_code",
            "relatorio-ficticio/SKILL.md",
            f"{home}/.claude/skills/relatorio-ficticio/SKILL.md",
            "high",
            f"instr:user:{u}",
            scope="user",
        ),
        "codex_skill": _asset(
            host,
            "instruction",
            "agent_skills",
            "deploy-ficticio/SKILL.md",
            f"{proj}/.agents/skills/deploy-ficticio/SKILL.md",
            "medium",
            f"instr:project:{proj}",
            scope=proj,
        ),
        "ollama": _asset(
            host,
            "model",
            "ollama",
            "modelo-ficticio:8b",
            f"{home}/.ollama/models/blobs/sha256-ficticio01",
            "none",
            f"model:user:{u}",
            scope="user",
        ),
        "pickle": _asset(
            host,
            "model",
            "huggingface",
            "org-ficticia/classificador",
            f"{home}/.cache/huggingface/hub/models--org-ficticia--classificador/blobs/ficticio02",
            "medium",
            f"model:user:{u}",
            scope="user",
        ),
        "torch": _asset(
            host,
            "model",
            "pytorch_hub",
            "org-ficticia/detector",
            f"{home}/.cache/torch/hub/checkpoints/detector-ficticio.pt",
            "high",
            f"model:user:{u}",
            scope="user",
        ),
        "llamafile": _asset(
            host,
            "model",
            "download",
            "assistente-ficticio.llamafile",
            f"{home}/Downloads/assistente-ficticio.llamafile",
            "high",
            f"model:user:{u}",
            scope="user",
        ),
    }
    d = lambda days, hours=0: now - days * DAY - hours * 3600 - index * 900  # noqa: E731
    rows = []
    first = d(13)
    base = ["github", "banco", "docs", "claude_md", "agents_md", "skill", "ollama", "pickle"]
    if index % 2 == 0:
        base.append("torch")
    for key in base:
        rows.append(_change(a[key], "added", first, first, _fp(key, "v1")))
    # MCP mudou (outro argumento): impressão digital nova, a anterior junto
    rows.append(_change(a["github"], "changed", d(9, 5), first, _fp("github", "v2"), _fp("github", "v1")))
    # MCP de repositório apareceu no projeto clonado
    rows.append(_change(a["planilhas"], "added", d(6, 2), d(6, 2), _fp("planilhas", "v1")))
    rows.append(_change(a["codex_proj"], "added", d(6, 1), d(6, 1), _fp("codex_proj", "v1")))
    # o projeto legado saiu: a instrução foi removida (duas varreduras completas seguidas)
    rows.append(_change(a["agents_md"], "removed", d(4, 3), first, _fp("agents_md", "v1"), _fp("agents_md", "v1")))
    # a skill mudou de conteúdo (hash novo)
    rows.append(_change(a["skill"], "changed", d(2, 6), first, _fp("skill", "v2"), _fp("skill", "v1")))
    rows.append(_change(a["codex_skill"], "added", d(2, 4), d(2, 4), _fp("codex_skill", "v1")))
    if index % 3 != 2:
        rows.append(_change(a["llamafile"], "added", d(1, 2), d(1, 2), _fp("llamafile", "v1")))
    if index % 2 == 1:
        rows.append(_change(a["docs"], "removed", d(0, 5), first, _fp("docs", "v1"), _fp("docs", "v1")))
    return rows


def health(host: Host, now: int) -> list[dict[str, Any]]:
    """As fontes incompletas (``inv_ai_inventory_health``, diferencial: ``added`` quando piora, ``removed`` quando
    volta)."""

    def h(source: str, status: str, ts: int, op: str = "added", parent: str = "") -> dict[str, Any]:
        cols = {
            "source": source,
            "status": status,
            "assets": "0",
            "parent": parent,
            "complete": "0",
            "scan_id": f"s-{ts}",
            "_op": op,
        }
        return item("inv_ai_inventory_health", cols, ts)

    home = f"/home/{host.user}"
    if host.name == "dev-ficticio-01":
        return [  # ilegível por um tempo e recuperada (não aparece mais como incompleta)
            h(f"instr:project:{home}/projetos/legado-ficticio", "unreadable", now - 8 * DAY, parent="projects"),
            h(
                f"instr:project:{home}/projetos/legado-ficticio",
                "unreadable",
                now - 7 * DAY,
                op="removed",
                parent="projects",
            ),
        ]
    if host.name == "ml-ficticio-02":
        return [h(f"mcp:user:{host.uid}", "parse_error", now - 3 * DAY, parent="users")]
    if host.name == "build-ficticio-03":
        return [h("projects", "truncated", now - 5 * DAY)]
    if host.name == "dados-ficticio-05":
        # o responder caiu: a varredura foi a local, sem root; o home 0700 de outro usuário ficou ilegível
        return [
            h("privileged", "unreadable", now - 2 * DAY),
            h("model:user:1031", "unreadable", now - 2 * DAY, parent="users"),
        ]
    if host.name == "notebook-ficticio-06":
        return [h(f"model:user:{host.uid}", "truncated", now - 1 * DAY, parent="users")]
    return []


# ----------------------------------------------------------------------------- frota


def _enroll(gateway: str, secret: str, host: Host) -> dict[str, Any]:
    import httpx

    body = {
        "registration_token": secret,
        "hostname": host.name,
        "machine_id": hashlib.sha256(host.name.encode()).hexdigest()[:32],
        "arch": "x86_64",
        "agent_version": host.version,
        "os": host.os,
        "os_version": host.os_name,
        "is_server": host.server,
        "group": host.group,
        "tags": {"ambiente": "demo-ficticia"},
    }
    r = httpx.post(f"{gateway}/enroll", json=body, timeout=30)
    if r.status_code != 200:
        raise RuntimeError(f"enroll {host.name}: {r.status_code} {r.text[:300]}")
    return r.json()


def _token() -> str:
    from sqlalchemy import select

    from openedr.credentials import hash_credential, new_credential
    from openedr.db import session_scope
    from openedr.models import EnrollmentToken, Tenant
    from openedr.timeutil import utc_now

    secret = new_credential("oet")
    with session_scope() as db:
        tenant = db.execute(select(Tenant).where(Tenant.slug == TENANT_SLUG)).scalar_one()
        db.add(
            EnrollmentToken(
                tenant_id=tenant.id,
                name="demo (frota fictícia)",
                token_hash=hash_credential(secret),
                display_prefix=secret[:10],
                tags={},
                allow_agent_group=True,
                expires_at=utc_now() + timedelta(hours=1),
            )
        )
    return secret


def set_offline(device_id: str, hours: float = 3) -> None:
    """O host parou de falar: ``last_seen_at`` (e o último status) de horas atrás."""
    from openedr.db import session_scope
    from openedr.models import Device
    from openedr.timeutil import utc_now

    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device_id))
        d.last_seen_at = utc_now() - timedelta(hours=hours)
        d.last_status_at = utc_now() - timedelta(hours=hours)


# ----------------------------------------------------------------------------- ordens de contenção


REASONS = {
    "confirmada": "IR-FICT-0101: o agente enviou o repositório para um destino desconhecido (fictício)",
    "parcial": "IR-FICT-0102: o agente leu a chave SSH e abriu conexão para fora (fictício)",
    "recusada": "IR-FICT-0103: shell suspeito ligado à sessão do agente (fictício)",
    "aguardando": "IR-FICT-0104: agente de IA no runner de CI copiando artefatos para fora (fictício)",
    "autorizada": "IR-FICT-0105: servidor MCP do runner lendo credenciais (fictício)",
    "pendente": "IR-FICT-0106: agente no notebook enviando dados para fora (fictício)",
    "cancelada": "IR-FICT-0107: aberto por engano, cancelado antes de chegar ao host (fictício)",
}
# (pede, autoriza, executa) e até onde a ordem vai
FLOWS = {
    "confirmada": ("ana-ficticia", "bruno-ficticio", "ana-ficticia", "execute"),
    "parcial": ("bruno-ficticio", "ana-ficticia", "bruno-ficticio", "execute"),
    "recusada": ("ana-ficticia", None, None, "plan"),
    "aguardando": ("bruno-ficticio", None, None, "plan"),
    "autorizada": ("ana-ficticia", "bruno-ficticio", None, "approve"),
    "pendente": ("bruno-ficticio", "ana-ficticia", "bruno-ficticio", "execute"),
    "cancelada": ("ana-ficticia", None, None, "cancel"),
}


def _answer_pending(agent: AgentClient, device_id: str, host: Host, *, survivors: bool = False) -> None:
    from fake_agent import answer, pending

    for action in pending([device_id]):
        if survivors and action["payload"].get("dryRun") is not True:
            # a execução da ordem "parcial": um processo sobrevive (recibo de falha parcial)
            _answer_partial(agent, action)
        elif (line := answer(agent, action, host)) is not None:
            print("  " + line)


def _answer_partial(agent: AgentClient, action: dict[str, Any]) -> None:
    from demo_lib import INSTANCE_BY_ID, action_result, kill_data
    from fake_agent import deliver

    inst = INSTANCE_BY_ID[action["payload"]["instance"]]
    if not deliver(action["id"], action["device_id"]):
        return
    data = kill_data(inst, action["payload"]["orderId"], dry_run=False, survivors=1)
    n = len(inst.procs)
    agent.post_items(
        [action_result(action["id"], "failed", data, f"{n} de {n} sinalizados, {n - 1} confirmados", "partial")]
    )
    print(f"  {inst.host}: KillProcess {action['id'][:8]} -> failed (recibo parcial)")


def make_order(key: str, apis: dict[str, Api], devices: dict[str, Any], agents: dict[str, AgentClient]) -> str:
    """Uma ordem pelo fluxo real: preparar (API), plano do agente (gateway), autorizar e executar (API), recibo."""
    inst = INSTANCE_BY_KEY[key]
    host = HOST_BY_NAME[inst.host]
    device_id = devices[inst.host]["device_id"]
    agent = agents[inst.host]
    requester, approver, executor, until = FLOWS[key]
    order = apis[requester].post(
        "/api/ai/containments", {"device_id": device_id, "detection_id": inst.detection_id(), "reason": REASONS[key]}
    )
    if until == "cancel":
        apis[approver or "bruno-ficticio"].post(f"/api/ai/containments/{order['id']}/cancel")
        return order["id"]
    _answer_pending(agent, device_id, host)  # o plano (dryRun)
    for _ in range(30):  # com o agente simulado de pé, pode ter sido ele a responder
        view = apis[requester].get(f"/api/ai/containments/{order['id']}")
        if view["state"] != "planning":
            break
        time.sleep(0.5)
    if until == "plan":
        return order["id"]
    apis[approver].post(
        f"/api/ai/containments/{order['id']}/approve",
        {"device_id": device_id, "instance": inst.instance, "plan_digest": view["plan"]["digest"]},
    )
    if until == "approve":
        return order["id"]
    apis[executor].post(f"/api/ai/containments/{order['id']}/execute")
    if host.offline:
        return order["id"]  # o host não buscou a ação: pendente
    _answer_pending(agent, device_id, host, survivors=(key == "parcial"))
    return order["id"]


# ----------------------------------------------------------------------------- seed


def _logins_apis(state: Path) -> dict[str, Api]:
    base = os.environ["OPENEDR_DEMO_API"]
    return {who: Api(base, state, who) for who in ("ana-ficticia", "bruno-ficticio")}


def cmd_seed(state: Path) -> None:
    from openedr import behavior

    guard()
    gateway = os.environ["OPENEDR_DEMO_GATEWAY"]
    now = int(time.time())
    secret = _token()
    devices: dict[str, Any] = {}
    agents: dict[str, AgentClient] = {}
    for host in HOSTS:
        devices[host.name] = _enroll(gateway, secret, host)
        agents[host.name] = AgentClient(gateway, devices[host.name])
        agents[host.name].post_status(host)
    save_devices(state, devices)
    print(f"demo: {len(devices)} hosts inscritos pelo gateway (status com o estado da política)")

    # inventário de IA e saúde das fontes (só Linux: o inventário contínuo é do agente Linux)
    linux = [h for h in HOSTS if h.os == "linux"]
    for index, host in enumerate(linux):
        agents[host.name].post_items(inventory(host, index, now) + health(host, now))
    print(f"demo: inventário de IA de {len(linux)} hosts Linux (duas semanas de mudanças e a saúde das fontes)")

    # governança ativa (fase 3A): política v2, registro das chamadas, cobertura e uma chamada retida
    import governance3a

    governance3a.seed(Api(os.environ["OPENEDR_DEMO_API"], state, "admin"), devices, agents)
    # navegador e dados (fase 4A): política do navegador, token, lotes da extensão e atribuição de rede
    import browser4a

    browser4a.seed(Api(os.environ["OPENEDR_DEMO_API"], state, "admin"), state, devices, agents)
    # investigação de conversas com IA: sessões do agente e do navegador, concessão, acesso auditado e titular
    import conversas

    conversas.seed(
        Api(os.environ["OPENEDR_DEMO_API"], state, "admin"),
        Api(os.environ["OPENEDR_DEMO_API"], state, "ana-ficticia"),
        state,
        devices,
        agents,
    )

    # detecções comportamentais com a instância de IA
    seq = 1000
    for n, inst in enumerate(INSTANCES):
        rows = []
        if "observation" in inst.sources:
            for k, ago in enumerate((3 * DAY + n * 600, 26 * 3600 + n * 300, 40 * 60 + n * 60)):
                if k < 2 and inst.key in ("aguardando", "autorizada"):
                    continue  # recentes: uma detecção só
                seq += 1
                rows.append(observation(inst, seq, now - ago, salt="" if k == 2 else f"antes{k}"))
        if "alert" in inst.sources:
            seq += 1
            rows.append(alert_detection(inst, seq, now - 20 * 60 - n * 60))
        for r in rows:
            text = r["columns"].get("behavior_chain", "")
            assert behavior.chain_error(text) is None, (inst.key, behavior.chain_error(text))
        agents[inst.host].post_items(rows)
    print(f"demo: detecções OEDR-BHV-0422/0427 de {len(INSTANCES)} instâncias de agente de IA (observações e alertas)")

    # ordens de contenção pelo fluxo real da API (o agente simulado responde o plano e o recibo)
    apis = _logins_apis(state)
    orders = {}
    for key in ("confirmada", "parcial", "recusada", "cancelada", "pendente", "autorizada", "aguardando"):
        orders[key] = make_order(key, apis, devices, agents)
    private_write(state / "orders.json", json.dumps(orders, indent=2))
    for host in HOSTS:
        if host.offline:
            set_offline(devices[host.name]["device_id"])
    for key, oid in orders.items():
        state_now = apis["ana-ficticia"].get(f"/api/ai/containments/{oid}")["state"]
        print(f"  ordem {key:<11} {oid}  estado: {state_now}")
    identities(state, devices, now)
    # resposta coordenada (fase 3C): confirmada nas três camadas, parcial com o host offline e aguardando autorização
    import response3c

    response3c.seed(state, devices, agents)
    # cadeia de suprimentos (fase 5) antes da confiança no exec (fase 4B): o supply5 publica a revisão demo-5.1 a partir
    # da política da 3A, e a 4B monta a v3 sobre a vigente; na ordem inversa, a demo-5.1 apagava o exec_trust da v3 e
    # deixava a proposta de perfil estrito presa a uma revisão base que já não é a vigente
    import supply5

    supply5.seed({**apis, "admin": Api(os.environ["OPENEDR_DEMO_API"], state, "admin")}, devices, agents, _asset)
    # confiança no exec (fase 4B): política v3 em aprendizado, conjunto aprendido, exceções e contenção × prevenção
    import exec_trust4b

    exec_trust4b.seed(state, devices, agents)
    print("demo: frota fictícia pronta")


# ----------------------------------------------------------------------------- identidade e SaaS (fase 3B)


def identities(state: Path, devices: dict[str, Any], now: int) -> None:
    """Conectores SIMULADOS de Entra ID e Copilot Studio (``openedr/ai_identity/simulated.py``: diretório, ambiente e
    identidades fictícios; nenhuma chamada sai da máquina), sincronizados pela API como o administrador faria:

    * Entra ID: uma identidade órfã (o dono foi desligado), uma dormente (sem entrada há 120 dias) e uma com permissão
      excessiva (aprovada para ler, alcança ``Mail.Send``); o relatório de entrada responde 429 uma vez;
    * Copilot Studio no cenário ``transcripts_forbidden``: o conector fica degradado (sem acesso às transcrições) e
      nenhum agente vira dormente por isso;
    * um vínculo verificável: o agente de atendimento roda como a identidade "Copiloto de Atendimento" (confirmado
      pelo analista) e aparece num servidor MCP do inventário de um host.
    """
    from openedr.ai_identity import simulated

    base = os.environ["OPENEDR_DEMO_API"]
    admin = Api(base, state, "admin")
    ana = Api(base, state, "ana-ficticia")
    made = {}
    for kind, scenario, name in (
        ("entra_id", "default", "Entra ID (simulado)"),
        ("copilot_studio", "transcripts_forbidden", "Copilot Studio (simulado)"),
    ):
        conn = admin.post(
            "/api/ai/connectors",
            {"kind": kind, "name": name, "mode": "simulated", "config": simulated.config(kind, scenario)},
        )
        out = admin.post(f"/api/ai/connectors/{conn['id']}/sync")
        made[kind] = conn["id"]
        print(f"demo: conector {name}: {out['result']['status']}, saúde {out['connector']['health']['status']}")
    rows = {i["external_id"]: i for i in admin.get("/api/ai/identities")["items"]}
    excessive = rows[simulated.SP_EXCESSIVE]
    admin.send(
        "PUT",
        f"/api/ai/identities/principal/{excessive['id']}/approval",
        {
            "status": "approved",
            "allowed": ["User.Read.All", "Mail.Read", "User.Read", "Calendars.Read"],
            "note": "Aprovado para ler a caixa de atendimento (revisão fictícia RV-2026-014); envio não aprovado.",
        },
    )
    support = rows[simulated.BOT_SUPPORT]
    ana.post(
        f"/api/ai/identities/agent/{support['id']}/run-as",
        {
            "principal_id": excessive["id"],
            "evidence": "appId conferido na página de autenticação do agente no Copilot Studio (fictício)",
        },
    )
    host = next(h for h in HOSTS if h.os == "linux")
    asset = next(
        r["columns"]["asset_id"]
        for r in inventory(host, 0, now)
        if r["columns"]["name"] == "planilhas-ficticio" and r["columns"]["change"] == "added"
    )
    ana.post(
        f"/api/ai/identities/agent/{support['id']}/links",
        {
            "device_id": devices[host.name]["device_id"],
            "asset_id": asset,
            "evidence": "A URL do servidor MCP aponta para o endpoint do agente de atendimento (conferida)",
        },
    )
    listing = admin.get("/api/ai/identities")
    print(f"demo: {listing['total']} identidades e agentes de IA; por estado: {listing['counts']['by_state']}")


# ----------------------------------------------------------------------------- refresh


def cmd_refresh(state: Path) -> None:
    """Volta a ter uma ordem aguardando autorização, uma autorizada e uma pendente, com 15 min pela frente: renova as
    datas da ordem quando ela só envelheceu; faz uma ordem nova pelo fluxo quando alguém já a levou adiante."""
    from openedr import ai_containment
    from openedr.db import session_scope
    from openedr.models import AiContainmentOrder
    from openedr.timeutil import utc_now

    guard()
    gateway = os.environ["OPENEDR_DEMO_GATEWAY"]
    devices = load_devices(state)
    agents = {name: AgentClient(gateway, d) for name, d in devices.items()}
    orders = json.loads((state / "orders.json").read_text())
    apis = _logins_apis(state)
    # o estado em que a ordem está (válida ou só envelhecida) e é renovada no lugar
    renewable = {
        "aguardando": {"awaiting_approval", "plan_expired"},
        "autorizada": {"approved", "approval_expired"},
        "pendente": {"executing", "expired"},
    }
    for key, states in renewable.items():
        inst = INSTANCE_BY_KEY[key]
        now = utc_now()
        with session_scope() as db:
            order = db.get(AiContainmentOrder, uuid.UUID(orders[key]))
            plan, execution = ai_containment.load_actions(db, order)
            current = ai_containment.order_state(order, plan, execution)
            if current in states:
                if plan is not None:
                    plan.completed_at = now - timedelta(minutes=1)
                if order.approved_at is not None:
                    order.approved_at = now
                    order.approval_expires_at = now + ai_containment.APPROVAL_VALIDITY
                if execution is not None and execution.delivered_at is None:
                    # o host offline nunca buscou a ação: volta à fila com a validade de um envelope novo
                    execution.state = "queued"
                    execution.completed_at = None
                    execution.expires_at = now + timedelta(minutes=15)
                print(f"demo: ordem {key} renovada por mais 15 min (estava {current})")
                continue
        orders[key] = make_order(key, apis, devices, agents)
        print(f"demo: ordem {key} nova ({orders[key]}): a anterior foi levada adiante ({current})")
        if HOST_BY_NAME[inst.host].offline:
            set_offline(devices[inst.host]["device_id"])
    private_write(state / "orders.json", json.dumps(orders, indent=2))
    import governance3a

    governance3a.refresh(devices, agents)
    import browser4a

    browser4a.refresh(state, devices, agents)
    import response3c

    response3c.refresh(state)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("keys", "users", "seed", "refresh"))
    parser.add_argument("--state", required=True, type=Path)
    args = parser.parse_args()
    {"keys": cmd_keys, "users": cmd_users, "seed": cmd_seed, "refresh": cmd_refresh}[args.command](args.state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
