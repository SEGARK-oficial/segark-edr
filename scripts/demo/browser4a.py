"""Navegador, rede e dados (fase 4A) na demo: DADOS FICTÍCIOS.

* a política do navegador salva pela API (administrador de demo) e um token de ingestão emitido por ela;
* lotes da extensão gerenciada enviados a ``POST /api/ext/browser/events`` com esse token, como a extensão faria:
  um perfil coberto com decisões (mascarada, recusada, orientada, anexo não lido e resposta só relatada), um perfil
  do Edge em auditoria, um perfil sem gestão, um com a política recusada e um que parou de bater (extensão inativa);
* o inventário de pacotes de um host com o Chrome e sem a extensão (``no_extension``) e o Firefox (não suportado);
* a atribuição de rede das instâncias de IA (``net_ai_attribution``) dos hosts que anunciam ``aiNetworkAttribution``:
  nome pelo SNI, pela consulta DNS do mesmo processo e ambíguo, e uma linha só do processo.

Nunca conteúdo: só os metadados do contrato (§7), contagens por classificador e bytes por janela.
"""

import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from demo_lib import HOSTS, AgentClient, item, private_write

REV = "bdp-demo-4a.1"
OLD_REV = "bdp-demo-4a.0"
EXT_ID = "mknglbhhkjgmpiimamcjljnhpdcjpgho"
NETWORKED = tuple(h for h in HOSTS if h.governance)

POLICY = {
    "schema": "openedr.browser-data-policy/v1",
    "rev": REV,
    "mode": "enforce",
    "corporateDomains": ["empresa-ficticia.example"],
    "apps": {
        "custom": [
            {
                "id": "chat_interno",
                "name": "Chat interno (fictício)",
                "hosts": ["chat.empresa-ficticia.example"],
                "category": "ai_chat",
            }
        ],
        "blocked": ["chat_proibido_ficticio"],
    },
    "classifiers": {
        "builtin": ["cpf", "cnpj", "secret_key", "private_key", "jwt"],
        "custom": [
            {"id": "projeto_aurora", "label": "Projeto Aurora (fictício)", "pattern": "AURORA-[0-9]{4}", "flags": "i"}
        ],
    },
    "rules": [
        {
            "id": "corp-mascara",
            "account": ["corporate"],
            "direction": "input",
            "actions": ["paste", "submit", "attach"],
            "classifiers": ["cpf", "cnpj"],
            "decision": "mask",
        },
        {
            "id": "pessoal-recusa",
            "account": ["personal"],
            "direction": "input",
            "actions": ["paste", "submit", "attach"],
            "decision": "block",
            "message": "Conta pessoal: dados da empresa não podem ser enviados.",
        },
        {
            "id": "desconhecida-orienta",
            "account": ["unknown"],
            "direction": "input",
            "classifiers": ["cpf", "cnpj", "projeto_aurora"],
            "decision": "warn",
        },
        {
            "id": "segredo",
            "classifiers": ["secret_key", "private_key", "jwt"],
            "direction": "input",
            "decision": "block",
        },
        {"id": "saida-pessoal", "account": ["personal"], "direction": "output", "decision": "block"},
    ],
    "defaults": {"detected": "report", "clean": "allow"},
    "unsupported": {"format": "block", "size": "warn", "language": "report", "stream": "report"},
    "limits": {"maxTextBytes": 262144, "maxFileBytes": 10485760},
}


def _ms(ago_s: int) -> int:
    return int((time.time() - ago_s) * 1000)


def _decision(ago_s: int, **over: Any) -> dict[str, Any]:
    e = {
        "kind": "decision",
        "id": str(uuid.uuid4()),
        "at": _ms(ago_s),
        "app": {"id": "chat_interno", "category": "ai_chat"},
        "host": "chat.empresa-ficticia.example",
        "account": {"kind": "corporate", "domain": "empresa-ficticia.example"},
        "direction": "input",
        "action": "paste",
        "decision": "mask",
        "effective": "mask",
        "ruleId": "corp-mascara",
        "reason": "rule",
        "detections": [{"classifier": "cpf", "count": 2}],
        "bytes": 512,
        "file": None,
        "unsupported": None,
    }
    e.update(over)
    return e


def _heartbeat(state: str = "covered", allow: int = 0, reason: str | None = None) -> dict[str, Any]:
    beat: dict[str, Any] = {"kind": "heartbeat", "at": _ms(0), "state": state, "catalogRev": "web-2026.12.20.1"}
    if allow:
        beat["counts"] = {"allow": allow}
    if reason:
        beat["reason"] = reason
    return beat


def _batch(
    tenant: str,
    install: str,
    ref: str | None,
    browser: dict[str, Any],
    rev: str | None,
    mode: str | None,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "schema": "openedr.browser-data-event/v1",
        "orgId": tenant,
        "deviceRef": ref,
        "installId": install,
        "extension": {"id": EXT_ID, "version": "0.4.0"},
        "browser": browser,
        "policyRev": rev,
        "mode": mode,
        "dropped": 0,
        "events": events,
    }


CHROME = {"name": "chrome", "version": "143.0.7499.4", "managed": True}
EDGE = {"name": "edge", "version": "143.0.3650.1", "managed": True}

# (perfil, host, navegador, rev, modo) dos perfis vivos que o refresh volta a fazer bater
LIVE = (
    ("9b0c6a2e-4a01-4c2d-8e0f-0123456789a1", "dev-ficticio-01", CHROME, REV, "enforce", "covered"),
    ("9b0c6a2e-4a02-4c2d-8e0f-0123456789a2", "ml-ficticio-02", EDGE, OLD_REV, "audit", "audit_only"),
    ("9b0c6a2e-4a03-4c2d-8e0f-0123456789a3", None, {**CHROME, "managed": False}, None, None, "unmanaged_profile"),
    (
        "9b0c6a2e-4a04-4c2d-8e0f-0123456789a4",
        "web-ficticio-04",
        CHROME,
        "bdp-demo-4a.2-rascunho",
        None,
        "policy_invalid",
    ),
)
INACTIVE = ("9b0c6a2e-4a05-4c2d-8e0f-0123456789a5", "notebook-ficticio-06", CHROME, REV, "enforce")


def _batches(tenant: str) -> list[dict[str, Any]]:
    corp = _batch(
        tenant,
        LIVE[0][0],
        "DEV-FICTICIO-01",
        CHROME,
        REV,
        "enforce",
        [
            _heartbeat("covered", allow=23),
            _decision(50 * 60),
            _decision(45 * 60, action="submit", detections=[{"classifier": "cnpj", "count": 1}]),
            _decision(
                40 * 60,
                account={"kind": "personal"},
                action="paste",
                decision="block",
                effective="block",
                ruleId="pessoal-recusa",
                detections=[],
            ),
            _decision(
                35 * 60,
                account={"kind": "unknown"},
                action="submit",
                decision="warn",
                effective="warn_cancelled",
                ruleId="desconhecida-orienta",
                detections=[{"classifier": "projeto_aurora", "count": 1}],
            ),
            _decision(
                30 * 60,
                account={"kind": "unknown"},
                action="paste",
                decision="warn",
                effective="warn_confirmed",
                ruleId="desconhecida-orienta",
            ),
            _decision(
                25 * 60,
                action="attach",
                decision="block",
                effective="block",
                ruleId=None,
                reason="unsupported",
                unsupported="format",
                file={"ext": "pdf", "mime": "application/pdf", "bytes": 182044},
                detections=[],
                bytes=0,
            ),
            _decision(
                20 * 60,
                action="submit",
                decision="block",
                effective="block",
                ruleId="segredo",
                detections=[{"classifier": "secret_key", "count": 1}],
            ),
            _decision(
                15 * 60,
                account={"kind": "personal"},
                direction="output",
                action="response_stream",
                decision="block",
                effective="report",
                ruleId="saida-pessoal",
                reason="stream_report_only",
                unsupported="stream",
                bytes=2048,
            ),
            _decision(
                10 * 60,
                app={"id": "chat_proibido_ficticio", "category": "ai_chat"},
                host="chat-proibido.exemplo-ficticio.example",
                account={"kind": "unknown"},
                action="navigate",
                decision="block",
                effective="block",
                ruleId=None,
                reason="app_blocked",
                detections=[],
                bytes=0,
            ),
            _decision(
                5 * 60,
                action="type",
                decision="report",
                effective="report",
                ruleId=None,
                reason="default_detected",
                detections=[{"classifier": "cpf", "count": 1}],
            ),
        ],
    )
    audit = _batch(
        tenant,
        LIVE[1][0],
        "ML-FICTICIO-02",
        EDGE,
        OLD_REV,
        "audit",
        [
            _heartbeat("audit_only", allow=9),
            _decision(
                55 * 60,
                account={"kind": "personal"},
                decision="block",
                effective="would_block",
                ruleId="pessoal-recusa",
                detections=[],
            ),
            _decision(33 * 60, effective="would_mask"),
        ],
    )
    unmanaged = _batch(tenant, LIVE[2][0], None, LIVE[2][2], None, None, [_heartbeat("unmanaged_profile")])
    invalid = _batch(
        tenant,
        LIVE[3][0],
        "WEB-FICTICIO-04",
        CHROME,
        LIVE[3][3],
        None,
        [_heartbeat("policy_invalid", reason="classifiers.custom[0].pattern: quantificador aninhado")],
    )
    inactive = _batch(
        tenant, INACTIVE[0], "NOTEBOOK-FICTICIO-06", CHROME, REV, "enforce", [_heartbeat("covered", allow=4)]
    )
    return [corp, audit, unmanaged, invalid, inactive]


def _send(gateway: str, token: str, batch: dict[str, Any]) -> None:
    import httpx

    r = httpx.post(
        f"{gateway}/api/ext/browser/events",
        json=batch,
        headers={"authorization": f"Bearer {token}", "origin": f"chrome-extension://{EXT_ID}"},
        timeout=30,
    )
    if r.status_code != 202:
        raise RuntimeError(f"ingestão do navegador: {r.status_code} {r.text[:300]}")


def _age_inactive(tenant: str) -> None:
    from openedr.db import session_scope
    from openedr.models import BrowserInstallation
    from openedr.timeutil import utc_now

    old = utc_now() - timedelta(hours=5)
    with session_scope() as db:
        row = db.query(BrowserInstallation).filter_by(tenant_id=uuid.UUID(tenant), install_id=INACTIVE[0]).one()
        row.last_heartbeat_at = old
        row.last_seen_at = old


def packages(now: int) -> dict[str, list[dict[str, Any]]]:
    """Inventário de pacotes: o Chrome no ml-ficticio-02 (que só relata pelo Edge) e o Firefox no notebook."""
    deb = lambda name, version: item("inv_deb_packages", {"name": name, "version": version, "arch": "amd64"}, now)  # noqa: E731
    return {
        "ml-ficticio-02": [
            deb("google-chrome-stable", "143.0.7499.4-1"),
            deb("microsoft-edge-stable", "143.0.3650.1-1"),
        ],
        "notebook-ficticio-06": [deb("google-chrome-stable", "143.0.7499.4-1"), deb("firefox", "133.0+build1")],
    }


def _net(host: Any, window: int, **over: Any) -> dict[str, str]:
    pid = 4200 + host.uid % 100
    row = {
        "window_start": str(window),
        "window_s": "300",
        "instance": f"1a2b3c4d:{4000 + host.uid % 100}:90012",
        "instance_app": "claude_code",
        "instance_category": "ai_agent",
        "instance_source": "process_events",
        "process_guid": f"1a2b3c4d:{pid}:90100",
        "pid": str(pid),
        "executable": "/usr/bin/node",
        "uid": str(host.uid),
        "direction": "out",
        "protocol": "tcp",
        "remote_address": "203.0.113.10",
        "remote_port": "443",
        "remote_scope": "public",
        "domain": "api.modelo-ficticio.example",
        "domain_source": "sni",
        "domain_confidence": "high",
        "domain_candidates": "",
        "destination_app": "",
        "destination_category": "",
        "connections": "4",
        "bytes_sent": "48213",
        "bytes_received": "912334",
        "attribution": "instance",
        "attribution_confidence": "high",
        "limits": "sni_client_declared,bytes_not_content",
    }
    row.update({k: str(v) for k, v in over.items()})
    return row


def network(host: Any, now: int) -> list[dict[str, Any]]:
    base = now - now % 300
    rows = []
    for k in range(6):
        w = base - k * 300
        rows.append(
            _net(host, w, bytes_sent=40000 + 7919 * k, bytes_received=800000 + 104729 * k, connections=3 + k % 3)
        )
    rows += [
        _net(
            host,
            base - 300,
            remote_address="198.51.100.20",
            remote_port=80,
            domain="mcp.ferramenta-ficticia.example",
            domain_source="dns_same_process",
            domain_confidence="medium",
            limits="dns_window_only,bytes_not_content",
            bytes_sent=6107,
            bytes_received=18240,
            connections=1,
        ),
        _net(
            host,
            base - 600,
            remote_address="192.0.2.44",
            domain="",
            domain_source="dns_ambiguous",
            domain_confidence="low",
            domain_candidates="cdn-a.exemplo-ficticio.example,cdn-b.exemplo-ficticio.example",
            limits="dns_window_only,shared_ip,bytes_not_content",
            attribution_confidence="medium",
            instance_source="proc",
            bytes_sent=1820,
            bytes_received=5120400,
            connections=1,
        ),
        _net(
            host,
            base - 900,
            instance="",
            instance_app="",
            instance_category="",
            instance_source="none",
            executable="/usr/bin/python3",
            remote_address="127.0.0.1",
            remote_port=8080,
            remote_scope="loopback",
            domain="",
            domain_source="none",
            domain_confidence="none",
            destination_app="",
            attribution="process_only",
            attribution_confidence="low",
            limits="proxy_possible,no_lineage,bytes_not_content",
            bytes_sent=920,
            bytes_received=2100,
            connections=2,
        ),
    ]
    return [item("net_ai_attribution", r, int(r["window_start"]) + 300) for r in rows]


def seed(admin: Any, state: Path, devices: dict[str, Any], agents: dict[str, AgentClient]) -> None:
    import os

    gateway = os.environ["OPENEDR_DEMO_GATEWAY"]
    admin.post(
        "/api/ai/browser/policy", {"document": POLICY, "comment": "política do navegador de demonstração (fictícia)"}
    )
    token = admin.post("/api/ai/browser/tokens")["token"]
    private_write(state / "browser_token.txt", token)
    tenant = next(iter(devices.values()))["tenant_id"]
    for batch in _batches(tenant):
        _send(gateway, token, batch)
    _age_inactive(tenant)
    now = int(time.time())
    for name, rows in packages(now).items():
        agents[name].post_items(rows)
    for host in NETWORKED:
        agents[host.name].post_items(network(host, now))
    print(
        f"demo: navegador e dados (4A): política {REV}, {len(LIVE) + 1} perfis da extensão, "
        f"inventário de navegadores e a atribuição de rede de {len(NETWORKED)} hosts"
    )


def refresh(state: Path, devices: dict[str, Any], agents: dict[str, AgentClient]) -> None:
    """Os perfis vivos batem de novo (a cobertura não envelhece para "extensão inativa") e uma janela nova de rede."""
    import os

    path = state / "browser_token.txt"
    if not path.exists():
        return
    token = path.read_text().strip()
    tenant = next(iter(devices.values()))["tenant_id"]
    for install, host, browser, rev, mode, beat in LIVE:
        ref = host.upper() if host else None
        reason = "classifiers.custom[0].pattern: quantificador aninhado" if beat == "policy_invalid" else None
        _send(
            os.environ["OPENEDR_DEMO_GATEWAY"],
            token,
            _batch(tenant, install, ref, browser, rev, mode, [_heartbeat(beat, reason=reason)]),
        )
    now = int(time.time())
    for host in NETWORKED:
        agents[host.name].post_items(network(host, now)[:1])
    print("demo: batimentos da extensão renovados e uma janela nova de rede")
