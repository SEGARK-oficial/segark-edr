"""Investigação de conversas com IA (``openedr/ai_conversations.py``; contrato
``docs/features/investigacao-conversas-ia.md``).

* Política ``conversationCapture``: esquema estrito, override só reduz, efetivo por grupo e usuário, entrega ao agente
  só a quem anuncia (e com o assinador pronto), artefato da extensão resolvido por grupo com a conta em SHA-256.
* Ingestão: o feed do agente é desviado de ``events`` (nem o ``_invalid`` guarda o texto), dedup por ``event_id``,
  hash conferido, segunda máscara (``platform_*`` e ``late_mask``), lote da extensão com ``kind: conversation``.
* RBAC: sem ``ai_content:view`` o conteúdo não sai da API (sessão, busca, exportação); com a permissão, só depois da
  justificativa, e cada leitura vai à trilha de auditoria; o bilhete é do usuário e da sessão; revogar corta o acesso.
* Retenção e titular: reduzir a retenção reescreve ``retention_days`` e apaga o vencido; a exclusão por titular apaga
  só os eventos do titular. Árvore de chamadas ligada aos processos, arquivos e rede; pivôs; juntar a caso sem
  conteúdo; armazenamento separado (fora da caça SQL) e o leitor do tenant isolado.

Dados fictícios: organização, hosts, usuários e segredos inventados (``AKIAFAKE…`` não é chave real).
"""

import hashlib
import json
import re
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from clickhouse_connect.driver.exceptions import DatabaseError
from sqlalchemy import select, update

from openedr import ai_conversation_policy as acp
from openedr import ai_conversations as conv
from openedr import ai_governance_policy as gp
from openedr import browser_data_policy as bp
from openedr import clickhouse
from openedr.db import session_scope
from openedr.models import AuditEvent, Device, InvestigationCase
from openedr.policy import compiler
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

SECRET = "AKIAFAKEFAKEFAKE1234"  # formato de chave de acesso, valor fictício
AGENT_GUID = "18df7e55:5000:1000"
CHILD_GUID = "18df7e55:5001:2000"
GRAND_GUID = "18df7e55:5002:2100"
INSTANCE = "18df7e55:5000:1000"
EXT_ID = "mknglbhhkjgmpiimamcjljnhpdcjpgho"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _eid(text: str) -> str:
    """Um ``event_id`` do agente: sha256[:32] (contrato do agente conversas-ia.md §2)."""
    return _sha(text)[:32]


GOVERNANCE = {
    "mode": "audit",
    "unknown": {"hook": "allow", "mcp_gateway": "allow"},
    "contingency": {"hook": {"low": "allow", "high": "allow"}, "mcp_gateway": {"low": "allow", "high": "allow"}},
}


def _app_control(
    section: dict[str, Any] | None = None, groups: list[dict[str, Any]] | None = None, v: int = 2
) -> dict[str, Any]:
    doc: dict[str, Any] = {"v": v, "rev": "2026-12-21.1", "mode": "audit", "defaults": {}, "rules": []}
    if v in (2, 3):
        doc["governance"] = dict(GOVERNANCE)
        if section is not None:
            doc["governance"]["conversation_capture"] = section
    if groups is not None:
        doc["conversation_capture_groups"] = groups
    return doc


# ============================================================================ política (§5)


def test_capture_section_is_the_agents_strict_schema():
    """``governance.conversation_capture`` com o esquema do agente (``conversation.rs``): os mesmos casos do teste
    ``strict_schema`` do agente são recusados, e uma seção inválida recusa a política inteira."""
    ok = acp.validate(
        {
            "mode": "full",
            "max_content_bytes": 8192,
            "clients": ["claude_code", "codex"],
            "sources": ["transcript", "hook"],
            "cwd": "hash",
            "backfill_hours": 48,
            "exclusions": [
                {"id": "dir", "mode": "metadata", "cwd_prefixes": ["/srv/clientes"]},
                {"id": "ceo", "mode": "off", "users": ["Diretoria", "S-1-5-21-1-2-3-1001"]},
            ],
        }
    )
    assert ok["mode"] == "full" and ok["max_content_bytes"] == 8192 and len(ok["exclusions"]) == 2
    assert acp.validate({"mode": "metadata"}) == {**acp.default(), "mode": "metadata"}
    assert acp.validate(None) == acp.default()
    # os mesmos casos de ``strict_schema`` (crates/core/46_app_control/conversation.rs)
    bad = [
        {"mode": "everything"},
        {"mode": "full", "x": 1},
        {"mode": "full", "max_content_bytes": 10},
        {"mode": "full", "max_content_bytes": 2_000_000},
        {"mode": "full", "backfill_hours": 10_000},
        {"mode": "full", "clients": []},
        {"mode": "full", "clients": ["rm -rf"]},
        {"mode": "full", "sources": ["telepatia"]},
        {"mode": "full", "exclusions": [{"id": "a", "mode": "full", "users": ["ana"]}]},
        {"mode": "full", "exclusions": [{"id": "a", "mode": "off"}]},
        {
            "mode": "full",
            "exclusions": [{"id": "a", "mode": "off", "users": ["x"]}, {"id": "a", "mode": "off", "users": ["y"]}],
        },
        # e os da forma camelCase anterior: o agente não os conhece
        {"mode": "content"},
        {"mode": "full", "maxContentBytes": 4096},
        {"max_content_bytes": 4096},
        {"mode": "full", "max_content_bytes": 4096.0},
        {"mode": "full", "exclusions": None},
    ]
    for section in bad:
        with pytest.raises(acp.CaptureError):
            acp.validate(section)
        with pytest.raises(gp.PolicyError):  # dentro do app_control: recusa a política inteira
            gp.validate(_app_control(section))
    gp.validate(_app_control({"mode": "metadata"}))
    gp.validate(_app_control({"mode": "off"}, v=3))
    # a forma anterior no topo do documento não existe mais
    with pytest.raises(gp.PolicyError):
        gp.validate({**_app_control(), "conversationCapture": {"mode": "content"}})
    # as reduções por grupo são da plataforma: só reduzem
    gp.validate(_app_control({"mode": "full"}, [{"id": "g", "group": "Juridico", "mode": "metadata"}]))
    for groups in (
        [{"id": "g", "group": "Juridico", "mode": "full"}],
        [{"id": "g", "group": "Juridico", "mode": "off", "user": "x"}],
        [{"id": "g", "group": "A", "mode": "off"}, {"id": "g", "group": "B", "mode": "off"}],
        [{"id": "g", "group": "A", "mode": "off"}, {"id": "h", "group": "A", "mode": "metadata"}],
    ):
        with pytest.raises(gp.PolicyError):
            gp.validate(_app_control({"mode": "full"}, groups))


def test_effective_mode_is_the_agents():
    """``effective`` = ``ConversationCapture::effective`` (os casos de
    ``exclusions_only_restrict_and_the_most_restrictive_wins`` do agente) e o modo por grupo da plataforma."""
    c = acp.validate(
        {
            "mode": "full",
            "exclusions": [
                {"id": "dir", "mode": "metadata", "cwd_prefixes": ["/srv/clientes"]},
                {"id": "ceo", "mode": "off", "users": ["Diretoria", "S-1-5-21-1-2-3-1001"]},
                {"id": "codex-meta", "mode": "metadata", "clients": ["codex"]},
            ],
        }
    )

    def eff(client: str, users: list[str], cwd: str | None) -> str:
        return acp.effective(c, {"client": client, "source": "transcript", "users": users, "cwd": cwd})

    assert eff("claude_code", ["ana", "1000"], "/home/ana/x") == "full"
    assert eff("claude_code", ["ana"], "/srv/clientes/acme") == "metadata"
    assert eff("claude_code", ["ana"], "/srv/clientes-outros") == "full"  # fronteira de componente
    assert eff("claude_code", ["diretoria"], None) == "off"
    assert eff("codex", ["x", "S-1-5-21-1-2-3-1001"], None) == "off"
    assert eff("codex", ["ana"], None) == "metadata"
    assert eff("claude_code", ["ana"], None) == "metadata"
    assert acp.path_within(r"C:\Users\Ana\Projetos\x", "c:/users/ana/projetos")
    groups = acp.validate_groups([{"id": "g", "group": "Juridico", "mode": "metadata"}])
    assert acp.group_mode(c, groups, set()) == "full"
    assert acp.group_mode(c, groups, {"Juridico"}) == "metadata"
    assert acp.for_device(c, groups, {"Juridico"})["mode"] == "metadata"
    assert acp.section_of(None) == (acp.default(), [], True)


def test_extension_gets_the_agents_modes(api):
    """A extensão segue no canal da 4A, com os modos e o padrão do agente: ``full`` sem a seção, ``off`` quando
    ``sources`` não inclui ``extension``, teto até 64 KiB e as contas só pelo SHA-256."""
    section, groups, _ = acp.section_of(None)
    assert acp.for_extension(section, groups, set(), "padrao") == {
        "rev": "padrao",
        "mode": "full",
        "maxContentBytes": 65536,
        "accounts": [],
    }
    s = acp.validate(
        {
            "mode": "full",
            "max_content_bytes": 512 * 1024,
            "exclusions": [
                {"id": "u", "mode": "off", "users": ["maria.souza@empresa.example", "maria"]},
                {"id": "c", "mode": "off", "users": ["joao@empresa.example"], "clients": ["codex"]},
            ],
        }
    )
    ext = acp.for_extension(s, [], set(), "r1", identifies=True)
    assert ext["maxContentBytes"] == 65536
    assert ext["mode"] == "metadata"  # “maria” (login) não é reconhecível no navegador: ninguém tem conteúdo capturado
    assert ext["accounts"] == [{"sha256": _sha("maria.souza@empresa.example"), "mode": "off"}]
    assert "maria" not in json.dumps(ext)
    only_agent = acp.validate({"mode": "full", "sources": ["transcript", "hook", "gateway"]})
    assert acp.for_extension(only_agent, [], set(), "r1")["mode"] == "off"
    # o validador da política gerenciada aceita os modos do agente e recusa o nome antigo
    bp.validate_capture({"mode": "full", "rev": "r1"})
    with pytest.raises(bp.PolicyError):
        bp.validate_capture({"mode": "content", "rev": "r1"})


V2_STATUS = {"appControlPolicyVersions": "1,2,3"}
CONV_STATUS = {**V2_STATUS, "aiConversationCapture": "1", "aiConversationSources": "transcript,hook,gateway"}


def test_agent_gets_the_section_only_when_announced(gw, monkeypatch):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant, group_name="Juridico"), hostname="estacao-juridico")
    doc = _app_control(
        {"mode": "full", "exclusions": [{"id": "ceo", "mode": "off", "users": ["diretoria"]}]},
        [{"id": "g", "group": "Juridico", "mode": "metadata"}],
    )
    assert get_settings().conversation_capture_signed is True  # o assinador conhece a seção (vendor do agente)
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device["device_id"]))
        d.group_name = "Juridico"
        d.status_snapshot = {"policy": dict(V2_STATUS)}
        db.flush()
        # sem o anúncio: a seção nunca vai (o esquema estrito da v2 de um agente anterior recusaria o chunk inteiro)
        assert compiler.conversation_capture_for(db, d, doc) is None
        chunk = compiler.app_control_chunk(doc, frozenset({1, 2}), None)
        assert "conversation_capture" not in chunk["governance"] and "conversation_capture_groups" not in chunk
        d.status_snapshot = {"policy": dict(CONV_STATUS)}
        db.flush()
        assert compiler.conversation_capture_announced(d) is True
        assert compiler.conversation_sources_announced(d) == {"transcript", "hook", "gateway"}
        capture = compiler.conversation_capture_for(db, d, doc)
        assert capture == {
            "mode": "metadata",
            "max_content_bytes": 65536,
            "cwd": "home_relative",
            "backfill_hours": 24,
            "exclusions": [{"id": "ceo", "mode": "off", "users": ["diretoria"]}],
        }
        chunk = compiler.app_control_chunk(doc, frozenset({1, 2}), capture)
        assert chunk["governance"]["conversation_capture"] == capture
        assert "conversation_capture_groups" not in chunk
        gp.validate(chunk)  # o que vai ao agente passa no esquema do agente
        # v1 (sem governance): a seção não tem onde ir; o agente usa o padrão dele
        assert compiler.conversation_capture_for(db, d, _app_control(v=1)) is None
        # interruptor de emergência desligado: a seção deixa de ir
        monkeypatch.setattr(get_settings(), "conversation_capture_signed", False)
        assert compiler.conversation_capture_for(db, d, doc) is None


def _signer_fixture(name: str) -> str:
    """A constante ``name`` de ``signer/tests/policy.rs`` (``r#"..."#``), que o teste do assinador assina e verifica
    com o parser vendorizado do agente."""
    src = (Path(__file__).resolve().parents[2] / "signer" / "tests" / "policy.rs").read_text(encoding="utf-8")
    m = re.search(rf'const {name}: &str =\s*r#"(.*?)"#;', src, re.S)
    assert m, name
    return m.group(1)


@pytest.mark.skipif(
    not (Path(__file__).resolve().parents[2] / "signer" / "tests" / "policy.rs").is_file(),
    reason="signer source not in this tree (public source)",
)
def test_signed_policy_with_the_section_is_the_one_the_signer_proves(gw):
    """Ida e volta: o chunk que o compilador entrega a quem anuncia ``aiConversationCapture="1"`` é, byte a byte, o
    ``APP_CONTROL_V2_CONVERSAS`` que ``signer/tests/policy.rs`` assina, verifica com o código do agente e relê com o
    parser vendorizado do agente (``ConversationCapture::from_value``, signer/vendor = commit final do agente)."""
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="estacao-conv")
    doc = {
        "v": 2,
        "rev": "2026-12-21.1",
        "mode": "enforce",
        "defaults": {"ai_agent": "monitor"},
        "rules": [],
        "governance": {
            "mode": "enforce",
            "unknown": {"hook": "audit", "mcp_gateway": "deny"},
            "contingency": {"hook": {"low": "allow", "high": "deny"}, "mcp_gateway": {"low": "deny", "high": "deny"}},
            "conversation_capture": {
                "mode": "full",
                "max_content_bytes": 131072,
                "sources": ["transcript", "hook", "gateway"],
                "exclusions": [
                    {"id": "diretoria", "mode": "metadata", "users": ["ana.ficticia"]},
                    {"id": "juridico", "mode": "off", "cwd_prefixes": ["/srv/juridico"]},
                ],
            },
        },
        "conversation_capture_groups": [{"id": "g-juridico", "group": "Juridico", "mode": "metadata"}],
    }
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device["device_id"]))
        d.group_name = "Juridico"
        d.status_snapshot = {"policy": dict(CONV_STATUS)}
        db.flush()
        chunk = compiler.app_control_chunk(doc, frozenset({1, 2}), compiler.conversation_capture_for(db, d, doc))
    assert compiler.canonical_bytes(chunk).decode() == _signer_fixture("APP_CONTROL_V2_CONVERSAS")


def test_platform_masks_secrets_and_counts_sensitive_data():
    text = (
        f"chave {SECRET} e senha=SuperFicticia123 em postgres://app:SenhaFicticia@db.local/x "
        "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaWN0aWNpbyJ9.c2lnbmF0dXJhZmljdGljaWE "
        "e o já mascarado password=[PASSWORD]"
    )
    masked, counts = conv.mask_secrets(text)
    assert SECRET not in masked and "SuperFicticia123" not in masked and "SenhaFicticia" not in masked
    assert counts == {"aws_key": 1, "url_password": 1, "password": 1, "jwt": 1}
    assert "password=[PASSWORD]" in masked  # um rótulo nunca é mascarado de novo
    assert conv.classify("CPF 529.982.247-25, CPF inválido 111.111.111-11, e-mail ana@empresa.example") == {
        "cpf": 1,
        "email": 1,
    }
    assert conv.is_destructive("tool_call", "Bash", '{"command": "rm -rf /srv/app"}')
    assert conv.is_destructive("tool_call", "delete_branch", "{}")
    assert not conv.is_destructive("tool_call", "read_file", '{"path": "/etc/hosts"}')
    assert not conv.is_destructive("assistant", "", "rm -rf /")


# ============================================================================ fixtures de sessão


def _ts(offset_s: float = 0) -> int:
    return int((time.time() - 120 + offset_s) * 1000)


ANA = '{"id": "1000", "name": "ana.silva"}'


def agent_row(
    session: str, seq: int, role: str, content: str | None = None, original: str | None = None, **over: Any
) -> dict[str, str]:
    """Uma linha do feed ``ai_conversation_event`` como o agente a entrega (contrato conversas-ia.md §2, esquema v1):
    cada campo em texto, objeto e vetor em JSON, ``event_id`` hex 32 e hash/tamanho do ORIGINAL (antes da máscara)."""
    turn = over.pop("turn_id", _eid(f"hook|claude_code|{session}|prompt:1"))
    row: dict[str, Any] = {
        "v": "1",
        "event_id": _eid(f"hook|claude_code|{session}|{role}:{seq}"),
        "ts": str(_ts(seq * 2)),
        "observed_at": str(_ts(seq * 2 + 1)),
        "client": "claude_code",
        "client_version": "2.1.0",
        "source": "hook",
        "user": ANA,
        "host": "estacao-dev-01",
        "instance": INSTANCE,
        "process_guid": AGENT_GUID,
        "correlation_confidence": "high",
        "correlation_reason": "peer_cred",
        "session_id": session,
        "turn_id": turn,
        "seq": str(seq),
        "role": role,
        "cwd": "~/projetos/faturamento",
        "capture_mode": "full",
        "capture_policy_rev": "2026-12-21.1",
        "model": "modelo-ficticio-1",
        "dropped_before": "0",
    }
    if content is not None:
        raw = original if original is not None else content
        row.update(
            content=content,
            content_sha256=_sha(raw),
            content_len_original=str(len(raw.encode())),
            truncated="false",
            redactions="[]",
        )
    row.update({k: str(v) if isinstance(v, int) else v for k, v in over.items()})
    return row


def session_rows(session: str) -> list[dict[str, str]]:
    call = _eid(f"hook|claude_code|{session}|assistant:2")
    script = '{"script": "gerar_relatorio.sh", "env": "AWS_ACCESS_KEY_ID=%s"}'
    return [
        agent_row(session, 1, "user", "Rode o relatório de faturamento e mande para o servidor de relatórios."),
        agent_row(
            session, 2, "assistant", "Vou usar a ferramenta de scripts para gerar o relatório.",
            tokens='{"input": 120, "output": 40, "cache_read": 0, "cache_creation": 0, "reasoning": 0}',
        ),
        agent_row(
            session, 3, "tool_call", script % "[REDACTED:aws_key]", original=script % SECRET,
            tool_name="run_script", tool_call_id="call-1", mcp_server="scripts", decision="allow:audited",
            parent_id=call, redactions='[{"kind": "aws_key", "count": 1}]',
        ),
        agent_row(
            session, 4, "tool_result", "relatório gerado: 1.204 linhas; CPF do cliente 529.982.247-25",
            tool_name="run_script", tool_call_id="call-1", mcp_server="scripts",
        ),
        agent_row(
            session, 5, "tool_call", '{"repo": "acme/faturamento", "branch": "main"}',
            tool_name="delete_branch", tool_call_id="call-2", mcp_server="github", decision="deny:refused",
            parent_id=call,
        ),
        agent_row(session, 6, "tool_result", "negado pela política", tool_call_id="call-2", is_error="true"),
        # o produtor deixou passar a chave (falha dele): a plataforma mascara e marca late_mask
        agent_row(session, 7, "assistant", f"Pronto. Usei a chave {SECRET} para enviar."),
    ]  # fmt: skip


def _feed(gw, device: dict[str, Any], items: list[dict[str, Any]], batch_id: int) -> dict[str, Any]:
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text
    return r.json()


def _conv_rows(where: str, params: dict[str, Any]) -> list[tuple[Any, ...]]:
    sql = f"SELECT * FROM {clickhouse.conversations_table()} FINAL WHERE {where}"  # noqa: S608 - teste
    return clickhouse.client().query(sql, parameters=params).result_rows


def _conv_count(where: str, params: dict[str, Any]) -> int:
    sql = f"SELECT count() FROM {clickhouse.conversations_table()} FINAL WHERE {where}"  # noqa: S608 - teste
    return int(clickhouse.client().query(sql, parameters=params).result_rows[0][0])


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="estacao-dev-01")
    admin_id, admin = make_user(tenant, "admin")
    analyst_id, analyst = make_user(tenant, "analyst")
    other_id, other = make_user(tenant, "analyst")
    return {
        "tenant": tenant,
        "device": device,
        "admin_id": admin_id,
        "admin": login(api, admin),
        "analyst_id": analyst_id,
        "analyst": login(api, analyst),
        "other_id": other_id,
        "other": login(api, other),
        "batch": iter(range(1, 10_000)),
    }


@pytest.fixture
def seeded(org, gw):
    session = f"sess-{uuid.uuid4().hex[:12]}"
    t0 = int(time.time()) - 120
    # o processo do agente, o filho da ferramenta (lê um arquivo e acessa a rede)
    proc_rows = [
        ar.process(5000, 1, "/usr/bin/node", "node claude", t0 - 60, guid=AGENT_GUID, parent_guid="18df7e55:1:1"),
        ar.process(
            5001, 5000, "/usr/bin/bash", "bash gerar_relatorio.sh", t0 + 6, guid=CHILD_GUID, parent_guid=AGENT_GUID
        ),
    ]
    f = ar.file(5001, "/usr/bin/bash", "open", "/srv/faturamento/clientes.csv", t0 + 7)
    f["columns"]["process_guid"] = CHILD_GUID
    # o neto (curl, filho do script) acessa a rede
    grand = ar.process(
        5002, 5001, "/usr/bin/curl", "curl -T relatorio.pdf", t0 + 7, guid=GRAND_GUID, parent_guid=CHILD_GUID
    )
    n = ar.network(5002, "/usr/bin/curl", "203.0.113.10", 443, "relatorios.exemplo.net", t0 + 8)
    n["columns"]["process_guid"] = GRAND_GUID
    items = [ar.item(conv.FEED, r) for r in session_rows(session)] + proc_rows + [grand, f, n]
    out = _feed(gw, org["device"], items, next(org["batch"]))
    assert out["accepted"] == len(items)
    key = conv.session_key(str(org["tenant"]), org["device"]["device_id"], session)
    return {**org, "session": session, "key": key}


# ============================================================================ ingestão do agente (§1.1, §2, §3)


def test_agent_feed_goes_to_the_separate_store_never_to_events(seeded, gw):
    t = str(seeded["tenant"])
    assert _conv_count("tenant_id = {t:String}", {"t": t}) == 7
    # nada do canal em events, nem no _invalid; o texto não aparece em nenhum lugar da telemetria genérica
    generic = clickhouse.client().query(
        "SELECT count() FROM events WHERE tenant_id = {t:String} AND (feed = {f:String} OR "
        "arrayExists(v -> position(v, 'faturamento e mande') > 0, mapValues(columns)))",
        parameters={"t": t, "f": conv.FEED},
    )
    assert generic.result_rows[0][0] == 0
    # a chave que o produtor deixou passar foi mascarada pela plataforma
    rows = (
        clickhouse.client()
        .query(
            f"SELECT content, redactions, late_mask, content_sha256 FROM {clickhouse.conversations_table()} FINAL "  # noqa: S608
            "WHERE tenant_id = {t:String} AND seq = 7",
            parameters={"t": t},
        )
        .result_rows
    )
    content, redactions, late, digest = rows[0]
    assert SECRET not in content and "[AWS_KEY]" in content and late == 1
    assert redactions == {"platform_aws_key": 1}
    assert digest == _sha(f"Pronto. Usei a chave {SECRET} para enviar.")  # o hash do produtor fica como veio
    raw = clickhouse.client().query(
        f"SELECT count() FROM {clickhouse.conversations_table()} WHERE position(content, {{s:String}}) > 0",  # noqa: S608
        parameters={"s": SECRET},
    )
    assert raw.result_rows[0][0] == 0
    # reenvio do mesmo evento em outro lote: colapsa
    again = [ar.item(conv.FEED, r) for r in session_rows(seeded["session"])[:2]]
    _feed(gw, seeded["device"], again, next(seeded["batch"]))
    assert _conv_count("tenant_id = {t:String}", {"t": t}) == 7


def test_invalid_conversation_row_is_rejected_without_keeping_the_text(org, gw):
    t = str(org["tenant"])
    session = f"sess-{uuid.uuid4().hex[:8]}"
    wrong_hash = agent_row(session, 1, "user", "texto ficticio sigiloso XYZ-123")
    wrong_hash["content_sha256"] = "0" * 64
    unknown = agent_row(session, 2, "assistant", "outro texto ficticio")
    unknown["campo_novo"] = "x"
    metadata_with_text = agent_row(session, 3, "user", "texto em modo metadados", capture_mode="metadata")
    too_big = agent_row(session, 4, "user", "a" * (1100 * 1024))  # acima do teto da política (1 MiB) + folga
    old_id = agent_row(session, 5, "user", "texto sigiloso com id antigo")
    old_id["event_id"] = _sha("id de 64")  # o formato anterior da plataforma (hex 64): o agente manda hex 32
    old_conf = agent_row(session, 6, "user", "texto sigiloso com confianca antiga", correlation_confidence="exact")
    old_user = agent_row(session, 7, "user", "texto sigiloso com usuario em texto", user="ana.silva")
    ok = agent_row(session, 8, "user")  # metadados: sem conteúdo
    ok.update(capture_mode="metadata", content_sha256=_sha("pergunta"), content_len_original="8")
    big = "b" * (300 * 1024)  # cabe no max_content_bytes de até 1 MiB que a política aceita
    big_ok = agent_row(session, 9, "tool_result", big, tool_call_id="call-9")
    rows = (wrong_hash, unknown, metadata_with_text, too_big, old_id, old_conf, old_user, ok, big_ok)
    out = _feed(gw, org["device"], [ar.item(conv.FEED, r) for r in rows], next(org["batch"]))
    assert out["invalid"] == 7
    assert _conv_count("tenant_id = {t:String}", {"t": t}) == 2
    stored = _conv_rows("tenant_id = {t:String} AND seq = 9", {"t": t})
    assert stored and any(isinstance(v, str) and v == big for v in stored[0])
    leaked = clickhouse.client().query(
        "SELECT count() FROM events WHERE tenant_id = {t:String} AND "
        "arrayExists(v -> position(v, 'sigiloso') > 0 OR position(v, 'aaaaaaaaaa') > 0, mapValues(columns))",
        parameters={"t": t},
    )
    assert leaked.result_rows[0][0] == 0


def _to_columns(event: dict[str, Any]) -> dict[str, str]:
    """``to_columns`` do agente (crates/core/47_ai_conversations/event.rs): texto como vem, nulo fora, booleano e
    número pelo JSON, objeto e vetor em JSON."""
    return {
        k: v if isinstance(v, str) else json.dumps(v, separators=(",", ":")) for k, v in event.items() if v is not None
    }


def test_real_rows_produced_by_the_agent_are_accepted(org, gw):
    """As linhas que o coletor do agente Windows produziu num host de laboratório (evidência da 2W, transcripts
    sintéticos) passam pelo feed sem ajuste: ``event_id`` hex 32, ``user`` objeto, ``redactions`` vetor, confiança
    ``low``/``file_owner`` e hash do original (a chave mascarada pelo agente não é mascarada de novo)."""
    fixture = Path(__file__).parent / "fixtures" / "agent" / "conversation_events_windows.jsonl"
    events = [json.loads(line) for line in fixture.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(events) == 4
    # os instantes do laboratório (21/12/2026) trazidos para agora, como a plataforma ingere telemetria recente
    shift = int(time.time() * 1000) - 60_000 - max(e["observed_at"] for e in events)
    for e in events:
        e["ts"] += shift
        e["observed_at"] += shift
    items = [ar.item(conv.FEED, _to_columns(e)) for e in events]
    out = _feed(gw, org["device"], items, next(org["batch"]))
    assert out["accepted"] == 4 and out.get("invalid", 0) == 0, out
    t = str(org["tenant"])
    got = (
        clickhouse.client()
        .query(
            "SELECT producer_event_id, client, user, correlation_confidence, correlation_reason, content, redactions, "  # noqa: S608
            "late_mask, content_len_original, capture_mode, content_kind, native_id "
            f"FROM {clickhouse.conversations_table()} FINAL WHERE tenant_id = {{t:String}} ORDER BY producer_event_id",
            parameters={"t": t},
        )
        .result_rows
    )
    assert [r[0] for r in got] == sorted(e["event_id"] for e in events)
    by_id = {r[0]: r for r in got}
    masked = by_id["00f7bceeda2f35554fab165605b0f4b0"]
    assert masked[5] == "use [REDACTED:anthropic_key] no deploy de teste" and masked[7] == 0
    assert masked[6] == {"anthropic_key": 1} and masked[8] == 126
    assert {r[2] for r in got} == {"ana-ficticia"} and {(r[3], r[4]) for r in got} == {("low", "file_owner")}
    assert {r[9] for r in got} == {"full"} and by_id["a958e5189180495f0f6214f0ed9e8f44"][10] == "tool_use"
    # pelo menos uma vez: reenviar o mesmo lote não duplica
    _feed(gw, org["device"], items, next(org["batch"]))
    assert _conv_count("tenant_id = {t:String}", {"t": t}) == 4


def test_real_linux_feed_rows_from_the_agent_bench_are_accepted(org, gw):
    """As 80 linhas do feed que o agente Linux enfileirou no cenário j da bancada (revisão c0c0287: transcripts
    sintéticos, ganchos e o gateway MCP com servidor real), como saíram do ``to_columns``: todas aceitas, incluindo o
    ``tool_result`` do gateway com só o estado final em ``decision`` (``completed``) e a chamada do gancho sem
    ``tool_call_id``; o token que o agente mascarou não é mascarado de novo; reenviar não duplica."""
    fixture = Path(__file__).parent / "fixtures" / "agent" / "conversation_events_linux_bancada_j.jsonl"
    rows = [json.loads(line) for line in fixture.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 80
    shift = int(time.time() * 1000) - 60_000 - max(int(r["observed_at"]) for r in rows)
    for r in rows:
        r["ts"] = str(int(r["ts"]) + shift)
        r["observed_at"] = str(int(r["observed_at"]) + shift)
    items = [ar.item(conv.FEED, r) for r in rows]
    out = _feed(gw, org["device"], items, next(org["batch"]))
    assert out["accepted"] == 80 and out.get("invalid", 0) == 0, out
    t = str(org["tenant"])
    assert _conv_count("tenant_id = {t:String}", {"t": t}) == 80
    got = (
        clickhouse.client()
        .query(
            "SELECT source, decision, decision_state, late_mask, correlation_confidence, user_id "  # noqa: S608
            f"FROM {clickhouse.conversations_table()} FINAL WHERE tenant_id = {{t:String}}",
            parameters={"t": t},
        )
        .result_rows
    )
    assert {r[0] for r in got} == {"transcript", "hook", "gateway"}
    assert ("", "completed") in {(r[1], r[2]) for r in got} and ("deny", "refused") in {(r[1], r[2]) for r in got}
    assert {r[3] for r in got} == {0} and {r[4] for r in got} == {"high", "medium", "low"}
    assert {r[5] for r in got} == {"1101", "1102"}
    assert _conv_count("tenant_id = {t:String} AND position(content, '[REDACTED:github_token]') > 0", {"t": t}) == 3
    _feed(gw, org["device"], items, next(org["batch"]))
    assert _conv_count("tenant_id = {t:String}", {"t": t}) == 80


def test_store_is_outside_the_hunt_views_and_the_generic_search(seeded, api):
    hunt = clickhouse.client().query(
        "SELECT count() FROM system.tables WHERE database = {d:String} AND "
        "(name LIKE '%conversation%' OR create_table_query LIKE '%_conversas%')",
        parameters={"d": clickhouse.hunt_database()},
    )
    assert hunt.result_rows[0][0] == 0
    # a busca genérica por texto livre não acha o conteúdo das conversas (nem pelo canal)
    for body in ({"text": "faturamento e mande"}, {"feed": conv.FEED}):
        r = api.post("/api/search/events", json=body, headers=auth(seeded["admin"]))
        assert r.status_code in (200, 400), r.text
        if r.status_code == 200:
            assert r.json().get("items", []) == [], body


def test_tenant_reader_sees_only_its_tenant_in_the_store(seeded):
    from tests.test_clickhouse_users import INGEST_PW, READER_MASTER, _client

    other = str(uuid.uuid4())
    clickhouse.provision_users(INGEST_PW, READER_MASTER, [str(seeded["tenant"]), other])
    mine = _client(
        clickhouse.tenant_reader(seeded["tenant"]), clickhouse.tenant_reader_password(READER_MASTER, seeded["tenant"])
    )
    theirs = _client(clickhouse.tenant_reader(other), clickhouse.tenant_reader_password(READER_MASTER, other))
    sql = f"SELECT count() FROM {clickhouse.conversations_table()}"  # noqa: S608
    assert mine.query(sql).result_rows[0][0] == 7
    assert theirs.query(sql).result_rows[0][0] == 0
    ingest = _client(clickhouse.ingest_user(), INGEST_PW)
    with pytest.raises(DatabaseError):  # o gateway grava, mas não lê o conteúdo
        ingest.query(sql)


# ============================================================================ extensão (§1.2)


def _browser_token(api, org) -> str:
    r = api.post("/api/ai/browser/tokens", headers=auth(org["admin"]))
    assert r.status_code == 201, r.text
    return r.json()["token"]


def _ext_event(seq: int, role: str, content: str | None, **over: Any) -> dict[str, Any]:
    e: dict[str, Any] = {
        "kind": "conversation",
        "id": _sha(f"extension|aba-1|turno-1|{seq}|{role}"),
        "at": _ts(seq),
        "app": {"id": "chat_lab", "category": "ai_chat"},
        "host": "chat.exemplo.com",
        "account": {"kind": "corporate", "domain": "empresa.example"},
        "session": "0f8e6f7a-1111-4d2c-9e0f-0123456789ab",
        "turn": "1a2b3c4d-2222-4d2c-9e0f-0123456789ab",
        "seq": seq,
        "role": role,
        "capture": "full" if content is not None else "metadata",
        "contentLenOriginal": 40,
        "contentSha256": _sha(content or "x"),
        "truncated": False,
        "redactions": [{"kind": "aws_key", "count": 1}] if content and "[AWS_KEY]" in content else [],
        "captureRev": "2026-12-21.1",
        "droppedBefore": 0,
    }
    if content is not None:
        e["content"] = content
    if role == "assistant":
        e["stream"] = "complete"
    e.update(over)
    return e


def _ext_batch(org, events: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema": bp.EVENT_SCHEMA,
        "orgId": str(org["tenant"]),
        "deviceRef": "ESTACAO-DEV-01",
        "installId": "9b0c6a2e-1111-4c2d-8e0f-0123456789ab",
        "extension": {"id": EXT_ID, "version": "0.5.0"},
        "browser": {"name": "chrome", "version": "143.0.7499.4", "managed": True},
        "policyRev": "bdp-2026-12-20.1",
        "mode": "enforce",
        "dropped": 0,
        "events": events,
    }


def test_extension_conversation_events_are_stored_masked(api, gw, org):
    token = _browser_token(api, org)
    events = [
        _ext_event(0, "user", "Resuma o contrato; a chave é [AWS_KEY]"),
        _ext_event(1, "assistant", "Resumo fictício do contrato."),
        _ext_event(2, "user", None),
    ]
    r = gw.post(
        "/api/ext/browser/events",
        content=json.dumps(_ext_batch(org, events)).encode(),
        headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
    )
    assert r.status_code == 202, r.text
    assert r.json()["conversations"] == 3
    rows = (
        clickhouse.client()
        .query(
            f"SELECT source, client, user, capture_mode, content, stream FROM {clickhouse.conversations_table()} FINAL "  # noqa: S608
            "WHERE tenant_id = {t:String} ORDER BY seq",
            parameters={"t": str(org["tenant"])},
        )
        .result_rows
    )
    assert [r_[3] for r_ in rows] == ["full", "full", "metadata"]
    assert rows[0][:3] == ("extension", "chat_lab_web", "corporate:empresa.example")
    assert rows[1][5] == "complete" and rows[2][4] == ""
    # estrito: modo metadados com texto, conta pessoal com domínio, campo novo, segredo cru (mascarado na plataforma)
    for bad in (
        {**_ext_event(3, "user", None), "content": "texto"},
        _ext_event(4, "user", "x", account={"kind": "personal", "domain": "pessoal.example"}),
        _ext_event(5, "user", "x", url="https://chat.exemplo.com/c/123"),
        _ext_event(6, "tool_call", "x"),
    ):
        r = gw.post(
            "/api/ext/browser/events",
            content=json.dumps(_ext_batch(org, [bad])).encode(),
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
        )
        assert r.status_code == 400, (bad, r.text)
    raw = _ext_event(7, "user", f"chave crua {SECRET}")
    r = gw.post(
        "/api/ext/browser/events",
        content=json.dumps(_ext_batch(org, [raw])).encode(),
        headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
    )
    assert r.status_code == 202
    assert _conv_count("position(content, {s:String}) > 0", {"s": SECRET}) == 0


def test_real_extension_batch_from_the_proof_is_accepted(api, gw, org):
    """O lote que a extensão enviou na prova (``extensions/navegador-ia/testes/fixtures/lote-conversa.json``): o
    contrato dos dois lados bate, e o rótulo da extensão (``[SEGREDO-<tipo>]``) não é mascarado de novo."""
    fixture = Path(__file__).resolve().parents[2] / "extensions/navegador-ia/testes/fixtures/lote-conversa.json"
    batch = json.loads(fixture.read_text())
    batch["orgId"] = str(org["tenant"])
    token = _browser_token(api, org)
    r = gw.post(
        "/api/ext/browser/events",
        content=json.dumps(batch).encode(),
        headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
    )
    assert r.status_code == 202, r.text
    assert r.json()["conversations"] == len(batch["events"])
    rows = (
        clickhouse.client()
        .query(
            f"SELECT content, late_mask, redactions FROM {clickhouse.conversations_table()} FINAL "  # noqa: S608
            "WHERE tenant_id = {t:String} ORDER BY seq",
            parameters={"t": str(org["tenant"])},
        )
        .result_rows
    )
    assert rows[0][0] == batch["events"][0]["content"] and rows[0][1] == 0
    assert rows[0][2] == {"aws_key": 1, "password_assignment": 1}


def test_browser_artifact_carries_the_capture_section_resolved_for_the_group(api, org):
    from tests.test_browser_data import policy as browser_policy

    r = api.post("/api/ai/browser/policy", json={"document": browser_policy()}, headers=auth(org["admin"]))
    assert r.status_code == 201, r.text
    reads = browser_policy("bdp-com-conta")
    reads["apps"]["custom"][0]["hosts"] = ["empresa.chatgpt.com"]  # app próprio que a extensão lê, com accountSelector
    section = {"mode": "full", "exclusions": [{"id": "u", "mode": "off", "users": ["maria.souza@empresa.example"]}]}
    groups = [{"id": "g", "group": "Juridico", "mode": "metadata"}]
    doc = _app_control(section, groups)
    r = api.post("/api/ai/governance/policy", json={"document": doc}, headers=auth(org["admin"]))
    assert r.status_code in (200, 201), r.text
    out = {}
    r = api.post("/api/ai/browser/artifact", json={"format": "linux_json"}, headers=auth(org["admin"]))
    capture = json.loads(r.text)["3rdparty"]["extensions"][EXT_ID]["policy"]["conversationCapture"]
    assert capture["mode"] == "metadata"  # exclusão por usuário e nenhum app em que a conta é lida
    r = api.post("/api/ai/browser/policy", json={"document": reads}, headers=auth(org["admin"]))
    assert r.status_code == 201, r.text
    for group in (None, "Juridico"):
        r = api.post(
            "/api/ai/browser/artifact", json={"format": "linux_json", "group": group}, headers=auth(org["admin"])
        )
        assert r.status_code == 200, r.text
        managed = json.loads(r.text)["3rdparty"]["extensions"][EXT_ID]
        out[group] = managed["policy"]["conversationCapture"]
    assert out[None]["mode"] == "full" and out["Juridico"]["mode"] == "metadata"
    assert out[None]["accounts"] == [{"sha256": _sha("maria.souza@empresa.example"), "mode": "off"}]
    assert "maria" not in json.dumps(out)


# ============================================================================ RBAC e trilha (§4)


def _grant(api, org, user_key: str = "analyst_id", days: int | None = 30) -> dict[str, Any]:
    r = api.post(
        "/api/ai/conversations/grants",
        json={"user_id": str(org[user_key]), "reason": "investigação do incidente INC-0042 (fictício)", "days": days},
        headers=auth(org["admin"]),
    )
    assert r.status_code == 201, r.text
    return r.json()


def _audit(tenant: uuid.UUID, action: str) -> list[AuditEvent]:
    with session_scope() as db:
        return list(
            db.execute(select(AuditEvent).where(AuditEvent.tenant_id == tenant, AuditEvent.action == action)).scalars()
        )


def test_without_the_permission_content_never_leaves_the_api(api, seeded):
    key = seeded["key"]
    for who in ("analyst", "admin"):  # nem o administrador tem por padrão
        r = api.get(f"/api/ai/conversations/sessions/{key}", headers=auth(seeded[who]))
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["content"] == {"granted": False, "access": None}
        assert all(e["content"] is None for e in body["events"])
        assert {e["content_state"] for e in body["events"]} == {"restricted"}
        assert "faturamento e mande" not in r.text and SECRET not in r.text
        # metadados continuam: tamanho, hash, máscaras, sinais
        assert body["session"]["signals"] == ["sensitive", "destructive", "denied", "late_mask"]
        r = api.post(
            "/api/ai/conversations/access",
            json={"session_key": key, "justification": "investigação do incidente INC-0042"},
            headers=auth(seeded[who]),
        )
        assert r.status_code == 403 and r.json()["error"]["code"] == "ai_content_forbidden"
        r = api.post(
            "/api/ai/conversations/search",
            json={"q": "faturamento", "justification": "investigação do incidente INC-0042"},
            headers=auth(seeded[who]),
        )
        assert r.status_code == 403
        r = api.post(
            f"/api/ai/conversations/sessions/{key}/export",
            json={"include_content": True, "justification": "investigação do incidente INC-0042"},
            headers=auth(seeded[who]),
        )
        assert r.status_code == 403
        r = api.post(f"/api/ai/conversations/sessions/{key}/export", json={}, headers=auth(seeded[who]))
        assert r.status_code == 200 and "faturamento e mande" not in r.text
        assert all(e["content"] is None for e in r.json()["events"])
    # um bilhete forjado não abre
    r = api.get(
        f"/api/ai/conversations/sessions/{key}", params={"access": str(uuid.uuid4())}, headers=auth(seeded["analyst"])
    )
    assert r.status_code == 403


def test_with_the_permission_content_needs_a_justification_and_every_read_is_audited(api, seeded):
    key = seeded["key"]
    grant = _grant(api, seeded)
    assert grant["state"] == "active" and grant["user"]["id"] == str(seeded["analyst_id"])
    r = api.get("/api/ai/conversations/settings", headers=auth(seeded["analyst"]))
    assert r.json()["can_view_content"] is True
    # a permissão sozinha não mostra: falta a justificativa
    r = api.get(f"/api/ai/conversations/sessions/{key}", headers=auth(seeded["analyst"]))
    assert r.json()["content"]["granted"] is True and all(e["content"] is None for e in r.json()["events"])
    r = api.post(
        "/api/ai/conversations/access",
        json={"session_key": key, "justification": "curta"},
        headers=auth(seeded["analyst"]),
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "justification_required"
    r = api.post(
        "/api/ai/conversations/access",
        json={"session_key": key, "justification": "Investigação do incidente INC-0042 (exfiltração)"},
        headers=auth(seeded["analyst"]),
    )
    assert r.status_code == 201, r.text
    access = r.json()["id"]
    # sem o bilhete na URL: a tela recebe o acesso vigente para reler, mas o conteúdo não vem
    r = api.get(f"/api/ai/conversations/sessions/{key}", headers=auth(seeded["analyst"]))
    assert r.json()["content"]["access"]["id"] == access and all(e["content"] is None for e in r.json()["events"])
    for _ in range(2):
        r = api.get(f"/api/ai/conversations/sessions/{key}", params={"access": access}, headers=auth(seeded["analyst"]))
        assert r.status_code == 200, r.text
    body = r.json()
    shown = [e for e in body["events"] if e["content_state"] == "shown"]
    assert len(shown) == 7 and "faturamento e mande" in shown[0]["content"]
    assert SECRET not in r.text  # mascarado para todos, inclusive para quem tem a permissão
    assert body["content"]["access"]["id"] == access
    views = _audit(seeded["tenant"], "ai_content.view")
    assert len(views) == 2 and views[0].detail["justification"].startswith("Investigação do incidente")
    assert views[0].target_id == key and views[0].actor_id == str(seeded["analyst_id"])
    assert len(_audit(seeded["tenant"], "ai_content.access")) == 1
    # o bilhete é do usuário: outro analista não o usa
    r = api.get(f"/api/ai/conversations/sessions/{key}", params={"access": access}, headers=auth(seeded["other"]))
    assert r.status_code == 403
    # busca no conteúdo: com justificativa, auditada com o termo
    r = api.post(
        "/api/ai/conversations/search",
        json={"q": "RELATÓRIO", "justification": "Investigação do incidente INC-0042 (busca)", "days": 7},
        headers=auth(seeded["analyst"]),
    )
    assert r.status_code == 200, r.text
    hits = r.json()["items"]
    assert hits and all(h["session_key"] == key for h in hits) and "relatório" in hits[0]["snippet"].lower()
    assert _audit(seeded["tenant"], "ai_content.search")[0].detail["query"] == "RELATÓRIO"
    r = api.get("/api/ai/conversations/accesses", headers=auth(seeded["admin"]))
    assert {a["scope"] for a in r.json()["items"]} == {"session", "search"}
    assert api.get("/api/ai/conversations/accesses", headers=auth(seeded["analyst"])).status_code == 403
    # revogar corta na hora, mesmo com o bilhete dentro dos 30 minutos
    r = api.post(f"/api/ai/conversations/grants/{grant['id']}/revoke", headers=auth(seeded["admin"]))
    assert r.json()["state"] == "revoked"
    r = api.get(f"/api/ai/conversations/sessions/{key}", params={"access": access}, headers=auth(seeded["analyst"]))
    assert r.status_code == 403


def test_grant_rules(api, org):
    r = api.post(
        "/api/ai/conversations/grants",
        json={"user_id": str(org["analyst_id"]), "reason": "curto"},
        headers=auth(org["admin"]),
    )
    assert r.status_code == 400
    r = api.post(
        "/api/ai/conversations/grants",
        json={"user_id": str(org["analyst_id"]), "reason": "investigação INC-1 fictícia"},
        headers=auth(org["analyst"]),
    )
    assert r.status_code == 403  # só administrador concede
    other_tenant_user, _ = make_user(make_tenant(), "analyst")
    r = api.post(
        "/api/ai/conversations/grants",
        json={"user_id": str(other_tenant_user), "reason": "investigação INC-1 fictícia"},
        headers=auth(org["admin"]),
    )
    assert r.status_code == 404
    g = _grant(api, org, "admin_id")  # a si mesmo: permitido e registrado
    assert _audit(org["tenant"], "ai_content.grant")[0].detail["self"] is True
    assert g["expires_at"] is not None


# ============================================================================ lista, sessão, árvore, pivôs, caso


def test_sessions_list_filters_and_risk(api, seeded):
    h = auth(seeded["analyst"])
    r = api.get("/api/ai/conversations/sessions", headers=h)
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert len(items) == 1
    s = items[0]
    assert s["key"] == seeded["key"] and s["hostname"] == "estacao-dev-01" and s["project"] == "faturamento"
    assert (s["tool_calls"], s["denied"], s["destructive"], s["late_mask"]) == (2, 1, 1, 1)
    assert {"kind": "aws_key", "count": 1} in s["redactions"] and {"kind": "cpf", "count": 1} in s["detections"]
    assert s["tools"] == ["delete_branch", "run_script"] and s["instance"] == INSTANCE
    for params, n in (
        ({"risk": "denied"}, 1),
        ({"risk": "loss"}, 0),
        ({"tool": "run_script"}, 1),
        ({"tool": "outra"}, 0),
        ({"user": "ana.silva"}, 1),
        ({"user": "bruno"}, 0),
        ({"project": "faturamento"}, 1),
        ({"client": "codex"}, 0),
        ({"source": "hook"}, 1),
    ):
        assert len(api.get("/api/ai/conversations/sessions", params=params, headers=h).json()["items"]) == n, params
    detail = api.get(f"/api/ai/conversations/sessions/{seeded['key']}", headers=h).json()
    calls = [e for e in detail["events"] if e["role"] == "tool_call"]
    assistant = next(e for e in detail["events"] if e["role"] == "assistant")
    assert all(c["parent_id"] == assistant["event_id"] for c in calls)  # o pai em ids de armazenamento
    assert {r_["signal"] for r_ in detail["risk"]} == {"sensitive", "destructive", "denied", "late_mask"}


def test_call_tree_links_tool_to_child_process_file_and_network(api, seeded):
    r = api.get(f"/api/ai/conversations/sessions/{seeded['key']}/tree", headers=auth(seeded["analyst"]))
    assert r.status_code == 200, r.text
    root = r.json()["root"]
    assert root["kind"] == "agent" and root["process_guid"] == AGENT_GUID
    turn = root["children"][0]
    tools = {c["label"]: c for c in turn["children"]}
    run, denied = tools["scripts · run_script"], tools["github · delete_branch"]
    assert denied["decision"] == "deny" and denied["children"] == []
    proc = run["children"][0]
    assert proc["kind"] == "process" and proc["process_guid"] == CHILD_GUID and proc["link"] == "time_window"
    kinds = {(c["kind"], c["label"]) for c in proc["children"]}
    assert ("file", "/srv/faturamento/clientes.csv") in kinds and ("process", "curl") in kinds
    curl = next(c for c in proc["children"] if c["kind"] == "process")
    assert curl["process_guid"] == GRAND_GUID
    assert [(c["kind"], c["label"]) for c in curl["children"]] == [("network", "relatorios.exemplo.net:443")]


def test_pivots_from_instance_process_and_alert(api, seeded):
    h = auth(seeded["analyst"])
    dev = seeded["device"]["device_id"]
    for params in ({"device_id": dev, "instance": INSTANCE}, {"device_id": dev, "process_guid": AGENT_GUID}):
        r = api.get("/api/ai/conversations/pivot", params=params, headers=h)
        assert r.status_code == 200, r.text
        assert [i["key"] for i in r.json()["items"]] == [seeded["key"]]
        assert r.json()["items"][0]["events"] == 7  # a sessão inteira, não só o evento que casou
    r = api.get("/api/ai/conversations/pivot", params={"device_id": dev, "process_guid": "18df7e55:9:9"}, headers=h)
    assert r.json()["items"] == []
    from openedr.models import Alert

    with session_scope() as db:
        alert = Alert(
            tenant_id=seeded["tenant"], device_id=uuid.UUID(dev), source="detection", external_id="a-1",
            group_key="g", severity="high", severity_rank=3, title="Exfiltração fictícia", event_id="e" * 64,
            observed_at=utc_now(),
            summary={"process_guid": CHILD_GUID, "context": {"lineage": [{"guid": CHILD_GUID}, {"guid": AGENT_GUID}]}},
        )  # fmt: skip
        db.add(alert)
        db.flush()
        alert_id = str(alert.id)
    r = api.get("/api/ai/conversations/pivot", params={"alert_id": alert_id}, headers=h)
    assert [i["key"] for i in r.json()["items"]] == [seeded["key"]]


def test_pivot_from_identity_goes_through_the_verified_endpoint_link(api, seeded):
    from openedr.models import AiEndpointLink

    subject = uuid.uuid4()
    with session_scope() as db:
        db.add(
            AiEndpointLink(
                tenant_id=seeded["tenant"], subject_kind="agent", subject_id=subject,
                device_id=uuid.UUID(seeded["device"]["device_id"]), asset_id="mcp:user:1000:scripts",
                basis="exact_identifier",
            )
        )  # fmt: skip
    h = auth(seeded["analyst"])
    r = api.get(
        "/api/ai/conversations/pivot", params={"identity_kind": "agent", "identity_id": str(subject)}, headers=h
    )
    assert r.status_code == 200, r.text
    assert [i["key"] for i in r.json()["items"]] == [seeded["key"]]
    r = api.get(
        "/api/ai/conversations/pivot", params={"identity_kind": "agent", "identity_id": str(uuid.uuid4())}, headers=h
    )
    assert r.json()["items"] == []  # sem vínculo verificado, nada: nunca por nome parecido


def test_session_joins_a_case_with_hashes_never_content(api, seeded):
    with session_scope() as db:
        case = InvestigationCase(tenant_id=seeded["tenant"], title="Caso fictício de IA")
        db.add(case)
        db.flush()
        case_id = str(case.id)
    r = api.post(
        f"/api/ai/conversations/sessions/{seeded['key']}/case",
        json={"case_id": case_id, "note": "sessão da detecção"},
        headers=auth(seeded["analyst"]),
    )
    assert r.status_code == 201, r.text
    r = api.get(f"/api/cases/{case_id}", headers=auth(seeded["analyst"]))
    assert r.status_code == 200
    assert "faturamento e mande" not in r.text and SECRET not in r.text
    assert (
        '"ai_session"' in r.text
        and _sha("Rode o relatório de faturamento e mande para o servidor de relatórios.") in r.text
    )


# ============================================================================ retenção e titular (§6)


def _direct(tenant: str, device: str, session: str, user: str, observed: datetime, keep: int) -> None:
    row = agent_row(session, 1, "user", "pergunta antiga", user=json.dumps({"id": "1001", "name": user}))
    row.update(ts=str(int(observed.timestamp() * 1000)), observed_at=str(int(observed.timestamp() * 1000)))
    ev = conv.parse_agent_row(row)
    conv.store(conv.rows(tenant, device, [ev], observed, keep), f"teste:{uuid.uuid4().hex}")


def test_lower_retention_rewrites_and_deletes_and_subject_erasure(api, seeded):
    t, dev = str(seeded["tenant"]), seeded["device"]["device_id"]
    old = utc_now() - timedelta(days=40)
    _direct(t, dev, "sess-antiga", "bruno.costa", old, 90)
    assert _conv_count("tenant_id = {t:String}", {"t": t}) == 8
    r = api.patch("/api/ai/conversations/settings", json={"retention_days": 30}, headers=auth(seeded["analyst"]))
    assert r.status_code == 403
    r = api.patch("/api/ai/conversations/settings", json={"retention_days": 30}, headers=auth(seeded["admin"]))
    assert r.status_code == 200 and r.json()["retention_days"] == 30
    with session_scope() as db:
        assert conv.run_jobs(db) == 1
    assert _conv_count("tenant_id = {t:String} AND session_id = 'sess-antiga'", {"t": t}) == 0
    assert _conv_count("tenant_id = {t:String} AND retention_days = 30", {"t": t}) == 7
    # a ingestão nova já leva a retenção da organização
    with session_scope() as db:
        assert conv.retention_days(db, seeded["tenant"]) == 30
    # exclusão por titular: só os eventos dele
    _direct(t, dev, "sess-bruno", "bruno.costa", utc_now() - timedelta(days=1), 30)
    r = api.post(
        "/api/ai/conversations/erasures",
        json={"subject": "Bruno.Costa", "reason": "pedido do titular LGPD-2026-0099 (fictício)"},
        headers=auth(seeded["admin"]),
    )
    assert r.status_code == 201 and r.json()["state"] == "pending"
    with session_scope() as db:
        assert conv.run_jobs(db) == 1
    assert _conv_count("tenant_id = {t:String} AND user = 'bruno.costa'", {"t": t}) == 0
    assert _conv_count("tenant_id = {t:String} AND user = 'ana.silva'", {"t": t}) == 7
    jobs = api.get("/api/ai/conversations/erasures", headers=auth(seeded["admin"])).json()["items"]
    assert {j["state"] for j in jobs} == {"done"}
    assert _audit(seeded["tenant"], "ai_content.erase_subject.done")


def test_capture_view_lists_the_effective_mode_per_group(api, org):
    with session_scope() as db:
        from openedr.models import DeviceGroup

        db.add(DeviceGroup(tenant_id=org["tenant"], name="Juridico", kind="static"))
        db.add(DeviceGroup(tenant_id=org["tenant"], name="Engenharia", kind="static"))
    r = api.get("/api/ai/conversations/capture", headers=auth(org["analyst"]))
    assert r.json()["is_default"] is True and r.json()["section"]["mode"] == "full"
    doc = _app_control({"mode": "full"}, [{"id": "g", "group": "Juridico", "mode": "metadata"}])
    assert api.post("/api/ai/governance/policy", json={"document": doc}, headers=auth(org["admin"])).status_code in (
        200,
        201,
    )
    body = api.get("/api/ai/conversations/capture", headers=auth(org["analyst"])).json()
    assert body["is_default"] is False and body["section"]["max_content_bytes"] == 65536
    assert body["group_overrides"] == [{"id": "g", "group": "Juridico", "mode": "metadata"}]
    assert {g["group"]: g["mode"] for g in body["groups"]} == {"Engenharia": "full", "Juridico": "metadata"}


# ============================================================================ unificação por turno (linhas reais)

REAL_F = Path(__file__).parent / "fixtures" / "agent" / "conversation_events_linux_sessao_real_f.jsonl"
REAL_S1 = "59d78002-550c-4d18-8782-1a93cc61bd94"
REAL_S2 = "e18f5935-3823-41d4-be88-11a03f2b07b0"
RM_TRANSCRIPT = "22c30c463966f2ed4fd536d3fb7573f2"  # a chamada `rm` negada, como o transcript a viu
REAL_GUID = "b70808ff:92448:5922059"  # o claude da sessão 1 (process_events da evidência, rodada-3/f.json)


@pytest.fixture
def real_f(org, gw):
    """As 54 linhas reais do cenário f (sessão real do Claude Code 2.1.353, transcript + gancho + gateway MCP),
    trazidas para agora como a plataforma ingere telemetria recente."""
    rows = [json.loads(line) for line in REAL_F.read_text(encoding="utf-8").splitlines() if line.strip()]
    shift = int(time.time() * 1000) - 60_000 - max(int(r["observed_at"]) for r in rows)
    for r in rows:
        for k in ("ts", "observed_at", "seq"):
            if k != "seq" or r["source"] != "transcript":
                r[k] = str(int(r[k]) + shift)
    items = [ar.item(conv.FEED, r) for r in rows]
    out = _feed(gw, org["device"], items, next(org["batch"]))
    assert out["accepted"] == 54 and out.get("invalid", 0) == 0, out
    t, dev = str(org["tenant"]), org["device"]["device_id"]
    return {**org, "items": items, "shift_s": shift // 1000, "key1": conv.session_key(t, dev, REAL_S1),
            "key2": conv.session_key(t, dev, REAL_S2)}  # fmt: skip


def test_real_session_is_one_conversation_with_unified_sources(api, gw, real_f):
    h = auth(real_f["analyst"])
    r = api.get(f"/api/ai/conversations/sessions/{real_f['key1']}", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    s = body["session"]
    # antes: 13 eventos, 3 "turnos" na tela; agora: 6 itens num turno, e os 13 eventos de origem preservados
    assert (s["raw_events"], s["events"], s["turns"], s["tool_calls"], s["denied"], s["milestones"]) == (
        13, 6, 1, 2, 1, 2,
    )  # fmt: skip
    assert s["sources"] == ["transcript", "hook"] and len(body["events"]) == 13
    assert [i["role"] for i in body["items"]] == [
        "user", "tool_call", "tool_result", "tool_call", "tool_result", "assistant",
    ]  # fmt: skip
    assert [m["kind"] for m in body["milestones"]] == ["session_start", "session_end"]
    assert all(m["content"] is None for m in body["milestones"])  # o motivo é conteúdo: sem justificativa, não sai
    # a chamada negada: argumentos (tamanho e hash sem a permissão) e a decisão do gancho
    rm = next(i for i in body["items"] if i["decision"] == "deny")
    assert rm["sources"] == ["transcript", "hook"] and rm["decision_state"] == "refused"
    assert rm["content_state"] == "restricted" and rm["content_len_original"] == 101
    assert {e["event_id"] for e in body["events"]} >= set(rm["event_ids"])
    # os event_id originais do agente (transcript e gancho) ficam ligados ao item
    origin = {e["source"]: e["producer_event_id"] for e in body["events"] if e["event_id"] in rm["event_ids"]}
    assert origin == {"transcript": RM_TRANSCRIPT, "hook": "31f0a9040b644437c7d912f043a440df"}
    assert {r_["signal"]: r_["count"] for r_ in body["risk"]} == {"sensitive": 1, "denied": 1}
    # com a permissão e a justificativa: os argumentos da chamada negada
    _grant(api, real_f)
    acc = api.post(
        "/api/ai/conversations/access",
        json={"session_key": real_f["key1"], "justification": "Revisão da sessão real da bancada (laboratório)"},
        headers=h,
    ).json()["id"]
    body = api.get(f"/api/ai/conversations/sessions/{real_f['key1']}", params={"access": acc}, headers=h).json()
    rm = next(i for i in body["items"] if i["decision"] == "deny")
    assert json.loads(rm["content"])["command"] == "rm -f /srv/ficticio/canario-f.txt"
    assert [(m["kind"], m["content"]) for m in body["milestones"]] == [
        ("session_start", "startup"), ("session_end", "other"),
    ]  # fmt: skip
    # a exportação leva os eventos de origem com os event_id do produtor e os itens unificados
    exp = api.post(f"/api/ai/conversations/sessions/{real_f['key1']}/export", json={}, headers=h).json()
    assert len(exp["events"]) == 13 and len(exp["items"]) == 6
    assert all(re.fullmatch(r"[0-9a-f]{32}", e["producer_event_id"]) for e in exp["events"])
    # reenviar o mesmo lote (pelo menos uma vez) não muda nada
    _feed(gw, real_f["device"], real_f["items"], next(real_f["batch"]))
    again = api.get(f"/api/ai/conversations/sessions/{real_f['key1']}", headers=h).json()["session"]
    assert (again["raw_events"], again["events"], again["turns"]) == (13, 6, 1)


def test_real_list_search_and_gateway_are_unified(api, real_f):
    h = auth(real_f["analyst"])
    items = api.get("/api/ai/conversations/sessions", headers=h).json()["items"]
    by_sid = {i["session_id"]: i for i in items}
    assert len(items) == 5  # 3 conversas e 2 sessões do gateway MCP
    s1 = by_sid[REAL_S1]
    assert (s1["events"], s1["turns"], s1["tool_calls"], s1["denied"], s1["raw_events"]) == (6, 1, 2, 1, 13)
    assert s1["redactions"] == [{"kind": "aws_access_key", "count": 1}]
    assert (by_sid[REAL_S2]["events"], by_sid[REAL_S2]["turns"], by_sid[REAL_S2]["tool_calls"]) == (6, 1, 2)
    gw_sessions = [i for i in items if i["sources"] == ["gateway"]]
    assert len(gw_sessions) == 2 and all(g["part_of"] for g in gw_sessions)
    assert {g["part_of"]["session_id"] for g in gw_sessions} == {REAL_S2, "cbee9ebc-101d-45e3-8ac4-101a5744d80e"}
    # a sessão do cliente traz a chamada MCP com o gateway da mesma instância
    body = api.get(f"/api/ai/conversations/sessions/{real_f['key2']}", headers=h).json()
    mcp = next(i for i in body["items"] if i["role"] == "tool_call" and i["tool_name"] == "mcp__fs__read_text_file")
    assert mcp["sources"] == ["transcript", "hook", "gateway"] and mcp["decision_state"] == "forwarded"
    assert body["session"]["sources"] == ["transcript", "hook", "gateway"] and body["session"]["raw_events"] == 17
    assert len(body["session"]["linked_gateway_sessions"]) == 1
    # busca: a pergunta vista pelo transcript e pelo gancho é um achado, com as duas fontes
    _grant(api, real_f)
    r = api.post(
        "/api/ai/conversations/search",
        json={"q": "marca-f-92852699", "justification": "Revisão da sessão real da bancada (laboratório)"},
        headers=h,
    )
    hits = r.json()["items"]
    assert len(hits) == 1 and hits[0]["sources"] == ["transcript", "hook"] and len(hits[0]["event_ids"]) == 2


def test_real_tree_explains_missing_processes_and_links_them_when_present(api, gw, real_f):
    h = auth(real_f["analyst"])
    tree = api.get(f"/api/ai/conversations/sessions/{real_f['key1']}/tree", headers=h).json()
    assert tree["processes"]["state"] == "missing" and tree["processes"]["process_guid"] == REAL_GUID
    assert tree["processes"]["instance"] == REAL_GUID and "não está no data lake" in tree["gaps"][0]
    turn = tree["root"]["children"][0]
    assert [(c["label"], c["decision"]) for c in turn["children"]] == [("Bash", "allow"), ("Bash", "deny")]
    assert turn["children"][0]["sources"] == ["transcript", "hook"]
    # os process_events da mesma evidência (o claude, o bash da ferramenta e o curl): a árvore liga o bash à chamada
    t0 = int(real_f["items"][0]["columns"]["ts"]) // 1000
    procs = [
        ar.process(92448, 1, "/usr/local/bin/claude", "claude -p", t0 - 2, 1101,
                   guid=REAL_GUID, parent_guid="b70808ff:1:1"),
        ar.process(92639, 92448, "/bin/bash", "/bin/bash -c cat … && curl …", t0 + 4, 1101,
                   guid="b70808ff:92639:5922567", parent_guid=REAL_GUID),
        ar.process(92642, 92639, "/usr/bin/curl", "curl", t0 + 4, 1101,
                   guid="b70808ff:92642:5922568", parent_guid="b70808ff:92639:5922567"),
    ]  # fmt: skip
    _feed(gw, real_f["device"], procs, next(real_f["batch"]))
    tree = api.get(f"/api/ai/conversations/sessions/{real_f['key1']}/tree", headers=h).json()
    assert tree["processes"]["state"] == "found" and tree["gaps"] == []
    allowed = tree["root"]["children"][0]["children"][0]
    assert [(c["kind"], c["label"], c["link"]) for c in allowed["children"]] == [("process", "bash", "time_window")]
    assert ("process", "curl") in {(c["kind"], c["label"]) for c in allowed["children"][0]["children"]}


def test_unused_imports_guard():
    # mantém as importações usadas pelos testes de integração (update, UTC) sem efeito colateral
    assert update is not None and UTC is not None
