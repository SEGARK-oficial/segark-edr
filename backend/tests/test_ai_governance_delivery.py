"""Política ``app_control`` assinada até os hosts (fase 3A; contrato do agente ``governanca-ativa.md`` §2 e §13).

* N e N−1: o host que anuncia ``appControlPolicyVersions`` com 2 recebe a v2 (com ``governance``); o que anuncia só 1
  recebe a projeção v1 (sem ``governance``); quem não anuncia o chunk ``app_control`` não recebe nada (um tipo
  desconhecido invalidaria o manifesto inteiro). Com o assinador real (``OPENEDR_SIGNER_BIN``), os dois manifestos são
  assinados e a assinatura Ed25519 confere com a chave de política, sobre os bytes que o agente verifica.
* Salvar uma revisão recompila o cliente; o estado por host segue o manifesto (assinando, esperando o agente,
  aplicada, falhou, revisão antiga).
* Consultas agendadas com porta: o ``telemetry_pack`` de um agente sem as tabelas da governança de IA deixa de fora as
  consultas que as leem (as do pacote padrão e as próprias), e o agente anterior recebe os mesmos bytes de antes.

Dados fictícios.
"""

import hashlib
import json
import uuid
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import update

from openedr import ai_governance_policy as gp
from openedr.db import session_scope
from openedr.models import Device, DevicePolicy, PolicyChunk
from openedr.policy import compiler, pack
from tests.conftest import auth, enroll, make_enrollment_token
from tests.test_ai_governance_active import FULL, OLD, REV, _doc, _save, _snapshot, org  # noqa: F401
from tests.test_vendor_revocations import _sign_until_settled, keyrings_tmp  # noqa: F401
from tests.test_windows_agent import needs_signer, real_signer  # noqa: F401

# A ordem de ChunkKind do agente (sensor_wire::policy::ChunkKind::ALL): a ordem dos chunks nos bytes assinados.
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
POLICY_SIGN_DOMAIN = b"sensor-policy-v1\0"


def _manifest(device_id: str) -> DevicePolicy:
    with session_scope() as db:
        row = db.get(DevicePolicy, uuid.UUID(device_id))
        assert row is not None
        db.expunge(row)
        return row


def _app_control(device_id: str) -> dict[str, Any] | None:
    with session_scope() as db:
        row = db.get(DevicePolicy, uuid.UUID(device_id))
        ref = next((c for c in (row.chunks if row else []) if c["kind"] == "app_control"), None)
        if ref is None:
            return None
        blob = bytes(db.get(PolicyChunk, ref["sha256"]).content)
        assert hashlib.sha256(blob).hexdigest() == ref["sha256"] and len(blob) == ref["size"]
        assert ref["name"] == "app-control.json"
        return json.loads(blob)


def _delivery(api, org) -> dict[str, dict[str, Any]]:  # noqa: F811
    view = api.get("/api/ai/governance/policy", headers=auth(org["analyst"])).json()
    assert "chunk_signing" not in view
    return {d["hostname"]: d for d in view["delivery"]}


def test_v2_only_to_who_announces_2_and_the_v1_projection_to_the_others(api, gw, org):  # noqa: F811
    bare = enroll(gw, make_enrollment_token(org["tenant"]), hostname="servidor-sem-app-control-03")
    _snapshot(bare["device_id"], {"chunkKinds": "network_block", "appControlPolicyVersions": "1,2"})
    # nada salvo: nada vai, e a console diz isso
    hosts = _delivery(api, org)
    assert {h["state"] for h in hosts.values()} == {"no_policy"}

    assert _save(api, org).status_code == 201
    v2, v1 = _app_control(org["device"]["device_id"]), _app_control(org["old"]["device_id"])
    assert v2 == _doc() and v2["v"] == 2 and "governance" in v2
    assert v1 == gp.project_v1(_doc()) and v1["v"] == 1 and "governance" not in v1
    # o chunk é o JSON canônico (chaves em ordem, sem espaços): o mesmo que o assinador valida com o parser do agente
    with session_scope() as db:
        ref = next(
            c for c in db.get(DevicePolicy, uuid.UUID(org["device"]["device_id"])).chunks if c["kind"] == "app_control"
        )
        assert bytes(db.get(PolicyChunk, ref["sha256"]).content) == compiler.canonical_bytes(_doc())
    assert _app_control(bare["device_id"]) is None, "quem não anuncia o chunk não o recebe (recusaria o manifesto)"
    for device in (org["device"], org["old"]):
        assert _manifest(device["device_id"]).status == "pending"

    hosts = _delivery(api, org)
    new, old, none = hosts["estacao-ia-01"], hosts["estacao-antiga-02"], hosts["servidor-sem-app-control-03"]
    assert (new["delivers"], new["governance"], new["state"]) == (2, "applies", "signing")
    assert new["sent"]["version"] == 2 and new["sent"]["rev"] == REV and new["manifest"]["status"] == "pending"
    assert (old["delivers"], old["governance"], old["state"]) == (1, "not_applicable", "signing")
    assert old["sent"]["version"] == 1
    assert (none["chunk_announced"], none["delivers"], none["state"], none["sent"]) == (
        False,
        None,
        "not_announced",
        None,
    )

    # assinado, esperando o agente; depois aplicado (revApplied = a revisão assinada); depois falha do assinador
    with session_scope() as db:
        db.execute(
            update(DevicePolicy)
            .where(DevicePolicy.device_id == uuid.UUID(org["device"]["device_id"]))
            .values(status="signed", rev="r-000042")
        )
    assert _delivery(api, org)["estacao-ia-01"]["state"] == "waiting_agent"
    _snapshot(org["device"]["device_id"], {**FULL, "revApplied": "r-000042"})
    applied = _delivery(api, org)["estacao-ia-01"]
    assert (applied["state"], applied["applied_rev"]) == ("applied", "r-000042")
    with session_scope() as db:
        db.execute(
            update(DevicePolicy)
            .where(DevicePolicy.device_id == uuid.UUID(org["old"]["device_id"]))
            .values(status="failed", error='chunk "app-control.json": app_control: exemplo de recusa')
        )
    failed = _delivery(api, org)["estacao-antiga-02"]
    assert failed["state"] == "failed" and "exemplo de recusa" in failed["manifest"]["error"]

    # nova revisão: os manifestos voltam ao assinador com a revisão nova
    assert _save(api, org, _doc(rev="2026-12-21.2", mode="audit")).status_code == 201
    assert _app_control(org["device"]["device_id"])["rev"] == "2026-12-21.2"
    assert _app_control(org["old"]["device_id"]) == gp.project_v1(_doc(rev="2026-12-21.2", mode="audit"))
    assert _manifest(org["device"]["device_id"]).status == "pending"


def test_the_announcement_decides_and_the_gateway_recompiles_when_it_changes(api, gw, org):  # noqa: F811
    assert _save(api, org).status_code == 201
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(org["old"]["device_id"]))
        before = compiler.compile_inputs(device)
        assert compiler.app_control_versions_announced(device) == frozenset({1})
        device.status_snapshot = {"policy": FULL}
        assert compiler.compile_inputs(device) != before, "o gateway recompila quando o anúncio da v2 aparece"
        assert compiler.app_control_versions_announced(device) == frozenset({1, 2})
        compiler.compile_device(db, device)
    assert _app_control(org["old"]["device_id"]) == _doc()
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(org["old"]["device_id"]))
        for raw, want in (
            ("", set()),
            ("x,4", set()),
            ("1, 2", {1, 2}),
            ("2", {2}),
            ("1,2,3", {1, 2, 3}),
            ("9" * 70, set()),
        ):
            device.status_snapshot = {"policy": {"appControlPolicyVersions": raw}}
            assert compiler.app_control_versions_announced(device) == frozenset(want), raw
        db.rollback()
    # rebaixamento: o agente voltou a anunciar só 1
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(org["device"]["device_id"]))
        device.status_snapshot = {"policy": OLD}
        compiler.compile_device(db, device)
    assert _app_control(org["device"]["device_id"]) == gp.project_v1(_doc())


def test_an_invalid_stored_document_is_never_sent(api, gw, org, caplog):  # noqa: F811
    bad = _doc()
    bad["governance"]["hold_s"] = 9999  # o agente recusaria a política inteira
    assert compiler.app_control_chunk(bad, frozenset({1, 2})) is None
    assert compiler.app_control_chunk(_doc(), frozenset()) is None
    assert compiler.app_control_chunk(_doc(), frozenset({1})) == gp.project_v1(_doc())


# ----------------------------------------------------------------------------- assinatura real (N e N−1)


def _verify(document: dict[str, Any], public_key: bytes, key_id: str, device_id: str) -> list[str]:
    """Confere o documento como o agente (``PolicyManifest::signing_bytes`` + Ed25519): devolve os tipos assinados."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    m, sig = document["manifest"], document["signature"]
    assert sig["key_id"] == key_id and m["device_id"] == device_id
    chunks = sorted(m["chunks"], key=lambda c: (AGENT_KIND_ORDER.index(c["kind"]), c["name"]))
    text = f"rev={m['rev']}\nseq={m['seq']}\ndevice={m['device_id']}\nnbf={m['not_before']}\nnaf={m['not_after']}\n"
    text += "".join(f"chunk={c['kind']}|{c['name']}|{c['sha256']}|{c['size']}\n" for c in chunks)
    Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(sig["sig"]), POLICY_SIGN_DOMAIN + text.encode())
    return [c["kind"] for c in chunks]


@needs_signer
def test_the_real_signer_signs_the_v2_and_the_v1_projection(api, gw, org, keyrings_tmp, real_signer):  # noqa: F811
    """N e N−1 com o binário do assinador: os dois manifestos saem assinados (o assinador valida o chunk com o parser
    estrito do agente e se confere com o ``verify_document`` do agente antes de gravar), e a assinatura confere aqui."""
    env, _ = real_signer
    public = (
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(env["OPENEDR_SIGNER_POLICY_KEY"]))
        .public_key()
        .public_bytes_raw()
    )
    assert _save(api, org).status_code == 201
    for device, version in ((org["device"], 2), (org["old"], 1)):
        did = uuid.UUID(device["device_id"])
        _sign_until_settled(env, did)
        row = _manifest(device["device_id"])
        assert (row.status, row.error) == ("signed", None), row.error
        kinds = _verify(row.document, public, env["OPENEDR_SIGNER_POLICY_KEY_ID"], device["device_id"])
        assert kinds[-1] == "app_control"
        ref = next(c for c in row.document["manifest"]["chunks"] if c["kind"] == "app_control")
        doc = _app_control(device["device_id"])
        assert ref["sha256"] == hashlib.sha256(compiler.canonical_bytes(doc)).hexdigest()
        assert doc["v"] == version and ("governance" in doc) is (version == 2)
    hosts = _delivery(api, org)
    assert hosts["estacao-ia-01"]["state"] == hosts["estacao-antiga-02"]["state"] == "waiting_agent"


# ----------------------------------------------------------------------------- consultas com porta


GATED = {
    "inv_ai_asset_changes",
    "inv_ai_inventory_health",
    "exec_ai_tool_calls",
    "inv_ai_governance_coverage",
    "net_ai_attribution",
}


def test_the_default_pack_is_the_agents_and_the_gated_queries_are_the_ai_ones():
    queries = pack.pack_queries()
    assert len(queries) == 115
    gated = {n for n, q in queries.items() if pack.query_gates(q)}
    assert gated == GATED
    assert queries["exec_ai_tool_calls"]["interval"] == 60 and queries["inv_ai_governance_coverage"]["interval"] == 3600
    assert pack.query_gates(queries["exec_ai_tool_calls"]) == {pack.GATE_AI_GOVERNANCE}
    assert pack.query_gates(queries["inv_ai_asset_changes"]) == {pack.GATE_AI_INVENTORY}
    assert pack.query_gates(queries["net_ai_attribution"]) == {pack.GATE_AI_NETWORK}
    assert set(pack.GATED_TABLES) <= pack.AGENT_TABLES


@pytest.mark.parametrize(
    ("policy", "gates"),
    [
        ({}, frozenset()),
        ({"appControlPolicyVersions": "1"}, frozenset()),
        ({"aiInstanceContainment": "1"}, {pack.GATE_AI_INVENTORY}),
        ({"aiInstanceContainment": "1", "aiGovernance": "1"}, {pack.GATE_AI_INVENTORY, pack.GATE_AI_GOVERNANCE}),
        ({"aiGovernance": "2"}, {pack.GATE_AI_INVENTORY, pack.GATE_AI_GOVERNANCE}),
        # fase 4A: a atribuição de rede só com o anúncio próprio (um agente da 3A não tem a tabela)
        (
            {"aiGovernance": "1", "aiNetworkAttribution": "1"},
            {pack.GATE_AI_INVENTORY, pack.GATE_AI_GOVERNANCE, pack.GATE_AI_NETWORK},
        ),
        ({"aiNetworkAttribution": "1"}, {pack.GATE_AI_NETWORK}),
        ({"aiGovernance": "0", "aiInstanceContainment": "x"}, frozenset()),
        # fase 4B: o conjunto aprendido (exec_trust_learned) só existe no agente que lê a v3
        ({"aiGovernance": "1", "appControlPolicyVersions": "1,2,3"}, pack.ALL_GATES - {pack.GATE_AI_NETWORK}),
        # as fases 4A e 4B juntas: o agente da integração anuncia as duas e recebe todos os portões
        (
            {"aiGovernance": "1", "appControlPolicyVersions": "1,2,3", "aiNetworkAttribution": "1"},
            pack.ALL_GATES,
        ),
        ({"appControlPolicyVersions": "1,2,3"}, {pack.GATE_EXEC_TRUST}),
        ({"appControlPolicyVersions": "1,2"}, frozenset()),
    ],
)
def test_pack_gates_follow_the_announcement(policy, gates):
    assert pack.pack_gates({"policy": policy}) == gates
    assert pack.pack_gates(None) == frozenset()


def test_the_telemetry_pack_leaves_out_what_the_agent_lacks():
    custom = {
        "mode": "custom",
        "overrides": {},
        "custom": [
            {"name": "minhas_chamadas", "sql": "SELECT tool, decision FROM ai_tool_calls", "interval": 300},
            {
                "name": "processos_com_cte",
                "sql": "WITH c AS (SELECT name FROM applications) SELECT p.name FROM processes p JOIN c ON 1=1",
                "interval": 300,
            },
            {"name": "so", "sql": "SELECT name FROM os_version", "interval": 300},
        ],
    }

    def names(gates: frozenset[str]) -> set[str]:
        return {q["name"] for q in pack.build_telemetry_pack(custom, "t", "linux", pack.FORMAT, gates)["queries"]}

    full, none = names(pack.ALL_GATES), names(frozenset())
    assert GATED | {"minhas_chamadas", "processos_com_cte", "so"} <= full and len(full) == 118
    assert not (GATED | {"minhas_chamadas", "processos_com_cte"}) & none and "so" in none and len(none) == 111
    inventory = names(frozenset({pack.GATE_AI_INVENTORY}))
    assert {"inv_ai_asset_changes", "inv_ai_inventory_health", "processos_com_cte"} <= inventory
    assert not {"exec_ai_tool_calls", "inv_ai_governance_coverage", "minhas_chamadas"} & inventory


# SHA-256 do JSON canônico da lista ``queries`` do pacote vendorizado antes (44701b5, sha256 9971cffb…, 110 consultas).
PREVIOUS_PACK_QUERIES = "aa7ed06d2c340f24852942fc41b41b7ad1819eba6c00977045230f594244a425"


def test_an_older_agent_keeps_the_same_pack_bytes():
    """Sem porta, o agente anterior recebe as 110 consultas de antes, byte a byte (o chunk não muda)."""
    scheduled = {"mode": "custom", "overrides": {}, "custom": []}
    old = pack.build_telemetry_pack(scheduled, "t", "linux", pack.FORMAT, frozenset())
    queries = old["queries"]
    assert len(queries) == 110
    assert hashlib.sha256(compiler.canonical_bytes(queries)).hexdigest() == PREVIOUS_PACK_QUERIES  # type: ignore[arg-type]
