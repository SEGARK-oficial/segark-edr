"""Política ``app_control`` v2 da governança ativa de IA (fase 3A): o esquema estrito e o decisor da plataforma
decidem exatamente como o agente (``openedr/ai_governance_policy.py``).

Os vetores (``fixtures/ai_governance_vectors.json``) saíram do decisor do próprio agente
(``crates/core/46_app_control/governance.rs``, segark-edr-agent, branch ``feat/governanca-ia-3a``): para cada caso, a
política é aceita ou recusada igual e a decisão, a razão, a regra, os campos desconhecidos, a normalização (hash dos
parâmetros, recurso, classe, chaves, bytes) e o ``bindingHash`` coincidem. Dados fictícios.
"""

import json
from pathlib import Path

import pytest

from openedr import ai_governance_policy as gp
from openedr.ai_governance_risk import Exposure
from openedr.ai_sensitive_paths import CREDENTIAL, classify

FIXTURES = Path(__file__).parent / "fixtures"
VECTORS = json.loads((FIXTURES / "ai_governance_vectors.json").read_text())["cases"]
# linha de comando, caminho, servidor reservado e linhagem (22/12/2026): a cópia de
# crates/core/46_app_control/corpus/governance_vectors.json do agente
COMMAND_VECTORS = json.loads((FIXTURES / "ai_governance_command_vectors.json").read_text())["cases"]
# risco da chamada (contrato §15): os casos de crates/core/46_app_control/governance_risk_tests.rs e um lote a mais de
# caminhos, destinos e combinações, decididos pelo próprio ``decide_at_risk`` do agente (ver ``_origem``)
RISK_VECTORS = json.loads((FIXTURES / "ai_governance_risk_vectors.json").read_text())["cases"]
INST = "1a2b3c4d:4242:99001"
NOW_VALID_V3 = {"versao_3"}


def _call(c: dict) -> gp.ToolCall:
    return gp.ToolCall(
        channel=c["channel"],
        client=c["client"],
        server=c["server"],
        tool=c["tool"],
        args=c["args"],
        session=c.get("session"),
        instance=c.get("instance"),
        server_version=c.get("server_version"),
        tool_identity=c.get("tool_identity"),
        read_only_hint=c.get("read_only_hint"),
        destructive_hint=c.get("destructive_hint"),
        lineage=tuple(c.get("lineage") or ()),
        lineage_partial=c.get("lineage_partial") is True,
        resource_real=c.get("resource_real"),
        resource_view=c.get("resource_view"),
        uid=c.get("uid"),
    )


def _locks(case: dict) -> list[gp.Lock]:
    return [
        gp.Lock(x["lock_id"], x["scope"], x.get("target"), expires_at=x.get("expires_at"), uid=x.get("uid"))
        for x in case.get("locks", [])
    ]


@pytest.mark.parametrize("case", VECTORS, ids=[c["name"] for c in VECTORS])
def test_the_platform_decides_like_the_agent(case):
    exp = case["expected"]
    if case["name"] in NOW_VALID_V3:
        # Gerado pelo decisor da 3A, que só conhecia v1/v2. Na fase 4B a v3 existe (confianca-exec.md §4.1): a mesma
        # política, com governance e sem exec_trust, passa a valer. Regenerar os vetores com o agente da 4B.
        assert gp.validate(case["policy"]).version == 3
        return
    if not exp["valid"]:
        with pytest.raises(gp.PolicyError):
            gp.validate(case["policy"])
        return
    policy = gp.validate(case["policy"])
    if "call" not in case:
        return
    call = _call(case["call"])
    v = gp.decide(policy, call, case["now"], _locks(case))
    got = {k: v[k] for k in ("decision", "effective", "reason", "rule_id", "lock_id", "policy_rev")}
    assert got == {k: exp[k] for k in got}
    assert v["unknown_fields"] == exp["unknown_fields"]
    assert v["approval"] == exp["approval"]
    assert v["normalized"] == exp["normalized"]
    assert gp.binding_hash(gp.binding_of(call, v, "tenant-demo", "device-0001")) == exp["binding_hash"]


@pytest.mark.parametrize("case", COMMAND_VECTORS, ids=[c["name"] for c in COMMAND_VECTORS])
def test_command_lines_paths_and_lineage_decide_like_the_agent(case):
    exp = case["expected"]
    assert exp["valid"] is True
    call = _call(case["call"])
    v = gp.decide(gp.validate(case["policy"]), call, case["now"], _locks(case))
    v["binding_hash"] = gp.binding_hash(gp.binding_of(call, v, "tenant-demo", "device-0001"))
    assert {k: v.get(k) for k in exp if k != "valid"} == {k: x for k, x in exp.items() if k != "valid"}


@pytest.mark.parametrize("case", RISK_VECTORS, ids=[c["name"] for c in RISK_VECTORS])
def test_risk_raises_the_decision_like_the_agent(case):
    exp = case["expected"]
    if not exp["valid"]:
        with pytest.raises(gp.PolicyError):
            gp.validate(case["policy"])
        return
    policy = gp.validate(case["policy"])
    if "call" not in case:
        return
    call, exposure = _call(case["call"]), Exposure(**case["exposure"])
    v, evidence = gp.decide_at_risk(policy, call, case["now"], _locks(case), exposure)
    v["binding_hash"] = gp.binding_hash(gp.binding_of(call, v, "tenant-demo", "device-0001"))
    v["evidence"] = evidence
    assert {k: v.get(k) for k in exp if k != "valid"} == {k: x for k, x in exp.items() if k != "valid"}
    # o risco nunca afrouxa: a decisão com a exposição é, no mínimo, a de sem ela
    rank = ("allow", "audit", "ask", "deny")
    plain = gp.decide(policy, call, case["now"], _locks(case))
    assert rank.index(v["decision"]) >= rank.index(plain["decision"])


# os casos do teste ``credencial_por_qualquer_escrita`` de sensitive_paths.rs, mais um de cada cofre que falta lá
@pytest.mark.parametrize(
    "path",
    [
        "~/.ssh/id_rsa",
        "\x02/.ssh/id_ed25519",
        ".ssh/deploy_key",
        "~/.ssh",
        "~/.ssh/*",
        "/home/ana/./x/../.ssh/id_rsa",
        "~/.aws",
        "~/.aws/*",
        "~/.aws/cred*",
        "~/.netr\x01",
        "~/.gnupg",
        "~/.gnupg/private-keys-v1.d/a.key",
        "/ETC/shadow",
        "/home/ana/.claude/.credentials.json",
        "~/.config/gcloud",
        "~/.config/google-chrome/Default/Login Data",
        "~/.config/chromium/Default/Network/Cookies",
        "~/.mozilla/firefox/a.default/logins.json",
        r"C:\Users\ana\AppData\Local\Google\Chrome\User Data\Default\Login Data",
        "~/.config/google-chrome/Default/Login Data For Account",
        "~/.config/google-chrome/Default/Cookies",
        "~/.mozilla/firefox/a.default/cookies.sqlite",
        "~/.mozilla/firefox/a.default/key4.db",
    ],
)
def test_the_credential_paths_of_the_agent(path):
    assert classify(path) == CREDENTIAL


@pytest.mark.parametrize(
    "path",
    [
        "~/.ssh/config",
        "~/.ssh/known_hosts",
        "~/.ssh/id_rsa.pub",
        "~/*",
        "src/credentials",
        "/srv/netrc.md",
        "~/.gnupg/pubring.kbx",
        "/tmp/perfil/Default/Login Data",
        "src/logins.json",
        "~/.config/google-chrome/Default",
        ".aws/config",
        ".claude",
        "src/.sshx/a",
        "",
        "src/cookies.sqlite",
        "/tmp/x/.mozilla/firefox/a.default/logins.json",
    ],
)
def test_what_the_agent_does_not_take_for_a_credential(path):
    assert classify(path) != CREDENTIAL


@pytest.mark.parametrize(
    "line",
    ["$(" * 5000, "`" * 9999, "'" * 9999, "sh -c " * 5000, "a;" * 5000, "((" * 9000, "<<x\n" * 3000, "${" * 9000,
     "[" * 200_000, "x " * 100_000, "\\" * 99_999, "\x00\x01\x02\x03" * 2000],
    ids=range(12),
)  # fmt: skip
def test_a_hostile_command_line_is_bounded_and_never_released(line):
    from openedr import ai_command_line as cmdline

    analysis = cmdline.analyze(line)
    assert len(analysis.segments) <= cmdline.MAX_SEGMENTS
    assert not analysis.permissive("git ")
    cmdline.analyze_argv(["sh", "-c", line])


def test_an_mcp_server_never_takes_the_reserved_name():
    assert gp.mcp_server_name("builtin") == "mcp:builtin" and gp.mcp_server_name("github") == "github"


def test_args_above_256_kib_are_denied_before_any_rule():
    policy = gp.validate(next(c for c in VECTORS if c["name"] == "valida_exemplo")["policy"])
    call = gp.ToolCall("mcp_gateway", "claude_code", "github", "get_issue", {"repo": "acme/api", "blob": "x" * 262144})
    v = gp.decide(policy, call, 1_798_000_000)
    assert (v["decision"], v["reason"], v["normalized"]) == ("deny", "args_too_large", None)
    # com a governança desligada nada é decidido, nem o teto
    off = gp.validate({**policy.document, "governance": {**policy.document["governance"], "mode": "off"}})
    assert gp.decide(off, call, 1_798_000_000)["reason"] == "governance_off"


def test_the_contract_binding_example_hashes_like_python_canonical_json():
    b = {
        "org": "0d6c1f7e-2b8a-4c3d-9e1f-5a6b7c8d9e0f",
        "device": "6f1c2a4e-0b7d-4c1e-9a55-3c2d1e0f9a8b",
        "instance": INST,
        "session": "ab" * 16,
        "channel": "mcp_gateway",
        "client": "claude_code",
        "server": "github",
        "serverVersion": "1.4.2",
        "tool": "delete_branch",
        "toolIdentity": "cd" * 32,
        "paramsHash": "ef" * 32,
        "target": "01" * 32,
        "policyRev": "2026-12-21.1",
        "ruleId": "g-destrutiva",
    }
    # o mesmo valor que o assinador confere (signer/tests/actions.rs BINDING_HASH)
    assert gp.binding_hash(b) == "bc9e01853d3d943de9d2ffc4d51f878f5d3b0b982769bb83c96aa7c9852c8ae5"
    assert gp.binding_valid(b)
    assert not gp.binding_valid({**b, "tool": "a b"})
    assert not gp.binding_valid({**b, "extra": None})
    assert gp.binding_valid({**b, "session": None, "target": None})


def test_v1_projection_and_delivery_per_announced_versions():
    doc = next(c for c in VECTORS if c["name"] == "valida_exemplo")["policy"]
    v1 = gp.project_v1(doc)
    assert v1["v"] == 1 and "governance" not in v1 and v1["defaults"] == doc["defaults"]
    gp.validate(v1)  # a projeção é uma v1 válida (o agente antigo a aceita)
    assert gp.announced_versions("1,2") == {1, 2}
    assert gp.announced_versions(" 1 , x, 2 ") == {1, 2}
    assert gp.announced_versions(None) == frozenset()
    to_v2 = gp.delivery_for(doc, gp.announced_versions("1,2"))
    assert (to_v2["version"], to_v2["governance"], to_v2["document"]) == (2, "applies", doc)
    to_v1 = gp.delivery_for(doc, gp.announced_versions("1"))
    assert (to_v1["version"], to_v1["governance"]) == (1, "not_applicable") and "governance" not in to_v1["document"]
    nothing = gp.delivery_for(doc, frozenset())
    assert (nothing["version"], nothing["document"]) == (None, None)
    assert gp.delivery_for(v1, gp.announced_versions("1"))["governance"] == "absent"


def test_errors_name_the_field_and_the_rules_view_carries_the_exception():
    doc = next(c for c in VECTORS if c["name"] == "valida_exemplo")["policy"]
    bad = json.loads(json.dumps(doc))
    bad["governance"]["rules"][1]["match"]["extra"] = 1
    with pytest.raises(gp.PolicyError) as err:
        gp.validate(bad)
    assert err.value.path == "governance.rules[1].match.extra"
    policy = gp.validate(doc)
    view = {r["id"]: r for r in gp.rules_view(policy, 1_798_000_000)}
    assert view["g-excecao"]["exception"]["owner"] == "ana.silva" and view["g-excecao"]["expired"] is False
    assert view["vencida"]["expired"] is True
    assert view["g-leitura"]["specificity"] == 2 + 4 + 8 + 1  # server + action + resource + channel
    assert gp.rule_approval(policy, "g-destrutiva") == {"ttl_s": 600, "four_eyes": True}
    assert gp.rule_approval(policy, None) == {"ttl_s": 900, "four_eyes": False}
    assert gp.rule_approval(policy, "nao-existe") is None
    # a política acima do teto é recusada inteira
    with pytest.raises(gp.PolicyError):
        gp.validate({**doc, "message": "x" * 600_000})
