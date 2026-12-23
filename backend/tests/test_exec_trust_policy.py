"""Política ``app_control`` v3 e a proposta do aprendizado, sem banco (fase 4B; contrato do agente
``docs/contratos/confianca-exec.md`` §4.1, §4.3 e §5).

* O esquema estrito do agente: ``exec_trust`` com os padrões, tetos e enumerações; os seletores ``script_sha256`` e
  ``provenance`` só na v3; exceções com vencimento obrigatório, quatro olhos na forma, de 1 a 4 aprovadores, até 64
  UIDs e id único entre regras e exceções. Qualquer desvio recusa a política inteira.
* A entrega: a v3 só a quem anuncia 3; a projeção v2/v1 aos demais, sem ``exec_trust`` e sem as regras com seletores
  da v3 (``dropped_rules``), e o estado ``not_applicable`` que a console mostra como cobertura reduzida.
* A proposta determinística (``learn-<12 hex>``): confiável → nada; ``inline`` → nada; com hash → ``sha256`` ou
  ``script_sha256``; sem hash → ``path`` fraca. O diff contra a vigente não repete o que já está coberto e não propõe
  permitir o que uma regra explícita bloqueia.

Dados fictícios.
"""

import copy
import hashlib
from typing import Any

import pytest

from openedr import ai_governance_policy as gp
from openedr import exec_trust as et

SHA_A = "a1" * 32
SHA_B = "b2" * 32
SHA_C = "c3" * 32


def _v3(**exec_trust: Any) -> dict[str, Any]:
    return {
        "v": 3,
        "rev": "2026-12-21.1",
        "mode": "enforce",
        "defaults": {"remote_access": "block"},
        "rules": [
            {"id": "r-build", "action": "allow", "match": {"sha256": SHA_A}, "label": "/opt/ci/bin/build"},
            {"id": "r-ops", "action": "allow", "match": {"path_prefix": "/srv/ops/scripts/"}},
        ],
        "exec_trust": exec_trust
        or {
            "profile": "strict",
            "hash": {"max_bytes": 67108864, "budget_ms": 100, "unavailable": "fallback", "background": True},
            "interpreters": {"subject": "script"},
            "trusted_installers": ["dpkg", "rpm"],
            "late": "report",
            "exceptions": [_exception()],
        },
    }


def _exception(**over: Any) -> dict[str, Any]:
    x = {
        "id": "x-42",
        "match": {"path": "/home/ana-ficticia/bin/relatorio"},
        "scope": {"uids": [1101]},
        "expires_at": "2026-12-28T00:00:00Z",
        "reason": "fechamento do mês (fictício)",
        "ticket": "CHG-1042",
        "requested_by": "ana@exemplo.test",
        "approved_by": ["seguranca@exemplo.test"],
    }
    x.update(over)
    return {k: v for k, v in x.items() if v is not None}


def test_the_contract_example_is_valid_and_defaults_apply():
    policy = gp.validate(_v3())
    assert policy.version == 3 and policy.governance is None
    t = policy.exec_trust
    assert t["profile"] == "strict" and t["trusted_installers"] == ["dpkg", "rpm"]
    assert t["exceptions"][0]["uids"] == [1101] and t["exceptions"][0]["approved_by"] == ["seguranca@exemplo.test"]
    bare = gp.validate({**_v3(), "exec_trust": {}}).exec_trust
    assert bare == {
        "profile": "standard",
        "hash": {"max_bytes": 64 * gp.MIB, "budget_ms": 100, "unavailable": "fallback", "background": True},
        "interpreters": {"subject": "script"},
        "trusted_installers": [],
        "late": "report",
        "exceptions": [],
    }
    # v3 sem exec_trust e com governance da v2: vale
    with_gov = {**_v3(), "governance": _gov()}
    with_gov.pop("exec_trust")
    assert gp.validate(with_gov).governance is not None


def _gov() -> dict[str, Any]:
    return {
        "mode": "audit",
        "unknown": {"hook": "audit", "mcp_gateway": "deny"},
        "contingency": {"hook": {"low": "allow", "high": "deny"}, "mcp_gateway": {"low": "deny", "high": "deny"}},
        "hold_s": 110,
        "approval": {"ttl_s": 900, "four_eyes": False},
        "servers": [],
        "tools": [],
        "rules": [],
    }


@pytest.mark.parametrize(
    ("path", "mutate"),
    [
        ("exec_trust.profile", lambda d: d["exec_trust"].update(profile="paranoid")),
        ("exec_trust.hash.max_bytes", lambda d: d["exec_trust"]["hash"].update(max_bytes=1024)),
        ("exec_trust.hash.max_bytes", lambda d: d["exec_trust"]["hash"].update(max_bytes=513 * gp.MIB)),
        ("exec_trust.hash.budget_ms", lambda d: d["exec_trust"]["hash"].update(budget_ms=0)),
        ("exec_trust.hash.budget_ms", lambda d: d["exec_trust"]["hash"].update(budget_ms=1001)),
        ("exec_trust.hash.unavailable", lambda d: d["exec_trust"]["hash"].update(unavailable="allow")),
        ("exec_trust.hash.background", lambda d: d["exec_trust"]["hash"].update(background="sim")),
        ("exec_trust.hash.extra", lambda d: d["exec_trust"]["hash"].update(extra=1)),
        ("exec_trust.interpreters.subject", lambda d: d["exec_trust"]["interpreters"].update(subject="inline")),
        (
            "exec_trust.trusted_installers[2]",
            lambda d: d["exec_trust"].update(trusted_installers=["dpkg", "rpm", "rpm"]),
        ),
        ("exec_trust.trusted_installers[0]", lambda d: d["exec_trust"].update(trusted_installers=["snap"])),
        ("exec_trust.late", lambda d: d["exec_trust"].update(late="kill")),
        ("exec_trust.learn", lambda d: d["exec_trust"].update(learn=True)),
        # exceções (§5)
        ("exec_trust.exceptions[0].expires_at", lambda d: d["exec_trust"]["exceptions"][0].pop("expires_at")),
        ("exec_trust.exceptions[0].expires_at", lambda d: d["exec_trust"]["exceptions"][0].update(expires_at="amanhã")),
        ("exec_trust.exceptions[0].reason", lambda d: d["exec_trust"]["exceptions"][0].update(reason="x" * 257)),
        ("exec_trust.exceptions[0].ticket", lambda d: d["exec_trust"]["exceptions"][0].update(ticket="T" * 65)),
        ("exec_trust.exceptions[0].requested_by", lambda d: d["exec_trust"]["exceptions"][0].pop("requested_by")),
        ("exec_trust.exceptions[0].approved_by", lambda d: d["exec_trust"]["exceptions"][0].update(approved_by=[])),
        (
            "exec_trust.exceptions[0].approved_by",
            lambda d: d["exec_trust"]["exceptions"][0].update(approved_by=["a", "b", "c", "d", "e"]),
        ),
        (
            "exec_trust.exceptions[0].approved_by[0]",
            lambda d: d["exec_trust"]["exceptions"][0].update(approved_by=["ana@exemplo.test"]),
        ),
        (
            "exec_trust.exceptions[0].approved_by[1]",
            lambda d: d["exec_trust"]["exceptions"][0].update(approved_by=["b@exemplo.test", "b@exemplo.test"]),
        ),
        ("exec_trust.exceptions[0].action", lambda d: d["exec_trust"]["exceptions"][0].update(action="block")),
        ("exec_trust.exceptions[0].match", lambda d: d["exec_trust"]["exceptions"][0].update(match={})),
        (
            "exec_trust.exceptions[0].scope.uids",
            lambda d: d["exec_trust"]["exceptions"][0].update(scope={"uids": list(range(65))}),
        ),
        (
            "exec_trust.exceptions[0].scope.uids[0]",
            lambda d: d["exec_trust"]["exceptions"][0].update(scope={"uids": [-1]}),
        ),
        ("exec_trust.exceptions[0].id", lambda d: d["exec_trust"]["exceptions"][0].update(id="x" * 65)),
        ("exec_trust.exceptions[0].id", lambda d: d["exec_trust"]["exceptions"][0].update(id="r-build")),
        (
            "exec_trust.exceptions[1].id",
            lambda d: d["exec_trust"]["exceptions"].append(copy.deepcopy(d["exec_trust"]["exceptions"][0])),
        ),
        (
            "exec_trust.exceptions[0].match.provenance",
            lambda d: d["exec_trust"]["exceptions"][0].update(match={"provenance": "installer:snap"}),
        ),
        (
            "exec_trust.exceptions",
            lambda d: d["exec_trust"].update(exceptions=[_exception(id=f"x{i}") for i in range(1025)]),
        ),
        ("rules[0].match.script_sha256", lambda d: d["rules"][0]["match"].update(script_sha256="XYZ")),
    ],
)
def test_the_strict_schema_refuses_the_whole_policy(path, mutate):
    doc = _v3()
    mutate(doc)
    with pytest.raises(gp.PolicyError) as exc:
        gp.validate(doc)
    assert exc.value.path == path, exc.value


def test_v3_selectors_only_in_v3():
    v1 = {
        "v": 1,
        "rev": "r1",
        "mode": "enforce",
        "rules": [{"id": "a", "action": "allow", "match": {"provenance": "trusted_base"}}],
    }
    with pytest.raises(gp.PolicyError) as exc:
        gp.validate(v1)
    assert exc.value.path == "rules[0].match.provenance" and "v3" in exc.value.message
    v1["rules"][0]["match"] = {"script_sha256": SHA_B}
    with pytest.raises(gp.PolicyError):
        gp.validate(v1)
    v1["v"], v1["governance"] = 2, _gov()
    with pytest.raises(gp.PolicyError):
        gp.validate(v1)
    v1["v"] = 3
    assert gp.validate(v1).version == 3
    for prov in ("trusted_base", "installer", "installer:dpkg", "installer:pacman"):
        v1["rules"][0]["match"] = {"provenance": prov}
        gp.validate(v1)
    # exec_trust na v1/v2 é campo desconhecido
    with pytest.raises(gp.PolicyError) as exc:
        gp.validate({"v": 1, "rev": "r1", "mode": "enforce", "exec_trust": {}})
    assert exc.value.path == "app_control.exec_trust"
    with pytest.raises(gp.PolicyError) as exc:
        gp.validate({"v": 4, "rev": "r1", "mode": "enforce"})
    assert exc.value.path == "v"


def test_delivery_v3_only_to_who_announces_3_and_the_projection_loses_exec_trust():
    doc = _v3()
    doc["governance"] = _gov()
    doc["rules"].append({"id": "r-script", "action": "allow", "match": {"script_sha256": SHA_B}})
    doc["rules"].append({"id": "r-base", "action": "block", "match": {"provenance": "installer:rpm"}})
    gp.validate(doc)

    to_v3 = gp.delivery_for(doc, gp.announced_versions("1,2,3"))
    assert (to_v3["version"], to_v3["exec_trust"], to_v3["governance"], to_v3["dropped_rules"]) == (
        3,
        "applies",
        "applies",
        [],
    )
    assert to_v3["document"] is doc

    to_v2 = gp.delivery_for(doc, gp.announced_versions("1,2"))
    assert (to_v2["version"], to_v2["exec_trust"], to_v2["governance"]) == (2, "not_applicable", "applies")
    assert to_v2["dropped_rules"] == ["r-script", "r-base"]
    assert "exec_trust" not in to_v2["document"] and to_v2["document"]["v"] == 2
    assert [r["id"] for r in to_v2["document"]["rules"]] == ["r-build", "r-ops"]
    assert gp.validate(to_v2["document"]).version == 2, "a projeção passa no esquema de quem a recebe"

    to_v1 = gp.delivery_for(doc, gp.announced_versions("1"))
    assert (to_v1["version"], to_v1["exec_trust"], to_v1["governance"]) == (1, "not_applicable", "not_applicable")
    assert gp.validate(to_v1["document"]).version == 1 and "governance" not in to_v1["document"]

    nothing = gp.delivery_for(doc, frozenset())
    assert nothing["document"] is None and nothing["exec_trust"] == "not_applicable"

    # v3 sem governance a quem anuncia só 1,2: vai a v1 (a v2 exige governance)
    plain = _v3()
    assert gp.delivery_for(plain, gp.announced_versions("1,2"))["version"] == 1
    # v2 a quem anuncia 3: segue v2, sem exec_trust
    v2 = {"v": 2, "rev": "r2", "mode": "enforce", "governance": _gov()}
    d = gp.delivery_for(v2, gp.announced_versions("1,2,3"))
    assert (d["version"], d["exec_trust"]) == (2, "absent")


def test_the_view_shows_expired_exceptions():
    policy = gp.validate(_v3())
    view = gp.exec_trust_view(policy, gp.parse_utc("2026-12-27T23:59:59Z"))
    assert view["exceptions"][0]["expired"] is False
    view = gp.exec_trust_view(policy, gp.parse_utc("2026-12-28T00:00:00Z"))
    assert view["exceptions"][0]["expired"] is True


# ----------------------------------------------------------------------------- proposta (§4.3)


def _subject(**over: Any) -> dict[str, Any]:
    s = {"key": f"sha256:{SHA_B}", "kind": "exec", "path": "/opt/ficticia/bin/coletor", "sha256": SHA_B}
    s.update({"provenance": "none", "devices": 1, "exec_count": 3})
    s.update(over)
    return s


def test_the_proposal_is_deterministic_and_matches_the_contract():
    exec_rule = et.propose(_subject())
    assert exec_rule["proposed"] == "sha256" and exec_rule["rule"] == {
        "id": f"learn-{SHA_B[:12]}",
        "action": "allow",
        "match": {"sha256": SHA_B},
        "label": "/opt/ficticia/bin/coletor",
    }
    script = et.propose(_subject(kind="script", path="/srv/ficticio/rotina.py", sha256=SHA_C))
    assert script["proposed"] == "script_sha256" and script["match"] == {"script_sha256": SHA_C}
    no_hash = et.propose(_subject(sha256="", key="path:/opt/ficticia/bin/grande"))
    path_id = hashlib.sha256(b"/opt/ficticia/bin/coletor").hexdigest()[:12]
    assert no_hash["proposed"] == "path" and no_hash["weak"] is True and no_hash["rule"]["id"] == f"learn-{path_id}"
    assert et.propose(_subject(kind="inline", sha256="", path=""))["rule"] is None
    for prov in ("trusted_base", "installer:dpkg"):
        assert et.propose(_subject(provenance=prov))["proposed"] == "none"
    long_path = "/opt/" + "d" * 400
    assert len(et.propose(_subject(path=long_path))["rule"]["label"].encode()) <= 256
    assert et.propose(_subject()) == et.propose(_subject()), "mesma entrada, mesma proposta"


def test_build_proposal_adds_strict_and_learned_rules_with_a_diff():
    current = _v3()
    current["exec_trust"] = {"profile": "learning"}
    current["rules"].append({"id": "r-proibido", "action": "block", "match": {"sha256": SHA_C}})
    subjects = [
        _subject(),  # novo
        _subject(key=f"sha256:{SHA_A}", sha256=SHA_A, path="/opt/ci/bin/build"),  # já coberto por r-build
        _subject(key=f"sha256:{SHA_C}", sha256=SHA_C, path="/tmp/proibido"),  # bloqueado por regra explícita
        _subject(key="path:/opt/ficticia/bin/sem-hash", sha256="", path="/opt/ficticia/bin/sem-hash"),  # fraca
        _subject(key="inline:python3", kind="inline", sha256="", path=""),
        _subject(key="sha256:" + "d4" * 32, sha256="d4" * 32, provenance="trusted_base", path="/usr/bin/ls"),
    ]
    entries = [_exception()]
    doc, diff = et.build_proposal(current, subjects, entries)
    assert doc["v"] == 3 and doc["exec_trust"]["profile"] == "strict" and doc["exec_trust"]["exceptions"] == entries
    assert [a["id"] for a in diff["added"]] == [
        f"learn-{SHA_B[:12]}",
        et.learn_id("/opt/ficticia/bin/sem-hash"),
    ]
    assert diff["weak"] == 1 and diff["profile"] == {"from": "learning", "to": "strict"}
    assert [s["rule_id"] for s in diff["skipped"]["covered"]] == ["r-build"]
    assert [s["rule_id"] for s in diff["skipped"]["conflict"]] == ["r-proibido"]
    assert len(diff["skipped"]["inline"]) == 1 and len(diff["skipped"]["trusted"]) == 1
    assert diff["rules_before"] == 3 and diff["rules_after"] == 5
    doc["rev"] = "2026-12-21.estrito-1"
    assert gp.validate(doc).exec_trust["profile"] == "strict"
    # sem as fracas
    _, strong = et.build_proposal(current, subjects, entries, include_weak=False)
    assert [a["id"] for a in strong["added"]] == [f"learn-{SHA_B[:12]}"]
    assert len(strong["skipped"]["weak_excluded"]) == 1
    # a ordem de chegada não muda o documento
    again, _ = et.build_proposal(current, list(reversed(subjects)), entries)
    again["rev"] = doc["rev"]
    assert again == doc


def test_aggregate_folds_hosts_and_flags_divergence():
    base = {
        "kind": "exec",
        "path": "/opt/ficticia/bin/coletor",
        "sha256": SHA_B,
        "provenance": "none",
        "uids": [1000],
        "first_seen": "2026-12-10T00:00:00Z",
        "last_seen": "2026-12-12T00:00:00Z",
        "exec_count": 2,
        "would_block_count": 2,
        "agent_proposed": "sha256",
        "agent_match": {"sha256": SHA_B},
    }
    rows = [
        {**base, "device_id": "d1", "key": f"sha256:{SHA_B}"},
        {**base, "device_id": "d2", "key": f"sha256:{SHA_B}", "uids": [1001], "last_seen": "2026-12-15T00:00:00Z"},
        {**base, "device_id": "d1", "key": "path:/x", "sha256": "", "path": "/x", "agent_proposed": "sha256"},
    ]
    subjects = {s["key"]: s for s in et.aggregate(rows)}
    s = subjects[f"sha256:{SHA_B}"]
    assert (s["devices"], s["exec_count"], s["uids"], s["last_seen"]) == (2, 4, [1000, 1001], "2026-12-15T00:00:00Z")
    assert s["divergent"] is False and s["proposal"]["proposed"] == "sha256"
    assert subjects["path:/x"]["divergent"] is True, "o agente propôs sha256 sem hash: a plataforma aponta"
