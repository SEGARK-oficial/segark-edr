"""Promotion of behavioural rules to alert from the shadow measurement (``policy.promotion``,
``routes_behavior_policy``) and the response latch and permissions as risky changes (``types.risky_changes``)."""

import copy
import json
import time
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from openedr.db import session_scope
from openedr.models import AuditEvent
from openedr.policy import behavior as policy_behavior
from openedr.policy import promotion, shadow_measure
from openedr.policy import types as T
from tests.conftest import (
    auth,
    enroll,
    feed_request,
    login,
    make_enrollment_token,
    make_tenant,
    make_user,
    promoted_version,
)
from tests.test_behavior import AGENT_ELEMENT_ATTRS, observation
from tests.test_policies import ALL_KINDS, status_xml

PACK = "builtin:3f1a9c0e77b2"  # tests.test_behavior.STATUS_ATTRS


def _rule(rule_id: str, version: int = 1, eligible: bool = True, **extra: Any) -> dict[str, Any]:
    reasons = [] if eligible else ["observações/host/dia 0.5000 > 0.02"]
    return {
        "id": rule_id,
        "titulo": f"Regra {rule_id}",
        "versao_pacote": version,
        "status": "experimental",
        "gravidade": "high",
        "confianca": "medium",
        "tecnicas": ["T1105"],
        "observacoes": 0 if eligible else 35,
        "hosts_distintos": 0 if eligible else 6,
        "obs_por_host_dia": 0.0 if eligible else 0.5,
        "por_dia": {} if eligible else {"2026-11-10": 5},
        "por_host": {} if eligible else {"dev-aaaaaaaaaaaa": 30, "dev-bbbbbbbbbbbb": 5},
        "versao_observada": None,
        "processos_top": [] if eligible else [{"processo": "/usr/bin/backup", "observacoes": 30}],
        "processos_amostra": False,
        "laboratorio": {"executados": 2, "detectados": 2, "taxa": 1.0, "execucoes": ["lab-1"]},
        "revisao": {"versao": version, "revisor": "ana", "data": "2026-11-10", "nota": "conferida"},
        "ja_promovida": False,
        "promocao": {"elegivel": eligible, "motivos_recusa": reasons},
        **extra,
    }


def report(rules: list[dict[str, Any]] | None = None, *, ate: str | None = None, **extra: Any) -> dict[str, Any]:
    """A ``sombra.json`` as ``medir.py analyze`` writes it (agent repository, ci/eficacia/sombra/medir.py)."""
    rules = (
        rules
        if rules is not None
        else [_rule("OEDR-BHV-0101"), _rule("OEDR-BHV-0102", 2), _rule("OEDR-BHV-0103", eligible=False)]
    )
    eligible = [r for r in rules if r["promocao"]["elegivel"]]
    end = ate or (datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)).strftime("%Y-%m-%dT%H:%M:%SZ")
    proposal = None
    if eligible:
        proposal = {
            "v": 2,
            "mode": "shadow",
            "disabled_rules": [],
            "rules": {r["id"]: {"mode": "alert", "version": r["versao_pacote"]} for r in eligible},
        }
    return {
        "formato": 1,
        "tipo": "medicao-sombra",
        "plataforma": "linux",
        "janela": {"desde": "2026-11-10T00:00:00Z", "ate": end, "dias": 7.0},
        "pacote_referencia": PACK,
        "dados_completos": True,
        "dias": [],
        "hosts": {"selecionados": 12, "saudaveis_em_sombra": 11, "host_dias": 77.0, "lista": [{"host": "web-1"}]},
        "regras": rules,
        "nunca_dispararam": [r["id"] for r in eligible],
        # the platform's embedded criteria (medir.py without --criterios): a looser bar is refused on import
        "criterios": shadow_measure.load_criteria(),
        "recusas_globais": [],
        "promovidas_na_proposta": [r["id"] for r in eligible],
        "proposta": proposal,
        "limitacoes": ["o <behavior/> é o do ÚLTIMO status"],
        **extra,
    }


def text(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


# ------------------------------------------------------------------------------ the report (pure)


def test_a_medir_report_is_read_with_its_evidence():
    parsed = promotion.parse_report(text(report()))
    assert parsed.promovidas_na_proposta == ["OEDR-BHV-0101", "OEDR-BHV-0102"]
    out = promotion.evaluate(parsed, {"v": 1, "mode": "shadow", "disabled_rules": []}, {}, Counter({PACK: 3}))
    assert out["global_blockers"] == [] and out["warnings"] == []
    first, second, third = out["rules"]
    assert (first["id"], first["proposed"], first["acceptable"], first["version"]) == ("OEDR-BHV-0101", True, True, 1)
    assert second["version"] == 2 and second["laboratory"]["detectados"] == 2 and second["review"]["revisor"] == "ana"
    assert third["proposed"] is False and third["acceptable"] is False
    assert third["refusal_reasons"] == ["observações/host/dia 0.5000 > 0.02"]
    assert third["top_hosts"][0] == {"host": "dev-aaaaaaaaaaaa", "observations": 30}
    # no observation of a proposed rule: the platform cannot check the version, and says so
    assert "não confere a versão" in first["notes"][0]


def _inconsistent() -> list[tuple[dict[str, Any], str]]:
    base = report()
    pinned = copy.deepcopy(base)
    pinned["proposta"]["rules"]["OEDR-BHV-0102"]["version"] = 1
    missing = copy.deepcopy(base)
    missing["promovidas_na_proposta"] = ["OEDR-BHV-0101"]
    reasons = copy.deepcopy(base)
    reasons["regras"][0]["promocao"]["motivos_recusa"] = ["x"]
    global_refusal = copy.deepcopy(base)
    global_refusal["recusas_globais"] = ["janela de 3 dia(s) < 7"]
    no_proposal = copy.deepcopy(base)
    no_proposal["proposta"] = None
    foreign = copy.deepcopy(base)
    foreign["proposta"]["surprise"] = 1
    boolean = copy.deepcopy(base)
    boolean["formato"] = True
    bad_id = copy.deepcopy(base)
    bad_id["regras"][2]["id"] = "OEDR-BHV-1"
    repeated = copy.deepcopy(base)
    repeated["regras"].append(copy.deepcopy(repeated["regras"][2]))
    return [
        (pinned, "not pinned to alert in v2"),
        (missing, "differs from the eligible rules"),
        (reasons, "eligible with a refusal reason"),
        (global_refusal, "despite a global refusal"),
        (no_proposal, "proposta must exist"),
        (foreign, "not a valid behavior chunk"),
        (boolean, "formato"),
        (bad_id, "OEDR-BHV-NNNN"),
        (repeated, "repeated id"),
    ]


@pytest.mark.parametrize(("doc", "why"), _inconsistent())
def test_an_inconsistent_report_is_refused(doc, why):
    with pytest.raises(promotion.PromotionError, match=why):
        promotion.parse_report(text(doc))


def test_the_bare_proposal_and_other_files_are_refused():
    with pytest.raises(promotion.PromotionError, match="sem evidência"):
        promotion.parse_report(text(report()["proposta"]))
    with pytest.raises(promotion.PromotionError, match="tipo medicao-sombra"):
        promotion.parse_report(text({"formato": 1, "tipo": "medicao-laboratorio-art"}))
    with pytest.raises(promotion.PromotionError, match="JSON"):
        promotion.parse_report("{")
    with pytest.raises(promotion.PromotionError, match="MiB"):
        promotion.parse_report(" " * (promotion.MAX_REPORT_BYTES + 1))


def _criteria(**changes: Any) -> dict[str, Any]:
    """The embedded criteria with ``changes`` (``saude_host__key`` for a host-health limit; ``None`` drops a key)."""
    crit = copy.deepcopy(shadow_measure.load_criteria())
    for key, value in changes.items():
        where, name = (crit["saude_host"], key.split("__", 1)[1]) if key.startswith("saude_host__") else (crit, key)
        if value is None:
            where.pop(name)
        else:
            where[name] = value
    return crit


LAXER = [
    # minima: the imported value must be >= the embedded one
    ({"janela_min_dias": 1}, "janela_min_dias: 1 < 7"),
    ({"hosts_min": 1}, "hosts_min: 1 < 10"),
    ({"taxa_laboratorio_min": 0.5}, "taxa_laboratorio_min: 0.5 < 1.0"),
    # maxima: the imported value must be <= the embedded one
    ({"obs_por_host_dia_max": 0.5}, "obs_por_host_dia_max: 0.5 > 0.02"),
    ({"hosts_distintos_max": 50}, "hosts_distintos_max: 50 > 2"),
    ({"saude_host__engine_failures_max": 3}, "saude_host.engine_failures_max: 3 > 0"),
    ({"saude_host__fracao_descartes_fila_max": 0.5}, "saude_host.fracao_descartes_fila_max: 0.5 > 0.001"),
    ({"saude_host__observacoes_descartadas_max": 9}, "saude_host.observacoes_descartadas_max: 9 > 0"),
    # requirements: true when the embedded one is true
    ({"exigir_deteccao_laboratorio": False}, "exigir_deteccao_laboratorio: false"),
    ({"exigir_revisao_para_experimental": False}, "exigir_revisao_para_experimental: false"),
    ({"laboratorio_mesmo_pacote": False}, "laboratorio_mesmo_pacote: false"),
    # allowed values: a subset of the embedded ones
    ({"confianca_permitida": ["low", "medium", "high"]}, "confianca_permitida: permite ['low']"),
    # missing, unknown or of another type: refused, never guessed
    ({"hosts_min": None}, "hosts_min: ausente"),
    ({"saude_host__engine_failures_max": None}, "saude_host.engine_failures_max: ausente"),
    ({"limiar_novo": 3}, "limiar_novo: campo desconhecido"),
    ({"janela_min_dias": True}, "janela_min_dias: True não é um número"),
    ({"hosts_min": "10"}, "hosts_min: '10' não é um número"),
    # NaN compares false both ways: it would look strict and then refuse nothing
    ({"obs_por_host_dia_max": float("nan")}, "obs_por_host_dia_max: nan não é um número finito"),
    ({"janela_min_dias": float("nan")}, "janela_min_dias: nan não é um número finito"),
    ({"hosts_distintos_max": float("inf")}, "hosts_distintos_max: inf não é um número finito"),
    ({"exigir_deteccao_laboratorio": 1}, "exigir_deteccao_laboratorio: 1 não é verdadeiro/falso"),
    ({"confianca_permitida": "medium"}, "confianca_permitida: 'medium' não é uma lista"),
    ({"saude_host": 0}, "saude_host: deve ser um objeto"),
    ({"formato": 2}, "formato: 2"),
]


@pytest.mark.parametrize(("changes", "why"), LAXER)
def test_a_report_measured_with_looser_criteria_is_refused(changes, why):
    doc = report(criterios=_criteria(**changes))
    with pytest.raises(promotion.PromotionError, match="mais frouxos") as exc:
        promotion.parse_report(text(doc))
    assert why in str(exc.value)


def test_every_looser_field_is_listed_and_absent_criteria_are_refused():
    doc = report(criterios=_criteria(janela_min_dias=1, hosts_min=1, laboratorio_mesmo_pacote=False))
    with pytest.raises(promotion.PromotionError) as exc:
        promotion.parse_report(text(doc))
    message = str(exc.value)
    assert all(f in message for f in ("janela_min_dias: 1 < 7", "hosts_min: 1 < 10", "laboratorio_mesmo_pacote"))
    without = report()
    del without["criterios"]
    with pytest.raises(promotion.PromotionError, match="criterios: ausentes"):
        promotion.parse_report(text(without))


def test_stricter_criteria_are_accepted():
    stricter = _criteria(
        janela_min_dias=14,
        hosts_min=50,
        taxa_laboratorio_min=1.0,
        obs_por_host_dia_max=0.0,
        hosts_distintos_max=0,
        confianca_permitida=["high"],
        saude_host__fracao_descartes_fila_max=0.0,
        descricao="critério da empresa, mais estrito que o padrão",
    )
    assert promotion.laxer_criteria(stricter) == []
    assert promotion.parse_report(text(report(criterios=stricter))).criterios == stricter
    # a requirement the platform does not make may be false or true on import
    relaxed_platform = _criteria(exigir_revisao_para_experimental=False)
    assert promotion.laxer_criteria(_criteria(exigir_revisao_para_experimental=False), relaxed_platform) == []
    assert promotion.laxer_criteria(_criteria(), relaxed_platform) == []


def test_every_embedded_criterion_has_a_direction_and_an_unclassified_one_fails_closed():
    embedded = shadow_measure.load_criteria()
    keys = {k for k in shadow_measure.CRITERIA_KEYS if k not in ("formato", "descricao", "saude_host")}
    keys |= {f"saude_host.{k}" for k in shadow_measure.HEALTH_KEYS}
    assert set(promotion.CRITERIA_DIRECTIONS) == keys
    assert {k for k in promotion._flatten_criteria(embedded) if k not in ("formato", "descricao")} == keys
    future = {**embedded, "novo_limite": 3}
    assert promotion.laxer_criteria({**embedded, "novo_limite": 3}, future) == [
        "novo_limite: a plataforma não sabe comparar este critério"
    ]


def test_the_platform_checks_block_or_flag_a_rule():
    parsed = promotion.parse_report(text(report(ate="2026-10-01T00:00:00Z")))
    current = {
        "v": 2,
        "mode": "shadow",
        "disabled_rules": ["OEDR-BHV-0102"],
        "rules": {"OEDR-BHV-0101": {"mode": "alert", "version": 1}},
    }
    now = datetime(2026, 11, 18, tzinfo=UTC)
    out = promotion.evaluate(parsed, current, {"OEDR-BHV-0102": 3}, Counter({"builtin:000000000000": 2}), now)
    rules = {r["id"]: r for r in out["rules"]}
    assert rules["OEDR-BHV-0101"]["blockers"] == ["a regra já está em alerta na v1 nesta política"]
    blockers = rules["OEDR-BHV-0102"]["blockers"]
    assert "a frota informa a regra na v3" in blockers[0] and "kill-switch" in blockers[1]
    assert not any(r["acceptable"] for r in out["rules"])
    assert any("nenhum dispositivo informa o pacote medido" in w for w in out["warnings"])
    assert any("terminou há 48 dias" in w for w in out["warnings"])
    # the engine off blocks every rule; the data lake down only flags
    off = promotion.evaluate(parsed, {"v": 1, "mode": "off"}, None, Counter(), now)
    assert off["global_blockers"] and all(
        off["global_blockers"][0] in r["blockers"] for r in off["rules"] if r["proposed"]
    )
    assert any("Data Lake não respondeu" in w for w in off["warnings"])
    windows = promotion.evaluate(
        promotion.parse_report(text(report(plataforma="windows"))), {"mode": "shadow"}, {}, Counter(), now
    )
    # the Windows agent reads the behaviour policy v1/v2 (behaviorPolicyVersions="1,2"): no special warning any more
    assert not any("Windows" in w for w in windows["warnings"])


def test_a_rule_in_alert_in_another_version_moves_and_loses_its_permission():
    parsed = promotion.parse_report(text(report()))
    current = {
        "v": 3,
        "mode": "shadow",
        "rules": {"OEDR-BHV-0102": {"mode": "alert", "version": 1, "response": ["kill_process"]}},
    }
    out = promotion.evaluate(parsed, current, {"OEDR-BHV-0102": 2}, Counter({PACK: 1}))
    rule = next(r for r in out["rules"] if r["id"] == "OEDR-BHV-0102")
    assert rule["acceptable"] and "perde a permissão de resposta" in rule["notes"][0]
    base = {"behavior": current, "flags": {"x": True}}
    built = promotion.build(base, {"OEDR-BHV-0102": 2, "OEDR-BHV-0101": 1})
    assert built["behavior"]["rules"] == {
        "OEDR-BHV-0101": {"mode": "alert", "version": 1},
        "OEDR-BHV-0102": {"mode": "alert", "version": 2},
    }
    assert built["behavior"]["mode"] == "shadow" and built["flags"] == {"x": True}
    assert base["behavior"]["rules"]["OEDR-BHV-0102"]["version"] == 1, "the base is not changed"
    assert promotion.rules_diff(base, built) == [
        {"rule": "OEDR-BHV-0101", "before": None, "after": {"mode": "alert", "version": 1}},
        {
            "rule": "OEDR-BHV-0102",
            "before": {"mode": "alert", "version": 1, "response": ["kill_process"]},
            "after": {"mode": "alert", "version": 2},
        },
    ]


# ------------------------------------------------------------------------------ risky changes (pure)


def _tp(behavior_section: dict[str, Any]) -> dict[str, Any]:
    return T.normalise_content("threat_protection", {"behavior": behavior_section})


ALERT = {"OEDR-BHV-0101": {"mode": "alert", "version": 1}}
PERMITTED = {"OEDR-BHV-0101": {"mode": "alert", "version": 1, "response": ["kill_process"]}}


def _paths(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    return [".".join(c["path"]) for c in T.risky_changes("threat_protection", before, after)]


def test_the_response_latch_dry_run_and_permissions_are_risky():
    shadow = _tp({"v": 1, "mode": "shadow"})
    latch = _tp({"v": 3, "mode": "shadow", "response": {"enabled": True, "dry_run": True, "max_per_min": 5}})
    live = _tp({"v": 3, "mode": "shadow", "response": {"enabled": True, "dry_run": False, "max_per_min": 5}})
    granted = _tp({"v": 3, "mode": "shadow", "rules": PERMITTED})
    assert _paths(shadow, latch) == ["behavior.response.enabled"]
    assert _paths(latch, live) == ["behavior.response.dry_run"]
    assert _paths(shadow, live) == ["behavior.response.enabled", "behavior.response.dry_run"]
    change = T.risky_changes("threat_protection", _tp({"v": 2, "mode": "shadow", "rules": ALERT}), granted)
    assert change == [
        {
            "path": ["behavior", "rules", "OEDR-BHV-0101", "response"],
            "label": "Permissão de resposta automática da regra OEDR-BHV-0101 v1",
            "before": [],
            "after": ["kill_process"],
        }
    ]
    # the same permission kept is not a change; the rule moving to another version is promoted and gains it anew
    assert _paths(granted, granted) == []
    moved = _tp({"v": 3, "mode": "shadow", "rules": {"OEDR-BHV-0101": {**PERMITTED["OEDR-BHV-0101"], "version": 2}}})
    assert _paths(granted, moved) == ["behavior.rules.OEDR-BHV-0101.mode", "behavior.rules.OEDR-BHV-0101.response"]
    # narrowing the response is never risky, nor lowering a rule's mode
    for before, after in ((live, shadow), (latch, shadow), (granted, shadow)):
        assert _paths(before, after) == []
    # another policy type never looks at a behavior section
    assert T.risky_changes("exclusions", None, T.recommended("exclusions")) == []


def test_raising_a_rule_to_alert_is_risky_and_lowering_it_is_not():
    shadow = _tp({"v": 1, "mode": "shadow"})
    alert = _tp({"v": 2, "mode": "shadow", "rules": ALERT})
    (change,) = T.risky_changes("threat_protection", shadow, alert)
    assert change == {
        "path": ["behavior", "rules", "OEDR-BHV-0101", "mode"],
        "label": "Regra comportamental OEDR-BHV-0101 v1 passa a alertar (promoção a alerta)",
        "before": None,
        "after": {"mode": "alert", "version": 1},
    }
    in_shadow = _tp({"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0101": {"mode": "shadow", "version": 1}}})
    assert _paths(in_shadow, alert) == ["behavior.rules.OEDR-BHV-0101.mode"]
    assert T.risky_changes("threat_protection", in_shadow, alert)[0]["before"] == {"mode": "shadow", "version": 1}
    # another version of the rule is another promotion; the same one kept, lowered or killed is not
    assert _paths(alert, _tp({"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0101": {"mode": "alert", "version": 2}}}))
    assert _paths(alert, alert) == []
    assert _paths(alert, in_shadow) == [] and _paths(alert, shadow) == []
    assert _paths(alert, _tp({"v": 2, "mode": "shadow", "rules": ALERT, "disabled_rules": ["OEDR-BHV-0101"]})) == []


def _section(rules: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    return {"v": 2, "mode": "shadow", "disabled_rules": [], **({"rules": rules} if rules else {}), **extra}


def test_elevations_only_the_promotion_raises_a_rule():
    published = _section(ALERT)
    nothing = promotion.elevations([published], published, published)
    assert nothing == []
    # up from absent, off or shadow, or to a version never promoted: refused
    for before in (None, {"mode": "off", "version": 1}, {"mode": "shadow", "version": 1}):
        start = _section({"OEDR-BHV-0102": before} if before else None)
        raised = promotion.elevations([start], start, _section({"OEDR-BHV-0102": {"mode": "alert", "version": 1}}))
        assert raised == ["OEDR-BHV-0102: alert in v1 (the policy does not have it in alert in this version)"]
    moved = _section({"OEDR-BHV-0101": {"mode": "alert", "version": 2}})
    assert promotion.elevations([published], published, moved) == [
        "OEDR-BHV-0101: alert in v2 (the policy does not have it in alert in this version)"
    ]
    # down, the kill-switch and the engine mode are free
    for after in (
        _section({"OEDR-BHV-0101": {"mode": "shadow", "version": 1}}),
        _section({"OEDR-BHV-0101": {"mode": "off", "version": 1}}),
        _section(),
        _section(ALERT, disabled_rules=["OEDR-BHV-0101"]),
        {**_section(ALERT), "mode": "off"},
    ):
        assert promotion.elevations([published], published, after) == []
    # a rule the promotion put in alert in the latest (draft) version may be kept while that draft is edited
    draft = _section({**ALERT, "OEDR-BHV-0102": {"mode": "alert", "version": 2}})
    assert promotion.elevations([published, draft], published, draft) == []
    # the response: only on a rule in alert in that version in the content in force
    assert promotion.elevations([published], published, _section(PERMITTED)) == []
    with_response = _section({**ALERT, "OEDR-BHV-0102": {"mode": "alert", "version": 2, "response": ["kill_process"]}})
    assert promotion.elevations([published, draft], published, with_response) == [
        "OEDR-BHV-0102: response permission in v2 (the rule is not in alert in this version in the published content)"
    ]
    assert len(promotion.elevations([_section()], _section(), _section(PERMITTED))) == 2


def test_the_audit_diff_carries_the_rules_and_the_latch():
    shadow = _tp({"v": 1, "mode": "shadow"})
    after = _tp({"v": 3, "mode": "shadow", "rules": PERMITTED, "response": {"enabled": True}})
    diff = {d["path"]: d for d in T.audit_diff("threat_protection", shadow, after)}
    assert diff["behavior.response"]["after"] == {"enabled": True, "dry_run": True, "max_per_min": 5}
    assert diff["behavior.rules"]["changed"] == [
        {"rule": "OEDR-BHV-0101", "before": None, "after": PERMITTED["OEDR-BHV-0101"]}
    ]
    assert diff["behavior.rules"]["changed_count"] == 1


# ------------------------------------------------------------------------------ API


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="host-1")
    return {
        "tenant": tenant,
        "device": device,
        "a1": login(api, make_user(tenant, "admin")[1]),
        "a2": login(api, make_user(tenant, "admin")[1]),
        "a3": login(api, make_user(tenant, "admin")[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
        "viewer": login(api, make_user(tenant, "viewer")[1]),
    }


def _status(gw, device: dict[str, Any], attrs: str = AGENT_ELEMENT_ATTRS, versions: str = "1,2,3") -> None:
    xml = status_xml(device, f"{ALL_KINDS},behavior", extra=f' behaviorPolicyVersions="{versions}"').replace(
        "</cs:computerStatus>", f"<behavior {attrs}/></cs:computerStatus>"
    )
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text


def _policy(api, org, behavior_section: dict[str, Any] | None = None) -> dict[str, Any]:
    """A threat protection policy for the device, published with the shadow on (v2)."""
    r = api.post(
        "/api/policies",
        json={"name": f"tp-{uuid.uuid4().hex[:6]}", "type": "threat_protection"},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 201, r.text
    p = r.json()
    r = api.put(
        f"/api/policies/{p['id']}/targets",
        json={"targets": [{"type": "device", "value": org["device"]["device_id"]}]},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 200, r.text
    section = behavior_section or {"v": 1, "mode": "shadow", "disabled_rules": []}
    content = {**_published(api, org, p["id"]), "behavior": section}
    if policy_behavior.promoted(section):
        # a rule already in alert: written as the promotion writes it (the generic route refuses to promote)
        number = promoted_version(p["id"], content)
    else:
        number = _new_version(api, org["a1"], p["id"], content)["version"]
    assert _publish(api, org["a1"], p["id"], number).status_code == 200
    return p


def _detail(api, org, policy_id: str) -> dict[str, Any]:
    r = api.get(f"/api/policies/{policy_id}", headers=auth(org["a1"]))
    assert r.status_code == 200, r.text
    return r.json()


def _published(api, org, policy_id: str) -> dict[str, Any]:
    detail = _detail(api, org, policy_id)
    number = detail["published_version"] or detail["latest_version"]
    return next(v["content"] for v in detail["versions"] if v["version"] == number)


def _new_version(api, token, policy_id: str, content: dict[str, Any], note: str = "change") -> dict[str, Any]:
    r = api.post(f"/api/policies/{policy_id}/versions", json={"content": content, "note": note}, headers=auth(token))
    assert r.status_code == 201, r.text
    return r.json()


def _publish(api, token, policy_id: str, number: int):
    return api.post(f"/api/policies/{policy_id}/versions/{number}/publish", headers=auth(token))


def _preview(api, token, policy_id: str, doc: str, accepted: list[str] | None = None):
    return api.post(
        f"/api/policies/{policy_id}/behavior/promotion/preview",
        json={"report": doc, "accepted": accepted or []},
        headers=auth(token),
    )


def _apply(api, token, policy_id: str, doc: str, preview: dict[str, Any], **body: Any):
    payload = {
        "report": doc,
        "sha256": preview["sha256"],
        "base_version": preview["base_version"],
        "accepted": ["OEDR-BHV-0101"],
        "refusals": {"OEDR-BHV-0102": "esperar a revisão do time de Linux"},
        "note": "Promoção OEDR-BHV-0101 v1 (sombra de 7 dias)",
        "confirm": True,
        **body,
    }
    return api.post(f"/api/policies/{policy_id}/behavior/promotion", json=payload, headers=auth(token))


def _audit(tenant: uuid.UUID, action: str) -> list[dict[str, Any]]:
    with session_scope() as db:
        return list(
            db.execute(
                select(AuditEvent.detail).where(AuditEvent.tenant_id == tenant, AuditEvent.action == action)
            ).scalars()
        )


def test_the_preview_shows_the_evidence_and_the_diff_and_writes_nothing(api, gw, org):
    _status(gw, org["device"])
    p = _policy(api, org)
    before = _detail(api, org, p["id"])
    doc = text(report())
    r = _preview(api, org["a1"], p["id"], doc)
    assert r.status_code == 200, r.text
    view = r.json()
    assert view["sha256"] == promotion.report_sha256(doc) and view["base_version"] == before["published_version"]
    assert view["proposed"] == ["OEDR-BHV-0101", "OEDR-BHV-0102"] and view["packs"] == {PACK: 1}
    assert view["content"] is None and view["diff"] == [] and view["warnings"] == []
    assert [r["acceptable"] for r in view["rules"]] == [True, True, False]
    r = _preview(api, org["a1"], p["id"], doc, ["OEDR-BHV-0101"])
    view = r.json()
    assert view["diff"] == [{"rule": "OEDR-BHV-0101", "before": None, "after": {"mode": "alert", "version": 1}}]
    assert view["content"]["behavior"]["rules"] == {"OEDR-BHV-0101": {"mode": "alert", "version": 1}}
    assert view["content"]["behavior"]["v"] == 2
    assert [".".join(c["path"]) for c in view["risky_changes"]] == ["behavior.rules.OEDR-BHV-0101.mode"]
    assert _detail(api, org, p["id"])["latest_version"] == before["latest_version"], "no version written"
    # a rule the proposal does not propose cannot be ticked
    r = _preview(api, org["a1"], p["id"], doc, ["OEDR-BHV-0103"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "not_acceptable"
    r = _preview(api, org["a1"], p["id"], text(report()["proposta"]))
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_proposal"
    # a sombra.json measured with a looser bar (medir.py --criterios: one day, one host) never reaches the review
    loose = text(report(criterios=_criteria(janela_min_dias=1, hosts_min=1)))
    r = _preview(api, org["a1"], p["id"], loose, ["OEDR-BHV-0101"])
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_proposal"
    message = r.json()["error"]["message"]
    assert "janela_min_dias: 1 < 7" in message and "hosts_min: 1 < 10" in message


def test_the_promotion_creates_a_draft_and_audits_the_decision(api, gw, org):
    _status(gw, org["device"])
    p = _policy(api, org)
    doc = text(report())
    preview = _preview(api, org["a1"], p["id"], doc, ["OEDR-BHV-0101"]).json()
    r = _apply(api, org["a1"], p["id"], doc, preview)
    assert r.status_code == 201, r.text
    version = r.json()
    assert version["state"] == "draft" and version["note"].startswith("Promoção")
    assert version["content"]["behavior"]["rules"] == {"OEDR-BHV-0101": {"mode": "alert", "version": 1}}
    assert version["content"]["behavior"]["mode"] == "shadow"
    assert version["promotion"]["accepted"] == ["OEDR-BHV-0101"] and version["promotion"]["refused"] == [
        "OEDR-BHV-0102"
    ]
    detail = _detail(api, org, p["id"])
    assert detail["published_version"] == preview["base_version"], "promoting never publishes"
    (event,) = _audit(org["tenant"], "policy.behavior_promotion")
    assert event["proposal_sha256"] == promotion.report_sha256(doc) and event["version"] == version["version"]
    assert event["accepted"] == [{"rule": "OEDR-BHV-0101", "version": 1}]
    assert event["refused"] == [{"rule": "OEDR-BHV-0102", "version": 2, "reason": "esperar a revisão do time de Linux"}]
    assert event["blocked"] == [] and event["reference_pack"] == PACK and event["window"]["dias"] == 7.0
    # publishing is the separate, existing step: alert is not risky, one administrator publishes
    r = _publish(api, org["a1"], p["id"], version["version"])
    assert r.status_code == 200 and r.json()["approval_required"] is False


def test_the_promotion_refuses_anything_but_the_previewed_decision(api, gw, org):
    p = _policy(api, org)
    doc = text(report())
    preview = _preview(api, org["a1"], p["id"], doc, ["OEDR-BHV-0101"]).json()
    cases = [
        ({"confirm": False}, 400, "invalid_request"),
        ({"sha256": "0" * 64}, 409, "proposal_changed"),
        ({"base_version": 1}, 409, "stale_base"),
        ({"refusals": {}}, 400, "invalid_request"),  # a reason for the rule left out
        ({"refusals": {"OEDR-BHV-0102": "x"}}, 400, "invalid_request"),  # too short
        ({"refusals": {"OEDR-BHV-0102": "ok, depois", "OEDR-BHV-0103": "não proposta"}}, 400, "invalid_request"),
        ({"accepted": []}, 400, "invalid_request"),
        ({"accepted": ["OEDR-BHV-0103"]}, 409, "not_acceptable"),
    ]
    for body, status, code in cases:
        r = _apply(api, org["a1"], p["id"], doc, preview, **body)
        assert r.status_code == status, (body, r.text)
        if code:
            assert r.json()["error"]["code"] == code, body
    assert _audit(org["tenant"], "policy.behavior_promotion") == []
    for role in ("analyst", "viewer"):
        assert _preview(api, org[role], p["id"], doc).status_code == 403
        assert _apply(api, org[role], p["id"], doc, preview).status_code == 403
    exclusions = api.get("/api/policies", params={"type": "exclusions"}, headers=auth(org["a1"])).json()["items"][0]
    r = _preview(api, org["a1"], exclusions["id"], doc)
    assert r.status_code == 409 and r.json()["error"]["code"] == "wrong_type"
    # another tenant's policy does not exist for this one
    outsider = login(api, make_user(make_tenant(), "admin")[1])
    assert _preview(api, outsider, p["id"], doc).status_code == 404


def test_a_rule_the_fleet_reports_in_another_version_is_blocked(api, gw, org):
    _status(gw, org["device"])
    p = _policy(api, org)
    row = observation("b-1-1", "bhv-0000000000000aaa", rule_id="OEDR-BHV-0101", ts=int(time.time()) - 60)
    row["columns"]["rule_version"] = "4"
    body, headers = feed_request(org["device"], [row], batch_id=1)
    assert (
        gw.post(
            f"/devices/{org['device']['device_id']}/feeds/scheduled_query", content=body, headers=headers
        ).status_code
        == 202
    )
    doc = text(report())
    view = _preview(api, org["a1"], p["id"], doc).json()
    rule = next(r for r in view["rules"] if r["id"] == "OEDR-BHV-0101")
    assert rule["platform_version"] == 4 and rule["acceptable"] is False
    assert "a frota informa a regra na v4" in rule["blockers"][0]
    r = _apply(api, org["a1"], p["id"], doc, view)
    assert r.status_code == 409 and r.json()["error"]["code"] == "not_acceptable"


def test_the_engine_off_blocks_the_promotion(api, gw, org):
    p = _policy(api, org, {"v": 1, "mode": "off"})
    view = _preview(api, org["a1"], p["id"], text(report())).json()
    assert view["global_blockers"] and not any(r["acceptable"] for r in view["rules"])


def test_turning_the_response_on_waits_for_a_second_administrator(api, gw, org):
    # the rule promoted and published first (raising it to alert is risky too: one administrator, no second yet)
    p = _policy(api, org, {"v": 2, "mode": "shadow", "rules": ALERT})
    r = api.put("/api/policy-settings", json={"require_second_approval": True}, headers=auth(org["a3"]))
    assert r.status_code == 200
    content = _published(api, org, p["id"])
    section = {
        **content["behavior"],
        "rules": PERMITTED,
        "response": {"enabled": True, "dry_run": True, "max_per_min": 5},
    }
    v = _new_version(api, org["a1"], p["id"], {**content, "behavior": section}, note="Resposta em dry-run")
    assert [".".join(c["path"]) for c in v["risky_changes"]] == [
        "behavior.response.enabled",
        "behavior.rules.OEDR-BHV-0101.response",
    ]
    r = _publish(api, org["a1"], p["id"], v["version"])
    assert r.status_code == 200 and r.json()["approval_required"] is True and r.json()["state"] == "pending_approval"
    (requested,) = _audit(org["tenant"], "policy.publish_requested")
    assert requested["risky_changes"] == ["behavior.response.enabled", "behavior.rules.OEDR-BHV-0101.response"]
    assert (
        api.post(f"/api/policies/{p['id']}/versions/{v['version']}/approve", headers=auth(org["a1"])).status_code == 403
    )
    r = api.post(f"/api/policies/{p['id']}/versions/{v['version']}/approve", headers=auth(org["a2"]))
    assert r.status_code == 200 and r.json()["state"] == "published"
    (approved,) = _audit(org["tenant"], "policy.publish_approved")
    paths = {d["path"] for d in approved["diff"]}
    assert {"behavior.response", "behavior.rules"} <= paths
    # leaving the dry-run is another risky change; turning the latch off is not
    content = _published(api, org, p["id"])
    live = {**content["behavior"], "response": {"enabled": True, "dry_run": False, "max_per_min": 5}}
    v = _new_version(api, org["a1"], p["id"], {**content, "behavior": live})
    assert [c["label"] for c in v["risky_changes"]] == [T.RISK_BEHAVIOR_DRY_RUN]
    off = {**content["behavior"], "response": {"enabled": False, "dry_run": True, "max_per_min": 5}}
    v = _new_version(api, org["a1"], p["id"], {**content, "behavior": off})
    assert v["risky_changes"] == []
    r = _publish(api, org["a1"], p["id"], v["version"])
    assert r.status_code == 200 and r.json()["approval_required"] is False


def test_the_response_status_per_device(api, gw, org):
    _status(gw, org["device"])
    section = {
        "v": 3,
        "mode": "shadow",
        "rules": PERMITTED,
        "response": {"enabled": True, "dry_run": True, "max_per_min": 7},
    }
    p = _policy(api, org, section)
    r = api.get(f"/api/policies/{p['id']}/behavior/response", headers=auth(org["analyst"]))
    assert r.status_code == 200, r.text
    view = r.json()
    assert view["latch"] == {"enabled": True, "dry_run": True, "max_per_min": 7}
    assert view["permitted"] == {"OEDR-BHV-0101": {"version": 1, "actions": ["kill_process"]}}
    assert view["promoted"] == {"OEDR-BHV-0101": 1} and view["actions"] == ["kill_process", "contain_ai_instance"]
    (device,) = view["devices"]
    assert device["hostname"] == "host-1" and device["policy_version_sent"] == 3 and device["receives_response"]
    assert device["engine"]["responseLatch"] == "on" and device["engine"]["responseDryRunActions"] == "3"
    assert device["refused_by"] == {"reused": 1} and view["refused_by"] == {"reused": 1}
    assert view["totals"] == {"proposed": 4, "refused": 1, "dry_run": 3, "executed": 0}
    assert api.get(f"/api/policies/{p['id']}/behavior/response", headers=auth(org["viewer"])).status_code == 403
    # an agent that does not announce v3 gets the chunk without any response
    _status(gw, org["device"], versions="1,2")
    (device,) = api.get(f"/api/policies/{p['id']}/behavior/response", headers=auth(org["analyst"])).json()["devices"]
    assert device["policy_version_sent"] == 2 and device["receives_response"] is False


def test_a_stale_measurement_is_flagged(api, gw, org):
    p = _policy(api, org)
    old = (datetime.now(UTC) - timedelta(days=30)).strftime("%Y-%m-%dT00:00:00Z")
    view = _preview(api, org["a1"], p["id"], text(report(ate=old))).json()
    assert any("a medição terminou há" in w for w in view["warnings"])
    assert any("nenhum dispositivo informa" in w or "nenhum dispositivo usa" in w for w in view["warnings"]) is False


# ------------------------------------------------------------------------------ the generic route never promotes


def _try_version(api, token, policy_id: str, section: dict[str, Any], note: str = "change"):
    content = {**_published(api, {"a1": token}, policy_id), "behavior": section}
    return api.post(f"/api/policies/{policy_id}/versions", json={"content": content, "note": note}, headers=auth(token))


def _refused_as_promotion(r, *why: str) -> None:
    assert r.status_code == 409, r.text
    error = r.json()["error"]
    assert error["code"] == "promotion_required" and "/behavior/promotion" in error["message"]
    assert all(w in error["message"] for w in why), error["message"]


def test_the_generic_route_cannot_raise_a_rule_to_alert(api, gw, org):
    p = _policy(api, org)  # shadow, no rule override
    before = _detail(api, org, p["id"])["latest_version"]
    for override in (None, {"mode": "off", "version": 1}, {"mode": "shadow", "version": 1}):
        if override is not None:
            start = {"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0101": override}}
            assert _try_version(api, org["a1"], p["id"], start).status_code == 201
            assert _publish(api, org["a1"], p["id"], _detail(api, org, p["id"])["latest_version"]).status_code == 200
        r = _try_version(api, org["a1"], p["id"], {"v": 2, "mode": "shadow", "rules": ALERT})
        _refused_as_promotion(r, "OEDR-BHV-0101: alert in v1")
    # the v3 with the response in the same step, and the response alone on a rule not promoted, are refused too
    r = _try_version(api, org["a1"], p["id"], {"v": 3, "mode": "shadow", "rules": PERMITTED})
    _refused_as_promotion(r, "OEDR-BHV-0101: alert in v1", "OEDR-BHV-0101: response permission in v1")
    assert _detail(api, org, p["id"])["latest_version"] == before + 2, "only the two shadow/off versions were written"
    assert not any(e.get("version", 0) > before + 2 for e in _audit(org["tenant"], "policy.version_create"))


def test_the_generic_route_cannot_move_an_alert_to_another_rule_version(api, gw, org):
    p = _policy(api, org, {"v": 2, "mode": "shadow", "rules": ALERT})
    moved = {"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0101": {"mode": "alert", "version": 2}}}
    _refused_as_promotion(_try_version(api, org["a1"], p["id"], moved), "OEDR-BHV-0101: alert in v2")


# ------------------------------------------------------------------------------ a copy never carries a promotion


def test_without_promotions_lowers_only_what_a_promotion_grants():
    rules = {
        "OEDR-BHV-0101": {"mode": "alert", "version": 1, "response": ["kill_process"]},
        "OEDR-BHV-0102": {"mode": "alert", "version": 3},
        "OEDR-BHV-0103": {"mode": "shadow", "version": 2},
        "OEDR-BHV-0104": {"mode": "off", "version": 1},
    }
    latch = {"enabled": True, "dry_run": False, "max_per_min": 7}
    source = _tp({"v": 3, "mode": "shadow", "rules": rules, "response": latch, "disabled_rules": ["OEDR-BHV-0200"]})
    kept = copy.deepcopy(source)
    out, demoted = promotion.without_promotions(source)
    assert source == kept, "the source content is never changed"
    section = out["behavior"]
    assert section["rules"] == {
        "OEDR-BHV-0101": {"mode": "shadow", "version": 1},
        "OEDR-BHV-0102": {"mode": "shadow", "version": 3},
        "OEDR-BHV-0103": {"mode": "shadow", "version": 2},
        "OEDR-BHV-0104": {"mode": "off", "version": 1},
    }
    assert section["response"] == {"enabled": False, "dry_run": True, "max_per_min": 7}
    assert (section["mode"], section["disabled_rules"]) == ("shadow", ["OEDR-BHV-0200"]), "the rest is copied as is"
    assert {k: v for k, v in out.items() if k != "behavior"} == {k: v for k, v in source.items() if k != "behavior"}
    assert [(d["rule"], d["from"], d["response"]) for d in demoted] == [
        ("OEDR-BHV-0101", "alert", True),
        ("OEDR-BHV-0102", "alert", False),
        (None, "response_latch", True),
    ]
    # nothing left that only a promotion may raise, and the result is valid stored content
    base = _tp({"v": 1, "mode": "off"})["behavior"]
    assert promotion.elevations([base], base, section) == []
    assert T.normalise_content("threat_protection", out) == out
    # nothing promoted: the same content, nothing reported
    plain = _tp({"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0103": {"mode": "shadow", "version": 2}}})
    assert promotion.without_promotions(plain) == (plain, [])


def test_a_clone_of_a_promoted_policy_starts_in_shadow_and_is_audited(api, gw, org):
    source = _policy(api, org, {"v": 3, "mode": "shadow", "rules": PERMITTED})
    assert _published(api, org, source["id"])["behavior"]["rules"] == PERMITTED
    r = api.post(
        "/api/policies",
        json={"name": f"copia-{uuid.uuid4().hex[:6]}", "type": "threat_protection", "clone_from": source["id"]},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 201, r.text
    clone = r.json()
    assert clone["promotions_not_copied"] == [
        {"rule": "OEDR-BHV-0101", "version": 1, "from": "alert", "response": True}
    ]
    version = next(v for v in clone["versions"] if v["version"] == 1)
    assert version["content"]["behavior"]["rules"] == {"OEDR-BHV-0101": {"mode": "shadow", "version": 1}}
    assert "voltaram à sombra" in version["note"]
    # the rest of the policy is the source's
    theirs, mine = _published(api, org, source["id"]), version["content"]
    assert {k: v for k, v in mine.items() if k != "behavior"} == {k: v for k, v in theirs.items() if k != "behavior"}
    assert mine["behavior"]["mode"] == theirs["behavior"]["mode"]
    # audited with what was not copied; the source keeps its promotion
    (created,) = [e for e in _audit(org["tenant"], "policy.create") if e.get("clone_from") == source["id"]]
    assert created["promotions_not_copied"] == clone["promotions_not_copied"]
    assert _published(api, org, source["id"])["behavior"]["rules"] == PERMITTED
    # and the copy is promoted only by its own promotion: the generic route still refuses
    r = _try_version(api, org["a1"], clone["id"], {"v": 2, "mode": "shadow", "rules": ALERT})
    _refused_as_promotion(r, "OEDR-BHV-0101: alert in v1")
    # publishing the copy raises no behavioural alert
    assert _publish(api, org["a1"], clone["id"], 1).status_code == 200
    assert _published(api, org, clone["id"])["behavior"]["rules"] == {"OEDR-BHV-0101": {"mode": "shadow", "version": 1}}


def test_a_clone_of_a_policy_without_promotions_is_an_exact_copy(api, gw, org):
    source = _policy(api, org)
    r = api.post(
        "/api/policies",
        json={"name": f"copia-{uuid.uuid4().hex[:6]}", "type": "threat_protection", "clone_from": source["id"]},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 201, r.text
    clone = r.json()
    assert clone["promotions_not_copied"] == []
    version = next(v for v in clone["versions"] if v["version"] == 1)
    assert version["content"] == _published(api, org, source["id"])
    assert "voltaram à sombra" not in version["note"]


def test_lowering_a_rule_and_changes_that_raise_nothing_stay_free(api, gw, org):
    alerts = {**ALERT, "OEDR-BHV-0102": {"mode": "alert", "version": 2}}
    p = _policy(api, org, {"v": 2, "mode": "shadow", "rules": alerts})
    # a change that moves no rule's mode keeps the rules in alert as they are (here: the response latch, off)
    latch = {"enabled": False, "dry_run": True, "max_per_min": 9}
    same = {"v": 2, "mode": "shadow", "rules": alerts, "response": latch}
    r = _try_version(api, org["a1"], p["id"], same, note="teto da resposta")
    assert r.status_code == 201, r.text
    assert r.json()["risky_changes"] == [] and r.json()["content"]["behavior"]["rules"] == alerts
    # down: alert -> shadow, alert -> off, the override removed, the kill-switch, the engine off
    for section in (
        {"v": 2, "mode": "shadow", "rules": {**ALERT, "OEDR-BHV-0102": {"mode": "shadow", "version": 2}}},
        {"v": 2, "mode": "shadow", "rules": {**ALERT, "OEDR-BHV-0102": {"mode": "off", "version": 2}}},
        {"v": 2, "mode": "shadow", "rules": ALERT},
        {"v": 2, "mode": "shadow", "rules": alerts, "disabled_rules": ["OEDR-BHV-0101"]},
        {"v": 2, "mode": "off", "rules": alerts},
    ):
        r = _try_version(api, org["a1"], p["id"], section, note="rebaixa")
        assert r.status_code == 201, (section, r.text)
        assert r.json()["risky_changes"] == []
    # publishing the lowered version, then raising it back, is a promotion again
    lowered = _try_version(api, org["a1"], p["id"], {"v": 2, "mode": "shadow", "rules": ALERT}).json()
    assert _publish(api, org["a1"], p["id"], lowered["version"]).status_code == 200
    r = _try_version(api, org["a1"], p["id"], {"v": 2, "mode": "shadow", "rules": alerts})
    _refused_as_promotion(r, "OEDR-BHV-0102: alert in v2")
    # the response on a rule promoted and in force is the "Resposta automática" tab: allowed, and risky
    r = _try_version(api, org["a1"], p["id"], {"v": 3, "mode": "shadow", "rules": PERMITTED})
    assert r.status_code == 201, r.text
    assert [".".join(c["path"]) for c in r.json()["risky_changes"]] == ["behavior.rules.OEDR-BHV-0101.response"]


def test_an_accepted_promotion_still_applies_and_its_draft_can_be_edited(api, gw, org):
    _status(gw, org["device"])
    p = _policy(api, org)
    doc = text(report())
    preview = _preview(api, org["a1"], p["id"], doc, ["OEDR-BHV-0101"]).json()
    promoted = _apply(api, org["a1"], p["id"], doc, preview)
    assert promoted.status_code == 201, promoted.text
    assert [".".join(c["path"]) for c in promoted.json()["risky_changes"]] == ["behavior.rules.OEDR-BHV-0101.mode"]
    # the settings form starts from the latest version: editing the promotion's draft keeps its rule in alert
    draft = promoted.json()["content"]
    edited = {**draft["behavior"], "disabled_rules": ["OEDR-BHV-0009"]}
    r = api.post(
        f"/api/policies/{p['id']}/versions",
        json={"content": {**draft, "behavior": edited}, "note": "kill-switch da 0009"},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 201, r.text
    # but the response waits for the promotion to be published
    granted = {**edited, "rules": PERMITTED}
    r = api.post(
        f"/api/policies/{p['id']}/versions",
        json={"content": {**draft, "behavior": granted}, "note": "resposta"},
        headers=auth(org["a1"]),
    )
    _refused_as_promotion(r, "OEDR-BHV-0101: response permission in v1")
    r = _publish(api, org["a1"], p["id"], promoted.json()["version"])
    assert r.status_code == 200 and r.json()["state"] == "published"
    assert _published(api, org, p["id"])["behavior"]["rules"] == ALERT


def test_a_rejected_promotion_is_not_a_source_for_the_generic_route(api, gw, org):
    r = api.put("/api/policy-settings", json={"require_second_approval": True}, headers=auth(org["a3"]))
    assert r.status_code == 200
    _status(gw, org["device"])
    p = _policy(api, org)
    doc = text(report())
    preview = _preview(api, org["a1"], p["id"], doc, ["OEDR-BHV-0101"]).json()
    promoted = _apply(api, org["a1"], p["id"], doc, preview).json()
    # raising a rule to alert is risky: a second administrator decides
    r = _publish(api, org["a1"], p["id"], promoted["version"])
    assert r.status_code == 200 and r.json()["approval_required"] is True
    (requested,) = _audit(org["tenant"], "policy.publish_requested")
    assert requested["risky_changes"] == ["behavior.rules.OEDR-BHV-0101.mode"]
    r = api.post(f"/api/policies/{p['id']}/versions/{promoted['version']}/reject", headers=auth(org["a2"]))
    assert r.status_code == 200 and r.json()["state"] == "rejected"
    r = _try_version(api, org["a1"], p["id"], promoted["content"]["behavior"])
    _refused_as_promotion(r, "OEDR-BHV-0101: alert in v1")
