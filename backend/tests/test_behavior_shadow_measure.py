"""The platform's own shadow measurement (``policy.shadow_measure``, ``POST .../behavior/promotion/generate``): the same
``sombra.json`` as the agent repository's ``ci/eficacia/sombra/medir.py``, reviewed through the same preview, diff,
confirmation and audit as an imported file.

The pure cases are those of the agent repository's ``ci/eficacia/tests/test_sombra_medir.py`` (PR #62), on the same
inputs and with the same expectations; the API cases run against the real PostgreSQL and ClickHouse."""

import copy
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from openedr import attack
from openedr.policy import promotion
from openedr.policy import shadow_measure as sm
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_behavior import observation
from tests.test_behavior_promotion import _audit, _new_version, _publish, _published, _status

MATRIX = sm.load_matrix()
CRIT = sm.load_criteria()
UNTIL = datetime(2026, 11, 24, tzinfo=UTC)
SINCE = UNTIL - timedelta(days=7)
PACK = "builtin:0123456789ab"


def did(i: int) -> str:
    return f"00000000-0000-4000-8000-{i:012d}"


def engine(**kw: Any) -> dict[str, str]:
    """The ``<behavior/>`` as the platform stores it (``status_xml.parse_behavior``: attribute text)."""
    e = {
        "mode": "shadow",
        "policyMode": "shadow",
        "pack": PACK,
        "rulesLoaded": "72",
        "eventsOffered": "100000",
        "eventsDroppedQueue": "0",
        "eventsEvaluated": "100000",
        "engineFailures": "0",
        "slowEvents": "2",
        "maxEventMicros": "40",
        "statesEvicted": "0",
        "observationsDropped": "0",
    }
    e.update({k: str(v) for k, v in kw.items()})
    return e


def build(
    hosts: int = 12,
    counts: dict[str, dict[int, list[int]]] | None = None,
    engines: dict[int, Any] | None = None,
    unavailable: bool = False,
    truncated: bool = False,
    processes: dict[str, list[tuple[str, int]]] | None = None,
) -> sm.Collected:
    """``counts`` = {rule: {host: [observations per day (7)]}}; ``engines`` = {host: engine or None}."""
    counts = counts or {}
    engines = engines or {}
    days = []
    for d, (lo, hi) in enumerate(sm.day_slices(SINCE, UNTIL)):
        rows = []
        for rule, per_host in counts.items():
            for h, series in per_host.items():
                if series[d]:
                    rows.append(
                        {
                            "rule_id": rule,
                            "device_id": did(h),
                            "observations": series[d],
                            "rule_version": 1,
                            "last_seen": (lo + timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        }
                    )
        days.append(
            {
                "desde": sm._z(lo),
                "ate": sm._z(hi),
                "available": not unavailable,
                "truncado": truncated,
                "itens": [] if unavailable else rows,
            }
        )
    return sm.Collected(
        hosts=[sm.Host(did(i), f"homolog-{i:02d}", engines.get(i, engine())) for i in range(hosts)],
        days=days,
        available=not unavailable,
        truncated=truncated,
        processes=processes or {},
    )


def lab(rules_detected: list[str], pacote: str = PACK, missed: tuple[str, ...] = ()) -> dict[str, Any]:
    tests = [
        {"teste": f"T1000#{i}", "tecnica": "T1000", "esperadas": [r], "observadas": [r], "resultado": "detectado"}
        for i, r in enumerate(rules_detected)
    ]
    tests += [
        {"teste": f"T2000#{i}", "tecnica": "T2000", "esperadas": [r], "observadas": [], "resultado": "perdido"}
        for i, r in enumerate(missed)
    ]
    return {
        "formato": 1,
        "tipo": "medicao-laboratorio-art",
        "execucao": {"id": "e1", "modo": "execucao"},
        "agente": {"pacote": pacote},
        "testes": tests,
    }


REVIEWED = {
    "OEDR-BHV-0100": {"versao": 1, "revisor": "dono", "data": "2026-11-24"},
    "OEDR-BHV-0101": {"versao": 1, "revisor": "dono", "data": "2026-11-24"},
}


def run(
    data: sm.Collected,
    *,
    crit: dict[str, Any] = CRIT,
    reviewed: dict[str, Any] | None = None,
    lab_runs: list[dict[str, Any]] | None = None,
    policy: dict[str, Any] | None = None,
    since: datetime = SINCE,
    expected: str | None = None,
    matrix: dict[str, Any] = MATRIX,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    rep = sm.analyze(
        data,
        matrix=matrix,
        platform="linux",
        since=since,
        until=UNTIL,
        crit=crit,
        reviewed=REVIEWED if reviewed is None else reviewed,
        lab_runs=[lab(["OEDR-BHV-0100", "OEDR-BHV-0101"])] if lab_runs is None else lab_runs,
        expected_pack=expected,
        policy=policy,
    )
    return rep, {r["id"]: r for r in rep["regras"]}


# ------------------------------------------------------------------------------ the embedded inputs


def test_the_criteria_are_the_agent_repositorys_file_unchanged():
    raw = sm.CRITERIA_FILE.read_bytes()
    # ci/eficacia/sombra/criterios-promocao.json at segark-edr-agent a165eb0 (PR #62): re-vendor = new hash here
    assert hashlib.sha256(raw).hexdigest() == "eb2c9c0cbc5ebff92596ce9df8363cd4699fba1a168a7170f31805dc193a5e89"
    assert CRIT["janela_min_dias"] == 7 and CRIT["hosts_min"] == 10 and CRIT["obs_por_host_dia_max"] == 0.02
    assert CRIT["exigir_deteccao_laboratorio"] is True and CRIT["taxa_laboratorio_min"] == 1.0
    for bad in (
        {**CRIT, "chave_nova": 1},
        {**CRIT, "hosts_min": 0},
        {**CRIT, "confianca_permitida": ["max"]},
        {**CRIT, "saude_host": {"x": 1}},
        {**CRIT, "formato": 2},
    ):
        with pytest.raises(sm.MeasureError):
            sm.load_criteria(bad)


def test_the_rule_catalog_is_the_agent_matrix():
    # segark-edr-agent docs/MATRIZ_ATTACK_COMPORTAMENTAL.json @ 0f1d7a2: ATT&CK v20.1, 239 rules (4 on both platforms)
    assert MATRIX["attack_versao"] == "ATT&CK Enterprise v20.1" and MATRIX["pacote"]["regras"] == 239
    linux, windows = sm.pack_rules(MATRIX, "linux"), sm.pack_rules(MATRIX, "windows")
    assert len(linux) == 110 and len(windows) == 133 and len(linux.keys() | windows.keys()) == 239
    assert linux["OEDR-BHV-0101"]["versao"] == 1 and linux["OEDR-BHV-0101"]["emite"] is True
    assert all(r["id"].startswith("OEDR-BHV-") for r in [*linux.values(), *windows.values()])


def test_the_decisions_are_per_rule_and_version_whatever_the_attack_ids():
    """The criteria never read a technique id: the same fleet measured with the v20.1 matrix and with the same matrix
    in the ids of v18.1 (each v20.1 technique back to a former id, the others to an id nobody knows) proposes the same
    rules for the same reasons, with the same counts; only the ``tecnicas`` of the report differ."""
    data = build(
        counts={
            "OEDR-BHV-0101": {0: [0, 1, 0, 0, 0, 0, 0]},
            "OEDR-BHV-0105": {h: [2, 3, 1, 0, 4, 2, 1] for h in range(6)},
        }
    )
    former = {new: old for old, new in sorted(attack.REVOKED.items())}
    old_ids = copy.deepcopy(MATRIX)
    for pm in old_ids["plataformas"].values():
        for row in pm["linhas"]:
            row["tecnica"] = former.get(row["tecnica"], "T0000")
    assert any(row["tecnica"] in attack.REVOKED for row in old_ids["plataformas"]["linux"]["linhas"])
    rep, by = run(data)
    rep_old, by_old = run(data, matrix=old_ids)
    assert rep["promovidas_na_proposta"] == ["OEDR-BHV-0100", "OEDR-BHV-0101"]
    assert by["OEDR-BHV-0105"]["promocao"]["elegivel"] is False

    def without_ids(report: dict[str, Any]) -> dict[str, Any]:
        return {**report, "regras": [{k: v for k, v in r.items() if k != "tecnicas"} for r in report["regras"]]}

    assert without_ids(rep) == without_ids(rep_old)
    assert by.keys() == by_old.keys() and any(by[r]["tecnicas"] != by_old[r]["tecnicas"] for r in by)


def test_the_attached_files_are_read_strictly():
    assert sm.parse_reviews(None) == {} and sm.parse_reviews(" ") == {}
    got = sm.parse_reviews(json.dumps({"formato": 1, "regras": REVIEWED}))
    assert got["OEDR-BHV-0100"] == {"versao": 1, "revisor": "dono", "data": "2026-11-24"}
    for bad in (
        "{",
        json.dumps({"formato": 2, "regras": {}}),
        json.dumps({"formato": 1, "regras": {"OEDR-BHV-1": {"versao": 1, "revisor": "x"}}}),
        json.dumps({"formato": 1, "regras": {"OEDR-BHV-0100": {"versao": "1", "revisor": "x"}}}),
        json.dumps({"formato": 1, "regras": {"OEDR-BHV-0100": {"versao": 1, "revisor": " "}}}),
    ):
        with pytest.raises(sm.MeasureError):
            sm.parse_reviews(bad)
    assert sm.parse_lab([json.dumps(lab(["OEDR-BHV-0100"]))])[0]["tipo"] == "medicao-laboratorio-art"
    for bad in ("[]", json.dumps({"formato": 1, "tipo": "medicao-sombra"}), "nope"):
        with pytest.raises(sm.MeasureError):
            sm.parse_lab([bad])
    with pytest.raises(sm.MeasureError):
        sm.parse_lab(["{}"] * (sm.MAX_LAB_RUNS + 1))


# ------------------------------------------------------------------------------ analysis (medir.py's cases)


def test_quiet_reviewed_lab_proven_rule_is_proposed_and_noisy_one_is_not():
    data = build(
        counts={
            "OEDR-BHV-0101": {0: [0, 1, 0, 0, 0, 0, 0]},
            "OEDR-BHV-0105": {h: [2, 3, 1, 0, 4, 2, 1] for h in range(6)},
        }
    )
    rep, by = run(data)
    assert rep["formato"] == 1 and rep["tipo"] == "medicao-sombra" and rep["plataforma"] == "linux"
    assert rep["promovidas_na_proposta"] == ["OEDR-BHV-0100", "OEDR-BHV-0101"]
    assert rep["proposta"] == {
        "v": 2,
        "mode": "shadow",
        "disabled_rules": [],
        "rules": {
            "OEDR-BHV-0100": {"mode": "alert", "version": 1},
            "OEDR-BHV-0101": {"mode": "alert", "version": 1},
        },
    }
    noisy = by["OEDR-BHV-0105"]
    assert (noisy["observacoes"], noisy["hosts_distintos"]) == (13 * 6, 6)
    assert noisy["por_dia"]["2026-11-17"] == 12
    assert noisy["promocao"]["elegivel"] is False
    assert any("observações/host/dia" in m for m in noisy["promocao"]["motivos_recusa"])
    assert any("hosts distintos" in m for m in noisy["promocao"]["motivos_recusa"])
    assert "OEDR-BHV-0100" in rep["nunca_dispararam"] and "OEDR-BHV-0105" not in rep["nunca_dispararam"]
    assert by["OEDR-BHV-0101"]["obs_por_host_dia"] == pytest.approx(1 / (12 * 7), abs=1e-5)
    # the review reads it like the medir.py file: same keys, consistent with itself
    parsed = promotion.parse_report(sm.report_text(rep))
    assert parsed.promovidas_na_proposta == ["OEDR-BHV-0100", "OEDR-BHV-0101"]


def test_each_criterion_blocks_on_its_own():
    base = build(counts={"OEDR-BHV-0101": {0: [0, 1, 0, 0, 0, 0, 0]}})
    cases = {
        "experimental sem revisão": {"reviewed": {}},
        "revisão é da v": {"reviewed": {"OEDR-BHV-0101": {"versao": 9, "revisor": "x"}}},
        "sem teste do laboratório": {"lab_runs": []},
        "laboratório detectou": {"lab_runs": [lab(["OEDR-BHV-0101"], missed=("OEDR-BHV-0101",))]},
        "mesmo pacote": {"lab_runs": [lab(["OEDR-BHV-0101"], pacote="builtin:ffffffffffff")]},
        "kill-switch": {"policy": {"v": 1, "mode": "shadow", "disabled_rules": ["OEDR-BHV-0101"]}},
    }
    for why, kw in cases.items():
        _, by = run(base, **kw)
        r = by["OEDR-BHV-0101"]
        assert r["promocao"]["elegivel"] is False, why
        assert any(why in m for m in r["promocao"]["motivos_recusa"]), (why, r["promocao"])
    low = copy.deepcopy(CRIT)
    low["confianca_permitida"] = ["high"]
    _, by = run(base, crit=low)
    assert any("confiança" in m for m in by["OEDR-BHV-0101"]["promocao"]["motivos_recusa"])
    other = copy.deepcopy(base)
    other.days[1]["itens"][0]["rule_version"] = 2
    _, by = run(other)
    assert any("mediu a v2" in m for m in by["OEDR-BHV-0101"]["promocao"]["motivos_recusa"])


def test_global_refusals_block_every_rule():
    for why, data, kw in (
        ("janela", build(), {"since": UNTIL - timedelta(days=3)}),
        ("host(s) saudáveis", build(hosts=4), {}),
        ("dados incompletos", build(unavailable=True), {}),
        ("dados incompletos", build(truncated=True), {}),
        ("motor desligado", build(), {"policy": {"v": 1, "mode": "off"}}),
    ):
        rep, _ = run(data, **kw)
        assert rep["proposta"] is None, why
        assert any(why in m for m in rep["recusas_globais"]), (why, rep["recusas_globais"])
        promotion.parse_report(sm.report_text(rep))  # a report with nothing to propose is still reviewable


def test_unhealthy_hosts_do_not_count_as_exposure_but_their_observations_do():
    engines = {
        0: engine(engineFailures=1),
        1: engine(mode="off"),
        2: engine(eventsDroppedQueue=500),
        3: engine(observationsDropped=4),
        4: engine(pack="builtin:ffffffffffff"),
        5: None,
    }
    data = build(hosts=14, engines=engines, counts={"OEDR-BHV-0101": {0: [1, 0, 0, 0, 0, 0, 0]}})
    rep, by = run(data, expected=PACK)
    assert rep["hosts"]["saudaveis_em_sombra"] == 8
    why = {h["host"]: h["motivos"] for h in rep["hosts"]["lista"] if not h["saudavel"]}
    assert len(why) == 6
    joined = json.dumps(why, ensure_ascii=False)
    for frag in (
        "engineFailures=1",
        "mode=off",
        "descartes na fila",
        "observationsDropped=4",
        "pacote",
        "sem <behavior/>",
    ):
        assert frag in joined
    assert by["OEDR-BHV-0101"]["observacoes"] == 1, "the sick host's observation counts"
    assert "8 host(s) saudáveis em sombra < 10" in rep["recusas_globais"]


def test_cost_and_health_per_host():
    rep, _ = run(build(engines={0: engine(maxEventMicros=900, slowEvents=7, statesEvicted=3, alertsDropped=2)}))
    h0 = rep["hosts"]["lista"][0]["saude"]
    got = tuple(
        h0[k]
        for k in (
            "maxEventMicros",
            "slowEvents",
            "despejos",
            "alertasDescartados",
            "eventosAvaliados",
            "descartesFila",
            "engineFailures",
        )
    )
    assert got == (900, 7, 3, 2, 100000, 0, 0)


def test_top_processes_come_from_the_window():
    data = build(
        counts={"OEDR-BHV-0105": {0: [0, 0, 0, 300, 0, 0, 0]}},
        processes={"OEDR-BHV-0105": [("/usr/bin/ansible", 290), ("/usr/bin/bash", 10)]},
    )
    _, by = run(data)
    r = by["OEDR-BHV-0105"]
    assert r["processos_top"][0] == {"processo": "/usr/bin/ansible", "observacoes": 290}
    assert r["processos_amostra"] is False  # counted over the window, not a sample


def test_proposal_merges_with_current_policy_and_keeps_its_choices():
    data = build(counts={"OEDR-BHV-0101": {0: [0, 1, 0, 0, 0, 0, 0]}})
    cur = {
        "v": 3,
        "mode": "shadow",
        "disabled_rules": ["OEDR-BHV-0008"],
        "rules": {"OEDR-BHV-0011": {"mode": "alert", "version": 3, "response": ["kill_process"]}},
        "response": {"enabled": False, "dry_run": True, "max_per_min": 5},
    }
    rep, _ = run(data, policy=cur)
    assert rep["proposta"]["disabled_rules"] == ["OEDR-BHV-0008"]
    # the per-rule modes stay (the v2 proposal never carries the v3 response)
    assert rep["proposta"]["rules"]["OEDR-BHV-0011"] == {"mode": "alert", "version": 3}
    assert rep["proposta"]["rules"]["OEDR-BHV-0101"] == {"mode": "alert", "version": 1}
    assert rep["proposta"]["mode"] == "shadow" and "response" not in rep["proposta"]
    cur2 = {"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0101": {"mode": "alert", "version": 1}}}
    rep2, by2 = run(data, policy=cur2)
    assert by2["OEDR-BHV-0101"]["ja_promovida"] is True
    assert rep2["promovidas_na_proposta"] == ["OEDR-BHV-0100"]


def test_a_rule_outside_the_catalog_is_never_proposed_and_is_listed():
    rep, by = run(build(counts={"OEDR-BHV-9999": {0: [1, 0, 0, 0, 0, 0, 0]}}))
    assert "OEDR-BHV-9999" not in by
    assert any("OEDR-BHV-9999" in x for x in rep["limitacoes"])


def test_the_window_is_whole_utc_days():
    now = datetime(2026, 11, 24, 15, 30, tzinfo=UTC)
    assert sm.window(7, None, now) == (SINCE, UNTIL)
    assert sm.window(1, UNTIL.date(), now) == (UNTIL - timedelta(days=1), UNTIL)
    for days, until in ((0, None), (91, None), (7, (now + timedelta(days=3)).date())):
        with pytest.raises(sm.MeasureError):
            sm.window(days, until, now)


# ------------------------------------------------------------------------------ API


STATUS_PACK = "builtin:3f1a9c0e77b2"  # tests.test_behavior.STATUS_ATTRS
HOSTS = 10


@pytest.fixture
def fleet(api, gw):
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    devices = [enroll(gw, token, hostname=f"homolog-{i:02d}") for i in range(HOSTS)]
    for d in devices:
        _status(gw, d)
    admin = login(api, make_user(tenant, "admin")[1])
    r = api.post("/api/policies", json={"name": "tp-sombra", "type": "threat_protection"}, headers=auth(admin))
    assert r.status_code == 201, r.text
    policy = r.json()
    targets = [{"type": "device", "value": d["device_id"]} for d in devices]
    r = api.put(f"/api/policies/{policy['id']}/targets", json={"targets": targets}, headers=auth(admin))
    assert r.status_code == 200, r.text
    org = {"a1": admin}
    content = {**_published(api, org, policy["id"]), "behavior": {"v": 1, "mode": "shadow", "disabled_rules": []}}
    version = _new_version(api, admin, policy["id"], content)
    assert _publish(api, admin, policy["id"], version["version"]).status_code == 200
    return {
        "tenant": tenant,
        "devices": devices,
        "admin": admin,
        "analyst": login(api, make_user(tenant, "analyst")[1]),
        "policy": policy,
    }


def _observe(gw, device: dict[str, Any], rule_id: str, n: int, ts: int, batch: int) -> None:
    rows = [observation(f"b-{batch}-{i + 1}", f"bhv-{batch:08x}{i:08x}", rule_id=rule_id, ts=ts + i) for i in range(n)]
    body, headers = feed_request(device, rows, batch_id=batch)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _generate(api, token: str, policy_id: str, **body: Any):
    return api.post(f"/api/policies/{policy_id}/behavior/promotion/generate", json=body, headers=auth(token))


def test_the_platform_generates_the_report_and_it_goes_through_the_same_review(api, gw, fleet):
    yesterday = int(
        (datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=1)).timestamp()
    )
    _observe(gw, fleet["devices"][0], "OEDR-BHV-0101", 1, yesterday, 1)  # quiet: 1 observation in 70 host-days
    for i, d in enumerate(fleet["devices"][:4]):  # noisy: 4 hosts, 6 each
        _observe(gw, d, "OEDR-BHV-0105", 6, yesterday - 3600, 10 + i)
    pid = fleet["policy"]["id"]

    # without the laboratory and the reviews nothing is proposed, and each rule says why (as medir.py would)
    r = _generate(api, fleet["admin"], pid)
    assert r.status_code == 200, r.text
    bare = r.json()
    assert bare["proposed"] == [] and bare["complete"] is True and bare["global_refusals"] == []
    assert bare["hosts"] == {"selecionados": HOSTS, "saudaveis_em_sombra": HOSTS, "host_dias": HOSTS * 7.0}
    doc = json.loads(bare["report"])
    by = {x["id"]: x for x in doc["regras"]}
    assert any("sem revisão humana" in m for m in by["OEDR-BHV-0101"]["promocao"]["motivos_recusa"])
    assert any("sem teste do laboratório" in m for m in by["OEDR-BHV-0101"]["promocao"]["motivos_recusa"])
    assert doc["origem"]["gerador"] == "plataforma" and doc["origem"]["criterios"] == sm.CRITERIA_SOURCE

    # with them: the quiet, reviewed, lab-proven rules are proposed; the noisy one stays in shadow
    reviews = json.dumps({"formato": 1, "regras": REVIEWED})
    r = _generate(
        api,
        fleet["admin"],
        pid,
        laboratory=[json.dumps(lab(["OEDR-BHV-0100", "OEDR-BHV-0101"], pacote=STATUS_PACK))],
        reviews=reviews,
    )
    assert r.status_code == 200, r.text
    gen = r.json()
    assert gen["proposed"] == ["OEDR-BHV-0100", "OEDR-BHV-0101"]
    assert gen["sha256"] == promotion.report_sha256(gen["report"])
    doc = json.loads(gen["report"])
    by = {x["id"]: x for x in doc["regras"]}
    assert doc["pacote_referencia"] == STATUS_PACK and doc["origem"]["laboratorio_anexado"] == 1
    assert (by["OEDR-BHV-0101"]["observacoes"], by["OEDR-BHV-0101"]["hosts_distintos"]) == (1, 1)
    assert by["OEDR-BHV-0101"]["por_host"] == {"homolog-00": 1} and by["OEDR-BHV-0101"]["versao_observada"] == 1
    noisy = by["OEDR-BHV-0105"]
    assert (noisy["observacoes"], noisy["hosts_distintos"], noisy["promocao"]["elegivel"]) == (24, 4, False)
    assert noisy["processos_top"] == [{"processo": "/tmp/x", "observacoes": 24}]

    # the same preview, diff and confirmed apply as an imported sombra.json; the audit says where it came from
    preview = api.post(
        f"/api/policies/{pid}/behavior/promotion/preview",
        json={"report": gen["report"], "accepted": ["OEDR-BHV-0101"]},
        headers=auth(fleet["admin"]),
    )
    assert preview.status_code == 200, preview.text
    view = preview.json()
    assert view["origin"] == "plataforma" and view["sha256"] == gen["sha256"]
    assert view["proposed"] == ["OEDR-BHV-0100", "OEDR-BHV-0101"] and view["packs"] == {STATUS_PACK: HOSTS}
    assert view["diff"] == [{"rule": "OEDR-BHV-0101", "before": None, "after": {"mode": "alert", "version": 1}}]
    applied = api.post(
        f"/api/policies/{pid}/behavior/promotion",
        json={
            "report": gen["report"],
            "sha256": view["sha256"],
            "base_version": view["base_version"],
            "accepted": ["OEDR-BHV-0101"],
            "refusals": {"OEDR-BHV-0100": "sem observação na janela: esperar mais uma semana"},
            "note": "Promoção pela sombra medida na plataforma",
            "confirm": True,
        },
        headers=auth(fleet["admin"]),
    )
    assert applied.status_code == 201, applied.text
    assert applied.json()["content"]["behavior"]["rules"] == {"OEDR-BHV-0101": {"mode": "alert", "version": 1}}
    (event,) = _audit(fleet["tenant"], "policy.behavior_promotion")
    assert event["origin"] == "plataforma" and event["proposal_sha256"] == gen["sha256"]
    assert event["accepted"] == [{"rule": "OEDR-BHV-0101", "version": 1}]


def test_an_imported_file_is_audited_as_a_file(api, gw, fleet):
    from tests.test_behavior_promotion import report, text

    doc = text(report())
    view = api.post(
        f"/api/policies/{fleet['policy']['id']}/behavior/promotion/preview",
        json={"report": doc, "accepted": []},
        headers=auth(fleet["admin"]),
    ).json()
    assert view["origin"] == "arquivo"


def test_generate_refuses_bad_input_and_other_roles(api, gw, fleet):
    pid = fleet["policy"]["id"]
    for body, code in (
        ({"days": 0}, "invalid_request"),
        ({"days": 91}, "invalid_request"),
        ({"platform": "macos"}, "invalid_request"),
        ({"pack": "builtin:XYZ"}, "invalid_request"),
        ({"reviews": "{"}, "invalid_input"),
        ({"laboratory": ["{}"]}, "invalid_input"),
        ({"until": (datetime.now(UTC) + timedelta(days=5)).date().isoformat()}, "invalid_input"),
        ({"surprise": 1}, "invalid_request"),
    ):
        r = _generate(api, fleet["admin"], pid, **body)
        assert r.status_code == 400 and r.json()["error"]["code"] == code, (body, r.text)
    assert _generate(api, fleet["analyst"], pid).status_code == 403
    outsider = login(api, make_user(make_tenant(), "admin")[1])
    assert _generate(api, outsider, pid).status_code == 404
    # a Windows measurement of a Linux fleet selects no host: reported, never proposed
    r = _generate(api, fleet["admin"], pid, platform="windows")
    assert r.status_code == 200 and r.json()["hosts"]["selecionados"] == 0
    assert any("host(s) saudáveis" in m for m in r.json()["global_refusals"])
    assert _audit(fleet["tenant"], "policy.behavior_promotion") == [], "generating writes nothing"


def test_the_data_lake_down_makes_the_data_incomplete(api, gw, fleet, monkeypatch):
    from openedr import clickhouse
    from openedr.http import ApiError

    def down(*_a: Any, **_k: Any):
        raise ApiError(503, "datalake_unavailable", "down")

    monkeypatch.setattr(clickhouse, "tenant_query", down)
    r = _generate(api, fleet["admin"], fleet["policy"]["id"])
    assert r.status_code == 200, r.text
    assert r.json()["complete"] is False and any("dados incompletos" in m for m in r.json()["global_refusals"])
