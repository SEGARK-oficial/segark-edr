"""Motor comportamental em modo sombra (agent contract docs/contratos/comportamental.md): the ``behavior`` policy chunk
(strict v1 schema, off by default, last kind, only to agents that announce it), the ``av_events``
``behavior_observation`` rows (stored, deduplicated by ``detection_id``, never an alert), the ``behavior_chain``
validation (8 KiB, 16 steps, evidence allow-list), the ``<behavior/>`` status element and the console endpoints
(the device's observations and the count per rule)."""

import copy
import json
import os
import re
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from openedr import behavior, clickhouse
from openedr.alerts import FeedRow, behavior_alert_block, candidates
from openedr.db import session_scope
from openedr.gateway.status_xml import parse_behavior, parse_refused_by, parse_status
from openedr.models import Alert, Device, PolicyVersion
from openedr.policy import behavior as policy_behavior
from openedr.policy import types as T
from openedr.policy.compiler import SUPPORTED_KINDS
from openedr.policy.schemas import PolicyContentError, normalise
from tests import agent_rows as ar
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
from tests.test_policies import ALL_KINDS, report_status, status_xml
from tests.test_ransomguard import _chunk

# ------------------------------------------------------------------------------ chunk schema (contract §1)


def test_the_contract_example_is_valid_and_the_default_is_off():
    example = {"v": 1, "mode": "shadow", "disabled_rules": ["OEDR-BHV-0008"]}
    assert normalise("behavior", example) == example
    assert policy_behavior.default() == {"v": 1, "mode": "off", "disabled_rules": []}
    assert normalise("behavior", {"v": 1, "mode": "off"}) == policy_behavior.default()


@pytest.mark.parametrize(
    ("content", "why"),
    [
        ({"v": 1, "mode": "alert"}, "mode"),  # reserved (L2/W2): the platform never asks for it
        ({"v": 1, "mode": "on"}, "mode"),
        ({"v": 5, "mode": "off"}, "v"),
        ({"v": True, "mode": "off"}, "v"),
        ({"v": "1", "mode": "off"}, "v"),
        ({"mode": "off"}, "v"),
        ({"v": 1}, "mode"),
        ({"v": 1, "mode": "off", "extra": True}, "extra"),
        ({"v": 1, "mode": "off", "disabled_rules": ["OEDR-BHV-1"]}, "OEDR-BHV-NNNN"),
        ({"v": 1, "mode": "off", "disabled_rules": ["oedr-bhv-0001"]}, "OEDR-BHV-NNNN"),
        ({"v": 1, "mode": "off", "disabled_rules": [7]}, "disabled_rules"),
        ({"v": 1, "mode": "off", "disabled_rules": ["OEDR-BHV-0001", "OEDR-BHV-0001"]}, "repeated"),
        ({"v": 1, "mode": "off", "disabled_rules": "OEDR-BHV-0001"}, "disabled_rules"),
        ({"v": 1, "mode": "off", "disabled_rules": [f"OEDR-BHV-{i:04d}" for i in range(4097)]}, "disabled_rules"),
    ],
)
def test_the_schema_is_strict(content, why):
    with pytest.raises(PolicyContentError, match=why):
        normalise("behavior", content)


# ------------------------------------------------------------------------------ v2: per-rule modes (contract §1.2)

PROMOTED = {"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0002": {"mode": "alert", "version": 2}}}


def test_v2_carries_per_rule_modes_and_the_version_follows_the_content():
    v2 = normalise("behavior", PROMOTED)
    assert v2 == {
        "v": 2,
        "mode": "shadow",
        "disabled_rules": [],
        "rules": {"OEDR-BHV-0002": {"mode": "alert", "version": 2}},
    }
    # without rules it is the v1 chunk, whatever ``v`` says (the content decides the wire version)
    assert normalise("behavior", {"v": 2, "mode": "shadow", "rules": {}}) == {
        "v": 1,
        "mode": "shadow",
        "disabled_rules": [],
    }
    assert (
        normalise("behavior", {"v": 1, "mode": "shadow", "rules": {"OEDR-BHV-0003": {"mode": "off", "version": 1}}})[
            "v"
        ]
        == 2
    )
    # an agent without v2 gets the v1 chunk: nothing becomes an alert, the kill-switch stays
    v1, changed = policy_behavior.to_v1(normalise("behavior", {**PROMOTED, "disabled_rules": ["OEDR-BHV-0008"]}))
    assert changed and v1 == {"v": 1, "mode": "shadow", "disabled_rules": ["OEDR-BHV-0008"]}
    assert policy_behavior.to_v1(policy_behavior.default()) == (policy_behavior.default(), False)
    assert policy_behavior.promoted(v2) == {"OEDR-BHV-0002": 2}


@pytest.mark.parametrize(
    ("content", "why"),
    [
        (
            {"v": 2, "mode": "alert", "rules": {"OEDR-BHV-0002": {"mode": "alert", "version": 1}}},
            "mode",
        ),  # never engine-wide
        ({"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-2": {"mode": "alert", "version": 1}}}, "OEDR-BHV-NNNN"),
        ({"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0002": {"mode": "alert", "version": 0}}}, "version"),
        ({"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0002": {"mode": "alert", "version": True}}}, "version"),
        ({"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0002": {"mode": "alert", "version": "2"}}}, "version"),
        ({"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0002": {"mode": "alert"}}}, "version"),
        ({"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0002": {"mode": "block", "version": 1}}}, "mode"),
        ({"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0002": {"mode": "alert", "version": 1, "why": "x"}}}, "why"),
        ({"v": 2, "mode": "shadow", "rules": ["OEDR-BHV-0002"]}, "rules"),
    ],
)
def test_the_v2_schema_is_strict(content, why):
    with pytest.raises(PolicyContentError, match=why):
        normalise("behavior", content)


def test_only_agents_that_announce_v2_get_the_per_rule_modes(api, gw):
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    h = auth(admin)
    assert api.get("/api/policies", headers=h).status_code == 200
    new = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="pilot-1")
    old = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="pilot-2")
    report_status(gw, new, f"{ALL_KINDS},ransomguard,behavior", extra=' behaviorPolicyVersions="1,2"')
    report_status(gw, old, f"{ALL_KINDS},ransomguard,behavior")
    p = api.post("/api/policies", json={"name": "pilot", "type": "threat_protection"}, headers=h).json()
    r = api.put(f"/api/policies/{p['id']}/targets", json={"targets": [{"type": "group", "value": "pilot"}]}, headers=h)
    assert r.status_code == 200, r.text
    # a rule goes to alert only through the promotion (the generic POST .../versions refuses it)
    assert promoted_version(p["id"], {"behavior": PROMOTED}, "promote 0002") == 2
    assert api.post(f"/api/policies/{p['id']}/versions/2/publish", headers=h).status_code == 200
    assert _chunk(new, "behavior") == normalise("behavior", PROMOTED), "announces v2: per-rule modes"
    assert _chunk(old, "behavior") == {"v": 1, "mode": "shadow", "disabled_rules": []}, "v1 only: no rules, no alert"
    # the older agent is updated: recompiled on its next status
    report_status(gw, old, f"{ALL_KINDS},ransomguard,behavior", extra=' behaviorPolicyVersions="1,2"')
    assert _chunk(old, "behavior") == normalise("behavior", PROMOTED)


# ------------------------------------------------------------------------------ v3: response permission (contract §1.3)

# The contract example (§1.3), with the latch on and the dry-run explicit.
RESPONDING = {
    "v": 3,
    "mode": "shadow",
    "disabled_rules": ["OEDR-BHV-0008"],
    "response": {"enabled": True, "dry_run": True, "max_per_min": 5},
    "rules": {
        "OEDR-BHV-0001": {"mode": "alert", "version": 3, "response": ["kill_process"]},
        "OEDR-BHV-0002": {"mode": "alert", "version": 2},
    },
}


def test_v3_carries_the_response_and_the_version_follows_the_content():
    v3 = normalise("behavior", RESPONDING)
    assert v3 == {
        "v": 3,
        "mode": "shadow",
        "disabled_rules": ["OEDR-BHV-0008"],
        "rules": {
            "OEDR-BHV-0001": {"mode": "alert", "version": 3, "response": ["kill_process"]},
            "OEDR-BHV-0002": {"mode": "alert", "version": 2},  # an empty permission never goes on the wire
        },
        "response": {"enabled": True, "dry_run": True, "max_per_min": 5},
    }
    assert normalise("behavior", v3) == v3, "normalising stored content is a fixed point"
    # safe defaults, always explicit on the wire (the agent requires ``enabled``): off, dry-run, 5 per minute
    latch_only = normalise("behavior", {"v": 1, "mode": "shadow", "response": {}})
    assert latch_only == {
        "v": 3,
        "mode": "shadow",
        "disabled_rules": [],
        "response": {"enabled": False, "dry_run": True, "max_per_min": 5},
    }
    # a permission alone makes it v3 too; without any response a "v": 3 is the v2 (or v1) chunk
    only_rule = {"v": 2, "mode": "shadow", "rules": {"OEDR-BHV-0001": {"mode": "alert", "version": 1, "response": []}}}
    assert normalise("behavior", only_rule)["v"] == 2
    assert normalise("behavior", {"v": 3, "mode": "off"}) == policy_behavior.default()
    permission = {"OEDR-BHV-0001": {"mode": "alert", "version": 1, "response": ["kill_process"]}}
    assert normalise("behavior", {"v": 2, "mode": "shadow", "rules": permission})["v"] == 3
    # what the screens read
    assert policy_behavior.permitted(v3) == {"OEDR-BHV-0001": {"version": 3, "actions": ["kill_process"]}}
    assert policy_behavior.promoted(v3) == {"OEDR-BHV-0001": 3, "OEDR-BHV-0002": 2}
    assert policy_behavior.response_latch(v3) == {"enabled": True, "dry_run": True, "max_per_min": 5}
    assert policy_behavior.response_latch(policy_behavior.default()) == {
        "enabled": False,
        "dry_run": True,
        "max_per_min": 5,
    }


def test_v3_is_rebaixada_to_v2_and_v1_without_any_response():
    v3 = normalise("behavior", RESPONDING)
    v2, changed = policy_behavior.to_v2(v3)
    assert changed and v2 == {
        "v": 2,
        "mode": "shadow",
        "disabled_rules": ["OEDR-BHV-0008"],
        "rules": {"OEDR-BHV-0001": {"mode": "alert", "version": 3}, "OEDR-BHV-0002": {"mode": "alert", "version": 2}},
    }
    assert normalise("behavior", v2) == v2, "the v2 chunk is a valid v2 chunk"
    v1, changed = policy_behavior.to_v1(v3)
    assert changed and v1 == {"v": 1, "mode": "shadow", "disabled_rules": ["OEDR-BHV-0008"]}
    # a v3 with the latch only and no rules goes down to v1
    latch_only = normalise("behavior", {"v": 3, "mode": "shadow", "response": {"enabled": True}})
    assert policy_behavior.to_v2(latch_only) == ({"v": 1, "mode": "shadow", "disabled_rules": []}, True)
    # a chunk that already fits is not touched (no extra CAS entry)
    v2_only = normalise("behavior", PROMOTED)
    assert policy_behavior.to_v2(v2_only) == (v2_only, False)
    assert policy_behavior.to_v2(policy_behavior.default()) == (policy_behavior.default(), False)
    # by announcement
    assert policy_behavior.for_versions(v3, frozenset({1, 2, 3})) == (v3, False)
    assert policy_behavior.for_versions(v3, frozenset({1, 2})) == (v2, True)
    assert policy_behavior.for_versions(v3, frozenset({1})) == (v1, True)
    for chunk in (v2, v1):
        assert "response" not in json.dumps(chunk)


def _permission(mode: str, response: Any) -> dict[str, Any]:
    return {"v": 3, "mode": "shadow", "rules": {"OEDR-BHV-0001": {"mode": mode, "version": 1, "response": response}}}


@pytest.mark.parametrize(
    ("content", "why"),
    [
        ({"v": 3, "mode": "shadow", "response": {"enabled": "true"}}, "enabled"),
        ({"v": 3, "mode": "shadow", "response": {"enabled": 1}}, "enabled"),
        ({"v": 3, "mode": "shadow", "response": {"enabled": True, "dry_run": "false"}}, "dry_run"),
        ({"v": 3, "mode": "shadow", "response": {"enabled": True, "dry_run": 0}}, "dry_run"),
        ({"v": 3, "mode": "shadow", "response": {"enabled": True, "max_per_min": 0}}, "max_per_min"),
        ({"v": 3, "mode": "shadow", "response": {"enabled": True, "max_per_min": 61}}, "max_per_min"),
        ({"v": 3, "mode": "shadow", "response": {"enabled": True, "max_per_min": 5.0}}, "max_per_min"),
        ({"v": 3, "mode": "shadow", "response": {"enabled": True, "max_per_min": True}}, "max_per_min"),
        ({"v": 3, "mode": "shadow", "response": {"enabled": True, "max_per_min": "5"}}, "max_per_min"),
        ({"v": 3, "mode": "shadow", "response": {"enabled": True, "why": "x"}}, "why"),
        ({"v": 3, "mode": "shadow", "response": True}, "response"),
        (_permission("shadow", ["kill_process"]), "mode=alert"),  # the permission follows the promotion
        (_permission("off", ["kill_process"]), "mode=alert"),
        (_permission("alert", ["quarantine"]), "response"),  # closed vocabulary
        (_permission("alert", ["kill_process", "kill_process"]), "repeated"),
        (_permission("alert", "kill_process"), "response"),
    ],
)
def test_the_v3_schema_is_strict(content, why):
    with pytest.raises(PolicyContentError, match=why):
        normalise("behavior", content)


V3_KINDS = f"{ALL_KINDS},ransomguard,behavior"


def test_only_agents_that_announce_v3_get_the_response(api, gw):
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    h = auth(admin)
    v3_agent = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="pilot-3")
    v2_agent = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="pilot-2")
    v1_agent = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="pilot-1")
    report_status(gw, v3_agent, V3_KINDS, extra=' behaviorPolicyVersions="1,2,3"')
    report_status(gw, v2_agent, V3_KINDS, extra=' behaviorPolicyVersions="1,2"')
    report_status(gw, v1_agent, V3_KINDS)
    p = api.post("/api/policies", json={"name": "pilot", "type": "threat_protection"}, headers=h).json()
    r = api.put(f"/api/policies/{p['id']}/targets", json={"targets": [{"type": "group", "value": "pilot"}]}, headers=h)
    assert r.status_code == 200, r.text
    assert promoted_version(p["id"], {"behavior": RESPONDING}, "respond 0001 in dry-run") == 2
    assert api.post(f"/api/policies/{p['id']}/versions/2/publish", headers=h).status_code == 200
    # the stored version is the normalised v3 (what the screens read back)
    with session_scope() as db:
        query = select(PolicyVersion.content).where(
            PolicyVersion.policy_id == uuid.UUID(p["id"]), PolicyVersion.version == 2
        )
        stored = db.execute(query).scalar_one()
    assert stored["behavior"] == normalise("behavior", RESPONDING)
    v3 = normalise("behavior", RESPONDING)
    v2 = policy_behavior.to_v2(v3)[0]
    v1 = policy_behavior.to_v1(v3)[0]
    assert _chunk(v3_agent, "behavior") == v3, "announces 3: the response"
    assert _chunk(v2_agent, "behavior") == v2, "announces 2 only: per-rule modes, no response"
    assert _chunk(v1_agent, "behavior") == v1, "announces neither: v1"
    # announcement changes recompile: up to 3, and back down (an agent rolled back)
    report_status(gw, v2_agent, V3_KINDS, extra=' behaviorPolicyVersions="1,2,3"')
    assert _chunk(v2_agent, "behavior") == v3
    report_status(gw, v3_agent, V3_KINDS, extra=' behaviorPolicyVersions="1,2"')
    assert _chunk(v3_agent, "behavior") == v2
    report_status(gw, v1_agent, V3_KINDS, extra=' behaviorPolicyVersions="1,3"')
    assert _chunk(v1_agent, "behavior") == v3, "3 announced: the agent reads every version up to it"
    # the device page says which version each agent gets
    page = api.get(f"/api/devices/{v3_agent['device_id']}/behavior", headers=h).json()
    assert (page["policy_versions"], page["policy_version_sent"]) == ([1, 2], 2)


def test_behavior_versions_are_read_from_the_policy_element():
    from openedr.policy.compiler import behavior_versions_announced, behavior_wire_version

    def device(raw: Any) -> Device:
        return Device(status_snapshot={"policy": {"behaviorPolicyVersions": raw}} if raw is not None else {})

    assert behavior_versions_announced(device(None)) == frozenset({1})
    assert behavior_versions_announced(device("1,2,3")) == frozenset({1, 2, 3})
    assert behavior_versions_announced(device(" 1 , 2 ")) == frozenset({1, 2})
    assert behavior_versions_announced(device("1,5,x,03")) == frozenset({1}), "unknown tokens are ignored"
    assert behavior_versions_announced(device(7)) == frozenset({1})
    assert [behavior_wire_version(device(v)) for v in (None, "1,2", "1,2,3", "1,2,3,4")] == [1, 2, 3, 4]


# ------------------------------------------------------------------------------ v4: contain the AI instance (§1.4)

CONTAINING = {
    **RESPONDING,
    "rules": {
        "OEDR-BHV-0001": {"mode": "alert", "version": 3, "response": ["kill_process", "contain_ai_instance"]},
        "OEDR-BHV-0002": {"mode": "alert", "version": 2},
        "OEDR-BHV-0422": {"mode": "alert", "version": 2, "response": ["contain_ai_instance"]},
    },
}


def test_only_the_containment_makes_it_v4_and_v3_loses_that_action_only():
    v4 = normalise("behavior", CONTAINING)
    assert v4 == {**CONTAINING, "v": 4} and normalise("behavior", v4) == v4
    assert policy_behavior.containing(v4) == ["OEDR-BHV-0001", "OEDR-BHV-0422"]
    v3, changed = policy_behavior.for_versions(v4, frozenset({1, 2, 3}))
    assert changed and v3 == {
        **CONTAINING,
        "v": 3,
        "rules": {
            "OEDR-BHV-0001": {"mode": "alert", "version": 3, "response": ["kill_process"]},
            "OEDR-BHV-0002": {"mode": "alert", "version": 2},
            "OEDR-BHV-0422": {"mode": "alert", "version": 2},
        },
    }
    assert normalise("behavior", v3) == v3 and policy_behavior.to_v3(v3) == (v3, False)
    assert policy_behavior.for_versions(v4, frozenset({1, 2, 3, 4})) == (v4, False)
    for versions in ({1, 2}, {1}):
        down, _ = policy_behavior.for_versions(v4, frozenset(versions))
        assert "response" not in json.dumps(down) and normalise("behavior", down) == down
    # the action alone, without the latch: nothing of v3 is left
    alone = {"v": 4, "mode": "shadow", "rules": {"OEDR-BHV-0422": CONTAINING["rules"]["OEDR-BHV-0422"]}}
    assert policy_behavior.to_v3(normalise("behavior", alone))[0]["v"] == 2
    # who does not use the action keeps the bytes of before, whatever the version written by hand
    for content in (RESPONDING, PROMOTED, {"v": 1, "mode": "shadow"}):
        assert normalise("behavior", {**content, "v": 4}) == normalise("behavior", content)
        assert normalise("behavior", content)["v"] < 4


@pytest.mark.parametrize(
    "content",
    [
        _permission("shadow", ["contain_ai_instance"]),
        _permission("alert", ["contain_ai_instance", "contain_ai_instance"]),
        _permission("alert", ["contain-ai-instance"]),
        {"v": 5, "mode": "shadow"},
        {"v": 4, "mode": "shadow", "response": {"enabled": True, "contain_ai_instance": True}},
    ],
)
def test_the_v4_schema_is_strict(content):
    with pytest.raises(PolicyContentError):
        normalise("behavior", content)


def test_only_agents_that_announce_v4_get_the_containment(api, gw):
    tenant = make_tenant()
    h = auth(login(api, make_user(tenant, "admin")[1]))
    new, old = (enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname=n) for n in ("v4", "v3"))
    report_status(gw, new, V3_KINDS, extra=' behaviorPolicyVersions="1,2,3,4"')
    report_status(gw, old, V3_KINDS, extra=' behaviorPolicyVersions="1,2,3"')
    p = api.post("/api/policies", json={"name": "pilot", "type": "threat_protection"}, headers=h).json()
    r = api.put(f"/api/policies/{p['id']}/targets", json={"targets": [{"type": "group", "value": "pilot"}]}, headers=h)
    assert r.status_code == 200, r.text
    # without the action, both get the very same chunk
    assert promoted_version(p["id"], {"behavior": RESPONDING}, "respond") == 2
    assert api.post(f"/api/policies/{p['id']}/versions/2/publish", headers=h).status_code == 200
    v3 = normalise("behavior", RESPONDING)
    assert _chunk(new, "behavior") == _chunk(old, "behavior") == v3
    assert promoted_version(p["id"], {"behavior": CONTAINING}, "contain") == 3
    assert api.post(f"/api/policies/{p['id']}/versions/3/publish", headers=h).status_code == 200
    v4 = normalise("behavior", CONTAINING)
    assert _chunk(new, "behavior") == v4
    assert _chunk(old, "behavior") == policy_behavior.to_v3(v4)[0]
    view = api.get(f"/api/policies/{p['id']}/behavior/response", headers=h).json()
    lost = {d["hostname"]: (d["policy_version_sent"], d["containment_dropped"]) for d in view["devices"]}
    assert lost == {"v4": (4, []), "v3": (3, ["OEDR-BHV-0001", "OEDR-BHV-0422"])}
    # the console offers it for the sequences correlated by the instance only
    assert "OEDR-BHV-0422" in view["contain_rules"] and "OEDR-BHV-0001" not in view["contain_rules"]
    # the announcement alone recompiles, up and down
    report_status(gw, old, V3_KINDS, extra=' behaviorPolicyVersions="1,2,3,4"')
    assert _chunk(old, "behavior") == v4


CONTAIN_DETAILS = (
    "acao=contain-ai-instance modo={mode} mortos=[{killed}] auditados=[{would}] recusados=[{refused}] truncado=false "
    "cap_kill=false instancia=1a2b3c4d:4321:90012 etapa={stage} total={total} confirmados={confirmed} poupados=1 "
    "vivos={alive} completa={complete} origem=behavior regra_versao=2 detection_id=bhv-0123456789abcdef "
    "politica=7-abc/7 guid=1a2b3c4d:4321:90012 sha256= sha256_agora= critico= dry_run=false"
)


def _contained(**changes: Any) -> dict[str, Any]:
    fields = {"mode": "enforce", "killed": "", "would": "", "refused": "", "stage": "done", "total": 0}
    fields |= {"confirmed": 0, "alive": 0, "complete": "false", **changes}
    row = FeedRow(
        "detections",
        {
            "alert_id": f"r-{uuid.uuid4().hex[:8]}",
            "policy_id": "RESPONSE:OEDR-BHV-0422",
            "name": f"Resposta ativa ({fields['mode']}): Transferência após credencial",
            "severity": "medium",
            "pid": "4321",
            "exe": "/opt/ia/claude",
            "details": CONTAIN_DETAILS.format(**fields),
        },
        "e-1",
        datetime.fromtimestamp(1_766_570_000, UTC),
    )
    [alert] = candidates([row])
    return alert


@pytest.mark.parametrize(
    ("fields", "outcome", "severity", "title"),
    [
        ({"mode": "audit", "stage": "audit", "would": "4321"}, "audit", "medium", "simulação: nada foi encerrado"),
        # the order was delivered and nobody ended yet: in progress, never a failure
        ({"stage": "ordered"}, "ordered", "medium", "em andamento"),
        (
            {"killed": "4321,4322", "refused": "4400:critical", "total": 3, "confirmed": 2, "complete": "true"},
            "contained",
            "medium",
            "Agente de IA contido: 2 processo(s)",
        ),
        ({"killed": "4321", "total": 2, "confirmed": 1, "alive": 1}, "partial", "high", "Contenção parcial"),
        ({"total": 2, "alive": 2}, "failed", "high", "falhou"),
        ({"stage": "refused", "refused": "4321:not_instance"}, "refused", "medium", "não identifica uma instância"),
        ({"stage": "refused", "refused": "4321:policy_unverified"}, "refused", "medium", "não pôde ser conferida"),
        ({"stage": "refused", "refused": "4321:algo_novo"}, "refused", "medium", "algo_novo"),
    ],
)
def test_the_containment_report_says_the_stage(fields, outcome, severity, title):
    alert = _contained(**fields)
    assert (alert["summary"]["response_outcome"], alert["severity"]) == (outcome, severity)
    assert title in alert["title"]
    receipt = alert["summary"]["response"]["containment"]
    assert (receipt["instance"], receipt["detection_id"]) == ("1a2b3c4d:4321:90012", "bhv-0123456789abcdef")
    assert receipt["spared"] == 1


def test_a_containment_report_without_a_known_stage_is_never_a_success():
    for stage in ("", "feito"):
        alert = _contained(stage=stage)
        assert alert["summary"]["response"]["containment"] is None
        assert alert["summary"]["response_outcome"] == "failed"


def test_the_refusal_code_of_the_containment_is_kept():
    assert parse_behavior({"responseRefusedBy": "not_instance=3,outro=1"})["responseRefusedBy"] == "not_instance=3"


def _l2_detection(**changes: str) -> dict[str, str]:
    return {
        "alert_id": "boot-a-7",
        "policy_id": "OEDR-BHV-0002",
        "name": "Arquivo baixado e executado",
        "severity": "high",
        "mitre": "T1105",
        "pid": "4244",
        "exe": "/tmp/x",
        "event_ts": "1763294400",
        "threat_source": "behavioral",
        "rule_id": "OEDR-BHV-0002",
        "rule_version": "2",
        "rule_title": "Arquivo baixado e executado",
        "confidence": "medium",
        "mitre_tactics": "TA0011",
        "detection_id": "bhv-00112233445566ff",
        "mode": "alert",
        "behavior_scope": "host",
        "behavior_pack": "builtin:0123456789ab",
        "behavior_chain": _text(CONTRACT_CHAIN),
        **changes,
    }


def test_an_l2_alert_carries_the_rule_and_the_revalidated_chain():
    [a] = candidates([FeedRow("detections", _l2_detection(), "a" * 64, datetime.now(UTC))])
    assert (a["policy_id"], a["severity"]) == ("OEDR-BHV-0002", "high")
    b = a["summary"]["behavior"]
    assert (b["mode"], b["rule_version"], b["confidence"], b["detection_id"]) == (
        "alert",
        "2",
        "medium",
        "bhv-00112233445566ff",
    )
    assert b["chain"]["steps_total"] == 3
    # an invalid chain is dropped, the alert stays
    [bad] = candidates([FeedRow("detections", _l2_detection(behavior_chain="{nope"), "b" * 64, datetime.now(UTC))])
    assert "chain" not in bad["summary"]["behavior"]
    # a policy detection (not behavioral) has no behavior block
    [plain] = candidates([FeedRow("detections", _l2_detection(threat_source="", mode=""), "c" * 64, datetime.now(UTC))])
    assert "behavior" not in plain["summary"]


def test_the_chunk_is_at_most_64_kib():
    # 4096 ids of 13 characters (16 bytes each in JSON) do not fit in the agent's 64 KiB: the byte cap wins, so the
    # platform refuses at save time what the agent would refuse on the host.
    rules = [f"OEDR-BHV-{i:04d}" for i in range(4000)]
    assert normalise("behavior", {"v": 1, "mode": "shadow", "disabled_rules": rules})["disabled_rules"] == rules
    with pytest.raises(PolicyContentError, match="65536"):
        normalise("behavior", {"v": 1, "mode": "shadow", "disabled_rules": [f"OEDR-BHV-{i:04d}" for i in range(4096)]})


# ------------------------------------------------------------------------------ the threat protection policy


def test_the_migration_freezes_the_same_off_chunk():
    import importlib.util
    from pathlib import Path

    path = Path(__file__).parents[1] / "migrations" / "versions" / "0051_behavior_policy.py"
    spec = importlib.util.spec_from_file_location("mig0051", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert policy_behavior.default() == module.BEHAVIOR_OFF


def test_threat_protection_recommends_the_shadow_and_a_version_without_the_section_stays_off():
    # Owner's decision (2026-11-29): a new policy evaluates the rules in shadow (observations, never an alert).
    shadow = {"v": 1, "mode": "shadow", "disabled_rules": []}
    rec = T.recommended("threat_protection")
    assert rec["behavior"] == shadow
    assert T.normalise_content("threat_protection", rec) == rec  # the recommended values are a fixed point
    assert T.chunks_for("threat_protection", rec)["behavior"] == shadow
    # what a stored version without the section means is frozen: off, the agent without the chunk
    assert T.legacy_section("behavior") == policy_behavior.default()
    legacy = T.normalise_content("threat_protection", {})
    del legacy["behavior"]
    assert T.chunks_for("threat_protection", legacy)["behavior"] == policy_behavior.default()
    # a version stored with the section off (migration 0051) keeps it: nothing turns on without a new version
    stored_off = T.normalise_content("threat_protection", {"behavior": policy_behavior.default()})
    assert stored_off["behavior"] == policy_behavior.default()
    assert T.normalise_content("threat_protection", stored_off) == stored_off
    assert T.deviations("threat_protection", stored_off) == 1  # the off left behind is "não recomendado"
    content = T.normalise_content(
        "threat_protection", {"behavior": {"mode": "shadow", "disabled_rules": ["OEDR-BHV-0002"]}}
    )
    assert content["behavior"] == {"v": 1, "mode": "shadow", "disabled_rules": ["OEDR-BHV-0002"]}
    with pytest.raises(PolicyContentError, match="behavior: mode"):
        T.normalise_content("threat_protection", {"behavior": {"mode": "alert"}})
    with pytest.raises(PolicyContentError, match="behavior"):
        T.normalise_content("threat_protection", {"behavior": {"mode": "off", "extra": 1}})
    assert T.deviations("threat_protection", content) == 0  # the shadow (with a kill-switch) is the recommended


def test_the_console_form_describes_the_section():
    meta = next(t for t in T.type_metadata()["types"] if t["type"] == "threat_protection")
    assert "behavior" in meta["chunks"]
    section = next(s for s in meta["sections"] if s["id"] == "behavior")
    assert "sombra" in section["label"].lower() and "nunca" in section["help"]
    assert section["platforms"] == ["linux"]
    fields = {tuple(f["path"]): f for f in section["fields"]}
    mode = fields[("behavior", "mode")]
    assert mode["type"] == "enum" and [o["value"] for o in mode["options"]] == ["off", "shadow"]
    # shadow recommended (2026-11-29): off shows "Não recomendado"; never risky (the shadow only observes)
    assert mode["recommended"] == "shadow" and mode["advisory"] is True and mode["risky"] is False
    rules = fields[("behavior", "disabled_rules")]
    assert rules["type"] == "string_list" and rules["max_items"] == 4096 and rules["recommended"] == []
    assert rules["risky"] is False  # the kill-switch must never wait for a second administrator


def test_behavior_comes_right_before_the_control_policies():
    # Ordem de assinatura do agente: ... ransomguard, behavior, device_control, firewall_rules, disk_encryption, o
    # bloqueio de rede (network_block) e o controle de aplicativos (app_control, fase 3A) no fim.
    i = SUPPORTED_KINDS.index("behavior")
    assert SUPPORTED_KINDS[i - 1] == "ransomguard"
    assert SUPPORTED_KINDS[i + 1 :] == (
        "device_control",
        "firewall_rules",
        "disk_encryption",
        "network_block",
        "app_control",
    )


def test_only_agents_that_announce_the_kind_get_the_chunk(api, gw):
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    h = auth(admin)
    assert api.get("/api/policies", headers=h).status_code == 200  # base policies created on first request
    knows = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="pilot-1")
    older = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="pilot-2")
    report_status(gw, knows, f"{ALL_KINDS},ransomguard,behavior")
    report_status(gw, older, f"{ALL_KINDS},ransomguard")
    # a new tenant's base policy is born with the recommended values: the shadow (2026-11-29), every field explicit
    assert _chunk(knows, "behavior") == {"v": 1, "mode": "shadow", "disabled_rules": []}, "base policy: shadow"
    assert _chunk(older, "behavior") is None, "an agent that does not know the kind would refuse the policy"

    # a pilot group keeps the shadow and silences one noisy rule (kill-switch)
    p = api.post("/api/policies", json={"name": "pilot", "type": "threat_protection"}, headers=h).json()
    r = api.put(f"/api/policies/{p['id']}/targets", json={"targets": [{"type": "group", "value": "pilot"}]}, headers=h)
    assert r.status_code == 200, r.text
    content = {"behavior": {"mode": "shadow", "disabled_rules": ["OEDR-BHV-0008"]}}
    r = api.post(f"/api/policies/{p['id']}/versions", json={"content": content, "note": "shadow"}, headers=h)
    assert r.status_code == 201, r.text
    assert r.json()["risky_changes"] == []
    r = api.post(f"/api/policies/{p['id']}/versions/2/publish", headers=h)
    assert r.status_code == 200 and r.json()["state"] == "published", r.text
    assert _chunk(knows, "behavior") == {"v": 1, "mode": "shadow", "disabled_rules": ["OEDR-BHV-0008"]}
    assert _chunk(older, "behavior") is None
    # an invalid version is never stored
    bad = {"behavior": {"mode": "shadow", "disabled_rules": ["OEDR-BHV-8"]}}
    r = api.post(f"/api/policies/{p['id']}/versions", json={"content": bad, "note": "x"}, headers=h)
    assert r.status_code == 400 and "OEDR-BHV-NNNN" in r.text
    # back to off: the chunk keeps going (so the agent stops the engine), now with mode=off
    off = {"behavior": {"mode": "off", "disabled_rules": []}}
    r = api.post(f"/api/policies/{p['id']}/versions", json={"content": off, "note": "off"}, headers=h)
    assert r.status_code == 201, r.text
    assert api.post(f"/api/policies/{p['id']}/versions/3/publish", headers=h).status_code == 200
    assert _chunk(knows, "behavior") == policy_behavior.default()
    # the older agent learns the kind: recompiled on its next status
    report_status(gw, older, f"{ALL_KINDS},ransomguard,behavior")
    assert _chunk(older, "behavior") == policy_behavior.default()


# ------------------------------------------------------------------------------ behavior_chain (contract §3.3)

CONTRACT_CHAIN = {
    "v": 1,
    "truncated": False,
    "steps_total": 3,
    "steps": [
        {
            "n": 1,
            "step": "download",
            "kind": "file_write",
            "seq": 81234,
            "ts": "2026-11-16T12:00:00.100000000Z",
            "process_guid": "1a2b3c4d:4242:90012",
            "parent_guid": "1a2b3c4d:4100:90001",
            "pid": 4242,
            "count": 1,
            "evidence": {"image": "/usr/bin/curl", "path": "/tmp/x"},
        },
        {
            "n": 2,
            "step": "chmod",
            "kind": "file_chmod",
            "seq": 81240,
            "ts": "2026-11-16T12:00:00.300000000Z",
            "process_guid": "1a2b3c4d:4243:90020",
            "pid": 4243,
            "count": 1,
            "evidence": {"image": "/usr/bin/chmod", "path": "/tmp/x", "mode": "755"},
        },
        {
            "n": 3,
            "step": "exec",
            "kind": "process_start",
            "seq": 81251,
            "ts": "2026-11-16T12:00:00.500000000Z",
            "process_guid": "1a2b3c4d:4244:90031",
            "parent_guid": "1a2b3c4d:4100:90001",
            "pid": 4244,
            "count": 1,
            "evidence": {"image": "/tmp/x", "cmdline": "/tmp/x --token=***"},
        },
    ],
}


def _chain_with(**changes: Any) -> dict[str, Any]:
    chain = copy.deepcopy(CONTRACT_CHAIN)
    if "steps" in changes:
        chain["steps_total"] = len(changes["steps"])
    chain.update(changes)
    return chain


def _step(n: int, **extra: Any) -> dict[str, Any]:
    return {
        "n": n,
        "step": f"p{n}",
        "kind": "net_connect",
        "seq": n,
        "ts": "2026-11-16T12:00:00.000000001Z",
        "count": 1,
        **extra,
    }


def _text(chain: dict[str, Any]) -> str:
    return json.dumps(chain, separators=(",", ":"))


def test_the_contract_chain_is_valid():
    assert behavior.chain_error(_text(CONTRACT_CHAIN)) is None
    full = _chain_with(
        steps=[
            _step(
                1,
                evidence={
                    "remote_ip": "198.51.100.7",
                    "remote_port": 443,
                    "bytes_sent": 10,
                    "dns_query": "example.test",
                    "sha256": "a" * 64,
                    "target_image": "/usr/sbin/sshd",
                    "target_pid": 7,
                    "access_mask": 16,
                    "module": "/lib/x.so",
                    "fd": 1,
                    "fd_target": "socket",
                    "registry_key": "HKLM\\Software\\X",
                    "registry_value": "Run",
                    "auth_user": "operador",
                    "auth_source_ip": "192.0.2.10",
                    "auth_result": "failure",
                    "signal_rule": "rules:x",
                    "target_path": "/tmp/y",
                },
                truncated=True,
            )
        ],
        steps_total=4,
        truncated=True,
    )
    assert behavior.chain_error(_text(full)) is None


@pytest.mark.parametrize(
    ("chain", "why"),
    [
        (_chain_with(steps=[_step(i) for i in range(1, 18)], steps_total=17, truncated=True), "1 to 16 steps"),
        (_chain_with(steps=[]), "1 to 16 steps"),
        (_chain_with(steps=[_step(1, evidence={"script_text": "rm -rf /"})]), "allow-list"),
        (_chain_with(steps=[_step(1, evidence={"env": "SECRET=1"})]), "allow-list"),
        (_chain_with(steps=[_step(1, evidence={"path": "/tmp/\x07"})]), "evidence.path"),
        (_chain_with(steps=[_step(1, evidence={"path": "/" + "a" * 256})]), "evidence.path"),
        (_chain_with(steps=[_step(1, evidence={"auth_user": "u" * 65})]), "auth_user"),
        (_chain_with(steps=[_step(1, evidence={"remote_ip": "host.example.test"})]), "IP"),
        (_chain_with(steps=[_step(1, evidence={"mode": "0x755"})]), "octal"),
        (_chain_with(steps=[_step(1, evidence={"sha256": "A" * 64})]), "sha256"),
        (_chain_with(steps=[_step(1, evidence={"remote_port": 70000})]), "remote_port"),
        (_chain_with(steps=[_step(1, evidence={"remote_port": "443"})]), "remote_port"),
        (_chain_with(steps=[_step(1, evidence=["path"])]), "not an object"),
        (_chain_with(steps=[_step(1, kind="keylogger")]), "vocabulary"),
        (_chain_with(steps=[_step(1, ts="2026-11-16T12:00:00Z")]), "RFC 3339"),
        (_chain_with(steps=[_step(1, ts="2026-02-30T12:00:00.000000000Z")]), "RFC 3339"),
        (_chain_with(steps=[_step(2), _step(2)], steps_total=2), "increasing"),
        (_chain_with(steps=[_step(1, pid=0)]), "pid"),
        (_chain_with(steps=[_step(1, count=0)]), "count"),
        (_chain_with(steps=[_step(1, process_guid="a b")]), "process_guid"),
        (_chain_with(steps=[_step(1, extra=1)]), "unknown step key"),
        (_chain_with(steps=[{"n": 1, "step": "x", "kind": "auth", "seq": 1, "count": 1}]), "without ts"),
        (_chain_with(steps=[_step(1)], steps_total=3), "truncated=true"),
        (_chain_with(steps=[_step(1, truncated=True)], steps_total=1), "truncated=true"),
        (_chain_with(v=2), "version"),
        (_chain_with(truncated="no"), "boolean"),
        (_chain_with(content="#!/bin/sh"), "unknown chain key"),
    ],
)
def test_an_invalid_chain_has_a_reason(chain, why):
    assert why in (behavior.chain_error(_text(chain)) or ""), behavior.chain_error(_text(chain))


# The kinds the agent added after the first vocabulary: ``process_fork`` (L3) and, 14/12/2026, the sensor sources
# ``os_event``, ``mount`` and ``file_setattr`` (agent rules 0315-0349), with the evidence they carry.
LATER_KINDS = {
    "process_fork": {"image": "/usr/bin/bash"},
    "os_event": {"path": "Security/4625", "auth_user": "operador"},
    "mount": {"path": "/mnt/usb", "module": "vfat"},
    "file_setattr": {"path": "/etc/shadow", "auth_user": "root"},
}


@pytest.mark.parametrize("kind", sorted(LATER_KINDS))
def test_the_step_kinds_the_agent_added_later_are_accepted(kind):
    text = _text(_chain_with(steps=[_step(1, kind=kind, evidence=LATER_KINDS[kind])]))
    assert behavior.chain_error(text) is None
    # the observation keeps its chain (a refused chain is dropped from the row, the row stays)
    cols = behavior.sanitize({"kind": "behavior_observation", "behavior_chain": text, "rule_id": "OEDR-BHV-0315"})
    assert cols["behavior_chain"] == text and "behavior_chain_rejected" not in cols
    # and so does an L2 alert's block (the alert stays either way; only the chain would be lost)
    block = behavior_alert_block({"threat_source": "behavioral", "mode": "alert", "behavior_chain": text})
    assert block is not None and block["chain"]["steps"][0]["kind"] == kind


@pytest.mark.parametrize("kind", ["process_clone", "Mount", "file_set_attr", ""])
def test_a_kind_outside_the_vocabulary_is_still_refused(kind):
    assert behavior.chain_error(_text(_chain_with(steps=[_step(1, kind=kind)]))) == "kind outside the vocabulary"


_WIRE_KINDS = re.compile(r"pub const STEP_KINDS: &\[&str\] = &\[(.*?)\];", re.S)
_REPO = Path(__file__).resolve().parents[2]
WIRE = Path("crates/linux/17_sensor_wire/behavior.rs")


def wire_step_kinds(path: Path) -> frozenset[str]:
    """``sensor_wire::behavior::STEP_KINDS`` read from the agent's source (comments ignored)."""
    found = _WIRE_KINDS.search(path.read_text(encoding="utf-8"))
    assert found is not None, f"no STEP_KINDS in {path}"
    code = "\n".join(line.split("//", 1)[0] for line in found.group(1).splitlines())
    return frozenset(re.findall(r'"([a-z_]+)"', code))


def test_the_step_kinds_cover_the_vendored_sensor_wire():
    """The signer's vendored ``sensor_wire`` (signer/vendor/VENDORED.md) is the agent's at a known commit: every kind
    it can put in a chain must be in the platform's vocabulary (``process_fork`` was not: its chains were dropped)."""
    path = _REPO / "signer" / "vendor" / WIRE
    if not path.is_file():
        pytest.skip(f"{path} not in this checkout")
    vendored = wire_step_kinds(path)
    assert "process_fork" in vendored
    assert vendored <= behavior.STEP_KINDS, sorted(vendored - behavior.STEP_KINDS)


def test_the_step_kinds_cover_the_agent_checkout():
    """Against a checkout of the agent repository (``OPENEDR_AGENT_SOURCE``, else ``segark-edr-agent`` next to this
    repository): the platform accepts every kind the agent emits."""
    root = Path(os.environ.get("OPENEDR_AGENT_SOURCE") or _REPO.parent / "segark-edr-agent")
    path = root / WIRE
    if not path.is_file():
        pytest.skip(f"no agent checkout with {WIRE} (set OPENEDR_AGENT_SOURCE)")
    agent = wire_step_kinds(path)
    assert agent <= behavior.STEP_KINDS, sorted(agent - behavior.STEP_KINDS)


def test_a_chain_above_8_kib_is_invalid():
    steps = [_step(i, evidence={"path": "/" + "p" * 250, "image": "/" + "i" * 250}) for i in range(1, 17)]
    text = _text(_chain_with(steps=steps, steps_total=16))
    assert len(text) > 8 * 1024
    assert "8192 bytes" in behavior.chain_error(text)
    assert behavior.chain_error("not json") == "chain is not JSON"


def test_sanitize_drops_only_the_chain_and_never_trusts_the_agent_flag():
    cols = {"kind": "behavior_observation", "behavior_chain": "{}", "behavior_chain_rejected": "", "rule_id": "x"}
    out = behavior.sanitize(dict(cols))
    assert "behavior_chain" not in out and out["behavior_chain_rejected"] == "chain version is not 1"
    assert out["rule_id"] == "x"
    good = {"kind": "behavior_observation", "behavior_chain": _text(CONTRACT_CHAIN), "behavior_chain_rejected": "x"}
    out = behavior.sanitize(dict(good))
    assert out["behavior_chain"] == _text(CONTRACT_CHAIN) and "behavior_chain_rejected" not in out


# ------------------------------------------------------------------------------ never an alert (contract §3.2)


def observation(
    event_id: str,
    detection_id: str = "bhv-00112233445566ff",
    *,
    rule_id: str = "OEDR-BHV-0002",
    severity: str = "high",
    confidence: str = "medium",
    chain: Any = None,
    ts: int | None = None,
) -> dict[str, Any]:
    """An ``av_events`` row ``kind=behavior_observation`` as the agentd builds it (sensor_alerts.rs av_event_row)."""
    return ar.item(
        "av_events",
        {
            "event_id": event_id,
            "schema": "1",
            "kind": "behavior_observation",
            "correlation_id": "",
            "quarantine_id": "",
            "threat_name": rule_id,
            "threat_type": "",
            "path": "/tmp/x",
            "sha256": "",
            "succeeded": "true",
            "result": "observed",
            "trigger": "behavioral",
            "event_ts": str(ts or int(time.time())),
            "received_ts": str(ts or int(time.time())),
            "sensor_boot_id": "b-1",
            "sensor_seq": event_id.rsplit("-", 1)[-1],
            "threat_source": "behavioral",
            "rule_id": rule_id,
            "rule_version": "1",
            "rule_title": "Arquivo baixado e executado",
            "severity": severity,
            "confidence": confidence,
            "mitre": "T1105,T1222.002",
            "mitre_primary": "T1105",
            "mitre_tactics": "TA0011",
            "detection_id": detection_id,
            "mode": "shadow",
            "action": "observed",
            "blocked": "false",
            "behavior_scope": "host",
            "behavior_first_ts": "2026-11-16T12:00:00.100000000Z",
            "behavior_last_ts": "2026-11-16T12:00:00.500000000Z",
            "behavior_pack": "builtin:0123456789ab",
            "behavior_chain": chain if chain is not None else _text(CONTRACT_CHAIN),
            "process_guid": "1a2b3c4d:4244:90031",
            "context_source": "engine",
        },
        ts,
    )


@pytest.mark.parametrize("severity", behavior.SEVERITIES)
def test_no_severity_turns_an_observation_into_an_alert(severity):
    row = observation("b-1-1", severity=severity)
    feed = FeedRow("av_events", row["columns"], "e" * 64, datetime.now(UTC))
    assert candidates([feed]) == []
    # even with the columns of an alerting AV kind it stays an observation (kind decides first)
    loud = dict(row["columns"], quarantine_id="q-1", findings="x", pid="42")
    assert candidates([FeedRow("av_events", loud, "f" * 64, datetime.now(UTC))]) == []


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="host-1")
    other = enroll(gw, make_enrollment_token(tenant), hostname="host-2")
    return {
        "tenant": tenant,
        "device": device,
        "other": other,
        "viewer": login(api, make_user(tenant, "viewer")[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
    }


def _post(gw, device: dict[str, Any], items: list[dict[str, Any]], batch_id: int = 1) -> dict[str, Any]:
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text
    return r.json()


def _alerts(tenant: uuid.UUID) -> int:
    with session_scope() as db:
        return db.query(Alert).filter(Alert.tenant_id == tenant).count()


def _stored(device: dict[str, Any]) -> list[tuple[Any, ...]]:
    return (
        clickhouse.client()
        .query(
            "SELECT detection_id, rule_id, severity, confidence, mitre, mode, behavior_scope, behavior_pack, "
            "behavior_chain != '', behavior_chain_rejected FROM ev_av FINAL "
            "WHERE device_id = {d:String} AND kind = 'behavior_observation' ORDER BY detection_id",
            parameters={"d": device["device_id"]},
        )
        .result_rows
    )


def test_observations_are_stored_deduplicated_and_never_alert(api, gw, org):
    now = int(time.time()) - 60
    rows = [
        observation(f"b-1-{i}", f"bhv-{i:016x}", severity=sev, ts=now + i)
        for i, sev in enumerate(behavior.SEVERITIES, start=1)
    ]
    assert _post(gw, org["device"], rows)["accepted"] == 5
    assert _alerts(org["tenant"]) == 0, "no observation opens an alert, whatever the severity"
    stored = _stored(org["device"])
    assert [r[2] for r in stored] == list(behavior.SEVERITIES)
    assert stored[0][1:9] == (
        "OEDR-BHV-0002",
        "info",
        "medium",
        "T1105,T1222.002",
        "shadow",
        "host",
        "builtin:0123456789ab",
        True,
    )
    # the same detection sent again with another event_id (agentd restarted, journal re-sent): one observation
    again = observation("b-2-99", "bhv-0000000000000001", severity="info", ts=now + 1)
    _post(gw, org["device"], [again], batch_id=2)
    assert len(_stored(org["device"])) == 5
    counts = api.get("/api/behavior/observations/counts", headers=auth(org["analyst"])).json()
    assert counts["available"] is True and counts["total"] == 5
    # no case or incident either: the alert queue is empty
    assert api.get("/api/alerts", params={"status": ""}, headers=auth(org["analyst"])).json()["items"] == []


def test_an_invalid_chain_keeps_the_row_without_it_and_the_batch(api, gw, org):
    now = int(time.time()) - 60
    too_many = _text(_chain_with(steps=[_step(i) for i in range(1, 18)], steps_total=17, truncated=True))
    secret = _text(_chain_with(steps=[_step(1, evidence={"script_text": "curl x | sh"})]))
    huge = _text(
        _chain_with(
            steps=[_step(i, evidence={"path": "/" + "p" * 250, "image": "/" + "i" * 250}) for i in range(1, 17)],
            steps_total=16,
        )
    )
    other_row = ar.av_event("q-1", "restore", ts=now)
    result = _post(
        gw,
        org["device"],
        [
            observation("b-1-1", "bhv-00000000000000a1", chain=too_many, ts=now),
            observation("b-1-2", "bhv-00000000000000a2", chain=secret, ts=now),
            observation("b-1-3", "bhv-00000000000000a3", chain=huge, ts=now),
            observation("b-1-4", "bhv-00000000000000a4", ts=now),
            other_row,
        ],
    )
    assert result == {"accepted": 5, "invalid": 0}
    stored = {r[0]: (bool(r[8]), r[9]) for r in _stored(org["device"])}
    assert stored["bhv-00000000000000a1"] == (False, "chain needs 1 to 16 steps")
    assert stored["bhv-00000000000000a2"][0] is False and "allow-list" in stored["bhv-00000000000000a2"][1]
    assert stored["bhv-00000000000000a3"][0] is False and "8192" in stored["bhv-00000000000000a3"][1]
    assert stored["bhv-00000000000000a4"] == (True, "")
    raw = (
        clickhouse.client()
        .query(
            "SELECT count() FROM events FINAL WHERE device_id = {d:String} "
            "AND columns['kind'] = 'behavior_observation' AND mapContains(columns, 'behavior_chain')",
            parameters={"d": org["device"]["device_id"]},
        )
        .result_rows[0][0]
    )
    assert raw == 1, "the invalid chain never reaches the raw store either"


# ------------------------------------------------------------------------------ console: device and counts


def test_device_observations_and_counts_per_rule(api, gw, org):
    now = int(time.time()) - 120
    _post(
        gw,
        org["device"],
        [
            observation("b-1-1", "bhv-0000000000000b01", ts=now),
            observation("b-1-2", "bhv-0000000000000b02", ts=now + 1),
            observation("b-1-3", "bhv-0000000000000b03", rule_id="OEDR-BHV-0008", severity="low", ts=now + 2),
        ],
    )
    _post(gw, org["other"], [observation("b-9-1", "bhv-0000000000000b01", ts=now + 3)])
    h = auth(org["analyst"])
    counts = api.get("/api/behavior/observations/counts", params={"days": 1}, headers=h).json()
    by_rule = {i["rule_id"]: (i["observations"], i["devices"]) for i in counts["items"]}
    # the same detection_id on two hosts is two observations (dedup is per device)
    assert by_rule == {"OEDR-BHV-0002": (3, 2), "OEDR-BHV-0008": (1, 1)}
    assert counts["items"][0]["rule_title"] == "Arquivo baixado e executado" and "sombra" in counts["notice"].lower()
    per_device = api.get("/api/behavior/observations/counts", params={"by": "device"}, headers=h).json()["items"]
    assert {(i["rule_id"], i["hostname"], i["observations"]) for i in per_device} == {
        ("OEDR-BHV-0002", "host-1", 2),
        ("OEDR-BHV-0002", "host-2", 1),
        ("OEDR-BHV-0008", "host-1", 1),
    }
    only = api.get(
        "/api/behavior/observations/counts",
        params={"device_id": org["other"]["device_id"], "rule_id": "OEDR-BHV-0002"},
        headers=h,
    ).json()
    assert only["total"] == 1
    # a window that ends before the observations sees none
    old = api.get(
        "/api/behavior/observations/counts",
        params={"since": "2026-01-01T00:00:00Z", "until": "2026-01-02T00:00:00Z"},
        headers=h,
    ).json()
    assert old["items"] == [] and old["total"] == 0
    for bad in ({"days": 0}, {"days": 91}, {"rule_id": "x"}, {"by": "tenant"}):
        assert api.get("/api/behavior/observations/counts", params=bad, headers=h).status_code in (400, 422), bad
    assert api.get("/api/behavior/observations/counts", headers=auth(org["viewer"])).status_code == 403

    page = api.get(f"/api/devices/{org['device']['device_id']}/behavior", headers=h).json()
    assert page["available"] is True and "só observação" in page["notice"]
    assert [i["detection_id"] for i in page["items"]] == [
        "bhv-0000000000000b03",
        "bhv-0000000000000b02",
        "bhv-0000000000000b01",
    ]
    first = page["items"][-1]
    assert first["rule_id"] == "OEDR-BHV-0002" and first["severity"] == "high" and first["confidence"] == "medium"
    assert first["mitre"] == ["T1105", "T1222.002"] and first["mitre_tactics"] == ["TA0011"]
    assert first["mode"] == "shadow" and first["scope"] == "host" and first["chain_rejected"] == ""
    assert [s["step"] for s in first["chain"]["steps"]] == ["download", "chmod", "exec"]
    assert {c["rule_id"]: c["observations"] for c in page["counts"]} == {"OEDR-BHV-0002": 2, "OEDR-BHV-0008": 1}
    assert page["engine"] is None  # no <behavior/> reported yet
    filtered = api.get(
        f"/api/devices/{org['device']['device_id']}/behavior", params={"rule_id": "OEDR-BHV-0008"}, headers=h
    ).json()
    assert [i["rule_id"] for i in filtered["items"]] == ["OEDR-BHV-0008"]
    stranger = enroll(gw, make_enrollment_token(make_tenant()), hostname="elsewhere")
    assert api.get(f"/api/devices/{stranger['device_id']}/behavior", headers=h).status_code == 404


def test_the_datalake_down_answers_unavailable(api, gw, org, monkeypatch):
    from openedr.http import ApiError

    def down(*_a: Any, **_k: Any) -> Any:
        raise ApiError(503, "datalake_unavailable", "down")

    monkeypatch.setattr(clickhouse, "tenant_query", down)
    h = auth(org["analyst"])
    assert api.get("/api/behavior/observations/counts", headers=h).json()["available"] is False
    page = api.get(f"/api/devices/{org['device']['device_id']}/behavior", headers=h).json()
    assert page["available"] is False and page["items"] == []


# ------------------------------------------------------------------------------ <behavior/> status (contract §4)

STATUS_ATTRS = (
    'mode="shadow" policyMode="alert" policyRev="rev-42" policySeq="42" policyRefused="0" pack="builtin:3f1a9c0e77b2" '
    'rulesLoaded="13" rulesDisabled="1" rulesDisabledUnknown="0" eventsOffered="1843202" eventsDroppedQueue="0" '
    'eventsEvaluated="1843202" eventsLate="3" eventsWithoutIdentity="120" observations="7" observationsDropped="0" '
    'detectionsSuppressed="2" statesLive="311" statesEvicted="0" partialsEvicted="0" treeEvicted="0" '
    'bytesInUse="139022" memoryBudgetBytes="67108864" engineFailures="0" slowEvents="0" maxEventMicros="41"'
)


def test_the_status_element_keeps_only_what_it_recognises():
    parsed = parse_behavior(
        {
            "mode": "alert",  # the effective mode is never alert in this version: dropped
            "policyMode": "alert",
            "pack": "builtin:3f1a9c0e77b2",
            "policyRev": "rev 42",
            "observations": "7",
            "eventsLate": "-1",
            "slowEvents": "1e3",
            "unknown": "x",
        }
    )
    assert parsed == {"policyMode": "alert", "pack": "builtin:3f1a9c0e77b2", "observations": "7"}
    assert parse_behavior(None) == {}


def test_the_status_is_stored_and_shown_on_the_device(api, gw, org):
    device = org["device"]
    xml = status_xml(device, f"{ALL_KINDS},behavior").replace(
        "</cs:computerStatus>", f"<behavior {STATUS_ATTRS}/></cs:computerStatus>"
    )
    report = parse_status(xml.encode())
    assert report.extensions["behavior"]["observations"] == "7" and len(report.extensions["behavior"]) == 26
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text
    with session_scope() as db:
        snapshot = db.get(Device, uuid.UUID(device["device_id"])).status_snapshot
    assert snapshot["behavior"]["mode"] == "shadow" and snapshot["behavior"]["policyMode"] == "alert"
    page = api.get(f"/api/devices/{device['device_id']}/behavior", headers=auth(org["analyst"])).json()
    assert page["engine"]["pack"] == "builtin:3f1a9c0e77b2" and page["engine"]["rulesDisabled"] == "1"
    # an agent before the gate: no response attribute, nothing refused, v1 sent (no behaviorPolicyVersions)
    assert not any(k.startswith("response") for k in page["engine"])
    assert (page["policy_versions"], page["policy_version_sent"], page["response_refused_by"]) == ([1], 1, {})


# The whole element in the order the agent writes it (sensor_wire::behavior::BehaviorStatus::xml, 17/11/2026): 59
# attributes, the additive ones after the 32nd, where the generic extension cap used to cut them.
OFFLINE_DEVICE = {"device_id": str(uuid.uuid4()), "tenant_id": str(uuid.uuid4())}
AGENT_ELEMENT_ATTRS = (
    f"{STATUS_ATTRS} "
    'eventsLateAccepted="0" clockSource="monotonic" rulesOmitted="0" sources="process_exec,file" sourcesMissing="" '
    'execIdentityKernel="10" execIdentityProc="0" execIdentityNone="0" '
    'policyVersion="3" rulesAlert="1" rulesOverrideStale="0" alerts="2" alertsDropped="0" '
    'packSource="channel" packSequence="7" packSwaps="2" packRefused="1" packFallbacks="0" packError="below_floor" '
    'partialsDroppedSwap="4" '
    'responseLatch="on" responseDryRun="true" responseBreaker="closed" responseMaxPerMin="5" '
    'responseRulesPermitted="1" responseProposed="4" responseRefused="1" responseRefusedBy="reused=1" '
    'responseDryRunActions="3" responseExecuted="0" responseBreakerTrips="0" '
    'sourceEventsFiltered="0" sourceEventsDropped="0"'
)
NEW_ATTRS = {
    "policyVersion": "3",
    "rulesAlert": "1",
    "rulesOverrideStale": "0",
    "alerts": "2",
    "alertsDropped": "0",
    "packSource": "channel",
    "packSequence": "7",
    "packSwaps": "2",
    "packRefused": "1",
    "packFallbacks": "0",
    "packError": "below_floor",
    "partialsDroppedSwap": "4",
    "responseLatch": "on",
    "responseDryRun": "true",
    "responseBreaker": "closed",
    "responseMaxPerMin": "5",
    "responseRulesPermitted": "1",
    "responseProposed": "4",
    "responseRefused": "1",
    "responseRefusedBy": "reused=1",
    "responseDryRunActions": "3",
    "responseExecuted": "0",
    "responseBreakerTrips": "0",
    "sourceEventsFiltered": "0",
    "sourceEventsDropped": "0",
}


def test_the_whole_agent_element_reaches_the_parser():
    xml = status_xml(OFFLINE_DEVICE, f"{ALL_KINDS},behavior").replace(
        "</cs:computerStatus>", f"<behavior {AGENT_ELEMENT_ATTRS}/></cs:computerStatus>"
    )
    parsed = parse_status(xml.encode()).extensions["behavior"]
    assert {k: parsed.get(k) for k in NEW_ATTRS} == NEW_ATTRS
    assert parsed["observations"] == "7" and len(parsed) == 26 + len(NEW_ATTRS)


def test_the_additive_attributes_are_validated():
    assert (
        parse_behavior(
            {
                "packSource": "web",
                "packError": "a b",
                "responseLatch": "yes",
                "responseDryRun": "1",
                "responseBreaker": "half",
                "responseProposed": "-1",
                "responseExecuted": "x",
                "sourceEventsDropped": "1e3",
            }
        )
        == {}
    )
    # refusals: only the agent's codes with a positive count, in order; a bad pair is dropped, the rest kept
    refused = "rate_limited=2,critical=1,bogus=9,gone=0,reused=x,no_executor=3"
    assert parse_behavior({"responseRefusedBy": refused}) == {
        "responseRefusedBy": "critical=1,no_executor=3,rate_limited=2"
    }
    assert parse_behavior({"responseRefusedBy": ""}) == {"responseRefusedBy": ""}
    assert parse_refused_by("critical=1,no_executor=3") == {"critical": 1, "no_executor": 3}
    assert parse_refused_by(None) == {}
    # other extensions keep the generic cap of 32 attributes
    many = " ".join(f'a{i}="{i}"' for i in range(40))
    xml = status_xml(OFFLINE_DEVICE).replace("</cs:computerStatus>", f"<futureThing {many}/></cs:computerStatus>")
    assert len(parse_status(xml.encode()).extensions["futureThing"]) == 32


def test_the_pack_weights_are_read_as_12_lowercase_hex():
    """``packWeights`` (agent contract §2.1 and §4, additive): the first 12 hex of the SHA-256 of the pack's
    ``weights.json``; omitted by the agent when the pack has no weights table."""
    weights = "0123456789ab"
    assert parse_behavior({"pack": "builtin:3f1a9c0e77b2", "packWeights": weights})["packWeights"] == weights
    for bad in ("0123456789AB", "0123456789abc", "0123456789a", "sha256:0123456789ab", ""):
        assert "packWeights" not in parse_behavior({"packWeights": bad}), bad
    assert "packWeights" not in parse_behavior({"pack": "builtin:3f1a9c0e77b2"})


def test_the_v3_status_is_stored_and_shown_on_the_device(api, gw, org):
    device = org["device"]
    xml = status_xml(device, f"{ALL_KINDS},behavior", extra=' behaviorPolicyVersions="1,2,3"').replace(
        "</cs:computerStatus>", f"<behavior {AGENT_ELEMENT_ATTRS}/></cs:computerStatus>"
    )
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text
    page = api.get(f"/api/devices/{device['device_id']}/behavior", headers=auth(org["analyst"])).json()
    assert {k: page["engine"].get(k) for k in NEW_ATTRS} == NEW_ATTRS
    assert (page["policy_versions"], page["policy_version_sent"]) == ([1, 2, 3], 3)
    assert page["response_refused_by"] == {"reused": 1}
