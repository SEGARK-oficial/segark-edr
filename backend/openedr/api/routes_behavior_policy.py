"""Motor comportamental na política Proteção contra ameaças: promotion of rules to alert and the response status.

* ``POST /api/policies/{id}/behavior/promotion/preview`` (admin): reads the ``sombra.json`` the agent repository's
  ``medir.py`` writes (``policy.promotion``), puts each proposed rule next to what the platform knows (the rule
  version the fleet last reported, the pack the devices run, the policy's kill-switch and current modes) and, for the
  rules the administrator ticks, the new content's diff. Writes nothing.
* ``POST /api/policies/{id}/behavior/promotion/generate`` (admin): the same ``sombra.json`` computed by the platform
  from its own shadow observations (``policy.shadow_measure``, a port of ``medir.py``): the devices for which the
  policy is the effective one and that run the measured platform, the window, the host health, the observations per
  host per day and the embedded criteria. The laboratory results and the human reviews are attached by the
  administrator, in ``medir.py``'s formats. Writes nothing: the console reviews the report through the preview and
  the apply below, exactly like an imported file (the audit records ``origin``).
* ``POST /api/policies/{id}/behavior/promotion`` (admin): the same checks again, then a NEW draft version with
  ``rules.<id> = {"mode": "alert", "version": N}`` for the accepted rules only, from the policy's current content
  (the published version, else the base policy's). It needs ``confirm: true``, the hash the preview showed and the
  published version it started from (409 when either moved), and a reason for each proposed rule left out. The audit
  trail records who, the proposal's SHA-256, the window and pack measured, the rules accepted, refused (with the
  reason) and blocked. Publishing is the existing ``POST .../versions/{n}/publish`` (a separate, confirmed step).
* ``GET /api/policies/{id}/behavior/response`` (analyst): the response latch, dry-run, ceiling and per-rule
  permissions of the published version, and per device where the policy is the effective one the response gate's
  state from its last status (``<behavior/>`` v3: latch, dry-run, breaker, proposed/refused/dry-run/executed, refusals
  by code) and whether the platform sends it the v3 chunk.

Changing the response itself is an ordinary version (``POST .../versions``): turning the latch on, leaving the
dry-run and permitting an action are risky changes (``types.risky_changes``), audited with the diff and waiting for a
second administrator when the tenant requires one. That route never promotes (``routes_policies._require_no_promotion``,
409 ``promotion_required``): a rule goes to alert only through ``promotion_apply`` above, which writes its version
itself, and a response permission only on a rule in alert in that version in the published content. Raising a rule to
alert is a risky change as well.
"""

import uuid
from collections import Counter
from datetime import date, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr.api import routes_behavior
from openedr.api.routes_policies import (
    _audit,
    _content,
    _policy,
    _reference,
    _require_mutable,
    _single_version_view,
    _touch,
)
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.gateway.status_xml import parse_refused_by
from openedr.http import ApiError
from openedr.models import Device, Policy, PolicyVersion
from openedr.policy import behavior, promotion, shadow_measure
from openedr.policy.compiler import (
    active_devices,
    behavior_versions_announced,
    behavior_wire_version,
    load_policies,
    resolve_loaded,
)
from openedr.policy.types import risky_changes
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api", tags=["behavior"])

# The window the rule version in use is read from (the newest observation of each rule in the tenant).
VERSION_LOOKBACK_DAYS = 30
MAX_STATUS_DEVICES = 500
# The ``<behavior/>`` v3 gate attributes shown per device (``status_xml.BEHAVIOR_COUNTERS``/``BEHAVIOR_ENUMS``).
RESPONSE_ATTRS = (
    "responseLatch",
    "responseDryRun",
    "responseBreaker",
    "responseMaxPerMin",
    "responseRulesPermitted",
    "responseProposed",
    "responseRefused",
    "responseDryRunActions",
    "responseExecuted",
    "responseBreakerTrips",
    "policyVersion",
    "rulesAlert",
    "rulesOverrideStale",
    "pack",
    "mode",
)


class PromotionPreview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # The file as the operator has it: its SHA-256 is what the audit trail records (``sha256sum sombra.json``).
    report: str = Field(min_length=1, max_length=promotion.MAX_REPORT_BYTES)
    accepted: list[str] = Field(default_factory=list, max_length=promotion.MAX_RULES)

    @field_validator("accepted")
    @classmethod
    def _ids(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value) or not all(behavior.valid_rule_id(r) for r in value):
            raise ValueError("accepted: distinct OEDR-BHV-NNNN ids")
        return value


class PromotionApply(PromotionPreview):
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    # The published version the preview started from (``null``: the policy had none; the base policy's content).
    base_version: int | None
    refusals: dict[str, str] = Field(default_factory=dict, max_length=promotion.MAX_RULES)
    note: str = Field(min_length=1, max_length=500)
    confirm: Literal[True]

    @field_validator("refusals")
    @classmethod
    def _reasons(cls, value: dict[str, str]) -> dict[str, str]:
        out = {}
        for rule, reason in value.items():
            text = reason.strip()
            if not behavior.valid_rule_id(rule):
                raise ValueError("refusals: OEDR-BHV-NNNN ids")
            if not 3 <= len(text) <= promotion.MAX_REASON or not text.isprintable():
                raise ValueError(f"refusals[{rule}]: 3 to {promotion.MAX_REASON} printable characters")
            out[rule] = text
        return out


class PromotionGenerate(BaseModel):
    """The ``medir.py`` options that make sense inside the platform (the device set is the policy's own)."""

    model_config = ConfigDict(extra="forbid")
    platform: Literal["linux", "windows"] = "linux"
    days: int = Field(default=7, ge=1, le=shadow_measure.MAX_DAYS)
    # Exclusive end of the window, 00:00 UTC (``--ate``); default today.
    until: date | None = None
    # The pack the measurement must hold the hosts to (``--pacote``); default the most common one in shadow.
    pack: str | None = Field(default=None, pattern=r"^builtin:[0-9a-f]{12}$")
    # ``resultados.json`` of the laboratory (``--laboratorio``) and ``revisadas.json`` (``--revisadas``), as text.
    laboratory: list[Annotated[str, Field(min_length=1, max_length=promotion.MAX_REPORT_BYTES)]] = Field(
        default_factory=list, max_length=shadow_measure.MAX_LAB_RUNS
    )
    reviews: str | None = Field(default=None, max_length=promotion.MAX_REPORT_BYTES)


def _threat_policy(db: Session, principal: Principal, policy_id: uuid.UUID, lock: bool = False) -> Policy:
    policy = _policy(db, principal, policy_id, lock=lock)
    if policy.type != "threat_protection":
        raise ApiError(409, "wrong_type", "the behavioural engine lives in a threat protection policy")
    return policy


def _policy_devices(db: Session, policy: Policy) -> list[Device]:
    """The active devices for which this policy is the effective one of its type (as ``policy_impact`` resolves)."""
    loaded = load_policies(db, policy.tenant_id)
    out = []
    for device in active_devices(db, policy.tenant_id):
        candidate = resolve_loaded(loaded, device).get(policy.type)
        if candidate is not None and candidate.policy_id == policy.id:
            out.append(device)
    return sorted(out, key=lambda d: (d.hostname.lower(), str(d.id)))


def _engine(device: Device) -> dict[str, Any]:
    snapshot = device.status_snapshot or {}
    engine = snapshot.get("behavior")
    return engine if isinstance(engine, dict) else {}


def _observed_versions(principal: Principal) -> dict[str, int] | None:
    """The newest rule version each rule was observed in, tenant-wide (``None`` while the data lake is down)."""
    tid = str(principal.tenant_id)
    end = utc_now()
    q = routes_behavior._query(tid, end - timedelta(days=VERSION_LOOKBACK_DAYS), end)
    try:
        rows = routes_behavior.per_rule(tid, q)
    except ApiError as exc:
        if exc.status != 503:
            raise
        return None
    return {r["rule_id"]: r["rule_version"] for r in rows if r["rule_id"] and isinstance(r["rule_version"], int)}


def _evaluate(db: Session, principal: Principal, policy: Policy, body: PromotionPreview) -> dict[str, Any]:
    try:
        report = promotion.parse_report(body.report)
    except promotion.PromotionError as exc:
        raise ApiError(400, "invalid_proposal", str(exc)) from exc
    base = _reference(db, policy)
    devices = _policy_devices(db, policy)
    packs = Counter(p for p in (_engine(d).get("pack") for d in devices) if isinstance(p, str) and p)
    result = promotion.evaluate(report, base.get("behavior") or {}, _observed_versions(principal), packs)
    if not devices:
        result["warnings"].append("nenhum dispositivo usa esta política agora: o pacote em uso não foi conferido")
    latest = db.execute(
        select(func.max(PolicyVersion.version)).where(PolicyVersion.policy_id == policy.id)
    ).scalar_one()
    if latest is not None and policy.published_version is not None and latest > policy.published_version:
        result["warnings"].append(
            f"há versão mais nova que a vigente (v{latest}, não publicada): a promoção parte da vigente, "
            f"v{policy.published_version}, e não leva o que só existe na v{latest}"
        )
    rules = {r["id"]: r for r in result["rules"]}
    refused = [r for r in body.accepted if not (rules.get(r) or {}).get("acceptable")]
    if refused:
        raise ApiError(
            409,
            "not_acceptable",
            "these rules cannot be promoted from this proposal: "
            + "; ".join(
                f"{r}: " + ("; ".join(rules[r]["blockers"]) if r in rules and rules[r]["blockers"] else "not proposed")
                for r in refused
            ),
        )
    accepted = {r: rules[r]["version"] for r in body.accepted}
    candidate = promotion.build(base, accepted)
    result.update(
        sha256=promotion.report_sha256(body.report),
        base_version=policy.published_version,
        latest_version=latest,
        accepted=sorted(accepted),
        diff=promotion.rules_diff(base, candidate),
        content=candidate if accepted else None,
        risky_changes=risky_changes(policy.type, base, candidate) if accepted else [],
    )
    return result


@router.post("/policies/{policy_id}/behavior/promotion/preview")
def promotion_preview(
    policy_id: uuid.UUID,
    body: PromotionPreview,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _threat_policy(db, principal, policy_id)
    _require_mutable(policy)
    result = _evaluate(db, principal, policy, body)
    if result["content"] is not None:
        result["content"] = _content(policy.type, result["content"])
    return result


@router.post("/policies/{policy_id}/behavior/promotion/generate")
def promotion_generate(
    policy_id: uuid.UUID,
    body: PromotionGenerate,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _threat_policy(db, principal, policy_id)
    _require_mutable(policy)
    now = utc_now()
    try:
        since, until = shadow_measure.window(body.days, body.until, now)
        crit = shadow_measure.load_criteria()
        reviewed = shadow_measure.parse_reviews(body.reviews)
        lab = shadow_measure.parse_lab(body.laboratory)
    except shadow_measure.MeasureError as exc:
        raise ApiError(400, "invalid_input", str(exc)) from exc
    devices = [d for d in _policy_devices(db, policy) if d.os == body.platform]
    data = shadow_measure.collect(str(principal.tenant_id), devices, since, until)
    report = shadow_measure.analyze(
        data,
        matrix=shadow_measure.load_matrix(),
        platform=body.platform,
        since=since,
        until=until,
        crit=crit,
        reviewed=reviewed,
        lab_runs=lab,
        expected_pack=body.pack,
        policy=_reference(db, policy).get("behavior") or {},
    )
    report["origem"] = shadow_measure.origin(policy.id, now, lab_runs=len(lab), reviews=len(reviewed))
    text = shadow_measure.report_text(report)
    if len(text.encode()) > promotion.MAX_REPORT_BYTES:
        raise ApiError(
            413, "report_too_large", "the measurement is larger than a proposal may be; narrow the policy's devices"
        )
    promotion.parse_report(text)  # the review reads it back: never hand the console a report it would refuse
    return {
        "report": text,
        "sha256": promotion.report_sha256(text),
        "window": report["janela"],
        "hosts": {k: v for k, v in report["hosts"].items() if k != "lista"},
        "complete": report["dados_completos"],
        "global_refusals": report["recusas_globais"],
        "proposed": report["promovidas_na_proposta"],
    }


@router.post("/policies/{policy_id}/behavior/promotion", status_code=201)
def promotion_apply(
    policy_id: uuid.UUID,
    body: PromotionApply,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _threat_policy(db, principal, policy_id, lock=True)
    _require_mutable(policy)
    if not body.accepted:
        raise ApiError(400, "invalid_request", "accepted: at least one rule (nothing to promote otherwise)")
    if promotion.report_sha256(body.report) != body.sha256:
        raise ApiError(409, "proposal_changed", "the proposal is not the one previewed; preview it again")
    if body.base_version != policy.published_version:
        raise ApiError(409, "stale_base", "the published version changed since the preview; preview the proposal again")
    result = _evaluate(db, principal, policy, body)
    proposed = {r["id"]: r for r in result["rules"] if r["proposed"]}
    accepted = set(body.accepted)
    left_out = {r for r, v in proposed.items() if v["acceptable"] and r not in accepted}
    stray = sorted(set(body.refusals) - left_out)
    if stray:
        raise ApiError(400, "invalid_request", f"refusals: only for proposed rules left out ({', '.join(stray)})")
    missing = sorted(left_out - set(body.refusals))
    if missing:
        raise ApiError(400, "invalid_request", f"refusals: a reason for each rule left out ({', '.join(missing)})")
    content = _content(policy.type, result["content"])
    latest = result["latest_version"]
    version = PolicyVersion(
        policy_id=policy.id,
        tenant_id=principal.tenant_id,
        version=(latest or 0) + 1,
        content=content,
        note=body.note,
        created_by=principal.user.id,
    )
    db.add(version)
    _touch(policy, principal)
    db.flush()
    _audit(
        db,
        principal,
        request,
        "policy.version_create",
        policy,
        {"version": version.version, "source": "behavior_promotion"},
    )
    _audit(
        db,
        principal,
        request,
        "policy.behavior_promotion",
        policy,
        {
            "version": version.version,
            "base_version": policy.published_version,
            "proposal_sha256": result["sha256"],
            "origin": result["origin"],
            "platform": result["platform"],
            "window": result["window"],
            "reference_pack": result["reference_pack"],
            "accepted": [{"rule": r, "version": proposed[r]["version"]} for r in sorted(accepted)],
            "refused": [
                {"rule": r, "version": proposed[r]["version"], "reason": body.refusals[r]} for r in sorted(left_out)
            ],
            "blocked": [
                {"rule": r, "version": v["version"], "reasons": v["blockers"]}
                for r, v in sorted(proposed.items())
                if not v["acceptable"]
            ],
            "warnings": result["warnings"],
        },
    )
    db.commit()
    return {
        **_single_version_view(db, policy, version),
        "promotion": {
            "sha256": result["sha256"],
            "accepted": sorted(accepted),
            "refused": sorted(left_out),
            "diff": result["diff"],
        },
    }


def _device_view(device: Device, containing: list[str]) -> dict[str, Any]:
    engine = _engine(device)
    sent = behavior_wire_version(device)
    return {
        "device_id": str(device.id),
        "hostname": device.hostname,
        "os": device.os,
        "last_status_at": iso(device.last_status_at),
        "policy_versions": sorted(behavior_versions_announced(device)),
        "policy_version_sent": sent,
        # Only an agent that announces v3 receives the response; the others get it rebaixada without any
        # (``compiler._behavior_downgraded_ref``).
        "receives_response": sent >= behavior.VERSION_RESPONSE,
        # Rules whose ``contain_ai_instance`` this agent does not read (v4): the rest of the chunk still reaches it.
        "containment_dropped": [] if sent >= behavior.VERSION_CONTAIN else containing,
        "reports_gate": "responseLatch" in engine,
        "engine": {k: engine[k] for k in RESPONSE_ATTRS if k in engine},
        "refused_by": parse_refused_by(engine.get("responseRefusedBy")),
    }


@router.get("/policies/{policy_id}/behavior/response")
def response_status(
    policy_id: uuid.UUID,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _threat_policy(db, principal, policy_id)
    content = _reference(db, policy) if policy.published_version is not None else {}
    section = content.get("behavior") or {}
    devices = _policy_devices(db, policy)
    containing = behavior.containing(section)
    views = [_device_view(d, containing) for d in devices[:MAX_STATUS_DEVICES]]
    totals: Counter[str] = Counter()
    for view in views:
        for key in ("responseProposed", "responseRefused", "responseDryRunActions", "responseExecuted"):
            value = view["engine"].get(key)
            if isinstance(value, str) and value.isdigit():
                totals[key] += int(value)
    refused_by: Counter[str] = Counter()
    for view in views:
        refused_by.update(view["refused_by"])
    return {
        "published_version": policy.published_version,
        "mode": section.get("mode", "off"),
        "latch": behavior.response_latch(section),
        "promoted": behavior.promoted(section),
        "permitted": behavior.permitted(section),
        "actions": list(behavior.RESPONSE_ACTIONS),
        # The rules the console offers ``contain_ai_instance`` for (sequences correlated by the agent instance).
        "contain_rules": list(behavior.INSTANCE_SEQUENCE_RULES),
        "max_per_min_limit": behavior.RESPONSE_MAX_PER_MIN,
        "devices": views,
        "total": len(devices),
        "truncated": len(devices) > MAX_STATUS_DEVICES,
        "totals": {
            "proposed": totals["responseProposed"],
            "refused": totals["responseRefused"],
            "dry_run": totals["responseDryRunActions"],
            "executed": totals["responseExecuted"],
        },
        "refused_by": dict(sorted(refused_by.items())),
    }
