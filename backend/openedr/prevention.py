"""Effective prevention per device (agent contract ``docs/contratos/prevencao-opt-in.md`` §3 item 4 and §4).

Agents from the integration of 2026-11-01 act on the prevention flags (``onaccess.block``,
``response.kill_enforce``, ``onaccess.process_termination``, ``isolation.auto_enabled``) only when
``prevention.opt_in`` is true in the same signed ``feature_flags`` chunk; otherwise they detect and report.
The console shows one of:

* ``active``: a prevention flag is on and the customer's acceptance is there (or the agent package forces it);
* ``detect_only``: no prevention flag is asked for (or there is no policy at all: the agent package leaves the
  decision to the cloud, so nothing blocks);
* ``requested_without_opt_in``: the policy asks for prevention, the acceptance is missing, so the agent only
  detects.

Sources, best first:

1. The agent's own verdict (contract §4, agent pacote 5): attributes of ``<policy …/>`` in the ``computerStatus``:
   ``preventionOptIn`` (``true``/``false``: the effective acceptance), ``preventionRequestedWithoutOptIn`` (flag
   names, comma separated, empty = none: asked by the signed policy and suppressed for lack of the acceptance) and
   ``preventionForcedByPackage`` (likewise: forced with ``"always"`` by the local package, outside the gate; the
   official package never does it). An older agent does not send them (absent is not empty).
2. Absent there, the device's manifest: the ``feature_flags`` chunk the platform compiled for it (signed or still
   pending), i.e. what was asked, with ``applied`` saying whether the agent reported that revision. An agent from
   before the gate ignores ``prevention.opt_in``, so for it "pedida sem aceite" still prevents.

Windows devices are not covered (their agent does not read ``prevention.opt_in``): None.
"""

import json
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr.models import Device, DevicePolicy, PolicyChunk
from openedr.policy.types import PREVENTION_OPT_IN

ACTIVE, DETECT_ONLY, REQUESTED_WITHOUT_OPT_IN = "active", "detect_only", "requested_without_opt_in"
STATES = (ACTIVE, DETECT_ONLY, REQUESTED_WITHOUT_OPT_IN)
# The flags the agent gates behind the acceptance (``response.kill_enabled`` alone is the audit mode: detection).
PREVENTION_FLAGS = (
    "onaccess.block",
    "response.kill_enforce",
    "onaccess.process_termination",
    "isolation.auto_enabled",
    # Automatic containment of one container (``response.container_isolation_enabled`` alone is the audit mode).
    "response.container_isolation_enforce",
    # Resposta de rede das regras (contrato do agente bloqueio-rede.md §2.1): bloquear o IP remoto e isolar a rede do
    # processo; ``_enabled`` sozinha é a auditoria.
    "response.network_block_enforce",
    "response.process_isolation_enforce",
)
# Contract §4: only schema names (``[a-z0-9._-]``) go in the lists; a few unknown ones are kept (the list may grow).
_FLAG_NAME = re.compile(r"^[a-z0-9._-]{1,64}$")
MAX_LISTED = 8
OPT_IN_ATTR, SUPPRESSED_ATTR, FORCED_ATTR = (
    "preventionOptIn",
    "preventionRequestedWithoutOptIn",
    "preventionForcedByPackage",
)


def _flag_list(value: Any) -> list[str] | None:
    """A comma-separated list of flag names; None when the attribute is absent or not text."""
    if not isinstance(value, str):
        return None
    names = [n.strip() for n in value.split(",") if _FLAG_NAME.fullmatch(n.strip())]
    return list(dict.fromkeys(names))[:MAX_LISTED]


def reported(snapshot: dict[str, Any] | None) -> dict[str, Any] | None:
    """The agent's verdict from ``<policy>`` (contract §4); None for an agent that does not send it."""
    policy = (snapshot or {}).get("policy")
    if not isinstance(policy, dict):
        return None
    raw_opt_in = policy.get(OPT_IN_ATTR)
    opt_in = {"true": True, "false": False}.get(raw_opt_in) if isinstance(raw_opt_in, str) else None
    suppressed, forced = _flag_list(policy.get(SUPPRESSED_ATTR)), _flag_list(policy.get(FORCED_ATTR))
    if opt_in is None and suppressed is None and forced is None:
        return None
    return {"opt_in": opt_in, "suppressed": suppressed, "forced": forced}


def decide(report: dict[str, Any] | None, *, opt_in: bool | None, policy_flags: dict[str, bool]) -> str:
    """The indicator: the agent's verdict when it sent one, else inferred from the flags the policy asks for."""
    asked = any(policy_flags.get(f) is True for f in PREVENTION_FLAGS)
    if report is not None:
        if report["suppressed"]:
            return REQUESTED_WITHOUT_OPT_IN
        if report["forced"]:
            return ACTIVE  # outside the gate: acts whatever the acceptance says
        if report["suppressed"] is not None or report["opt_in"] is not None:
            # Nothing suppressed: prevention acts exactly when the acceptance is there and something is asked.
            return ACTIVE if report["opt_in"] is True and asked else DETECT_ONLY
    if not asked:
        return DETECT_ONLY
    return ACTIVE if opt_in is True else REQUESTED_WITHOUT_OPT_IN


def manifest_flags(db: Session, device_id: Any) -> tuple[DevicePolicy | None, dict[str, bool] | None]:
    """The device's manifest and the content of its ``feature_flags`` chunk (None when it has none)."""
    manifest = db.get(DevicePolicy, device_id)
    if manifest is None:
        return None, None
    sha = next((c.get("sha256") for c in manifest.chunks or [] if c.get("kind") == "feature_flags"), None)
    if not isinstance(sha, str):
        return manifest, None
    content = db.execute(
        select(PolicyChunk.content).where(PolicyChunk.sha256 == sha, PolicyChunk.kind == "feature_flags")
    ).scalar_one_or_none()
    try:
        flags = json.loads(content) if content is not None else None
    except ValueError:
        flags = None
    if not isinstance(flags, dict):
        return manifest, None
    return manifest, {k: v for k, v in flags.items() if isinstance(k, str) and isinstance(v, bool)}


def device_prevention(db: Session, device: Device) -> dict[str, Any] | None:
    """The device page's prevention indicator; None on Windows."""
    if device.os == "windows":
        return None
    snap = device.status_snapshot or {}
    manifest, policy_flags = manifest_flags(db, device.id)
    report = reported(snap)
    flags = policy_flags or {}
    opt_in = report["opt_in"] if report is not None else None
    if opt_in is None and policy_flags is not None:
        opt_in = policy_flags.get(PREVENTION_OPT_IN) is True
    policy = snap.get("policy") if isinstance(snap.get("policy"), dict) else {}
    signed_rev = manifest.rev if manifest is not None and manifest.status == "signed" else None
    return {
        "state": decide(report, opt_in=opt_in, policy_flags=flags),
        # agent: the agent's verdict (contract §4); policy: inferred from the manifest; none: no policy, no report.
        "source": "agent" if report is not None else ("policy" if policy_flags is not None else "none"),
        "opt_in": opt_in,
        "requested": [f for f in PREVENTION_FLAGS if flags.get(f) is True],
        # The agent's lists (None: an agent that does not send them).
        "suppressed": report["suppressed"] if report is not None else None,
        "forced_by_package": report["forced"] if report is not None else None,
        "policy_rev": signed_rev,
        # The agent reported the signed revision (None: no signed manifest to compare with).
        "applied": None if signed_rev is None else policy.get("revApplied") == signed_rev,
    }
