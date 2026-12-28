"""Quantos hosts obedecem de fato à política de captura das conversas de IA (contrato C1; a aba Privacidade).

A captura vem ligada por padrão. Um agente que captura e não lê a política (o do Windows anterior a
``<policy aiConversationPolicy="1">``) segue no padrão, ``full``, mesmo quando a organização escolhe ``off``. Cada host
ativo cai em um estado, pelo que o agente anuncia e pelo manifesto dele, nunca pelo sistema operacional:

* ``applying``: lê a política e já aplicou o manifesto assinado vigente;
* ``waiting``: lê a política, mas o manifesto ainda não foi assinado, não chegou ou foi recusado. O agente segue na
  última política válida; o do Windows que nunca teve uma não captura;
* ``unsupported``: captura e não lê a política: vale o padrão, qualquer que seja a escolha da organização;
* ``no_capture``: o agente não anuncia captura (anterior a ela).
"""

import uuid
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, load_only

from openedr.models import AiGovernancePolicy, Device, DevicePolicy, DeviceState
from openedr.policy.compiler import (
    conversation_capture_announced,
    conversation_policy_native,
    conversation_policy_only,
    conversation_policy_supported,
)

STATES = ("applying", "waiting", "unsupported", "no_capture")
LIST_MAX = 50


def host_state(device: Device, manifest: DevicePolicy | None, policy: AiGovernancePolicy | None) -> str:
    snap = device.status_snapshot or {}
    reported = snap.get("aiConversations") if isinstance(snap.get("aiConversations"), dict) else None
    if not conversation_policy_supported(device):
        return "unsupported" if reported is not None or conversation_capture_announced(device) else "no_capture"
    announced = snap.get("policy") if isinstance(snap.get("policy"), dict) else {}
    if manifest is None or manifest.status != "signed" or announced.get("revApplied") != manifest.rev:
        return "waiting"
    if policy is not None and not any(c.get("kind") == "app_control" for c in manifest.chunks or []):
        return "waiting"
    alone = conversation_policy_only(device) or conversation_policy_native(device)
    if alone and (reported or {}).get("policy") in ("waiting", "invalid"):
        return "waiting"
    return "applying"


def rollout(db: Session, tenant_id: uuid.UUID, policy: AiGovernancePolicy | None) -> dict[str, Any]:
    """As contagens por estado (total e por sistema) e os hosts em que a escolha da organização não vale."""
    rows = db.execute(
        select(Device, DevicePolicy)
        .outerjoin(DevicePolicy, DevicePolicy.device_id == Device.id)
        .where(Device.tenant_id == tenant_id, Device.visible(), Device.state == DeviceState.ACTIVE.value)
        .options(
            load_only(Device.id, Device.hostname, Device.os, Device.agent_version, Device.status_snapshot),
            load_only(DevicePolicy.device_id, DevicePolicy.status, DevicePolicy.rev, DevicePolicy.chunks),
        )
        .order_by(Device.hostname, Device.id)
    ).all()
    counts: Counter[str] = Counter()
    by_os: dict[str, Counter[str]] = {"linux": Counter(), "windows": Counter()}
    unsupported = []
    honoring = 0
    for device, manifest in rows:
        os_name = "windows" if device.os == "windows" else "linux"
        state = host_state(device, manifest, policy)
        counts[state] += 1
        by_os[os_name][state] += 1
        honoring += os_name == "windows" and conversation_policy_supported(device)
        if state == "unsupported" and len(unsupported) < LIST_MAX:
            unsupported.append(
                {
                    "device_id": str(device.id),
                    "hostname": device.hostname,
                    "os": os_name,
                    "agent_version": device.agent_version,
                }
            )
    windows = sum(by_os["windows"].values())
    return {
        "hosts": {
            "total": len(rows),
            **{s: counts.get(s, 0) for s in STATES},
            "by_os": {o: {s: c.get(s, 0) for s in STATES} for o, c in by_os.items()},
        },
        "unsupported_hosts": unsupported,
        "windows_hosts": {"total": windows, "honoring": honoring, "not_honoring": windows - honoring},
    }
