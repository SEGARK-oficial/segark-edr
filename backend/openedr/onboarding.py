"""Onboarding by file for the agent's deb/rpm packages (agent contract K4, ``docs/contratos/onboarding-arquivo.md``
in the agent repository; docs/features/installer.md, "Onboarding file").

The ``openedr-agent`` package installs the agent INERT until ``/etc/openedr-agent/onboarding.json`` exists. With it,
the package's maintainer script runs ``sensor-installer onboard --file``, which writes the same site files the thin
installer writes (``install_script``: CA, keyrings, ``agentd.json``, the host architecture's ``updater.json``,
``isolation.json``) and installs with the enrollment token, components and group of the file.

The document is built from the same :class:`install_script.Site` as the thin installer, so a host onboarded by file
is configured exactly like one installed by the script. Unlike the script's single-use grant, the file is meant for a
fleet (Ansible, cloud-init, golden images): each download mints a NEW multi-use enrollment token (stored only as a
digest, like every token) that lives as long as an install link (72 h by default). The file is the secret.
"""

import json
from datetime import datetime
from typing import Any

from openedr.install_links import release_ref
from openedr.install_script import Site
from openedr.models import AgentRelease

V = 1
UPDATE_MODES = ("cloud", "package")
KEYRING_PATHS = {
    "sus_keys": "etc/trust/sus-keys.json",
    "policy_keys": "etc/policy-keys.json",
    "action_keys": "etc/agentd-action-keys.json",
}
TERMINAL_KEY_PATH = "etc/terminal-jwt.pub"


def components(releases: list[AgentRelease]) -> list[str]:
    """What the thin installer would enable, decided platform-side from the planned releases' verified file lists:
    ``sensor`` when every payload ships ``etc/rules.yaml``, ``onaccess`` always, ``antimalware`` when every payload
    ships the engine config and the content keyring, ``isolation`` always (the host drops it when it cannot resolve
    the gateway, as the script does)."""
    refs = [release_ref(r) for r in releases]
    out = []
    if refs and all(r.has_rules for r in refs):
        out.append("sensor")
    out.append("onaccess")
    if refs and all(r.has_av for r in refs):
        out.append("antimalware")
    out.append("isolation")
    return out


def document(
    *,
    site: Site,
    releases: list[AgentRelease],
    ring: str | None,
    token: str,
    update_mode: str,
    group: str | None,
    tenant: str,
    generated_at: datetime,
    expires_at: datetime,
) -> dict[str, Any]:
    """The onboarding document (contract K4 §1). ``releases`` are the Linux releases the host's link would install
    (the ring plan): one ``updater.json`` per architecture among them."""
    if update_mode not in UPDATE_MODES:
        raise ValueError("update_mode")
    arches = sorted({r.arch for r in releases})
    doc: dict[str, Any] = {
        "v": V,
        "tenant": tenant,
        "generated_at": generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "gateway_url": site.gateway_url,
        "ca_pem": site.ca_pem,
        "tls_pin_sha256": list(site.pins),
        "enroll_token": token,
        "update_mode": update_mode,
        "components": components(releases),
        "agentd": site.agentd,
        "updater": {arch: site.updater_for(arch, ring) for arch in arches},
    }
    for field, path in KEYRING_PATHS.items():
        doc[field] = json.loads(site.files[path][0])
    if TERMINAL_KEY_PATH in site.files:
        doc["terminal_jwt_pub"] = site.files[TERMINAL_KEY_PATH][0].decode("ascii")
    if site.anchors_pem:
        doc["trust_anchors_pem"] = site.anchors_pem
    if site.management_cidrs:
        doc["isolation_management_cidrs"] = list(site.management_cidrs)
    if any(r.mode == "supervisor" for r in releases):
        doc["supervisor"] = site.supervisor
    if group:
        doc["group"] = group
    return doc
