"""Cross-repository test: this platform against the REAL intel service (centralops-commercial
``billing_plane.intel``) over HTTP, with licenses issued by the billing-plane itself.

Skipped unless ``scripts/intel_e2e.sh`` (or an operator) provides:

* ``OPENEDR_INTEL_E2E_URL``: the running intel (e.g. http://127.0.0.1:18090);
* ``OPENEDR_INTEL_E2E_LICENSE_A`` / ``OPENEDR_INTEL_E2E_LICENSE_B``: two licenses of two customers (the global
  verdict needs two distinct customers).

Flow: consent at level 2 for two customers → metadata and sample batches accepted → global verdict on the agent
lookup → revocation with erasure at the intel → the intel no longer answers for the revoked tenant.
"""

import hashlib
import json
import os
import time

import httpx
import pytest
from sqlalchemy import select

from openedr.db import session_scope
from openedr.intel import exporter as exporter_mod
from openedr.intel import minimize, terms
from openedr.intel.exporter import Exporter
from openedr.models import IntelExport
from openedr.settings import get_settings
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_intel import ELF, SHA_ELF, _detection_with_file, _store_file

URL = os.environ.get("OPENEDR_INTEL_E2E_URL")
LIC_A = os.environ.get("OPENEDR_INTEL_E2E_LICENSE_A")
LIC_B = os.environ.get("OPENEDR_INTEL_E2E_LICENSE_B")
pytestmark = pytest.mark.skipif(not (URL and LIC_A and LIC_B), reason="needs scripts/intel_e2e.sh")
HMAC_KEY = "e2e-tenant-hmac-key-" + "x" * 32
SEED = "22" * 32


def _configure(monkeypatch, tmp_path, license_token):
    monkeypatch.setenv("OPENEDR_INTEL_ENABLED", "true")
    monkeypatch.setenv("OPENEDR_INTEL_URL", URL)
    monkeypatch.setenv("OPENEDR_INTEL_LICENSE_TOKEN", license_token)
    monkeypatch.setenv("OPENEDR_INTEL_TENANT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("OPENEDR_INTEL_SIGNING_KEY", SEED)
    monkeypatch.setenv("OPENEDR_COLLECTED_FILES_DIR", str(tmp_path))
    get_settings.cache_clear()
    monkeypatch.setattr(exporter_mod, "SETTLE_S", 0)


def _org(api, gw, host):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    device = enroll(gw, make_enrollment_token(tenant), hostname=host)
    return tenant, login(api, admin), device


def _feed(gw, device, items):
    body, headers = feed_request(device, items, batch_id=int(time.time() * 1000) % 2**40)
    assert (
        gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers).status_code
        == 202
    )


def _lookup(gw, device, sha):
    body = {"v": 1, "requestId": "e2e", "files": [{"sha256": sha}]}
    r = gw.post(
        f"/devices/{device['device_id']}/reputation/lookup",
        content=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/json"},
    )
    assert r.status_code == 200, r.text
    return r.json()["results"][0]


def test_platform_to_real_intel(api, gw, monkeypatch, tmp_path, capsys):
    log = []
    _configure(monkeypatch, tmp_path, LIC_A)  # collected files go to tmp_path from the start
    tenant_a, admin_a, dev_a = _org(api, gw, "e2e-host-a")
    tenant_b, admin_b, dev_b = _org(api, gw, "e2e-host-b")
    for dev, tid, alert in ((dev_a, tenant_a, "e2e-a"), (dev_b, tenant_b, "e2e-b")):
        _feed(gw, dev, [_detection_with_file(alert, SHA_ELF, ml=json.dumps({"extractor": "elf-v1", "mode": "report"}))])
        _store_file(tid, dev["device_id"], ELF)

    # 1. consent (level 2) and export, one customer license per tenant
    for tenant, admin, lic in ((tenant_a, admin_a, LIC_A), (tenant_b, admin_b, LIC_B)):
        _configure(monkeypatch, tmp_path, lic)
        r = api.put(
            "/api/intel/sharing", json={"level": 2, "terms_version": terms.CURRENT_VERSION}, headers=auth(admin)
        )
        assert r.status_code == 200, r.text
        stats = Exporter().run_once()
        log.append(f"export tenant={str(tenant)[:8]} stats={stats}")
        with session_scope() as db:
            rows = db.execute(select(IntelExport).where(IntelExport.tenant_id == tenant)).scalars().all()
            states = sorted((e.kind, e.state, e.http_status) for e in rows)
        log.append(f"  batches={states}")
        assert {s for _, s, _ in states} == {"sent"}, states
        assert ("sample", "sent", 200) in states

    # 2. the agent lookup on tenant A: queued first (never waits), then the global verdict
    _configure(monkeypatch, tmp_path, LIC_A)
    first = _lookup(gw, dev_a, SHA_ELF)
    log.append(f"lookup before fetch: {first}")
    # The tenant's own fleet has one device only (min 2), so the answer can only come from the intel.
    assert first["status"] == "unknown"
    Exporter().run_once()
    second = _lookup(gw, dev_a, SHA_ELF)
    log.append(f"lookup after fetch: {second}")
    assert (second["status"], second["score"]) == ("known", 10)

    # 3. revocation: erasure at the intel, and the intel no longer serves the revoked tenant
    r = api.delete("/api/intel/sharing", headers=auth(admin_a))
    log.append(f"revoke: erasure_state={r.json()['erasure_state']}")
    assert r.json()["erasure_state"] == "done"
    pseud_a = minimize.tenant_pseudonym(HMAC_KEY, tenant_a)
    pseud_b = minimize.tenant_pseudonym(HMAC_KEY, tenant_b)
    with httpx.Client(base_url=URL, timeout=10) as c:
        ra = c.get(
            f"/v1/intel/reputation/{SHA_ELF}", headers={"Authorization": f"Bearer {LIC_A}", "X-Intel-Tenant": pseud_a}
        )
        rb = c.get(
            f"/v1/intel/reputation/{SHA_ELF}", headers={"Authorization": f"Bearer {LIC_B}", "X-Intel-Tenant": pseud_b}
        )
    log.append(f"intel after erasure: A={ra.status_code} {ra.json()} B={rb.status_code} {rb.json()}")
    assert ra.status_code == 403 and ra.json()["error"] == "consent_missing"
    # Only customer B is left: below the 2 distinct customers needed to condemn.
    assert rb.status_code == 200 and rb.json()["status"] == "unknown"
    assert hashlib.sha256(ELF).hexdigest() == SHA_ELF
    with capsys.disabled():
        print("\n".join(["", "=== intel e2e ===", *log]))
    get_settings.cache_clear()
