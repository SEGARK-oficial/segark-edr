"""Update channel: package upload, catalog publication, anonymous delivery shaped like crate 15 expects."""

import hashlib
import json
import uuid

from sqlalchemy import update

from openedr.db import session_scope
from openedr.models import UpdateCatalog
from tests.conftest import auth, login, make_tenant, make_user

PAYLOAD = b"SDD3" + bytes(range(256)) * 40


def _admins(api):
    tenant = make_tenant()
    _, root = make_user(tenant, "admin", platform_admin=True)
    _, admin = make_user(tenant, "admin")
    return login(api, root), login(api, admin)


def _upload(api, token, name="sensor-core", version="3.0.1", sequence=None, payload=PAYLOAD):
    seq = sequence if sequence is not None else uuid.uuid4().int % 10**9 + 1
    return api.post(
        "/api/updates/packages",
        headers=auth(token),
        files={"file": ("p.dat", payload)},
        data={"name": name, "version": version, "sequence": str(seq), "kind": "product"},
    )


def test_only_platform_admins_upload_and_sequence_never_goes_back(api):
    root, admin = _admins(api)
    assert _upload(api, admin).status_code == 403
    name = f"comp-{uuid.uuid4().hex[:6]}"
    first = _upload(api, root, name=name, sequence=10, payload=PAYLOAD + b"1")
    assert first.status_code == 201 and first.json()["sha256"] == hashlib.sha256(PAYLOAD + b"1").hexdigest()
    assert _upload(api, root, name=name, sequence=10, payload=PAYLOAD + b"2").status_code == 409
    assert _upload(api, root, name=name, sequence=9, payload=PAYLOAD + b"3").status_code == 409
    assert _upload(api, root, name="../evil", payload=PAYLOAD + b"4").status_code == 400
    assert _upload(api, root, name=name, sequence=11, payload=b"").status_code == 400


def test_catalog_is_pending_until_signed_then_served_with_the_signature_header(api, gw):
    root, _ = _admins(api)
    pkg = _upload(api, root, name=f"core-{uuid.uuid4().hex[:6]}", payload=PAYLOAD + b"c").json()
    published = api.post("/api/updates/catalog", json={"package_ids": [pkg["id"]]}, headers=auth(root)).json()
    assert published["status"] == "pending"
    assert gw.get("/sus/catalog.json").status_code == 404  # never served unsigned
    header = f"sha256={published['sha256']}; size=1; iat=1; exp=99999999999; sig={'ab' * 64}; kid=update-1"
    with session_scope() as db:
        db.execute(
            update(UpdateCatalog)
            .where(UpdateCatalog.id == uuid.UUID(published["id"]))
            .values(status="signed", signature_header=header, iat=1, exp=99999999999)
        )
    r = gw.get("/sus/catalog.json")
    assert r.status_code == 200 and r.headers["X-Content-Signature"] == header and "GMT" in r.headers["Date"]
    body = json.loads(r.content)
    assert body["packages"][0]["path"] == pkg["path"] and hashlib.sha256(r.content).hexdigest() == published["sha256"]


def test_packages_are_served_with_ranges_and_nothing_else(api, gw):
    root, _ = _admins(api)
    payload = PAYLOAD + b"range"
    pkg = _upload(api, root, name=f"supp-{uuid.uuid4().hex[:6]}", payload=payload).json()
    full = gw.get(f"/pkg/{pkg['path']}")
    assert full.status_code == 200 and full.content == payload
    part = gw.get(f"/pkg/{pkg['path']}", headers={"Range": "bytes=10-19"})
    assert part.status_code == 206 and part.content == payload[10:20]
    assert part.headers["Content-Range"] == f"bytes 10-19/{len(payload)}"
    assert gw.get("/pkg/../../etc/passwd").status_code == 404
    assert gw.get(f"/pkg/{'0' * 64}.dat").status_code == 404
