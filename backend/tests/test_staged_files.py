"""Real database/gateway tests: file delivery is device/operator-bound and every URL is single-use."""

import hashlib
import uuid
from datetime import timedelta
from urllib.parse import urlsplit

from sqlalchemy import select

from openedr import staged_files
from openedr.db import session_scope
from openedr.models import Device, FileTransfer, StagedFile
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_remote_response import _create, _stored_payload
from tests.test_remote_response import ctx as ctx


def stage(api, ctx, data=b"response attachment", **kwargs):
    return api.post(
        f"/api/devices/{ctx['device']['device_id']}/staged-files",
        params={"filename": "triage.txt"},
        content=data,
        headers=auth(ctx[kwargs.get("who", "responder")]),
    )


def deliver(api, ctx, stage_id, destination="/tmp/triage.txt"):
    return _create(api, ctx, "DownloadFile", {"stagedFileId": stage_id, "destinationPath": destination})


def path_of_url(action_id):
    url = urlsplit(_stored_payload(action_id)["url"])
    return f"{url.path}?{url.query}"


def test_staging_resolves_only_server_hash_size_url_and_never_executes(api, gw, ctx):
    data = b"response attachment"
    uploaded = stage(api, ctx, data)
    assert uploaded.status_code == 201, uploaded.text
    record = uploaded.json()
    assert record["sha256"] == hashlib.sha256(data).hexdigest()
    created = deliver(api, ctx, record["id"])
    assert created.status_code == 201, created.text
    action_id = created.json()["id"]
    payload = _stored_payload(action_id)
    assert payload["sizeBytes"] == len(data) and payload["sha256"] == record["sha256"]
    assert payload["executable"] is False and "stagedFileId" not in payload
    assert payload["url"] not in created.text
    path = path_of_url(action_id)
    # Wrong HTTP method cannot turn delivery into collection or consume its GET authorization.
    assert gw.put(path, content=b"forged").status_code == 404
    received = gw.get(path)
    assert received.status_code == 200 and received.content == data
    assert received.headers["cache-control"] == "no-store"
    assert received.headers["x-content-type-options"] == "nosniff"
    assert gw.get(path).status_code == 404
    assert deliver(api, ctx, record["id"]).status_code == 409
    listed = api.get("/api/collected-files", headers=auth(ctx["responder"])).json()
    assert listed["total"] == 0


def test_staged_file_is_bound_to_tenant_operator_and_device(api, gw, ctx):
    stage_id = stage(api, ctx).json()["id"]
    _, name = make_user(ctx["tenant"], "responder")
    other = {**ctx, "responder": login(api, name)}
    assert deliver(api, other, stage_id).status_code == 404
    other_device = enroll(gw, make_enrollment_token(ctx["tenant"]))
    assert deliver(api, {**ctx, "device": other_device}, stage_id).status_code == 404
    tenant = make_tenant()
    _, username = make_user(tenant, "responder")
    foreign = {"device": enroll(gw, make_enrollment_token(tenant)), "responder": login(api, username)}
    assert deliver(api, foreign, stage_id).status_code == 404
    assert stage(api, ctx, who="analyst").status_code == 403
    assert deliver(api, ctx, stage_id).status_code == 201


def test_partial_hybrid_and_expired_staging_fail_closed(api, ctx):
    stage_id = stage(api, ctx).json()["id"]
    with session_scope() as db:
        row = db.get(StagedFile, uuid.UUID(stage_id))
        row.state = "receiving"
    assert deliver(api, ctx, stage_id).status_code == 409
    with session_scope() as db:
        row = db.get(StagedFile, uuid.UUID(stage_id))
        row.state = "stored"
        row.expires_at = utc_now() - timedelta(seconds=1)
    assert deliver(api, ctx, stage_id).status_code == 409
    r = _create(
        api,
        ctx,
        "DownloadFile",
        {"stagedFileId": stage_id, "destinationPath": "/tmp/test", "url": "https://example.test"},
    )
    assert r.status_code == 400


def test_wrong_expiry_consumes_download_and_collection_url_cannot_download(api, gw, ctx):
    action = deliver(api, ctx, stage(api, ctx).json()["id"]).json()
    path = path_of_url(action["id"])
    assert gw.get(path + "0").status_code == 404
    assert gw.get(path).status_code == 404
    upload = _create(api, ctx, "UploadFile", {"sourcePath": "/tmp/input"}).json()
    upload_path = path_of_url(upload["id"])
    assert gw.get(upload_path).status_code == 404
    assert gw.put(upload_path, content=b"collected").status_code == 200


def test_tampered_bytes_are_not_delivered_and_token_stays_consumed(api, gw, ctx):
    stage_id = stage(api, ctx, b"good").json()["id"]
    action_id = deliver(api, ctx, stage_id).json()["id"]
    with session_scope() as db:
        path = staged_files.path_of(db.get(StagedFile, uuid.UUID(stage_id)))
    path.write_bytes(b"evil")
    url = path_of_url(action_id)
    assert gw.get(url).status_code == 404
    assert gw.get(url).status_code == 404


def test_quota_reservation_and_expiry_cleanup(api, ctx, monkeypatch):
    monkeypatch.setattr(get_settings(), "staged_file_tenant_quota_bytes", 4)
    first = stage(api, ctx, b"abc").json()["id"]
    assert stage(api, ctx, b"def").status_code == 429
    with session_scope() as db:
        row = db.get(StagedFile, uuid.UUID(first))
        row.expires_at = utc_now() - timedelta(seconds=1)
        old_path = staged_files.path_of(row)
    assert stage(api, ctx, b"def").status_code == 201
    assert not old_path.exists()


def test_windows_delivery_requires_capability_and_preserves_native_path(api, ctx):
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(ctx["device"]["device_id"]))
        device.os = "windows"
    assert stage(api, ctx).status_code == 400
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(ctx["device"]["device_id"]))
        device.status_snapshot = {"capabilities": {"schema": "1", "responseV1": "true"}}
    uploaded = stage(api, ctx)
    assert uploaded.status_code == 201, uploaded.text
    action = deliver(api, ctx, uploaded.json()["id"], r"C:\Temp\triage.txt")
    assert action.status_code == 201, action.text
    assert _stored_payload(action.json()["id"])["destinationPath"] == r"C:\Temp\triage.txt"


def test_range_does_not_consume_download_and_size_ceiling_precedes_body(api, gw, ctx):
    action = deliver(api, ctx, stage(api, ctx).json()["id"]).json()
    path = path_of_url(action["id"])
    assert gw.get(path, headers={"Range": "bytes=0-1"}).status_code == 416
    assert gw.get(path).status_code == 200
    r = api.post(
        f"/api/devices/{ctx['device']['device_id']}/staged-files",
        params={"filename": "x"},
        content=b"x",
        headers={**auth(ctx["responder"]), "Content-Length": str(staged_files.MAX_BYTES + 1)},
    )
    assert r.status_code == 413
    with session_scope() as db:
        transfers = db.scalars(
            select(FileTransfer).where(FileTransfer.kind == "DownloadFile", FileTransfer.tenant_id == ctx["tenant"])
        ).all()
        assert len(transfers) == 1


def test_body_mismatch_fails_the_reservation_and_removes_partial_bytes(api, ctx):
    r = api.post(
        f"/api/devices/{ctx['device']['device_id']}/staged-files",
        params={"filename": "triage.txt"},
        content=b"too long",
        headers={**auth(ctx["responder"]), "Content-Length": "1"},
    )
    assert r.status_code == 413
    with session_scope() as db:
        row = db.scalar(select(StagedFile).where(StagedFile.tenant_id == ctx["tenant"]))
        assert row.state == "failed"
        assert not staged_files.path_of(row).exists()
        assert not staged_files.path_of(row, partial=True).exists()


def test_periodic_expiration_reclaims_both_final_and_partial_bytes(api, ctx):
    uploaded = stage(api, ctx).json()
    with session_scope() as db:
        row = db.get(StagedFile, uuid.UUID(uploaded["id"]))
        final = staged_files.path_of(row)
        partial = staged_files.path_of(row, partial=True)
        partial.write_bytes(b"interrupted")
        row.expires_at = utc_now() - timedelta(seconds=1)
    with session_scope() as db:
        staged_files.expire_due(db)
    assert not final.exists() and not partial.exists()
    assert deliver(api, ctx, uploaded["id"]).status_code == 409
