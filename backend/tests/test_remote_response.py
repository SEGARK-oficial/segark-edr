"""Remote response actions of the Linux agent (contract resposta-remota.md): catalog, strict payloads that mirror
the agent's path rules, the platform's ``operator``, and the single-use upload URL the gateway serves."""

import hashlib
import uuid
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select, update

from openedr.db import session_scope
from openedr.models import Action, AuditEvent, FileTransfer
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

GATEWAY_URL = "https://edr.example.test:8443"


@pytest.fixture
def ctx(api, gw, monkeypatch, tmp_path):
    s = get_settings()
    monkeypatch.setattr(s, "public_gateway_url", GATEWAY_URL)
    monkeypatch.setattr(s, "collected_files_dir", str(tmp_path / "collected"))
    monkeypatch.setattr(s, "collected_file_max_bytes", 1024 * 1024)
    tenant = make_tenant()
    _, responder = make_user(tenant, "responder")
    _, analyst = make_user(tenant, "analyst")
    device = enroll(gw, make_enrollment_token(tenant))
    return {
        "tenant": tenant,
        "device": device,
        "responder": login(api, responder),
        "responder_name": responder,
        "analyst": login(api, analyst),
    }


def _create(api, ctx, kind, payload, who="responder"):
    return api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions",
        json={"app_id": "CORE", "kind": kind, "payload": payload, "reason": "IR-77 response"},
        headers=auth(ctx[who]),
    )


def _stored_payload(action_id):
    with session_scope() as db:
        return db.get(Action, uuid.UUID(action_id)).payload


def test_catalog_offers_the_new_kinds_to_responders_without_four_eyes(api, ctx):
    view = api.get("/api/response-actions", headers=auth(ctx["responder"])).json()
    items = view["items"] if isinstance(view, dict) else view
    by_kind = {(i["app_id"], i["kind"]): i for i in items}
    kinds = ("KillProcess", "DeleteFile", "UploadFile", "UploadFolder", "UploadSafestoreFile", "CollectDiagnostics")
    for kind in kinds:
        entry = by_kind[("CORE", kind)]
        assert (entry["min_role"], entry["needs_approval"], entry["available"]) == ("responder", False, True), kind
        expected = ["linux", "windows"] if kind in {"KillProcess", "DeleteFile", "UploadFile"} else ["linux"]
        assert entry["platforms"] == expected
    assert by_kind[("CORE", "DownloadFile")]["available"] is True


def test_kill_process_payload_is_strict_and_carries_the_operator(api, ctx):
    ok = _create(api, ctx, "KillProcess", {"pid": 4242, "startTime": 987654, "tree": True, "dryRun": True})
    assert ok.status_code == 201, ok.text
    assert ok.json()["state"] == "queued" and ok.json()["approved_by"] is None
    stored = _stored_payload(ok.json()["id"])
    assert stored == {"pid": 4242, "startTime": 987654, "tree": True, "dryRun": True, "operator": ctx["responder_name"]}
    # the console never chooses the operator
    forged = _create(api, ctx, "KillProcess", {"pid": 4242, "startTime": 9, "operator": "someone-else"})
    assert _stored_payload(forged.json()["id"])["operator"] == ctx["responder_name"]
    assert _create(api, ctx, "KillProcess", {"pid": 4242, "startTime": 9}, who="analyst").status_code == 403
    for bad in (
        {"pid": 1, "startTime": 9},
        {"pid": 4242, "startTime": 0},
        {"pid": 4242},
        {"pid": "4242", "startTime": 9},
        {"pid": 4242, "startTime": 9, "signal": 15},
        {"pid": 4242, "startTime": 9, "bootId": "NOT-A-UUID"},
        {"pid": 4242, "startTime": 9, "tree": "yes"},
    ):
        r = _create(api, ctx, "KillProcess", bad)
        assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_payload", bad
    boot_id = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
    boot = _create(api, ctx, "KillProcess", {"pid": 4242, "startTime": 9, "bootId": boot_id})
    assert boot.status_code == 201


@pytest.mark.parametrize(
    "path,sha",
    [
        ("/var/lib/sensor-spl-root/responder/replay.json", "a" * 64),
        ("/var/lib//sensor-spl-root/responder/binding.json", "a" * 64),
        ("//etc/shadow", "a" * 64),
        ("/etc/./shadow", "a" * 64),
        ("/var/lib//sensor-spl/x", "a" * 64),
        ("/etc/ssh//ssh_host_ed25519_key", "a" * 64),
        ("/proc/1/exe", "a" * 64),
        ("/boot/vmlinuz", "a" * 64),
        ("/etc", "a" * 64),
        ("/tmp/../etc/passwd", None),
        ("relative/x", None),
        ("/root/.ssh/authorized_keys", None),
        ("/var/lib/dpkg/status", None),
        ("/var/log/syslog", None),
        ("/home/u/.ssh/authorized_keys", None),
        ("/tmp/x", "ABC"),
    ],
)
def test_delete_file_mirrors_the_agent_path_rules(api, ctx, path, sha):
    payload = {"path": path, **({"sha256": sha} if sha else {})}
    r = _create(api, ctx, "DeleteFile", payload)
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_payload", (path, r.text)


def test_delete_file_accepted_where_the_agent_accepts(api, ctx):
    for payload in (
        {"path": "/tmp/evil", "dryRun": True},
        {"path": "/home/u/Downloads/evil.sh"},
        {"path": "/usr/bin/evil", "sha256": "b" * 64},
        {"path": "/opt/sensor-spl-evil/x", "sha256": "b" * 64},
    ):
        r = _create(api, ctx, "DeleteFile", payload)
        assert r.status_code == 201, (payload, r.text)
        assert _stored_payload(r.json()["id"])["operator"] == ctx["responder_name"]


def _put(gw, url, body, **headers):
    parts = urlsplit(url)
    assert parts.scheme == "https" and f"{parts.scheme}://{parts.netloc}" == GATEWAY_URL
    headers = {"Content-Type": "application/octet-stream", **headers}
    return gw.put(f"{parts.path}?{parts.query}", content=body, headers=headers)


def _result_row(action_id, data):
    columns = {
        "command_id": action_id,
        "action_id": action_id,
        "status": "success",
        "reason": "",
        "message": "1 arquivo",
        "started_at": "1760000000",
        "finished_at": "1760000005",
        "from_cache": "false",
        "data": data,
        "data_truncated": "false",
    }
    return {"query": "action_result", "timestamp": int(utc_now().timestamp()), "columns": columns}


def test_upload_file_end_to_end_single_use_url_hash_and_audited_download(api, gw, ctx):
    r = _create(api, ctx, "UploadFile", {"sourcePath": "/tmp//evil.bin"})
    assert r.status_code == 201, r.text
    action_id = r.json()["id"]
    # the URL is a credential: never shown back
    assert r.json()["payload"]["url"] == "[redacted]"
    stored = _stored_payload(action_id)
    url = stored["url"]
    query = parse_qs(urlsplit(url).query)
    expires = int(query["Expires"][0])
    assert 0 < expires - int(utc_now().timestamp()) <= 900
    assert stored["maxSizeBytes"] == 1024 * 1024 and stored["sourcePath"] == "/tmp//evil.bin"
    device_id = ctx["device"]["device_id"]
    listed = api.get(f"/api/collected-files?device_id={device_id}", headers=auth(ctx["analyst"])).json()
    assert [i["state"] for i in listed["items"]] == ["pending"]
    body = b"\x7fELF malicious bytes" * 100
    put = _put(gw, url, body)
    assert put.status_code == 200, put.text
    sha = hashlib.sha256(body).hexdigest()
    assert put.json() == {"stored": len(body), "sha256": sha}
    # single use
    assert _put(gw, url, body).status_code == 404
    # the agent reports what it sent on the action_result feed
    data = f'{{"sourcePath":"/tmp/evil.bin","sha256":"{sha}","bytes":{len(body)}}}'
    feed_body, headers = feed_request(ctx["device"], [_result_row(action_id, data)])
    feed = gw.post(f"/devices/{device_id}/feeds/scheduled_query", content=feed_body, headers=headers)
    assert feed.status_code == 202
    item = api.get("/api/collected-files", headers=auth(ctx["analyst"])).json()["items"][0]
    assert (item["state"], item["sha256"], item["agent_sha256"], item["verified"], item["size_bytes"]) == (
        "stored",
        sha,
        sha,
        True,
        len(body),
    )
    content_url = f"/api/collected-files/{item['id']}/content"
    assert api.get(content_url, headers=auth(ctx["analyst"])).status_code == 403
    got = api.get(content_url, headers=auth(ctx["responder"]))
    assert got.status_code == 200 and got.content == body
    assert got.headers["content-type"] == "application/octet-stream"
    assert "attachment" in got.headers["content-disposition"] and got.headers["x-content-type-options"] == "nosniff"
    with session_scope() as db:
        events = db.execute(select(AuditEvent).where(AuditEvent.action == "collected_file.download")).scalars().all()
        assert [e.target_id for e in events] == [item["id"]]
    # another tenant sees nothing
    other = make_tenant()
    _, other_responder = make_user(other, "responder")
    token = login(api, other_responder)
    assert api.get(content_url, headers=auth(token)).status_code == 404
    assert api.get("/api/collected-files", headers=auth(token)).json()["total"] == 0


def test_upload_limits_expiry_and_tampering(api, gw, ctx):
    def new_url(kind="UploadFile", payload=None):
        r = _create(api, ctx, kind, payload or {"sourcePath": "/tmp/x"})
        assert r.status_code == 201, r.text
        return r.json()["id"], _stored_payload(r.json()["id"])["url"]

    # over the action's ceiling: refused by Content-Length, the token is spent and the transfer failed
    action_id, url = new_url(payload={"sourcePath": "/tmp/x", "maxSizeBytes": 10})
    assert _stored_payload(action_id)["maxSizeBytes"] == 10
    assert _put(gw, url, b"x" * 11).status_code == 413
    assert _put(gw, url, b"x" * 5).status_code == 404
    with session_scope() as db:
        t = db.execute(select(FileTransfer).where(FileTransfer.action_id == uuid.UUID(action_id))).scalar_one()
        assert t.state == "failed" and t.used_at is not None
    # another Expires than the one minted: refused (and spent)
    _, url = new_url()
    parts = urlsplit(url)
    assert gw.put(f"{parts.path}?Expires=1", content=b"x").status_code == 404
    # expired
    action_id, url = new_url(kind="CollectDiagnostics", payload={"reason": "suporte"})
    with session_scope() as db:
        db.execute(
            update(FileTransfer)
            .where(FileTransfer.action_id == uuid.UUID(action_id))
            .values(expires_at=utc_now() - timedelta(seconds=1))
        )
    assert _put(gw, url, b"x").status_code == 404
    assert api.get("/api/collected-files", headers=auth(ctx["analyst"])).json()["items"][0]["state"] == "expired"
    # unknown token shapes
    assert gw.put("/files/short?Expires=1", content=b"x").status_code == 404
    assert gw.put(f"/files/{'A' * 43}?Expires=1", content=b"x").status_code == 404
    # the console never supplies the URL
    r = _create(api, ctx, "UploadFile", {"sourcePath": "/tmp/x", "url": "https://evil.example/x?Expires=1"})
    assert r.status_code == 400


def test_upload_kinds_validate_paths_and_safestore_rules(api, ctx):
    for kind, payload in (
        ("UploadFile", {"sourcePath": "/etc//shadow"}),
        ("UploadFile", {"sourcePath": "/var/lib/sensor-spl-root/responder/replay.json"}),
        ("UploadFolder", {"folderPath": "/proc"}),
        ("UploadFolder", {"folderPath": "/"}),
        ("UploadSafestoreFile", {"guid": "q-1", "authorizeExport": False, "justification": "ir"}),
        ("UploadSafestoreFile", {"guid": "q-1", "authorizeExport": True, "justification": "  "}),
        ("CollectDiagnostics", {"reason": "a\nb"}),
    ):
        r = _create(api, ctx, kind, payload)
        assert r.status_code == 400, (kind, payload, r.text)
    ok = _create(api, ctx, "UploadSafestoreFile", {"guid": "q-1", "authorizeExport": True, "justification": "IR-77"})
    assert ok.status_code == 201 and _stored_payload(ok.json()["id"])["authorizeExport"] is True
    folder = _create(api, ctx, "UploadFolder", {"folderPath": "/home/u/.config"})
    assert folder.status_code == 201


def test_upload_needs_the_public_gateway_url(api, ctx, monkeypatch):
    monkeypatch.setattr(get_settings(), "public_gateway_url", None)
    r = _create(api, ctx, "UploadFile", {"sourcePath": "/tmp/x"})
    assert r.status_code == 503 and r.json()["error"]["code"] == "storage_unavailable"


def test_download_file_is_accepted_by_the_api_with_a_full_presigned_payload(api, ctx):
    ok = {
        "url": "https://store.example/obj?X-Amz-Date=20261101T000000Z&X-Amz-Expires=900&X-Amz-Signature=ab",
        "destinationPath": "/opt/tools/collector",
        "sha256": "c" * 64,
        "executable": True,
    }
    r = _create(api, ctx, "DownloadFile", ok)
    assert r.status_code == 201 and r.json()["payload"]["url"] == "[redacted]"
    for bad in (
        {**ok, "url": "http://store.example/obj?Expires=1"},
        {**ok, "url": "https://store.example/obj"},
        {**ok, "destinationPath": "/opt/sensor-spl/bin/sensor-agentd"},
        {**ok, "destinationPath": "/boot/x"},
        {**ok, "sha256": "zz"},
    ):
        assert _create(api, ctx, "DownloadFile", bad).status_code == 400, bad


def test_sample_purpose_goes_only_to_agents_that_announce_sample_collect(api, ctx):
    """Contract C1 (SEGARK Labs phase 1): ``purpose: "sample"`` (UploadFile with ``expectedSha256``, and
    UploadSafestoreFile) only to an agent announcing ``sample_collect``; an older agent would refuse the field."""
    sha = "ab" * 32
    sample = {"sourcePath": "/tmp/evil.bin", "purpose": "sample", "expectedSha256": sha}
    safestore = {"guid": "q-1", "authorizeExport": True, "justification": "IR-77", "purpose": "sample"}
    for kind, payload in (("UploadFile", sample), ("UploadSafestoreFile", safestore)):
        r = _create(api, ctx, kind, payload)
        assert r.status_code == 400 and r.json()["error"]["code"] == "sample_collect_unsupported", r.text
    with session_scope() as db:
        from openedr.models import Device

        device = db.get(Device, uuid.UUID(ctx["device"]["device_id"]))
        device.status_snapshot = {"capabilities": {"schema": "1", "sample_collect": "true"}}
    for kind, payload in (("UploadFile", sample), ("UploadSafestoreFile", safestore)):
        r = _create(api, ctx, kind, payload)
        assert r.status_code == 201, r.text
        stored = _stored_payload(r.json()["id"])
        assert stored["purpose"] == "sample" and stored["url"].startswith(GATEWAY_URL)
        assert stored.get("expectedSha256") == (sha if kind == "UploadFile" else None)
    # purpose and expectedSha256 always together; one purpose only; lowercase hex; no purpose on the other kinds
    for kind, payload in (
        ("UploadFile", {"sourcePath": "/tmp/x", "purpose": "sample"}),
        ("UploadFile", {"sourcePath": "/tmp/x", "expectedSha256": sha}),
        ("UploadFile", {"sourcePath": "/tmp/x", "purpose": "forensics", "expectedSha256": sha}),
        ("UploadFile", {"sourcePath": "/tmp/x", "purpose": "sample", "expectedSha256": sha.upper()}),
        ("UploadFolder", {"folderPath": "/tmp/x", "purpose": "sample"}),
        ("UploadSafestoreFile", {**safestore, "expectedSha256": sha}),
    ):
        r = _create(api, ctx, kind, payload)
        assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_payload", (kind, payload, r.text)
    # without purpose nothing changes
    assert _create(api, ctx, "UploadFile", {"sourcePath": "/tmp/x"}).status_code == 201
