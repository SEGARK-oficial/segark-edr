"""Air-gap release import (release_airgap.py, contract §5) and the maintenance bearer of the connected importer
(licensing.import_authorization, release_sync.run_once): the same verification as the connected run, no network,
hostile archives refused, content age and sync failures recorded."""

import io
import json
import os
import tarfile
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update

from openedr import licensing, release_airgap, release_sync
from openedr.db import session_scope
from openedr.models import AgentReleaseSync, AvContentPack
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import licensing_v2_fixtures as fx
from tests.conftest import auth, login, make_tenant, make_user
from tests.release_helpers import new_key
from tests.test_licensing_v2 import DIST, inst_key, lic_jws, mnt_jws, store
from tests.test_licensing_v2 import no_network as no_network
from tests.test_licensing_v2 import v2 as v2
from tests.test_release_sync import ci_release, rows
from tests.test_release_sync import no_packs as no_packs
from tests.test_release_sync_dist import FakeDist, content_release, stamp

pytestmark = pytest.mark.usefixtures("no_packs")


@pytest.fixture(autouse=True)
def _fresh_track_memory():
    """The anti-rollback memory of the tracks is persistent: every test starts without it."""
    from openedr.models import ReleaseTrackStamp

    with session_scope() as db:
        db.query(ReleaseTrackStamp).delete()
        db.execute(update(AgentReleaseSync).values(content_updated_at=None, failures_since_ok=0, last_outcome=None))
    yield


def make_tar(path: Path, files: dict[str, bytes], *, extra: list[tarfile.TarInfo] | None = None) -> Path:
    with tarfile.open(path, "w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in extra or []:
            tar.addfile(info, io.BytesIO(b"x" * info.size) if info.isreg() else None)
    return path


def bundle_for(
    site: dict[str, Any], tmp_path: Path, version: str = "4.1.0", *, track: str = "agent-stable", **stamp_kw: Any
) -> tuple[Path, dict[str, bytes]]:
    """What ``GET /v1/bundle/<track>/<release-id>.tar`` carries: the release, its assets, the track's timestamp."""
    if track.startswith("content-"):
        files = content_release(site, version, 7100)
    else:
        files = ci_release(site, version, channel="stable", arches=("x86_64",))
    issued = stamp_kw.pop("issued", int(time.time()) - 60)
    raw, sig = stamp(site, track, [files["release.json"]], issued=issued, **stamp_kw)
    members = {**files, "timestamp.json": raw, "timestamp.json.sig": sig}
    return make_tar(tmp_path / f"{version}-{track}.tar", members), members


def status() -> dict[str, Any]:
    with session_scope() as db:
        return release_sync.content_view(db)


def test_a_bundle_imports_with_the_connected_checks_and_without_a_license(site, tmp_path, no_network):
    store(None)  # no license at all: the file is its own authorization (the portal built it)
    path, _ = bundle_for(site, tmp_path)
    out = release_airgap.import_bundle(path)
    assert out["outcome"] == "ok", out
    assert out["counts"]["imported"] == 1 and out["counts"]["rejected"] == 0
    row = rows()[("4.1.0", "x86_64")]
    assert row.channel == "stable" and row.source == "index" and row.source_ref.startswith("bundle:")
    view = status()
    assert view["age_days"] == 0 and view["failures"] == 0 and view["last_outcome"] == "ok"
    again = release_airgap.import_bundle(path)  # the same file again: nothing new
    assert again["outcome"] == "ok" and again["counts"]["imported"] == 0


def test_a_content_track_bundle_imports_the_packs(site, tmp_path):
    path, _ = bundle_for(site, tmp_path, "content-7100", track="content-stable")
    out = release_airgap.import_bundle(path)
    assert out["outcome"] == "ok" and out["counts"]["content_imported"] == 2, out
    with session_scope() as db:
        assert {(p.channel, p.sequence) for p in db.scalars(select(AvContentPack))} == {
            ("signatures", 7100),
            ("hashes", 7100),
        }


def test_the_cli_imports_a_bundle_and_reports_failure(site, tmp_path, capsys):
    path, _ = bundle_for(site, tmp_path, "4.2.0")
    assert release_sync.main(["--import-bundle", str(path)]) == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["outcome"] == "ok"
    bad = tmp_path / "bad.tar"
    bad.write_bytes(b"this is not a tar archive at all" * 40)
    assert release_sync.main(["--import-bundle", str(bad)]) == 1
    assert "not a readable tar" in capsys.readouterr().out


# ------------------------------------------------------------------------------------- what is refused


def test_a_tampered_asset_is_refused_and_stores_nothing(site, tmp_path):
    files = ci_release(site, "4.3.0", channel="stable", arches=("x86_64",))
    name = "payload-4.3.0-x86_64.tar.gz"
    files[name] = files[name][:-1] + bytes([files[name][-1] ^ 1])  # a bit flipped after signing
    raw, sig = stamp(site, "agent-stable", [files["release.json"]], issued=int(time.time()) - 60)
    path = make_tar(tmp_path / "t.tar", {**files, "timestamp.json": raw, "timestamp.json.sig": sig})
    out = release_airgap.import_bundle(path)
    assert out["outcome"] in ("partial", "error") and out["counts"].get("imported", 0) == 0, out
    assert ("4.3.0", "x86_64") not in rows()


def test_a_release_signed_by_an_untrusted_key_is_refused(site, tmp_path):
    other, _ = new_key()
    files = ci_release(site, "4.4.0", channel="stable", arches=("x86_64",), sign_key=other)
    raw, sig = stamp(site, "agent-stable", [files["release.json"]], issued=int(time.time()) - 60)
    out = release_airgap.import_bundle(
        make_tar(tmp_path / "t.tar", {**files, "timestamp.json": raw, "timestamp.json.sig": sig})
    )
    assert out["counts"].get("imported", 0) == 0 and ("4.4.0", "x86_64") not in rows(), out
    assert out["outcome"] in ("partial", "error")


def test_a_payload_that_lies_about_its_version_is_refused(site, tmp_path):
    files = ci_release(site, "4.5.0", channel="stable", arches=("x86_64",), payload_version="9.9.9")
    raw, sig = stamp(site, "agent-stable", [files["release.json"]], issued=int(time.time()) - 60)
    out = release_airgap.import_bundle(
        make_tar(tmp_path / "t.tar", {**files, "timestamp.json": raw, "timestamp.json.sig": sig})
    )
    assert out["counts"].get("imported", 0) == 0 and ("4.5.0", "x86_64") not in rows(), out


@pytest.mark.parametrize(
    ("kw", "reason"),
    [
        ({"issued": int(time.time()) - 20 * 86400, "days": 7}, "expired"),
        ({"issued": int(time.time()) + 3 * 3600}, "future"),
        ({"days": 30}, "window"),
    ],
)
def test_a_bad_track_timestamp_stops_the_import(site, tmp_path, kw, reason):
    path, _ = bundle_for(site, tmp_path, "4.6.0", **kw)
    out = release_airgap.import_bundle(path)
    assert out["outcome"] == "error", out
    assert ("4.6.0", "x86_64") not in rows()


def test_a_timestamp_signed_by_another_key_stops_the_import(site, tmp_path):
    other, _ = new_key()
    path, _ = bundle_for(site, tmp_path, "4.7.0", key=other)
    out = release_airgap.import_bundle(path)
    assert out["outcome"] == "error" and "does not verify" in out["error"], out
    assert ("4.7.0", "x86_64") not in rows()


def test_a_release_the_timestamp_does_not_vouch_for_is_not_imported(site, tmp_path):
    files = ci_release(site, "4.8.0", channel="stable", arches=("x86_64",))
    raw, sig = stamp(site, "agent-stable", [b"some other release.json"], issued=int(time.time()) - 60)
    out = release_airgap.import_bundle(
        make_tar(tmp_path / "t.tar", {**files, "timestamp.json": raw, "timestamp.json.sig": sig})
    )
    assert out["counts"]["imported"] == 0 and out["counts"]["failed"] == 1, out
    assert any("timestamp" in r["reason"] for r in out["rejections"])
    assert ("4.8.0", "x86_64") not in rows()


def test_an_older_timestamp_than_one_accepted_is_a_rollback_and_is_refused(site, tmp_path):
    (tmp_path / "first").mkdir()
    newer, _ = bundle_for(site, tmp_path / "first", "4.9.0", issued=int(time.time()) - 60)
    assert release_airgap.import_bundle(newer)["outcome"] == "ok"
    older, _ = bundle_for(site, tmp_path, "4.9.1", issued=int(time.time()) - 3 * 86400)
    out = release_airgap.import_bundle(older)
    assert out["outcome"] == "error" and "before the one already accepted" in out["error"], out
    assert ("4.9.1", "x86_64") not in rows()


def test_the_anti_rollback_memory_is_shared_with_the_connected_track(site, tmp_path, monkeypatch):
    """With the track's index configured, the bundle and the connected run share one memory of the newest timestamp."""
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", f"{DIST}/v1/agent-stable/index.json")
    path, _ = bundle_for(site, tmp_path, "5.0.0", issued=int(time.time()) - 60)
    assert release_airgap.import_bundle(path)["outcome"] == "ok"
    from openedr.models import ReleaseTrackStamp

    with session_scope() as db:
        assert [r.track for r in db.scalars(select(ReleaseTrackStamp))] == ["dl.segark.test/v1/agent-stable"]


# ------------------------------------------------------------------------------ the archive is hostile


def test_the_archive_must_have_the_release_and_a_timestamp(site, tmp_path):
    files = ci_release(site, "5.1.0", channel="stable", arches=("x86_64",))
    out = release_airgap.import_bundle(make_tar(tmp_path / "t.tar", files))
    assert out["outcome"] == "error" and out["code"] == "incomplete" and "timestamp.json" in out["error"], out


@pytest.mark.parametrize(
    "bad",
    ["../escape", "/etc/passwd", "sub/dir.json", ".hidden", "a b", "x" * 300, ""],
)
def test_unsafe_member_names_are_refused(site, tmp_path, bad):
    path, _ = bundle_for(site, tmp_path, "5.2.0")
    with tarfile.open(path, "a") as tar:
        info = tarfile.TarInfo(bad or "./")
        info.size = 3
        tar.addfile(info, io.BytesIO(b"abc"))
    out = release_airgap.import_bundle(path)
    assert out["outcome"] == "error" and out["code"] == "unsafe_member", out
    assert ("5.2.0", "x86_64") not in rows()
    assert not Path("/etc/passwd.bundle").exists()


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE])
def test_links_directories_and_devices_are_refused(site, tmp_path, kind):
    path, _ = bundle_for(site, tmp_path, "5.3.0")
    with tarfile.open(path, "a") as tar:
        info = tarfile.TarInfo("extra")
        info.type = kind
        info.linkname = "/etc/passwd"
        tar.addfile(info)
    out = release_airgap.import_bundle(path)
    assert out["outcome"] == "error" and out["code"] == "unsafe_member", out


def test_duplicate_members_too_many_members_and_oversized_members_are_refused(site, tmp_path, monkeypatch):
    path, _ = bundle_for(site, tmp_path, "5.4.0")
    with tarfile.open(path, "a") as tar:
        info = tarfile.TarInfo("release.json")
        info.size = 2
        tar.addfile(info, io.BytesIO(b"{}"))
    assert release_airgap.import_bundle(path)["code"] == "unsafe_member"  # a second release.json
    many = make_tar(tmp_path / "many.tar", {f"f{i}.bin": b"x" for i in range(release_airgap.MAX_MEMBERS + 1)})
    assert release_airgap.import_bundle(many)["code"] == "too_many_members"
    monkeypatch.setattr(get_settings(), "max_agent_release_bytes", 100)
    big, _ = bundle_for(site, tmp_path, "5.4.1")
    assert release_airgap.import_bundle(big)["code"] == "too_large"


def test_not_a_tar_and_truncated_archives_are_refused(site, tmp_path):
    junk = tmp_path / "junk.tar"
    junk.write_bytes(os.urandom(2048))
    assert release_airgap.import_bundle(junk)["code"] == "not_a_tar"
    path, _ = bundle_for(site, tmp_path, "5.5.0")
    cut = tmp_path / "cut.tar"
    cut.write_bytes(path.read_bytes()[: len(path.read_bytes()) // 3])
    out = release_airgap.import_bundle(cut)
    assert out["outcome"] == "error" and out["counts"].get("imported", 0) == 0
    assert ("5.5.0", "x86_64") not in rows()
    assert release_airgap.import_bundle(tmp_path / "missing.tar")["code"] == "not_a_tar"


def test_another_instance_holding_the_lease_is_busy(site, tmp_path):
    path, _ = bundle_for(site, tmp_path, "5.6.0")
    with session_scope() as db:
        assert release_sync.acquire_lease(db, "someone-else")
    try:
        out = release_airgap.import_bundle(path)
        assert out["outcome"] == "busy"
        assert ("5.6.0", "x86_64") not in rows()
    finally:
        with session_scope() as db:
            db.execute(update(AgentReleaseSync).values(lease_owner=None, lease_until=None))


# -------------------------------------------------------------------------------------- console / API


def test_the_console_upload_imports_and_audits_for_platform_admins_only(site, tmp_path, api):
    h = auth(login(api, make_user(make_tenant(), "admin", platform_admin=True)[1]))
    path, _ = bundle_for(site, tmp_path, "5.7.0")
    with path.open("rb") as f:
        r = api.post("/api/agent-releases/bundle", headers=h, files={"file": ("b.tar", f, "application/x-tar")})
    assert r.status_code == 200, r.text
    assert r.json()["outcome"] == "ok" and r.json()["counts"]["imported"] == 1
    assert ("5.7.0", "x86_64") in rows()
    bad = api.post(
        "/api/agent-releases/bundle", headers=h, files={"file": ("b.tar", b"nope" * 300, "application/x-tar")}
    )
    assert bad.status_code == 400 and bad.json()["error"]["code"] == "bundle_not_a_tar"
    # A fixed text per code, never the exception's own (CodeQL py/stack-trace-exposure).
    assert bad.json()["error"]["message"] == "the file is not a readable tar archive"
    plain = auth(login(api, make_user(make_tenant(), "admin")[1]))
    assert (
        api.post("/api/agent-releases/bundle", headers=plain, files={"file": ("b.tar", b"x", "x")}).status_code == 403
    )
    with session_scope() as db:
        from openedr.models import AuditEvent

        outcomes = db.scalars(
            select(AuditEvent.outcome).where(AuditEvent.action == "agent_release.bundle_import")
        ).all()
        assert "success" in outcomes and "failure" in outcomes


def test_an_oversized_upload_is_refused_without_importing(site, tmp_path, api, monkeypatch):
    h = auth(login(api, make_user(make_tenant(), "admin", platform_admin=True)[1]))
    monkeypatch.setattr(get_settings(), "max_agent_release_bytes", 2048)
    r = api.post("/api/agent-releases/bundle", headers=h, files={"file": ("b.tar", b"z" * 5000, "x")})
    assert r.status_code == 413


# ----------------------------------------------- the connected run with the maintenance credential


@pytest.fixture
def stable_dist(site, monkeypatch, v2):
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", f"{DIST}/v1/agent-stable/index.json")
    monkeypatch.setattr(s, "agent_release_content_index_url", f"{DIST}/v1/content-stable/index.json")
    monkeypatch.setattr(s, "agent_release_index_token", None)
    monkeypatch.setattr(s, "agent_release_require_timestamp", False)
    monkeypatch.setattr(s, "agent_release_auto_promote", True)
    monkeypatch.setattr(s, "agent_release_keep", 5)
    fake = FakeDist("unset")
    return fake


def run(fake: FakeDist) -> dict[str, Any]:
    out = release_sync.run_once(transport=httpx.MockTransport(fake.handler))
    assert out is not None
    return out


def install_maintenance(token: str) -> None:
    cred = licensing.verify_maintenance(token, keys=licensing.maintenance_keyring(), local=(fx.INSTALL_ID, inst_key()))
    with session_scope() as db:
        licensing.install_maintenance(db, cred, token)


def test_with_the_commercial_license_over_the_maintenance_credential_still_pulls_stable_content(stable_dist, site, v2):
    expired = int((utc_now() - timedelta(days=90)).timestamp())
    store(lic_jws(v2, exp=expired, grace_days=10))  # the commercial license has ended
    token = mnt_jws(v2)
    install_maintenance(token)
    stable_dist.license = token
    stable_dist.publish("agent-stable", "v6.0.0", ci_release(site, "6.0.0", channel="stable", arches=("x86_64",)))
    stable_dist.publish("content-stable", "content-7100", content_release(site, "content-7100", 7100))
    out = run(stable_dist)
    assert out["outcome"] == "ok" and out["counts"]["imported"] == 1 and out["counts"]["content_imported"] == 2, out
    on_dist = [r for r in stable_dist.requests if r.url.host == "dl.segark.test"]
    assert on_dist and all(r.headers["authorization"] == f"Bearer {token}" for r in on_dist)
    assert status()["age_days"] == 0 and status()["failures"] == 0


def test_a_maintenance_credential_never_opens_a_beta_track(stable_dist, site, monkeypatch, v2):
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_index_url", f"{DIST}/v1/agent-beta/index.json")
    monkeypatch.setattr(s, "agent_release_content_index_url", f"{DIST}/v1/content-beta/index.json")
    store(None)
    token = mnt_jws(v2)
    install_maintenance(token)
    stable_dist.license = token
    stable_dist.publish("agent-beta", "v6.1.0", ci_release(site, "6.1.0", channel="beta", arches=("x86_64",)))
    out = run(stable_dist)
    assert out["outcome"] == "no_license" and "does not cover" in out["error"], out
    assert stable_dist.requests == []  # nothing was even asked
    assert ("6.1.0", "x86_64") not in rows()


@pytest.mark.parametrize(
    "stored",
    [
        lambda v2: _pipeline_token(),  # the issuer's Pipeline JWT: same signature and keyring, other product
        lambda v2: lic_jws(v2, inst="0b0f6c52-1d0e-4f7b-8a3c-5d2e9f1a7b64"),  # a license of another installation
        lambda v2: None,  # nothing
    ],
)
def test_a_foreign_ambiguous_or_missing_license_imports_nothing_new_and_keeps_what_is_there(
    stable_dist, site, v2, stored
):
    # something already imported while the license was good
    store(lic_jws(v2))
    with session_scope() as db:
        tok = licensing.stored_token(db)
    stable_dist.license = tok
    stable_dist.publish("agent-stable", "v6.2.0", ci_release(site, "6.2.0", channel="stable", arches=("x86_64",)))
    assert run(stable_dist)["outcome"] == "ok" and ("6.2.0", "x86_64") in rows()
    store(stored(v2))
    before = len(stable_dist.requests)
    stable_dist.publish("agent-stable", "v6.3.0", ci_release(site, "6.3.0", channel="stable", arches=("x86_64",)))
    out = run(stable_dist)
    assert out["outcome"] == "no_license", out
    assert len(stable_dist.requests) == before  # not a single request
    assert ("6.3.0", "x86_64") not in rows() and ("6.2.0", "x86_64") in rows()  # already imported content stays
    assert status()["failures"] >= 1 and status()["last_outcome"] == "no_license"


def _pipeline_token() -> str:
    import jwt

    from tests.conftest import SUITE_LICENSE_KEY, SUITE_LICENSE_KID

    now = int(time.time())
    return jwt.encode(
        {"sub": "cus_pipe", "plan": "business", "features": ["mssp"], "seats": 100, "iat": now, "exp": now + 86400},
        SUITE_LICENSE_KEY,
        algorithm="EdDSA",
        headers={"kid": SUITE_LICENSE_KID},
    )


def test_sync_failures_and_content_age_are_recorded_and_reset_by_a_good_run(stable_dist, site, v2):
    store(lic_jws(v2))
    with session_scope() as db:
        stable_dist.license = licensing.stored_token(db)
    stable_dist.publish("agent-stable", "v6.4.0", ci_release(site, "6.4.0", channel="stable", arches=("x86_64",)))
    good = stable_dist.license
    stable_dist.license = "rejected-" + "z" * 40  # the source now refuses the bearer
    out = run(stable_dist)
    assert out["outcome"] == "error" and "HTTP 401" in out["error"]
    out = run(stable_dist)
    assert status()["failures"] == 2 and status()["updated_at"] is None and status()["last_outcome"] == "error"
    stable_dist.license = good
    assert run(stable_dist)["outcome"] == "ok"
    view = status()
    assert view["failures"] == 0 and view["age_days"] == 0 and view["last_error"] is None
    with session_scope() as db:
        row = db.get(AgentReleaseSync, 1)
        row.content_updated_at = utc_now() - timedelta(days=9)
    assert status()["age_days"] == 9


def test_console_shows_content_age_failures_and_maintenance_window(stable_dist, v2, api):
    h = auth(login(api, make_user(make_tenant(), "admin", platform_admin=True)[1]))
    store(lic_jws(v2))
    install_maintenance(mnt_jws(v2))
    with session_scope() as db:
        db.execute(
            update(AgentReleaseSync).values(
                content_updated_at=utc_now() - timedelta(days=3),
                failures_since_ok=4,
                last_outcome="error",
                last_error="HTTP 503 from dl.segark.test",
            )
        )
    body = api.get("/api/license", headers=h).json()
    assert body["content"]["age_days"] == 3 and body["content"]["failures"] == 4
    assert body["content"]["last_error"] == "HTTP 503 from dl.segark.test"
    assert body["maintenance"]["valid"] and body["maintenance"]["window_ends_at"]
