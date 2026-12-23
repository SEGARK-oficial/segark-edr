"""Windows agent on the platform (contracts C1, C2 revised, C4 of the Windows agent; docs/features/windows-agent.md):
device platform, windows-x86_64 releases and MSIs, the claim of the provision document, OS-aware response
actions, and that nothing Linux changes."""

import base64
import json
import os
import re
import subprocess
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import create_engine, select, text, update

from openedr import agent_release, platform_keys, windows_install
from openedr.credentials import hash_credential
from openedr.db import session_scope
from openedr.install_links import active_releases, selections
from openedr.models import (
    AgentRelease,
    AuditEvent,
    Device,
    EnrollmentToken,
    InstallGrant,
    InstallLink,
    InstallProvision,
)
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import _OWNER_URL, auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.release_helpers import last_audit_id, make_payload, new_key, sha256_hex
from tests.test_release_sync import API, REPO, FakeGitHub, ci_release, no_packs, rows, sync  # noqa: F401
from tests.windows_helpers import make_msi, make_windows_payload

WIN = "windows-x86_64"
PROVISION_SEED = bytes(range(32))


# ----------------------------------------------------------------------------- helpers


def _people(api, tenant=None):
    tenant = tenant or make_tenant()
    tokens = {}
    for role in ("analyst", "responder", "admin"):
        _, name = make_user(tenant, role)
        tokens[role] = login(api, name)
    _, root = make_user(tenant, "admin", platform_admin=True)
    tokens["platform"] = login(api, root)
    return tenant, tokens


def _upload(api, token, path: Path):
    return api.post("/api/agent-releases", headers=auth(token), files={"file": ("p.tar.gz", path.read_bytes())})


def _windows_release(api, site, platform, **kw) -> dict[str, Any]:
    path = make_windows_payload(site["tmp"] / f"w-{uuid.uuid4().hex}.tar.gz", site["sk"], **kw)
    r = _upload(api, platform, path)
    assert r.status_code == 201, r.text
    return r.json()


def _linux_release(api, site, platform, arch="x86_64") -> dict[str, Any]:
    path = make_payload(site["tmp"] / f"l-{uuid.uuid4().hex}.tar.gz", site["sk"], arch=arch)
    r = _upload(api, platform, path)
    assert r.status_code == 201, r.text
    return r.json()


def _upload_msi(api, platform, release_id: str, data: bytes):
    return api.post(f"/api/agent-releases/{release_id}/msi", headers=auth(platform), files={"file": ("a.msi", data)})


def _token_id(secret: str) -> str:
    with session_scope() as db:
        return str(
            db.execute(
                select(EnrollmentToken.id).where(EnrollmentToken.token_hash == hash_credential(secret))
            ).scalar_one()
        )


def _link(api, admin, token_secret, **body) -> dict[str, Any]:
    r = api.post(
        "/api/install-links",
        headers=auth(admin),
        json={"enrollment_token_id": _token_id(token_secret), "name": "windows fleet", "max_uses": None, **body},
    )
    assert r.status_code == 201, r.text
    return r.json()


def _secret(link: dict[str, Any]) -> str:
    return link["url"].rsplit("/", 1)[1][: -len(".sh")]


def _audits(action: str, since: int) -> list[AuditEvent]:
    with session_scope() as db:
        found = list(
            db.execute(
                select(AuditEvent).where(AuditEvent.action == action, AuditEvent.id > since).order_by(AuditEvent.id)
            ).scalars()
        )
        db.expunge_all()
    return found


def _provision_key(site) -> tuple[Any, str]:
    """The install-provision key as the signer exports it (install-provision-keys.json in the keyrings dir)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    sk = Ed25519PrivateKey.from_private_bytes(PROVISION_SEED)
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    ring = {"keys": [{"key_id": platform_keys.install_provision_key_id(pub), "public_key_hex": pub}]}
    ring["revoked_key_ids"] = []
    (Path(get_settings().keyrings_dir) / "install-provision-keys.json").write_text(json.dumps(ring))
    return sk, pub


class FakeSigner(threading.Thread):
    """What openedr-signer's ``sign_provisions`` does (signer/src/install_provision.rs), as the database owner:
    pending rows whose grant is usable (``install_provision_grant_ok``) are signed over their exact bytes."""

    def __init__(self, sk: Any, pub: str, mode: str = "sign") -> None:
        super().__init__(daemon=True)
        self.sk, self.pub, self.mode = sk, pub, mode
        self.stop = threading.Event()
        self.engine = create_engine(_OWNER_URL)
        self.seen: list[dict[str, Any]] = []

    def run(self) -> None:
        while not self.stop.is_set():
            with self.engine.begin() as c:
                pending = c.execute(
                    text(
                        "SELECT id, grant_id, payload, install_provision_grant_ok(id) FROM install_provision"
                        " WHERE status = 'pending' AND payload IS NOT NULL FOR UPDATE SKIP LOCKED"
                    )
                ).all()
                for rid, grant_id, payload, ok in pending:
                    doc = json.loads(bytes(payload))
                    self.seen.append({"grant_ok": ok, "doc": doc, "grant_id": str(grant_id)})
                    if self.mode == "silent":
                        continue
                    if self.mode == "refuse" or not ok:
                        c.execute(
                            text("UPDATE install_provision SET status='failed', error='grant_invalid' WHERE id=:i"),
                            {"i": rid},
                        )
                        continue
                    key = self.pub if self.mode == "sign" else "ab" * 32  # "foreign": a key nobody trusts
                    c.execute(
                        text(
                            "UPDATE install_provision SET status='signed', signature=:s, key_id=:k,"
                            " public_key_hex=:p, signed_at=now() WHERE id=:i"
                        ),
                        {
                            "s": self.sk.sign(bytes(payload)).hex(),
                            "k": platform_keys.install_provision_key_id(key),
                            "p": key,
                            "i": rid,
                        },
                    )
            time.sleep(0.02)
        self.engine.dispose()

    def __enter__(self) -> "FakeSigner":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop.set()
        self.join(5)


@pytest.fixture
def gh(site, monkeypatch):
    """The fake GitHub release source of tests/test_release_sync.py."""
    token = "test-only-" + uuid.uuid4().hex
    s = get_settings()
    for name, value in (
        ("agent_release_github_repo", REPO),
        ("agent_release_github_token", token),
        ("agent_release_github_api_url", API),
        ("agent_release_index_url", None),
        ("agent_release_index_token", None),
        ("agent_release_auto_promote", False),
        ("agent_release_keep", 5),
    ):
        monkeypatch.setattr(s, name, value)
    return FakeGitHub(token)


@pytest.fixture
def fast_claims(monkeypatch):
    monkeypatch.setattr(windows_install, "SIGN_TIMEOUT_S", 1.0)
    monkeypatch.setattr(windows_install, "POLL_S", 0.02)
    original = windows_install.claim

    def quick(body, ip, **kw):
        return original(body, ip, timeout_s=windows_install.SIGN_TIMEOUT_S, poll_s=windows_install.POLL_S, **kw)

    monkeypatch.setattr(windows_install, "claim", quick)


def _claim(gw, secret: str, **body: Any) -> httpx.Response:
    return gw.post(
        "/install/windows/claim",
        json={
            "token": secret,
            "hostname": "WIN-LAB-01",
            "machine_id": "m-" + uuid.uuid4().hex,
            "os_version": "10.0.26100",
            "is_server": False,
            "arch": "x86_64",
            "msi_version": "1.0.0",
            **body,
        },
    )


# ----------------------------------------------------------------------------- C1: payload verification


def test_a_windows_payload_is_verified_like_a_linux_one_with_its_own_rules(site):
    path = make_windows_payload(site["tmp"] / "w.tar.gz", site["sk"], version="1.0.0")
    v = agent_release.verify_payload(path, [site["pub"]])
    assert (v.version, v.arch, v.mode) == ("1.0.0", WIN, "windows")
    assert v.installer_sha256 == sha256_hex(b"MZ fake sscm")  # bin/sscm.exe, the service supervisor
    assert "sensor-agentd.exe" in v.contents["bin"] and "sbom.cdx.json" in v.contents["share"]
    drivers = {
        "drivers/openedr_endpoint.sys": (b"fake sys", 0o644),
        "drivers/OpenEDREndpoint.inf": (b"[Version]\n", 0o644),
        "drivers/OpenEDREndpoint.cat": (b"fake cat", 0o644),
    }
    v = agent_release.verify_payload(
        make_windows_payload(site["tmp"] / "d.tar.gz", site["sk"], extra=drivers), [site["pub"]]
    )
    assert sorted(v.contents["drivers"]) == ["OpenEDREndpoint.cat", "OpenEDREndpoint.inf", "openedr_endpoint.sys"]


def test_a_windows_payload_published_before_the_rename_is_still_accepted(site):
    """Agent 2026-11-19: the cloud agent became bin/sensor-agentd.exe; payloads already in the releases carry
    the previous name and must keep verifying (and a payload with neither is refused)."""
    previous = {
        "bin/myproj_cloud.exe": (b"MZ fake cloud", 0o755),
        "bin/myproj_journal.exe": (b"MZ fake journal", 0o755),
    }
    path = make_windows_payload(
        site["tmp"] / "old.tar.gz",
        site["sk"],
        extra=previous,
        drop=("bin/sensor-agentd.exe", "bin/sensor-journal.exe", "bin/sensor-firewall.exe"),
    )
    v = agent_release.verify_payload(path, [site["pub"]])
    assert v.mode == "windows" and "myproj_cloud.exe" in v.contents["bin"]
    assert v.installer_sha256 == sha256_hex(b"MZ fake sscm")
    neither = make_windows_payload(site["tmp"] / "none.tar.gz", site["sk"], drop=("bin/sensor-agentd.exe",))
    with pytest.raises(agent_release.ReleaseError, match=r"no bin/sensor-agentd\.exe"):
        agent_release.verify_payload(neither, [site["pub"]])


@pytest.mark.parametrize(
    ("kw", "message"),
    [
        ({"drop": ("bin/sscm.exe",)}, "no bin/sscm.exe"),
        ({"drop": ("bin/sensor-agentd.exe",)}, "no bin/sensor-agentd.exe"),
        ({"extra": {"systemd/sensor-agentd.service": (b"[Unit]\n", 0o644)}}, "not allowed in a Windows payload"),
        ({"extra": {"etc/agentd.json": (b"{}", 0o644)}}, "not allowed in a Windows payload"),
        ({"extra": {"bin/helper.ps1": (b"Write-Host", 0o755)}}, ".exe files only"),
        ({"extra": {"bin/sub/x.exe": (b"MZ", 0o755)}}, ".exe files only"),
        ({"extra": {"readme.txt": (b"x", 0o644)}}, "not allowed in a Windows payload"),
        ({"tamper": "bin/sensor-agentd.exe"}, "sha256 mismatch"),
        ({"symlink": "bin/evil.exe"}, "entry type not allowed|entry outside the manifest"),
    ],
)
def test_bad_windows_payloads_are_refused(site, kw, message):
    path = make_windows_payload(site["tmp"] / f"{uuid.uuid4().hex}.tar.gz", site["sk"], **kw)
    with pytest.raises(agent_release.ReleaseError, match=message):
        agent_release.verify_payload(path, [site["pub"]])


def test_mixed_targets_another_key_and_the_linux_rules_still_apply(site):
    def mixed(doc):
        doc["files"][0]["arch"] = "x86_64"  # one bin/ entry claims Linux

    path = make_windows_payload(site["tmp"] / "m.tar.gz", site["sk"], manifest_patch=mixed)
    with pytest.raises(agent_release.ReleaseError, match="exactly one architecture"):
        agent_release.verify_payload(path, [site["pub"]])
    other, _ = new_key()
    with pytest.raises(agent_release.ReleaseError, match="does not verify"):
        agent_release.verify_payload(make_windows_payload(site["tmp"] / "o.tar.gz", other), [site["pub"]])
    # Linux is unchanged: a Linux payload without bin/sensor-installer is still refused, and Windows binaries
    # cannot pose as one.
    with pytest.raises(agent_release.ReleaseError, match="sensor-installer"):
        agent_release.verify_payload(
            make_payload(site["tmp"] / "l.tar.gz", site["sk"], drop=("bin/sensor-installer",)), [site["pub"]]
        )
    with pytest.raises(agent_release.ReleaseError, match="unknown arch"):
        agent_release.verify_payload(
            make_windows_payload(site["tmp"] / "a.tar.gz", site["sk"], arch="windows-arm64"), [site["pub"]]
        )


def test_an_msi_is_an_ole_compound_file_of_bounded_size(tmp_path):
    good = tmp_path / "a.msi"
    good.write_bytes(make_msi())
    assert agent_release.check_msi(good) == 4096
    for data, message in ((b"MZ" + b"\0" * 4000, "not an MSI"), (make_msi()[:100], "512 bytes")):
        bad = tmp_path / f"{uuid.uuid4().hex}.msi"
        bad.write_bytes(data)
        with pytest.raises(agent_release.ReleaseError, match=message):
            agent_release.check_msi(bad)


# ----------------------------------------------------------------------------- releases, MSI, selection


def test_windows_releases_upload_select_and_never_reach_linux_installs(api, gw, site):
    tenant, t = _people(api)
    linux = _linux_release(api, site, t["platform"])
    win = _windows_release(api, site, t["platform"], version="1.0.0")
    assert (win["arch"], win["target"], win["os"], win["mode"]) == (WIN, WIN, "windows", "windows")
    assert win["msi_sha256"] is None and win["active"] is True
    assert linux["os"] == "linux" and linux["target"] == "x86_64"
    with session_scope() as db:
        assert [r.arch for r in active_releases(db)] == ["x86_64"]  # every Linux install path reads only these
        assert selections(db)[WIN].release.version == "1.0.0"
    # The Linux script and the full installer never carry the Windows payload.
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    script = gw.get(f"/install/{_secret(link)}.sh").text
    assert win["sha256"] not in script and linux["sha256"] in script
    full = api.get(f"/api/install-links/{link['id']}/full-installer", headers=auth(t["admin"]))
    assert full.status_code == 200 and int(full.headers["content-length"]) < win["size"] + linux["size"] + 10**6
    assert win["sha256"].encode() not in full.content
    # ... nor does the Linux payload route serve it, whatever grant asks.
    grant = re.search(r"GRANT_ID='([0-9a-f-]{36})'", script)
    assert grant is not None
    assert gw.get(f"/install/payload/{grant[1]}/{win['sha256']}.tar.gz").status_code == 404
    assert gw.get(f"/install/payload/{grant[1]}/{linux['sha256']}.tar.gz").status_code == 200
    # The selection API knows the Windows target; Linux targets unchanged.
    sel = api.get("/api/agent-releases/selection", headers=auth(t["admin"])).json()["items"]
    assert [(s["arch"], s["os"]) for s in sel] == [("aarch64", "linux"), (WIN, "windows"), ("x86_64", "linux")]
    r = api.put(
        "/api/agent-releases/selection",
        headers=auth(t["platform"]),
        json={"arch": WIN, "mode": "pinned", "release_id": win["id"]},
    )
    assert r.status_code == 200 and r.json()["active_release"]["version"] == "1.0.0", r.text
    r = api.put(
        "/api/agent-releases/selection",
        headers=auth(t["platform"]),
        json={"arch": WIN, "mode": "pinned", "release_id": linux["id"]},
    )
    assert r.status_code == 400  # a Linux release cannot be pinned for Windows


def test_the_msi_upload_is_platform_admin_only_checked_once_per_release_and_audited(api, site):
    _, t = _people(api)
    since = last_audit_id()
    win = _windows_release(api, site, t["platform"])
    linux = _linux_release(api, site, t["platform"])
    msi = make_msi()
    assert _upload_msi(api, t["admin"], win["id"], msi).status_code == 403
    assert _upload_msi(api, t["platform"], linux["id"], msi).status_code == 409
    bad = _upload_msi(api, t["platform"], win["id"], b"MZ" + b"\0" * 1000)
    assert bad.status_code == 400 and bad.json()["error"]["code"] == "invalid_msi"
    r = _upload_msi(api, t["platform"], win["id"], msi)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["msi_sha256"] == sha256_hex(msi) and body["msi_size"] == len(msi)
    assert body["msi_name"] == f"OpenEDRAgent-{win['version']}-{WIN}.msi"
    stored = agent_release.release_dir(Path(get_settings().package_dir)) / f"{sha256_hex(msi)}.msi"
    assert stored.read_bytes() == msi
    assert _upload_msi(api, t["platform"], win["id"], msi).status_code == 200  # the same bytes: a no-op
    assert _upload_msi(api, t["platform"], win["id"], make_msi()).status_code == 409  # other bytes: refused
    events = _audits("agent_release.msi_upload", since)
    assert [e.outcome for e in events] == ["denied", "success"]


def test_tenant_admins_download_the_selected_msi_and_see_the_windows_status(api, site):
    tenant, t = _people(api)
    status = api.get("/api/install/status", headers=auth(t["admin"])).json()
    assert status["windows"]["release"] is None and not status["windows"]["ready"]
    codes = {g["code"] for g in status["windows"]["gaps"]}
    assert {"no_windows_release", "install_provision_key_not_configured"} <= codes
    assert api.get("/api/agent-releases/windows-msi", headers=auth(t["admin"])).status_code == 409
    win = _windows_release(api, site, t["platform"])
    assert "no_windows_msi" in {
        g["code"] for g in api.get("/api/install/status", headers=auth(t["admin"])).json()["windows"]["gaps"]
    }
    msi = make_msi(8192)
    assert _upload_msi(api, t["platform"], win["id"], msi).status_code == 200
    _, pub = _provision_key(site)
    since = last_audit_id()
    assert api.get("/api/agent-releases/windows-msi", headers=auth(t["responder"])).status_code == 403
    r = api.get("/api/agent-releases/windows-msi", headers=auth(t["admin"]))
    assert r.status_code == 200 and r.content == msi
    assert r.headers["content-disposition"] == f'attachment; filename="OpenEDRAgent-{win["version"]}-{WIN}.msi"'
    assert r.headers["cache-control"] == "no-store" and r.headers["x-checksum-sha256"] == sha256_hex(msi)
    (event,) = _audits("agent_release.msi_download", since)
    assert event.tenant_id == tenant and event.detail["version"] == win["version"]
    w = api.get("/api/install/status", headers=auth(t["admin"])).json()["windows"]
    assert w["ready"] and w["release"]["msi"] and w["release"]["msi_name"].endswith(".msi")
    key = w["install_provision_key"]
    assert key["configured"] and key["current"]["public_key_hex"] == pub and key["ci_value"] == pub
    assert key["current"]["key_id"] == platform_keys.install_provision_key_id(pub)
    # Linux readiness is not affected by Windows (no Linux release: still blocking for Linux scripts).
    assert any(
        g["code"] == "no_release" for g in api.get("/api/install/status", headers=auth(t["admin"])).json()["gaps"]
    )


def test_creating_a_link_shows_the_msiexec_line_once(api, gw, site):
    tenant, t = _people(api)
    win = _windows_release(api, site, t["platform"])
    # A Windows-only platform can create links (the Linux script itself still needs a Linux release).
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    secret = _secret(link)
    w = link["windows"]
    assert not w["msi_available"] and "<versão>" in w["msi"]
    assert _upload_msi(api, t["platform"], win["id"], make_msi()).status_code == 200
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    secret = _secret(link)
    w = link["windows"]
    msi = f"OpenEDRAgent-{win['version']}-{WIN}.msi"
    pin = get_settings().spki_pins[0]
    assert w["msi_available"] and w["msi"] == msi
    assert w["msiexec"] == (
        f"msiexec /i {msi} OPENEDR_SERVER={get_settings().public_gateway_url} OPENEDR_PIN={pin} "
        f"OPENEDR_TOKEN={secret} /qn /l*v openedr-install.log"
    )
    assert f"'OPENEDR_TOKEN={secret}'" in w["powershell"] and w["powershell"].endswith("exit $p.ExitCode")
    # Shown once: the list never carries the secret.
    listed = api.get("/api/install-links", headers=auth(t["admin"])).json()["items"]
    assert secret not in json.dumps(listed)
    assert gw.get(f"/install/{secret}.sh").status_code == 503  # no Linux release: the Linux script is unavailable


# ----------------------------------------------------------------------------- C2: the claim


def test_vendor_keys_require_explicit_capability_and_are_inside_the_signed_document(api, gw, site, fast_claims):
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    token = make_enrollment_token(tenant)
    link = _link(api, t["admin"], token, max_uses=2)
    with FakeSigner(sk, pub):
        legacy = _claim(gw, _secret(link))
        current = _claim(gw, _secret(link), capabilities=["windows-msi-updates-v1"])
    assert legacy.status_code == current.status_code == 200
    assert "release" not in windows_install.verify_answer(legacy.json(), [pub])["keyrings"]
    doc = windows_install.verify_answer(current.json(), [pub])
    release_keys = doc["keyrings"]["release"]
    expected = list(dict.fromkeys(get_settings().agent_release_public_keys))
    assert [k["public_key_hex"] for k in release_keys["keys"]] == expected
    assert release_keys["revoked_key_ids"] == []
    for bad in [["x"] * 9, ["x", "x"], ["../key"], ["a" * 65]]:
        assert _claim(gw, _secret(link), capabilities=bad).status_code == 400


def test_a_claim_returns_a_signed_provision_document_and_counts_one_use(api, gw, site, fast_claims):
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    token = make_enrollment_token(tenant, group_name="windows-servers", tags={"site": "lab"})
    link = _link(api, t["admin"], token, max_uses=3)
    secret = _secret(link)
    since = last_audit_id()
    with FakeSigner(sk, pub) as signer:
        r = _claim(gw, secret)
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    answer = r.json()
    assert set(answer) == {"provision", "sig", "key_id", "public_key_hex"}
    assert answer["public_key_hex"] == pub and answer["key_id"] == platform_keys.install_provision_key_id(pub)
    doc = windows_install.verify_answer(answer, [pub])
    s = get_settings()
    assert doc["v"] == 1 and doc["gateway_url"] == s.public_gateway_url and doc["spki_pins"] == s.spki_pins
    assert (
        doc["tenant"]
        and doc["link_name"] == "windows fleet"
        and doc["app_ids"] == ["CORE", "ISOLATION", "LiveQuery", "AV", "LiveTerminal"]
    )
    assert doc["ca_pem"].startswith("-----BEGIN CERTIFICATE-----") and doc["agent_overlay"] is None
    assert set(doc["keyrings"]) == {"actions", "policy", "sus"} and doc["keyrings"]["actions"]["keys"]
    assert "release" not in doc and doc["grant_token"].startswith("oeg_") and signer.seen[0]["grant_ok"] is True
    assert doc["expires_at"].endswith("Z") or "+00:00" in doc["expires_at"]
    # The document's bytes are what was signed, and they are no longer kept anywhere.
    with session_scope() as db:
        row = db.execute(
            select(InstallProvision).where(InstallProvision.grant_id == uuid.UUID(doc["grant_id"]))
        ).scalar_one()
        assert row.payload is None and row.status == "signed"
        assert row.payload_sha256 == sha256_hex(base64.b64decode(answer["provision"]))
        grant = db.get(InstallGrant, uuid.UUID(doc["grant_id"]))
        assert grant.used_at is None and grant.token_hash == hash_credential(doc["grant_token"])
        assert db.get(InstallLink, uuid.UUID(link["id"])).uses == 1
    (event,) = _audits("install_link.windows_claim", since)
    assert event.outcome == "success" and event.actor_type == "host" and event.tenant_id == tenant
    assert event.detail["hostname"] == "WIN-LAB-01" and event.detail["msi_version"] == "1.0.0"
    assert secret not in json.dumps(event.detail) and doc["grant_token"] not in json.dumps(event.detail)
    # The grant enrolls ONE Windows device with the link's token settings (C3/C4: enroll.token -> POST /enroll).
    dev = enroll(
        gw,
        doc["grant_token"],
        hostname="WIN-LAB-01",
        os="windows",
        os_version="10.0.26100",
        is_server=False,
        arch="x86_64",
        machine_id="mg-" + uuid.uuid4().hex,
    )
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(dev["device_id"]))
        assert (d.os, d.os_version, d.is_server, d.group_name, d.tags) == (
            "windows",
            "10.0.26100",
            False,
            "windows-servers",
            {"site": "lab"},
        )
    assert gw.post("/enroll", json={"registration_token": doc["grant_token"], "hostname": "again"}).status_code == 403


def test_unusable_links_get_the_uniform_404_and_are_audited(api, gw, site, fast_claims):
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    unknown = _claim(gw, "oil_" + "A" * 43)
    malformed = _claim(gw, "not-a-secret")
    assert unknown.status_code == malformed.status_code == 404
    assert unknown.content == gw.get("/no/such/path").content
    assert gw.post("/install/windows/claim", content=b"{").status_code == 400
    assert gw.post("/install/windows/claim", json={"hostname": "x"}).status_code == 400
    assert gw.get("/install/windows/claim").status_code == 405
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=1)
    with FakeSigner(sk, pub):
        assert _claim(gw, _secret(link)).status_code == 200
        since = last_audit_id()
        exhausted = _claim(gw, _secret(link))
        revoked = _link(api, t["admin"], make_enrollment_token(tenant))
        assert api.post(f"/api/install-links/{revoked['id']}/revoke", headers=auth(t["admin"])).status_code == 200
        assert _claim(gw, _secret(revoked)).status_code == 404
        expired = _link(api, t["admin"], make_enrollment_token(tenant))
        with session_scope() as db:
            db.execute(
                update(InstallLink)
                .where(InstallLink.id == uuid.UUID(expired["id"]))
                .values(expires_at=utc_now() - timedelta(seconds=1))
            )
        assert _claim(gw, _secret(expired)).status_code == 404
        dead_token = make_enrollment_token(tenant)
        dead = _link(api, t["admin"], dead_token)
        with session_scope() as db:
            db.execute(
                update(EnrollmentToken)
                .where(EnrollmentToken.token_hash == hash_credential(dead_token))
                .values(revoked_at=utc_now())
            )
        assert _claim(gw, _secret(dead)).status_code == 404
    assert exhausted.status_code == 404 and exhausted.content == unknown.content
    reasons = [e.detail["reason"] for e in _audits("install_link.windows_claim", since)]
    assert reasons == ["exhausted", "revoked", "expired", "token_revoked"]


def test_concurrent_claims_never_pass_max_uses(api, gw, site, fast_claims):
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=2)
    results: list[int] = []
    with FakeSigner(sk, pub):
        threads = [
            threading.Thread(target=lambda: results.append(_claim(gw, _secret(link)).status_code)) for _ in range(5)
        ]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
    assert sorted(results) == [200, 200, 404, 404, 404]
    with session_scope() as db:
        assert db.get(InstallLink, uuid.UUID(link["id"])).uses == 2


@pytest.mark.parametrize("mode", ["silent", "refuse", "foreign"])
def test_when_the_signer_cannot_sign_the_claim_answers_503_and_gives_the_use_back(api, gw, site, fast_claims, mode):
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=1)
    since = last_audit_id()
    with FakeSigner(sk, pub, mode=mode):
        r = _claim(gw, _secret(link))
    assert r.status_code == 503 and r.headers["retry-after"] == str(windows_install.RETRY_AFTER_S)
    with session_scope() as db:
        assert db.get(InstallLink, uuid.UUID(link["id"])).uses == 0  # the use is given back
        grants = db.execute(select(InstallGrant).where(InstallGrant.link_id == uuid.UUID(link["id"]))).scalars().all()
        assert len(grants) == 1 and grants[0].expires_at <= utc_now()  # never handed out, never usable
        rows_ = (
            db.execute(select(InstallProvision).where(InstallProvision.link_id == uuid.UUID(link["id"])))
            .scalars()
            .all()
        )
        assert all(r_.payload is None for r_ in rows_)
    (event,) = _audits("install_link.windows_claim", since)
    expected = {"silent": "signer_timeout", "refuse": "grant_invalid", "foreign": "signature_invalid"}[mode]
    assert event.outcome == "denied" and event.detail["reason"] == expected
    # The use came back: with a working signer the single-use link still works.
    with FakeSigner(sk, pub):
        assert _claim(gw, _secret(link)).status_code == 200


def test_without_a_site_the_claim_is_unavailable(api, gw, site, fast_claims, monkeypatch):
    tenant, t = _people(api)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    monkeypatch.setattr(get_settings(), "public_gateway_url", None)
    r = _claim(gw, _secret(link))
    assert r.status_code == 503 and r.headers["retry-after"]
    with session_scope() as db:
        assert db.get(InstallLink, uuid.UUID(link["id"])).uses == 0


def test_the_grant_function_only_vouches_for_usable_grants(api, gw, site, fast_claims):
    """install_provision_grant_ok (migration 0026) is what the real signer trusts: a used, expired or revoked
    grant is refused at signing time even if the gateway wrote the request."""
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    with FakeSigner(sk, pub) as signer:
        doc = windows_install.verify_answer(_claim(gw, _secret(link)).json())
    assert signer.seen[-1]["grant_ok"] is True
    owner = create_engine(_OWNER_URL)
    with owner.begin() as c:
        rid = c.execute(
            text("SELECT id FROM install_provision WHERE grant_id = :g"), {"g": doc["grant_id"]}
        ).scalar_one()
        assert c.execute(text("SELECT install_provision_grant_ok(:i)"), {"i": rid}).scalar_one() is True
        c.execute(text("UPDATE install_grant SET used_at = now() WHERE id = :g"), {"g": doc["grant_id"]})
        assert c.execute(text("SELECT install_provision_grant_ok(:i)"), {"i": rid}).scalar_one() is False
        # The application role cannot call it (signer only).
        privileged = c.execute(
            text("SELECT has_function_privilege('openedr_app', 'install_provision_grant_ok(uuid)', 'EXECUTE')")
        ).scalar_one()
        assert privileged is False
    owner.dispose()


needs_signer = pytest.mark.skipif(
    not os.environ.get("OPENEDR_SIGNER_BIN"), reason="needs the built openedr-signer (OPENEDR_SIGNER_BIN)"
)


@pytest.fixture
def real_signer():
    """The real signer binary (signer/src/install_provision.rs) as a role inside openedr_signer, with fresh keys and
    its keyrings exported to the platform. Yields (env, install-provision public key)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    owner = create_engine(_OWNER_URL)
    password = "test-only-" + uuid.uuid4().hex
    with owner.begin() as c:
        c.execute(text("DROP ROLE IF EXISTS w5_signer_it"))
        c.execute(text(f"CREATE ROLE w5_signer_it LOGIN PASSWORD '{password}' IN ROLE openedr_signer"))
    seeds = {p: os.urandom(32).hex() for p in ("ACTION", "POLICY", "UPDATE", "INSTALL_PROVISION")}
    env = {f"OPENEDR_SIGNER_{p}_KEY": s for p, s in seeds.items()}
    env |= {f"OPENEDR_SIGNER_{p}_KEY_ID": f"{p.lower()}-it" for p in ("ACTION", "POLICY", "UPDATE")}
    url = _OWNER_URL.replace("postgresql+psycopg://", "postgres://").replace(
        "openedr:test-only-pg-password@", f"w5_signer_it:{password}@"
    )
    env |= {"OPENEDR_SIGNER_DATABASE_URL": url, "PATH": os.environ["PATH"]}
    pub = (
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seeds["INSTALL_PROVISION"]))
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    out = subprocess.run(
        [os.environ["OPENEDR_SIGNER_BIN"], "export-keyrings", "--out", get_settings().keyrings_dir],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    yield env, pub
    with owner.begin() as c:
        c.execute(text("DROP ROLE IF EXISTS w5_signer_it"))
    owner.dispose()


def _signer_once(env: dict[str, str]) -> None:
    subprocess.run([os.environ["OPENEDR_SIGNER_BIN"], "run", "--once"], env=env, capture_output=True, check=False)


@needs_signer
def test_the_real_signer_signs_the_claim(api, gw, site, fast_claims, monkeypatch, real_signer):
    """End to end with the real signer binary (signer/src/install_provision.rs) as a role inside openedr_signer."""
    monkeypatch.setattr(windows_install, "SIGN_TIMEOUT_S", 30.0)
    env, pub = real_signer
    tenant, t = _people(api)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            _signer_once(env)
            time.sleep(0.2)

    runner = threading.Thread(target=loop, daemon=True)
    runner.start()
    try:
        r = _claim(gw, _secret(link))
    finally:
        stop.set()
        runner.join(30)
    assert r.status_code == 200, r.text
    doc = windows_install.verify_answer(r.json(), [pub])
    assert doc["link_name"] == "windows fleet" and r.json()["public_key_hex"] == pub


@needs_signer
def test_the_real_signer_never_signs_a_claim_that_gave_up(api, gw, site, fast_claims, real_signer, monkeypatch):
    """A claim that timed out (no signer running) is given back; the real signer started afterwards finds nothing
    to sign: the row stays failed, without its document, and the link's use is still available."""
    env, pub = real_signer
    tenant, t = _people(api)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=1)
    assert _claim(gw, _secret(link)).status_code == 503
    _signer_once(env)
    _assert_given_back(link["id"], row_error="api_timeout")
    _, _, rows_ = _claim_rows(link["id"])
    assert rows_[-1].signature is None and rows_[-1].signed_at is None
    # The use came back: with the signer running, the single-use link installs.
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            _signer_once(env)
            time.sleep(0.1)

    runner = threading.Thread(target=loop, daemon=True)
    runner.start()
    monkeypatch.setattr(windows_install, "SIGN_TIMEOUT_S", 30.0)
    try:
        r = _claim(gw, _secret(link))
    finally:
        stop.set()
        runner.join(30)
    assert r.status_code == 200, r.text
    windows_install.verify_answer(r.json(), [pub])


# ----------------------------------------------------------------------------- C2: a claim that fails after the use
# (e2e finding B): the use is given back, the grant expired, the document (it holds the grant secret) erased,
# audited, 503 + Retry-After; nothing secret in the answer or in the logs.

# The real signer's statements (signer/src/db.rs PROVISION_SELECT / PROVISION_SIGNED), run as they are.
SIGNER_SELECT = (
    "SELECT b.id::text FROM install_provision b WHERE b.status = 'pending' AND b.payload IS NOT NULL"
    " AND b.created_at > now() - interval '2 minutes' ORDER BY b.created_at, b.id FOR UPDATE OF b SKIP LOCKED"
)
SIGNER_SIGNED = (
    "UPDATE install_provision SET status = 'signed', signature = :s, key_id = :k, public_key_hex = :p, error = NULL,"
    " signed_at = now() WHERE id = :i AND status = 'pending'"
)


@pytest.fixture
def spy_documents(monkeypatch):
    """Every provision document the gateway builds (to look for its grant secret afterwards)."""
    built: list[dict[str, Any]] = []
    original = windows_install.build_document

    def spy(**kw):
        raw = original(**kw)
        built.append(json.loads(raw))
        return raw

    monkeypatch.setattr(windows_install, "build_document", spy)
    return built


def _with_claim_kwargs(monkeypatch, **kw) -> None:
    """Pass extra keyword arguments to every claim the gateway makes (on top of fast_claims)."""
    current = windows_install.claim

    def wrapped(body, ip, **more):
        return current(body, ip, **{**kw, **more})

    monkeypatch.setattr(windows_install, "claim", wrapped)


def _claim_rows(link_id: str) -> tuple[InstallLink, list[InstallGrant], list[InstallProvision]]:
    with session_scope() as db:
        link = db.get(InstallLink, uuid.UUID(link_id))
        grants = list(db.execute(select(InstallGrant).where(InstallGrant.link_id == link.id)).scalars())
        rows_ = list(
            db.execute(
                select(InstallProvision)
                .where(InstallProvision.link_id == link.id)
                .order_by(InstallProvision.created_at)
            ).scalars()
        )
        db.expunge_all()
    return link, grants, rows_


def _assert_nothing_secret(response: httpx.Response, caplog, secrets: list[str]) -> None:
    logged = json.dumps([(r.getMessage(), getattr(r, "fields", None), r.exc_text) for r in caplog.records], default=str)
    for secret in secrets:
        assert secret not in response.text and secret not in logged
    assert set(response.json()["error"]) >= {"code", "message"} and response.json()["error"]["code"] == (
        "installer_unavailable"
    )
    assert response.headers["retry-after"] == str(windows_install.RETRY_AFTER_S)


def _assert_given_back(link_id: str, *, uses: int = 0, row_error: str | None = None) -> InstallProvision:
    link, grants, rows_ = _claim_rows(link_id)
    assert link.uses == uses
    last = rows_[-1]
    assert all(r_.payload is None for r_ in rows_)  # the grant secret is nowhere
    assert last.status == "failed" and (row_error is None or last.error == row_error)
    grant = next(g for g in grants if g.id == last.grant_id)
    assert grant.expires_at <= utc_now() and grant.used_at is None  # never handed out, never usable
    return last


@pytest.mark.parametrize("where", ["waiting", "answering"])
def test_an_exception_after_the_use_was_taken_gives_everything_back(
    api, gw, site, fast_claims, spy_documents, monkeypatch, caplog, where
):
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=1)
    since = last_audit_id()
    working_claim, working_keys = windows_install.claim, windows_install.trusted_keys
    if where == "waiting":  # the database (or the thread) fails while the claim polls for the signature

        def boom(_: float) -> None:
            raise RuntimeError("connection reset while polling")

        _with_claim_kwargs(monkeypatch, sleep=boom)
        signer_mode = "silent"
    else:  # the row is signed, then building the answer fails

        def broken() -> list[str]:
            raise RuntimeError("keyrings unreadable")

        monkeypatch.setattr(windows_install, "trusted_keys", broken)
        signer_mode = "sign"
    with caplog.at_level("INFO"), FakeSigner(sk, pub, mode=signer_mode):
        r = _claim(gw, _secret(link))
    assert r.status_code == 503, r.text
    _assert_nothing_secret(r, caplog, [_secret(link), spy_documents[0]["grant_token"]])
    _assert_given_back(link["id"], row_error="api_error")
    (event,) = _audits("install_link.windows_claim", since)
    assert event.outcome == "denied" and event.detail["reason"] == "internal_error"
    assert event.detail["hostname"] == "WIN-LAB-01" and event.detail["grant"] == spy_documents[0]["grant_id"]
    # Logged by type, without a traceback (it could quote SQL parameters).
    (record,) = [rec for rec in caplog.records if rec.name == "openedr.windows_install"]
    assert record.fields["error"] == "RuntimeError" and record.exc_info is None
    # The single-use link works again.
    monkeypatch.setattr(windows_install, "claim", working_claim)
    monkeypatch.setattr(windows_install, "trusted_keys", working_keys)
    with FakeSigner(sk, pub):
        assert _claim(gw, _secret(link)).status_code == 200


def test_an_exception_before_the_request_is_written_takes_nothing(api, gw, site, fast_claims, monkeypatch, caplog):
    tenant, t = _people(api)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=1)

    def broken(**_: Any) -> bytes:
        raise RuntimeError("document")

    monkeypatch.setattr(windows_install, "build_document", broken)
    with caplog.at_level("INFO"):
        r = _claim(gw, _secret(link))
    assert r.status_code == 503 and r.headers["retry-after"] == str(windows_install.RETRY_AFTER_S)
    linked, grants, rows_ = _claim_rows(link["id"])
    assert (linked.uses, grants, rows_) == (0, [], [])  # rolled back: no use, no grant, no document
    assert any(rec.fields.get("error") == "RuntimeError" for rec in caplog.records if hasattr(rec, "fields"))


@pytest.mark.parametrize("mode", ["silent", "refuse", "foreign"])
def test_a_signer_failure_leaves_no_secret_and_a_failed_row(api, gw, site, fast_claims, spy_documents, caplog, mode):
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=1)
    with caplog.at_level("INFO"), FakeSigner(sk, pub, mode=mode):
        r = _claim(gw, _secret(link))
    assert r.status_code == 503
    _assert_nothing_secret(r, caplog, [_secret(link), spy_documents[0]["grant_token"]])
    expected = {"silent": "api_timeout", "refuse": "grant_invalid", "foreign": "signature_invalid"}[mode]
    _assert_given_back(link["id"], row_error=expected)  # "signed" only when handed out: the foreign one is failed


def test_a_signer_that_comes_after_the_claim_gave_up_cannot_sign_it(api, gw, site, fast_claims):
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=1)
    with FakeSigner(sk, pub, mode="silent"):
        assert _claim(gw, _secret(link)).status_code == 503
    row = _assert_given_back(link["id"], row_error="api_timeout")
    owner = create_engine(_OWNER_URL)
    with owner.begin() as c:
        assert c.execute(text(SIGNER_SELECT)).all() == []  # nothing left to sign
        signed = c.execute(
            text(SIGNER_SIGNED),
            {"s": "00" * 64, "k": platform_keys.install_provision_key_id(pub), "p": pub, "i": row.id},
        )
        assert signed.rowcount == 0
        status, payload = c.execute(
            text("SELECT status, payload FROM install_provision WHERE id = :i"), {"i": row.id}
        ).one()
    owner.dispose()
    assert (status, payload) == ("failed", None)


def test_a_signature_that_lands_while_the_claim_closes_is_handed_out(api, gw, site, fast_claims):
    """The signer holds the row (FOR UPDATE) past the claim's deadline and then signs: the claim's last
    transaction waits for that lock and hands the signed document out; it never gives back a signed row."""
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=1)
    done = threading.Event()

    def slow_signer() -> None:
        owner = create_engine(_OWNER_URL)
        try:
            with owner.begin() as c:
                for _ in range(200):
                    found = c.execute(text(SIGNER_SELECT + " LIMIT 1")).first()
                    if found:
                        break
                    time.sleep(0.01)
                (rid,) = found
                payload = c.execute(text("SELECT payload FROM install_provision WHERE id = :i"), {"i": rid}).scalar()
                time.sleep(windows_install.SIGN_TIMEOUT_S + 0.5)  # past the claim's deadline, lock held
                c.execute(
                    text(SIGNER_SIGNED),
                    {
                        "s": sk.sign(bytes(payload)).hex(),
                        "k": platform_keys.install_provision_key_id(pub),
                        "p": pub,
                        "i": rid,
                    },
                )
        finally:
            owner.dispose()
            done.set()

    th = threading.Thread(target=slow_signer, daemon=True)
    th.start()
    r = _claim(gw, _secret(link))
    th.join(10)
    assert done.is_set() and r.status_code == 200, r.text
    windows_install.verify_answer(r.json(), [pub])
    linked, _, rows_ = _claim_rows(link["id"])
    assert linked.uses == 1 and rows_[-1].status == "signed" and rows_[-1].payload is None


def test_a_claim_nobody_finished_is_swept_once(api, gw, site, fast_claims, spy_documents, monkeypatch, caplog):
    """The give-back itself fails (the database is gone): the row keeps its document, which is how the API's
    periodic sweep finds it after ABANDONED_AFTER_S; sweeping is idempotent and never gives a use back twice."""
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=2)
    with FakeSigner(sk, pub):
        assert _claim(gw, _secret(link)).status_code == 200  # one use legitimately consumed

    def boom(_: float) -> None:
        raise RuntimeError("connection reset while polling")

    def dead(*_: Any, **__: Any) -> bool:
        raise RuntimeError("database gone")

    _with_claim_kwargs(monkeypatch, sleep=boom)
    original_give_back = windows_install._give_back
    monkeypatch.setattr(windows_install, "_give_back", dead)
    with caplog.at_level("INFO"):
        r = _claim(gw, _secret(link))
    assert r.status_code == 503
    assert [rec.getMessage() for rec in caplog.records if rec.name == "openedr.windows_install"] == [
        "Windows claim failed after taking a use; giving it back",
        "could not give back a failed Windows claim",
    ]
    monkeypatch.setattr(windows_install, "_give_back", original_give_back)
    linked, _, rows_ = _claim_rows(link["id"])
    assert linked.uses == 2 and rows_[-1].payload is not None and rows_[-1].status == "pending"
    since = last_audit_id()
    assert windows_install.sweep_abandoned() == 0  # too young: maybe still being answered
    later = utc_now() + timedelta(seconds=windows_install.ABANDONED_AFTER_S + 1)
    assert windows_install.sweep_abandoned(now=later) == 1
    assert windows_install.sweep_abandoned(now=later) == 0
    _assert_given_back(link["id"], uses=1, row_error="abandoned")
    (event,) = _audits("install_link.windows_claim", since)
    assert (event.outcome, event.actor_type, event.detail["reason"]) == ("denied", "system", "abandoned")
    assert spy_documents[-1]["grant_token"] not in json.dumps(event.detail)
    # The first claim's grant (handed out) is untouched by the sweep.
    _, grants, _ = _claim_rows(link["id"])
    assert sum(g.expires_at > utc_now() for g in grants) == 1


def test_a_claim_slower_than_the_sweep_gives_nothing_back_twice(api, gw, site, monkeypatch):
    tenant, t = _people(api)
    sk, pub = _provision_key(site)
    _windows_release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=3)
    with FakeSigner(sk, pub):
        assert _claim(gw, _secret(link)).status_code == 200
    swept: list[int] = []

    def sweep_meanwhile(_: float) -> None:
        if not swept:
            swept.append(windows_install.sweep_abandoned(now=utc_now() + timedelta(hours=1)))

    since = last_audit_id()
    body = windows_install.ClaimBody(token=_secret(link), hostname="SLOW")
    # Exercise the sweep race regardless of DB latency on a busy integration runner.
    from types import SimpleNamespace

    ticks = iter((0.0, 0.0, 1.0))
    monkeypatch.setattr(windows_install, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    with pytest.raises(windows_install.ClaimUnavailable) as exc:
        windows_install.claim(body, "192.0.2.1", timeout_s=0.3, poll_s=0.01, sleep=sweep_meanwhile)
    assert swept == [1] and exc.value.code == "abandoned"
    _assert_given_back(link["id"], uses=1, row_error="abandoned")  # 2 taken, 1 given back once
    reasons = [e.detail["reason"] for e in _audits("install_link.windows_claim", since)]
    assert reasons == ["abandoned"]


# ----------------------------------------------------------------------------- C1: release sync


def _with_windows(site, files: dict[str, bytes], version: str, *, msi: bytes | None = None, os_field: str = "windows"):
    """``files`` (a ci_release) plus the Windows assets of contract C1/C2, release.json re-signed with them all
    (what the agent's CI does when the Windows job attaches its assets later)."""
    payload = make_windows_payload(site["tmp"] / f"{uuid.uuid4().hex}.tar.gz", site["sk"], version=version).read_bytes()
    doc = json.loads(files["release.json"])
    name = f"payload-{version}-{WIN}.tar.gz"
    doc["assets"].append(
        {
            "name": name,
            "arch": WIN,
            "os": os_field,
            "kind": "agent_payload",
            "sha256": sha256_hex(payload),
            "size": len(payload),
        }
    )
    out = dict(files)
    out[name] = payload
    if msi is not None:
        msi_name = f"OpenEDRAgent-{version}-{WIN}.msi"
        doc["assets"].append(
            {
                "name": msi_name,
                "arch": WIN,
                "os": "windows",
                "kind": "windows_msi",
                "sha256": sha256_hex(msi),
                "size": len(msi),
            }
        )
        out[msi_name] = msi
    doc["assets"].append({"name": f"sbom-{WIN}.cdx.json", "arch": WIN, "kind": "sbom", "sha256": "0" * 64, "size": 2})
    raw = json.dumps(doc, indent=2).encode()
    out["release.json"], out["release.json.sig"] = raw, site["sk"].sign(raw)
    return out


def test_release_sync_imports_windows_assets_attached_after_the_linux_ones(gh, site):
    linux_only = ci_release(site, "4.0.0")
    gh.add("v4.0.0", linux_only)
    first = sync(gh)
    assert first["outcome"] == "ok" and first["counts"]["imported"] == 2 and "msi_imported" not in first["counts"]
    # The Windows job attaches its payload and MSI and re-signs release.json: the same GitHub release.
    msi = make_msi()
    full = _with_windows(site, linux_only, "4.0.0", msi=msi)
    gh.releases.clear()
    gh.add("v4.0.0", full)
    second = sync(gh)
    assert second["outcome"] == "ok", second
    assert (
        second["counts"]["imported"] == 1 and second["counts"]["skipped"] == 2 and second["counts"]["msi_imported"] == 1
    )
    found = rows()
    assert set(found) == {("4.0.0", "x86_64"), ("4.0.0", "aarch64"), ("4.0.0", WIN)}
    win = found[("4.0.0", WIN)]
    assert win.mode == "windows" and win.msi_sha256 == sha256_hex(msi) and win.msi_size == len(msi)
    stored = agent_release.release_dir(Path(get_settings().package_dir)) / f"{sha256_hex(msi)}.msi"
    assert stored.read_bytes() == msi
    third = sync(gh)  # idempotent: nothing new
    assert third["counts"]["imported"] == 0 and third["counts"]["skipped"] == 4


def _lab_index_copies(template: AgentRelease, versions: list[str]) -> None:
    """Windows releases of another source with a HIGHER version line (what a lab index left in a catalog)."""
    with session_scope() as db:
        for v in versions:
            db.add(
                AgentRelease(
                    version=v,
                    arch=template.arch,
                    sha256=uuid.uuid4().hex + uuid.uuid4().hex,
                    size=template.size,
                    manifest_sha256=template.manifest_sha256,
                    installer_sha256=template.installer_sha256,
                    release_key=template.release_key,
                    mode=template.mode,
                    contents=template.contents,
                    uploaded_at=utc_now(),
                    channel=template.channel,
                    source="index",
                    source_ref="https://lab.example/index.json",
                )
            )


def _payload_files(release: AgentRelease) -> tuple[Path, Path | None]:
    base = agent_release.release_dir(Path(get_settings().package_dir))
    msi = base / agent_release.msi_stored_name(release.msi_sha256) if release.msi_sha256 else None
    return base / agent_release.stored_name(release.sha256), msi


def test_a_higher_version_line_from_another_source_never_prunes_the_github_windows_release(gh, site, monkeypatch):
    """A lab index left 3.1.11x Windows releases in the catalog: prune ranked them above every GitHub beta
    (3.1.0-dev.N) and withdrew each new Windows release the second it was imported. Prune is per source."""
    monkeypatch.setattr(get_settings(), "agent_release_keep", 2)
    gh.add("v4.0.0", _with_windows(site, ci_release(site, "4.0.0"), "4.0.0", msi=make_msi()))
    sync(gh)
    _lab_index_copies(rows()[("4.0.0", WIN)], ["4.0.113-dev.1", "4.0.113-dev.2", "4.0.113-dev.3"])
    gh.add("v4.1.0", _with_windows(site, ci_release(site, "4.1.0"), "4.1.0", msi=make_msi()))
    out = sync(gh)
    assert out["outcome"] == "ok", out
    found = rows()
    for v in ("4.0.0", "4.1.0"):
        win = found[(v, WIN)]
        payload, msi = _payload_files(win)
        assert win.withdrawn_at is None and payload.exists() and msi is not None and msi.exists(), v
    # the other source keeps its own window: only its oldest is pruned
    assert found[("4.0.113-dev.1", WIN)].withdrawn_at is not None
    assert found[("4.0.113-dev.3", WIN)].withdrawn_at is None


def test_a_release_the_importer_pruned_comes_back_but_an_operator_withdrawal_sticks(gh, site, monkeypatch):
    """What a catalog with the old per-(arch, channel) prune looks like: the GitHub Windows release was pruned
    and its files deleted. The next run restores it (payload and MSI) because it is again among the newest
    kept. A release an operator withdrew is never brought back."""
    from openedr import audit

    msi = make_msi()
    gh.add("v4.2.0", _with_windows(site, ci_release(site, "4.2.0"), "4.2.0", msi=msi))
    sync(gh)
    win = rows()[("4.2.0", WIN)]
    payload, msi_file = _payload_files(win)
    with session_scope() as db:
        db.execute(update(AgentRelease).where(AgentRelease.id == win.id).values(withdrawn_at=utc_now()))
        audit.record(
            db,
            action="agent_release.prune",
            actor_type="system",
            actor_id="release-sync",
            tenant_id=None,
            target_type="agent_release",
            target_id=str(win.id),
            detail={"version": "4.2.0", "arch": WIN, "channel": win.channel, "keep": 5},
        )
    payload.unlink()
    assert msi_file is not None
    msi_file.unlink()
    out = sync(gh)
    assert out["outcome"] == "ok" and out["counts"].get("restored") == 1, out
    back = rows()[("4.2.0", WIN)]
    assert back.withdrawn_at is None and payload.exists() and msi_file.read_bytes() == msi
    with session_scope() as db:
        last = db.execute(
            select(AuditEvent).where(AuditEvent.target_id == str(win.id)).order_by(AuditEvent.id.desc()).limit(1)
        ).scalar_one()
        assert last.action == "agent_release.msi_import" and last.detail.get("restored") is True
        assert db.execute(
            select(AuditEvent).where(AuditEvent.target_id == str(win.id), AuditEvent.action == "agent_release.restore")
        ).scalar_one()
    # An operator withdraws it: even with its file gone, the importer leaves it withdrawn.
    with session_scope() as db:
        db.execute(update(AgentRelease).where(AgentRelease.id == win.id).values(withdrawn_at=utc_now()))
        audit.record(
            db,
            action="agent_release.withdraw",
            actor_type="user",
            actor_id="someone",
            tenant_id=None,
            target_type="agent_release",
            target_id=str(win.id),
            detail={"version": "4.2.0"},
        )
    payload.unlink()
    again = sync(gh)
    assert "restored" not in again["counts"] and rows()[("4.2.0", WIN)].withdrawn_at is not None
    assert not payload.exists()


def test_a_bad_windows_entry_never_stops_the_linux_payloads(gh, site):
    files = _with_windows(site, ci_release(site, "4.1.0"), "4.1.0", os_field="linux", msi=b"MZ not an msi" * 100)
    gh.add("v4.1.0", files)
    out = sync(gh)
    assert out["outcome"] == "partial"
    found = rows()
    assert ("4.1.0", "x86_64") in found and ("4.1.0", "aarch64") in found and ("4.1.0", WIN) not in found
    reasons = " ".join(r["reason"] for r in out["rejections"])
    assert "says os 'linux'" in reasons


def test_an_msi_that_is_not_an_msi_or_not_what_release_json_says_is_refused(gh, site):
    files = _with_windows(site, ci_release(site, "4.2.0", arches=("x86_64",)), "4.2.0", msi=b"MZ" + b"\0" * 4000)
    gh.add("v4.2.0", files)
    out = sync(gh)
    assert out["outcome"] == "partial" and rows()[("4.2.0", WIN)].msi_sha256 is None
    assert any("not an MSI" in r["reason"] for r in out["rejections"])


def test_linux_sus_catalogs_never_offer_a_windows_payload(gh, site, api, gw):
    from openedr import agent_updates

    _people(api)
    gh.add("v4.3.0", _with_windows(site, ci_release(site, "4.3.0"), "4.3.0", msi=make_msi()))
    assert sync(gh)["outcome"] == "ok"
    with session_scope() as db:
        db.execute(update(AgentRelease).values(promoted_at=utc_now()))
    with session_scope() as db:
        agent_updates.refresh_catalogs(db, actor_type="system", actor_id="test", reason="test")
    win = rows()[("4.3.0", WIN)]
    with session_scope() as db:
        for arch in ("x86_64", "aarch64"):
            body = json.loads(bytes(agent_updates.active_catalog(db, arch).body))
            assert win.sha256 not in json.dumps(body)
            assert {p["arch"] for p in body["packages"] if p["kind"] == "agent_payload"} == {arch}
        assert selections(db)[WIN].release.version == "4.3.0"
    assert gw.get(f"/sus/agent/{WIN}/catalog.json").status_code == 503
    assert gw.get(f"/pkg/{win.sha256}.tar.gz").status_code == 404


def test_windows_automatic_updates_require_vendor_proof_and_signed_catalog(gh, site, api, gw):
    from openedr import agent_updates
    from tests.test_updates_ed25519 import agent_accepts, sign_pending

    _people(api)
    msi = make_msi()
    files = _with_windows(site, ci_release(site, "4.3.1"), "4.3.1", msi=msi)
    gh.add("v4.3.1", files)
    assert sync(gh)["outcome"] == "ok"
    with session_scope() as db:
        db.execute(update(AgentRelease).values(promoted_at=utc_now()))
        agent_updates.refresh_catalogs(db, actor_type="system", actor_id="test", reason="test")
        release = db.execute(select(AgentRelease).where(AgentRelease.arch == WIN)).scalar_one()
        identity, sha = release.id, release.msi_sha256
        assert release.msi_release_document == files["release.json"]
        assert release.msi_release_signature == files["release.json.sig"]
    path = f"/pkg/{sha}.msi"
    assert gw.get(path).status_code == 404  # a pending catalog never authorizes package access
    catalog_key, catalog_public = new_key()
    sign_pending(catalog_key)
    response = gw.get(f"/sus/agent/{WIN}/catalog.json")
    assert response.status_code == 200
    body = agent_accepts(response, catalog_public, int(utc_now().timestamp()))
    assert body["scope"] == {"arch": WIN, "ring": "broad"}
    assert len(body["packages"]) == 1
    package = body["packages"][0]
    assert package["kind"] == "windows_msi" and package["arch"] == WIN
    assert package["path"] == f"{sha}.msi" and package["size"] == len(msi)
    proof = package["vendor_proof"]
    raw = base64.b64decode(proof["document"], validate=True)
    assert raw == files["release.json"]
    site["sk"].public_key().verify(bytes.fromhex(proof["signature"]), raw)
    assert gw.get(path).content == msi
    partial = gw.get(path, headers={"Range": "bytes=0-7"})
    assert partial.status_code == 206 and partial.content == msi[:8]
    assert gw.get(f"/pkg/{rows()[('4.3.1', WIN)].sha256}.tar.gz").status_code == 404

    # An old/manual upload without the vendor proof remains unavailable to automatic updates,
    # even while an earlier signed catalog still names its MSI. Re-import repairs only the proof.
    with session_scope() as db:
        release = db.get(AgentRelease, identity)
        release.msi_release_document = release.msi_release_signature = None
    assert gw.get(path).status_code == 404
    with session_scope() as db:
        agent_updates.refresh_catalogs(db, actor_type="system", actor_id="test", reason="legacy")
    sign_pending(catalog_key)
    assert gw.get(f"/sus/agent/{WIN}/catalog.json").json()["packages"] == []
    assert sync(gh)["outcome"] == "ok"
    with session_scope() as db:
        assert db.get(AgentRelease, identity).msi_release_document == raw
    assert gw.get(path).status_code == 404  # changed catalog needs its own fresh signature
    sign_pending(catalog_key)
    assert gw.get(path).content == msi
    with session_scope() as db:
        db.get(AgentRelease, identity).withdrawn_at = utc_now()
    assert gw.get(path).status_code == 404  # immediate kill switch, before catalog refresh


# ----------------------------------------------------------------------------- C4: devices and actions


def _status(gw, device, os_name: str, extra: str = "") -> int:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        '<meta timestamp="2026-10-25T10:00:00Z" softwareVersion="1.0.0"/>'
        f"<computerName>WIN-01</computerName><operatingSystem>{os_name}</operatingSystem>{extra}"
        f"<processorArchitecture>x86_64</processorArchitecture><deviceId>{device['device_id']}</deviceId>"
        f"<tenantId>{device['tenant_id']}</tenantId>"
        "</cs:computerStatus>"
    )
    return gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    ).status_code


def _device(device_id: str) -> Device:
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device_id))
        db.expunge_all()
    return d


def test_enroll_and_status_carry_the_platform(api, gw):
    tenant = make_tenant()
    linux = enroll(gw, make_enrollment_token(tenant))
    assert _device(linux["device_id"]).os == "linux"  # an agent that sends no os is a Linux sensor
    assert (
        gw.post(
            "/enroll", json={"registration_token": make_enrollment_token(tenant), "hostname": "x", "os": "macos"}
        ).status_code
        == 400
    )
    win = enroll(
        gw, make_enrollment_token(tenant), hostname="WIN-01", os="windows", os_version="10.0.20348", is_server=True
    )
    d = _device(win["device_id"])
    assert (d.os, d.os_version, d.is_server) == ("windows", "10.0.20348", True)
    extra = "<isServer>false</isServer><osVersion>10.0.26100</osVersion><osProductType>workstation</osProductType>"
    assert _status(gw, win, "Windows 11 IoT Enterprise LTSC 2024", extra) == 200
    d = _device(win["device_id"])
    assert (d.os, d.os_version, d.is_server) == ("windows", "10.0.26100", False)
    assert d.status_snapshot["osProductType"] == "workstation"
    assert _status(gw, win, "Windows Server 2022") == 200  # no isServer/osVersion: kept as they were
    assert (_device(win["device_id"]).is_server, _device(win["device_id"]).os_version) == (False, "10.0.26100")
    _, name = make_user(tenant, "analyst")
    token = login(api, name)
    view = api.get(f"/api/devices/{win['device_id']}", headers=auth(token)).json()
    assert (view["os"], view["os_version"], view["is_server"]) == ("windows", "10.0.26100", False)
    listed = api.get("/api/devices?platform=windows", headers=auth(token)).json()["items"]
    assert [x["id"] for x in listed] == [win["device_id"]]
    facets = api.get("/api/devices/facets", headers=auth(token)).json()["facets"]["platform"]
    assert facets == [{"value": "linux", "count": 1}, {"value": "windows", "count": 1}]
    assert api.get("/api/devices?platform=beos", headers=auth(token)).status_code == 400


def test_a_windows_device_posts_the_linux_feeds(gw):
    win = enroll(gw, make_enrollment_token(make_tenant()), os="windows")
    item = {
        "query": "process_events",
        "timestamp": 1792384592,
        "columns": {"pid": "4", "path": "C:\\\\Windows\\\\x.exe"},
    }
    body, headers = feed_request(win, [item], batch_id=3)
    r = gw.post(f"/devices/{win['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code in (200, 202, 204), r.text


def test_the_action_catalog_and_queueing_follow_the_platform(api, gw):
    tenant = make_tenant()
    _, name = make_user(tenant, "responder")
    token = login(api, name)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    linux = enroll(gw, make_enrollment_token(tenant))
    full = api.get("/api/response-actions", headers=auth(token)).json()["items"]
    windows = api.get("/api/response-actions?os=windows", headers=auth(token)).json()["items"]
    assert {(i["app_id"], i["kind"]) for i in windows} == {
        ("ISOLATION", "Isolation"),
        # bloqueio de IP pela console: Windows e Linux, para quem anuncia consoleActions (tests/test_network_block.py)
        ("ISOLATION", "NetworkBlock"),
        ("CORE", "RunCommands"),
        ("CORE", "Cancel"),
        ("LiveQuery", "LiveQuery"),
        ("AV", "QuarantineRestore"),
        ("AV", "QuarantineDelete"),
        ("AV", "ScanNow"),
        ("CORE", "KillProcess"),
        ("CORE", "DeleteFile"),
        ("CORE", "UploadFile"),
        ("CORE", "DownloadFile"),
        ("LiveTerminal", "LiveTerminal"),
        # BitLocker (docs/features/politicas-de-controle.md §5): só Windows
        ("CORE", "RotateRecoveryKey"),
        ("CORE", "ResumeProtection"),
        ("CORE", "ResetStartupPin"),
    }
    linux_items = api.get("/api/response-actions?os=linux", headers=auth(token)).json()["items"]
    assert len(linux_items) == len(full) - 3
    assert not {i["kind"] for i in linux_items} & {"RotateRecoveryKey", "ResumeProtection", "ResetStartupPin"}
    # Offered on Windows, but queued only for an agent that reports the scan capability (below).
    assert next(i for i in full if i["kind"] == "ScanNow")["platforms"] == ["linux", "windows"]
    assert next(i for i in full if i["kind"] == "Isolation")["platforms"] == ["linux", "windows"]
    r = api.post(
        f"/api/devices/{win['device_id']}/actions",
        headers=auth(token),
        json={"app_id": "AV", "kind": "ScanNow", "payload": {}, "reason": "scan"},
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_on_windows", r.text
    r = api.post(
        f"/api/devices/{win['device_id']}/actions",
        headers=auth(token),
        json={"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "contain"},
    )
    assert r.status_code == 201, r.text
    bulk = api.post(
        "/api/devices/bulk-actions",
        headers=auth(token),
        json={
            "app_id": "CORE",
            "kind": "UpdateNow",
            "payload": {},
            "reason": "update",
            "device_ids": [win["device_id"], linux["device_id"]],
        },
    )
    assert bulk.status_code == 201, bulk.text
    assert bulk.json()["skipped"] == [{"device_id": win["device_id"], "reason": "unsupported_on_windows"}]
    assert api.get("/api/response-actions?os=solaris", headers=auth(token)).status_code == 400


def test_windows_live_query_requires_a_current_reported_capability(api, gw):
    tenant = make_tenant()
    _, name = make_user(tenant, "responder")
    token = login(api, name)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    url = f"/api/devices/{win['device_id']}/actions"
    body = {
        "app_id": "LiveQuery",
        "kind": "LiveQuery",
        "payload": {"sql": "SELECT pid FROM processes"},
        "reason": "IR Windows query",
    }
    assert api.post(url, headers=auth(token), json=body).status_code == 400
    preview_body = {"target": {"device_ids": [win["device_id"]]}, "online_only": False}

    def preview():
        return api.post("/api/live-discover/targets/preview", headers=auth(token), json=preview_body).json()

    assert preview()["unsupported"] == 1
    assert _status(gw, win, "Windows 11", '<capabilities schema="2" liveQuery="true"/>') == 200
    assert api.post(url, headers=auth(token), json=body).status_code == 400
    assert _status(gw, win, "Windows 11", '<capabilities schema="1" liveQuery="true"/>') == 200
    assert api.post(url, headers=auth(token), json=body).status_code == 201
    assert preview()["eligible"] == 1
    assert preview()["unsupported"] == 0
    from openedr.policy import pack

    schema = api.get("/api/live-discover/schema?os=windows", headers=auth(token)).json()
    assert {t["name"] for t in schema["tables"]} == pack.WINDOWS_TABLES  # the 17 tables of crates/windows/22
    assert schema["groups"] and schema["limits"]["max_rows"] == 2000
    library = api.get("/api/live-discover/library?os=windows", headers=auth(token)).json()
    ids = {q["id"] for q in library["queries"]}
    assert {"windows:processes", "windows:services", "windows:run_keys", "windows:journal_process_recent"} <= ids
    assert all(i.startswith("windows:") for i in ids)
    run_body = {
        "query_ref": "windows:services",
        "sql": "SELECT name,pid,state FROM services",
        "target": preview_body["target"],
        "online_only": False,
        "reason": "Inspect Windows SCM",
    }
    created = api.post("/api/live-discover/runs", headers=auth(token), json=run_body)
    assert created.status_code == 201, created.text
    run_body["sql"] = "SELECT uid FROM processes"
    refused = api.post("/api/live-discover/runs", headers=auth(token), json=run_body)
    assert refused.status_code == 400 and refused.json()["error"]["code"] == "invalid_sql"
    # An older agent reporting after a rollback removes the capability; it cannot remain sticky.
    assert _status(gw, win, "Windows 11") == 200
    assert api.post(url, headers=auth(token), json=body).status_code == 400
    assert preview()["unsupported"] == 1


def test_a_windows_cancel_closes_the_target_as_cancelled(api, gw):
    """The Windows cloud agent (13_cloud_agent/command_router.rs) cancels like agentd: the target is acked
    ``skipped``/125 (CANCELLED, not REJECTED) and the signed Cancel itself ``succeeded``."""
    from openedr.models import Action

    tenant = make_tenant()
    _, name = make_user(tenant, "responder")
    token = login(api, name)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    url = f"/api/devices/{win['device_id']}/actions"
    target = api.post(
        url,
        headers=auth(token),
        json={"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "contain"},
    ).json()["id"]
    bearer = {"Authorization": f"Bearer {win['session_bearer']}"}

    def deliver(action_id: str) -> None:
        with session_scope() as db:
            db.execute(update(Action).where(Action.id == uuid.UUID(action_id)).values(envelope={"version": 1}))
        r = gw.get(f"/devices/{win['device_id']}/commands/applications/CORE;ISOLATION", headers=bearer)
        assert action_id in [c["id"] for c in r.json()["commands"]]

    def ack(action_id: str, body: dict[str, Any]) -> int:
        return gw.post(f"/devices/{win['device_id']}/commands/{action_id}/ack", json=body, headers=bearer).status_code

    deliver(target)
    assert ack(target, {}) == 200
    cancel = api.post(
        url,
        headers=auth(token),
        json={"app_id": "CORE", "kind": "Cancel", "payload": {"actionId": target}, "reason": "wrong host"},
    )
    assert cancel.status_code == 201, cancel.text
    deliver(cancel.json()["id"])
    assert ack(target, {"status": "skipped", "code": 125, "summary": "cancelled (signed Cancel)"}) == 200
    assert ack(cancel.json()["id"], {"status": "succeeded", "code": 0, "summary": "cancelled 1"}) == 200
    view = api.get(f"/api/actions/{target}", headers=auth(token)).json()
    assert view["state"] == "cancelled" and view["result"]["code"] == 125
    assert api.get(f"/api/actions/{cancel.json()['id']}", headers=auth(token)).json()["state"] == "succeeded"
    assert api.get(f"/api/devices/{win['device_id']}", headers=auth(token)).json()["isolation_state"] == "not_isolated"
    # An unsupported kind on Windows stays a rejection (`unsupported_on_windows`, code 126).
    other = api.post(
        url,
        headers=auth(token),
        json={"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": False}, "reason": "release"},
    ).json()["id"]
    deliver(other)
    assert ack(other, {"status": "rejected", "code": 126, "summary": "rejected (unsupported_on_windows)"}) == 200
    assert api.get(f"/api/actions/{other}", headers=auth(token)).json()["state"] == "rejected"


@pytest.mark.usefixtures("no_packs")
def test_windows_content_catalog_filters_engine_formats_and_requires_signature(gh, site, api, gw):
    from openedr import agent_updates, av_content
    from openedr.models import AvContentPack
    from tests.release_helpers import make_savc
    from tests.test_updates_ed25519 import agent_accepts, sign_pending

    _people(api)
    files = _with_windows(site, ci_release(site, "4.4.0"), "4.4.0", msi=make_msi())
    doc = json.loads(files["release.json"])
    packs = [
        ("signatures", 7101, 1, {"rules.yar": b"rule a { condition: false }"}),
        ("signatures", 7102, 1, {"catalog.ide": b"native-catalog-shape"}),
        ("hashes", 7103, 1, {"hashes.tsv": b"a" * 64 + b"\ttest\tTest/Fixture\n"}),
        ("hashes", 7104, 2, {"future.tsv": b"future-abi"}),
        ("model", 7105, 1, {"model.dat": b"model-shape"}),
        ("reputation", 7106, 1, {"filerep.dat": b"HASHDB10"}),
    ]
    by_seq = {}
    for channel, seq, abi, payload in packs:
        blob = make_savc(channel=channel, sequence=seq, min_engine=abi, content_files=payload)
        name = f"av-content-{channel}-{seq}.savc"
        files[name] = blob
        by_seq[seq] = (sha256_hex(blob), blob)
        doc["assets"].append(
            {
                "name": name,
                "arch": "any",
                "kind": "av_content",
                "sha256": sha256_hex(blob),
                "size": len(blob),
                "sequence": seq,
                "channel": channel,
                "min_engine": abi,
            }
        )
    files["release.json"] = json.dumps(doc).encode()
    files["release.json.sig"] = site["sk"].sign(files["release.json"])
    gh.add("v4.4.0", files)
    out = sync(gh)
    assert out["outcome"] == "ok" and out["counts"]["content_imported"] == len(packs), out
    with session_scope() as db:
        db.execute(update(AgentRelease).values(promoted_at=utc_now()))
        agent_updates.refresh_catalogs(db, actor_type="system", actor_id="test", reason="content")
    sha, blob = by_seq[7103]
    # Content blobs remain public, as on Linux; automatic discovery requires a signed catalog.
    assert gw.get(f"/sus/agent/{WIN}/catalog.json").status_code == 503
    key, public = new_key()
    sign_pending(key)
    response = gw.get(f"/sus/agent/{WIN}/catalog.json")
    body = agent_accepts(response, public, int(utc_now().timestamp()))
    offered = {p["name"]: p for p in body["packages"] if p["kind"] == "av_content"}
    assert {n: p["sequence"] for n, p in offered.items()} == {
        "av-content-signatures": 7102,
        "av-content-hashes": 7103,
        "av-content-model": 7105,
        "av-content-reputation": 7106,
    }
    assert offered["av-content-hashes"]["path"] == f"{sha}.savc"
    assert gw.get(f"/pkg/{sha}.savc").content == blob
    linux = agent_accepts(gw.get("/sus/agent/x86_64/catalog.json"), public, int(utc_now().timestamp()))
    assert next(p for p in linux["packages"] if p["name"] == "av-content-signatures")["sequence"] == 7101
    with session_scope() as db:
        row = db.execute(select(AvContentPack).where(AvContentPack.sha256 == sha)).scalar_one()
        row.withdrawn_at = utc_now()
    assert gw.get(f"/pkg/{sha}.savc").status_code == 404
    # A missing or unsupported CAS header cannot be offered to a Windows host.
    with session_scope() as db:
        native = db.execute(select(AvContentPack).where(AvContentPack.sequence == 7102)).scalar_one()
        assert av_content.compatible(native, WIN)  # warm the immutable header cache
        av_content.content_file(native.sha256).unlink()
        assert not av_content.compatible(native, WIN)


@pytest.mark.parametrize(
    ("channel", "names", "abi", "allowed"),
    [
        # ABI 3 (agent WINDOWS_ENGINE_ABI): the authored release pack with the Linux compiled rules
        ("signatures", ("hacktools/hacktools.yar", "compiled/1-x86_64.yxc"), 3, True),
        ("signatures", ("hacktools/hacktools.yar", "compiled/1-x86_64.yxc"), 2, False),
        ("signatures", ("hacktools/hacktools.yar", "compiled/../x.yxc"), 3, False),
        ("signatures", ("hacktools/hacktools.yar", "compiled/sub/x.yxc"), 3, False),
        # the K3 origin channels: ABI 3 and up only; model-elf never
        ("signatures-feeds", ("feeds/NOTICE-feeds.txt", "feeds/yaraforge_x.yar"), 3, True),
        ("signatures-feeds", ("feeds/NOTICE-feeds.txt", "feeds/yaraforge_x.yar"), 2, False),
        ("signatures-authored", ("test/eicar.yar",), 3, True),
        ("hashes-feeds", ("feeds/malwarebazaar.tsv",), 3, True),
        ("hashes-feeds", ("feeds/malwarebazaar.tsv",), 2, False),
        ("hashes-authored", ("hashes.tsv",), 3, True),
        ("hashes-feeds", ("feeds/x.yar",), 3, False),
        ("model-elf", ("model.mlelf",), 3, False),
    ],
)
def test_windows_k3_content_is_gated_by_the_engine_abi(channel, names, abi, allowed, monkeypatch):
    from types import SimpleNamespace

    from openedr import av_content

    monkeypatch.setattr(av_content, "content_file", lambda _: SimpleNamespace(is_file=lambda: True))
    monkeypatch.setattr(av_content, "_content_names", lambda _: names)
    pack = SimpleNamespace(channel=channel, sha256="a" * 64, size=1024)
    assert av_content.compatible(pack, WIN, abi) is allowed
    # with the ABI unknown the old (ABI 1) behavior: no K3 channel, no compiled member, no YARA
    assert not av_content.compatible(pack, WIN)


@pytest.mark.parametrize(
    ("channel", "names", "allowed"),
    [
        ("signatures", ("catalog.ide",), True),
        ("signatures", ("rules.yar",), False),
        # the Linux open-feeds pack (YARA rules in subdirectories plus their NOTICE) never goes to Windows
        ("signatures", ("feeds/NOTICE-feeds.txt", "feeds/yaraforge_x.yar", "test/eicar.yar"), False),
        # its hashes pack (sha256<TAB>type<TAB>name, the same format) does
        ("hashes", ("feeds/malwarebazaar.tsv", "test/eicar.tsv"), True),
        ("signatures", ("dir/catalog.ide",), False),
        ("signatures", ("../catalog.ide",), False),
        ("hashes", ("hashes.tsv",), True),
        ("hashes", ("../hashes.tsv",), False),
        ("hashes", ("hashes.tsv", "hashes.tsv"), False),
        ("hashes", ("", "hashes.tsv"), False),
        ("reputation", ("filerep.dat", "signerrep.json"), True),
        ("model", ("model.dat",), True),
        ("model", ("unknown.dat",), False),
        ("hashes", tuple(f"{i}.tsv" for i in range(33)), False),
    ],
)
def test_windows_content_compatibility_bounds(channel, names, allowed, monkeypatch):
    from types import SimpleNamespace

    from openedr import av_content

    monkeypatch.setattr(av_content, "content_file", lambda _: SimpleNamespace(is_file=lambda: True))
    monkeypatch.setattr(av_content, "_content_names", lambda _: names)
    pack = SimpleNamespace(channel=channel, sha256="a" * 64, size=1024)
    assert av_content.compatible(pack, WIN) is allowed
    pack.size = 64 * 1024 * 1024 + 1
    assert not av_content.compatible(pack, WIN)
    # and Linux takes everything but Windows-only signatures (.ide/.vdb)
    pack.size = 1024
    linux_ok = not (channel == "signatures" and any(n.endswith((".ide", ".vdb")) for n in names))
    assert av_content.compatible(pack, "x86_64") is linux_ok


def test_windows_scan_now_is_capability_gated_and_refuses_posix_paths(api, gw):
    tenant, tokens = _people(api)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    url = f"/api/devices/{win['device_id']}/actions"
    body = {"app_id": "AV", "kind": "ScanNow", "payload": {}, "reason": "on-demand scan"}
    for cap in ("", '<capabilities schema="1" quarantine="true"/>', '<capabilities schema="1" scan="false"/>'):
        assert _status(gw, win, "Windows 11", cap) == 200
        r = api.post(url, headers=auth(tokens["admin"]), json=body)
        assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_on_windows", r.text
    assert _status(gw, win, "Windows 11", '<capabilities schema="1" quarantine="false" scan="true"/>') == 200
    r = api.post(url, headers=auth(tokens["admin"]), json={**body, "payload": {"paths": ["/srv"]}})
    assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_on_windows", r.text
    assert "paths" in r.text
    r = api.post(url, headers=auth(tokens["admin"]), json={**body, "payload": {"name": "quick_scan"}})
    assert r.status_code == 201, r.text
    r = api.post(url, headers=auth(tokens["admin"]), json=body)
    assert r.status_code == 201, r.text


def test_windows_scan_now_is_offered_and_bulk_queued_only_where_the_agent_announces_it(api, gw):
    """The console's catalog for one device follows its announced capabilities (the API would refuse
    otherwise), and the bulk path applies the same gate and the same refusal of POSIX paths."""
    tenant, tokens = _people(api)
    able = enroll(gw, make_enrollment_token(tenant), os="windows")
    old = enroll(gw, make_enrollment_token(tenant), os="windows")
    assert _status(gw, able, "Windows 11", '<capabilities schema="1" scan="true"/>') == 200
    assert _status(gw, old, "Windows 11", "") == 200

    def offered(device: dict, headers: dict) -> set[tuple[str, str]]:
        r = api.get("/api/response-actions", params={"device_id": device["device_id"]}, headers=headers)
        assert r.status_code == 200, r.text
        return {(i["app_id"], i["kind"]) for i in r.json()["items"]}

    assert ("AV", "ScanNow") in offered(able, auth(tokens["analyst"]))
    assert ("AV", "ScanNow") not in offered(old, auth(tokens["analyst"]))
    _, other = _people(api)
    r = api.get("/api/response-actions", params={"device_id": able["device_id"]}, headers=auth(other["analyst"]))
    assert r.status_code == 404, "another tenant's device is not found"

    bulk = {
        "app_id": "AV",
        "kind": "ScanNow",
        "reason": "fleet scan",
        "device_ids": [able["device_id"], old["device_id"]],
    }
    r = api.post(
        "/api/devices/bulk-actions", headers=auth(tokens["admin"]), json={**bulk, "payload": {"paths": ["/srv"]}}
    )
    assert r.status_code == 201, r.text
    assert r.json()["created"] == []
    assert sorted(s["reason"] for s in r.json()["skipped"]) == ["unsupported_on_windows"] * 2
    r = api.post("/api/devices/bulk-actions", headers=auth(tokens["admin"]), json={**bulk, "payload": {}})
    assert r.status_code == 201, r.text
    assert [a["device_id"] for a in r.json()["created"]] == [able["device_id"]]
    assert r.json()["skipped"] == [{"device_id": old["device_id"], "reason": "unsupported_on_windows"}]


@pytest.mark.usefixtures("second_approval_on")
def test_windows_quarantine_is_capability_gated_and_requires_a_second_operator(api, gw):
    tenant, tokens = _people(api)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    body = {
        "app_id": "AV",
        "kind": "QuarantineRestore",
        "payload": {"quarantineId": "a" * 32},
        "reason": "restore verified fixture",
    }
    url = f"/api/devices/{win['device_id']}/actions"
    for cap in ("", '<capabilities schema="2" quarantine="true"/>', '<capabilities schema="1" quarantine="false"/>'):
        assert _status(gw, win, "Windows 11", cap) == 200
        r = api.post(url, headers=auth(tokens["admin"]), json=body)
        assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_on_windows", r.text
    assert _status(gw, win, "Windows 11", '<capabilities schema="1" quarantine="true"/>') == 200
    r = api.post(url, headers=auth(tokens["analyst"]), json=body)
    assert r.status_code == 403
    r = api.post(url, headers=auth(tokens["admin"]), json=body)
    assert r.status_code == 201 and r.json()["state"] == "requested", r.text
    action_id = r.json()["id"]
    assert api.post(f"/api/actions/{action_id}/approve", headers=auth(tokens["admin"])).status_code == 403
    r = api.post(f"/api/actions/{action_id}/approve", headers=auth(tokens["platform"]))
    assert r.status_code == 200 and r.json()["state"] == "queued", r.text


def test_scheduled_queries_reach_each_platform_as_its_own_pack(gw):
    """A Windows agent that announces telemetry_pack gets the pack built from the Windows default pack and the
    Windows custom queries; a Linux agent the Linux one. Neither ever carries an entry of the other OS (each
    agent would schedule it, fail to compile it and refuse the whole policy)."""
    from openedr.models import DevicePolicy, PolicyChunk
    from openedr.policy import compiler, pack
    from openedr.policy import types as policy_types

    tenant = make_tenant()
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    linux = enroll(gw, make_enrollment_token(tenant))
    policy = (
        '<policy revApplied="" revAvailable="" lastCheck="0" hasError="false" chunksDownloaded="0" bytesSaved="0" '
        'rollbacks="0" chunkKinds="feature_flags,data_collection,telemetry_pack"/>'
    )
    assert _status(gw, win, "Windows 11 IoT Enterprise LTSC 2024", policy) == 200
    assert _status(gw, linux, "Ubuntu 24.04", policy) == 200
    registry = "SELECT name, data FROM registry WHERE key = 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\x'"
    common = {"interval": 600, "snapshot": True, "description": "", "category": "persistence"}
    content = policy_types.normalise_content(
        "data_collection",
        {
            "scheduled_queries": {
                "mode": "custom",
                "overrides": {"windows_installed_programs": {"enabled": False}},
                "custom": [
                    {"name": "linux_hosts", "sql": "SELECT * FROM etc_hosts", **common},
                    {"name": "win_classes", "sql": registry, "platform": "windows", **common},
                ],
            }
        },
    )

    def loaded(body: dict) -> dict:
        # a base policy per device type (servers, workstations: migration 0042), both with this content
        return {
            "data_collection": [
                compiler.LoadedPolicy(uuid.uuid4(), "dc", "data_collection", True, 1, True, 1, body),
                compiler.LoadedPolicy(
                    uuid.uuid4(), "dc-ws", "data_collection", True, 1, True, 1, body, device_type="workstation"
                ),
            ]
        }

    def telemetry_pack(device: dict, policies: dict) -> dict | None:
        with session_scope() as db:
            row = compiler.compile_device(db, db.get(Device, uuid.UUID(device["device_id"])), policies)
            ref = next((c for c in (row.chunks if row else []) if c["kind"] == "telemetry_pack"), None)
            return None if ref is None else json.loads(db.get(PolicyChunk, ref["sha256"]).content)

    policies = loaded(content)
    win_pack = telemetry_pack(win, policies)
    assert {q["name"] for q in win_pack["queries"]} == set(pack.pack_queries("windows")) | {"win_classes"}
    assert {q["platform"] for q in win_pack["queries"]} == {"windows"}
    assert next(q for q in win_pack["queries"] if q["name"] == "windows_installed_programs")["enabled"] is False
    linux_pack = telemetry_pack(linux, policies)
    # this agent announces neither aiInstanceContainment nor aiGovernance: the queries on the AI tables stay out
    gated = {n for n, q in pack.pack_queries().items() if pack.query_gates(q)}
    assert {q["name"] for q in linux_pack["queries"]} == (set(pack.pack_queries()) - gated) | {"linux_hosts"}
    assert {q["platform"] for q in linux_pack["queries"]} <= {"linux", "all"}
    with session_scope() as db:
        manifests = [db.get(DevicePolicy, uuid.UUID(d["device_id"])) for d in (win, linux)]
        assert manifests[0].desired_hash != manifests[1].desired_hash
    # agent_default: each agent runs its embedded pack, nothing is sent to either.
    default = {**content, "scheduled_queries": {**content["scheduled_queries"], "mode": "agent_default"}}
    assert telemetry_pack(win, loaded(default)) is None
    assert telemetry_pack(linux, loaded(default)) is None
