"""Thin installer (docs/features/installer.md): agent releases, install links, the gateway script,
single-use install grants, and the generated script itself, run with fake curl/uname/installer."""

import copy
import json
import os
import re
import shutil
import stat
import subprocess
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select, update

from openedr import agent_release, install_script
from openedr.credentials import hash_credential
from openedr.db import session_scope
from openedr.models import AgentRelease, AuditEvent, Device, EnrollmentToken, InstallGrant, InstallLink
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.release_helpers import CA, FAKE_INSTALLER, GATEWAY, PINS, RING, av_files, make_payload, new_key, sha256_hex

FIXTURES = Path(__file__).parent / "fixtures" / "agent"
GRANT_RE = re.compile(r"printf '%s' '(oeg_[A-Za-z0-9_-]+)'")
_sha = sha256_hex


def _people(api, tenant=None):
    tenant = tenant or make_tenant()
    tokens = {}
    for role in ("viewer", "analyst", "responder", "admin"):
        _, name = make_user(tenant, role)
        tokens[role] = login(api, name)
    _, root = make_user(tenant, "admin", platform_admin=True)
    tokens["platform"] = login(api, root)
    return tenant, tokens


def _upload(api, token, payload: Path):
    return api.post(
        "/api/agent-releases", headers=auth(token), files={"file": ("payload.tar.gz", payload.read_bytes())}
    )


def _release(api, site, platform_token, **kw):
    path = make_payload(site["tmp"] / f"p-{uuid.uuid4().hex}.tar.gz", site["sk"], **kw)
    r = _upload(api, platform_token, path)
    assert r.status_code == 201, r.text
    return r.json(), path


def _token_id(secret: str) -> str:
    with session_scope() as db:
        return str(
            db.execute(
                select(EnrollmentToken.id).where(EnrollmentToken.token_hash == hash_credential(secret))
            ).scalar_one()
        )


def _link(api, admin, token_secret, **body):
    r = api.post(
        "/api/install-links",
        headers=auth(admin),
        json={"enrollment_token_id": _token_id(token_secret), "name": "web servers", "max_uses": None, **body},
    )
    assert r.status_code == 201, r.text
    return r.json()


def _secret(link: dict[str, Any]) -> str:
    return link["url"].rsplit("/", 1)[1][: -len(".sh")]


def _audit(action: str, target_id: str | None = None) -> list[AuditEvent]:
    with session_scope() as db:
        q = select(AuditEvent).where(AuditEvent.action == action)
        if target_id:
            q = q.where(AuditEvent.target_id == target_id)
        rows = db.execute(q.order_by(AuditEvent.id)).scalars().all()
        db.expunge_all()
        return list(rows)


# ----------------------------------------------------------------------------- payload verification


def test_a_payload_signed_like_sign_sh_is_accepted(site):
    path = make_payload(
        site["tmp"] / "ok.tar.gz", site["sk"], version="3.1.0", extra={"etc/rules.yaml": (b"r: 1\n", 0o644)}
    )
    v = agent_release.verify_payload(path, [site["pub"]])
    assert (v.version, v.arch, v.release_key, v.mode) == ("3.1.0", "aarch64", site["pub"], "systemd")
    assert v.installer_sha256 == _sha(FAKE_INSTALLER)
    assert v.contents["etc"] == ["rules.yaml"] and "sensor-installer" in v.contents["bin"]
    hexsig = make_payload(site["tmp"] / "hex.tar.gz", site["sk"], sig_hex=True)
    assert agent_release.verify_payload(hexsig, ["0" * 64, site["pub"]]).release_key == site["pub"]


def test_a_payload_that_ships_antimalware_is_read_from_its_verified_file_list(site):
    path = make_payload(site["tmp"] / "av.tar.gz", site["sk"], extra=av_files(7000))
    v = agent_release.verify_payload(path, [site["pub"]])
    assert v.contents["etc-av"] == ["av-content-keys.json", "av-engine.json"]
    assert {"av-content/hashes-7000.savc", "av-content/signatures-7000.savc"} <= set(v.contents["share"])
    av = agent_release.antimalware(v.contents)
    assert av.enabled and av.content == {"signatures": 7000, "hashes": 7000} and av.label() == "7000"
    both = list(agent_release.AV_FILES)
    assert not agent_release.antimalware({"etc-av": ["av-engine.json"]}).enabled  # one file is not enough
    assert not agent_release.antimalware({"etc": both}).enabled  # /etc/sensor-spl is not /etc/sensor-spl-av
    assert agent_release.antimalware({"etc-av": both}).label() == ""  # enabled, no initial content
    split = {"etc-av": both, "share": ["av-content/signatures-7000.savc", "av-content/hashes-7001.savc"]}
    assert agent_release.antimalware(split).label() == "signatures 7000, hashes 7001"
    odd = {
        "etc-av": both,
        "share": ["av-content/x.savc", "av-content/signatures-0.savc", "av-content/sub/hashes-1.savc"],
    }
    assert agent_release.antimalware(odd).content == {}  # only the agent's <channel>-<sequence>.savc names
    # a row stored by a platform that did not classify etc-av/ yet (the names landed in "other")
    assert agent_release.antimalware({"other": both}).enabled
    assert not agent_release.antimalware({}).enabled and not agent_release.antimalware(None).enabled
    bare = make_payload(
        site["tmp"] / "bare.tar.gz",
        site["sk"],
        manifest_patch=lambda d: d["files"].append({**d["files"][0], "path": "etc-av"}),
    )
    with pytest.raises(agent_release.ReleaseError, match="invalid antimalware config"):
        agent_release.verify_payload(bare, [site["pub"]])


@pytest.mark.parametrize(
    ("kw", "message"),
    [
        ({"tamper": "bin/sensor-agentd"}, "sha256 mismatch"),
        ({"drop": ("share/flags-default.json",)}, "missing"),
        ({"unlisted": {"bin/backdoor": b"x"}}, "outside the manifest"),
        ({"symlink": "bin/sensor-agentd-link"}, "not allowed"),
        ({"first": "manifest.sig"}, "first entry"),
        ({"manifest_patch": lambda d: d["files"].append({**d["files"][0], "path": "../../etc/x"})}, "unsafe path"),
        ({"manifest_patch": lambda d: d["files"][0].update(mode=0o4755)}, "forbidden mode"),
        ({"manifest_patch": lambda d: d.update(extra=1)}, "exactly version and files"),
        ({"manifest_patch": lambda d: d["files"][1].update(arch="x86_64")}, "exactly one architecture"),
        ({"drop": ("bin/sensor-installer",), "manifest_patch": lambda d: d["files"].pop(1)}, "no bin/sensor-installer"),
    ],
)
def test_bad_payloads_are_refused(site, kw, message):
    path = make_payload(site["tmp"] / "bad.tar.gz", site["sk"], **kw)
    with pytest.raises(agent_release.ReleaseError, match=message):
        agent_release.verify_payload(path, [site["pub"]])


def test_a_payload_signed_by_another_key_or_not_a_tarball_is_refused(site):
    other, _ = new_key()
    path = make_payload(site["tmp"] / "other.tar.gz", other)
    with pytest.raises(agent_release.ReleaseError, match="does not verify"):
        agent_release.verify_payload(path, [site["pub"]])
    junk = site["tmp"] / "junk.tar.gz"
    junk.write_bytes(b"not gzip at all")
    with pytest.raises(agent_release.ReleaseError, match=r"tar\.gz"):
        agent_release.verify_payload(junk, [site["pub"]])
    with pytest.raises(agent_release.ReleaseError, match="no release public key"):
        agent_release.verify_payload(path, [])


# ----------------------------------------------------------------------------- releases API


def test_release_upload_is_platform_admin_only_verified_and_audited(api, site):
    _, t = _people(api)
    path = make_payload(site["tmp"] / "r.tar.gz", site["sk"])
    for role in ("viewer", "analyst", "responder", "admin"):
        assert _upload(api, t[role], path).status_code == 403, role
    r = _upload(api, t["platform"], path)
    assert r.status_code == 201, r.text
    rel = r.json()
    assert rel["sha256"] == _sha(path.read_bytes()) and rel["size"] == path.stat().st_size
    assert rel["arch"] == "aarch64" and rel["release_key"] == site["pub"] and rel["active"] is True
    stored = agent_release.release_dir(Path(get_settings().package_dir)) / f"{rel['sha256']}.tar.gz"
    assert stored.read_bytes() == path.read_bytes()
    assert _upload(api, t["platform"], path).status_code == 409  # same bytes again
    assert _audit("agent_release.upload", rel["id"])[0].detail["sha256"] == rel["sha256"]
    # Tenant admins see the registry (to generate commands); lower roles do not.
    assert api.get("/api/agent-releases", headers=auth(t["admin"])).status_code == 200
    assert api.get("/api/agent-releases", headers=auth(t["responder"])).status_code == 403


def test_release_upload_refuses_bad_signatures_and_needs_a_key(api, site, monkeypatch):
    _, t = _people(api)
    other, _ = new_key()
    bad = _upload(api, t["platform"], make_payload(site["tmp"] / "o.tar.gz", other))
    assert bad.status_code == 400 and bad.json()["error"]["code"] == "invalid_release"
    denied = [e for e in _audit("agent_release.upload") if e.outcome == "denied"]
    assert denied and "does not verify" in denied[-1].detail["reason"]
    leftovers = list(agent_release.release_dir(Path(get_settings().package_dir)).glob(".upload-*"))
    assert leftovers == []
    monkeypatch.setattr(get_settings(), "agent_release_public_keys", [])
    assert _upload(api, t["platform"], make_payload(site["tmp"] / "k.tar.gz", site["sk"])).status_code == 503


def test_withdrawing_a_release_falls_back_to_the_previous_one(api, site):
    _, t = _people(api)
    first, _ = _release(api, site, t["platform"], arch="x86_64")
    second, _ = _release(api, site, t["platform"], arch="x86_64")
    for role in ("viewer", "analyst", "responder", "admin"):
        assert api.post(f"/api/agent-releases/{second['id']}/withdraw", headers=auth(t[role])).status_code == 403
    w = api.post(f"/api/agent-releases/{second['id']}/withdraw", headers=auth(t["platform"]))
    assert w.status_code == 200 and w.json()["withdrawn_at"] and w.json()["active"] is False
    items = {r["id"]: r for r in api.get("/api/agent-releases", headers=auth(t["admin"])).json()["items"]}
    assert items[first["id"]]["active"] is True
    assert _audit("agent_release.withdraw", second["id"])


# ----------------------------------------------------------------------------- install links API


def test_install_links_are_tenant_admin_only_and_shown_once(api, site):
    tenant, t = _people(api)
    _release(api, site, t["platform"])
    secret = make_enrollment_token(tenant, group_name="web", tags={"env": "prod"})
    body = {"enrollment_token_id": _token_id(secret), "name": "web"}
    for role in ("viewer", "analyst", "responder"):
        assert api.post("/api/install-links", headers=auth(t[role]), json=body).status_code == 403
        assert api.get("/api/install-links", headers=auth(t[role])).status_code == 403
    link = _link(api, t["admin"], secret, expires_in_hours=24, max_uses=3)
    assert link["url"].startswith(f"{GATEWAY}/install/oil_") and link["url"].endswith(".sh")
    assert link["status"] == "active" and link["max_uses"] == 3 and link["uses"] == 0
    with session_scope() as db:
        row = db.get(InstallLink, uuid.UUID(link["id"]))
        assert row.secret_digest == hash_credential(_secret(link))  # only the digest is stored
    listed = api.get("/api/install-links", headers=auth(t["admin"])).json()["items"]
    assert [i["id"] for i in listed][:1] == [link["id"]]
    assert "url" not in listed[0] and "commands" not in listed[0] and _secret(link) not in json.dumps(listed)
    assert _audit("install_link.create", link["id"])[0].detail["max_uses"] == 3


def test_install_link_commands_verify_and_pin_tls_and_never_pipe_to_sh(api, site):
    tenant, t = _people(api)
    _release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    pins = install_script.curl_pins(PINS)
    for tool, cmd in link["commands"].items():
        assert '--cacert "$C"' in cmd or '--ca-certificate="$C"' in cmd, tool
        assert pins in cmd and "sha256//" in cmd
        assert "MIIBfakeCAcert" in cmd and "BEGIN CERTIFICATE" in cmd
        assert link["url"] in cmd and 'sudo sh "$F"' in cmd and "mktemp" in cmd
        assert cmd.endswith('; R=$?; rm -f "$C" "$F"; (exit $R)')  # temp files removed, exit code kept
        for forbidden in (" -k", "--insecure", "--no-check-certificate", "| sh", "|sh", "| sudo"):
            assert forbidden not in cmd, (tool, forbidden)
    assert "--proto '=https'" in link["commands"]["curl"] and "--https-only" in link["commands"]["wget"]


def test_install_link_validation_and_tenant_isolation(api, site):
    tenant_a, ta = _people(api)
    _, tb = _people(api)
    _release(api, site, ta["platform"])
    secret_a = make_enrollment_token(tenant_a)
    link = _link(api, ta["admin"], secret_a)
    # Tenant B cannot use A's token, see A's links or revoke them.
    r = api.post(
        "/api/install-links", headers=auth(tb["admin"]), json={"enrollment_token_id": _token_id(secret_a), "name": "x"}
    )
    assert r.status_code == 404
    assert link["id"] not in json.dumps(api.get("/api/install-links", headers=auth(tb["admin"])).json())
    assert api.post(f"/api/install-links/{link['id']}/revoke", headers=auth(tb["admin"])).status_code == 404
    # Validation.
    tid = _token_id(secret_a)
    for bad in ({"expires_in_hours": 0}, {"expires_in_hours": 721}, {"max_uses": 0}, {"name": ""}):
        assert (
            api.post(
                "/api/install-links", headers=auth(ta["admin"]), json={"enrollment_token_id": tid, "name": "x", **bad}
            ).status_code
            == 400
        )
    revoked = make_enrollment_token(tenant_a, revoked_at=utc_now())
    r = api.post(
        "/api/install-links", headers=auth(ta["admin"]), json={"enrollment_token_id": _token_id(revoked), "name": "x"}
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "token_unusable"
    # A link never outlives its token.
    short = make_enrollment_token(tenant_a, expires_at=utc_now() + timedelta(hours=2))
    clamped = _link(api, ta["admin"], short, expires_in_hours=720)
    assert clamped["expires_at"] <= (utc_now() + timedelta(hours=2, minutes=1)).isoformat()
    # Revoke (idempotent, audited once).
    for _ in range(2):
        r = api.post(f"/api/install-links/{link['id']}/revoke", headers=auth(ta["admin"]))
        assert r.status_code == 200 and r.json()["status"] == "revoked"
    assert len(_audit("install_link.revoke", link["id"])) == 1


def test_install_link_needs_a_configured_site(api, site, monkeypatch):
    tenant, t = _people(api)
    _release(api, site, t["platform"])
    monkeypatch.setattr(get_settings(), "public_gateway_url", None)
    r = api.post(
        "/api/install-links",
        headers=auth(t["admin"]),
        json={"enrollment_token_id": _token_id(make_enrollment_token(tenant)), "name": "x"},
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "not_ready"
    status = api.get("/api/install/status", headers=auth(t["admin"])).json()
    assert status["ready"] is False and "site_not_configured" in {g["code"] for g in status["gaps"]}
    assert api.get("/api/install/status", headers=auth(t["responder"])).status_code == 403


def test_status_and_preview(api, site):
    _, t = _people(api)
    _release(api, site, t["platform"])
    status = api.get("/api/install/status", headers=auth(t["admin"])).json()
    assert status["ready"] is True and status["gateway_url"] == GATEWAY and status["pins"] == 2
    codes = {g["code"] for g in status["gaps"]}
    assert {"ed25519_updates", "isolation_resolved_on_host", "no_antimalware_config"} <= codes
    # Ed25519 updates need no SDD3 anchors: that gap is gone while no SDD3 package is published.
    assert "no_update_anchors" not in codes and "sdd3_without_anchors" not in codes
    with session_scope() as db:
        grants = db.execute(select(func.count()).select_from(InstallGrant)).scalar_one()
    preview = api.get("/api/install/preview", headers=auth(t["admin"]))
    assert preview.status_code == 200 and preview.text.startswith("#!/bin/sh")
    assert "PREVIEW-ONLY-NOT-A-CREDENTIAL" in preview.text and "oeg_" not in preview.text
    with session_scope() as db:
        assert db.execute(select(func.count()).select_from(InstallGrant)).scalar_one() == grants  # nothing minted
    assert api.get("/api/install/preview", headers=auth(t["analyst"])).status_code == 403


def test_the_install_status_reads_antimalware_from_the_active_payloads(api, site):
    _, t = _people(api)

    def av_gaps() -> list[dict[str, str]]:
        gaps = api.get("/api/install/status", headers=auth(t["admin"])).json()["gaps"]
        return [g for g in gaps if g["code"] in ("no_antimalware_config", "antimalware_enabled")]

    # nothing active yet: today's generic warning
    assert [g["code"] for g in av_gaps()] == ["no_antimalware_config"] and "arch" not in av_gaps()[0]
    _release(api, site, t["platform"], arch="aarch64", extra=av_files(7000))
    _release(api, site, t["platform"], arch="x86_64")  # an older-style payload: warning for that arch only
    assert [(g["code"], g["severity"], g.get("arch")) for g in av_gaps()] == [
        ("no_antimalware_config", "warning", "x86_64")
    ]
    assert "x86_64 payload" in av_gaps()[0]["message"]
    # every active arch ships the config and the keyring: no gap, an info note with the content
    _release(api, site, t["platform"], arch="x86_64", extra=av_files(7000))
    assert av_gaps() == [
        {
            "code": "antimalware_enabled",
            "severity": "info",
            "content": "7000",
            "message": "antimalware enabled at install (content 7000)",
        }
    ]
    _release(api, site, t["platform"], arch="x86_64", extra=av_files(8000))
    assert av_gaps()[0]["content"] == "aarch64: 7000; x86_64: 8000"
    status = api.get("/api/install/status", headers=auth(t["admin"])).json()
    assert status["ready"] is True  # informational


def test_hosts_installed_by_the_script_get_live_response(api, site, monkeypatch):
    """With Live Response configured, the thin installer writes the agentd `terminal` section and the
    terminal public key, like the site bundle; the gateway holds only the public key."""
    from openedr import terminal

    _, t = _people(api)
    _release(api, site, t["platform"])
    without = api.get("/api/install/preview", headers=auth(t["admin"])).text
    assert "reverse_terminal" not in without
    _, public = terminal.generate_keypair()
    monkeypatch.setattr(get_settings(), "terminal_jwt_key", None)  # as in the gateway
    monkeypatch.setattr(get_settings(), "terminal_jwt_public_key", public)
    script = api.get("/api/install/preview", headers=auth(t["admin"])).text
    assert "/opt/sensor-spl/bin/reverse_terminal" in script and "terminal-jwt.pub" in script
    assert "BEGIN PUBLIC KEY" in script and "PRIVATE KEY" not in script


# ----------------------------------------------------------------------------- gateway: script and 404s


def test_the_gateway_serves_a_verified_pinned_script_and_counts_uses(api, gw, site):
    tenant, t = _people(api)
    rel, _ = _release(api, site, t["platform"])
    token_secret = make_enrollment_token(tenant)
    link = _link(api, t["admin"], token_secret, max_uses=2)
    r = gw.get(f"/install/{_secret(link)}.sh")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/x-shellscript") and r.headers["cache-control"] == "no-store"
    script = r.text
    assert script.startswith("#!/bin/sh\n")
    assert f"REL_SHA256='{rel['sha256']}'" in script and f"REL_INSTALLER_SHA256='{_sha(FAKE_INSTALLER)}'" in script
    assert f"REL_KEY='{site['pub']}'" in script and f"PINS='{install_script.curl_pins(PINS)}'" in script
    assert "MIIBfakeCAcert" in script and '--cacert "$WORK/ca.pem" --pinnedpubkey "$PINS"' in script
    assert '--ca-certificate="$WORK/ca.pem" --pinnedpubkey="$PINS"' in script
    for forbidden in (" -k ", "--insecure", "--no-check-certificate", "| sh", token_secret, _secret(link)):
        assert forbidden not in script, forbidden
    grant = GRANT_RE.search(script).group(1)
    assert 'chmod 0600 "$WORK/enroll.token"' in script and 'rm -f "$WORK/enroll.token"' in script
    with session_scope() as db:
        row = db.execute(select(InstallGrant).where(InstallGrant.token_hash == hash_credential(grant))).scalar_one()
        assert row.used_at is None and str(row.link_id) == link["id"]
        assert db.get(InstallLink, uuid.UUID(link["id"])).uses == 1
    ok = _audit("install_link.download", link["id"])
    assert ok[-1].outcome == "success" and ok[-1].detail["grant"] == str(row.id) and ok[-1].actor_type == "host"
    # Each download is a new single-use credential.
    second = gw.get(f"/install/{_secret(link)}.sh").text
    assert GRANT_RE.search(second).group(1) != grant
    # Exhausted: the same 404 as anything else, and audited as denied.
    assert gw.get(f"/install/{_secret(link)}.sh").status_code == 404
    assert _audit("install_link.download", link["id"])[-1].detail == {"reason": "exhausted"}


def _shell_ok(script: str, tmp: Path) -> None:
    path = tmp / "s.sh"
    path.write_text(script)
    subprocess.run(["sh", "-n", str(path)], check=True)
    if shutil.which("shellcheck"):
        subprocess.run(["shellcheck", "-s", "sh", str(path)], check=True)


def test_the_script_is_valid_posix_sh(api, gw, site):
    tenant, t = _people(api)
    _release(api, site, t["platform"], extra={"systemd/sensor-supervisor.service": (b"[Unit]\n", 0o644)})
    _release(api, site, t["platform"], arch="x86_64", extra={"etc/rules.yaml": (b"r: 1\n", 0o644)})
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    script = gw.get(f"/install/{_secret(link)}.sh").text
    assert "  aarch64) " in script and "  x86_64) " in script and "supervisor.json" in script
    _shell_ok(script, site["tmp"])


def test_every_unusable_link_gets_the_same_404(api, gw, site):
    tenant, t = _people(api)
    _release(api, site, t["platform"])

    def fresh(**kw):
        return _link(api, t["admin"], make_enrollment_token(tenant), **kw)

    expired, revoked, exhausted, token_revoked = fresh(), fresh(), fresh(max_uses=1), fresh()
    with session_scope() as db:
        db.execute(
            update(InstallLink)
            .where(InstallLink.id == uuid.UUID(expired["id"]))
            .values(expires_at=utc_now() - timedelta(seconds=1))
        )
        db.execute(update(InstallLink).where(InstallLink.id == uuid.UUID(revoked["id"])).values(revoked_at=utc_now()))
        tok = db.get(InstallLink, uuid.UUID(token_revoked["id"])).enrollment_token_id
        db.execute(update(EnrollmentToken).where(EnrollmentToken.id == tok).values(revoked_at=utc_now()))
    assert gw.get(f"/install/{_secret(exhausted)}.sh").status_code == 200
    probes = [
        f"/install/{_secret(expired)}.sh",
        f"/install/{_secret(revoked)}.sh",
        f"/install/{_secret(exhausted)}.sh",
        f"/install/{_secret(token_revoked)}.sh",
        "/install/oil_" + "A" * 43 + ".sh",  # well-formed, unknown
        "/install/oil_short.sh",
        "/install/../etc/passwd.sh",
        "/install/" + "x" * 300 + ".sh",
        "/install/nothing",
        "/no-such-route",
    ]
    answers = {(gw.get(p).status_code, gw.get(p).content) for p in probes}
    assert len(answers) == 1, answers
    assert next(iter(answers))[0] == 404
    reasons = {e.detail.get("reason") for e in _audit("install_link.download") if e.outcome == "denied"}
    assert {"expired", "revoked", "exhausted", "token_revoked"} <= reasons


def test_the_script_is_unavailable_while_the_site_is_not_configured(api, gw, site, monkeypatch):
    tenant, t = _people(api)
    _release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    monkeypatch.setattr(get_settings(), "keyrings_dir", str(site["tmp"] / "missing"))
    assert gw.get(f"/install/{_secret(link)}.sh").status_code == 503
    with session_scope() as db:
        assert db.get(InstallLink, uuid.UUID(link["id"])).uses == 0  # not consumed


# ----------------------------------------------------------------------------- grants: enrollment and payload


def _grant(gw, link) -> tuple[str, str]:
    script = gw.get(f"/install/{_secret(link)}.sh").text
    grant_id = re.search(r"GRANT_ID='([0-9a-f-]{36})'", script).group(1)
    return GRANT_RE.search(script).group(1), grant_id


def test_a_grant_enrolls_one_device_with_the_token_settings(api, gw, site):
    tenant, t = _people(api)
    _release(api, site, t["platform"])
    secret = make_enrollment_token(tenant, group_name="web", tags={"env": "prod"}, max_uses=5)
    link = _link(api, t["admin"], secret)
    grant, _ = _grant(gw, link)
    r = gw.post("/enroll", json={"registration_token": grant, "hostname": "web-01"})
    assert r.status_code == 200, r.text
    device_id = uuid.UUID(r.json()["device_id"])
    with session_scope() as db:
        device = db.get(Device, device_id)
        token = db.get(EnrollmentToken, device.enrollment_token_id)
        assert device.tenant_id == tenant and device.group_name == "web" and device.tags == {"env": "prod"}
        assert token.token_hash == hash_credential(secret) and token.uses == 1
        row = db.execute(select(InstallGrant).where(InstallGrant.token_hash == hash_credential(grant))).scalar_one()
        assert row.used_at is not None and row.device_id == device_id
    enrolled = [e for e in _audit("device.enroll") if e.target_id == str(device_id)]
    assert enrolled[0].detail["install_link"] == link["id"]
    # Single use.
    assert gw.post("/enroll", json={"registration_token": grant, "hostname": "web-02"}).status_code == 403


def test_a_link_revocation_and_a_grant_enrollment_are_serialised(api, gw, site):
    """The enrollment locks the install link before reading its state, so a revocation in progress makes
    it wait and then refuses the grant (it can never commit after the revocation has committed)."""
    import threading
    import time

    from openedr.db import _session_factory
    from openedr.gateway.identity import lock_enrollment_token
    from openedr.http import ApiError

    tenant, t = _people(api)
    _release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant, max_uses=5))
    grant, _ = _grant(gw, link)
    revoker = _session_factory()()
    revoker.execute(
        update(InstallLink).where(InstallLink.id == uuid.UUID(link["id"])).values(revoked_at=utc_now())
    )  # row locked, not committed yet: a revocation in progress
    outcome: dict[str, Any] = {}

    def enroll() -> None:
        with _session_factory()() as db:
            started = time.monotonic()
            try:
                lock_enrollment_token(db, grant, allow_grant=True)
                outcome["result"] = "accepted"
            except ApiError as exc:
                outcome["result"] = f"{exc.status} {exc.code}"
            outcome["waited_s"] = time.monotonic() - started
            db.rollback()

    worker = threading.Thread(target=enroll)
    worker.start()
    time.sleep(1.0)
    assert worker.is_alive()  # blocked on the link row while the revocation is open
    revoker.commit()
    revoker.close()
    worker.join(10)
    assert outcome["result"] == "403 enrollment_refused" and outcome["waited_s"] >= 0.9
    assert gw.post("/enroll", json={"registration_token": grant, "hostname": "late"}).status_code == 403


def test_a_grant_follows_its_link_and_token_and_is_only_for_enrollment(api, gw, site):
    tenant, t = _people(api)
    _release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    g1, _ = _grant(gw, link)
    g2, _ = _grant(gw, link)
    assert api.post(f"/api/install-links/{link['id']}/revoke", headers=auth(t["admin"])).status_code == 200
    assert gw.post("/enroll", json={"registration_token": g1, "hostname": "h"}).status_code == 403  # link revoked
    other = _link(api, t["admin"], make_enrollment_token(tenant, allow_session_reauth=True, max_uses=1))
    g3, _ = _grant(gw, other)
    g4, _ = _grant(gw, other)
    dev = gw.post("/enroll", json={"registration_token": g3, "hostname": "h"}).json()
    # The token's max_uses still applies, and the refused grant stays unused.
    assert gw.post("/enroll", json={"registration_token": g4, "hostname": "h2"}).status_code == 403
    with session_scope() as db:
        assert (
            db.execute(select(InstallGrant.used_at).where(InstallGrant.token_hash == hash_credential(g4))).scalar_one()
            is None
        )
    # A grant is not a session re-authentication credential, even when the token allows it.
    r = gw.post(f"/devices/{dev['device_id']}/session", json={"registration_token": g4})
    assert r.status_code == 401
    assert g2  # minted before the revocation, refused like g1
    assert gw.post("/enroll", json={"registration_token": g2, "hostname": "h"}).status_code == 403


def test_the_payload_is_served_to_a_valid_grant_only(api, gw, site):
    tenant, t = _people(api)
    rel, path = _release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    _, grant_id = _grant(gw, link)
    ok = gw.get(f"/install/payload/{grant_id}/{rel['sha256']}.tar.gz")
    assert ok.status_code == 200 and ok.content == path.read_bytes()
    assert ok.headers["content-length"] == str(path.stat().st_size)
    not_found = {
        gw.get(f"/install/payload/{uuid.uuid4()}/{rel['sha256']}.tar.gz").content,
        gw.get(f"/install/payload/{grant_id}/{'0' * 64}.tar.gz").content,
        gw.get(f"/install/payload/not-a-uuid/{rel['sha256']}.tar.gz").content,
        gw.get("/no-such-route").content,
    }
    assert len(not_found) == 1
    api.post(f"/api/install-links/{link['id']}/revoke", headers=auth(t["admin"]))
    assert gw.get(f"/install/payload/{grant_id}/{rel['sha256']}.tar.gz").status_code == 404
    other = _link(api, t["admin"], make_enrollment_token(tenant))
    _, gid = _grant(gw, other)
    api.post(f"/api/agent-releases/{rel['id']}/withdraw", headers=auth(t["platform"]))
    assert gw.get(f"/install/payload/{gid}/{rel['sha256']}.tar.gz").status_code == 404


# ----------------------------------------------------------------------------- running the script


FAKE_CURL = """#!/bin/sh
# fake curl: records argv, copies $FAKE_PAYLOAD to the -o file, exits $FAKE_CURL_RC. The platform check
# (/install/check/...) is logged apart and answers $FAKE_CHECK_RC, printing $FAKE_CHECK_CODE (-w).
url=""
for a in "$@"; do url=$a; done
out=""
case "$url" in
  */install/check/*)
    printf '%s\\n' "$@" > "$FAKE_CURL_LOG.check"
    while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
    printf '%s' "${FAKE_CHECK_CODE:-200}"
    [ "${FAKE_CHECK_RC:-0}" = 0 ] || exit "$FAKE_CHECK_RC"
    printf '{"status":"ok"}' > "$out"
    exit 0 ;;
esac
printf '%s\\n' "$@" > "$FAKE_CURL_LOG"
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
[ "${FAKE_CURL_RC:-0}" = 0 ] || exit "$FAKE_CURL_RC"
cp "$FAKE_PAYLOAD" "$out"
"""
FAKE_UNAME = """#!/bin/sh
case "$1" in
  -s) echo Linux ;;
  -m) echo "${FAKE_ARCH:-aarch64}" ;;
  -r) echo "${FAKE_KERNEL:-6.1.0-13-amd64}" ;;
  *) echo Linux ;;
esac
"""
FAKE_GETCONF = """#!/bin/sh
[ "$1" = GNU_LIBC_VERSION ] || exit 1
[ "${FAKE_GLIBC:-2.36}" = none ] && exit 1  # musl: no GNU_LIBC_VERSION
echo "glibc ${FAKE_GLIBC:-2.36}"
"""


@pytest.fixture
def runner(api, gw, site, monkeypatch):
    """Downloads a real script from the gateway and runs it with fake curl/uname and a fake
    sensor-installer inside a real signed payload (the script's own checks are all real)."""
    return _runner(api, gw, site, monkeypatch)


@pytest.fixture
def runner_av(api, gw, site, monkeypatch):
    """Like ``runner``, with a payload that ships antimalware (agent W1.7)."""
    return _runner(api, gw, site, monkeypatch, extra=av_files(7000))


def _runner(api, gw, site, monkeypatch, **release_kw):
    monkeypatch.setattr(get_settings(), "isolation_management_cidrs", ["192.0.2.10/32"])
    tenant, t = _people(api)
    rel, payload = _release(api, site, t["platform"], **release_kw)
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    script = site["tmp"] / "openedr-install.sh"
    script.write_bytes(gw.get(f"/install/{_secret(link)}.sh").content)
    fake = site["tmp"] / "fakebin"
    fake.mkdir()
    for name, body in (("curl", FAKE_CURL), ("uname", FAKE_UNAME), ("getconf", FAKE_GETCONF)):
        (fake / name).write_text(body)
        (fake / name).chmod(0o755)
    work = site["tmp"] / "tmp"
    work.mkdir()

    def run(*args: str, **env: str) -> subprocess.CompletedProcess[str]:
        environ = {
            **os.environ,
            "PATH": f"{fake}:{os.environ['PATH']}",
            "TMPDIR": str(work),
            "FAKE_LOG": str(site["tmp"] / "installer.log"),
            "FAKE_CURL_LOG": str(site["tmp"] / "curl.log"),
            "FAKE_PAYLOAD": str(payload),
            **env,
        }
        for f in site["tmp"].glob("*.log*"):
            f.unlink()
        return subprocess.run(["sh", str(script), *args], env=environ, capture_output=True, text=True, timeout=60)

    return {"run": run, "rel": rel, "tmp": site["tmp"], "work": work, "pub": site["pub"], "script": script}


def test_the_script_installs_through_the_payload_installer(runner):
    root = runner["tmp"] / "root"
    r = runner["run"]("--root", str(root), "--no-wait")
    assert r.returncode == 0, r.stderr + r.stdout
    tmp = runner["tmp"]
    args = (tmp / "installer.log").read_text().split("\n")
    assert args[:5] == ["install", "--payload", args[2], "--manifest-key", runner["pub"]]
    assert ["--root", str(root)] == args[5:7]
    i = args.index("--components")
    assert args[i + 1] == "onaccess,isolation" and "--start" in args and "--dry-run" not in args
    # an older-style payload: antimalware stays off unless the host has the files (next test)
    assert "antimalware(o pacote não traz" in r.stderr and "REL_HAS_AV=0" in runner["script"].read_text()
    # The credential: a 0600 file with the single-use grant, gone afterwards with the whole work dir.
    assert (tmp / "installer.log.mode").read_text().strip() == "600"
    grant = (tmp / "installer.log.token").read_text()
    assert grant.startswith("oeg_") and grant in runner["script"].read_text()
    assert not Path((tmp / "installer.log.tokenpath").read_text().strip()).exists()
    assert list(runner["work"].iterdir()) == []
    # TLS: CA + pins, HTTPS only, never -k.
    curl = (tmp / "curl.log").read_text().split("\n")
    assert "--cacert" in curl and "--pinnedpubkey" in curl and "=https" in curl and "-k" not in curl
    assert curl[curl.index("--pinnedpubkey") + 1] == install_script.curl_pins(PINS)
    assert curl[-2].endswith(f"/{runner['rel']['sha256']}.tar.gz") and "/install/payload/" in curl[-2]
    # Site configuration: platform files, merged templates, isolation and reputation.
    etc = root / "etc/sensor-spl"
    agentd = json.loads((etc / "agentd.json").read_text())
    assert agentd["backend"]["base_url"] == GATEWAY and agentd["tls"]["spki_pins"] == PINS
    assert agentd["policy"]["enabled"] is True and "AV" in agentd["backend"]["command_app_ids"]
    template = json.loads((FIXTURES / "agentd.example.json").read_text())
    assert agentd["intervals"] == template["intervals"]
    updater = json.loads((etc / "updater.json").read_text())
    # The Ed25519 catalog of the host's architecture (fake uname: aarch64), the platform's update keyring,
    # and no SDD3 anchors (none configured on this platform).
    assert updater["sus_url"] == f"{GATEWAY}/sus/agent/aarch64/catalog.json"
    assert updater["cdn_url"] == f"{GATEWAY}/pkg"
    assert updater["sus_keys_file"] == "/etc/sensor-spl/trust/sus-keys.json"
    assert "trust_anchors_pem" not in updater
    # Agent F12 §1: no local window (it never met the timer: no host updated) and a catalog cache that
    # expires before the next hourly run.
    assert "window" not in updater and 0 < updater["sus_cache_ttl_secs"] <= 3300
    assert {c["kind"] for c in updater["candidates"]} == {"proxy", "direct"}  # no placeholder LAN pin
    isolation = json.loads((etc / "isolation.json").read_text())
    assert isolation["management_cidrs"] == ["192.0.2.10/32"] and isolation["management_ports"] == [9080]
    assert (etc / "ca.pem").read_bytes().strip() == CA.strip()
    for ring in ("agentd-action-keys.json", "policy-keys.json", "trust/sus-keys.json"):
        assert json.loads((etc / ring).read_text()) == json.loads(RING), ring  # a heredoc adds the final newline
    assert (etc / "reputation.txt").read_text().startswith("#")
    assert stat.S_IMODE((etc / "agentd.json").stat().st_mode) == 0o644
    # Directories stay traversable for the sensor-spl units despite the script's umask 077.
    assert stat.S_IMODE((etc / "trust").stat().st_mode) == 0o755 and stat.S_IMODE(etc.stat().st_mode) == 0o755


def test_a_payload_that_ships_antimalware_enables_it_on_a_fresh_host(runner_av):
    # The components are decided BEFORE sensor-installer runs, and sensor-installer is what writes
    # /etc/sensor-spl-av: a payload that ships the files enables antimalware on a fresh host.
    root = runner_av["tmp"] / "root-av"
    r = runner_av["run"]("--root", str(root), "--no-wait")
    assert r.returncode == 0, r.stderr + r.stdout
    args = (runner_av["tmp"] / "installer.log").read_text().split("\n")
    assert args[args.index("--components") + 1] == "onaccess,isolation,antimalware"
    assert "antimalware(" not in r.stderr
    assert not (root / "etc/sensor-spl-av").exists()  # the script never writes them itself
    assert "REL_HAS_AV=1" in runner_av["script"].read_text()


def test_the_script_keeps_host_configs_unless_reconfigure(runner):
    root = runner["tmp"] / "root"
    etc = root / "etc/sensor-spl"
    etc.mkdir(parents=True)
    installed = root / "opt/sensor-spl/bin/sensor-installer"  # an agent is installed: it owns its config
    installed.parent.mkdir(parents=True)
    installed.write_text("#!/bin/sh\n")
    installed.chmod(0o755)
    (etc / "agentd.json").write_text('{"edited": true}\n')
    (etc / "rules.yaml").write_text("r: 1\n")  # provided by the operator: the eBPF sensor is enabled
    av = root / "etc/sensor-spl-av"
    av.mkdir(parents=True)
    for name in ("av-engine.json", "av-content-keys.json"):  # already on the host: antimalware is enabled
        (av / name).write_text("{}\n")
    assert runner["run"]("--root", str(root), "--no-wait").returncode == 0
    assert json.loads((etc / "agentd.json").read_text()) == {"edited": True}
    args = (runner["tmp"] / "installer.log").read_text().split("\n")
    assert args[args.index("--components") + 1] == "sensor,onaccess,isolation,antimalware"
    assert runner["run"]("--root", str(root), "--no-wait", "--reconfigure", "--force").returncode == 0
    assert json.loads((etc / "agentd.json").read_text())["backend"]["base_url"] == GATEWAY
    assert "--force" in (runner["tmp"] / "installer.log").read_text().split("\n")


def test_the_script_replaces_configs_left_by_a_rolled_back_install(runner):
    """No agent installed: site files are leftovers of an install that failed (the script writes them
    before sensor-installer, the rollback does not remove them). A stale updater.json pointing at SDD3
    anchors that no longer exist made the next install fail in sensor-updater (exit 78)."""
    root = runner["tmp"] / "root"
    etc = root / "etc/sensor-spl"
    etc.mkdir(parents=True)
    (etc / "updater.json").write_text('{"trust_anchors_pem": ["/etc/sensor-spl/trust/anchors.pem"]}\n')
    (etc / "agentd.json").write_text('{"stale": true}\n')
    r = runner["run"]("--root", str(root), "--no-wait")
    assert r.returncode == 0, r.stderr
    assert "trust_anchors_pem" not in (etc / "updater.json").read_text()
    assert json.loads((etc / "agentd.json").read_text())["backend"]["base_url"] == GATEWAY
    stale = sorted(p.name for p in etc.iterdir() if ".stale-" in p.name)
    assert any(n.startswith("updater.json.stale-") for n in stale) and any(
        n.startswith("agentd.json.stale-") for n in stale
    )
    assert "substituído (sobra de uma instalação que não terminou" in r.stdout + r.stderr


def test_the_script_dry_run_changes_nothing_and_carries_no_token(runner):
    root = runner["tmp"] / "root"
    r = runner["run"]("--dry-run", "--root", str(root))
    assert r.returncode == 0, r.stderr
    args = (runner["tmp"] / "installer.log").read_text().split("\n")
    assert "--dry-run" in args and "--enroll-token-file" not in args and "--start" not in args
    assert not (runner["tmp"] / "installer.log.token").exists() and not (root / "etc").exists()


@pytest.mark.parametrize(
    ("args", "env", "code", "installer_ran"),
    [
        ((), {"FAKE_CURL_RC": "22"}, 33, False),  # HTTP error / expired link
        ((), {"FAKE_CURL_RC": "60"}, 33, False),  # CA or host name verification failed
        ((), {"FAKE_CURL_RC": "90"}, 33, False),  # SPKI pin mismatch
        ((), {"FAKE_ARCH": "riscv64"}, 9, False),
        (("--bogus",), {}, 23, False),
        ((), {"FAKE_RC": "7"}, 7, True),  # sensor-installer's own code passes through
    ],
)
def test_the_script_exit_codes(runner, args, env, code, installer_ran):
    root = runner["tmp"] / "root"
    r = runner["run"]("--root", str(root), "--no-wait", *args, **env)
    assert r.returncode == code, r.stderr + r.stdout
    assert (runner["tmp"] / "installer.log").exists() is installer_ran
    if installer_ran:
        assert not Path((runner["tmp"] / "installer.log.tokenpath").read_text().strip()).exists()
    assert list(runner["work"].iterdir()) == []  # the work dir (and any credential) is always removed


@pytest.mark.parametrize(
    ("code", "message"),
    [
        (38, "não tem o mínimo do sensor eBPF (4.18 com CONFIG_BPF_SYSCALL e CONFIG_BPF_EVENTS)"),
        (39, "não tem BTF (/sys/kernel/btf/vmlinux)"),
    ],
)
def test_the_script_explains_the_kernel_verdicts_and_offers_the_degraded_mode(runner, code, message):
    root = str(runner["tmp"] / "root")
    for extra in ((), ("--dry-run",)):
        r = runner["run"]("--root", root, "--no-wait", *extra, FAKE_RC=str(code))
        assert r.returncode == code and message in r.stderr, r.stderr
        assert "--allow-degraded (ou OPENEDR_ALLOW_DEGRADED=1)" in r.stderr and "nada foi instalado" in r.stderr
        assert "--allow-degraded" not in (runner["tmp"] / "installer.log").read_text().split("\n")  # opt-in only
        assert list(runner["work"].iterdir()) == []  # the credential is removed on this exit too


def test_the_btf_verdict_explains_the_customer_btf_and_sudo(runner):
    """Exit 39 (agent docs/COMPATIBILIDADE_KERNEL.md §3): the customer can supply the BTF of the exact kernel with
    SENSOR_BTF_PATH, which ``sudo`` drops unless placed after it (or with sudo -E)."""
    r = runner["run"]("--root", str(runner["tmp"] / "root"), "--no-wait", FAKE_RC="39")
    assert r.returncode == 39
    hints = ("SENSOR_BTF_PATH=", "uname -r", "sudo SENSOR_BTF_PATH=... sh INSTALADOR", "sudo -E", "--allow-degraded")
    for text in hints:
        assert text in r.stderr, (text, r.stderr)
    r = runner["run"]("--root", str(runner["tmp"] / "root"), "--no-wait", FAKE_RC="38")
    assert r.returncode == 38 and "SENSOR_BTF_PATH" not in r.stderr  # a kernel too old: no BTF helps


@pytest.mark.parametrize("env", [{"SENSOR_BTF_PATH": "/etc/sensor-spl/btf/vmlinux.btf"}, {"SENSOR_BTF_PATH": ""}, {}])
def test_the_customer_btf_reaches_the_payload_installer(runner, env):
    environ_btf = os.environ.get("SENSOR_BTF_PATH")
    if not env and environ_btf is not None:
        pytest.skip("SENSOR_BTF_PATH set in the test environment")
    r = runner["run"]("--root", str(runner["tmp"] / "root"), "--no-wait", **env)
    assert r.returncode == 0, r.stderr
    expected = env.get("SENSOR_BTF_PATH", "<unset>")  # empty = remove the pinned BTF: passed as is
    assert (runner["tmp"] / "installer.log.btf").read_text() == expected


@pytest.mark.parametrize(
    ("args", "env"),
    [
        (("--allow-degraded",), {}),
        ((), {"OPENEDR_ALLOW_DEGRADED": "1"}),
        ((), {"OPENEDR_ALLOW_DEGRADED": "true"}),
        (("--dry-run", "--allow-degraded"), {}),
    ],
)
def test_the_degraded_mode_is_passed_to_the_installer_only_when_asked(runner, args, env):
    r = runner["run"]("--root", str(runner["tmp"] / "root"), "--no-wait", *args, **env)
    assert r.returncode == 0, r.stderr
    assert "modo degradado" in r.stderr
    assert "--allow-degraded" in (runner["tmp"] / "installer.log").read_text().split("\n")


@pytest.mark.parametrize("env", [{}, {"OPENEDR_ALLOW_DEGRADED": "0"}, {"OPENEDR_ALLOW_DEGRADED": ""}])
def test_the_degraded_mode_is_off_by_default(runner, env):
    r = runner["run"]("--root", str(runner["tmp"] / "root"), "--no-wait", **env)
    assert r.returncode == 0, r.stderr
    assert "--allow-degraded" not in (runner["tmp"] / "installer.log").read_text().split("\n")
    assert "modo degradado" not in r.stderr


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"FAKE_CHECK_RC": "6"}, "não resolve (DNS)"),
        ({"FAKE_CHECK_RC": "7"}, "conexão recusada em edr.example.com:9080"),
        ({"FAKE_CHECK_RC": "28"}, "tempo esgotado"),
        ({"FAKE_CHECK_RC": "60"}, "TLS: o certificado do gateway"),
        ({"FAKE_CHECK_RC": "90"}, "pin SPKI"),
        ({"FAKE_CHECK_RC": "22", "FAKE_CHECK_CODE": "503"}, "erro HTTP 503"),
        ({"FAKE_CHECK_RC": "22", "FAKE_CHECK_CODE": "404"}, "a plataforma recusou este script"),
    ],
)
def test_the_script_checks_the_platform_before_downloading(runner, env, message):
    r = runner["run"]("--root", str(runner["tmp"] / "root"), "--no-wait", **env)
    assert r.returncode == 33 and message in r.stderr, r.stderr
    assert not (runner["tmp"] / "curl.log").exists()  # the payload download never started
    assert not (runner["tmp"] / "installer.log").exists()
    check = (runner["tmp"] / "curl.log.check").read_text().split("\n")
    assert "--cacert" in check and "--pinnedpubkey" in check and "=https" in check and "-k" not in check
    grant_id = re.search(r"GRANT_ID='([0-9a-f-]{36})'", runner["script"].read_text()).group(1)
    assert check[-2] == f"{GATEWAY}/install/check/{grant_id}"
    assert list(runner["work"].iterdir()) == []


def test_the_script_explains_unsupported_hosts(runner):
    root = str(runner["tmp"] / "root")
    r = runner["run"]("--root", root, "--no-wait", FAKE_ARCH="riscv64")
    assert r.returncode == 9 and "arquitetura não suportada: riscv64" in r.stderr and "x86_64 ou aarch64" in r.stderr
    r = runner["run"]("--root", root, "--no-wait", FAKE_ARCH="x86_64")  # supported, but only aarch64 is published
    assert r.returncode == 9 and "ainda não oferece o agente para x86_64 (disponível: aarch64)" in r.stderr
    r = runner["run"]("--root", root, "--no-wait", FAKE_GLIBC="2.12")
    assert r.returncode == 21 and "glibc 2.12 é anterior à 2.17" in r.stderr
    assert not (runner["tmp"] / "curl.log.check").exists() and not (runner["tmp"] / "installer.log").exists()
    r = runner["run"]("--root", root, "--no-wait", FAKE_GLIBC="none")  # musl or no getconf: sensor-installer decides
    assert r.returncode == 0 and "não foi possível ler a versão da glibc" in r.stderr, r.stderr
    r = runner["run"]("--root", root, "--no-wait", "--force", FAKE_KERNEL="3.10.0-1160.el7.x86_64")
    assert r.returncode == 0 and "kernel 3.10.0-1160.el7.x86_64 anterior ao 5.8" in r.stderr
    r = runner["run"]("--root", root, "--no-wait", "--force")
    assert r.returncode == 0 and "AVISO: kernel" not in r.stderr and "glibc" not in r.stderr


def test_the_check_endpoint_answers_while_the_grant_can_enroll(api, gw, site):
    tenant, t = _people(api)
    _release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    grant, grant_id = _grant(gw, link)
    ok = gw.get(f"/install/check/{grant_id}")
    assert ok.status_code == 200 and ok.json() == {"status": "ok"} and ok.headers["cache-control"] == "no-store"
    unknown = gw.get("/no-such-route")
    for probe in (f"/install/check/{uuid.uuid4()}", "/install/check/not-a-uuid", "/install/check/"):
        r = gw.get(probe)
        assert (r.status_code, r.content) == (404, unknown.content), probe
    enroll(gw, grant)  # consumed: the same script can no longer register a host
    assert gw.get(f"/install/check/{grant_id}").content == unknown.content
    _, other = _grant(gw, _link(api, t["admin"], make_enrollment_token(tenant)))
    other_link = _link(api, t["admin"], make_enrollment_token(tenant))
    _, revoked = _grant(gw, other_link)
    api.post(f"/api/install-links/{other_link['id']}/revoke", headers=auth(t["admin"]))
    assert gw.get(f"/install/check/{other}").status_code == 200
    assert gw.get(f"/install/check/{revoked}").status_code == 404


def test_the_script_refuses_a_payload_that_does_not_match(runner):
    other = runner["tmp"] / "other.tar.gz"
    other.write_bytes(b"\x1f\x8b not the release the script was generated for")
    r = runner["run"]("--root", str(runner["tmp"] / "root"), "--no-wait", FAKE_PAYLOAD=str(other))
    assert r.returncode == 13 and "SHA-256" in r.stderr
    assert not (runner["tmp"] / "installer.log").exists()  # nothing from the payload was executed


def test_the_script_needs_root_and_systemd_outside_root_mode(runner):
    r = runner["run"]("--no-wait")
    if os.geteuid() != 0:
        assert r.returncode == 2 and "root" in r.stderr
    else:  # pragma: no cover - CI runs as a normal user
        assert r.returncode in (29, 0)


# ----------------------------------------------------------------------------- generator units


def test_the_one_line_command_keeps_the_exit_code_and_removes_its_temp_files(tmp_path):
    """Run the command's shell plumbing with a stand-in curl and script: the exit code of a failed
    download or of a failed script reaches the operator's shell, and no temp file is left."""
    site = install_script.Site(
        gateway_url=GATEWAY,
        host="edr.example.com",
        port=9080,
        pins=PINS,
        ca_pem=CA.decode(),
        files={},
        agentd={},
        updater={},
        supervisor={},
        anchors_pem=None,
    )
    cmd = install_script.commands(site, f"{GATEWAY}/install/oil_x.sh")["curl"].replace("sudo sh", "sh")
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "curl").write_text(
        '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\n'
        '[ "${CURL_RC:-0}" = 0 ] || exit "$CURL_RC"\nprintf \'exit ${SCRIPT_RC:-0}\\n\' > "$out"\n'
    )
    (fake / "curl").chmod(0o755)
    env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}", "TMPDIR": str(tmp_path / "t")}
    (tmp_path / "t").mkdir()
    for extra, code in (({}, 0), ({"CURL_RC": "90"}, 90), ({"SCRIPT_RC": "29"}, 29)):
        r = subprocess.run(["sh", "-c", cmd], env={**env, **extra}, capture_output=True, text=True)
        assert r.returncode == code, (extra, r.stderr)
        assert list((tmp_path / "t").iterdir()) == []


def test_both_scripts_carry_the_antimalware_flag_per_arch():
    ref = install_script.ReleaseRef(
        arch="x86_64",
        version="1.0.0",
        sha256="a" * 64,
        size=1,
        installer_sha256="b" * 64,
        release_key="c" * 64,
        mode="systemd",
        has_rules=False,
        has_av=True,
        av_content="7000",
    )
    old = install_script.ReleaseRef(**{**ref.__dict__, "arch": "aarch64", "has_av": False, "av_content": ""})
    thin = install_script._release_case([ref, old])
    full = install_script._release_case([ref, old], {"aarch64": 0, "x86_64": 1})
    for case in (thin, full):
        lines = dict(line.strip().split(")", 1) for line in case.splitlines())
        assert "REL_HAS_AV=1" in lines["x86_64"] and "REL_HAS_AV=0" in lines["aarch64"]


def test_pins_are_converted_for_curl():
    # Measured against a real nginx in the TLS experiment (docs/features/installer.md).
    assert install_script.pin_b64("c09d15b064d3c554a71cbf643560338bf5ab47e8ebf71d52cc4de09ac2576597") == (
        "sha256//wJ0VsGTTxVSnHL9kNWAzi/WrR+jr9x1SzE3gmsJXZZc="
    )


def test_unsafe_values_never_reach_the_script():
    with pytest.raises(install_script.InstallerNotReady):
        install_script._q("x'; rm -rf / #")
    with pytest.raises(install_script.InstallerNotReady):
        install_script._heredoc(f"line\n{install_script._DELIM}\nrm -rf /\n")
    with pytest.raises(install_script.InstallerNotReady):
        install_script._ca_lines(b"-----BEGIN CERTIFICATE-----\n'$(reboot)'\n-----END CERTIFICATE-----\n")
    for bad in ("http://edr", "https://edr/", "https://edr:9080/x", "https://e'dr", "https://edr;reboot"):
        assert not install_script.GATEWAY_RE.match(bad), bad


@pytest.mark.parametrize(
    ("given", "ttl"),
    [
        ({"window": {"start_hour_utc": 1, "end_hour_utc": 6}, "sus_cache_ttl_secs": 21600}, 3300),
        ({"sus_cache_ttl_secs": 600}, 600),
        ({"sus_cache_ttl_secs": 0}, 0),
        ({}, 3300),
        ({"sus_cache_ttl_secs": -1}, 3300),
        ({"sus_cache_ttl_secs": True}, 3300),
        ({"sus_cache_ttl_secs": "60"}, 3300),
    ],
)
def test_the_updater_json_has_no_window_and_a_catalog_cache_below_the_hourly_timer(given, ttl):
    """Agent F12 §1: an older template (or overlay) with the 01–06 UTC window and the 6 h catalog cache
    is fixed before it reaches a host."""
    doc = {"sus_url": "https://x/s", **given}
    install_script._fix_schedule(doc)
    assert "window" not in doc and doc["sus_cache_ttl_secs"] == ttl and doc["sus_url"] == "https://x/s"


@pytest.mark.parametrize(
    ("journal", "expected"),
    [
        ({"enabled": False, "profile": "auth"}, {"profile": "auth"}),  # the agent decides ("auto" from Onda 4)
        ({"enabled": True, "profile": "auth"}, {"enabled": True, "profile": "auth"}),
        ({"enabled": "auto"}, {"enabled": "auto"}),
        ({"profile": "auth"}, {"profile": "auth"}),
    ],
)
def test_the_agentd_json_leaves_the_journal_default_to_the_agent(journal, expected):
    """Agent contract §12.3: an explicit ``false`` from the pinned template would keep the journal off on
    journald-only hosts; only that value is dropped, anything a site chose stays."""
    doc = {"log_sources": {"journal": dict(journal)}, "backend": {"base_url": "https://x"}}
    out = install_script._journal_default(doc)
    assert out["log_sources"]["journal"] == expected and out["backend"] == {"base_url": "https://x"}
    assert install_script._journal_default({"backend": {}}) == {"backend": {}}  # no log_sources: untouched


def test_the_pinned_agentd_template_loses_only_the_explicit_journal_false():
    template = install_script._template("agentd.example.json")
    assert template["log_sources"]["journal"]["enabled"] is False  # what the pinned agent ships
    out = install_script._journal_default(copy.deepcopy(template))
    assert "enabled" not in out["log_sources"]["journal"]
    out["log_sources"]["journal"]["enabled"] = False
    assert out == template  # nothing else changed


def test_the_template_fixes_never_override_the_site_overlay(site, monkeypatch):
    """The Onda 4 fixes apply to the pinned templates before the merge: what the site overlay sets (a window,
    a catalog cache, the journal off) reaches the host as written; only the templates' values are fixed."""
    from openedr import sitebundle

    plain = install_script.build_site(get_settings())
    assert "window" not in plain.updater and plain.updater["sus_cache_ttl_secs"] <= 3300
    assert "enabled" not in plain.agentd["log_sources"]["journal"]
    real = sitebundle.overlays

    def overlays(*args: Any, **kwargs: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        agentd, updater = real(*args, **kwargs)
        agentd["log_sources"] = {"journal": {"enabled": False}}
        updater["window"] = {"start_hour_utc": 2, "end_hour_utc": 4}
        updater["sus_cache_ttl_secs"] = 7200
        return agentd, updater

    monkeypatch.setattr(sitebundle, "overlays", overlays)
    built = install_script.build_site(get_settings())
    assert built.updater["window"] == {"start_hour_utc": 2, "end_hour_utc": 4}
    assert built.updater["sus_cache_ttl_secs"] == 7200
    assert built.agentd["log_sources"]["journal"]["enabled"] is False
    # The rest of the template's journal section is still there (the merge is per key).
    template = install_script._template("agentd.example.json")["log_sources"]["journal"]
    assert {k: v for k, v in built.agentd["log_sources"]["journal"].items() if k != "enabled"} == {
        k: v for k, v in template.items() if k != "enabled"
    }


def test_vendored_agent_templates_match_the_pinned_agent():
    data = Path(install_script.__file__).parent / "data" / "agent"
    for name in ("agentd.example.json", "updater.example.json"):
        assert (data / name).read_bytes() == (FIXTURES / name).read_bytes(), name


def _openssl_with_rawin() -> str | None:
    for candidate in (
        shutil.which("openssl"),
        "/opt/homebrew/bin/openssl",
        "/usr/local/bin/openssl",
        "/usr/bin/openssl",
    ):
        if candidate and Path(candidate).exists():
            out = subprocess.run([candidate, "pkeyutl", "-help"], capture_output=True, text=True)
            if "-rawin" in out.stdout + out.stderr:
                return candidate
    return None


@pytest.mark.skipif(_openssl_with_rawin() is None, reason="needs OpenSSL >= 1.1.1 (pkeyutl -rawin)")
def test_the_script_checks_the_signature_itself_before_running_the_installer(runner, gw, api, site):
    """Defense in depth: even if the platform's release record and stored file were replaced together,
    a payload whose manifest signature does not verify with the release key is never executed."""
    openssl_dir = runner["tmp"] / "openssl-bin"
    openssl_dir.mkdir()
    (openssl_dir / "openssl").symlink_to(_openssl_with_rawin())
    path_with_openssl = f"{openssl_dir}:{runner['tmp'] / 'fakebin'}:{os.environ['PATH']}"
    good = runner["run"]("--root", str(runner["tmp"] / "root"), "--no-wait", PATH=path_with_openssl)
    assert good.returncode == 0 and "conferida (openssl)" in good.stdout, good.stderr
    # Forge: same files, signature by another key; rewrite the release record to match it.
    forger, _ = new_key()
    forged = make_payload(runner["tmp"] / "forged.tar.gz", forger, version=runner["rel"]["version"])
    sha = _sha(forged.read_bytes())
    shutil.copy(forged, agent_release.release_dir(Path(get_settings().package_dir)) / f"{sha}.tar.gz")
    with session_scope() as db:
        db.execute(
            update(AgentRelease)
            .where(AgentRelease.id == uuid.UUID(runner["rel"]["id"]))
            .values(sha256=sha, size=forged.stat().st_size)
        )
    tenant, t = _people(api)
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    runner["script"].write_bytes(gw.get(f"/install/{_secret(link)}.sh").content)
    bad = runner["run"](
        "--root", str(runner["tmp"] / "root2"), "--no-wait", PATH=path_with_openssl, FAKE_PAYLOAD=str(forged)
    )
    assert bad.returncode == 13 and "assinatura Ed25519" in bad.stderr, bad.stderr + bad.stdout
    assert not (runner["tmp"] / "installer.log").exists()


def test_the_agentd_json_lets_the_agent_read_the_wtmpdb_login_history():
    """Agent LOG_SOURCES.md (wtmpdb): the pinned template predates ``/var/lib/wtmpdb`` in the allowed prefixes; on
    Debian 13 / Ubuntu >= 25.04 the agent never read the login history (and older agents flagged the source as
    inactive everywhere, lab 2026-12-11). Added once, only when the list has room; a site's own list is kept."""
    template = install_script._template("agentd.example.json")
    out = install_script._wtmpdb_prefix(copy.deepcopy(template))
    assert out["log_sources"]["allowed_prefixes"] == [*template["log_sources"]["allowed_prefixes"], "/var/lib/wtmpdb"]
    assert install_script._wtmpdb_prefix(copy.deepcopy(out)) == out  # idempotent
    full = {"log_sources": {"allowed_prefixes": [f"/var/log/{i}" for i in range(8)]}}
    assert install_script._wtmpdb_prefix(copy.deepcopy(full)) == full  # the agent accepts at most 8
    assert install_script._wtmpdb_prefix({"backend": {}}) == {"backend": {}}  # no log_sources: untouched
