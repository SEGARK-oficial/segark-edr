"""Full installer (docs/features/agent-releases.md): GET /api/install-links/{id}/full-installer returns
the install script with both architectures' signed payloads appended after a marker. It is run here
like the thin script (fake curl/uname/getconf, a fake sensor-installer inside real signed payloads)."""

import asyncio
import os
import re
import subprocess
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select

from openedr import audit
from openedr.agent_release import release_dir
from openedr.api import routes_install
from openedr.credentials import hash_credential
from openedr.db import session_scope
from openedr.install_script import PAYLOADS_MARKER
from openedr.models import InstallGrant, InstallLink
from openedr.settings import get_settings
from tests.conftest import auth, enroll, make_enrollment_token
from tests.release_helpers import GATEWAY
from tests.test_installer import (
    FAKE_CURL,
    FAKE_GETCONF,
    FAKE_UNAME,
    GRANT_RE,
    _audit,
    _link,
    _people,
    _release,
    _shell_ok,
)

MARKER = f"\n{PAYLOADS_MARKER}\n".encode()


def _download(api, admin: str, link_id: str):
    return api.get(f"/api/install-links/{link_id}/full-installer", headers=auth(admin))


@pytest.fixture
def full(api, gw, site):
    """A tenant with an aarch64 and an x86_64 release, a link, and its full installer on disk."""
    tenant, t = _people(api)
    arm, arm_path = _release(api, site, t["platform"], arch="aarch64")
    x86, x86_path = _release(api, site, t["platform"], arch="x86_64", extra={"etc/rules.yaml": (b"r: 1\n", 0o644)})
    link = _link(api, t["admin"], make_enrollment_token(tenant), max_uses=3)
    r = _download(api, t["admin"], link["id"])
    assert r.status_code == 200, r.text
    path = site["tmp"] / "openedr-install-full.sh"
    path.write_bytes(r.content)
    fake = site["tmp"] / "fakebin"
    fake.mkdir()
    # getent: the test gateway's name (edr.example.com) never resolves, whatever the runner's DNS answers
    # (some resolvers answer every name), so isolation is dropped exactly as on a host without that name.
    fake_getent = "#!/bin/sh\nexit 2\n"
    for name, body in (("curl", FAKE_CURL), ("uname", FAKE_UNAME), ("getconf", FAKE_GETCONF), ("getent", fake_getent)):
        (fake / name).write_text(body)
        (fake / name).chmod(0o755)
    work = site["tmp"] / "tmp"
    work.mkdir()

    def run(*args: str, script: Path = path, **env: str) -> subprocess.CompletedProcess[str]:
        environ = {
            **os.environ,
            "PATH": f"{fake}:{os.environ['PATH']}",
            "TMPDIR": str(work),
            "FAKE_LOG": str(site["tmp"] / "installer.log"),
            "FAKE_CURL_LOG": str(site["tmp"] / "curl.log"),
            "FAKE_PAYLOAD": "/nonexistent",  # nothing may be downloaded
            **env,
        }
        for f in site["tmp"].glob("*.log*"):
            f.unlink()
        return subprocess.run(["sh", str(script), *args], env=environ, capture_output=True, text=True, timeout=60)

    return {
        "run": run,
        "response": r,
        "path": path,
        "tmp": site["tmp"],
        "work": work,
        "t": t,
        "tenant": tenant,
        "link": link,
        "arm": (arm, arm_path),
        "x86": (x86, x86_path),
        "pub": site["pub"],
    }


def test_the_full_installer_carries_both_payloads_intact_and_a_single_use_grant(full, gw):
    body: bytes = full["response"].content
    header, sep, archive = body.partition(MARKER)
    assert sep and header.startswith(b"#!/bin/sh\n")
    (arm, arm_path), (x86, x86_path) = full["arm"], full["x86"]
    # Payloads in arch order, byte for byte the signed files, at the offsets the script embeds.
    assert archive == arm_path.read_bytes() + x86_path.read_bytes()
    text = header.decode()
    offset = int(re.search(r"^ARCHIVE_OFFSET=(\d+)$", text, re.M).group(1))
    assert offset == len(header) + len(MARKER) and body[offset:] == archive
    assert int(re.search(r"^ARCHIVE_SIZE=(\d+)$", text, re.M).group(1)) == len(archive)
    assert f"REL_SHA256='{arm['sha256']}'" in text and f"REL_SHA256='{x86['sha256']}'" in text
    assert "REL_OFFSET=0 ;;" in text and f"REL_OFFSET={arm['size']} ;;" in text
    assert text.count("REL_HAS_AV=0") == 2  # neither payload ships antimalware (agent W1.7)
    r = full["response"]
    assert r.headers["content-length"] == str(len(body)) and r.headers["cache-control"] == "no-store"
    assert r.headers["content-disposition"].startswith('attachment; filename="openedr-install-full-')
    # The same site block as the thin script, and its own single-use grant bound to the link.
    assert "MIIBfakeCAcert" in text and f"GATEWAY='{GATEWAY}'" in text and "agentd.json" in text
    grant = GRANT_RE.search(text).group(1)
    with session_scope() as db:
        row = db.execute(select(InstallGrant).where(InstallGrant.token_hash == hash_credential(grant))).scalar_one()
        assert str(row.link_id) == full["link"]["id"] and row.used_at is None
        assert db.get(InstallLink, uuid.UUID(full["link"]["id"])).uses == 1
    for forbidden in (" -k ", "--insecure", "| sh", full["link"]["url"].rsplit("/", 1)[1]):
        assert forbidden not in text
    event = _audit("install_link.full_download", full["link"]["id"])[-1]
    assert event.actor_type == "user" and event.detail["grant"] == str(row.id)
    assert event.detail["releases"] == [f"{arm['version']}/aarch64", f"{x86['version']}/x86_64"]
    # The sh part is valid POSIX sh (shellcheck when installed); the binary part is never parsed.
    _shell_ok(text + "\n", full["tmp"])  # everything up to the marker line, which is data
    assert text.rstrip().endswith("exit 0")
    # The grant registers one host with the platform, like the thin script's.
    assert gw.get(f"/install/check/{row.id}").status_code == 200
    enroll(gw, grant)
    assert gw.get(f"/install/check/{row.id}").status_code == 404


@pytest.mark.parametrize("arch", ["aarch64", "x86_64"])
def test_the_full_installer_installs_without_downloading(full, arch):
    root = full["tmp"] / "root"
    r = full["run"]("--root", str(root), "--no-wait", FAKE_ARCH=arch)
    assert r.returncode == 0, r.stderr + r.stdout
    release = full["arm" if arch == "aarch64" else "x86"][0]
    assert f"SHA-256 do pacote conferido: {release['sha256']}" in r.stdout
    assert "plataforma acessível e credencial de registro válida" in r.stdout
    assert not (full["tmp"] / "curl.log").exists()  # no payload download, only the platform check
    check = (full["tmp"] / "curl.log.check").read_text().split("\n")
    assert "--pinnedpubkey" in check and check[-2].startswith(f"{GATEWAY}/install/check/")
    args = (full["tmp"] / "installer.log").read_text().split("\n")
    assert args[:5] == ["install", "--payload", args[2], "--manifest-key", full["pub"]]
    components = args[args.index("--components") + 1]
    assert components == ("sensor,onaccess" if arch == "x86_64" else "onaccess")  # x86_64 ships rules.yaml
    assert (full["tmp"] / "installer.log.token").read_text().startswith("oeg_")
    assert (root / "etc/sensor-spl/agentd.json").exists()
    assert list(full["work"].iterdir()) == []


def test_the_full_installer_has_the_degraded_mode_and_the_kernel_messages(full):
    root = str(full["tmp"] / "root")
    r = full["run"]("--root", root, "--no-wait", FAKE_RC="38")
    assert r.returncode == 38 and "não tem o mínimo do sensor eBPF" in r.stderr and "--allow-degraded" in r.stderr
    assert "--allow-degraded" not in (full["tmp"] / "installer.log").read_text().split("\n")
    r = full["run"]("--root", root, "--no-wait", FAKE_RC="39")
    assert r.returncode == 39 and "não tem BTF" in r.stderr
    r = full["run"]("--root", root, "--no-wait", "--force", OPENEDR_ALLOW_DEGRADED="1")
    assert r.returncode == 0 and "--allow-degraded" in (full["tmp"] / "installer.log").read_text().split("\n")
    r = full["run"]("--root", root, "--no-wait", "--force", "--allow-degraded")
    assert r.returncode == 0 and "--allow-degraded" in (full["tmp"] / "installer.log").read_text().split("\n")
    assert list(full["work"].iterdir()) == []


def test_the_full_installer_registers_later_when_the_platform_is_unreachable(full):
    root = full["tmp"] / "root"
    r = full["run"]("--root", str(root), "--no-wait", FAKE_CHECK_RC="7")
    assert r.returncode == 0 and "plataforma inacessível agora: conexão recusada" in r.stderr, r.stderr
    assert "se registra quando alcançar" in r.stderr and (full["tmp"] / "installer.log").exists()
    r = full["run"]("--root", str(root), "--no-wait", "--force", "--offline")
    assert r.returncode == 0 and "--offline" in r.stdout and not (full["tmp"] / "curl.log.check").exists()


def test_the_full_installer_stops_when_the_platform_refuses_its_credential(full):
    r = full["run"]("--root", str(full["tmp"] / "root"), "--no-wait", FAKE_CHECK_RC="22", FAKE_CHECK_CODE="404")
    assert r.returncode == 28 and "recusou a credencial" in r.stderr
    assert not (full["tmp"] / "installer.log").exists()


def test_a_truncated_or_altered_full_installer_is_refused(full):
    data = full["path"].read_bytes()
    short = full["tmp"] / "short.sh"
    short.write_bytes(data[:-10])
    r = full["run"]("--root", str(full["tmp"] / "root"), "--no-wait", script=short)
    assert r.returncode == 13 and "truncado" in r.stderr
    flipped = full["tmp"] / "flipped.sh"
    flipped.write_bytes(data[:-10] + bytes([data[-10] ^ 1]) + data[-9:])  # inside the x86_64 payload
    r = full["run"]("--root", str(full["tmp"] / "root"), "--no-wait", script=flipped, FAKE_ARCH="x86_64")
    assert r.returncode == 13 and "SHA-256 do pacote divergente" in r.stderr
    assert not (full["tmp"] / "installer.log").exists()
    r = full["run"]("--root", str(full["tmp"] / "root"), "--no-wait", FAKE_ARCH="riscv64")
    assert r.returncode == 9 and "arquitetura não suportada" in r.stderr


def test_full_installer_access_rules(api, full, site):
    t = full["t"]
    link_id = full["link"]["id"]
    for role in ("viewer", "analyst", "responder"):
        assert _download(api, t[role], link_id).status_code == 403, role
    _, other = _people(api)
    assert _download(api, other["admin"], link_id).status_code == 404  # another tenant's link
    assert _download(api, t["admin"], str(uuid.uuid4())).status_code == 404
    # Each download is a use of the link (max_uses 3: the fixture used one).
    assert _download(api, t["admin"], link_id).status_code == 200
    assert _download(api, t["admin"], link_id).status_code == 200
    exhausted = _download(api, t["admin"], link_id)
    assert exhausted.status_code == 409 and "exhausted" in exhausted.json()["error"]["message"]
    fresh = _link(api, t["admin"], make_enrollment_token(full["tenant"]))
    api.post(f"/api/install-links/{fresh['id']}/revoke", headers=auth(t["admin"]))
    assert _download(api, t["admin"], fresh["id"]).status_code == 409
    # A payload file that disappeared (pruned, lost volume) is reported, nothing is minted.
    live = _link(api, t["admin"], make_enrollment_token(full["tenant"]))
    (release_dir(Path(get_settings().package_dir)) / f"{full['arm'][0]['sha256']}.tar.gz").unlink()
    missing = _download(api, t["admin"], live["id"])
    assert missing.status_code == 409 and "missing" in missing.json()["error"]["message"]
    with session_scope() as db:
        assert db.get(InstallLink, uuid.UUID(live["id"])).uses == 0


def test_the_payloads_are_opened_before_the_use_is_counted_and_stream_even_if_pruned(api, full, monkeypatch):
    """A prune or withdrawal that deletes a payload file after the grant is committed must not truncate
    the stream: the files are open before anything is committed (an unlinked open file keeps its bytes)."""
    t, (arm, arm_path), (x86, x86_path) = full["t"], full["arm"], full["x86"]
    expected = arm_path.read_bytes() + x86_path.read_bytes()
    stored = [release_dir(Path(get_settings().package_dir)) / f"{r['sha256']}.tar.gz" for r in (arm, x86)]
    original = audit.record

    def record_then_prune(db, **kw):  # runs inside the request, just before the commit
        original(db, **kw)
        if kw.get("action") == "install_link.full_download":
            for path in stored:
                path.unlink()

    monkeypatch.setattr(audit, "record", record_then_prune)
    link = _link(api, t["admin"], make_enrollment_token(full["tenant"]))
    r = _download(api, t["admin"], link["id"])
    assert r.status_code == 200 and not any(p.exists() for p in stored)
    assert r.content.partition(MARKER)[2] == expected
    assert r.headers["content-length"] == str(len(r.content))


def test_an_unreadable_payload_is_reported_before_the_use_is_counted(api, full):
    t = full["t"]
    link = _link(api, t["admin"], make_enrollment_token(full["tenant"]))
    path = release_dir(Path(get_settings().package_dir)) / f"{full['x86'][0]['sha256']}.tar.gz"
    path.chmod(0)
    try:
        if os.access(path, os.R_OK):
            pytest.skip("running as root: permissions do not stop the read")
        r = _download(api, t["admin"], link["id"])
    finally:
        path.chmod(0o644)
    assert r.status_code == 409 and r.json()["error"]["code"] == "not_ready", r.text
    with session_scope() as db:
        assert db.get(InstallLink, uuid.UUID(link["id"])).uses == 0
        assert not db.execute(select(InstallGrant).where(InstallGrant.link_id == uuid.UUID(link["id"]))).first()


def test_the_payload_handles_are_closed_when_the_response_ends(api, full, monkeypatch):
    opened: list = []
    real = routes_install._open_payloads

    def tracking(chosen):
        handles = real(chosen)
        opened.extend(handles)
        return handles

    monkeypatch.setattr(routes_install, "_open_payloads", tracking)
    link = _link(api, full["t"]["admin"], make_enrollment_token(full["tenant"]))
    assert _download(api, full["t"]["admin"], link["id"]).status_code == 200
    assert len(opened) == 2 and all(fh.closed for fh in opened)


def test_the_payload_handles_are_closed_when_the_client_goes_away(full):
    handles = [full["arm"][1].open("rb"), full["x86"][1].open("rb")]
    response = routes_install.PayloadStream(b"#!/bin/sh\n", handles, headers={"Content-Length": "1"})
    sent: list[dict] = []
    gone = asyncio.Event()

    async def receive():
        await gone.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.body":
            gone.set()  # the client disconnects after the first chunk
            await asyncio.sleep(1)

    asyncio.run(response({"type": "http", "asgi": {"spec_version": "2.0"}}, receive, send))
    assert any(m["type"] == "http.response.body" for m in sent)
    assert not any(m.get("more_body") is False for m in sent)  # cut short
    assert all(fh.closed for fh in handles)
    # ASGI 2.4 servers report the disconnect as an OSError from send instead.
    handles = [full["arm"][1].open("rb")]
    response = routes_install.PayloadStream(b"#!/bin/sh\n", handles, headers={"Content-Length": "1"})

    async def broken(message):
        if message["type"] == "http.response.body":
            raise OSError("client gone")

    with pytest.raises(Exception):  # noqa: B017 - starlette's ClientDisconnect
        asyncio.run(response({"type": "http", "asgi": {"spec_version": "2.4"}}, receive, broken))
    assert all(fh.closed for fh in handles)
