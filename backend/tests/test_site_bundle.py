"""Site bundle and installer wrapper."""

import io
import json
import os
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest

from openedr import sitebundle
from openedr.settings import get_settings
from tests.conftest import auth, login, make_tenant, make_user

FIXTURES = Path(__file__).parent / "fixtures" / "agent"
PINS = ["a" * 64, "b" * 64]
CA = b"-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n"
RING = json.dumps({"keys": [{"key_id": "k1", "public_key_hex": "c" * 64}], "revoked_key_ids": []}).encode()


@pytest.fixture
def keyrings(tmp_path):
    for name in sitebundle.KEYRING_FILES:
        (tmp_path / name).write_bytes(RING)
    return tmp_path


def _extract(data: bytes, dest: Path) -> Path:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(dest, filter="data")
    return dest / "openedr-site"


def test_bundle_contains_overlays_anchors_and_tools(keyrings, tmp_path):
    root = _extract(sitebundle.build("https://edr.example.com:9080", PINS, CA, keyrings), tmp_path / "x")
    names = sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())
    assert names == [
        "apply-site.py",
        "etc/agentd-action-keys.json",
        "etc/ca.pem",
        "etc/policy-keys.json",
        "etc/trust/sus-keys.json",
        "install.sh",
        "site/agentd.overlay.json",
        "site/updater.overlay.json",
    ]
    agentd = json.loads((root / "site/agentd.overlay.json").read_text())
    assert agentd["tls"]["spki_pins"] == PINS and agentd["policy"]["enabled"] is True
    assert "AV" in agentd["backend"]["command_app_ids"]


def test_overlay_merges_onto_the_agent_templates(keyrings, tmp_path):
    root = _extract(sitebundle.build("https://edr.example.com:9080", PINS, CA, keyrings), tmp_path / "x")
    out = tmp_path / "etc"
    subprocess.run(["python3", "-I", str(root / "apply-site.py"), str(FIXTURES), str(root), str(out)], check=True)
    agentd = json.loads((out / "agentd.json").read_text())
    template = json.loads((FIXTURES / "agentd.example.json").read_text())
    assert agentd["backend"]["base_url"] == "https://edr.example.com:9080"
    assert (
        agentd["policy"]["enabled"] is True
        and agentd["policy"]["check_interval_secs"] == template["policy"]["check_interval_secs"]
    )  # untouched keys of the agent template survive
    assert agentd["intervals"] == template["intervals"]
    updater = json.loads((out / "updater.json").read_text())
    assert updater["sus_url"] == "https://edr.example.com:9080/sus/catalog.json"
    assert updater["candidates"] == json.loads((FIXTURES / "updater.example.json").read_text())["candidates"]


@pytest.mark.parametrize(
    ("url", "pins", "ca"),
    [
        ("http://edr", PINS, CA),
        ("https://edr/", PINS, CA),
        ("https://edr", ["xyz"], CA),
        ("https://edr", [], CA),
        ("https://edr", PINS, CA + b"-----BEGIN PRIVATE KEY-----"),
        ("https://edr", PINS, b"not a cert"),
    ],
)
def test_bad_inputs_are_refused(keyrings, url, pins, ca):
    with pytest.raises(sitebundle.SiteBundleError):
        sitebundle.build(url, pins, ca, keyrings)


def test_missing_or_bad_keyring_is_refused(keyrings):
    (keyrings / "policy-keys.json").write_text('{"keys": []}')
    with pytest.raises(sitebundle.SiteBundleError):
        sitebundle.build("https://edr", PINS, CA, keyrings)
    (keyrings / "policy-keys.json").unlink()
    with pytest.raises(sitebundle.SiteBundleError, match="export-keyrings"):
        sitebundle.build("https://edr", PINS, CA, keyrings)


def _fake_installer(path: Path, log: Path) -> None:
    path.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$@" > "{log}"\n'
        'while [ $# -gt 0 ]; do if [ "$1" = "--enroll-token-file" ]; then '
        f'stat -c %a "$2" 2>/dev/null >> "{log}.mode" || stat -f %Lp "$2" >> "{log}.mode"; fi; shift; done\n'
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def test_install_script_verifies_the_payload_and_protects_the_token(keyrings, tmp_path):
    root = _extract(sitebundle.build("https://edr.example.com:9080", PINS, CA, keyrings), tmp_path / "x")
    payload = tmp_path / "sensor-spl-3.0.0.tar.gz"
    payload.write_bytes(b"signed payload bytes")
    import hashlib

    sha = hashlib.sha256(payload.read_bytes()).hexdigest()
    key = tmp_path / "release-key.pub"
    key.write_text("ab" * 32)
    token = tmp_path / "token"
    token.write_text("oet_secret")
    log = tmp_path / "args.log"
    installer = tmp_path / "sensor-installer"
    _fake_installer(installer, log)
    env = {**os.environ, "SENSOR_INSTALLER": str(installer)}
    args = [
        "sh",
        str(root / "install.sh"),
        "--payload",
        str(payload),
        "--release-key",
        str(key),
        "--token-file",
        str(token),
        "--group",
        "web servers;rm -rf /",
        "--tag",
        "env:prod",
    ]
    bad = subprocess.run([*args, "--payload-sha256", "0" * 64], env=env, capture_output=True, text=True)
    assert bad.returncode == 3 and not log.exists()
    ok = subprocess.run([*args, "--payload-sha256", sha], env=env, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stderr
    called = log.read_text().split()
    assert called[:5] == ["install", "--payload", str(payload), "--manifest-key", str(key)]
    assert "--start" in called and "env:prod" in called and "webserversrm-rf" in called  # sanitised
    assert (tmp_path / "args.log.mode").read_text().strip() == "600"


def test_site_bundle_endpoint(api, keyrings, tmp_path, monkeypatch):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    assert api.get("/api/site-bundle", headers=auth(token)).status_code == 503  # not configured
    ca = tmp_path / "ca.crt"
    ca.write_bytes(CA)
    s = get_settings()
    monkeypatch.setattr(s, "public_gateway_url", "https://edr.example.com:9080")
    monkeypatch.setattr(s, "spki_pins", PINS)
    monkeypatch.setattr(s, "site_ca_cert_path", str(ca))
    monkeypatch.setattr(s, "keyrings_dir", str(keyrings))
    r = api.get("/api/site-bundle", headers=auth(token))
    assert r.status_code == 200 and r.headers["content-type"] == "application/gzip"
    _, viewer = make_user(tenant, "viewer")
    assert api.get("/api/site-bundle", headers=auth(login(api, viewer))).status_code == 403
