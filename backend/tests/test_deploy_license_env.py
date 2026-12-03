"""deploy/docker-compose.yml: every service that verifies the stored license reads the same license settings.

The license is verified offline, in each process, with that process's keyring (``licensing.keyring``): the API shows
it in the console, the gateway admits new endpoints with it (``seats.capacity`` at ``POST /enroll`` and in the
installer preflight) and release-sync decides with it which releases it may import
(``licensing.import_authorization``). An extra issuer key (rotation through ``.env``) that reached only the API made
the console show the license as valid while ``/enroll`` answered ``409 license_required``."""

import json
import re
import time
from pathlib import Path
from typing import Any

import jwt
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from openedr import licensing
from openedr.settings import Settings, get_settings

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy/docker-compose.yml"
E2E = ROOT / "e2e/compose.e2e.yml"

# The processes that verify the stored license, by the module their command runs.
LICENSE_READERS = {
    "openedr.api.app": "api",
    "openedr.gateway.app": "gateway",
    "openedr.release_sync": "release-sync",
    "openedr.intel.feed": "intel-feed",  # the feed's download credential (SEGARK Labs phase 2, C10)
}
# Who reads which license setting (the code paths are in the module docstring).
READS = {
    "OPENEDR_LICENSE_PUBLIC_KEYS": {"api", "gateway", "release-sync", "intel-feed"},
    # the console view and the import authorization (release-sync, and the feed's credential)
    "OPENEDR_MAINTENANCE_PUBLIC_KEYS": {"api", "release-sync", "intel-feed"},
    "OPENEDR_LICENSE_SIGNUP_URL": {"api", "release-sync"},  # the console banner and the importer's message
    "OPENEDR_ENROLL_RETRY_WINDOW_S": {"gateway"},  # POST /enroll, lost-answer retry
}

_VAR = re.compile(r"\$\{([A-Z0-9_]+)(?:(:?[-?])([^}]*))?\}")


def _services(*files: Path) -> dict[str, dict[str, Any]]:
    """The services of ``files`` merged like ``docker compose -f a -f b``: environment maps merge key by key."""
    out: dict[str, dict[str, Any]] = {}
    for path in files:
        for name, svc in (yaml.safe_load(path.read_text()).get("services") or {}).items():
            merged = out.setdefault(name, {"environment": {}})
            for key, value in (svc or {}).items():
                if key == "environment":
                    merged["environment"].update(value or {})
                else:
                    merged[key] = value
    return out


def _interpolate(value: Any, env: dict[str, str]) -> str:
    def one(m: re.Match[str]) -> str:
        name, op, arg = m.group(1), m.group(2), m.group(3) or ""
        got = env.get(name)
        if op and op.startswith(":"):
            got = got or None
        if got is not None:
            return got
        return "set-in-test" if op and op.endswith("?") else arg

    return _VAR.sub(one, str(value))


def _readers(services: dict[str, dict[str, Any]]) -> dict[str, str]:
    found = {}
    for name, svc in services.items():
        command = " ".join(svc.get("command") or [])
        for module, expected in LICENSE_READERS.items():
            if module in command:
                found[expected] = name
    return found


@pytest.mark.parametrize("files", [(DEPLOY,), (DEPLOY, E2E)], ids=["deploy", "deploy+e2e"])
def test_every_service_that_verifies_the_license_gets_the_license_settings(files):
    services = _services(*files)
    readers = _readers(services)
    assert readers == {v: v for v in LICENSE_READERS.values()}, readers  # the service names this test assumes
    for var, who in READS.items():
        for service in who:
            env = services[service]["environment"]
            assert var in env, f"{service} does not get {var}"
            ref = _VAR.fullmatch(str(env[var]))
            assert ref is not None and ref.group(1) == var, (service, env[var])
        # Same default everywhere: a value left out of .env means the same in every process.
        defaults = {_interpolate(services[s]["environment"][var], {}) for s in who}
        assert len(defaults) == 1, (var, defaults)


def _pem(sk: Ed25519PrivateKey) -> str:
    return (
        sk.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


@pytest.mark.parametrize("files", [(DEPLOY,), (DEPLOY, E2E)], ids=["deploy", "deploy+e2e"])
def test_a_rotated_issuer_key_in_env_reaches_the_gateway_and_release_sync(files):
    """The finding of the docs screenshots (PR #92): with a second issuer key in .env, the license it signs must be
    verifiable by each of the three processes, not only by the API."""
    sk = Ed25519PrivateKey.generate()
    kid = "segark-rotated-2027"
    now = int(time.time())
    token = jwt.encode(
        {"sub": "cus_rotation", "plan": "edr_free", "product": "edr", "seats": 50, "iat": now, "exp": now + 86400},
        sk,
        algorithm="EdDSA",
        headers={"kid": kid},
    )
    dotenv = {"OPENEDR_LICENSE_PUBLIC_KEYS": json.dumps({kid: _pem(sk)})}
    services = _services(*files)
    base = {"database_url": get_settings().database_url, "environment": "test"}
    for service in READS["OPENEDR_LICENSE_PUBLIC_KEYS"]:
        env = services[service]["environment"]
        s = Settings(**base, license_public_keys=_interpolate(env["OPENEDR_LICENSE_PUBLIC_KEYS"], dotenv))
        lic = licensing.verify(token, keys=licensing.keyring(s))
        assert lic.kid == kid, service
        assert licensing.entitlement(lic).seats == 50, service
