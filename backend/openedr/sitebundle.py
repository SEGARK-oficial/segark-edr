"""Site bundle: what the agent build pipeline and the installer need to point a sensor at this platform.

The agent's signed payload carries its configuration under ``etc/`` (installed into /etc/sensor-spl by
``sensor-installer``), and the owner's decision is that trust anchors and domains are injected at
build time. So the platform does not build or sign agents. It hands the build pipeline:

* ``site/agentd.overlay.json`` and ``site/updater.overlay.json`` — only the site-specific keys,
  merged by ``apply-site.py`` onto the agent's own ``agentd.example.json``/``updater.example.json``
  (the agent's template stays authoritative for everything else);
* ``etc/ca.pem`` and the three public keyrings (``agentd-action-keys.json``, ``policy-keys.json``,
  ``trust/sus-keys.json``) exported by the signer;
* ``install.sh`` — verifies the release payload hash and runs ``sensor-installer install`` with the
  enrollment token in a 0600 file, group and tags;
* with Live Response configured, ``etc/terminal-jwt.pub`` (the public key that verifies the per-session
  terminal JWT) and the agentd ``terminal`` section that enables the ``LiveTerminal`` action
  (docs/features/live-response.md).
"""

import io
import json
import re
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PIN_RE = re.compile(r"^[0-9a-f]{64}$")
COMMAND_APP_IDS = ["LiveQuery", "LiveTerminal", "CORE", "ISOLATION", "AV"]
KEYRING_FILES = {
    "agentd-action-keys.json": "etc/agentd-action-keys.json",
    "policy-keys.json": "etc/policy-keys.json",
    "sus-keys.json": "etc/trust/sus-keys.json",
}

APPLY_SITE = r'''#!/usr/bin/env python3
"""Merge the site overlays onto the agent's own templates (run by the agent build pipeline).
usage: apply-site.py <agent-systemd-dir> <bundle-dir> <out-etc-dir>"""
import json, sys
from pathlib import Path

def merge(base, overlay):
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            merge(base[key], value)
        else:
            base[key] = value
    return base

src, bundle, out = (Path(a) for a in sys.argv[1:4])
out.mkdir(parents=True, exist_ok=True)
for template, overlay, target in (("agentd.example.json", "agentd.overlay.json", "agentd.json"),
                                  ("updater.example.json", "updater.overlay.json", "updater.json")):
    base = json.loads((src / template).read_text())
    merged = merge(base, json.loads((bundle / "site" / overlay).read_text()))
    (out / target).write_text(json.dumps(merged, indent=2) + "\n")
    print(f"wrote {out / target}")
'''

INSTALL_SH = r"""#!/bin/sh
# Install the SEGARK sensor for this platform. Run as root next to the release files.
# usage: ./install.sh --payload <sensor-spl-<ver>.tar.gz> --payload-sha256 <hex> --release-key <release-key.pub>
#                     --token-file <file with the enrollment token> [--group NAME] [--tag key:value]...
set -eu
PAYLOAD=""; SHA=""; KEY=""; TOKEN_FILE=""; INSTALLER="${SENSOR_INSTALLER:-./sensor-installer}"
set -- "$@" --end
EXTRA=""
while [ "$1" != "--end" ]; do
  case "$1" in
    --payload) PAYLOAD=$2; shift 2 ;;
    --payload-sha256) SHA=$2; shift 2 ;;
    --release-key) KEY=$2; shift 2 ;;
    --token-file) TOKEN_FILE=$2; shift 2 ;;
    --group) EXTRA="$EXTRA --group $(printf %s "$2" | tr -cd 'A-Za-z0-9._:@-')"; shift 2 ;;
    --tag) EXTRA="$EXTRA --tag $(printf %s "$2" | tr -cd 'A-Za-z0-9._:@/-')"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
for required in "$PAYLOAD" "$SHA" "$KEY" "$TOKEN_FILE"; do
  [ -n "$required" ] || { echo "missing required option" >&2; exit 2; }
done
printf '%s' "$SHA" | grep -Eq '^[0-9a-f]{64}$' || { echo "--payload-sha256 must be 64 lowercase hex" >&2; exit 2; }
ACTUAL=$(sha256sum "$PAYLOAD" | cut -d' ' -f1)
[ "$ACTUAL" = "$SHA" ] || { echo "payload hash mismatch: refusing to install" >&2; exit 3; }
[ -s "$KEY" ] || { echo "release key missing" >&2; exit 2; }
[ -s "$TOKEN_FILE" ] || { echo "token file missing" >&2; exit 2; }
umask 077
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM
cp "$TOKEN_FILE" "$WORK/enroll.token"
chmod 0600 "$WORK/enroll.token"
# shellcheck disable=SC2086 # EXTRA holds sanitised --group/--tag pairs
"$INSTALLER" install --payload "$PAYLOAD" --manifest-key "$KEY" --enroll-token-file "$WORK/enroll.token" $EXTRA --start
"""


# Live Response (agent crate 05). The relay client is installed by sensor-installer with the other
# binaries; its public JWT key comes from the site files.
TERMINAL_RELAY_BINARY = "/opt/sensor-spl/bin/reverse_terminal"
TERMINAL_KEY_FILE = "/etc/sensor-spl/terminal-jwt.pub"
TERMINAL_KEY_SITE_PATH = "etc/terminal-jwt.pub"
# An idle agentd backs its command poll off from 120 s to 300 s (±10 %, 09 adaptive_poll.rs), longer than
# the session JWT lives (300 s): with Live Response the idle ceiling stays at the 120 s base, so a session
# request is picked up within ~132 s.
TERMINAL_POLL_MAX_S = 120


class SiteBundleError(ValueError):
    pass


@dataclass(frozen=True)
class TerminalSite:
    """Live Response on the hosts: the ES256 public key and the agentd limits (openedr.terminal)."""

    public_key_pem: bytes
    max_session_s: int = 3600
    max_concurrent: int = 2


def terminal_section(pins: list[str], site: TerminalSite) -> dict[str, Any]:
    """The agentd ``terminal`` section (14_agent_daemon/config.rs ``TerminalSection``, deny_unknown_fields).

    * ``--ca`` is the platform CA the agent already trusts and ``--spki-pin`` the primary pin of the
      gateway certificate, which nginx also presents on the relay path (``/terminal/agent/``). Only ONE
      ``--spki-pin``, on purpose: a ``reverse_terminal`` before Onda 4 round 2 refuses the option repeated,
      and the bundle may be applied to such a package. The reserve pin reaches the relay per session instead,
      inside the signed ``LiveTerminal`` payload (``relaySpkiPins``, agent contract §17.3), for agents that
      announce ``tls_pins``;
    * ``--jwt-alg ES256`` with the platform's terminal public key: the relay client refuses a session
      whose token this platform did not sign, or that lives more than 300 s;
    * ``--no-cgroup``: agentd runs with ``ProtectControlGroups=true``, so the client's mandatory
      per-session cgroup under /sys/fs/cgroup cannot be created and every session would fail; the
      launcher still kills the session's whole process group on cancel or timeout.
    """
    if not 30 <= site.max_session_s <= 86400 or not 1 <= site.max_concurrent <= 8:
        raise SiteBundleError("terminal limits out of the agent's ranges (30..86400 s, 1..8 sessions)")
    return {
        "relay_binary": TERMINAL_RELAY_BINARY,
        "fixed_args": [
            "--ca",
            "/etc/sensor-spl/ca.pem",
            "--jwt-key",
            TERMINAL_KEY_FILE,
            "--jwt-alg",
            "ES256",
            "--spki-pin",
            pins[0],
            "--no-cgroup",
        ],
        "max_concurrent": site.max_concurrent,
        "max_duration_secs": site.max_session_s,
    }


def overlays(
    gateway_url: str, pins: list[str], terminal: TerminalSite | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not gateway_url.startswith("https://") or gateway_url.endswith("/"):
        raise SiteBundleError("gateway URL must be https://host[:port] without a trailing slash")
    if not 1 <= len(pins) <= 8 or any(not PIN_RE.match(p) for p in pins):
        raise SiteBundleError("give 1 to 8 SPKI pins (64 lowercase hex), primary and reserve")
    agentd: dict[str, Any] = {
        "backend": {"base_url": gateway_url, "command_app_ids": COMMAND_APP_IDS},
        "tls": {"ca_bundle": "/etc/sensor-spl/ca.pem", "spki_pins": pins},
        "paths": {"action_keys_file": "/etc/sensor-spl/agentd-action-keys.json"},
        "policy": {"enabled": True, "keys_file": "/etc/sensor-spl/policy-keys.json"},
    }
    if terminal is not None:
        agentd["terminal"] = terminal_section(pins, terminal)
        agentd["intervals"] = {"command_poll_max_secs": TERMINAL_POLL_MAX_S}
    updater = {
        "sus_url": f"{gateway_url}/sus/catalog.json",
        "cdn_url": f"{gateway_url}/pkg",
        "sus_keys_file": "/etc/sensor-spl/trust/sus-keys.json",
        "tls_ca_pem": ["/etc/sensor-spl/ca.pem"],
    }
    return agentd, updater


def _check_keyring(name: str, raw: bytes) -> None:
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise SiteBundleError(f"{name} is not JSON") from exc
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not keys or set(doc) - {"keys", "revoked_key_ids"}:
        raise SiteBundleError(f"{name} must be {{keys, revoked_key_ids}} with at least one key")
    for key in keys:
        if set(key) != {"key_id", "public_key_hex"} or not PIN_RE.match(key["public_key_hex"]):
            raise SiteBundleError(f"{name} has an invalid key entry")


def site_files(
    gateway_url: str, pins: list[str], ca_pem: bytes, keyrings_dir: Path, terminal: TerminalSite | None = None
) -> dict[str, tuple[bytes, int]]:
    """Every file a host needs from this platform, as ``{relative path: (content, mode)}``: the
    overlays, the CA, the public keyrings and, with Live Response (``terminal``), the terminal JWT
    public key. The site bundle and the thin installer both use it."""
    agentd, updater = overlays(gateway_url, pins, terminal)
    if b"BEGIN CERTIFICATE" not in ca_pem or b"PRIVATE KEY" in ca_pem:
        raise SiteBundleError("CA file must be a public certificate")
    files: dict[str, tuple[bytes, int]] = {
        "site/agentd.overlay.json": (json.dumps(agentd, indent=2).encode(), 0o644),
        "site/updater.overlay.json": (json.dumps(updater, indent=2).encode(), 0o644),
        "etc/ca.pem": (ca_pem, 0o644),
    }
    if terminal is not None:
        pem = terminal.public_key_pem
        if not pem.startswith(b"-----BEGIN PUBLIC KEY-----") or b"PRIVATE" in pem:
            raise SiteBundleError("the terminal key in the site files must be a PUBLIC KEY PEM")
        files[TERMINAL_KEY_SITE_PATH] = (pem, 0o644)
    for source, target in KEYRING_FILES.items():
        path = keyrings_dir / source
        if not path.is_file():
            raise SiteBundleError(f"missing {source}: run `openedr-signer export-keyrings` first")
        raw = path.read_bytes()
        _check_keyring(source, raw)
        files[target] = (raw, 0o644)
    return files


def build(
    gateway_url: str, pins: list[str], ca_pem: bytes, keyrings_dir: Path, terminal: TerminalSite | None = None
) -> bytes:
    files = site_files(gateway_url, pins, ca_pem, keyrings_dir, terminal)
    files["apply-site.py"] = (APPLY_SITE.encode(), 0o755)
    files["install.sh"] = (INSTALL_SH.encode(), 0o755)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name in sorted(files):
            data, mode = files[name]
            info = tarfile.TarInfo(f"openedr-site/{name}")
            info.size, info.mode, info.mtime = len(data), mode, int(time.time())
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()
