# ruff: noqa: E501 - the embedded POSIX sh script keeps its long lines readable
"""Thin installer: the POSIX sh script a host downloads from ``GET /install/<secret>.sh`` (agent port).

One command on the host (docs/features/installer.md) fetches this script over TLS that is verified
against the site CA AND pinned to the gateway's SPKI (never ``curl -k``). The script then:

1. preflight: Linux, root, PID 1 = systemd, tools, architecture (supported, and with a release here),
   glibc >= 2.17 (refused when older), kernel >= 5.8 (warning), disk; then checks that the platform is
   reachable and the script's credential still usable (``GET /install/check/<grant id>``) before any
   large download, with a diagnosis (DNS, refused, timeout, TLS, pin, expired link);
2. downloads the signed agent payload for the host architecture over the same verified, pinned TLS;
3. checks the payload SHA-256 embedded here, extracts ``bin/sensor-installer``, checks its SHA-256
   (taken from the signed manifest at upload) and, when OpenSSL can, the manifest's Ed25519 signature
   before running anything from the payload;
4. writes the site files (``sitebundle.site_files``: CA, keyrings) and the agent's own configuration
   templates merged with the site overlays, plus ``isolation.json`` and an empty ``reputation.txt``;
5. runs the payload's ``sensor-installer install --manifest-key <release key> --enroll-token-file
   <0600 file> --components ... --start`` (the installer verifies the signature and every file again);
6. removes the credential file, waits for the enrollment and prints a summary.

The script carries a single-use enrollment credential (an install grant, see models.InstallGrant),
never the enrollment token itself, which is stored only as a digest.

``render_full`` produces the FULL installer (docs/features/agent-releases.md): the same script with
both architectures' payloads appended, intact, after a marker line. It extracts its own payload
instead of downloading it, verifies it the same way and still registers with the platform, with the
same kind of single-use grant; the platform check is advisory there (the agent registers later).
"""

import base64
import copy
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from importlib import resources
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from openedr import sitebundle, terminal
from openedr.settings import Settings

GATEWAY_RE = re.compile(
    r"^https://(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$"
)
PEM_LINE_RE = re.compile(r"^(?:-----(?:BEGIN|END) CERTIFICATE-----|[A-Za-z0-9+/=]{1,76})$")
GRANT_PREFIX = "oeg"
LINK_PREFIX = "oil"
SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
# Optional components of `sensor-installer --components` (12_installer_bootstrap/site.rs COMPONENTS).
COMPONENTS_ORDER = ("sensor", "onaccess", "antimalware", "isolation")
# Updater candidates kept from the agent template: the LAN cache and relay entries are placeholders
# (pin 1111..., a CA file that does not exist) and would survive a plain merge.
UPDATER_CANDIDATE_KINDS = ("proxy", "direct")
# Where the site files put the platform's update keyring and the optional SDD3 anchors (/etc/sensor-spl).
SUS_KEYS_FILE = "/etc/sensor-spl/trust/sus-keys.json"
ANCHORS_FILE = "/etc/sensor-spl/trust/anchors.pem"
# The updater's catalog cache must expire before the next hourly run, so every run revalidates (agent
# F12 §1: with 6 h the catalog was served from disk for up to 6 h without touching the network).
MAX_SUS_CACHE_TTL_SECS = 3300


class InstallerNotReady(ValueError):
    """The platform cannot produce an install script yet (missing configuration or release)."""


@dataclass
class ReleaseRef:
    arch: str
    version: str
    sha256: str
    size: int
    installer_sha256: str
    release_key: str
    mode: str
    has_rules: bool
    # Agent W1.7: the payload ships etc-av/av-engine.json and etc-av/av-content-keys.json (antimalware
    # enabled at install) and the label of its initial content (``7000``; empty without content).
    has_av: bool = False
    av_content: str = ""


@dataclass
class Site:
    gateway_url: str
    host: str
    port: int
    pins: list[str]
    ca_pem: str
    files: dict[str, tuple[bytes, int]]
    agentd: dict[str, Any]
    updater: dict[str, Any]
    supervisor: dict[str, Any]
    anchors_pem: str | None
    management_cidrs: list[str] = field(default_factory=list)

    def updater_for(self, arch: str, ring: str | None = None) -> dict[str, Any]:
        """The host's ``updater.json``: the agent template merged with the site overlay, following the
        platform's Ed25519 catalog of the host's architecture (docs/features/updates.md), trusting the
        platform's update keyring (``sus_keys_file``). ``trust_anchors_pem`` (SDD3 X.509) is kept only
        when this platform has SDD3 anchors: the Ed25519 catalog never needs them.

        ``ring`` (contract §16): the host's release ring when it is not the default one (its link's group is
        assigned to a ring): ``/sus/agent/<arch>/<ring>/catalog.json``. Without it, the ring-less URL (the
        default ring), which every agent version understands. An agent from §16 on then follows the ring of
        its policy (``updating``)."""
        doc = copy.deepcopy(self.updater)
        middle = f"{ring}/" if ring else ""
        doc["sus_url"] = f"{self.gateway_url}/sus/agent/{arch}/{middle}catalog.json"
        doc["cdn_url"] = f"{self.gateway_url}/pkg"
        doc["sus_keys_file"] = SUS_KEYS_FILE
        if self.anchors_pem:
            doc["trust_anchors_pem"] = [ANCHORS_FILE]
        else:
            doc.pop("trust_anchors_pem", None)
        return doc


# ----------------------------------------------------------------------------- inputs


def _template(name: str) -> dict[str, Any]:
    raw = resources.files("openedr.data").joinpath("agent", name).read_text()
    doc: dict[str, Any] = json.loads(raw)
    return doc


def merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Same merge as the site bundle's apply-site.py: dicts recursively, anything else replaced."""
    out = copy.deepcopy(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _fix_schedule(updater: dict[str, Any]) -> dict[str, Any]:
    """Agent F12 §1 (Onda 4 fix), applied to the pinned **template** before the site overlay is merged (so a
    value the overlay sets wins): the template's ``window`` (01–06 UTC) never met the old timer
    (00/06/12/18 UTC), so no host updated; the agent now takes the product schedule from the policy
    (chunk ``updating``) and the template's ``window`` is not written. The template's catalog cache is
    brought below the hourly timer (at most ``MAX_SUS_CACHE_TTL_SECS``)."""
    updater.pop("window", None)
    ttl = updater.get("sus_cache_ttl_secs")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 0 <= ttl <= MAX_SUS_CACHE_TTL_SECS:
        updater["sus_cache_ttl_secs"] = MAX_SUS_CACHE_TTL_SECS
    return updater


def _journal_default(agentd: dict[str, Any]) -> dict[str, Any]:
    """Agent contract §12.3 (Onda 4), applied to the pinned **template** before the site overlay is merged
    (a value the overlay sets wins): the template writes ``log_sources.journal.enabled: false``, which would
    keep the journal off on journald-only hosts (Debian 12+, Proxmox VE 8+: no auth.log, so no login is
    collected). Drop the explicit ``false`` and let the agent decide: an agent from Onda 4 on reads the
    absent key as ``"auto"`` (on only when no syslog text file exists), an older one as ``false``, so the
    same file is valid for every release the platform may serve. Since 3.3.0-dev.889 the agent's ``auto`` turns
    the journal on when no authentication file (``auth.log``, ``secure``) is *readable* by it, so the RHEL family
    (``secure`` is ``root:root 0600``) collects logins through the journal too."""
    journal = agentd.get("log_sources", {}).get("journal")
    if isinstance(journal, dict) and journal.get("enabled") is False:
        del journal["enabled"]
    return agentd


WTMPDB_PREFIX = "/var/lib/wtmpdb"


def _wtmpdb_prefix(agentd: dict[str, Any]) -> dict[str, Any]:
    """Agent ``LOG_SOURCES.md`` (wtmpdb), applied to the pinned **template** before the site overlay is merged:
    the template's ``log_sources.allowed_prefixes`` predates the wtmpdb source, so on Debian 13 / Ubuntu >= 25.04
    (``/var/lib/wtmpdb/wtmp.db`` replaces ``wtmp``) the agent never read the login history, and on every other
    distribution an agent up to 3.3.0-dev.888 reported the source as inactive (lab, 2026-12-11). The prefix is
    added when the list exists, lacks it and has room (the agent accepts 1 to 8 prefixes)."""
    prefixes = agentd.get("log_sources", {}).get("allowed_prefixes")
    if isinstance(prefixes, list) and WTMPDB_PREFIX not in prefixes and len(prefixes) < 8:
        prefixes.append(WTMPDB_PREFIX)
    return agentd


def pin_b64(pin_hex: str) -> str:
    """``tls.spki_pins`` (hex SHA-256 of the SPKI DER) in the curl/wget ``--pinnedpubkey`` form."""
    return "sha256//" + base64.b64encode(bytes.fromhex(pin_hex)).decode()


def curl_pins(pins: list[str]) -> str:
    return ";".join(pin_b64(p) for p in pins)


def _ca_lines(ca_pem: bytes) -> str:
    text = ca_pem.decode("ascii", errors="strict").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or any(not PEM_LINE_RE.match(line) for line in lines):
        raise InstallerNotReady("the site CA must be PEM certificates only")
    return "\n".join(lines) + "\n"


def _anchors(path: str | None) -> str | None:
    if not path:
        return None
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return None
    if b"BEGIN CERTIFICATE" not in raw or b"PRIVATE KEY" in raw:
        return None
    try:
        return _ca_lines(raw)
    except (InstallerNotReady, UnicodeDecodeError):
        return None


def build_site(settings: Settings) -> Site:
    """Everything the script needs from this platform's configuration (raises InstallerNotReady)."""
    url = settings.public_gateway_url
    if not url:
        raise InstallerNotReady("OPENEDR_PUBLIC_GATEWAY_URL is not set")
    if not GATEWAY_RE.match(url):
        raise InstallerNotReady("OPENEDR_PUBLIC_GATEWAY_URL must be https://host[:port]")
    try:
        ca_raw = Path(settings.site_ca_cert_path).read_bytes()
    except OSError as exc:
        raise InstallerNotReady(f"site CA unreadable: {settings.site_ca_cert_path}") from exc
    try:
        live_response = terminal.site_terminal()  # agentd `terminal` section + public key, when configured
        files = sitebundle.site_files(url, settings.spki_pins, ca_raw, Path(settings.keyrings_dir), live_response)
        agentd_overlay, updater_overlay = sitebundle.overlays(url, settings.spki_pins, live_response)
        ca_pem = _ca_lines(ca_raw)
    except (sitebundle.SiteBundleError, UnicodeDecodeError) as exc:
        raise InstallerNotReady(str(exc)) from exc
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or 443
    # The Onda 4 fixes go to the templates; the site overlay is merged on top and wins.
    updater = merge(_fix_schedule(_template("updater.example.json")), updater_overlay)
    updater["candidates"] = [c for c in updater.get("candidates", []) if c.get("kind") in UPDATER_CANDIDATE_KINDS]
    cidrs = list(settings.isolation_management_cidrs)
    if not cidrs:
        try:
            addr = ip_address(host)
            cidrs = [str(ip_network(f"{addr}/{addr.max_prefixlen}"))]
        except ValueError:
            cidrs = []  # a host name: resolved on the host by the script
    return Site(
        gateway_url=url,
        host=host,
        port=port,
        pins=list(settings.spki_pins),
        ca_pem=ca_pem,
        files=files,
        agentd=merge(_wtmpdb_prefix(_journal_default(_template("agentd.example.json"))), agentd_overlay),
        updater=updater,
        supervisor=_template("supervisor.example.json"),
        anchors_pem=_anchors(settings.update_trust_anchors_path),
        management_cidrs=cidrs,
    )


# ----------------------------------------------------------------------------- readiness


def gaps(site: Site | None, problem: str | None, releases: list[ReleaseRef], release_keys: int) -> list[dict[str, str]]:
    """What stops or limits the thin installer, for the console (code, severity, English message)."""
    out: list[dict[str, str]] = []
    if site is None:
        out.append({"code": "site_not_configured", "severity": "blocking", "message": problem or "not configured"})
    if not releases:
        out.append(
            {
                "code": "no_release",
                "severity": "blocking",
                "message": "no active agent release: upload one, or promote an imported one",
            }
        )
    if release_keys == 0:
        out.append(
            {
                "code": "no_release_key",
                "severity": "warning",
                "message": "OPENEDR_AGENT_RELEASE_PUBLIC_KEYS is empty: releases cannot be uploaded",
            }
        )
    if site is not None and not site.management_cidrs:
        out.append(
            {
                "code": "isolation_resolved_on_host",
                "severity": "info",
                "message": "isolation management_cidrs come from resolving the gateway host name on each host",
            }
        )
    if releases and not all(r.has_rules for r in releases):
        out.append(
            {
                "code": "no_sensor_rules",
                "severity": "warning",
                "message": "the payload has no etc/rules.yaml: the eBPF sensor is installed disabled "
                "unless the host already has /etc/sensor-spl/rules.yaml",
            }
        )
    out.extend(_antimalware_gaps(releases))
    return out


def _antimalware_gaps(releases: list[ReleaseRef]) -> list[dict[str, str]]:
    """From what the active payloads carry (their verified file lists): every arch ships the engine
    config and the content keyring -> one info note with the initial content; otherwise a warning per
    arch that does not (older releases, as before)."""
    if not releases:
        return [
            {
                "code": "no_antimalware_config",
                "severity": "warning",
                "message": "av-engine.json and av-content-keys.json are not delivered: antimalware is installed "
                "disabled unless the host already has them in /etc/sensor-spl-av",
            }
        ]
    lacking = sorted((r for r in releases if not r.has_av), key=lambda r: r.arch)
    if lacking:
        return [
            {
                "code": "no_antimalware_config",
                "severity": "warning",
                "arch": r.arch,
                "message": f"the {r.arch} payload ({r.version}) does not ship av-engine.json and "
                f"av-content-keys.json: antimalware is installed disabled on {r.arch} hosts unless they already "
                "have them in /etc/sensor-spl-av",
            }
            for r in lacking
        ]
    labels = {r.arch: r.av_content for r in releases}
    if len(set(labels.values())) == 1:
        content = next(iter(labels.values()))
    else:
        content = "; ".join(f"{a}: {labels[a] or '-'}" for a in sorted(labels))
    return [
        {
            "code": "antimalware_enabled",
            "severity": "info",
            "content": content,
            "message": f"antimalware enabled at install ({'content ' + content if content else 'no initial content'})",
        }
    ]


# ----------------------------------------------------------------------------- commands


def commands(site: Site, url: str) -> dict[str, str]:
    """The one-liners shown once in the console: CA written to a temp file, TLS verified AND pinned,
    the script saved to a 0600 temp file and run with sudo (never ``| sh``, never ``-k``)."""
    ca = " ".join(f"'{line}'" for line in site.ca_pem.strip().splitlines())
    pins = curl_pins(site.pins)
    prefix = f"C=$(mktemp) && F=$(mktemp) && printf '%s\\n' {ca} > \"$C\" && "
    # The temp files are removed whatever happens, and the command still ends with the exit code of
    # curl/wget or of the script (a plain `; rm -f` would always end with 0).
    suffix = ' && sudo sh "$F"; R=$?; rm -f "$C" "$F"; (exit $R)'
    curl = (
        f"{prefix}curl --proto '=https' --tlsv1.2 -fsS --retry 5 --cacert \"$C\" "
        f"--pinnedpubkey '{pins}' -o \"$F\" '{url}'{suffix}"
    )
    wget = f"{prefix}wget -q --https-only --ca-certificate=\"$C\" --pinnedpubkey='{pins}' -O \"$F\" '{url}'{suffix}"
    return {"curl": curl, "wget": wget}


def windows_commands(site: Site, secret: str, msi: str) -> dict[str, str]:
    """The Windows install lines shown once with a new link (contract C2): the generic MSI with the gateway, its
    primary SPKI pin (the setup's TLS anchor: no system CA) and the link's secret. ``OPENEDR_TOKEN`` is a Hidden
    MSI property (kept out of the msiexec log). The same line goes into GPO/Intune."""
    props = f"OPENEDR_SERVER={site.gateway_url} OPENEDR_PIN={site.pins[0]} OPENEDR_TOKEN={secret}"
    msiexec = f"msiexec /i {msi} {props} /qn /l*v openedr-install.log"
    args = ", ".join(
        f"'{a}'"
        for a in (
            "/i",
            msi,
            f"OPENEDR_SERVER={site.gateway_url}",
            f"OPENEDR_PIN={site.pins[0]}",
            f"OPENEDR_TOKEN={secret}",
            "/qn",
            "/l*v",
            "openedr-install.log",
        )
    )
    powershell = (
        f"$p = Start-Process -FilePath msiexec.exe -ArgumentList @({args}) -Wait -PassThru -NoNewWindow; "
        "exit $p.ExitCode"
    )
    return {"msiexec": msiexec, "powershell": powershell, "msi": msi}


# ----------------------------------------------------------------------------- script

_DELIM = "__OPENEDR_END_OF_FILE__"


def _heredoc(content: str) -> str:
    if any(line.strip() == _DELIM for line in content.splitlines()):
        raise InstallerNotReady("embedded file contains the heredoc delimiter")
    body = content if content.endswith("\n") else content + "\n"
    return f"<<'{_DELIM}'\n{body}{_DELIM}"


def _q(value: str) -> str:
    """Single-quoted shell literal; values are validated before, this only refuses a quote."""
    if "'" in value or "\n" in value:
        raise InstallerNotReady("unsafe value for the script")
    return f"'{value}'"


def _json(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2) + "\n"


def _release_case(releases: list[ReleaseRef], offsets: dict[str, int] | None = None) -> str:
    lines = []
    for r in sorted(releases, key=lambda r: r.arch):
        offset = f"; REL_OFFSET={int(offsets[r.arch])}" if offsets is not None else ""
        lines.append(
            f"  {r.arch}) REL_VERSION={_q(r.version)}; REL_SHA256={_q(r.sha256)}; REL_SIZE={int(r.size)}; "
            f"REL_INSTALLER_SHA256={_q(r.installer_sha256)}; REL_KEY={_q(r.release_key)}; "
            f"REL_MODE={_q(r.mode)}; REL_HAS_RULES={1 if r.has_rules else 0}; "
            f"REL_HAS_AV={1 if r.has_av else 0}{offset} ;;"
        )
    return "\n".join(lines)


def _release_key_pem(key_hex: str) -> str:
    der = bytes.fromhex("302a300506032b6570032100") + bytes.fromhex(key_hex)
    b64 = base64.b64encode(der).decode()
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n"


def _key_case(releases: list[ReleaseRef]) -> str:
    keys = sorted({r.release_key for r in releases})
    lines = []
    for key in keys:
        lines.append(f'  {key}) cat > "$1" {_heredoc(_release_key_pem(key))}\n    ;;')
    return "\n".join(lines)


def _site_writes(site: Site, releases: list[ReleaseRef], ring: str | None = None) -> str:
    """put calls: platform-owned files always (CA, keyrings, anchors); operator-tunable configs only
    when absent (or with --reconfigure)."""
    out = []
    for rel in sorted(site.files):
        if not rel.startswith("etc/"):
            continue  # the overlays are merged below, not installed as such
        content = site.files[rel][0].decode()
        out.append(f"  put {_q(rel[4:])} 0644 always {_heredoc(content)}")
    if site.anchors_pem:
        out.append(f"  put 'trust/anchors.pem' 0644 always {_heredoc(site.anchors_pem)}")
    out.append(f"  put 'agentd.json' 0644 absent {_heredoc(_json(site.agentd))}")
    # updater.json follows the catalog of the host's architecture ($ARCH, already one of these: the
    # preflight stops on any other). The catch-all keeps the case total if that ever changes.
    out.append('  case "$ARCH" in')
    for arch in sorted({r.arch for r in releases}):
        out.append(
            f"  {arch})\n  put 'updater.json' 0644 absent {_heredoc(_json(site.updater_for(arch, ring)))}\n    ;;"
        )
    out.append("  *) ;;")
    out.append("  esac")
    if any(r.mode == "supervisor" for r in releases):
        out.append(
            f"  if [ \"$REL_MODE\" = supervisor ]; then\n  put 'supervisor.json' 0644 absent {_heredoc(_json(site.supervisor))}\n  fi"
        )
    out.append(
        "  put 'reputation.txt' 0644 absent "
        + _heredoc("# On-access reputation (agent format, reputation.rs): '<sha256> <clean|malicious>' per line.\n")
    )
    return "\n".join(out)


HEAD_THIN = r"""#!/bin/sh
# SEGARK EDR thin installer for the SEGARK Linux sensor (docs/features/installer.md).
#
#   Platform:      @@GATEWAY@@
#   Tenant:        @@TENANT@@
#   Install link:  @@LINK@@
#   Generated:     @@GENERATED@@ (UTC)
#
# This file carries a SINGLE-USE enrollment credential, valid until @@EXPIRES@@ (UTC) or until the
# install link is revoked. Do not share it; one downloaded script installs one host.
#
# usage: sudo sh openedr-install.sh [--dry-run] [--root DIR] [--force] [--reconfigure] [--no-start] [--no-wait] [--allow-degraded]
#   --dry-run      download and verify everything, run `sensor-installer install --dry-run`; change nothing
#   --root DIR     install under DIR (tests: no root, no systemd, no accounts; sensor-installer --root)
#   --force        reinstall over an existing installation (sensor-installer --force)
#   --reconfigure  overwrite agentd.json, updater.json, isolation.json (default: keep the host's copies)
#   --no-start     enable the units but do not start them
#   --no-wait      do not wait for the enrollment to complete
#   --allow-degraded  install on a kernel without the eBPF sensor minimum (older than 4.18, or without BTF)
#                  in a declared degraded mode: no eBPF sensor (process/network behaviour and telemetry);
#                  on-access, inventory, Live Query, isolation and response keep working. Opt-in: without it
#                  such a host is refused with exit 38/39. The environment variable OPENEDR_ALLOW_DEGRADED=1
#                  does the same (for automation; `sudo` drops it unless told otherwise: sudo -E)
# Environment:
#   SENSOR_BTF_PATH=FILE  a kernel without its own BTF can still run the eBPF sensor with the BTF of that exact
#                  kernel (uname -r) supplied by the customer: a root-owned file not writable by group/others
#                  (agent docs/COMPATIBILIDADE_KERNEL.md §3). Passed through to sensor-installer, which pins it.
#                  `sudo` drops it: sudo SENSOR_BTF_PATH=FILE sh THIS_FILE (or sudo -E)
#
# Exit codes:
#    0  installed (or verified, with --dry-run)
#    1  not Linux
#    2  not running as root
#    9  architecture not supported (x86_64 and aarch64 only) or without a published agent release
#   13  integrity failure: payload SHA-256, sensor-installer SHA-256 or manifest signature
#   21  glibc older than 2.17
#   23  invalid option
#   29  PID 1 is not systemd
#   30  a required command is missing (curl or GNU wget, tar, gzip, sha256sum, mktemp...)
#   31  not enough free space for the download
#   33  the platform is unreachable or refused the script (network, TLS: CA, host name or SPKI pin,
#       expired, revoked or already used link, or no license seat for a new endpoint: HTTP 409 of the
#       check, the script stays valid), or the download failed
#   38  kernel without the eBPF sensor minimum (older than 4.18, or without BPF_SYSCALL/BPF_EVENTS); see --allow-degraded
#   39  kernel without BTF (/sys/kernel/btf/vmlinux) and no valid SENSOR_BTF_PATH; see below and --allow-degraded
#   other: the exit code of sensor-installer (`sensor-installer --help` lists them)
"""

HEAD_FULL = r"""#!/bin/sh
# SEGARK EDR FULL installer for the SEGARK Linux sensor (docs/features/agent-releases.md): the signed agent
# payloads (@@ARCHES@@) are inside this file, after the line __OPENEDR_PAYLOADS_BELOW__.
#
#   Platform:      @@GATEWAY@@
#   Tenant:        @@TENANT@@
#   Install link:  @@LINK@@
#   Generated:     @@GENERATED@@ (UTC)
#
# This file carries a SINGLE-USE enrollment credential, valid until @@EXPIRES@@ (UTC) or until the
# install link is revoked. Do not share it; one file installs one host. Nothing is downloaded: the host
# needs to reach @@GATEWAY@@ only to register, which the agent does as soon as it can (before that time).
#
# usage: sudo sh openedr-install-full.sh [--dry-run] [--root DIR] [--force] [--reconfigure] [--no-start] [--no-wait] [--allow-degraded] [--offline]
#   --dry-run      extract and verify everything, run `sensor-installer install --dry-run`; change nothing
#   --root DIR     install under DIR (tests: no root, no systemd, no accounts; sensor-installer --root)
#   --force        reinstall over an existing installation (sensor-installer --force)
#   --reconfigure  overwrite agentd.json, updater.json, isolation.json (default: keep the host's copies)
#   --no-start     enable the units but do not start them
#   --no-wait      do not wait for the enrollment to complete
#   --allow-degraded  install on a kernel without the eBPF sensor minimum (older than 4.18, or without BTF)
#                  in a declared degraded mode: no eBPF sensor (process/network behaviour and telemetry);
#                  on-access, inventory, Live Query, isolation and response keep working. Opt-in: without it
#                  such a host is refused with exit 38/39. The environment variable OPENEDR_ALLOW_DEGRADED=1
#                  does the same (for automation; `sudo` drops it unless told otherwise: sudo -E)
# Environment:
#   SENSOR_BTF_PATH=FILE  a kernel without its own BTF can still run the eBPF sensor with the BTF of that exact
#                  kernel (uname -r) supplied by the customer: a root-owned file not writable by group/others
#                  (agent docs/COMPATIBILIDADE_KERNEL.md §3). Passed through to sensor-installer, which pins it.
#                  `sudo` drops it: sudo SENSOR_BTF_PATH=FILE sh THIS_FILE (or sudo -E)
#   --offline      do not contact the platform now (the agent registers later)
#
# Exit codes:
#    0  installed (or verified, with --dry-run)
#    1  not Linux
#    2  not running as root
#    9  architecture not supported (x86_64 and aarch64 only) or not in this file
#   13  integrity failure: payload SHA-256, sensor-installer SHA-256, manifest signature or a truncated file
#   21  glibc older than 2.17
#   23  invalid option, or not run as a file (sudo sh FILE)
#   28  the platform refused the embedded credential (expired, revoked or already used)
#   29  PID 1 is not systemd
#   30  a required command is missing (tar, gzip, sha256sum, tail, head, mktemp...)
#   31  not enough free space
#   38  kernel without the eBPF sensor minimum (older than 4.18, or without BPF_SYSCALL/BPF_EVENTS); see --allow-degraded
#   39  kernel without BTF (/sys/kernel/btf/vmlinux) and no valid SENSOR_BTF_PATH; see below and --allow-degraded
#   other: the exit code of sensor-installer (`sensor-installer --help` lists them)
"""

COMMON = r"""set -eu
umask 077
LC_ALL=C
export LC_ALL
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin  # useradd, systemctl... for sensor-installer

GATEWAY=@@GATEWAY_Q@@
GATEWAY_HOST=@@HOST_Q@@
GATEWAY_PORT=@@PORT@@
PINS=@@PINS_Q@@
GRANT_ID=@@GRANT_ID_Q@@
MANAGEMENT_CIDRS=@@CIDRS_Q@@
@@FULL_VARS@@
DRY_RUN=0; ROOT=""; FORCE=0; RECONFIGURE=0; START=1; WAIT=1; OFFLINE=0; ALLOW_DEGRADED=0
case "${OPENEDR_ALLOW_DEGRADED:-}" in 1|true|yes|sim) ALLOW_DEGRADED=1 ;; esac
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --root) [ $# -ge 2 ] || { echo "openedr-install: --root needs a directory" >&2; exit 23; }; ROOT=$2; shift ;;
    --force) FORCE=1 ;;
    --reconfigure) RECONFIGURE=1 ;;
    --no-start) START=0 ;;
    --no-wait) WAIT=0 ;;
    --allow-degraded) ALLOW_DEGRADED=1 ;;
@@EXTRA_OPTIONS@@
    -h|--help) sed -n '/^#/!q;2,200p' "$0"; exit 0 ;;
    *) echo "openedr-install: opção desconhecida: $1" >&2; exit 23 ;;
  esac
  shift
done

say() { printf '[openedr] %s\n' "$*"; }
warn() { printf '[openedr] AVISO: %s\n' "$*" >&2; }
die() { code=$1; shift; printf '[openedr] ERRO: %s\n' "$*" >&2; exit "$code"; }
need() { command -v "$1" >/dev/null 2>&1 || die 30 "comando ausente: $1"; }
# degraded_hint <sensor-installer exit code>: the preflight's kernel verdicts (exit 38/39) in words, then the exit
degraded_hint() {
  case "$1" in
    38) die 38 "o kernel deste host não tem o mínimo do sensor eBPF (4.18 com CONFIG_BPF_SYSCALL e CONFIG_BPF_EVENTS); nada foi instalado. Use um kernel suportado (docs/COMPATIBILIDADE_KERNEL.md) ou execute de novo com --allow-degraded (ou OPENEDR_ALLOW_DEGRADED=1) para instalar sem o sensor eBPF: sem telemetria e comportamento de processo/rede, mas on-access, inventário, Live Query, isolamento e resposta continuam" ;;
    39) die 39 "o kernel deste host não tem BTF (/sys/kernel/btf/vmlinux) nem um BTF fornecido válido, então o sensor eBPF não sobe; nada foi instalado. Opções: (1) forneça o BTF do kernel exato (uname -r), num arquivo do root sem escrita para grupo/outros, e execute de novo com SENSOR_BTF_PATH=/etc/sensor-spl/btf/vmlinux.btf; (2) use um kernel com BTF; (3) execute de novo com --allow-degraded (ou OPENEDR_ALLOW_DEGRADED=1) para instalar sem o sensor eBPF: sem telemetria e comportamento de processo/rede, mas on-access, inventário, Live Query, isolamento e resposta continuam. O sudo limpa o ambiente: ponha a variável depois dele (sudo SENSOR_BTF_PATH=... sh INSTALADOR) ou use sudo -E; --allow-degraded não depende do ambiente. Detalhes: docs/COMPATIBILIDADE_KERNEL.md §3 do agente" ;;
  esac
}

WORK=""
# shellcheck disable=SC2317,SC2329 # invoked by the EXIT trap (the full installer ends with an explicit exit)
cleanup() {
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then
    [ -f "$WORK/enroll.token" ] && { command -v shred >/dev/null 2>&1 && shred -u "$WORK/enroll.token" 2>/dev/null; rm -f "$WORK/enroll.token"; }
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---------------------------------------------------------------- 1. preflight
[ "$(uname -s)" = Linux ] || die 1 "este instalador é para Linux"
if [ -n "$ROOT" ]; then
  case "$ROOT" in /*) ;; *) ROOT=$(pwd)/$ROOT ;; esac
  say "modo --root: instalando sob $ROOT (sem root, systemd ou contas; para testes)"
else
  [ "$(id -u)" = 0 ] || die 2 "execute como root (sudo sh $0)"
  [ "$(cat /proc/1/comm 2>/dev/null)" = systemd ] || die 29 "PID 1 não é o systemd: o agente precisa do systemd"
fi
for tool in @@TOOLS@@; do need "$tool"; done
@@DOWNLOADER@@
ARCH=$(uname -m)
case "$ARCH" in arm64) ARCH=aarch64 ;; amd64) ARCH=x86_64 ;; esac
case "$ARCH" in
@@RELEASES@@
@@MISSING_ARCHES@@
  *) die 9 "arquitetura não suportada: $ARCH. O agente roda em Linux 64 bits x86_64 ou aarch64 (ARM64); i686, armv7l e outras não são suportadas" ;;
esac
say "agente $REL_VERSION ($ARCH), gateway $GATEWAY"

version_at_least() {  # version_at_least <found> <major> <minor>: 0 yes, 1 older, 2 unreadable
  v_major=${1%%.*}; v_rest=${1#*.}; v_minor=${v_rest%%[!0-9]*}
  case "$v_major" in ''|*[!0-9]*) return 2 ;; esac
  case "$v_minor" in ''|*[!0-9]*) return 2 ;; esac
  if [ "$v_major" -gt "$2" ]; then return 0; fi
  if [ "$v_major" -eq "$2" ] && [ "$v_minor" -ge "$3" ]; then return 0; fi
  return 1
}
# The agent is built for glibc >= 2.17 (manylinux2014); sensor-installer checks it again.
GLIBC=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}') || GLIBC=""
rc=0
version_at_least "$GLIBC" 2 17 || rc=$?
case "$rc" in
  0) ;;
  1) die 21 "glibc $GLIBC é anterior à 2.17 exigida pelo agente (ex.: CentOS 6): atualize o sistema" ;;
  *) warn "não foi possível ler a versão da glibc (musl ou getconf ausente): o agente exige glibc 2.17 ou mais nova; o sensor-installer confere" ;;
esac
KERNEL=$(uname -r 2>/dev/null) || KERNEL=""
rc=0
version_at_least "$KERNEL" 5 8 || rc=$?
if [ "$rc" = 1 ]; then
  warn "kernel $KERNEL anterior ao 5.8 recomendado: o sensor eBPF pode não funcionar neste host"
fi

TMPBASE=${TMPDIR:-/var/tmp}
[ -d "$TMPBASE" ] || TMPBASE=/tmp
FREE_KB=$(df -Pk "$TMPBASE" | awk 'NR==2 {print $4}')
NEED_KB=$(( (REL_SIZE / 1024) * 3 + 65536 ))
[ "${FREE_KB:-0}" -ge "$NEED_KB" ] || die 31 "pouco espaço em $TMPBASE: ${FREE_KB:-0} KiB livres, $NEED_KB KiB necessários (use TMPDIR=...)"
WORK=$(mktemp -d "$TMPBASE/openedr-install.XXXXXX") || die 31 "não foi possível criar o diretório temporário em $TMPBASE"
chmod 0700 "$WORK"

cat > "$WORK/ca.pem" @@CA_HEREDOC@@

CHECK_CODE=""
probe() {  # probe <url>: a small GET over the same verified, pinned TLS; returns curl/wget's exit code
  rc=0
  if [ "$DOWNLOADER" = curl ]; then
    CHECK_CODE=$(curl --proto '=https' --tlsv1.2 -fsS --retry 2 --connect-timeout 10 --max-time 60 --max-filesize 65536 \
      --cacert "$WORK/ca.pem" --pinnedpubkey "$PINS" -w '%{http_code}' -o "$WORK/check" "$1" 2>"$WORK/check.err") || rc=$?
    case "$rc" in
      2|4|48)  # this curl cannot pin public keys: the CA and the host name are still verified
        rc=0
        CHECK_CODE=$(curl --proto '=https' --tlsv1.2 -fsS --retry 2 --connect-timeout 10 --max-time 60 \
          --cacert "$WORK/ca.pem" -w '%{http_code}' -o "$WORK/check" "$1" 2>"$WORK/check.err") || rc=$? ;;
    esac
  else
    wget -q --https-only --tries=2 --timeout=20 --ca-certificate="$WORK/ca.pem" --pinnedpubkey="$PINS" \
      -O "$WORK/check" "$1" 2>"$WORK/check.err" || rc=$?
  fi
  return "$rc"
}

network_problem() {  # network_problem <curl/wget exit code>: what went wrong, in words
  if [ "$DOWNLOADER" = curl ]; then
    case "$1" in
      5|6) echo "o nome $GATEWAY_HOST não resolve (DNS)" ;;
      7) echo "conexão recusada em $GATEWAY_HOST:$GATEWAY_PORT (porta fechada ou firewall)" ;;
      28) echo "tempo esgotado ao conectar em $GATEWAY_HOST:$GATEWAY_PORT (rota, firewall ou proxy)" ;;
      35|51|58|60|77|83) echo "TLS: o certificado do gateway não é da CA do site ou não é para $GATEWAY_HOST" ;;
      90) echo "o certificado do gateway não corresponde ao pin SPKI esperado (possível interceptação)" ;;
      22) echo "o gateway respondeu com erro HTTP ${CHECK_CODE:-}" ;;
      *) echo "falha de rede (código $1 do curl)" ;;
    esac
  else
    case "$1" in
      4) echo "falha de rede ao alcançar $GATEWAY_HOST:$GATEWAY_PORT (DNS, rota, firewall ou proxy)" ;;
      5) echo "TLS: o certificado do gateway não confere com a CA do site, o nome do host ou o pin SPKI" ;;
      8) echo "o gateway respondeu com erro HTTP" ;;
      *) echo "falha de rede (código $1 do wget)" ;;
    esac
  fi
}

PAYLOAD=$WORK/agent-$REL_VERSION-$ARCH.tar.gz
"""

ACQUIRE_THIN = r"""# ---------------------------------------------------------------- 2. platform check, verified pinned download
say "verificando o acesso à plataforma ($GATEWAY_HOST:$GATEWAY_PORT)…"
rc=0
probe "$GATEWAY/install/check/$GRANT_ID" || rc=$?
if [ "$rc" != 0 ]; then
  if [ "$rc" = 22 ] && [ "$CHECK_CODE" = 404 ]; then
    die 33 "a plataforma recusou este script: o link expirou, foi revogado ou este script já registrou um host (gere um comando novo no console)"
  fi
  if [ "$rc" = 22 ] && [ "$CHECK_CODE" = 409 ]; then
    die 33 "a plataforma não tem vaga de licença para um novo endpoint (limite atingido ou sem licença EDR válida). Os agentes já registrados continuam protegidos. Retire um endpoint ou amplie a licença no console (Administração › Licença) e rode o comando de novo; este script continua válido"
  fi
  die 33 "plataforma inacessível: $(network_problem "$rc"). Este host precisa alcançar $GATEWAY (TCP $GATEWAY_PORT) para baixar o agente e se registrar"
fi
say "plataforma acessível e credencial de registro válida"

fetch() {  # fetch <url> <output>: CA + host name + SPKI pin, HTTPS only
  if [ "$DOWNLOADER" = curl ]; then
    rc=0
    curl --proto '=https' --tlsv1.2 -fsS --retry 5 --connect-timeout 20 --max-filesize "$((REL_SIZE + 1048576))" \
      --cacert "$WORK/ca.pem" --pinnedpubkey "$PINS" -o "$2" "$1" || rc=$?
    case "$rc" in
      0) return 0 ;;
      2|4|48)  # this curl cannot pin public keys: the CA and the host name are still verified
        warn "o curl deste host não suporta --pinnedpubkey; usando só a CA do site e o nome do host"
        curl --proto '=https' --tlsv1.2 -fsS --retry 5 --connect-timeout 20 --cacert "$WORK/ca.pem" -o "$2" "$1" ;;
      90) die 33 "o certificado do gateway não corresponde ao pin SPKI esperado (possível interceptação)" ;;
      *) return "$rc" ;;
    esac
  else
    wget -q --https-only --tries=5 --timeout=30 --ca-certificate="$WORK/ca.pem" --pinnedpubkey="$PINS" -O "$2" "$1"
  fi
}

say "baixando o pacote assinado do agente ($REL_SIZE bytes)…"
fetch "$GATEWAY/install/payload/$GRANT_ID/$REL_SHA256.tar.gz" "$PAYLOAD" || die 33 "falha ao baixar o pacote do agente (rede, TLS ou link expirado/revogado)"
"""

ACQUIRE_FULL = r"""# ---------------------------------------------------------------- 2. payload from this file, platform check
SELF=$0
if [ ! -f "$SELF" ] || [ ! -r "$SELF" ]; then die 23 "execute o arquivo baixado: sudo sh ARQUIVO (não por pipe)"; fi
HAVE=$(( $(wc -c < "$SELF") ))
[ "$HAVE" -ge $((ARCHIVE_OFFSET + ARCHIVE_SIZE)) ] || die 13 "instalador truncado: $HAVE bytes, esperados $((ARCHIVE_OFFSET + ARCHIVE_SIZE)) (copie o arquivo de novo)"
say "extraindo o pacote assinado do agente ($REL_SIZE bytes) deste instalador…"
tail -c +"$((ARCHIVE_OFFSET + REL_OFFSET + 1))" "$SELF" | head -c "$REL_SIZE" > "$PAYLOAD" || die 13 "não foi possível extrair o pacote deste instalador"
if [ "$OFFLINE" = 1 ]; then
  say "--offline: a plataforma não é consultada agora; o agente se registra quando alcançar $GATEWAY"
else
  say "verificando o acesso à plataforma ($GATEWAY_HOST:$GATEWAY_PORT)…"
  rc=0
  probe "$GATEWAY/install/check/$GRANT_ID" || rc=$?
  if [ "$rc" = 0 ]; then
    say "plataforma acessível e credencial de registro válida"
  elif [ "$rc" = 22 ] && [ "$CHECK_CODE" = 404 ]; then
    die 28 "a plataforma recusou a credencial deste instalador: expirada, revogada ou já usada (baixe outro instalador no console; --offline instala mesmo assim)"
  elif [ "$rc" = 22 ] && [ "$CHECK_CODE" = 409 ]; then
    die 28 "a plataforma não tem vaga de licença para um novo endpoint (limite atingido ou sem licença EDR válida). Os agentes já registrados continuam protegidos. Retire um endpoint ou amplie a licença no console e rode de novo (--offline instala mesmo assim; o registro será recusado enquanto não houver vaga)"
  else
    warn "plataforma inacessível agora: $(network_problem "$rc"). O agente é instalado e se registra quando alcançar $GATEWAY (TCP $GATEWAY_PORT), até @@EXPIRES@@ UTC"
  fi
fi
"""

TAIL = r"""
# ---------------------------------------------------------------- 3. integrity before running anything
ACTUAL=$(sha256sum "$PAYLOAD" | cut -d' ' -f1)
[ "$ACTUAL" = "$REL_SHA256" ] || die 13 "SHA-256 do pacote divergente (esperado $REL_SHA256, obtido $ACTUAL)"
say "SHA-256 do pacote conferido: $REL_SHA256"
mkdir -p "$WORK/x"
tar -xzf "$PAYLOAD" -C "$WORK/x" manifest.json manifest.sig bin/sensor-installer || die 13 "pacote sem manifest.json, manifest.sig ou bin/sensor-installer"
INSTALLER=$WORK/x/bin/sensor-installer
if [ ! -f "$INSTALLER" ] || [ -L "$INSTALLER" ]; then die 13 "bin/sensor-installer inválido"; fi
ACTUAL=$(sha256sum "$INSTALLER" | cut -d' ' -f1)
[ "$ACTUAL" = "$REL_INSTALLER_SHA256" ] || die 13 "SHA-256 do sensor-installer divergente do manifest assinado"
release_key_pem() {
  case "$REL_KEY" in
@@KEYS@@
    *) return 1 ;;
  esac
}
if command -v openssl >/dev/null 2>&1 && openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
  release_key_pem "$WORK/release-key.pem" || die 13 "chave de release desconhecida"
  openssl pkeyutl -verify -pubin -inkey "$WORK/release-key.pem" -rawin -in "$WORK/x/manifest.json" \
    -sigfile "$WORK/x/manifest.sig" >/dev/null 2>&1 || die 13 "assinatura Ed25519 do manifest inválida"
  say "assinatura Ed25519 do manifest conferida (openssl)"
else
  say "openssl sem Ed25519 neste host: a assinatura é conferida pelo sensor-installer"
fi
chmod 0700 "$INSTALLER"

# ---------------------------------------------------------------- 4. site configuration
ETC=$ROOT/etc/sensor-spl
[ "$DRY_RUN" = 1 ] && ETC=$WORK/etc/sensor-spl
# An installed agent owns its configuration: keep the host's copies (unless --reconfigure). Without one,
# files there were left by an install that failed and was rolled back (this script writes them before
# sensor-installer runs): they are stale, so they are replaced and a copy is kept next to them.
AGENT_PRESENT=0
if [ -x "$ROOT/opt/sensor-spl/bin/sensor-installer" ]; then AGENT_PRESENT=1; fi
STALE_SUFFIX=stale-$(date +%s)
put() {  # put <path under /etc/sensor-spl> <mode> <always|absent>; content on stdin
  dst=$ETC/$1
  if [ "$3" = absent ] && [ -e "$dst" ] && [ "$RECONFIGURE" != 1 ]; then
    if [ "$AGENT_PRESENT" = 1 ]; then
      cat >/dev/null
      say "mantido (já existe): $dst"
      return 0
    fi
    cp -p "$dst" "$dst.$STALE_SUFFIX"
    say "substituído (sobra de uma instalação que não terminou; cópia em $dst.$STALE_SUFFIX): $dst"
  fi
  # 0755 directories despite `umask 077`: the agent's units run as sensor-spl (sensor-installer then
  # makes /etc/sensor-spl itself 0750 root:sensor-spl).
  (umask 022 && mkdir -p "$(dirname "$dst")")
  cat > "$dst.openedr-new"
  chmod "$2" "$dst.openedr-new"
  mv -f "$dst.openedr-new" "$dst"
}

isolation_json() {  # management_cidrs: configured, or the gateway's addresses resolved here
  cidrs=$MANAGEMENT_CIDRS
  if [ -z "$cidrs" ] && command -v getent >/dev/null 2>&1; then
    for a in $(getent ahosts "$GATEWAY_HOST" 2>/dev/null | awk '{print $1}' | sort -u); do
      case "$a" in
        127.*|0.*|::1|::|::ffff:*|fe80:*|'') ;;
        *:*) cidrs="$cidrs $a/128" ;;
        *) cidrs="$cidrs $a/32" ;;
      esac
    done
  fi
  [ -n "$cidrs" ] || return 1
  dns=""
  for f in /etc/resolv.conf /run/systemd/resolve/resolv.conf; do
    [ -r "$f" ] || continue
    # shellcheck disable=SC2013 # one address per nameserver line
    for a in $(awk '$1 == "nameserver" {print $2}' "$f"); do
      case "$a" in 127.*|::1|*%*) ;; *) case " $dns " in *" $a "*) ;; *) dns="$dns $a" ;; esac ;; esac
    done
  done
  list() { first=1; printf '['; for v in $1; do [ $first = 1 ] || printf ', '; printf '"%s"' "$v"; first=0; done; printf ']'; }
  printf '{\n  "management_cidrs": %s,\n  "management_ports": [%s],\n  "dns_resolvers": %s\n}\n' \
    "$(list "$cidrs")" "$GATEWAY_PORT" "$(list "$dns")"
}

write_site() {
@@SITE_WRITES@@
}
write_site
COMPONENTS=onaccess
DISABLED=""
if isolation_json > "$WORK/isolation.json"; then
  put isolation.json 0644 absent < "$WORK/isolation.json"
  COMPONENTS="$COMPONENTS,isolation"
elif [ -e "$ETC/isolation.json" ]; then
  COMPONENTS="$COMPONENTS,isolation"
else
  DISABLED="$DISABLED isolation(sem endereço do gateway para management_cidrs)"
fi
if [ "$REL_HAS_RULES" = 1 ] || [ -e "$ETC/rules.yaml" ]; then
  COMPONENTS="sensor,$COMPONENTS"
else
  DISABLED="$DISABLED sensor(sem /etc/sensor-spl/rules.yaml)"
fi
# Decided BEFORE sensor-installer runs: the payload's installer is the one that writes
# /etc/sensor-spl-av, so a payload that ships them (REL_HAS_AV, from its signed manifest) enables
# antimalware on a fresh host; files the host already has also do.
if [ "$REL_HAS_AV" = 1 ] || { [ -e "$ROOT/etc/sensor-spl-av/av-engine.json" ] && [ -e "$ROOT/etc/sensor-spl-av/av-content-keys.json" ]; }; then
  COMPONENTS="$COMPONENTS,antimalware"
else
  DISABLED="$DISABLED antimalware(o pacote não traz e o host não tem /etc/sensor-spl-av/av-engine.json e av-content-keys.json)"
fi
say "configuração do site gravada em $ETC; componentes: $COMPONENTS"
[ -z "$DISABLED" ] || warn "desligados:$DISABLED"

# ---------------------------------------------------------------- 5. sensor-installer
set -- install --payload "$PAYLOAD" --manifest-key "$REL_KEY"
[ -z "$ROOT" ] || set -- "$@" --root "$ROOT"
if [ "$ALLOW_DEGRADED" = 1 ]; then
  set -- "$@" --allow-degraded
  warn "--allow-degraded: se o kernel não suportar o sensor eBPF, o agente é instalado em modo degradado (sem ele)"
fi
if [ "$DRY_RUN" = 1 ]; then
  rc=0
  "$INSTALLER" "$@" --dry-run || rc=$?
  degraded_hint "$rc"
  [ "$rc" = 0 ] || die "$rc" "sensor-installer --dry-run falhou (código $rc)"
  say "dry-run concluído: pacote, assinatura e pré-requisitos verificados; nada foi instalado"
  exit 0
fi
printf '%s' @@GRANT_Q@@ > "$WORK/enroll.token"
chmod 0600 "$WORK/enroll.token"
set -- "$@" --enroll-token-file "$WORK/enroll.token" --components "$COMPONENTS"
[ "$FORCE" = 0 ] || set -- "$@" --force
[ "$START" = 0 ] || set -- "$@" --start
rc=0
"$INSTALLER" "$@" || rc=$?
command -v shred >/dev/null 2>&1 && shred -u "$WORK/enroll.token" 2>/dev/null
rm -f "$WORK/enroll.token"
degraded_hint "$rc"
[ "$rc" = 0 ] || die "$rc" "sensor-installer falhou (código $rc); pacote de diagnóstico em /var/tmp/sensor-spl-diagnose/"

# ---------------------------------------------------------------- 6. summary
if [ -z "$ROOT" ] && [ "$START" = 1 ] && [ "$WAIT" = 1 ] && [ "$OFFLINE" = 0 ]; then
  say "aguardando o registro do dispositivo (até 90 s)…"
  i=0
  while [ $i -lt 90 ] && [ -e /var/lib/sensor-spl/enroll.token ]; do sleep 1; i=$((i + 1)); done
  if [ -e /var/lib/sensor-spl/enroll.token ]; then
    warn "registro ainda pendente; acompanhe com: journalctl -u sensor-agentd -u sensor-supervisor -f"
  else
    say "dispositivo registrado na plataforma"
  fi
fi
say "instalado: agente $REL_VERSION ($ARCH, modo $REL_MODE) em ${ROOT:-}/opt/sensor-spl"
say "verificar: sudo /opt/sensor-spl/bin/sensor-installer verify"
say "desinstalar: sudo /opt/sensor-spl/bin/sensor-installer uninstall   (--purge apaga configuração e estado)"
"""

THIN_TOOLS = "uname id mktemp tar gzip sha256sum sed grep awk sort head tr cut df rm mv chmod mkdir dirname cat sleep"
FULL_TOOLS = THIN_TOOLS + " tail wc"
DOWNLOADER_THIN = r"""if command -v curl >/dev/null 2>&1; then
  DOWNLOADER=curl
elif command -v wget >/dev/null 2>&1 && wget --version 2>/dev/null | grep -q 'GNU Wget'; then
  DOWNLOADER=wget
else
  die 30 "instale o curl ou o GNU wget (o wget do busybox não verifica a CA nem o pin do servidor)"
fi"""
# The full installer needs the network only for the optional platform check: without curl/GNU wget it
# installs and the agent registers later.
DOWNLOADER_FULL = r"""if command -v curl >/dev/null 2>&1; then
  DOWNLOADER=curl
elif command -v wget >/dev/null 2>&1 && wget --version 2>/dev/null | grep -q 'GNU Wget'; then
  DOWNLOADER=wget
else
  DOWNLOADER=none
  [ "$OFFLINE" = 1 ] || warn "sem curl nem GNU wget: a plataforma não é consultada agora (como --offline)"
  OFFLINE=1
fi"""
PAYLOADS_MARKER = "__OPENEDR_PAYLOADS_BELOW__"


def _missing_arches(releases: list[ReleaseRef]) -> str:
    """Supported architectures without a release here: a clear message instead of "not supported"."""
    missing = [a for a in ("aarch64", "x86_64") if a not in {r.arch for r in releases}]
    if not missing:
        return ""
    published = ", ".join(sorted(r.arch for r in releases)) or "nenhuma"
    return (
        f'  {"|".join(missing)}) die 9 "a plataforma ainda não oferece o agente para $ARCH (disponível: {published}); '
        'peça ao administrador da plataforma para publicar ou promover uma versão" ;;'
    )


def _values(
    *,
    site: Site,
    releases: list[ReleaseRef],
    grant_id: str,
    grant_token: str,
    tenant: str,
    link_name: str,
    expires_at: datetime,
    generated_at: datetime,
    offsets: dict[str, int] | None,
    ring: str | None = None,
) -> dict[str, str]:
    safe = re.compile(r"[^A-Za-z0-9 ._:@/()-]")
    full = offsets is not None
    return {
        "@@GATEWAY@@": site.gateway_url,
        "@@TENANT@@": safe.sub("_", tenant)[:80],
        "@@LINK@@": safe.sub("_", link_name)[:128],
        "@@GENERATED@@": generated_at.strftime("%Y-%m-%d %H:%M:%S"),
        "@@EXPIRES@@": expires_at.strftime("%Y-%m-%d %H:%M:%S"),
        "@@ARCHES@@": ", ".join(sorted(r.arch for r in releases)),
        "@@GATEWAY_Q@@": _q(site.gateway_url),
        "@@HOST_Q@@": _q(site.host),
        "@@PORT@@": str(int(site.port)),
        "@@PINS_Q@@": _q(curl_pins(site.pins)),
        "@@GRANT_ID_Q@@": _q(grant_id),
        "@@CIDRS_Q@@": _q(" ".join(site.management_cidrs)),
        "@@EXTRA_OPTIONS@@": "    --offline) OFFLINE=1 ;;" if full else "",
        "@@TOOLS@@": FULL_TOOLS if full else THIN_TOOLS,
        "@@DOWNLOADER@@": DOWNLOADER_FULL if full else DOWNLOADER_THIN,
        "@@RELEASES@@": _release_case(releases, offsets),
        "@@MISSING_ARCHES@@": _missing_arches(releases),
        "@@CA_HEREDOC@@": _heredoc(site.ca_pem),
        "@@KEYS@@": _key_case(releases),
        "@@SITE_WRITES@@": _site_writes(site, releases, ring),
        "@@GRANT_Q@@": _q(grant_token),
    }


_MARKER = re.compile(r"@@[A-Z_]+@@")


def _fill(template: str, values: dict[str, str]) -> str:
    """One pass: a value is never scanned for markers again (a link name cannot pull in other parts)."""
    return _MARKER.sub(lambda m: values.get(m.group(0), m.group(0)), template)


def render(
    *,
    site: Site,
    releases: list[ReleaseRef],
    grant_id: str,
    grant_token: str,
    tenant: str,
    link_name: str,
    expires_at: datetime,
    generated_at: datetime,
    ring: str | None = None,
) -> str:
    """The thin installer: downloads the payload for the host's architecture from the gateway. ``ring``: the
    host's release ring when it is not the default (``updater.json`` follows that ring's catalog)."""
    if not releases:
        raise InstallerNotReady("no agent release")
    values = _values(
        site=site,
        releases=releases,
        grant_id=grant_id,
        grant_token=grant_token,
        tenant=tenant,
        link_name=link_name,
        expires_at=expires_at,
        generated_at=generated_at,
        offsets=None,
        ring=ring,
    )
    return _fill(HEAD_THIN + COMMON.replace("@@FULL_VARS@@\n", "") + ACQUIRE_THIN + TAIL, values)


def render_full(
    *,
    site: Site,
    releases: list[ReleaseRef],
    grant_id: str,
    grant_token: str,
    tenant: str,
    link_name: str,
    expires_at: datetime,
    generated_at: datetime,
    ring: str | None = None,
) -> bytes:
    """The full installer's sh part, up to and including the ``__OPENEDR_PAYLOADS_BELOW__`` line. The
    caller appends the payloads, intact, in ``sorted(arch)`` order: ``header + payload(aarch64) +
    payload(x86_64)``. The script extracts its architecture's bytes with ``tail -c``/``head -c`` at the
    offsets embedded here, then verifies them exactly like the thin installer."""
    if not releases:
        raise InstallerNotReady("no agent release")
    ordered = sorted(releases, key=lambda r: r.arch)
    offsets: dict[str, int] = {}
    total = 0
    for r in ordered:
        offsets[r.arch] = total
        total += int(r.size)
    values = _values(
        site=site,
        releases=ordered,
        grant_id=grant_id,
        grant_token=grant_token,
        tenant=tenant,
        link_name=link_name,
        expires_at=expires_at,
        generated_at=generated_at,
        offsets=offsets,
        ring=ring,
    )
    # The explicit exit keeps the shell from ever reading the binary part.
    body = HEAD_FULL + COMMON + ACQUIRE_FULL + TAIL + "exit 0\n"
    # ARCHIVE_OFFSET is the header's own length: iterate until the number stops changing its width.
    offset = 0
    for _ in range(8):
        full_vars = f"ARCHIVE_OFFSET={offset}\nARCHIVE_SIZE={total}"
        header = (_fill(_fill(body, {"@@FULL_VARS@@": full_vars}), values) + PAYLOADS_MARKER + "\n").encode()
        if len(header) == offset:
            return header
        offset = len(header)
    raise InstallerNotReady("could not lay out the full installer")  # pragma: no cover - converges in 2 steps
