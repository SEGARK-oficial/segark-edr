"""The platform's own signing keys, as the console sees them: PUBLIC data only (docs/features/updates.md §6).

The signer (``openedr-signer``) holds three Ed25519 keys, each with an optional reserve: ``action``
(remote actions), ``policy`` (policy manifests) and ``update`` (the update catalogs). Their seeds are in
``deploy/.env`` and reach the signer container only. ``openedr-signer export-keyrings`` writes the public
keyrings the hosts trust into the ``keyrings`` volume, plus ``signer-keys.json``: which key of each
purpose is the current one and which the reserve. The API reads those files (mounted read-only); no
private key is ever read, sent or shown here.

Optional fourth purpose ``install_provision`` (Windows agent, contract C2): the key that signs the ``provision``
document of ``POST /install/windows/claim``, configured with ``OPENEDR_SIGNER_INSTALL_PROVISION_KEY``. When
configured, the export also writes ``install-provision-keys.json`` and lists it in ``signer-keys.json``; its key
id is the first 16 hex of the SHA-256 of the public key. Its public key (64 hex) is what the operator may copy
into the agent CI variable ``OPENEDR_INSTALL_PROVISION_PUBLIC_KEYS``. Not configured is not a problem (Windows
claims answer 503).

``created_at`` comes from the key id that ``gen-keys`` writes (``<purpose>-YYYYMMDD-<8 hex>``), so it is
a date; keys named another way have none. The fingerprint is the SHA-256 of the 32-byte public key.
"""

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PURPOSES = ("action", "policy", "update")
OPTIONAL_PURPOSES = ("install_provision",)
ALL_PURPOSES = PURPOSES + OPTIONAL_PURPOSES
KEYRING_FILES = {
    "action": "agentd-action-keys.json",
    "policy": "policy-keys.json",
    "update": "sus-keys.json",
    "install_provision": "install-provision-keys.json",
}
SIGNER_KEYS_FILE = "signer-keys.json"
PURPOSE_TEXT = {
    "action": "remote actions (agentd action keyring)",
    "policy": "policy manifests (agentd and sensor policy keyring)",
    "update": "automatic-update catalogs (updater sus_keys_file)",
    "install_provision": "Windows provision documents (POST /install/windows/claim; agent build keyring "
    "OPENEDR_INSTALL_PROVISION_PUBLIC_KEYS)",
}
KEY_ID_DATE = re.compile(r"^(?:action|policy|update)-(\d{8})-[0-9a-f]{8}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_FILE = 64 * 1024
MAX_UNIX = 253402300799  # 9999-12-31T23:59:59Z, the last second datetime can represent


def fingerprint(public_key_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()


def created_on(key_id: str) -> str | None:
    match = KEY_ID_DATE.match(key_id)
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), "%Y%m%d").replace(tzinfo=UTC).date().isoformat()
    except ValueError:
        return None


def install_provision_key_id(public_key_hex: str) -> str:
    """Contract C2: the first 16 hex of SHA-256(the 32-byte public key)."""
    return fingerprint(public_key_hex)[:16]


def _env_var(purpose: str, role: str) -> str:
    base = f"OPENEDR_SIGNER_{purpose.upper()}"
    return f"{base}_KEY" if role == "current" else f"{base}_NEXT_PUBLIC_KEY"


def _location(purpose: str, role: str) -> str:
    if role == "current":
        return f"deploy/.env ({_env_var(purpose, role)}), read by the signer container only"
    if role == "reserve":
        return (
            f"seed offline (the `# KEEP OFFLINE` line of gen-keys); public half in deploy/.env "
            f"({_env_var(purpose, role)})"
        )
    return "unknown (re-run openedr-signer export-keyrings)"


def _read_json(path: Path) -> Any:
    """The file's JSON, or None: missing, unreadable, too big, not JSON or nested past the parser's limit.
    These files are written by another container; nothing in them may turn the page into a 500."""
    try:
        if not path.is_file() or path.stat().st_size > MAX_FILE:
            return None
        return json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return None


def _exported_at(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_UNIX:
        return None
    try:
        return datetime.fromtimestamp(value, UTC).isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def _ring_keys(ring: Any) -> dict[str, str] | None:
    """``{key_id: public_key_hex}`` of a keyring's keys that are not revoked, or None when unreadable."""
    items = ring.get("keys") if isinstance(ring, dict) else None
    if not isinstance(items, list):
        return None
    revoked = ring.get("revoked_key_ids")
    revoked_ids = {r for r in revoked if isinstance(r, str)} if isinstance(revoked, list) else set()
    out: dict[str, str] = {}
    for item in items[:16]:
        if isinstance(item, dict) and isinstance(item.get("key_id"), str) and item["key_id"] not in revoked_ids:
            out[item["key_id"][:128]] = str(item.get("public_key_hex"))[:64]
    return out


def _cross_check(keyrings_dir: Path, keys: list[dict[str, Any]]) -> list[str]:
    """``signer-keys.json`` must describe the keyrings the hosts get: per purpose, the same key ids with
    the same public keys (a partial export, or a keyring edited by hand, shows here)."""
    problems = []
    for purpose in ALL_PURPOSES:
        name = KEYRING_FILES[purpose]
        listed_any = any(k["purpose"] == purpose for k in keys)
        if purpose in OPTIONAL_PURPOSES and not listed_any and not (keyrings_dir / name).exists():
            continue  # not configured, and nothing says otherwise
        ring = _ring_keys(_read_json(keyrings_dir / name))
        if ring is None:
            problems.append(f"{name} is missing or unreadable")
            continue
        listed = {k["key_id"]: k["public_key_hex"] for k in keys if k["purpose"] == purpose}
        if ring == listed:
            continue
        only_signer = sorted(set(listed) - set(ring))
        only_ring = sorted(set(ring) - set(listed))
        changed = sorted(k for k in set(ring) & set(listed) if ring[k] != listed[k])
        parts = [
            f"only in {SIGNER_KEYS_FILE}: {', '.join(only_signer)}" if only_signer else "",
            f"only in {name}: {', '.join(only_ring)}" if only_ring else "",
            f"different public key for {', '.join(changed)}" if changed else "",
        ]
        problems.append(
            f"{SIGNER_KEYS_FILE} and {name} disagree on the {purpose} keys ({'; '.join(p for p in parts if p)}): "
            "re-run openedr-signer export-keyrings"
        )
    return problems


def _entry(purpose: str, role: str, key_id: Any, public_key_hex: Any) -> dict[str, Any] | None:
    if not isinstance(key_id, str) or not isinstance(public_key_hex, str) or not HEX64.match(public_key_hex):
        return None
    return {
        "purpose": purpose,
        "purpose_text": PURPOSE_TEXT[purpose],
        "role": role,
        "key_id": key_id[:128],
        "public_key_hex": public_key_hex,
        "fingerprint": fingerprint(public_key_hex),
        "created_at": created_on(key_id),
        "location": _location(purpose, role),
    }


def inventory(keyrings_dir: Path) -> dict[str, Any]:
    """The signer's public keys, from ``signer-keys.json`` (roles explicit) or, for a signer that predates
    it, from the keyrings (the first key of each is the current one: the signer writes it first)."""
    keys: list[dict[str, Any]] = []
    problems: list[str] = []
    meta = _read_json(keyrings_dir / SIGNER_KEYS_FILE)
    exported_at = None
    source = None
    if isinstance(meta, dict) and isinstance(meta.get("keys"), list):
        source = SIGNER_KEYS_FILE
        exported_at = _exported_at(meta.get("exported_at"))
        for item in meta["keys"][:16]:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("purpose"), str)
                or item["purpose"] not in ALL_PURPOSES
            ):
                continue
            role = item.get("role") if item.get("role") in ("current", "reserve") else "unknown"
            entry = _entry(item["purpose"], role, item.get("key_id"), item.get("public_key_hex"))
            if entry is not None:
                keys.append(entry)
        problems.extend(_cross_check(keyrings_dir, keys))
    else:
        for purpose in ALL_PURPOSES:
            if purpose in OPTIONAL_PURPOSES and not (keyrings_dir / KEYRING_FILES[purpose]).exists():
                continue
            ring = _read_json(keyrings_dir / KEYRING_FILES[purpose])
            items = ring.get("keys") if isinstance(ring, dict) else None
            if not isinstance(items, list):
                problems.append(f"{KEYRING_FILES[purpose]} is missing or unreadable")
                continue
            source = "keyrings"
            for i, item in enumerate(items[:8]):
                if isinstance(item, dict):
                    role = "current" if i == 0 else "reserve"
                    entry = _entry(purpose, role, item.get("key_id"), item.get("public_key_hex"))
                    if entry is not None:
                        keys.append(entry)
    for purpose in PURPOSES:
        if not any(k["purpose"] == purpose and k["role"] == "current" for k in keys):
            problems.append(f"no current {purpose} key found")
    for entry in keys:
        if entry["purpose"] == "install_provision" and entry["key_id"] != install_provision_key_id(
            entry["public_key_hex"]
        ):
            problems.append(f"install_provision key {entry['key_id']} is not named after its public key (contract C2)")
    return {"source": source, "exported_at": exported_at, "keys": keys, "problems": problems}


def install_provision_keys(keyrings_dir: Path) -> dict[str, Any]:
    """The Windows provisioning-document key as the install page shows it: configured or not, and the current
    and reserve PUBLIC keys (64 hex) with their C2 key ids."""
    inv = inventory(keyrings_dir)
    keys = [
        {"role": k["role"], "key_id": k["key_id"], "public_key_hex": k["public_key_hex"]}
        for k in inv["keys"]
        if k["purpose"] == "install_provision"
    ]
    current = next((k for k in keys if k["role"] == "current"), None)
    reserve = [k for k in keys if k is not current]
    ordered = ([current] if current else []) + reserve
    return {
        "configured": current is not None,
        "current": current,
        "reserve": reserve,
        # what goes into the agent CI variable: current first, then the reserve
        "ci_value": ",".join(k["public_key_hex"] for k in ordered) if current else None,
        "problems": [p for p in inv["problems"] if "install_provision" in p or "install-provision" in p],
    }


def key_set(keys: list[dict[str, Any]]) -> str:
    """Identifies the set of keys an acknowledgement covers: a rotation changes it."""
    items = sorted(f"{k['purpose']}:{k['role']}:{k['fingerprint']}" for k in keys)
    return hashlib.sha256("\n".join(items).encode()).hexdigest()
