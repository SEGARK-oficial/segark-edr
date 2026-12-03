"""Release-key trust of the agent releases: roots, rotation chain and revocations
(docs/features/release-key-rotation.md; agent contract docs/contratos/release-canais-e-pacotes.md).

* **Root:** ``OPENEDR_AGENT_RELEASE_PUBLIC_KEYS`` (required, as before).
* **Rotation chain** ``release-key-chain.json``: ``{"v":1,"links":[{"from","to","sig"}]}``. ``sig`` is the raw
  Ed25519 signature of ``from`` (strict verification) over the ASCII bytes
  ``"openedr-release-key-link/1\\n" + from + "\\n" + to + "\\n"``. A link from a trusted key makes ``to`` trusted
  unless it is revoked, to a fixed point (A->B->C). A link with a bad signature, or from a key that is not trusted,
  is ignored; a malformed document is ignored as a whole. The chain authenticates itself, so the importer reads it
  BEFORE verifying a release.json that the new key may have signed.
* **Keyring** ``release-keyring.json`` (v1, the same file the payload carries in ``share/``): ``{"v":1,"keys":[…],
  "revoked":[…]}``; valid only once the verified release.json vouches for its bytes. Keys are added; revocations are
  permanent and beat the roots of the environment too.

Trusted set = (roots + learned) - revoked, persisted in ``agent_release_key`` (models.AgentReleaseKey).
"""

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr.models import AgentReleaseKey
from openedr.timeutil import iso, utc_now

CHAIN_NAME = "release-key-chain.json"
KEYRING_NAME = "release-keyring.json"
CHAIN_KIND = "release_key_chain"
KEYRING_KIND = "release_keyring"
LINK_PREFIX = b"openedr-release-key-link/1\n"
MAX_DOC_BYTES = 64 * 1024
MAX_ENTRIES = 32
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX128 = re.compile(r"^[0-9a-f]{128}$")


class KeyringError(ValueError):
    """A release-keyring.json that must not be applied (the release carrying it is refused)."""


def link_message(from_hex: str, to_hex: str) -> bytes:
    return LINK_PREFIX + from_hex.encode() + b"\n" + to_hex.encode() + b"\n"


def _verifies(key_hex: str, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(sig, msg)
    except (InvalidSignature, ValueError):
        return False
    return True


@dataclass(frozen=True)
class Link:
    source: str
    target: str
    sig: bytes


def parse_chain(raw: bytes) -> list[Link]:
    """The links of a ``release-key-chain.json``; [] for anything malformed (the chain is then ignored)."""
    if len(raw) > MAX_DOC_BYTES:
        return []
    try:
        doc = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(doc, dict) or set(doc) != {"v", "links"} or doc.get("v") != 1:
        return []
    links = doc["links"]
    if not isinstance(links, list) or len(links) > MAX_ENTRIES:
        return []
    out = []
    for item in links:
        if not isinstance(item, dict) or set(item) != {"from", "to", "sig"}:
            return []
        src, dst, sig = item["from"], item["to"], item["sig"]
        if not all(isinstance(x, str) for x in (src, dst, sig)):
            return []
        if not _HEX64.match(src) or not _HEX64.match(dst) or not _HEX128.match(sig) or src == dst:
            return []
        out.append(Link(src, dst, bytes.fromhex(sig)))
    return out


def extend(trusted: set[str], revoked: set[str], links: list[Link]) -> dict[str, str]:
    """Keys the chain adds to ``trusted`` (never a revoked one): ``{new key: the trusted key that signed its link}``."""
    known = set(trusted) - revoked
    added: dict[str, str] = {}
    changed = True
    while changed:
        changed = False
        for link in links:
            usable = link.source in known and link.target not in known and link.target not in revoked
            if usable and _verifies(link.source, link.sig, link_message(link.source, link.target)):
                known.add(link.target)
                added[link.target] = link.source
                changed = True
    return added


@dataclass
class Keyring:
    keys: list[str] = field(default_factory=list)
    revoked: list[str] = field(default_factory=list)


def parse_keyring(raw: bytes) -> Keyring:
    """A v1 ``release-keyring.json`` (the agent's strict format: only v, keys, revoked; at most 32 of each)."""
    if len(raw) > MAX_DOC_BYTES:
        raise KeyringError(f"{KEYRING_NAME} is larger than {MAX_DOC_BYTES} bytes")
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise KeyringError(f"{KEYRING_NAME} is not JSON") from exc
    if not isinstance(doc, dict) or doc.get("v") != 1 or not set(doc) <= {"v", "keys", "revoked"}:
        raise KeyringError(f"{KEYRING_NAME}: fields v (=1), keys and revoked only")
    out = Keyring()
    for name in ("keys", "revoked"):
        items = doc.get(name, [])
        if not isinstance(items, list) or len(items) > MAX_ENTRIES:
            raise KeyringError(f"{KEYRING_NAME}: {name} must be a list of at most {MAX_ENTRIES} keys")
        for item in items:
            if not isinstance(item, str) or not _HEX64.match(item.lower()):
                raise KeyringError(f"{KEYRING_NAME}: {name} has an item that is not 64 hex")
            key = item.lower()
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
            except ValueError as exc:
                raise KeyringError(f"{KEYRING_NAME}: {name} has an invalid Ed25519 key") from exc
            if key not in getattr(out, name):
                getattr(out, name).append(key)
    return out


def fingerprint(key_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(key_hex)).hexdigest()[:16]


@dataclass
class TrustState:
    """The importer's view: roots, learned and revoked keys. ``trusted`` is what verifies releases and payloads."""

    roots: list[str]
    learned: dict[str, AgentReleaseKey]
    revoked: dict[str, AgentReleaseKey]

    @property
    def trusted(self) -> list[str]:
        keys = list(dict.fromkeys([*self.roots, *self.learned]))
        return [k for k in keys if k not in self.revoked]

    @property
    def known(self) -> list[str]:
        """Every key a release.json may name as its signer, revoked ones included (to say why it is refused)."""
        return list(dict.fromkeys([*self.roots, *self.learned, *self.revoked]))

    def stamp(self) -> str:
        """Changes whenever the trusted or the revoked set does (cached refusals are reconsidered then)."""
        raw = ",".join(sorted(self.trusted)) + "|" + ",".join(sorted(self.revoked))
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


def load(db: Session, roots: list[str]) -> TrustState:
    rows = db.execute(select(AgentReleaseKey)).scalars().all()
    for row in rows:
        db.expunge(row)
    return TrustState(
        roots=[r.lower() for r in roots],
        learned={r.key: r for r in rows if r.status == "trusted"},
        revoked={r.key: r for r in rows if r.status == "revoked"},
    )


def learn(db: Session, key: str, *, via: str, learned_from: str | None, version: str, ref: str) -> bool:
    """Persist a trusted key; False when it is already known (trusted or revoked: a revocation never goes back)."""
    if db.get(AgentReleaseKey, key) is not None:
        return False
    db.add(
        AgentReleaseKey(
            key=key, status="trusted", via=via, learned_from=learned_from, release_version=version, source_ref=ref[:512]
        )
    )
    db.flush()
    return True


def revoke(db: Session, key: str, *, revoked_by: str, version: str, ref: str) -> bool:
    """Persist a permanent revocation; False when it was already revoked."""
    row = db.get(AgentReleaseKey, key, with_for_update=True)
    now = utc_now()
    if row is None:
        db.add(
            AgentReleaseKey(
                key=key,
                status="revoked",
                via="keyring",
                learned_from=revoked_by,
                release_version=version,
                source_ref=ref[:512],
                created_at=now,
                revoked_at=now,
            )
        )
        db.flush()
        return True
    if row.status == "revoked":
        return False
    row.status, row.revoked_at = "revoked", now
    return True


def view(db: Session, roots: list[str]) -> dict[str, Any]:
    """The trust state for the console/API: every key with where it came from (never secrets: public keys only)."""
    state = load(db, roots)
    keys: list[dict[str, Any]] = []
    for key in state.known:
        row = state.learned.get(key) or state.revoked.get(key)
        keys.append(
            {
                "key": key,
                "fingerprint": fingerprint(key),
                "status": "revoked" if key in state.revoked else "trusted",
                "root": key in state.roots,
                "via": row.via if row else "environment",
                "learned_from": row.learned_from if row else None,
                "release_version": row.release_version if row else None,
                "at": iso(row.created_at) if row else None,
                "revoked_at": iso(row.revoked_at) if row and row.revoked_at else None,
            }
        )
    return {"trusted": len(state.trusted), "keys": keys}
