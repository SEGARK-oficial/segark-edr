"""ELF ML in block in the base threat protection policies; the SEGARK feed in the agents' block lists

Revision ID: 0073
Revises: 0072
Create Date: 2026-12-09 12:00:00.000000

Incident of 2026-12-09 (lab, Gunra Linux): the ``antimalware`` chunk carried no ``ml`` member (the stored policy had
the ELF ML ``off``, the recommended value until now), so the agent ran with the ML off; and the SEGARK feed only
answered the asynchronous cloud lookup, which lets the first exec run on a cache miss.

Upgrade:

* Every **base** threat protection policy (servers and workstations) whose PUBLISHED version still has the ELF ML at
  the former default (no ``antimalware.ml`` at all, or ``ml.elf`` = ``{"mode": "off", "features": false}``) gets a new
  version, published, with ``ml.elf.mode = "block"`` (features off). A version without ``ml`` also gets
  ``ml.pe = {"mode": "off"}`` (the stored form always has both; the PE ML keeps the recommended ``off``). The
  compiler sends ``block`` only with the policy's prevention acceptance (``prevention.opt_in``), ``alert`` without
  it, and the agent denies the exec only in the model's measured block band (the model published today has none:
  in practice it alerts). Each new version is audited (``policy.migrate``, the diff, in the tenant's hash chain) and
  its note says what changed and which version it replaced.
  Left as they are: every non-base (customized) policy, and a base policy whose administrator chose ``report`` or
  ``alert`` (or features on): the console marks them "Não recomendado" (the ELF ML field is advisory now).
* ``intel_feed_state.block_digest``: what the SEGARK feed put in the devices' ``av_blocklist`` at the last
  recompilation (NULL here, so the feed service recompiles every tenant once on its next cycle); index
  ``ix_intel_feed_entry_block`` (verdict, published_at) for that read.

Downgrade: the versions created here are deleted where they are still the published one, and the version they
replaced is published again (the note carries its number); the column and the index are dropped. Audit rows stay
(append-only trail).
"""

import hashlib
import json
import re
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from alembic import op

revision: str = "0073"
down_revision: str | None = "0072"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOTE_PREFIX = "ML de executáveis ELF em bloqueio (migração 0073)"
NOTE = NOTE_PREFIX + "; substitui a v{previous}"
_PREVIOUS = re.compile(r"substitui a v(\d+)$")
OLD_ELF = {"mode": "off", "features": False}
NEW_ELF = {"mode": "block", "features": False}
PE_DEFAULT = {"mode": "off"}
GENESIS = "0" * 64


# Frozen copy of openedr.audit (the hash chain): a migration never imports application code.
def _lock_key(chain: str) -> int:
    return int.from_bytes(hashlib.sha256(f"openedr-audit:{chain}".encode()).digest()[:8], "big", signed=True)


def _digest(prev_hash: str, fields: dict[str, Any]) -> str:
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(prev_hash.encode() + canonical).hexdigest()


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _audit(conn: sa.Connection, tenant_id: uuid.UUID, at: datetime, policy_id: uuid.UUID, detail: dict) -> None:
    chain = str(tenant_id)
    conn.execute(sa.text("SELECT pg_advisory_xact_lock(:k)"), {"k": _lock_key(chain)})
    prev = conn.execute(
        sa.text("SELECT hash FROM audit_event WHERE chain_key = :c ORDER BY id DESC LIMIT 1"), {"c": chain}
    ).scalar()
    prev_hash = prev or GENESIS
    row = {
        "tenant_id": str(tenant_id),
        "at": _iso(at),
        "actor_type": "system",
        "actor_id": "migration:0073",
        "action": "policy.migrate",
        "target_type": "policy",
        "target_id": str(policy_id),
        "outcome": "success",
        "ip": None,
        "detail": detail,
    }
    conn.execute(
        sa.text(
            "INSERT INTO audit_event (tenant_id, at, actor_type, actor_id, action, target_type, target_id, outcome, ip,"
            " detail, prev_hash, hash, chain_key) VALUES (:t, :at, 'system', 'migration:0073', 'policy.migrate',"
            " 'policy', :target, 'success', NULL, CAST(:d AS jsonb), :prev, :h, :c)"
        ),
        {
            "t": tenant_id,
            "at": at,
            "target": str(policy_id),
            "d": json.dumps(detail),
            "prev": prev_hash,
            "h": _digest(prev_hash, row),
            "c": chain,
        },
    )


def _at_former_default(content: Any) -> bool:
    """The published content still has the ELF ML as the platform left it (absent, or off without features)."""
    if not isinstance(content, dict) or not isinstance(content.get("antimalware"), dict):
        return False
    ml = content["antimalware"].get("ml")
    if ml is None:
        return True
    return isinstance(ml, dict) and ml.get("elf") in (None, OLD_ELF)


def upgrade() -> None:
    op.add_column("intel_feed_state", sa.Column("block_digest", sa.String(64), nullable=True))
    op.create_index("ix_intel_feed_entry_block", "intel_feed_entry", ["verdict", "published_at"])
    conn = op.get_bind()
    now = datetime.now(UTC)
    rows = conn.execute(
        sa.text(
            "SELECT p.id, p.tenant_id, p.published_version, v.content FROM policy p JOIN policy_version v"
            " ON v.policy_id = p.id AND v.version = p.published_version"
            " WHERE p.is_base AND p.type = 'threat_protection' ORDER BY p.tenant_id, p.id"
        )
    ).all()
    for policy_id, tenant_id, published, content in rows:
        if not _at_former_default(content):
            continue
        antimalware = dict(content["antimalware"])
        old_ml = antimalware.get("ml")
        old_elf = old_ml.get("elf") if isinstance(old_ml, dict) else None
        ml = dict(old_ml) if isinstance(old_ml, dict) else {}
        ml["elf"] = dict(NEW_ELF)
        ml.setdefault("pe", dict(PE_DEFAULT))
        antimalware["ml"] = ml
        new_content = {**content, "antimalware": antimalware}
        number = conn.execute(
            sa.text("SELECT max(version) FROM policy_version WHERE policy_id = :p"), {"p": policy_id}
        ).scalar_one()
        number += 1
        note = NOTE.format(previous=published)
        conn.execute(
            sa.text("UPDATE policy_version SET state = 'superseded' WHERE policy_id = :p AND state = 'published'"),
            {"p": policy_id},
        )
        conn.execute(
            sa.text(
                "INSERT INTO policy_version (id, policy_id, tenant_id, version, content, state, note, created_at,"
                " published_at) VALUES (:id, :p, :t, :v, CAST(:c AS jsonb), 'published', :note, :now, :now)"
            ),
            {
                "id": uuid.uuid4(),
                "p": policy_id,
                "t": tenant_id,
                "v": number,
                "c": json.dumps(new_content),
                "note": note,
                "now": now,
            },
        )
        conn.execute(
            sa.text("UPDATE policy SET published_version = :v, updated_at = :now WHERE id = :p"),
            {"v": number, "now": now, "p": policy_id},
        )
        diff = [{"path": "antimalware.ml.elf.mode", "before": (old_elf or {}).get("mode"), "after": "block"}]
        if not isinstance(old_ml, dict) or "pe" not in old_ml:
            diff.append({"path": "antimalware.ml.pe.mode", "before": None, "after": "off"})
        _audit(
            conn,
            tenant_id,
            now,
            policy_id,
            {"migration": "0073", "version": number, "previous_version": published, "note": note, "diff": diff},
        )


def downgrade() -> None:
    conn = op.get_bind()
    rows = conn.execute(
        sa.text(
            "SELECT p.id, v.version, v.note FROM policy p JOIN policy_version v"
            " ON v.policy_id = p.id AND v.version = p.published_version"
            " WHERE p.is_base AND p.type = 'threat_protection' AND v.created_by IS NULL AND v.note LIKE :prefix"
        ),
        {"prefix": NOTE_PREFIX + "%"},
    ).all()
    for policy_id, version, note in rows:
        match = _PREVIOUS.search(note or "")
        if match is None:
            continue
        previous = int(match.group(1))
        conn.execute(
            sa.text("DELETE FROM policy_version WHERE policy_id = :p AND version = :v"), {"p": policy_id, "v": version}
        )
        conn.execute(
            sa.text("UPDATE policy_version SET state = 'published' WHERE policy_id = :p AND version = :v"),
            {"p": policy_id, "v": previous},
        )
        conn.execute(sa.text("UPDATE policy SET published_version = :v WHERE id = :p"), {"v": previous, "p": policy_id})
    op.drop_index("ix_intel_feed_entry_block", table_name="intel_feed_entry")
    op.drop_column("intel_feed_state", "block_digest")
