"""device lifecycle: state ``superseded`` (W4.3)

Revision ID: 0018
Revises: 0017
Create Date: 2026-10-23 12:00:00.000000

Agent contract §10 (docs/features/live-response.md "Presence", docs/ARCHITECTURE.md "Reinstall vs clone"):

* ``superseded``: the same host (``machine_id_hash``) enrolled again in the same tenant and its old record
  went quiet. Every agent route of the old record answers 410 ``device_superseded``; the agent stops and exits
  54. The check constraint gains the state.
* The rule is applied to the existing ``active`` rows, per (tenant, ``machine_id_hash``):

  * the **keeper** is the record heard from last: the greatest ``COALESCE(last_seen_at, enrolled_at)``
    (not the latest enrollment: a record enrolled later whose agent never talked is not the live one);
  * another record becomes ``superseded`` (``superseded_by`` = the keeper) **only when it had no contact for
    a day** (generous on purpose: the platform is down while it migrates, and the gateway resolves what is left at run
    time, see below). Records heard from within that day stay ``active``, both of them, and the keeper gets the
    ``possible_clone_of`` hint (the most recently heard of the others): two live records of one host are a
    clone, or a reinstall too recent to judge. The gateway's deferred replacement settles a reinstall as soon
    as the keeper talks and the other one has been quiet for the presence window (``presence_timeout_s``);
  * rows the previous code had already linked (``superseded_by`` set while still ``active``): quiet for
    a day → ``superseded`` (the link kept); heard from within it → the link is cleared and the row is
    judged with the rest of its host, like any live record.

* What ``_supersede`` does at run time is done for every record superseded here: its sessions are revoked,
  its undelivered actions (``requested``/``queued``) are cancelled with ``{"reason": "device_superseded",
  "superseded_by": …}`` (and an ``action_event``; a cancelled isolation request puts back the isolation state it
  had changed, as ``actions.transition`` does), and its Live Response sessions still open end ``failed`` with
  the reason ``device_superseded``. No audit event is written here (the audit chain is the application's).
* Presence (the command poll and the push stream, "present" for Live Response) lives in ``device_presence``
  (migration 0020), not in a ``device`` column.

Downgrade: ``superseded`` rows go back to ``active`` with ``superseded_by`` kept (the previous model). The
cancelled actions, failed sessions, revoked credentials, cleared links and clone hints stay as they are.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

STATES = "'active','blocked','deregistered','revoked'"


def upgrade() -> None:
    op.drop_constraint("ck_device_state", "device", type_="check")
    op.create_check_constraint("ck_device_state", "device", f"state in ({STATES},'superseded')")
    # The records this migration supersedes, with their successor.
    op.execute("CREATE TEMPORARY TABLE m0018_gone (id uuid PRIMARY KEY, successor uuid) ON COMMIT DROP")
    # 1. The previous code's links (superseded_by on an active row), quiet for a day: superseded, link kept.
    op.execute(
        """
        INSERT INTO m0018_gone (id, successor)
        SELECT id, superseded_by FROM device
         WHERE state = 'active' AND superseded_by IS NOT NULL AND COALESCE(last_seen_at, enrolled_at) < now() - interval '1 day'
        """
    )
    # 2. Linked rows heard from within the day are live records: the link goes (the lists hide linked rows).
    op.execute(
        """
        UPDATE device SET superseded_by = NULL, updated_at = now()
         WHERE state = 'active' AND superseded_by IS NOT NULL AND id NOT IN (SELECT id FROM m0018_gone)
        """
    )
    # 3. Same host: the record heard from last is kept; the others are superseded only when quiet for a day.
    op.execute(
        """
        INSERT INTO m0018_gone (id, successor)
        SELECT id, keeper FROM (
            SELECT id, COALESCE(last_seen_at, enrolled_at) AS contact,
                   first_value(id) OVER (
                       PARTITION BY tenant_id, machine_id_hash
                       ORDER BY COALESCE(last_seen_at, enrolled_at) DESC, enrolled_at DESC, id DESC
                   ) AS keeper
              FROM device
             WHERE state = 'active' AND machine_id_hash IS NOT NULL AND machine_id_hash <> ''
               AND id NOT IN (SELECT id FROM m0018_gone)
        ) ranked
         WHERE id <> keeper AND contact < now() - interval '1 day'
        """
    )
    # 4. Two live records of one host: both stay active and the keeper points at the most recent other one.
    op.execute(
        """
        WITH live AS (
            SELECT id, tenant_id, machine_id_hash,
                   row_number() OVER (
                       PARTITION BY tenant_id, machine_id_hash
                       ORDER BY COALESCE(last_seen_at, enrolled_at) DESC, enrolled_at DESC, id DESC
                   ) AS rank
              FROM device
             WHERE state = 'active' AND machine_id_hash IS NOT NULL AND machine_id_hash <> ''
               AND id NOT IN (SELECT id FROM m0018_gone)
        )
        UPDATE device d
           SET possible_clone_of = second.id, updated_at = now()
          FROM live keeper
          JOIN live second
            ON second.tenant_id = keeper.tenant_id AND second.machine_id_hash = keeper.machine_id_hash
           AND second.rank = 2
         WHERE keeper.rank = 1 AND d.id = keeper.id AND d.possible_clone_of IS NULL
        """
    )
    # 5. Supersede, as the gateway's _supersede does.
    op.execute(
        """
        UPDATE device d
           SET state = 'superseded', superseded_by = g.successor, state_changed_at = now(), updated_at = now()
          FROM m0018_gone g
         WHERE d.id = g.id
        """
    )
    op.execute(
        """
        UPDATE device_session
           SET revoked_at = now(), revoke_reason = 'superseded'
         WHERE revoked_at IS NULL AND device_id IN (SELECT id FROM m0018_gone)
        """
    )
    op.execute(
        """
        CREATE TEMPORARY TABLE m0018_cancelled ON COMMIT DROP AS
        SELECT a.id, a.tenant_id, a.device_id, a.state AS from_state, a.created_at,
               jsonb_build_object('reason', 'device_superseded', 'superseded_by', g.successor::text) AS detail
          FROM action a JOIN m0018_gone g ON g.id = a.device_id
         WHERE a.state IN ('requested', 'queued')
        """
    )
    op.execute(
        """
        UPDATE action a
           SET state = 'cancelled', completed_at = now(), updated_at = now(),
               result = COALESCE(a.result, '{}'::jsonb) || c.detail
          FROM m0018_cancelled c
         WHERE a.id = c.id
        """
    )
    op.execute(
        """
        INSERT INTO action_event (action_id, tenant_id, at, from_state, to_state, actor, detail)
        SELECT id, tenant_id, now(), from_state, 'cancelled', 'system:lifecycle', detail FROM m0018_cancelled
        """
    )
    # A cancelled isolation request puts back the isolation state it had changed (actions._apply_isolation),
    # unless a newer isolation action is still in flight.
    op.execute(
        """
        UPDATE device d
           SET isolation_state = COALESCE(x.prior, 'unknown'), isolation_changed_at = now()
          FROM (
              SELECT DISTINCT ON (a.device_id) a.device_id, a.created_at, a.result->>'prior_isolation_state' AS prior
                FROM action a JOIN m0018_cancelled c ON c.id = a.id
               WHERE a.app_id = 'ISOLATION' AND a.kind = 'Isolation'
               ORDER BY a.device_id, a.created_at DESC
          ) x
         WHERE d.id = x.device_id
           AND NOT EXISTS (
               SELECT 1 FROM action n
                WHERE n.device_id = x.device_id AND n.app_id = 'ISOLATION' AND n.created_at > x.created_at
                  AND n.state NOT IN ('succeeded', 'failed', 'rejected', 'expired', 'cancelled')
           )
        """
    )
    op.execute(
        """
        UPDATE terminal_session
           SET state = 'failed', closed_at = now(), close_reason = 'device_superseded'
         WHERE state IN ('pending', 'connected') AND device_id IN (SELECT id FROM m0018_gone)
        """
    )


def downgrade() -> None:
    op.execute("UPDATE device SET state = 'active' WHERE state = 'superseded'")
    op.drop_constraint("ck_device_state", "device", type_="check")
    op.create_check_constraint("ck_device_state", "device", f"state in ({STATES})")
