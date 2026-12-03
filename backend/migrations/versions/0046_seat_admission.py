"""seat admission: the observe/enforce switch, its counters and the cohort baseline (docs/features/license-seats.md)

Revision ID: 0046
Revises: 0045
Create Date: 2026-11-11 18:00:00.000000

Additive. ``platform_license`` (the singleton row of the installation's license) gets:

* ``seat_mode`` (``observe`` | ``enforce``, default ``observe``): observe computes and audits what WOULD be refused
  and refuses nothing, so no installation changes behavior when it is upgraded; enforce refuses the enrollment of a
  NEW identity above the installation's capacity. ``seat_enforce_from``: observe turns into enforce at that moment.
* ``seat_cohort`` (``legacy`` | ``new``) and ``seat_baseline_devices``/``seat_baseline_at``: written ONCE here.
  ``legacy`` = the installation already had enrolled devices when it was upgraded (it gets an observation window
  before enforcement); the baseline is the number of seat-occupying devices at that moment, to verify the backfill.
* the local decision counters ``seat_observed_*`` (would-refuse in observe) and ``seat_refused_*`` (enforce).

``ix_device_seat_occupying``: partial index that serves the installation-wide seat count (state active or blocked).

The backfill creates the singleton row when it does not exist (the license is stored there; no token is set) and
touches NO device, session, policy or history row. Verification (must be equal before and after)::

    SELECT state, count(*) FROM device GROUP BY state;   -- unchanged
    SELECT seat_cohort, seat_baseline_devices FROM platform_license;
    SELECT count(*) FROM device WHERE state IN ('active','blocked');  -- = seat_baseline_devices at upgrade time

Downgrade drops the columns and the index (the code of 0045 ignores them, so versions can coexist).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0046"
down_revision: str | None = "0045"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("platform_license", sa.Column("seat_mode", sa.String(8), nullable=False, server_default="observe"))
    op.add_column("platform_license", sa.Column("seat_cohort", sa.String(8), nullable=False, server_default="new"))
    op.add_column("platform_license", sa.Column("seat_enforce_from", sa.DateTime(timezone=True), nullable=True))
    op.add_column("platform_license", sa.Column("seat_baseline_devices", sa.Integer(), nullable=True))
    op.add_column("platform_license", sa.Column("seat_baseline_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "platform_license", sa.Column("seat_observed_total", sa.BigInteger(), nullable=False, server_default="0")
    )
    op.add_column("platform_license", sa.Column("seat_observed_last_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "platform_license", sa.Column("seat_refused_total", sa.BigInteger(), nullable=False, server_default="0")
    )
    op.add_column("platform_license", sa.Column("seat_refused_last_at", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint(
        "ck_platform_license_seat_mode", "platform_license", "seat_mode in ('observe','enforce')"
    )
    op.create_check_constraint("ck_platform_license_seat_cohort", "platform_license", "seat_cohort in ('legacy','new')")
    op.create_index(
        "ix_device_seat_occupying", "device", ["id"], postgresql_where=sa.text("state IN ('active','blocked')")
    )
    # Backfill: the singleton row, the cohort and the baseline. No device is touched.
    op.execute("INSERT INTO platform_license (id, updated_at) VALUES (1, now()) ON CONFLICT (id) DO NOTHING")
    op.execute(
        """
        UPDATE platform_license SET
            seat_baseline_devices = (SELECT count(*) FROM device WHERE state IN ('active','blocked')),
            seat_baseline_at = now(),
            seat_cohort = CASE WHEN EXISTS (SELECT 1 FROM device) THEN 'legacy' ELSE 'new' END
        WHERE id = 1
        """
    )


def downgrade() -> None:
    op.drop_index("ix_device_seat_occupying", table_name="device")
    op.drop_constraint("ck_platform_license_seat_cohort", "platform_license", type_="check")
    op.drop_constraint("ck_platform_license_seat_mode", "platform_license", type_="check")
    for column in (
        "seat_refused_last_at",
        "seat_refused_total",
        "seat_observed_last_at",
        "seat_observed_total",
        "seat_baseline_at",
        "seat_baseline_devices",
        "seat_enforce_from",
        "seat_cohort",
        "seat_mode",
    ):
        op.drop_column("platform_license", column)
