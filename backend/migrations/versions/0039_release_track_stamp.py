"""release_track_stamp: the newest signed track timestamp accepted per index (security review M2)

Revision ID: 0039
Revises: 0038
Create Date: 2026-11-05 12:00:00.000000

The release importer refuses a timestamp.json older than the newest one it already accepted for the same index
(host + track directory), even if that older one is still inside its validity window: an index served frozen or
rolled back cannot hide newer releases (TUF timestamp role). Downgrade: the table is dropped (the importer then
accepts any valid timestamp again).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0039"
down_revision: str | None = "0038"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "release_track_stamp",
        sa.Column("track", sa.String(255), primary_key=True),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("release_track_stamp")
