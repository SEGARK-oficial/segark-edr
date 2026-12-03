"""Signed authorization of supplier-key revocations; the signer reads them to refuse unauthorized ones.

``authz_signature`` is the API's Ed25519 signature over the tenant, fingerprint, row id and requester
(``openedr/revocation_authz.py``). The application role still cannot UPDATE or DELETE a revocation: it writes
the authorization in the same INSERT. The compiler ships only authorized rows and the signer refuses any other.

* ``vendor_revocation_legacy``: the rows that existed before this revision (no authorization could exist yet).
  Only those may be signed later by an operator (``openedr authorize-vendor-revocations --id``, owner role); an
  unsigned row created after this revision was written past the API and is never laundered by that command.
  The application role may only read it.
* ``device_tenant_binding`` + trigger ``device_tenant_guard`` (SECURITY DEFINER): a device never changes tenant,
  not even by delete and reinsert of its id. The signer checks each revocation against the device's tenant, so
  moving a device into a tenant holding an authorized revocation would otherwise deliver it across tenants.
  The application role may only read the binding and, not owning the table, cannot disable the trigger.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0029"
down_revision: str | None = "0028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_GUARD = r"""
CREATE OR REPLACE FUNCTION device_tenant_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    bound uuid;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
            RAISE EXCEPTION 'a device never changes tenant (device %)', OLD.id USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    INSERT INTO device_tenant_binding (device_id, tenant_id) VALUES (NEW.id, NEW.tenant_id)
        ON CONFLICT (device_id) DO NOTHING;
    SELECT b.tenant_id INTO bound FROM device_tenant_binding b WHERE b.device_id = NEW.id;
    IF bound IS DISTINCT FROM NEW.tenant_id THEN
        RAISE EXCEPTION 'device % is bound to another tenant', NEW.id USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$
"""


def upgrade() -> None:
    op.add_column("vendor_key_revocation", sa.Column("authz_signature", sa.String(128), nullable=True))
    op.create_check_constraint(
        "ck_vendor_key_authorization",
        "vendor_key_revocation",
        "authz_signature IS NULL OR authz_signature ~ '^[0-9a-f]{128}$'",
    )
    op.execute("GRANT SELECT ON vendor_key_revocation TO openedr_signer")

    op.create_table(
        "vendor_revocation_legacy",
        sa.Column(
            "id",
            sa.Uuid(),
            sa.ForeignKey("vendor_key_revocation.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )
    op.execute("INSERT INTO vendor_revocation_legacy (id) SELECT id FROM vendor_key_revocation")
    op.execute("REVOKE ALL ON vendor_revocation_legacy FROM openedr_app")
    op.execute("GRANT SELECT ON vendor_revocation_legacy TO openedr_app")

    op.create_table(
        "device_tenant_binding",
        sa.Column("device_id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("bound_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.execute("INSERT INTO device_tenant_binding (device_id, tenant_id) SELECT id, tenant_id FROM device")
    op.execute("REVOKE ALL ON device_tenant_binding FROM openedr_app")
    op.execute("GRANT SELECT ON device_tenant_binding TO openedr_app")
    op.execute(_GUARD)
    op.execute("REVOKE ALL ON FUNCTION device_tenant_guard() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER device_tenant_guard BEFORE INSERT OR UPDATE OF id, tenant_id ON device "
        "FOR EACH ROW EXECUTE FUNCTION device_tenant_guard()"
    )


def downgrade() -> None:
    # Dropping the column would discard every authorization: after a re-upgrade each tenant's revocations
    # would wait for an operator again. Refuse while any exists.
    signed = op.get_bind().scalar(
        sa.text("SELECT count(*) FROM vendor_key_revocation WHERE authz_signature IS NOT NULL")
    )
    if signed:
        raise RuntimeError(
            f"{signed} supplier-key revocation authorization(s) would be lost; keep revision 0029 "
            "(a downgrade below it is only for databases without authorized revocations)"
        )
    op.execute("DROP TRIGGER IF EXISTS device_tenant_guard ON device")
    op.execute("DROP FUNCTION IF EXISTS device_tenant_guard()")
    op.drop_table("device_tenant_binding")
    op.drop_table("vendor_revocation_legacy")
    op.execute("REVOKE SELECT ON vendor_key_revocation FROM openedr_signer")
    op.drop_constraint("ck_vendor_key_authorization", "vendor_key_revocation", type_="check")
    op.drop_column("vendor_key_revocation", "authz_signature")
