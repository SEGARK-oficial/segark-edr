"""Operator CLI: ``python -m openedr.cli <command>``.

* ``migrate``       apply PostgreSQL (Alembic) and ClickHouse migrations (and ``sync-device-dim``)
* ``sync-device-dim`` copy device names/systems to ClickHouse for the hunting views
* ``bootstrap``     create the first tenant and its platform administrator (one-time password)
* ``gen-secrets``   print strong values for every secret in deploy/.env
* ``provision-roles`` set the LOGIN password of least-privileged roles (signer)
* ``check-config``  validate configuration and reach both stores
* ``verify-audit``  recompute the audit hash chain
* ``authorize-vendor-revocations`` review and sign supplier-key revocations lacking an authorization
* ``intel import FILE`` mode C of the SEGARK global reputation feed (``openedr.intel.feed``)
"""

import argparse
import base64
import json
import os
import secrets
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import func, select, text

from openedr import agent_updates, clickhouse, device_dim, license_cli
from openedr import audit as audit_mod
from openedr.api.routes_admin import qualified_username
from openedr.api.security import hash_password
from openedr.audit import record, verify_chain
from openedr.db import ping, session_scope
from openedr.models import Role, Tenant, User
from openedr.policy.base import ensure_base_policies
from openedr.policy.compiler import compile_tenant
from openedr.secret_policy import check_secret, generate_secret
from openedr.settings import get_settings
from openedr.timeutil import utc_now

BACKEND_DIR = Path(__file__).resolve().parent.parent


def _alembic() -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    return cfg


def cmd_migrate(_: argparse.Namespace) -> int:
    command.upgrade(_alembic(), "head")
    applied = clickhouse.migrate()
    print(f"postgres: at head; clickhouse: applied {applied or 'nothing new'}")
    print(f"device_dim: {device_dim.sync()} device(s) copied for the hunting views")
    # Desired manifests follow the policy model of this release (e.g. base policies of 0012): recompile
    # every tenant; idempotent, a device is only re-signed when its manifest changed.
    with session_scope() as db:
        tenants = list(db.execute(select(Tenant.id).where(Tenant.purged_at.is_(None))).scalars())
        changed = sum(compile_tenant(db, tenant_id) for tenant_id in tenants)
    print(f"policies: {changed} device manifest(s) recompiled")
    # The per-arch update catalogs follow the release selection of this release (idempotent).
    with session_scope() as db:
        # A catalog the previous signer refused is submitted again now: this upgrade may change the verdict.
        arches = agent_updates.refresh_catalogs(
            db, actor_type="system", actor_id="migrate", reason="migrate", retry_failed_after_s=0
        )
    print(f"update catalogs: {', '.join(arches) or 'unchanged'}")
    return 0


def cmd_sync_device_dim(_: argparse.Namespace) -> int:
    """Copy the device names and systems the hunting views show (``device_dim``) from PostgreSQL (owner)."""
    print(f"device_dim: {device_dim.sync()} device(s) copied")
    return 0


def cmd_bootstrap(args: argparse.Namespace) -> int:
    with session_scope() as db:
        if db.execute(select(func.count()).select_from(User)).scalar_one() and not args.allow_existing:
            print("users already exist; bootstrap only runs on an empty platform", file=sys.stderr)
            return 2
        password = generate_secret(24)
        tenant = Tenant(slug=args.tenant_slug, name=args.tenant_name)
        db.add(tenant)
        db.flush()
        tenant_id = tenant.id
        admin = User(
            tenant_id=tenant.id,
            username=(admin_name := qualified_username(args.admin_username, args.tenant_slug)),
            role=Role.ADMIN.value,
            is_platform_admin=True,
            password_hash=hash_password(password),
            must_change_password=True,
        )
        db.add(admin)
        db.flush()
        ensure_base_policies(db, tenant.id)
        record(
            db,
            action="platform.bootstrap",
            actor_type="system",
            actor_id="cli",
            tenant_id=tenant.id,
            target_type="user",
            target_id=str(admin.id),
        )
    reader_master = os.environ.get("OPENEDR_CH_READER_PASSWORD")
    if reader_master:  # the migrate job has it: give the new tenant its pinned data lake reader now
        admin_client = clickhouse._new_client(None)
        try:
            clickhouse.provision_tenant_reader(admin_client, reader_master, tenant_id)
        finally:
            admin_client.close()
    print(f"tenant {args.tenant_slug} created; platform administrator: {admin_name}")
    print(f"one-time password (change it at first login): {password}")
    return 0


SECRET_VARS = (
    "OPENEDR_CONSOLE_JWT_SECRET",
    "OPENEDR_MFA_KEY",
    "POSTGRES_PASSWORD",
    "CLICKHOUSE_PASSWORD",
    "OPENEDR_SIGNER_DB_PASSWORD",
    "OPENEDR_APP_DB_PASSWORD",
    "OPENEDR_CH_INGEST_PASSWORD",
    "OPENEDR_CH_READER_PASSWORD",
    "OPENEDR_GRAFANA_ADMIN_PASSWORD",  # observability overlay
    "OPENEDR_MONITOR_DB_PASSWORD",  # observability overlay (postgres_exporter login)
    "OPENEDR_PG_REPLICATION_PASSWORD",  # HA overlay (deploy/ha, streaming replica)
)


CH_PASSWORDS = ("OPENEDR_CH_INGEST_PASSWORD", "OPENEDR_CH_READER_PASSWORD")
# Role -> the environment variable that holds its LOGIN password (names only, no secret here).
ROLE_LOGIN_ENV = {"openedr_app": "OPENEDR_APP_DB_PASSWORD", "openedr_signer": "OPENEDR_SIGNER_DB_PASSWORD"}


def cmd_provision_roles(_: argparse.Namespace) -> int:
    """Give the least-privileged database roles their LOGIN password (from the environment)."""
    with session_scope() as db:
        for role, variable in ROLE_LOGIN_ENV.items():
            password = check_secret(variable, os.environ.get(variable), min_length=32)
            if db.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).first() is None:
                print(f"role {role} missing: run `migrate` first", file=sys.stderr)
                return 2
            # Identifiers cannot be bound: the role name is a fixed literal, the password goes through %L.
            db.execute(text("SELECT set_config('openedr.pw', :pw, true)"), {"pw": password})
            db.execute(
                text(
                    f"DO $$ BEGIN EXECUTE format('ALTER ROLE {role} LOGIN PASSWORD %L', "
                    "current_setting('openedr.pw')); END $$;"
                )
            )
            print(f"role {role}: login enabled")
    ch = {name: check_secret(name, os.environ.get(name), min_length=32) for name in CH_PASSWORDS}
    with session_scope() as db:
        tenants = [str(t) for t in db.execute(select(Tenant.id).where(Tenant.purged_at.is_(None))).scalars()]
    clickhouse.provision_users(ch["OPENEDR_CH_INGEST_PASSWORD"], ch["OPENEDR_CH_READER_PASSWORD"], tenants)
    print(f"clickhouse: {clickhouse.ingest_user()} and {len(tenants)} tenant reader(s) and hunter(s) provisioned")
    # Hunting's self-check (docs/features/hunting-sql.md): a hunter that can read system.query_log would see every
    # tenant's SQL. The API refuses to hunt then; say so here too, where an operator is looking.
    failing = clickhouse.check_hunters(ch["OPENEDR_CH_READER_PASSWORD"], tenants)
    if failing:
        print(
            "WARNING: hunting disabled: the tenant hunters can read system.query_log; enable "
            "access_control_improvements.select_from_system_db_requires_grant on the ClickHouse server",
            file=sys.stderr,
        )
    return 0


# Tenant-scoped tables, children first. The tenant row and audit_event stay (tombstone + evidence).
def _purge_tables() -> list[str]:
    """Every PostgreSQL table with tenant rows, children first (FK-safe), except the audit trail and the
    tenant row itself: they stay as the tombstone of the purge (N-21, R4-03)."""
    from openedr.models import Base

    keep = {"audit_event", "tenant"}
    return [t.name for t in reversed(Base.metadata.sorted_tables) if "tenant_id" in t.c and t.name not in keep]


def cmd_purge_tenant(args: argparse.Namespace) -> int:
    """Erase a disabled tenant's data (Postgres and ClickHouse). Irreversible; needs owner credentials."""
    import uuid as _uuid

    tenant_id = _uuid.UUID(args.tenant_id)
    with session_scope() as db:
        tenant = db.get(Tenant, tenant_id, with_for_update=True)
        if tenant is None:
            print("tenant not found", file=sys.stderr)
            return 2
        if args.confirm_slug != tenant.slug:
            print("--confirm-slug does not match the tenant slug", file=sys.stderr)
            return 2
        if tenant.disabled_at is None:
            print("disable the tenant first (POST /api/tenants/{id}/disable)", file=sys.stderr)
            return 2
        counts = {}
        for table in _purge_tables():  # identifiers from the model, not user input
            sql = text(f"DELETE FROM {table} WHERE tenant_id = :t")  # noqa: S608 - model table names
            counts[table] = db.execute(sql, {"t": tenant_id}).rowcount
        s = get_settings()
        admin = clickhouse.client()
        for table in clickhouse.tenant_tables(admin):  # events, every typed table, the IOC index
            admin.command(
                f"ALTER TABLE {s.clickhouse_database}.{table} DELETE WHERE tenant_id = {{t:String}}",
                parameters={"t": str(tenant_id)},
                settings={"mutations_sync": 1},
            )
            counts[f"clickhouse.{table}"] = -1  # mutations report no row count
        admin.command(  # o conteúdo das conversas com IA (banco próprio, datalake 0025)
            f"ALTER TABLE {clickhouse.conversations_table()} DELETE WHERE tenant_id = {{t:String}}",
            parameters={"t": str(tenant_id)},
            settings={"mutations_sync": 1},
        )
        counts["clickhouse.ai_conversation_events"] = -1
        clickhouse.drop_tenant_reader(admin, tenant_id)
        tenant.purged_at = utc_now()
        record(
            db,
            action="tenant.purge",
            actor_type="operator",
            actor_id="cli",
            tenant_id=tenant.id,
            target_type="tenant",
            target_id=str(tenant.id),
            detail={"rows": counts},
        )
    print(f"tenant {tenant_id} purged: " + ", ".join(f"{k}={v}" if v >= 0 else k for k, v in counts.items() if v))
    return 0


def cmd_gen_secrets(_: argparse.Namespace) -> int:
    from openedr import terminal

    for name in SECRET_VARS:
        print(f"{name}={generate_secret(64)}")
    # Live Response: the ES256 pair of the terminal tokens (private key: API; public key: relay).
    private, public = terminal.generate_keypair()
    print(f"OPENEDR_TERMINAL_JWT_KEY={private}")
    print(f"OPENEDR_TERMINAL_JWT_PUBLIC_KEY={public}")
    # Supplier-key revocations: the API signs each one (seed), the signer verifies (public key).
    from openedr import revocation_authz

    seed, verify_key = revocation_authz.generate()
    print(f"OPENEDR_REVOCATION_AUTHZ_KEY={seed}")
    print(f"OPENEDR_SIGNER_REVOCATION_AUTHZ_PUBLIC_KEYS={verify_key}")
    # Intel sharing (contract K7): the installation key that signs batches and the tenant pseudonym secret.
    intel_seed, intel_public = revocation_authz.generate()
    print(f"OPENEDR_INTEL_SIGNING_KEY={intel_seed}")
    # Informational (no service reads it): the public key the intel pins on this installation's first batch.
    print(f"OPENEDR_INTEL_SIGNING_PUBLIC_KEY={intel_public}")
    print(f"OPENEDR_INTEL_TENANT_HMAC_KEY={generate_secret(64)}")
    # Guarda das senhas de recuperação do BitLocker (openedr/recovery_keys.py): a KEK, 32 bytes em base64.
    print(f"OPENEDR_RECOVERY_KEK={base64.b64encode(secrets.token_bytes(32)).decode()}")
    return 0


def cmd_authorize_vendor_revocations(args: argparse.Namespace) -> int:
    """Supplier-key revocations without a valid authorization of this API's key, and the two ways to sign one.
    Needs the owner database role (the application role cannot UPDATE revocations) and
    OPENEDR_REVOCATION_AUTHZ_KEY.

    * ``--id`` (repeatable): a row from before migration 0029 (``vendor_revocation_legacy``), named one by one
      after review. A row created later without an authorization was written past the API: it is refused here
      (delete it with the owner role, investigate, and revoke through the console if it is wanted).
    * ``--rotate-from <old public key>``: re-signs, with the current key, the rows the old key had authorized.
    Without either it only lists. Every field shown comes from the database: confirm each row with its
    requester through another channel before naming it."""
    import getpass
    import uuid as _uuid

    from openedr import revocation_authz
    from openedr.models import VendorKeyRevocation

    seed = get_settings().revocation_authz_secret()
    if not seed:
        print("OPENEDR_REVOCATION_AUTHZ_KEY is not set", file=sys.stderr)
        return 2
    public = [revocation_authz.public_key_hex(seed)]
    old = [revocation_authz.check_public_key(args.rotate_from)] if args.rotate_from else []
    with session_scope() as db:
        legacy = set(db.scalars(text("SELECT id FROM vendor_revocation_legacy")))
        query = select(VendorKeyRevocation).order_by(VendorKeyRevocation.created_at, VendorKeyRevocation.id)
        if args.tenant_id:
            query = query.where(VendorKeyRevocation.tenant_id == _uuid.UUID(args.tenant_id))

        def valid(row: VendorKeyRevocation, keys: list[str]) -> bool:
            return revocation_authz.verify(
                keys, row.authz_signature, row.tenant_id, row.fingerprint, row.id, row.created_by
            )

        pending = [row for row in db.scalars(query) if not valid(row, public)]
        rotate = [row for row in pending if old and valid(row, old)]
        for row in pending:
            kind = (
                "rotate"
                if row in rotate
                else "legacy (before 0029)"
                if row.id in legacy
                else "UNEXPECTED: written past the API, never authorize it"
            )
            print(
                f"id={row.id} [{kind}] tenant={row.tenant_id} fingerprint={row.fingerprint} "
                f"created_by={row.created_by} created_at={row.created_at.isoformat()} reason={row.reason!r}"
            )
        wanted = {_uuid.UUID(i) for i in args.id or []}
        by_id = {row.id: row for row in pending}
        refused = sorted(str(i) for i in wanted if i not in by_id or i not in legacy)
        if refused:
            # All or nothing: nothing is signed when any named row is not a pending legacy row.
            print(f"refused (not a pending row from before 0029): {', '.join(refused)}", file=sys.stderr)
            return 2
        chosen = [(by_id[i], "legacy") for i in sorted(wanted)] + [
            (row, "rotate") for row in rotate if row.id not in wanted
        ]
        if not chosen:
            unexpected = sum(1 for row in pending if row.id not in legacy and row not in rotate)
            print(
                f"{len(pending)} revocation(s) without a valid authorization ({unexpected} unexpected); after review, "
                "rerun with --id <id> for each legacy one, or --rotate-from <old public key>"
            )
            return 0
        operator = f"cli:{getpass.getuser()}"
        for row, mode in chosen:
            row.authz_signature = revocation_authz.sign(seed, row.tenant_id, row.fingerprint, row.id, row.created_by)
            record(
                db,
                action="vendor_key.revoke.authorize",
                actor_type="operator",
                actor_id=operator,
                tenant_id=row.tenant_id,
                target_type="vendor_key",
                target_id=row.fingerprint,
                detail={"revocation_id": str(row.id), "mode": mode},
            )
        db.flush()
        queued = sum(compile_tenant(db, t) for t in {row.tenant_id for row, _ in chosen})
    print(f"{len(chosen)} revocation(s) authorized; {queued} policy manifest(s) queued")
    return 0


def cmd_site_bundle(args: argparse.Namespace) -> int:
    from openedr import sitebundle

    pins = [p.strip() for p in args.pins.split(",") if p.strip()]
    data = sitebundle.build(args.gateway_url, pins, Path(args.ca).read_bytes(), Path(args.keyrings))
    Path(args.out).write_bytes(data)
    print(f"site bundle written to {args.out} ({len(data)} bytes)")
    return 0


def cmd_check_config(_: argparse.Namespace) -> int:
    settings = get_settings()
    print(f"environment={settings.environment}")
    ping()
    clickhouse.ping()
    print("postgres: ok; clickhouse: ok")
    return 0


def cmd_audit_anchor(_: argparse.Namespace) -> int:
    """Print the current anchor (<max id>:<digest of every chain head>) to keep outside the host."""
    with session_scope() as db:
        top = audit_mod.head(db)
    if top is None:
        print("audit trail is empty", file=sys.stderr)
        return 1
    print(f"{top[0]}:{top[1]}")
    return 0


def cmd_verify_audit(args: argparse.Namespace) -> int:
    """Verify the hash chain and, with --anchor/--anchors-file, the heads published earlier."""
    anchors = [audit_mod.parse_anchor(a) for a in (args.anchor or [])]
    if args.anchors_file:
        for line in Path(args.anchors_file).read_text().splitlines():
            if line.strip():
                anchors.append(audit_mod.parse_anchor(line.strip()))
    if getattr(args, "from_datalake", False):  # the copies the gateway stored in ClickHouse (owner)
        rows = clickhouse.client().query("SELECT DISTINCT max_id, digest FROM audit_anchor").result_rows
        anchors += [(int(m), d.decode() if isinstance(d, bytes) else str(d)) for m, d in rows]
    with session_scope() as db:
        ok, checked, first_bad = verify_chain(db)
        bad_anchors = audit_mod.check_anchors(db, anchors)
    print(
        f"audit chain ok={ok} checked={checked} first_bad_id={first_bad} "
        f"anchors_checked={len(anchors)} anchors_failed={bad_anchors}"
    )
    return 0 if ok and not bad_anchors else 1


def cmd_intel_import(args: argparse.Namespace) -> int:
    """Mode C of the SEGARK global feed (contract C10): import the envelope of a snapshot or a delta carried by hand,
    with every check of the online cycle (signature, type, ring, sequence, validity) and no network."""
    from openedr.intel import feed

    result = feed.import_file(Path(args.file))
    print(json.dumps(result.view(), ensure_ascii=False, sort_keys=True))
    return 0 if result.outcome in ("applied", "already_applied") else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="openedr")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate").set_defaults(func=cmd_migrate)
    sub.add_parser(
        "sync-device-dim", help="copy device names and systems to the hunting views (device_dim, owner credentials)"
    ).set_defaults(func=cmd_sync_device_dim)
    boot = sub.add_parser("bootstrap")
    boot.add_argument("--tenant-slug", required=True)
    boot.add_argument("--tenant-name", required=True)
    boot.add_argument("--admin-username", required=True)
    boot.add_argument("--allow-existing", action="store_true")
    boot.set_defaults(func=cmd_bootstrap)
    sub.add_parser("gen-secrets").set_defaults(func=cmd_gen_secrets)
    sub.add_parser("provision-roles").set_defaults(func=cmd_provision_roles)
    bundle = sub.add_parser("site-bundle")
    bundle.add_argument("--gateway-url", required=True)
    bundle.add_argument("--pins", required=True, help="comma-separated SPKI pins: primary,reserve")
    bundle.add_argument("--ca", required=True)
    bundle.add_argument("--keyrings", required=True)
    bundle.add_argument("--out", required=True)
    bundle.set_defaults(func=cmd_site_bundle)
    sub.add_parser("check-config").set_defaults(func=cmd_check_config)
    sub.add_parser("audit-anchor", help="print the current audit anchor").set_defaults(func=cmd_audit_anchor)
    verify = sub.add_parser("verify-audit", help="verify the audit hash chain (and published anchors)")
    verify.add_argument("--anchor", action="append", help="<id>:<sha256> published by the API (repeatable)")
    verify.add_argument("--anchors-file", help="file with one <id>:<sha256> per line")
    verify.add_argument("--from-datalake", action="store_true", help="also check every anchor stored in ClickHouse")
    verify.set_defaults(func=cmd_verify_audit)
    purge = sub.add_parser("purge-tenant", help="erase a disabled tenant's data (irreversible)")
    purge.add_argument("--tenant-id", required=True)
    purge.add_argument("--confirm-slug", required=True)
    purge.set_defaults(func=cmd_purge_tenant)
    authz = sub.add_parser(
        "authorize-vendor-revocations",
        help="list supplier-key revocations without a valid authorization; sign reviewed legacy ones (owner role)",
    )
    authz.add_argument("--tenant-id", help="only this tenant")
    authz.add_argument("--id", action="append", help="sign this legacy revocation (repeatable, after review)")
    authz.add_argument("--rotate-from", help="re-sign the rows this old public key authorized (key rotation)")
    authz.set_defaults(func=cmd_authorize_vendor_revocations)
    license_cli.register(sub)
    intel = sub.add_parser("intel", help="SEGARK global reputation feed")
    intel_sub = intel.add_subparsers(dest="intel_cmd", required=True)
    intel_import = intel_sub.add_parser(
        "import", help="mode C: import a feed envelope (snapshot or delta) carried by hand; same checks, no network"
    )
    intel_import.add_argument("file")
    intel_import.set_defaults(func=cmd_intel_import)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
