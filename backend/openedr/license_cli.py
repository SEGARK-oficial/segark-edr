"""Operator CLI for the offline licensing flows (docs/licensing-contract-v2.md), the console's equivalents:

* ``license-request [--out FILE]``      the signed offline request (``segark-edr-request.json``), printed and written;
* ``license-bundle FILE [--apply]``     verify ``segark-edr-bundle.json``, print the diff; ``--apply`` stores
* ``usage-report [--preview] [--gap FROM,TO,REASON] [--out FILE]``  the signed usage report (never sent);
* ``release-bundle FILE``               air-gap import of a ``/v1/bundle/<track>/<release-id>.tar`` release file.

Nothing here opens a network connection: every artifact is a file the operator carries. Each state change is audited as
``operator`` ``cli:<user>``.
"""

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import Any

from openedr import install_identity, license_bundle, licensing, release_airgap, usage_report
from openedr.audit import record
from openedr.db import session_scope
from openedr.licensing import system_audit_tenant
from openedr.settings import get_settings

DEFAULT_REQUEST_FILE = "segark-edr-request.json"
DEFAULT_USAGE_FILE = "segark-edr-usage.json"


def _operator() -> str:
    return f"cli:{getpass.getuser()}"


def _dump(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)


def cmd_license_request(args: argparse.Namespace) -> int:
    settings = get_settings()
    try:
        with session_scope() as db:
            document = install_identity.build_request(db)
            payload = document["payload"]
            record(
                db,
                action="license.request",
                actor_type="operator",
                actor_id=_operator(),
                tenant_id=system_audit_tenant(db, settings),
                target_type="platform_license",
                target_id=payload["install_id"],
                detail={"install_id": payload["install_id"], "seats_in_use": payload["seats_in_use"]},
            )
    except install_identity.IdentityError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    text = _dump(document)
    Path(args.out).write_text(text + "\n")
    print(text)
    print(f"\nrequest written to {args.out}; carry it to the SEGARK portal", file=sys.stderr)
    return 0


def cmd_license_bundle(args: argparse.Namespace) -> int:
    settings = get_settings()
    raw = Path(args.file).read_bytes()
    try:
        with session_scope() as db:
            prepared = license_bundle.plan(db, raw)
            print(_dump(prepared.diff))
            if not args.apply:
                print("\nnothing saved; rerun with --apply to import", file=sys.stderr)
                return 0
            license_bundle.apply(db, prepared, user_id=None, tenant_id=None, ip=None, operator=_operator())
            licensing.check_limit(db, settings)
    except license_bundle.BundleError as exc:
        print(f"bundle refused ({exc.code}): {exc}", file=sys.stderr)
        return 1
    print("\nbundle imported", file=sys.stderr)
    return 0


def cmd_usage_report(args: argparse.Namespace) -> int:
    declared: list[dict[str, str]] = []
    for item in args.gap or []:
        parts = item.split(",")
        if len(parts) != 3:
            print("--gap FROM,TO,REASON (RFC 3339 times; reason restore or missing)", file=sys.stderr)
            return 2
        declared.append({"from": parts[0], "to": parts[1], "reason": parts[2]})
    try:
        gaps = usage_report.parse_gaps(declared)
        with session_scope() as db:
            if args.preview:
                print(_dump({"payload": usage_report.preview(db, gaps)}))
                print("\npreview only: nothing generated or stored", file=sys.stderr)
                return 0
            document = usage_report.generate(db, gaps, user_id=None, tenant_id=None, ip=None, operator=_operator())
    except usage_report.UsageError as exc:
        print(f"usage report refused ({exc.code}): {exc}", file=sys.stderr)
        return 1
    except install_identity.IdentityError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    text = _dump(document)
    Path(args.out).write_text(text + "\n")
    print(text)
    print(
        f"\nreport seq {document['payload']['seq']} written to {args.out}; the platform sends nothing", file=sys.stderr
    )
    return 0


def cmd_release_bundle(args: argparse.Namespace) -> int:
    result = release_airgap.import_bundle(Path(args.file))
    print(_dump({k: result[k] for k in ("outcome", "error", "counts") if k in result}))
    return 0 if result["outcome"] in ("ok", "partial") else 1


def register(sub: Any) -> None:
    request = sub.add_parser("license-request", help="the signed offline license request (segark-edr-request.json)")
    request.add_argument("--out", default=DEFAULT_REQUEST_FILE)
    request.set_defaults(func=cmd_license_request)
    bundle = sub.add_parser("license-bundle", help="verify (and with --apply import) segark-edr-bundle.json")
    bundle.add_argument("file")
    bundle.add_argument("--apply", action="store_true", help="store it; without this only the diff is printed")
    bundle.set_defaults(func=cmd_license_bundle)
    usage = sub.add_parser("usage-report", help="the signed usage report (optional, manual, never sent)")
    usage.add_argument("--preview", action="store_true", help="print what it would say; consume no sequence number")
    usage.add_argument("--gap", action="append", help="declare a gap: FROM,TO,REASON (restore|missing)")
    usage.add_argument("--out", default=DEFAULT_USAGE_FILE)
    usage.set_defaults(func=cmd_usage_report)
    release = sub.add_parser("release-bundle", help="air-gap import of a /v1/bundle/<track>/<release-id>.tar file")
    release.add_argument("file")
    release.set_defaults(func=cmd_release_bundle)
