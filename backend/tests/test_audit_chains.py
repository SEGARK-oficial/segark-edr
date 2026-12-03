"""N-15: one audit hash chain per tenant (no global lock); anchors cover every chain."""

import argparse

from sqlalchemy import create_engine, select, text

from openedr import audit
from openedr.db import session_scope
from openedr.models import AuditEvent
from tests.conftest import _OWNER_URL, make_tenant


def _event(tenant, action="test.chain"):
    with session_scope() as db:
        e = audit.record(db, action=action, actor_type="system", actor_id="t", tenant_id=tenant)
        return e.id


def test_each_tenant_has_its_own_chain():
    a, b = make_tenant(), make_tenant()
    a1, b1, a2 = _event(a), _event(b), _event(a)
    with session_scope() as db:
        rows = {r.id: r for r in db.execute(select(AuditEvent).where(AuditEvent.id.in_([a1, b1, a2]))).scalars()}
        assert rows[a2].prev_hash == rows[a1].hash  # linked within tenant a, skipping tenant b's row
        assert rows[b1].prev_hash == audit.GENESIS and rows[b1].chain_key == str(b)
        assert audit.verify_chain(db)[0] is True


def test_removing_the_tail_of_an_older_chain_breaks_the_anchor():
    """The removed row is the newest of tenant a's chain but not the newest overall."""
    a, b = make_tenant(), make_tenant()
    _event(a)
    victim = _event(a)
    _event(b)
    with session_scope() as db:
        anchor = audit.head(db)
    owner = create_engine(_OWNER_URL)
    with owner.begin() as conn:
        conn.execute(text("ALTER TABLE audit_event DISABLE TRIGGER USER"))
        conn.execute(text("DELETE FROM audit_event WHERE id = :i"), {"i": victim})
        conn.execute(text("ALTER TABLE audit_event ENABLE TRIGGER USER"))
    owner.dispose()
    with session_scope() as db:
        assert audit.verify_chain(db)[0] is True  # a removed tail is invisible to the chains alone
        assert audit.check_anchors(db, [anchor]) == [anchor[0]]


def test_anchor_cli_round_trip(capsys):
    from openedr.cli import cmd_audit_anchor, cmd_verify_audit

    _event(make_tenant())
    assert cmd_audit_anchor(argparse.Namespace()) == 0
    printed = capsys.readouterr().out.strip().splitlines()[-1]
    _event(make_tenant())  # later events do not invalidate an earlier anchor
    assert cmd_verify_audit(argparse.Namespace(anchor=[printed], anchors_file=None)) == 0


def test_gateway_stores_anchors_in_the_datalake_and_verify_uses_them():
    """R2-04: anchors also live in ClickHouse (insert-only for the gateway); a removed row is caught."""
    from openedr import clickhouse
    from openedr.cli import cmd_verify_audit
    from openedr.gateway.app import _anchor_audit

    tenant = make_tenant()
    victim = _event(tenant)
    _anchor_audit()
    stored = clickhouse.client().query("SELECT count() FROM audit_anchor").result_rows[0][0]
    assert stored >= 1
    args = argparse.Namespace(anchor=None, anchors_file=None, from_datalake=True)
    assert cmd_verify_audit(args) == 0
    owner = create_engine(_OWNER_URL)
    with owner.begin() as conn:
        conn.execute(text("ALTER TABLE audit_event DISABLE TRIGGER USER"))
        conn.execute(text("DELETE FROM audit_event WHERE id = :i"), {"i": victim})
        conn.execute(text("ALTER TABLE audit_event ENABLE TRIGGER USER"))
    owner.dispose()
    assert cmd_verify_audit(args) == 1
