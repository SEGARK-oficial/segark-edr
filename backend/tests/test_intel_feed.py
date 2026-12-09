"""SEGARK global reputation feed (segark-labs docs/contratos/fase2.md: format C7, platform C10).

Verification with the contract's vector and with packages signed by the vector's test key (signature, canonical form,
type, ring, anti-rollback, delta base, validity), the state that keeps the last valid package, suspension and
resumption, the offline import (mode C), the sync cycle against a fake distribution server (modes A/B), the lookup with
the policy option on and off (the tenant's allow entry always wins), the policy option itself (risky, on in a new
policy, off in stored versions, never in the agent chunk), the retrospective correlation (C6), the console and the
metrics."""

import base64
import json
import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import delete, select
from sqlalchemy.orm.attributes import flag_modified

from openedr import cli
from openedr.alerts import INTEL_REPUTATION_POLICY
from openedr.db import session_scope
from openedr.intel import feed, records
from openedr.metrics import REGISTRY
from openedr.models import (
    Alert,
    AuditEvent,
    Device,
    IntelFeedEntry,
    IntelFeedState,
    Policy,
    PolicyChunk,
    PolicyVersion,
)
from openedr.policy import types as T
from openedr.policy.base import ensure_base_policies
from openedr.policy.compiler import compile_device
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user

VECTOR = json.loads((Path(__file__).parent / "fixtures" / "intel_feed_vector.json").read_text())
# The contract's test key (seed 00..1f): never trusted outside tests.
SK = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
OTHER = Ed25519PrivateKey.generate()
# Fresh hashes per run: the other suites leave alerts and devices behind (the feed and C6 are installation-wide).
H1, H2, H3, H4 = (os.urandom(32).hex() for _ in range(4))


def _hex(sk: Ed25519PrivateKey) -> str:
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


PUB = _hex(SK)


@pytest.fixture(autouse=True)
def feed_env(monkeypatch: pytest.MonkeyPatch):
    s = get_settings()
    monkeypatch.setattr(s, "intel_feed_pubkeys", [PUB])
    monkeypatch.setattr(s, "intel_feed_ring", "stable")
    monkeypatch.setattr(s, "intel_feed_enabled", True)
    monkeypatch.setattr(s, "intel_feed_url", "https://dist.test")
    _wipe()
    yield s
    _wipe()  # the feed is installation-wide: never leave entries for the other suites' lookups


def _wipe() -> None:
    with session_scope() as db:
        db.execute(delete(IntelFeedEntry))
        db.execute(delete(IntelFeedState))


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def entry(sha: str, verdict: str = "malware", name: str | None = "Linux/Teste", *, life: int = 30 * 86400, **extra):
    published = extra.pop("published_at", int(time.time()) - 60)
    return {
        "sha256": sha,
        "verdict": verdict,
        "name": name,
        "score": 97,
        "score_version": "score-v0",
        "reason_id": "r-teste-1",
        "version": 1,
        "published_at": published,
        "expires_at": published + life,
        **extra,
    }


def manifest(
    seq: int,
    kind: str = "snapshot",
    *,
    base: int | None = None,
    entries: tuple = (),
    removals: tuple = (),
    ring: str = "stable",
    suspended: bool = False,
    issued: int | None = None,
    life: int | None = None,
) -> dict[str, Any]:
    issued = issued if issued is not None else int(time.time()) - 60
    doc: dict[str, Any] = {
        "type": feed.TYPE,
        "ring": ring,
        "kind": kind,
        "seq": seq,
        "issued_at": issued,
        "expires_at": issued + (life or (6 * 86400 if kind == "snapshot" else 86400)),
        "suspended": suspended,
        "key_id": "intel-feed-test",
        "entries": list(entries),
        "removals": list(removals),
    }
    if kind == "delta":
        doc["base_seq"] = seq - 1 if base is None else base
    return doc


def envelope(doc: dict[str, Any], sk: Ed25519PrivateKey = SK, raw: bytes | None = None) -> dict[str, Any]:
    data = raw if raw is not None else feed.canonical(doc)
    return {"manifest": _b64(data), "signature": _b64(sk.sign(data)), "key_id": doc.get("key_id", "intel-feed-test")}


def _process(env: dict[str, Any], **kw) -> feed.Result:
    return feed.process(env, source="dist", actor_type="system", actor_id="intel-feed", **kw)


def _state() -> IntelFeedState | None:
    with session_scope() as db:
        st = db.get(IntelFeedState, 1)
        if st is not None:
            db.expunge(st)
        return st


def _entries() -> dict[str, IntelFeedEntry]:
    with session_scope() as db:
        rows = list(db.execute(select(IntelFeedEntry)).scalars())
        for r in rows:
            db.expunge(r)
        return {r.sha256: r for r in rows}


def _audit(action: str) -> list[dict[str, Any]]:
    with session_scope() as db:
        rows = db.execute(select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.id)).scalars()
        return [{"actor": f"{r.actor_type}:{r.actor_id}", "outcome": r.outcome, **(r.detail or {})} for r in rows]


@pytest.fixture
def audit_mark():
    with session_scope() as db:
        top = db.scalar(select(AuditEvent.id).order_by(AuditEvent.id.desc()).limit(1)) or 0

    def since(action: str) -> list[dict[str, Any]]:
        with session_scope() as db:
            rows = db.execute(
                select(AuditEvent).where(AuditEvent.action == action, AuditEvent.id > top).order_by(AuditEvent.id)
            ).scalars()
            return [{"actor": f"{r.actor_type}:{r.actor_id}", "outcome": r.outcome, **(r.detail or {})} for r in rows]

    return since


# ------------------------------------------------------------------------------------------- the contract vector


def test_the_contract_vector_verifies_and_applies(monkeypatch, feed_env, audit_mark):
    assert VECTOR["public_key_hex"] == PUB
    monkeypatch.setattr(feed_env, "intel_feed_pubkeys", [VECTOR["public_key_hex"]])
    monkeypatch.setattr(feed_env, "intel_feed_ring", "pilot")
    snap, delta = (v["envelope"] for v in VECTOR["vectors"])
    for v in VECTOR["vectors"]:  # the canonical form is exactly the signed bytes
        assert base64.b64decode(v["envelope"]["manifest"]) == v["manifest_canonical"].encode()
        assert feed.canonical(json.loads(v["manifest_canonical"])) == v["manifest_canonical"].encode()
    t1 = datetime.fromtimestamp(1764400100, UTC)
    m = feed.verify(snap, keys=[PUB], ring="pilot", now=t1)
    assert (m.kind, m.seq, m.base_seq, m.key_id, m.suspended) == ("snapshot", 1, None, "intel-feed-test", False)
    assert [(e.sha256, e.verdict, e.name, e.score) for e in m.entries] == [("a" * 64, "malware", "Linux/Teste", 97)]
    # a delta first: it has no base
    r = _process(delta, now=t1)
    assert (r.outcome, r.code) == ("rejected", "no_base")
    r = _process(snap, now=t1)
    assert r.outcome == "applied" and (r.added, r.entries) == (1, 1)
    st = _state()
    assert (st.ring, st.seq, st.snapshot_seq, st.kind, st.suspended, st.source) == (
        "pilot",
        1,
        1,
        "snapshot",
        False,
        "dist",
    )
    assert _entries()["a" * 64].retro_pending_at is not None  # new: the retrospective correlation will run
    assert _process(snap, now=t1).outcome == "already_applied"  # the same manifest again changes nothing
    r = _process(delta, now=datetime.fromtimestamp(1764400400, UTC))
    assert r.outcome == "applied" and r.removed == 1 and r.entries == 0
    assert _entries() == {}
    st = _state()
    assert (st.seq, st.snapshot_seq, st.kind) == (2, 1, "delta")
    applied = audit_mark("intel_feed.apply")
    assert [(a["seq"], a["kind"], a["added"], a["removed"]) for a in applied] == [
        (1, "snapshot", 1, 0),
        (2, "delta", 0, 1),
    ]
    assert all(a["actor"] == "system:intel-feed" and a["ring"] == "pilot" for a in applied)
    assert [a["code"] for a in audit_mark("intel_feed.reject")] == ["no_base"]
    # the vector is long expired in real time: refused as such, the last valid one stays
    r = _process(snap)
    assert (r.outcome, r.code) == ("rejected", "expired")
    assert _state().seq == 2


def test_signature_and_trusted_keys(monkeypatch, feed_env, audit_mark):
    doc = manifest(1, entries=(entry(H1),))
    good = envelope(doc)
    bad = dict(good, signature=_b64(bytes(64)))
    other = envelope(doc, OTHER)
    for env, code in ((bad, "bad_signature"), (other, "bad_signature")):
        r = _process(env)
        assert (r.outcome, r.code) == ("rejected", code)
    assert _state().seq is None and _entries() == {}
    rejects = audit_mark("intel_feed.reject")
    assert [r["code"] for r in rejects] == ["bad_signature", "bad_signature"] and rejects[0]["claimed"] is True
    assert rejects[0]["outcome"] == "failure"
    # the same refused package again is not audited twice
    _process(other)
    assert len(audit_mark("intel_feed.reject")) == 2
    st = _state()
    assert st.last_outcome == "rejected" and st.last_error.startswith("bad_signature") and st.failures == 3
    # no key at all (the built-in default is empty until the real key exists)
    monkeypatch.setattr(feed_env, "intel_feed_pubkeys", None)
    monkeypatch.setattr(feed, "DEFAULT_PUBKEYS", ())
    assert feed.trusted_keys() == [] and feed.idle_reason(feed_env) is not None
    assert _process(good).code == "no_trusted_key"
    # the built-in keys apply when the variable is unset; set, it replaces them (several: rotation)
    monkeypatch.setattr(feed, "DEFAULT_PUBKEYS", (PUB,))
    assert feed.trusted_keys() == [PUB]
    monkeypatch.setattr(feed_env, "intel_feed_pubkeys", [_hex(OTHER)])
    assert _process(good).code == "bad_signature"
    monkeypatch.setattr(feed_env, "intel_feed_pubkeys", [_hex(OTHER), PUB])
    assert _process(good).outcome == "applied"
    assert _state().last_error is None and _state().failures == 0


def test_settings_parse_the_pinned_keys(monkeypatch):
    from openedr.settings import Settings

    base = {"database_url": get_settings().database_url, "environment": "test"}
    assert Settings(**base, intel_feed_pubkeys="").intel_feed_pubkeys is None
    assert Settings(**base, intel_feed_pubkeys=f"{PUB.upper()}, {PUB}").intel_feed_pubkeys == [PUB]
    assert Settings(**base, intel_feed_pubkeys="[]").intel_feed_pubkeys == []
    with pytest.raises(ValueError, match="64 hex"):
        Settings(**base, intel_feed_pubkeys="abc")
    with pytest.raises(ValueError, match="https"):
        Settings(**base, intel_feed_url="http://dist.example")
    assert Settings(**base, intel_feed_url="https://dist.example/base/").intel_feed_url == "https://dist.example/base"


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda d: d.update(type="segark-intel-feed/2"), "wrong_type"),
        (lambda d: d.update(ring="pilot"), "wrong_ring"),
        (lambda d: d.update(ring="beta"), "invalid_manifest"),
        (lambda d: d.update(kind="full"), "invalid_manifest"),
        (lambda d: d.update(seq=-1), "invalid_manifest"),
        (lambda d: d.update(seq=True), "invalid_manifest"),
        (lambda d: d.update(base_seq=0), "invalid_manifest"),  # a snapshot has no base
        (lambda d: d.update(removals=[H2]), "invalid_manifest"),  # nor removals
        (lambda d: d.update(suspended="no"), "invalid_manifest"),
        (lambda d: d.update(expires_at=d["issued_at"] + 7 * 86400 + 1), "invalid_validity"),
        (
            lambda d: d.update(expires_at=d["issued_at"]),  # no validity window at all
            "invalid_validity",
        ),
        (lambda d: d.update(issued_at=d["issued_at"] - 3 * 86400, expires_at=d["issued_at"] - 1), "expired"),
        (lambda d: d["entries"][0].update(verdict="benign"), "invalid_manifest"),
        (lambda d: d["entries"][0].update(sha256=H1.upper()), "invalid_manifest"),
        (lambda d: d["entries"][0].update(score=101), "invalid_manifest"),
        (lambda d: d["entries"][0].update(name="x" * 121), "invalid_manifest"),
        (lambda d: d["entries"][0].update(expires_at=d["entries"][0]["published_at"] + 7_776_001), "invalid_validity"),
        (lambda d: d["entries"].append(dict(d["entries"][0])), "invalid_manifest"),  # the same hash twice
    ],
)
def test_every_c7_rule_is_checked(mutate, code):
    doc = manifest(1, entries=(entry(H1),))
    mutate(doc)
    with pytest.raises(feed.FeedError) as err:
        feed.verify(envelope(doc), keys=[PUB], ring="stable")
    assert err.value.code == code


def test_delta_rules_and_canonical_form():
    def refused(env: dict[str, Any]) -> str:
        with pytest.raises(feed.FeedError) as err:
            feed.verify(env, keys=[PUB], ring="stable")
        return err.value.code

    assert refused(envelope(manifest(5, "delta", base=5))) == "invalid_manifest"  # base must be below seq
    assert refused(envelope(manifest(5, "delta", life=2 * 86400 + 1))) == "invalid_validity"
    assert refused(envelope(manifest(5, "delta", entries=(entry(H1),), removals=(H1,)))) == "invalid_manifest"
    ok = manifest(5, "delta", entries=(entry(H1),), removals=(H2,))
    assert feed.verify(envelope(ok), keys=[PUB], ring="stable").base_seq == 4
    pretty = json.dumps(ok, sort_keys=True, indent=1).encode()  # signed, but not canonical
    assert refused(envelope(ok, raw=pretty)) == "not_canonical"
    unsorted = json.dumps(ok, separators=(",", ":")).encode()
    if unsorted != feed.canonical(ok):
        assert refused(envelope(ok, raw=unsorted)) == "not_canonical"
    dup = feed.canonical(ok).replace(b'"kind":"delta"', b'"kind":"delta","kind":"delta"')
    assert refused(envelope(ok, raw=dup)) == "not_canonical"
    exp = feed.canonical(ok).replace(b'"seq":5', b'"seq":5e0')
    assert refused(envelope(ok, raw=exp)) == "not_canonical"
    assert refused({"manifest": "%%%", "signature": "AA=="}) == "invalid_envelope"
    assert refused({**envelope(ok), "key_id": "intel-feed-2"}) == "invalid_envelope"
    assert refused(b"[1]") == "invalid_envelope"


def test_anti_rollback_and_the_last_valid_package_stays(audit_mark):
    assert _process(envelope(manifest(3, entries=(entry(H1), entry(H2, "pua"))))).outcome == "applied"
    # an older snapshot (a replay) and a delta on another base are refused; nothing changes
    r = _process(envelope(manifest(2, entries=(entry(H3),))))
    assert (r.outcome, r.code) == ("rejected", "rollback")
    r = _process(envelope(manifest(3, entries=(entry(H3),))))  # the same seq with other content
    assert (r.outcome, r.code) == ("rejected", "rollback")
    r = _process(envelope(manifest(5, "delta", base=4, entries=(entry(H3),))))
    assert (r.outcome, r.code) == ("rejected", "base_mismatch")
    st = _state()
    assert (st.seq, st.snapshot_seq, st.entries, st.last_outcome) == (3, 3, 2, "rejected")
    assert set(_entries()) == {H1, H2}
    assert [a["code"] for a in audit_mark("intel_feed.reject")] == ["rollback", "rollback", "base_mismatch"]
    # a delta on the applied base: entries upserted, removals deleted; renewals are not "new"
    renewed = entry(H1, name="Linux/Renovado", version=2)
    r = _process(envelope(manifest(4, "delta", base=3, entries=(renewed, entry(H3)), removals=(H2,))))
    assert r.outcome == "applied" and (r.added, r.updated, r.removed) == (1, 1, 1)
    got = _entries()
    assert set(got) == {H1, H3} and got[H1].name == "Linux/Renovado" and got[H1].version == 2
    assert got[H1].retro_pending_at is not None  # still pending from its first appearance (never correlated here)
    # a new snapshot replaces everything; an entry already expired is never stored
    gone = entry(H2, published_at=int(time.time()) - 10 * 86400, life=86400)
    r = _process(envelope(manifest(9, entries=(entry(H4), gone))))
    assert r.outcome == "applied" and r.expired == 1 and set(_entries()) == {H4}
    assert _state().snapshot_seq == 9 and _state().last_error is None


def test_a_ring_change_needs_that_rings_snapshot(monkeypatch, feed_env):
    assert _process(envelope(manifest(40, entries=(entry(H1),)))).outcome == "applied"
    monkeypatch.setattr(feed_env, "intel_feed_ring", "pilot")
    assert _process(envelope(manifest(41, entries=(entry(H1),)))).code == "wrong_ring"
    # its own sequence: a lower seq of the new ring is fine, but only a snapshot
    assert _process(envelope(manifest(3, "delta", ring="pilot"))).code == "no_base"
    assert _process(envelope(manifest(2, ring="pilot", entries=(entry(H2),)))).outcome == "applied"
    assert (_state().ring, _state().seq) == ("pilot", 2) and set(_entries()) == {H2}


def test_suspension_and_resumption(audit_mark):
    assert _process(envelope(manifest(1, entries=(entry(H1),)))).outcome == "applied"
    with session_scope() as db:
        assert feed.prevention_allowed(db, utc_now())
    assert _process(envelope(manifest(2, "delta", suspended=True))).outcome == "applied"
    st = _state()
    assert st.suspended is True and st.entries == 1  # the entries stay: alert only
    with session_scope() as db:
        assert not feed.prevention_allowed(db, utc_now())
    # the daily snapshot during the suspension keeps it
    assert _process(envelope(manifest(3, entries=(entry(H1),), suspended=True))).outcome == "applied"
    assert _process(envelope(manifest(4, "delta"))).outcome == "applied"  # suspended: false resumes
    with session_scope() as db:
        assert feed.prevention_allowed(db, utc_now())
    assert [(a["suspended"], a["seq"]) for a in audit_mark("intel_feed.suspended")] == [(True, 2), (False, 4)]
    # the last manifest past its validity (no news of a suspension or a removal): alert only
    with session_scope() as db:
        db.get(IntelFeedState, 1).expires_at = utc_now() - timedelta(seconds=1)
        assert not feed.prevention_allowed(db, utc_now())


def test_offline_import_mode_c(tmp_path, capsys, audit_mark):
    snap = tmp_path / "intel-feed-stable-7.json"
    snap.write_text(json.dumps(envelope(manifest(7, entries=(entry(H1),)))))
    assert cli.main(["intel", "import", str(snap)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["outcome"] == "applied" and out["seq"] == 7 and out["entries"] == 1
    st = _state()
    assert (st.seq, st.source) == (7, "import")
    assert audit_mark("intel_feed.apply")[0]["actor"].startswith("operator:cli:")
    assert cli.main(["intel", "import", str(snap)]) == 0  # idempotent
    assert json.loads(capsys.readouterr().out)["outcome"] == "already_applied"
    delta = tmp_path / "delta.json"
    delta.write_text(json.dumps(envelope(manifest(9, "delta", base=8))))
    assert cli.main(["intel", "import", str(delta)]) == 1
    assert json.loads(capsys.readouterr().out)["code"] == "base_mismatch"
    junk = tmp_path / "junk.json"
    junk.write_text("not json")
    assert cli.main(["intel", "import", str(junk)]) == 1
    assert json.loads(capsys.readouterr().out)["code"] == "invalid_envelope"
    assert cli.main(["intel", "import", str(tmp_path / "missing.json")]) == 1
    assert json.loads(capsys.readouterr().out)["code"] == "unreadable"
    assert _state().seq == 7  # the last valid one


# ----------------------------------------------------------------------------------------- the sync cycle


class FakeDist:
    """C9 download routes of one ring, in memory."""

    def __init__(self, ring: str = "stable") -> None:
        self.ring = ring
        self.snapshot: dict[str, Any] | None = None
        self.deltas: list[tuple[int, dict[str, Any]]] = []
        self.calls: list[str] = []
        self.auth: set[str | None] = set()
        self.status = 200

    def publish_snapshot(self, doc: dict[str, Any]) -> None:
        self.snapshot = envelope(doc)

    def publish_delta(self, doc: dict[str, Any], env: dict[str, Any] | None = None) -> None:
        self.deltas.append((doc["seq"], env or envelope(doc)))

    def latest(self) -> int:
        seqs = [s for s, _ in self.deltas] + (
            [json.loads(base64.b64decode(self.snapshot["manifest"]))["seq"]] if self.snapshot else []
        )
        return max(seqs)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request.url.path + (f"?{request.url.query.decode()}" if request.url.query else ""))
        self.auth.add(request.headers.get("authorization"))
        if self.status != 200:
            return httpx.Response(self.status, json={"error": "nope"})
        root = f"/v1/intel-feed/{self.ring}"
        path = request.url.path
        if path == f"{root}/latest":
            if self.snapshot is None:
                return httpx.Response(404)
            snap_seq = json.loads(base64.b64decode(self.snapshot["manifest"]))["seq"]
            return httpx.Response(200, json={"seq": self.latest(), "snapshot_seq": snap_seq, "issued_at": 1})
        if path == f"{root}/snapshot":
            return httpx.Response(200, json=self.snapshot) if self.snapshot else httpx.Response(404)
        if path == f"{root}/deltas":
            after = int(request.url.params["after"])
            limit = int(request.url.params["limit"])
            assert limit <= 100
            items = [e for s, e in sorted(self.deltas, key=lambda x: x[0]) if s > after][:limit]
            more = [s for s, _ in self.deltas if s > after]
            nxt = sorted(more)[limit - 1] if len(more) > limit else None
            return httpx.Response(200, json={"items": items, "next": nxt})
        return httpx.Response(404)


def _sync(dist: FakeDist) -> dict[str, Any]:
    return feed.sync_once(transport=httpx.MockTransport(dist.handler))


def test_sync_snapshot_then_deltas_with_the_license(feed_env):
    dist = FakeDist()
    dist.publish_snapshot(manifest(10, entries=(entry(H1),)))
    dist.publish_delta(manifest(11, "delta", entries=(entry(H2, "pua"),)))
    dist.publish_delta(manifest(12, "delta", removals=(H1,)))
    out = _sync(dist)
    assert out == {"outcome": "ok", "applied": 3, "seq": 12}
    assert set(_entries()) == {H2}
    assert dist.calls[:2] == ["/v1/intel-feed/stable/latest", "/v1/intel-feed/stable/snapshot"]
    assert "/v1/intel-feed/stable/deltas?after=10&limit=10" in dist.calls
    # the bearer is the stored license (conftest), never anything else
    [bearer] = dist.auth
    assert bearer is not None and bearer.startswith("Bearer eyJ")
    # nothing new: up to date, no download
    dist.calls.clear()
    assert _sync(dist)["outcome"] == "up_to_date" and dist.calls == ["/v1/intel-feed/stable/latest"]
    # a new delta: only the deltas after the applied seq
    dist.publish_delta(manifest(13, "delta", entries=(entry(H3),)))
    dist.calls.clear()
    assert _sync(dist) == {"outcome": "ok", "applied": 1, "seq": 13}
    assert "/v1/intel-feed/stable/snapshot" not in dist.calls
    assert _state().last_outcome == "applied" and _state().source == "dist"


def test_sync_falls_back_to_the_snapshot_when_a_link_is_missing(audit_mark):
    dist = FakeDist()
    dist.publish_snapshot(manifest(20, entries=(entry(H1),)))
    assert _sync(dist)["seq"] == 20
    # delta 21 is gone from the server (only 22 is listed): the newer snapshot is taken instead, then 24
    dist.publish_delta(manifest(22, "delta", base=21, entries=(entry(H2),)))
    dist.publish_snapshot(manifest(23, entries=(entry(H1), entry(H3))))
    dist.publish_delta(manifest(24, "delta", base=23, removals=(H1,)))
    out = _sync(dist)
    assert out == {"outcome": "ok", "applied": 2, "seq": 24} and set(_entries()) == {H3}
    assert audit_mark("intel_feed.reject") == []  # a missing link is not a refused package
    # a snapshot that does not chain with the deltas after it: an error, the last valid package stays
    dist.deltas = [(26, envelope(manifest(26, "delta", base=25)))]
    dist.publish_snapshot(manifest(24, entries=(entry(H3),)))
    dist.snapshot = envelope(manifest(25, entries=(entry(H3),)))
    dist.deltas = [(27, envelope(manifest(27, "delta", base=26)))]
    out = _sync(dist)
    assert out["outcome"] == "error" and out["seq"] == 25
    assert "não se encadeiam" in _state().last_error


def test_sync_refuses_an_invalid_delta_and_keeps_the_last_valid(audit_mark):
    dist = FakeDist()
    dist.publish_snapshot(manifest(30, entries=(entry(H1),)))
    assert _sync(dist)["seq"] == 30
    forged = manifest(31, "delta", removals=(H1,))
    dist.publish_delta(forged, envelope(forged, OTHER))
    out = _sync(dist)
    assert out["outcome"] == "rejected"
    assert _state().seq == 30 and set(_entries()) == {H1}
    assert _state().last_error.startswith("bad_signature")
    assert [a["code"] for a in audit_mark("intel_feed.reject")] == ["bad_signature"]
    _sync(dist)  # every cycle refuses it again; audited once
    assert len(audit_mark("intel_feed.reject")) == 1


def test_sync_errors_idle_and_license(monkeypatch, feed_env):
    dist = FakeDist()
    assert _sync(dist)["outcome"] == "not_published"
    dist.publish_snapshot(manifest(1))
    dist.status = 401
    out = _sync(dist)
    assert out["outcome"] == "error" and "HTTP 401" in out["error"]
    st = _state()
    assert st.last_outcome == "error" and st.seq is None and st.failures == 2
    monkeypatch.setattr(feed_env, "intel_feed_enabled", False)
    assert _sync(dist)["outcome"] == "idle"
    monkeypatch.setattr(feed_env, "intel_feed_enabled", True)
    monkeypatch.setattr(feed_env, "intel_feed_url", None)
    assert _sync(dist) == {"outcome": "idle", "reason": feed.idle_reason(feed_env)}
    # the server of a configured distribution-server track is used by default
    monkeypatch.setattr(
        feed_env, "agent_release_content_index_url", "https://dist.segark.test:8443/x/v1/content-stable/index.json"
    )
    assert feed.base_url(feed_env) == "https://dist.segark.test:8443/x"
    monkeypatch.setattr(feed_env, "intel_feed_url", "https://dist.test")
    with session_scope() as db:
        from openedr.models import PlatformLicense

        db.get(PlatformLicense, 1).token = None
    assert _sync(dist)["outcome"] == "no_license"
    assert "licença" in _state().last_error


# ---------------------------------------------------------------------------------------------- the lookup


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    _, a1 = make_user(tenant, "admin")
    _, a2 = make_user(tenant, "admin")
    _, analyst = make_user(tenant, "analyst")
    with session_scope() as db:
        ensure_base_policies(db, tenant)
    device = enroll(gw, make_enrollment_token(tenant))
    return {
        "tenant": tenant,
        "a1": login(api, a1),
        "a2": login(api, a2),
        "analyst": login(api, analyst),
        "device": device,
    }


def _base_tp(tenant: uuid.UUID) -> tuple[uuid.UUID, int]:
    with session_scope() as db:
        p = db.execute(
            select(Policy).where(
                Policy.tenant_id == tenant,
                Policy.type == "threat_protection",
                Policy.is_base.is_(True),
                Policy.device_type == "server",
            )
        ).scalar_one()
        return p.id, p.published_version


def _set_prevention(tenant: uuid.UUID, on: bool | None) -> None:
    policy_id, version = _base_tp(tenant)
    with session_scope() as db:
        v = db.execute(
            select(PolicyVersion).where(PolicyVersion.policy_id == policy_id, PolicyVersion.version == version)
        ).scalar_one()
        content = json.loads(json.dumps(v.content))
        if on is None:
            content["reputation"].pop(T.INTEL_PREVENTION, None)
        else:
            content["reputation"][T.INTEL_PREVENTION] = on
        v.content = content
        flag_modified(v, "content")


def _lookup(gw, device, *hashes) -> dict[str, dict[str, Any]]:
    body = {"v": 1, "requestId": "r-1", "scanType": "on_access", "files": [{"sha256": h} for h in hashes]}
    r = gw.post(
        f"/devices/{device['device_id']}/reputation/lookup",
        content=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/json"},
    )
    assert r.status_code == 200, r.text
    return {x["sha256"]: x for x in r.json()["results"]}


def _intel_alerts(tenant: uuid.UUID) -> dict[str, dict[str, Any]]:
    with session_scope() as db:
        rows = db.execute(
            select(Alert).where(Alert.tenant_id == tenant, Alert.policy_id == INTEL_REPUTATION_POLICY)
        ).scalars()
        return {f"{a.device_id}:{a.summary['sha256']}": a.summary for a in rows}


def _counter(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


def test_lookup_prevention_with_the_policy_on(gw, org):
    assert _process(envelope(manifest(1, entries=(entry(H1), entry(H2, "pua", name=None))))).outcome == "applied"
    before = _counter("openedr_gateway_reputation_intel_feed_total", mode="prevention")
    got = _lookup(gw, org["device"], H1, H2, H3)
    assert {k: (v["status"], v["score"], v["category"]) for k, v in got.items()} == {
        H1: ("known", 10, "malware"),
        H2: ("known", 25, "pua"),
        H3: ("unknown", -1, "unknown"),
    }
    assert got[H1]["name"] == "Linux/Teste" and "name" not in got[H2]
    assert 0 < got[H1]["ttl"] <= get_settings().reputation_ttl_s
    assert _intel_alerts(org["tenant"]) == {}  # prevention: the agent's own detection is the alert
    assert _counter("openedr_gateway_reputation_intel_feed_total", mode="prevention") == before + 2
    assert _counter("openedr_gateway_reputation_verdicts_total", source="intel_feed", status="known") >= 2


def test_lookup_alert_only_with_the_policy_off_or_the_feed_suspended(gw, org):
    assert _process(envelope(manifest(1, entries=(entry(H1),)))).outcome == "applied"
    for on in (False, None):  # off, and a version stored before the option (absent = off)
        _set_prevention(org["tenant"], on)
        got = _lookup(gw, org["device"], H1)[H1]
        assert (got["status"], got["score"], got["category"]) == ("known", 40, "unknown")
    alerts = _intel_alerts(org["tenant"])
    assert len(alerts) == 1  # one per device and hash
    [summary] = alerts.values()
    assert summary["intel_origin"] == "intel_feed" and summary["category"] == "malware"
    assert summary["threat_name"] == "Linux/Teste" and "retrospective" not in summary
    # on again, but the SEGARK suspended the feed: alert only until it resumes
    _set_prevention(org["tenant"], True)
    assert _lookup(gw, org["device"], H1)[H1]["score"] == 10
    assert _process(envelope(manifest(2, "delta", suspended=True))).outcome == "applied"
    assert _lookup(gw, org["device"], H1)[H1]["score"] == 40
    assert _process(envelope(manifest(3, "delta"))).outcome == "applied"
    assert _lookup(gw, org["device"], H1)[H1]["score"] == 10
    # the option of the server policy never reaches a workstation's policy (resolution per device type)
    with session_scope() as db:
        assert feed.prevention_on(db, db.get(Device, uuid.UUID(org["device"]["device_id"])))


def test_an_expired_entry_stops_counting_at_once(gw, org):
    assert _process(envelope(manifest(1, entries=(entry(H1),)))).outcome == "applied"
    assert _lookup(gw, org["device"], H1)[H1]["score"] == 10
    with session_scope() as db:
        db.get(IntelFeedEntry, H1).expires_at = utc_now() - timedelta(seconds=1)
    assert _lookup(gw, org["device"], H1)[H1]["status"] == "unknown"
    assert feed.purge_expired() == 1 and _state().entries == 0


@pytest.mark.usefixtures("second_approval_on")
def test_the_tenants_allow_entry_wins_over_the_feed(api, gw, org):
    assert _process(envelope(manifest(1, entries=(entry(H1), entry(H2))))).outcome == "applied"
    r = api.post(
        "/api/reputation/hashes", json={"sha256": H1, "list": "allow", "comment": "FP-1"}, headers=auth(org["a1"])
    )
    assert r.status_code == 201, r.text
    assert _lookup(gw, org["device"], H1)[H1]["score"] == 10  # pending: not yet
    assert api.post(f"/api/reputation/hashes/{r.json()['id']}/approve", headers=auth(org["a2"])).status_code == 200
    got = _lookup(gw, org["device"], H1, H2)
    assert (got[H1]["status"], got[H1]["score"]) == ("clean", 100)
    assert got[H2]["score"] == 10
    r = api.post(
        "/api/reputation/hashes",
        json={"sha256": H2, "list": "block", "comment": "INC-9", "name": "Local"},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 201
    assert (_lookup(gw, org["device"], H2)[H2]["score"], _lookup(gw, org["device"], H2)[H2]["name"]) == (0, "Local")


def test_the_feed_comes_before_the_fleet_and_can_be_turned_off(gw, org, monkeypatch, feed_env):
    assert _process(envelope(manifest(1, entries=(entry(H1),)))).outcome == "applied"
    monkeypatch.setattr(feed_env, "intel_feed_enabled", False)
    assert _lookup(gw, org["device"], H1)[H1]["status"] == "unknown"


# --------------------------------------------------------------------------------------------- the policy


def test_the_policy_option(api, gw, org):
    types = api.get("/api/policy-types", headers=auth(org["analyst"])).json()["types"]
    tp = next(t for t in types if t["type"] == "threat_protection")
    section = next(s for s in tp["sections"] if s["id"] == "reputation")
    field = next(f for f in section["fields"] if f["path"] == ["reputation", "intel_prevention"])
    assert field["label"] == "Aplicar a inteligência da SEGARK na prevenção"
    assert field["risky"] is True and field["advisory"] is True and field["recommended"] is True
    assert tp["recommended"]["reputation"]["intel_prevention"] is True
    # a new policy has it on; the agent chunk never carries it (strict schema)
    assert T.normalise_content("threat_protection", {})["reputation"][T.INTEL_PREVENTION] is True
    assert (
        "intel_prevention" not in T.chunks_for("threat_protection", T.recommended("threat_protection"))["av_reputation"]
    )
    # a partial section takes the recommended value, as any other key (stored versions are explicit: 0064)
    partial = T.normalise_content("threat_protection", {"reputation": {"lookup": {"enabled": False}}})
    assert partial["reputation"][T.INTEL_PREVENTION] is True
    off = T.normalise_content("threat_protection", {"reputation": {T.INTEL_PREVENTION: False}})
    assert off["reputation"][T.INTEL_PREVENTION] is False and T.normalise_content("threat_protection", off) == off
    with pytest.raises(T.PolicyContentError, match="intel_prevention"):
        T.normalise_content(
            "threat_protection", {"reputation": {"v": 1, "lookup": {"enabled": True}, "intel_prevention": 1}}
        )
    # risky: changing it with the second administrator required waits for one
    r = api.put("/api/policy-settings", json={"require_second_approval": True}, headers=auth(org["a1"]))
    assert r.status_code == 200
    policy_id, _ = _base_tp(org["tenant"])
    content = T.recommended("threat_protection")
    content["reputation"]["intel_prevention"] = False
    v = api.post(
        f"/api/policies/{policy_id}/versions",
        json={"content": content, "note": "sem prevenção global"},
        headers=auth(org["a1"]),
    )
    assert v.status_code == 201, v.text
    assert [c["path"] for c in v.json()["risky_changes"]] == [["reputation", "intel_prevention"]]
    published = api.post(f"/api/policies/{policy_id}/versions/{v.json()['version']}/publish", headers=auth(org["a1"]))
    assert published.json()["approval_required"] is True
    # the device's av_reputation chunk does not change with the option
    with session_scope() as db:
        dp = compile_device(db, db.get(Device, uuid.UUID(org["device"]["device_id"])))
        for ref in dp.chunks if dp else []:
            if ref["kind"] == "av_reputation":
                assert "intel_prevention" not in json.loads(db.get(PolicyChunk, ref["sha256"]).content)


# ---------------------------------------------------------------------------------------- correlation C6


def test_a_new_entry_alerts_every_device_that_saw_it_in_every_tenant(api, gw, org, monkeypatch):
    other_tenant = make_tenant()
    seen_elsewhere = enroll(gw, make_enrollment_token(other_tenant), hostname="srv-02")
    allowed_tenant = make_tenant()
    seen_allowed = enroll(gw, make_enrollment_token(allowed_tenant), hostname="srv-03")
    week_ago = utc_now() - timedelta(days=7)
    with session_scope() as db:
        for dev in (org["device"], seen_elsewhere, seen_allowed):
            db.add(
                Alert(
                    tenant_id=uuid.UUID(dev["tenant_id"]),
                    device_id=uuid.UUID(dev["device_id"]),
                    source="detection",
                    external_id=f"det-{uuid.uuid4().hex[:8]}",
                    group_key="g",
                    severity="low",
                    severity_rank=1,
                    title="Detecção antiga",
                    mitre=[],
                    summary={"sha256": H1, "threat_source": "rules"},
                    raw={},
                    event_id="",
                    observed_at=week_ago,
                    first_seen=week_ago,
                    last_seen=week_ago,
                )
            )
    from openedr.models import HashListEntry

    with session_scope() as db:
        db.add(
            HashListEntry(tenant_id=allowed_tenant, sha256=H1, list="allow", score=100, comment="FP", state="active")
        )
    assert _process(envelope(manifest(1, entries=(entry(H1),)))).outcome == "applied"

    def down(*a, **k):
        from openedr.http import ApiError

        raise ApiError(503, "datalake_unavailable", "down")

    with monkeypatch.context() as m:  # the data lake down: everything waits
        m.setattr(records, "lake_observations", down)
        assert feed.correlate_pending() == 0
        assert _entries()[H1].retro_pending_at is not None
    assert feed.correlate_pending() == 2
    for dev in (org["device"], seen_elsewhere):
        [summary] = _intel_alerts(uuid.UUID(dev["tenant_id"])).values()
        assert summary["retrospective"] is True and summary["intel_origin"] == "intel_feed"
        assert summary["first_observed_at"].startswith(week_ago.strftime("%Y-%m-%d"))
    assert _intel_alerts(allowed_tenant) == {}  # the tenant's permission wins
    assert _entries()[H1].retro_pending_at is None
    assert feed.correlate_pending() == 0  # done once; a renewal is not new
    assert _process(envelope(manifest(2, "delta", entries=(entry(H1, version=2),)))).outcome == "applied"
    assert _entries()[H1].retro_pending_at is None


# ---------------------------------------------------------------------------------------- console, metrics


def test_console_status_verdict_and_gauges(api, gw, org):
    r = api.get("/api/reputation/intel-feed", headers=auth(org["analyst"]))
    assert r.status_code == 200
    assert r.json()["applied"] is False and r.json()["mode"] == "dist" and r.json()["trusted_keys"] == 1
    assert api.get("/api/reputation/intel-feed").status_code == 401
    assert _process(envelope(manifest(5, entries=(entry(H1), entry(H2, "pua"))))).outcome == "applied"
    _process(envelope(manifest(3)))  # a refused replay: the last error
    view = api.get("/api/reputation/intel-feed", headers=auth(org["analyst"])).json()
    assert (view["ring"], view["seq"], view["snapshot_seq"], view["entries"], view["suspended"]) == (
        "stable",
        5,
        5,
        2,
        False,
    )
    assert view["prevention_available"] is True and view["expired"] is False and 0 <= view["age_s"] < 3600
    assert view["last_outcome"] == "rejected" and view["last_error"].startswith("rollback")
    verdict = api.get("/api/reputation/verdict", params={"sha256": H1}, headers=auth(org["analyst"])).json()
    assert verdict["verdict"]["source"] == "intel_feed" and verdict["verdict"]["score"] == 40
    assert verdict["verdict"]["feed_prevention"] is False
    block = verdict["intel_feed"]
    assert block["verdict"] == "malware" and block["prevention_score"] == 10 and block["alert_score"] == 40
    ids = [p["id"] for p in block["prevention_policies"]]
    assert str(_base_tp(org["tenant"])[0]) in ids and len(ids) == 2  # the server and the workstation bases
    assert (
        api.get("/api/reputation/verdict", params={"sha256": H3}, headers=auth(org["analyst"])).json()["intel_feed"]
        is None
    )
    with session_scope() as db:
        g = feed.gauges(db)
    assert g == {
        "seq": 5.0,
        "age_seconds": pytest.approx(g["age_seconds"]),
        "suspended": 0.0,
        "expired": 0.0,
        "entries": 2.0,
        "error": 1.0,
    }
    from openedr.api.app import _intel_gauges

    _intel_gauges()
    assert REGISTRY.get_sample_value("openedr_intel_feed", {"what": "seq"}) == 5.0
    assert REGISTRY.get_sample_value("openedr_intel_feed", {"what": "entries"}) == 2.0


# ------------------------------------------------------------------- prevention before execution (av_blocklist)
# The lookup is asynchronous (a cache miss lets the first exec run): the feed's malware entries also go in the
# av_blocklist chunk, which the on-access checks before the exec. Synthetic hashes only: no real sample's hash is ever
# written here (a known hash would let a lab rerun of that sample pass for the wrong reason).


@pytest.fixture
def blocking_org(api, gw):
    from tests.test_policies import ALL_KINDS, report_status

    tenant = make_tenant()
    _, a1 = make_user(tenant, "admin")
    with session_scope() as db:
        ensure_base_policies(db, tenant)
    device = enroll(gw, make_enrollment_token(tenant), hostname="exec-1")
    report_status(gw, device, kinds=ALL_KINDS + ",av_reputation,av_blocklist")
    return {"tenant": tenant, "a1": login(api, a1), "device": device}


def _recompile(tenant: uuid.UUID) -> None:
    from openedr.policy import compiler

    with session_scope() as db:
        compiler.compile_tenant(db, tenant)


def _blocklist(device: dict[str, Any]) -> list[dict[str, str]]:
    from openedr.models import DevicePolicy

    with session_scope() as db:
        manifest = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
        ref = next(c for c in manifest.chunks if c["kind"] == "av_blocklist")
        return json.loads(db.get(PolicyChunk, ref["sha256"]).content)["sha256_block"]


def test_the_feed_malware_reaches_the_blocklist_only_with_intel_prevention(api, gw, blocking_org):
    org = blocking_org
    assert _blocklist(org["device"]) == []
    malware, pua = "ab" * 32, "cd" * 32
    env = envelope(manifest(1, entries=(entry(malware, name="Linux/Teste.Ransom"), entry(pua, "pua"))))
    assert _process(env).outcome == "applied"
    _recompile(org["tenant"])
    # on in the base policy (recommended): the malware entry, with its name; a PUA never blocks here
    assert _blocklist(org["device"]) == [{"sha256": malware, "name": "Linux/Teste.Ransom"}]
    view = api.get(f"/api/devices/{org['device']['device_id']}/effective-policies", headers=auth(org["a1"])).json()
    assert view["blocklist"]["from_intel_feed"] == 1 and view["blocklist"]["intel_prevention"] is True
    # off (and absent: a version stored before the option): alert only, nothing in the list
    for on in (False, None):
        _set_prevention(org["tenant"], on)
        _recompile(org["tenant"])
        assert _blocklist(org["device"]) == []
    _set_prevention(org["tenant"], True)
    _recompile(org["tenant"])
    assert [e["sha256"] for e in _blocklist(org["device"])] == [malware]
    # the tenant's exception: an active allow entry takes the feed's hash out (compiled at once)
    r = api.post(
        "/api/reputation/hashes",
        json={"sha256": malware, "list": "allow", "comment": "FP-7"},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 201 and r.json()["state"] == "active", r.text
    assert _blocklist(org["device"]) == []
    view = api.get(f"/api/devices/{org['device']['device_id']}/effective-policies", headers=auth(org["a1"])).json()
    assert view["blocklist"]["intel_feed_excepted"] == 1 and view["blocklist"]["from_intel_feed"] == 0
    assert api.delete(f"/api/reputation/hashes/{r.json()['id']}", headers=auth(org["a1"])).status_code == 200
    assert [e["sha256"] for e in _blocklist(org["device"])] == [malware]  # removing the exception blocks again
    # the tenant's own block entry of the same hash wins (its name; never twice)
    r = api.post(
        "/api/reputation/hashes",
        json={"sha256": malware, "list": "block", "comment": "INC-7", "name": "Local"},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 201, r.text
    assert _blocklist(org["device"]) == [{"sha256": malware, "name": "Local"}]


def test_a_suspended_or_turned_off_feed_leaves_the_blocklist(gw, blocking_org, monkeypatch, feed_env):
    org = blocking_org
    malware = "ef" * 32
    assert _process(envelope(manifest(1, entries=(entry(malware),)))).outcome == "applied"
    _recompile(org["tenant"])
    assert [e["sha256"] for e in _blocklist(org["device"])] == [malware]
    assert _process(envelope(manifest(2, "delta", suspended=True))).outcome == "applied"
    _recompile(org["tenant"])
    assert _blocklist(org["device"]) == []
    assert _process(envelope(manifest(3, "delta"))).outcome == "applied"
    _recompile(org["tenant"])
    assert [e["sha256"] for e in _blocklist(org["device"])] == [malware]
    monkeypatch.setattr(feed_env, "intel_feed_enabled", False)
    _recompile(org["tenant"])
    assert _blocklist(org["device"]) == []


def test_refresh_blocklists_recompiles_only_when_what_the_feed_blocks_changes(gw, blocking_org):
    org = blocking_org
    malware = "12" * 32
    assert _process(envelope(manifest(1, entries=(entry(malware),)))).outcome == "applied"
    assert feed.refresh_blocklists() is not None  # the digest changed: every tenant recompiled
    assert [e["sha256"] for e in _blocklist(org["device"])] == [malware]
    assert _state().block_digest
    assert feed.refresh_blocklists() is None  # nothing changed: no recompilation
    # a delta that only adds a PUA changes nothing in the block lists
    assert _process(envelope(manifest(2, "delta", entries=(entry("34" * 32, "pua"),)))).outcome == "applied"
    assert feed.refresh_blocklists() is None
    # the entry removed: out of the list at the next cycle
    assert _process(envelope(manifest(3, "delta", removals=(malware,)))).outcome == "applied"
    assert feed.refresh_blocklists() is not None
    assert _blocklist(org["device"]) == []


def test_blocklist_chunk_order_exceptions_and_cap(monkeypatch):
    """Pure: the tenant's entries first (they keep their place under the cap), then the feed's; the exclusions
    policy's ``sha256_allow`` and the tenant's allow entries are exceptions; PUA never comes from the feed."""
    from openedr.policy import compiler

    now = utc_now()
    tenant = tuple(compiler.BlockEntry(h * 32, None, now) for h in ("01", "02"))
    feed_entries = tuple(compiler.BlockEntry(h * 32, "Feed", now, "intel_feed") for h in ("03", "04", "05", "02"))
    blocklist = compiler.Blocklist(tenant, "d", feed_entries, frozenset({"04" * 32}))
    tp = {"reputation": {T.INTEL_PREVENTION: True}}
    exclusions = {"allowlists": {"sha256_allow": ["05" * 32]}}
    resolved = {
        "threat_protection": compiler.Resolved("threat_protection", uuid.uuid4(), "p", True, 1, tp, None, []),
        "exclusions": compiler.Resolved("exclusions", uuid.uuid4(), "e", True, 1, exclusions, None, []),
    }
    chunk, stats = compiler.blocklist_chunk(blocklist, resolved)
    assert [e["sha256"] for e in chunk["sha256_block"]] == ["01" * 32, "02" * 32, "03" * 32]
    assert (stats.entries, stats.from_intel_feed, stats.intel_feed_excepted, stats.excluded_by_allowlist) == (
        3,
        1,
        1,
        1,
    )
    off = {
        **resolved,
        "threat_protection": compiler.Resolved("threat_protection", uuid.uuid4(), "p", True, 1, {}, None, []),
    }
    assert [e["sha256"] for e in compiler.blocklist_chunk(blocklist, off)[0]["sha256_block"]] == ["01" * 32, "02" * 32]
    monkeypatch.setattr(compiler, "MAX_BLOCKLIST_ENTRIES", 2)
    chunk, stats = compiler.blocklist_chunk(blocklist, resolved)
    assert [e["sha256"] for e in chunk["sha256_block"]] == ["01" * 32, "02" * 32] and stats.capped == 1
