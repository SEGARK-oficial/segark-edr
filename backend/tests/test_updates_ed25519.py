"""Automatic updates with Ed25519 in two layers (docs/features/updates.md, agent contract §8): AV content
packs imported from signed releases, per-arch catalogs built from the release selection, their delivery
on the agent port, the installer's updater.json, the device's <update> report and the platform keys page."""

import hashlib
import json
import os
import re
import struct
import subprocess
import uuid
from datetime import timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import delete, func, select, text, update

from openedr import agent_updates, av_content, install_script, release_rings, release_sync
from openedr.db import session_scope
from openedr.models import (
    AgentRelease,
    AgentReleaseSelection,
    AuditEvent,
    AvContentPack,
    Device,
    DeviceUpdateStatus,
    PlatformKeyAck,
    UpdateCatalog,
    UpdatePackage,
)
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.release_helpers import GATEWAY, last_audit_id, make_savc, new_key, sha256_hex
from tests.test_gateway_status import agent_status_xml
from tests.test_release_sync import ci_release, rows, sync
from tests.test_release_sync import gh as gh

MAX_SUS_VALIDITY_S = 14 * 86400  # sus.rs MAX_SUS_VALIDITY_SECS
RESIGN_WINDOW_S = 3 * 86400  # signer update.rs RESIGN_WINDOW_S (checked against the signer's source below)
SKEW_S = 300  # sus.rs SUS_CLOCK_SKEW_SECS


# ----------------------------------------------------------------------------- helpers


def content_asset(name: str, data: bytes, **over: Any) -> dict[str, Any]:
    meta = json.loads(data[12 : 12 + struct.unpack("<I", data[8:12])[0]])["manifest"]
    asset = {
        "name": name,
        "arch": "any",
        "kind": "av_content",
        "sha256": sha256_hex(data),
        "size": len(data),
        "sequence": meta["sequence"],
        "channel": meta["channel"],
        "min_engine": meta["min_engine"],
    }
    asset.update(over)
    return asset


def with_content(site: dict[str, Any], files: dict[str, bytes], packs: list[tuple[str, bytes, dict[str, Any]]]):
    """Add AV content assets to a CI release and sign its release.json again (as the agent's CI does)."""
    doc = json.loads(files["release.json"])
    for name, data, over in packs:
        doc["assets"].append(content_asset(name, data, **over))
        files[name] = data
    raw = json.dumps(doc, indent=2).encode()
    files["release.json"], files["release.json.sig"] = raw, site["sk"].sign(raw)
    return files


def with_engine_abi(site: dict[str, Any], files: dict[str, bytes], abis: dict[str, Any]) -> dict[str, bytes]:
    """Give the payload assets of a CI release an ``engine_abi`` (the optional field of §3) and sign again."""
    doc = json.loads(files["release.json"])
    for asset in doc["assets"]:
        if asset["name"].startswith("payload-") and asset["arch"] in abis:
            asset["engine_abi"] = abis[asset["arch"]]
    raw = json.dumps(doc, indent=2).encode()
    files["release.json"], files["release.json.sig"] = raw, site["sk"].sign(raw)
    return files


def content_only_release(site: dict[str, Any], version: str, packs: list[tuple[str, bytes]]) -> dict[str, bytes]:
    doc = {
        "v": 1,
        "version": version,
        "channel": "stable",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "published_at": "2026-10-22T12:00:00Z",
        "assets": [content_asset(n, d) for n, d in packs],
    }
    raw = json.dumps(doc).encode()
    return {"release.json": raw, "release.json.sig": site["sk"].sign(raw), **dict(packs)}


_AUDIT_SINCE = {"id": 0}


def _purge_update_state(
    sdd3_active: set[uuid.UUID] | None, sdd3_rows: set[uuid.UUID], packages: set[uuid.UUID]
) -> None:
    """Remove what these tests create in platform-wide tables: content packs, the per-arch catalogs, the
    SDD3 packages and catalogs a test added (the SDD3 catalog active before it is active again), device
    update rows and key acknowledgements."""
    with session_scope() as db:
        db.execute(delete(AvContentPack))
        db.execute(delete(UpdateCatalog).where(UpdateCatalog.scope != "sdd3"))
        db.execute(delete(UpdateCatalog).where(UpdateCatalog.scope == "sdd3", UpdateCatalog.id.not_in(sdd3_rows)))
        if sdd3_active is not None:
            db.execute(
                update(UpdateCatalog)
                .where(UpdateCatalog.scope == "sdd3")
                .values(active=UpdateCatalog.id.in_(sdd3_active) if sdd3_active else False)
            )
        db.execute(delete(UpdatePackage).where(UpdatePackage.id.not_in(packages)))
        db.execute(delete(DeviceUpdateStatus))
        db.execute(delete(PlatformKeyAck))


@pytest.fixture(autouse=True)
def isolated():
    """Every test here starts without content packs, per-arch catalogs, device update rows or key
    acknowledgements, and leaves none behind (nor the SDD3 packages and catalogs it published): the
    installer and importer tests share these platform-wide tables. ``audits`` only sees this test's
    events (the audit table is append-only)."""
    with session_scope() as db:
        sdd3 = {
            r.id: r.active for r in db.execute(select(UpdateCatalog).where(UpdateCatalog.scope == "sdd3")).scalars()
        }
        packages = set(db.execute(select(UpdatePackage.id)).scalars())
    active = {i for i, on in sdd3.items() if on}
    _purge_update_state(None, set(sdd3), packages)
    _AUDIT_SINCE["id"] = last_audit_id()
    yield
    _AUDIT_SINCE["id"] = 0
    _purge_update_state(active, set(sdd3), packages)


@pytest.fixture
def upd(site, gh, monkeypatch):
    """The release importer's fake GitHub with auto-promotion (the module's ``isolated`` fixture gives a
    clean update state)."""
    monkeypatch.setattr(get_settings(), "agent_release_auto_promote", True)
    return gh


def packs() -> dict[tuple[str, int], AvContentPack]:
    with session_scope() as db:
        rows = db.execute(select(AvContentPack)).scalars().all()
        db.expunge_all()
    return {(p.channel, p.sequence): p for p in rows}


def audits(action: str) -> list[AuditEvent]:
    """This test's audit events of ``action`` (see ``isolated``)."""
    with session_scope() as db:
        rows = db.execute(
            select(AuditEvent)
            .where(AuditEvent.action == action, AuditEvent.id > _AUDIT_SINCE["id"])
            .order_by(AuditEvent.id)
        ).scalars()
        out = list(rows)
        db.expunge_all()
    return out


def catalog_rows(arch: str) -> list[UpdateCatalog]:
    with session_scope() as db:
        rows = (
            db.execute(
                select(UpdateCatalog)
                .where(UpdateCatalog.scope == f"agent:{arch}:broad")
                .order_by(UpdateCatalog.created_at, UpdateCatalog.id)
            )
            .scalars()
            .all()
        )
        db.expunge_all()
    return list(rows)


def active_packages(arch: str) -> list[dict[str, Any]]:
    with session_scope() as db:
        row = agent_updates.active_catalog(db, arch)
        assert row is not None
        return json.loads(bytes(row.body))["packages"]


def refresh() -> list[str]:
    with session_scope() as db:
        return agent_updates.refresh_catalogs(db, actor_type="system", actor_id="test", reason="test")


def sign_pending(sk: Any, kid: str = "update-20261022-0badc0de", *, iat: int | None = None, validity: int = 7 * 86400):
    """What openedr-signer does with an active pending catalog (signer/src/update.rs): Ed25519 over
    "<sha256>|<size>|<iat>|<exp>" in X-Content-Signature."""
    now = iat if iat is not None else int(utc_now().timestamp())
    with session_scope() as db:
        rows = db.execute(
            select(UpdateCatalog).where(UpdateCatalog.active.is_(True), UpdateCatalog.status == "pending")
        ).scalars()
        for row in rows:
            body = bytes(row.body)
            sha, size, exp = hashlib.sha256(body).hexdigest(), len(body), now + validity
            sig = sk.sign(f"{sha}|{size}|{now}|{exp}".encode()).hex()
            row.status, row.iat, row.exp, row.kid = "signed", now, exp, kid
            row.signature_header = f"sha256={sha}; size={size}; iat={now}; exp={exp}; sig={sig}; kid={kid}"


def agent_accepts(response: httpx.Response, public_key_hex: str, now: int) -> dict[str, Any]:
    """The updater's envelope checks (contract §8.3), done here independently of the platform code."""
    fields = dict(part.strip().split("=", 1) for part in re.split(r"[;,]", response.headers["X-Content-Signature"]))
    assert set(fields) == {"sha256", "size", "iat", "exp", "sig", "kid"}
    body = response.content
    assert fields["sha256"] == hashlib.sha256(body).hexdigest() and int(fields["size"]) == len(body)
    iat, exp = int(fields["iat"]), int(fields["exp"])
    date = int(parsedate_to_datetime(response.headers["Date"]).timestamp())
    assert 0 < exp - iat <= MAX_SUS_VALIDITY_S and iat <= date <= exp and now <= exp and iat <= now + SKEW_S
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
        bytes.fromhex(fields["sig"]), f"{fields['sha256']}|{fields['size']}|{iat}|{exp}".encode()
    )
    return json.loads(body)


def people(api) -> dict[str, str]:
    tenant = make_tenant()
    _, root = make_user(tenant, "admin", platform_admin=True)
    _, admin = make_user(tenant, "admin")
    return {"root": login(api, root), "admin": login(api, admin), "tenant": str(tenant)}


# ----------------------------------------------------------------------------- content import


def test_a_content_pack_is_imported_verified_stored_by_sha_and_audited(upd, site):
    pack = make_savc(channel="signatures", sequence=42, min_engine=3)
    files = with_content(site, ci_release(site, "3.2.0"), [("av-content-42.savc", pack, {})])
    upd.add("v3.2.0", files)
    out = sync(upd)
    assert out["outcome"] == "ok", out
    assert out["counts"]["imported"] == 2 and out["counts"]["content_imported"] == 1
    row = packs()[("signatures", 42)]
    assert (row.version, row.min_engine, row.release_version, row.source) == ("2026.10.22.42", 3, "3.2.0", "github")
    stored = av_content.content_dir(Path(get_settings().package_dir)) / f"{sha256_hex(pack)}.savc"
    assert stored.read_bytes() == pack and row.sha256 == sha256_hex(pack) and row.size == len(pack)
    assert not list(stored.parent.glob(".import-*"))
    (event,) = [e for e in audits("av_content.import") if e.target_id == str(row.id)]
    assert event.outcome == "success" and event.detail["sequence"] == 42 and event.detail["release"].endswith("@v3.2.0")
    # The same pack listed again is skipped by its sha256, not downloaded twice.
    before = len(upd.downloads("av-content"))
    assert sync(upd)["counts"]["content_imported"] == 0 and len(upd.downloads("av-content")) == before


@pytest.mark.parametrize(
    ("over", "data", "reason"),
    [
        ({"sha256": "0" * 64}, None, "does not match the sha256/size"),
        ({"size_delta": 1}, None, "does not match the sha256/size"),
        ({"sequence": 43}, None, "the pack's manifest says channel signatures sequence 42"),
        ({}, make_savc(sequence=42, signed=False), "not signed"),
        ({}, make_savc(sequence=42, magic=b"SDD3\x01\x00\x00\x00"), "not an AV content pack"),
    ],
)
def test_a_pack_that_is_not_what_release_json_says_is_refused_and_never_stored(upd, site, over, data, reason):
    pack = data or make_savc(sequence=42)
    over = dict(over)
    if "size_delta" in over:
        over["size"] = len(pack) + over.pop("size_delta")
    files = with_content(site, ci_release(site, "3.2.1"), [("av-content-42.savc", pack, over)])
    upd.add("v3.2.1", files)
    out = sync(upd)
    assert out["outcome"] == "partial" and out["counts"]["content_imported"] == 0, out
    assert any(reason in r["reason"] for r in out["rejections"]), out["rejections"]
    assert packs() == {}
    content = av_content.content_dir(Path(get_settings().package_dir))
    assert not content.exists() or list(content.iterdir()) == []  # no stored file, no temporary left
    denied = [e for e in audits("av_content.import") if e.outcome == "denied"]
    assert denied and reason in denied[-1].detail["reason"]


def test_an_unsigned_or_foreign_release_json_stores_no_content(upd, site):
    pack = make_savc(sequence=7)
    files = content_only_release(site, "3.2.2", [("av-content-7.savc", pack)])
    foreign, _ = new_key()
    files["release.json.sig"] = foreign.sign(files["release.json"])
    upd.add("v3.2.2", files)
    out = sync(upd)
    assert out["counts"]["content_imported"] == 0 and packs() == {}
    assert any("does not verify" in r["reason"] for r in out["rejections"])
    assert upd.downloads("av-content") == []  # refused before any pack download
    # No signature at all: the release is not from the CI pipeline and is ignored.
    files = content_only_release(site, "3.2.3", [("av-content-8.savc", make_savc(sequence=8))])
    del files["release.json.sig"]
    upd.add("v3.2.3", files)
    assert sync(upd)["counts"]["ignored"] >= 1 and packs() == {}


def test_content_only_releases_keep_the_newest_packs_per_channel(upd, site, monkeypatch, gw):
    monkeypatch.setattr(get_settings(), "av_content_keep", 2)
    for seq in (1, 2, 3):
        upd.add(
            f"c{seq}", content_only_release(site, f"3.3.{seq}", [(f"av-content-{seq}.savc", make_savc(sequence=seq))])
        )
    upd.add("h1", content_only_release(site, "3.3.9", [("hashes-5.savc", make_savc(channel="hashes", sequence=5))]))
    out = sync(upd)
    assert out["outcome"] == "ok", out
    found = packs()
    # KEEP=2: sequence 1 was never downloaded (not among the two newest of its channel).
    assert set(found) == {("signatures", 2), ("signatures", 3), ("hashes", 5)}
    assert not [r for r in upd.downloads("av-content-1.savc")]
    # A newer pack arrives: the oldest kept one is withdrawn and its file deleted.
    upd.add("c4", content_only_release(site, "3.3.4", [("av-content-4.savc", make_savc(sequence=4))]))
    out = sync(upd)
    assert out["counts"]["content_pruned"] == 1
    old = packs()[("signatures", 2)]
    assert old.withdrawn_at is not None and not av_content.content_file(old.sha256).exists()
    assert audits("av_content.prune")[-1].detail["sequence"] == 2
    assert gw.get(f"/pkg/{old.sha256}.savc").status_code == 404  # pruned: no longer served
    kept = packs()[("signatures", 3)]
    assert gw.get(f"/pkg/{kept.sha256}.savc").status_code == 200


def test_a_bad_content_asset_never_stops_the_payloads_of_its_release(upd, site):
    """The agent's CI names packs av-content-<channel>-<N>.savc (release/make_release_index.sh); the importer
    reads the fields. A malformed content asset is refused alone, once; the payloads still import."""
    good = make_savc(channel="hashes", sequence=5000)
    files = with_content(
        site,
        ci_release(site, "3.4.1"),
        [
            ("av-content-hashes-5000.savc", good, {}),
            ("av-content-model-5000.savc", make_savc(channel="model", sequence=5000), {"min_engine": -1}),
        ],
    )
    upd.add("v3.4.1", files)
    out = sync(upd)
    assert out["outcome"] == "partial" and out["counts"]["imported"] == 2, out
    assert set(packs()) == {("hashes", 5000)}
    (refusal,) = [r for r in out["rejections"] if r["asset"] == "av-content-model-5000.savc"]
    assert "min_engine" in refusal["reason"]
    # Each payload's import audit lists the release's packs and how many content assets were refused.
    ids = {str(r.id) for r in rows().values() if r.version == "3.4.1"}
    imports = [e for e in audits("agent_release.import") if e.outcome == "success" and e.target_id in ids]
    assert len(imports) == 2
    for e in imports:
        assert [(c["channel"], c["sequence"]) for c in e.detail["av_content"]] == [("hashes", 5000)]
        assert e.detail["av_content_refused"] == 1
    # Reported again (as known) but audited and refused only once.
    denied = len([e for e in audits("av_content.import") if e.outcome == "denied"])
    again = sync(upd)
    assert any(r["asset"] == "av-content-model-5000.savc" for r in again["rejections"])
    assert len([e for e in audits("av_content.import") if e.outcome == "denied"]) == denied


def test_a_content_channel_the_agent_does_not_know_is_refused(upd, site):
    pack = make_savc(channel="experimental", sequence=1)
    upd.add("x", content_only_release(site, "3.4.0", [("av-content-x.savc", pack)]))
    out = sync(upd)
    assert packs() == {} and any("not one of signatures" in r["reason"] for r in out["rejections"])


def test_a_pack_whose_sequence_jumps_too_far_is_refused_before_download(upd, site):
    """A sequence far above the stored ones would strand every host that took it (they never install a
    lower one again), so it is refused at import, once."""
    upd.add("c7", content_only_release(site, "5.1.7", [("av-content-signatures-7.savc", make_savc(sequence=7))]))
    assert sync(upd)["counts"]["content_imported"] == 1
    huge = make_savc(sequence=7 + av_content.MAX_SEQUENCE_JUMP + 1)
    upd.add("big", content_only_release(site, "5.1.8", [("av-content-signatures-big.savc", huge)]))
    out = sync(upd)
    assert out["outcome"] == "partial" and out["counts"]["content_imported"] == 0, out
    (refusal,) = [r for r in out["rejections"] if r["asset"] == "av-content-signatures-big.savc"]
    assert "jumps more than 1000000000 above the highest stored one (7)" in refusal["reason"]
    assert set(packs()) == {("signatures", 7)} and upd.downloads("signatures-big") == []
    (denied,) = [e for e in audits("av_content.import") if e.outcome == "denied"]
    # Remembered: reported again, not audited again.
    again = sync(upd)
    assert any(r["asset"] == "av-content-signatures-big.savc" and r.get("known") for r in again["rejections"])
    assert [e.id for e in audits("av_content.import") if e.outcome == "denied"] == [denied.id]
    # Exactly the limit is accepted. A channel's first pack is bounded too (the scheme's plausible run id):
    # a realistic one is accepted, an absurd one (it used to be accepted with nothing to compare with) is not.
    edge = make_savc(sequence=7 + av_content.MAX_SEQUENCE_JUMP)
    first = make_savc(channel="hashes", sequence=41_339_752_001_001)
    absurd = make_savc(channel="model", sequence=10**15 + 1)
    upd.add(
        "edge",
        content_only_release(
            site, "5.1.9", [("edge.savc", edge), ("hashes-first.savc", first), ("model-absurd.savc", absurd)]
        ),
    )
    out = sync(upd)
    assert out["counts"]["content_imported"] == 2, out
    assert ("signatures", 7 + av_content.MAX_SEQUENCE_JUMP) in packs() and ("hashes", 41_339_752_001_001) in packs()
    assert ("model", 10**15 + 1) not in packs() and upd.downloads("model-absurd") == []


def test_the_common_sequence_scheme_moves_from_the_old_numbers_at_the_real_magnitude(upd, site):
    """Agent docs/contratos/sequencia-conteudo-av.md: release and open feeds both number packs
    GITHUB_RUN_ID x 1000 + attempt (about 4.1e13 in 2026-11). A platform holding the old numbers (release run
    number x 1000) must take the first scheme pack (the 10^9 jump limit refused it: the feeds pack never
    reached a host), then the feeds pack of a later run, while an absurd sequence stays out."""
    legacy = make_savc(sequence=40_000)
    upd.add("r40", content_only_release(site, "5.3.40", [("av-content-signatures-40000.savc", legacy)]))
    assert sync(upd)["counts"]["content_imported"] == 1
    release = make_savc(sequence=41_339_752_001_001)
    feeds = make_savc(sequence=41_339_800_000_001)
    upd.add("r41", content_only_release(site, "5.3.41", [("release.savc", release)]))
    assert sync(upd)["counts"]["content_imported"] == 1
    upd.add("f1", content_only_release(site, "5.3.42", [("feeds.savc", feeds)]))
    assert sync(upd)["counts"]["content_imported"] == 1
    assert {s for c, s in packs() if c == "signatures"} == {40_000, 41_339_752_001_001, 41_339_800_000_001}
    # beyond what GitHub could have handed out by now (7 days of grace at 3e8 run ids a day), or the ceiling
    ahead = make_savc(sequence=(41_339_800_000 + 3 * 10**9) * 1000 + 1)
    ceiling = make_savc(sequence=av_content.SCHEME_CEILING)
    upd.add("bad", content_only_release(site, "5.3.43", [("ahead.savc", ahead), ("ceiling.savc", ceiling)]))
    out = sync(upd)
    reasons = {r["asset"]: r["reason"] for r in out["rejections"]}
    assert "above the" in reasons["ahead.savc"] and "could have reached by now" in reasons["ahead.savc"], reasons
    assert "scheme ceiling" in reasons["ceiling.savc"], reasons
    assert upd.downloads("ahead") == [] and upd.downloads("ceiling") == []
    assert max(s for c, s in packs() if c == "signatures") == 41_339_800_000_001


def test_sequence_jump_bounds_the_scheme_by_time():
    from datetime import UTC, datetime

    t0 = datetime(2026, 12, 1, tzinfo=UTC)
    asset = lambda seq: av_content.ContentAsset(  # noqa: E731
        name="x.savc", sha256="a" * 64, size=1, sequence=seq, channel="signatures", min_engine=1
    )
    top = 41_400_000_000_001
    jump = av_content.sequence_jump
    rate, grace = av_content.RUN_ID_RATE_PER_DAY, av_content.RUN_ID_GRACE_DAYS
    # grace only (stored right now), then the bound grows with the days since the highest was imported
    assert jump(top, asset((41_400_000_000 + grace * rate) * 1000 + 1), highest_at=t0, now=t0) is None
    assert jump(top, asset((41_400_000_000 + grace * rate + 1) * 1000 + 1), highest_at=t0, now=t0) is not None
    later = t0 + timedelta(days=30)
    assert jump(top, asset((41_400_000_000 + (30 + grace) * rate) * 1000 + 1), highest_at=t0, now=later) is None
    # lower or equal is not a jump; attempt 0 is outside the scheme; legacy numbers keep the 10^9 rule
    assert jump(top, asset(41_000_000_000_001), highest_at=t0, now=t0) is None
    assert "attempt 0" in jump(top, asset(41_400_000_001_000), highest_at=t0, now=t0)
    assert jump(7, asset(7 + av_content.MAX_SEQUENCE_JUMP + 1)) is not None
    assert jump(None, asset(202_611_011_125)) is None
    # no scheme pack stored yet: the calibration (run 41339752001 at 2026-11-01) is the reference
    cal_run, cal_at = av_content.RUN_ID_CALIBRATION
    assert jump(40_000, asset((cal_run + grace * rate) * 1000 + 1), highest_at=t0, now=cal_at) is None
    assert jump(None, asset((cal_run + grace * rate + 1) * 1000 + 1), now=cal_at) is not None
    assert "ceiling" in jump(None, asset(10**16))


def test_a_platform_admin_withdraws_a_content_pack_and_the_next_one_is_offered(upd, site, api, gw, monkeypatch):
    from sqlalchemy.exc import OperationalError
    from sqlalchemy.orm import Session as OrmSession

    p = people(api)
    older, newer = make_savc(sequence=41), make_savc(sequence=42)
    upd.add("c41", content_only_release(site, "5.2.41", [("av-content-signatures-41.savc", older)]))
    upd.add("c42", content_only_release(site, "5.2.42", [("av-content-signatures-42.savc", newer)]))
    upd.add("v5.2.0", ci_release(site, "5.2.0"))
    sync(upd)
    pack = packs()[("signatures", 42)]

    def content_seqs(arch: str) -> list[int]:
        return [e["sequence"] for e in active_packages(arch) if e["kind"] == "av_content"]

    assert content_seqs("x86_64") == content_seqs("aarch64") == [42]
    path = f"/api/updates/content-packs/{pack.id}/withdraw"
    assert api.post(path, headers=auth(p["admin"])).status_code == 403  # platform administrators only
    assert api.post(f"/api/updates/content-packs/{uuid.uuid4()}/withdraw", headers=auth(p["root"])).status_code == 404
    # The file goes only once the withdrawal committed: a failed commit leaves the pack listed AND served.
    real_commit = OrmSession.commit

    def commit_fails(self: OrmSession) -> None:
        if any(isinstance(o, AvContentPack) and o.withdrawn_at is not None for o in self.identity_map.values()):
            raise OperationalError("COMMIT", {}, ConnectionResetError("connection lost"))
        real_commit(self)

    monkeypatch.setattr(OrmSession, "commit", commit_fails)
    assert api.post(path, headers=auth(p["root"])).status_code == 503  # database_unavailable
    monkeypatch.setattr(OrmSession, "commit", real_commit)
    assert packs()[("signatures", 42)].withdrawn_at is None and av_content.content_file(pack.sha256).exists()
    assert content_seqs("x86_64") == [42] and gw.get(f"/pkg/{pack.sha256}.savc").status_code == 200
    # Withdrawn: the catalogs list the next-highest pack in the same transaction, /pkg stops, the file is gone.
    r = api.post(path, headers=auth(p["root"]))
    assert r.status_code == 200 and r.json()["withdrawn_at"] and r.json()["offered"] is False
    assert content_seqs("x86_64") == content_seqs("aarch64") == [41]
    assert not av_content.content_file(pack.sha256).exists()
    assert gw.get(f"/pkg/{pack.sha256}.savc").status_code == 404
    assert gw.get(f"/pkg/{sha256_hex(older)}.savc").status_code == 200
    (event,) = audits("av_content.withdraw")
    assert event.actor_type == "user" and event.target_id == str(pack.id) and event.detail["sequence"] == 42
    reasons = {(e.detail["arch"], e.detail["reason"]) for e in audits("update.agent_catalog")}
    assert {("x86_64", "av_content.withdraw"), ("aarch64", "av_content.withdraw")} <= reasons
    listed = api.get("/api/updates/content-packs", headers=auth(p["root"])).json()["items"]
    assert [(i["sequence"], bool(i["withdrawn_at"]), i["offered"]) for i in listed] == [
        (42, True, False),
        (41, False, True),
    ]
    # Idempotent, and the next importer run does not bring it back (known by its SHA-256).
    assert api.post(path, headers=auth(p["root"])).status_code == 200 and len(audits("av_content.withdraw")) == 1
    assert sync(upd)["counts"]["content_imported"] == 0 and content_seqs("x86_64") == [41]
    # The last pack of the channel: the channel leaves the catalogs.
    last = packs()[("signatures", 41)]
    assert api.post(f"/api/updates/content-packs/{last.id}/withdraw", headers=auth(p["root"])).status_code == 200
    assert content_seqs("x86_64") == [] and [e["kind"] for e in active_packages("x86_64")] == ["agent_payload"]


# ----------------------------------------------------------------------------- per-arch catalogs


def test_each_architecture_gets_its_selected_payload_and_the_newest_content(upd, site, api):
    p = people(api)
    pack = make_savc(sequence=42)
    upd.add("v3.5.0", with_content(site, ci_release(site, "3.5.0"), [("av-content-42.savc", pack, {})]))
    upd.add("v3.5.1", ci_release(site, "3.5.1", arches=("x86_64",)))
    assert sync(upd)["outcome"] == "ok"
    with session_scope() as db:
        rel = {(r.version, r.arch): r for r in db.execute(select(AgentRelease)).scalars()}
        db.expunge_all()
    x86, arm = active_packages("x86_64"), active_packages("aarch64")
    content = {
        "name": "av-content-signatures",
        "kind": "av_content",
        "version": "2026.10.22.42",
        "sequence": 42,
        "arch": "any",
        "channel": "signatures",
        "path": f"{sha256_hex(pack)}.savc",
        "sha256": sha256_hex(pack),
        "size": len(pack),
    }
    newest = rel[("3.5.1", "x86_64")]
    assert x86 == [
        {
            "name": "agent",
            "kind": "agent_payload",
            "version": "3.5.1",
            "min_version": "3.5.1",
            "arch": "x86_64",
            "channel": "stable",
            "path": f"{newest.sha256}.tar.gz",
            "sha256": newest.sha256,
            "size": newest.size,
        },
        content,
    ]
    assert [e["version"] for e in arm if e["kind"] == "agent_payload"] == ["3.5.0"] and arm[1] == content
    # Exactly the bytes catalog_body would give (sorted, compact): what the signer hashes.
    (row,) = [r for r in catalog_rows("x86_64") if r.active]
    # Round 2 contract with the agent: the signed body names its (arch, ring), the default ring's here.
    doc = {"packages": x86, "scope": {"arch": "x86_64", "ring": "broad"}}
    assert bytes(row.body) == json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    assert row.status == "pending" and row.sha256 == hashlib.sha256(bytes(row.body)).hexdigest()
    # The console sees both catalogs and the content pack.
    seen = api.get("/api/updates/agent-catalogs", headers=auth(p["root"])).json()["items"]
    assert [c["arch"] for c in seen] == ["x86_64", "aarch64", "windows-x86_64"]
    assert seen[0]["catalog"]["packages"] == x86
    listed = api.get("/api/updates/content-packs", headers=auth(p["root"])).json()["items"]
    assert [(i["channel"], i["sequence"], i["offered"]) for i in listed] == [("signatures", 42, True)]
    for path in ("/api/updates/agent-catalogs", "/api/updates/content-packs"):
        assert api.get(path, headers=auth(p["admin"])).status_code == 403  # platform administrators only


def test_content_follows_the_engine_abi_of_the_selected_payload_when_release_json_gives_it(upd, site, api):
    """Contract §8.5: the newest pack whose min_engine the selected payload satisfies, when that is known
    (an optional ``engine_abi`` on the payload asset of release.json); otherwise the newest."""
    p = people(api)
    packs_in = [
        ("sig-10.savc", make_savc(sequence=10, min_engine=1)),
        ("sig-11.savc", make_savc(sequence=11, min_engine=2)),
        ("sig-12.savc", make_savc(sequence=12, min_engine=3)),
        ("hashes-5.savc", make_savc(channel="hashes", sequence=5, min_engine=4)),
    ]
    upd.add("content", content_only_release(site, "5.3.0", packs_in))
    upd.add("v5.3.1", with_engine_abi(site, ci_release(site, "5.3.1"), {"x86_64": 2}))  # aarch64: not given
    assert sync(upd)["outcome"] == "ok"
    with session_scope() as db:
        abi = {r.arch: r.engine_abi for r in db.execute(select(AgentRelease)).scalars()}
    assert abi == {"x86_64": 2, "aarch64": None}

    def content(arch: str) -> list[tuple[str, int]]:
        return [(e["channel"], e["sequence"]) for e in active_packages(arch) if e["kind"] == "av_content"]

    # ABI 2: signatures 11 (12 needs 3), no hashes pack it can load. Unknown ABI: the newest of each.
    assert content("x86_64") == [("signatures", 11)]
    assert content("aarch64") == [("hashes", 5), ("signatures", 12)]
    listed = api.get("/api/updates/content-packs", headers=auth(p["root"])).json()["items"]
    assert {(i["channel"], i["sequence"]) for i in listed if i["offered"]} == {
        ("signatures", 11),
        ("signatures", 12),
        ("hashes", 5),
    }
    # A newer payload with a newer engine: its catalog moves up. A malformed engine_abi is unknown.
    upd.add("v5.3.2", with_engine_abi(site, ci_release(site, "5.3.2"), {"x86_64": 4, "aarch64": "4"}))
    sync(upd)
    assert content("x86_64") == [("hashes", 5), ("signatures", 12)]
    assert content("aarch64") == [("hashes", 5), ("signatures", 12)]
    with session_scope() as db:
        rel = db.execute(select(AgentRelease).where(AgentRelease.version == "5.3.2")).scalars().all()
        assert {r.arch: r.engine_abi for r in rel} == {"x86_64": 4, "aarch64": None}
    for bad in (True, -1, 2**31, 1.5, None):
        assert release_sync._engine_abi(bad) is None, bad


def test_selection_promotion_and_withdrawal_replace_the_catalog_and_are_audited(upd, site, api, monkeypatch):
    p = people(api)
    monkeypatch.setattr(get_settings(), "agent_release_auto_promote", False)
    for version in ("3.6.0", "3.6.1"):
        upd.add(f"v{version}", ci_release(site, version, arches=("x86_64",)))
    sync(upd)
    with session_scope() as db:
        rel = {r.version: str(r.id) for r in db.execute(select(AgentRelease)).scalars()}
    # Nothing promoted yet: the x86_64 catalog has no payload.
    assert active_packages("x86_64") == []
    assert refresh() == []  # idempotent: nothing changed, no new row
    r = api.post(f"/api/agent-releases/{rel['3.6.0']}/promote", headers=auth(p["root"]))
    assert r.status_code == 200
    assert [e["version"] for e in active_packages("x86_64")] == ["3.6.0"]
    api.post(f"/api/agent-releases/{rel['3.6.1']}/promote", headers=auth(p["root"]))
    assert [e["version"] for e in active_packages("x86_64")] == ["3.6.1"]
    # N-1, then a pin: the catalog follows the SAME resolution as the install scripts.
    body = {"arch": "x86_64", "channel": "stable", "mode": "n_minus_1"}
    assert api.put("/api/agent-releases/selection", json=body, headers=auth(p["root"])).status_code == 200
    assert [e["version"] for e in active_packages("x86_64")] == ["3.6.0"]
    body = {"arch": "x86_64", "channel": "stable", "mode": "pinned", "release_id": rel["3.6.1"]}
    assert api.put("/api/agent-releases/selection", json=body, headers=auth(p["root"])).status_code == 200
    assert [e["version"] for e in active_packages("x86_64")] == ["3.6.1"]
    # Withdrawal is the kill switch: the pinned release leaves the catalog, the one below takes its place.
    assert api.post(f"/api/agent-releases/{rel['3.6.1']}/withdraw", headers=auth(p["root"])).status_code == 200
    assert [e["version"] for e in active_packages("x86_64")] == ["3.6.0"]
    rows = catalog_rows("x86_64")
    assert sum(r.active for r in rows) == 1 and len(rows) >= 6
    reasons = [e.detail["reason"] for e in audits("update.agent_catalog") if e.detail["arch"] == "x86_64"]
    assert {"agent_release.promote", "agent_release.select", "agent_release.withdraw"} <= set(reasons)
    last = audits("update.agent_catalog")[-1]
    assert last.actor_type == "user" and last.detail["packages"] == ["agent@3.6.0"]
    # Only ONE active catalog per architecture, enforced by the database too.
    with pytest.raises(Exception, match="uq_update_catalog_active_agent_scope"), session_scope() as db:
        db.add(UpdateCatalog(scope="agent:x86_64:broad", body=b"{}", sha256="0" * 64, size=2, active=True))
        db.flush()


def test_a_refused_catalog_is_submitted_again_after_an_hour_or_by_migrate(upd, site):
    upd.add("v3.6.9", ci_release(site, "3.6.9", arches=("x86_64",)))
    sync(upd)

    def fail(age_s: int) -> uuid.UUID:
        with session_scope() as db:
            row = agent_updates.active_catalog(db, "x86_64")
            row.status, row.error = "failed", "the updater refuses the catalog: x"
            row.created_at = utc_now() - timedelta(seconds=age_s)
            return row.id

    fail(60)
    assert refresh() == []  # recent: left with its error
    failed = fail(2 * 3600)
    assert refresh() == ["x86_64:broad"]
    rows = catalog_rows("x86_64")
    assert [r.status for r in rows if r.active] == ["pending"] and failed not in {r.id for r in rows if r.active}
    assert audits("update.agent_catalog")[-1].detail["reason"] == "test:retry_failed"
    fail(1)
    with session_scope() as db:  # what migrate does after an upgrade: at once
        assert agent_updates.refresh_catalogs(
            db, actor_type="system", actor_id="t", reason="migrate", retry_failed_after_s=0
        ) == ["x86_64:broad"]


def test_the_gateway_serves_only_signed_catalogs_that_the_updater_accepts(upd, site, gw):
    upd.add("v3.7.0", with_content(site, ci_release(site, "3.7.0"), [("s.savc", make_savc(sequence=9), {})]))
    sync(upd)
    # Pending: never served unsigned; the updater retries.
    r = gw.get("/sus/agent/x86_64/catalog.json")
    assert r.status_code == 503 and r.headers["Retry-After"] == "30"
    sk, pub = new_key()
    sign_pending(sk)
    now = int(utc_now().timestamp())
    for arch in ("x86_64", "aarch64"):
        r = gw.get(f"/sus/agent/{arch}/catalog.json")
        assert r.status_code == 200 and r.headers["content-type"] == "application/json"
        body = agent_accepts(r, pub, now)
        assert [p["arch"] for p in body["packages"]] == [arch, "any"]
        # Same signed response: 304 for the updater's cache; a re-signature changes the ETag.
        etag = r.headers["ETag"]
        assert gw.get(f"/sus/agent/{arch}/catalog.json", headers={"If-None-Match": etag}).status_code == 304
        # RFC 9110 §13.1.2: weak comparison, lists, and "*" (any current representation).
        for inm in (f"W/{etag}", f'"other", {etag}', "*", f' W/"x" , W/{etag} '):
            got = gw.get(f"/sus/agent/{arch}/catalog.json", headers={"If-None-Match": inm})
            assert got.status_code == 304 and got.headers["ETag"] == etag and not got.content, inm
        for inm in ('"other"', f'W/{etag[:-2]}"', etag.strip('"'), ""):
            assert gw.get(f"/sus/agent/{arch}/catalog.json", headers={"If-None-Match": inm}).status_code == 200, inm
    assert gw.get("/sus/agent/riscv64/catalog.json").status_code == 404
    assert gw.get("/sus/agent/..%2f..%2fetc/catalog.json").status_code == 404
    with session_scope() as db:
        db.execute(update(UpdateCatalog).where(UpdateCatalog.scope == "agent:aarch64:broad").values(status="pending"))
    sign_pending(sk, iat=now - 3600)
    assert gw.get("/sus/agent/aarch64/catalog.json", headers={"If-None-Match": etag}).status_code == 200
    # Expired (the signer stopped re-signing): 503, never stale bytes; refused by the signer: 404.
    with session_scope() as db:
        db.execute(update(UpdateCatalog).where(UpdateCatalog.scope == "agent:x86_64:broad").values(exp=now - 1))
        db.execute(
            update(UpdateCatalog)
            .where(UpdateCatalog.scope == "agent:aarch64:broad", UpdateCatalog.active.is_(True))
            .values(status="failed", error="the updater refuses the catalog")
        )
    assert gw.get("/sus/agent/x86_64/catalog.json").status_code == 503
    assert gw.get("/sus/agent/x86_64/catalog.json", headers={"If-None-Match": "*"}).status_code == 503  # never 304
    assert gw.get("/sus/agent/aarch64/catalog.json").status_code == 404
    # The legacy SDD3 catalog is a different scope and unaffected.
    assert gw.get("/sus/catalog.json").status_code in (200, 404)


def _signer_catalog_select() -> str:
    """The query openedr-signer runs to find the catalogs to sign (signer/src/db.rs CATALOG_SELECT), with
    its two parameters as SQLAlchemy binds: ``:kid`` (the current update key id), ``:skip`` (ids to skip)."""
    db_rs = Path(__file__).resolve().parents[2] / "signer" / "src" / "db.rs"
    if not db_rs.is_file():
        pytest.skip("signer source not in this tree (public source): the signer's query is checked privately")
    src = db_rs.read_text()
    found = re.search(r'const CATALOG_SELECT: &str = "\\\n(.*?)";', src, re.S)
    assert found, "CATALOG_SELECT not found in signer/src/db.rs"
    sql = found.group(1)
    assert "$1" in sql and "$2::text[]::uuid[]" in sql, sql
    # The query's margin and the signer's RESIGN_WINDOW_S constant must agree (docs/features/updates.md §3.1).
    consts = (Path(__file__).resolve().parents[2] / "signer" / "src" / "update.rs").read_text()
    days = re.search(r"pub const RESIGN_WINDOW_S: i64 = (\d+) \* 86_400;", consts)
    assert days and f"+ {days.group(1)} * 86400" in sql and int(days.group(1)) * 86400 == RESIGN_WINDOW_S, sql
    return sql.replace("$2::text[]::uuid[]", "CAST(:skip AS text[])::uuid[]").replace("$1", ":kid")


def _due_for_signing(kid: str) -> set[str]:
    with session_scope() as db:
        rows = db.execute(text(_signer_catalog_select()), {"kid": kid, "skip": []}).all()
    return {r[0] for r in rows}


def _resign(sk: Any, ids: set[str], kid: str, *, iat: int) -> None:
    """What the signer does with a due signed catalog (CATALOG_SIGNED): new iat/exp/kid and header."""
    with session_scope() as db:
        for row in db.execute(select(UpdateCatalog).where(UpdateCatalog.id.in_([uuid.UUID(i) for i in ids]))).scalars():
            body = bytes(row.body)
            sha, size, exp = hashlib.sha256(body).hexdigest(), len(body), iat + 7 * 86400
            sig = sk.sign(f"{sha}|{size}|{iat}|{exp}".encode()).hex()
            row.status, row.iat, row.exp, row.kid, row.error = "signed", iat, exp, kid, None
            row.signature_header = f"sha256={sha}; size={size}; iat={iat}; exp={exp}; sig={sig}; kid={kid}"


def test_the_signer_resubmits_expiring_or_rekeyed_catalogs_and_an_expired_one_recovers(upd, site, gw):
    """The re-sign trigger is the signer's own query (run here against the real schema): an active signed
    catalog with fewer than 3 days left, or signed by another key id, is due; a fresh one is not. After the
    re-signature the ETag changes, so no updater is answered 304 with the old header."""
    upd.add("v3.7.5", ci_release(site, "3.7.5"))
    sync(upd)
    kid = "update-20261023-0000beef"
    sk, pub = new_key()
    pending = _due_for_signing(kid)
    assert {str(r.id) for a in ("x86_64", "aarch64") for r in catalog_rows(a) if r.active} <= pending
    now = int(utc_now().timestamp())
    sign_pending(sk, kid, iat=now)
    ids = {a: next(str(r.id) for r in catalog_rows(a) if r.active) for a in ("x86_64", "aarch64")}
    assert not set(ids.values()) & _due_for_signing(kid)  # fresh and signed with the current key: not due
    etags = {a: gw.get(f"/sus/agent/{a}/catalog.json").headers["ETag"] for a in ids}
    # x86_64: fewer than 3 days left. aarch64: signed by a retired key id.
    with session_scope() as db:
        db.execute(
            update(UpdateCatalog)
            .where(UpdateCatalog.id == uuid.UUID(ids["x86_64"]))
            .values(exp=now + RESIGN_WINDOW_S - 60)
        )
        db.execute(
            update(UpdateCatalog).where(UpdateCatalog.id == uuid.UUID(ids["aarch64"])).values(kid="update-retired")
        )
    assert set(ids.values()) <= _due_for_signing(kid)
    with session_scope() as db:  # 3 days and one minute left: not yet
        db.execute(
            update(UpdateCatalog)
            .where(UpdateCatalog.id == uuid.UUID(ids["x86_64"]))
            .values(exp=now + RESIGN_WINDOW_S + 60)
        )
    assert ids["x86_64"] not in _due_for_signing(kid) and ids["aarch64"] in _due_for_signing(kid)
    _resign(sk, {ids["aarch64"]}, kid, iat=now - 10)
    assert not _due_for_signing(kid) & set(ids.values())
    r = gw.get("/sus/agent/aarch64/catalog.json", headers={"If-None-Match": etags["aarch64"]})
    assert r.status_code == 200 and r.headers["ETag"] != etags["aarch64"]  # never a 304 with the old header
    assert agent_accepts(r, pub, now)["packages"][0]["arch"] == "aarch64"
    # Expired (the signer was down past exp): 503, due at once, and served again after the re-signature.
    with session_scope() as db:
        db.execute(update(UpdateCatalog).where(UpdateCatalog.id == uuid.UUID(ids["x86_64"])).values(exp=now - 1))
    gone = gw.get("/sus/agent/x86_64/catalog.json", headers={"If-None-Match": etags["x86_64"]})
    assert gone.status_code == 503 and gone.headers["Retry-After"] == "60"
    assert ids["x86_64"] in _due_for_signing(kid)
    _resign(sk, {ids["x86_64"]}, kid, iat=now - 5)
    back = gw.get("/sus/agent/x86_64/catalog.json", headers={"If-None-Match": etags["x86_64"]})
    assert back.status_code == 200 and back.headers["ETag"] != etags["x86_64"]
    assert [p["arch"] for p in agent_accepts(back, pub, now)["packages"]] == ["x86_64"]


def test_withdrawing_the_last_release_signs_an_empty_catalog(upd, site, gw, api):
    """End to end: the only release of an architecture withdrawn, its catalog becomes {"packages":[]} (signed,
    so hosts stop being offered it) and /pkg stops serving it."""
    p = people(api)
    upd.add("v3.7.8", ci_release(site, "3.7.8", arches=("x86_64",)))
    sync(upd)
    sk, pub = new_key()
    sign_pending(sk)
    (release,) = rows().values()
    first = gw.get("/sus/agent/x86_64/catalog.json")
    assert [e["version"] for e in agent_accepts(first, pub, int(utc_now().timestamp()))["packages"]] == ["3.7.8"]
    # The other architecture never had a release: its catalog is already the empty one.
    empty_arm = b'{"packages":[],"scope":{"arch":"aarch64","ring":"broad"}}'
    assert gw.get("/sus/agent/aarch64/catalog.json").content == empty_arm
    assert api.post(f"/api/agent-releases/{release.id}/withdraw", headers=auth(p["root"])).status_code == 200
    assert gw.get("/sus/agent/x86_64/catalog.json").status_code == 503  # the new catalog waits for the signer
    assert gw.get(f"/pkg/{release.sha256}.tar.gz").status_code == 404
    sign_pending(sk)
    r = gw.get("/sus/agent/x86_64/catalog.json", headers={"If-None-Match": first.headers["ETag"]})
    assert r.status_code == 200 and r.content == b'{"packages":[],"scope":{"arch":"x86_64","ring":"broad"}}'
    assert agent_accepts(r, pub, int(utc_now().timestamp()))["packages"] == []
    (event,) = [e for e in audits("update.agent_catalog") if e.detail["reason"] == "agent_release.withdraw"]
    assert event.detail["arch"] == "x86_64" and event.detail["packages"] == []


def test_pkg_serves_the_selected_payloads_and_stored_content_only(upd, site, gw, api):
    p = people(api)
    pack = make_savc(sequence=11)
    upd.add("v3.8.0", with_content(site, ci_release(site, "3.8.0", arches=("x86_64",)), [("c.savc", pack, {})]))
    upd.add("v3.8.1", ci_release(site, "3.8.1", arches=("x86_64",)))
    sync(upd)
    with session_scope() as db:
        rel = {r.version: r for r in db.execute(select(AgentRelease)).scalars()}
        db.expunge_all()
    new, old = rel["3.8.1"], rel["3.8.0"]
    payload = gw.get(f"/pkg/{new.sha256}.tar.gz")
    assert payload.status_code == 200 and sha256_hex(payload.content) == new.sha256
    part = gw.get(f"/pkg/{new.sha256}.tar.gz", headers={"Range": "bytes=100-"})
    assert part.status_code == 206 and part.headers["Content-Range"] == f"bytes 100-{new.size - 1}/{new.size}"
    assert part.content == payload.content[100:]
    # Not selected (an older release) or withdrawn: not served.
    assert gw.get(f"/pkg/{old.sha256}.tar.gz").status_code == 404
    api.post(f"/api/agent-releases/{new.id}/withdraw", headers=auth(p["root"]))
    assert gw.get(f"/pkg/{new.sha256}.tar.gz").status_code == 404
    assert gw.get(f"/pkg/{old.sha256}.tar.gz").status_code == 200  # the selection fell back to it
    got = gw.get(f"/pkg/{sha256_hex(pack)}.savc")
    assert got.status_code == 200 and got.content == pack
    with session_scope() as db:
        db.execute(update(AvContentPack).values(withdrawn_at=utc_now()))
    assert gw.get(f"/pkg/{sha256_hex(pack)}.savc").status_code == 404
    for bad in ("../../etc/passwd", f"{'0' * 64}.tar.gz", f"{'0' * 64}.savc", f"agent-releases/{old.sha256}.tar.gz"):
        assert gw.get(f"/pkg/{bad}").status_code == 404, bad


def test_pkg_looks_a_payload_up_by_sha_and_withdrawal_stays_the_kill_switch(upd, site, gw, api, monkeypatch):
    """/pkg is anonymous and resumed with Range: it must not resolve every selection (all releases) per
    request. Withdrawal still stops a payload at once, even before its catalog changes."""
    from openedr import install_links

    p = people(api)
    for version in ("3.8.5", "3.8.6"):
        upd.add(f"v{version}", ci_release(site, version, arches=("x86_64",)))
    sync(upd)
    with session_scope() as db:
        rel = {r.version: r for r in db.execute(select(AgentRelease)).scalars()}
        db.expunge_all()
    new, old = rel["3.8.6"], rel["3.8.5"]
    blocked = {"on": True}
    real = install_links.selections

    def guarded(*a: Any, **k: Any) -> Any:
        assert not blocked["on"], "/pkg resolved every selection for one request"
        return real(*a, **k)

    monkeypatch.setattr(install_links, "selections", guarded)
    monkeypatch.setattr(release_rings, "selections", guarded)
    assert gw.get(f"/pkg/{'1' * 64}.tar.gz").status_code == 404
    full = gw.get(f"/pkg/{new.sha256}.tar.gz")
    assert full.status_code == 200 and sha256_hex(full.content) == new.sha256
    for start in (0, 100, new.size - 1):  # resumes
        part = gw.get(f"/pkg/{new.sha256}.tar.gz", headers={"Range": f"bytes={start}-"})
        assert part.status_code == 206 and part.content == full.content[start:]
    assert gw.get(f"/pkg/{old.sha256}.tar.gz").status_code == 404  # not what the catalog lists
    # Kill switch: withdrawn in the database, the catalog not refreshed yet (it still lists it): 404 at once.
    with session_scope() as db:
        db.execute(update(AgentRelease).where(AgentRelease.id == new.id).values(withdrawn_at=utc_now()))
    assert new.sha256 in {e["sha256"] for e in active_packages("x86_64")}
    assert gw.get(f"/pkg/{new.sha256}.tar.gz").status_code == 404
    with session_scope() as db:
        db.execute(update(AgentRelease).where(AgentRelease.id == new.id).values(withdrawn_at=None))
    assert gw.get(f"/pkg/{new.sha256}.tar.gz").status_code == 200
    # The console's withdrawal refreshes the catalog in the same transaction: the fallback is served at once.
    blocked["on"] = False
    assert api.post(f"/api/agent-releases/{new.id}/withdraw", headers=auth(p["root"])).status_code == 200
    blocked["on"] = True
    assert gw.get(f"/pkg/{new.sha256}.tar.gz").status_code == 404
    assert gw.get(f"/pkg/{old.sha256}.tar.gz").status_code == 200
    # A catalog that lists nothing (no release selected) serves no payload.
    with session_scope() as db:
        db.execute(
            update(UpdateCatalog).where(UpdateCatalog.scope == "agent:x86_64:broad").values(body=b'{"packages":[]}')
        )
    assert gw.get(f"/pkg/{old.sha256}.tar.gz").status_code == 404


# ----------------------------------------------------------------------------- installer and gaps


def _rendered(site_obj: install_script.Site, arches: tuple[str, ...]) -> str:
    refs = [
        install_script.ReleaseRef(
            arch=a,
            version="3.9.0",
            sha256="a" * 64,
            size=10,
            installer_sha256="b" * 64,
            release_key="c" * 64,
            mode="systemd",
            has_rules=True,
        )
        for a in arches
    ]
    now = utc_now()
    return install_script.render(
        site=site_obj,
        releases=refs,
        grant_id="00000000-0000-0000-0000-000000000000",
        grant_token="oeg_test",
        tenant="t",
        link_name="l",
        expires_at=now,
        generated_at=now,
    )


def _updater_docs(script: str) -> dict[str, dict[str, Any]]:
    out = {}
    for arch, _delim, body in re.findall(
        r"  (x86_64|aarch64)\)\n  put 'updater.json' 0644 absent <<'(__OPENEDR_END_OF_FILE__)'\n(.*?)\2",
        script,
        re.S,
    ):
        out[arch] = json.loads(body)
    return out


def test_updater_json_follows_the_catalog_of_the_host_architecture(site, monkeypatch, tmp_path):
    s = get_settings()
    docs = _updater_docs(_rendered(install_script.build_site(s), ("aarch64", "x86_64")))
    assert set(docs) == {"aarch64", "x86_64"}
    for arch, doc in docs.items():
        assert doc["sus_url"] == f"{GATEWAY}/sus/agent/{arch}/catalog.json"
        assert doc["cdn_url"] == f"{GATEWAY}/pkg" and doc["sus_keys_file"] == "/etc/sensor-spl/trust/sus-keys.json"
        assert "trust_anchors_pem" not in doc  # Ed25519 needs no SDD3 anchors
        assert doc["tls_ca_pem"] == ["/etc/sensor-spl/ca.pem"]
    # With SDD3 anchors configured, they are written and referenced (for an SDD3 catalog the host may use).
    anchors = tmp_path / "anchors.pem"
    anchors.write_bytes(b"-----BEGIN CERTIFICATE-----\nMIIBanchor\n-----END CERTIFICATE-----\n")
    monkeypatch.setattr(s, "update_trust_anchors_path", str(anchors))
    script = _rendered(install_script.build_site(s), ("x86_64",))
    assert _updater_docs(script)["x86_64"]["trust_anchors_pem"] == ["/etc/sensor-spl/trust/anchors.pem"]
    assert "put 'trust/anchors.pem' 0644 always" in script


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_the_script_writes_the_updater_json_of_the_host_arch(site, tmp_path, arch):
    """Runs the rendered site writes under sh with a fake uname: the case on $ARCH picks the right file."""
    script = _rendered(install_script.build_site(get_settings()), ("aarch64", "x86_64"))
    writes = script[script.index("write_site() {") : script.index("write_site\n", script.index("write_site() {") + 20)]
    etc = tmp_path / "etc"
    harness = (
        f"set -eu\nARCH={arch}\nRECONFIGURE=0\nETC={etc}\nsay() {{ :; }}\n"
        'put() { dst=$ETC/$1; mkdir -p "$(dirname "$dst")"; cat > "$dst"; }\n'
        f"{writes}\nwrite_site\n"
    )
    r = subprocess.run(["sh", "-c", harness], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    doc = json.loads((etc / "updater.json").read_text())
    assert doc["sus_url"].endswith(f"/sus/agent/{arch}/catalog.json")


@pytest.mark.parametrize(("arches", "host"), [(("x86_64",), "aarch64"), (("aarch64", "x86_64"), "riscv64")])
def test_the_updater_json_case_has_a_catch_all(site, tmp_path, arches, host):
    """An $ARCH without an updater.json branch writes none and does not fail (the preflight is what stops
    unsupported hosts, with its own message)."""
    script = _rendered(install_script.build_site(get_settings()), arches)
    writes = script[script.index("write_site() {") : script.index("write_site\n", script.index("write_site() {") + 20)]
    assert "  *) ;;\n  esac" in writes
    etc = tmp_path / "etc"
    harness = (
        f"set -eu\nARCH={host}\nRECONFIGURE=0\nETC={etc}\nsay() {{ :; }}\n"
        'put() { dst=$ETC/$1; mkdir -p "$(dirname "$dst")"; cat > "$dst"; }\n'
        f"{writes}\nwrite_site\n"
    )
    r = subprocess.run(["sh", "-c", harness], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert not (etc / "updater.json").exists() and (etc / "agentd.json").exists()


def test_the_rendered_script_stays_shellcheck_clean(site):
    shellcheck = subprocess.run(["sh", "-c", "command -v shellcheck"], capture_output=True, text=True).stdout.strip()
    if not shellcheck:
        pytest.skip("shellcheck not installed")
    script = _rendered(install_script.build_site(get_settings()), ("aarch64", "x86_64"))
    r = subprocess.run([shellcheck, "-s", "sh", "-S", "warning", "-"], input=script, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def test_install_status_reports_ed25519_updates_and_sdd3_only_when_served_without_anchors(upd, site, api):
    p = people(api)
    with session_scope() as db:  # no SDD3 catalog left active by another test
        db.execute(update(UpdateCatalog).where(UpdateCatalog.scope == "sdd3").values(active=False))
    upd.add("v3.9.1", ci_release(site, "3.9.1"))
    sync(upd)
    status = api.get("/api/install/status", headers=auth(p["admin"])).json()
    codes = {g["code"]: g["severity"] for g in status["gaps"]}
    assert codes.get("ed25519_updates") == "info" and "no_update_anchors" not in codes
    assert "sdd3_without_anchors" not in codes
    assert [c["arch"] for c in status["auto_update"]["catalogs"]] == ["x86_64", "aarch64", "windows-x86_64"]
    assert status["auto_update"]["catalogs"][0]["status"] == "pending"
    # Someone publishes SDD3 packages while no anchors are configured: the warning comes back.
    with session_scope() as db:
        db.execute(update(UpdateCatalog).where(UpdateCatalog.scope == "sdd3").values(active=False))
        pkg = {
            "name": "base",
            "version": "1.0.0",
            "sequence": 1,
            "kind": "product",
            "path": "x.dat",
            "sha256": "a" * 64,
            "size": 1,
        }
        body = json.dumps({"packages": [pkg]}).encode()
        db.add(UpdateCatalog(scope="sdd3", body=body, sha256=sha256_hex(body), size=len(body)))
    codes = {g["code"]: g["severity"] for g in api.get("/api/install/status", headers=auth(p["admin"])).json()["gaps"]}
    assert codes.get("sdd3_without_anchors") == "warning"
    # A catalog the signer refused is a warning with its reason.
    with session_scope() as db:
        db.execute(update(UpdateCatalog).where(UpdateCatalog.scope == "sdd3").values(active=False))
        db.execute(
            update(UpdateCatalog)
            .where(UpdateCatalog.scope == "agent:x86_64:broad", UpdateCatalog.active.is_(True))
            .values(status="failed", error="the updater refuses the catalog: x")
        )
    gaps = api.get("/api/install/status", headers=auth(p["admin"])).json()["gaps"]
    failed = [g for g in gaps if g["code"] == "agent_catalog_failed"]
    assert failed and "x86_64" in failed[0]["message"] and "refuses" in failed[0]["message"]


def test_the_sdd3_catalog_and_the_agent_catalogs_do_not_replace_each_other(upd, site, api, gw):
    p = people(api)
    upd.add("v3.9.2", ci_release(site, "3.9.2"))
    sync(upd)
    agent_ids = {r.id for a in ("x86_64", "aarch64") for r in catalog_rows(a) if r.active}
    data = b"SDD3" + bytes(64)
    r = api.post(
        "/api/updates/packages",
        headers=auth(p["root"]),
        files={"file": ("p.dat", data)},
        data={"name": f"core-{uuid.uuid4().hex[:6]}", "version": "1.0.0", "sequence": "1", "kind": "product"},
    )
    assert r.status_code == 201, r.text
    published = api.post("/api/updates/catalog", json={"package_ids": [r.json()["id"]]}, headers=auth(p["root"]))
    assert published.status_code == 201
    still = {r.id for a in ("x86_64", "aarch64") for r in catalog_rows(a) if r.active}
    assert still == agent_ids  # publishing the SDD3 catalog leaves the per-arch ones alone
    assert gw.get(f"/pkg/{r.json()['path']}").content == data  # SDD3 packages are still served
    with session_scope() as db:
        assert db.execute(select(func.count()).select_from(UpdatePackage)).scalar_one() >= 1


# ----------------------------------------------------------------------------- <update> (contract §8.6)


def _status_with_update(device: dict[str, Any], update_xml: str) -> str:
    xml = agent_status_xml(device["device_id"], device["tenant_id"])
    return xml.replace("<datafeed ", update_xml + "<datafeed ")


def _post_status(gw, device: dict[str, Any], xml: str) -> httpx.Response:
    return gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )


def test_the_update_element_is_stored_per_device_and_shown_with_outdated(api, gw, site, upd):
    upd.add("v4.0.0", ci_release(site, "4.0.0", arches=("x86_64",)))
    sync(upd)
    tenant = make_tenant()
    _, name = make_user(tenant, "viewer")
    viewer = login(api, name)
    token = make_enrollment_token(tenant)
    current, behind, silent = (enroll(gw, token, hostname=h) for h in ("cur", "old", "quiet"))
    build, rc, ahead = (enroll(gw, token, hostname=h) for h in ("build", "rc", "ahead"))
    element = (
        '<update agentVersion="{v}" pendingVersion="{p}" contentSequence="42" content="signatures:42,hashes:7" '
        'lastCheck="1793030400" lastResult="{r}" lastError="network" lastErrorAt="1793001600"/>'
    )
    xml = element.format(v="4.0.0", p="", r="no_change")
    assert _post_status(gw, current, _status_with_update(current, xml)).status_code == 200
    xml = element.format(v="3.9.0", p="4.0.0", r="failed:promote_downgrade")
    assert _post_status(gw, behind, _status_with_update(behind, xml)).status_code == 200
    assert _post_status(gw, silent, agent_status_xml(silent["device_id"], silent["tenant_id"])).status_code == 200
    # Signed-version order (version_key), not text: +build is the same version, a pre-release is older,
    # a higher version is ahead of the selection (promote never downgrades it).
    for dev, version in ((build, "4.0.0+ci.7"), (rc, "4.0.0-rc.1"), (ahead, "4.0.10")):
        xml = element.format(v=version, p="", r="no_change")
        assert _post_status(gw, dev, _status_with_update(dev, xml)).status_code == 200
    detail = api.get(f"/api/devices/{behind['device_id']}", headers=auth(viewer)).json()["update"]
    assert detail == {
        "state": "outdated",
        "installed_version": "3.9.0",
        "target_version": "4.0.0",
        "pending_version": "4.0.0",
        "last_result": "failed:promote_downgrade",
        "content_sequence": 42,
        "content": {"signatures": 42, "hashes": 7},
        "last_check_at": "2026-10-26T16:00:00Z",
        "last_error": "network",
        "last_error_at": "2026-10-26T08:00:00Z",
        "reported_at": detail["reported_at"],
        # Onda 4: the update check, and its attributes (absent from an agent before them)
        "health": {"state": "ok", "codes": ["update_ok"]},
        "last_success_at": None,
        "fail_streak": None,
        "install_fail_streak": None,
        "product_mode": None,
        "product_deferred": None,  # contract §8.6 (Onda 4): an agent that does not send them
        "update_now": None,
        # contract §16: the device's ring (the default one here) and the one its agent reported (none: before §16)
        "ring": "broad",
        "ring_source": "default",
        "reported_ring": None,
        "effective_ring": "broad",  # audit M3: the catalog it really reads (the ring-less URL)
    }
    listed = api.get("/api/devices", headers=auth(viewer)).json()["items"]
    states = {d["id"]: d["update"]["state"] for d in listed}
    assert states == {
        current["device_id"]: "current",
        build["device_id"]: "current",
        behind["device_id"]: "outdated",
        rc["device_id"]: "outdated",
        ahead["device_id"]: "ahead",
        silent["device_id"]: "unknown",
    }
    # The SQL filter and the facets agree with the Python state, for every value.
    for state in ("outdated", "current", "ahead", "unknown"):
        got = api.get(f"/api/devices?update={state}", headers=auth(viewer)).json()
        assert {d["id"] for d in got["items"]} == {i for i, st in states.items() if st == state}, state
        assert got["total"] == len(got["items"])
    both = api.get("/api/devices?update=ahead,current", headers=auth(viewer)).json()
    assert both["total"] == 3
    facets = api.get("/api/devices/facets", headers=auth(viewer)).json()["facets"]["update"]
    assert facets == [
        {"value": "outdated", "count": 2},
        {"value": "current", "count": 2},
        {"value": "ahead", "count": 1},
        {"value": "unknown", "count": 1},
    ]
    assert api.get(f"/api/devices/{ahead['device_id']}", headers=auth(viewer)).json()["update"]["state"] == "ahead"
    assert api.get("/api/devices?update=stale", headers=auth(viewer)).status_code == 400
    # The last element wins; malformed values are unknown, never an error for the status itself.
    xml = (
        '<update agentVersion="4.0.0 ; rm" pendingVersion="" contentSequence="-1" content="sig natures:x,model:3" '
        'lastCheck="0" lastResult="failed:Bad Code" lastError="" lastErrorAt="0"/>'
    )
    assert _post_status(gw, behind, _status_with_update(behind, xml)).status_code == 200
    with session_scope() as db:
        row = db.get(DeviceUpdateStatus, uuid.UUID(behind["device_id"]))
        assert (row.installed_version, row.pending_version, row.content_sequence) == (None, None, None)
        assert row.content == {"model": 3} and row.last_check_at is None and row.last_result is None
    assert api.get(f"/api/devices/{behind['device_id']}", headers=auth(viewer)).json()["update"]["state"] == "unknown"
    # Another tenant never sees these rows.
    _, other = make_user(make_tenant(), "viewer")
    assert api.get(f"/api/devices/{behind['device_id']}", headers=auth(login(api, other))).status_code == 404


def test_the_device_update_view_is_per_tenant(api, gw, site, upd):
    upd.add("v4.0.5", ci_release(site, "4.0.5", arches=("x86_64",)))
    sync(upd)
    element = (
        '<update agentVersion="{v}" pendingVersion="" contentSequence="1" content="signatures:1" '
        'lastCheck="1793030400" lastResult="no_change" lastError="" lastErrorAt="0"/>'
    )
    seen = {}
    for name, versions in (("a", ("4.0.5", "4.0.4")), ("b", ("4.0.6", "4.0.6", "4.0.5"))):
        tenant = make_tenant()
        _, user = make_user(tenant, "viewer")
        token = make_enrollment_token(tenant)
        devices = []
        for v in versions:
            dev = enroll(gw, token)
            assert _post_status(gw, dev, _status_with_update(dev, element.format(v=v))).status_code == 200
            devices.append(dev["device_id"])
        seen[name] = (login(api, user), devices)
    (ta, a_devices), (tb, b_devices) = seen["a"], seen["b"]
    listed = api.get("/api/devices", headers=auth(ta)).json()
    assert {d["id"] for d in listed["items"]} == set(a_devices) and listed["total"] == 2
    facets = api.get("/api/devices/facets", headers=auth(ta)).json()["facets"]["update"]
    assert {f["value"]: f["count"] for f in facets} == {"outdated": 1, "current": 1, "ahead": 0, "unknown": 0}
    # Tenant b's hosts ahead of the selection never show up (nor count) for tenant a, and the reverse.
    assert api.get("/api/devices?update=ahead", headers=auth(ta)).json()["total"] == 0
    assert {d["id"] for d in api.get("/api/devices?update=ahead", headers=auth(tb)).json()["items"]} == set(
        b_devices[:2]
    )
    facets = api.get("/api/devices/facets", headers=auth(tb)).json()["facets"]["update"]
    assert {f["value"]: f["count"] for f in facets} == {"outdated": 0, "current": 1, "ahead": 2, "unknown": 0}
    for other in b_devices:
        assert api.get(f"/api/devices/{other}", headers=auth(ta)).status_code == 404
    assert api.get(f"/api/devices/{a_devices[0]}", headers=auth(ta)).json()["update"]["installed_version"] == "4.0.5"


@pytest.mark.parametrize(
    ("attrs", "expected"),
    [
        # Past year 9999: datetime cannot hold it (it used to answer 500 and lose the whole status).
        ('lastCheck="300000000000" lastErrorAt="3000000000000"', {"last_check_at": None, "last_error_at": None}),
        ('lastCheck="253402300799"', {"last_check_at": "9999-12-31T23:59:59Z"}),
        ('lastCheck="-1793030400" lastErrorAt="1e9"', {"last_check_at": None, "last_error_at": None}),
        # str.isdigit() accepts these, int() refuses "²" and reads "١٢" as 12: ASCII digits only.
        ('lastCheck="²" lastErrorAt="١٢"', {"last_check_at": None, "last_error_at": None}),
        (
            'contentSequence="²" content="signatures:²,hashes:7,model:1234567890123456789,../x:1,reputation:0042,'
            'signatures:١٢"',
            {"content_sequence": None, "content": {"hashes": 7, "reputation": 42}},
        ),
        ('content="' + ",".join(f"c{i}:{i}" for i in range(400))[:500] + '"', {"content_count": 16}),
        ('lastResult="failed:promote_not_run" lastError="promote_not_run"', {"last_error": "promote_not_run"}),
    ],
)
def test_hostile_update_values_are_unknown_and_the_status_still_commits(api, gw, attrs, expected):
    tenant = make_tenant()
    _, name = make_user(tenant, "viewer")
    device = enroll(gw, make_enrollment_token(tenant))
    base = {
        "agentVersion": "4.0.0",
        "pendingVersion": "",
        "contentSequence": "42",
        "content": "signatures:42",
        "lastCheck": "1793030400",
        "lastResult": "no_change",
        "lastError": "",
        "lastErrorAt": "0",
    }
    for key in re.findall(r'(\w+)="', attrs):
        base.pop(key)
    xml = "<update " + " ".join(f'{k}="{v}"' for k, v in base.items()) + f" {attrs}/>"
    r = _post_status(gw, device, _status_with_update(device, xml))
    assert r.status_code == 200, r.text
    with session_scope() as db:
        row = db.get(DeviceUpdateStatus, uuid.UUID(device["device_id"]))
        assert row is not None and row.installed_version == "4.0.0"  # the rest of <update> still counts
        dev = db.get(Device, uuid.UUID(device["device_id"]))
        assert dev.last_status_at is not None and dev.hostname == "web-01"  # and the status itself
    view = api.get(f"/api/devices/{device['device_id']}", headers=auth(login(api, name))).json()["update"]
    if "content_count" in expected:
        assert len(view["content"]) == expected.pop("content_count")
    for key, value in expected.items():
        assert view[key] == value, (key, view)


def test_unix_times_the_platform_cannot_hold_are_unknown():
    from openedr.gateway.app import _from_unix
    from openedr.gateway.status_xml import MAX_UNIX, parse_update

    assert _from_unix(None) is None and _from_unix(MAX_UNIX).year == 9999
    for value in (MAX_UNIX + 1, 2**40, 2**63, -(2**63), 10**20):
        assert _from_unix(value) is None, value
    upd = parse_update({"lastCheck": str(MAX_UNIX + 1), "lastErrorAt": "0", "contentSequence": "0"})
    assert upd is not None and (upd.last_check, upd.last_error_at, upd.content_sequence) == (None, None, None)


# ----------------------------------------------------------------------------- platform keys page


def _keys(site: dict[str, Any], *, signer_file: bool = True) -> dict[str, str]:
    keyrings = Path(get_settings().keyrings_dir)
    pubs = {}
    entries = []
    for purpose, ring in (
        ("action", "agentd-action-keys.json"),
        ("policy", "policy-keys.json"),
        ("update", "sus-keys.json"),
    ):
        cur, nxt = new_key()[1], new_key()[1]
        ids = (f"{purpose}-20261022-0000000{len(purpose)}", f"{purpose}-20261022-1000000{len(purpose)}")
        doc = {
            "keys": [{"key_id": ids[0], "public_key_hex": cur}, {"key_id": ids[1], "public_key_hex": nxt}],
            "revoked_key_ids": [],
        }
        (keyrings / ring).write_text(json.dumps(doc))
        entries += [
            {"purpose": purpose, "role": "current", "key_id": ids[0], "public_key_hex": cur},
            {"purpose": purpose, "role": "reserve", "key_id": ids[1], "public_key_hex": nxt},
        ]
        pubs[purpose] = cur
    target = keyrings / "signer-keys.json"
    if signer_file:
        target.write_text(json.dumps({"v": 1, "exported_at": 1792627200, "keys": entries}))
    elif target.exists():
        target.unlink()
    return pubs


def test_the_platform_keys_page_shows_public_keys_and_records_the_backup_confirmation(api, site):
    p = people(api)
    pubs = _keys(site)
    view = api.get("/api/platform/keys", headers=auth(p["root"])).json()
    assert view["source"] == "signer-keys.json" and view["problems"] == [] and view["backup_confirmed"] is False
    update_key = next(k for k in view["keys"] if k["purpose"] == "update" and k["role"] == "current")
    assert update_key["fingerprint"] == hashlib.sha256(bytes.fromhex(pubs["update"])).hexdigest()
    assert update_key["created_at"] == "2026-10-22" and "OPENEDR_SIGNER_UPDATE_KEY" in update_key["location"]
    assert len(view["keys"]) == 6 and view["exported_at"].startswith("2026-10-22")
    # Public data only: nothing that looks like a seed or a private key leaves the API.
    text = json.dumps(view)
    assert "PRIVATE" not in text and "seed" not in {k for key in view["keys"] for k in key}
    assert api.get("/api/platform/keys", headers=auth(p["admin"])).status_code == 403
    # Both statements must be confirmed.
    for body in ({}, {"env_offline": True}, {"env_offline": True, "dr_backup": False}):
        assert api.post("/api/platform/keys/backup-ack", json=body, headers=auth(p["root"])).status_code == 400
    assert (
        api.post(
            "/api/platform/keys/backup-ack", json={"env_offline": True, "dr_backup": True}, headers=auth(p["admin"])
        ).status_code
        == 403
    )
    r = api.post(
        "/api/platform/keys/backup-ack", json={"env_offline": True, "dr_backup": True}, headers=auth(p["root"])
    )
    assert r.status_code == 201 and r.json()["backup_confirmed"] is True
    event = audits("platform_keys.backup_ack")[-1]
    assert event.detail["key_set"] == view["key_set"] and len(event.detail["keys"]) == 6
    assert all("public_key_hex" not in k for k in event.detail["keys"])
    # A rotation (other fingerprints) brings the banner back; the older confirmation stays as history.
    _keys(site)
    again = api.get("/api/platform/keys", headers=auth(p["root"])).json()
    assert again["backup_confirmed"] is False and again["last_acknowledgement"]["key_set"] == view["key_set"]
    # A signer that predates signer-keys.json: the keyrings (first key = current).
    _keys(site, signer_file=False)
    old = api.get("/api/platform/keys", headers=auth(p["root"])).json()
    assert old["source"] == "keyrings" and {k["role"] for k in old["keys"]} == {"current", "reserve"}


def _rewrite_signer_keys(change) -> None:  # type: ignore[no-untyped-def]
    target = Path(get_settings().keyrings_dir) / "signer-keys.json"
    doc = json.loads(target.read_text())
    change(doc)
    target.write_text(json.dumps(doc))


@pytest.mark.parametrize("exported_at", [10**20, 2**63, True, -5, "1792627200", 1.5, None])
def test_an_odd_exported_at_is_unknown_not_a_500(api, site, exported_at):
    p = people(api)
    _keys(site)
    _rewrite_signer_keys(lambda d: d.update(exported_at=exported_at))
    r = api.get("/api/platform/keys", headers=auth(p["root"]))
    assert r.status_code == 200, r.text
    view = r.json()
    assert view["exported_at"] is None and len(view["keys"]) == 6 and view["problems"] == []


@pytest.mark.parametrize(
    "content",
    [b"\xff\xfe{not json", b"[" * 60000, b'{"keys": "nope"}', b"null", "dir", "unreadable"],
)
def test_a_corrupt_signer_keys_file_falls_back_to_the_keyrings(api, site, content):
    p = people(api)
    _keys(site)
    target = Path(get_settings().keyrings_dir) / "signer-keys.json"
    if content == "dir":
        target.unlink()
        target.mkdir()
    elif content == "unreadable":
        target.chmod(0)
        if os.access(target, os.R_OK):
            pytest.skip("running as root: chmod does not stop the read")
    else:
        target.write_bytes(content)
    try:
        r = api.get("/api/platform/keys", headers=auth(p["root"]))
    finally:
        if content == "unreadable":
            target.chmod(0o644)
    assert r.status_code == 200, r.text
    view = r.json()
    assert view["source"] == "keyrings" and len(view["keys"]) == 6 and view["problems"] == []


def test_signer_keys_json_is_cross_checked_against_the_keyrings(api, site):
    p = people(api)
    _keys(site)
    keyrings = Path(get_settings().keyrings_dir)
    assert api.get("/api/platform/keys", headers=auth(p["root"])).json()["problems"] == []
    # Garbage entries are skipped, never a 500.
    _rewrite_signer_keys(
        lambda d: d["keys"].extend([1, "x", {"purpose": ["update"]}, {"purpose": "update", "role": {}, "key_id": 5}])
    )
    assert api.get("/api/platform/keys", headers=auth(p["root"])).json()["problems"] == []
    # The update keyring the hosts get has another public key for the current id, and a key signer-keys.json
    # does not list; the policy keyring is gone.
    ring = json.loads((keyrings / "sus-keys.json").read_text())
    current = ring["keys"][0]["key_id"]
    ring["keys"][0]["public_key_hex"] = new_key()[1]
    ring["keys"].append({"key_id": "update-20261023-deadbeef", "public_key_hex": new_key()[1]})
    (keyrings / "sus-keys.json").write_text(json.dumps(ring))
    (keyrings / "policy-keys.json").unlink()
    view = api.get("/api/platform/keys", headers=auth(p["root"])).json()
    (update_problem,) = [m for m in view["problems"] if "sus-keys.json" in m]
    assert f"different public key for {current}" in update_problem
    assert "only in sus-keys.json: update-20261023-deadbeef" in update_problem
    assert "policy-keys.json is missing or unreadable" in view["problems"]
    # A revoked key in the keyring is not one the hosts trust: listing it in signer-keys.json is a mismatch.
    _keys(site)
    ring = json.loads((keyrings / "agentd-action-keys.json").read_text())
    ring["revoked_key_ids"] = [ring["keys"][1]["key_id"]]
    (keyrings / "agentd-action-keys.json").write_text(json.dumps(ring))
    (problem,) = api.get("/api/platform/keys", headers=auth(p["root"])).json()["problems"]
    assert "agentd-action-keys.json disagree on the action keys (only in signer-keys.json:" in problem


def test_the_backup_confirmation_needs_exported_keys(api, site):
    p = people(api)
    keyrings = Path(get_settings().keyrings_dir)
    for f in keyrings.iterdir():
        f.unlink()
    view = api.get("/api/platform/keys", headers=auth(p["root"])).json()
    assert view["keys"] == [] and view["problems"]
    r = api.post(
        "/api/platform/keys/backup-ack", json={"env_offline": True, "dr_backup": True}, headers=auth(p["root"])
    )
    assert r.status_code == 409


def test_migrate_reconciles_the_agent_catalogs(upd, site, monkeypatch, capsys):
    from openedr import cli

    upd.add("v4.1.0", ci_release(site, "4.1.0", arches=("aarch64",)))
    sync(upd)
    with session_scope() as db:
        db.execute(delete(UpdateCatalog).where(UpdateCatalog.scope != "sdd3"))
        db.execute(delete(AgentReleaseSelection))
    # The schema and the policies are someone else's tests: only the catalog step runs for real here.
    monkeypatch.setattr(cli.command, "upgrade", lambda *_a: None)
    monkeypatch.setattr(cli.clickhouse, "migrate", lambda: [])
    monkeypatch.setattr(cli, "compile_tenant", lambda *_a: 0)
    assert cli.main(["migrate"]) == 0
    assert "update catalogs: x86_64:broad, aarch64:broad" in capsys.readouterr().out
    assert [e["version"] for e in active_packages("aarch64")] == ["4.1.0"] and active_packages("x86_64") == []
    assert refresh() == []


def test_the_release_sync_loop_reconciles_between_runs(upd, site, monkeypatch):
    upd.add("v4.2.0", ci_release(site, "4.2.0", arches=("x86_64",)))
    sync(upd)
    with session_scope() as db:
        db.execute(delete(UpdateCatalog).where(UpdateCatalog.scope != "sdd3"))
    calls = iter([False, True])
    monkeypatch.setattr(release_sync, "due", lambda *_a: False)
    release_sync.serve(lambda: next(calls), sleep=lambda _s: None)
    assert [e["version"] for e in active_packages("x86_64")] == ["4.2.0"]
