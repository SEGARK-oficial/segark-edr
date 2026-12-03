"""Agent release channels and the per-arch selection (docs/features/agent-releases.md): what
``install_links.active_releases()`` — the single choke point for install scripts — chooses, and the
platform-admin API that changes it (promote, selection)."""

import uuid
from typing import Any

from sqlalchemy import select

from openedr.agent_release import version_key
from openedr.credentials import hash_credential
from openedr.db import session_scope
from openedr.install_links import active_releases, selections
from openedr.models import AgentRelease, AgentReleaseSelection, AuditEvent, EnrollmentToken
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, login, make_enrollment_token, make_tenant, make_user
from tests.release_helpers import make_payload


def _people(api) -> tuple[uuid.UUID, dict[str, str]]:
    tenant = make_tenant()
    tokens = {}
    for role in ("analyst", "admin"):
        _, name = make_user(tenant, role)
        tokens[role] = login(api, name)
    _, root = make_user(tenant, "admin", platform_admin=True)
    tokens["platform"] = login(api, root)
    return tenant, tokens


def _upload(api, site, token, **kw) -> dict[str, Any]:
    path = make_payload(site["tmp"] / f"p-{uuid.uuid4().hex}.tar.gz", site["sk"], **kw)
    r = api.post("/api/agent-releases", headers=auth(token), files={"file": ("p.tar.gz", path.read_bytes())})
    assert r.status_code == 201, r.text
    return r.json()


def _imported(version: str, arch: str = "x86_64", channel: str = "beta", promoted: bool = False) -> str:
    """A release row as the importer stores it (the selection never reads the payload file)."""
    with session_scope() as db:
        row = AgentRelease(
            version=version,
            arch=arch,
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            size=1,
            manifest_sha256="0" * 64,
            installer_sha256="1" * 64,
            release_key="2" * 64,
            mode="systemd",
            contents={},
            channel=channel,
            source="github",
            source_ref=f"o/r@v{version}",
            promoted_at=utc_now() if promoted else None,
        )
        db.add(row)
        db.flush()
        return str(row.id)


def _active(arch: str = "x86_64") -> str | None:
    with session_scope() as db:
        chosen = {r.arch: r.version for r in active_releases(db)}
    return chosen.get(arch)


def _select(api, token, **body) -> Any:
    return api.put("/api/agent-releases/selection", headers=auth(token), json={"arch": "x86_64", **body})


def test_versions_order_by_semver_with_prereleases():
    ordered = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.2.0"]
    assert sorted(reversed(ordered), key=version_key) == ordered
    dev = ["3.2.0-dev.9.gabc1234", "3.2.0-dev.10.gabc1234", "3.2.0", "3.10.0"]
    assert sorted(reversed(dev), key=version_key) == dev
    assert version_key("nightly_7") < version_key("0.0.1")  # not semver: below every semantic version


def test_latest_is_the_highest_signed_version_not_the_last_upload(api, site):
    _, t = _people(api)
    _upload(api, site, t["platform"], version="3.2.0", arch="x86_64")
    older = _upload(api, site, t["platform"], version="3.1.5", arch="x86_64")
    assert older["channel"] == "stable" and older["source"] == "upload" and older["promoted"] is True
    assert older["active"] is False and _active() == "3.2.0"
    # A release whose version is not semver never outranks a semantic one.
    _upload(api, site, t["platform"], version="zzz-build", arch="x86_64")
    assert _active() == "3.2.0"


def test_channels_promotion_and_auto_promotion_candidates(api, site):
    _, t = _people(api)
    _upload(api, site, t["platform"], version="3.1.0", arch="x86_64")
    beta = _imported("3.2.0-dev.7.gabc1234", channel="beta", promoted=True)
    pending = _imported("3.3.0", channel="stable", promoted=False)
    # Stable: beta builds and unpromoted imports are never chosen.
    assert _active() == "3.1.0"
    sel = api.get("/api/agent-releases/selection", headers=auth(t["admin"])).json()["items"]
    x86 = next(s for s in sel if s["arch"] == "x86_64")
    assert x86["channel"] == "stable" and x86["mode"] == "latest" and x86["configured"] is False
    assert x86["active_release"]["version"] == "3.1.0" and "awaiting_promotion" in x86["notes"]
    gaps = {g["code"] for g in api.get("/api/install/status", headers=auth(t["admin"])).json()["gaps"]}
    assert "release_awaiting_promotion" in gaps
    # Beta: the newest of beta and stable.
    assert _select(api, t["platform"], channel="beta").status_code == 200
    assert _active() == "3.2.0-dev.7.gabc1234"
    # Promote the pending stable import: it becomes the newest candidate of both channels.
    for role in ("analyst", "admin"):
        assert api.post(f"/api/agent-releases/{pending}/promote", headers=auth(t[role])).status_code == 403
    r = api.post(f"/api/agent-releases/{pending}/promote", headers=auth(t["platform"]))
    assert r.status_code == 200 and r.json()["promoted"] is True and r.json()["active"] is True
    assert _active() == "3.3.0"
    # Promoting a beta build to stable moves its channel.
    assert _select(api, t["platform"], channel="stable").status_code == 200
    r = api.post(f"/api/agent-releases/{beta}/promote", headers=auth(t["platform"]), json={"channel": "stable"})
    assert r.status_code == 200 and r.json()["channel"] == "stable"
    assert _active() == "3.3.0"  # still the highest stable version
    promotes = _audit("agent_release.promote")
    assert {e.target_id for e in promotes} >= {pending, beta}
    assert next(e for e in promotes if e.target_id == beta).detail["previous"]["channel"] == "beta"
    stable = api.post(f"/api/agent-releases/{pending}/promote", headers=auth(t["platform"]), json={"channel": "beta"})
    assert stable.status_code == 409  # never back to beta


def test_n_minus_1_and_pinned_and_withdrawal(api, site):
    _, t = _people(api)
    v1 = _upload(api, site, t["platform"], version="3.1.0", arch="x86_64")
    assert _select(api, t["platform"], mode="n_minus_1").status_code == 200
    sel = selections_for("x86_64")
    assert sel.release.version == "3.1.0" and sel.notes == ["n_minus_1_unavailable"]
    v2 = _upload(api, site, t["platform"], version="3.2.0", arch="x86_64")
    v3 = _upload(api, site, t["platform"], version="3.3.0", arch="x86_64")
    assert _active() == "3.2.0"
    # Withdrawn releases are never candidates: N becomes 3.2.0, N-1 3.1.0.
    assert api.post(f"/api/agent-releases/{v3['id']}/withdraw", headers=auth(t["platform"])).status_code == 200
    assert _active() == "3.1.0"
    # Pinned: exactly that release, even an older one.
    r = _select(api, t["platform"], mode="pinned", release_id=v1["id"])
    assert r.status_code == 200 and r.json()["active_release"]["version"] == "3.1.0"
    assert _select(api, t["platform"], mode="pinned").status_code == 400  # needs a release
    assert _select(api, t["platform"], mode="pinned", release_id=str(uuid.uuid4())).status_code == 400
    assert _select(api, t["platform"], mode="pinned", release_id=v3["id"]).status_code == 409  # withdrawn
    aarch = _upload(api, site, t["platform"], arch="aarch64")
    assert _select(api, t["platform"], mode="pinned", release_id=aarch["id"]).status_code == 400  # other arch
    # Withdrawing the pinned release rolls back below it, never forward past the pin.
    assert _select(api, t["platform"], mode="pinned", release_id=v2["id"]).status_code == 200
    api.post(f"/api/agent-releases/{v2['id']}/withdraw", headers=auth(t["platform"]))
    sel = selections_for("x86_64")
    assert sel.release.version == "3.1.0" and "pinned_withdrawn" in sel.notes
    api.post(f"/api/agent-releases/{v1['id']}/withdraw", headers=auth(t["platform"]))
    assert _active() is None and _active("aarch64") == aarch["version"]
    status = api.get("/api/install/status", headers=auth(t["admin"])).json()
    assert [r["arch"] for r in status["releases"]] == ["aarch64"]
    assert "release_pinned_withdrawn" in {g["code"] for g in status["gaps"]}
    # Only platform admins change the selection; every change is audited with what became active.
    assert _select(api, t["admin"], mode="latest").status_code == 403
    selects = _audit("agent_release.select")
    assert selects[-1].target_id == "x86_64" and selects[-1].detail["mode"] == "pinned"
    assert selects[-1].detail["release"] == "3.2.0/x86_64"
    assert (selects[-1].detail["active_before"], selects[-1].detail["active_after"]) == ("3.1.0", "3.2.0")


def test_the_install_script_follows_the_selection(api, gw, site):
    tenant, t = _people(api)
    old = _upload(api, site, t["platform"], version="3.1.0", arch="x86_64")
    new = _upload(api, site, t["platform"], version="3.2.0", arch="x86_64")
    secret = make_enrollment_token(tenant)
    with session_scope() as db:
        token_id = str(
            db.execute(
                select(EnrollmentToken.id).where(EnrollmentToken.token_hash == hash_credential(secret))
            ).scalar_one()
        )
    link = api.post(
        "/api/install-links",
        headers=auth(t["admin"]),
        json={"enrollment_token_id": token_id, "name": "lote", "max_uses": 5},
    ).json()
    path = link["url"].split("/install/", 1)[1]
    assert f"REL_SHA256='{new['sha256']}'" in gw.get(f"/install/{path}").text
    _select(api, t["platform"], mode="pinned", release_id=old["id"])
    script = gw.get(f"/install/{path}").text
    assert f"REL_SHA256='{old['sha256']}'" in script and new["sha256"] not in script


def selections_for(arch: str):
    with session_scope() as db:
        sel = selections(db)[arch]
        db.expunge_all()
        return sel


def _audit(action: str) -> list[AuditEvent]:
    with session_scope() as db:
        rows = db.execute(select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.id)).scalars().all()
        db.expunge_all()
        return list(rows)


def test_a_selection_without_auto_promote_keeps_the_row_or_takes_the_platform_default(api, site, monkeypatch):
    _, t = _people(api)
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_auto_promote", True)

    def saved(arch: str = "x86_64") -> bool:
        with session_scope() as db:
            return db.get(AgentReleaseSelection, arch).auto_promote

    # No row yet: an omitted auto_promote is the platform default (on), not "off".
    r = _select(api, t["platform"], channel="beta")
    assert r.status_code == 200 and r.json()["auto_promote"] is True and saved() is True
    # An explicit value is stored; omitting it later keeps it, in both directions.
    assert _select(api, t["platform"], auto_promote=False).json()["auto_promote"] is False
    r = _select(api, t["platform"], mode="n_minus_1")
    assert r.status_code == 200 and r.json()["auto_promote"] is False and saved() is False
    assert _select(api, t["platform"], auto_promote=True).json()["auto_promote"] is True
    assert _select(api, t["platform"], channel="stable").json()["auto_promote"] is True and saved() is True
    select_events = _audit("agent_release.select")
    assert select_events[-1].detail["auto_promote"] is True
    # With the platform default off, a new row without the field is off.
    monkeypatch.setattr(s, "agent_release_auto_promote", False)
    r = api.put("/api/agent-releases/selection", headers=auth(t["platform"]), json={"arch": "aarch64"})
    assert r.status_code == 200 and r.json()["auto_promote"] is False and saved("aarch64") is False
    assert _select(api, t["platform"], auto_promote=None).status_code == 200 and saved() is True  # null = omitted
