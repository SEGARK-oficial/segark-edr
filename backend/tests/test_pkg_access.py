"""Who may download agent packages (openedr/gateway/pkg_access.py, OPENEDR_PKG_ACCESS) and the install-payload route
(openedr/gateway/install.py): refusals are the 404 of an unknown path, audited, rate-limited; nothing an enrolled
agent does (it sends no credential to the updater) is refused."""

import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from openedr.db import session_scope
from openedr.gateway import pkg_access
from openedr.gateway.app import app as gateway_app
from openedr.models import AuditEvent, Device, InstallGrant, Tenant
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_installer import _grant, _link, _people, _release
from tests.test_updates import PAYLOAD, _upload


@pytest.fixture
def strict(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "pkg_access", "strict")
    pkg_access.DENIALS.clear()


def at(ip: str) -> TestClient:
    """A gateway client whose peer address is ``ip`` (the peer is what ``client_ip`` returns when not proxied)."""
    return TestClient(gateway_app, base_url="https://gateway", client=(ip, 50000))


def ip_of() -> str:
    n = uuid.uuid4().int
    return f"198.51.{n % 250 + 1}.{(n >> 8) % 250 + 1}"


def package(api) -> tuple[str, bytes]:
    tenant = make_tenant()
    _, root = make_user(tenant, "admin", platform_admin=True)
    data = PAYLOAD + uuid.uuid4().hex.encode()
    pkg = _upload(api, login(api, root), name=f"pk-{uuid.uuid4().hex[:6]}", payload=data).json()
    return f"/pkg/{pkg['path']}", data


def audit_count(action: str, ip: str) -> int:
    with session_scope() as db:
        return int(
            db.scalar(
                select(func.count()).select_from(AuditEvent).where(AuditEvent.action == action, AuditEvent.ip == ip)
            )
        )


def test_a_stranger_gets_the_404_of_an_unknown_package_and_the_refusal_is_audited(api, strict):
    path, _ = package(api)
    ip = ip_of()
    with at(ip) as stranger:
        refused = stranger.get(path)
        unknown = stranger.get(f"/pkg/{'0' * 64}.tar.gz")
        assert refused.status_code == 404 and refused.content == unknown.content
        assert stranger.get(path, headers={"Authorization": "Bearer nope"}).status_code == 404
    assert audit_count("pkg.denied", ip) == 3


def test_open_mode_is_the_legacy_behavior(api, monkeypatch):
    path, data = package(api)
    monkeypatch.setattr(get_settings(), "pkg_access", "open")
    with at(ip_of()) as anyone:
        assert anyone.get(path).content == data


def test_a_device_bearer_opens_the_package_and_a_dead_session_does_not(api, gw, strict):
    path, data = package(api)
    tenant = make_tenant()
    dev = enroll(gw, make_enrollment_token(tenant))
    with at(ip_of()) as elsewhere:
        got = elsewhere.get(path, headers={"Authorization": f"Bearer {dev['session_bearer']}"})
        assert got.status_code == 200 and got.content == data
        with session_scope() as db:
            db.execute(update(Device).where(Device.id == uuid.UUID(dev["device_id"])).values(state="blocked"))
        assert elsewhere.get(path, headers={"Authorization": f"Bearer {dev['session_bearer']}"}).status_code == 404


def test_an_unexpired_install_grant_opens_the_package_and_a_used_one_does_not(api, gw, site, strict):
    path, data = package(api)
    tenant, t = _people(api)
    _release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    grant, _ = _grant(gw, link)
    with at(ip_of()) as host:
        assert host.get(path, headers={"Authorization": f"Bearer {grant}"}).content == data
        # enrolled from an address that never reaches the gateway directly: the grant is the only credential left
        assert gw.post("/enroll", json={"registration_token": grant, "hostname": "h"}).status_code == 200
        assert host.get(path, headers={"Authorization": f"Bearer {grant}"}).status_code == 404


def test_a_host_at_the_address_of_a_recently_seen_device_is_recognized_without_a_credential(api, strict):
    path, data = package(api)
    ip = ip_of()
    tenant = make_tenant()
    with at(ip) as host:
        assert host.get(path).status_code == 404
        enrolled = host.post("/enroll", json={"registration_token": make_enrollment_token(tenant), "hostname": "known"})
        assert enrolled.status_code == 200
        assert host.get(path).content == data  # the updater: no credential, the address of its own device
        did = uuid.UUID(enrolled.json()["device_id"])
        # Not seen within the window: a stranger again.
        with session_scope() as db:
            db.execute(update(Device).where(Device.id == did).values(last_seen_at=utc_now() - timedelta(days=31)))
        assert host.get(path).status_code == 404
        with session_scope() as db:
            db.execute(update(Device).where(Device.id == did).values(last_seen_at=utc_now()))
        assert host.get(path).status_code == 200
        # A disabled tenant or a device that left the fleet no longer vouches for the address.
        with session_scope() as db:
            db.execute(update(Tenant).where(Tenant.id == tenant).values(disabled_at=utc_now()))
        assert host.get(path).status_code == 404
        with session_scope() as db:
            db.execute(update(Tenant).where(Tenant.id == tenant).values(disabled_at=None))
            db.execute(update(Device).where(Device.id == did).values(state="revoked"))
        assert host.get(path).status_code == 404
    with at(ip_of()) as other:
        assert other.get(path).status_code == 404


def test_a_status_call_from_a_new_address_moves_the_known_host(api, gw, strict):
    path, data = package(api)
    tenant = make_tenant()
    dev = enroll(gw, make_enrollment_token(tenant))
    new_ip = ip_of()
    with at(new_ip) as moved:
        assert moved.get(path).status_code == 404
        r = moved.post(
            f"/devices/{dev['device_id']}/session",
            headers={"Authorization": f"Bearer {dev['session_bearer']}"},
            json={},
        )
        assert r.status_code == 200, r.text
        assert moved.get(path).content == data


def test_the_gpl_offer_and_the_catalog_stay_public(api, gw, strict):
    ip = ip_of()
    with at(ip) as anyone:
        assert anyone.get("/pkg/gpl/ebpf-gpl-sources-9.9.9.tar.gz").status_code == 404  # unknown, not forbidden
        assert anyone.get("/sus/catalog.json").status_code in (200, 404)
    assert audit_count("pkg.denied", ip) == 0  # neither is gated: no refusal was recorded


def test_refusals_are_rate_limited_per_source_and_the_audit_stops(api, strict, monkeypatch):
    path, _ = package(api)
    monkeypatch.setattr(get_settings(), "pkg_denied_per_minute", 3)
    ip = ip_of()
    with at(ip) as scanner:
        codes = [scanner.get(path).status_code for _ in range(6)]
        assert codes == [404, 404, 404, 429, 429, 429]
        assert scanner.get(path).headers["Retry-After"] == "60"
    assert audit_count("pkg.denied", ip) == 3 and audit_count("pkg.rate_limited", ip) == 1
    with at(ip_of()) as innocent:
        assert innocent.get(path).status_code == 404  # another source has its own budget


def test_the_denial_limiter_window_slides_and_bounds_its_memory():
    lim = pkg_access.DenialLimiter()
    assert [lim.hit("a", 2, now=t).limited for t in (0.0, 1.0, 2.0)] == [False, False, True]
    assert lim.hit("a", 2, now=100.0).limited is False  # a minute later the budget is back
    for i in range(pkg_access.MAX_TRACKED_SOURCES + 10):
        lim.hit(f"k{i}", 5, now=200.0)
    assert len(lim._hits) <= pkg_access.MAX_TRACKED_SOURCES + 10


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.9", "203.0.113.9"),
        ("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64"),
        ("::ffff:203.0.113.9", "203.0.113.9"),
        ("testclient", None),
        ("", None),
        (None, None),
    ],
)
def test_source_key_normalizes_addresses(raw, expected):
    assert pkg_access.source_key(raw) == expected


# ------------------------------------------------------------------------------------ install payload route


def _event(action: str, target: str) -> list[AuditEvent]:
    with session_scope() as db:
        rows = db.execute(
            select(AuditEvent).where(AuditEvent.action == action, AuditEvent.target_id == target)
        ).scalars()
        out = list(rows)
        db.expunge_all()
        return out


def test_a_used_grant_downloads_nothing_more(api, gw, site):
    tenant, t = _people(api)
    rel, _ = _release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    grant, grant_id = _grant(gw, link)
    url = f"/install/payload/{grant_id}/{rel['sha256']}.tar.gz"
    assert gw.get(url).status_code == 200
    assert gw.post("/enroll", json={"registration_token": grant, "hostname": "h"}).status_code == 200
    assert gw.get(url).status_code == 404
    denied = _event("install_payload.download", grant_id)
    assert denied and denied[-1].outcome == "denied" and denied[-1].detail["reason"] == "grant_used"
    assert denied[-1].tenant_id == tenant


def test_a_grant_serves_only_the_payloads_of_its_install_plan(api, gw, site):
    tenant, t = _people(api)
    rel, _ = _release(api, site, t["platform"])
    other, _ = _release(api, site, t["platform"], version="9.9.9")
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    _, grant_id = _grant(gw, link)
    with session_scope() as db:
        planned = db.get(InstallGrant, uuid.UUID(grant_id)).allowed_sha256
    assert planned and {rel["sha256"], other["sha256"]} - set(planned)  # one of the two uploads is outside the plan
    outside = other["sha256"] if other["sha256"] not in planned else rel["sha256"]
    inside = planned[0]
    assert gw.get(f"/install/payload/{grant_id}/{inside}.tar.gz").status_code == 200
    refused = gw.get(f"/install/payload/{grant_id}/{outside}.tar.gz")
    assert refused.status_code == 404 and refused.content == gw.get("/no-such-route").content
    assert _event("install_payload.download", grant_id)[-1].detail["reason"] == "not_in_plan"


def test_a_grant_minted_before_the_migration_falls_back_to_the_current_plan(api, gw, site):
    tenant, t = _people(api)
    _release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    _, grant_id = _grant(gw, link)
    with session_scope() as db:
        planned = list(db.get(InstallGrant, uuid.UUID(grant_id)).allowed_sha256)
        db.execute(update(InstallGrant).where(InstallGrant.id == uuid.UUID(grant_id)).values(allowed_sha256=None))
    assert gw.get(f"/install/payload/{grant_id}/{planned[0]}.tar.gz").status_code == 200
    assert gw.get(f"/install/payload/{grant_id}/{'1' * 64}.tar.gz").status_code == 404


def test_payload_refusals_are_rate_limited(api, gw, site, monkeypatch):
    monkeypatch.setattr(get_settings(), "pkg_denied_per_minute", 2)
    pkg_access.DENIALS.clear()
    ip = ip_of()
    with at(ip) as scanner:
        codes = [scanner.get(f"/install/payload/{uuid.uuid4()}/{'a' * 64}.tar.gz").status_code for _ in range(4)]
    assert codes == [404, 404, 429, 429]
    assert audit_count("install_payload.download", ip) == 2 and audit_count("install_payload.rate_limited", ip) == 1


def test_grants_of_the_full_installer_and_windows_carry_no_payload_list(api, gw, site):
    tenant, t = _people(api)
    _release(api, site, t["platform"])
    link = _link(api, t["admin"], make_enrollment_token(tenant))
    assert api.get(f"/api/install-links/{link['id']}/full-installer", headers=auth(t["admin"])).status_code == 200
    with session_scope() as db:
        newest = (
            db.execute(
                select(InstallGrant)
                .where(InstallGrant.link_id == uuid.UUID(link["id"]))
                .order_by(InstallGrant.created_at.desc())
            )
            .scalars()
            .first()
        )
        assert newest.allowed_sha256 == []


# --------------------------------------------------------------------- fail closed on a proxy misconfiguration


@pytest.mark.parametrize("edge", ["trusted_proxies", "pkg_edge_networks", "loopback", "link_local"])
def test_an_edge_address_never_vouches_for_anyone_and_is_never_recorded(api, strict, monkeypatch, edge):
    path, data = package(api)
    s = get_settings()
    ip = {"loopback": "127.0.0.9", "link_local": "169.254.3.4"}.get(edge, "203.0.113.50")
    if edge in ("trusted_proxies", "pkg_edge_networks"):
        monkeypatch.setattr(s, edge, [*getattr(s, edge), "203.0.113.0/24"])
    tenant = make_tenant()
    with at(ip) as behind_the_edge:
        enrolled = behind_the_edge.post(
            "/enroll", json={"registration_token": make_enrollment_token(tenant), "hostname": "behind"}
        )
        assert enrolled.status_code == 200
        with session_scope() as db:
            assert db.get(Device, uuid.UUID(enrolled.json()["device_id"])).last_ip is None  # (b)
        assert behind_the_edge.get(path).status_code == 404  # (a) no device vouches for the edge's address
        # even a last_ip written by an older build does not open the door
        with session_scope() as db:
            db.execute(update(Device).where(Device.tenant_id == tenant).values(last_ip=pkg_access.source_key(ip)))
        assert behind_the_edge.get(path).status_code == 404
        bearer = {"Authorization": f"Bearer {enrolled.json()['session_bearer']}"}
        assert behind_the_edge.get(path, headers=bearer).content == data  # credentials still work


def test_a_status_touch_from_the_edge_does_not_overwrite_a_real_address(api, gw, strict):
    tenant = make_tenant()
    real = ip_of()
    with at(real) as host:
        dev = host.post("/enroll", json={"registration_token": make_enrollment_token(tenant), "hostname": "h"}).json()
    with at("127.0.0.1") as edge:
        r = edge.post(
            f"/devices/{dev['device_id']}/session",
            headers={"Authorization": f"Bearer {dev['session_bearer']}"},
            json={},
        )
        assert r.status_code == 200
    with session_scope() as db:
        assert db.get(Device, uuid.UUID(dev["device_id"])).last_ip == real


def test_forwarding_from_an_unlisted_proxy_warns_once(api, strict, monkeypatch):
    path, _ = package(api)
    seen: list[str] = []
    monkeypatch.setattr(pkg_access.logger, "warning", lambda msg, *a: seen.append(msg % a))
    monkeypatch.setattr(pkg_access, "_warned_forwarding", False)
    with at(ip_of()) as c:
        c.get(path, headers={"X-Forwarded-For": "198.18.0.7"})
        c.get(path, headers={"X-Forwarded-For": "198.18.0.8"})
    assert len(seen) == 1 and "OPENEDR_TRUSTED_PROXIES" in seen[0]
    seen.clear()
    monkeypatch.setattr(pkg_access, "_warned_forwarding", False)
    with at("127.0.0.1") as listed:  # a listed proxy forwarding is the normal case
        listed.get(path, headers={"X-Forwarded-For": "198.18.0.9"})
    assert seen == []
