"""Device identity: proof of possession on session refresh and clone detection (agent package D,
contract ``identidade-dispositivo.md``; openedr/device_identity.py)."""

import hashlib
import time
import uuid
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import select

from openedr.db import session_scope
from openedr.device_identity import Components
from openedr.models import Alert, Device, DeviceIdentity, DeviceSession
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user


def _h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:32]


def comps(machine: str | None = "m1", uuid_: str | None = None, macs: tuple[str, ...] = ("mac-a",)) -> dict[str, Any]:
    c: dict[str, Any] = {"macs": [_h(m) for m in macs]}
    if machine is not None:
        c["machine_id"] = _h(machine)
    if uuid_ is not None:
        c["product_uuid"] = _h(uuid_)
    return c


def fp(c: dict[str, Any]) -> str:
    return Components(**c).fingerprint()


class Key:
    def __init__(self) -> None:
        self.sk = Ed25519PrivateKey.generate()
        self.pk = self.sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def pop(
        self,
        device_id: str,
        c: dict[str, Any],
        *,
        ts: int | None = None,
        nonce: str | None = None,
        v: int = 2,
        boot_id: str = "boot-1",
        public_key: str | None = None,
    ) -> dict[str, Any]:
        ts = int(time.time()) if ts is None else ts
        nonce = nonce or uuid.uuid4().hex
        f = fp(c)
        pk = public_key or self.pk
        if v == 2:
            msg = f"agent-sensor/session-pop/v2\n{device_id}\n{pk}\n{ts}\n{nonce}\n{boot_id}\n{f}"
        else:
            msg = f"agent-sensor/session-pop/v1\n{device_id}\n{ts}\n{nonce}\n{boot_id}\n{f}"
        body = {"v": v, "ts": ts, "nonce": nonce, "boot_id": boot_id, "fingerprint": f, "sig": ""}
        body["sig"] = self.sk.sign(msg.encode()).hex()
        if v == 2:
            body["public_key"] = pk
            body["components"] = c
        return body


def enroll_with_key(gw, key: Key | None, c: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    token = make_enrollment_token(make_tenant())
    if key is not None:
        c = c or comps()
        extra.update(device_public_key=key.pk, fingerprint=fp(c), fingerprint_components=c)
    return enroll(gw, token, **extra)


def refresh(gw, device: dict[str, Any], bearer: str, pop: dict[str, Any] | None):
    body: dict[str, Any] = {"device_id": device["device_id"]}
    if pop is not None:
        body["pop"] = pop
    return gw.post(f"/devices/{device['device_id']}/session", json=body, headers={"Authorization": f"Bearer {bearer}"})


def use(gw, device: dict[str, Any], bearer: str) -> None:
    """Mark a bearer used (as the agent's command poll would)."""
    r = gw.get(f"/devices/{device['device_id']}/commands/applications/A", headers={"Authorization": f"Bearer {bearer}"})
    assert r.status_code in (200, 204, 304), r.text


def ident(device: dict[str, Any]) -> DeviceIdentity | None:
    with session_scope() as db:
        row = db.get(DeviceIdentity, uuid.UUID(device["device_id"]))
        if row is not None:
            db.expunge(row)
        return row


def alert_kinds(device: dict[str, Any]) -> list[str]:
    with session_scope() as db:
        return sorted(
            db.execute(select(Alert.policy_id).where(Alert.device_id == uuid.UUID(device["device_id"]))).scalars()
        )


def code(r) -> str:
    return r.json().get("code") or r.json()["error"]["code"]


# ------------------------------------------------------------------------------------- enrollment and proof


def test_enroll_registers_the_key_and_the_fingerprint_baseline(gw):
    key = Key()
    c = comps(macs=("mac-a", "mac-b"))
    device = enroll_with_key(gw, key, c)
    row = ident(device)
    assert row.public_key == key.pk and row.key_source == "enroll"
    assert row.baseline_fingerprint == fp(c) and row.baseline_components == {**c, "macs": sorted(c["macs"])}
    assert row.state == "ok"


def test_enroll_refuses_a_malformed_key(gw):
    token = make_enrollment_token(make_tenant())
    r = gw.post("/enroll", json={"registration_token": token, "hostname": "h", "device_public_key": "zz" * 32})
    assert r.status_code == 400


def test_a_device_with_a_key_must_prove_it_and_a_refusal_keeps_the_session(gw):
    key = Key()
    c = comps()
    device = enroll_with_key(gw, key, c)
    bearer = device["session_bearer"]
    did = device["device_id"]
    # the copied bearer alone (no proof) no longer renews: 401 with its own code, not the credential one
    r = refresh(gw, device, bearer, None)
    assert r.status_code == 401 and code(r) == "pop_required"
    # another key (credentials.json copied to a host with its own key)
    other = Key()
    r = refresh(gw, device, bearer, other.pop(did, c))
    assert r.status_code == 401 and code(r) == "pop_key_mismatch"
    # the registered key claimed, but signed by another one
    r = refresh(gw, device, bearer, other.pop(did, c, public_key=key.pk))
    assert r.status_code == 401 and code(r) == "pop_invalid"
    # components that do not hash to the signed fingerprint
    forged = key.pop(did, c)
    forged["components"] = comps(machine="m2")
    r = refresh(gw, device, bearer, forged)
    assert r.status_code == 401 and code(r) == "pop_invalid"
    assert "device.identity_key_mismatch" in alert_kinds(device)
    assert ident(device).last_pop_failure == "pop_invalid"
    # none of that rotated the session: the bearer still refreshes with a valid proof
    r = refresh(gw, device, bearer, key.pop(did, c))
    assert r.status_code == 200, r.text
    row = ident(device)
    assert row.last_pop_at is not None and row.last_pop_failure is None and row.last_boot_id == "boot-1"


def test_a_replayed_proof_is_refused(gw):
    key = Key()
    c = comps()
    device = enroll_with_key(gw, key, c)
    pop = key.pop(device["device_id"], c)
    r = refresh(gw, device, device["session_bearer"], pop)
    assert r.status_code == 200
    # the same proof with the new bearer (a captured request replayed within the window)
    r2 = refresh(gw, device, r.json()["session_bearer"], pop)
    assert r2.status_code == 401 and code(r2) == "pop_replay"


def test_the_proof_must_be_within_the_clock_window(gw):
    key = Key()
    c = comps()
    device = enroll_with_key(gw, key, c)
    did, bearer = device["device_id"], device["session_bearer"]
    now = int(time.time())
    for skew in (-310, 310):
        r = refresh(gw, device, bearer, key.pop(did, c, ts=now + skew))
        assert r.status_code == 401 and code(r) == "pop_clock", skew
        assert r.headers.get("date"), "the agent corrects its clock from the Date of this very answer"
    r = refresh(gw, device, bearer, key.pop(did, c, ts=now - 280))
    assert r.status_code == 200, r.text


def test_a_v1_proof_verifies_for_a_key_registered_at_enrollment(gw):
    key = Key()
    c = comps()
    device = enroll_with_key(gw, key, c)
    r = refresh(gw, device, device["session_bearer"], key.pop(device["device_id"], c, v=1))
    assert r.status_code == 200, r.text
    assert ident(device).state == "ok"


# ------------------------------------------------------------------------------------- legacy fleet


def test_a_legacy_device_refreshes_as_before_and_registers_its_key_late(gw):
    device = enroll_with_key(gw, None)
    assert ident(device) is None
    r = refresh(gw, device, device["session_bearer"], None)
    assert r.status_code == 200, "no key registered: no proof required"
    key = Key()
    c = comps()
    # a v1 proof cannot register (no public key in it): ignored, as before
    r = refresh(gw, device, r.json()["session_bearer"], key.pop(device["device_id"], c, v=1))
    assert r.status_code == 200 and ident(device) is None
    # the first v2 proof registers the key and the baseline (trust on first use)
    r = refresh(gw, device, r.json()["session_bearer"], key.pop(device["device_id"], c))
    assert r.status_code == 200
    row = ident(device)
    assert row.public_key == key.pk and row.key_source == "late" and row.baseline_fingerprint == fp(c)
    # from now on the proof is required
    r2 = refresh(gw, device, r.json()["session_bearer"], None)
    assert r2.status_code == 401 and code(r2) == "pop_required"


# ------------------------------------------------------------------------------------- clone verdict


def test_unreadable_components_and_a_new_nic_are_not_a_clone(gw):
    key = Key()
    device = enroll_with_key(gw, key, comps(uuid_=None, macs=("mac-a",)))
    bearer = device["session_bearer"]
    # product_uuid readable now (it was not at enrollment) and a dock NIC more: the same host
    for c in (
        comps(uuid_="u-1", macs=("mac-a", "dock")),
        comps(machine=None, macs=("mac-a",)),
        comps(machine=None, macs=()),
    ):
        r = refresh(gw, device, bearer, key.pop(device["device_id"], c))
        assert r.status_code == 200, r.text
        bearer = r.json()["session_bearer"]
    assert ident(device).state == "ok" and alert_kinds(device) == []


def test_a_hardware_swap_flags_the_change_keeps_the_session_and_the_operator_rebaselines(gw, api):
    key = Key()
    device = enroll_with_key(gw, key, comps(macs=("mac-a",)))
    did = device["device_id"]
    swapped = comps(macs=("mac-new",))
    r = refresh(gw, device, device["session_bearer"], key.pop(did, swapped))
    assert r.status_code == 200, "a first difference is never a 410"
    r = refresh(gw, device, r.json()["session_bearer"], key.pop(did, swapped))
    assert r.status_code == 200
    assert ident(device).state == "fingerprint_changed"
    assert alert_kinds(device) == ["device.identity_changed"]
    with session_scope() as db:
        tenant = db.get(Device, uuid.UUID(did)).tenant_id
    _, admin = make_user(tenant, "admin")
    _, analyst = make_user(tenant, "analyst")
    body = {"action": "rebaseline", "reason": "placa de rede trocada"}
    assert api.post(f"/api/devices/{did}/identity", json=body, headers=auth(login(api, analyst))).status_code == 403
    view = api.post(f"/api/devices/{did}/identity", json=body, headers=auth(login(api, admin)))
    assert view.status_code == 200, view.text
    assert view.json()["identity"]["state"] == "ok"
    row = ident(device)
    assert row.baseline_fingerprint == fp(swapped) and row.changed_seen_at is None
    assert set(row.baseline_components["macs"]) == {_h("mac-a"), _h("mac-new")}, "both NIC sets match from now on"
    r = refresh(gw, device, r.json()["session_bearer"], key.pop(did, comps(macs=("mac-a",))))
    assert r.status_code == 200 and ident(device).state == "ok"


def test_two_live_copies_the_copy_gets_410_cloned_and_the_original_carries_on(gw):
    key = Key()
    base = comps(macs=("mac-a",))
    copy = comps(macs=("mac-clone",))  # a VM cloned after enrollment: same machine-id, new MACs
    device = enroll_with_key(gw, key, base)
    did, b1 = device["device_id"], device["session_bearer"]
    # the original refreshes and uses its new bearer
    r = refresh(gw, device, b1, key.pop(did, base))
    assert r.status_code == 200
    b2 = r.json()["session_bearer"]
    use(gw, device, b2)
    # the copy (booted from the image, so with the old bearer and the same key) refreshes
    r = refresh(gw, device, b1, key.pop(did, copy))
    assert r.status_code == 410 and r.json()["code"] == "cloned", r.text
    row = ident(device)
    assert row.state == "cloned" and row.changed_fingerprint == fp(copy)
    assert "device.identity_cloned" in alert_kinds(device)
    with session_scope() as db:
        assert db.get(Device, uuid.UUID(did)).state == "active", "the device stays active for the original"
    # the original keeps refreshing; the copy keeps getting the 410 (the agent confirms it a minute later)
    r = refresh(gw, device, b2, key.pop(did, base))
    assert r.status_code == 200, r.text
    r2 = refresh(gw, device, b1, key.pop(did, copy))
    assert r2.status_code == 410 and r2.json()["code"] == "cloned"
    # a stranger with the device id and a forged proof still gets the uniform 401
    r3 = refresh(gw, device, "oas_not-a-real-bearer", Key().pop(did, copy))
    assert r3.status_code == 401 and code(r3) == "unauthorized"


def test_the_original_recovers_the_session_a_copy_took(gw):
    key = Key()
    base = comps(macs=("mac-a",))
    copy = comps(macs=("mac-clone",))
    device = enroll_with_key(gw, key, base)
    did, b1 = device["device_id"], device["session_bearer"]
    # the copy refreshes first: a first difference (hardware swap or clone, nobody knows yet)
    r = refresh(gw, device, b1, key.pop(did, copy))
    assert r.status_code == 200
    copy_bearer = r.json()["session_bearer"]
    use(gw, device, copy_bearer)
    assert ident(device).state == "fingerprint_changed"
    # the original, with the baseline and its now-stale bearer: both alive, and it gets a session back
    r = refresh(gw, device, b1, key.pop(did, base))
    assert r.status_code == 200, r.text
    assert ident(device).state == "cloned"
    with session_scope() as db:
        sessions = db.execute(select(DeviceSession).where(DeviceSession.device_id == uuid.UUID(did))).scalars().all()
        assert sum(1 for s in sessions if s.revoked_at is None) == 1, "the copy's session went with the recovery"
    # the copy's next refresh is the 410
    r2 = refresh(gw, device, copy_bearer, key.pop(did, copy))
    assert r2.status_code == 410 and r2.json()["code"] == "cloned"


def test_alternating_fingerprints_on_authorized_refreshes_are_two_copies(gw):
    """Both copies refresh while the newest bearer is still unused (the lost-response retry lets the older one in):
    the baseline coming back after a different fingerprint is the clone signal, without any 401."""
    key = Key()
    base = comps(macs=("mac-a",))
    copy = comps(macs=("mac-clone",))
    device = enroll_with_key(gw, key, base)
    did, b1 = device["device_id"], device["session_bearer"]
    r = refresh(gw, device, b1, key.pop(did, copy))
    assert r.status_code == 200 and ident(device).state == "fingerprint_changed"
    b2 = r.json()["session_bearer"]
    r = refresh(gw, device, b1, key.pop(did, base))  # the original, retrying with the previous bearer
    assert r.status_code == 200, r.text
    assert ident(device).state == "cloned"
    r = refresh(gw, device, b2, key.pop(did, copy))
    assert r.status_code == 410 and r.json()["code"] == "cloned"


def test_a_stale_bearer_with_the_baseline_and_no_copy_seen_is_the_uniform_401(gw):
    key = Key()
    base = comps()
    device = enroll_with_key(gw, key, base)
    did, b1 = device["device_id"], device["session_bearer"]
    r = refresh(gw, device, b1, key.pop(did, base))
    use(gw, device, r.json()["session_bearer"])
    r2 = refresh(gw, device, b1, key.pop(did, base))
    assert r2.status_code == 401 and code(r2) == "unauthorized"
    assert ident(device).state == "ok"


def _quiet(device: dict[str, Any], minutes: int) -> None:
    """Age the device's last contact and every session's use, as if the host had been off ``minutes``."""
    from datetime import timedelta

    from sqlalchemy import update

    from openedr.timeutil import utc_now

    did = uuid.UUID(device["device_id"])
    past = utc_now() - timedelta(minutes=minutes)
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == did).values(last_seen_at=past))
        db.execute(
            update(DeviceSession).where(DeviceSession.device_id == did).values(created_at=past, last_used_at=past)
        )


def test_a_host_restored_from_a_snapshot_gets_a_session_back_with_an_alert(gw):
    """Lab, 2026-12-05: a VM reset to its snapshot presented the bearer it had then and got 401 for good."""
    key = Key()
    base = comps()
    device = enroll_with_key(gw, key, base)
    did, b1 = device["device_id"], device["session_bearer"]
    r = refresh(gw, device, b1, key.pop(did, base))
    b2 = r.json()["session_bearer"]
    use(gw, device, b2)
    _quiet(device, 20)  # the VM was stopped and its disk restored: the newest bearer went quiet
    r = refresh(gw, device, b1, key.pop(did, base))
    assert r.status_code == 200, r.text
    b3 = r.json()["session_bearer"]
    assert "device.identity_rollback" in alert_kinds(device)
    assert ident(device).state == "ok"
    with session_scope() as db:
        live = [
            s
            for s in db.execute(select(DeviceSession).where(DeviceSession.device_id == uuid.UUID(did))).scalars()
            if s.revoked_at is None
        ]
    assert len(live) == 1
    # the pre-restore bearer is now the stale one; the restored host carries on with its new session
    r = refresh(gw, device, b3, key.pop(did, base))
    assert r.status_code == 200, r.text
    assert refresh(gw, device, b2, None).status_code == 401


def test_a_snapshot_restore_never_recovers_without_the_key_or_on_other_hardware(gw):
    key = Key()
    base = comps(macs=("mac-a",))
    device = enroll_with_key(gw, key, base)
    did, b1 = device["device_id"], device["session_bearer"]
    b2 = refresh(gw, device, b1, key.pop(did, base)).json()["session_bearer"]
    use(gw, device, b2)
    _quiet(device, 20)
    # the old bearer alone (a copied credentials file), or signed by another key: the uniform 401
    assert refresh(gw, device, b1, None).status_code == 401
    assert refresh(gw, device, b1, Key().pop(did, base)).status_code == 401
    # the device key on other hardware (another machine-id and NICs) is not a restore of this host
    other = comps(machine="m2", macs=("mac-z",))
    r = refresh(gw, device, b1, key.pop(did, other))
    assert r.status_code in (401, 410), r.text
    assert "device.identity_rollback" not in alert_kinds(device)


def test_a_snapshot_restore_waits_while_the_newest_bearer_is_in_use_and_can_be_turned_off(gw, monkeypatch):
    from openedr.settings import get_settings

    key = Key()
    base = comps()
    device = enroll_with_key(gw, key, base)
    did, b1 = device["device_id"], device["session_bearer"]
    b2 = refresh(gw, device, b1, key.pop(did, base)).json()["session_bearer"]
    use(gw, device, b2)
    assert refresh(gw, device, b1, key.pop(did, base)).status_code == 401  # the newest holder is talking
    monkeypatch.setattr(get_settings(), "identity_rollback_quiet_s", 0)
    _quiet(device, 20)
    assert refresh(gw, device, b1, key.pop(did, base)).status_code == 401


# ------------------------------------------------------------------------------------- console


def test_device_detail_shows_the_identity_and_reset_lets_a_new_key_register(gw, api):
    key = Key()
    c = comps()
    device = enroll_with_key(gw, key, c)
    did = device["device_id"]
    with session_scope() as db:
        tenant = db.get(Device, uuid.UUID(did)).tenant_id
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    view = api.get(f"/api/devices/{did}", headers=auth(token)).json()["identity"]
    assert view["proof_of_possession"] is True and view["key_source"] == "enroll"
    assert view["public_key_prefix"] == key.pk[:16] and view["state"] == "ok"
    assert view["components"] == {"machine_id": True, "product_uuid": False, "macs": 1}
    assert "public_key" not in view
    # the host lost its key: a new one is refused until an operator resets the identity
    new = Key()
    r = refresh(gw, device, device["session_bearer"], new.pop(did, c))
    assert r.status_code == 401 and code(r) == "pop_key_mismatch"
    reset = api.post(
        f"/api/devices/{did}/identity", json={"action": "reset", "reason": "chave perdida"}, headers=auth(token)
    )
    assert reset.status_code == 200 and reset.json()["identity"]["proof_of_possession"] is False
    r = refresh(gw, device, device["session_bearer"], new.pop(did, c))
    assert r.status_code == 200, r.text
    row = ident(device)
    assert row.public_key == new.pk and row.key_source == "late"
    legacy = enroll_with_key(gw, None)
    with session_scope() as db:
        legacy_tenant = db.get(Device, uuid.UUID(legacy["device_id"])).tenant_id
    _, admin2 = make_user(legacy_tenant, "admin")
    legacy_view = api.get(f"/api/devices/{legacy['device_id']}", headers=auth(login(api, admin2))).json()["identity"]
    assert legacy_view["proof_of_possession"] is False and legacy_view["state"] == "ok"
