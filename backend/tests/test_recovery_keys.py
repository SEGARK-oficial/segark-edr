"""Guarda das senhas de recuperação do BitLocker (contrato do agente §26, docs/features/politicas-de-controle.md §5).

Casos hostis primeiro: sem a KEK nada é guardado nem revelado (503); o segredo nunca aparece em erro, auditoria,
lista nem no banco em claro; a linha cifrada só abre no seu próprio (tenant, dispositivo, volume, protetor); revelar
exige admin, conta com MFA, código novo e motivo, e o passo bloqueado responde 429."""

import base64
import secrets
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import func, select

from openedr import actions, recovery_keys
from openedr.api import routes_recovery_keys
from openedr.db import session_scope
from openedr.http import ApiError
from openedr.models import Action, AuditEvent, Device, RecoveryKey, TenantDataKey
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_tls_maintenance import _code, _with_totp

KEK = base64.b64encode(bytes(range(32))).decode()
SECRET = "111111-222222-333333-444444-555555-666666-700007-123453"
SECRET_2 = "000011-000022-000033-000044-000055-000066-000077-000088"
VOLUME = "{0a1b2c3d-0000-1111-2222-333344445555}"
PROTECTOR = "{ABCDEF01-2345-6789-ABCD-EF0123456789}"
PROTECTOR_2 = "{12345678-aaaa-bbbb-cccc-ddddeeeeffff}"


@pytest.fixture
def kek(monkeypatch):
    def set_kek(value: str | None) -> None:
        if value is None:
            monkeypatch.delenv("OPENEDR_RECOVERY_KEK", raising=False)
        else:
            monkeypatch.setenv("OPENEDR_RECOVERY_KEK", value)
        get_settings.cache_clear()

    set_kek(KEK)
    yield set_kek
    monkeypatch.delenv("OPENEDR_RECOVERY_KEK", raising=False)
    get_settings.cache_clear()


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    users: dict[str, dict[str, Any]] = {}
    for name, role, with_mfa in (
        ("admin", "admin", True),
        ("nomfa", "admin", False),
        ("responder", "responder", True),
        ("analyst", "analyst", False),
    ):
        uid, username = make_user(tenant, role)
        users[name] = {"id": uid, "token": login(api, username)}
        if with_mfa:
            _with_totp(uid)
    token = make_enrollment_token(tenant)
    win = enroll(gw, token, hostname="note-01", os="windows")
    lin = enroll(gw, token, hostname="srv-01")
    other = enroll(gw, make_enrollment_token(make_tenant()), hostname="other-01", os="windows")
    return {"tenant": tenant, "u": users, "win": win, "lin": lin, "other": other}


def _body(**over: Any) -> dict[str, Any]:
    return {
        "volume_id": VOLUME,
        "mount_point": "C:",
        "protector_id": PROTECTOR,
        "kind": "bitlocker_numerical_password",
        "secret": SECRET,
        "created_at": 1_765_000_000,
        **over,
    }


def _escrow(gw, device: dict, body: dict | None = None, **headers: str):
    return gw.post(
        f"/devices/{device['device_id']}/recovery-keys",
        json=body if body is not None else _body(),
        headers={"Authorization": f"Bearer {device['session_bearer']}", **headers},
    )


def _ids(gw, device: dict):
    return gw.get(
        f"/devices/{device['device_id']}/recovery-keys/ids",
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )


def _rows(device: dict) -> list[RecoveryKey]:
    with session_scope() as db:
        rows = list(
            db.execute(
                select(RecoveryKey)
                .where(RecoveryKey.device_id == uuid.UUID(device["device_id"]))
                .order_by(RecoveryKey.escrowed_at)
            ).scalars()
        )
        db.expunge_all()
        return rows


def _audit(tenant: uuid.UUID) -> list[AuditEvent]:
    with session_scope() as db:
        rows = list(
            db.execute(select(AuditEvent).where(AuditEvent.tenant_id == tenant).order_by(AuditEvent.id)).scalars()
        )
        db.expunge_all()
        return rows


def _status(gw, device: dict, volumes: str) -> None:
    body = (
        '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        '<meta timestamp="t" softwareVersion="3.0.0"/>'
        f"<deviceId>{device['device_id']}</deviceId><tenantId>{device['tenant_id']}</tenantId>"
        f'<diskEncryption schema="1" mode="enforce">{volumes}</diskEncryption></cs:computerStatus>'
    )
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=body,
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text


def _reveal(api, org, key_id: str, who: str = "admin", device: str = "win", **body: Any):
    data = {"reason": "usuário bloqueado na tela de recuperação (chamado 42)", "code": _code(), **body}
    return api.post(
        f"/api/devices/{org[device]['device_id']}/recovery-keys/{key_id}/reveal",
        json=data,
        headers=auth(org["u"][who]["token"]),
    )


# ------------------------------------------------------------------------------ cripto e formato


def test_kek_must_be_32_random_bytes_in_base64(kek):
    assert recovery_keys.kek() == bytes(range(32))
    for bad in (
        None,
        "",
        "not base64!",
        base64.b64encode(b"x" * 32).decode(),
        base64.b64encode(bytes(range(16))).decode(),
    ):
        kek(bad)
        assert recovery_keys.kek() is None, bad
        with pytest.raises(ApiError) as err:
            recovery_keys.require_kek()
        assert (err.value.status, err.value.code) == (503, "recovery_keys_unavailable")


def test_secret_and_identifier_formats_mirror_the_agent():
    assert recovery_keys.valid_secret(SECRET) and recovery_keys.valid_secret(SECRET_2)
    for bad in (
        SECRET.replace("111111", "111112"),  # não é múltiplo de 11
        "720896-" + SECRET[7:],  # acima do teto
        SECRET[:-7],
        SECRET.replace("-", " "),
        SECRET + "-000000",
    ):
        assert not recovery_keys.valid_secret(bad), bad
    assert recovery_keys.key_id_of(PROTECTOR.lower()) == "ABCDEF01"
    assert recovery_keys.valid_key_id("abcdef01") and not recovery_keys.valid_key_id("abcdef0g")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("volume_id", "C:\\x"),
        ("volume_id", ""),
        ("mount_point", "C:\\"),
        ("protector_id", "ABCDEF01"),
        ("kind", "tpm"),
        ("secret", SECRET.replace("111111", "111112")),
        ("secret", 123),
        ("created_at", -1),
        ("created_at", True),
        ("created_at", "1765000000"),
    ],
)
def test_parse_errors_name_the_field_never_the_value(field, value):
    with pytest.raises(ApiError) as err:
        recovery_keys.parse_escrow(_body(**{field: value}))
    assert err.value.status == 400 and field in err.value.message
    assert SECRET[:6] not in err.value.message and "111112" not in err.value.message
    with pytest.raises(ApiError):
        recovery_keys.parse_escrow([_body()])


# ------------------------------------------------------------------------------ gateway (§26.1, §26.2)


def test_escrow_without_the_kek_is_503_and_stores_nothing(gw, org, kek):
    kek(None)
    r = _escrow(gw, org["win"])
    assert r.status_code == 503 and r.json()["error"]["code"] == "recovery_keys_unavailable"
    assert r.headers.get("retry-after") == "300"
    assert _rows(org["win"]) == []
    # a verificação não abre segredo: responde mesmo sem a KEK
    assert _ids(gw, org["win"]).json() == {"protector_ids": []}


def test_escrow_is_an_idempotent_upsert_that_echoes_the_protector(gw, org, kek):
    r = _escrow(gw, org["win"])
    assert r.status_code == 200, r.text
    assert r.json() == {"protector_id": PROTECTOR}
    assert r.headers["cache-control"] == "no-store"
    again = _escrow(gw, org["win"])
    assert again.status_code == 200 and again.json() == {"protector_id": PROTECTOR}
    rows = _rows(org["win"])
    assert len(rows) == 1
    row = rows[0]
    assert (row.volume_id, row.mount, row.protector_id, row.key_id, row.state) == (
        VOLUME,
        "C:",
        PROTECTOR.lower(),
        "ABCDEF01",
        "active",
    )
    assert row.created_at is not None and int(row.created_at.timestamp()) == 1_765_000_000
    # em repouso, só cifrado
    assert SECRET.encode() not in row.ciphertext and len(row.nonce) == 12
    with session_scope() as db:
        dek = db.execute(select(TenantDataKey).where(TenantDataKey.tenant_id == org["tenant"])).scalar_one()
        assert dek.kek_id == recovery_keys.kek_id(bytes(range(32))) and row.dek_id == dek.id
    # um segundo protetor, outro volume sem letra
    other = _escrow(
        gw, org["win"], _body(protector_id=PROTECTOR_2, volume_id="{ffff}", mount_point="", secret=SECRET_2)
    )
    assert other.json() == {"protector_id": PROTECTOR_2}
    assert set(_ids(gw, org["win"]).json()["protector_ids"]) == {PROTECTOR.lower(), PROTECTOR_2.lower()}
    assert _ids(gw, org["win"]).headers["cache-control"] == "no-store"
    # auditada a guarda nova (uma por protetor), nunca o segredo
    escrows = [a for a in _audit(org["tenant"]) if a.action == "device.recovery_key.escrow"]
    assert len(escrows) == 2 and escrows[0].actor_type == "device"
    assert escrows[0].detail["key_id"] == "ABCDEF01"
    assert all(SECRET not in str(a.detail) and SECRET_2 not in str(a.detail) for a in _audit(org["tenant"]))


def test_escrow_refuses_bad_bodies_and_foreign_credentials(gw, org, kek):
    bad = _escrow(gw, org["win"], _body(secret=SECRET.replace("111111", "111112")))
    assert bad.status_code == 400 and "111112" not in bad.text
    assert _escrow(gw, org["win"], _body(kind="other")).status_code == 400
    raw = gw.post(
        f"/devices/{org['win']['device_id']}/recovery-keys",
        content=b"{not json",
        headers={"Authorization": f"Bearer {org['win']['session_bearer']}"},
    )
    assert raw.status_code == 400 and raw.json()["error"]["code"] == "invalid_json"
    big = gw.post(
        f"/devices/{org['win']['device_id']}/recovery-keys",
        content=b"{" + b" " * 5000 + b"}",
        headers={"Authorization": f"Bearer {org['win']['session_bearer']}"},
    )
    assert big.status_code == 413
    assert gw.post(f"/devices/{org['win']['device_id']}/recovery-keys", json=_body()).status_code == 401
    # o bearer de outro dispositivo (de outro tenant) não grava neste
    stolen = gw.post(
        f"/devices/{org['win']['device_id']}/recovery-keys",
        json=_body(),
        headers={"Authorization": f"Bearer {org['other']['session_bearer']}"},
    )
    assert stolen.status_code == 401
    assert _escrow(gw, org["win"], **{"X-Tenant-Id": org["other"]["tenant_id"]}).status_code == 403
    assert _escrow(gw, org["win"], **{"X-Device-Id": org["other"]["device_id"]}).status_code == 400
    assert _escrow(gw, org["win"], **{"X-Device-Id": org["win"]["device_id"]}).status_code == 200
    assert _rows(org["other"]) == [] and len(_rows(org["win"])) == 1


def test_a_sealed_row_opens_only_for_its_own_device_volume_and_protector(gw, org, kek):
    _escrow(gw, org["win"])
    with session_scope() as db:
        row = db.execute(
            select(RecoveryKey).where(RecoveryKey.device_id == uuid.UUID(org["win"]["device_id"]))
        ).scalar_one()
        assert recovery_keys.open_secret(db, row, recovery_keys.require_kek()) == SECRET
        for change in ({"volume_id": "{other}"}, {"protector_id": PROTECTOR_2.lower()}):
            moved = SimpleNamespace(**{c: getattr(row, c) for c in ("tenant_id", "device_id", "volume_id")})
            moved.protector_id, moved.nonce, moved.ciphertext = row.protector_id, row.nonce, row.ciphertext
            for k, v in change.items():
                setattr(moved, k, v)
            with pytest.raises(ApiError) as err:
                recovery_keys.open_secret(db, moved, recovery_keys.require_kek())
            assert err.value.code == "recovery_key_corrupt"
        # outra KEK não abre a DEK guardada
        with pytest.raises(ApiError) as err:
            recovery_keys.open_secret(db, row, secrets.token_bytes(32))
        assert err.value.status == 503


def test_status_marks_missing_protectors_superseded_and_never_deletes(gw, org, kek):
    _escrow(gw, org["win"])
    _escrow(gw, org["win"], _body(protector_id=PROTECTOR_2, secret=SECRET_2))
    other_volume = _escrow(
        gw,
        org["win"],
        _body(volume_id="{data}", mount_point="D:", protector_id="{" + "1" * 8 + "-1111-1111-1111-" + "1" * 12 + "}"),
    )
    assert other_volume.status_code == 200
    # o agente girou: só o PROTECTOR_2 continua em C:; o volume D: não veio neste status (nada muda nele)
    _status(gw, org["win"], f'<volume id="{VOLUME}" mount="C:" recoveryKeyIds="{PROTECTOR_2.upper()}"/>')
    states = {r.protector_id: r.state for r in _rows(org["win"])}
    assert states[PROTECTOR.lower()] == "superseded" and states[PROTECTOR_2.lower()] == "active"
    assert list(states.values()).count("active") == 2
    superseded = next(r for r in _rows(org["win"]) if r.protector_id == PROTECTOR.lower())
    assert superseded.superseded_at is not None
    # a verificação continua listando os substituídos (o agente não reenvia nem apaga)
    assert len(_ids(gw, org["win"]).json()["protector_ids"]) == 3
    # sem o atributo (lista longa demais descartada pelo parser) ou sem volumes: nada muda
    _status(gw, org["win"], f'<volume id="{VOLUME}" mount="C:"/>')
    _status(gw, org["win"], "")
    assert {r.protector_id: r.state for r in _rows(org["win"])} == states
    # o protetor reaparece: volta a valer; um reenvio de um substituído também o reativa
    _status(gw, org["win"], f'<volume id="{VOLUME}" recoveryKeyIds="{PROTECTOR},{PROTECTOR_2}"/>')
    assert all(r.state == "active" for r in _rows(org["win"]))
    _status(gw, org["win"], f'<volume id="{VOLUME}" recoveryKeyIds=""/>')
    assert sum(r.state == "superseded" for r in _rows(org["win"])) == 2
    _escrow(gw, org["win"])
    assert next(r for r in _rows(org["win"]) if r.protector_id == PROTECTOR.lower()).state == "active"
    assert len(_rows(org["win"])) == 3


# ------------------------------------------------------------------------------ console: lista e busca


def test_list_is_a_bare_array_without_the_secret(api, gw, org, kek):
    _escrow(gw, org["win"])
    _escrow(gw, org["win"], _body(protector_id=PROTECTOR_2, secret=SECRET_2))
    path = f"/api/devices/{org['win']['device_id']}/recovery-keys"
    r = api.get(path, headers=auth(org["u"]["responder"]["token"]))
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    items = r.json()
    assert isinstance(items, list) and len(items) == 2
    assert {"id", "volume_id", "mount", "protector_id", "created_at", "state", "revealed_at", "revealed_by"} <= set(
        items[0]
    )
    assert SECRET not in r.text and SECRET_2 not in r.text and "ciphertext" not in r.text
    assert items[0]["mount"] == "C:" and items[0]["revealed_by"] is None
    # busca pela ID de 8 caracteres da tela de recuperação (com ou sem chaves/hífens, qualquer caixa)
    only = api.get(path, params={"key_id": "abcdef01"}, headers=auth(org["u"]["responder"]["token"])).json()
    assert [k["protector_id"] for k in only] == [PROTECTOR.lower()]
    assert api.get(path, params={"key_id": "xyz"}, headers=auth(org["u"]["admin"]["token"])).status_code == 400
    # papel e tenant
    assert api.get(path, headers=auth(org["u"]["analyst"]["token"])).status_code == 403
    foreign = f"/api/devices/{org['other']['device_id']}/recovery-keys"
    assert api.get(foreign, headers=auth(org["u"]["admin"]["token"])).status_code == 404


def test_tenant_search_by_key_id_names_the_device(api, gw, org, kek):
    _escrow(gw, org["win"])
    _escrow(gw, org["other"])  # o mesmo protetor noutro tenant nunca aparece
    r = api.get("/api/recovery-keys", params={"key_id": "{ABCDEF01-"}, headers=auth(org["u"]["responder"]["token"]))
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    found = r.json()
    assert [(k["device_id"], k["device_hostname"]) for k in found] == [(org["win"]["device_id"], "note-01")]
    assert SECRET not in r.text
    assert api.get("/api/recovery-keys", headers=auth(org["u"]["admin"]["token"])).status_code in (400, 422)
    assert (
        api.get("/api/recovery-keys", params={"key_id": "1"}, headers=auth(org["u"]["admin"]["token"])).status_code
        == 400
    )
    assert (
        api.get(
            "/api/recovery-keys", params={"key_id": "ABCDEF01"}, headers=auth(org["u"]["analyst"]["token"])
        ).status_code
        == 403
    )


# ------------------------------------------------------------------------------ console: revelação


def _key(device: dict, protector: str = PROTECTOR) -> str:
    return next(str(r.id) for r in _rows(device) if r.protector_id == protector.lower())


def test_reveal_needs_admin_mfa_a_fresh_code_and_a_reason(api, gw, org, kek):
    _escrow(gw, org["win"])
    key = _key(org["win"])
    assert _reveal(api, org, key, who="responder").status_code == 403
    r = _reveal(api, org, key, who="nomfa")
    assert (r.status_code, r.json()["error"]["code"]) == (403, "mfa_required")
    r = _reveal(api, org, key, code="000000")
    assert (r.status_code, r.json()["error"]["code"]) == (403, "mfa_invalid")
    assert _reveal(api, org, key, reason="curto").status_code == 400
    assert _reveal(api, org, key, reason="\x00\x01\x02\x03\x04\x05\x06\x07\x08").status_code == 400
    assert _reveal(api, org, str(uuid.uuid4())).status_code == 404
    # a chave de outro dispositivo pelo caminho deste: 404
    _escrow(gw, org["lin"], _body(protector_id=PROTECTOR_2, secret=SECRET_2))
    assert _reveal(api, org, _key(org["lin"], PROTECTOR_2)).status_code == 404
    assert all(r.state == "active" and r.revealed_at is None for r in _rows(org["win"]))
    assert ("device.recovery_key.reveal.mfa", "failure") in {(a.action, a.outcome) for a in _audit(org["tenant"])}


def test_reveal_answers_once_audits_marks_and_queues_the_rotation(api, gw, org, kek):
    _escrow(gw, org["win"])
    key = _key(org["win"])
    r = _reveal(api, org, key)
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["recovery_password"] == SECRET and body["rotation_action_id"]
    row = _rows(org["win"])[0]
    assert row.state == "revealed" and row.revealed_by == org["u"]["admin"]["id"] and row.revealed_at is not None
    # a rotação: a ação assinada normal, Windows, {volumeId}, enfileirada para o assinador
    with session_scope() as db:
        action = db.get(Action, uuid.UUID(body["rotation_action_id"]))
        assert (action.app_id, action.kind, action.payload, action.state) == (
            "CORE",
            "RotateRecoveryKey",
            {"volumeId": VOLUME},
            "queued",
        )
        assert action.requested_by == org["u"]["admin"]["id"] and "ABCDEF01" in action.reason
    events = [a for a in _audit(org["tenant"]) if a.action == "device.recovery_key.reveal"]
    assert len(events) == 1
    detail = events[0].detail
    assert detail["reason"].startswith("usuário bloqueado") and detail["protector_id"] == PROTECTOR.lower()
    assert detail["volume_id"] == VOLUME and detail["rotation_action_id"] == body["rotation_action_id"]
    assert all(SECRET not in str(a.detail) for a in _audit(org["tenant"]))
    # a lista mostra quem revelou
    items = api.get(
        f"/api/devices/{org['win']['device_id']}/recovery-keys", headers=auth(org["u"]["responder"]["token"])
    ).json()
    assert items[0]["state"] == "revealed" and items[0]["revealed_by"]["id"] == str(org["u"]["admin"]["id"])
    assert items[0]["revealed_by"]["username"]
    # o código já usado não serve de novo (anti-replay do passo de MFA)
    replay = _reveal(api, org, key, code=_code())
    assert (replay.status_code, replay.json()["error"]["code"]) == (403, "mfa_invalid")
    # revelado e depois girado pelo agente: substituído, revelação preservada
    _status(gw, org["win"], f'<volume id="{VOLUME}" recoveryKeyIds="{PROTECTOR_2}"/>')
    row = _rows(org["win"])[0]
    assert row.state == "superseded" and row.revealed_at is not None
    _status(gw, org["win"], f'<volume id="{VOLUME}" recoveryKeyIds="{PROTECTOR}"/>')
    assert _rows(org["win"])[0].state == "revealed"


def test_reveal_rotates_only_active_windows_devices_whose_policy_asks(api, gw, org, kek, monkeypatch):
    # Linux (um LUKS futuro, por exemplo): revela, sem ação do BitLocker
    _escrow(gw, org["lin"])
    r = _reveal(api, org, _key(org["lin"]), device="lin")
    assert r.status_code == 200 and r.json()["rotation_action_id"] is None
    # política com rotate_after_use desligado: revela sem rotação
    _escrow(gw, org["win"])
    monkeypatch.setattr(routes_recovery_keys, "rotate_after_use", lambda db, device: False)
    r = _reveal(api, org, _key(org["win"]), code=_code(1))
    assert r.status_code == 200 and r.json()["rotation_action_id"] is None
    with session_scope() as db:
        devices = [uuid.UUID(org[d]["device_id"]) for d in ("win", "lin")]
        queued = select(func.count()).select_from(Action).where(Action.device_id.in_(devices))
        assert db.execute(queued).scalar() == 0


def test_rotate_after_use_reads_the_effective_policy(monkeypatch):
    device = Device()

    def resolved(content):
        monkeypatch.setattr(
            routes_recovery_keys.compiler,
            "resolve",
            lambda db, d: {"disk_encryption": SimpleNamespace(content=content)} if content is not None else {},
        )

    for content, expected in (
        (None, True),
        ({"v": 2}, True),
        ({"v": 2, "recovery": {}}, True),
        ({"v": 2, "recovery": {"rotate_after_use": True}}, True),
        ({"v": 2, "recovery": {"rotate_after_use": False}}, False),
    ):
        resolved(content)
        assert routes_recovery_keys.rotate_after_use(None, device) is expected, content


def test_reveal_without_the_kek_is_503_before_spending_the_code(api, gw, org, kek):
    _escrow(gw, org["win"])
    key = _key(org["win"])
    kek(None)
    r = _reveal(api, org, key)
    assert (r.status_code, r.json()["error"]["code"]) == (503, "recovery_keys_unavailable")
    kek(KEK)
    assert _reveal(api, org, key).status_code == 200  # o mesmo código ainda vale: não foi gasto


def test_reveal_is_throttled_after_repeated_bad_codes(api, gw, org, kek):
    _escrow(gw, org["win"])
    key = _key(org["win"])
    limit = get_settings().login_max_failures
    for _ in range(limit):
        assert _reveal(api, org, key, code="000000").status_code == 403
    r = _reveal(api, org, key)
    assert r.status_code == 429 and r.json()["error"]["code"] == "too_many_attempts"
    assert int(r.headers["retry-after"]) > 0
    assert _rows(org["win"])[0].revealed_at is None


def test_reveal_of_a_deleted_device_inside_the_window(api, gw, org, kek):
    _escrow(gw, org["win"])
    key = _key(org["win"])
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(org["win"]["device_id"]))
        device.state, device.deleted_at = "revoked", utc_now()
    r = _reveal(api, org, key)
    assert r.status_code == 200 and r.json()["rotation_action_id"] is None


# ------------------------------------------------------------------------------ ações do BitLocker


def test_bitlocker_actions_are_windows_only_and_validated(api, org):
    token = auth(org["u"]["responder"]["token"])

    def act(device: str, kind: str, payload: dict):
        return api.post(
            f"/api/devices/{org[device]['device_id']}/actions",
            json={"app_id": "CORE", "kind": kind, "payload": payload, "reason": "teste do BitLocker"},
            headers=token,
        )

    r = act("lin", "RotateRecoveryKey", {"volumeId": VOLUME})
    assert (r.status_code, r.json()["error"]["code"]) == (400, "windows_only")
    for kind, payload in (
        ("RotateRecoveryKey", {"volumeId": VOLUME}),
        ("RotateRecoveryKey", {}),
        ("ResumeProtection", {"volumeId": "C:", "reason": "after_update"}),
        ("ResetStartupPin", {"volumeId": VOLUME}),
    ):
        r = act("win", kind, payload)
        assert r.status_code == 201, (kind, r.text)
        assert r.json()["payload"] == payload and r.json()["state"] == "queued"
    for kind, payload in (
        ("ResetStartupPin", {}),
        ("RotateRecoveryKey", {"volumeId": "a b"}),
        ("RotateRecoveryKey", {"volumeId": "x" * 65}),
        ("ResumeProtection", {"reason": "y" * 33}),
        ("ResumeProtection", {"pin": "123456"}),
    ):
        r = act("win", kind, payload)
        assert (r.status_code, r.json()["error"]["code"]) == (400, "invalid_payload"), (kind, payload)
    assert act("win", "RotateRecoveryKey", {"volumeId": VOLUME}).status_code == 201
    assert all(
        actions.CATALOG[("CORE", k)][1:] == ("responder", False)
        for k in ("RotateRecoveryKey", "ResumeProtection", "ResetStartupPin")
    )
    assert not actions.supported_on("linux", "CORE", "ResumeProtection")
