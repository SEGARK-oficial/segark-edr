"""Canal de conteúdo ``behavior-rules`` (o pacote do motor comportamental; agente docs/contratos/comportamental.md §2.1
e §4): só Linux, ``av_content_v4`` no catálogo e o ``min_engine`` numa escala PRÓPRIA. O pacote com ``weights.json``
(os pesos medidos das marcas) sai com ``min_engine`` 2; um agente que não anuncia ``<policy behaviorRulesAbi="2">``
(ausente = 1) o recusa com ``engine_too_old``. O catálogo é por (alvo, anel): vai o pacote mais novo cujo
``min_engine`` a menor escala dos hosts do anel atende; nenhum = nada ofertado, com o motivo na página do
dispositivo. O ``packWeights`` do ``<behavior/>`` é lido e exposto. O filtro do ``model-pe`` não muda."""

import json
import uuid
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import delete, update

from openedr import agent_updates, av_content, content_rings, release_rings
from openedr.agent_release import WINDOWS_TARGET as WIN
from openedr.db import session_scope
from openedr.gateway.status_xml import parse_status
from openedr.models import AvContentPack, ContentRingState, Device, ReleaseRing
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.release_helpers import make_savc
from tests.test_gateway_status import agent_status_xml
from tests.test_release_sync import sync
from tests.test_updates_ed25519 import content_only_release, packs
from tests.test_updates_ed25519 import gh as gh
from tests.test_updates_ed25519 import isolated as isolated
from tests.test_updates_ed25519 import upd as upd

BHV = "behavior-rules"
RING = "rules-abi"
PLAIN = {"OEDR-BHV-0001.yaml": b"id: OEDR-BHV-0001\n", "vectors/OEDR-BHV-0001.json": b"{}\n"}
WEIGHTED = {**PLAIN, "weights.json": b'{"formato": 1, "pesos": {"m": 3}}\n'}
WEIGHTS_HEX = "0123456789ab"


# ----------------------------------------------------------------------------- tabela do canal e do anúncio


def test_behavior_rules_is_its_own_linux_slot_with_the_kind_older_agents_ignore():
    assert BHV in av_content.CHANNELS
    assert av_content.slot(BHV) == av_content.family(BHV) == av_content.status_name(BHV) == BHV
    assert av_content.catalog_kind(BHV) == "av_content_v4"
    for target in ("x86_64", "aarch64"):
        assert av_content.deliverable(BHV, target, None) is True
    assert av_content.deliverable(BHV, WIN, 6, 6) is False  # o agente Windows não consome o canal
    # os outros tipos não mudam
    assert av_content.catalog_kind("model-pe") == "av_content_v3"
    assert av_content.catalog_kind("model-elf") == "av_content_v2"
    assert av_content.catalog_kind("signatures") == "av_content"


@pytest.mark.parametrize(
    ("snapshot", "abi"),
    [
        ({}, 1),  # sem status
        ({"policy": {"revApplied": "5-abc"}}, 1),  # agente anterior à escala: sem o atributo
        ({"policy": {"behaviorRulesAbi": "2"}}, 2),
        ({"policy": {"behaviorRulesAbi": "3"}}, 3),
        ({"policy": {"behaviorRulesAbi": "dois"}}, 1),
        ({"policy": {"behaviorRulesAbi": "12345"}}, 1),
        ({"policy": "behaviorRulesAbi=2"}, 1),
    ],
)
def test_the_announced_scale_absent_is_1(snapshot, abi):
    assert av_content.announced_rules_abi(snapshot) == abi


@pytest.mark.parametrize(
    ("names", "min_engine", "ok"),
    [
        (("OEDR-BHV-0001.yaml", "vectors/OEDR-BHV-0001.json"), 1, True),
        (("OEDR-BHV-0001.yaml", "vectors/OEDR-BHV-0001.json", "weights.json"), 2, True),
        (("OEDR-BHV-0001.yaml", "weights.json"), 1, False),  # pesos num pacote da escala 1: o agente 1 recusaria
        (("weights.json",), 2, False),  # sem regra
        (("OEDR-BHV-0001.yaml", "vectors/sub/a.json"), 1, False),
        (("OEDR-BHV-0001.yaml", "rules/OEDR-BHV-0002.yaml"), 1, False),
        (("OEDR-BHV-0001.yaml", "x/weights.json"), 2, False),
        (("OEDR-BHV-0001.yaml", "NOTES.txt"), 1, False),
        (("OEDR-BHV-0001.yaml", "OEDR-BHV-0001.yaml"), 1, False),
    ],
)
def test_the_pack_must_have_the_shape_the_agent_accepts(names, min_engine, ok, monkeypatch):
    monkeypatch.setattr(av_content, "_content_names", lambda _: names)
    pack = SimpleNamespace(channel=BHV, sha256="a" * 64, size=100, min_engine=min_engine)
    assert av_content.compatible(pack, "x86_64") is ok
    assert av_content.compatible(pack, WIN, 6) is False


def test_an_unreadable_pack_is_never_offered(monkeypatch):
    def unreadable(_: str) -> tuple[str, ...]:
        raise OSError("missing")

    monkeypatch.setattr(av_content, "_content_names", unreadable)
    pack = SimpleNamespace(channel=BHV, sha256="a" * 64, size=100, min_engine=1)
    assert av_content.compatible(pack, "x86_64") is False


# ----------------------------------------------------------------------------- escolha por anel (sem banco)


def _fake(channel: str, sequence: int, min_engine: int, names: tuple[str, ...]) -> Any:
    sha = f"{sequence:064x}"
    return SimpleNamespace(
        id=uuid.uuid4(), channel=channel, sequence=sequence, min_engine=min_engine, sha256=sha, size=10, names=names
    )


@pytest.fixture
def fakes(monkeypatch):
    rows = {
        "plain": _fake(BHV, 10, 1, tuple(PLAIN)),
        "weighted": _fake(BHV, 11, 2, tuple(WEIGHTED)),
        "pe": _fake("model-pe", 9, 1, ("pe.mlpe",)),
    }
    names = {r.sha256: r.names for r in rows.values()}
    monkeypatch.setattr(av_content, "_content_names", lambda sha: names[sha])
    monkeypatch.setattr(av_content, "content_file", lambda _: SimpleNamespace(is_file=lambda: True))
    return rows


def _seq(out: dict[str, Any]) -> int | None:
    return out[BHV].sequence if BHV in out else None


def test_pick_offers_the_newest_pack_the_ring_scale_reads(fakes):
    rows = [fakes["plain"], fakes["weighted"]]
    pick = av_content.pick
    assert _seq(pick(rows, None, "x86_64")) == 10  # nenhum host conhecido no anel: vale 1
    assert _seq(pick(rows, None, "x86_64", rules_abi=1)) == 10
    assert _seq(pick(rows, None, "x86_64", rules_abi=2)) == 11
    assert _seq(pick(rows, None, "aarch64", rules_abi=3)) == 11
    # escala própria: a engine_abi do payload (a do antimalware) não entra na conta
    assert _seq(pick(rows, 1, "x86_64", rules_abi=2)) == 11
    assert _seq(pick(rows, 9, "x86_64", rules_abi=1)) == 10
    # só o pacote com pesos guardado: um anel na escala 1 não recebe nada (fica no pacote que tem)
    assert pick([fakes["weighted"]], None, "x86_64", rules_abi=1) == {}
    # os anéis de conteúdo continuam valendo: anel preso na sequência 10
    assert _seq(pick(rows, None, "x86_64", ceiling={BHV: 10}, rules_abi=2)) == 10
    # nunca no Windows
    assert BHV not in pick(rows, 6, WIN, rules_abi=2, fleet_abi=6)


def test_offered_packs_choose_behavior_rules_by_ring_scale_and_model_pe_as_before(fakes, monkeypatch):
    """_offered_packs com uma resolução de anéis falsa: a escala dos hosts escolhe o pacote comportamental de cada
    anel Linux; o model-pe segue a ABI do payload e a frota de engineAbi, exatamente como antes."""
    rows = list(fakes.values())
    monkeypatch.setattr(av_content, "stored", lambda db: rows)
    monkeypatch.setattr(agent_updates, "fleet_engine_abi", lambda db, target: {WIN: {"canary": 3}}.get(target, {}))
    scale = {"x86_64": {"broad": 2, "canary": 1}}  # aarch64: nenhum host
    monkeypatch.setattr(agent_updates, "fleet_rules_abi", lambda db, target: scale.get(target, {}))
    keys = {(WIN, "broad"): 4, (WIN, "canary"): 4, ("x86_64", "broad"): None, ("x86_64", "canary"): None}
    keys[("aarch64", "broad")] = None
    res = SimpleNamespace(by_key={k: SimpleNamespace(release=SimpleNamespace(engine_abi=a)) for k, a in keys.items()})
    content = SimpleNamespace(ceiling=lambda ring: None)
    out = {
        k: {s: p.sequence for s, p in v.items()}
        for k, v in agent_updates._offered_packs(None, res, content).items()  # type: ignore[arg-type]
    }
    assert out[(WIN, "broad")] == {"model-pe": 9}  # sem host ABI 3: a ABI 4 do payload basta
    assert out[(WIN, "canary")] == {}  # um host ABI 3 lê o anel: model-pe fora
    assert out[("x86_64", "broad")] == {BHV: 11}  # todos anunciam 2: o pacote com pesos
    assert out[("x86_64", "canary")] == {BHV: 10}  # um host na escala 1: o mais novo sem pesos
    assert out[("aarch64", "broad")] == {BHV: 10}  # sem host: escala 1


# ----------------------------------------------------------------------------- catálogo, frota e motivo com o banco


@pytest.fixture
def rules_ring():
    """Um anel só destes testes, PRIMEIRO da ordem (o primeiro anel segue o pacote mais novo da vaga)."""

    def reset() -> None:
        with session_scope() as db:
            db.execute(delete(Device).where(Device.release_ring == RING, Device.hostname.like("bhv-%")))
            db.execute(delete(ReleaseRing).where(ReleaseRing.name == RING))
            db.execute(delete(ContentRingState).where(ContentRingState.slot == BHV))
            db.execute(update(ReleaseRing).where(ReleaseRing.name == "broad").values(position=0, is_default=True))
        release_rings.clear_gate_cache()
        content_rings.clear_gate_cache()

    reset()
    with session_scope() as db:
        db.execute(update(ReleaseRing).where(ReleaseRing.name == "broad").values(position=1))
        db.flush()
        db.add(ReleaseRing(name=RING, position=0, is_default=False, min_hosts=0))
    yield RING
    reset()


def _host(tenant: uuid.UUID, name: str, *, abi: str | None, arch: str = "x86_64") -> uuid.UUID:
    """Um host Linux do anel do teste (``updatingSchema=2``: segue o anel atribuído)."""
    now = utc_now()
    policy = {"revApplied": "5-abc", **({"behaviorRulesAbi": abi} if abi is not None else {})}
    with session_scope() as db:
        d = Device(
            tenant_id=tenant,
            hostname=f"bhv-{name}",
            state="active",
            os="linux",
            arch=arch,
            agent_version="4.4.0",
            release_ring=RING,
            last_seen_at=now,
            last_status_at=now - timedelta(seconds=5),
            status_snapshot={
                "update": {"agentVersion": "4.4.0", "ring": RING, "updatingSchema": "2"},
                "policy": policy,
            },
        )
        db.add(d)
        db.flush()
        return d.id


def _announce(device_id: uuid.UUID, abi: str | None) -> None:
    with session_scope() as db:
        d = db.get(Device, device_id)
        policy = {k: v for k, v in d.status_snapshot["policy"].items() if k != "behaviorRulesAbi"}
        d.status_snapshot = {**d.status_snapshot, "policy": {**policy, **({"behaviorRulesAbi": abi} if abi else {})}}


def _offered(arch: str = "x86_64") -> dict[str, tuple[str, int]]:
    """``channel -> (kind, sequence)`` das entradas de conteúdo do catálogo do anel, depois de refazê-lo."""
    with session_scope() as db:
        agent_updates.refresh_catalogs(db, actor_type="system", actor_id="test", reason="rules-abi")
    with session_scope() as db:
        row = agent_updates.active_catalog(db, arch, RING)
        assert row is not None
        body = json.loads(bytes(row.body))
    return {p["channel"]: (p["kind"], p["sequence"]) for p in body["packages"] if p["kind"].startswith("av_content")}


def _delivery(device_id: uuid.UUID) -> dict[str, Any] | None:
    with session_scope() as db:
        return agent_updates.rules_delivery(db, db.get(Device, device_id))


def _import_both(upd, site) -> None:
    upd.add(
        "c1",
        content_only_release(
            site,
            "content-102",
            [
                ("av-content-behavior-rules-101.savc", make_savc(channel=BHV, sequence=101, content_files=PLAIN)),
                (
                    "av-content-behavior-rules-102.savc",
                    make_savc(channel=BHV, sequence=102, min_engine=2, content_files=WEIGHTED),
                ),
            ],
        ),
    )
    out = sync(upd)
    assert out["outcome"] == "ok" and out["counts"]["content_imported"] == 2, out
    assert {(c, s): p.min_engine for (c, s), p in packs().items()} == {(BHV, 101): 1, (BHV, 102): 2}


def test_the_ring_gets_the_weighted_pack_only_when_every_host_announces_scale_2(upd, site, rules_ring):
    _import_both(upd, site)

    # nenhum host no anel: escala 1 (a release não publica a escala do payload), como av_content_v4; o Windows nunca
    assert _offered() == {BHV: ("av_content_v4", 101)}
    assert _offered("aarch64") == {BHV: ("av_content_v4", 101)}
    assert BHV not in _offered(WIN)

    tenant = make_tenant()
    old = _host(tenant, "old", abi=None)
    # agente sem o atributo: recebe o 1, nunca o 2
    assert _offered() == {BHV: ("av_content_v4", 101)}
    assert _delivery(old) == {
        "ring": RING,
        "abi": 1,
        "offered": {"sequence": 101, "min_engine": 1},
        "held": {"sequence": 102, "min_engine": 2, "reason": "agent"},
    }

    # o mesmo host anuncia 2: o anel recebe o pacote com pesos
    _announce(old, "2")
    assert _offered() == {BHV: ("av_content_v4", 102)}
    assert _delivery(old) == {"ring": RING, "abi": 2, "offered": {"sequence": 102, "min_engine": 2}, "held": None}
    # Python e SQL leem a mesma escala
    with session_scope() as db:
        assert agent_updates.fleet_rules_abi(db, "x86_64")[RING] == 2

    # um host da escala 1 entra no anel: o anel volta ao mais novo sem pesos; o motivo diz quem segura
    new = old
    old = _host(tenant, "older", abi=None)
    assert _offered() == {BHV: ("av_content_v4", 101)}
    assert _delivery(new)["held"] == {"sequence": 102, "min_engine": 2, "reason": "ring"}
    assert _delivery(old)["held"]["reason"] == "agent"
    # um host de outra arquitetura não segura este catálogo
    _host(tenant, "arm", abi=None, arch="aarch64")
    _announce(old, "2")
    assert _offered() == {BHV: ("av_content_v4", 102)}
    assert _offered("aarch64") == {BHV: ("av_content_v4", 101)}

    # só o pacote com pesos guardado e um host na escala 1: nada ofertado (cada um fica no que tem), com o motivo
    with session_scope() as db:
        db.execute(update(AvContentPack).where(AvContentPack.sequence == 101).values(withdrawn_at=utc_now()))
    _announce(old, None)
    assert BHV not in _offered()
    assert _delivery(old) == {
        "ring": RING,
        "abi": 1,
        "offered": None,
        "held": {"sequence": 102, "min_engine": 2, "reason": "agent"},
    }
    assert _delivery(new)["offered"] is None and _delivery(new)["held"]["reason"] == "ring"

    # um host sem status há mais que FLEET_WINDOW não segura o canal
    with session_scope() as db:
        db.get(Device, old).last_status_at = utc_now() - av_content.FLEET_WINDOW - timedelta(days=1)
    assert _offered() == {BHV: ("av_content_v4", 102)}


def test_no_delivery_line_for_windows_or_without_a_pack(upd, site, rules_ring):
    tenant = make_tenant()
    linux = _host(tenant, "nopack", abi="2")
    assert _delivery(linux) is None  # nenhum pacote do canal guardado: nada a dizer
    _import_both(upd, site)
    with session_scope() as db:
        db.get(Device, linux).os = "windows"
        db.get(Device, linux).arch = "x86_64"
    assert _delivery(linux) is None


# ----------------------------------------------------------------------------- do status do agente até o console


def _status(device: dict[str, Any], *, abi: str | None, weights: str | None) -> str:
    """O status do agente Linux com o ``<policy behaviorRulesAbi>`` do agentd (14/12/2026), o ``<update>`` de quem
    segue o anel atribuído e o ``<behavior/>`` com ``packWeights``."""
    xml = agent_status_xml(device["device_id"], device["tenant_id"])
    if abi is not None:
        xml = xml.replace('rollbacks="0" ', f'rollbacks="0" behaviorRulesAbi="{abi}" ', 1)
    now = int(utc_now().timestamp())
    upd = (
        f'<update agentVersion="4.4.0" pendingVersion="" contentSequence="0" content="behavior-rules:101" '
        f'lastCheck="{now}" lastResult="ok" lastError="" lastErrorAt="0" lastSuccess="{now}" failStreak="0" '
        f'installFailStreak="0" productMode="auto" productDeferred="" updateNow="" ring="{RING}" updatingSchema="2"/>'
    )
    behavior = (
        '<behavior mode="shadow" policyMode="shadow" pack="channel:behavior-rules:101:3f1a9c0e77b2" '
        'packSource="channel" packSequence="101" rulesLoaded="72"'
        + (f' packWeights="{weights}"' if weights else "")
        + "/>"
    )
    return xml.replace("<datafeed ", upd + behavior + "<datafeed ")


def test_the_status_stores_the_scale_and_the_console_reads_the_delivery_and_the_weights(api, gw, upd, site, rules_ring):
    report = parse_status(_status({"device_id": "d", "tenant_id": "t"}, abi="2", weights=WEIGHTS_HEX).encode())
    assert report.extensions["policy"]["behaviorRulesAbi"] == "2"
    assert report.extensions["behavior"]["packWeights"] == WEIGHTS_HEX
    _import_both(upd, site)
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="bhv-e2e")
    did = uuid.UUID(device["device_id"])
    with session_scope() as db:
        db.get(Device, did).release_ring = RING
    _, name = make_user(tenant, "analyst")
    token = login(api, name)

    def post(abi: str | None, weights: str | None) -> None:
        r = gw.post(
            f"/devices/{device['device_id']}/status",
            content=_status(device, abi=abi, weights=weights),
            headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
        )
        assert r.status_code == 200, r.text

    def detail() -> dict[str, Any]:
        r = api.get(f"/api/devices/{device['device_id']}", headers=auth(token))
        assert r.status_code == 200, r.text
        return r.json()["update"]["behavior_rules"]

    try:
        post("2", WEIGHTS_HEX)
        assert _offered() == {BHV: ("av_content_v4", 102)}
        assert detail() == {"ring": RING, "abi": 2, "offered": {"sequence": 102, "min_engine": 2}, "held": None}
        r = api.get(f"/api/devices/{device['device_id']}/behavior", headers=auth(token))
        assert r.status_code == 200, r.text
        assert r.json()["engine"]["packWeights"] == WEIGHTS_HEX

        # o mesmo host volta a um agentd sem o atributo (rebaixado): o anel recua para o pacote sem pesos
        post(None, None)
        assert _offered() == {BHV: ("av_content_v4", 101)}
        assert detail()["held"] == {"sequence": 102, "min_engine": 2, "reason": "agent"}
        r = api.get(f"/api/devices/{device['device_id']}/behavior", headers=auth(token))
        assert "packWeights" not in r.json()["engine"]
    finally:
        with session_scope() as db:
            db.get(Device, did).release_ring = None
