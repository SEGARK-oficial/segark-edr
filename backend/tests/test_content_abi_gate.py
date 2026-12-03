"""Filtro de entrega por canal de conteúdo antimalware (av_content.CHANNEL_REQUIREMENTS): o canal ``model-pe``
(Fase 3 do agente, ML de PE próprio) só vai a catálogos Windows cujo payload roda a ABI 4 do scanner e cujos hosts
declaram (ou rodam) ABI 4. Um agente ABI 3 recusa o catálogo INTEIRO diante de um canal que não conhece, MSI
incluído; a saúde (``av_content``) nunca cobra ``model-pe`` de quem não pode recebê-lo, e Python e SQL concordam."""

import json
import uuid
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import delete, select, update

from openedr import agent_updates, av_content, device_health, release_rings
from openedr.agent_release import WINDOWS_TARGET as WIN
from openedr.db import session_scope
from openedr.models import AgentRelease, Device, ReleaseRing
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import make_tenant
from tests.release_helpers import make_savc, sha256_hex
from tests.test_release_sync import ci_release, sync
from tests.test_release_sync import no_packs as no_packs
from tests.test_windows_agent import _with_windows
from tests.test_windows_agent import gh as gh
from tests.windows_helpers import make_msi

RING = "abi-gate"


# ----------------------------------------------------------------------------- tabela de requisitos


@pytest.mark.parametrize(
    ("channel", "target", "abi", "fleet", "allowed"),
    [
        ("model-pe", WIN, 4, None, True),  # payload ABI 4, nenhum host conhecido lendo o catálogo
        ("model-pe", WIN, 4, 4, True),
        ("model-pe", WIN, 5, 5, True),
        ("model-pe", WIN, 3, None, False),  # payload ABI 3: o scanner não conhece o nome
        ("model-pe", WIN, None, None, False),  # ABI do payload desconhecida: nunca às cegas
        ("model-pe", WIN, 4, 3, False),  # um host ABI 3 lê este catálogo
        ("model-pe", WIN, 4, 0, False),  # um host de ABI desconhecida também
        ("model-pe", "x86_64", 4, None, False),  # Linux nunca (nada consome; agente antigo recusaria)
        ("model-pe", "aarch64", None, None, False),
        ("model-elf", "x86_64", None, 0, True),  # todo agente K3 conhece model-elf: sem requisito de ABI
        ("model-elf", WIN, 4, None, False),
        ("signatures-feeds", WIN, 3, 0, True),  # canais sem requisito: o filtro de formato decide
    ],
)
def test_channel_requirements(channel, target, abi, fleet, allowed):
    assert av_content.deliverable(channel, target, abi, fleet) is allowed


@pytest.mark.parametrize(
    ("names", "abi", "allowed"),
    [
        (("pe-gbdt-2026.11.10-1.mlpe",), 4, True),
        (("pe-gbdt-2026.11.10-1.mlpe",), 3, False),
        (("pe-gbdt-2026.11.10-1.mlpe",), None, False),
        (("dir/pe.mlpe",), 4, False),  # só na raiz
        (("a.mlpe", "b.mlpe"), 4, False),  # exatamente um
        (("model.mlelf",), 4, False),
        (("model.dat",), 4, False),
    ],
)
def test_model_pe_format_on_windows(names, abi, allowed, monkeypatch):
    monkeypatch.setattr(av_content, "content_file", lambda _: SimpleNamespace(is_file=lambda: True))
    monkeypatch.setattr(av_content, "_content_names", lambda _: names)
    pack = SimpleNamespace(channel="model-pe", sha256="a" * 64, size=1024)
    assert av_content.compatible(pack, WIN, abi) is allowed
    # Linux: nem com o arquivo ausente (a seleção legada do Linux aceitaria às cegas)
    assert av_content.compatible(pack, "x86_64", abi) is False


def test_offered_packs_drop_model_pe_by_payload_abi_and_fleet(monkeypatch):
    """_offered_packs com uma resolução de anéis falsa: só a ABI do payload e a frota mudam."""
    pe = SimpleNamespace(channel="model-pe", sequence=9, min_engine=1, sha256="b" * 64, size=10)
    feeds = SimpleNamespace(channel="hashes-feeds", sequence=8, min_engine=1, sha256="c" * 64, size=10)
    monkeypatch.setattr(av_content, "stored", lambda db: [pe, feeds])
    monkeypatch.setattr(av_content, "content_file", lambda _: SimpleNamespace(is_file=lambda: True))
    names = {"b" * 64: ("pe.mlpe",), "c" * 64: ("feeds/mb.tsv",)}
    monkeypatch.setattr(av_content, "_content_names", lambda sha: names[sha])
    content = SimpleNamespace(ceiling=lambda ring: None)

    def offered(abis: dict[tuple[str, str], int | None], fleet: dict[str, dict[str, int]]) -> dict[Any, set[str]]:
        monkeypatch.setattr(agent_updates, "fleet_engine_abi", lambda db, target: fleet.get(target, {}))
        res = SimpleNamespace(
            by_key={k: SimpleNamespace(release=SimpleNamespace(engine_abi=a)) for k, a in abis.items()}
        )
        return {k: set(v) for k, v in agent_updates._offered_packs(None, res, content).items()}  # type: ignore[arg-type]

    keys = {(WIN, "broad"): 4, (WIN, "canary"): 4, (WIN, "old"): 3, ("x86_64", "broad"): None}
    out = offered(keys, {WIN: {"canary": 3}})
    assert out[(WIN, "broad")] == {"model-pe", "hashes-feeds"}  # sem host conhecido: só a ABI do payload
    assert out[(WIN, "canary")] == {"hashes-feeds"}  # um host ABI 3 lê o anel
    assert out[(WIN, "old")] == {"hashes-feeds"}  # payload ABI 3
    assert "model-pe" not in out[("x86_64", "broad")]
    out = offered(keys, {WIN: {"canary": 4, "broad": 7}})
    assert out[(WIN, "canary")] == out[(WIN, "broad")] == {"model-pe", "hashes-feeds"}


# ----------------------------------------------------------------------------- catálogo e saúde com o banco


@pytest.fixture
def gate_ring():
    """Um anel só deste teste, PRIMEIRO da ordem (segue a seleção de releases), e nenhum host dele no fim."""

    def reset() -> None:
        with session_scope() as db:
            db.execute(delete(Device).where(Device.release_ring == RING))
            db.execute(delete(ReleaseRing).where(ReleaseRing.name == RING))
            db.execute(update(ReleaseRing).where(ReleaseRing.name == "broad").values(position=0, is_default=True))
        release_rings.clear_gate_cache()

    reset()
    with session_scope() as db:
        db.execute(update(ReleaseRing).where(ReleaseRing.name == "broad").values(position=1))
        db.flush()
        db.add(ReleaseRing(name=RING, position=0, is_default=False, min_hosts=0))
    yield RING
    reset()
    with session_scope() as db:
        agent_updates.refresh_catalogs(db, actor_type="system", actor_id="test", reason="cleanup")


def _host(tenant: uuid.UUID, name: str, *, abi: str | None, content: str = "", version: str = "4.4.0", age=None):
    """Um host Windows do anel do teste (``updatingSchema=2``: segue o anel atribuído)."""
    now = utc_now()
    snapshot: dict[str, Any] = {
        "update": {"agentVersion": version, "content": content, "ring": RING, "updatingSchema": "2"},
        "capabilities": {"schema": "1", **({"engineAbi": abi} if abi is not None else {})},
    }
    with session_scope() as db:
        d = Device(
            tenant_id=tenant,
            hostname=name,
            state="active",
            os="windows",
            arch="x86_64",
            agent_version=version,
            release_ring=RING,
            last_seen_at=now,
            last_status_at=now - (age or timedelta(seconds=5)),
            status_snapshot=snapshot,
        )
        db.add(d)
        db.flush()
        return d.id


def _set(device_id: uuid.UUID, **snapshot: dict[str, str]) -> None:
    with session_scope() as db:
        d = db.get(Device, device_id)
        d.status_snapshot = {
            **d.status_snapshot,
            **{k: {**d.status_snapshot.get(k, {}), **v} for k, v in snapshot.items()},
        }


def _catalog_channels(arch: str, ring: str) -> set[str]:
    with session_scope() as db:
        agent_updates.refresh_catalogs(db, actor_type="system", actor_id="test", reason="abi-gate")
    with session_scope() as db:
        row = agent_updates.active_catalog(db, arch, ring)
        assert row is not None
        return {p["channel"] for p in json.loads(bytes(row.body))["packages"] if p["kind"].startswith("av_content")}


def _catalog_kinds(arch: str, ring: str) -> dict[str, str]:
    """``name -> kind`` das entradas do catálogo ativo (sem refazer)."""
    with session_scope() as db:
        row = agent_updates.active_catalog(db, arch, ring)
        assert row is not None
        return {p["name"]: p["kind"] for p in json.loads(bytes(row.body))["packages"]}


def _health(device_id: uuid.UUID) -> tuple[device_health.Check, str, str]:
    now, timeout = utc_now(), get_settings().presence_timeout_s
    with session_scope() as db:
        pub = device_health.published_feeds(db)
        device = db.get(Device, device_id)
        health = device_health.evaluate(device, now, timeout, feeds_published=pub)
        sql = db.execute(select(device_health.state_expr(now, timeout, pub)).where(Device.id == device_id)).scalar_one()
    return next(c for c in health.checks if c.key == "av_content"), health.state, sql


@pytest.mark.usefixtures("no_packs")
def test_model_pe_reaches_only_catalogs_whose_hosts_all_run_abi_4(gh, site, gate_ring):
    files = _with_windows(site, ci_release(site, "4.4.0"), "4.4.0", msi=make_msi())
    doc = json.loads(files["release.json"])
    for asset in doc["assets"]:
        if asset["arch"] == WIN and asset["kind"] == "agent_payload":
            asset["engine_abi"] = 4  # release/make_release_index.sh do agente (PR av/ml-pe)
    for channel, seq, payload in (
        ("model-pe", 9101, {"pe-gbdt-test.mlpe": b"\x7fMLPE\x00\x01\x00shape"}),
        ("hashes-feeds", 9102, {"feeds/malwarebazaar.tsv": b"a" * 64 + b"\ttest\tTest/Fixture\n"}),
    ):
        blob = make_savc(channel=channel, sequence=seq, min_engine=1, content_files=payload)
        name = f"av-content-{channel}-{seq}.savc"
        files[name] = blob
        doc["assets"].append(
            {
                "name": name,
                "arch": "any",
                "kind": "av_content",
                "sha256": sha256_hex(blob),
                "size": len(blob),
                "sequence": seq,
                "channel": channel,
                "min_engine": 1,
            }
        )
    files["release.json"] = json.dumps(doc).encode()
    files["release.json.sig"] = site["sk"].sign(files["release.json"])
    gh.add("v4.4.0", files)
    out = sync(gh)
    assert out["outcome"] == "ok" and out["counts"]["content_imported"] == 2, out
    with session_scope() as db:
        db.execute(update(AgentRelease).values(promoted_at=utc_now()))
        assert {r.engine_abi for r in db.execute(select(AgentRelease).where(AgentRelease.arch == WIN)).scalars()} == {4}

    # sem host no anel: a ABI 4 do payload basta; o Linux nunca vê model-pe (ainda que tenha o feed)
    assert _catalog_channels(WIN, RING) == {"model-pe", "hashes-feeds"}
    # model-pe vai como av_content_v3 (um agente ABI 3 ignora o tipo); o feed segue av_content_v2
    kinds = _catalog_kinds(WIN, RING)
    assert kinds["av-content-model-pe"] == "av_content_v3" and kinds["av-content-hashes-feeds"] == "av_content_v2"
    assert "model-pe" not in _catalog_channels("x86_64", RING)

    tenant = make_tenant()
    old = _host(tenant, "abi3", abi="3")
    new = _host(tenant, "abi4", abi="4", content="hashes-feeds:9102")
    # um host ABI 3 lê o anel: model-pe sai do catálogo (o MSI e o resto ficam, ele consegue se atualizar)
    channels = _catalog_channels(WIN, RING)
    assert channels == {"hashes-feeds"}
    # comportamento do host ABI 3 inalterado: nenhum byte de model-pe no catálogo (nem como v3), o resto com os
    # mesmos tipos de antes
    with session_scope() as db:
        body = bytes(agent_updates.active_catalog(db, WIN, RING).body)
    assert b"model-pe" not in body and b"av_content_v3" not in body
    assert {k for n, k in _catalog_kinds(WIN, RING).items() if n.startswith("av-content-")} == {"av_content_v2"}
    with session_scope() as db:
        assert agent_updates.fleet_engine_abi(db, WIN)[RING] == 3
        assert any(
            p["kind"] == "windows_msi"
            for p in json.loads(bytes(agent_updates.active_catalog(db, WIN, RING).body))["packages"]
        )
    # saúde: ninguém é cobrado por model-pe (o catálogo do anel não o lista); Python e SQL concordam
    for device_id in (old, new):
        check, state, sql = _health(device_id)
        assert "model-pe" not in check.metrics.get("contentExpected", []), check
        assert state == sql
    check, state, sql = _health(old)
    assert (check.state, check.codes) == ("warning", ["av_feeds_missing"]) and state == sql == "warning"
    check, state, sql = _health(new)
    assert (check.state, check.codes) == ("ok", ["av_content_ok"]) and state == sql

    # o host antigo se atualizou e declara 4: model-pe volta ao catálogo do anel
    _set(old, capabilities={"engineAbi": "4"}, update={"content": "hashes-feeds:9102,model-pe:9101"})
    assert _catalog_channels(WIN, RING) == {"model-pe", "hashes-feeds"}
    check, state, sql = _health(new)  # ABI 4, o anel oferece model-pe e ele não instalou
    assert (check.state, check.codes, check.metrics["contentMissing"]) == (
        "warning",
        ["av_model_missing"],
        ["model-pe"],
    )
    assert state == sql == "warning"
    check, state, sql = _health(old)
    assert (check.state, check.codes) == ("ok", ["av_content_ok"]) and state == sql

    # sem declarar: vale a engine_abi da release que ele roda (4.4.0 = 4); versão fora do registro = 0
    quiet = _host(tenant, "sem-abi", abi=None, version="4.4.0")
    assert _catalog_channels(WIN, RING) == {"model-pe", "hashes-feeds"}
    check, state, sql = _health(quiet)  # não declara a ABI: fora do check (manda content vazio)
    assert (check.state, check.codes) == ("off", ["av_content_unreported"]) and state == sql
    _set(quiet, update={"agentVersion": "4.3.9"})
    with session_scope() as db:
        db.get(Device, quiet).agent_version = "4.3.9"
    assert _catalog_channels(WIN, RING) == {"hashes-feeds"}
    # um host sem status há mais de FLEET_WINDOW não segura o canal
    with session_scope() as db:
        db.get(Device, quiet).last_status_at = utc_now() - av_content.FLEET_WINDOW - timedelta(days=1)
    assert _catalog_channels(WIN, RING) == {"model-pe", "hashes-feeds"}
    with session_scope() as db:
        assert agent_updates.fleet_engine_abi(db, WIN).get(RING) == 4


# ----------------------------------------------------------------------------- status real do agente Windows -> saúde


def _windows_status(abi: str | None, content: str) -> dict[str, Any]:
    """O ``computerStatus`` do agente Windows da PR #146 (06dabfbc): ``<capabilities ... engineAbi>`` e
    ``<update content="vaga:sequência">``, lido pelo parser do gateway."""
    from openedr.gateway.status_xml import parse_status

    caps = (
        '<capabilities schema="1" liveQuery="true" quarantine="true" scan="true" isolationExpiry="true" '
        'responseV1="true" liveTerminal="true" tamperPasswordReset="true"'
        + (f' engineAbi="{abi}"' if abi is not None else "")
        + "/>"
    )
    now = int(utc_now().timestamp())
    upd = (
        f'<update agentVersion="4.4.0" pendingVersion="" contentSequence="42" content="{content}" lastCheck="{now}" '
        f'lastResult="ok" lastError="" lastErrorAt="0" lastSuccess="{now}" failStreak="0" installFailStreak="0" '
        'productMode="auto" productDeferred="" updateNow="" ring="" updatingSchema="2"/>'
    )
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f'<meta timestamp="{utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")}" softwareVersion="4.4.0"/>'
        "<computerName>WIN-LAB</computerName><isServer>false</isServer>"
        "<operatingSystem>Windows 10 Enterprise LTSC 2024</operatingSystem><kernelVersion>10.0.26100</kernelVersion>"
        "<processorArchitecture>x86_64</processorArchitecture>"
        "<ipAddresses></ipAddresses><macAddresses></macAddresses>"
        f'<osDetails family="windows" osProductType="1" build="10.0.26100" displayVersion="24H2"/>{caps}{upd}'
        "</cs:computerStatus>"
    )
    return parse_status(xml.encode()).snapshot()


@pytest.mark.parametrize(
    ("abi", "content", "state", "codes", "missing"),
    [
        # o formato do teste do agente (update_status.rs): autoral legado, feeds e model-pe instalados
        ("4", "signatures:42,hashes-feeds:7,model-pe:9", "ok", ["av_content_ok"], None),
        ("4", "signatures:42,hashes-feeds:7", "warning", ["av_model_missing"], ["model-pe"]),
        # ABI 3 (agente antes da Fase 3 com o content preenchido): feeds cobrados, model-pe nunca
        ("3", "signatures:42", "warning", ["av_feeds_missing"], ["hashes-feeds"]),
        ("3", "signatures:42,hashes-feeds:7", "ok", ["av_content_ok"], None),
        # sem engineAbi: fora do check, como o agente Windows de hoje
        (None, "", "off", ["av_content_unreported"], None),
    ],
)
def test_windows_status_content_slots_drive_av_content_python_and_sql(abi, content, state, codes, missing):
    snapshot = _windows_status(abi, content)
    if abi is not None:
        assert snapshot["capabilities"]["engineAbi"] == abi
    assert snapshot["update"]["content"] == content
    pub = device_health.PublishedContent(
        windows=(("broad", frozenset({"hashes-feeds", "model-pe"})),),
        rings=frozenset({"broad"}),
        default_ring="broad",
    )
    now, timeout = utc_now(), get_settings().presence_timeout_s
    with session_scope() as db:
        d = Device(
            tenant_id=make_tenant(),
            hostname=f"win-{uuid.uuid4().hex[:8]}",
            state="active",
            os="windows",
            arch="x86_64",
            last_seen_at=now,
            last_status_at=now,
            status_snapshot=snapshot,
        )
        db.add(d)
        db.flush()
        health = device_health.evaluate(d, now, timeout, feeds_published=pub)
        sql = db.execute(select(device_health.state_expr(now, timeout, pub)).where(Device.id == d.id)).scalar_one()
        db.delete(d)
    check = next(c for c in health.checks if c.key == "av_content")
    assert (check.state, check.codes) == (state, codes)
    assert check.metrics.get("contentMissing") == missing
    assert health.state == sql
