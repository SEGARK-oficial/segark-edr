"""Per-architecture update catalogs: automatic agent and AV content updates (docs/features/updates.md).

Two layers of Ed25519, no X.509 PKI (agent contract §8):

* the **vendor** signs every package: the agent payload's manifest (release key, checked again by
  ``sensor-installer promote`` with the key the host pinned at install) and each AV content pack
  (content key, checked by ``sensor-av-content updater-hook`` with the pinned content keyring);
* the **platform** signs the catalog: which payload and content each architecture should run, with the
  stack's own update key (the signer's ``OPENEDR_SIGNER_UPDATE_KEY``, ``X-Content-Signature`` with
  iat/exp, the same envelope as the SDD3 catalog). The catalog can only choose among vendor-signed bytes.

Every body carries ``"scope": {"arch": "<arch>", "ring": "<ring>"}`` (round 2 contract with the agent): the
default ring's catalog says the default ring's name, also when served at the ring-less URL. The signer refuses
an agent catalog whose ``scope`` differs from its row's.

One catalog per (architecture, release ring) (Onda 4 round 2, contract §16, docs/features/release-rings.md):
``GET /sus/agent/<arch>/<ring>/catalog.json`` on the agent port, and the default ring's also at the ring-less
``GET /sus/agent/<arch>/catalog.json`` that agents before §16 use. Each lists:

* the agent payload of that ring (``release_rings.resolve``: the first ring follows the per-arch release
  selection, the same resolution as a single-ring platform; the next ones receive it ring by ring through
  their gates, or a pinned release), kind ``agent_payload``;
* per AV content channel, the newest stored pack whose ``min_engine`` that payload satisfies when its
  ``engine_abi`` is known (release.json), else the newest; kind ``av_content`` and ``arch: "any"``. Cada canal
  respeita o seu requisito de entrega (``av_content.CHANNEL_REQUIREMENTS``): alvo, ABI mínima do payload e,
  para ``model-pe``, a menor ABI entre os hosts que leem o catálogo do anel (``fleet_engine_abi``): um agente
  que não conhece o nome do canal recusaria o catálogo inteiro, MSI incluído. ``behavior-rules`` (só Linux,
  ``av_content_v4``) tem escala própria: vai o pacote mais novo cujo ``min_engine`` a menor ``<policy
  behaviorRulesAbi>`` dos hosts do anel atende (``fleet_rules_abi``, ausente = 1); nenhum = o canal fica de fora e
  cada host fica no pacote que tem (``rules_delivery`` diz por quê na página do dispositivo).

``refresh_catalogs`` evaluates the rings (progression) and recomputes every body; when one differs from the
active catalog of its (arch, ring), it replaces it with a pending row that the signer signs (LISTEN
``openedr_sign``). It runs whenever what the catalogs offer may have changed: a release upload, promotion,
withdrawal or selection change, a ring change (API), each importer run and the importer's 15-second
reconcile (release-sync), and ``openedr.cli migrate``. The signer re-signs an active catalog before it
expires, exactly as it does for the SDD3 one. Catalogs of a deleted ring are deactivated.
"""

import base64
import hashlib
import json
from typing import Any

from sqlalchemy import and_, func, select, text, update
from sqlalchemy.orm import Session

from openedr import audit, av_content, content_rings, release_rings
from openedr.agent_release import TARGETS as ARCHES
from openedr.agent_release import WINDOWS_TARGET, device_target
from openedr.models import AgentRelease, AvContentPack, Device, UpdateCatalog, UpdatePackage
from openedr.timeutil import iso, to_utc, utc_now
from openedr.updates import SDD3_SCOPE, catalog_body

AGENT_PAYLOAD_KIND = "agent_payload"
AGENT_COMPONENT = "agent"  # catalog name of the agent payload (contract §8.4: recommended "agent")
CONTENT_COMPONENT = "av-content-{channel}"  # contract §8.4: the name IS av-content-<channel>
LOCK = "update_catalog:agent"
RETRY_FAILED_S = 3600  # a refused catalog with unchanged content is submitted again after this long


def scope(arch: str, ring: str) -> str:
    return f"agent:{arch}:{ring}"


def ring_of_scope(value: str) -> tuple[str, str] | None:
    """``(arch, ring)`` of an agent catalog scope, else None."""
    parts = value.split(":")
    if len(parts) == 3 and parts[0] == "agent" and parts[1] in ARCHES and release_rings.valid_ring(parts[2]):
        return parts[1], parts[2]
    return None


def payload_entry(release: AgentRelease) -> dict[str, Any]:
    """The catalog entry of a vendor-signed agent payload (bytes = the exact release ``.tar.gz``),
    contract §8.4: ``version`` is the signed manifest's, ``arch`` is mandatory, ``sequence`` is not used
    for this kind. ``min_version`` is the selection's floor: the platform admits no version below the one
    it selects (this round's ``promote`` already refuses any downgrade; W4.5 will use it as the floor)."""
    if release.arch == WINDOWS_TARGET:
        raise ValueError("Windows uses a vendor-attested MSI, never a Linux payload")
    return {
        "name": AGENT_COMPONENT,
        "kind": AGENT_PAYLOAD_KIND,
        "version": release.version,
        "min_version": release.version,
        "arch": release.arch,
        "channel": release.channel,
        "path": f"{release.sha256}.tar.gz",
        "sha256": release.sha256,
        "size": release.size,
    }


def windows_msi_entry(release: AgentRelease) -> dict[str, Any] | None:
    if (
        not release.msi_sha256
        or release.msi_size is None
        or not release.msi_release_document
        or not release.msi_release_signature
    ):
        return None
    return {
        "name": AGENT_COMPONENT,
        "kind": "windows_msi",
        "version": release.version,
        "min_version": release.version,
        "arch": WINDOWS_TARGET,
        "channel": release.channel,
        "path": f"{release.msi_sha256}.msi",
        "sha256": release.msi_sha256,
        "size": release.msi_size,
        "vendor_proof": {
            "document": base64.b64encode(release.msi_release_document).decode("ascii"),
            "signature": release.msi_release_signature.hex(),
        },
    }


def content_entry(pack: AvContentPack) -> dict[str, Any]:
    """The catalog entry of a vendor-signed AV content pack (bytes = the exact ``.savc``), contract §8.4:
    ``name`` is ``av-content-<channel>`` (the pack's wire name), ``version`` and ``sequence`` those of the pack's
    manifest. K3: ``kind`` is ``av_content`` for a legacy channel name and ``av_content_v2`` for the new ones, which
    agents before K3 ignore instead of refusing the whole catalog; ``av_content_v3`` para os canais que exigem ABI
    >= 4 (``model-pe``), que os agentes ABI 3 ignoram (av_content.catalog_kind)."""
    return {
        "name": CONTENT_COMPONENT.format(channel=pack.channel),
        "kind": av_content.catalog_kind(pack.channel),
        "version": pack.version,
        "sequence": pack.sequence,
        "arch": av_content.ARCH_ANY,
        "channel": pack.channel,
        "path": f"{pack.sha256}.savc",
        "sha256": pack.sha256,
        "size": pack.size,
    }


Key = tuple[str, str]  # (arch, ring)


def _offered_packs(
    db: Session, res: release_rings.Resolution, content: content_rings.ContentResolution | None = None
) -> dict[Key, dict[str, AvContentPack]]:
    """Per (arch, ring) and content slot (K3), the content pack its catalog lists: the newest one at or below the
    ring's content pack (content rings) whose ``min_engine`` the ring's payload satisfies when the payload's
    ``engine_abi`` is known, else the newest; e só canais que o requisito de entrega deixa ir àquele alvo, ABI e
    frota (av_content.deliverable); nos canais de escala própria (``behavior-rules``), o ``min_engine`` contra a
    menor escala anunciada pelos hosts do anel (``fleet_rules_abi``)."""
    rows = av_content.stored(db)
    content = content if content is not None else content_rings.resolve(db, apply=False)
    # Só consulta a frota quando há um pacote guardado de canal com requisito de frota (hoje `model-pe`) ou de escala
    # própria (hoje `behavior-rules`).
    fleet = {t: fleet_engine_abi(db, t) for t in sorted(_targets_of(rows, lambda req: req.fleet))}
    scale = {t: fleet_rules_abi(db, t) for t in sorted(_targets_of(rows, lambda req: req.own_scale))}
    out: dict[Key, dict[str, AvContentPack]] = {}
    for key, rr in res.by_key.items():
        abi = rr.release.engine_abi if rr.release is not None else None
        if key[0] == WINDOWS_TARGET and abi is None:
            abi = 1  # first Windows scanner content ABI; never offer a future format blindly
        out[key] = av_content.pick(
            rows,
            abi,
            target=key[0],
            ceiling=content.ceiling(key[1]),
            fleet_abi=fleet.get(key[0], {}).get(key[1]),
            rules_abi=scale.get(key[0], {}).get(key[1]),
        )
    return out


def _targets_of(rows: list[AvContentPack], wanted: Any) -> set[str]:
    """The targets of the stored packs' channels whose requirement ``wanted`` accepts."""
    return {
        t
        for r in rows
        if (req := av_content.requirement(r.channel)) is not None and wanted(req)
        for t in (req.targets or ARCHES)
    }


def fleet_engine_abi(db: Session, target: str) -> dict[str, int]:
    """Por anel, a MENOR ABI de motor entre os hosts ativos de ``target`` que leem o catálogo desse anel
    (``release_rings.effective_ring_expr``, a mesma conta do portão dos anéis) e mandaram status nos últimos
    ``av_content.FLEET_WINDOW``. A ABI de cada host: a declarada em ``<capabilities engineAbi>``, senão a da
    release que ele roda, senão 0 (av_content.device_engine_abi_expr). Um anel sem host fica de fora (sem
    restrição de frota). Uma agregação no banco, nunca os hosts um a um."""
    return _fleet_min(db, target, av_content.device_engine_abi_expr(target))


def fleet_rules_abi(db: Session, target: str) -> dict[str, int]:
    """Por anel, a MENOR escala do canal ``behavior-rules`` (``<policy behaviorRulesAbi>``; ausente = 1,
    av_content.announced_rules_abi_expr) entre os mesmos hosts de :func:`fleet_engine_abi`. Um anel sem host fica de
    fora; ``av_content.pick`` o trata como 1 (a release não publica a escala do payload)."""
    return _fleet_min(db, target, av_content.announced_rules_abi_expr())


def _fleet_min(db: Session, target: str, abi_expr: Any) -> dict[str, int]:
    """Per ring, the minimum of ``abi_expr`` over the active hosts of ``target`` that read that ring's catalog and
    reported in the last ``av_content.FLEET_WINDOW`` (one aggregate in the database)."""
    assign = release_rings.assignments(db)
    ring = release_rings.effective_ring_expr(assign.default, assign.names)
    arches = ("x86_64", "amd64", "x64", WINDOWS_TARGET) if target == WINDOWS_TARGET else (target,)
    is_target = (
        and_(Device.os == "windows", Device.arch.in_(arches))
        if target == WINDOWS_TARGET
        else and_(Device.os != "windows", Device.arch.in_(arches))
    )
    hosts = (
        release_rings._with_group(select(ring.label("ring"), abi_expr.label("abi")).select_from(Device))
        .where(
            Device.state == "active",
            is_target,
            Device.last_status_at >= utc_now() - av_content.FLEET_WINDOW,
        )
        .subquery()
    )
    query = select(hosts.c.ring, func.min(hosts.c.abi)).group_by(hosts.c.ring)
    return {str(r): int(abi) for r, abi in db.execute(query).all() if r is not None and abi is not None}


def desired(
    db: Session,
    res: release_rings.Resolution | None = None,
    content: content_rings.ContentResolution | None = None,
) -> dict[Key, list[dict[str, Any]]]:
    """Per (arch, ring), the packages its catalog must list now."""
    res = res if res is not None else release_rings.resolve(db, apply=False)
    packs = _offered_packs(db, res, content)
    out: dict[Key, list[dict[str, Any]]] = {}
    for key, rr in res.by_key.items():
        release = rr.release if rr.release is not None and rr.release.withdrawn_at is None else None
        if key[0] == WINDOWS_TARGET:
            entry = windows_msi_entry(release) if release is not None else None
            out[key] = ([entry] if entry is not None else []) + [
                content_entry(packs[key][c]) for c in sorted(packs[key])
            ]
        else:
            packages = [payload_entry(release)] if release is not None else []
            out[key] = packages + [content_entry(packs[key][c]) for c in sorted(packs[key])]
    return out


def offered_pack_ids(db: Session) -> set[Any]:
    """The content packs some catalog lists (``offered`` in the console)."""
    res = release_rings.resolve(db, apply=False)
    return {p.id for by_channel in _offered_packs(db, res).values() for p in by_channel.values()}


def rules_delivery(db: Session, device: Device) -> dict[str, Any] | None:
    """O canal ``behavior-rules`` para um host Linux (página do dispositivo): a escala que ele anuncia (``<policy
    behaviorRulesAbi>``, ausente = 1), o pacote que o catálogo do anel dele oferece (a mesma escolha de
    ``_offered_packs``) e ``held`` quando o pacote mais novo que o anel já pode receber (anéis de conteúdo) fica de fora
    pela escala: esse pacote e o motivo, ``agent`` (este host anuncia escala abaixo do ``min_engine`` dele) ou
    ``ring`` (outro host do anel anuncia). None: Windows, alvo desconhecido ou nenhum pacote do canal guardado."""
    target = device_target(device.os, device.arch)
    if device.os == "windows" or target not in av_content.LINUX_TARGETS:
        return None
    rows = [r for r in av_content.stored(db) if av_content.slot(r.channel) == av_content.BEHAVIOR_RULES]
    if not rows:
        return None
    ring = release_rings.assignments(db, device.tenant_id).effective_of(device)
    rr = release_rings.resolve(db, apply=False).by_key.get((target, ring))
    engine_abi = rr.release.engine_abi if rr is not None and rr.release is not None else None
    ceiling = content_rings.resolve(db, apply=False).ceiling(ring)
    fleet = fleet_rules_abi(db, target).get(ring)

    def choose(rules_abi: int | None) -> AvContentPack | None:
        return av_content.pick(rows, engine_abi, target=target, ceiling=ceiling, rules_abi=rules_abi).get(
            av_content.BEHAVIOR_RULES
        )

    offered, newest = choose(fleet), choose(av_content.MAX_ENGINE)
    own = av_content.announced_rules_abi(device.status_snapshot)
    held = None
    if newest is not None and (offered is None or offered.id != newest.id):
        held = {
            "sequence": newest.sequence,
            "min_engine": newest.min_engine,
            # never the ring's hosts themselves: rings are platform-wide (audit M2)
            "reason": "agent" if own < newest.min_engine else "ring",
        }
    return {
        "ring": ring,
        "abi": own,
        "offered": {"sequence": offered.sequence, "min_engine": offered.min_engine} if offered is not None else None,
        "held": held,
    }


def default_ring(db: Session) -> str:
    return release_rings.default_name(release_rings.ordered(db))


def active_catalog(db: Session, arch: str, ring: str | None = None, *, lock: bool = False) -> UpdateCatalog | None:
    """The active catalog of ``arch`` and ``ring`` (None: the default ring, the ring-less URL)."""
    ring = ring if ring is not None else default_ring(db)
    query = select(UpdateCatalog).where(UpdateCatalog.scope == scope(arch, ring), UpdateCatalog.active.is_(True))
    if lock:
        query = query.with_for_update()
    return db.execute(query).scalar_one_or_none()


def _retry_due(row: UpdateCatalog, retry_failed_after_s: int | None) -> bool:
    if row.status != "failed" or retry_failed_after_s is None:
        return False
    return (utc_now() - to_utc(row.created_at)).total_seconds() >= retry_failed_after_s


def refresh_catalogs(
    db: Session,
    *,
    actor_type: str,
    actor_id: str,
    tenant_id: Any = None,
    reason: str,
    ip: str | None = None,
    retry_failed_after_s: int | None = RETRY_FAILED_S,
) -> list[str]:
    """Bring every architecture's active catalog in line with ``desired``; returns the architectures whose
    catalog was replaced (a new pending row, the signer notified, audited). Idempotent; concurrent callers
    take turns. Not committed here: the caller's transaction carries the change it made and the catalog
    that reflects it together.

    A catalog the signer refused stays, with its error, while the content is unchanged; it is submitted
    again once it is ``retry_failed_after_s`` old (a signer upgrade may accept it; ``None``: never,
    ``0``: now, as ``migrate`` does after an upgrade)."""
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": LOCK})
    res = release_rings.resolve(db, apply=True, ip=ip)
    wanted = desired(db, res, content_rings.resolve(db, apply=True, ip=ip))
    changed: list[str] = []
    # catalogs of rings that no longer exist stop being served
    for row in db.execute(
        select(UpdateCatalog).where(UpdateCatalog.active.is_(True), UpdateCatalog.scope != SDD3_SCOPE).with_for_update()
    ).scalars():
        key = ring_of_scope(row.scope)
        if key is None or key not in wanted:
            row.active = False
    db.flush()
    order = [(arch, r.name) for arch in ARCHES for r in res.rings]
    for arch, ring in order:
        packages = wanted[(arch, ring)]
        body = catalog_body(packages, {"arch": arch, "ring": ring})
        current = active_catalog(db, arch, ring, lock=True)
        retry = current is not None and _retry_due(current, retry_failed_after_s)
        if current is not None and bytes(current.body) == body and not retry:
            continue
        if current is not None:
            db.execute(update(UpdateCatalog).where(UpdateCatalog.id == current.id).values(active=False))
            db.flush()
        row = UpdateCatalog(scope=scope(arch, ring), body=body, sha256=hashlib.sha256(body).hexdigest(), size=len(body))
        db.add(row)
        db.flush()
        audit.record(
            db,
            action="update.agent_catalog",
            actor_type=actor_type,
            actor_id=actor_id,
            tenant_id=tenant_id,
            target_type="update_catalog",
            target_id=str(row.id),
            ip=ip,
            detail={
                "arch": arch,
                "ring": ring,
                "reason": f"{reason}:retry_failed" if retry and bytes(current.body) == body else reason,
                "sha256": row.sha256,
                "previous": str(current.id) if current is not None else None,
                "packages": [f"{p['name']}@{p['version']}" for p in packages],
            },
        )
        changed.append(f"{arch}:{ring}")
    if changed:
        db.execute(text("SELECT pg_notify('openedr_sign', 'update')"))
    if res.downgrade_changed:
        release_rings._recompile_all(db)  # the capable agents' ``updating`` chunks drop the authorisation
    return changed


def catalog_view(row: UpdateCatalog | None) -> dict[str, Any] | None:
    if row is None:
        return None
    try:
        packages = json.loads(bytes(row.body)).get("packages", [])
    except ValueError:
        packages = []
    return {
        "id": str(row.id),
        "status": row.status,
        "sha256": row.sha256,
        "iat": row.iat,
        "exp": row.exp,
        "kid": row.kid,
        "error": row.error,
        "created_at": iso(row.created_at),
        "signed_at": iso(row.signed_at),
        "packages": packages,
    }


def status(db: Session) -> list[dict[str, Any]]:
    """Per architecture and ring, the active catalog and what it lists (console, GET
    /api/updates/agent-catalogs). The default ring comes first for each architecture (``default: true``)."""
    rings = release_rings.ordered(db)
    default = release_rings.default_name(rings)
    names = [default] + [r.name for r in rings if r.name != default]
    return [
        {
            "arch": arch,
            "ring": ring,
            "default": ring == default,
            "catalog": catalog_view(active_catalog(db, arch, ring)),
        }
        for arch in ARCHES
        for ring in names
    ]


def sdd3_packages_listed(db: Session) -> int:
    """How many SDD3 packages the active SDD3 catalog lists (0 without one)."""
    row = db.execute(
        select(UpdateCatalog)
        .where(UpdateCatalog.scope == SDD3_SCOPE, UpdateCatalog.active.is_(True))
        .order_by(UpdateCatalog.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    if row is None:
        return 0
    try:
        return len(json.loads(bytes(row.body)).get("packages", []))
    except ValueError:
        return 0


def update_gaps(db: Session, *, site_ready: bool, anchors: bool) -> list[dict[str, str]]:
    """Readiness notes about automatic updates, for GET /api/install/status.

    * ``ed25519_updates`` (info): the per-arch Ed25519 catalogs are how hosts update; SDD3 anchors are
      not needed for them;
    * ``agent_catalog_failed`` (warning): the signer refused an architecture's catalog;
    * ``sdd3_without_anchors`` (warning): SDD3 packages are published (the administrators' catalog) but
      no SDD3 trust anchors are configured, so hosts cannot verify them."""
    out: list[dict[str, str]] = []
    if site_ready:
        out.append(
            {
                "code": "ed25519_updates",
                "severity": "info",
                "message": "automatic updates: Ed25519 catalog per architecture (agent payload and AV content), "
                "signed with this platform's update key; packages are verified with the vendor keys on the host",
            }
        )
    for row in db.execute(
        select(UpdateCatalog)
        .where(UpdateCatalog.active.is_(True), UpdateCatalog.scope != SDD3_SCOPE, UpdateCatalog.status == "failed")
        .order_by(UpdateCatalog.scope)
    ).scalars():
        key = ring_of_scope(row.scope)
        label = f"{key[0]} ({key[1]} ring)" if key else row.scope
        out.append(
            {
                "code": "agent_catalog_failed",
                "severity": "warning",
                "message": f"the {label} update catalog was refused by the signer: {(row.error or '')[:200]}",
            }
        )
    if not anchors and sdd3_packages_listed(db) > 0:
        out.append(
            {
                "code": "sdd3_without_anchors",
                "severity": "warning",
                "message": "SDD3 packages are published (/sus/catalog.json) but no SDD3 trust anchors are configured "
                "(OPENEDR_UPDATE_TRUST_ANCHORS_PATH): hosts cannot verify them",
            }
        )
    return out


def listed_payloads(row: UpdateCatalog | None) -> set[str]:
    """The SHA-256 of the agent payloads a catalog row lists."""
    if row is None:
        return set()
    try:
        packages = json.loads(bytes(row.body)).get("packages", [])
    except (ValueError, AttributeError):
        return set()
    return {
        p["sha256"]
        for p in packages
        if isinstance(p, dict) and p.get("kind") == AGENT_PAYLOAD_KIND and isinstance(p.get("sha256"), str)
    }


def served_payload(db: Session, sha256: str) -> AgentRelease | None:
    """The agent payload ``/pkg/<sha256>.tar.gz`` serves, or None.

    The route is anonymous and resumed with ``Range``, so this is two indexed lookups whatever the number
    of releases (never the whole registry, as resolving the selections would be):

    * the release with that SHA-256, NOT withdrawn: withdrawal is the kill switch, effective on the
      next request even before any catalog changes;
    * an active catalog of its architecture (some ring) lists it: the ring's release as ``refresh_catalogs``
      resolved it, which every API change (upload, promotion, withdrawal, selection, ring) does in its own
      transaction and release-sync at the end of each run. Between an auto-promotion and that refresh the
      payload the hosts were told about (the listed one) is still served, and the new one is not yet."""
    release = db.execute(
        select(AgentRelease).where(AgentRelease.sha256 == sha256, AgentRelease.withdrawn_at.is_(None))
    ).scalar_one_or_none()
    if release is None or release.arch not in ARCHES:
        return None
    rows = db.execute(
        select(UpdateCatalog).where(UpdateCatalog.active.is_(True), UpdateCatalog.scope.like(f"agent:{release.arch}:%"))
    ).scalars()
    return release if any(sha256 in listed_payloads(row) for row in rows) else None


def served_msi(db: Session, sha256: str) -> AgentRelease | None:
    """Only an unwithdrawn vendor-attested MSI listed by an active signed Windows catalog."""
    release = db.execute(
        select(AgentRelease).where(
            AgentRelease.arch == WINDOWS_TARGET,
            AgentRelease.msi_sha256 == sha256,
            AgentRelease.withdrawn_at.is_(None),
            AgentRelease.msi_release_document.is_not(None),
            AgentRelease.msi_release_signature.is_not(None),
        )
    ).scalar_one_or_none()
    if release is None:
        return None
    rows = db.execute(
        select(UpdateCatalog).where(
            UpdateCatalog.active.is_(True),
            UpdateCatalog.status == "signed",
            UpdateCatalog.signature_header.is_not(None),
            UpdateCatalog.scope.like(f"agent:{WINDOWS_TARGET}:%"),
        )
    ).scalars()
    for row in rows:
        try:
            packages = json.loads(bytes(row.body)).get("packages", [])
        except (ValueError, AttributeError):
            continue
        if any(isinstance(p, dict) and p.get("kind") == "windows_msi" and p.get("sha256") == sha256 for p in packages):
            return release
    return None


def served_content(db: Session, sha256: str) -> AvContentPack | None:
    return db.execute(
        select(AvContentPack).where(AvContentPack.sha256 == sha256, AvContentPack.withdrawn_at.is_(None))
    ).scalar_one_or_none()


def sdd3_package(db: Session, path: str) -> UpdatePackage | None:
    return db.execute(select(UpdatePackage).where(UpdatePackage.path == path)).scalar_one_or_none()
