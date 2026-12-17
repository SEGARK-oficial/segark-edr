"""AV content packs (``.savc``, agent ``19_av_content/CONTENT_FORMAT.md``) delivered with the agent releases.

The agent's CI lists each pack in the signed ``release.json`` (docs/features/updates.md):

    {"name": "av-content-<channel>-<seq>.savc", "arch": "any", "kind": "av_content",
     "sha256": "<64 hex>", "size": <n>, "sequence": <n>, "channel": "<c>", "min_engine": <n>}

(the agent's ``release/make_release_index.sh``). The platform keys on the fields, never on the name: the
name is only how the asset is downloaded. A malformed asset is refused on its own (release_sync), never
the release's payloads.

Trust: the pack's own Ed25519 signature (the vendor content key, ``AGENT_CONTENT_SIGNING_KEY``) is
checked on the host by ``sensor-av-content updater-hook`` with the pinned content keyring, which also
refuses a lower sequence. The platform does not hold that keyring; it stores a pack only when:

* the ``release.json`` that lists it verified with a release key (release_sync.verify_release_doc);
* the downloaded bytes have exactly the size and SHA-256 that ``release.json`` gives;
* the pack's header is well formed and carries a signature block, and its manifest names the same
  channel, sequence and ``min_engine`` as ``release.json`` (the catalog never misdescribes a pack).

Bytes that fail any check are never moved out of the importer's temporary file. Stored packs live in
``<package dir>/av-content/<sha256>.savc``; only the newest ``OPENEDR_AV_CONTENT_KEEP`` per slot stay
(older ones are withdrawn and their file deleted after the withdrawal commits). A platform administrator
can withdraw a pack too (POST /api/updates/content-packs/{id}/withdraw), the same way.
"""

import contextlib
import json
import re
import struct
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from sqlalchemy import ColumnElement, Integer, case, cast, func, select
from sqlalchemy.orm import Session

from openedr import audit
from openedr.agent_release import HEX64, TARGETS, VERSION_RE, WINDOWS_TARGET, ReleaseError
from openedr.db import session_scope
from openedr.models import AgentRelease, AvContentPack, Device
from openedr.timeutil import iso, utc_now
from openedr.updates import package_dir

KIND = "av_content"
ARCH_ANY = "any"
MAGIC = b"SAVC\x01\x00\x00\x00"  # "SAVC" + format version 1 (u32 LE)
MAX_HEADER = 1024 * 1024
CHANNEL_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
# Contract §8.4: an av_content entry's name IS ``av-content-<channel>`` with one of these channels; an
# entry the agent does not accept would make it refuse the whole catalog, so other channels are refused
# at import. K3 (agent docs/contratos/canais-conteudo-av.md): content channels by ORIGIN. The legacy names stay
# valid and are aliases of the ``*-authored`` slots; agents before K3 accept only LEGACY_CHANNELS and must never
# see the new names under ``kind: av_content`` (they would refuse the whole catalog), see ``catalog_kind``.
LEGACY_CHANNELS = ("signatures", "hashes", "reputation", "model")
NEW_CHANNELS = ("signatures-authored", "signatures-feeds", "hashes-authored", "hashes-feeds", "model-elf", "model-pe")
# Pacote do motor comportamental (agente docs/contratos/comportamental.md §2.1): vaga e família próprias, só Linux,
# no catálogo como ``av_content_v4`` (KIND_V4) e com o ``min_engine`` numa escala própria (BEHAVIOR_RULES_ABI_*).
BEHAVIOR_RULES = "behavior-rules"
CHANNELS = LEGACY_CHANNELS + NEW_CHANNELS + (BEHAVIOR_RULES,)
# Wire name -> slot: one active pack, one highest sequence and one N-1 per slot, on the host and here.
_ALIASES = {"signatures": "signatures-authored", "hashes": "hashes-authored"}
# Catalog kind of an entry with a K3 channel name: older agents ignore unknown kinds (their ``select_entries``).
KIND_V2 = "av_content_v2"
# Tipo das entradas de canais que exigem motor com ABI >= KIND_V3_MIN_ABI (agente PR #146, ``AV_CONTENT_V3_KIND``).
KIND_V3 = "av_content_v3"
KIND_V3_MIN_ABI = 4
# Tipo da entrada ``behavior-rules`` (agente ``update_catalog::sus::AV_CONTENT_V4_KIND``): um agente que conhece até
# o v3 não tem o canal na tabela e recusaria o catálogo inteiro pelo nome; com o v4 ele ignora a entrada.
KIND_V4 = "av_content_v4"
# Escala própria do ``min_engine`` de ``behavior-rules`` (agente ``av_content_format::BEHAVIOR_RULES_ABI``): 1 = o
# pacote de sempre (``*.yaml`` e ``vectors/*.json``); 2 = pode trazer ``weights.json`` (pesos medidos das marcas). O
# agentd Linux anuncia a que entende em ``<policy behaviorRulesAbi="N">``; sem o atributo, 1. Um agente na escala 1
# recusa o pacote 2 com ``engine_too_old`` e fica no que tem: seguro, mas a recusa conta (e segura o portão do anel).
BEHAVIOR_RULES_ABI_ATTR = "behaviorRulesAbi"
BEHAVIOR_RULES_ABI_DEFAULT = 1
BEHAVIOR_RULES_WEIGHTS_ABI = 2
BEHAVIOR_WEIGHTS_FILE = "weights.json"
_BEHAVIOR_RULE_RE = re.compile(r"[A-Za-z0-9._-]+\.yaml")
_BEHAVIOR_VECTOR_RE = re.compile(r"vectors/[A-Za-z0-9._-]+\.json")
# Windows scanner engine ABI that merges the K3 origin channels and ignores the Linux ``compiled/*.yxc``
# member of the authored pack (agent release.json ``engine_abi: 3``). Older Windows agents keep the legacy set.
WINDOWS_K3_ABI = 3
# Fase 3 do agente (canal `model-pe`, ML de PE próprio, `docs/contratos/ml-pe.md` do agente): a ABI do scanner
# Windows que conhece o nome `model-pe` (av_content_format::store::WINDOWS_ENGINE_ABI = 4).
WINDOWS_MODEL_PE_ABI = 4
_LINUX_COMPILED_RE = re.compile(r"compiled/[A-Za-z0-9._-]+\.yxc")
ASSET_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.savc$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
SIG_RE = re.compile(r"^[0-9a-fA-F]{128}$")
MAX_SEQUENCE = 2**63 - 1
MAX_ENGINE = 2**31 - 1
# Sequence scheme of every agent content producer (agent docs/contratos/sequencia-conteudo-av.md): the release
# workflow and the open-feeds workflow both number a pack ``GITHUB_RUN_ID * 1000 + run attempt``, GitHub's run
# id (one increasing counter across all workflows, never the runner clock). Below SCHEME_FLOOR are the older
# numbers (run number * 1000, the feeds' AAAAMMDDhhmm); above SCHEME_CEILING nothing is in the scheme.
SCHEME_FLOOR = 10**12
SCHEME_CEILING = 10**16
# Hosts never install a lower sequence again, so a pack numbered too far ahead would make them ignore every
# later one (withdrawing it would not help them). Legacy numbers: at most MAX_SEQUENCE_JUMP above the highest
# stored. Scheme numbers: the run id must be one GitHub could have handed out by now, i.e. at most
# RUN_ID_RATE_PER_DAY run ids per day (2026-11: about 6e7 a day; 5x margin) since the highest scheme pack
# stored for the channel was imported (or since RUN_ID_CALIBRATION when there is none yet), plus
# RUN_ID_GRACE_DAYS. A pack can therefore be ahead of the real counter by days, never by years, and the
# bound loosens as time passes, so a refusal is retried (MISMATCH_RETRY_S) instead of remembered forever.
MAX_SEQUENCE_JUMP = 10**9
RUN_ID_RATE_PER_DAY = 3 * 10**8
RUN_ID_GRACE_DAYS = 7
# run id 41339752001 was created 2026-11-01T19:03:26Z (the agent's release run 40).
RUN_ID_CALIBRATION = (41_339_752_001, datetime(2026, 11, 1, 19, 3, 26, tzinfo=UTC))


def slot(channel: str) -> str:
    """The slot (unit of state) of a wire channel name: ``signatures`` and ``signatures-authored`` are one slot."""
    return _ALIASES.get(channel, channel)


def family(channel: str) -> str:
    """What the engine does with a channel: ``signatures``, ``hashes``, ``reputation``, ``model`` or
    ``behavior-rules`` (its own family, read by the behavioural engine, never by the AV engine)."""
    s = slot(channel)
    return s if s == BEHAVIOR_RULES else s.split("-", 1)[0]


def slot_channels(name: str) -> tuple[str, ...]:
    """Every wire name of the slot ``name`` (itself plus its legacy alias)."""
    s = slot(name)
    return tuple(c for c in CHANNELS if slot(c) == s)


def status_name(name: str) -> str:
    """The key an agent uses for the slot in ``<update content>``: the legacy names for the authored slots."""
    s = slot(name)
    return next((legacy for legacy, target in _ALIASES.items() if target == s), s)


def catalog_kind(channel: str) -> str:
    """``av_content`` for a legacy name (every agent), ``av_content_v2`` for a K3 name (K3 agents only) e
    ``av_content_v3`` para um canal que exige motor com ABI >= 4 (hoje ``model-pe``): um agente ABI 3 conhece no
    máximo o v2 e IGNORA a entrada como tipo desconhecido, em vez de recusar o catálogo inteiro pelo nome do canal
    (agente ``update_catalog::sus::AV_CONTENT_V3_KIND``); ``av_content_v4`` para ``behavior-rules``, pelo mesmo
    motivo. O filtro de ABI/frota continua valendo por cima."""
    if channel in LEGACY_CHANNELS:
        return KIND
    if slot(channel) == BEHAVIOR_RULES:
        return KIND_V4
    req = requirement(channel)
    return KIND_V3 if req is not None and req.min_engine_abi >= KIND_V3_MIN_ABI else KIND_V2


# ----------------------------------------------------------------------------- requisitos de entrega por canal
# Um agente K3 aceita ``av_content_v2`` e confere o nome do canal contra a SUA tabela (crate 32 ``sus.rs``
# ``AV_CONTENT_CHANNELS`` e crate 34 ``Channel::parse``): um nome que ele não conhece recusa o catálogo INTEIRO,
# com o MSI/payload junto (o host nem consegue se atualizar para a versão que conhece o canal). O ``kind`` não
# protege aqui, então cada canal novo diz a quem pode ir:
#
# * ``targets``: os alvos (``agent_release.TARGETS``) que o consomem; os outros nunca o veem no catálogo;
# * ``min_engine_abi``: a ABI do motor/scanner do alvo que conhece o canal. Vale para o payload do anel
#   (``agent_release.engine_abi``, release.json) e, com ``fleet``, também para cada host que lê aquele catálogo;
# * ``fleet``: o catálogo é por (arquitetura, anel), não por host. Com ``fleet`` o canal só entra no catálogo
#   de um anel quando TODOS os hosts ativos que o leem declaram (``<capabilities engineAbi>``) ou rodam (versão
#   no registro de releases) uma ABI >= ``min_engine_abi``. Um host atrasado segura o canal para o anel até se
#   atualizar (o catálogo sem o canal é justamente o que ele consegue ler para isso).
#
# * ``own_scale``: o ``min_engine`` dos pacotes do canal está numa escala PRÓPRIA, que o host anuncia à parte (hoje
#   ``behavior-rules``: ``<policy behaviorRulesAbi>``, ausente = 1). Por anel, vai o pacote mais novo cujo
#   ``min_engine`` a MENOR escala entre os hosts que leem o catálogo atende (a mesma conta de frota do ``model-pe``;
#   anel sem host conta como 1, porque a release não publica a escala do payload); nunca se compara com a
#   ``engine_abi`` do payload (a escala do antimalware).
#
# ``model-elf``: só Linux; todo agente que entende ``av_content_v2`` já conhece o nome (o K3 chegou no ``sus.rs``
# com ``model-elf`` na tabela), então não há requisito de ABI nem de frota. ``behavior-rules``: só Linux (o agente
# Windows não consome o canal), ``av_content_v4`` (catalog_kind) e escala própria.


@dataclass(frozen=True)
class ChannelRequirement:
    targets: frozenset[str] | None = None  # None = todos os alvos
    min_engine_abi: int = 0
    fleet: bool = False
    own_scale: bool = False


LINUX_TARGETS = frozenset(t for t in TARGETS if t != WINDOWS_TARGET)
CHANNEL_REQUIREMENTS: dict[str, ChannelRequirement] = {
    "model-elf": ChannelRequirement(targets=LINUX_TARGETS),
    "model-pe": ChannelRequirement(
        targets=frozenset({WINDOWS_TARGET}), min_engine_abi=WINDOWS_MODEL_PE_ABI, fleet=True
    ),
    BEHAVIOR_RULES: ChannelRequirement(targets=LINUX_TARGETS, own_scale=True),
}
# Hosts que não mandam status há mais que isto não seguram um canal com ``fleet`` (um host que volta com ABI
# antiga entra na conta no próximo status, e o reconcile de 15 s tira o canal do catálogo do anel dele).
FLEET_WINDOW = timedelta(days=30)
# ``<capabilities engineAbi="N">``: a ABI do motor/scanner que o agente declara (até 4 dígitos).
ENGINE_ABI_RE = re.compile(r"^[0-9]{1,4}$")


def requirement(channel: str) -> ChannelRequirement | None:
    return CHANNEL_REQUIREMENTS.get(slot(channel))


def deliverable(channel: str, target: str, engine_abi: int | None, fleet_abi: int | None = None) -> bool:
    """O canal pode ir no catálogo de ``target`` cujo payload roda ``engine_abi`` (None = desconhecida) e cujos
    hosts declaram no mínimo ``fleet_abi`` (None = nenhum host conhecido lendo o catálogo)."""
    req = requirement(channel)
    if req is None:
        return True
    if req.targets is not None and target not in req.targets:
        return False
    if req.min_engine_abi:
        if engine_abi is None or engine_abi < req.min_engine_abi:
            return False
        if req.fleet and fleet_abi is not None and fleet_abi < req.min_engine_abi:
            return False
    return True


def announced_engine_abi(snapshot: Any) -> int | None:
    """A ABI que o host declara em ``<capabilities engineAbi>`` (None: não declara ou valor inválido)."""
    caps = snapshot.get("capabilities") if isinstance(snapshot, dict) else None
    raw = caps.get("engineAbi") if isinstance(caps, dict) else None
    return int(raw) if isinstance(raw, str) and ENGINE_ABI_RE.fullmatch(raw) else None


def announced_engine_abi_expr() -> ColumnElement[Any]:
    """Gêmeo SQL de :func:`announced_engine_abi` sobre ``device.status_snapshot``."""
    raw = Device.status_snapshot["capabilities"]["engineAbi"].astext
    return case((raw.op("~")(ENGINE_ABI_RE.pattern), cast(raw, Integer)), else_=None)


def announced_rules_abi(snapshot: Any) -> int:
    """A escala do canal ``behavior-rules`` que o host anuncia em ``<policy behaviorRulesAbi>``; sem o atributo (ou
    com valor inválido), 1: o agente de antes da escala, que recusa o pacote com pesos."""
    policy = snapshot.get("policy") if isinstance(snapshot, dict) else None
    raw = policy.get(BEHAVIOR_RULES_ABI_ATTR) if isinstance(policy, dict) else None
    return int(raw) if isinstance(raw, str) and ENGINE_ABI_RE.fullmatch(raw) else BEHAVIOR_RULES_ABI_DEFAULT


def announced_rules_abi_expr() -> ColumnElement[Any]:
    """Gêmeo SQL de :func:`announced_rules_abi` sobre ``device.status_snapshot``."""
    raw = Device.status_snapshot["policy"][BEHAVIOR_RULES_ABI_ATTR].astext
    return case((raw.op("~")(ENGINE_ABI_RE.pattern), cast(raw, Integer)), else_=BEHAVIOR_RULES_ABI_DEFAULT)


def engine_satisfied(pack: AvContentPack, engine_abi: int | None, rules_abi: int | None = None) -> bool:
    """O ``min_engine`` do pacote é atendido. Canal de escala própria (``behavior-rules``): por ``rules_abi``, a
    menor escala anunciada pelos hosts que leem o catálogo (None = nenhum host conhecido: 1). Os demais: pela
    ``engine_abi`` do payload (None = desconhecida: qualquer um, como sempre)."""
    req = requirement(pack.channel)
    if req is not None and req.own_scale:
        return pack.min_engine <= (rules_abi if rules_abi is not None else BEHAVIOR_RULES_ABI_DEFAULT)
    return engine_abi is None or pack.min_engine <= engine_abi


def behavior_files_ok(names: tuple[str, ...], min_engine: int) -> bool:
    """O pacote ``behavior-rules`` na forma que o agente aceita (contrato comportamental §2.1): ao menos um
    ``*.yaml`` e só ``*.yaml`` e ``weights.json`` na raiz e ``vectors/*.json``; qualquer outro nome recusa o pacote
    inteiro no host. Com ``weights.json``, o ``min_engine`` tem de ser o da escala que lê pesos (2): o mesmo arquivo
    num pacote 1 chegaria a um agente que o recusa como desconhecido."""
    if len(set(names)) != len(names) or not any(_BEHAVIOR_RULE_RE.fullmatch(n) for n in names):
        return False
    if not all(
        _BEHAVIOR_RULE_RE.fullmatch(n) or n == BEHAVIOR_WEIGHTS_FILE or _BEHAVIOR_VECTOR_RE.fullmatch(n) for n in names
    ):
        return False
    return BEHAVIOR_WEIGHTS_FILE not in names or min_engine >= BEHAVIOR_RULES_WEIGHTS_ABI


def device_engine_abi_expr(target: str) -> ColumnElement[Any]:
    """A ABI de um host de ``target`` para os requisitos de frota: a declarada; senão a ``engine_abi`` da
    release desse alvo com a versão que ele roda (``<update agentVersion>``, senão a do status); senão 0
    (desconhecida conta como antiga: nunca se entrega um nome de canal que o host talvez não conheça)."""
    version = func.coalesce(
        func.nullif(Device.status_snapshot["update"]["agentVersion"].astext, ""), Device.agent_version
    )
    registry = (
        select(func.max(AgentRelease.engine_abi))
        .where(AgentRelease.arch == target, AgentRelease.version == version)
        .scalar_subquery()
    )
    return func.coalesce(announced_engine_abi_expr(), registry, 0)


@dataclass(frozen=True)
class ContentAsset:
    """One ``kind: av_content`` asset of a verified ``release.json``."""

    name: str
    sha256: str
    size: int
    sequence: int
    channel: str
    min_engine: int

    def summary(self) -> dict[str, Any]:
        """What the payload import audit records about the packs of the same release.json."""
        return {
            "channel": self.channel,
            "sequence": self.sequence,
            "min_engine": self.min_engine,
            "sha256": self.sha256,
            "size": self.size,
        }


@dataclass(frozen=True)
class PackHeader:
    """What the platform reads from a ``.savc`` header (never trusted alone: compared with release.json)."""

    channel: str
    sequence: int
    version: str
    min_engine: int
    key_id: str
    files: tuple[str, ...] = ()


def _int(value: Any, low: int, high: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        return None
    return value


def parse_asset(item: dict[str, Any], max_bytes: int) -> ContentAsset:
    """Validate a ``kind: av_content`` asset of an already verified ``release.json`` (ReleaseError)."""
    name = item.get("name")
    if not isinstance(name, str) or not ASSET_NAME_RE.match(name):
        raise ReleaseError(f"release.json: invalid av_content asset name {str(name)[:80]!r}")
    if item.get("arch", ARCH_ANY) != ARCH_ANY:
        raise ReleaseError(f'release.json: av_content asset {name} must have arch "any"')
    sha = item.get("sha256")
    if not isinstance(sha, str) or not HEX64.match(sha):
        raise ReleaseError(f"release.json: invalid sha256 for {name}")
    size = _int(item.get("size"), 1, max_bytes)
    if size is None:
        raise ReleaseError(f"release.json: size of {name} is missing or above {max_bytes} bytes")
    sequence = _int(item.get("sequence"), 1, MAX_SEQUENCE)
    if sequence is None:
        raise ReleaseError(f"release.json: av_content asset {name} needs a sequence > 0")
    channel = item.get("channel")
    if not isinstance(channel, str) or channel not in CHANNELS:
        raise ReleaseError(
            f"release.json: av_content asset {name} has channel {str(channel)[:32]!r}, not one of {', '.join(CHANNELS)}"
        )
    min_engine = _int(item.get("min_engine"), 0, MAX_ENGINE)
    if min_engine is None:
        raise ReleaseError(f"release.json: av_content asset {name} needs min_engine >= 0")
    return ContentAsset(
        name=name, sha256=sha.lower(), size=size, sequence=sequence, channel=channel, min_engine=min_engine
    )


def read_header(path: Path) -> PackHeader:
    """Frame and header of a ``.savc`` (CONTENT_FORMAT.md): magic and format, header length, the header
    JSON with its manifest and signature block. The signature itself is the host's to verify."""
    with path.open("rb") as fh:
        head = fh.read(12)
        if len(head) < 12 or head[:8] != MAGIC:
            raise ReleaseError("not an AV content pack (.savc magic or format version)")
        (length,) = struct.unpack("<I", head[8:12])
        size = path.stat().st_size
        if not 1 <= length <= MAX_HEADER or 12 + length > size:
            raise ReleaseError("AV content pack header length out of range")
        raw = fh.read(length)
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ReleaseError("AV content pack header is not JSON") from exc
    manifest = doc.get("manifest") if isinstance(doc, dict) else None
    signature = doc.get("signature") if isinstance(doc, dict) else None
    if not isinstance(manifest, dict):
        raise ReleaseError("AV content pack header has no manifest")
    if (
        not isinstance(signature, dict)
        or not isinstance(signature.get("key_id"), str)
        or not KEY_ID_RE.match(signature["key_id"])
        or not isinstance(signature.get("sig"), str)
        or not SIG_RE.match(signature["sig"])
    ):
        raise ReleaseError("AV content pack is not signed (no key_id/sig in its header)")
    channel, sequence, version = manifest.get("channel"), manifest.get("sequence"), manifest.get("version")
    min_engine = manifest.get("min_engine")
    if manifest.get("format") != 1:
        raise ReleaseError("AV content pack manifest format is not 1")
    if not isinstance(channel, str) or not CHANNEL_RE.match(channel):
        raise ReleaseError("AV content pack manifest has an invalid channel")
    if _int(sequence, 1, MAX_SEQUENCE) is None or _int(min_engine, 0, MAX_ENGINE) is None:
        raise ReleaseError("AV content pack manifest has an invalid sequence or min_engine")
    if not isinstance(version, str) or not VERSION_RE.match(version):
        raise ReleaseError("AV content pack manifest has an invalid version")
    return PackHeader(
        channel=channel,
        sequence=sequence,
        version=version,
        min_engine=min_engine,
        key_id=signature["key_id"],
        files=tuple(
            f["name"] if isinstance(f, dict) and isinstance(f.get("name"), str) else ""
            for f in manifest.get("files", [])
        )
        if isinstance(manifest.get("files"), list)
        else (),
    )


def check_matches(header: PackHeader, asset: ContentAsset) -> None:
    """The pack must be what release.json says it is (ReleaseError otherwise)."""
    ours = (header.channel, header.sequence, header.min_engine)
    theirs = (asset.channel, asset.sequence, asset.min_engine)
    if ours != theirs:
        raise ReleaseError(
            f"the pack's manifest says channel {header.channel} sequence {header.sequence} min_engine "
            f"{header.min_engine}, release.json says {asset.channel} {asset.sequence} {asset.min_engine}"
        )


def max_run_id(ref_run: int, ref_at: datetime, now: datetime) -> int:
    """The highest GitHub run id plausible at ``now``, given that ``ref_run`` existed at ``ref_at``."""
    days = max(0.0, (now - ref_at).total_seconds() / 86400)
    return ref_run + int((days + RUN_ID_GRACE_DAYS) * RUN_ID_RATE_PER_DAY)


def sequence_jump(
    highest: int | None, asset: ContentAsset, *, highest_at: datetime | None = None, now: datetime | None = None
) -> str | None:
    """Why ``asset`` must not be stored given the highest sequence stored for its channel (withdrawn packs
    included: hosts may have installed them) and when that one was imported, or None."""
    seq = asset.sequence
    if seq >= SCHEME_CEILING:
        return (
            f"content {asset.channel} sequence {seq} is above the scheme ceiling {SCHEME_CEILING} "
            "(run id x 1000 + attempt): hosts that took it would ignore every later pack"
        )
    if seq < SCHEME_FLOOR:
        if highest is None or seq - highest <= MAX_SEQUENCE_JUMP:
            return None
        return (
            f"content {asset.channel} sequence {seq} jumps more than {MAX_SEQUENCE_JUMP} above the highest "
            f"stored one ({highest}): hosts that took it would ignore every later pack"
        )
    if seq % 1000 == 0:
        return f"content {asset.channel} sequence {seq} has attempt 0, outside the scheme (run id x 1000 + attempt)"
    if highest is not None and seq <= highest:
        return None  # not a jump (the host refuses it as a rollback; the catalog never offers it)
    now = now or utc_now()
    if highest is not None and highest >= SCHEME_FLOOR and highest_at is not None:
        ref_run, ref_at = highest // 1000, highest_at
    else:
        ref_run, ref_at = RUN_ID_CALIBRATION
    limit = max_run_id(ref_run, ref_at, now)
    if seq // 1000 <= limit:
        return None
    return (
        f"content {asset.channel} sequence {seq} claims run id {seq // 1000}, above the {limit} GitHub could have "
        f"reached by now (run id {ref_run} at {iso(ref_at)}, at most {RUN_ID_RATE_PER_DAY} a day): hosts that "
        "took it would ignore every later pack"
    )


def content_dir(base: Path | None = None) -> Path:
    return (base or package_dir()) / "av-content"


def stored_name(sha256: str) -> str:
    return f"{sha256}.savc"


def content_file(sha256: str) -> Path:
    return content_dir() / stored_name(sha256)


def stored(db: Session) -> list[AvContentPack]:
    """The stored (not withdrawn) packs, highest sequence first."""
    return list(
        db.execute(
            select(AvContentPack)
            .where(AvContentPack.withdrawn_at.is_(None))
            .order_by(AvContentPack.sequence.desc(), AvContentPack.id)
        ).scalars()
    )


@lru_cache(maxsize=256)
def _content_names(sha256: str) -> tuple[str, ...]:
    # CAS files are immutable and SHA-addressed. Exceptions are deliberately not cached.
    return read_header(content_file(sha256)).files


def compatible(pack: AvContentPack, target: str, engine_abi: int | None = None) -> bool:
    """Select engine-readable content, never rely on arch:any as proof of an engine format.

    The host still authenticates SAVC and validates parsers in its sandbox. This classifier is a
    delivery filter, not a replacement for the host's signature/hash checks.
    """
    if not deliverable(pack.channel, target, engine_abi or (1 if target == WINDOWS_TARGET else None)):
        return False  # alvo ou ABI do payload fora do requisito do canal (CHANNEL_REQUIREMENTS)
    if slot(pack.channel) == BEHAVIOR_RULES:
        try:
            return behavior_files_ok(_content_names(pack.sha256), pack.min_engine)
        except (OSError, ReleaseError):
            return False  # canal novo, sem seleção legada: cabeçalho ilegível nunca vai às cegas
    if target == "windows-x86_64" and not content_file(pack.sha256).is_file():
        return False
    try:
        names = _content_names(pack.sha256)
    except (OSError, ReleaseError):
        return target != "windows-x86_64"  # preserve legacy Linux selection; Windows is opt-in
    if target != "windows-x86_64":
        return family(pack.channel) != "signatures" or not any(n.endswith((".ide", ".vdb")) for n in names)
    abi = engine_abi or 1
    fam = family(pack.channel)
    if pack.channel not in LEGACY_CHANNELS and (
        abi < WINDOWS_K3_ABI or (fam not in ("signatures", "hashes") and pack.channel != "model-pe")
    ):
        # K3 origin channels: the Windows scanner merges them from ABI 3 on (agent
        # av_content_format::store::WINDOWS_ENGINE_ABI); `model-elf` is Linux-only; `model-pe` a partir da
        # ABI 4 (deliverable acima)
        return False
    if pack.size > 64 * 1024 * 1024 or not 1 <= len(names) <= 32 or len(set(names)) != len(names):
        return False
    if any(
        not re.fullmatch(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*", n)
        or any(part in {".", ".."} for part in n.split("/"))
        for n in names
    ):
        return False
    if fam == "signatures":
        return all(
            n.endswith((".yar", ".yara"))
            or n.rsplit("/", 1)[-1] == "NOTICE-feeds.txt"
            or ("/" not in n and n.endswith((".ide", ".vdb")))
            # the Linux engine's precompiled rules ride in the authored pack: ABI 3 accepts and ignores them
            or (abi >= WINDOWS_K3_ABI and _LINUX_COMPILED_RE.fullmatch(n) is not None)
            for n in names
        ) and (not any(n.endswith((".yar", ".yara")) for n in names) or abi >= 2)
    if fam == "hashes":
        return all(n.endswith(".tsv") for n in names)
    if pack.channel == "reputation":
        return all(n in {"filerep.dat", "signerrep.json"} for n in names)
    if pack.channel == "model":
        return names == ("model.dat",)
    if pack.channel == "model-pe":
        # exatamente um `*.mlpe` na raiz: o armazém do scanner recusa o pacote com qualquer outra coisa
        # (agente: av_content_format::store::supported)
        return len(names) == 1 and "/" not in names[0] and names[0].endswith(".mlpe")
    return False


def pick(
    rows: list[AvContentPack],
    engine_abi: int | None,
    target: str | None = None,
    ceiling: dict[str, int] | None = None,
    fleet_abi: int | None = None,
    rules_abi: int | None = None,
) -> dict[str, AvContentPack]:
    """Per content SLOT (K3: ``signatures`` and ``signatures-authored`` are one), the pack a host running
    ``engine_abi`` should get (agent contract §8.5): the highest sequence among ``rows`` whose ``min_engine`` it
    satisfies; with the ABI unknown (None), the highest sequence. A slot with no pack the engine can load is left
    out. ``ceiling`` (content rings, openedr/content_rings.py): per slot, the highest sequence the ring may get yet
    (a slot absent from it gets nothing; ``None`` = no rings, everything). ``fleet_abi``: a menor ABI entre os
    hosts que leem este catálogo (None = nenhum), para os canais com requisito de frota (CHANNEL_REQUIREMENTS).
    ``rules_abi``: a menor escala ``behaviorRulesAbi`` desses hosts, para os canais de escala própria
    (``engine_satisfied``: None = nenhum host, vale 1); nenhum pacote atendido = a vaga fica de fora."""
    out: dict[str, AvContentPack] = {}
    for row in sorted(rows, key=lambda r: r.sequence, reverse=True):
        s = slot(row.channel)
        if ceiling is not None and (s not in ceiling or row.sequence > ceiling[s]):
            continue
        if engine_satisfied(row, engine_abi, rules_abi) and (
            target is None
            or (deliverable(row.channel, target, engine_abi, fleet_abi) and compatible(row, target, engine_abi))
        ):
            out.setdefault(s, row)
    return out


def pack_view(p: AvContentPack, newest_ids: set[Any] | None = None) -> dict[str, Any]:
    return {
        "id": str(p.id),
        "channel": p.channel,
        "slot": slot(p.channel),
        "sequence": p.sequence,
        "version": p.version,
        "min_engine": p.min_engine,
        "sha256": p.sha256,
        "size": p.size,
        "release_version": p.release_version,
        "source": p.source,
        "source_ref": p.source_ref,
        "imported_at": iso(p.imported_at),
        "withdrawn_at": iso(p.withdrawn_at),
        "offered": newest_ids is not None and p.id in newest_ids,
    }


def prune(keep: int) -> int:
    """Per SLOT (K3), keep the ``keep`` stored packs with the highest sequence; older ones are withdrawn
    (audited) and their files deleted once the withdrawal committed. Returns how many were pruned."""
    doomed: list[Path] = []
    with session_scope() as db:
        rows = (
            db.execute(select(AvContentPack).where(AvContentPack.withdrawn_at.is_(None)).with_for_update())
            .scalars()
            .all()
        )
        groups: dict[str, list[AvContentPack]] = {}
        for row in rows:
            groups.setdefault(slot(row.channel), []).append(row)
        for group in groups.values():
            group.sort(key=lambda r: r.sequence, reverse=True)
            for row in group[keep:]:
                row.withdrawn_at = utc_now()
                audit.record(
                    db,
                    action="av_content.prune",
                    actor_type="system",
                    actor_id="release-sync",
                    tenant_id=None,
                    target_type="av_content_pack",
                    target_id=str(row.id),
                    detail={"channel": row.channel, "sequence": row.sequence, "sha256": row.sha256, "keep": keep},
                )
                doomed.append(content_file(row.sha256))
    for path in doomed:
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
    return len(doomed)
