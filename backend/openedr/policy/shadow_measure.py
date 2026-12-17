"""The shadow measurement made by the platform: the same ``sombra.json`` the agent repository's ``medir.py`` writes.

``policy.promotion`` reviews a ``sombra.json`` (``formato`` 1, ``tipo`` ``medicao-sombra``). Until now the only way to
get one was the agent repository's ``ci/eficacia/sombra/medir.py``, run with an API token against this platform. This
module computes the same report from what the platform already holds, so the console can propose the promotion
itself ("Gerar proposta a partir da sombra"); importing the file stays as the alternative and both go through the
same review, diff, confirmation and audit.

Sources, vendored unchanged (re-vendor by copying the files again and updating the commits below):

* ``data/behavior_promotion_criteria.json``: ``ci/eficacia/sombra/criterios-promocao.json`` of ``segark-edr-agent``,
  commit a165eb0 (PR #62): the conservative default criteria. :data:`CRITERIA_SOURCE` goes into the report.
* ``data/behavior_rules_matrix.json``: ``docs/MATRIZ_ATTACK_COMPORTAMENTAL.json`` of ``segark-edr-agent``, commit
  0f1d7a2 (ATT&CK Enterprise v20.1; 239 rules: 110 Linux, 133 Windows, 4 on both): the rules of the built-in pack per
  platform (id, version, title, status, severity, confidence, whether it emits, ATT&CK). ``medir.py`` reads the same
  file from its checkout. A rule observed in the fleet but absent from this catalog is listed in the report's
  limitations and never proposed. The criteria are per rule and version: the ATT&CK ids only go to the report
  (``tecnicas``), so a move of ATT&CK version (v18.1 -> v20.1) changes no decision
  (``tests/test_behavior_shadow_measure.py``).

What the analysis reads (:func:`collect`, all of the tenant, only the devices for which the policy is the effective
one and that run the measured platform):

* the ``<behavior/>`` of each device's last status (``Device.status_snapshot["behavior"]``) for the host health, as
  ``medir.py`` reads ``GET /api/devices/{id}/behavior``;
* the observations in ClickHouse ``ev_av`` (``kind=behavior_observation``, deduplicated by ``detection_id``) per day,
  rule and device, as ``medir.py`` reads ``/api/behavior/observations/counts?by=device`` day by day; and the most
  frequent process images per rule (here counted over the whole window, not a sample).

The laboratory results (``resultados.json`` of the agent repository's lab, ``tipo`` ``medicao-laboratorio-art``) and
the human reviews of experimental rules (``revisadas.json``) are not platform data: the administrator attaches them,
in ``medir.py``'s formats. Without them the criteria keep every rule in shadow and the report says why, exactly as
``medir.py`` does. :func:`analyze` is a port of ``medir.py analyze`` (same criteria, same refusal texts, same output
keys); the test suite pins the behaviour on the cases of ``ci/eficacia/tests/test_sombra_medir.py``.

Nothing here writes: the report is handed to ``promotion.parse_report`` like an imported file.
"""

import collections
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from openedr.policy import behavior

_DATA = Path(__file__).resolve().parent.parent / "data"
CRITERIA_FILE = _DATA / "behavior_promotion_criteria.json"
MATRIX_FILE = _DATA / "behavior_rules_matrix.json"
CRITERIA_SOURCE = "segark-edr-agent ci/eficacia/sombra/criterios-promocao.json @ a165eb0"
MATRIX_SOURCE = "segark-edr-agent docs/MATRIZ_ATTACK_COMPORTAMENTAL.json @ 0f1d7a2"

PLATFORMS = ("linux", "windows")
CONFIDENCES = ("low", "medium", "high")
CRITERIA_KEYS = {
    "formato",
    "descricao",
    "janela_min_dias",
    "hosts_min",
    "obs_por_host_dia_max",
    "hosts_distintos_max",
    "confianca_permitida",
    "exigir_revisao_para_experimental",
    "exigir_deteccao_laboratorio",
    "taxa_laboratorio_min",
    "laboratorio_mesmo_pacote",
    "saude_host",
}
HEALTH_KEYS = {"engine_failures_max", "fracao_descartes_fila_max", "observacoes_descartadas_max"}
RULE_RE = re.compile(r"^OEDR-BHV-\d{4}$")
PACK_RE = re.compile(r"^builtin:[0-9a-f]{12}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:,-]{0,256}$")
# The numeric and text attributes of ``<behavior/>`` the health reads (``saude_motor.BEHAVIOR_COUNTERS``/``_TEXT``).
BEHAVIOR_COUNTERS = (
    "policySeq",
    "policyRefused",
    "rulesLoaded",
    "rulesDisabled",
    "rulesDisabledUnknown",
    "eventsOffered",
    "eventsDroppedQueue",
    "eventsEvaluated",
    "eventsLate",
    "eventsWithoutIdentity",
    "observations",
    "observationsDropped",
    "detectionsSuppressed",
    "statesLive",
    "statesEvicted",
    "partialsEvicted",
    "treeEvicted",
    "bytesInUse",
    "memoryBudgetBytes",
    "engineFailures",
    "slowEvents",
    "maxEventMicros",
    "eventsLateAccepted",
    "rulesOmitted",
    "execIdentityKernel",
    "execIdentityProc",
    "execIdentityNone",
    "policyVersion",
    "rulesAlert",
    "rulesOverrideStale",
    "alerts",
    "alertsDropped",
)
BEHAVIOR_TEXT = ("mode", "policyMode", "policyRev", "pack", "clockSource", "sources", "sourcesMissing")
MAX_LAB_RUNS = 16
MAX_DAYS = 90


class MeasureError(ValueError):
    """An input the administrator attached is not in ``medir.py``'s format (answered 400 ``invalid_input``)."""


# ------------------------------------------------------------------------------ embedded inputs


def load_criteria(raw: Any = None) -> dict[str, Any]:
    """The criteria (``medir.py load_criteria``): the vendored file unless ``raw`` is given."""
    c = raw if raw is not None else json.loads(CRITERIA_FILE.read_text(encoding="utf-8"))
    if not isinstance(c, dict):
        raise MeasureError("critérios: objeto JSON")
    unknown = set(c) - CRITERIA_KEYS
    if c.get("formato") != 1 or unknown:
        raise MeasureError(f"critérios: formato != 1 ou chave desconhecida {sorted(unknown)}")
    if not isinstance(c.get("saude_host"), dict) or set(c["saude_host"]) - HEALTH_KEYS:
        raise MeasureError("critérios: saude_host ausente ou com chave desconhecida")
    for key, low in (("janela_min_dias", 1), ("hosts_min", 1)):
        if type(c.get(key)) is not int or c[key] < low:
            raise MeasureError(f"critérios: {key} inteiro ≥ {low}")
    for key in ("obs_por_host_dia_max", "taxa_laboratorio_min", "hosts_distintos_max"):
        if isinstance(c.get(key), bool) or not isinstance(c.get(key), int | float) or c[key] < 0:
            raise MeasureError(f"critérios: {key} número ≥ 0")
    if not set(c.get("confianca_permitida", [])) <= set(CONFIDENCES):
        raise MeasureError(f"critérios: confianca_permitida fora de {CONFIDENCES}")
    return c


def pack_rules(matrix: dict[str, Any], platform: str) -> dict[str, dict[str, Any]]:
    """id → metadata of the platform's rules (one entry per rule, even with several techniques)."""
    pm = (matrix.get("plataformas") or {}).get(platform)
    if not pm:
        raise MeasureError(f"matriz sem a plataforma {platform}")
    rules: dict[str, dict[str, Any]] = {}
    for row in pm["linhas"]:
        for r in row["regras"]:
            entry = rules.setdefault(
                r["id"],
                {
                    "id": r["id"],
                    "versao": r["versao"],
                    "titulo": r["titulo"],
                    "status": r["status"],
                    "gravidade": r["gravidade"],
                    "confianca": r["confianca"],
                    "emite": r["emite"],
                    "tecnicas": [],
                },
            )
            entry["tecnicas"].append(row["tecnica"])
    return rules


def load_matrix() -> dict[str, Any]:
    return json.loads(MATRIX_FILE.read_text(encoding="utf-8"))


def parse_reviews(text: str | None) -> dict[str, dict[str, Any]]:
    """``revisadas.json`` (``medir.py load_reviewed``): ``{"formato": 1, "regras": {id: {versao, revisor, ...}}}``."""
    if text is None or not text.strip():
        return {}
    try:
        d = json.loads(text)
    except ValueError as exc:
        raise MeasureError(f"revisadas.json não é JSON válido: {exc}") from exc
    if not isinstance(d, dict) or d.get("formato") != 1 or not isinstance(d.get("regras"), dict):
        raise MeasureError("revisadas.json: sem formato 1 ou sem 'regras'")
    out = {}
    for rid, r in d["regras"].items():
        if (
            not RULE_RE.fullmatch(str(rid))
            or not isinstance(r, dict)
            or type(r.get("versao")) is not int
            or not isinstance(r.get("revisor"), str)
            or not r["revisor"].strip()
        ):
            raise MeasureError(f"revisadas.json: {rid}: revisão precisa de versao (inteiro) e revisor")
        review = {"versao": r["versao"], "revisor": r["revisor"][:200]}
        for key, limit in (("data", 32), ("nota", 1000)):
            if isinstance(r.get(key), str):
                review[key] = r[key][:limit]
        out[rid] = review
    return out


def parse_lab(texts: list[str]) -> list[dict[str, Any]]:
    """``resultados.json`` of the laboratory (``medir.py load_lab``)."""
    if len(texts) > MAX_LAB_RUNS:
        raise MeasureError(f"no máximo {MAX_LAB_RUNS} resultados do laboratório")
    runs = []
    for i, text in enumerate(texts, 1):
        try:
            d = json.loads(text)
        except ValueError as exc:
            raise MeasureError(f"resultados do laboratório #{i} não é JSON válido: {exc}") from exc
        if not isinstance(d, dict) or d.get("tipo") != "medicao-laboratorio-art" or d.get("formato") != 1:
            raise MeasureError(f"resultados do laboratório #{i}: não é um resultados.json do laboratório")
        runs.append(d)
    return runs


# ------------------------------------------------------------------------------ host health (saude_motor)


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and re.fullmatch(r"\d{1,20}", value.strip()):
        return int(value.strip())
    return None


def engine_health(engine: Any) -> dict[str, Any] | None:
    """The stored ``<behavior/>`` (attributes as text) normalised like ``saude_motor.behavior_from_api``."""
    if not isinstance(engine, dict):
        return None
    out: dict[str, Any] = {}
    for key, value in engine.items():
        if key in BEHAVIOR_COUNTERS:
            n = _int(value)
            if n is not None:
                out[key] = n
        elif key in BEHAVIOR_TEXT and isinstance(value, str) and _TOKEN_RE.fullmatch(value.strip()):
            out[key] = value.strip()
    if "pack" in out and not PACK_RE.fullmatch(out["pack"]):
        del out["pack"]
    for key in ("mode", "policyMode"):
        if key in out and out[key] not in ("off", "shadow", "alert"):
            del out[key]
    return out


def health_summary(b: dict[str, Any] | None) -> dict[str, Any]:
    b = b or {}
    offered = b.get("eventsOffered")
    dropped = b.get("eventsDroppedQueue")
    frac = (dropped / offered) if (offered and dropped is not None) else (0.0 if offered == 0 else None)
    return {
        "modo": b.get("mode"),
        "modoPolitica": b.get("policyMode"),
        "pacote": b.get("pack"),
        "regrasCarregadas": b.get("rulesLoaded"),
        "eventosAvaliados": b.get("eventsEvaluated"),
        "eventosOferecidos": offered,
        "descartesFila": dropped,
        "fracaoDescartesFila": frac,
        "maxEventMicros": b.get("maxEventMicros"),
        "slowEvents": b.get("slowEvents"),
        "despejos": b.get("statesEvicted"),
        "pendentesDespejadas": b.get("partialsEvicted"),
        "engineFailures": b.get("engineFailures"),
        "observacoes": b.get("observations"),
        "observacoesDescartadas": b.get("observationsDropped"),
        "alertas": b.get("alerts"),
        "alertasDescartados": b.get("alertsDropped"),
        "bytesEmUso": b.get("bytesInUse"),
        "fontesAusentes": b.get("sourcesMissing"),
    }


# ------------------------------------------------------------------------------ the data the platform holds


@dataclass
class Host:
    device_id: str
    host: str  # what the report shows (the hostname: the report stays in the console)
    engine: dict[str, Any] | None  # the stored ``<behavior/>``


@dataclass
class Collected:
    hosts: list[Host]
    # per day (UTC ``YYYY-MM-DD``): rows {rule_id, device_id, observations, rule_version, last_seen}
    days: list[dict[str, Any]]
    available: bool
    truncated: bool
    # rule → [(process image, observations)], most frequent first
    processes: dict[str, list[tuple[str, int]]] = field(default_factory=dict)


def day_slices(since: datetime, until: datetime) -> list[tuple[datetime, datetime]]:
    out, cur = [], since
    while cur < until:
        nxt = min(cur + timedelta(days=1), until)
        out.append((cur, nxt))
        cur = nxt
    return out


def window(days: int, until: date | None, now: datetime | None = None) -> tuple[datetime, datetime]:
    """``[until − days, until)`` in whole UTC days; ``until`` defaults to today 00:00 UTC (``medir.py --ate``)."""
    if not 1 <= days <= MAX_DAYS:
        raise MeasureError(f"dias de 1 a {MAX_DAYS}")
    now = now or datetime.now(UTC)
    end = (
        datetime(until.year, until.month, until.day, tzinfo=UTC)
        if until is not None
        else now.replace(hour=0, minute=0, second=0, microsecond=0)
    )
    if end > now + timedelta(days=1):
        raise MeasureError("o fim da janela está no futuro")
    return end - timedelta(days=days), end


def _z(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# Rows of the per-day query: at the ceiling the data is incomplete and nothing is proposed (``medir.py`` uses the
# API's 1,000 rows per day; here one query covers the window).
MAX_ROWS = 100_000


def collect(tenant_id: str, devices: list[Any], since: datetime, until: datetime) -> Collected:
    """What :func:`analyze` needs, read from the platform: ``devices`` are the selected ``models.Device`` rows."""
    from openedr import clickhouse
    from openedr.api import routes_behavior
    from openedr.http import ApiError
    from openedr.search import clickhouse_db

    hosts = [Host(str(d.id), d.hostname[:64], (d.status_snapshot or {}).get("behavior")) for d in devices]
    slices = day_slices(since, until)
    rows: list[Any] = []
    processes: dict[str, list[tuple[str, int]]] = {}
    available, truncated = True, False
    if hosts:
        q = routes_behavior._query(tenant_id, since, until)
        q.where.append(f"device_id IN {q.bind([h.device_id for h in hosts], 'Array(String)')}")
        where = " AND ".join(q.where)
        key = routes_behavior.DEDUP_KEY
        per_day = (
            "SELECT toString(toDate(observed_at, 'UTC')) AS day, rule_id, device_id, "  # noqa: S608
            f"uniqExact(device_id, {key}) AS n, argMax(rule_version, observed_at), max(observed_at) "
            f"FROM {clickhouse_db()}.ev_av FINAL WHERE {where} "
            f"GROUP BY day, rule_id, device_id ORDER BY day, rule_id, device_id LIMIT {MAX_ROWS}"
        )
        top = (
            f"SELECT rule_id, path, uniqExact(device_id, {key}) AS n "  # noqa: S608
            f"FROM {clickhouse_db()}.ev_av FINAL WHERE {where} "
            "GROUP BY rule_id, path ORDER BY rule_id, n DESC, path LIMIT 5 BY rule_id"
        )
        try:
            rows = list(clickhouse.tenant_query(tenant_id, per_day, q.params).result_rows)
            for rule_id, path, n in clickhouse.tenant_query(tenant_id, top, q.params).result_rows:
                processes.setdefault(str(rule_id), []).append(((str(path) or "(desconhecido)")[:200], int(n)))
        except ApiError as exc:
            if exc.status != 503:
                raise
            available, rows = False, []
        truncated = len(rows) >= MAX_ROWS
    by_day: dict[str, list[dict[str, Any]]] = {lo.strftime("%Y-%m-%d"): [] for lo, _ in slices}
    for day, rule_id, device_id, n, version, last in rows:
        text = str(version)
        by_day.setdefault(str(day), []).append(
            {
                "rule_id": str(rule_id),
                "device_id": str(device_id),
                "observations": int(n),
                "rule_version": int(text) if text.isdigit() else (text[:16] or None),
                "last_seen": _z(last if last.tzinfo else last.replace(tzinfo=UTC)),
            }
        )
    days = [
        {
            "desde": _z(lo),
            "ate": _z(hi),
            "available": available,
            "truncado": truncated,
            "itens": by_day[lo.strftime("%Y-%m-%d")],
        }
        for lo, hi in slices
    ]
    return Collected(hosts=hosts, days=days, available=available, truncated=truncated, processes=processes)


# ------------------------------------------------------------------------------ analysis (medir.py analyze)


def _host_health(
    hosts: list[Host], crit: dict[str, Any], expected_pack: str | None
) -> tuple[list[dict[str, Any]], str | None]:
    parsed = [(h, engine_health(h.engine)) for h in hosts]
    packs: collections.Counter[str] = collections.Counter()
    for _, b in parsed:
        if b and b.get("mode") == "shadow" and b.get("pack"):
            packs[b["pack"]] += 1
    ref_pack = expected_pack or (packs.most_common(1)[0][0] if packs else None)
    limits = crit["saude_host"]
    out = []
    for h, b in parsed:
        reasons: list[str] = []
        if not b:
            reasons.append("sem <behavior/> no último status")
        else:
            if b.get("mode") != "shadow":
                reasons.append(f"motor não está em sombra (mode={b.get('mode')})")
            if ref_pack and b.get("pack") != ref_pack:
                reasons.append(f"pacote {b.get('pack')} ≠ {ref_pack}")
            if (b.get("engineFailures") or 0) > limits["engine_failures_max"]:
                reasons.append(f"engineFailures={b.get('engineFailures')}")
            s = health_summary(b)
            if s["fracaoDescartesFila"] is not None and s["fracaoDescartesFila"] > limits["fracao_descartes_fila_max"]:
                reasons.append(f"descartes na fila {100 * s['fracaoDescartesFila']:.2f} %")
            if (b.get("observationsDropped") or 0) > limits["observacoes_descartadas_max"]:
                reasons.append(f"observationsDropped={b.get('observationsDropped')} (teto calou observação)")
        out.append(
            {
                "device_id": h.device_id,
                "host": h.host,
                "saudavel": not reasons,
                "motivos": reasons,
                "saude": health_summary(b) if b else None,
            }
        )
    return out, ref_pack


def lab_by_rule(runs: list[dict[str, Any]], ref_pack: str | None, same_pack: bool) -> dict[str, dict[str, Any]]:
    """rule → {executados, detectados, taxa, execucoes} of the laboratory's real runs (``medir.py lab_by_rule``)."""
    acc: dict[str, dict[str, Any]] = {}
    for run in runs:
        execution = run.get("execucao") if isinstance(run.get("execucao"), dict) else {}
        if execution.get("modo") != "execucao":
            continue
        agent = run.get("agente") if isinstance(run.get("agente"), dict) else {}
        if same_pack and agent.get("pacote") != ref_pack:
            continue
        for t in run.get("testes") or []:
            if not isinstance(t, dict) or t.get("resultado") not in ("detectado", "parcial", "perdido"):
                continue
            observed = t.get("observadas") or []
            for rid in t.get("esperadas") or []:
                if not isinstance(rid, str) or not RULE_RE.fullmatch(rid):
                    continue
                e = acc.setdefault(rid, {"executados": 0, "detectados": 0, "execucoes": set()})
                e["executados"] += 1
                e["detectados"] += int(rid in observed)
                e["execucoes"].add(str(execution.get("id", ""))[:64])
    out = {}
    for rid, e in acc.items():
        out[rid] = {
            "executados": e["executados"],
            "detectados": e["detectados"],
            "taxa": e["detectados"] / e["executados"] if e["executados"] else None,
            "execucoes": sorted(e["execucoes"]),
        }
    return out


def _proposal(policy: dict[str, Any] | None, eligible: list[dict[str, Any]]) -> dict[str, Any]:
    """The ``behavior`` v2 chunk ``medir.py`` writes: the policy's engine mode, kill-switch and per-rule modes, plus
    ``rules[id] = {"mode": "alert", "version": N}`` for the eligible rules (never the v3 response)."""
    section = policy or {}
    mode = section.get("mode") if section.get("mode") in behavior.MODES else "shadow"
    rules = {
        rid: {"mode": o["mode"], "version": o["version"]}
        for rid, o in (section.get("rules") or {}).items()
        if isinstance(o, dict) and "mode" in o and "version" in o
    }
    for r in eligible:
        rules[r["id"]] = {"mode": "alert", "version": r["versao_pacote"]}
    chunk = {
        "v": 2,
        "mode": mode,
        "disabled_rules": list(section.get("disabled_rules") or []),
        "rules": dict(sorted(rules.items())),
    }
    behavior.Behavior.model_validate(chunk)  # the agent's strict schema (contract §1.2)
    return chunk


def analyze(
    data: Collected,
    *,
    matrix: dict[str, Any],
    platform: str,
    since: datetime,
    until: datetime,
    crit: dict[str, Any],
    reviewed: dict[str, dict[str, Any]] | None = None,
    lab_runs: list[dict[str, Any]] | tuple[()] = (),
    expected_pack: str | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The ``sombra.json`` (``formato`` 1, ``tipo`` ``medicao-sombra``) of ``medir.py analyze``."""
    reviewed = reviewed or {}
    rules = pack_rules(matrix, platform)
    hosts, ref_pack = _host_health(data.hosts, crit, expected_pack)
    selected = {h["device_id"]: h for h in hosts}
    healthy = [h for h in hosts if h["saudavel"]]
    ndays = (until - since).total_seconds() / 86400
    complete = data.available and not data.truncated and bool(data.days)
    per: dict[str, dict[str, Any]] = {}
    for day in data.days:
        for it in day["itens"]:
            rid, did = it.get("rule_id"), str(it.get("device_id", ""))
            if did not in selected or not isinstance(rid, str) or not RULE_RE.fullmatch(rid):
                continue
            n = int(it.get("observations") or 0)
            e = per.setdefault(
                rid,
                {
                    "total": 0,
                    "por_dia": collections.Counter(),
                    "por_host": collections.Counter(),
                    "versao": None,
                    "ultimo": "",
                },
            )
            e["total"] += n
            e["por_dia"][day["desde"][:10]] += n
            e["por_host"][selected[did]["host"]] += n
            if (it.get("last_seen") or "") >= e["ultimo"]:
                e["ultimo"], e["versao"] = it.get("last_seen") or "", it.get("rule_version")
    lab = lab_by_rule(list(lab_runs), ref_pack, crit["laboratorio_mesmo_pacote"])
    policy_mode = (policy or {}).get("mode", "shadow")
    disabled = set((policy or {}).get("disabled_rules") or [])
    global_refusals = []
    if not complete:
        ceiling = f"{MAX_ROWS:_}".replace("_", ".")
        global_refusals.append(f"dados incompletos (data lake indisponível ou resposta no teto de {ceiling} linhas)")
    if ndays < crit["janela_min_dias"]:
        global_refusals.append(f"janela de {ndays:g} dia(s) < {crit['janela_min_dias']}")
    if len(healthy) < crit["hosts_min"]:
        global_refusals.append(f"{len(healthy)} host(s) saudáveis em sombra < {crit['hosts_min']}")
    if policy_mode == "off":
        global_refusals.append("política atual com o motor desligado (mode=off): nada a promover")
    host_days = len(healthy) * ndays
    out_rules, never = [], []
    for rid in sorted(rules):
        meta = rules[rid]
        if not meta["emite"]:
            continue
        e = per.get(rid)
        total = e["total"] if e else 0
        rate = (total / host_days) if host_days else None
        distinct = len([h for h, n in (e["por_host"] if e else {}).items() if n > 0])
        reasons = list(global_refusals)
        if rate is None or rate > crit["obs_por_host_dia_max"]:
            shown = "—" if rate is None else f"{rate:.4f}"
            reasons.append(f"observações/host/dia {shown} > {crit['obs_por_host_dia_max']}")
        if distinct > crit["hosts_distintos_max"]:
            reasons.append(f"disparou em {distinct} hosts distintos > {crit['hosts_distintos_max']}")
        if meta["confianca"] not in crit["confianca_permitida"]:
            reasons.append(f"confiança {meta['confianca']} fora de {crit['confianca_permitida']}")
        rv = reviewed.get(rid)
        if meta["status"] == "experimental" and crit["exigir_revisao_para_experimental"]:
            if not rv:
                reasons.append("experimental sem revisão humana registrada (--revisadas)")
            elif rv["versao"] != meta["versao"]:
                reasons.append(f"revisão é da v{rv['versao']}, o pacote tem a v{meta['versao']}")
        if e and e["versao"] is not None and str(e["versao"]) != str(meta["versao"]):
            reasons.append(f"a janela mediu a v{e['versao']}, o pacote tem a v{meta['versao']}")
        lb = lab.get(rid)
        if crit["exigir_deteccao_laboratorio"]:
            if not lb:
                reasons.append(
                    "sem teste do laboratório executado para a regra"
                    + (" (com o mesmo pacote)" if crit["laboratorio_mesmo_pacote"] else "")
                )
            elif lb["taxa"] is None or lb["taxa"] < crit["taxa_laboratorio_min"]:
                reasons.append(
                    f"laboratório detectou {lb['detectados']}/{lb['executados']} < {crit['taxa_laboratorio_min']:.0%}"
                )
        if rid in disabled:
            reasons.append("desligada pelo kill-switch (disabled_rules) na política atual")
        cur = ((policy or {}).get("rules") or {}).get(rid)
        already = bool(isinstance(cur, dict) and cur.get("mode") == "alert" and cur.get("version") == meta["versao"])
        out_rules.append(
            {
                "id": rid,
                "titulo": meta["titulo"],
                "versao_pacote": meta["versao"],
                "status": meta["status"],
                "gravidade": meta["gravidade"],
                "confianca": meta["confianca"],
                "tecnicas": sorted(meta["tecnicas"]),
                "observacoes": total,
                "hosts_distintos": distinct,
                "obs_por_host_dia": None if rate is None else round(rate, 6),
                "por_dia": dict(sorted((e["por_dia"] if e else {}).items())),
                "por_host": dict(sorted((e["por_host"] if e else {}).items(), key=lambda kv: (-kv[1], kv[0]))),
                "versao_observada": e["versao"] if e else None,
                "processos_top": [{"processo": p, "observacoes": n} for p, n in (data.processes.get(rid) or [])[:5]],
                "processos_amostra": False,
                "laboratorio": lb,
                "revisao": rv,
                "ja_promovida": already,
                "promocao": {"elegivel": not reasons and not already, "motivos_recusa": reasons},
            }
        )
        if total == 0:
            never.append(rid)
    eligible = [r for r in out_rules if r["promocao"]["elegivel"]]
    outside = sorted(set(per) - set(rules))
    limitations = [
        "o <behavior/> é o do ÚLTIMO status de cada host e os contadores são desde o início do sensor, não da "
        "janela; um host pode ter entrado em sombra no meio da janela",
        "processos mais frequentes = imagem do último passo das observações da janela (contagem, não amostra)",
        "as métricas por regra do status (<rule/>: despejos e descartes DA regra) não são guardadas pela "
        "plataforma; a saúde aqui é por host",
        "laboratório e revisão humana não são dados da plataforma: só contam os arquivos anexados na geração",
    ]
    if outside:
        limitations.append(
            "regras observadas fora do catálogo do pacote embutido na plataforma (nunca propostas): "
            + ", ".join(outside)
        )
    return {
        "formato": 1,
        "tipo": "medicao-sombra",
        "plataforma": platform,
        "janela": {"desde": _z(since), "ate": _z(until), "dias": ndays},
        "pacote_referencia": ref_pack,
        "dados_completos": complete,
        "dias": [{k: v for k, v in d.items() if k != "itens"} for d in data.days],
        "hosts": {
            "selecionados": len(hosts),
            "saudaveis_em_sombra": len(healthy),
            "host_dias": host_days,
            "lista": hosts,
        },
        "regras": out_rules,
        "nunca_dispararam": never,
        "criterios": crit,
        "recusas_globais": global_refusals,
        "promovidas_na_proposta": [r["id"] for r in eligible],
        "proposta": _proposal(policy, eligible) if eligible else None,
        "limitacoes": limitations,
    }


def report_text(report: dict[str, Any]) -> str:
    """The file as ``medir.py`` writes ``sombra.json`` (its SHA-256 is the one the promotion audits)."""
    return json.dumps(report, indent=1, ensure_ascii=False) + "\n"


def origin(policy_id: uuid.UUID, generated_at: datetime, *, lab_runs: int, reviews: int) -> dict[str, Any]:
    """The ``origem`` key of a report the platform generated (``medir.py`` writes none): the audit says so."""
    return {
        "gerador": "plataforma",
        "politica": str(policy_id),
        "gerado_em": _z(generated_at),
        "criterios": CRITERIA_SOURCE,
        "catalogo_regras": MATRIX_SOURCE,
        "laboratorio_anexado": lab_runs,
        "revisoes_anexadas": reviews,
    }
