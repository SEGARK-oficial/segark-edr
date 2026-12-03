"""Promotion of behavioural rules from shadow to alert, from the shadow measurement.

The report comes from the agent repository's ``medir.py`` (imported) or from the platform's own port of it
(``policy.shadow_measure``, "Gerar proposta a partir da sombra"); both are the same ``sombra.json`` and go through
the same review below (the generated one carries ``origem``, and the audit records it).

The agent repository measures each rule's false positives in shadow (``ci/eficacia/sombra/medir.py``, runbook
``docs/eficacia/LABORATORIO_E_SOMBRA.md`` §6-§7) and writes ``sombra.json``: the evidence per rule (observations,
distinct hosts, observations per host per day, the per-day series, the laboratory detection, the human review) and,
when some rule meets EVERY criterion of ``criterios-promocao.json``, ``proposta``, the ``behavior`` v2 chunk with
``rules[id] = {"mode": "alert", "version": N}`` for those rules. The script never applies anything: this module is
the platform half of that human review.

* :func:`parse_report` reads the ``sombra.json`` (``formato`` 1, ``tipo`` ``medicao-sombra``) strictly where the
  console relies on it and checks the report against itself (the proposed rules are exactly the eligible ones, with
  no refusal reason, and the proposal pins each one to the version the pack carries). The bare
  ``proposta-politica-behavior.json`` is refused: it has no evidence to review. The criteria the report was measured
  with (``criterios``, ``medir.py --criterios``) must be at least as strict as the platform's embedded ones
  (:func:`laxer_criteria`): a report measured with a looser bar (one day, one host) is refused, whatever it proposes.
* :func:`evaluate` puts each proposed rule next to what the platform knows: the rule version the fleet last reported
  (an observation of another version blocks the rule), the rule pack the devices run, and the policy the promotion
  starts from (a rule in the kill-switch or already in alert in that version is blocked; the engine ``off`` blocks
  everything).
* :func:`build` writes the new content: ``rules.<id> = {"mode": "alert", "version": N}`` for the accepted rules
  only. Nothing else of the proposal is taken (the engine mode and the kill-switch stay as the policy has them), and a
  rule moving to another version loses its response permission (the permission follows the promotion and the
  version, contract §1.3).
* :func:`elevations` is the other half of the gate: what a version written OUTSIDE this flow (the generic
  ``POST /api/policies/{id}/versions``) would promote. There a rule may be in ``alert`` only in a version the policy
  already has it in alert (the published content or the latest version that was not rejected: by induction, written
  by this flow or carried from one), and may carry a response permission only when it is in alert in that same version
  in the published content (promoted and in force). Lowering a mode, the kill-switch and every other change stay free.
"""

import copy
import hashlib
import json
import math
from collections import Counter
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from openedr.policy import behavior, shadow_measure

MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_RULES = behavior.MAX_RULE_OVERRIDES
MAX_REASON = 500
MAX_TOP_HOSTS = 10
# A measurement older than this is flagged (the fleet, the pack or the policy may have moved since).
STALE_DAYS = 14


class PromotionError(ValueError):
    """The report is not a ``sombra.json`` the console can review (answered 400 ``invalid_proposal``)."""


# How each criterion of ``criterios-promocao.json`` gets stricter (``shadow_measure.CRITERIA_KEYS``/``HEALTH_KEYS``;
# the meaning of each key: agent repository ``docs/eficacia/LABORATORIO_E_SOMBRA.md`` §7). ``min``: a higher value is
# stricter; ``max``: a lower one; ``flag``: ``true`` is stricter (a requirement); ``subset``: fewer allowed values are
# stricter. ``formato`` must match and ``descricao`` is free text. A key with no direction here is refused, never
# compared by guess: re-vendoring the criteria with a new key fails closed until it is classified here.
CRITERIA_DIRECTIONS: dict[str, Literal["min", "max", "flag", "subset"]] = {
    "janela_min_dias": "min",
    "hosts_min": "min",
    "obs_por_host_dia_max": "max",
    "hosts_distintos_max": "max",
    "confianca_permitida": "subset",
    "exigir_revisao_para_experimental": "flag",
    "exigir_deteccao_laboratorio": "flag",
    "taxa_laboratorio_min": "min",
    "laboratorio_mesmo_pacote": "flag",
    "saude_host.engine_failures_max": "max",
    "saude_host.fracao_descartes_fila_max": "max",
    "saude_host.observacoes_descartadas_max": "max",
}
_CRITERIA_FREE = {"descricao"}


def _flatten_criteria(criteria: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for key, value in criteria.items():
        if key == "saude_host" and isinstance(value, dict):
            out.update({f"saude_host.{k}": v for k, v in value.items()})
        else:
            out[key] = value
    return out


def _number(value: Any) -> bool:
    # finite: ``json.loads`` reads NaN and Infinity, and a NaN limit compares false both ways (it would pass as strict
    # and then refuse nothing in ``medir.py``)
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def laxer_criteria(imported: dict[str, Any], embedded: dict[str, Any] | None = None) -> list[str]:
    """Each criterion of ``imported`` (the report's ``criterios``) that is looser than, missing from, unknown to or of
    another type than the platform's ``embedded`` ones (``shadow_measure.load_criteria()``), one line per field;
    empty when the report was measured with a bar at least as high. Stricter is always accepted."""
    embedded = shadow_measure.load_criteria() if embedded is None else embedded
    if not isinstance(imported, dict) or not imported:
        return ["criterios: ausentes (o relatório não diz com que critério foi medido)"]
    problems: list[str] = []
    if imported.get("formato") != embedded.get("formato") or type(imported.get("formato")) is not int:
        problems.append(f"formato: {imported.get('formato')!r} ≠ {embedded.get('formato')!r}")
    skip = _CRITERIA_FREE | {"formato"}
    if "saude_host" in imported and not isinstance(imported["saude_host"], dict):
        problems.append("saude_host: deve ser um objeto")
        skip = skip | {"saude_host"}
    ours = {k: v for k, v in _flatten_criteria(embedded).items() if k not in skip}
    theirs = {k: v for k, v in _flatten_criteria(imported).items() if k not in skip}
    for key in sorted(set(theirs) - set(ours)):
        problems.append(f"{key}: campo desconhecido pela plataforma")
    for key in sorted(ours):
        direction = CRITERIA_DIRECTIONS.get(key)
        mine = ours[key]
        if key not in theirs:
            problems.append(f"{key}: ausente (a plataforma exige {mine!r})")
            continue
        value = theirs[key]
        if direction is None:
            problems.append(f"{key}: a plataforma não sabe comparar este critério")
        elif direction in ("min", "max"):
            if not _number(value):
                problems.append(f"{key}: {value!r} não é um número finito")
            elif direction == "min" and value < mine:
                problems.append(f"{key}: {value!r} < {mine!r} (mínimo da plataforma)")
            elif direction == "max" and value > mine:
                problems.append(f"{key}: {value!r} > {mine!r} (máximo da plataforma)")
        elif direction == "flag":
            if not isinstance(value, bool):
                problems.append(f"{key}: {value!r} não é verdadeiro/falso")
            elif mine and not value:
                problems.append(f"{key}: false (a plataforma exige true)")
        elif not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            problems.append(f"{key}: {value!r} não é uma lista de valores")
        elif extra := sorted(set(value) - set(mine)):
            problems.append(f"{key}: permite {extra} além de {mine!r}")
    return problems


class _Base(BaseModel):
    # Strict where the console relies on a value; keys this module does not read are ignored (the report gains
    # additive keys over time, and the per-host list, with hostnames or aliases, is never kept).
    model_config = ConfigDict(extra="ignore", strict=True)


class _Promotion(_Base):
    elegivel: bool
    motivos_recusa: list[str] = Field(max_length=64)


class _Lab(_Base):
    executados: int = Field(ge=0)
    detectados: int = Field(ge=0)
    taxa: float | None = None
    execucoes: list[str] = Field(default_factory=list, max_length=256)


class _Review(_Base):
    versao: int
    revisor: str = Field(max_length=200)
    data: str | None = Field(default=None, max_length=32)
    nota: str | None = Field(default=None, max_length=1000)


class _Process(_Base):
    processo: str = Field(max_length=200)
    observacoes: int = Field(ge=0)


class ReportRule(_Base):
    id: str
    titulo: str = Field(max_length=300)
    versao_pacote: int = Field(ge=1, le=4_294_967_295)
    status: str = Field(max_length=32)
    gravidade: str = Field(max_length=16)
    confianca: str = Field(max_length=16)
    tecnicas: list[str] = Field(default_factory=list, max_length=64)
    observacoes: int = Field(ge=0)
    hosts_distintos: int = Field(ge=0)
    obs_por_host_dia: float | None = Field(default=None, ge=0)
    por_dia: dict[str, int] = Field(default_factory=dict, max_length=90)
    por_host: dict[str, int] = Field(default_factory=dict)
    versao_observada: int | str | None = None
    processos_top: list[_Process] = Field(default_factory=list, max_length=20)
    processos_amostra: bool = False
    laboratorio: _Lab | None = None
    revisao: _Review | None = None
    ja_promovida: bool = False
    promocao: _Promotion

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not behavior.valid_rule_id(value):
            raise ValueError("id: OEDR-BHV-NNNN")
        return value


class _Window(_Base):
    desde: str = Field(max_length=32)
    ate: str = Field(max_length=32)
    dias: float = Field(ge=0)


class _Hosts(_Base):
    selecionados: int = Field(ge=0)
    saudaveis_em_sombra: int = Field(ge=0)
    host_dias: float = Field(ge=0)


class _Origin(_Base):
    # Written by the platform's own measurement (``shadow_measure.origin``); ``medir.py`` writes no ``origem``.
    gerador: Literal["plataforma"]
    gerado_em: str | None = Field(default=None, max_length=32)
    criterios: str | None = Field(default=None, max_length=200)
    catalogo_regras: str | None = Field(default=None, max_length=200)
    laboratorio_anexado: int = Field(default=0, ge=0)
    revisoes_anexadas: int = Field(default=0, ge=0)


class Report(_Base):
    formato: Literal[1]
    tipo: Literal["medicao-sombra"]
    plataforma: Literal["linux", "windows"]
    janela: _Window
    pacote_referencia: str | None = Field(default=None, max_length=96)
    dados_completos: bool
    hosts: _Hosts
    regras: list[ReportRule] = Field(max_length=MAX_RULES)
    criterios: dict[str, Any] = Field(default_factory=dict)
    recusas_globais: list[str] = Field(default_factory=list, max_length=64)
    promovidas_na_proposta: list[str] = Field(default_factory=list, max_length=MAX_RULES)
    proposta: dict[str, Any] | None = None
    origem: _Origin | None = None

    @field_validator("formato", mode="before")
    @classmethod
    def _formato(cls, value: Any) -> Any:
        if type(value) is not int:  # no true or 1.0
            raise ValueError("formato must be the integer 1")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> "Report":
        ids = [r.id for r in self.regras]
        if len(set(ids)) != len(ids):
            raise ValueError("regras: repeated id")
        eligible = [r for r in self.regras if r.promocao.elegivel]
        if sorted(self.promovidas_na_proposta) != sorted(r.id for r in eligible):
            raise ValueError("promovidas_na_proposta differs from the eligible rules")
        for r in eligible:
            if r.promocao.motivos_recusa or r.ja_promovida:
                raise ValueError(f"{r.id}: eligible with a refusal reason or already promoted")
        if eligible and self.recusas_globais:
            raise ValueError("eligible rules despite a global refusal")
        if (self.proposta is None) != (not eligible):
            raise ValueError("proposta must exist exactly when some rule is eligible")
        if self.proposta is not None:
            try:
                chunk = behavior.Behavior.model_validate(self.proposta).model_dump(mode="json")
            except ValidationError as exc:
                raise ValueError(f"proposta is not a valid behavior chunk: {exc.errors()[0]['msg']}") from exc
            pinned = behavior.promoted(chunk)
            for r in eligible:
                if pinned.get(r.id) != r.versao_pacote:
                    raise ValueError(f"proposta: {r.id} is not pinned to alert in v{r.versao_pacote}")
        return self


def report_sha256(text: str) -> str:
    """The hash the audit trail records: of the exact file the operator imported (``sha256sum sombra.json``)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_report(text: str) -> Report:
    raw = text.encode("utf-8")
    if len(raw) > MAX_REPORT_BYTES:
        raise PromotionError(f"o relatório passa de {MAX_REPORT_BYTES // (1024 * 1024)} MiB")
    if not raw.strip():
        raise PromotionError("o relatório está vazio")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise PromotionError(f"não é JSON válido: {exc}") from exc
    if isinstance(data, dict) and "v" in data and "mode" in data and "regras" not in data:
        raise PromotionError(
            "isto é a proposta-politica-behavior.json, sem evidência: importe o sombra.json da mesma medição "
            "(traz por regra as observações, os hosts, o falso positivo e o critério)"
        )
    if not isinstance(data, dict) or data.get("tipo") != "medicao-sombra":
        raise PromotionError("não é o sombra.json do medir.py (tipo medicao-sombra)")
    try:
        report = Report.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"]) or "relatório"
        raise PromotionError(f"sombra.json inválido em {where}: {first['msg']}") from exc
    laxer = laxer_criteria(report.criterios)
    if laxer:
        raise PromotionError(
            "os critérios com que o relatório foi medido são mais frouxos que os da plataforma (ou não se comparam "
            "a eles); meça de novo com os critérios padrão ou mais estritos: " + "; ".join(laxer)
        )
    return report


def _parse_day(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _rule_view(r: ReportRule) -> dict[str, Any]:
    hosts = sorted(r.por_host.items(), key=lambda kv: (-kv[1], kv[0]))
    return {
        "id": r.id,
        "title": r.titulo,
        "version": r.versao_pacote,
        "status": r.status,
        "severity": r.gravidade,
        "confidence": r.confianca,
        "techniques": r.tecnicas,
        "observations": r.observacoes,
        "distinct_hosts": r.hosts_distintos,
        "obs_per_host_day": r.obs_por_host_dia,
        "per_day": r.por_dia,
        "top_hosts": [{"host": h[:64], "observations": n} for h, n in hosts[:MAX_TOP_HOSTS]],
        "version_observed": r.versao_observada,
        "top_processes": [p.model_dump() for p in r.processos_top[:5]],
        "processes_sampled": r.processos_amostra,
        "laboratory": r.laboratorio.model_dump() if r.laboratorio else None,
        "review": r.revisao.model_dump() if r.revisao else None,
        "already_promoted": r.ja_promovida,
        "proposed": r.promocao.elegivel,
        "refusal_reasons": r.promocao.motivos_recusa,
    }


def evaluate(
    report: Report,
    current: dict[str, Any],
    observed_versions: dict[str, int] | None,
    packs: Counter[str],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Each rule of the report with the platform checks. ``current`` is the ``behavior`` section the promotion
    starts from, ``observed_versions`` the rule version the tenant's devices last reported per rule (``None``: the
    data lake did not answer) and ``packs`` the rule packs the devices report (``<behavior pack>``)."""
    now = now or datetime.now(UTC)
    rules = current.get("rules") or {}
    disabled = set(current.get("disabled_rules") or [])
    global_blockers: list[str] = []
    warnings: list[str] = []
    if current.get("mode", "off") == "off":
        global_blockers.append(
            "o motor comportamental está desligado nesta política (modo off): ligue a sombra antes de promover"
        )
    if report.plataforma == "windows":
        warnings.append(
            "medição do Windows: o agente Windows ainda não recebe o chunk behavior nem emite alerta L2; a promoção "
            "só vale para os agentes que anunciam a v2"
        )
    if report.pacote_referencia is None:
        warnings.append("o relatório não diz o pacote de regras medido")
    elif packs and report.pacote_referencia not in packs:
        warnings.append(
            f"nenhum dispositivo informa o pacote medido ({report.pacote_referencia}); a versão das regras pode ter "
            "mudado desde a medição"
        )
    ended = _parse_day(report.janela.ate)
    if ended is not None and (now - ended).days > STALE_DAYS:
        warnings.append(f"a medição terminou há {(now - ended).days} dias")
    if observed_versions is None:
        warnings.append("o Data Lake não respondeu: a versão das regras em uso não pôde ser conferida")
    out = []
    for r in report.regras:
        view = _rule_view(r)
        override = rules.get(r.id)
        blockers: list[str] = []
        notes: list[str] = []
        if r.promocao.elegivel:
            blockers += global_blockers
            seen = (observed_versions or {}).get(r.id)
            if seen is not None and seen != r.versao_pacote:
                blockers.append(
                    f"a frota informa a regra na v{seen} (última observação) e a proposta é da v{r.versao_pacote}: "
                    "meça de novo com o pacote em uso"
                )
            elif seen is None and observed_versions is not None:
                notes.append(
                    f"sem observação recente da regra: a plataforma não confere a versão (proposta: "
                    f"v{r.versao_pacote}; o agente só aplica o alerta na mesma versão do pacote)"
                )
            if r.id in disabled:
                blockers.append("a regra está no kill-switch (regras desligadas) desta política")
            if isinstance(override, dict) and override.get("mode") == "alert":
                if override.get("version") == r.versao_pacote:
                    blockers.append(f"a regra já está em alerta na v{r.versao_pacote} nesta política")
                else:
                    notes.append(
                        f"a regra está em alerta na v{override.get('version')}: passa para a v{r.versao_pacote}"
                        + (" e perde a permissão de resposta da versão anterior" if override.get("response") else "")
                    )
        view["platform_version"] = (observed_versions or {}).get(r.id)
        view["current"] = override
        view["disabled"] = r.id in disabled
        view["blockers"] = blockers
        view["notes"] = notes
        view["acceptable"] = r.promocao.elegivel and not blockers
        out.append(view)
    out.sort(key=lambda v: (not v["proposed"], -v["observations"], v["id"]))
    return {
        "format": report.formato,
        # "plataforma": generated by the console ("Gerar proposta a partir da sombra"); "arquivo": a sombra.json
        "origin": "plataforma" if report.origem is not None else "arquivo",
        "platform": report.plataforma,
        "window": report.janela.model_dump(),
        "reference_pack": report.pacote_referencia,
        "complete": report.dados_completos,
        "hosts": report.hosts.model_dump(),
        "criteria": report.criterios,
        "global_refusals": report.recusas_globais,
        "proposed": report.promovidas_na_proposta,
        "packs": dict(packs.most_common(10)),
        "global_blockers": global_blockers,
        "warnings": warnings,
        "rules": out,
    }


def build(base_content: dict[str, Any], accepted: dict[str, int]) -> dict[str, Any]:
    """``base_content`` with ``behavior.rules.<id> = {"mode": "alert", "version": N}`` for each accepted rule (the
    rest of the policy, the engine mode and the kill-switch included, stays as it is)."""
    content = copy.deepcopy(base_content)
    section = dict(content.get("behavior") or behavior.default())
    rules = dict(section.get("rules") or {})
    for rule_id, version in sorted(accepted.items()):
        rules[rule_id] = {"mode": "alert", "version": version}
    section["rules"] = rules
    content["behavior"] = section
    return content


def rules_diff(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    """What changes in ``behavior.rules``, rule by rule (``before``/``after`` the override or ``None``)."""
    old = (before.get("behavior") or {}).get("rules") or {}
    new = (after.get("behavior") or {}).get("rules") or {}
    return [
        {"rule": r, "before": old.get(r), "after": new.get(r)}
        for r in sorted(set(old) | set(new))
        if old.get(r) != new.get(r)
    ]


def _alerts(section: Any) -> set[tuple[str, int]]:
    rules = section.get("rules") if isinstance(section, dict) else None
    if not isinstance(rules, dict):
        return set()
    return {
        (r, o["version"])
        for r, o in rules.items()
        if isinstance(o, dict) and o.get("mode") == "alert" and isinstance(o.get("version"), int)
    }


def elevations(trusted: list[Any], in_force: Any, after: Any) -> list[str]:
    """What the ``behavior`` section ``after`` raises that only the promotion may raise, one line per rule; empty when
    nothing. ``trusted`` are the sections a rule's ``alert`` may come from (the published content and the latest
    version not rejected), ``in_force`` the published one (or the base policy's, while this one has none).

    * a rule in ``alert`` in a version none of ``trusted`` has it in alert: from absent/off/shadow, or to a version of
      the rule never promoted (the promotion pins the version the shadow measured);
    * a rule with a response permission not in alert in that same version in ``in_force``: the permission follows a
      promotion that is in force, never one in the same step."""
    allowed: set[tuple[str, int]] = set().union(*(_alerts(s) for s in trusted))
    promoted_now = _alerts(in_force)
    out: list[str] = []
    for rule, version in sorted(_alerts(after) - allowed):
        out.append(f"{rule}: alert in v{version} (the policy does not have it in alert in this version)")
    rules = after.get("rules") if isinstance(after, dict) else None
    for rule, o in sorted((rules or {}).items()):
        if isinstance(o, dict) and o.get("response") and (rule, o.get("version")) not in promoted_now:
            out.append(
                f"{rule}: response permission in v{o.get('version')} (the rule is not in alert in this version in "
                "the published content)"
            )
    return out


def without_promotions(content: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """``content`` with nothing that only a promotion may grant, and what was taken out (one entry per rule).

    For a copy of a policy (``routes_policies.create_policy`` with ``clone_from``): a promotion is the shadow evidence
    measured on the devices of ONE policy plus an audited decision, and neither follows the copy to other devices. A
    rule in ``alert`` goes back to ``shadow`` in the same version (it keeps being measured, so the copy can be
    promoted on its own evidence), its response permission is dropped, and the engine-wide response latch goes back
    to off and dry-run. The engine mode, the kill-switch, ``off``/``shadow`` overrides and the rest of the policy
    are copied as they are. Lowering is always free (``elevations``), so the result never needs a promotion."""
    out = copy.deepcopy(content)
    section = out.get("behavior")
    if not isinstance(section, dict):
        return out, []
    demoted: list[dict[str, Any]] = []
    rules = section.get("rules")
    if isinstance(rules, dict):
        for rule in sorted(rules):
            o = rules[rule]
            if not isinstance(o, dict):
                continue
            had_response = bool(o.get("response"))
            if o.get("mode") != "alert" and not had_response:
                continue
            demoted.append({"rule": rule, "version": o.get("version"), "from": o.get("mode"), "response": had_response})
            kept = {k: v for k, v in o.items() if k != "response"}
            if kept.get("mode") == "alert":
                kept["mode"] = "shadow"
            rules[rule] = kept
    latch = section.get("response")
    if isinstance(latch, dict) and (latch.get("enabled") or latch.get("dry_run") is False):
        section["response"] = {**latch, "enabled": False, "dry_run": True}
        demoted.append({"rule": None, "version": None, "from": "response_latch", "response": True})
    return out, demoted
