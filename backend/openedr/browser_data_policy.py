"""Política do navegador e dados da governança de IA (fase 4A): esquema estrito, decisão e cobertura. Puro, sem E/S.

Contrato do agente ``docs/contratos/navegador-rede-dados.md`` (segark-edr-agent, branch ``feat/governanca-ia-4a``) §2,
§3, §5 e §6. A extensão gerenciada (``extensions/navegador-ia/``) aplica o mesmo documento no navegador; este módulo
recusa o que ela recusaria e a simulação decide como ela decide.

* :func:`validate` — o documento ``openedr.browser-data-policy/v1`` inteiro. Campo desconhecido, enumeração
  desconhecida, limite fora da faixa ou padrão fora do subconjunto seguro (:mod:`openedr.browser_regex`) recusam **a
  política inteira**. Aceita exatamente o que a extensão aceita: os casos de
  ``extensions/navegador-ia/testes/vetores/politica.json`` rodam nos dois lados.
* :func:`decide` — a ordem do §3: ``mode = off``; app bloqueado (DNR); regras que casam (todos os seletores presentes);
  maior especificidade (``classifiers`` 8, ``apps`` 4, ``account`` 2, ``actions`` 1, ``direction`` 1), empate pela mais
  restritiva e depois pela ordem do documento; sem regra, ``defaults.detected`` ou ``defaults.clean``; os casos sem
  suporte (§5) somam a mais restritiva; na saída o efeito é no máximo ``warn``; ``audit`` vira ``would_*``.
* :func:`coverage_state` — o estado de cobertura de uma instalação (§6). Lacuna é sempre "sem cobertura", **nunca**
  bloqueio: nenhum estado de cobertura é uma decisão.

A política do navegador é um canal próprio, coerente com a v2 (``ai_governance_policy``) mas fora do chunk
``app_control``: o esquema da v2 é estrito e um campo ``browser`` faria todo agente da 3A recusar a política inteira.
"""

import re
from dataclasses import dataclass
from typing import Any

from openedr import browser_regex

SCHEMA = "openedr.browser-data-policy/v1"
EVENT_SCHEMA = "openedr.browser-data-event/v1"
MODES = ("off", "audit", "enforce")
DECISIONS = ("allow", "report", "warn", "mask", "block")  # ordem de restrição (§3)
_RANK = {d: i for i, d in enumerate(DECISIONS)}
ACCOUNTS = ("corporate", "personal", "unknown")
DIRECTIONS = ("input", "output")
ACTIONS = ("type", "paste", "submit", "attach", "response_stream")
BUILTIN_CLASSIFIERS = ("cpf", "cnpj", "card", "secret_key", "private_key", "jwt", "email")
UNSUPPORTED = ("format", "size", "language", "stream")
TEXT_FILES = ("txt", "csv", "json", "md", "log")
# Pesos dos seletores (§3): a especificidade é a soma dos presentes.
WEIGHTS = {"classifiers": 8, "apps": 4, "account": 2, "actions": 1, "direction": 1}
MAX_POLICY_BYTES = 256 * 1024
MAX_REV = 64
MAX_DOMAINS = 64
MAX_CUSTOM_APPS = 64
MAX_HOSTS = 16
MAX_SELECTOR = 256
MAX_BLOCKED = 64
MAX_CUSTOM_CLASSIFIERS = 32
MAX_PATTERN = 256
MAX_KEYWORD_LISTS = 32
MAX_TERMS = 64
MAX_TERM = 128
MAX_RULES = 256
MAX_MESSAGE = 512
TEXT_BYTES = (1024, 1024 * 1024)
FILE_BYTES = (1024, 16 * 1024 * 1024)
DEFAULT_LIMITS = {"maxTextBytes": 65536, "maxFileBytes": 1048576}
HEARTBEAT_S = (60, 3600)
DEFAULT_HEARTBEAT_S = 300
# Navegadores suportados (§6): Chrome e Edge a partir da 121 (regras dinâmicas seguras do DNR).
SUPPORTED_BROWSERS = ("chrome", "edge")
MIN_BROWSER_MAJOR = 121

_TOKEN = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_CATEGORY = re.compile(r"^ai_[a-z0-9_]{1,60}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_IPV4 = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$", re.ASCII)
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FLAGS = frozenset("imsu")


class PolicyError(ValueError):
    """A política foi recusada; ``path`` aponta o campo (``rules[2].decision``)."""

    def __init__(self, path: str, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message


@dataclass(frozen=True)
class Policy:
    rev: str
    mode: str
    document: dict[str, Any]
    classifier_ids: tuple[str, ...]
    app_ids: tuple[str, ...]

    @property
    def rules(self) -> list[dict[str, Any]]:
        return self.document.get("rules", [])


def _obj(value: Any, path: str, allowed: tuple[str, ...], required: tuple[str, ...] = ()) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PolicyError(path, "deve ser um objeto")
    for key in value:
        if key not in allowed:
            raise PolicyError(f"{path}.{key}" if path != "$" else key, "campo desconhecido")
    for key in required:
        if key not in value:
            raise PolicyError(f"{path}.{key}" if path != "$" else key, "obrigatório")
    return value


def _list(value: Any, path: str, limit: int, min_len: int = 0) -> list[Any]:
    if not isinstance(value, list):
        raise PolicyError(path, "deve ser uma lista")
    if len(value) > limit:
        raise PolicyError(path, f"no máximo {limit} itens")
    if len(value) < min_len:
        raise PolicyError(path, f"pelo menos {min_len} item")
    return value


def _text(value: Any, path: str, limit: int, min_len: int = 1) -> str:
    if not isinstance(value, str):
        raise PolicyError(path, "deve ser texto")
    if not min_len <= len(value) <= limit:
        raise PolicyError(path, f"de {min_len} a {limit} caracteres")
    if any(ord(c) < 32 for c in value):
        raise PolicyError(path, "caractere de controle")
    return value


def _token(value: Any, path: str) -> str:
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise PolicyError(path, "identificador inválido ([A-Za-z0-9_.:-], até 64)")
    return value


def _enum(value: Any, path: str, options: tuple[str, ...]) -> str:
    if value not in options:
        raise PolicyError(path, f"deve ser um de: {', '.join(options)}")
    return str(value)


def _int(value: Any, path: str, low: int, high: int) -> int:
    if isinstance(value, float) and value.is_integer():
        value = int(value)  # ``1024.0`` e ``1024`` são o mesmo número para a extensão
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise PolicyError(path, f"inteiro de {low} a {high}")
    return value


def _unique(items: list[str], path: str) -> None:
    seen: set[str] = set()
    for i, item in enumerate(items):
        if item in seen:
            raise PolicyError(f"{path}[{i}]", f"repetido: {item}")
        seen.add(item)


def valid_host(host: str) -> bool:
    """Host sem esquema, caminho nem porta: domínio em minúsculas ou IPv4 (``127.0.0.1`` no laboratório)."""
    if _IPV4.fullmatch(host):
        return True
    if host == "localhost":
        return True
    labels = host.split(".")
    return len(host) <= 253 and len(labels) >= 2 and all(_HOST_LABEL.fullmatch(lbl) for lbl in labels)


def _pattern(value: Any, path: str, flags: str) -> str:
    pattern = _text(value, path, MAX_PATTERN)
    reason = browser_regex.unsafe_reason(pattern, flags)
    if reason is not None:
        raise PolicyError(path, reason)
    return pattern


def validate(document: Any) -> Policy:
    """O documento inteiro (§2). Qualquer recusa é da política inteira."""
    doc = _obj(
        document,
        "$",
        (
            "schema",
            "rev",
            "mode",
            "corporateDomains",
            "apps",
            "classifiers",
            "rules",
            "defaults",
            "unsupported",
            "limits",
            "conversationCapture",
        ),
        ("schema", "rev", "mode", "defaults", "unsupported"),
    )
    if doc["schema"] != SCHEMA:
        raise PolicyError("schema", f"deve ser {SCHEMA}")
    rev = _text(doc["rev"], "rev", MAX_REV)
    if not _TOKEN.fullmatch(rev):
        raise PolicyError("rev", "identificador inválido ([A-Za-z0-9_.:-], até 64)")
    mode = _enum(doc["mode"], "mode", MODES)

    domains = _list(doc.get("corporateDomains", []), "corporateDomains", MAX_DOMAINS)
    for i, d in enumerate(domains):
        if not isinstance(d, str) or not _DOMAIN.fullmatch(d):
            raise PolicyError(f"corporateDomains[{i}]", "domínio em minúsculas")
    _unique(domains, "corporateDomains")

    app_ids: list[str] = []
    apps = _obj(doc.get("apps", {}), "apps", ("custom", "blocked"))
    for i, app in enumerate(_list(apps.get("custom", []), "apps.custom", MAX_CUSTOM_APPS)):
        p = f"apps.custom[{i}]"
        _obj(
            app,
            p,
            (
                "id",
                "name",
                "hosts",
                "category",
                "accountSelector",
                "composerSelector",
                "sendSelector",
                "responseSelector",
            ),
            ("id", "name", "hosts"),
        )
        if "category" in app and not (isinstance(app["category"], str) and _CATEGORY.fullmatch(app["category"])):
            raise PolicyError(f"{p}.category", "categoria de IA do catálogo (ai_*)")
        app_ids.append(_token(app["id"], f"{p}.id"))
        _text(app["name"], f"{p}.name", 128)
        hosts = _list(app["hosts"], f"{p}.hosts", MAX_HOSTS, 1)
        for j, h in enumerate(hosts):
            if not isinstance(h, str) or not valid_host(h):
                raise PolicyError(f"{p}.hosts[{j}]", "host sem esquema, caminho nem porta, em minúsculas")
        _unique(hosts, f"{p}.hosts")
        for key in ("accountSelector", "composerSelector", "sendSelector", "responseSelector"):
            if key in app:
                _text(app[key], f"{p}.{key}", MAX_SELECTOR)
    _unique(app_ids, "apps.custom")
    blocked = _list(apps.get("blocked", []), "apps.blocked", MAX_BLOCKED)
    for i, b in enumerate(blocked):
        _token(b, f"apps.blocked[{i}]")
    _unique(blocked, "apps.blocked")

    classifier_ids: list[str] = []
    # sem a seção, a extensão usa todos os embutidos; com ela, só o que a seção declara
    cls = _obj(
        doc.get("classifiers", {"builtin": list(BUILTIN_CLASSIFIERS)}),
        "classifiers",
        ("builtin", "custom", "keywords"),
    )
    builtin = _list(cls.get("builtin", []), "classifiers.builtin", len(BUILTIN_CLASSIFIERS))
    for i, b in enumerate(builtin):
        classifier_ids.append(_enum(b, f"classifiers.builtin[{i}]", BUILTIN_CLASSIFIERS))
    for i, c in enumerate(_list(cls.get("custom", []), "classifiers.custom", MAX_CUSTOM_CLASSIFIERS)):
        p = f"classifiers.custom[{i}]"
        _obj(c, p, ("id", "label", "pattern", "flags"), ("id", "label", "pattern"))
        classifier_ids.append(_token(c["id"], f"{p}.id"))
        _text(c["label"], f"{p}.label", 64)
        flags = c.get("flags", "")
        if not isinstance(flags, str) or len(flags) > 4 or not set(flags) <= _FLAGS or len(set(flags)) != len(flags):
            raise PolicyError(f"{p}.flags", "subconjunto de i, m, s, u")
        _pattern(c["pattern"], f"{p}.pattern", flags)
    for i, k in enumerate(_list(cls.get("keywords", []), "classifiers.keywords", MAX_KEYWORD_LISTS)):
        p = f"classifiers.keywords[{i}]"
        _obj(k, p, ("id", "terms"), ("id", "terms"))
        classifier_ids.append(_token(k["id"], f"{p}.id"))
        for j, t in enumerate(_list(k["terms"], f"{p}.terms", MAX_TERMS, 1)):
            _text(t, f"{p}.terms[{j}]", MAX_TERM)
    _unique(classifier_ids, "classifiers")

    rule_ids: list[str] = []
    for i, rule in enumerate(_list(doc.get("rules", []), "rules", MAX_RULES)):
        p = f"rules[{i}]"
        _obj(
            rule,
            p,
            ("id", "decision", "apps", "account", "direction", "actions", "classifiers", "message"),
            ("id", "decision"),
        )
        rule_ids.append(_token(rule["id"], f"{p}.id"))
        _enum(rule["decision"], f"{p}.decision", DECISIONS)
        if "apps" in rule:
            items = _list(rule["apps"], f"{p}.apps", MAX_CUSTOM_APPS + 256, 1)
            for j, a in enumerate(items):
                _token(a, f"{p}.apps[{j}]")
            _unique(items, f"{p}.apps")
        if "account" in rule:
            items = _list(rule["account"], f"{p}.account", len(ACCOUNTS), 1)
            for j, a in enumerate(items):
                _enum(a, f"{p}.account[{j}]", ACCOUNTS)
            _unique(items, f"{p}.account")
        if "direction" in rule:
            _enum(rule["direction"], f"{p}.direction", DIRECTIONS)
        if "actions" in rule:
            items = _list(rule["actions"], f"{p}.actions", len(ACTIONS), 1)
            for j, a in enumerate(items):
                _enum(a, f"{p}.actions[{j}]", ACTIONS)
            _unique(items, f"{p}.actions")
        if "classifiers" in rule:
            items = _list(rule["classifiers"], f"{p}.classifiers", len(classifier_ids) or 1, 1)
            for j, c in enumerate(items):
                if c not in classifier_ids:
                    raise PolicyError(f"{p}.classifiers[{j}]", f"classificador não declarado: {c}")
            _unique(items, f"{p}.classifiers")
        if "message" in rule:
            _text(rule["message"], f"{p}.message", MAX_MESSAGE)
    _unique(rule_ids, "rules")

    defaults = _obj(doc["defaults"], "defaults", ("detected", "clean"), ("detected", "clean"))
    for key in ("detected", "clean"):
        _enum(defaults[key], f"defaults.{key}", DECISIONS)
    unsupported = _obj(doc["unsupported"], "unsupported", UNSUPPORTED, UNSUPPORTED)
    for key in UNSUPPORTED:
        _enum(unsupported[key], f"unsupported.{key}", DECISIONS)
    limits = _obj(doc.get("limits", {}), "limits", ("maxTextBytes", "maxFileBytes"))
    if "maxTextBytes" in limits:
        limits["maxTextBytes"] = _int(limits["maxTextBytes"], "limits.maxTextBytes", *TEXT_BYTES)
    if "maxFileBytes" in limits:
        limits["maxFileBytes"] = _int(limits["maxFileBytes"], "limits.maxFileBytes", *FILE_BYTES)
    if "conversationCapture" in doc:
        validate_capture(doc["conversationCapture"])
    return Policy(rev=rev, mode=mode, document=doc, classifier_ids=tuple(classifier_ids), app_ids=tuple(app_ids))


CAPTURE_MODES = ("off", "metadata", "full")  # os modos do agente (conversas-ia.md §4)


def validate_capture(value: Any) -> None:
    """``conversationCapture`` da política gerenciada (investigação de conversas §5): a forma já resolvida para o
    grupo que a extensão lê (``src/nucleo/politica.js``, ``validarCaptura``)."""
    c = "conversationCapture"
    v = _obj(value, c, ("mode", "maxContentBytes", "rev", "accounts"), ("mode", "rev"))
    _enum(v["mode"], f"{c}.mode", CAPTURE_MODES)
    if "maxContentBytes" in v:
        v["maxContentBytes"] = _int(v["maxContentBytes"], f"{c}.maxContentBytes", 1024, 65536)
    if not isinstance(v["rev"], str) or not _TOKEN.fullmatch(v["rev"]):
        raise PolicyError(f"{c}.rev", "token inválido")
    seen = []
    for i, a in enumerate(_list(v.get("accounts", []), f"{c}.accounts", 256)):
        a = _obj(a, f"{c}.accounts[{i}]", ("sha256", "mode"), ("sha256", "mode"))
        if not isinstance(a["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", a["sha256"]):
            raise PolicyError(f"{c}.accounts[{i}].sha256", "SHA-256 em hexadecimal minúsculo")
        _enum(a["mode"], f"{c}.accounts[{i}].mode", CAPTURE_MODES)
        seen.append(a["sha256"])
    _unique(seen, f"{c}.accounts")


def limits(policy: Policy) -> dict[str, int]:
    return {**DEFAULT_LIMITS, **policy.document.get("limits", {})}


def specificity(rule: dict[str, Any]) -> int:
    return sum(w for key, w in WEIGHTS.items() if key in rule)


def _matches(rule: dict[str, Any], ctx: dict[str, Any]) -> bool:
    detected = {c for c, n in (ctx.get("detections") or {}).items() if n > 0}
    if "apps" in rule and ctx.get("app") not in rule["apps"]:
        return False
    if "account" in rule and ctx.get("account", "unknown") not in rule["account"]:
        return False
    if "direction" in rule and ctx.get("direction") != rule["direction"]:
        return False
    if "actions" in rule and ctx.get("action") not in rule["actions"]:
        return False
    return not ("classifiers" in rule and not detected & set(rule["classifiers"]))


def decide(policy: Policy, ctx: dict[str, Any]) -> dict[str, Any]:
    """Decisão de uma ação (§3). ``ctx``: ``app``, ``account`` (``corporate``/``personal``/``unknown``),
    ``direction``, ``action``, ``detections`` (classificador → contagem), ``unsupported`` (``format``/``size``/
    ``language`` ou nada) e ``fileExt`` (anexo). Devolve ``decision``, ``effective``, ``reason``, ``ruleId``,
    ``unsupported``, ``specificity`` e as regras que casaram."""
    doc = policy.document
    detected = any(n > 0 for n in (ctx.get("detections") or {}).values())
    base = {"ruleId": None, "specificity": None, "matched": [], "unsupported": ctx.get("unsupported")}
    if policy.mode == "off":
        return {**base, "decision": "allow", "effective": "allow", "reason": "mode_off"}
    if ctx.get("action") == "navigate" or ctx.get("app") in doc.get("apps", {}).get("blocked", []):
        effective = "would_block" if policy.mode == "audit" else "block"
        return {**base, "decision": "block", "effective": effective, "reason": "app_blocked"}
    matched = [(i, r) for i, r in enumerate(doc.get("rules", [])) if _matches(r, ctx)]  # ordem do documento
    winner: tuple[int, dict[str, Any]] | None = None
    for i, rule in matched:
        if winner is None:
            winner = (i, rule)
            continue
        cur = winner[1]
        s, cs = specificity(rule), specificity(cur)
        if s > cs or (s == cs and _RANK[rule["decision"]] > _RANK[cur["decision"]]):
            winner = (i, rule)
    if winner is not None:
        decision, reason, rule_id = winner[1]["decision"], "rule", winner[1]["id"]
        spec = specificity(winner[1])
    else:
        decision = doc["defaults"]["detected" if detected else "clean"]
        reason, rule_id, spec = ("default_detected" if detected else "default_clean"), None, None
    unsupported = ctx.get("unsupported")
    # Mascarar um anexo só vale para texto (§3.1): outro formato cai em unsupported.format.
    if (
        ctx.get("action") == "attach"
        and decision == "mask"
        and ctx.get("fileExt")
        and ctx.get("fileExt") not in TEXT_FILES
    ):
        unsupported = "format"
    if unsupported in ("format", "size", "language"):
        extra = doc["unsupported"][unsupported]
        if _RANK[extra] > _RANK[decision]:
            decision, reason = extra, "unsupported"
    effective = decision
    if ctx.get("direction") == "output":
        # Trecho já entregue numa resposta em fluxo não pode ser contado como bloqueado: no máximo um aviso.
        if decision in ("mask", "block"):
            unsupported = "stream"
            stream = doc["unsupported"]["stream"]
            effective = "warn" if _RANK[stream] >= _RANK["warn"] else "report"
            reason = "stream_report_only"
    elif ctx.get("action") == "type" and decision in ("mask", "block"):
        effective = "warn"  # aviso na digitação; o envio é decidido no submit
    if policy.mode == "audit" and effective in ("warn", "mask", "block"):
        effective = f"would_{effective}"
    return {
        **base,
        "decision": decision,
        "effective": effective,
        "reason": reason,
        "ruleId": rule_id,
        "specificity": spec,
        "unsupported": unsupported,
        "matched": [r["id"] for _, r in matched],
    }


# ----------------------------------------------------------------------------- cobertura (§6)

COVERAGE_STATES = (
    "covered",
    "audit_only",
    "policy_stale",
    "unmanaged_profile",
    "policy_invalid",
    "extension_inactive",
    "unsupported_browser",
    "mode_off",
    "no_extension",
)
# Estados em que o canal não decide nada: o console mostra "sem cobertura", nunca "bloqueado".
NO_COVERAGE = frozenset(
    {"unmanaged_profile", "policy_invalid", "extension_inactive", "unsupported_browser", "mode_off", "no_extension"}
)
# O que a extensão pode relatar. ``policy_stale`` (0.7.0): recebeu uma política inválida e segue com a última válida.
REPORTED_STATES = (
    "covered",
    "audit_only",
    "policy_stale",
    "unmanaged_profile",
    "policy_invalid",
    "unsupported_browser",
    "mode_off",
)

# Onde a extensão roda: os hosts do ``manifest.json`` dela (``extensions/navegador-ia/catalogo.json``; um teste
# compara).
# App próprio fora daqui pode ser bloqueado pela rede do navegador, mas nada do que se faz nele é lido.
EXTENSION_HOSTS = frozenset(
    {
        "aistudio.google.com",
        "app.devin.ai",
        "arena.ai",
        "blackbox.ai",
        "bolt.new",
        "character.ai",
        "chat.deepseek.com",
        "chat.groq.com",
        "chat.mistral.ai",
        "chat.openai.com",
        "chat.qwen.ai",
        "chat.z.ai",
        "chatgpt.com",
        "claude.ai",
        "console.anthropic.com",
        "copilot.com",
        "copilot.microsoft.com",
        "copilotstudio.microsoft.com",
        "doubao.com",
        "duck.ai",
        "gemini.google.com",
        "genspark.ai",
        "grok.com",
        "jules.google.com",
        "kimi.com",
        "lmarena.ai",
        "lovable.dev",
        "m365.cloud.microsoft",
        "manus.im",
        "meta.ai",
        "notebook.google.com",
        "notebooklm.google.com",
        "openrouter.ai",
        "perplexity.ai",
        "phind.com",
        "pi.ai",
        "platform.claude.com",
        "platform.openai.com",
        "poe.com",
        "v0.app",
        "venice.ai",
        "web.chatboxai.app",
        "you.com",
    }
)
# Dos apps do catálogo, quantos têm seletor conferido para ler a conta e a resposta (0: não são lidas).
CATALOG_APPS = 38
CATALOG_ACCOUNT_APPS = 0
CATALOG_RESPONSE_APPS = 0


def host_readable(host: str) -> bool:
    return any(host == h or host.endswith(f".{h}") for h in EXTENSION_HOSTS)


def custom_app_reach(app: dict[str, Any]) -> dict[str, Any]:
    """O que a extensão alcança num app próprio: ``all``, ``some`` ou ``none`` dos hosts dele são lidos, e se a conta e
    a resposta têm seletor na política."""
    readable = [h for h in app["hosts"] if host_readable(h)]
    return {
        "reads": "all" if len(readable) == len(app["hosts"]) else "some" if readable else "none",
        "account": bool(readable) and bool(app.get("accountSelector")),
        "response": bool(readable) and bool(app.get("responseSelector")),
    }


def browser_supported(name: str | None, version: str | None) -> bool:
    if name not in SUPPORTED_BROWSERS:
        return False
    major = (version or "").split(".", 1)[0]
    return major.isdigit() and int(major) >= MIN_BROWSER_MAJOR


def coverage_state(
    *,
    last_seen: int | None,
    now: int,
    heartbeat_s: int | None,
    reported: str | None,
    managed: bool,
    browser: str | None,
    version: str | None,
    mode: str | None,
) -> str:
    """O estado de uma instalação. Batimento mais velho que 3 × ``heartbeatS``: ``extension_inactive``, qualquer que
    tenha sido o último estado relatado (uma extensão desligada não relata que foi desligada)."""
    hb = heartbeat_s if heartbeat_s and HEARTBEAT_S[0] <= heartbeat_s <= HEARTBEAT_S[1] else DEFAULT_HEARTBEAT_S
    if last_seen is None or now - last_seen > 3 * hb:
        return "extension_inactive"
    if not browser_supported(browser, version):
        return "unsupported_browser"
    if not managed or reported == "unmanaged_profile":
        return "unmanaged_profile"
    if reported == "unsupported_browser":
        return "unsupported_browser"
    if reported == "policy_invalid":
        return "policy_invalid"
    if mode == "off" or reported == "mode_off":
        return "mode_off"
    if reported == "policy_stale":
        return "policy_stale"
    if mode == "audit" or reported == "audit_only":
        return "audit_only"
    return "covered"
