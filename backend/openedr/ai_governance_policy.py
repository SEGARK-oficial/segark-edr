"""Política ``app_control`` v2/v3 (governança ativa de IA, fase 3A; confiança no exec, fase 4B): esquema estrito,
decisor e vínculo. Puro, sem E/S.

Contrato do agente ``docs/contratos/governanca-ativa.md`` (segark-edr-agent, branch ``feat/governanca-ia-3a``) §2–§6,
§12 e §13. Este módulo é o porte fiel de ``crates/core/46_app_control/governance.rs`` e da parte de execução de
``policy.rs`` (``Policy::parse_with_governance``): a plataforma recusa exatamente o que o agente recusaria e a
simulação decide como o broker decide.

* :func:`validate` — o documento inteiro (v1, v2 ou v3). Esquema estrito em todos os níveis: campo desconhecido,
  enumeração desconhecida ou regra malformada recusam **a política inteira** (o agente manteria a anterior).
* :func:`decide` — a ordem fixa do §4: trava; modo ``off`` ou sem ``governance``; argumentos acima do teto; servidor
  fixado com versão conhecida fora da lista; regras vigentes (o desconhecido casa só em regra restritiva); maior
  especificidade, empate pela mais restritiva e depois pela ordem do documento; ``unknown.<canal>``; risco, só com
  ``governance.risk`` e só para cima (§15, :mod:`openedr.ai_governance_risk`); modo ``audit`` (``deny`` →
  ``would_deny``, ``ask`` → ``would_ask``, exceto a trava). :func:`decide_at_risk` diz também o que corroboraria a trava
  local.
* :func:`binding_hash` — ``sha256`` do JSON canônico do vínculo (§6.1).
* :func:`project_v1` / :func:`delivery_for` — o rebaixamento do §13: a v2 só a quem anuncia ``2`` em
  ``appControlPolicyVersions``; aos demais, o documento sem ``governance`` (v1) e as regras de governança marcadas
  como não aplicáveis neste host. ``governance.risk`` e ``managed_config.<cliente>.forbid_bypass`` só vão a quem anuncia
  ``aiGovernanceRisk`` (:func:`without_risk`): um agente anterior recusaria a política inteira.
* v3 (contrato ``docs/contratos/confianca-exec.md`` §4.1 e §5): a v1 com ``governance`` e ``exec_trust`` opcionais e os
  seletores ``script_sha256`` e ``provenance`` (só na v3). :func:`delivery_for` manda a v3 só a quem anuncia ``3``;
  aos demais vai a projeção v2/v1 sem ``exec_trust`` e sem as regras que usam os seletores da v3 (cobertura reduzida,
  mostrada na console).
"""

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from openedr import ai_command_line as cmdline
from openedr import ai_governance_risk as risk
from openedr.ai_command_line import Hit
from openedr.ai_sensitive_paths import lexical_path

MAX_POLICY_BYTES = 512 * 1024
MAX_RULES = 4096  # regras de execução (v1)
MAX_MESSAGE = 512
MAX_PATH = 4096
MAX_ARGS_BYTES = 256 * 1024
MAX_ARGS_DEPTH = 32
MAX_GOV_RULES = 4096
MAX_SERVERS = 256
MAX_TOOLS = 4096
MAX_HOLD_S = 540
DEFAULT_HOLD_S = 110
MIN_APPROVAL_TTL_S = 60
MAX_APPROVAL_TTL_S = 3600
DEFAULT_APPROVAL_TTL_S = 900
MAX_ARG_KEYS = 32
# confiança no exec (v3, confianca-exec.md §4.1 e §5)
MIB = 1024 * 1024
MAX_EXCEPTIONS = 1024
MAX_EXCEPTION_UIDS = 64
MAX_EXCEPTION_APPROVERS = 4
PROFILES = ("standard", "learning", "strict")
HASH_UNAVAILABLE = ("fallback", "deny")
SUBJECTS = ("script", "off")
LATE = ("report", "contain")
INSTALLER_FAMILIES = ("dpkg", "rpm", "apk", "pacman")
PROVENANCES = ("trusted_base", "installer", *(f"installer:{f}" for f in INSTALLER_FAMILIES))
V3_ONLY_MATCH_KEYS = ("script_sha256", "provenance")

# prevenção com risco (24/12/2026, §15): só vão a quem anuncia ``aiGovernanceRisk``
RISK = "risk"
FORBID_BYPASS = "forbid_bypass"

MODES = ("off", "audit", "enforce")
EXEC_ACTIONS = ("allow", "monitor", "block")
DECISIONS = ("allow", "audit", "ask", "deny")  # ordem de restrição
_RANK = {d: i for i, d in enumerate(DECISIONS)}
RESTRICTIVE = frozenset({"ask", "deny"})
CHANNELS = ("hook", "mcp_gateway")
FALLBACKS = ("allow", "deny")
ACTION_CLASSES = ("read", "write", "destructive", "execute", "unknown")
BUILTIN_SERVER = "builtin"
MCP_NAMED_BUILTIN = "mcp:builtin"
PATH_POINTERS = ("/file_path", "/path", "/notebook_path")  # argumentos das nativas que são caminho
# Pesos dos seletores (§2.1); a especificidade é a soma dos presentes.
WEIGHTS = {
    "tool_identity": 64,
    "tool": 32,
    "args": 16,
    "resource": 8,
    "server_version": 4,
    "action": 4,
    "server": 2,
    "client": 1,
    "channel": 1,
}
# Classe das ferramentas nativas (§3.1).
BUILTIN_TOOLS: dict[str, dict[str, tuple[str, ...]]] = {
    "claude_code": {
        "read": ("Read", "Glob", "Grep", "LS", "WebFetch", "WebSearch", "TodoWrite"),
        "write": ("Edit", "MultiEdit", "Write", "NotebookEdit"),
        "execute": ("Bash", "BashOutput", "KillShell", "Task"),
    },
    "codex": {
        "read": ("read_file", "list_dir", "grep_files", "view_image"),
        "write": ("apply_patch",),
        "execute": ("shell", "exec_command", "local_shell"),
    },
}
# Contingência compilada sem política (§9).
DEFAULT_CONTINGENCY = {"hook": {"low": "allow", "high": "deny"}, "mcp_gateway": {"low": "deny", "high": "deny"}}
# Categorias e grupos da v1 (taxonomy.rs do agente).
CATEGORIES = frozenset(
    (
        "browser",
        "email_client",
        "messaging",
        "conferencing",
        "social_media",
        "remote_access",
        "file_transfer",
        "p2p_file_sharing",
        "cloud_storage",
        "vpn_proxy",
        "anonymizer",
        "office_productivity",
        "multimedia",
        "game",
        "password_manager",
        "crypto_wallet",
        "crypto_mining",
        "development_tool",
        "scripting_runtime",
        "package_manager",
        "container_runtime",
        "virtualization",
        "database",
        "shell",
        "system_core",
        "system_utility",
        "admin_tool",
        "network_tool",
        "security_tool",
        "offensive_tool",
        "backup",
        "ai_chat",
        "ai_coding_assistant",
        "ai_agent",
        "ai_browser",
        "ai_local_runtime",
        "ai_mcp_server",
        "ai_image_generation",
        "other",
        "unknown",
    )
)
GROUPS = frozenset(
    ("communication", "remote_and_transfer", "productivity", "development", "system_and_security", "ai", "other")
)
BINDING_KEYS = (
    "org",
    "device",
    "instance",
    "session",
    "channel",
    "client",
    "server",
    "serverVersion",
    "tool",
    "toolIdentity",
    "paramsHash",
    "target",
    "policyRev",
    "ruleId",
)
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
_INDEX_RE = re.compile(r"^(0|[1-9][0-9]*)$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_UTC_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$")


class PolicyError(ValueError):
    """A política inteira é recusada (o agente manteria a anterior). ``path`` aponta o campo."""

    def __init__(self, path: str, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message


# ----------------------------------------------------------------------------- primitivas


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def is_token(s: Any, max_len: int) -> bool:
    return isinstance(s, str) and 0 < len(s) <= max_len and bool(_TOKEN_RE.match(s))


def _has_control(s: str) -> bool:
    return any(unicodedata.category(ch) == "Cc" for ch in s)


def text_ok(s: Any, min_len: int, max_len: int) -> bool:
    """``text_ok`` de governance.rs: não vazio depois de aparar, ``min..=max`` caracteres, sem controle."""
    return isinstance(s, str) and bool(s.strip()) and min_len <= len(s) <= max_len and not _has_control(s)


def _text_ok_v1(s: Any, max_bytes: int) -> bool:
    """``text_ok`` de policy.rs (v1): o teto é em bytes."""
    return isinstance(s, str) and bool(s.strip()) and len(s.encode()) <= max_bytes and not _has_control(s)


def is_hex64(s: Any) -> bool:
    return isinstance(s, str) and bool(_HEX64_RE.match(s))


def pointer_ok(p: Any) -> bool:
    return isinstance(p, str) and p.startswith("/") and len(p.encode()) <= 256 and not _has_control(p)


def parse_utc(s: Any) -> int | None:
    """``AAAA-MM-DDTHH:MM:SSZ`` → segundos Unix (UTC); ``None`` se malformado (``parse_utc`` de policy.rs)."""
    if not isinstance(s, str):
        return None
    m = _UTC_RE.match(s)
    if not m:
        return None
    y, mo, d, h, mi, se = (int(x) for x in m.groups())
    if not 1970 <= y <= 9999:
        return None
    try:
        return int(datetime(y, mo, d, h, mi, se, tzinfo=UTC).timestamp())
    except ValueError:
        return None


def _abs_path(s: str) -> bool:
    b = s
    return (
        s.startswith("/")
        or (len(b) >= 3 and b[0].isascii() and b[0].isalpha() and b[1] == ":" and b[2] in "\\/")
        or s.startswith("\\\\")
    )


def _exact(obj: Any, path: str, allowed: set[str] | frozenset[str], required: tuple[str, ...] = ()) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise PolicyError(path, "deve ser um objeto")
    unknown = sorted(set(obj) - set(allowed))
    if unknown:
        raise PolicyError(f"{path}.{unknown[0]}", "campo desconhecido")
    for key in required:
        if key not in obj:
            raise PolicyError(f"{path}.{key}", "obrigatório")
    return obj


def _present(obj: dict[str, Any], key: str) -> bool:
    """Campo ``Option`` do serde: ausente ou ``null`` contam como ausentes."""
    return obj.get(key) is not None


def _options(obj: dict[str, Any]) -> dict[str, Any]:
    """Um objeto só de campos ``Option`` (os seletores): ``null`` some, como no serde."""
    return {k: v for k, v in obj.items() if v is not None}


def _bool(v: Any, path: str) -> bool:
    if not isinstance(v, bool):
        raise PolicyError(path, "deve ser verdadeiro ou falso")
    return v


def _one_of(v: Any, values: tuple[str, ...], path: str) -> str:
    if not isinstance(v, str) or v not in values:
        raise PolicyError(path, f"deve ser um de {', '.join(values)}")
    return v


def _uint(v: Any, path: str, lo: int, hi: int) -> int:
    if not _is_int(v) or not lo <= v <= hi:
        raise PolicyError(path, f"inteiro de {lo} a {hi}")
    return v


# ----------------------------------------------------------------------------- JSON canônico


def canonical_json(value: Any, *, max_depth: int | None = None) -> str | None:
    """Chaves em ordem, sem espaços, UTF-8 (``canonical_json`` de governance.rs). ``None`` acima da profundidade."""

    def depth(v: Any, d: int) -> bool:
        if max_depth is not None and d > max_depth:
            return False
        if isinstance(v, dict):
            return all(depth(x, d + 1) for x in v.values())
        if isinstance(v, list):
            return all(depth(x, d + 1) for x in v)
        return True

    if max_depth is not None and not depth(value, 0):
        return None
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def binding_hash(binding: dict[str, Any]) -> str:
    """``bindingHash`` (§6.1): ``sha256`` do JSON canônico do vínculo, campo desconhecido = ``null``."""
    return sha256_hex(json.dumps(binding, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


def binding_valid(binding: Any) -> bool:
    """As 14 chaves, cada uma ``null`` ou ASCII visível de 1 a 256 bytes (``Binding::valid`` do agente)."""
    if not isinstance(binding, dict) or set(binding) != set(BINDING_KEYS):
        return False
    for v in binding.values():
        if v is None:
            continue
        if not isinstance(v, str) or not 0 < len(v) <= 256 or not all(0x21 <= ord(c) <= 0x7E for c in v):
            return False
    return True


# ----------------------------------------------------------------------------- validação


_V1_MATCH_KEYS = frozenset(
    {"sha256", "path", "path_prefix", "publisher", "product", "package", "app_id", "category", "group"}
)
_V1_TOP = frozenset({"v", "rev", "mode", "defaults", "groups", "rules", "notify_user", "message"})


def _validate_exec_match(raw: Any, path: str, v3: bool) -> dict[str, Any]:
    """O ``match`` de uma regra de execução (v1) ou de uma exceção (v3): seletores conhecidos, não vazio."""
    if not v3 and isinstance(raw, dict):
        extra = sorted(k for k in raw if k in V3_ONLY_MATCH_KEYS)
        if extra:
            raise PolicyError(f"{path}.{extra[0]}", "seletor só da v3")
    m = _options(_exact(raw, path, _V1_MATCH_KEYS | frozenset(V3_ONLY_MATCH_KEYS) if v3 else _V1_MATCH_KEYS))
    if not m:
        raise PolicyError(path, "match vazio")
    for key in ("sha256", "path", "path_prefix", "publisher", "product", "package", "app_id", *V3_ONLY_MATCH_KEYS):
        if key in m and not isinstance(m[key], str):
            raise PolicyError(f"{path}.{key}", "deve ser texto")
    for key in ("sha256", "script_sha256"):
        if key in m and not is_hex64(m[key]):
            raise PolicyError(f"{path}.{key}", "64 hex minúsculos")
    if "path" in m and (not _abs_path(m["path"]) or not _text_ok_v1(m["path"], MAX_PATH)):
        raise PolicyError(f"{path}.path", "caminho absoluto")
    if "path_prefix" in m:
        p = m["path_prefix"]
        if not _abs_path(p) or not _text_ok_v1(p, MAX_PATH) or not p.endswith(("/", "\\")) or len(p) < 4:
            raise PolicyError(f"{path}.path_prefix", "diretório absoluto terminado em separador")
    if "product" in m and "publisher" not in m:
        raise PolicyError(f"{path}.product", "só com publisher")
    for key in ("publisher", "product", "package", "app_id"):
        if key in m and not _text_ok_v1(m[key], 256):
            raise PolicyError(f"{path}.{key}", "inválido")
    if "category" in m and (not isinstance(m["category"], str) or m["category"] not in CATEGORIES):
        raise PolicyError(f"{path}.category", "categoria desconhecida")
    if "group" in m and (not isinstance(m["group"], str) or m["group"] not in GROUPS):
        raise PolicyError(f"{path}.group", "grupo desconhecido")
    if "provenance" in m and m["provenance"] not in PROVENANCES:
        raise PolicyError(f"{path}.provenance", f"deve ser um de {', '.join(PROVENANCES)}")
    return m


def _validate_v1_rule(r: Any, path: str, v3: bool = False) -> None:
    _exact(r, path, {"id", "action", "match", "expires_at", "label"}, ("id", "action", "match"))
    _one_of(r["action"], EXEC_ACTIONS, f"{path}.action")
    _validate_exec_match(r["match"], f"{path}.match", v3)
    if _present(r, "label") and not _text_ok_v1(r["label"], 256):
        raise PolicyError(f"{path}.label", "inválido")
    if _present(r, "expires_at") and parse_utc(r["expires_at"]) is None:
        raise PolicyError(f"{path}.expires_at", "AAAA-MM-DDTHH:MM:SSZ")


def _validate_v1(doc: dict[str, Any], v3: bool = False) -> set[str]:
    """O corpo v1 (na v3, sem ``governance`` e ``exec_trust``). Devolve os ids das regras (únicos)."""
    _exact(doc, "app_control", _V1_TOP, ("v", "rev", "mode"))
    if not _text_ok_v1(doc["rev"], 64):
        raise PolicyError("rev", "texto de 1 a 64 bytes")
    _one_of(doc["mode"], MODES, "mode")
    for key, known in (("defaults", CATEGORIES), ("groups", GROUPS)):
        table = doc.get(key, {})
        if not isinstance(table, dict):
            raise PolicyError(key, "deve ser um objeto")
        for k, a in table.items():
            if k not in known:
                raise PolicyError(f"{key}.{k}", "desconhecido")
            _one_of(a, EXEC_ACTIONS, f"{key}.{k}")
    rules = doc.get("rules", [])
    if not isinstance(rules, list):
        raise PolicyError("rules", "deve ser uma lista")
    if len(rules) > MAX_RULES:
        raise PolicyError("rules", f"até {MAX_RULES} regras")
    ids: set[str] = set()
    for i, r in enumerate(rules):
        _validate_v1_rule(r, f"rules[{i}]", v3)
        if not is_token(r["id"], 64) or r["id"] in ids:
            raise PolicyError(f"rules[{i}].id", "inválido ou repetido")
        ids.add(r["id"])
    if "notify_user" in doc:
        _bool(doc["notify_user"], "notify_user")
    if _present(doc, "message") and not _text_ok_v1(doc["message"], MAX_MESSAGE):
        raise PolicyError("message", f"texto de até {MAX_MESSAGE} bytes")
    return ids


def _approval(a: Any, path: str) -> dict[str, Any]:
    _exact(a, path, {"ttl_s", "four_eyes"})
    ttl = _uint(a.get("ttl_s", DEFAULT_APPROVAL_TTL_S), f"{path}.ttl_s", MIN_APPROVAL_TTL_S, MAX_APPROVAL_TTL_S)
    four = _bool(a.get("four_eyes", False), f"{path}.four_eyes")
    return {"ttl_s": ttl, "four_eyes": four}


def _risk(raw: Any) -> dict[str, Any] | None:
    """``governance.risk`` (§15.1) com os padrões aplicados; ausente ou ``null`` = ``None`` (nada muda na decisão)."""
    if raw is None:
        return None
    path = "governance.risk"
    r = _exact(raw, path, {"injection", "tool_change", "auto_lock"})
    injection = _exact(r.get("injection", {"action": "off"}), f"{path}.injection", {"action", "window_s"}, ("action",))
    change = _exact(r.get("tool_change", {"action": "off"}), f"{path}.tool_change", {"action"}, ("action",))
    lock = _exact(r.get("auto_lock", {"mode": "off"}), f"{path}.auto_lock", {"mode", "ttl_s"}, ("mode",))
    return {
        "injection": {
            "action": _one_of(injection["action"], risk.ACTIONS, f"{path}.injection.action"),
            "window_s": _uint(
                injection.get("window_s", risk.DEFAULT_S), f"{path}.injection.window_s", risk.MIN_S, risk.MAX_S
            ),
        },
        "tool_change": {"action": _one_of(change["action"], risk.ACTIONS, f"{path}.tool_change.action")},
        "auto_lock": {
            "mode": _one_of(lock["mode"], risk.LOCK_MODES, f"{path}.auto_lock.mode"),
            "ttl_s": _uint(lock.get("ttl_s", risk.DEFAULT_S), f"{path}.auto_lock.ttl_s", risk.MIN_S, risk.MAX_S),
        },
    }


def _scalar_small(v: Any) -> bool:
    return len(json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode()) <= 1024


def _validate_match(raw: Any, path: str) -> dict[str, Any]:
    m = _options(_exact(raw, path, set(WEIGHTS)))
    if not m:
        raise PolicyError(path, "match vazio")
    if "channel" in m:
        _one_of(m["channel"], CHANNELS, f"{path}.channel")
    for key in ("client", "server"):
        if key in m and not is_token(m[key], 64):
            raise PolicyError(f"{path}.{key}", "token [A-Za-z0-9_.:-] de até 64")
    if "tool" in m and not is_token(m["tool"], 128):
        raise PolicyError(f"{path}.tool", "token [A-Za-z0-9_.:-] de até 128")
    if "server_version" in m:
        if "server" not in m:
            raise PolicyError(f"{path}.server_version", "exige server")
        if not text_ok(m["server_version"], 1, 64):
            raise PolicyError(f"{path}.server_version", "texto de 1 a 64")
    if "tool_identity" in m and not is_hex64(m["tool_identity"]):
        raise PolicyError(f"{path}.tool_identity", "64 hex minúsculos")
    if "action" in m:
        _one_of(m["action"], ACTION_CLASSES, f"{path}.action")
    if "resource" in m:
        r = m["resource"]
        if not text_ok(r, 1, 1024) or "*" in r[:-1]:
            raise PolicyError(f"{path}.resource", "valor exato ou prefixo terminado em *")
    if "args" in m:
        args = m["args"]
        if not isinstance(args, dict) or not 1 <= len(args) <= 16:
            raise PolicyError(f"{path}.args", "de 1 a 16 condições")
        for p, c in args.items():
            cp = f"{path}.args[{p}]"
            if not pointer_ok(p):
                raise PolicyError(cp, "ponteiro JSON (RFC 6901) começando por /")
            _exact(c, cp, {"eq", "prefix", "in", "absent"})
            # ``Option<Value>`` do serde: ``null`` conta como ausente
            present = [k for k in ("eq", "prefix", "in", "absent") if c.get(k) is not None]
            if len(present) != 1:
                raise PolicyError(cp, "exatamente uma condição (eq, prefix, in ou absent)")
            kind = present[0]
            if kind == "absent" and c["absent"] is not True:
                raise PolicyError(cp, "absent só aceita true")
            if kind == "in" and (not isinstance(c["in"], list) or not 1 <= len(c["in"]) <= 64):
                raise PolicyError(cp, "in com 1 a 64 valores")
            if kind == "eq" and not _scalar_small(c["eq"]):
                raise PolicyError(cp, "valor acima de 1 KiB")
            if kind == "in" and not all(_scalar_small(v) for v in c["in"]):
                raise PolicyError(cp, "valor acima de 1 KiB")
            if kind == "prefix" and (not isinstance(c["prefix"], str) or not 0 < len(c["prefix"].encode()) <= 1024):
                raise PolicyError(cp, "prefix de 1 a 1024 bytes")
        m["args"] = {p: _options(c) for p, c in args.items()}
    return m


def _validate_governance(g: Any) -> dict[str, Any]:
    """O objeto ``governance`` (``Governance::from_value``). Devolve a forma compilada usada pelo decisor."""
    _exact(
        g,
        "governance",
        {
            "mode",
            "unknown",
            "contingency",
            "hold_s",
            "approval",
            "managed_config",
            "servers",
            "tools",
            "rules",
            "conversation_capture",
            RISK,
        },
        ("mode", "unknown", "contingency"),
    )
    mode = _one_of(g["mode"], MODES, "governance.mode")
    # captura de conversas (contrato do agente conversas-ia.md §4): ``null`` = ausente = o padrão do agente
    from openedr import ai_conversation_policy as acp

    try:
        capture = acp.validate(g.get("conversation_capture"))
    except acp.CaptureError as exc:
        raise PolicyError(exc.path, exc.message) from exc
    unknown = _exact(g["unknown"], "governance.unknown", set(CHANNELS), CHANNELS)
    for ch in CHANNELS:
        _one_of(unknown[ch], DECISIONS, f"governance.unknown.{ch}")
    cont = _exact(g["contingency"], "governance.contingency", set(CHANNELS), CHANNELS)
    for ch in CHANNELS:
        c = _exact(cont[ch], f"governance.contingency.{ch}", {"low", "high"}, ("low", "high"))
        for cls in ("low", "high"):
            _one_of(c[cls], FALLBACKS, f"governance.contingency.{ch}.{cls}")
    hold = _uint(g.get("hold_s", DEFAULT_HOLD_S), "governance.hold_s", 0, MAX_HOLD_S)
    approval = _approval(g.get("approval", {}), "governance.approval")
    mc = _exact(g.get("managed_config", {}), "governance.managed_config", {"claude_code", "codex"})
    for client, conf in mc.items():
        cp = f"governance.managed_config.{client}"
        _exact(conf, cp, {"hook", "allow_managed_hooks_only", FORBID_BYPASS})
        for k, v in conf.items():
            _bool(v, f"{cp}.{k}")
    risk_cfg = _risk(g.get(RISK))
    servers_in = g.get("servers", [])
    tools_in = g.get("tools", [])
    rules_in = g.get("rules", [])
    for key, v in (("servers", servers_in), ("tools", tools_in), ("rules", rules_in)):
        if not isinstance(v, list):
            raise PolicyError(f"governance.{key}", "deve ser uma lista")
    if len(servers_in) > MAX_SERVERS or len(tools_in) > MAX_TOOLS or len(rules_in) > MAX_GOV_RULES:
        raise PolicyError("governance", "servers, tools ou rules acima do teto (256, 4096, 4096)")
    servers: dict[str, dict[str, Any]] = {}
    for i, s in enumerate(servers_in):
        sp = f"governance.servers[{i}]"
        _exact(s, sp, {"id", "versions", "trust_annotations"}, ("id",))
        if not is_token(s["id"], 64):
            raise PolicyError(f"{sp}.id", "token de até 64")
        versions = s.get("versions")
        if versions is not None and (
            not isinstance(versions, list)
            or not 1 <= len(versions) <= 32
            or not all(text_ok(v, 1, 64) for v in versions)
        ):
            raise PolicyError(f"{sp}.versions", "de 1 a 32 versões de até 64")
        trust = _bool(s.get("trust_annotations", False), f"{sp}.trust_annotations")
        if s["id"] in servers:
            raise PolicyError(f"{sp}.id", "servidor repetido")
        servers[s["id"]] = {"versions": versions, "trust_annotations": trust}
    tools: dict[tuple[str, str], dict[str, Any]] = {}
    for i, t in enumerate(tools_in):
        tp = f"governance.tools[{i}]"
        _exact(t, tp, {"server", "tool", "action", "resource_arg"}, ("server", "tool"))
        if not is_token(t["server"], 64) or not is_token(t["tool"], 128):
            raise PolicyError(tp, "server ou tool inválidos")
        action = t.get("action")
        if action is not None:
            _one_of(action, ACTION_CLASSES, f"{tp}.action")
        ptr = t.get("resource_arg")
        if ptr is not None and not pointer_ok(ptr):
            raise PolicyError(f"{tp}.resource_arg", "ponteiro JSON começando por /")
        key = (t["server"], t["tool"])
        if key in tools:
            raise PolicyError(tp, "par server+tool repetido")
        tools[key] = {"action": action, "resource_arg": ptr}
    rules: list[dict[str, Any]] = []
    ids: set[str] = set()
    for i, r in enumerate(rules_in):
        rp = f"governance.rules[{i}]"
        _exact(
            r,
            rp,
            {"id", "decision", "match", "expires_at", "label", "approval", "exception"},
            ("id", "decision", "match"),
        )
        if not is_token(r["id"], 64) or r["id"] in ids:
            raise PolicyError(f"{rp}.id", "inválido ou repetido")
        ids.add(r["id"])
        decision = _one_of(r["decision"], DECISIONS, f"{rp}.decision")
        match = _validate_match(r["match"], f"{rp}.match")
        if _present(r, "label") and not text_ok(r["label"], 1, 256):
            raise PolicyError(f"{rp}.label", "texto de 1 a 256")
        rule_approval = None
        if _present(r, "approval"):
            if decision != "ask":
                raise PolicyError(f"{rp}.approval", "só em regra ask")
            rule_approval = _approval(r["approval"], f"{rp}.approval")
        expires = None
        if _present(r, "expires_at"):
            expires = parse_utc(r["expires_at"])
            if expires is None:
                raise PolicyError(f"{rp}.expires_at", "AAAA-MM-DDTHH:MM:SSZ")
        if _present(r, "exception"):
            e = _exact(
                r["exception"], f"{rp}.exception", {"owner", "justification", "ticket"}, ("owner", "justification")
            )
            if expires is None or decision not in ("allow", "audit"):
                raise PolicyError(f"{rp}.exception", "exceção exige expires_at e decisão allow ou audit")
            if (
                not is_token(e["owner"], 64)
                or not text_ok(e["justification"], 8, 256)
                or (_present(e, "ticket") and not text_ok(e["ticket"], 1, 64))
            ):
                raise PolicyError(f"{rp}.exception", "responsável (token), justificativa (8 a 256) e ticket (até 64)")
        rules.append(
            {
                "id": r["id"],
                "decision": decision,
                "match": match,
                "expires": expires,
                "specificity": sum(w for k, w in WEIGHTS.items() if k in match),
                "approval": rule_approval,
                "exception": r.get("exception"),
                "label": r.get("label"),
                "expires_at": r.get("expires_at"),
            }
        )
    return {
        "mode": mode,
        "unknown": {ch: unknown[ch] for ch in CHANNELS},
        "contingency": {ch: dict(cont[ch]) for ch in CHANNELS},
        "hold_s": hold,
        "approval": approval,
        "servers": servers,
        "tools": tools,
        "rules": rules,
        "conversation_capture": capture,
        "risk": risk_cfg,
        "forbid_bypass": [c for c in mc if mc[c].get(FORBID_BYPASS) is True],
    }


def _validate_exception(x: Any, path: str) -> dict[str, Any]:
    """Uma exceção temporária (§5): permite, nunca bloqueia; vence; quatro olhos na forma."""
    _exact(
        x,
        path,
        {"id", "match", "action", "scope", "expires_at", "reason", "ticket", "requested_by", "approved_by"},
        ("id", "match", "expires_at", "reason", "requested_by", "approved_by"),
    )
    if not is_token(x["id"], 64):
        raise PolicyError(f"{path}.id", "[A-Za-z0-9_.:-]{1,64}")
    m = _validate_exec_match(x["match"], f"{path}.match", True)
    if _present(x, "action") and x["action"] != "allow":
        raise PolicyError(f"{path}.action", "uma exceção só permite (allow)")
    uids: list[int] | None = None
    if _present(x, "scope"):
        scope = _exact(x["scope"], f"{path}.scope", {"uids"})
        if _present(scope, "uids"):
            raw = scope["uids"]
            if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_EXCEPTION_UIDS:
                raise PolicyError(f"{path}.scope.uids", f"lista de 1 a {MAX_EXCEPTION_UIDS} UIDs")
            uids = [_uint(u, f"{path}.scope.uids[{i}]", 0, 2**32 - 1) for i, u in enumerate(raw)]
    expires = parse_utc(x["expires_at"])
    if expires is None:
        raise PolicyError(f"{path}.expires_at", "AAAA-MM-DDTHH:MM:SSZ")
    if not text_ok(x["reason"], 1, 256):
        raise PolicyError(f"{path}.reason", "texto de 1 a 256 caracteres")
    if _present(x, "ticket") and not text_ok(x["ticket"], 1, 64):
        raise PolicyError(f"{path}.ticket", "texto de até 64 caracteres")
    if not text_ok(x["requested_by"], 1, 128):
        raise PolicyError(f"{path}.requested_by", "texto de 1 a 128 caracteres")
    approvers = x["approved_by"]
    if not isinstance(approvers, list) or not 1 <= len(approvers) <= MAX_EXCEPTION_APPROVERS:
        raise PolicyError(f"{path}.approved_by", f"de 1 a {MAX_EXCEPTION_APPROVERS} aprovadores")
    seen: set[str] = set()
    for i, a in enumerate(approvers):
        if not text_ok(a, 1, 128) or a in seen:
            raise PolicyError(f"{path}.approved_by[{i}]", "inválido ou repetido")
        if a == x["requested_by"]:
            raise PolicyError(f"{path}.approved_by[{i}]", "quem pede não aprova (quatro olhos)")
        seen.add(a)
    return {
        "id": x["id"],
        "match": m,
        "uids": uids,
        "expires_at": x["expires_at"],
        "expires": expires,
        "reason": x["reason"],
        "ticket": x.get("ticket"),
        "requested_by": x["requested_by"],
        "approved_by": list(approvers),
    }


def _validate_exec_trust(raw: Any, rule_ids: set[str]) -> dict[str, Any]:
    """O objeto ``exec_trust`` (§4.1), com os padrões aplicados. Ids de exceção únicos entre regras e exceções."""
    et = _exact(raw, "exec_trust", {"profile", "hash", "interpreters", "trusted_installers", "late", "exceptions"})
    profile = _one_of(et["profile"], PROFILES, "exec_trust.profile") if _present(et, "profile") else "standard"
    h = (
        _exact(et["hash"], "exec_trust.hash", {"max_bytes", "budget_ms", "unavailable", "background"})
        if _present(et, "hash")
        else {}
    )
    hash_cfg = {
        "max_bytes": _uint(h["max_bytes"], "exec_trust.hash.max_bytes", MIB, 512 * MIB)
        if _present(h, "max_bytes")
        else 64 * MIB,
        "budget_ms": _uint(h["budget_ms"], "exec_trust.hash.budget_ms", 1, 1000) if _present(h, "budget_ms") else 100,
        "unavailable": _one_of(h["unavailable"], HASH_UNAVAILABLE, "exec_trust.hash.unavailable")
        if _present(h, "unavailable")
        else "fallback",
        "background": _bool(h["background"], "exec_trust.hash.background") if _present(h, "background") else True,
    }
    interp = _exact(et["interpreters"], "exec_trust.interpreters", {"subject"}) if _present(et, "interpreters") else {}
    subject = (
        _one_of(interp["subject"], SUBJECTS, "exec_trust.interpreters.subject")
        if _present(interp, "subject")
        else "script"
    )
    installers: list[str] = []
    if _present(et, "trusted_installers"):
        raw_inst = et["trusted_installers"]
        if not isinstance(raw_inst, list):
            raise PolicyError("exec_trust.trusted_installers", "deve ser uma lista")
        for i, fam in enumerate(raw_inst):
            _one_of(fam, INSTALLER_FAMILIES, f"exec_trust.trusted_installers[{i}]")
            if fam in installers:
                raise PolicyError(f"exec_trust.trusted_installers[{i}]", "repetido")
            installers.append(fam)
    late = _one_of(et["late"], LATE, "exec_trust.late") if _present(et, "late") else "report"
    exceptions: list[dict[str, Any]] = []
    if _present(et, "exceptions"):
        raw_x = et["exceptions"]
        if not isinstance(raw_x, list):
            raise PolicyError("exec_trust.exceptions", "deve ser uma lista")
        if len(raw_x) > MAX_EXCEPTIONS:
            raise PolicyError("exec_trust.exceptions", f"até {MAX_EXCEPTIONS} exceções")
        ids = set(rule_ids)
        for i, x in enumerate(raw_x):
            item = _validate_exception(x, f"exec_trust.exceptions[{i}]")
            if item["id"] in ids:
                raise PolicyError(f"exec_trust.exceptions[{i}].id", "repetido (regras e exceções)")
            ids.add(item["id"])
            exceptions.append(item)
    return {
        "profile": profile,
        "hash": hash_cfg,
        "interpreters": {"subject": subject},
        "trusted_installers": installers,
        "late": late,
        "exceptions": exceptions,
    }


@dataclass
class Policy:
    """Documento validado: ``document`` como veio, ``governance`` compilada (``None`` na v1)."""

    document: dict[str, Any]
    rev: str
    version: int
    governance: dict[str, Any] | None = field(default=None)
    exec_trust: dict[str, Any] | None = field(default=None)


def validate(doc: Any) -> Policy:
    """Valida o documento ``app_control`` inteiro (``Policy::parse_with_governance``). Recusa com
    :class:`PolicyError` o que o agente recusaria; nunca aceita pela metade."""
    if not isinstance(doc, dict):
        raise PolicyError("app_control", "deve ser um objeto JSON")
    size = len(json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode())
    if size > MAX_POLICY_BYTES:
        raise PolicyError("app_control", f"{size} bytes (teto {MAX_POLICY_BYTES})")
    v = doc.get("v")
    if not _is_int(v) or v not in (1, 2, 3):
        raise PolicyError("v", "versão 1, 2 ou 3")
    governance = None
    exec_trust_raw = None
    body = dict(doc)
    if "conversation_capture_groups" in body:
        # Chave da plataforma (investigação de conversas §5): reduções por grupo de dispositivos, resolvidas na
        # compilação (``policy.compiler``). Nunca vai ao agente, que a recusaria.
        from openedr import ai_conversation_policy as acp

        try:
            acp.validate_groups(body.pop("conversation_capture_groups"))
        except acp.CaptureError as exc:
            raise PolicyError(exc.path, exc.message) from exc
    if v == 2:
        if "governance" not in body:
            raise PolicyError("governance", "a v2 exige governance")
        governance = _validate_governance(body.pop("governance"))
        body["v"] = 1
    elif v == 3:
        g = body.pop("governance", None)
        if g is not None:
            governance = _validate_governance(g)
        exec_trust_raw = body.pop("exec_trust", None)
        body["v"] = 1
    rule_ids = _validate_v1(body, v3=v == 3)
    exec_trust = _validate_exec_trust(exec_trust_raw, rule_ids) if exec_trust_raw is not None else None
    return Policy(document=doc, rev=doc["rev"], version=v, governance=governance, exec_trust=exec_trust)


# ----------------------------------------------------------------------------- rebaixamento (§13)


def _uses_v3_selectors(rule: Any) -> bool:
    m = rule.get("match") if isinstance(rule, dict) else None
    return isinstance(m, dict) and any(m.get(k) is not None for k in V3_ONLY_MATCH_KEYS)


def project(doc: dict[str, Any], version: int) -> tuple[dict[str, Any], list[str]]:
    """A projeção de um documento para a ``version`` (1 ou 2) que o agente lê: sem ``exec_trust``, sem as regras que
    usam seletores da v3 (que recusariam a política inteira numa v1/v2) e, na v1, sem ``governance``. Devolve o
    documento e os ids das regras que ficaram de fora."""
    # conversation_capture_groups: chave da plataforma, resolvida por ``policy.compiler`` (nunca vai ao agente)
    out = {k: v for k, v in doc.items() if k not in ("exec_trust", "governance", "conversation_capture_groups")}
    dropped: list[str] = []
    if doc.get("v") == 3 and isinstance(doc.get("rules"), list):
        kept = []
        for r in doc["rules"]:
            if _uses_v3_selectors(r):
                dropped.append(str(r.get("id")))
            else:
                kept.append(r)
        out["rules"] = kept
    if version == 2 and doc.get("governance") is not None:
        out["governance"] = doc["governance"]
        out["v"] = 2
    else:
        out["v"] = 1
    return out, dropped


def project_v1(doc: dict[str, Any]) -> dict[str, Any]:
    """A projeção v1 de um documento v2/v3: sem ``governance`` (e sem o que é da v3) e com ``v = 1``."""
    return project(doc, 1)[0]


def without_risk(doc: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """O documento sem ``governance.risk`` e sem ``managed_config.<cliente>.forbid_bypass``, para o agente que não
    anuncia ``aiGovernanceRisk`` (esquema estrito: ele recusaria a política inteira e ficaria na anterior). Sem esses
    campos, devolve o mesmo objeto. O segundo valor diz se algo que valeria ficou de fora."""
    gov = doc.get("governance")
    if not isinstance(gov, dict):
        return doc, False
    managed = gov.get("managed_config")
    clients = managed if isinstance(managed, dict) else {}
    forbids = [c for c, conf in clients.items() if isinstance(conf, dict) and FORBID_BYPASS in conf]
    if RISK not in gov and not forbids:
        return doc, False
    r = gov.get(RISK) if isinstance(gov.get(RISK), dict) else {}
    used = any(clients[c][FORBID_BYPASS] is True for c in forbids) or any(
        isinstance(part, dict) and part.get("action", part.get("mode")) != "off" for part in r.values()
    )
    out = {k: v for k, v in gov.items() if k != RISK}
    if forbids:
        out["managed_config"] = {
            c: {k: v for k, v in conf.items() if k != FORBID_BYPASS} if c in forbids else conf
            for c, conf in clients.items()
        }
    return {**doc, "governance": out}, used


def announced_versions(value: Any) -> frozenset[int]:
    """``appControlPolicyVersions="1,2"`` → ``{1, 2}`` (lixo é ignorado)."""
    out = set()
    for part in str(value or "").split(","):
        part = part.strip()
        if part.isdigit() and len(part) <= 3:
            out.add(int(part))
    return frozenset(out)


def delivery_for(doc: dict[str, Any], versions: frozenset[int], at_risk: bool = False) -> dict[str, Any]:
    """O que vai a um host que anuncia ``versions``: a v3 a quem anuncia ``3``; a v2 a quem anuncia ``2`` (a projeção
    v2 de uma v3, sem ``exec_trust``); a projeção v1 a quem anuncia só ``1``; ou nada (o agente não conhece a política
    ``app_control``). ``governance`` e ``exec_trust`` dizem se a parte se aplica neste host (``applies``), se existe e
    ficou de fora (``not_applicable``: cobertura reduzida) ou se a política não a tem (``absent``);
    ``dropped_rules`` são as regras com seletores da v3 que a projeção tirou. ``at_risk``: o host anuncia
    ``aiGovernanceRisk``; sem isso a prevenção com risco sai do documento (:func:`without_risk`) e ``risk`` diz que
    ficou de fora."""
    plain, has_risk = without_risk(doc)
    doc = doc if at_risk else plain
    v = doc.get("v")
    has_gov = v in (2, 3) and isinstance(doc.get("governance"), dict)
    has_et = v == 3 and isinstance(doc.get("exec_trust"), dict)

    def state(present: bool, applies: bool) -> str:
        return ("applies" if applies else "not_applicable") if present else "absent"

    if v == 3 and 3 in versions:
        return {
            "version": 3,
            "risk": state(has_risk, at_risk),
            "governance": state(has_gov, True),
            "exec_trust": state(has_et, True),
            "dropped_rules": [],
            "document": doc,
        }
    if v != 3 and 2 in versions:
        return {
            "version": v,
            "risk": state(has_risk, at_risk),
            "governance": state(has_gov, True),
            "exec_trust": "absent",
            "dropped_rules": [],
            "document": doc,
        }
    if 2 in versions or 1 in versions:
        to = 2 if (2 in versions and has_gov) else 1
        projected, dropped = project(doc, to)
        return {
            "version": to,
            "risk": state(has_risk, at_risk and to == 2),
            "governance": state(has_gov, to == 2),
            "exec_trust": state(has_et, False),
            "dropped_rules": dropped,
            "document": projected,
        }
    return {
        "version": None,
        "risk": state(has_risk, False),
        "governance": state(has_gov, False),
        "exec_trust": state(has_et, False),
        "dropped_rules": [],
        "document": None,
    }


# ----------------------------------------------------------------------------- decisão (§3, §4)


def builtin_action(client: str, tool: str) -> str:
    for cls, names in BUILTIN_TOOLS.get(client, {}).items():
        if tool in names:
            return cls
    return "unknown"


_MISSING = object()


def json_pointer(doc: Any, pointer: str) -> Any:
    """RFC 6901 (``Value::pointer`` do ``serde_json``): ``_MISSING`` se não existe."""
    if pointer == "":
        return doc
    if not pointer.startswith("/"):
        return _MISSING
    cur = doc
    for raw in pointer[1:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            if token not in cur:
                return _MISSING
            cur = cur[token]
        elif isinstance(cur, list):
            if not _INDEX_RE.match(token) or int(token) >= len(cur):
                return _MISSING
            cur = cur[int(token)]
        else:
            return _MISSING
    return cur


def _json_eq(a: Any, b: Any) -> bool:
    """Igualdade do ``serde_json::Value``: ``1`` e ``true`` diferem, ``1`` e ``1.0`` também."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, float) != isinstance(b, float) and isinstance(a, int | float) and isinstance(b, int | float):
        return False
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_eq(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_eq(x, y) for x, y in zip(a, b, strict=True))
    return type(a) is type(b) and a == b


@dataclass
class ToolCall:
    """A chamada normalizada (§3). Campo desconhecido = ``None``; ``args`` só vive durante a decisão."""

    channel: str
    client: str
    server: str
    tool: str
    args: Any = field(default_factory=dict)
    client_version: str | None = None
    session: str | None = None
    instance: str | None = None
    uid: int | None = None
    server_version: str | None = None
    tool_identity: str | None = None
    read_only_hint: bool | None = None
    destructive_hint: bool | None = None
    # ancestrais do par até o init, do mais próximo ao mais distante: a trava da instância vale para quem nasceu dela
    lineage: tuple[str, ...] = ()
    lineage_partial: bool = False  # linhagem incompleta: qualquer trava de instância cobre a chamada
    resource_real: str | None = None  # caminho real (links e cwd resolvidos no canal), quando difere do pedido
    resource_view: str | None = None  # o mesmo, visto pelo cwd do cliente


def mcp_server_name(server: str) -> str:
    """O nome de um servidor MCP como entra na decisão: ``builtin`` é só das ferramentas nativas do cliente."""
    return MCP_NAMED_BUILTIN if server == BUILTIN_SERVER else server


def normalize(call: ToolCall, gov: dict[str, Any] | None) -> dict[str, Any] | None:
    """``normalize`` de governance.rs: hash dos parâmetros, recurso, classe e o resumo redigido. ``None`` quando os
    argumentos passam do teto (256 KiB ou profundidade 32)."""
    canon = canonical_json(call.args, max_depth=MAX_ARGS_DEPTH)
    if canon is None or len(canon.encode()) > MAX_ARGS_BYTES:
        return None
    tool_json = json.dumps(call.tool, ensure_ascii=False)
    params_hash = sha256_hex('{"arguments":' + canon + ',"tool":' + tool_json + "}")
    entry = (gov or {}).get("tools", {}).get((call.server, call.tool)) if gov else None
    action = (entry or {}).get("action") or "unknown"
    if action == "unknown" and call.server == BUILTIN_SERVER:
        action = builtin_action(call.client, call.tool)
    if action == "unknown":
        trusted = bool(gov and gov["servers"].get(call.server, {}).get("trust_annotations"))
        if call.destructive_hint is True:
            action = "destructive"  # anotação não confiável ainda pode RESTRINGIR
        elif trusted and call.read_only_hint is True:
            action = "read"
    pointer = (entry or {}).get("resource_arg")
    if pointer is None and call.server == BUILTIN_SERVER:
        pointer = next((p for p in PATH_POINTERS if isinstance(json_pointer(call.args, p), str)), None)
    resource = None
    if pointer is not None:
        r = json_pointer(call.args, pointer)
        if isinstance(r, str) and r and len(r.encode()) <= 4096 and not _has_control(r):
            resource = r
    arg_keys: list[str] = []
    if isinstance(call.args, dict):
        arg_keys = sorted(k for k in call.args if len(k.encode()) <= 64 and not _has_control(k))[:MAX_ARG_KEYS]
    return {
        "params_hash": params_hash,
        "resource": resource,
        "resource_hash": sha256_hex(resource) if resource is not None else None,
        "action": action,
        "arg_keys": arg_keys,
        "arg_bytes": len(canon.encode()),
    }


def _pathlike(s: str) -> bool:
    return "/" in s and "://" not in s


class _Facts:
    """O que a decisão calcula uma vez por chamada e várias regras usam (``Facts`` de governance.rs): a linha de comando
    analisada (contrato §4.1) e os caminhos normalizados (§4.2)."""

    def __init__(self, call: ToolCall, n: dict[str, Any]) -> None:
        self.call, self.n = call, n
        self.builtin = call.server == BUILTIN_SERVER
        self._command: list[cmdline.Analysis | None] = []

    def command(self) -> cmdline.Analysis | None:
        """A linha de comando da chamada, se os argumentos trazem uma."""
        pointer = next((p for p in ("/command", "/cmd") if json_pointer(self.call.args, p) is not _MISSING), None)
        return self._analysis(pointer) if pointer else None

    def command_pointer(self, pointer: str) -> str | None:
        if self.n["action"] in ("read", "write"):
            return None
        return next((p for p in ("/command", "/cmd") if pointer == p or pointer.startswith(p + "/")), None)

    def _analysis(self, pointer: str) -> cmdline.Analysis | None:
        if not self._command:
            v = json_pointer(self.call.args, pointer)
            if isinstance(v, str):
                self._command.append(cmdline.analyze(v))
            elif isinstance(v, list) and all(isinstance(x, str) for x in v):
                self._command.append(cmdline.analyze_argv(v))
            else:
                self._command.append(None)
        return self._command[0]

    def path(self, pattern: str, prefix: bool, raw: str, is_resource: bool, restrictive: bool) -> Hit:
        literal = raw.startswith(pattern) if prefix else raw == pattern
        if not _pathlike(raw) and not pattern.startswith("/"):
            return Hit.YES if literal else Hit.NO
        base = lexical_path(pattern) if _pathlike(pattern) else pattern
        if prefix and pattern.endswith("/") and not base.endswith("/"):
            base += "/"

        def like(v: str) -> bool:
            return v.startswith(base) if prefix else v == base

        def covers(v: str | None) -> bool:
            # ``/etc/*`` também cobre o próprio ``/etc`` quando a regra restringe
            return v is not None and (like(v) or (prefix and base.endswith("/") and base[:-1] == v))

        lexical = lexical_path(raw) if _pathlike(raw) else raw
        real, view = (self.call.resource_real, self.call.resource_view) if is_resource else (None, None)
        if not restrictive:
            seen = view if view is not None else real
            return Hit.YES if literal and like(lexical) and (seen is None or like(seen)) else Hit.NO
        if literal or covers(lexical) or covers(real) or covers(view):
            return Hit.YES
        # caminho relativo de ferramenta nativa sem o caminho real: não dá para dizer que está fora da regra
        native = is_resource and self.call.server == BUILTIN_SERVER
        if native and pattern.startswith("/") and not raw.startswith("/") and real is None:
            return Hit.UNKNOWN
        return Hit.NO

    def _text(self, pointer: str, v: Any, pattern: str, prefix: bool, restrictive: bool) -> Hit:
        literal = isinstance(v, str) and (v.startswith(pattern) if prefix else v == pattern)
        command = self.command_pointer(pointer)
        if command is not None:
            if restrictive:
                analysis = None if literal else self._analysis(command)
                return Hit.YES if literal else Hit.NO if analysis is None else analysis.restrictive(pattern, not prefix)
            if literal and prefix:
                # permissiva por prefixo: a linha inteira tem de ser do que a regra libera, não só o começo
                analysis = self._analysis(command)
                return Hit.YES if analysis is not None and analysis.permissive(pattern) else Hit.NO
            return Hit.YES if literal else Hit.NO
        if not isinstance(v, str):
            return Hit.NO
        if pattern.startswith("/"):
            return self.path(pattern, prefix, v, self.n["resource"] == v, restrictive)
        return Hit.YES if literal or v == pattern else Hit.NO

    def arg(self, pointer: str, cond: dict[str, Any], restrictive: bool) -> Hit:
        v = json_pointer(self.call.args, pointer)
        if cond.get("absent") is True:
            return Hit.YES if v is _MISSING else Hit.NO
        if v is _MISSING:
            return Hit.NO

        def equal(e: Any) -> Hit:
            if isinstance(e, str):
                return self._text(pointer, v, e, False, restrictive)
            return Hit.YES if _json_eq(v, e) else Hit.NO

        if cond.get("eq") is not None:
            return equal(cond["eq"])
        if cond.get("prefix") is not None:
            return self._text(pointer, v, cond["prefix"], True, restrictive)
        return max((equal(x) for x in cond.get("in") or []), default=Hit.NO)

    def resource(self, pattern: str, r: str, restrictive: bool) -> Hit:
        if pattern.endswith("*"):
            return self.path(pattern[:-1], True, r, True, restrictive)
        return self.path(pattern, False, r, True, restrictive)


def _rule_matches(m: dict[str, Any], decision: str, facts: _Facts) -> list[str] | None:
    """``Some(campos desconhecidos)`` se casa (``rule_matches`` de governance.rs)."""
    call, n, restrictive = facts.call, facts.n, decision in RESTRICTIVE
    unknown: list[str] = []

    def unk(what: str) -> bool:
        if decision in RESTRICTIVE:
            unknown.append(what)
            return True
        return False

    if "channel" in m and m["channel"] != call.channel:
        return None
    if "client" in m and m["client"] != call.client:
        return None
    if "server" in m and m["server"] != call.server:
        return None
    if "server_version" in m:
        if call.server_version is None:
            if not unk("server_version"):
                return None
        elif call.server_version != m["server_version"]:
            return None
    if "tool" in m and m["tool"] != call.tool:
        return None
    if "tool_identity" in m:
        if call.tool_identity is None:
            if not unk("tool_identity"):
                return None
        elif call.tool_identity != m["tool_identity"]:
            return None
    if "action" in m and m["action"] != n["action"]:
        return None
    if "resource" in m:
        if n["resource"] is None:
            if not unk("resource"):
                return None
        else:
            hit = facts.resource(m["resource"], n["resource"], restrictive)
            if hit == Hit.NO or (hit == Hit.UNKNOWN and not unk("resource")):
                return None
    for p, c in (m.get("args") or {}).items():
        hit = facts.arg(p, c, restrictive)
        what = "command" if facts.command_pointer(p) else "resource"
        if hit == Hit.NO or (hit == Hit.UNKNOWN and not unk(what)):
            return None
    return unknown


@dataclass
class Lock:
    lock_id: str
    scope: str  # ai_instance | ai_session | host
    target: str | None = None
    # Fim da trava local que o próprio agente aplicou (§15.4); a da resposta a incidente não tem. A local só vale para o
    # usuário que a causou.
    expires_at: int | None = None
    uid: int | None = None

    def active(self, call: ToolCall, now: int) -> bool:
        return (self.expires_at is None or now < self.expires_at) and (self.uid is None or self.uid == call.uid)

    def covers(self, instance: str | None, session: str | None) -> bool:
        if self.scope == "host":
            return True
        if self.scope == "ai_instance":
            return instance == self.target
        return self.scope == "ai_session" and session == self.target

    def covers_call(self, call: ToolCall) -> bool:
        """O mesmo, contando os ancestrais: a trava da instância alcança quem nasceu dela."""
        if self.covers(call.instance, call.session):
            return True
        return self.scope == "ai_instance" and (call.lineage_partial or self.target in call.lineage)


def _verdict(
    decision: str, reason: str, gov: dict[str, Any] | None, n: dict[str, Any] | None, rev: str | None
) -> dict[str, Any]:
    mode = gov["mode"] if gov else "enforce"
    effective = decision
    if mode == "audit" and decision == "deny" and reason not in ("locked", risk.AUTO_LOCKED):
        effective = "would_deny"
    elif mode == "audit" and decision == "ask":
        effective = "would_ask"
    return {
        "decision": decision,
        "effective": effective,
        "reason": reason,
        "rule_id": None,
        "lock_id": None,
        "unknown_fields": [],
        "approval": None,
        "policy_rev": rev,
        "normalized": n,
        "forwards": effective not in ("deny", "ask"),
    }


def decide(
    policy: Policy | None, call: ToolCall, now: int, locks: tuple[Lock, ...] | list[Lock] = ()
) -> dict[str, Any]:
    """A decisão única do §4 (``decide`` de governance.rs), na mesma ordem e com as mesmas razões. Sem exposição
    conhecida, o risco não muda nada."""
    return decide_at_risk(policy, call, now, locks, risk.Exposure())[0]


def decide_at_risk(
    policy: Policy | None,
    call: ToolCall,
    now: int,
    locks: tuple[Lock, ...] | list[Lock],
    exposure: risk.Exposure,
) -> tuple[dict[str, Any], str | None]:
    """:func:`decide` com o que se sabe do risco da chamada. O segundo valor é o fato da própria chamada que, com a
    janela aberta e ``auto_lock`` ligado, justifica travar a sessão (§15.4): no host, quem trava é o broker."""
    gov = policy.governance if policy else None
    rev = policy.rev if policy and gov is not None else None
    n = normalize(call, gov)
    covering = [x for x in locks if x.active(call, now) and x.covers_call(call)]
    if covering:
        # com mais de uma, a da resposta a incidente é a que se informa
        lock = min(covering, key=lambda x: x.expires_at is not None)
        v = _verdict("deny", "locked" if lock.expires_at is None else risk.AUTO_LOCKED, gov, n, rev)
        v["lock_id"] = lock.lock_id
        return v, None
    if gov is None or gov["mode"] == "off":
        return _verdict("allow", "governance_off", None, n, rev), None
    if n is None:
        return _verdict("deny", "args_too_large", gov, None, rev), None
    server = gov["servers"].get(call.server)
    if (
        server
        and call.server_version is not None
        and server["versions"] is not None
        and call.server_version not in server["versions"]
    ):
        return _verdict("deny", "server_version_mismatch", gov, n, rev), None
    facts = _Facts(call, n)
    rule: dict[str, Any] | None = None
    unknown_fields: list[str] = []
    for candidate in gov["rules"]:
        if candidate["expires"] is not None and now >= candidate["expires"]:
            continue
        unknown = _rule_matches(candidate["match"], candidate["decision"], facts)
        if unknown is None:
            continue
        if rule is None or (candidate["specificity"], _RANK[candidate["decision"]]) > (
            rule["specificity"],
            _RANK[rule["decision"]],
        ):
            rule, unknown_fields = candidate, unknown
    if rule is not None:
        decision, reason = rule["decision"], "rule"
    else:
        decision, reason = gov["unknown"].get(call.channel, "deny"), "unknown_default"
    # a regra vencida já ficou de fora: exceção na que casou é exceção vigente
    exempt = rule is not None and rule["exception"] is not None
    evidence = None
    if gov["risk"] is not None and exposure != risk.Exposure():
        if exposure.injection and not exempt and gov["risk"]["auto_lock"]["mode"] != "off":
            evidence = risk.corroboration(facts)
        up = risk.raised(gov["risk"], decision, exempt, exposure, facts)
        if up is not None:
            decision, reason = up
    v = _verdict(decision, reason, gov, n, rev)
    v["rule_id"] = rule["id"] if rule is not None else None
    v["unknown_fields"] = unknown_fields
    if v["effective"] == "ask":
        # só regra ``ask`` traz aprovação própria: a decisão que subiu usa a da governança
        v["approval"] = (rule["approval"] if rule is not None else None) or gov["approval"]
    return v, evidence


def binding_of(call: ToolCall, verdict: dict[str, Any], org: str, device: str) -> dict[str, Any]:
    """O vínculo (§6.1) da chamada decidida (``Binding::of``)."""
    n = verdict.get("normalized") or {}
    return {
        "org": org,
        "device": device,
        "instance": call.instance,
        "session": call.session,
        "channel": call.channel,
        "client": call.client,
        "server": call.server,
        "serverVersion": call.server_version,
        "tool": call.tool,
        "toolIdentity": call.tool_identity,
        "paramsHash": n.get("params_hash"),
        "target": n.get("resource_hash"),
        "policyRev": verdict.get("policy_rev"),
        "ruleId": verdict.get("rule_id"),
    }


def rule_approval(policy: Policy | None, rule_id: str | None) -> dict[str, Any] | None:
    """As exigências de aprovação da regra, ou o padrão da governança: sem regra (``unknown_default``) e quando a
    chamada subiu pelo risco (§15), porque só regra ``ask`` traz aprovação própria."""
    if policy is None or policy.governance is None:
        return None
    gov = policy.governance
    if rule_id:
        for rule in gov["rules"]:
            if rule["id"] == rule_id:
                return rule["approval"] or gov["approval"]
        return None
    return gov["approval"]


def rules_view(policy: Policy, now: int) -> list[dict[str, Any]]:
    """As regras de governança para a console: decisão, especificidade, vigência e exceção."""
    out = []
    for rule in (policy.governance or {}).get("rules", []):
        out.append(
            {
                "id": rule["id"],
                "decision": rule["decision"],
                "specificity": rule["specificity"],
                "match": rule["match"],
                "label": rule["label"],
                "expires_at": rule["expires_at"],
                "expired": rule["expires"] is not None and now >= rule["expires"],
                "approval": rule["approval"],
                "exception": rule["exception"],
            }
        )
    return out


def exec_trust_view(policy: Policy, now: int) -> dict[str, Any] | None:
    """O ``exec_trust`` da revisão para a console: perfil, hash, interpretados, instaladores, tardia e as exceções com
    a vigência (``expired``: vencida, já não existe no agente)."""
    et = policy.exec_trust
    if et is None:
        return None
    return {
        "profile": et["profile"],
        "hash": et["hash"],
        "interpreters": et["interpreters"],
        "trusted_installers": et["trusted_installers"],
        "late": et["late"],
        "exceptions": [
            {
                "id": x["id"],
                "match": x["match"],
                "uids": x["uids"],
                "expires_at": x["expires_at"],
                "expired": now >= x["expires"],
                "reason": x["reason"],
                "ticket": x["ticket"],
                "requested_by": x["requested_by"],
                "approved_by": x["approved_by"],
            }
            for x in et["exceptions"]
        ],
    }


# ----------------------------------------------------------------------------- recibos (§6.2, §12)

_RECEIPT_TEXT = 256
_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def _rtext(v: Any, limit: int = _RECEIPT_TEXT) -> str | None:
    return v[:limit] if isinstance(v, str) and not _has_control(v) else None


def _rid(v: Any) -> str | None:
    return v if isinstance(v, str) and _ID_RE.match(v) else None


def _rint(v: Any) -> int | None:
    return v if _is_int(v) and 0 <= v < 2**53 else None


def receipt_summary(kind: str, text: str) -> dict[str, Any] | None:
    """O recibo do agente (``data`` do resultado da ação), tipado e com teto; ``None`` se não for o do contrato."""
    try:
        data = json.loads(text) if text else None
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    if kind == "AiToolApproval":
        if not isinstance(data.get("accepted"), bool):
            return None
        return {
            "approval_id": _rid(data.get("approvalId")),
            "pending_id": _rid(data.get("pendingId")),
            "accepted": data["accepted"],
            "reason": _rtext(data.get("reason"), 64),
            "pending_found": data.get("pendingFound") if isinstance(data.get("pendingFound"), bool) else None,
        }
    if kind == "AiGatewayLock":
        if not isinstance(data.get("applied"), bool):
            return None
        probe = data.get("probe") if isinstance(data.get("probe"), dict) else {}
        in_flight = data.get("inFlightUnknown") if isinstance(data.get("inFlightUnknown"), list) else []
        return {
            "lock_id": _rid(data.get("lockId")),
            "op": data.get("op") if data.get("op") in ("lock", "unlock") else None,
            "scope": data.get("scope") if data.get("scope") in ("ai_instance", "ai_session", "host") else None,
            "target": _rtext(data.get("target"), 64),
            "applied": data["applied"],
            "active_locks": _rint(data.get("activeLocks")),
            "invalidated_approvals": _rint(data.get("invalidatedApprovals")),
            "refused_pending": _rint(data.get("refusedPending")),
            "in_flight_unknown": [x for x in (_rid(v) for v in in_flight[:64]) if x],
            "in_flight_unknown_total": len(in_flight),
            "probe": {
                "decision": _rtext(probe.get("decision"), 16),
                "reason": _rtext(probe.get("reason"), 64),
                "forwarded": probe.get("forwarded") if isinstance(probe.get("forwarded"), bool) else None,
            },
            "at": _rint(data.get("at")),
        }
    return None
