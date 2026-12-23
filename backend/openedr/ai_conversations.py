"""Investigação de conversas com IA (contrato ``docs/features/investigacao-conversas-ia.md``).

O que o usuário perguntou, o que a IA respondeu e a cadeia de chamadas de ferramenta, ligados à árvore de processos,
aos arquivos e à rede. Os eventos chegam do agente (feed durável ``ai_conversation_event``, esquema v1 do contrato do
agente ``docs/contratos/conversas-ia.md`` §2, desviado de ``events`` no gateway) e da extensão gerenciada
(``kind: conversation`` no lote da 4A) e vão a um armazenamento próprio (``<db>_conversas.ai_conversation_events``,
data lake 0025).

* **Ingestão** (§2): :func:`parse_agent_row` (a linha do feed: cada campo como texto, objeto e vetor em JSON) e
  :func:`parse_extension_event` são estritos; :func:`finish` confere o hash quando o conteúdo é o original, faz a
  segunda máscara de segredos (o que escapou do produtor vira ``platform_<tipo>`` e ``late_mask``), conta os dados
  sensíveis e marca a chamada destrutiva; :func:`rows` monta as linhas com a retenção da organização.
* **Acesso ao conteúdo** (§4): permissão ``ai_content:view`` (:class:`~openedr.models.AiContentGrant`), justificativa
  por sessão (:class:`~openedr.models.AiContentAccess`, 30 minutos) e a leitura na trilha de auditoria. As leituras
  só selecionam a coluna ``content`` quando ``with_content`` é verdadeiro: sem o portão, o texto nem sai do data lake.
* **Retenção e titular** (§6): :func:`run_jobs` (laço do gateway) reescreve ``retention_days`` e apaga o que venceu,
  e apaga os eventos de um titular.

Data lake fora do ar: as leituras levantam ``ApiError`` 503; as rotas respondem ``available: false``.
"""

import base64
import hashlib
import json
import logging
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import ai_conversations_unify as unify
from openedr import ai_secret_mask, audit
from openedr.http import ApiError
from openedr.models import (
    AiContentAccess,
    AiContentGrant,
    AiContentJob,
    AiConversationSettings,
    Device,
)
from openedr.timeutil import iso, to_utc, utc_now

logger = logging.getLogger("openedr.ai_conversations")

# O feed do agente (contrato conversas-ia.md §7): ``ai_conversation_event``, no singular, como o agente o envia.
FEED = "ai_conversation_event"
SCHEMA_V = 1
SOURCES = ("transcript", "hook", "gateway", "extension")
ROLES = ("user", "assistant", "tool_call", "tool_result", "system", "subagent")
# a decisão da governança vem como ``{decisão}:{estado do encaminhamento}`` (``allow:audited``, ``deny:refused``…)
DECISIONS = ("", "allow", "audit", "ask", "deny", "would_ask", "would_deny")
# confiança da correlação sessão ↔ instância (§6 do contrato do agente); ``none`` só na extensão (sem processo)
CONFIDENCES = ("high", "medium", "low", "none")
CAPTURE_MODES = ("full", "metadata")  # os modos da política (``off`` não produz evento)
STREAMS = ("", "complete", "partial", "unobserved")
DENIED = ("deny", "would_deny")
# O agente corta em ``max_content_bytes`` (até 1 MiB) ANTES de mascarar: o rótulo ``[REDACTED:<tipo>]`` pode deixar o
# texto um pouco maior que o teto. A extensão corta em 64 KiB.
MAX_CONTENT_BYTES = 1024 * 1024 + 64 * 1024
MAX_EXTENSION_CONTENT_BYTES = 64 * 1024
RETENTION_DEFAULT = 90
RETENTION_MIN = 7
RETENTION_MAX = 730
ACCESS_TTL = timedelta(minutes=30)
MAX_EVENTS_PER_SESSION = 5000
SESSION_PAGE_MAX = 200
CLIENT_VALUES_MAX = 50_000  # hosts e usuários distintos por cliente na visão geral
SEARCH_MAX = 100
WINDOW_DAYS = 90
JUSTIFICATION_MIN = 10
JUSTIFICATION_MAX = 500

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")  # event_id, turn_id e parent_id do agente (sha256[:32])
_TOKEN = re.compile(r"^[A-Za-z0-9_.:@/+-]{1,128}$")
_ID = re.compile(r"^[A-Za-z0-9_.:@/+=#-]{1,256}$")
_DECISION = re.compile(r"^(?P<d>[a-z_]{1,32})(?::(?P<s>[a-z_]{1,32}))?$")
_KIND = re.compile(r"^[a-z0-9_]{1,40}$")
_GUID = re.compile(r"^(?:[0-9a-f]{1,16}|win):[0-9]{1,10}:[0-9]{1,20}$")
_INSTANCE = re.compile(r"^[0-9a-f]{1,16}:[0-9]{1,10}:[0-9]{1,20}$")  # ``kboot8:pid:ticks``
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CONTENT_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_VERSION = re.compile(r"^[A-Za-z0-9_.+-]{1,64}$")


class ConvError(ValueError):
    def __init__(self, path: str, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message


# ============================================================================ detectores (§2.4, §2.5, §7)


def _cpf_ok(d: str) -> bool:
    if len(d) != 11 or d == d[0] * 11:
        return False
    for n in (9, 10):
        s = sum(int(d[i]) * (n + 1 - i) for i in range(n))
        if (s * 10 % 11) % 10 != int(d[n]):
            return False
    return True


def _cnpj_ok(d: str) -> bool:
    if len(d) != 14 or d == d[0] * 14:
        return False
    for n, weights in ((12, [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]), (13, [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2])):
        s = sum(int(d[i]) * weights[i] for i in range(n))
        r = s % 11
        if (0 if r < 2 else 11 - r) != int(d[n]):
            return False
    return True


def _luhn_ok(d: str) -> bool:
    total, alt = 0, False
    for ch in reversed(d):
        v = int(ch)
        if alt:
            v = v * 2 - 9 if v > 4 else v * 2
        total += v
        alt = not alt
    return 13 <= len(d) <= 19 and total % 10 == 0


# Dados sensíveis (não são segredos): só contados para o painel de risco, o texto não muda.
SENSITIVE: tuple[tuple[str, re.Pattern[str], Any], ...] = (
    ("cpf", re.compile(r"(?<!\d)\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?!\d)"), _cpf_ok),
    ("cnpj", re.compile(r"(?<!\d)\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}(?!\d)"), _cnpj_ok),
    ("card", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), _luhn_ok),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b"), None),
    ("phone_br", re.compile(r"(?<!\d)\(?\d{2}\)?\s?9\d{4}-?\d{4}(?!\d)"), None),
)

# Chamada destrutiva (§7): pelo nome da ferramenta ou pelo argumento visível (já mascarado).
_DESTRUCTIVE_TOOL = re.compile(
    r"(?i)(?:^|[_.:-])(?:delete|drop|destroy|remove|purge|wipe|truncate|force_push)(?:$|[_.:-])"
)
_DESTRUCTIVE_ARG = re.compile(
    r"(?i)(?:\brm\s+-[a-z]*(?:rf|fr)[a-z]*\b|\bgit\s+push\b[^\n]*(?:--force\b|\s-f\b)|\bgit\s+reset\s+--hard\b"
    r"|\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b|\bterraform\s+destroy\b|\bkubectl\s+delete\b"
    r"|\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\s+if=[^\n]*\bof=/dev/|\bchmod\s+-R\s+777\b|\bdelete\s+from\s+\w+\s*(?:;|$))"
)


def mask_secrets(text: str) -> tuple[str, dict[str, int]]:
    """O texto com os segredos trocados por ``[TIPO]`` e a contagem por tipo (:mod:`ai_secret_mask`)."""
    return ai_secret_mask.mask(text)


def classify(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for kind, pattern, check in SENSITIVE:
        for m in pattern.finditer(text):
            if check is not None and not check(re.sub(r"\D", "", m.group(0))):
                continue
            counts[kind] = counts.get(kind, 0) + 1
    return counts


def is_destructive(role: str, tool_name: str, content: str) -> bool:
    if role != "tool_call":
        return False
    return bool(_DESTRUCTIVE_TOOL.search(tool_name or "")) or bool(_DESTRUCTIVE_ARG.search(content or ""))


# ============================================================================ validação estrita (§1, §2.1)


def _text(v: Any, path: str, high: int, *, empty: bool = True, pattern: re.Pattern[str] | None = None) -> str:
    if v is None and empty:
        return ""
    if not isinstance(v, str) or len(v) > high or _CONTROL.search(v):
        raise ConvError(path, f"texto de até {high} caracteres, sem controle")
    if not v and not empty:
        raise ConvError(path, "obrigatório")
    if v and pattern is not None and not pattern.fullmatch(v):
        raise ConvError(path, "formato inválido")
    return v


def _one_of(v: Any, path: str, options: tuple[str, ...]) -> str:
    v = "" if v is None else v
    if v not in options:
        raise ConvError(path, f"deve ser um de: {', '.join(o or '(vazio)' for o in options)}")
    return str(v)


def _int(v: Any, path: str, high: int = 2**53) -> int:
    if isinstance(v, str) and v.isdigit() and len(v) <= 19:
        v = int(v)
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= high:
        raise ConvError(path, f"inteiro de 0 a {high}")
    return v


def _bool(v: Any, path: str) -> bool:
    if isinstance(v, bool):
        return v
    if v in ("0", "1", "true", "false"):
        return v in ("1", "true")
    raise ConvError(path, "booleano")


def _json(v: Any, path: str) -> Any:
    if isinstance(v, str):
        if len(v) > 8192:
            raise ConvError(path, "JSON acima de 8 KiB")
        try:
            return json.loads(v)
        except ValueError as exc:
            raise ConvError(path, "JSON inválido") from exc
    return v


def _redactions(v: Any, path: str) -> dict[str, int]:
    v = _json(v, path) if v is not None else []
    if not isinstance(v, list) or len(v) > 32:
        raise ConvError(path, "lista de até 32 {kind, count}")
    out: dict[str, int] = {}
    for i, r in enumerate(v):
        if not isinstance(r, dict) or set(r) != {"kind", "count"}:
            raise ConvError(f"{path}[{i}]", "objeto {kind, count}")
        kind = r["kind"]
        if not isinstance(kind, str) or not _KIND.fullmatch(kind) or kind.startswith("platform_"):
            raise ConvError(f"{path}[{i}].kind", "token minúsculo de até 40")
        out[kind] = out.get(kind, 0) + _int(r["count"], f"{path}[{i}].count", 1_000_000)
    return out


# Sinais de injeção de instrução (contrato C6): o agente os conta no conteúdo que ENTRA (resultado de ferramenta) e os
# manda em qualquer modo de captura. São observação, nunca bloqueio. Ficam no mapa ``detections`` do armazenamento
# com o próprio nome (``injection_*``, que nenhum classificador usa) e saem dele na leitura: não são dado sensível.
INJECTION_PREFIX = "injection_"
MAX_SIGNALS = 16
_SIGNAL = re.compile(r"^injection_[a-z0-9_]{1,30}$")


def _signals(v: Any, path: str) -> dict[str, int]:
    v = _json(v, path) if v not in (None, "") else []
    if not isinstance(v, list) or len(v) > MAX_SIGNALS:
        raise ConvError(path, f"lista de até {MAX_SIGNALS} {{kind, count}}")
    out: dict[str, int] = {}
    for i, item in enumerate(v):
        if not isinstance(item, dict) or set(item) != {"kind", "count"}:
            raise ConvError(f"{path}[{i}]", "objeto {kind, count}")
        kind = item["kind"]
        if not isinstance(kind, str) or not _SIGNAL.fullmatch(kind):
            raise ConvError(f"{path}[{i}].kind", "sinal injection_* de até 40")
        out[kind] = out.get(kind, 0) + _int(item["count"], f"{path}[{i}].count", 1_000_000)
    return {k: n for k, n in out.items() if n}


TOKEN_KEYS = ("input", "output", "cache_read", "cache_creation", "reasoning")


def _tokens(v: Any, path: str) -> dict[str, int]:
    """``tokens`` do agente: ``{input, output, cache_read, cache_creation, reasoning}``, todos opcionais."""
    if v is None or v == "":
        return {}
    v = _json(v, path)
    if not isinstance(v, dict) or not set(v) <= set(TOKEN_KEYS):
        raise ConvError(path, f"objeto com {', '.join(TOKEN_KEYS)}")
    return {k: _int(v[k], f"{path}.{k}", 2**32 - 1) for k in TOKEN_KEYS if v.get(k) is not None}


def _user(v: Any, path: str) -> tuple[str, str]:
    """``user`` do agente: ``{id, name}`` (uid ou SID e o nome), os dois opcionais. Devolve (nome, id)."""
    v = _json(v, path) if v not in (None, "") else {}
    if not isinstance(v, dict) or not set(v) <= {"id", "name"}:
        raise ConvError(path, "objeto {id, name}")
    name = _text(v.get("name"), f"{path}.name", 256)
    uid = _text(v.get("id"), f"{path}.id", 256)
    return name or uid, uid


def _content(v: Any, path: str, high: int = MAX_CONTENT_BYTES) -> str | None:
    if v is None:
        return None
    if not isinstance(v, str) or _CONTENT_CONTROL.search(v):
        raise ConvError(path, "texto sem caracteres de controle (exceto quebra de linha e tabulação)")
    if len(v.encode()) > high:
        raise ConvError(path, f"acima de {high} bytes: o produtor corta no teto da política")
    return v


def _decision(v: Any, path: str) -> tuple[str, str]:
    """``{decisão}:{estado}`` → (decisão, estado do encaminhamento). No ``tool_result`` do gateway o agente manda só o
    estado final da chamada (``completed``, ``failed``, ``unknown``…, ``mcp::result`` do agente): (``""``, estado)."""
    text = _text(v, path, 65)
    if not text:
        return "", ""
    m = _DECISION.fullmatch(text)
    if m is None:
        raise ConvError(path, "{decisão}:{estado} ou só o estado")
    if m.group("s") is None and m.group("d") not in DECISIONS:
        return "", m.group("d")
    if m.group("d") not in DECISIONS:
        raise ConvError(path, f"{{decisão}}:{{estado}}, decisão um de: {', '.join(d for d in DECISIONS if d)}")
    return m.group("d"), m.group("s") or ""


# Esquema v1 do contrato do agente (conversas-ia.md §2): todo campo que o agente pode mandar. Campo fora da tabela
# recusa o evento (um agente com esquema novo manda outro ``v``).
AGENT_FIELDS = frozenset(
    {
        "v", "event_id", "ts", "observed_at", "client", "client_version", "source", "user", "host", "instance",
        "process_guid", "correlation_confidence", "correlation_reason", "session_id", "turn_id", "seq", "parent_id",
        "role", "content_kind", "native_id", "agent_id", "tool_name", "tool_call_id", "mcp_server", "tool_identity",
        "decision", "governance_call_id", "is_error", "content", "content_len_original", "content_sha256", "truncated",
        "redactions", "model", "tokens", "cwd", "capture_mode", "capture_policy_rev", "dropped_before",
        "signals",
    }
)  # fmt: skip
AGENT_REQUIRED = ("v", "event_id", "ts", "client", "source", "role", "seq", "capture_mode")


def parse_agent_row(columns: dict[str, Any]) -> dict[str, Any]:
    """Uma linha do feed ``ai_conversation_event`` (contrato do agente §2), estrita: campo fora do esquema v1, versão
    diferente ou formato inválido recusam o evento."""
    for k in columns:
        if k not in AGENT_FIELDS:
            raise ConvError(k[:64], "campo desconhecido")
    for k in AGENT_REQUIRED:
        if columns.get(k) in (None, ""):
            raise ConvError(k, "obrigatório")
    if _int(columns["v"], "v", 255) != SCHEMA_V:
        raise ConvError("v", f"esquema {SCHEMA_V}")
    role = _one_of(columns["role"], "role", ROLES)
    source = _one_of(columns["source"], "source", SOURCES)
    if source == "extension":
        raise ConvError("source", "extension só pelo lote da extensão")
    content = _content(columns.get("content"), "content")
    tokens = _tokens(columns.get("tokens"), "tokens")
    user, user_id = _user(columns.get("user"), "user")
    decision, decision_state = _decision(columns.get("decision"), "decision")
    ts = _int(columns["ts"], "ts")
    is_error = columns.get("is_error")
    event = {
        "producer_event_id": _text(columns["event_id"], "event_id", 32, empty=False, pattern=_HEX32),
        "schema_v": SCHEMA_V,
        "ts_ms": ts,
        "agent_observed_ms": _int(columns.get("observed_at") or ts, "observed_at"),
        "source": source,
        "client": _text(columns["client"], "client", 64, empty=False, pattern=_TOKEN),
        "client_version": _text(columns.get("client_version"), "client_version", 64),
        "user": user,
        "user_id": user_id,
        "host": _text(columns.get("host"), "host", 253),
        "instance": _text(columns.get("instance"), "instance", 64, pattern=_INSTANCE),
        "process_guid": _text(columns.get("process_guid"), "process_guid", 64, pattern=_GUID),
        "correlation_confidence": _one_of(
            columns.get("correlation_confidence") or "low", "correlation_confidence", CONFIDENCES[:3]
        ),
        "correlation_reason": _text(columns.get("correlation_reason"), "correlation_reason", 64, pattern=_TOKEN),
        "session_id": _text(columns.get("session_id"), "session_id", 256, pattern=_ID),
        "turn_id": _text(columns.get("turn_id"), "turn_id", 32, pattern=_HEX32),
        "seq": _int(columns["seq"], "seq", 2**63 - 1),
        "parent_id": _text(columns.get("parent_id"), "parent_id", 32, pattern=_HEX32),
        "role": role,
        "content_kind": _text(columns.get("content_kind"), "content_kind", 32, pattern=_TOKEN),
        "native_id": _text(columns.get("native_id"), "native_id", 256, pattern=_ID),
        "agent_id": _text(columns.get("agent_id"), "agent_id", 256, pattern=_ID),
        "tool_name": _text(columns.get("tool_name"), "tool_name", 256),
        "tool_call_id": _text(columns.get("tool_call_id"), "tool_call_id", 256, pattern=_ID),
        "mcp_server": _text(columns.get("mcp_server"), "mcp_server", 128, pattern=_ID),
        "tool_identity": _text(columns.get("tool_identity"), "tool_identity", 256, pattern=_ID),
        "decision": decision,
        "decision_state": decision_state,
        "governance_call_id": _text(columns.get("governance_call_id"), "governance_call_id", 128, pattern=_ID),
        "is_error": _bool(is_error, "is_error") if is_error not in (None, "") else False,
        "capture_mode": _one_of(columns["capture_mode"], "capture_mode", CAPTURE_MODES),
        "content": content,
        "content_len_original": _int(columns.get("content_len_original", 0), "content_len_original"),
        "content_sha256": _text(columns.get("content_sha256"), "content_sha256", 64, pattern=_HEX64),
        "truncated": _bool(columns.get("truncated", False), "truncated"),
        "redactions": _redactions(columns.get("redactions"), "redactions"),
        "signals": _signals(columns.get("signals"), "signals"),
        "model": _text(columns.get("model"), "model", 128),
        "tokens_in": tokens.get("input", 0),
        "tokens_out": tokens.get("output", 0),
        "tokens_cache_read": tokens.get("cache_read", 0),
        "tokens_cache_creation": tokens.get("cache_creation", 0),
        "tokens_reasoning": tokens.get("reasoning", 0),
        "cwd": _text(columns.get("cwd"), "cwd", 4096),
        "capture_policy_rev": _text(columns.get("capture_policy_rev"), "capture_policy_rev", 128, pattern=_TOKEN),
        "dropped_before": _int(columns.get("dropped_before", 0), "dropped_before", 2**32 - 1),
        "stream": "",
        "app_id": "",
        "account_kind": "",
    }
    return finish(event)


EXTENSION_FIELDS = (
    "kind", "id", "at", "app", "host", "account", "session", "turn", "seq", "role", "capture", "content",
    "contentLenOriginal", "contentSha256", "truncated", "redactions", "stream", "captureRev", "droppedBefore",
)  # fmt: skip


def parse_extension_event(e: Any, p: str, host_ok: Any, domain_re: re.Pattern[str]) -> dict[str, Any]:
    """Um evento ``kind: conversation`` do lote da extensão (§1.2), estrito (o lote inteiro é recusado pelo chamador).
    ``host_ok`` e ``domain_re`` são os validadores da 4A (host sem caminho, domínio corporativo)."""
    if not isinstance(e, dict):
        raise ConvError(p, "deve ser um objeto")
    for k in e:
        if k not in EXTENSION_FIELDS:
            raise ConvError(f"{p}.{k}", "campo desconhecido")
    for k in ("id", "at", "app", "host", "account", "session", "turn", "seq", "role", "capture", "contentSha256"):
        if k not in e:
            raise ConvError(f"{p}.{k}", "obrigatório")
    app = e["app"]
    if not isinstance(app, dict) or not set(app) <= {"id", "category"} or "id" not in app:
        raise ConvError(f"{p}.app", "objeto {id, category}")
    app_id = _text(app["id"], f"{p}.app.id", 64, empty=False, pattern=re.compile(r"^[A-Za-z0-9_.:-]{1,64}$"))
    host = e["host"]
    if not isinstance(host, str) or not host_ok(host):
        raise ConvError(f"{p}.host", "só o host, sem esquema, caminho, consulta nem porta")
    account = e["account"]
    if not isinstance(account, dict) or not set(account) <= {"kind", "domain"} or "kind" not in account:
        raise ConvError(f"{p}.account", "objeto {kind, domain}")
    kind = _one_of(account["kind"], f"{p}.account.kind", ("corporate", "personal", "unknown"))
    user = kind
    if account.get("domain") is not None:
        if kind != "corporate":
            raise ConvError(f"{p}.account.domain", "só a conta corporativa leva o domínio")
        domain = account["domain"]
        if not isinstance(domain, str) or not domain_re.fullmatch(domain):
            raise ConvError(f"{p}.account.domain", "formato inválido")
        user = f"corporate:{domain}"
    role = _one_of(e["role"], f"{p}.role", ("user", "assistant"))
    capture = _one_of(e["capture"], f"{p}.capture", CAPTURE_MODES)
    content = _content(e.get("content"), f"{p}.content", MAX_EXTENSION_CONTENT_BYTES)
    at = _int(e["at"], f"{p}.at")
    event = {
        "producer_event_id": _text(e["id"], f"{p}.id", 64, empty=False, pattern=_HEX64),
        "schema_v": SCHEMA_V,
        "ts_ms": at,
        "agent_observed_ms": at,
        "source": "extension",
        "client": (app_id if app_id.endswith("_web") else f"{app_id}_web")[:64],
        "client_version": "",
        "user": user,
        "user_id": "",
        "host": host,
        "instance": "",
        "process_guid": "",
        "correlation_confidence": "none",
        "correlation_reason": "",
        "session_id": _text(e["session"], f"{p}.session", 128, empty=False, pattern=_TOKEN),
        "turn_id": _text(e["turn"], f"{p}.turn", 128, empty=False, pattern=_TOKEN),
        "seq": _int(e["seq"], f"{p}.seq"),
        "parent_id": "",
        "role": role,
        "content_kind": "",
        "native_id": "",
        "agent_id": "",
        "tool_name": "",
        "tool_call_id": "",
        "mcp_server": "",
        "tool_identity": "",
        "decision": "",
        "decision_state": "",
        "governance_call_id": "",
        "is_error": False,
        "capture_mode": capture,
        "content": content,
        "content_len_original": _int(e.get("contentLenOriginal", 0), f"{p}.contentLenOriginal"),
        "content_sha256": _text(e["contentSha256"], f"{p}.contentSha256", 64, empty=False, pattern=_HEX64),
        "truncated": _bool(e.get("truncated", False), f"{p}.truncated"),
        "redactions": _redactions(e.get("redactions") or [], f"{p}.redactions"),
        "model": "",
        "tokens_in": 0,
        "tokens_out": 0,
        "tokens_cache_read": 0,
        "tokens_cache_creation": 0,
        "tokens_reasoning": 0,
        "cwd": "",
        "capture_policy_rev": _text(e.get("captureRev"), f"{p}.captureRev", 64, pattern=_TOKEN),
        "dropped_before": _int(e.get("droppedBefore", 0), f"{p}.droppedBefore", 2**31),
        "stream": _one_of(e.get("stream") if role == "assistant" else "", f"{p}.stream", STREAMS),
        "app_id": app_id,
        "account_kind": kind,
    }
    try:
        return finish(event)
    except ConvError as exc:
        raise ConvError(f"{p}.{exc.path}", exc.message) from exc


def finish(event: dict[str, Any]) -> dict[str, Any]:
    """Regras que valem para as duas origens: modo, papéis da ferramenta, hash, segunda máscara, classificação.

    ``content_sha256`` e ``content_len_original`` são **do original** (antes da máscara e do corte, contrato do agente
    §2): só dá para conferir quando o conteúdo é o original (sem corte e sem máscara do produtor)."""
    role, content = event["role"], event["content"]
    if event["capture_mode"] == "metadata" and content is not None:
        raise ConvError("content", "capture_mode = metadata não leva conteúdo")
    # o agente manda tool_call_id quando o cliente tem um (o gancho sem id do JSON-RPC não tem): basta um vínculo
    if role in ("tool_call", "tool_result") and not (
        event["tool_call_id"] or event.get("governance_call_id") or event["tool_name"]
    ):
        raise ConvError("tool_call_id", "tool_call e tool_result levam tool_call_id, governance_call_id ou tool_name")
    if content is not None:
        if not event["content_sha256"]:
            raise ConvError("content_sha256", "obrigatório com conteúdo")
        if not event["truncated"] and not event["redactions"]:
            raw = content.encode()
            if hashlib.sha256(raw).hexdigest() != event["content_sha256"]:
                raise ConvError("content_sha256", "não confere com o conteúdo original")
            if event["source"] != "extension" and len(raw) != event["content_len_original"]:
                raise ConvError("content_len_original", "não confere com o conteúdo original")
    late: dict[str, int] = {}
    if content is not None:
        content, late = mask_secrets(content)
    redactions = dict(event["redactions"])
    for kind, n in late.items():
        redactions[f"platform_{kind}"] = redactions.get(f"platform_{kind}", 0) + n
    event.update(
        content=content,
        redactions=redactions,
        late_mask=bool(late),
        detections={**(classify(content) if content else {}), **event.pop("signals", {})},
        destructive=is_destructive(role, event["tool_name"], content or ""),
    )
    return event


# ============================================================================ gravação (§2, §3)

COLUMNS = (
    "tenant_id", "device_id", "session_key", "event_id", "producer_event_id", "schema_v", "observed_at",
    "agent_observed_at", "received_at", "time_flag", "retention_days", "source", "client", "client_version", "user",
    "user_id", "host", "instance", "process_guid", "correlation_confidence", "correlation_reason", "session_id",
    "turn_id", "seq", "parent_id", "role", "content_kind", "native_id", "agent_id", "tool_name", "tool_call_id",
    "mcp_server", "tool_identity", "decision", "decision_state", "governance_call_id", "is_error", "capture_mode",
    "content", "content_len_original", "content_sha256", "truncated", "redactions", "detections", "late_mask",
    "destructive", "model", "tokens_in", "tokens_out", "tokens_cache_read", "tokens_cache_creation",
    "tokens_reasoning", "cwd", "capture_policy_rev", "dropped_before", "stream", "app_id", "account_kind",
)  # fmt: skip

_BOOL_COLUMNS = ("truncated", "late_mask", "destructive", "is_error")

MAX_AGE = timedelta(days=15)
MAX_FUTURE = timedelta(days=1)


def session_key(tenant: str, device: str, session_id: str) -> str:
    return hashlib.sha256(f"{tenant}|{device}|{session_id}".encode()).hexdigest()[:32]


def session_ref(e: dict[str, Any]) -> str:
    """A sessão de um evento. O agente manda ``session_id`` quando o cliente o tem; sem ele (gateway sem sessão do
    cliente), a sessão é a instância do agente de IA (ou o processo), por fonte."""
    if e["session_id"]:
        return e["session_id"]
    return f"~{e['source']}:{e['instance'] or e['process_guid'] or e['client']}"


def retention_days(db: Session, tenant_id: uuid.UUID) -> int:
    row = db.get(AiConversationSettings, tenant_id)
    return int(row.retention_days) if row is not None else RETENTION_DEFAULT


def rows(tenant: str, device: str, events: list[dict[str, Any]], received: datetime, keep_days: int) -> list[list[Any]]:
    """As linhas do armazenamento de conteúdo. Tudo depende só dos eventos e de ``received`` (o primeiro recebimento
    do lote): toda tentativa do mesmo lote produz as mesmas linhas."""
    out = []
    for e in events:
        observed = datetime.fromtimestamp(e["ts_ms"] / 1000, UTC)
        flag = ""
        if not received - MAX_AGE <= observed <= received + MAX_FUTURE:
            observed, flag = received, "clamped"
        try:
            agent_seen = datetime.fromtimestamp(e["agent_observed_ms"] / 1000, UTC)
        except (OverflowError, OSError, ValueError):
            agent_seen = observed
        row = {
            "tenant_id": tenant,
            "device_id": device,
            "session_key": session_key(tenant, device, session_ref(e)),
            "event_id": hashlib.sha256(f"{tenant}|{device}|{e['producer_event_id']}".encode()).hexdigest(),
            "observed_at": observed,
            "agent_observed_at": agent_seen,
            "received_at": received,
            "time_flag": flag,
            "retention_days": keep_days,
            "content": e["content"] or "",
            **{k: int(e[k]) for k in _BOOL_COLUMNS},
            **{k: e[k] for k in COLUMNS if k in e and k != "content" and k not in _BOOL_COLUMNS},
        }
        out.append([row[c] for c in COLUMNS])
    return out


def store(rows_: list[list[Any]], token: str, deadline: float | None = None) -> None:
    from openedr import clickhouse

    if rows_:
        clickhouse.insert_conversations(rows_, COLUMNS, f"conv:{token}", deadline)


# ============================================================================ leituras (§4.3)


def _table() -> str:
    from openedr import clickhouse

    return clickhouse.conversations_table()


def _q(tenant: str, sql: str, params: dict[str, Any]) -> list[tuple[Any, ...]]:
    from openedr import clickhouse

    return clickhouse.tenant_query(tenant, sql, params).result_rows


def _iso(v: Any) -> str:
    if isinstance(v, datetime):
        return iso(v if v.tzinfo else v.replace(tzinfo=UTC))
    return str(v)


def event_ref(v: Any) -> str:
    """O ``event_id`` de armazenamento (``FixedString(64)``, que o cliente entrega em bytes) como texto."""
    return v.decode() if isinstance(v, bytes) else str(v)


def _map(v: Any) -> list[dict[str, Any]]:
    if not isinstance(v, dict):
        return []
    return [{"kind": str(k), "count": int(n)} for k, n in sorted(v.items()) if int(n) > 0]


def _split(v: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """O mapa ``detections`` guardado em (dados sensíveis, sinais de injeção)."""
    items = _map(v)
    return (
        [i for i in items if not i["kind"].startswith(INJECTION_PREFIX)],
        [i for i in items if i["kind"].startswith(INJECTION_PREFIX)],
    )


@dataclass
class SessionFilter:
    days: int = 7
    user: str | None = None
    host: str | None = None
    device_id: str | None = None
    client: str | None = None
    project: str | None = None
    tool: str | None = None
    source: str | None = None
    risk: str | None = None


RISKS = ("sensitive", "destructive", "denied", "injection_signals", "late_mask", "loss")
# os sinais que a lista e a visão geral contam
COUNTED_RISKS = ("sensitive", "destructive", "denied", "injection_signals")

_SUMMARY = (
    "session_key, any(session_id) AS sid, any(device_id) AS dev, argMin(source, observed_at) AS src, "
    "argMin(client, observed_at) AS cli, anyIf(client_version, client_version != '') AS cver, "
    "argMin(user, observed_at) AS usr, argMaxIf(cwd, observed_at, cwd != '') AS wd, "
    "anyIf(instance, instance != '') AS inst, "
    "anyIf(process_guid, process_guid != '' AND role IN ('user', 'assistant', 'system')) AS guid, "
    "min(observed_at) AS first, max(observed_at) AS last, uniqExactIf(turn_id, turn_id != '') AS turns, "
    "count() AS n, countIf(role = 'tool_call') AS calls, "
    "countIf(role = 'tool_call' AND decision IN ('deny', 'would_deny')) AS denied_n, "
    "countIf(destructive = 1) AS destructive_n, sumMap(redactions) AS red, "
    f"sumMap(mapFilter((k, v) -> NOT startsWith(k, '{INJECTION_PREFIX}'), detections)) AS det, "
    "countIf(truncated = 1) AS trunc_n, sum(dropped_before) AS dropped_n, countIf(late_mask = 1) AS late_n, "
    "countIf(stream IN ('partial', 'unobserved')) AS partial_n, groupUniqArrayIf(8)(model, model != '') AS models, "
    "groupUniqArrayIf(32)(tool_name, tool_name != '') AS tools, countIf(capture_mode = 'full') AS with_content, "
    "countIf(capture_mode = 'metadata') AS meta_only, any(host) AS hst, groupUniqArray(4)(source) AS srcs, "
    "countIf(role = 'system' AND content_kind IN ('session_start', 'session_end')) AS ms, "
    f"sumMap(mapFilter((k, v) -> startsWith(k, '{INJECTION_PREFIX}') AND v > 0, detections)) AS inj"
)
_RISK_HAVING = {
    "sensitive": "(length(mapKeys(red)) + length(mapKeys(det))) > 0",
    "destructive": "destructive_n > 0",
    "denied": "denied_n > 0",
    "injection_signals": "length(mapKeys(inj)) > 0",
    "late_mask": "late_n > 0",
    "loss": "(dropped_n + trunc_n + partial_n) > 0",
}


def _project(cwd: str) -> str:
    parts = [p for p in re.split(r"[\\/]", cwd or "") if p]
    return parts[-1] if parts else ""


def _summary(r: tuple[Any, ...], names: dict[str, str]) -> dict[str, Any]:
    (
        key, sid, dev, src, cli, cver, usr, wd, inst, guid, first, last, turns, n, calls, denied_n, destructive_n,
        red, det, trunc_n, dropped_n, late_n, partial_n, models, tools, with_content, meta_only, hst, srcs, ms,
        inj,
    ) = r  # fmt: skip
    redactions, detections, injection = _map(red), _map(det), _map(inj)
    signals = []
    if redactions or detections:
        signals.append("sensitive")
    if destructive_n:
        signals.append("destructive")
    if denied_n:
        signals.append("denied")
    if injection:
        signals.append("injection_signals")
    if late_n:
        signals.append("late_mask")
    if dropped_n or trunc_n or partial_n:
        signals.append("loss")
    dev = str(dev)
    return {
        "key": str(key),
        "session_id": str(sid),
        "device_id": dev,
        "hostname": names.get(dev) or (str(hst) if dev.startswith("browser:") else None),
        "source": str(src),
        "client": str(cli),
        "client_version": str(cver),
        "user": str(usr),
        "project": _project(str(wd)),
        "cwd": str(wd),
        "instance": str(inst),
        "process_guid": str(guid),
        "started_at": _iso(first),
        "last_at": _iso(last),
        "turns": int(turns),
        "events": int(n),
        "tool_calls": int(calls),
        "denied": int(denied_n),
        "destructive": int(destructive_n),
        "redactions": redactions,
        "detections": detections,
        "injection": injection,
        "truncated": int(trunc_n),
        "dropped": int(dropped_n),
        "late_mask": int(late_n),
        "models": sorted(str(m) for m in models),
        "tools": sorted(str(t) for t in tools),
        "capture": "full" if not meta_only else ("metadata" if not with_content else "mixed"),
        "signals": signals,
        "sources": [x for x in unify.SOURCE_ORDER if x in {str(v) for v in srcs}],
        "raw_events": int(n),
        "milestones": int(ms),
        "part_of": None,
    }


# Contagem unificada por sessão (a mesma regra de :mod:`ai_conversations_unify`, em SQL, para a lista): chamada e
# resultado pelo ``tool_call_id`` (um por id, qualquer que seja o número de fontes e de versões dos argumentos);
# pergunta e resposta pelo hash, o maior número de ocorrências entre as fontes (a mesma frase repetida de propósito
# conta duas vezes, a mesma frase vista pelo transcript e pelo gancho conta uma); o resto, por evento. Os marcos
# (SessionStart e SessionEnd) ficam fora. Difere do detalhe só no caso raro da mesma frase nas duas fontes fora da
# janela curta.
_UNIFIED = (
    "SELECT session_key, role, k, max(n) AS m, max(dn) AS dn, max(ds) AS ds, maxMap(red) AS red, maxMap(det) AS det, "
    "max(tr) AS tr, max(lm) AS lm FROM ("
    " SELECT session_key, role, source, "
    "  multiIf(role IN ('tool_call', 'subagent', 'tool_result') AND tool_call_id != '' AND source != 'gateway', "
    "          concat('c:', tool_call_id), "
    "          role IN ('tool_call', 'subagent', 'tool_result') AND source = 'gateway', "
    "          concat('g:', if(governance_call_id != '', governance_call_id, toString(event_id))), "
    "          role IN ('user', 'assistant', 'system') AND content_sha256 != '', "
    "          concat('t:', content_sha256, ':', content_kind IN ('thinking', 'summary')), "
    "          concat('e:', toString(event_id))) AS k, "
    "  if(startsWith(k, 'c:') OR startsWith(k, 'g:'), 1, count()) AS n, "
    "  max(decision IN ('deny', 'would_deny')) AS dn, max(destructive) AS ds, maxMap(redactions) AS red, "
    "  maxMap(detections) AS det, max(truncated) AS tr, max(late_mask) AS lm "
    " FROM {table} FINAL WHERE tenant_id = {{t:String}} AND session_key IN {{keys:Array(String)}} "
    "  AND NOT (role = 'system' AND content_kind IN ('session_start', 'session_end')) "
    " GROUP BY session_key, role, source, k"
    ") GROUP BY session_key, role, k"
)


def _unified_counts(tenant: str, keys: list[str]) -> dict[str, dict[str, Any]]:
    if not keys:
        return {}
    out: dict[str, dict[str, Any]] = {}
    sql = _UNIFIED.format(table=_table())
    for key, role, _k, m, dn, ds, red, det, tr, lm in _q(tenant, sql, {"t": tenant, "keys": keys}):
        c = out.setdefault(
            str(key),
            {"events": 0, "turns": 0, "tool_calls": 0, "denied": 0, "destructive": 0, "truncated": 0, "late_mask": 0,
             "_red": {}, "_det": {}},
        )  # fmt: skip
        m = int(m)
        c["events"] += m
        if role == "user":
            c["turns"] += m
        if role == "tool_call":
            c["tool_calls"] += m
            c["denied"] += m if dn else 0
        c["destructive"] += m if ds else 0
        c["truncated"] += m if tr else 0
        c["late_mask"] += m if lm else 0
        for field, value in (("_red", red), ("_det", det)):
            for kind, n in (value or {}).items():
                c[field][str(kind)] = c[field].get(str(kind), 0) + int(n) * m
    for c in out.values():
        c["redactions"] = [{"kind": k, "count": n} for k, n in sorted(c.pop("_red").items()) if n > 0]
        c["detections"], c["injection"] = _split(c.pop("_det"))
    return out


def _part_of(tenant: str, items: list[dict[str, Any]]) -> None:
    """A sessão só do gateway MCP (``gw:<processo>``) é parte da conversa do cliente da mesma instância: aponta a
    sessão do cliente que cobre o período (lá as chamadas do gateway aparecem juntadas às do gancho e do transcript)."""
    gw = [it for it in items if it["sources"] == ["gateway"] and it["instance"]]
    if not gw:
        return
    sql = (
        f"SELECT device_id, instance, session_key, any(session_id), min(observed_at), max(observed_at) FROM {_table()} "  # noqa: S608
        "FINAL WHERE tenant_id = {t:String} AND source != 'gateway' AND instance IN {i:Array(String)} "
        "GROUP BY device_id, instance, session_key"
    )
    rows_ = _q(tenant, sql, {"t": tenant, "i": sorted({it["instance"] for it in gw})[:64]})
    slack = timedelta(minutes=2)
    for it in gw:
        first, last = _parse_ts(it["started_at"]), _parse_ts(it["last_at"])
        for dev, inst, key, sid, a, b in rows_:
            a = a if a.tzinfo else a.replace(tzinfo=UTC)
            b = b if b.tzinfo else b.replace(tzinfo=UTC)
            if str(dev) == it["device_id"] and str(inst) == it["instance"] and a - slack <= last and first <= b + slack:
                it["part_of"] = {"key": str(key), "session_id": str(sid)}
                break


def _apply_unified(tenant: str, items: list[dict[str, Any]]) -> None:
    """Troca as contagens cruas do resumo pelas unificadas (os eventos crus ficam em ``raw_events``)."""
    counts = _unified_counts(tenant, [it["key"] for it in items])
    for it in items:
        c = counts.get(it["key"])
        if c is None:
            continue
        if not c["turns"]:
            c["turns"] = it["turns"]  # sessão sem pergunta (só o gateway, por exemplo): os turnos do produtor
        it.update(c)


def _cursor(value: str | None) -> tuple[datetime, str] | None:
    if not value:
        return None
    try:
        at, key = base64.urlsafe_b64decode(value.encode()).decode().split("|", 1)
        if not re.fullmatch(r"[0-9a-f]{32}", key):
            raise ValueError
        parsed = datetime.fromisoformat(at)
        # o driver lê um horário sem fuso como local
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)), key
    except (ValueError, UnicodeDecodeError) as exc:
        raise ApiError(400, "invalid_request", "cursor inválido") from exc


def _universe(
    tenant: str, f: SessionFilter, extra: tuple[str, dict[str, Any]] | None = None
) -> tuple[list[str], list[str], dict[str, Any]]:
    """``WHERE`` (eventos), ``HAVING`` (sessões) e parâmetros de um filtro, sem o risco: o mesmo universo para a lista,
    o total dela e as contagens da visão geral."""
    if not 1 <= f.days <= WINDOW_DAYS:
        raise ApiError(400, "invalid_request", f"days de 1 a {WINDOW_DAYS}")
    if f.risk is not None and f.risk not in RISKS:
        raise ApiError(400, "invalid_request", f"risk deve ser um de: {', '.join(RISKS)}")
    params: dict[str, Any] = {"t": tenant, "since": utc_now() - timedelta(days=f.days)}
    where = ["tenant_id = {t:String}", "observed_at >= {since:DateTime64(3)}"]
    for col, value in (
        ("user", f.user),
        ("host", f.host),
        ("device_id", f.device_id),
        ("client", f.client),
        ("source", f.source),
    ):
        if value:
            params[col] = value[:256]
            where.append(f"{col} = {{{col}:String}}")
    if extra is not None:
        # a sessão inteira (todos os eventos no resumo) das que têm ao menos um evento que casa
        where.append(
            f"session_key IN (SELECT session_key FROM {_table()} WHERE tenant_id = {{t:String}} "  # noqa: S608
            f"AND observed_at >= {{since:DateTime64(3)}} AND {extra[0]})"
        )
        params.update(extra[1])
    having = []
    if f.tool:
        params["tool"] = f.tool[:128]
        having.append("has(tools, {tool:String})")
    if f.project:
        params["project"] = f.project[:256]
        having.append("(wd = {project:String} OR endsWith(wd, concat('/', {project:String})))")
    return where, having, params


_COUNTS = ", ".join(f"countIf({_RISK_HAVING[k]})" for k in COUNTED_RISKS)


def session_counts(tenant_id: uuid.UUID, f: SessionFilter) -> dict[str, int]:
    """Quantas sessões casam com o filtro (``total``, com o risco) e, sem o risco, quantas têm cada sinal: os números
    que a lista de :func:`sessions` abre."""
    tenant = str(tenant_id)
    where, having, params = _universe(tenant, f)
    matching = f"countIf({_RISK_HAVING[f.risk]})" if f.risk else "count()"
    sql = (
        f"SELECT {matching}, {_COUNTS} FROM (SELECT {_SUMMARY} FROM {_table()} FINAL "  # noqa: S608
        f"WHERE {' AND '.join(where)} GROUP BY session_key"
        + (f" HAVING {' AND '.join(having)}" if having else "")
        + ")"
    )
    total, *signals = _q(tenant, sql, params)[0]
    return {"total": int(total), **{k: int(n) for k, n in zip(COUNTED_RISKS, signals, strict=True)}}


def client_sessions(tenant_id: uuid.UUID, f: SessionFilter) -> list[dict[str, Any]]:
    """Por cliente, as sessões que ``sessions?client=<cliente>`` abre com a mesma janela: quantas, quantas com cada
    sinal, em que hosts e de quem; ``first`` é a primeira vez que o cliente apareceu na retenção inteira."""
    tenant = str(tenant_id)
    where, _having, params = _universe(tenant, f)
    # dentro do cliente, a sessão é resumida só com os eventos dele: o mesmo que filtrar por ele antes de agrupar
    sql = (
        f"SELECT c, count(), {_COUNTS}, groupUniqArray({CLIENT_VALUES_MAX})(dev), "  # noqa: S608
        f"groupUniqArrayIf({CLIENT_VALUES_MAX})(usr, usr != ''), max(last) "
        f"FROM (SELECT client AS c, {_SUMMARY} FROM {_table()} FINAL WHERE {' AND '.join(where)} AND client != '' "
        "GROUP BY client, session_key) GROUP BY c"
    )
    found = _q(tenant, sql, params)
    if not found:
        return []
    seen = f"SELECT client, min(observed_at) FROM {_table()} WHERE tenant_id = {{t:String}} GROUP BY client"  # noqa: S608
    first = {str(c): at for c, at in _q(tenant, seen, {"t": tenant})}
    n = len(COUNTED_RISKS)
    return [
        {
            "client": str(r[0]),
            "sessions": int(r[1]),
            "risks": {k: int(v) for k, v in zip(COUNTED_RISKS, r[2 : 2 + n], strict=True)},
            "devices": [str(d) for d in r[2 + n]],
            "users": [str(u) for u in r[3 + n]],
            "last": r[4 + n],
            "first": first.get(str(r[0])),
        }
        for r in found
    ]


def devices_seen(tenant_id: uuid.UUID, days: int) -> dict[str, datetime]:
    """O último evento de conversa de cada host na janela."""
    tenant = str(tenant_id)
    where, _having, params = _universe(tenant, SessionFilter(days=days))
    sql = f"SELECT device_id, max(observed_at) FROM {_table()} WHERE {' AND '.join(where)} GROUP BY device_id"  # noqa: S608
    return {str(d): at for d, at in _q(tenant, sql, params)}


def instance_clients(tenant_id: uuid.UUID, instances: list[str]) -> dict[tuple[str, str], str]:
    """O cliente de cada instância (host, instância) vista nas conversas."""
    if not instances:
        return {}
    tenant = str(tenant_id)
    sql = (
        f"SELECT device_id, instance, argMax(client, observed_at) FROM {_table()} WHERE tenant_id = {{t:String}} "  # noqa: S608
        "AND instance IN {i:Array(String)} AND source != 'gateway' AND client != '' GROUP BY device_id, instance"
    )
    return {(str(d), str(i)): str(c) for d, i, c in _q(tenant, sql, {"t": tenant, "i": instances})}


def sessions(
    db: Session,
    tenant_id: uuid.UUID,
    f: SessionFilter,
    limit: int = 50,
    cursor: str | None = None,
    extra: tuple[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    limit = max(1, min(limit, SESSION_PAGE_MAX))
    tenant = str(tenant_id)
    where, having, params = _universe(tenant, f, extra)
    if f.risk:
        having.append(_RISK_HAVING[f.risk])
    after = _cursor(cursor)
    if after is not None:
        # ``_64``: o driver manda os milissegundos; sem eles, a página seguinte pularia as sessões do mesmo segundo
        params["c_at_64"], params["c_key"] = after
        having.append("(last, session_key) < ({c_at:DateTime64(3)}, {c_key:String})")
    sql = (
        f"SELECT {_SUMMARY} FROM {_table()} FINAL WHERE {' AND '.join(where)} GROUP BY session_key"  # noqa: S608
        + (f" HAVING {' AND '.join(having)}" if having else "")
        + f" ORDER BY last DESC, session_key DESC LIMIT {limit + 1}"
    )
    result = _q(tenant, sql, params)
    from openedr.ai_inventory import hostnames

    names = hostnames(db, tenant_id, {str(r[2]) for r in result})
    items = [_summary(r, names) for r in result[:limit]]
    _apply_unified(tenant, items)
    _part_of(tenant, items)
    nxt = None
    if len(result) > limit:
        last = items[-1]
        nxt = base64.urlsafe_b64encode(f"{result[limit - 1][11].isoformat()}|{last['key']}".encode()).decode()
    return {"items": items, "next": nxt}


_EVENT_COLS = (
    "event_id, observed_at, seq, turn_id, parent_id, role, tool_name, tool_call_id, mcp_server, tool_identity, "
    "decision, model, tokens_in, tokens_out, content_len_original, content_sha256, truncated, redactions, detections, "
    "dropped_before, late_mask, stream, destructive, process_guid, correlation_confidence, capture_policy_rev, "
    "capture_mode, length(content) > 0, producer_event_id, correlation_reason, content_kind, native_id, agent_id, "
    "decision_state, governance_call_id, is_error, tokens_cache_read, tokens_cache_creation, tokens_reasoning, source, "
    "session_key"
)
_EVENT_N = 41


def _summary_of(db: Session, tenant_id: uuid.UUID, key: str) -> dict[str, Any] | None:
    if not re.fullmatch(r"[0-9a-f]{32}", key):
        raise ApiError(404, "not_found", "sessão não encontrada")
    tenant = str(tenant_id)
    sql = f"SELECT {_SUMMARY} FROM {_table()} FINAL WHERE tenant_id = {{t:String}} AND session_key = {{k:String}} GROUP BY session_key"  # noqa: S608, E501
    result = _q(tenant, sql, {"t": tenant, "k": key})
    if not result:
        return None
    from openedr.ai_inventory import hostnames

    summary = _summary(result[0], hostnames(db, tenant_id, {str(result[0][2])}))
    _part_of(tenant, [summary])
    return summary


def _event(r: tuple[Any, ...], with_content: bool) -> dict[str, Any]:
    (
        eid, at, seq, turn, parent, role, tool, call_id, server, identity, decision, model, t_in, t_out, length,
        digest, truncated, red, det, dropped, late, stream, destructive, guid, confidence, rev, capture,
        has_content, producer, reason, kind, native, agent, state_fwd, gov_call, is_error, t_cr, t_cc, t_re, source,
        skey,
    ) = r[:_EVENT_N]  # fmt: skip
    tokens = {
        k: int(v)
        for k, v in (
            ("input", t_in), ("output", t_out), ("cache_read", t_cr), ("cache_creation", t_cc), ("reasoning", t_re),
        )
        if v
    }  # fmt: skip
    detections, injection = _split(det)
    if capture == "metadata":
        state = "metadata_only"
    elif not has_content:
        state = "absent"
    else:
        state = "shown" if with_content else "restricted"
    return {
        "event_id": event_ref(eid),
        # o event_id do agente (o do produtor), preservado para a auditoria e a exportação
        "producer_event_id": str(producer),
        "session_key": str(skey),
        "source": str(source),
        "ts": _iso(at),
        "seq": int(seq),
        "turn_id": str(turn),
        "parent_id": str(parent),
        "role": str(role),
        "tool_name": str(tool),
        "tool_call_id": str(call_id),
        "mcp_server": str(server),
        "tool_identity": str(identity),
        "decision": str(decision),
        "decision_state": str(state_fwd),
        "governance_call_id": str(gov_call),
        "is_error": bool(is_error),
        "content_kind": str(kind),
        "native_id": str(native),
        "agent_id": str(agent),
        "model": str(model),
        "tokens": tokens or None,
        "content_len_original": int(length),
        "content_sha256": str(digest),
        "truncated": bool(truncated),
        "redactions": _map(red),
        "detections": detections,
        "injection": injection,
        "dropped_before": int(dropped),
        "late_mask": bool(late),
        "stream": str(stream),
        "destructive": bool(destructive),
        "process_guid": str(guid),
        "correlation_confidence": str(confidence),
        "correlation_reason": str(reason),
        "capture_policy_rev": str(rev),
        "capture_mode": str(capture),
        "content_state": state,
        "content": str(r[_EVENT_N]) if with_content and state == "shown" else None,
    }


def _linked_gateway(tenant: str, s: dict[str, Any], key: str, with_content: bool) -> list[dict[str, Any]]:
    """Os eventos do gateway MCP da mesma instância e do mesmo período, que moram na sessão do próprio gateway
    (``gw:<processo>``): candidatos à junção com as chamadas desta sessão (:func:`unify.attach_gateway`)."""
    if not s["instance"] or s["device_id"].startswith("browser:"):
        return []
    cols = _EVENT_COLS + (", content" if with_content else "")
    sql = (
        f"SELECT {cols} FROM {_table()} FINAL WHERE tenant_id = {{t:String}} AND device_id = {{d:String}} "  # noqa: S608
        "AND source = 'gateway' AND instance = {i:String} AND session_key != {k:String} "
        "AND observed_at BETWEEN {a:DateTime64(3)} AND {b:DateTime64(3)} "
        f"ORDER BY observed_at, seq, event_id LIMIT {MAX_EVENTS_PER_SESSION}"
    )
    params = {
        "t": tenant,
        "d": s["device_id"],
        "i": s["instance"],
        "k": key,
        "a": _parse_ts(s["started_at"]) - timedelta(minutes=2),
        "b": _parse_ts(s["last_at"]) + timedelta(minutes=2),
    }
    return [_event(r, with_content) for r in _q(tenant, sql, params)]


def _storage_parents(events: list[dict[str, Any]]) -> None:
    # o pai do produtor aponta o event_id do produtor; a console navega pelo event_id de armazenamento
    by_producer = {e["producer_event_id"]: e["event_id"] for e in events}
    for e in events:
        e["parent_id"] = by_producer.get(e["parent_id"], "") if e["parent_id"] else ""


def session_detail(db: Session, tenant_id: uuid.UUID, key: str, with_content: bool) -> dict[str, Any]:
    """Resumo, eventos de origem, itens unificados, marcos e sinais. ``with_content`` falso: a coluna ``content`` nem
    é lida (``content_state`` diz por que o texto não veio).

    ``events`` são os eventos crus de cada fonte (com o ``event_id`` de armazenamento e o do produtor, para a
    auditoria e a exportação); ``items`` são os mesmos fatos unificados por turno (:mod:`ai_conversations_unify`):
    a tela, as contagens, os sinais de risco e a árvore usam os itens."""
    summary = _summary_of(db, tenant_id, key)
    if summary is None:
        raise ApiError(404, "not_found", "sessão não encontrada")
    tenant = str(tenant_id)
    cols = _EVENT_COLS + (", content" if with_content else "")
    sql = (
        f"SELECT {cols} FROM {_table()} FINAL WHERE tenant_id = {{t:String}} AND session_key = {{k:String}} "  # noqa: S608
        f"ORDER BY observed_at, seq, event_id LIMIT {MAX_EVENTS_PER_SESSION}"
    )
    events = [_event(r, with_content) for r in _q(tenant, sql, {"t": tenant, "k": key})]
    _storage_parents(events)
    linked: list[dict[str, Any]] = []
    if not any(e["source"] == "gateway" for e in events):
        gateway = _linked_gateway(tenant, summary, key, with_content)
        _storage_parents(gateway)
        linked, _ = unify.attach_gateway(events, gateway)
    events.extend(linked)
    u = unify.unify(events)
    summary.update(unify.counts(u["items"], u["milestones"], u["turns"]), raw_events=len(events))
    summary["linked_gateway_sessions"] = sorted({e["session_key"] for e in linked})
    return {
        "session": summary,
        "events": events,
        "items": u["items"],
        "milestones": u["milestones"],
        "risk": risk_of(u["items"]),
    }


def risk_of(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Os sinais de risco sobre os itens unificados (``id``) ou, sem unificação, sobre os eventos (``event_id``)."""
    tests = {
        "sensitive": lambda e: bool(e["redactions"] or e["detections"]),
        "destructive": lambda e: e["destructive"],
        "denied": lambda e: e["role"] == "tool_call" and e["decision"] in DENIED,
        "injection_signals": lambda e: bool(e["injection"]),
        "late_mask": lambda e: e["late_mask"],
        "loss": lambda e: e["dropped_before"] > 0 or e["truncated"] or e["stream"] in ("partial", "unobserved"),
    }
    out = []
    for signal, test in tests.items():
        ids = [e["id"] if "id" in e else e["event_id"] for e in events if test(e)]
        if ids:
            out.append({"signal": signal, "count": len(ids), "event_ids": ids[:50]})
    return out


# ---------------------------------------------------------------------------- árvore de chamadas


def _node(kind: str, label: str, **kw: Any) -> dict[str, Any]:
    base = {
        "id": kw.pop("id", f"{kind}:{uuid.uuid4().hex[:12]}"),
        "kind": kind,
        "label": label,
        "detail": "",
        "ts": None,
        "event_id": None,
        "decision": "",
        "destructive": False,
        "process_guid": "",
        "children": [],
        "link": "conversation",
        "sources": [],
    }
    base.update(kw)
    return base


def _parse_ts(v: str) -> datetime:
    return datetime.fromisoformat(v.replace("Z", "+00:00"))


def tree(db: Session, tenant_id: uuid.UUID, key: str) -> dict[str, Any]:
    """Agente → turno → chamada → subagente → processo filho → arquivo e rede, sobre os itens unificados (uma chamada
    vista pelo transcript, pelo gancho e pelo gateway é um nó). O vínculo chamada → processo é ``exact`` quando o
    produtor deu o guid do filho (o do gateway MCP, por exemplo), ``time_window`` quando é um filho do processo do
    agente que nasceu entre a chamada e o resultado; o que não deu para provar vai em ``gaps``, e ``processes`` diz se
    os processos estão no data lake e por onde pivotar (``process_guid`` e instância) quando não estão."""
    from openedr import search

    detail = session_detail(db, tenant_id, key, with_content=False)
    s, items = detail["session"], detail["items"]
    by_id = {i["id"]: i for i in items}
    tenant = str(tenant_id)
    gaps: list[str] = []
    root = _node(
        "agent",
        f"{s['client']} · {s['user'] or 'usuário desconhecido'}",
        id="agent",
        detail=s["hostname"] or s["device_id"],
        ts=s["started_at"],
        process_guid=s["process_guid"],
    )
    turns: dict[str, dict[str, Any]] = {}
    nodes: dict[str, dict[str, Any]] = {}
    for i in items:
        if i["role"] == "user":
            t = _node("turn", "Pergunta", id=f"turn:{i['id']}", ts=i["ts"], event_id=i["id"], sources=i["sources"])
            turns[i["id"]] = t
            root["children"].append(t)
    for i in items:
        if i["role"] not in ("tool_call", "subagent"):
            continue
        kind = "tool_call" if i["role"] == "tool_call" else "subagent"
        res = by_id.get(i["result_id"]) if i["result_id"] else None
        label = i["tool_name"] or ("subagente" if kind == "subagent" else "ferramenta")
        if i["mcp_server"] and not label.startswith(f"mcp__{i['mcp_server']}__"):
            label = f"{i['mcp_server']} · {label}"
        n = _node(
            kind,
            label,
            id=f"{kind}:{i['id']}",
            ts=i["ts"],
            event_id=i["id"],
            decision=i["decision"],
            destructive=i["destructive"],
            detail="resultado recebido" if res else ("negada" if i["decision"] in DENIED else "sem resultado"),
            process_guid=i["process_guid"] if i["process_guid"] != s["process_guid"] else "",
            sources=i["sources"],
        )
        nodes[i["id"]] = n
        parent = nodes.get(i["parent_id"]) if i["parent_id"] else None
        if parent is None or parent["kind"] not in ("tool_call", "subagent"):
            parent = turns.get(i["turn_id"]) or root
        parent["children"].append(n)
    device = s["device_id"]
    processes = {
        "state": "found",
        "device_id": device,
        "process_guid": s["process_guid"],
        "instance": s["instance"],
        "at": s["started_at"],
    }
    if device.startswith("browser:"):
        processes["state"] = "browser"
        return {"root": root, "gaps": ["Sessão de navegador: sem processos no endpoint."], "processes": processes}
    agent_guid = s["process_guid"]
    children: list[dict[str, Any]] = []
    if agent_guid:
        try:
            pt = search.process_tree_by_guid(tenant, device, agent_guid, _parse_ts(s["last_at"]) + timedelta(minutes=5))
            children = pt["children"]
            if pt["process"] is None:
                processes["state"] = "missing"
                gaps.append(
                    "O processo do agente não está no data lake: a sessão é anterior ao sensor ou está fora da "
                    "retenção, ou a conversa chegou sem a telemetria de processos do host. As chamadas aparecem, mas "
                    "os processos filhos, os arquivos e a rede não podem ser ligados a elas."
                )
        except ApiError as exc:
            if exc.status != 400:
                raise
            processes["state"] = "no_guid"
            gaps.append("O processo do agente não tem guid válido.")
    else:
        processes["state"] = "no_guid"
        gaps.append("O produtor não informou o processo do agente: os processos filhos não podem ser ligados.")
    used: set[str] = set()
    for n in _walk(root):
        if n["kind"] != "tool_call" or n["decision"] in DENIED:
            continue
        i = by_id[n["event_id"]]
        res = by_id.get(i["result_id"]) if i["result_id"] else None
        start = _parse_ts(i["ts"]) - timedelta(seconds=2)
        end = (_parse_ts(res["ts"]) if res else _parse_ts(i["ts"]) + timedelta(minutes=2)) + timedelta(seconds=5)
        procs: list[tuple[dict[str, Any], str]] = []
        if n["process_guid"]:
            exact = None
            try:
                exact = search.process_tree_by_guid(tenant, device, n["process_guid"], end)["process"]
            except ApiError as exc:
                if exc.status != 400:
                    raise
            stub = {"columns": {"process_guid": n["process_guid"]}, "observed_at": _parse_ts(i["ts"])}
            procs.append((exact or stub, "exact"))
            if exact is None:
                gaps.append(f"O processo {n['process_guid']} da chamada {n['label']} não está no data lake.")
        for c in children:
            g = str((c.get("columns") or {}).get("process_guid") or "")
            at = c["observed_at"] if c["observed_at"].tzinfo else c["observed_at"].replace(tzinfo=UTC)
            if g and g not in used and g != n["process_guid"] and start <= at <= end:
                procs.append((c, "time_window"))
        for proc, link in procs:
            cols = proc.get("columns") or {}
            g = str(cols.get("process_guid") or "")
            used.add(g)
            pn = _node(
                "process",
                str(cols.get("path") or g).rsplit("/", 1)[-1] or "processo",
                id=f"process:{g}",
                detail=str(cols.get("cmdline") or "")[:300],
                ts=_iso(proc["observed_at"]),
                process_guid=g,
                link=link,
            )
            pn["children"] = _activity(
                tenant, device, g, _parse_ts(i["ts"]) - timedelta(minutes=1), end + timedelta(minutes=10)
            )
            n["children"].append(pn)
    return {"root": root, "gaps": gaps, "processes": processes}


def _walk(n: dict[str, Any]) -> list[dict[str, Any]]:
    out = [n]
    for c in n["children"]:
        out.extend(_walk(c))
    return out


def _activity(
    tenant: str, device: str, guid: str, start: datetime, end: datetime, depth: int = 1
) -> list[dict[str, Any]]:
    """Arquivos, rede e netos de um processo filho (os feeds com ``process_guid``); dos netos, também os arquivos e a
    rede (``depth``: um nível a mais, o script que chama ``cat`` e ``curl``)."""
    from openedr import search

    out: list[dict[str, Any]] = []
    plans = (
        ("process_events", "parent_guid", "process"),
        ("file_events", "process_guid", "file"),
        ("network_connections", "process_guid", "network"),
        ("dns_events", "process_guid", "network"),
        ("net_ai_attribution", "process_guid", "network"),
    )
    for feed, column, kind in plans:
        try:
            items = search.search_events(
                tenant, start=start, end=end, feed=feed, device_id=device,
                filters=[search.Filter(column, "eq", guid)], limit=20, skip_indexes=True,
            )["items"]  # fmt: skip
        except ApiError:
            continue
        for it in items:
            c = it.get("columns") or {}
            if kind == "process":
                label = str(c.get("path") or "").rsplit("/", 1)[-1] or "processo"
                detail = str(c.get("cmdline") or "")[:300]
            elif kind == "file":
                label = str(c.get("target_path") or c.get("path") or "arquivo")
                detail = str(c.get("action") or "")
            elif feed == "dns_events":
                label, detail = str(c.get("query") or ""), "DNS"
            elif feed == "net_ai_attribution":
                label = f"{c.get('domain') or c.get('remote_address')}:{c.get('remote_port')}"
                detail = f"{c.get('bytes_sent') or 0} B enviados · {c.get('destination_app') or 'destino'}"
            else:
                label = f"{c.get('sni') or c.get('remote_address')}:{c.get('remote_port')}"
                detail = f"{c.get('protocol') or ''} {c.get('direction') or ''}".strip()
            node = _node(
                kind,
                label[:300],
                id=f"{kind}:{it['event_id']}",
                detail=detail,
                ts=_iso(it["observed_at"]),
                process_guid=str(c.get("process_guid") or ""),
                link="exact",
            )
            if kind == "process" and depth > 0 and node["process_guid"] and node["process_guid"] != guid:
                node["children"] = _activity(tenant, device, node["process_guid"], start, end, depth - 1)
            out.append(node)
    return out


# ---------------------------------------------------------------------------- busca no conteúdo


def _like(q: str) -> str:
    return "%" + q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _snippet(text: str, q: str, width: int = 90) -> str:
    i = text.lower().find(q.lower())
    if i < 0:
        return text[: width * 2]
    start, end = max(0, i - width), min(len(text), i + len(q) + width)
    return ("…" if start else "") + text[start:end] + ("…" if end < len(text) else "")


def search_content(
    db: Session, tenant_id: uuid.UUID, q: str, days: int, user: str | None = None, client: str | None = None
) -> list[dict[str, Any]]:
    q = q.strip()
    if not 3 <= len(q) <= 200 or _CONTROL.search(q):
        raise ApiError(400, "invalid_request", "termo de 3 a 200 caracteres")
    if not 1 <= days <= WINDOW_DAYS:
        raise ApiError(400, "invalid_request", f"days de 1 a {WINDOW_DAYS}")
    tenant = str(tenant_id)
    params: dict[str, Any] = {"t": tenant, "since": utc_now() - timedelta(days=days), "like": _like(q), "q": q}
    where = [
        "tenant_id = {t:String}",
        "observed_at >= {since:DateTime64(3)}",
        "capture_mode = 'full'",
        "lower(content) LIKE {like:String}",  # o índice ngrambf_v1 sobre lower(content) descarta os grânulos
        "positionCaseInsensitiveUTF8(content, {q:String}) > 0",
    ]
    for col, value in (("user", user), ("client", client)):
        if value:
            params[col] = value[:256]
            where.append(f"{col} = {{{col}:String}}")
    sql = (
        f"SELECT session_key, event_id, observed_at, role, device_id, user, client, content, source, content_sha256 "  # noqa: S608
        f"FROM {_table()} FINAL WHERE {' AND '.join(where)} ORDER BY observed_at DESC LIMIT {SEARCH_MAX}"
    )
    result = _q(tenant, sql, params)
    from openedr.ai_inventory import hostnames

    names = hostnames(db, tenant_id, {str(r[4]) for r in result})
    # unificação por turno (ai_conversations_unify): o mesmo texto visto pelo transcript e pelo gancho é um achado só,
    # com as fontes; a mesma frase de novo, fora da janela ou na mesma fonte, é outro achado
    hits: list[dict[str, Any]] = []
    for k, eid, at, role, dev, usr, cli, content, source, digest in result:
        at_ms = int((at if at.tzinfo else at.replace(tzinfo=UTC)).timestamp() * 1000)
        same = next(
            (
                h
                for h in hits
                if digest
                and h["_k"] == (str(k), str(role), str(digest))
                and source not in h["sources"]
                and abs(h["_ms"] - at_ms) <= unify.TEXT_WINDOW_MS
            ),
            None,
        )
        if same is not None:
            same["sources"].append(str(source))
            same["event_ids"].append(event_ref(eid))
            if source == "transcript":  # o transcript fala primeiro (o que o modelo viu)
                same["event_id"] = event_ref(eid)
            continue
        hits.append(
            {
                "_k": (str(k), str(role), str(digest)),
                "_ms": at_ms,
                "session_key": str(k),
                "event_id": event_ref(eid),
                "event_ids": [event_ref(eid)],
                "sources": [str(source)],
                "ts": _iso(at),
                "role": str(role),
                "hostname": names.get(str(dev)),
                "user": str(usr),
                "client": str(cli),
                "snippet": _snippet(str(content), q),
            }
        )
    for h in hits:
        h.pop("_k"), h.pop("_ms")
        h["sources"] = [x for x in unify.SOURCE_ORDER if x in h["sources"]]
    return hits


# ---------------------------------------------------------------------------- pivôs


def pivot(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    device_id: str | None,
    guids: set[str],
    instances: set[str],
    days: int,
    basis: str,
) -> dict[str, Any]:
    """As sessões de ``device_id`` cujos eventos têm um dos ``guids`` ou ``instances`` (ou qualquer sessão do
    dispositivo, se os dois vierem vazios)."""
    conds = []
    params: dict[str, Any] = {}
    if guids:
        params["guids"] = sorted(g for g in guids if _GUID.fullmatch(g))[:64]
        conds.append("process_guid IN {guids:Array(String)}")
    if instances:
        params["insts"] = sorted(i for i in instances if _INSTANCE.fullmatch(i))[:16]
        conds.append("instance IN {insts:Array(String)}")
    extra = (f"({' OR '.join(conds)})", params) if conds else None
    page = sessions(db, tenant_id, SessionFilter(days=days, device_id=device_id), limit=50, extra=extra)
    items = []
    for it in page["items"]:
        match = []
        if it["instance"] and it["instance"] in instances:
            match.append("mesma instância do agente de IA")
        if it["process_guid"] and it["process_guid"] in guids:
            match.append("mesmo processo do agente")
        if not match:
            match.append("chamada de ferramenta no mesmo processo" if conds else basis)
        items.append({**it, "match": "; ".join(match)})
    return {"basis": basis, "items": items}


def alert_keys(alert: Any) -> tuple[set[str], set[str]]:
    summary = alert.summary or {}
    guids = {str(summary.get("process_guid") or "")}
    ctx = summary.get("context") if isinstance(summary.get("context"), dict) else {}
    for node in ctx.get("lineage") or []:
        if isinstance(node, dict) and node.get("guid"):
            guids.add(str(node["guid"]))
    if isinstance(ctx.get("parent"), dict) and ctx["parent"].get("guid"):
        guids.add(str(ctx["parent"]["guid"]))
    instances = {str(summary.get("behavior_ai_instance") or "")}
    return {g for g in guids if g}, {i for i in instances if i}


# ============================================================================ acesso ao conteúdo (§4)


def grant_state(g: AiContentGrant, now: datetime | None = None) -> str:
    now = now or utc_now()
    if g.revoked_at is not None:
        return "revoked"
    if g.expires_at is not None and to_utc(g.expires_at) <= now:
        return "expired"
    return "active"


def has_grant(db: Session, principal: Any) -> bool:
    """``ai_content:view``: uma concessão ativa para este usuário. Conta de serviço nunca."""
    if getattr(principal, "service_account", None) is not None or principal.user.is_service:
        return False
    rows_ = db.execute(
        select(AiContentGrant).where(
            AiContentGrant.tenant_id == principal.tenant_id, AiContentGrant.user_id == principal.user.id
        )
    ).scalars()
    return any(grant_state(g) == "active" for g in rows_)


def require_grant(db: Session, principal: Any) -> None:
    if not has_grant(db, principal):
        raise ApiError(
            403,
            "ai_content_forbidden",
            "ver o conteúdo das conversas exige a permissão ai_content:view, concedida por um administrador",
        )


def check_justification(text: str | None) -> str:
    j = (text or "").strip()
    if not JUSTIFICATION_MIN <= len(j) <= JUSTIFICATION_MAX or _CONTROL.search(j):
        raise ApiError(
            422, "justification_required", f"justificativa de {JUSTIFICATION_MIN} a {JUSTIFICATION_MAX} caracteres"
        )
    return j


def open_access(
    db: Session, principal: Any, scope: str, justification: str, ip: str | None, session_key_: str | None = None,
    query: str | None = None,
) -> AiContentAccess:  # fmt: skip
    require_grant(db, principal)
    j = check_justification(justification)
    now = utc_now()
    row = AiContentAccess(
        tenant_id=principal.tenant_id,
        user_id=principal.user.id,
        scope=scope,
        session_key=session_key_,
        query=(query or "")[:256] or None,
        justification=j,
        ip=ip,
        created_at=now,
        expires_at=now + ACCESS_TTL,
    )
    db.add(row)
    db.flush()
    audit.record(
        db,
        action=f"ai_content.{'access' if scope == 'session' else scope}",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="ai_session" if session_key_ else "ai_content",
        target_id=session_key_,
        ip=ip,
        detail={"access_id": str(row.id), "justification": j, **({"query": row.query} if row.query else {})},
    )
    return row


def valid_access(db: Session, principal: Any, access_id: str | None, key: str) -> AiContentAccess | None:
    if not access_id:
        return None
    try:
        aid = uuid.UUID(access_id)
    except ValueError:
        return None
    row = db.get(AiContentAccess, aid)
    if (
        row is None
        or row.tenant_id != principal.tenant_id
        or row.user_id != principal.user.id
        or row.scope != "session"
        or row.session_key != key
        or to_utc(row.expires_at) <= utc_now()
    ):
        return None
    return row if has_grant(db, principal) else None


def current_access(db: Session, principal: Any, key: str) -> AiContentAccess | None:
    """O acesso vigente do usuário a esta sessão (justificado há menos de 30 min), para a tela oferecer a releitura
    com ``?access=``: não devolve conteúdo por si; cada leitura com o bilhete é auditada."""
    if not has_grant(db, principal):
        return None
    return db.execute(
        select(AiContentAccess)
        .where(
            AiContentAccess.tenant_id == principal.tenant_id,
            AiContentAccess.user_id == principal.user.id,
            AiContentAccess.scope == "session",
            AiContentAccess.session_key == key,
            AiContentAccess.expires_at > utc_now(),
        )
        .order_by(AiContentAccess.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()


def record_view(db: Session, principal: Any, access: AiContentAccess, key: str, shown: int, ip: str | None) -> None:
    audit.record(
        db,
        action="ai_content.view",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="ai_session",
        target_id=key,
        ip=ip,
        detail={"access_id": str(access.id), "justification": access.justification, "events_shown": shown},
    )


# ============================================================================ retenção e titular (§6)


def set_retention(db: Session, principal: Any, days: int, ip: str | None) -> AiConversationSettings:
    if not RETENTION_MIN <= days <= RETENTION_MAX:
        raise ApiError(422, "invalid_request", f"retenção de {RETENTION_MIN} a {RETENTION_MAX} dias")
    row = db.get(AiConversationSettings, principal.tenant_id)
    before = int(row.retention_days) if row is not None else RETENTION_DEFAULT
    if row is None:
        row = AiConversationSettings(tenant_id=principal.tenant_id)
        db.add(row)
    row.retention_days, row.updated_by, row.updated_at = days, principal.user.id, utc_now()
    if days < before:
        db.add(
            AiContentJob(
                tenant_id=principal.tenant_id,
                kind="retention",
                retention_days=days,
                reason=f"retenção reduzida de {before} para {days} dias",
                requested_by=principal.user.id,
            )
        )
    audit.record(
        db,
        action="ai_content.retention",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="ai_conversation_settings",
        target_id=str(principal.tenant_id),
        ip=ip,
        detail={"before": before, "after": days},
    )
    return row


def request_erasure(db: Session, principal: Any, subject: str, reason: str, ip: str | None) -> AiContentJob:
    s = (subject or "").strip()
    r = (reason or "").strip()
    if not 1 <= len(s) <= 254 or _CONTROL.search(s):
        raise ApiError(422, "invalid_request", "titular: o usuário do SO ou a conta, até 254 caracteres")
    if not 8 <= len(r) <= 500:
        raise ApiError(422, "invalid_request", "motivo de 8 a 500 caracteres (ex.: o protocolo do pedido do titular)")
    job = AiContentJob(
        tenant_id=principal.tenant_id, kind="erase_subject", subject=s, reason=r, requested_by=principal.user.id
    )
    db.add(job)
    db.flush()
    audit.record(
        db,
        action="ai_content.erase_requested",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="ai_content_job",
        target_id=str(job.id),
        ip=ip,
        detail={"subject": s, "reason": r},
    )
    return job


def run_jobs(db: Session, limit: int = 20) -> int:
    """Executa os trabalhos pendentes (gateway: a credencial de escrita do armazenamento de conteúdo). Mutações
    síncronas; uma falha fica em ``failed`` depois de 5 tentativas."""
    from openedr import clickhouse

    jobs = (
        db.execute(
            select(AiContentJob)
            .where(AiContentJob.state == "pending")
            .order_by(AiContentJob.requested_at)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        .scalars()
        .all()
    )
    done = 0
    for job in jobs:
        table = clickhouse.conversations_table()
        params: dict[str, Any] = {"t": str(job.tenant_id)}
        try:
            ch = clickhouse.client()
            if job.kind == "erase_subject":
                params["s"] = job.subject or ""
                ch.command(
                    f"ALTER TABLE {table} DELETE WHERE tenant_id = {{t:String}} "
                    "AND (lower(user) = lower({s:String}) OR user_id = {s:String})",
                    parameters=params,
                    settings={"mutations_sync": 2},
                )
            else:
                params["d"] = int(job.retention_days or RETENTION_DEFAULT)
                ch.command(
                    f"ALTER TABLE {table} UPDATE retention_days = {{d:UInt16}} WHERE tenant_id = {{t:String}} "
                    "AND retention_days > {d:UInt16}",
                    parameters=params,
                    settings={"mutations_sync": 2},
                )
                ch.command(
                    f"ALTER TABLE {table} DELETE WHERE tenant_id = {{t:String}} "
                    "AND observed_at < now64(3) - toIntervalDay({d:UInt16})",
                    parameters=params,
                    settings={"mutations_sync": 2},
                )
            job.state, job.executed_at, job.error = "done", utc_now(), None
            done += 1
        except Exception as exc:  # noqa: BLE001 - registrado no trabalho; tenta de novo no próximo ciclo
            job.attempts = int(job.attempts or 0) + 1
            job.error = f"{type(exc).__name__}"[:256]
            if job.attempts >= 5:
                job.state = "failed"
            logger.warning("ai_content_job %s failed: %s", job.id, type(exc).__name__)
        audit.record(
            db,
            action=f"ai_content.{job.kind}.{job.state}",
            actor_type="system",
            actor_id=None,
            tenant_id=job.tenant_id,
            target_type="ai_content_job",
            target_id=str(job.id),
            ip=None,
            detail={"subject": job.subject, "retention_days": job.retention_days, "attempts": job.attempts},
        )
    return done


def device_label(db: Session, tenant_id: uuid.UUID, device_id: str) -> str | None:
    try:
        d = db.get(Device, uuid.UUID(device_id))
    except ValueError:
        return None
    return d.hostname if d is not None and d.tenant_id == tenant_id else None
