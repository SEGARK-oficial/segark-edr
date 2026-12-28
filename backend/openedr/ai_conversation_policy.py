"""Captura de conversas de IA na política ``app_control`` (``docs/features/investigacao-conversas-ia.md`` §5). Puro,
sem E/S.

A seção é a do agente: ``governance.conversation_capture`` dentro da v2/v3 assinada (contrato do agente
``docs/contratos/conversas-ia.md`` §4, ``crates/core/46_app_control/conversation.rs``), em ``snake_case`` e com o
esquema estrito do agente. Este módulo é o porte de ``ConversationCapture::from_value`` e ``effective``: a plataforma
recusa o que o agente recusaria.

* :func:`validate` — a seção (modos ``off``, ``metadata`` e ``full``; teto de 1 KiB a 1 MiB; ``clients``;
  ``sources``; ``cwd``; ``backfill_hours``; ``exclusions`` que só reduzem).
* :func:`validate_groups` — ``conversation_capture_groups``, chave **da plataforma** no topo do documento (nunca vai
  ao agente): reduções por grupo de dispositivos, resolvidas na compilação (o agente não conhece grupos; por usuário,
  use ``exclusions``).
* :func:`for_device` — a seção entregue a um dispositivo: a da política com o modo reduzido pelos grupos dele.
* :func:`for_extension` — a forma resolvida para a extensão do navegador (canal próprio da 4A): os mesmos modos e o
  mesmo padrão; as exclusões por conta (e-mail) viram o SHA-256 da conta.
"""

import hashlib
import re
from typing import Any

SECTION = "conversation_capture"  # dentro de ``governance``
GROUPS = "conversation_capture_groups"  # no topo do documento; só da plataforma
MODES = ("off", "metadata", "full")  # ordem de restrição: o menor vence
_RANK = {m: i for i, m in enumerate(MODES)}
DEFAULT_MODE = "full"
MIN_CONTENT_BYTES = 1024
MAX_CONTENT_BYTES = 1024 * 1024
DEFAULT_CONTENT_BYTES = 64 * 1024
DEFAULT_BACKFILL_HOURS = 24
MAX_BACKFILL_HOURS = 720
MAX_EXCLUSIONS = 256
MAX_GROUPS = 256
SOURCES = ("transcript", "hook", "gateway", "extension")
CWD_RULES = ("full", "home_relative", "hash", "omit")
# A extensão do navegador manda cada mensagem num lote de 256 KiB: o teto dela é menor que o do agente.
EXTENSION_MAX_CONTENT_BYTES = 64 * 1024
_FIELDS = ("mode", "max_content_bytes", "clients", "sources", "cwd", "backfill_hours", "exclusions")
_EXCLUSION_FIELDS = ("id", "mode", "users", "clients", "cwd_prefixes")
_TOKEN = re.compile(r"^[A-Za-z0-9_.:-]+$")


class CaptureError(ValueError):
    def __init__(self, path: str, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message


def _token_ok(v: Any, high: int) -> bool:
    return isinstance(v, str) and 0 < len(v) <= high and bool(_TOKEN.fullmatch(v))


def _text_ok(v: Any, high: int) -> bool:
    # ``text_ok`` do agente: não vazio depois de aparar, até ``high`` caracteres, sem caractere de controle (Cc)
    return (
        isinstance(v, str)
        and bool(v.strip())
        and len(v) <= high
        and not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in v)
    )


def _uint(v: Any, path: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v < 2**32:
        raise CaptureError(path, "inteiro sem sinal de 32 bits")
    return v


def _mode(v: Any, path: str) -> str:
    if v not in MODES:
        raise CaptureError(path, f"deve ser um de: {', '.join(MODES)}")
    return str(v)


def _strings(v: Any, path: str) -> list[str]:
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise CaptureError(path, "lista de textos")
    return list(v)


def default() -> dict[str, Any]:
    """O padrão do agente sem a seção (decisão do dono de 20/12/2026): ``full``, 64 KiB, todas as fontes e clientes,
    ``home_relative``, 24 h."""
    return {
        "mode": DEFAULT_MODE,
        "max_content_bytes": DEFAULT_CONTENT_BYTES,
        "clients": None,
        "sources": None,
        "cwd": "home_relative",
        "backfill_hours": DEFAULT_BACKFILL_HOURS,
        "exclusions": [],
    }


def validate(section: Any, path: str = f"governance.{SECTION}") -> dict[str, Any]:
    """A seção normalizada (padrões preenchidos). ``None`` é o padrão (o agente trata ``null`` como ausente). Recusa
    com :class:`CaptureError` o que ``ConversationCapture::from_value`` recusaria."""
    if section is None:
        return default()
    if not isinstance(section, dict):
        raise CaptureError(path, "deve ser um objeto")
    for k in section:
        if k not in _FIELDS:
            raise CaptureError(f"{path}.{k}", "campo desconhecido")
    if "mode" not in section:
        raise CaptureError(f"{path}.mode", "obrigatório")
    mode = _mode(section["mode"], f"{path}.mode")
    max_bytes = _uint(section.get("max_content_bytes", DEFAULT_CONTENT_BYTES), f"{path}.max_content_bytes")
    if not MIN_CONTENT_BYTES <= max_bytes <= MAX_CONTENT_BYTES:
        raise CaptureError(f"{path}.max_content_bytes", f"de {MIN_CONTENT_BYTES} a {MAX_CONTENT_BYTES}")
    clients = section.get("clients")
    if clients is not None:
        clients = _strings(clients, f"{path}.clients")
        if not clients or len(clients) > 64 or not all(_token_ok(c, 64) for c in clients):
            raise CaptureError(f"{path}.clients", "1 a 64 identificadores")
    sources = section.get("sources")
    if sources is not None:
        sources = _strings(sources, f"{path}.sources")
        if not sources or any(s not in SOURCES for s in sources):
            raise CaptureError(f"{path}.sources", f"subconjunto não vazio de {', '.join(SOURCES)}")
    cwd = section.get("cwd", "home_relative")
    if cwd not in CWD_RULES:
        raise CaptureError(f"{path}.cwd", f"deve ser um de: {', '.join(CWD_RULES)}")
    backfill = _uint(section.get("backfill_hours", DEFAULT_BACKFILL_HOURS), f"{path}.backfill_hours")
    if backfill > MAX_BACKFILL_HOURS:
        raise CaptureError(f"{path}.backfill_hours", f"até {MAX_BACKFILL_HOURS}")
    raw = section.get("exclusions", [])
    if not isinstance(raw, list):
        raise CaptureError(f"{path}.exclusions", "deve ser uma lista")
    if len(raw) > MAX_EXCLUSIONS:
        raise CaptureError(f"{path}.exclusions", f"até {MAX_EXCLUSIONS}")
    exclusions: list[dict[str, Any]] = []
    ids: set[str] = set()
    for i, x in enumerate(raw):
        xp = f"{path}.exclusions[{i}]"
        if not isinstance(x, dict):
            raise CaptureError(xp, "deve ser um objeto")
        for k in x:
            if k not in _EXCLUSION_FIELDS:
                raise CaptureError(f"{xp}.{k}", "campo desconhecido")
        for k in ("id", "mode"):
            if k not in x:
                raise CaptureError(f"{xp}.{k}", "obrigatório")
        xid = x["id"]
        if not _token_ok(xid, 64) or xid in ids:
            raise CaptureError(f"{xp}.id", "token de até 64, único")
        ids.add(xid)
        xmode = _mode(x["mode"], f"{xp}.mode")
        if xmode == "full":
            raise CaptureError(f"{xp}.mode", "off ou metadata (uma exclusão nunca amplia)")
        users = _strings(x.get("users", []), f"{xp}.users")
        xclients = _strings(x.get("clients", []), f"{xp}.clients")
        prefixes = _strings(x.get("cwd_prefixes", []), f"{xp}.cwd_prefixes")
        if not users and not xclients and not prefixes:
            raise CaptureError(xp, "sem seletor (users, clients ou cwd_prefixes)")
        if not (
            len(users) <= 256
            and len(xclients) <= 64
            and len(prefixes) <= 64
            and all(_text_ok(u, 256) for u in users)
            and all(_token_ok(c, 64) for c in xclients)
            and all(_text_ok(p, 1024) for p in prefixes)
        ):
            raise CaptureError(xp, "users (≤256), clients (≤64) ou cwd_prefixes (≤64) inválidos")
        item: dict[str, Any] = {"id": xid, "mode": xmode}
        for k, v in (("users", users), ("clients", xclients), ("cwd_prefixes", prefixes)):
            if v:
                item[k] = v
        exclusions.append(item)
    return {
        "mode": mode,
        "max_content_bytes": max_bytes,
        "clients": clients,
        "sources": sources,
        "cwd": cwd,
        "backfill_hours": backfill,
        "exclusions": exclusions,
    }


def validate_groups(raw: Any) -> list[dict[str, Any]]:
    """``conversation_capture_groups``: ``[{id, group, mode}]``, modo ``off`` ou ``metadata`` (só reduz)."""
    p = GROUPS
    if not isinstance(raw, list) or len(raw) > MAX_GROUPS:
        raise CaptureError(p, f"lista de até {MAX_GROUPS}")
    out: list[dict[str, Any]] = []
    ids: set[str] = set()
    groups: set[str] = set()
    for i, g in enumerate(raw):
        gp = f"{p}[{i}]"
        if not isinstance(g, dict):
            raise CaptureError(gp, "deve ser um objeto")
        for k in g:
            if k not in ("id", "group", "mode"):
                raise CaptureError(f"{gp}.{k}", "campo desconhecido")
        if not _token_ok(g.get("id"), 64) or g["id"] in ids:
            raise CaptureError(f"{gp}.id", "token de até 64, único")
        ids.add(g["id"])
        name = g.get("group")
        if not _text_ok(name, 128) or name != name.strip():
            raise CaptureError(f"{gp}.group", "nome do grupo, de 1 a 128 caracteres")
        if name in groups:
            raise CaptureError(f"{gp}.group", "grupo repetido")
        groups.add(name)
        mode = _mode(g.get("mode"), f"{gp}.mode")
        if mode == "full":
            raise CaptureError(f"{gp}.mode", "off ou metadata (uma redução por grupo nunca amplia)")
        out.append({"id": g["id"], "group": name, "mode": mode})
    return out


def section_of(document: dict[str, Any] | None) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
    """(a seção normalizada, as reduções por grupo, se a seção é o padrão por ausência) de um documento
    ``app_control``. A seção só existe dentro de ``governance`` (v2 ou v3)."""
    doc = document or {}
    gov = doc.get("governance") if isinstance(doc.get("governance"), dict) else None
    raw = gov.get(SECTION) if gov is not None else None
    groups = validate_groups(doc[GROUPS]) if doc.get(GROUPS) is not None else []
    if raw is None:
        return default(), groups, True
    return validate(raw), groups, False


def strictest(*modes: str) -> str:
    return min(modes, key=lambda m: _RANK[m])


def group_mode(section: dict[str, Any], groups: list[dict[str, Any]], names: set[str] | frozenset[str]) -> str:
    """O modo de um dispositivo: o da política reduzido pelas reduções dos grupos dele."""
    return strictest(section["mode"], *(g["mode"] for g in groups if g["group"] in names))


def wire(section: dict[str, Any]) -> dict[str, Any]:
    """A seção como o agente a lê: só os campos presentes (``clients``/``sources`` ausentes = todos)."""
    out: dict[str, Any] = {
        "mode": section["mode"],
        "max_content_bytes": section["max_content_bytes"],
        "cwd": section["cwd"],
        "backfill_hours": section["backfill_hours"],
    }
    if section["clients"] is not None:
        out["clients"] = list(section["clients"])
    if section["sources"] is not None:
        out["sources"] = list(section["sources"])
    if section["exclusions"]:
        out["exclusions"] = [dict(x) for x in section["exclusions"]]
    return out


def for_device(
    section: dict[str, Any], groups: list[dict[str, Any]], names: set[str] | frozenset[str]
) -> dict[str, Any]:
    """``governance.conversation_capture`` de um dispositivo (grupos já resolvidos)."""
    return wire({**section, "mode": group_mode(section, groups, names)})


def effective(section: dict[str, Any], subject: dict[str, Any]) -> str:
    """``ConversationCapture::effective``: ``subject`` tem ``client``, ``source``, ``users`` (lista) e ``cwd``."""
    m = section["mode"]
    if m == "off":
        return m
    if section["clients"] is not None and subject.get("client") not in section["clients"]:
        return "off"
    if section["sources"] is not None and subject.get("source") not in section["sources"]:
        return "off"
    users = [str(u).lower() for u in subject.get("users") or []]
    cwd = subject.get("cwd")
    for x in section["exclusions"]:
        user_ok = not x.get("users") or any(u.lower() in users for u in x["users"])
        client_ok = not x.get("clients") or subject.get("client") in x["clients"]
        cwd_ok = not x.get("cwd_prefixes") or cwd is None or any(path_within(cwd, p) for p in x["cwd_prefixes"])
        if user_ok and client_ok and cwd_ok:
            m = strictest(m, x["mode"])
    return m


def _norm_path(p: str) -> str:
    s = "".join("/" if c == "\\" else c.lower() for c in p)
    while len(s) > 1 and s.endswith("/"):
        s = s[:-1]
    return s


def path_within(cwd: str, prefix: str) -> bool:
    c, p = _norm_path(cwd), _norm_path(prefix)
    return c == p or (c.startswith(p) and (p.endswith("/") or c[len(p) : len(p) + 1] == "/"))


def account_hash(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()


def for_extension(
    section: dict[str, Any],
    groups: list[dict[str, Any]],
    names: set[str] | frozenset[str],
    rev: str,
    identifies: bool = False,
) -> dict[str, Any]:
    """O objeto injetado na política gerenciada da extensão (canal próprio da 4A), com os modos do agente:

    * ``mode`` = o do grupo; ``off`` se ``sources`` não inclui ``extension``;
    * ``maxContentBytes`` = o da política, até 64 KiB (o lote da extensão é menor);
    * ``accounts``: as exclusões só por usuário com e-mail viram o SHA-256 da conta (nunca o nome). As exclusões com
      ``clients`` ou ``cwd_prefixes`` não valem no navegador (não há cliente de IA local nem diretório);
    * exclusão por usuário que o navegador não tem como reconhecer nunca vira conteúdo capturado: com um usuário sem
      e-mail (login, uid, SID), ou se nenhum app da política lê a conta (``identifies``), o modo cai para ``metadata``
      para todos. Onde a conta é lida, a extensão faz o mesmo enquanto ela for desconhecida (``modoEfetivo``)."""
    mode = group_mode(section, groups, names)
    if section["sources"] is not None and "extension" not in section["sources"]:
        mode = "off"
    accounts: dict[str, str] = {}
    unresolved = False
    for x in section["exclusions"]:
        if x.get("clients") or x.get("cwd_prefixes") or _RANK[x["mode"]] >= _RANK[mode]:
            continue
        for u in x.get("users") or []:
            if "@" in u:
                h = account_hash(u)
                accounts[h] = strictest(accounts.get(h, x["mode"]), x["mode"])
            else:
                unresolved = True
    if unresolved or (accounts and not identifies):
        mode = strictest(mode, "metadata")
    return {
        "rev": rev,
        "mode": mode,
        "maxContentBytes": min(section["max_content_bytes"], EXTENSION_MAX_CONTENT_BYTES),
        "accounts": [{"sha256": h, "mode": m} for h, m in sorted(accounts.items())],
    }
