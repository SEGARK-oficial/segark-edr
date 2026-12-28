"""Risco da chamada (contrato do agente ``governanca-ativa.md`` §15): o objeto opcional ``governance.risk`` e o que ele
muda na decisão. Porte de ``crates/core/46_app_control/governance_risk.rs``: só sobe. A janela de injeção e a ferramenta
que mudou levam a decisão da regra a ``audit``, ``ask`` ou ``deny``, nunca abaixo do que ela já era. Puro, sem E/S.

No host, quem guarda a janela, a ferramenta alterada e a trava é o broker; no simulador, quem as informa é o operador
(:class:`Exposure`). Mudou lá, mude aqui: ``tests/fixtures/ai_governance_risk_vectors.json`` compara os dois.
"""

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from openedr import ai_command_line as cmdline
from openedr.ai_sensitive_paths import CREDENTIAL, classify

ACTIONS = ("off", "audit", "ask", "deny")
LOCK_MODES = ("off", "audit", "enforce")
MIN_S, MAX_S, DEFAULT_S = 60, 3600, 900
EVIDENCE = ("credential", "external_send")
INJECTION, TOOL_CHANGED, AUTO_LOCKED = "injection_risk", "tool_changed", "auto_locked"
_RANK = {"allow": 0, "audit": 1, "ask": 2, "deny": 3}
_MAX_STRINGS = 4096  # textos dos argumentos examinados à procura de caminho


@dataclass(frozen=True)
class Exposure:
    """O que se sabe da chamada no momento da decisão."""

    injection: bool = False  # há janela de injeção aberta para a sessão (ou a instância) dela
    tool_changed: bool = False  # a identidade da ferramenta mudou e ninguém aprovou a nova


class Facts(Protocol):
    """O que a decisão já calculou da chamada (``ai_governance_policy._Facts``)."""

    call: Any
    n: dict[str, Any]
    builtin: bool

    def command(self) -> cmdline.Analysis | None: ...


def raised(p: dict[str, Any], base: str, exempt: bool, e: Exposure, f: Facts) -> tuple[str, str] | None:
    """A decisão elevada e o motivo; ``None`` = fica como a regra decidiu. ``exempt``: regra com exceção vigente, que a
    janela não sobe (a ferramenta que mudou sobe: a exceção é de antes)."""

    def raises(d: str) -> bool:
        # ``audit`` sobre ``audit`` não sobe nada, mas troca o motivo: mostra, na observação, o que subiria
        return d != "off" and (_RANK[d] > _RANK[base] or d == base == "audit")

    out = None
    change, injection = p["tool_change"]["action"], p["injection"]["action"]
    if e.tool_changed and raises(change):
        out = (change, TOOL_CHANGED)
    if (
        e.injection
        and not exempt
        and raises(injection)
        and (out is None or _RANK[injection] >= _RANK[out[0]])
        and sensitive(f)
    ):
        out = (injection, INJECTION)
    return out


# Ferramentas nativas que não tocam o host: perguntas à pessoa, plano, lista de tarefas e busca de ferramentas. A
# decisão segue sem classe para elas; a janela é que não as sobe. ``Skill`` fica de fora de propósito (traz instrução
# nova); ``Agent`` (antes ``Task``) entra só como subagente comum, cujas chamadas passam pelo gancho na mesma sessão.
_HARMLESS = {
    "claude_code": frozenset(
        (
            "ToolSearch",
            "AskUserQuestion",
            "EnterPlanMode",
            "ExitPlanMode",
            "TaskCreate",
            "TaskGet",
            "TaskList",
            "TaskUpdate",
        )
    ),
    "codex": frozenset(("update_plan",)),
}
_SUBAGENT_ARGS = frozenset(("prompt", "description", "subagent_type", "model", "run_in_background"))
# Nativas que buscam ou enviam à rede e são classificadas como leitura.
_NETWORK_TOOLS = frozenset(("WebFetch", "WebSearch"))


def harmless(f: Facts) -> bool:
    c = f.call
    if c.channel != "hook" or not f.builtin:
        return False
    subagent = (
        c.client == "claude_code"
        and c.tool in ("Agent", "Task")
        and isinstance(c.args, dict)
        and _SUBAGENT_ARGS.issuperset(c.args)
    )
    return subagent or c.tool in _HARMLESS.get(c.client, ())


def sensitive(f: Facts) -> bool:
    """A chamada pode causar dano se quem a pediu foi o texto que entrou? Leitura e edição comuns de arquivo do projeto
    não contam: subir tudo faria a pessoa aprovar sem ler."""
    if harmless(f):
        return False
    action = f.n["action"]
    if action not in ("read", "write") or (action == "write" and not f.builtin):
        return True
    if action == "read":
        if f.builtin and f.call.tool in _NETWORK_TOOLS:
            return True
        if not f.builtin and any(s.startswith(("http://", "https://")) for s in _strings(f.call.args)):
            return True
    return _touches(f, lambda _c: True)


def corroboration(f: Facts) -> str | None:
    """A chamada toca uma credencial ou manda dado para fora? (:data:`EVIDENCE`). Destino que a linha não mostra
    (variável) não corrobora: a trava só nasce do que se vê."""
    if harmless(f):
        return None
    if _touches(f, lambda c: c == CREDENTIAL):
        return "credential"
    line = _command(f)
    return "external_send" if line is not None and _sends_out(line) else None


def _command(f: Facts) -> cmdline.Analysis | None:
    return None if f.n["action"] in ("read", "write") else f.command()


def _strings(v: Any) -> list[str]:
    """Todos os textos dos argumentos (a profundidade já foi limitada na normalização)."""
    out: list[str] = []
    todo = [v]
    while todo and len(out) < _MAX_STRINGS:
        x = todo.pop()
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, list):
            todo.extend(x)
        elif isinstance(x, dict):
            todo.extend(x[k] for k in sorted(x))
    return out


_PATCH_FILE = re.compile(r"^\*\*\* (?:Add File|Update File|Delete File|Move to): (.*)$", re.MULTILINE)
# O espaço do Rust (``char::is_whitespace``): o ``\s`` do Python conta também \x1c-\x1f.
_SPACE = re.compile("[\t-\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]")
_GLUED = re.compile(r"[=@:,]")


def _mentions(word: str, want: Callable[[str], bool]) -> bool:
    """Um caminho pode vir colado numa opção (``--file=~/.ssh/x``), num envio (``@~/.netrc``) ou num destino."""

    def hit(p: str) -> bool:
        cls = classify(p) if "/" in p or p.startswith(".") else None
        return cls is not None and want(cls)

    # texto com espaço é prosa (mensagem de commit), a não ser que comece como caminho
    if _SPACE.search(word) and not word.startswith(("/", "~", ".", cmdline.QUOTED)):
        return False
    return hit(word) or any(hit(p) for p in _GLUED.split(word))


def _touches(f: Facts, want: Callable[[str], bool]) -> bool:
    def is_a(p: str | None) -> bool:
        cls = classify(p) if p is not None else None
        return cls is not None and want(cls)

    call = f.call
    if any(is_a(p) for p in (f.n["resource"], call.resource_real, call.resource_view)):
        return True
    line = _command(f)
    if line is not None:
        return any(_mentions(w, want) for w in line.paths())
    # numa ferramenta nativa conhecida o resto dos argumentos é conteúdo, não caminho
    loose = not f.builtin or f.n["action"] == "unknown"
    return any(
        any(is_a(p.strip()) for p in _PATCH_FILE.findall(s)) or (loose and _mentions(s, want))
        for s in _strings(call.args)
    )


# ----------------------------------------------------------------------------- envio para fora

_LOCAL_SUFFIXES = (".local", ".localhost", ".localdomain", ".internal", ".lan", ".home.arpa", ".test")
_LOCAL_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "0.0.0.0/32",
        "::1/128",
        "::/128",
        "fc00::/7",
        "fe80::/10",
    )
)


def _external(host: str) -> bool:
    """Destino claramente fora da máquina e da rede local."""
    h = host.rstrip(".").lower()
    if not h or any(c <= cmdline.PROCSUB for c in h):
        return False
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        ip = ipaddress.ip_address(h) if "%" not in h else None
    except ValueError:
        # ``http://3221226219/`` é um endereço IPv4 escrito como número
        number = int(h) if re.fullmatch(r"\+?[0-9]{1,64}", h) else 0
        ip = ipaddress.IPv4Address(number) if 1 << 24 <= number < 1 << 32 else None
    if ip is not None:
        return not any(ip.version == n.version and ip in n for n in _LOCAL_NETS)
    return "." in h and not h.endswith(_LOCAL_SUFFIXES)


def _host_of(url: str) -> str:
    """O host de uma URL, com ou sem esquema."""
    rest = url.split("://", 1)[1] if "://" in url else url
    host = re.split(r"[/?#]", rest, maxsplit=1)[0].rsplit("@", 1)[-1]
    return host[1:].split("]", 1)[0] if host.startswith("[") else host.split(":", 1)[0]


# Opções de uma letra com valor.
_CURL_VALUES = "AbcCdDeEFHKmoPQrtTuUwxXyYz"
_CURL_DATA = frozenset(
    (
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-ascii",
        "--data-urlencode",
        "--form",
        "--form-string",
        "--json",
        "--upload-file",
    )
)
_CURL_LONG_VALUES = frozenset(
    (
        "--header",
        "--output",
        "--request",
        "--user",
        "--user-agent",
        "--max-time",
        "--connect-timeout",
        "--cookie",
        "--cookie-jar",
        "--cacert",
        "--cert",
        "--key",
        "--proxy",
        "--retry",
        "--retry-delay",
        "--write-out",
        "--resolve",
        "--referer",
        "--config",
        "--range",
        "--interface",
        "--oauth2-bearer",
        "--aws-sigv4",
        "--dump-header",
    )
)
_WGET_VALUES = "aeioOPQtTUwBADIRXl"
_WGET_DATA = frozenset(("--post-data", "--post-file", "--body-data", "--body-file"))
_WGET_LONG_VALUES = frozenset(("--header", "--user-agent", "--output-document", "--method"))


def _uploads(args: list[str], values: str, data: str, long_data: frozenset[str], long_values: frozenset[str]) -> bool:
    """Manda dado (não só busca), e para fora? ``values``: opções de uma letra com valor; ``data``: as que mandam."""
    sends, hosts = False, []
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("--"):
            name, eq, inline = a.partition("=")
            is_data = name in long_data
            sends |= is_data
            value = inline if eq else None
            if not eq and (is_data or name == "--url" or name in long_values):
                value = args[i] if i < len(args) else None
                i += 1
            if name == "--url" and value is not None:
                hosts.append(_host_of(value))
        elif len(a) > 1 and a.startswith("-"):
            # ``-sSfd x``: as letras até a primeira que leva valor, que come o resto ou a próxima palavra
            for at, c in enumerate(a[1:], start=2):
                sends |= c in data
                if c in values:
                    i += at == len(a)
                    break
        else:
            hosts.append(_host_of(a))
    return sends and any(_external(h) for h in hosts)


def _command_sends(name: str, args: list[str]) -> bool:
    if name == "curl":
        return _uploads(args, _CURL_VALUES, "dFT", _CURL_DATA, _CURL_LONG_VALUES)
    if name == "wget":
        return _uploads(args, _WGET_VALUES, "", _WGET_DATA, _WGET_LONG_VALUES)
    if name in ("scp", "rsync"):  # cópia para fora: o destino é a última palavra
        to = args[-1] if args else ""
        remote = "://" in to or (":" in to and "/" not in to.split(":", 1)[0])
        return remote and _external(_host_of(to))
    if name in ("nc", "ncat", "netcat"):
        listens = any(w.startswith("-") and not w.startswith("--") and "l" in w for w in args)
        return not listens and any(not w.startswith("-") and _external(_host_of(w)) for w in args)
    if name == "socat":
        kinds = ("tcp", "tcp4", "tcp6", "openssl", "ssl", "udp")
        pairs = [w.split(":", 1) for w in args if ":" in w]
        return any(k.lower() in kinds and _external(_host_of(d)) for k, d in pairs)
    return False


def _sends_out(a: cmdline.Analysis) -> bool:
    """Algum comando da linha manda dado a um endereço externo?"""
    return any(_command_sends(name, args) for name, args in a.commands()) or any(
        _external(_host_of(w[len("/dev/tcp/") :])) for w in a.paths() if w.startswith(("/dev/tcp/", "/dev/udp/"))
    )


# ----------------------------------------------------------------------------- registro (``result`` de ai_tool_calls)

RESULT_MAX = 128
_AUTO_LOCK = re.compile(r"auto_lock:(auto-[A-Za-z0-9_.-]{1,59}):(credential|external_send):([0-9]{1,11})")
_WOULD_LOCK = re.compile(r"would_lock:(credential|external_send)(?::(limit|breaker))?")
AUTO_LOCK_ID = re.compile(r"auto-[A-Za-z0-9_.-]{1,59}")


def result_of(text: Any) -> dict[str, Any] | None:
    """O que o agente escreveu em ``result`` sobre a trava local (§15.4): ``auto_lock:<id>:<causa>:<fim>`` ou
    ``would_lock:<causa>[:limit|:breaker]``. Qualquer outro texto, ou um malformado, é ``None``: a linha segue como
    está, sem virar trava."""
    if not isinstance(text, str) or len(text) > RESULT_MAX:
        return None
    if m := _AUTO_LOCK.fullmatch(text):
        return {"kind": "auto_lock", "lock_id": m[1], "cause": m[2], "until": int(m[3]), "stopped_by": None}
    if m := _WOULD_LOCK.fullmatch(text):
        return {"kind": "would_lock", "lock_id": None, "cause": m[1], "until": None, "stopped_by": m[2]}
    return None
