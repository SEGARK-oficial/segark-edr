"""Leitura limitada de linha de comando para as regras de ferramenta, igual à do agente (contrato do agente
``governanca-ativa.md`` §4.1, ``governance_shell.rs``): o simulador da console tem de decidir como o host.

Não é um shell: separa a linha em comandos simples (``;``, ``&&``, ``||``, ``|``, ``&``, nova linha, subshell,
``$(…)``, crases, ``<(…)``, corpo de heredoc), resolve aspas e escapes, tira invólucros conhecidos (``sudo``, ``env``,
``xargs``, ``sh -c``…) e compara o executável pelo nome-base. O que só a execução conhece (variável, substituição,
curinga) é **desconhecido**: casa em regra restritiva e nunca em permissiva. Tudo tem teto; estourou, a linha inteira é
desconhecida. Sem E/S.

Mudou lá, mude aqui: ``tests/fixtures/ai_governance_command_vectors.json`` é a cópia dos vetores do agente.
"""

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from enum import IntEnum

MAX_SEGMENTS = 256
MAX_NESTING = 8
MAX_WORDS = 16_384

OPEN = "\x00"  # desconhecido fora de aspas: pode virar zero ou várias palavras
GLOB = "\x01"  # curinga: desconhecido, mas no mesmo nível de diretório
QUOTED = "\x02"  # desconhecido entre aspas (ou $HOME/$PWD): continua uma palavra só
PROCSUB = "\x03"  # substituição de processo
_MARKER = re.compile(r"[\x00-\x03]")
_TOKENS = re.compile(r"[\w.-]+")
_CODE_PATHS = re.compile(r"[\w./~-]+")
_BLANK = frozenset(" \t\n;&|()")
_DIGITS = frozenset("0123456789")
_NAME = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789")
_KEYWORDS = frozenset(
    ("if", "then", "do", "while", "until", "else", "elif", "!", "{", "coproc", "fi", "done", "esac", "}")
)
_STOP = re.compile(r"[ \t\n\r\x0c;&|]")
_CLOSE = {"[": re.compile(r"\]"), "{": re.compile(r"\}")}
_ASSIGNED_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class Hit(IntEnum):
    NO = 0
    UNKNOWN = 1
    YES = 2


@dataclass
class Segment:
    words: list[str] = field(default_factory=list)
    more: bool = False  # recebe argumentos que a linha não mostra (``xargs``)
    plain: bool = False  # como escrito: sem atribuição, sem redirecionar para arquivo
    derived: bool = False  # veio de dentro de um invólucro: a regra permissiva olha só o invólucro
    code: frozenset[str] = frozenset()  # as palavras citadas no código embutido (``python -c``)
    code_open: bool = False


@dataclass
class _Pattern:
    words: list[str]
    partial: bool  # a última palavra é só o começo (o ``prefix`` não termina em espaço)
    exact: bool


def _pattern(p: str, exact: bool) -> _Pattern | None:
    if any(c in p for c in ";|&<>()$`\"'\\\n") or _MARKER.search(p):
        return None
    words = p.split()
    return _Pattern(words, not exact and not p[-1:].isspace(), exact) if words else None


def _basename(s: str) -> str:
    return s.rsplit("/", 1)[-1]


def _exe(w: str) -> str | None:
    """Nome-base do executável; ``None`` = só a execução sabe."""
    b = _basename(w)
    return b if OPEN not in w and b and not _MARKER.search(b) else None


def _word_hit(w: str, p: str, partial: bool) -> Hit:
    m = _MARKER.search(w)
    if m is None:
        return Hit.YES if (partial and w.startswith(p)) or w == p else Hit.NO
    head = w[: m.start()]
    if partial and head.startswith(p):
        return Hit.YES
    if not p.startswith(head):
        return Hit.NO
    if OPEN in w:
        return Hit.UNKNOWN
    tail = _MARKER.split(w)[-1]
    if not partial and not p.endswith(tail):
        return Hit.NO
    if QUOTED not in w and PROCSUB not in w:
        a, b = w.count("/"), p.count("/")
        if (not head and p.startswith("-")) or a < b or (not partial and a != b):
            return Hit.NO
    return Hit.UNKNOWN


_KUBE = ("-n", "--namespace", "--context", "--kube-context", "--kubeconfig", "--cluster", "--user", "-s", "--server")
_CONTAINERS = ("-H", "--host", "-c", "--context", "--config", "-l", "--log-level")
# Opções globais com valor antes do subcomando (``git -C dir push``).
_GLOBAL_VALUE_OPTS: dict[str, tuple[str, ...]] = {
    "git": ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"),
    "docker": _CONTAINERS,
    "podman": _CONTAINERS,
    "kubectl": _KUBE,
    "helm": _KUBE,
}


def _after_options(words: list[str], value_opts: tuple[str, ...]) -> int:
    i = 1
    while i < len(words) and len(words[i]) > 1 and words[i].startswith("-"):
        i += 2 if words[i] in value_opts else 1
    return min(i, len(words))


def _tokens(s: str) -> list[str]:
    return _TOKENS.findall(s)


def _rest_hit(seg: Segment, start: int, p: _Pattern) -> Hit:
    rest, pats = seg.words[start:], p.words[1:]
    hit = Hit.YES
    for i, pw in enumerate(pats):
        if i >= len(rest):
            return Hit.UNKNOWN if seg.more else Hit.NO
        h = _word_hit(rest[i], pw, p.partial and i + 1 == len(pats))
        if h == Hit.NO:
            return Hit.NO
        hit = min(hit, h)
        if hit == Hit.UNKNOWN and OPEN in rest[i]:
            return Hit.UNKNOWN
    if p.exact and len(rest) > len(pats):
        return Hit.UNKNOWN if all(OPEN in w for w in rest[len(pats) :]) else Hit.NO
    return Hit.UNKNOWN if p.exact and seg.more else hit


def _cites(seg: Segment, p: _Pattern) -> bool:
    need = [t for i, w in enumerate(p.words) for t in _tokens(_basename(w) if i == 0 else w)]
    last = need.pop() if p.partial and need else None
    return all(t in seg.code for t in need) and (last is None or any(t.startswith(last) for t in seg.code))


def _restrictive(seg: Segment, p: _Pattern) -> Hit:
    if seg.code_open or (seg.code and _cites(seg, p)):
        return Hit.UNKNOWN
    if not seg.words:
        return Hit.NO
    first, p0 = seg.words[0], p.words[0]
    name = _exe(first)
    if name is None:
        return Hit.UNKNOWN
    partial = p.partial and len(p.words) == 1
    as_written = not _MARKER.search(first) and _word_hit(first, p0, partial) == Hit.YES
    if not as_written and _word_hit(name, _basename(p0), partial) == Hit.NO:
        return Hit.NO
    return max(_rest_hit(seg, 1, p), _rest_hit(seg, _after_options(seg.words, _GLOBAL_VALUE_OPTS.get(name, ())), p))


def _permissive(seg: Segment, p: _Pattern) -> bool:
    if not seg.words or not seg.plain:
        return False
    first = _word_hit(seg.words[0], p.words[0], p.partial and len(p.words) == 1)
    return first == Hit.YES and _rest_hit(seg, 1, p) == Hit.YES


@dataclass
class Analysis:
    segments: list[Segment] = field(default_factory=list)
    # Alvos de redirecionamento, valores de atribuição e caminhos citados em código embutido: nenhuma regra os compara,
    # mas dizem que arquivo a linha toca (o risco da chamada, contrato §15).
    files: list[str] = field(default_factory=list)
    incomplete: bool = False

    def restrictive(self, p: str, exact: bool) -> Hit:
        """``deny`` e ``ask``: casa se **algum** comando casa, ou se algum só se conhece na execução. Padrão com
        metacaractere de shell só se compara com o texto literal (fora daqui)."""
        unknown = self.incomplete or any(s.code_open or (s.words and _exe(s.words[0]) is None) for s in self.segments)
        base = Hit.UNKNOWN if unknown else Hit.NO
        pat = _pattern(p, exact)
        if pat is None:
            return base
        return max(base, max((_restrictive(s, pat) for s in self.segments), default=Hit.NO))

    def permissive(self, p: str) -> bool:
        """``allow`` e ``audit`` por prefixo: **todos** os comandos da linha, como escritos, casam."""
        pat = _pattern(p, False)
        if pat is None or self.incomplete or not self.segments:
            return False
        return all(s.derived or _permissive(s, pat) for s in self.segments)

    def commands(self) -> Iterator[tuple[str, list[str]]]:
        """Cada comando da linha com o executável conhecido: nome-base e argumentos."""
        for s in self.segments:
            name = _exe(s.words[0]) if s.words else None
            if name is not None:
                yield name, s.words[1:]

    def paths(self) -> Iterator[str]:
        """Tudo o que pode ser o caminho de um arquivo que a linha toca."""
        for s in self.segments:
            yield from s.words
        yield from self.files


def _code_paths(s: str) -> list[str]:
    """Os caminhos escritos dentro de um código (``open('/x/y')``)."""
    return [t for t in _CODE_PATHS.findall(s) if len(t.encode()) > 1 and "/" in t]


def analyze(text: str) -> Analysis:
    cx = _Expander()
    cx.script(text, 0, False)
    return cx.out


def analyze_argv(argv: Iterable[str]) -> Analysis:
    """Um comando já dividido em argumentos (``["bash","-lc","…"]``)."""
    cx = _Expander()
    cx.command(_Raw(words=list(argv)[:MAX_WORDS]), [], 0, False, False)
    return cx.out


# ============================================================================ leitura


@dataclass
class _Raw:
    words: list[str] = field(default_factory=list)
    changed: bool = False
    piped: bool = False
    bodies: list[int] = field(default_factory=list)  # entrada escrita na linha (heredoc, ``<<<``)
    stdin_procsub: bool = False


@dataclass
class _Body:
    text: str = ""
    open: bool = False  # ``<<<`` com pedaço desconhecido
    expands: bool = False  # heredoc com variável ou substituição no corpo


@dataclass
class _Heredoc:
    delim: str
    strip: bool
    quoted: bool
    body: int


class _Cur:
    __slots__ = ("on", "quote_at", "text")

    def __init__(self) -> None:
        self.text: list[str] = []
        self.on = False
        self.quote_at: int | None = None  # tamanho do texto na primeira aspa ou escape

    def mark(self, c: str) -> None:
        self.on = True
        self.text.append(c)

    def quoted(self) -> None:
        self.on = True
        if self.quote_at is None:
            self.quote_at = len(self.text)


_WORD, _OUT, _IN, _HERE = range(4)  # para onde vai a próxima palavra


def _assignment(t: str, quote_at: int | None) -> bool:
    eq = t.find("=")
    if eq < 0:
        return False
    name = re.split(r"[\[\x01]", t[:eq].rstrip("+"), maxsplit=1)[0]
    return (quote_at is None or quote_at > eq) and bool(_ASSIGNED_NAME.fullmatch(name))


class _Reader:
    def __init__(self, text: str, words: int) -> None:
        self.s = text
        self.i = 0
        self.raws: list[_Raw] = []
        self.bodies: list[_Body] = []
        self.pending: list[_Heredoc] = []
        self.files: list[str] = []  # ver ``Analysis.files``
        self.words = words
        self.broken = False
        self._next: dict[str, int] = {}

    def _ahead(self, kind: str, pattern: re.Pattern[str]) -> int:
        """A próxima ocorrência a partir daqui (ou o fim); guardada, para muitos ``[`` seguidos não relerem a linha."""
        at = self._next.get(kind, -1)
        if at < self.i:
            m = pattern.search(self.s, self.i)
            at = self._next[kind] = m.start() if m else len(self.s)
        return at

    def peek(self, n: int = 0) -> str:
        i = self.i + n
        return self.s[i] if i < len(self.s) else "\0"

    def give_up(self) -> None:
        self.broken = True
        self.i = len(self.s)

    def _finish_word(self, cur: _Cur, raw: _Raw, nxt: int, cases: list[int]) -> tuple[_Cur, int]:
        if not cur.on:
            return cur, nxt
        text = "".join(cur.text)
        self.words += 1
        if self.words > MAX_WORDS:
            self.give_up()
            return _Cur(), nxt
        if nxt == _OUT:
            raw.changed |= text not in ("/dev/null", "/dev/stdout", "/dev/stderr")
            self.files.append(text)
        elif nxt == _IN:
            raw.stdin_procsub |= PROCSUB in text
            self.files.append(text)
        elif nxt == _HERE:
            raw.bodies.append(len(self.bodies))
            self.bodies.append(_Body(text, open=bool(_MARKER.search(text))))
        elif not raw.words and cur.quote_at is None and (text == "case" or text in _KEYWORDS):
            if text == "case":
                cases[0] += 1
                raw.words.append(text)
            elif text == "esac":
                cases[0] = max(0, cases[0] - 1)
        elif not raw.words and _assignment(text, cur.quote_at):
            raw.changed = True
            # HOME e PWD contam como conhecidos no caminho do executável só se a linha não os troca
            if text.startswith(("HOME", "PWD")):
                self.broken = True
            self.files.append(text.split("=", 1)[1])
        else:
            raw.words.append(text)
        return _Cur(), _WORD

    def _finish_cmd(self, r: _Raw, piped: bool) -> _Raw:
        head = r.words[0] if r.words else ""
        if head in ("for", "case", "select"):
            r.words = []
        elif head == "function":  # ``function f { rm x; }``: o corpo começa na mesma linha
            words = r.words[2:]
            while words and words[0] == "{":
                words.pop(0)
            r.words = words
        if r.words or r.changed or r.bodies:
            if len(self.raws) >= MAX_SEGMENTS:
                self.give_up()
            else:
                self.raws.append(r)
        return _Raw(piped=piped)

    def list(self, paren: bool, depth: int) -> None:
        """Lê comandos até o fim do texto (ou o ``)`` que fecha a substituição)."""
        if depth > MAX_NESTING:
            self.give_up()
            return
        outer, self.pending = self.pending, []
        cur, raw, nxt = _Cur(), _Raw(), _WORD
        parens, cases, closed = 0, [0], False
        while self.i < len(self.s):
            b = self.s[self.i]
            redirect = b in "<>" and self.peek(1) != "("
            if b in _BLANK or redirect:
                # ``2>``: o número colado é o descritor
                if redirect and cur.text and all(c in _DIGITS for c in cur.text):
                    cur = _Cur()
                cur, nxt = self._finish_word(cur, raw, nxt, cases)
                if self.i >= len(self.s):
                    break
            if b in " \t":
                self.i += 1
            elif b == "\n":
                self.i += 1
                raw = self._finish_cmd(raw, False)
                self._read_heredocs(depth)
            elif b == ";":
                self.i += 1
                raw = self._finish_cmd(raw, False)
            elif b == "&" and self.peek(1) == ">":
                self.i += 3 if self.peek(2) == ">" else 2
                nxt = _OUT
            elif b == "&":
                self.i += 2 if self.peek(1) == "&" else 1
                raw = self._finish_cmd(raw, False)
            elif b == "|":
                either = self.peek(1) == "|"
                self.i += 2 if either or self.peek(1) == "&" else 1
                raw = self._finish_cmd(raw, not either)
            elif b == "(":
                self.i += 1
                parens += 1
                raw = self._finish_cmd(raw, False)
            elif b == ")":
                self.i += 1
                if parens > 0:
                    parens -= 1
                elif paren and cases[0] == 0:
                    closed = True
                    break
                raw = self._finish_cmd(raw, False)
            elif b == "#" and not cur.on:
                end = self.s.find("\n", self.i)
                self.i = len(self.s) if end < 0 else end
            elif b in "<>" and self.peek(1) == "(":
                self.i += 2
                self.list(True, depth + 1)
                cur.mark(PROCSUB)
            elif b == "<":
                nxt = self._redirect_in(raw)
            elif b == ">":
                nxt = self._redirect_out()
            else:
                self._piece(cur, depth)
        cur, nxt = self._finish_word(cur, raw, nxt, cases)
        self._finish_cmd(raw, False)
        # heredoc sem corpo na linha: o que entraria é desconhecido
        if self.pending or (paren and not closed):
            self.broken = True
        self.pending = outer

    def _digits_or_dash(self) -> None:
        while self.peek() in _DIGITS or self.peek() == "-":
            self.i += 1

    def _redirect_out(self) -> int:
        self.i += 1
        if self.peek() in ">|":
            self.i += 1
        if self.peek() == "&":
            self.i += 1
            if self.peek() in _DIGITS or self.peek() == "-":
                self._digits_or_dash()
                return _WORD
        return _OUT

    def _redirect_in(self, raw: _Raw) -> int:
        self.i += 1
        if self.peek() == "&":
            self.i += 1
            self._digits_or_dash()
            return _WORD
        if self.peek() != "<":
            return _IN
        self.i += 1
        if self.peek() == "<":
            self.i += 1
            return _HERE
        strip = self.peek() == "-"
        self.i += strip
        while self.peek() in " \t":
            self.i += 1
        delim, quoted = [], False
        while self.i < len(self.s) and self.peek() not in " \t\n;&|<>()":
            if self.peek() in "'\"\\":
                quoted = True
            else:
                delim.append(self.peek())
            self.i += 1
        raw.bodies.append(len(self.bodies))
        self.pending.append(_Heredoc("".join(delim), strip, quoted, len(self.bodies)))
        self.bodies.append(_Body())
        return _WORD

    def _read_heredocs(self, depth: int) -> None:
        pending, self.pending = self.pending, []
        for h in pending:
            start, end = self.i, len(self.s)
            while self.i < len(self.s):
                at = self.i
                n = self.s.find("\n", at)
                n = len(self.s) if n < 0 else n
                line = self.s[at:n].lstrip("\t") if h.strip else self.s[at:n]
                self.i = min(n + 1, len(self.s))
                if line == h.delim:
                    end = at
                    break
            text = self.s[start:end]
            if not h.quoted:
                # corpo com expansão: as substituições dele também rodam
                sub, sink = _Reader(text, self.words), _Cur()
                while sub.i < len(text):
                    sub._quoted_piece(sink, depth + 1)
                self._absorb(sub)
            body = self.bodies[h.body]
            body.text = text
            body.expands = not h.quoted and ("$" in text or "`" in text)

    def _absorb(self, sub: "_Reader") -> None:
        base = len(self.bodies)
        self.words = sub.words
        self.broken |= sub.broken
        self.bodies.extend(sub.bodies)
        self.files.extend(sub.files)
        for r in sub.raws:
            r.bodies = [b + base for b in r.bodies]
            if len(self.raws) >= MAX_SEGMENTS:
                self.give_up()
                return
            self.raws.append(r)

    def _piece(self, cur: _Cur, depth: int) -> None:
        """Um pedaço de palavra fora de aspas."""
        b = self.s[self.i]
        self.i += 1
        size = len(self.s)
        if b == "\\":
            if self.i < size and self.peek() != "\n":
                cur.quoted()
                cur.text.append(self.peek())
            self.i = min(self.i + 1, size)
        elif b == "'":
            cur.quoted()
            end = self.s.find("'", self.i)
            if end < 0:
                self.give_up()
            else:
                cur.text.extend(self.s[self.i : end])
                self.i = end + 1
        elif b == '"':
            cur.quoted()
            while self.i < size and self.peek() != '"':
                self._quoted_piece(cur, depth)
            if self.i >= size:
                self.broken = True
            self.i = min(self.i + 1, size)
        elif b == "$":
            self._dollar(cur, False, depth)
        elif b == "`":
            self._backtick(cur, False, depth)
        elif b in "*?":
            cur.mark(GLOB)
        elif b in "[{":
            self._bracket(cur, b)
        else:
            cur.on = True
            # controle na linha: conta como pedaço desconhecido
            cur.text.append(OPEN if b <= PROCSUB else b)

    def _bracket(self, cur: _Cur, b: str) -> None:
        close = self._ahead(b, _CLOSE[b])
        body = self.s[self.i : close] if close < self._ahead("stop", _STOP) else ""
        if body and (b == "[" or "," in body or ".." in body):
            # lista entre chaves pode trazer substituições: não é lida, é desconhecida
            self.broken |= any(c in body for c in "$`\"'")
            cur.mark(GLOB if b == "[" else OPEN)
            self.i = close + 1
        else:
            cur.on = True
            cur.text.append(b)

    def _quoted_piece(self, cur: _Cur, depth: int) -> None:
        """Um pedaço dentro de aspas duplas (ou de corpo de heredoc com expansão)."""
        b = self.s[self.i]
        self.i += 1
        cur.on = True
        if b == "\\" and self.peek() in '$`"\\':
            cur.text.append(self.peek())
            self.i += 1
        elif b == "\\" and self.peek() == "\n":
            self.i += 1
        elif b == "$":
            self._dollar(cur, True, depth)
        elif b == "`":
            self._backtick(cur, True, depth)
        else:
            cur.text.append(QUOTED if b <= PROCSUB else b)

    def _dollar(self, cur: _Cur, quoted: bool, depth: int) -> None:
        mark = QUOTED if quoted else OPEN
        size = len(self.s)
        c = self.peek()
        if c == "(":
            self.i += 1
            self.list(True, depth + 1)
            cur.mark(mark)
        elif c == "{":
            self.i += 1
            start = self.i
            if depth >= MAX_NESTING:
                self.give_up()
                return
            sink = _Cur()
            while self.i < size and self.peek() != "}":
                if self.peek() == "'" and quoted:
                    self.i += 1
                else:
                    self._piece(sink, depth + 1)
            self.broken |= self.i >= size
            many = "@" in self.s[start : self.i]
            self.i = min(self.i + 1, size)
            cur.mark(OPEN if many else mark)
        elif c == "'" and not quoted:
            self.i += 1
            cur.quoted()
            escaped = False
            while self.i < size and self.peek() != "'":
                if self.peek() == "\\":
                    escaped = True
                    self.i += 1
                cur.text.append(self.peek())
                self.i += 1
            self.broken |= self.i >= size
            self.i = min(self.i + 1, size)
            if escaped:
                cur.mark(QUOTED)
        elif c == '"' and not quoted:
            pass
        elif c in _NAME and c not in _DIGITS:
            start = self.i
            while self.peek() in _NAME:
                self.i += 1
            cur.mark(QUOTED if self.s[start : self.i] in ("HOME", "PWD") else mark)
        elif c in "@*":
            self.i += 1
            cur.mark(OPEN)
        elif c in _DIGITS or c in "#?$!-":
            self.i += 1
            cur.mark(mark)
        else:
            cur.on = True
            cur.text.append("$")

    def _backtick(self, cur: _Cur, quoted: bool, depth: int) -> None:
        inner = []
        size = len(self.s)
        while self.i < size and self.peek() != "`":
            if self.peek() == "\\" and self.peek(1) in "`\\$":
                self.i += 1
            inner.append(self.peek())
            self.i += 1
        self.broken |= self.i >= size
        self.i = min(self.i + 1, size)
        sub = _Reader("".join(inner), self.words)
        sub.list(False, depth + 1)
        self._absorb(sub)
        cur.mark(QUOTED if quoted else OPEN)


# ============================================================================ invólucros

_XARGS = (
    "-I", "-n", "-P", "-L", "-s", "-E", "-d", "-a", "-j", "--max-args", "--max-procs", "--max-lines", "--max-chars",
    "--delimiter", "--arg-file", "--replace",
)  # fmt: skip
_TRACE = ("-e", "-o", "-p", "-s", "-u", "-a", "-E", "-P", "-O", "-S")
# Invólucro: opções com valor, posicionais antes do comando.
_WRAPPERS: dict[str, tuple[tuple[str, ...], int]] = {
    "sudo": (
        (
            "-u", "-g", "-h", "-p", "-C", "-r", "-t", "-T", "-U", "-D", "-R", "--user", "--group", "--host",
            "--prompt", "--close-from", "--role", "--type", "--other-user", "--chdir", "--chroot",
            "--command-timeout",
        ),
        0,
    ),
    "doas": (("-u", "-C"), 0),
    "env": (("-u", "-C", "--unset", "--chdir"), 0),
    **dict.fromkeys(
        ("nohup", "setsid", "command", "builtin", "busybox", "toybox", "unbuffer", "chronic"), ((), 0)
    ),
    "exec": (("-a",), 0),
    "nice": (("-n", "--adjustment"), 0),
    "ionice": (("-c", "-n", "--class", "--classdata"), 0),
    "time": (("-f", "-o", "--format", "--output"), 0),
    "stdbuf": (("-i", "-o", "-e", "--input", "--output", "--error"), 0),
    "watch": (("-n", "--interval"), 0),
    "strace": (_TRACE, 0),
    "ltrace": (_TRACE, 0),
    "xargs": (_XARGS, 0),
    "parallel": (_XARGS, 0),
    "timeout": (("-s", "-k", "--signal", "--kill-after"), 1),
    "chroot": (("--userspec", "--groups"), 1),
    "flock": (("-w", "-E", "--timeout", "--conflict-exit-code"), 1),
    "taskset": ((), 1),
    "chrt": ((), 1),
}  # fmt: skip
# Opções sem valor conhecidas dos invólucros; outra opção deixa duas leituras possíveis (com e sem valor).
_FLAGS = frozenset((
    "-n", "-E", "-H", "-i", "-s", "-S", "-b", "-k", "-K", "-A", "-P", "-0", "-r", "-t", "-x", "-p", "-f", "-w", "-l",
    "-v", "-q", "-c", "--null", "--no-run-if-empty", "--verbose", "--interactive", "--preserve-env",
    "--non-interactive", "--login", "--shell", "--background", "--foreground", "--preserve-status", "--wait",
    "--ignore-environment",
))  # fmt: skip
_SHELLS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "rbash", "fish"))
_INTERPRETERS = frozenset((
    "python", "perl", "ruby", "node", "nodejs", "deno", "bun", "php", "lua", "osascript", "Rscript", "awk", "gawk",
    "mawk", "tclsh",
))  # fmt: skip


def _index(args: Sequence[str], test: object) -> int | None:
    return next((i for i, a in enumerate(args) if test(a)), None)  # type: ignore[operator]


def _inline_flag(a: str) -> bool:
    return a in ("eval", "--eval") or (len(a) < 6 and a.startswith("-") and a[-1] in "ceErp")


class _Expander:
    def __init__(self) -> None:
        self.out = Analysis()
        self.words = 0

    def _push(self, s: Segment) -> None:
        self.words += len(s.words)
        if len(self.out.segments) >= MAX_SEGMENTS or self.words > MAX_WORDS:
            self.out.incomplete = True
        else:
            self.out.segments.append(s)

    def _opaque(self) -> None:
        """Algo roda e a linha não diz o quê."""
        self._push(Segment(words=[OPEN], derived=True))

    def script(self, text: str, depth: int, derived: bool) -> None:
        """Texto de script (a linha inteira, ``sh -c``, ``eval``)."""
        if depth > MAX_NESTING or self.out.incomplete:
            self.out.incomplete = True
            return
        r = _Reader(text, self.words)
        r.list(False, depth)
        self.words = r.words
        self.out.incomplete |= r.broken
        self.out.files.extend(r.files)
        for raw in r.raws:
            self.command(raw, [r.bodies[i] for i in raw.bodies], depth, derived, False)

    def command(self, raw: _Raw, bodies: list[_Body], depth: int, derived: bool, more: bool) -> None:
        seg = Segment(words=raw.words, more=more, plain=not raw.changed, derived=derived)
        name = (_exe(raw.words[0]) if raw.words else None) or ""
        args = raw.words[1:]
        lang = name.rstrip("0123456789.")
        if lang in _INTERPRETERS:
            self._code(seg, raw, bodies, lang, args)
        self._push(seg)
        if not name or (not args and name not in _SHELLS) or self.out.incomplete:
            return
        if depth >= MAX_NESTING:
            self.out.incomplete = True
            return
        if name in _SHELLS:
            self._shell(raw, bodies, depth)
        elif name == "eval":
            self._text(args, depth)
        elif name == "trap":
            self._text(args[:1], depth)
        elif name in ("source", ".") and any(PROCSUB in a for a in args):
            self._opaque()
        elif name in ("su", "runuser", "script"):
            at = _index(args, lambda a: a in ("-c", "--command"))
            if at is not None:
                self._text(args[at + 1 : at + 2], depth)
            elif "--" in args:
                self._inner(args[args.index("--") + 1 :], depth, False)
        elif name == "find":
            self._find(args, depth)
        elif name in _WRAPPERS:
            self._wrapped(name, args, *_WRAPPERS[name], depth)

    def _code(self, seg: Segment, raw: _Raw, bodies: list[_Body], lang: str, args: list[str]) -> None:
        first = _index(args, lambda a: not a.startswith("-"))
        if lang.endswith("awk"):
            inline = first
        else:
            at = _index(args, _inline_flag)
            inline = None if at is None else at + 1
        if inline is not None:
            seg.code = frozenset(t for a in args for t in _tokens(a))
            self.out.files.extend(p for a in args for p in _code_paths(a))
            seg.code_open = inline < len(args) and bool(_MARKER.search(args[inline]))
        elif first is None or PROCSUB in args[first]:
            seg.code = frozenset(t for b in bodies for t in _tokens(b.text))
            self.out.files.extend(p for b in bodies for p in _code_paths(b.text))
            seg.code_open = (
                raw.piped or raw.stdin_procsub or first is not None or any(b.open or b.expands for b in bodies)
            )

    def _text(self, args: Sequence[str], depth: int) -> None:
        """Argumentos que o shell junta e roda como texto."""
        t = " ".join(args)
        if _MARKER.search(t):
            self._opaque()
        else:
            self.script(t, depth + 1, True)

    def _inner(self, words: Sequence[str], depth: int, more: bool) -> None:
        if words:
            # ``{}`` é o item que o ``find``/``xargs`` põe no lugar
            raw = _Raw(words=[w.replace("{}", QUOTED) for w in words])
            self.command(raw, [], depth + 1, True, more)

    def _find(self, args: list[str], depth: int) -> None:
        i = 0
        while i < len(args):
            i += 1
            if args[i - 1] in ("-exec", "-execdir", "-ok", "-okdir"):
                n = _index(args[i:], lambda w: w in (";", "+"))
                n = len(args) - i if n is None else n
                self._inner(args[i : i + n], depth, False)
                i += n

    def _wrapped(self, name: str, args: list[str], values: tuple[str, ...], positional: int, depth: int) -> None:
        i, doubt, placed = 0, False, False
        while i < len(args):
            a = args[i]
            if a.startswith(OPEN):
                self._opaque()
                return
            if a == "--":
                i += 1
                break
            if name in ("env", "sudo") and _assignment(a, None):
                i += 1
                continue
            if len(a) < 2 or not a.startswith("-"):
                break
            if name == "command" and ("v" in a or "V" in a):
                return
            if name == "env" and a.startswith(("-S", "--split-string")):
                rest = args[i:]
                while rest[0].startswith("--split-string"):
                    rest[0] = rest[0][len("--split-string") :]
                while rest[0].startswith("-S"):
                    rest[0] = rest[0][2:]
                rest[0] = rest[0].lstrip("=")
                self._text(rest, depth)
                return
            placed |= a.startswith(("-I", "--replace"))
            i += 1
            if a in values:
                i += 1
            elif a not in _FLAGS and "=" not in a and not (a.startswith("-I") and name == "xargs"):
                doubt = True
        i += positional
        more = name in ("xargs", "parallel") and not placed
        rest = args[i:]
        if name == "watch" or (name == "flock" and rest[:1] == ["-c"]):
            self._text(rest[1:] if name == "flock" else rest, depth)
            return
        self._inner(rest, depth, more)
        if doubt:
            self._inner(rest[1:], depth, more)

    def _shell(self, raw: _Raw, bodies: list[_Body], depth: int) -> None:
        args = raw.words[1:]
        i, command, stdin = 0, False, False
        while i < len(args) and len(args[i]) > 1 and args[i][0] in "-+":
            a = args[i]
            if _MARKER.search(a):
                self._opaque()
                return
            i += 1
            if a == "--":
                break
            if a.startswith("--"):
                i += a in ("--rcfile", "--init-file")
                continue
            command |= a[0] == "-" and "c" in a
            stdin |= a[0] == "-" and "s" in a
            i += "o" in a or "O" in a
        first = args[i] if i < len(args) and args[i] not in ("-", "/dev/stdin") else None
        if first is not None and command:
            self._text([first], depth)
            return
        if first is not None and (PROCSUB in first or OPEN in first):
            self._opaque()
            return
        if first is not None and not stdin:
            return  # arquivo de script: o conteúdo não está na linha (limite declarado no contrato)
        if raw.piped or raw.stdin_procsub or any(b.open for b in bodies):
            self._opaque()
            return
        for b in bodies:
            self.script(b.text, depth + 1, True)
