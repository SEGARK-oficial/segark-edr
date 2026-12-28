"""Subconjunto seguro de expressões regulares dos classificadores da política do navegador. Puro, sem E/S.

A extensão roda o padrão do cliente no texto da página, e a RegExp do navegador retrocede e não é interrompível. Em vez
de procurar formas ruins conhecidas, o padrão é lido por uma gramática pequena e o **pior caso** de passos por posição
inicial é calculado sobre a árvore; acima de :data:`STEPS_MAX`, a política é recusada. Repetição sem limite no meio do
padrão roda com teto (:data:`REPEAT`; para grupo, o maior de :data:`GROUP_CAPS` que cabe na conta).

É o mesmo algoritmo de ``extensions/navegador-ia/src/nucleo/regex.js``: os vetores de
``extensions/navegador-ia/testes/vetores/regex.json`` valem nos dois lados. Mudou um, muda o outro.
"""

import re
from dataclasses import dataclass
from typing import NamedTuple

STEPS_MAX = 10000
REPEAT = 256
GROUP_CAPS = (256, 64, 16)
REPEAT_MAX = 1000
WORK_MAX = 20000
DEPTH_MAX = 16


class UnsafePattern(ValueError):
    """O padrão está fora do subconjunto ou pode retroceder demais."""


# Conjunto de caracteres: 128 posições ASCII e uma (a 128) para "qualquer outro".
_OTHER = 1 << 128
_ALL = (1 << 129) - 1


def _bit(c: int) -> int:
    return 1 << c if c < 128 else _OTHER


def _span(a: int, b: int) -> int:
    s = _OTHER if b > 127 else 0
    for c in range(a, min(b, 127) + 1):
        s |= 1 << c
    return s


_DIGIT = _span(48, 57)
_WORD = _DIGIT | _span(65, 90) | _span(97, 122) | _bit(95)
_BLANK = _span(9, 13) | _bit(32)
_CLASSES = {
    "d": _DIGIT,
    "w": _WORD,
    "s": _BLANK | _OTHER,
    "D": _ALL & ~_DIGIT,
    "W": _ALL & ~_WORD,
    "S": _ALL & ~_BLANK,
}
_DOT = _ALL & ~(_bit(10) | _bit(13))
_CONTROL = {"n": 10, "r": 13, "t": 9, "f": 12, "v": 11}
_SYNTAX = "^$\\.*+?()[]{}|/"
_BRACES = re.compile(r"\{([0-9]{1,4})(,([0-9]{0,4}))?\}")
_GROUP = re.compile(r"\?(?::|=|!|<=|<!)")
_HEX = re.compile(r"[0-9A-Fa-f]+")


def _fold(s: int) -> int:
    r = s
    for i in range(65, 91):
        pair = (1 << i) | (1 << (i + 32))
        if s & pair:
            r |= pair | _OTHER
    return r


@dataclass(frozen=True)
class Node:
    """``char`` (um caractere de ``chars``), ``zero`` (âncora ou olhar em volta), ``seq``, ``alt`` ou ``rep``."""

    kind: str
    chars: int = 0
    items: tuple["Node", ...] = ()
    low: int = 0
    high: int = 0  # -1: sem limite
    lazy: bool = False


_ZERO = Node("zero")


class _Reader:
    def __init__(self, pattern: str, flags: str) -> None:
        self.p = pattern
        self.i = 0
        self.depth = 0
        self.fold = "i" in flags
        self.dotall = "s" in flags

    def end(self) -> bool:
        return self.i >= len(self.p)

    def at(self, offset: int = 0) -> str:
        i = self.i + offset
        return self.p[i] if i < len(self.p) else ""

    def char(self, s: int) -> Node:
        return Node("char", _fold(s) if self.fold else s)

    def code(self) -> int:
        c = ord(self.p[self.i])
        if 0xD800 <= c <= 0xDFFF or c > 0xFFFF:
            raise UnsafePattern("caractere fora do plano básico")
        return c

    def hexa(self, n: int) -> int:
        h = self.p[self.i : self.i + n]
        if len(h) != n or not _HEX.fullmatch(h):
            raise UnsafePattern("escape inválido")
        self.i += n
        c = int(h, 16)
        if 0xD800 <= c <= 0xDFFF:
            raise UnsafePattern("caractere fora do plano básico")
        return c

    def escape(self, in_class: bool) -> tuple[bool, int]:
        """Depois da barra: ``(True, conjunto)`` para classe, ``(False, código)`` para um caractere."""
        if self.end():
            raise UnsafePattern("barra no fim do padrão")
        self.code()
        ch = self.p[self.i]
        self.i += 1
        if ch in _CLASSES:
            return True, _CLASSES[ch]
        if ch in _CONTROL:
            return False, _CONTROL[ch]
        if ch == "x":
            return False, self.hexa(2)
        if ch == "u":
            return False, self.hexa(4)
        if ch in _SYNTAX or (in_class and ch == "-"):
            return False, ord(ch)
        raise UnsafePattern(f"escape fora do subconjunto: \\{ch}")

    def class_item(self) -> tuple[bool, int]:
        if self.at() == "[":
            raise UnsafePattern("colchete dentro da classe: escreva \\[")
        if self.at() == "\\":
            self.i += 1
            return self.escape(True)
        c = self.code()
        self.i += 1
        return False, c

    def char_class(self) -> int:
        negated = self.at() == "^"
        if negated:
            self.i += 1
        s = 0
        items = 0
        while True:
            if self.end():
                raise UnsafePattern("classe sem fechamento")
            if self.at() == "]":
                break
            items += 1
            if self.at() == "-":
                if items != 1 and self.at(1) != "]":
                    raise UnsafePattern("hífen no meio da classe: escreva \\-")
                self.i += 1
                s |= _bit(45)
                continue
            if self.at() in "&~|" and self.at(1) == self.at():
                raise UnsafePattern("operador de conjunto na classe")
            is_set, value = self.class_item()
            if self.at() == "-" and self.at(1) != "]":
                if is_set:
                    raise UnsafePattern("faixa com classe")
                self.i += 1
                if self.end() or self.at() == "-":
                    raise UnsafePattern("faixa inválida")
                to_set, to = self.class_item()
                if to_set or to < value:
                    raise UnsafePattern("faixa inválida")
                s |= _span(value, to)
            else:
                s |= value if is_set else _bit(value)
        if items == 0:
            raise UnsafePattern("classe vazia")
        self.i += 1
        if self.fold:
            s = _fold(s)
        return (_ALL & ~s) | _OTHER if negated else s

    def quantifier(self) -> tuple[int, int, bool] | None:
        c = self.at()
        if c == "*":
            low, high, size = 0, -1, 1
        elif c == "+":
            low, high, size = 1, -1, 1
        elif c == "?":
            low, high, size = 0, 1, 1
        elif c == "{":
            m = _BRACES.match(self.p, self.i)
            if m is None:
                raise UnsafePattern("chave fora de repetição: escreva \\{")
            low = int(m.group(1))
            high = low if m.group(2) is None else -1 if m.group(3) == "" else int(m.group(3))
            if low > REPEAT_MAX or high > REPEAT_MAX:
                raise UnsafePattern(f"repetição acima de {REPEAT_MAX}")
            if high not in (-1,) and high < low:
                raise UnsafePattern("repetição invertida")
            if high == 0:
                raise UnsafePattern("repetição vazia")
            size = m.end() - m.start()
        else:
            return None
        self.i += size
        lazy = self.at() == "?"
        if lazy:
            self.i += 1
        if not self.end() and self.at() in "*+?{":
            raise UnsafePattern("quantificador sobre quantificador")
        return low, high, lazy

    def atom(self) -> Node:
        c = self.at()
        if c == "(":
            self.depth += 1
            if self.depth > DEPTH_MAX:
                raise UnsafePattern("grupos demais, um dentro do outro")
            self.i += 1
            look = False
            if self.at() == "?":
                m = _GROUP.match(self.p, self.i)
                if m is None:
                    raise UnsafePattern("grupo fora do subconjunto")
                look = m.group() != "?:"
                self.i = m.end()
            node = self.alternatives()
            if self.at() != ")":
                raise UnsafePattern("grupo sem fechamento")
            self.i += 1
            self.depth -= 1
            if not look:
                return node
            if node.kind != "char":
                raise UnsafePattern("olhar em volta com mais de um caractere")
            return _ZERO
        if c == "[":
            self.i += 1
            return Node("char", self.char_class())
        if c == "\\":
            self.i += 1
            if self.at() in ("b", "B"):
                self.i += 1
                return _ZERO
            is_set, value = self.escape(False)
            return self.char(value if is_set else _bit(value))
        if c == ".":
            self.i += 1
            return Node("char", _ALL if self.dotall else _DOT)
        if c in "^$":
            self.i += 1
            return _ZERO
        if c in "*+?":
            raise UnsafePattern("quantificador sem o que repetir")
        if c in "{}]":
            raise UnsafePattern(f"caractere solto: escreva \\{c}")
        value = self.code()
        self.i += 1
        return self.char(_bit(value))

    def sequence(self) -> Node:
        items = []
        while not self.end() and self.at() not in "|)":
            node = self.atom()
            q = None if self.end() else self.quantifier()
            if q is not None:
                if node.kind == "zero":
                    raise UnsafePattern("quantificador sobre âncora")
                node = Node("rep", items=(node,), low=q[0], high=q[1], lazy=q[2])
            items.append(node)
        return items[0] if len(items) == 1 else Node("seq", items=tuple(items))

    def alternatives(self) -> Node:
        branches = [self.sequence()]
        while self.at() == "|":
            self.i += 1
            branches.append(self.sequence())
        return branches[0] if len(branches) == 1 else Node("alt", items=tuple(branches))

    def read(self) -> Node:
        tree = self.alternatives()
        if not self.end():
            raise UnsafePattern("parêntese sobrando")
        return tree


def _nullable(node: Node) -> bool:
    if node.kind == "char":
        return False
    if node.kind == "zero":
        return True
    if node.kind == "seq":
        return all(_nullable(n) for n in node.items)
    if node.kind == "alt":
        return any(_nullable(n) for n in node.items)
    return node.low == 0 or _nullable(node.items[0])


class _Cost(NamedTuple):
    """Pior caso de um trecho seguido da sua continuação: passos até falhar, passos perdidos até casar, passos para
    falhar quando o próximo caractere não serve, os primeiros caracteres possíveis e se sempre casa."""

    fail: int
    hit: int
    quick: int
    first: int
    sure: bool


_END = _Cost(0, 0, 0, 0, True)


def _either(a: _Cost, b: _Cost) -> _Cost:
    """``a`` e, se falhar, ``b``."""
    sure = a.sure or b.sure
    disjoint = not a.first & b.first
    return _Cost(
        fail=0 if sure else max(a.fail + b.quick, a.quick + b.fail) if disjoint else a.fail + b.fail,
        hit=a.hit if a.sure else max(a.hit, a.fail + b.hit),
        quick=0 if sure else a.quick + b.quick,
        first=a.first | b.first,
        sure=sure,
    )


class _Analysis:
    """A conta, da direita para a esquerda. Uma repetição cujo conjunto não cruza com o que vem depois não tem
    ambiguidade: cada caractere devolvido falha em ``quick``. Cruzando, cada devolução repete a continuação inteira, e a
    conta multiplica."""

    def __init__(self, group_cap: int) -> None:
        self.group_cap = group_cap
        self.work = 0

    def cost(self, node: Node, k: _Cost) -> _Cost:
        self.work += 1
        if self.work > WORK_MAX:
            raise UnsafePattern("padrão complexo demais")
        return self.check(self.step(node, k))

    @staticmethod
    def check(c: _Cost) -> _Cost:
        if c.fail > STEPS_MAX or c.hit > STEPS_MAX:
            raise UnsafePattern("retrocesso demais: o padrão pode travar a página")
        return c

    def step(self, node: Node, k: _Cost) -> _Cost:
        if node.kind == "char":
            return _Cost(1 + k.fail, 1 + k.hit, 1, node.chars, False)
        if node.kind == "zero":
            return _Cost(1 + k.fail, 1 + k.hit, 1 + k.quick, k.first, False)
        if node.kind == "seq":
            r = k
            for item in reversed(node.items):
                r = self.cost(item, r)
            return r
        if node.kind == "alt":
            costs = [self.cost(b, k) for b in node.items]
            r = costs[-1]
            for c in reversed(costs[:-1]):
                r = _either(c, r)
            return r
        inner, low, high = node.items[0], node.low, node.high
        if inner.kind == "char":
            first = inner.chars | k.first if low == 0 else inner.chars
            quick = 1 + (k.quick if low == 0 else 0)
            if k.sure:
                return _Cost(low, 1 + k.hit, 0 if low == 0 else quick, first, low == 0)
            cap = max(low, REPEAT) if high == -1 else high
            turns = cap - low + 1
            if not inner.chars & k.first:
                waste = cap + turns * k.quick
                return _Cost(waste + k.fail, waste + k.hit, quick, first, False)
            return _Cost(cap + turns * k.fail, cap + (turns - 1) * k.fail + k.hit, quick, first, False)
        if _nullable(inner):
            raise UnsafePattern("repetição de um grupo que pode ser vazio")
        if high == -1 and k.sure:
            # depois do mínimo a repetição só pode terminar em casamento: uma volta basta para a conta
            turn = self.cost(inner, _Cost(0, 1 + k.hit, 0, k.first, True))
            r = _Cost(0, max(turn.hit, turn.fail + k.hit), 0, turn.first | k.first, True)
            for _ in range(low):
                r = self.cost(inner, r)
            return r
        cap = max(low, self.group_cap) if high == -1 else high
        r = k
        for v in range(cap, 0, -1):
            turn = self.cost(inner, r)
            r = self.check(_either(k, turn) if node.lazy else _either(turn, k)) if v > low else turn
        return r


def steps(pattern: str, flags: str = "") -> int:
    """Passos por posição inicial, no pior caso. :class:`UnsafePattern` quando o padrão não é aceito."""
    tree = _Reader(pattern, flags).read()
    if _nullable(tree):
        raise UnsafePattern("casa com texto vazio")
    error = UnsafePattern("retrocesso demais")
    for cap in GROUP_CAPS:
        try:
            total = _Analysis(cap).cost(tree, _END)
            return max(total.fail, total.hit)
        except UnsafePattern as exc:
            error = exc
    raise error


def unsafe_reason(pattern: str, flags: str = "") -> str | None:
    """``None`` quando o padrão é aceito; senão, o motivo."""
    try:
        steps(pattern, flags)
    except UnsafePattern as exc:
        return str(exc)
    return None
