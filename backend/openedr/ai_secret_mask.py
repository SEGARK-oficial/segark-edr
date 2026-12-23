"""Segunda máscara de segredos das conversas de IA (docs/features/investigacao-conversas-ia.md §2.4).

O produtor (agente ou extensão) já mascarou; esta passada é a rede de segurança da plataforma, e decide como o agente:
os vetores em ``tests/fixtures/ai_mask_vectors.json`` são os mesmos dos dois lados. São duas camadas:

1. **Estrutura**: todo JSON que aparece no texto (inteiro, no meio de outro texto, cortado no fim ou dentro de uma
   string) tem cada string decodificada, mascarada e codificada de volta. É o que alcança o argumento de ferramenta,
   que chega serializado (``{"command":"export DB_PASSWORD=\\"…\\""}``). Contam o nome da chave (``"senha"``), o par
   ``name``/``value`` e o vetor de argumentos (``["mysql", "-pX"]``). O resto do texto sai byte a byte igual.
2. **Texto**: expressões sobre o que sobrou. Uma atribuição só conta quando o valor parece um segredo: código, tipo,
   literal, caminho, espaço reservado e frase ficam.

O conteúdo é entrada não confiável de até ~1 MiB e o ``re`` do Python retrocede: nenhuma expressão daqui começa por um
prefixo de tamanho livre, e toda repetição seguida de outra coisa tem teto. A leitura do JSON é um laço linear sem
recursão na estrutura; a recursão é só a de JSON dentro de string (:data:`MAX_NEST`).

Um valor que já é rótulo (``[REDACTED:<tipo>]`` do agente, ``[SEGREDO-<tipo>]`` da extensão, ``[<TIPO>]`` daqui) nunca
casa de novo: mascarar o que já foi mascarado não muda nem o texto nem a contagem.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import NamedTuple

MAX_DEPTH = 128  # níveis de objeto e vetor
MAX_NEST = 6  # níveis de JSON dentro de string
MAX_ARGV = 256  # elementos conferidos como linha de comando, por vetor
MAX_ARGV_TOTAL = 2048  # e por texto
MAX_ARG_LEN = 1024
SEGMENT = 512  # caracteres entre o nome do programa e a opção de senha
SEGMENT_SHORT = 64  # o mesmo, num texto com nomes de programa demais
MANY_PROGRAMS = 4096

KINDS = (
    "private_key", "aws_key", "aws_secret_key", "github_token", "gitlab_token", "api_key", "slack_token",
    "slack_webhook", "google_api_key", "stripe_key", "npm_token", "huggingface_token", "jwt", "url_password",
    "connection_string", "auth_header", "cli_secret", "password",
)  # fmt: skip
_LABEL = re.compile(
    r"\[(?:REDACTED:[a-z0-9_]{1,40}|SEGREDO-[a-z0-9_]{1,40}|" + "|".join(k.upper() for k in KINDS) + r")\]"
)
_MARK = "\ue0f3"  # uso privado: o lugar de um trecho JSON no texto em volta
_MARKED = re.compile(_MARK + r"(\d{1,7})" + _MARK)

# ============================================================================ o valor parece um segredo?

_LITERALS = frozenset((
    "null", "none", "nil", "true", "false", "undefined", "string", "str", "bool", "boolean", "int", "integer",
    "number", "float", "object", "any", "optional", "required", "bytes", "secret", "secretstr", "password", "token",
    "self", "this", "new", "await", "text", "hidden", "invalid", "missing", "senha", "segredo", "nullable",
    "include", "omit", "same-origin", "opaque", "varchar",
))  # fmt: skip
_PLACEHOLDER_PT = (
    "sua_", "sua-", "seu_", "seu-", "suasenha", "seutoken", "minha_", "meu_", "exemplo", "troque", "insira", "coloque",
    "altere",
)  # fmt: skip
_NAME_WORDS = ("passw", "senha", "secret", "segredo", "token", "key", "chave", "credenc")
_NAME_ONLY = re.compile(r"[a-z_.-]+")
_CODE_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
_NUMBER = re.compile(r"[0-9._]+")
_SNAKE = re.compile(r"[a-z_]+|[A-Z_]+")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[Tt]|$)")
_PATH = re.compile(r"[/~\\]|\.\.?/|[A-Za-z]:[\\/]")
_FILLER = re.compile(r"[x*.\-_]+")
_DIGIT = re.compile(r"[0-9]")
_LETTER = re.compile(r"[A-Za-z]")
_ALGORITHMS = (
    "argon", "sha", "bcrypt", "base64", "pbkdf", "oauth", "utf", "hmac", "aes", "rsa", "ed25519", "x509", "jwt", "http",
)  # fmt: skip
_PROSE = (
    "senha", "password", "token", "secret", "segredo", "chave", "credenc", " key", "sua ", "seu ", "your ", " the ",
    "obrigat", "required", "inválid", "invalid", "must ", "deve ", "digite", "enter ",
)  # fmt: skip


def _digit_and_letter(v: str) -> bool:
    return bool(_DIGIT.search(v)) and bool(_LETTER.search(v))


def _value(v: str) -> bool:
    """Não é espaço reservado, referência nem rótulo."""
    v = v.strip("\"'")
    if not v or v[0] in "$<{%*[" or v[-1] in ">}" or _MARK in v or _LABEL.search(v):
        return False
    low = v.lower()
    if _FILLER.fullmatch(low) or low.startswith(("your", "my_", "example")) or low in ("password", "secret", "token"):
        return False
    if "placeholder" in low or "redacted" in low or "changeme" in low:
        return False
    return bool(_DIGIT.search(low)) or not (low == "senha" or low.startswith(_PLACEHOLDER_PT))


def _names_a_secret(low: str) -> bool:
    return bool(_NAME_ONLY.fullmatch(low)) and any(w in low for w in _NAME_WORDS)


def _form_rule(low: str) -> bool:
    return "|" in low and (low.startswith(("required", "nullable")) or "min:" in low)


def _path_or_url(v: str) -> bool:
    return "://" in v or bool(_PATH.match(v))


def _literal_like(v: str) -> bool:
    if _NUMBER.fullmatch(v) or v.isalpha() or _TIMESTAMP.match(v) or _SNAKE.fullmatch(v):
        return False
    return not (_CODE_IDENT.fullmatch(v) and len(_DIGIT.findall(v)) <= 1)


def _plausible(v: str) -> bool:
    """O valor de uma atribuição parece um segredo (e não código, tipo, literal ou caminho)."""
    v = v.strip("\"'")
    if len(v) < 6 or not _value(v):
        return False
    low = v.lower()
    if low.rstrip(".") in _LITERALS or _form_rule(low) or v[-1] == ":":
        return False
    if v == v.upper() and _names_a_secret(low.rstrip("0123456789")) and re.fullmatch(r"[A-Z0-9_]+", v):
        return False
    if any(c in v for c in "([{`<") or v[0] in "/.~\\&!@#?-:" or any(c in v for c in ("::", "->", "://", "?.")):
        return False
    if "-" in v and all(c.isalpha() or c == "-" for c in v):
        return False
    return _literal_like(v)


def _assigned(v: str) -> bool:
    """Atribuído sem ambiguidade (``PGPASSWORD=x``, ``--password=x``)."""
    v = v.strip("\"'")
    low = v.lower()
    if len(v) < (6 if v.isascii() and v.isdigit() else 3) or not _value(v) or low in _LITERALS:
        return False
    return not (any(c in v for c in "([{`$") or _path_or_url(v) or _names_a_secret(low))


def _prose(v: str) -> bool:
    v = v.strip()
    if len(v.split(None, 1)) < 2:
        return False
    low = v.lower()
    return v[-1] in ".?!:…" or any(w in low for w in _PROSE)


def _quoted(v: str) -> bool:
    v = v.strip()
    low = v.lower()
    if len(v) < 6 or not _value(v) or low in _LITERALS or _path_or_url(v) or _form_rule(low) or _names_a_secret(low):
        return False
    if any(c in v for c in ("${", "{{", "#{", "$(")):
        return False
    words = len(v.split())
    if words > 1:
        return words <= 4 and _digit_and_letter(v) and not _prose(v)
    return _literal_like(v)


def _strong(v: str) -> bool:
    """Alta confiança, para o texto corrido: letra, dígito e (maiúscula com minúscula, ou símbolo)."""
    v = v.rstrip(".!?:")
    if len(v) < 8 or v.lower().startswith(_ALGORITHMS) or not _digit_and_letter(v):
        return False
    mixed = bool(re.search(r"[A-Z]", v)) and bool(re.search(r"[a-z]", v))
    return (mixed or any(c in v for c in "!@#$%*+^&")) and _plausible(v)


def _password_value(v: str) -> bool:
    low = v.lower()
    if len(v) < 3 or not _value(v) or low in _LITERALS:
        return False
    return not (_path_or_url(v) or _names_a_secret(low) or _prose(v))


def _token_value(v: str) -> bool:
    if not _password_value(v) or len(v.split()) != 1:
        return False
    return _plausible(v) or len(v) >= 20 or (len(v) >= 8 and _digit_and_letter(v))


# ============================================================================ expressões


class Rule(NamedTuple):
    kind: str
    needles: tuple[str, ...]  # em minúsculas: sem nenhuma delas no texto, a expressão nem roda
    pattern: re.Pattern[str]
    check: Callable[[str], bool] | None = None
    short: re.Pattern[str] | None = None
    named: bool = False  # atribuição a um nome: confere os nomes que não são segredo


def _segment(n: int) -> str:
    return r"(?:\\\n|[^\n|;&\"']|\"[^\"\n]{0,512}\"|'[^'\n]{0,512}'){0," + str(n) + "}?"


_VAL = r"(?:\"([^\"\n]{1,512})\"|'([^'\n]{1,512})'|([^\s\"'`|;&<>()\\]{1,512}))"


def _cli(program: str, option: str, needles: tuple[str, ...], flags: int = 0) -> Rule:
    def make(n: int) -> re.Pattern[str]:
        return re.compile(r"\b(?:" + program + ")" + _segment(n) + option, re.ASCII | flags)

    return Rule("cli_secret", needles, make(SEGMENT), _value, make(SEGMENT_SHORT))


_SECRET_WORDS = (
    "secret", "token", "passw", "passphrase", "key", "credenc", "credent", "senha", "segredo", "chave", "pwd", "pass",
)  # fmt: skip
_OPT_PREFIX = (
    r"(?:(?:http|https|ftp|proxy|db|database|user|admin|root|access|auth|bearer|api|client|registration|app|login"
    r"|account|vault|master|service|registry|store|key|sudo|ssh|bind)-){0,4}"
)
# O nome do segredo a partir da palavra que o denuncia; o que vem antes dela (``DB_``, ``minha``) não muda a decisão
# e só é lido para o veto. ``senha`` exige fronteira ("resenha", "desenha").
_NAMES = (
    r"(?:(?:secret|token|passwd|password|passphrase|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key"
    r"|credentials?|credencia(?:l|is)|segredo|chave[_-](?:d[aeo][_-])?(?:api|acesso|secreta|privada)|api[_-]chave)"
    r"[a-z0-9_.-]{0,64}+"
    r"|(?<![a-z0-9])senhas?(?:[_.-][a-z0-9_.-]{0,64}+)?|(?-i:(?<=[a-z0-9])Senha)|(?<=[_-])(?:pass|pwd)|\bpwd"
    r"|\bchave (?:d[aeo] )?(?:api|acesso|secreta|privada))"
    r"(?: d[aeo]s? [^\s:=\"']{1,64}){0,2}(?:\\{0,8}[\"'])?"
)
_ASSIGN = r"\s{0,32}(?::=|=>|:|=)\s{0,64}"
_NAME_VETO = (
    "keytoken", "tokeniz", "deduplication_token", "nextpagetoken", "next_page_token", "nexttoken", "next_token",
    "continuationtoken", "continuation_token",
)  # fmt: skip
_NAME_CHARS = re.compile(r"[A-Za-z0-9_.-]{0,64}\Z", re.ASCII)


def _re(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, re.ASCII | flags)


_I = re.IGNORECASE
_MYSQL = (
    r"mysql|mysqldump|mysqladmin|mysqlimport|mysqlcheck|mysqlshow|mysqlsh|mysqlbinlog|mariadb|mariadb-dump"
    r"|mariadb-admin|mytop|mydumper"
)

RULES: tuple[Rule, ...] = (
    # chave privada PEM/OpenSSH/PGP, inclusive sem o fim (texto cortado): até o END ou o fim do texto
    Rule("private_key", ("private key",), _re(
        r"-----BEGIN (?:[A-Z0-9]{1,20} ){0,6}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
        r"(?:-----END (?:[A-Z0-9]{1,20} ){0,6}PRIVATE KEY(?: BLOCK)?-----|\Z)")),
    Rule("jwt", ("eyj",), _re(r"\beyJ[A-Za-z0-9_-]{5,1024}\.eyJ[A-Za-z0-9_-]{5,16384}\.[A-Za-z0-9_-]*")),
    Rule("api_key", ("sk-ant-",), _re(r"\bsk-ant-[a-z]{2,10}[0-9]{0,3}-[A-Za-z0-9_-]{20,}")),
    Rule("api_key", ("sk-",), _re(r"\bsk-(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_-]{20,}"), _digit_and_letter),
    Rule("aws_key", ("akia", "asia"), _re(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    Rule("aws_secret_key", ("secret",), _re(
        r"aws_?secret_?access_?key[\"']?\s{0,32}(?::|=|=>)\s{0,32}[\"']?([A-Za-z0-9/+=]{40})", _I)),
    Rule("github_token", ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
         _re(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    Rule("gitlab_token", ("glpat-",), _re(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    Rule("slack_token", ("xox",), _re(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    Rule("slack_webhook", ("hooks.slack.com",), _re(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}")),
    Rule("google_api_key", ("aiza",), _re(r"\bAIza[0-9A-Za-z_-]{35}")),
    Rule("stripe_key", ("k_live_", "k_test_"), _re(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}\b")),
    Rule("npm_token", ("npm_",), _re(r"\bnpm_[A-Za-z0-9]{36}\b")),
    Rule("huggingface_token", ("hf_",), _re(r"\bhf_[A-Za-z0-9]{34,}\b")),
    # string de conexão e senha em credencial de URL
    Rule("connection_string", ("accountkey", "sharedaccess"), _re(
        r"\b(?:AccountKey|SharedAccessKey|SharedAccessSignature)=([A-Za-z0-9%+/=]{20,})", _I)),
    Rule("url_password", ("://",), _re(
        r"(?<=[a-zA-Z0-9+.-])://[^\s:/@'\"<>]{0,256}:([^\s@/'\"<>]{1,512})@"), _value),
    Rule("connection_string", ("password", "pwd"), _re(r";\s{0,32}(?:password|pwd)=([^;'\"\s\\]{1,})", _I), _assigned),
    Rule("connection_string", ("password", "pwd"), _re(
        r";\s{0,32}(?:password|pwd)\s{0,32}=\s{0,32}([^;'\"\s\\]{1,})", _I), _plausible),
    Rule("auth_header", ("authorization",), _re(
        r"\bauthorization(?:\\{0,8}[\"'])?\s{0,32}[:=,]\s{0,32}(?:\\{0,8}[\"'])?(?:basic|bearer|token|digest)\s{1,32}"
        r"([A-Za-z0-9._~+/=-]{8,})", _I), _value),
    Rule("auth_header", ("bearer",), _re(r"\bbearer\s{1,32}([A-Za-z0-9._~+/=-]{20,})", _I), _digit_and_letter),
    # opções de senha de clientes conhecidos: a opção curta só vale com o nome do programa antes, no mesmo comando
    _cli(r"(?:" + _MYSQL + r")(?:\.exe)?", r"\s-p" + _VAL, ("mysql", "mariadb", "mytop", "mydumper")),
    Rule("cli_secret", ("sshpass",), _re(r"\bsshpass\s{1,32}(?:-[a-zA-Z]{1,16}\s{1,32}){0,8}-p\s{0,32}" + _VAL),
         _value),
    _cli(r"curl(?:\.exe)?", r"\s(?:-[a-zA-Z]{0,16}u\s{0,32}|--(?:proxy-)?user[=\s]\s{0,32})[\"']?[^\s:\"']{1,256}:"
         r"([^\s\"'\\]{1,512})", ("curl",)),
    _cli(r"(?:docker|podman|nerdctl|buildah|skopeo|oras|crane|helm|az)\s{1,32}(?:registry\s{1,32}|acr\s{1,32})?login\b",
         r"\s-p[=\s]\s{0,32}" + _VAL, ("login",)),
    _cli(r"redis-cli", r"\s-a\s{1,32}" + _VAL, ("redis-cli",)),
    _cli(r"mongo(?:sh|dump|restore|export|import)?", r"\s-p\s{0,32}" + _VAL, ("mongo",)),
    _cli(r"ldap(?:search|modify|add|delete|passwd|whoami|compare)", r"\s-w\s{0,32}" + _VAL, ("ldap",)),
    _cli(r"(?:sqlcmd|bcp|osql)(?:\.exe)?", r"\s-P\s{0,32}" + _VAL, ("sqlcmd", "bcp", "osql")),
    _cli(r"(?:plink|pscp|psftp)(?:\.exe)?", r"\s-pw\s{1,32}" + _VAL, ("plink", "pscp", "psftp")),
    _cli(r"(?:smbclient|rpcclient|smbget|net)", r"\s-U\s{0,32}[\"']?[^\s%\"']{1,256}%([^\s\"'\\]{1,512})", ("-u",)),
    _cli(r"openssl", r"\s[\"']?pass:([^\s\"'\\]{1,512})", ("pass:",)),
    Rule("cli_secret", ("sudo",), _re(
        r"\becho\s{1,32}(?:-n\s{1,32})?" + _VAL + r"\s{0,32}\|\s{0,32}sudo\s{1,32}"
        r"(?:-[a-zA-Z]{1,16}\s{1,32}){0,8}-S\b"),
        _value),
    Rule("cli_secret", ("chpasswd",), _re(
        r"\becho\s{1,32}(?:-n\s{1,32})?[\"']?[^\s:\"']{1,256}:([^\s\"'\\|]{1,512})[\"']?\s{0,32}\|\s{0,32}"
        r"(?:sudo\s{1,32})?chpasswd\b"), _value),
    Rule("cli_secret", ("securestring",), _re(
        r"\bConvertTo-SecureString\s{1,32}(?:-String\s{1,32})?" + _VAL, _I), _assigned),
    # opção longa: com ``=`` o valor é o segredo; separada por espaço, tem de parecer um
    Rule("cli_secret", ("pass", "pwd", "senha"), _re(
        r"(?:^|(?<=[\s\"'(,\[]))--?" + _OPT_PREFIX + r"(?:password|passwd|pass|passphrase|pwd|senha)=" + _VAL, _I),
        _assigned),
    Rule("cli_secret", _SECRET_WORDS, _re(
        r"(?:^|(?<=[\s\"'(,\[]))--?" + _OPT_PREFIX
        + r"(?:password|passwd|pass|passphrase|pwd|senha|token|api-key|apikey|secret|secret-key|secret-access-key"
        r"|access-key|client-secret|segredo)(?:=|\s{1,32})(?:\"([^\"\n]{4,512})\"|'([^'\n]{4,512})'"
        r"|[\"']?([^\s\"'\\]{6,}))", _I), _plausible),
    # variável de ambiente em maiúsculas cujo nome termina na senha (``PGPASSWORD=x``, ``DB_SENHA=x``)
    Rule("password", ("pass", "senha", "segredo", "_pwd", "_secret", "rediscli_auth"), _re(
        r"(?:PASSWORD|PASSWD|PASSPHRASE|SENHA|SEGREDO|_PASS|SSHPASS|_PWD|_SECRET|REDISCLI_AUTH)=(?:\\{1,8}[\"'])?"
        + _VAL), _assigned, None, True),
    # valor entre aspas atribuído a um nome de segredo: o literal inteiro, inclusive com espaço e pontuação
    Rule("password", _SECRET_WORDS, _re(
        _NAMES + _ASSIGN + r"\\{0,8}\"((?:[^\"\\\n]|\\[^\"\n]){6,512})\\{0,8}\"", _I), _quoted, None, True),
    Rule("password", _SECRET_WORDS, _re(
        _NAMES + _ASSIGN + r"\\{0,8}'((?:[^'\\\n]|\\[^'\n]){6,512})\\{0,8}'", _I), _quoted, None, True),
    # atribuição a um nome de segredo (env, YAML, TOML, código, texto)
    Rule("password", _SECRET_WORDS, _re(
        _NAMES + _ASSIGN + r"(?:\\{0,8}[\"'`])?((?:[^\s\"'`,;)}\]\\]|\\[^\"'nrt\s]){6,})", _I), _plausible, None, True),
    # prosa: "a senha do banco é X" (só valor com cara de senha gerada)
    Rule("password", ("senha", "password", "passphrase", "segredo", "secret", "token", "api key", "chave",
                      "credencial"), _re(
             r"(?:^|(?<=\W))(?:senha|password|passphrase|segredo|secret|token|api key|chave|credencial)"
             r"(?:\s{1,16}[^\s:=\"'`]{1,64}){0,4}?\s{1,16}(?:é|eh|is|será|era)\s{0,16}:?\s{0,16}[\"'`]?"
             r"([^\s\"'`,;)]{8,})", _I), _strong, None, True),
    Rule("password", ("chave",), _re(
        r"(?:^|(?<=[^\w-]))chave\s{0,16}[:=]\s{0,16}[\"'`]?([^\s\"'`,;)}\]\\]{16,})", _I), _strong, None, True),
)  # fmt: skip


@dataclass
class _State:
    counts: dict[str, int] = field(default_factory=dict)
    argv_left: int = MAX_ARGV_TOTAL

    def add(self, kind: str) -> None:
        self.counts[kind] = self.counts.get(kind, 0) + 1


def _label(kind: str) -> str:
    return f"[{kind.upper()}]"


def _apply(rule: Rule, text: str, state: _State) -> str:
    pattern = rule.pattern
    if rule.short is not None and sum(text.count(n) for n in rule.needles) > MANY_PROGRAMS:
        pattern = rule.short
    out: list[str] = []
    last = 0
    for m in pattern.finditer(text):
        group = m.lastindex or 0
        value = m.group(group)
        if rule.check is not None and not rule.check(value):
            continue
        start = m.start(group)
        if rule.named:
            before = _NAME_CHARS.search(text, max(0, m.start() - 64), m.start())
            name = ((before.group(0) if before else "") + text[m.start() : start]).lower()
            if any(v in name for v in _NAME_VETO):
                continue
        out += (text[last:start], _label(rule.kind))
        last = m.end(group)
        state.add(rule.kind)
    if not out:
        return text
    out.append(text[last:])
    return "".join(out)


def _candidates(text: str) -> tuple[Rule, ...]:
    low = text.lower()
    return tuple(r for r in RULES if any(n in low for n in r.needles))


def _plain(text: str, rules: tuple[Rule, ...], state: _State) -> str:
    low = text.lower()
    for rule in rules:
        if any(n in low for n in rule.needles):
            text = _apply(rule, text, state)
    return text


# ============================================================================ estrutura do JSON

_NONE, _WEAK, _TOKEN, _AUTH, _PASSWORD = range(5)  # o que o nome da chave diz do valor
_OPEN = re.compile(r"\{[ \t\r\n]*+\"|\[[ \t\r\n]*+[\"\[{]")
_LEX = re.compile(
    r"[ \t\r\n]*+(?:(?P<p>[{}\[\],])|\"(?P<s>[^\"\\\n]*+(?:\\[\s\S][^\"\\\n]*+)*+)|(?P<w>[A-Za-z0-9+._-]++))"
)
_COLON = re.compile(r"[ \t\r\n]*+(?::|(?P<end>\Z))")
_AFTER_WORD = re.compile(r"[ \t\r\n]*+(?:[,}\]]|\Z)")
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.DOTALL)
_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", '"': '"', "\\": "\\", "/": "/"}
_SURROGATES = re.compile(r"[\ud800-\udbff][\udc00-\udfff]|[\ud800-\udfff]")
_ENCODE = re.compile(r"[\"\\\x00-\x1f]")
_ENCODED = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}

_DESCRIPTIVE = frozenset((
    "user", "username", "usuario", "usuário", "login", "email", "name", "nome", "id", "type", "tipo", "host",
    "hostname", "url", "uri", "endpoint", "region", "regiao", "path", "file", "arquivo", "description", "descricao",
    "scope", "scopes", "provider", "version", "kind", "format", "pattern", "title", "status", "expiresat",
    "expires", "createdat", "updatedat", "database", "db", "port", "profile",
))  # fmt: skip
_PASSWORD_ENDS = (
    "password", "passwords", "passwd", "passphrase", "secret", "segredo", "segredos", "palavrapasse", "mysqlpwd",
    "sshpass",
)  # fmt: skip
_TOKEN_ENDS = (
    "token", "apikey", "accesskey", "secretkey", "privatekey", "authkey", "credential", "credentials", "credencial",
    "credenciais", "secrets", "chaveapi", "chavedeapi", "chavedaapi", "apichave", "chaveacesso", "chavedeacesso",
    "chavesecreta", "chaveprivada", "tokendeacesso", "tokenacesso", "tokendaapi", "tokendeapi", "signingkey",
    "encryptionkey", "masterkey", "webhooksecret",
)  # fmt: skip
_NOT_SECRET_ENDS = (
    "pagetoken", "nexttoken", "keyid", "continuationtoken", "synctoken", "cursortoken", "publickeytoken",
    "canceltoken", "maxtoken",
)  # fmt: skip
_WEAK_WORDS = (
    "secret", "token", "passwd", "password", "passphrase", "apikey", "accesskey", "privatekey", "authkey",
    "credential", "segredo", "credencia",
)  # fmt: skip
_SHORT_PASSWORD = re.compile(r"(?:.*[_-])?(?:pass|pwd|senhas?)", re.IGNORECASE | re.DOTALL)
_CAMEL_PASSWORD = re.compile(r".+(?:Pass|Pwd|Senhas?)", re.DOTALL)
_NAME_KEYS = frozenset(("name", "nome", "key", "chave", "variable", "variavel", "field", "campo", "header"))
_VALUE_KEYS = frozenset(("value", "valor", "stringvalue", "val"))


def _decode(raw: str) -> str:
    if "\\" not in raw:
        return raw

    def one(m: re.Match[str]) -> str:
        if m.group(1):
            return chr(int(m.group(1), 16))
        return _SIMPLE.get(m.group(2), m.group(0))

    text = _ESCAPE.sub(one, raw)

    def pair(m: re.Match[str]) -> str:
        s = m.group(0)
        if len(s) == 1:
            return "\ufffd"
        return chr(0x10000 + ((ord(s[0]) - 0xD800) << 10) + (ord(s[1]) - 0xDC00))

    return _SURROGATES.sub(pair, text)


def _encode(text: str) -> str:
    return _ENCODE.sub(lambda m: _ENCODED.get(m.group(0), f"\\u{ord(m.group(0)):04x}"), text)


def _squash(name: str) -> str:
    return "".join(c for c in name if c.isalnum()).lower()


def _key_level(name: str) -> int:
    if not name or len(name) > 256:
        return _NONE
    k = _squash(name)
    if k in ("authorization", "proxyauthorization"):
        return _AUTH
    if k.endswith(_NOT_SECRET_ENDS):
        return _NONE
    if _SHORT_PASSWORD.fullmatch(name) or _CAMEL_PASSWORD.fullmatch(name) or k.endswith(_PASSWORD_ENDS):
        return _PASSWORD
    if k.endswith(_TOKEN_ENDS):
        return _TOKEN
    if k.startswith("senha") or any(w in k for w in _WEAK_WORDS):
        return _WEAK
    return _NONE


class _Slot(NamedTuple):
    start: int
    end: int
    level: int = _NONE
    bare: bool = False
    argv: str | None = None  # a linha de comando até este elemento do vetor de argumentos


class _Frame:
    __slots__ = ("after", "has_key", "inherited", "key", "object", "pair", "previous", "role", "seen", "words")

    def __init__(self, is_object: bool, inherited: int) -> None:
        self.object = is_object
        self.inherited = inherited
        self.key = _NONE
        self.role = ""
        self.pair = _NONE
        self.has_key = False
        self.after = False
        self.words: list[str] = []  # as primeiras palavras do vetor que não são opção
        self.previous: tuple[int, int] | None = None
        self.seen = 0

    def level(self) -> int:
        if not self.object:
            return self.inherited
        return max(self.key, self.pair) if self.role == "value" else self.key


def _argv(text: str, f: _Frame, start: int, end: int, state: _State) -> str | None:
    """A linha de comando até o elemento atual de um vetor (``["mysql", "-u", "app"]`` + ``-pX``), quando ele ou o
    anterior parece opção: as regras são as mesmas do texto."""
    previous, f.previous = f.previous, (start, end)
    f.seen += 1
    line: str | None = None
    if previous is not None and f.seen <= MAX_ARGV and start < end <= start + MAX_ARG_LEN:
        a, b = previous
        if b - a <= MAX_ARG_LEN and (text[a : a + 1] == "-" or text[start] == "-") and state.argv_left > 0:
            state.argv_left -= 1
            line = " ".join([*f.words, _decode(text[a:b]), ""])
        # o caminho do programa não importa (``/usr/bin/mysql``)
        if len(f.words) < 4 and text[a : a + 1] != "-" and b - a <= 64:
            f.words.append(re.split(r"[/\\]", text[a:b])[-1])
    return line


def _scan(text: str, start: int, state: _State) -> tuple[int, list[_Slot]]:
    """O trecho a partir de ``start`` até o fechamento, o fim do texto ou o primeiro erro de gramática."""
    slots: list[_Slot] = []
    stack: list[_Frame] = []
    size = len(text)
    i = start
    while True:
        m = _LEX.match(text, i)
        if m is None or (not stack and i != start):
            return i, slots
        f = stack[-1] if stack else None
        p = m.group("p")
        if p in ("{", "["):
            inherited = _NONE
            if f is not None:
                if f.after or (f.object and not f.has_key) or len(stack) >= MAX_DEPTH:
                    return i, slots
                f.after = True
                inherited = f.level()
            stack.append(_Frame(p == "{", inherited))
            i = m.end()
            continue
        if f is None:
            return i, slots
        if p in ("}", "]"):
            if f.object != (p == "}"):
                return i, slots
            stack.pop()
            i = m.end()
            if not stack:
                return i, slots
        elif p == ",":
            if not f.after:
                return i, slots
            f.after = f.has_key = False
            f.key, f.role = _NONE, ""
            i = m.end()
        elif m.group("s") is not None:
            if f.after:
                return i, slots
            a, b = m.span("s")
            if b < size and text[b] == '"':
                after = b + 1
            elif b == size or (b == size - 1 and text[b] == "\\"):
                after = b = size  # cortado no meio da string (ou do escape)
            else:
                return i, slots  # quebra de linha crua não é JSON
            if f.object and not f.has_key:
                colon = _COLON.match(text, after)
                if colon is None:
                    return i, slots
                if colon.group("end") is not None:
                    slots.append(_Slot(a, b))
                    return size, slots
                name = _decode(text[a:b])
                squashed = _squash(name) if len(name) <= 256 else ""
                f.key = _key_level(name)
                if f.key == _NONE and f.inherited >= _TOKEN and squashed not in _DESCRIPTIVE:
                    f.key = _WEAK  # dentro de ``credentials: {…}``: só cai se parecer um segredo
                f.role = "name" if squashed in _NAME_KEYS else "value" if squashed in _VALUE_KEYS else ""
                f.has_key = True
                slots.append(_Slot(a, b))
                i = colon.end()
                continue
            argv = None
            if not f.object:
                argv = _argv(text, f, a, b, state)
            elif f.role == "name" and b - a <= 256:
                f.pair = _key_level(_decode(text[a:b]))
            f.after = True
            slots.append(_Slot(a, b, f.level(), False, argv))
            i = after
        else:
            # valor solto só entre delimitadores (``{"a": os.environ["B"]}`` é código, não JSON)
            if f.after or (f.object and not f.has_key) or not _AFTER_WORD.match(text, m.end()):
                return i, slots
            f.after = True
            if f.level() != _NONE:
                slots.append(_Slot(*m.span("w"), f.level(), True))
            i = m.end()


def _whole(v: str, level: int, bare: bool) -> tuple[str, int] | None:
    """O valor inteiro é o segredo? O tipo e quantos caracteres do começo ficam (``Bearer ``)."""
    t = v.strip()
    if not t or t.lower() in ("true", "false", "null") or _LABEL.search(t):
        return None
    if bare:
        return ("password", 0) if level == _PASSWORD and len(t) >= 4 and t.isascii() and t.isdigit() else None
    if level == _AUTH:
        scheme, space, cred = t.partition(" ")
        if space:
            if len(cred.strip()) >= 4 and _password_value(cred.strip()):
                return "auth_header", len(v) - len(v.lstrip()) + len(scheme) + 1
            return None
        return ("auth_header", 0) if _token_value(t) else None
    check = {_WEAK: _plausible, _TOKEN: _token_value, _PASSWORD: _password_value}[level]
    return ("password", 0) if check(t) else None


def _nested(v: str) -> bool:
    return v.lstrip()[:1] in ("{", "[") and '"' in v


def _mask_slot(v: str, slot: _Slot, depth: int, rules: tuple[Rule, ...], state: _State) -> str:
    if slot.level != _NONE:
        found = _whole(v, slot.level, slot.bare)
        if found is not None:
            state.add(found[0])
            return v[: found[1]] + _label(found[0])
    if slot.bare:
        return v
    if slot.argv is not None:
        # com espaço dentro, o elemento é um argumento só: as aspas o mantêm assim na linha
        quote = "'" if "'" not in v and len(v.split()) != 1 else ""
        trial = _State()
        head = slot.argv + quote
        masked = _plain(head + v + quote, RULES, trial)
        if trial.counts and masked.startswith(head) and masked.endswith(quote):
            value = masked[len(head) : len(masked) - len(quote)]
            if value != v:
                for kind, n in trial.counts.items():
                    state.counts[kind] = state.counts.get(kind, 0) + n
                return value
    return _mask(v, depth + 1, rules, state)


def _mask_region(text: str, start: int, end: int, slots: list[_Slot], depth: int, state: _State) -> str:
    decoded = [_decode(text[s.start : s.end]) for s in slots]
    # as strings decodificadas, numa passada só, dizem que expressões podem casar
    rules = _candidates("\n".join(decoded))
    out: list[str] = []
    last = start
    for s, v in zip(slots, decoded, strict=True):
        if not rules and s.level == _NONE and s.argv is None and not _nested(v):
            continue
        masked = _mask_slot(v, s, depth, rules, state)
        if masked == v:
            continue
        out += (text[last : s.start], f'"{_encode(masked)}"' if s.bare else _encode(masked))
        last = s.end
    out.append(text[last:end])
    return "".join(out)


def _mask(text: str, depth: int, rules: tuple[Rule, ...] | None, state: _State) -> str:
    """``rules`` = as expressões que podem casar se não houver JSON dentro; ``None`` = todas."""
    regions: list[tuple[int, int, list[_Slot]]] = []
    if depth < MAX_NEST and ("{" in text or "[" in text):
        i = 0
        while (m := _OPEN.search(text, i)) is not None:
            end, slots = _scan(text, m.start(), state)
            i = max(end, m.start() + 1)
            if slots:
                regions.append((m.start(), i, slots))
    if not regions:
        return _plain(text, RULES if rules is None else rules, state)
    # O trecho JSON vira uma marca: as regras de comando enxergam a linha inteira (``curl -d '{…}' -u ana:senha``) sem
    # olhar dentro do texto serializado, onde o ``\n`` escapado grudaria o valor na linha seguinte.
    done: list[str] = []
    around: list[str] = []
    last = 0
    for start, end, slots in regions:
        around += (text[last:start].replace(_MARK, "\ufffd"), f"{_MARK}{len(done)}{_MARK}")
        done.append(_mask_region(text, start, end, slots, depth, state))
        last = end
    around.append(text[last:].replace(_MARK, "\ufffd"))
    return _MARKED.sub(lambda m: done[int(m.group(1))], _plain("".join(around), RULES, state))


def mask(text: str) -> tuple[str, dict[str, int]]:
    """O texto com os segredos trocados por ``[TIPO]`` e a contagem por tipo; sem achado, o próprio texto."""
    state = _State()
    out = _mask(text, 0, None, state)
    return (out, state.counts) if state.counts else (text, {})
