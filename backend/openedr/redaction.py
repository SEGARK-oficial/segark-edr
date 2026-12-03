"""Masking of credentials in command lines before they are kept as evidence.

A command line is telemetry: it stays as the agent sent it in the data lake, under the tenant's access rules and the
data lake's retention. A case is different: evidence attached to it outlives the telemetry, is downloaded, exported and
shared. So what goes into a case snapshot (``routes_story.snapshot_alert_story``) has the secrets of its command lines
masked, and the snapshot says how many values were masked. The shape of the command stays readable (the flag, the
user, the host): only the secret itself becomes ``***``.

Conservative on purpose: it masks what is recognisably a credential:

* a secret-named flag or variable, the password of ``-u user:password`` and of a URL, an ``Authorization`` or API-key
  header, a secret-named query parameter;
* the bare argument of tools known to take the secret that way (``_TOOLS``): ``mysql -pS3cret``, ``sshpass -p``,
  ``psexec -p``, ``plink -pw``, ``7z -p``, ``zip -P``, ``openssl -pass pass:``, ``net user <name> <password>``,
  ``ConvertTo-SecureString``.

It is not a guarantee that no secret is left: a password given as a bare argument to a tool that is not in that list
looks like any other word. The snapshot says so next to the count.
"""

import re
from typing import Any

MASK = "***"

_NAME = (
    r"pass(?:word|wd|phrase)|pwd|secret|token|api[-_]?key|access[-_]?key|secret[-_]?key|private[-_]?key|"
    r"client[-_]?secret|auth(?:orization)?|credentials?|bearer|sas|signature|sig"
)
_VALUE = r"(\"[^\"]*\"|'[^']*'|\S+)"
# --password=x, --password x, -password:x, /password:x (Windows), --db-token "x"
_FLAG = re.compile(rf"(?i)((?:--?|/)(?:[a-z0-9]+[-_])*(?:{_NAME})(?:[-_][a-z0-9]+)*)(=|:|\s+){_VALUE}")
# PASSWORD=x, AWS_SECRET_ACCESS_KEY=x, DB_TOKEN=x (environment style: upper case names)
_ENV = re.compile(
    r"\b((?:[A-Z0-9]+_)*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY)(?:_[A-Z0-9]+)*)="
    + _VALUE
)
# curl -u user:password, --user user:password
_USER = re.compile(r"(?i)((?:-u|--user|--proxy-user)(?:=|\s+))([^\s:]+):" + _VALUE)
# scheme://user:password@host
_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s/:@]+):([^\s/@]+)@")
# Authorization: Bearer x (inside a header argument)
_HEADER = re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic|token|negotiate)\s+)([^\s\"']+)")
# a secret-named query parameter of a URL: ?sig=x&token=y
_QUERY = re.compile(rf"(?i)([?&](?:{_NAME})=)([^&\s\"']+)")

# an API-key header: X-Api-Key: x, PRIVATE-TOKEN: x
_KEY_HEADER = re.compile(
    r"((?i:x-api-key|x-auth-token|x-amz-security-token|private-token|api-key|apikey)\s*:\s*)([^\s\"']+)"
)
# openssl -pass pass:x, -passin pass:x
_OPENSSL = re.compile(r"(\s-pass(?:in|out)?\s+pass:)([^\s\"']+)")


def _tool(names: str, flag: str, attached: bool) -> "re.Pattern[str]":
    """``<tool> … <flag><secret>``: the tool's name as a word of the command (any path, any case, optional ``.exe``),
    then, before the command ends (``|``, ``;``, ``&``), the flag exactly as written (``-p`` is not ``-P``) and the
    secret, attached to the flag or after a space."""
    tail = r")([^\s\"']+)" if attached else r"\s+)(?![-/$])" + _VALUE
    return re.compile(rf"((?:^|[\s/\\\"'(])(?i:{names})(?i:\.exe)?(?=\s)[^|;&\n]*?\s{flag}" + tail)


# Tools that take the secret as a bare argument: the flag does not say "password", the tool does.
_TOOLS = (
    _tool(r"mysql\w*|mariadb[\w-]*", "-p", attached=True),  # "-p" followed by a space asks at the prompt
    _tool(r"7z[ar]?|rar|unrar", "-h?p", attached=True),
    _tool(r"sshpass", "-p", attached=True),
    _tool(r"sshpass|psexec(?:64)?", "-p", attached=False),
    _tool(r"plink|pscp|psftp|putty", "-pw", attached=False),
    _tool(r"zip|unzip", "-P", attached=False),
)
# net user <name> <password> [/add]: not "*" (prompt) and not a switch
_NET_USER = re.compile(r"((?:^|[\s/\\\"'(])(?i:net1?)(?i:\.exe)?\s+(?i:user)\s+[^\s/]\S*\s+)([^\s/*]\S*)")
# ConvertTo-SecureString "x" -AsPlainText -Force (a literal, not a variable)
_SECURE_STRING = re.compile(
    r"((?i:ConvertTo-SecureString)\s+(?:(?i:-AsPlainText|-Force|-String)\s+)*)(?![-$])" + _VALUE
)

COMMAND_LINE_KEYS = frozenset({"cmdline", "parent_cmdline", "command_line"})


def redact_command_line(text: str) -> tuple[str, int]:
    """``text`` with its recognisable credentials masked, and how many were. Idempotent: a value already masked is
    left alone and not counted again."""
    count = 0

    def masked(m: "re.Match[str]", value: int, replacement: str) -> str:
        nonlocal count
        if m.group(value) == MASK:
            return m.group(0)
        count += 1
        return replacement

    text = _HEADER.sub(lambda m: masked(m, 2, f"{m.group(1)}{MASK}"), text)
    for pattern in (_KEY_HEADER, _OPENSSL, *_TOOLS, _NET_USER, _SECURE_STRING):
        text = pattern.sub(lambda m: masked(m, 2, f"{m.group(1)}{MASK}"), text)
    text = _USER.sub(lambda m: masked(m, 3, f"{m.group(1)}{m.group(2)}:{MASK}"), text)
    text = _URL.sub(lambda m: masked(m, 2, f"{m.group(1)}:{MASK}@"), text)
    text = _FLAG.sub(lambda m: masked(m, 3, f"{m.group(1)}{m.group(2)}{MASK}"), text)
    text = _ENV.sub(lambda m: masked(m, 2, f"{m.group(1)}={MASK}"), text)
    text = _QUERY.sub(lambda m: masked(m, 2, f"{m.group(1)}{MASK}"), text)
    return text, count


def redact_document(value: Any) -> tuple[Any, int]:
    """A JSON-like document with every command line in it masked (the fields named in ``COMMAND_LINE_KEYS``, at any
    depth, and the ``value`` of a ``cmdline`` prevalence entry), and the number of masked secrets."""
    total = 0

    def walk(node: Any, key: str = "") -> Any:
        nonlocal total
        if isinstance(node, dict):
            out = {k: walk(v, k) for k, v in node.items()}
            if key == "cmdline" and isinstance(node.get("value"), str):  # prevalence: {"value": <command line>, …}
                out["value"], n = redact_command_line(node["value"])
                total += n
            return out
        if isinstance(node, list):
            return [walk(v, key) for v in node]
        if isinstance(node, str) and key in COMMAND_LINE_KEYS:
            masked, n = redact_command_line(node)
            total += n
            return masked
        return node

    return walk(value), total
