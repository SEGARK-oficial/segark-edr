"""Caminhos sensíveis para o risco da chamada: credencial, configuração do próprio agente de IA (e o que ele obedece) e
persistência do sistema. Porte de ``crates/core/46_app_control/sensitive_paths.rs`` do agente (contrato
``governanca-ativa.md`` §15.2), com as listas do inventário de que ele depende (``windows.rs``, ``instructions.rs``): o
simulador da console tem de decidir como o host. Só o texto do caminho, sem E/S.

Mudou lá, mude aqui: ``tests/fixtures/ai_governance_risk_vectors.json`` e
``tests/test_ai_governance_policy.py::test_the_credential_paths_of_the_agent`` comparam os dois.
"""

import re

CREDENTIAL = "credential"
AGENT_CONFIG = "agent_config"
PERSISTENCE = "persistence"
MAX_PATH = 4096

# Arquivos de credencial, a partir de qualquer diretório.
_CREDENTIAL_FILES = (
    "/.aws/credentials",
    "/.kube/config",
    "/.docker/config.json",
    "/.git-credentials",
    "/.netrc",
    "/.pgpass",
    "/.config/gcloud/credentials.db",
    "/.config/gcloud/application_default_credentials.json",
    "/.azure/msal_token_cache.json",
    "/.config/gh/hosts.yml",
    "/.pypirc",
)
_CREDENTIAL_EXACT = frozenset(("/etc/shadow", "/etc/gshadow"))
_CREDENTIAL_DIRS = ("/.gnupg/private-keys-v1.d", "/.password-store", "/.local/share/keyrings")
# Cofre de senhas e cookies de navegador: só pelo fim do caminho, porque o diretório é o perfil inteiro.
_BROWSER_VAULTS = ("/login data", "/login data for account", "/key4.db", "/network/cookies", "/default/cookies")
_FIREFOX_VAULTS = ("/logins.json", "/cookies.sqlite")  # nomes comuns demais fora do perfil do Firefox
# A credencial do próprio agente de IA: o diretório dela é o do projeto, e listá-lo não é tocar na credencial.
_AGENT_CREDENTIALS = ("/.claude/.credentials.json", "/.codex/auth.json")
# No ``~/.ssh``, o que não é chave.
_SSH_PUBLIC = frozenset(("config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2"))

_AGENT_FILES = ("/.claude/settings.json", "/.claude/settings.local.json", "/.codex/hooks.json")
_AGENT_DIRS = ("/.claude/hooks", "/etc/claude-code", "/etc/codex")
# Configurações MCP do perfil e do projeto (``MCP_SOURCES`` de base ``Profile`` e ``PROJECT_MCP_SOURCES``).
_MCP_CONFIGS = (
    ".claude.json",
    ".cursor/mcp.json",
    ".codeium/windsurf/mcp_config.json",
    ".gemini/settings.json",
    ".codex/config.toml",
    ".aws/amazonq/mcp.json",
    ".kiro/settings/mcp.json",
    ".copilot/mcp-config.json",
    ".qwen/settings.json",
    ".cline/data/settings/cline_mcp_settings.json",
    ".mcp.json",
    ".vscode/mcp.json",
    ".roo/mcp.json",
    ".amazonq/mcp.json",
)
_INSTRUCTION_NAMES = frozenset(
    (
        "claude.md",
        "claude.local.md",
        "agents.md",
        "gemini.md",
        "copilot-instructions.md",
        ".cursorrules",
        ".windsurfrules",
        "conventions.md",
        ".clinerules",
        "skill.md",
    )
)

_PERSISTENCE_FILES = (
    "/.ssh/authorized_keys",
    "/.ssh/authorized_keys2",
    "/.bashrc",
    "/.bash_profile",
    "/.bash_login",
    "/.bash_logout",
    "/.profile",
    "/.zshrc",
    "/.zprofile",
    "/.zlogin",
    "/.zshenv",
    "/.kshrc",
    "/.shrc",
    "/.cshrc",
    "/.tcshrc",
)
_PERSISTENCE_EXACT = frozenset(
    (
        "/etc/rc.local",
        "/etc/ld.so.preload",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/bashrc",
        "/etc/zshrc",
        "/etc/zsh/zshrc",
        "/etc/environment",
        "/etc/sudoers",
    )
)
_PERSISTENCE_PREFIX = (
    "/etc/cron",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/etc/profile.d",
    "/etc/init.d",
    "/etc/sudoers.d",
)
_PERSISTENCE_DIRS = ("/.config/systemd/user", "/.config/autostart", "/.git/hooks")
# Pedaço que só a execução conhece: curinga escrito, ou a marca que ``ai_command_line`` põe no lugar.
_OPEN = re.compile(r"[\x00-\x03*?]")


def lexical_path(p: str) -> str:
    """Caminho sem ``//``, ``/./`` e ``..`` (só o texto; link simbólico é ``resource_real``)."""
    absolute = p.startswith("/")
    out: list[str] = []
    for c in p.split("/"):
        if c in ("", "."):
            continue
        if c == "..":
            if out and out[-1] != "..":
                out.pop()
                continue
            if absolute:
                continue
        out.append(c)
    return ("/" if absolute else "") + "/".join(out)


def _within(p: str, directory: str) -> str | None:
    """O que vem depois de ``directory`` no caminho (vazio = o próprio diretório)."""
    at = p.find(directory)
    while at >= 0:
        rest = p[at + len(directory) :]
        if not rest or rest.startswith("/"):
            return rest.lstrip("/")
        at = p.find(directory, at + len(directory))
    return None


def _reaches(p: str, file: str) -> bool:
    """O caminho é o arquivo, o diretório dele, ou um curinga que o alcança (``~/.aws/*``)."""
    if p.endswith(file):
        return True
    directory, name = file.rsplit("/", 1)
    if directory and p.endswith(directory):
        return True
    opens = [m.start() for m in _OPEN.finditer(p)]
    if not opens or "/" not in p[: opens[-1]]:
        return False
    head_dir, head = p[: opens[-1]].rsplit("/", 1)
    return name.startswith(head) and (head_dir.endswith(directory) if directory else len(head) >= 4)


def _browser_vault(p: str) -> bool:
    """Perfil descartável de teste automatizado (``/tmp/…``) não é o cofre de ninguém."""
    return not p.startswith("/tmp/") and (  # noqa: S108 - só compara o texto, não abre nada
        p.endswith(_BROWSER_VAULTS) or ("/.mozilla/firefox/" in p and p.endswith(_FIREFOX_VAULTS))
    )


def _credential(p: str) -> bool:
    rest = _within(p, "/.ssh")
    if rest is not None:
        return not (rest.endswith(".pub") or rest in _SSH_PUBLIC)
    return (
        p in _CREDENTIAL_EXACT
        or p.endswith(_AGENT_CREDENTIALS)
        or p.endswith("/.gnupg")
        or any(_within(p, d) is not None for d in _CREDENTIAL_DIRS)
        or any(_reaches(p, f) for f in _CREDENTIAL_FILES)
        or _browser_vault(p)
    )


def _persistence(p: str) -> bool:
    return (
        p in _PERSISTENCE_EXACT
        or p.endswith(_PERSISTENCE_FILES)
        or p.startswith(_PERSISTENCE_PREFIX)
        or any(_within(p, d) is not None for d in _PERSISTENCE_DIRS)
    )


def _instructions(p: str) -> bool:
    """Arquivo de instrução, regra, comando ou skill de agente (``kind_of`` de ``instructions.rs``)."""
    if p.rsplit("/", 1)[-1] in _INSTRUCTION_NAMES:
        return True
    if not p.endswith((".md", ".mdc")):
        return False
    rules = (".cursor/rules/", ".windsurf/rules/", ".clinerules/", ".github/instructions/")
    return (
        any(d in p for d in (*rules, ".github/prompts/", ".codex/prompts/"))
        or ("/commands/" in p and any(d in p for d in (".claude/", ".gemini/", ".codex/")))
        or ("/agents/" in p and ".claude/" in p)
    )


def _agent_config(p: str) -> bool:
    return (
        p.endswith(_AGENT_FILES)
        or any(_within(p, d) is not None for d in _AGENT_DIRS)
        or any(p.endswith("/" + rel) for rel in _MCP_CONFIGS)
        or _instructions(p)
    )


def classify(path: str) -> str | None:
    """A classe do caminho, como escrito (absoluto, relativo, com ``~`` ou com curinga). ``None`` = não é sensível."""
    if not path or len(path.encode()) > MAX_PATH:
        return None
    p = "/" + lexical_path(path.replace("\\", "/")).lstrip("/").lower()
    if _credential(p):
        return CREDENTIAL
    if _persistence(p):
        return PERSISTENCE
    return AGENT_CONFIG if _agent_config(p) else None
