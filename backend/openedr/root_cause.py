"""Causa raiz de um alerta: por onde o atacante entrou e de onde veio o executável, lidos da telemetria do host.

Lab, 2026-12-04: o alerta ``RULE-LINUX-LD-PRELOAD-HIJACK`` do ``ubuntu24`` mostrava só ``/root/.16`` como se o arquivo
sempre tivesse existido. A telemetria tinha a história inteira: força bruta SSH de ``195.178.110.228``, login por
senha como ``root`` (sessão 9), ``sftp-server`` gravando ``/root/.16``, ``sudo sh -c '/root/.16'``. :func:`origin` a
remonta a partir do contexto do alerta (``summary.context.lineage``, o processo e o executável), em consultas
pequenas e limitadas ao ClickHouse (:func:`openedr.search.search_events`, filtradas por tenant e dispositivo):

* **entrada** (``entry``): o ``sshd`` da sessão na linhagem (nunca o listener) e o ``login_ok`` dele em
  ``user_events`` (endereço, usuário), com as falhas de login do mesmo endereço nas :data:`FAILURE_WINDOW` antes
  (força bruta: ``failures.count`` e a primeira); sem ``sshd``, o agendador (``cron``) ou o serviço que iniciou a
  cadeia, quando a linhagem diz;
* **arquivos** (``files``): para cada executável fora dos diretórios do sistema na linhagem
  (:func:`openedr.auto_cases.foreign_image`), quem o criou (``file_events`` ``create`` ou ``rename`` para ele) nas
  :data:`FILE_WINDOW` antes do processo, com a linha de comando do autor e as URLs dela; ``via``: ``ssh_upload``
  (``sftp-server``/``scp``), ``download`` (``curl``/``wget``/…) ou ``local``;
* **downloads** (``downloads``): execuções de ferramentas de download que citam o nome do executável (``-O .16``);
* **cadeia** (``chain``): o que veio antes do alerta, em ordem (falhas, login, gravação, execuções da linhagem a
  partir da entrada, o alerta), e um resumo em uma frase (``summary``).

O que não deu para saber vai em ``gaps`` (sem linhagem, telemetria fora da retenção, consulta que falhou); nada é
inventado: um vínculo só por pid e tempo é dito como tal (``link``). Tudo é limitado: no máximo :data:`MAX_FILES`
executáveis, :data:`MAX_DOWNLOADS` downloads e uma consulta por pergunta.
"""

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from openedr import search
from openedr.auto_cases import foreign_image, is_root
from openedr.search import Filter
from openedr.timeutil import iso

log = logging.getLogger(__name__)

FAILURE_WINDOW = timedelta(hours=24)
FILE_WINDOW = timedelta(days=7)
LOGIN_SLACK = timedelta(minutes=10)
MAX_FILES = 4
MAX_DOWNLOADS = 5
DOWNLOADERS = frozenset(
    {"curl", "wget", "fetch", "tftp", "ftp", "scp", "rsync", "aria2c", "busybox", "python", "python3"}
)
UPLOADERS = frozenset({"sftp-server", "scp", "sshd"})
URL_RE = re.compile(r"(?:https?|ftp|tftp)://[^\s'\"|;&)]+")
LOGIN_OK = ["login_ok"]
LOGIN_FAILED = ["login_failed", "auth_failure"]


def _base(path: str) -> str:
    return (path or "").replace("\\", "/").rsplit("/", 1)[-1]


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _start(node: dict[str, Any], fallback: datetime) -> datetime:
    start = _int(node.get("start"))
    if start and start > 1_000_000_000:  # Unix seconds (the agent's lineage); ticks since boot otherwise
        return datetime.fromtimestamp(start, UTC)
    return fallback


def _at(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _events(
    tenant_id: str, device_id: str, feed: str, start: datetime, end: datetime, filters: list[Filter], limit: int
) -> list[dict[str, Any]]:
    return search.search_events(
        tenant_id, start=start, end=end, feed=feed, device_id=device_id, filters=filters, limit=limit
    )["items"]


def _session_sshd(lineage: list[dict[str, Any]]) -> dict[str, Any] | None:
    for node in lineage:
        is_sshd = _base(str(node.get("exe") or "")) == "sshd" or str(node.get("cmdline") or "").startswith("sshd:")
        if is_sshd and not is_root(node):
            return node
    return None


def _entry(tenant: str, device: str, lineage: list[dict[str, Any]], at: datetime, user: str) -> dict[str, Any] | None:
    sshd = _session_sshd(lineage)
    if sshd is not None and (pid := _int(sshd.get("pid"))):
        start = _start(sshd, at)
        rows = _events(
            tenant,
            device,
            "user_events",
            start - LOGIN_SLACK,
            min(at, start + LOGIN_SLACK) + timedelta(seconds=1),
            [Filter("pid", "eq", pid), Filter("message", "in", LOGIN_OK)],
            5,
        )
        login = rows[-1] if rows else None  # the oldest of the newest-first page
        address = str((login or {}).get("columns", {}).get("address") or "")
        entry: dict[str, Any] = {
            "kind": "remote_login",
            "service": "ssh",
            "pid": pid,
            "guid": str(sshd.get("guid") or ""),
            "user": user,
            "address": address,
            "at": iso(_at(login["observed_at"])) if login else iso(start),
            "confirmed": login is not None,
        }
        if address and login is not None:
            login_at = _at(login["observed_at"]) or start
            failed = _events(
                tenant,
                device,
                "user_events",
                login_at - FAILURE_WINDOW,
                login_at,
                [Filter("address", "eq", address), Filter("message", "in", LOGIN_FAILED)],
                search.MAX_LIMIT,
            )
            if failed:
                entry["failures"] = {
                    "count": len(failed),
                    "first_at": iso(_at(failed[-1]["observed_at"])),
                    "truncated": len(failed) >= search.MAX_LIMIT,
                }
        return entry
    for node in lineage:
        image = _base(str(node.get("exe") or str(node.get("cmdline") or "").split(" ", 1)[0])).lower()
        if image in ("cron", "crond", "atd"):
            return {"kind": "scheduled", "service": image, "pid": _int(node.get("pid")), "at": iso(_start(node, at))}
    return None


def _creator(tenant: str, device: str, path: str, before: datetime) -> dict[str, Any] | None:
    rows = _events(
        tenant,
        device,
        "file_events",
        before - FILE_WINDOW,
        before + timedelta(seconds=1),
        [Filter("target_path", "eq", path), Filter("action", "in", ["create", "rename"])],
        5,
    ) + _events(
        tenant,
        device,
        "file_events",
        before - FILE_WINDOW,
        before + timedelta(seconds=1),
        [Filter("dest_path", "eq", path), Filter("action", "eq", "rename")],
        5,
    )
    if not rows:
        return None
    row = max(rows, key=lambda r: str(r["observed_at"]))  # the newest write before the process
    c = row.get("columns") or {}
    created = _at(row["observed_at"]) or before
    by: dict[str, Any] = {
        "exe": str(c.get("exe") or ""),
        "pid": _int(c.get("pid")),
        "guid": str(c.get("process_guid") or ""),
    }
    if by["guid"]:
        execs = _events(
            tenant,
            device,
            "process_events",
            created - timedelta(hours=6),
            created + timedelta(seconds=1),
            [Filter("process_guid", "eq", by["guid"])],
            1,
        )
        link = "guid"
    elif by["pid"]:
        execs = _events(
            tenant,
            device,
            "process_events",
            created - timedelta(hours=1),
            created + timedelta(seconds=1),
            [Filter("pid", "eq", by["pid"])],
            1,
        )
        link = "pid_window"
    else:
        execs, link = [], "none"
    if execs:
        by["cmdline"] = str((execs[0].get("columns") or {}).get("cmdline") or "")[:1024]
        by["link"] = link
    image = _base(by["exe"]).lower()
    urls = URL_RE.findall(by.get("cmdline") or "")
    via = "ssh_upload" if image in UPLOADERS else "download" if image in DOWNLOADERS or urls else "local"
    return {
        "path": path,
        "action": str(c.get("action") or ""),
        "at": iso(created),
        "by": by,
        "via": via,
        "urls": urls[:5],
    }


def _downloads(tenant: str, device: str, names: list[str], start: datetime, end: datetime) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for name in names:
        if len(name) < 2:
            continue
        for row in _events(tenant, device, "process_events", start, end, [Filter("cmdline", "contains", name)], 20):
            c = row.get("columns") or {}
            cmdline = str(c.get("cmdline") or "")
            image = _base(str(c.get("path") or cmdline.split(" ", 1)[0])).lower()
            urls = URL_RE.findall(cmdline)
            if image in DOWNLOADERS and urls:
                out.append(
                    {
                        "at": iso(_at(row["observed_at"])),
                        "exe": str(c.get("path") or ""),
                        "cmdline": cmdline[:1024],
                        "urls": urls[:5],
                    }
                )
    out.sort(key=lambda d: d["at"] or "")
    seen: set[str] = set()
    unique = [d for d in out if not (d["cmdline"] in seen or seen.add(d["cmdline"]))]
    return unique[:MAX_DOWNLOADS]


def _chain(
    entry: dict[str, Any] | None,
    files: list[dict[str, Any]],
    lineage: list[dict[str, Any]],
    alert_at: datetime,
    title: str,
) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    if entry and entry.get("failures"):
        f = entry["failures"]
        steps.append(
            {
                "at": f["first_at"],
                "kind": "auth_failures",
                "text": f"{f['count']}{'+' if f['truncated'] else ''} falhas de login de {entry['address']}",
            }
        )
    if entry and entry["kind"] == "remote_login":
        who = f" como {entry['user']}" if entry.get("user") else ""
        src = f" de {entry['address']}" if entry.get("address") else ""
        steps.append({"at": entry["at"], "kind": "login", "text": f"Login SSH{who}{src}"})
    elif entry:
        steps.append({"at": entry["at"], "kind": "scheduled", "text": f"Iniciado pelo agendador ({entry['service']})"})
    for f in files:
        verb = {"ssh_upload": "enviado pela sessão SSH por", "download": "baixado por", "local": "gravado por"}[
            f["via"]
        ]
        steps.append(
            {"at": f["at"], "kind": "file", "text": f"{f['path']} {verb} {f['by']['exe'] or 'processo desconhecido'}"}
        )
    below = False
    for node in reversed(lineage):  # from the root down to the process
        if entry and entry.get("guid") and str(node.get("guid") or "") == entry["guid"]:
            below = True
            continue
        if not below and entry is not None and entry.get("kind") == "remote_login":
            continue
        if is_root(node):
            continue
        cmd = str(node.get("cmdline") or node.get("exe") or "")[:300]
        if steps and steps[-1]["kind"] == "exec" and steps[-1]["text"] == cmd:
            continue  # a fork of the same image (``/root/.16`` forking itself)
        steps.append({"at": iso(_start(node, alert_at)), "kind": "exec", "text": cmd})
    steps.append({"at": iso(alert_at), "kind": "alert", "text": title})
    steps.sort(key=lambda s: s["at"] or "")
    return steps


def _summary(entry: dict[str, Any] | None, files: list[dict[str, Any]]) -> str:
    parts = []
    if entry and entry["kind"] == "remote_login":
        text = "Entrada por SSH"
        text += f" como {entry['user']}" if entry.get("user") else ""
        text += f" a partir de {entry['address']}" if entry.get("address") else ""
        if entry.get("failures"):
            text += f" depois de {entry['failures']['count']} falhas de login (força bruta)"
        parts.append(text)
    elif entry:
        parts.append(f"Iniciado pelo agendador ({entry['service']})")
    for f in files:
        verb = {"ssh_upload": "enviado pela sessão SSH", "download": "baixado da internet", "local": "gravado no host"}[
            f["via"]
        ]
        src = f" ({f['urls'][0]})" if f.get("urls") else ""
        parts.append(f"{f['path']} {verb} por {_base(f['by']['exe']) or 'processo desconhecido'}{src}")
    return "; ".join(parts) + "." if parts else ""


def origin(tenant_id: str, device_id: str, summary: dict[str, Any], alert_at: datetime, title: str) -> dict[str, Any]:
    """The root cause of one alert (see the module docstring)."""
    ctx = summary.get("context") if isinstance(summary.get("context"), dict) else {}
    lineage = [n for n in (ctx.get("lineage") or []) if isinstance(n, dict)][:32]
    process = ctx.get("process") if isinstance(ctx.get("process"), dict) else {}
    user_ctx = ctx.get("user") if isinstance(ctx.get("user"), dict) else {}
    user = str(user_ctx.get("login_user") or summary.get("login_user") or summary.get("user") or "")
    gaps: list[str] = []
    answer: dict[str, Any] = {"entry": None, "files": [], "downloads": [], "chain": [], "summary": "", "gaps": gaps}
    if not lineage:
        gaps.append("o alerta não traz a linhagem do processo (agente sem o contexto de detecção)")
        exe = str(summary.get("exe") or process.get("exe") or "")
        if exe:
            lineage = [
                {
                    "exe": exe,
                    "cmdline": str(summary.get("cmdline") or ""),
                    "pid": summary.get("pid"),
                    "guid": summary.get("process_guid"),
                }
            ]
    try:
        entry = _entry(tenant_id, device_id, lineage, alert_at, user) if lineage else None
        images: list[tuple[str, datetime]] = []
        for node in lineage:
            exe = str(node.get("exe") or "")
            if foreign_image(exe) and exe not in [p for p, _ in images]:
                images.append((exe, _start(node, alert_at)))
        files = [f for exe, start in images[:MAX_FILES] if (f := _creator(tenant_id, device_id, exe, start))]
        first = min([_at(entry["at"]) or alert_at] if entry else [alert_at])
        downloads = _downloads(
            tenant_id,
            device_id,
            sorted({_base(p) for p, _ in images[:MAX_FILES]}),
            first - timedelta(hours=1),
            alert_at + timedelta(seconds=1),
        )
    except Exception:
        log.exception("root cause of an alert of device %s", device_id)
        gaps.append("a telemetria não pôde ser consultada agora")
        return answer
    if entry is None:
        gaps.append("a entrada (login remoto ou agendador) não aparece na linhagem")
    elif entry["kind"] == "remote_login" and not entry["confirmed"]:
        gaps.append("o login da sessão SSH não está na telemetria (fora da retenção ou da coleta)")
    for exe, _ in images[:MAX_FILES]:
        if not any(f["path"] == exe for f in files):
            gaps.append(f"a criação de {exe} não está na telemetria")
    answer.update(
        entry=entry,
        files=files,
        downloads=downloads,
        chain=_chain(entry, files, lineage, alert_at, title),
        summary=_summary(entry, files),
    )
    return answer
