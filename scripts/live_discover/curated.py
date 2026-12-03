# ruff: noqa: E501, S108, S608 - pt-BR console text and SQL for the agent (data, not code paths)
"""Curated Linux hunting / incident-response queries, written for the agent's 78 tables.

Each one uses only the agent's tables, columns and functions, and is compiled against the agent schema
by ``build_library.py``.

Variables are ``$$name$$`` outside quotes; the server substitutes one typed literal. The filter shapes
(``openedr.livediscover.check_template``):

* optional ("empty = all"): ``required=False``, no default, ``($$x$$ IS NULL OR <filter>)``; never on a column the
  agent requires with ``=`` (``file``/``hash`` path and directory, ``grep`` path);
* text with a match mode: ``match``/``match_modes`` and ``<col> LIKE $$x$$ ESCAPE '\\'`` (the server escapes the
  value and adds the ``%``);
* IP or CIDR range: type ``ip_or_cidr`` read as ``ip_matches(<col>, $$x$$)``.
"""

TEXT_MODES = ["exact", "contains", "prefix"]


def var(name, label, vtype="string", default=None, required=True, description=None, match=None, match_modes=None):
    out = {"name": name, "label": label, "type": vtype, "required": required}
    if default is not None:
        out["default"] = default
    if description:
        out["description"] = description
    if match is not None:
        out["match"] = match
    if match_modes is not None:
        out["match_modes"] = match_modes
    return out


def optional(name, label, vtype, description=None, match=None, match_modes=None):
    """A filter left empty to read everything (``($$x$$ IS NULL OR ...)``)."""
    return var(name, label, vtype, required=False, description=description, match=match, match_modes=match_modes)


IP_FILTER_HINT = "Um IP (198.51.100.66) ou uma faixa CIDR (10.0.0.0/8). Vazio = todos."


HOURS = var(
    "hours", "Janela (horas)", "integer", "24", description="Quantas horas para trás olhar no histórico do agente."
)
DAYS = var("days", "Janela (dias)", "integer", "7")
PRIVATE_NETS = (
    "{col} LIKE '10.%' OR {col} LIKE '192.168.%' OR {col} GLOB '172.1[6-9].*' OR {col} GLOB '172.2[0-9].*' "
    "OR {col} GLOB '172.3[01].*' OR {col} LIKE '127.%' OR {col} LIKE '169.254.%' OR {col} IN ('', '0.0.0.0', '::', '::1') "
    "OR {col} LIKE 'fe80:%' OR {col} LIKE 'fc%' OR {col} LIKE 'fd%' OR {col} LIKE '::ffff:10.%' "
    "OR {col} LIKE '::ffff:192.168.%' OR {col} LIKE '::ffff:127.%'"
)


def private(col: str) -> str:
    return "(" + PRIVATE_NETS.format(col=col) + ")"


CURATED: list[dict] = [
    # ------------------------------------------------------------------ triage / IOC
    {
        "slug": "ioc_cmdline_contains",
        "title": "Processos cuja linha de comando contém um texto",
        "description": "Processos em execução cuja linha de comando contém (ou começa com, ou é igual a) um texto, sem diferenciar maiúsculas.",
        "category": "triage",
        "mitre": ["T1059"],
        "cost": "low",
        "privilege": "none",
        "variables": [
            var(
                "text",
                "Texto procurado",
                "string",
                "/tmp/",
                description="O texto é procurado como está: % e _ não são curingas.",
                match="contains",
                match_modes=TEXT_MODES,
            )
        ],
        "samples": {"text": "agentd.json"},
        "sql": """
SELECT p.pid, p.name, p.path, substr(p.cmdline, 1, 512) AS cmdline, p.uid, p.parent,
       datetime(p.start_time, 'unixepoch') AS started_at
FROM processes AS p
WHERE p.cmdline LIKE $$text$$ ESCAPE '\\'
LIMIT 500
""",
    },
    {
        "slug": "ioc_file_by_path",
        "title": "Metadados e hashes de um arquivo",
        "description": "Tipo, dono, permissões, datas e MD5/SHA-1/SHA-256 de um arquivo.",
        "category": "triage",
        "mitre": ["T1105"],
        "cost": "low",
        "privilege": "none",
        "variables": [var("path", "Caminho do arquivo", "path", "/etc/passwd")],
        "sql": """
SELECT f.path, f.type, f.size, f.mode, f.uid, f.gid,
       datetime(f.mtime, 'unixepoch') AS modified_at, datetime(f.ctime, 'unixepoch') AS changed_at,
       datetime(f.atime, 'unixepoch') AS accessed_at, h.md5, h.sha1, h.sha256
FROM file AS f
LEFT JOIN hash AS h ON h.path = f.path
WHERE f.path = $$path$$
""",
        "notes": "Só caminhos sob /bin /sbin /usr /lib /lib64 /opt /etc /boot /var/lib/dpkg /var/lib/rpm /var/spool/cron /tmp /dev/shm /var/tmp; nomes sensíveis (shadow, chaves, históricos) são recusados.",
    },
    {
        "slug": "ioc_directory_listing",
        "title": "Arquivos de um diretório com SHA-256",
        "description": "Lista um diretório (mais recentes primeiro) com o SHA-256 dos arquivos regulares.",
        "category": "triage",
        "mitre": ["T1083"],
        "cost": "medium",
        "privilege": "none",
        "variables": [var("directory", "Diretório", "path", "/tmp")],
        "samples": {"directory": "/etc/apt"},
        "sql": """
SELECT f.path, f.type, f.size, f.mode, f.uid, datetime(f.mtime, 'unixepoch') AS modified_at,
       CASE WHEN f.type = 'regular' THEN h.sha256 END AS sha256
FROM file AS f
LEFT JOIN hash AS h ON h.path = f.path
WHERE f.directory = $$directory$$
ORDER BY f.mtime DESC
LIMIT 500
""",
    },
    {
        "slug": "ioc_sha256_in_directory",
        "title": "Procurar um SHA-256 num diretório",
        "description": "Arquivos de um diretório cujo SHA-256 é o informado.",
        "category": "triage",
        "mitre": ["T1105"],
        "cost": "medium",
        "privilege": "none",
        "variables": [var("directory", "Diretório", "path", "/tmp"), var("sha256", "SHA-256", "sha256")],
        "samples": {"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        "sql": """
SELECT path, sha256, md5
FROM hash
WHERE directory = $$directory$$ AND sha256 = $$sha256$$
""",
    },
    {
        "slug": "ioc_connections_to_ip",
        "title": "Conexões ativas com um IP ou faixa",
        "description": "Sockets abertos agora com um endereço ou uma faixa remota (vazio = todas as conexões), com o processo dono.",
        "category": "triage",
        "mitre": ["T1071"],
        "cost": "medium",
        "privilege": "root_optional",
        "variables": [
            optional("ip", "IP ou faixa remota", "ip_or_cidr", IP_FILTER_HINT),
            optional(
                "process",
                "Processo",
                "process_name",
                "Nome do processo dono. Vazio = todos.",
                match="exact",
                match_modes=TEXT_MODES,
            ),
        ],
        "samples": {"ip": "198.51.100.66", "process": "sshd"},
        "sql": """
SELECT s.pid, p.name, p.path, substr(p.cmdline, 1, 256) AS cmdline, s.protocol, s.local_address, s.local_port,
       s.remote_address, s.remote_port, s.state
FROM process_open_sockets AS s
LEFT JOIN processes AS p ON p.pid = s.pid
WHERE ($$ip$$ IS NULL OR ip_matches(s.remote_address, $$ip$$))
  AND ($$process$$ IS NULL OR p.name LIKE $$process$$ ESCAPE '\\')
  AND s.remote_address NOT IN ('', '0.0.0.0', '::')
LIMIT 1000
""",
    },
    {
        "slug": "ioc_connections_to_port",
        "title": "Conexões ativas para uma porta remota",
        "description": "Sockets abertos agora para uma porta remota (vazio = todas as portas), com o processo dono.",
        "category": "triage",
        "mitre": ["T1571"],
        "cost": "medium",
        "privilege": "root_optional",
        "variables": [optional("port", "Porta remota", "port", "Vazio = todas as portas.")],
        "samples": {"port": "4444"},
        "sql": """
SELECT s.pid, p.name, p.path, substr(p.cmdline, 1, 256) AS cmdline, s.local_address, s.local_port,
       s.remote_address, s.remote_port, s.state
FROM process_open_sockets AS s
LEFT JOIN processes AS p ON p.pid = s.pid
WHERE ($$port$$ IS NULL OR s.remote_port = $$port$$) AND s.remote_port > 0
LIMIT 1000
""",
    },
    {
        "slug": "ioc_listening_port",
        "title": "Quem escuta numa porta",
        "description": "Processo dono de cada porta em escuta, filtrando por porta e por processo (vazio = todos).",
        "category": "triage",
        "mitre": ["T1571", "T1049"],
        "cost": "low",
        "privilege": "root_optional",
        "variables": [
            optional("port", "Porta", "port", "Vazio = todas as portas."),
            optional(
                "process",
                "Processo",
                "process_name",
                "Nome do processo dono. Vazio = todos.",
                match="exact",
                match_modes=TEXT_MODES,
            ),
        ],
        "samples": {"port": "22", "process": "sshd"},
        "sql": """
SELECT l.port, l.protocol, l.address, l.pid, p.name, p.path, substr(p.cmdline, 1, 256) AS cmdline, p.uid
FROM listening_ports AS l
LEFT JOIN processes AS p ON p.pid = l.pid
WHERE ($$port$$ IS NULL OR l.port = $$port$$)
  AND ($$process$$ IS NULL OR p.name LIKE $$process$$ ESCAPE '\\')
ORDER BY l.port
LIMIT 1000
""",
    },
    {
        "slug": "ioc_dns_query_history",
        "title": "Consultas DNS a um domínio (histórico do sensor)",
        "description": "Quais processos resolveram um domínio (ou subdomínios dele) segundo o buffer de eventos do agente; vazio = todas as consultas da janela.",
        "category": "triage",
        "mitre": ["T1071.004"],
        "cost": "low",
        "privilege": "none",
        "variables": [
            optional("domain", "Domínio", "string", "O domínio e os subdomínios dele (example.com). Vazio = todos."),
            HOURS,
        ],
        "samples": {"domain": "e2e-evil.example", "hours": "720"},
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, uid, executable, query, query_type, resolver, count, container_id
FROM dns_events
WHERE ($$domain$$ IS NULL OR query = $$domain$$ OR substr(query, -length($$domain$$) - 1) = '.' || $$domain$$)
  AND time >= unixepoch() - $$hours$$ * 3600
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "ioc_network_history_ip",
        "title": "Conexões com um IP ou faixa (histórico do sensor)",
        "description": "Conexões de rede com um endereço ou uma faixa (vazio = todas) no buffer de eventos do agente, por processo.",
        "category": "triage",
        "mitre": ["T1071"],
        "cost": "low",
        "privilege": "none",
        "variables": [optional("ip", "IP ou faixa remota", "ip_or_cidr", IP_FILTER_HINT), HOURS],
        "samples": {"ip": "198.51.100.66"},
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, uid, executable, direction, protocol,
       remote_address, remote_port, local_port, sni, count, bytes_sent, bytes_received, container_id
FROM network_connections
WHERE ($$ip$$ IS NULL OR ip_matches(remote_address, $$ip$$)) AND time >= unixepoch() - $$hours$$ * 3600
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "ioc_file_activity_under_path",
        "title": "Atividade em arquivos sob um caminho (histórico do sensor)",
        "description": "Criações, alterações, renomeações e remoções sob um caminho (vazio = todos), com o processo responsável.",
        "category": "triage",
        "mitre": ["T1005", "T1070.004"],
        "cost": "low",
        "privilege": "none",
        "variables": [
            optional(
                "path",
                "Caminho",
                "path",
                "Começa com este caminho (/etc/); “contém” procura um trecho. Vazio = todos.",
                match="prefix",
                match_modes=TEXT_MODES,
            ),
            HOURS,
        ],
        "samples": {"path": "/tmp/", "hours": "720"},
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, uid, executable, action, target_path, dest_path, count, container_id
FROM file_events
WHERE ($$path$$ IS NULL OR target_path LIKE $$path$$ ESCAPE '\\') AND time >= unixepoch() - $$hours$$ * 3600
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "triage_process_ancestry",
        "title": "Cadeia de processos pais de um PID",
        "description": "Sobe a árvore de processos a partir de um PID até o init.",
        "category": "triage",
        "mitre": ["T1057"],
        "cost": "low",
        "privilege": "none",
        "variables": [var("pid", "PID", "integer", "1")],
        "sql": """
WITH RECURSIVE chain(depth, pid, parent, name, path, cmdline, uid) AS (
  SELECT 0, pid, parent, name, path, cmdline, uid FROM processes WHERE pid = $$pid$$
  UNION ALL
  SELECT c.depth + 1, p.pid, p.parent, p.name, p.path, p.cmdline, p.uid
  FROM processes AS p JOIN chain AS c ON p.pid = c.parent
  WHERE c.parent > 0 AND c.depth < 64
)
SELECT depth, pid, parent, name, path, substr(cmdline, 1, 512) AS cmdline, uid
FROM chain
ORDER BY depth
""",
    },
    {
        "slug": "triage_process_children",
        "title": "Processos filhos de um PID",
        "description": "Processos cujo pai é o PID informado.",
        "category": "triage",
        "mitre": ["T1057"],
        "cost": "low",
        "privilege": "none",
        "variables": [var("pid", "PID do pai", "integer", "1")],
        "sql": """
SELECT pid, name, path, substr(cmdline, 1, 512) AS cmdline, uid, datetime(start_time, 'unixepoch') AS started_at
FROM processes
WHERE parent = $$pid$$
""",
    },
    # Detailed processes (docs/features/processos-detalhados.md): the live counterpart of a "running processes" XDR
    # query. The agent caches each table per (table, constraint) within one query, so `hash` reads each distinct
    # binary once however many processes run it, and `processes` is read once for the parent join.
    {
        "slug": "running_processes_detail",
        "title": "Processos em execução (detalhado)",
        "description": "Retrato dos processos em execução, os mais novos primeiro: identidade, pai (PID, nome e caminho), linha de comando, conta e grupo (real e efetivo), início, binário apagado e SHA-1/SHA-256 do executável. Sem as threads do kernel.",
        "category": "triage",
        "mitre": ["T1057", "T1059"],
        "cost": "medium",
        "privilege": "root_optional",
        "variables": [
            optional(
                "process",
                "Processo",
                "process_name",
                "Nome do processo. Vazio = todos.",
                match="contains",
                match_modes=TEXT_MODES,
            ),
            optional("user", "Conta", "string", "Nome da conta, exato (root, www-data). Vazio = todas."),
        ],
        "samples": {"process": "agentd", "user": "root"},
        "sql": """
SELECT p.pid, p.name, p.path, substr(p.cmdline, 1, 256) AS cmdline,
       p.parent, par.name AS parent_name, par.path AS parent_path,
       p.uid, acct.username, p.gid, grp.groupname, p.euid, p.egid,
       datetime(p.start_time, 'unixepoch') AS started_at, p.start_ticks, p.path_deleted,
       bin.sha1, bin.sha256
FROM processes AS p
LEFT JOIN processes AS par ON par.pid = p.parent AND par.start_time <= p.start_time
LEFT JOIN users AS acct ON acct.uid = p.uid
LEFT JOIN groups AS grp ON grp.gid = p.gid
LEFT JOIN hash AS bin ON bin.path = p.path
WHERE p.path <> ''
  AND ($$process$$ IS NULL OR p.name LIKE $$process$$ ESCAPE '\\')
  AND ($$user$$ IS NULL OR acct.username = $$user$$)
ORDER BY p.start_time DESC
LIMIT 250
""",
        "notes": "O hash só é lido sob /bin /sbin /usr /lib /lib64 /opt /etc /boot (e /tmp /dev/shm /var/tmp quando o agente não roda como root): um binário fora disso vem sem hash; o hash de um binário apagado (path_deleted = 1) não é lido. start_ticks é o início do processo que compõe o process_guid do sensor. Sem root, cwd e o caminho de processos de outros usuários podem vir vazios.",
    },
    {
        "slug": "process_exec_with_hashes",
        "title": "Execuções com hash do binário",
        "description": "Processos iniciados na janela (eventos de exec do sensor), os mais novos primeiro, até 150: identidade do processo e do pai, conta e grupo, linha de comando e SHA-1/SHA-256 do arquivo executado, lidos na hora da consulta.",
        "category": "execution",
        "mitre": ["T1059", "T1204"],
        "cost": "high",
        "privilege": "root_optional",
        "variables": [
            var(
                "hours",
                "Janela (horas)",
                "integer",
                "1",
                description="Quantas horas para trás olhar no histórico do agente (os eventos mais novos primeiro).",
            ),
            optional(
                "path",
                "Executável",
                "string",
                "Caminho do executável (contém). Vazio = todos.",
                match="contains",
                match_modes=TEXT_MODES,
            ),
        ],
        "samples": {"path": "/usr/bin/"},
        "sql": """
SELECT ev.time, ev.pid, ev.parent, ev.process_guid, ev.parent_guid, ev.path, par.path AS parent_path,
       substr(ev.cmdline, 1, 256) AS cmdline,
       ev.uid, acct.username, ev.gid, grp.groupname, ev.euid, ev.egid,
       bin.sha1, bin.sha256
FROM (
  SELECT * FROM process_events AS pe
  WHERE pe.time >= unixepoch() - $$hours$$ * 3600
    AND ($$path$$ IS NULL OR pe.path LIKE $$path$$ ESCAPE '\\')
  ORDER BY pe.time DESC
  LIMIT 150
) AS ev
LEFT JOIN (
  SELECT process_guid, path FROM process_events
  WHERE process_guid <> '' AND time >= unixepoch() - ($$hours$$ + 24) * 3600
) AS par ON ev.parent_guid <> '' AND par.process_guid = ev.parent_guid
LEFT JOIN users AS acct ON acct.uid = ev.uid
LEFT JOIN groups AS grp ON grp.gid = ev.gid
LEFT JOIN hash AS bin ON bin.path = ev.path
ORDER BY ev.time DESC
""",
        "notes": "O hash é o do arquivo no momento da consulta, não no da execução: se o binário foi trocado ou apagado depois, o hash difere ou falta. gid, euid e egid só vêm de agentes com o exec detalhado (antes, NULL). O hash só é lido nos diretórios permitidos (ver Processos em execução, detalhado).",
    },
    {
        "slug": "triage_process_sockets",
        "title": "Sockets de um processo",
        "description": "Conexões e portas abertas por um PID.",
        "category": "triage",
        "mitre": ["T1049"],
        "cost": "low",
        "privilege": "root_optional",
        "variables": [var("pid", "PID", "integer", "1")],
        "sql": """
SELECT pid, fd, family, protocol, local_address, local_port, remote_address, remote_port, state, path
FROM process_open_sockets
WHERE pid = $$pid$$
""",
    },
    {
        "slug": "triage_process_libraries",
        "title": "Bibliotecas e arquivos mapeados por um processo",
        "description": "Arquivos mapeados na memória de um PID (bibliotecas, binário, memfd).",
        "category": "triage",
        "mitre": ["T1574.006", "T1620"],
        "cost": "low",
        "privilege": "root_optional",
        "variables": [var("pid", "PID", "integer", "1")],
        "sql": """
SELECT path, min(start) AS first_mapping, group_concat(DISTINCT permissions) AS permissions, count(*) AS mappings
FROM process_memory_map
WHERE pid = $$pid$$ AND path <> ''
GROUP BY path
ORDER BY path
""",
    },
    {
        "slug": "triage_recent_logins",
        "title": "Logins nas últimas horas (wtmp)",
        "description": "Sessões de usuário registradas no wtmp na janela informada, com origem; filtro opcional por usuário.",
        "category": "triage",
        "mitre": ["T1078"],
        "cost": "low",
        "privilege": "none",
        "variables": [
            HOURS,
            optional(
                "username", "Usuário", "username", "Nome da conta. Vazio = todos.", match="exact", match_modes=TEXT_MODES
            ),
        ],
        "samples": {"username": "root"},
        "sql": """
SELECT username, tty, host, datetime(time, 'unixepoch') AS login_at
FROM last
WHERE type_name = 'user-process' AND time >= unixepoch() - $$hours$$ * 3600
  AND ($$username$$ IS NULL OR username LIKE $$username$$ ESCAPE '\\')
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "triage_recently_modified_files",
        "title": "Arquivos alterados recentemente num diretório",
        "description": "Arquivos de um diretório modificados na janela informada.",
        "category": "triage",
        "mitre": ["T1070.006", "T1105"],
        "cost": "low",
        "privilege": "none",
        "variables": [var("directory", "Diretório", "path", "/etc"), HOURS],
        "sql": """
SELECT path, type, size, mode, uid, datetime(mtime, 'unixepoch') AS modified_at, datetime(ctime, 'unixepoch') AS changed_at
FROM file
WHERE directory = $$directory$$ AND (mtime >= unixepoch() - $$hours$$ * 3600 OR ctime >= unixepoch() - $$hours$$ * 3600)
ORDER BY mtime DESC
LIMIT 500
""",
    },
    {
        "slug": "triage_host_identity",
        "title": "Identidade e uptime do host",
        "description": "Hostname, sistema, kernel e tempo desde o boot numa linha.",
        "category": "triage",
        "mitre": ["T1082"],
        "cost": "low",
        "privilege": "none",
        "sql": """
SELECT s.hostname, o.name AS os, o.version AS os_version, o.arch, k.version AS kernel,
       u.days, u.hours, u.minutes, s.cpu_brand, s.physical_memory
FROM system_info AS s, os_version AS o, kernel_info AS k, uptime AS u
""",
    },
    # ------------------------------------------------------------------ execution
    {
        "slug": "exec_setuid_in_use",
        "title": "Processos com euid 0 iniciados por usuário comum",
        "description": "Processos cujo uid real não é root mas o efetivo é (binário SUID em uso ou escalada).",
        "category": "privilege",
        "mitre": ["T1548.001", "T1068"],
        "cost": "low",
        "privilege": "none",
        "sql": """
SELECT p.pid, p.name, p.path, substr(p.cmdline, 1, 256) AS cmdline, p.uid, u.username, p.euid, p.parent
FROM processes AS p
LEFT JOIN users AS u ON u.uid = p.uid
WHERE p.euid = 0 AND p.uid <> 0
""",
        "false_positives": "sudo, su, passwd e pkexec durante o uso normal.",
    },
    # ------------------------------------------------------------------ discovery
    {
        "slug": "disc_recon_commands",
        "title": "Comandos de reconhecimento (sensor)",
        "description": "Execuções recentes de comandos de descoberta: contas, grupos, sistema, processos, rede, software de segurança e política de senha.",
        "category": "discovery",
        "mitre": [
            "T1087.001",
            "T1069.001",
            "T1082",
            "T1057",
            "T1018",
            "T1201",
            "T1518.001",
            "T1614.001",
            "T1016",
            "T1049",
        ],
        "cost": "low",
        "privilege": "none",
        "variables": [HOURS],
        "sql": """
WITH rules(technique, rule, pattern) AS (VALUES
  ('T1087.001', 'leitura de /etc/passwd', '%/etc/passwd%'),
  ('T1087.002', 'consulta LDAP', '%ldapsearch%'),
  ('T1069.001', 'grupos locais', '%/groups%'),
  ('T1069.001', 'leitura de /etc/group', '%/etc/group%'),
  ('T1082', 'uname', '%/uname%'),
  ('T1082', 'módulos de kernel', '%/lsmod%'),
  ('T1082', 'hostnamectl', '%/hostnamectl%'),
  ('T1057', 'ps', '%/ps'),
  ('T1018', 'leitura de /etc/hosts', '%/etc/hosts%'),
  ('T1201', 'política de senha (chage)', '%/chage%'),
  ('T1201', 'política de senha (PAM)', '%/etc/pam.d/common-password%'),
  ('T1518.001', 'software de segurança (getenforce/ufw/iptables)', '%/getenforce%'),
  ('T1518.001', 'software de segurança (ufw status)', '%ufw status%'),
  ('T1518.001', 'software de segurança (iptables -L)', '%iptables -L%'),
  ('T1614.001', 'idioma do sistema', '%/locale'),
  ('T1652', 'drivers (modinfo)', '%/modinfo%'),
  ('T1016', 'configuração de rede', '%/ifconfig%'),
  ('T1016', 'configuração de rede (ip addr)', '%ip a%'),
  ('T1049', 'conexões (netstat/ss)', '%/netstat%'),
  ('T1049', 'conexões (ss)', '%/ss %'),
  ('T1033', 'usuário atual', '%/whoami%'),
  ('T1083', 'busca de arquivos SUID', '%find %-perm%4000%')
)
SELECT datetime(e.time, 'unixepoch') AS seen_at, r.technique, r.rule, e.pid, e.parent, e.uid, e.path,
       substr(e.cmdline, 1, 256) AS cmdline
FROM process_events AS e
JOIN rules AS r ON (e.path LIKE r.pattern OR e.cmdline LIKE r.pattern)
WHERE e.time >= unixepoch() - $$hours$$ * 3600
ORDER BY e.time DESC
LIMIT 500
""",
        "false_positives": "Administradores e scripts de monitoração rodam esses comandos o tempo todo; olhe a sequência e o usuário.",
    },
    # ------------------------------------------------------------------ persistence
    {
        "slug": "persist_recent_systemd_exec",
        "title": "Serviços systemd criados ou alterados recentemente",
        "description": "Diretivas Exec* de unidades cujo arquivo mudou nos últimos dias.",
        "category": "persistence",
        "mitre": ["T1543.002"],
        "cost": "medium",
        "privilege": "root_optional",
        "variables": [DAYS],
        "sql": """
SELECT unit, scope, username, directive, substr(command, 1, 512) AS command, exec_path, service_user,
       fragment_path, dropin, datetime(mtime, 'unixepoch') AS modified_at, suspicious
FROM systemd_service_exec
WHERE mtime >= unixepoch() - $$days$$ * 86400
ORDER BY mtime DESC
""",
    },
    {
        "slug": "persist_authorized_keys_writes",
        "title": "Alterações em authorized_keys (sensor)",
        "description": "Criação ou alteração de arquivos authorized_keys, com o processo responsável.",
        "category": "persistence",
        "mitre": ["T1098.004"],
        "cost": "low",
        "privilege": "none",
        "variables": [HOURS],
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, uid, executable, action, target_path, dest_path
FROM file_events
WHERE (target_path LIKE '%/.ssh/authorized_keys%' OR dest_path LIKE '%/.ssh/authorized_keys%')
  AND time >= unixepoch() - $$hours$$ * 3600
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "persist_account_changes",
        "title": "Contas e grupos criados ou alterados (sensor)",
        "description": "Eventos de criação/alteração de contas e grupos vistos pelo sensor.",
        "category": "persistence",
        "mitre": ["T1136.001", "T1098"],
        "cost": "low",
        "privilege": "none",
        "variables": [DAYS],
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, uid, executable, entity, action, name
FROM account_events
WHERE time >= unixepoch() - $$days$$ * 86400
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "persist_kernel_module_by_name",
        "title": "Módulo de kernel por nome",
        "description": "Se um módulo está carregado, seu estado e se está oculto de /proc/modules.",
        "category": "persistence",
        "mitre": ["T1547.006", "T1014"],
        "cost": "low",
        "privilege": "none",
        "variables": [var("module", "Nome do módulo", "string", "overlay", match="exact", match_modes=TEXT_MODES)],
        "sql": """
SELECT s.name, s.initstate, s.refcnt, s.taint, s.in_proc_modules, k.size, k.used_by, k.status
FROM sysfs_modules AS s
LEFT JOIN kernel_modules AS k ON k.name = s.name
WHERE s.name LIKE $$module$$ ESCAPE '\\'
""",
    },
    # ------------------------------------------------------------------ credential access
    {
        "slug": "cred_password_store_access",
        "title": "Acesso a hashes de senha pela linha de comando (sensor)",
        "description": "Execuções que leem /etc/shadow ou /etc/gshadow, ou ferramentas de quebra/dump de senha.",
        "category": "credential_access",
        "mitre": ["T1003.008", "T1110.002"],
        "cost": "low",
        "privilege": "none",
        "variables": [HOURS],
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, parent, uid, path, substr(cmdline, 1, 256) AS cmdline
FROM process_events
WHERE (cmdline LIKE '%/etc/shadow%' OR cmdline LIKE '%/etc/gshadow%' OR path LIKE '%/unshadow'
       OR path LIKE '%/john' OR path LIKE '%/hashcat' OR cmdline LIKE '%mimipenguin%' OR cmdline LIKE '%lazagne%')
  AND time >= unixepoch() - $$hours$$ * 3600
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "cred_brute_force_ssh",
        "title": "Força bruta de autenticação por origem (syslog)",
        "description": "Falhas de senha/usuário inválido no auth.log agrupadas por IP de origem.",
        "category": "credential_access",
        "mitre": ["T1110.001", "T1110.003"],
        "cost": "medium",
        "privilege": "none",
        "variables": [HOURS, var("threshold", "Mínimo de falhas", "integer", "10")],
        "sql": """
SELECT regex_match(message, '[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+', 0) AS source_ip, count(*) AS failures,
       datetime(min(time), 'unixepoch') AS first_seen, datetime(max(time), 'unixepoch') AS last_seen
FROM syslog_events
WHERE facility IN ('auth', 'authpriv')
  AND (message LIKE '%Failed password%' OR message LIKE '%Invalid user%' OR message LIKE '%authentication failure%')
  AND time >= unixepoch() - $$hours$$ * 3600
GROUP BY source_ip
HAVING count(*) >= $$threshold$$
ORDER BY failures DESC
LIMIT 200
""",
    },
    {
        "slug": "cred_password_in_cmdline",
        "title": "Senhas na linha de comando",
        "description": "Processos com argumentos que parecem senha ou token. A linha de comando não é devolvida, só o processo e o tipo de argumento.",
        "category": "credential_access",
        "mitre": ["T1552.001"],
        "cost": "low",
        "privilege": "none",
        "sql": """
SELECT pid, name, path, uid,
       CASE
         WHEN lower(cmdline) LIKE '%password=%' OR lower(cmdline) LIKE '%passwd=%' OR lower(cmdline) LIKE '%--password%' THEN 'password'
         WHEN lower(cmdline) LIKE '%token=%' OR lower(cmdline) LIKE '%--token%' THEN 'token'
         WHEN lower(cmdline) LIKE '%secret=%' OR lower(cmdline) LIKE '%apikey=%' OR lower(cmdline) LIKE '%api_key=%' THEN 'secret'
         WHEN cmdline GLOB '* -p[^ ]*' AND name IN ('mysql', 'mariadb', 'psql', 'sshpass') THEN 'password (-p)'
       END AS finding
FROM processes
WHERE finding IS NOT NULL
""",
    },
    {
        "slug": "cred_memory_dump_tools",
        "title": "Ferramentas de dump de memória e credenciais",
        "description": "Depuradores e ferramentas de dump anexados a processos, ou ferramentas conhecidas de roubo de credenciais.",
        "category": "credential_access",
        "mitre": ["T1003.007", "T1055.008"],
        "cost": "low",
        "privilege": "none",
        "sql": """
SELECT pid, name, path, substr(cmdline, 1, 256) AS cmdline, uid, parent
FROM processes
WHERE (name IN ('gdb', 'gcore', 'lldb', 'strace', 'ltrace') AND (cmdline LIKE '% -p %' OR cmdline LIKE '%--pid%' OR cmdline LIKE '%attach%'))
   OR cmdline LIKE '%mimipenguin%' OR cmdline LIKE '%lazagne%' OR cmdline LIKE '%3snake%' OR cmdline LIKE '%/proc/%/mem%'
""",
        "false_positives": "Desenvolvedores depurando processos próprios.",
    },
    # ------------------------------------------------------------------ lateral movement
    {
        "slug": "lateral_outbound_ssh",
        "title": "Sessões SSH de saída ativas",
        "description": "ssh/scp/sftp/rsync conectados a outros hosts agora.",
        "category": "lateral_movement",
        "mitre": ["T1021.004"],
        "cost": "medium",
        "privilege": "root_optional",
        "sql": """
SELECT p.pid, p.name, p.uid, substr(p.cmdline, 1, 256) AS cmdline, s.remote_address, s.remote_port,
       datetime(p.start_time, 'unixepoch') AS started_at
FROM processes AS p
JOIN process_open_sockets AS s ON s.pid = p.pid
WHERE p.name IN ('ssh', 'scp', 'sftp', 'rsync', 'sshpass') AND s.state = 'ESTABLISHED'
""",
    },
    {
        "slug": "lateral_ssh_tunnels",
        "title": "Túneis e encaminhamento de porta via SSH",
        "description": "Clientes ssh com -R, -L, -D ou -w (port forwarding, SOCKS, túnel).",
        "category": "lateral_movement",
        "mitre": ["T1572", "T1021.004"],
        "cost": "low",
        "privilege": "none",
        "sql": """
SELECT pid, uid, substr(cmdline, 1, 512) AS cmdline, parent, datetime(start_time, 'unixepoch') AS started_at
FROM processes
WHERE name = 'ssh' AND (cmdline LIKE '% -R%' OR cmdline LIKE '% -L%' OR cmdline LIKE '% -D%' OR cmdline LIKE '% -w%'
                         OR cmdline LIKE '%RemoteForward%' OR cmdline LIKE '%LocalForward%' OR cmdline LIKE '%DynamicForward%')
""",
    },
    {
        "slug": "lateral_inbound_ssh",
        "title": "Conexões SSH de entrada ativas",
        "description": "Clientes conectados ao sshd local agora.",
        "category": "lateral_movement",
        "mitre": ["T1021.004"],
        "cost": "medium",
        "privilege": "root_optional",
        "sql": """
SELECT s.remote_address, s.remote_port, s.local_port, s.pid, p.name, p.uid
FROM process_open_sockets AS s
LEFT JOIN processes AS p ON p.pid = s.pid
WHERE s.state = 'ESTABLISHED' AND s.local_port IN (SELECT port FROM listening_ports AS l JOIN processes AS lp ON lp.pid = l.pid WHERE lp.name = 'sshd')
""",
    },
    {
        "slug": "lateral_logins_from_ip",
        "title": "Logins vindos de um IP ou faixa (wtmp)",
        "description": "Sessões registradas no wtmp com origem remota no endereço ou na faixa informada (vazio = todas as origens remotas).",
        "category": "lateral_movement",
        "mitre": ["T1021.004", "T1078"],
        "cost": "low",
        "privilege": "none",
        "variables": [optional("ip", "IP ou faixa de origem", "ip_or_cidr", IP_FILTER_HINT)],
        "samples": {"ip": "198.51.100.66"},
        "sql": """
SELECT username, tty, host, datetime(time, 'unixepoch') AS login_at, type_name
FROM last
WHERE host <> '' AND ($$ip$$ IS NULL OR ip_matches(host, $$ip$$))
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "lateral_remote_tools",
        "title": "Ferramentas de acesso remoto e movimento lateral",
        "description": "Clientes SMB/RPC/WinRM/RDP/VNC e ferramentas ofensivas conhecidas em execução.",
        "category": "lateral_movement",
        "mitre": ["T1021.002", "T1021.006", "T1021.001", "T1021.005"],
        "cost": "low",
        "privilege": "none",
        "sql": """
SELECT pid, name, path, substr(cmdline, 1, 256) AS cmdline, uid, parent
FROM processes
WHERE name IN ('smbclient', 'rpcclient', 'evil-winrm', 'xfreerdp', 'rdesktop', 'vncviewer', 'proxychains', 'proxychains4', 'chisel', 'ligolo', 'frpc', 'ngrok')
   OR cmdline LIKE '%impacket%' OR cmdline LIKE '%crackmapexec%' OR cmdline LIKE '%netexec%' OR cmdline LIKE '%psexec%'
""",
    },
    {
        "slug": "lateral_ssh_agent_sockets",
        "title": "Processos com agente SSH (SSH_AUTH_SOCK)",
        "description": "Processos que herdaram um agente SSH: quem tem acesso a esse socket pode usar as chaves (hijacking).",
        "category": "lateral_movement",
        "mitre": ["T1563.001", "T1552.004"],
        "cost": "medium",
        "privilege": "root_optional",
        "sql": """
SELECT e.pid, p.name, p.uid, e.value AS auth_sock
FROM process_envs AS e
JOIN processes AS p ON p.pid = e.pid
WHERE e.key = 'SSH_AUTH_SOCK'
""",
    },
    # ------------------------------------------------------------------ command and control
    {
        "slug": "c2_dns_tunneling",
        "title": "Consultas DNS longas ou aleatórias (sensor)",
        "description": "Consultas com nome muito longo ou rótulos longos em hexadecimal/base32: túnel ou exfiltração por DNS.",
        "category": "command_and_control",
        "mitre": ["T1071.004", "T1048.003"],
        "cost": "low",
        "privilege": "none",
        "variables": [HOURS, var("min_length", "Tamanho mínimo do nome", "integer", "60")],
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, uid, executable, query, query_type, count
FROM dns_events
WHERE (length(query) >= $$min_length$$ OR regex_match(query, '[a-z0-9]{40,}', 0) IS NOT NULL)
  AND time >= unixepoch() - $$hours$$ * 3600
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "c2_beaconing_candidates",
        "title": "Candidatos a beaconing (sensor)",
        "description": "Destinos que um mesmo programa contatou em muitos minutos distintos da janela.",
        "category": "command_and_control",
        "mitre": ["T1071", "T1573"],
        "cost": "medium",
        "privilege": "none",
        "variables": [HOURS, var("min_minutes", "Mínimo de minutos ativos", "integer", "20")],
        "sql": f"""
SELECT executable, remote_address, remote_port, sni, count(DISTINCT time / 60) AS active_minutes,
       sum(count) AS connections, sum(bytes_sent) AS bytes_sent, sum(bytes_received) AS bytes_received,
       datetime(min(time), 'unixepoch') AS first_seen, datetime(max(time), 'unixepoch') AS last_seen
FROM network_connections
WHERE direction = 'out' AND time >= unixepoch() - $$hours$$ * 3600 AND NOT {private("remote_address")}
GROUP BY executable, remote_address, remote_port, sni
HAVING count(DISTINCT time / 60) >= $$min_minutes$$
ORDER BY active_minutes DESC
LIMIT 200
""",
        "false_positives": "Agentes de atualização, monitoração e sincronização legítimos.",
    },
    {
        "slug": "c2_rare_external_destinations",
        "title": "Destinos externos por programa (sensor)",
        "description": "Resumo das conexões de saída para fora das redes privadas, por programa e destino.",
        "category": "command_and_control",
        "mitre": ["T1071", "T1041"],
        "cost": "medium",
        "privilege": "none",
        "variables": [HOURS],
        "sql": f"""
SELECT executable, remote_address, remote_port, sni, sum(count) AS connections, sum(bytes_sent) AS bytes_sent,
       datetime(min(time), 'unixepoch') AS first_seen, datetime(max(time), 'unixepoch') AS last_seen
FROM network_connections
WHERE direction = 'out' AND time >= unixepoch() - $$hours$$ * 3600 AND NOT {private("remote_address")}
GROUP BY executable, remote_address, remote_port, sni
ORDER BY connections ASC
LIMIT 300
""",
    },
    {
        "slug": "c2_sni_contains",
        "title": "Conexões TLS para um domínio (SNI, sensor)",
        "description": "Conexões cujo SNI contém (ou começa com, ou é igual a) o texto informado.",
        "category": "command_and_control",
        "mitre": ["T1071.001", "T1573.002"],
        "cost": "low",
        "privilege": "none",
        "variables": [
            var("text", "Domínio ou parte dele", "string", "example.com", match="contains", match_modes=TEXT_MODES),
            HOURS,
        ],
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, uid, executable, remote_address, remote_port, sni, count, bytes_sent
FROM network_connections
WHERE sni LIKE $$text$$ ESCAPE '\\' AND time >= unixepoch() - $$hours$$ * 3600
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "c2_proxy_environment",
        "title": "Processos com proxy no ambiente",
        "description": "Processos com http_proxy/https_proxy/ALL_PROXY: tráfego desviado por um proxy.",
        "category": "command_and_control",
        "mitre": ["T1090"],
        "cost": "medium",
        "privilege": "root_optional",
        "sql": """
SELECT e.pid, p.name, p.path, e.key, e.value
FROM process_envs AS e
JOIN processes AS p ON p.pid = e.pid
WHERE lower(e.key) IN ('http_proxy', 'https_proxy', 'all_proxy', 'ftp_proxy', 'socks_proxy')
""",
    },
    # ------------------------------------------------------------------ evasion
    {
        "slug": "evasion_defense_tampering",
        "title": "Desativação de defesas e limpeza de rastros (sensor)",
        "description": "Execuções que param auditoria/firewall/SELinux/AppArmor, apagam logs ou o histórico do shell.",
        "category": "evasion",
        "mitre": ["T1562.001", "T1562.004", "T1070.002", "T1070.003"],
        "cost": "low",
        "privilege": "none",
        "variables": [HOURS],
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, parent, uid, path, substr(cmdline, 1, 512) AS cmdline
FROM process_events
WHERE time >= unixepoch() - $$hours$$ * 3600
  AND (cmdline LIKE '%setenforce 0%' OR cmdline LIKE '%stop auditd%' OR cmdline LIKE '%disable auditd%'
       OR cmdline LIKE '%auditctl -e 0%' OR cmdline LIKE '%auditctl -D%' OR cmdline LIKE '%stop apparmor%'
       OR cmdline LIKE '%aa-teardown%' OR cmdline LIKE '%ufw disable%' OR cmdline LIKE '%iptables -F%'
       OR cmdline LIKE '%nft flush ruleset%' OR cmdline LIKE '%stop firewalld%' OR cmdline LIKE '%stop rsyslog%'
       OR cmdline LIKE '%journalctl --vacuum%' OR cmdline LIKE '%rm %/var/log/%' OR cmdline LIKE '%shred %/var/log/%'
       OR cmdline LIKE '%rm %_history%' OR cmdline LIKE '%history -c%' OR cmdline LIKE '%unset HISTFILE%')
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "evasion_log_deletions",
        "title": "Logs apagados ou renomeados (sensor)",
        "description": "Remoções e renomeações sob /var/log, com o processo responsável.",
        "category": "evasion",
        "mitre": ["T1070.002"],
        "cost": "low",
        "privilege": "none",
        "variables": [HOURS],
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, uid, executable, action, target_path, dest_path, count
FROM file_events
WHERE action IN ('delete', 'rename') AND target_path LIKE '/var/log/%' AND time >= unixepoch() - $$hours$$ * 3600
ORDER BY time DESC
LIMIT 500
""",
        "false_positives": "logrotate.",
    },
    {
        "slug": "evasion_security_policy_changes",
        "title": "Mudanças em SELinux/AppArmor e módulos de segurança (sensor)",
        "description": "Eventos de política de segurança registrados pelo sensor.",
        "category": "evasion",
        "mitre": ["T1562.001"],
        "cost": "low",
        "privilege": "none",
        "variables": [DAYS],
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, uid, executable, module, action, detail
FROM security_policy_events
WHERE time >= unixepoch() - $$days$$ * 86400
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "evasion_world_writable_etc",
        "title": "Arquivos graváveis por todos em /etc",
        "description": "Arquivos em /etc com escrita para outros.",
        "category": "evasion",
        "mitre": ["T1222.002"],
        "cost": "low",
        "privilege": "none",
        "sql": """
SELECT path, type, mode, uid, gid, datetime(mtime, 'unixepoch') AS modified_at
FROM file
WHERE directory = '/etc' AND type IN ('regular', 'directory') AND substr(mode, 4, 1) IN ('2', '3', '6', '7')
""",
    },
    # ------------------------------------------------------------------ containers
    {
        "slug": "cont_recent_container_events",
        "title": "Containers iniciados e parados (sensor)",
        "description": "Ciclo de vida dos containers visto pelo sensor na janela.",
        "category": "containers",
        "mitre": ["T1610"],
        "cost": "low",
        "privilege": "none",
        "variables": [HOURS],
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, container_id, action, pid, executable, image, name
FROM container_events
WHERE time >= unixepoch() - $$hours$$ * 3600
ORDER BY time DESC
LIMIT 500
""",
    },
    {
        "slug": "cont_shells_in_containers",
        "title": "Shells dentro de containers",
        "description": "Shells e ferramentas de rede rodando em containers (exec interativo ou invasão).",
        "category": "containers",
        "mitre": ["T1609", "T1059.004"],
        "cost": "medium",
        "privilege": "root_optional",
        "sql": """
SELECT n.container_runtime, n.container_id, p.pid, p.name, substr(p.cmdline, 1, 256) AS cmdline, p.uid, p.parent
FROM process_namespaces AS n
JOIN processes AS p ON p.pid = n.pid
WHERE n.container_id <> '' AND p.name IN ('sh', 'bash', 'dash', 'zsh', 'ash', 'nc', 'ncat', 'socat', 'curl', 'wget', 'python', 'python3', 'perl')
""",
    },
    {
        "slug": "cont_namespace_escape_tools",
        "title": "nsenter, unshare e exec privilegiado em runtimes",
        "description": "Ferramentas para entrar em namespaces do host ou criar containers privilegiados/com o / do host montado.",
        "category": "containers",
        "mitre": ["T1611", "T1610"],
        "cost": "low",
        "privilege": "none",
        "sql": """
SELECT pid, name, substr(cmdline, 1, 512) AS cmdline, uid, parent
FROM processes
WHERE name IN ('nsenter', 'unshare')
   OR (name IN ('docker', 'podman', 'nerdctl', 'ctr', 'crictl', 'kubectl')
       AND (cmdline LIKE '%--privileged%' OR cmdline LIKE '%-v /:%' OR cmdline LIKE '%--pid=host%'
            OR cmdline LIKE '%--net=host%' OR cmdline LIKE '%--network host%' OR cmdline LIKE '%exec %'))
""",
    },
    # ------------------------------------------------------------------ vulnerability
    {
        "slug": "vuln_pwnkit_exec",
        "title": "pkexec sem argumentos (PwnKit, sensor)",
        "description": "Execuções de pkexec com linha de comando vazia, padrão do exploit CVE-2021-4034.",
        "category": "vulnerability",
        "mitre": ["T1068"],
        "cost": "low",
        "privilege": "none",
        "variables": [DAYS],
        "sql": """
SELECT datetime(time, 'unixepoch') AS seen_at, pid, parent, uid, path, cmdline
FROM process_events
WHERE path LIKE '%/pkexec' AND trim(coalesce(cmdline, '')) IN ('', 'pkexec', '/usr/bin/pkexec')
  AND time >= unixepoch() - $$days$$ * 86400
ORDER BY time DESC
LIMIT 500
""",
    },
    # ------------------------------------------------------------------ inventory / compliance
    {
        "slug": "inv_failed_services",
        "title": "Serviços com falha",
        "description": "Unidades do systemd em estado failed.",
        "category": "inventory",
        "mitre": ["T1489"],
        "cost": "low",
        "privilege": "none",
        "sql": """
SELECT id, description, load_state, active_state, sub_state, fragment_path
FROM systemd_units
WHERE active_state = 'failed'
""",
    },
    {
        "slug": "inv_running_services",
        "title": "Serviços em execução",
        "description": "Serviços do systemd ativos.",
        "category": "inventory",
        "mitre": ["T1007"],
        "cost": "low",
        "privilege": "none",
        "sql": """
SELECT id, description, sub_state, unit_file_state, fragment_path
FROM systemd_units
WHERE active_state = 'active' AND id LIKE '%.service'
ORDER BY id
""",
    },
]
