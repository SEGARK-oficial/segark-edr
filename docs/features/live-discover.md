# Live Discover

Investigation on live hosts: a library of ready queries (the
agent's own pack plus curated Linux hunting and incident-response queries), your own saved
queries, and runs of one read-only SQL query on up to 500 devices at once, with the results merged
per host. Console: **Consultas** (`/investigation/queries?source=live`, analyst and up): the library
shared with the data lake queries (source `No endpoint (ao vivo)`), and one execution page per query
(`/investigation/queries/query/<id>`, `?v.<variable>=` still fills a parameter). The old
`/investigation/live-discover/...` addresses redirect there keeping their parameters; the run history stays at
`/investigation/live-discover?tab=history`. The SQL editor is CodeMirror with the agent's tables as autocomplete.

The agent is the authority. Everything here runs on the SEGARK Linux agent's embedded LiveQuery
engine (crate 10, commit 67d9d11a): read-only SQLite over **78 osquery-style tables**, with the
engine's own allowlists and limits. Nothing in the library uses a table, column or function the
agent does not have, and every system query was run on the real agent (see
[Validation](#validation-on-the-real-agent)).

## Console: catalogue and execution page

- **Catálogo** (`/investigation/live-discover`): the ready queries as cards grouped by category (with
  counts). Each card: title, short description, platform marks (Linux / Windows), the destination
  ("Ao vivo nos endpoints"), cost, privilege, "requer sensor/logs", MITRE and how many parameters
  (and how many are optional). On top: search and filters — origin (Todas / Catálogo / Minhas),
  sistema, categoria, custo, privilégio, sem sensor/logs — kept in the URL
  (`?search=&origin=catalog|saved&os=linux|windows&category=&cost=low|medium|high&privilege=no_root|root&sources=none`).
  Sections "Usadas recentemente" (the user's own runs, `GET /runs?mine=true&limit=50`, newest first,
  once each: nothing else is stored) and "Minhas consultas" (the tenant's saved queries). "Nova
  consulta (SQL)" opens an empty query. The tab "Histórico de execuções" (`?tab=history&run=<id>`)
  keeps the run history and its results.
- **Execution page** (`/investigation/live-discover/query/<id>`, `/investigation/live-discover/new`
  for SQL of one's own), three steps: 1. Parâmetros (description, facts, the typed form, the SQL
  read-only until "Editar SQL"), 2. Alvo (device picker with the server's preview and limit), 3.
  Executar e resultados (the run's results open below, `?run=<id>`). Breadcrumb "Consultas ao
  vivo › <título>"; "Voltar" returns to the catalogue with its filters. "Salvar como minha consulta"
  / "Excluir" (own saved query).

**Link contract** (other screens link here; `liveDiscoverModel.queryPath` builds it): the id is
URL-encoded (`consulta/hunt%3Aioc_connections_to_ip`; unencoded also works), `?v.<variável>=<valor>`
pre-fills a parameter, `?m.<variável>=exact|contains|prefix` its comparison, `?os=linux|windows`
tells which platform the analyst is after, `?run=<id>` opens a run below. Older links keep
working: `/investigation/live-discover?query=<id>` redirects to the query's page and
`?run=<id>` to the run in the history (the Portuguese `?consulta=` and `?execucao=` of earlier versions
are translated first, see console.md).

Every catalogue query carries `engine: "endpoint"` (runs live on the endpoints, here); queries with
`engine: "datalake"` belong to the data lake search screen.

## How a run works

Windows agents reporting `<capabilities schema="1" liveQuery="true"/>` can also run signed LiveQuery
actions. Older agents remain excluded; a later status without the capability removes eligibility.
The catalogue lists the Linux and Windows queries together (`GET /api/live-discover/library?os=all`,
filter "Sistema"); the schema reference switches to the Windows native schema (`/schema?os=windows`).
Neither changes the selected devices: SQL is compiled against every selected OS before any action is
queued.

The Windows providers are the 17 tables of `backend/openedr/data/livequery_tables_windows.json` (13, plus the AI inventory of phase 2W: `applications`, `ai_mcp_servers`, `ai_instructions` and `ai_model_files`). `processes`
(pid, parent, name, path, threads, then the token identity: cmdline, user, user_sid, integrity, elevated, session_id,
start_time, process_guid) and `process_hashes` (SHA-1/SHA-256 of each running image, cached) come from the agent with
detailed processes ([processos-detalhados.md](processos-detalhados.md)). Windows limits are 2,000 rows, 96 KiB of serialized result,
30 seconds and 16 KiB of SQL at the platform boundary. Missing attributes are NULL; unavailable
sources are errors. Registry/WMI/journal tables, scheduled packs and the rest of Windows Wave 3
are not claimed complete by this integration. Linux keeps its existing library, schema and limits.

1. The analyst picks a query (library, saved or new SQL), fills its typed variables, picks devices
   (ids, a group, a tag or all online devices; "somente online" by default) and gives a reason.
2. `POST /api/live-discover/runs` checks the role, substitutes the variables, compiles the SQL
   against the agent's schema and allowlists (invalid SQL never reaches a device), resolves the
   targets in the caller's tenant and creates **one `LiveQuery` action per device**, tied to the
   run by `action.run_id`, through the existing pipeline: the signer signs each envelope
   (`{queryId: <run id>, sql}`), the agent fetches it on its next command poll, verifies it, runs
   the query and returns the result on the `action_result` feed.
3. `GET /api/live-discover/runs/{id}` shows each device's status and the merged rows (host column
   first), paged, while the run is still in progress.

What the agent imposes (and the console explains):

| Limit | Value | Effect in the console |
|---|---|---|
| Command poll | 15 s after activity, up to 300 s idle (`intervals.command_poll_*`) | a device can take up to ~5 min to pick the query up: status "Na fila" |
| Envelope lifetime | 900 s max (`actions.auth_max_ttl_secs`) | runs use 900 s by default; an action not fetched by then becomes "Expirado" |
| Actions at once per device | 4 (`actions.max_concurrent`) | above that the agent rejects (`too_many_in_flight`): "Rejeitado pelo agente"; the API allows 4 runs in progress per user |
| Rows / bytes / time per query | 10 000 rows, 8 MiB, 30 s | the agent returns nothing partial: "Resultado grande demais (use LIMIT)" or "Tempo esgotado" |
| Result size on the feed | 128 KiB per device (agent contract §6.7, `cloud_communication::result_data`) | above it the agent sends the **first whole rows that fit** with `queryMeta.rowsTotal` (`data_truncated`): "Resultado parcial: N de M linhas"; the rows are shown, paged and exported. Agents before §6.7 send the result empty: "Resultado descartado pelo agente (acima de 128 KiB)". Select fewer columns, `SUBSTR` long text, add WHERE/LIMIT |
| SQL | one SELECT/WITH statement; 16 KiB (platform) | anything else is refused before signing |
| `file`, `hash`, `grep` | need `path = '...'` or `directory = '...'` under /bin /sbin /usr /lib /lib64 /opt /etc /boot /var/lib/dpkg /var/lib/rpm /var/spool/cron /tmp /dev/shm /var/tmp; secret names always refused | "Consulta inválida" (missing constraint) or empty result |
| Privilege | agentd runs as `sensor-spl`, no capabilities, `ProtectHome=true` | root-only tables answer "Indisponível no host"; home directories look empty |
| Event tables (`process_events`, `network_connections`, `dns_events`, `file_events`, `account_events`, `security_policy_events`, `container_events`) | need the eBPF sensor connected (and the `telemetry.tables.*` flags); `user_events`/`syslog_events` need the local log sources | "Indisponível no host" with the agent's reason |

Per-device outcome (`outcome` in the API, chip in the console): `pending` (na fila/entregue),
`running`, `ok`, `empty`, `truncated` (over 128 KiB: `rows` of `rows_total` arrived, or nothing from an older agent), `invalid`,
`unavailable`, `too_large` (result over the agent's row limit: add a LIMIT), `too_expensive` (the agent's SQL budget,
"orçamento de recursos excedido": a narrower time window or fewer JOINs, not a LIMIT), `timeout`, `failed`, `rejected`,
`expired`, `cancelled`. The agent
reports Invalid and Unavailable both as `failed` with a message; the platform classifies them by
the agent's messages (`openedr/livediscover.py`, `classify`). An action the agent acknowledged as
succeeded whose result row has not arrived within 5 minutes is shown as failed.

## Library

Every library query on an event table takes a **time window** (`$$hours$$` or `$$days$$`, shown in the console as
"Última hora", "Últimas 24 horas", "Últimos 7 dias" or another value) and a `LIMIT`; `tests/test_live_discover.py`
fails for one that does not. The agent's own pack queries that read an event table unbounded
(`linux/exec_process_start_events`, `linux/priv_login_session_events`) get the console's version
(`scripts/live_discover/pack_meta.WINDOWED`): the newest rows of the window, bounded before any JOIN. On a busy host
(a Docker host fires runc and health checks every few seconds) the unbounded version ended in the agent's SQL budget.
Their `LIMIT` is sized to the 128 KiB result cap: 250 executions with the command line cut at 384 characters, 300
sessions with the message cut at 256. With `LIMIT 1000` and the whole message, the sessions query returned 1 000 rows
that arrived as none.

`backend/openedr/data/live_discover_library.json`, built by `scripts/live_discover/build_library.py`:

- **114 queries of the agent's default pack** (`backend/openedr/data/agent_default_pack.json`, vendored
  from `crates/linux/10_remote_actions_and_telemetry_pipeline/packs/default-pack.json` of
  `SEGARK-oficial/segark-edr-agent`): SQL, MITRE, cost and privilege are the agent's; the build adds pt-BR
  titles and descriptions. Ids `agent:<pack id>`, all `agent:linux/*` (the 14 former `agent:schedule/*` and
  similar ids are gone with the agent's rename; their rewritten SQL is `not_run` until the next validation run).
- **Curated hunting / IR queries** (`scripts/live_discover/curated.py`), ids `hunt:<slug>`: IOC
  lookups with typed variables (command-line text, SHA-256 in a directory, file path, directory, IP,
  port, domain, SNI), triage (process ancestry/children/sockets/mapped files, recent logins, recently
  modified files, host identity), privilege (euid 0 processes started by a regular user), discovery
  (reconnaissance commands over sensor events), persistence (systemd units, authorized_keys writes,
  account changes, kernel module by name), credential access (shadow access, SSH brute force by
  source, passwords on command lines without returning them, memory dump tools), lateral movement
  (outbound/inbound SSH, tunnels, remote-access tools, SSH agent sockets, logins from an IP), command
  and control (DNS tunnelling, beaconing candidates, rare destinations, TLS by SNI, proxies in the
  environment), defence evasion (defence tampering, log deletions, security-policy events,
  world-writable /etc), containers (lifecycle, shells in containers, nsenter/privileged runtime use),
  vulnerabilities (PwnKit executions) and inventory (failed and running services). Each one is
  written for the agent's tables only.

Each entry: `id, source, engine ("endpoint"), title, description, category, mitre, cost, privilege,
needs (sensor / log_sources / root), tables, sql, variables, references, false_positives, notes,
validation`. `build_library.py --check` fails when the versioned JSON is not what the script builds
(`tests/test_live_discover_filters.py` runs it); the build compiles every query with its samples,
with every optional variable empty and in every comparison of each variable.

The IP, port, process, user and path filters of the curated queries are optional ("vazio = todos")
where a whole inventory still makes sense: `ioc_connections_to_ip`, `ioc_network_history_ip` and
`lateral_logins_from_ip` take an IP **or a CIDR range**; `ioc_connections_to_port`,
`ioc_listening_port` (also by process), `ioc_dns_query_history`, `ioc_file_activity_under_path`
(prefix by default) and `triage_recent_logins` (by user) can run without a value;
`ioc_cmdline_contains`, `c2_sni_contains` and `persist_kernel_module_by_name` offer é igual a /
contém / começa com. The `file`/`hash`/`grep` queries keep their path and directory required and
exact. Those 11 queries changed SQL, so they are `not_run` until the next validation run.
Categories: Triagem e IOC, Execução, Persistência, Privilégio e contas, Acesso a credenciais,
Evasão de defesa, Descoberta, Movimento lateral, Comando e controle, Rede, Containers,
Vulnerabilidades, Compliance e hardening, Inventário.

The table schema shown in the editor is `backend/openedr/data/livequery_tables.json`, generated from
the agent's table providers by `scripts/live_discover/gen_tables.py --agent <agent checkout>` (names,
columns, types, required constraints, push-down columns, hidden columns, the function allowlist and
limits; the pt-BR descriptions and notes live in the script).

## Variables

`$$name$$` in the SQL, **outside quotes**. Types: `string`, `integer`, `path` (absolute), `sha256`,
`md5`, `ip`, `ip_or_cidr`, `username` (letters, digits, `_ . -`, may start with a digit and end in
`$`), `process_name` (no `/`), `port` (0–65535), `unix_time` (seconds, 1970–2100, or ISO-8601:
`2026-01-31`, `2026-01-31T08:00`, with seconds, a fraction and `Z`/`±hh:mm` after a time; UTC without
an offset). The server validates the value against its type and substitutes **one SQL literal** (a
quoted string with `'` doubled, or an integer); a placeholder inside a string literal or quoted
identifier, an undeclared placeholder, a value for an undeclared variable or a missing required value
is refused (`invalid_variable`, `unknown_variable`, `missing_variable`). For a library or saved query
the reference's types win over what the client sends. Comments are left as they are. The console
checks the same rules: `web/src/pages/investigation/liveDiscoverVariableCases.json` is one table of
values run by both test suites.

Variable definition: `{name, label, type, default?, required = true, description?, match = "exact",
match_modes?}`. The shapes below are checked by `livediscover.check_template` on every saved query,
every run and the library build (`400 invalid_variable` with the reason):

- **Optional ("vazio = todos")**: `required: false` and no default. An empty value becomes `NULL`; the
  SQL reads it as "all": `($$port$$ IS NULL OR l.port = $$port$$)`. Never on a column the agent requires
  with `=` on every query (`required_any`: `file`/`hash` `path` and `directory`, `grep` `path`, the
  Windows `registry` `key`/`path` and `journal_events` `subject`): there is no "all" for them.
- **Comparison** (`string`, `path`, `process_name`, `username`): `match` is the mode the form starts
  with, `match_modes` the ones it offers ("é igual a / contém / começa com"). Any mode but plain exact
  makes the value a LIKE pattern: the server escapes `\`, `%` and `_` and adds the `%`
  (`contains` → `%valor%`, `prefix` → `valor%`, `exact` → `valor`), so the SQL must read it as
  `<coluna> LIKE $$x$$ ESCAPE '\'` (or `$$x$$ IS NULL`). LIKE is case-insensitive for ASCII. The analyst
  never types `%`: a `%` typed is searched as text and the form explains the selector. The run sends
  the choice as `match: {name: mode}`; a mode the variable does not offer is refused. Not on
  `required_any` columns either.
- **IP or CIDR range** (`ip_or_cidr`): an address or `address/prefix` (host bits ignored, no `%`, no
  netmask form), read through the console macro **`ip_matches(<coluna>, $$x$$)`**, expanded before
  signing into:
  - one address: `col = 'a.b.c.d' OR col = '::ffff:a.b.c.d'` (IPv6: `col = '<RFC 5952 form>'`);
  - IPv4 /8, /16, /24: `col LIKE '10.1.%' ESCAPE '\' OR col LIKE '::ffff:10.1.%' ESCAPE '\'`;
  - IPv6 with a prefix of whole groups none of which is zero (`2001:db8::/32`): `col LIKE '2001:db8:%'`
    (a zero group can disappear into `::` in the agent's text, so it never makes a prefix);
  - any other prefix (`/20`, `/0`, `2001:0:5::/48`, `fe80::/10`): the agent's function
    `ip_in_cidr(col, '<cidr>')` (1, 0, or NULL when an argument is NULL or invalid; IPv4-mapped
    addresses match IPv4 ranges).

  `ip_in_cidr` exists only on agents that announce `<capabilities schema="1" liveQueryCidr="true"/>`
  in their computerStatus (Linux and Windows). The lint knows it (a two-argument stand-in), the run is
  gated: `POST /runs` with SQL that calls it (through a range or directly) answers **`409
  cidr_unsupported`** when any eligible device lacks the capability ("a faixa /N exige agente com
  suporte a ip_in_cidr; use /8, /16 ou /24 ou atualize os agentes", with how many and which) and
  queues nothing. `POST /targets/preview` returns `cidr_unsupported` (eligible devices without it) and
  each preview device's `cidr`; the console shows the count when the value needs the function, blocks
  "Executar" and picks a capable device for "Testar em 1 dispositivo".

## API

All under `/api/live-discover`, tenant-scoped; errors are `{"error": {code, message}}`.

| Method and path | Role | Notes |
|---|---|---|
| `GET /library?os=linux\|windows\|all` | viewer | categories and queries (with validation, `engine`); without `os` the Linux library (unchanged contract); `os=all` both platforms in one answer, each query with `os: ["linux"]`/`["windows"]` and `agent_commits` per platform (the console makes this one call) |
| `GET /schema` | viewer | the 78 tables, functions, limits |
| `GET /queries`, `GET /queries/{id}` | viewer | the tenant's saved Live Discover queries the user may see: the shared ones and their own private ones (`can_edit`, `visibility`); data lake hunts saved in the same table ([hunting-sql.md](hunting-sql.md)) never appear here |
| `POST /queries`, `PUT /queries/{id}`, `DELETE /queries/{id}` | analyst (author or admin to change) | SQL compiled and variables checked; a query saved by an analyst is private, by an administrator shared with the organisation; `409 name_taken` (one name per owner); audited |
| `POST /targets/preview` | analyst | `{target, online_only}` → matched / eligible / offline / inactive / unsupported / `cidr_unsupported`, first 100 eligible devices (with `os` and `cidr`) |
| `GET /device-facets` | analyst | groups and tags with counts |
| `POST /runs` | analyst | `{query_ref?, name?, sql, variables, match?, variable_defs?, target: {device_ids \| group \| tag \| all_online}, online_only = true, reason, ttl_seconds = 900}`; ≤ 500 devices; ≤ 4 runs in progress per user (`429 too_many_active_runs`); `409 cidr_unsupported` when the SQL needs `ip_in_cidr` and a target lacks it; audited (`live_discover.run`: query, SQL SHA-256, tables, target, devices) |
| `GET /runs?limit&offset&mine` | analyst | history with per-state counts; each run has `variables` and `match` (the comparison chosen per variable) |
| `GET /runs/{id}?offset&limit&device_id&q&column` | analyst | per-device status + merged rows (`hostname`, `values` aligned to `columns`), ≤ 1000 per page, partial while running, `complete` |
| `GET /runs/{id}/export.csv?q&column` | analyst | up to 100 000 rows; cells that start with `= + - @` (also after leading spaces or tabs) are prefixed with `'` (CSV injection); audited (`live_discover.export`) |

Saved queries are referenced as `saved:<uuid>` in `query_ref`. Reading results is not audited per
page (the console polls every 2 s); the run itself and every export are.

Performance: the per-device row count and column names are stored with each action when the
result arrives (`actions.apply_action_results`), so a page reads back from the data lake only the
devices that overlap it, in one query; a text filter or an export reads the results in chunks of
100 devices. Result reads only accept an `action_result` row sent by the action's own device.

## Validation on the real agent

Every system query is run on the real `sensor-agentd` through the same run API:

```sh
E2E_PROJECT=... e2e/run.sh up && e2e/run.sh scenario   # enrols the real agent
e2e/run.sh live-discover [--only id,id] [--only-not-passed]
```

`e2e/live_discover_validate.py` restarts the scenario's agent, sends each query (variables at their
default or sample value) to it, four at a time, and records the outcome per query, with the SHA-256
of the SQL that ran, in `backend/openedr/data/live_discover_validation.json`; `build_library.py` then
writes it into the library as `validation` (a query whose SQL changed afterwards goes back to
`not_run`). The console shows a badge when a query was not `ok`/`empty` in that run.

Passing outcomes: `ok`, `empty` and `unavailable` (the table needs the eBPF sensor, a local log
source or root, which the test container does not give the agent). The backend test
`test_every_system_query_compiles_against_the_agent_schema` keeps the library compiling against the
generated schema.

Last run (2026-10-22, `e2e/run.sh live-discover` on the `openedr-uxdisc` stack): agent 6d152ee,
aarch64, Debian 12 container, `sensor-spl` with `--cap-drop ALL`, no systemd, the eBPF sensor not
connected (the scenario's sensor-emulator events are still in agentd's on-disk event journal), and
three benign fixtures planted as the agent's own user so detection queries have something to find
(a copy of `sleep` named `kworker` running from `/tmp/.cache-x`, a process whose binary was
deleted, a process with `LD_PRELOAD` and `HISTFILE=/dev/null`):

| | Agent pack | Curated | Total |
|---|---|---|---|
| queries | 109 | 48 | **157** |
| ok (rows) | 39 | 13 | 52 |
| empty (valid, nothing to find here) | 67 | 31 | 98 |
| unavailable (allowed, flagged) | 3 | 4 | 7 |
| invalid / no such table / too large / timeout | 0 | 0 | **0** |
| fixed after the agent run / removed | 0 / 0 | 0 / 0 | 0 / 0 |

Unavailable here, as expected: `authentication_activity_linux` and `hunt:cred_brute_force_ssh`
(`syslog_events`: no local log source in the container), `priv_empty_or_weak_password_hashes` and
`comp_password_aging_policy` (`/etc/shadow` needs root), `hunt:persist_account_changes`,
`hunt:evasion_security_policy_changes`, `hunt:cont_recent_container_events` (event tables of the
eBPF sensor, not connected). The planted fixtures were found by `exec_deleted_binary_processes`,
`exec_run_from_temp_dirs`, `evasion_ld_preload_in_process_environment`,
`evasion_history_logging_disabled` and `evasion_hidden_or_executable_files_in_temp_dirs`; the
variable queries returned the expected rows with the samples (the agent's own process by command line, `/etc/passwd` metadata and hashes, the
scenario's DNS query, connection, file write and `nc` execution).

The agent run found two platform bugs, both fixed before the final run: the SQL lint refused
`json_each` on the first use in a thread with the API image's SQLite 3.40 (it now warms the schema
and adds stand-ins for functions newer than the platform's SQLite), and an action failed by the
agent's ack before its result row arrived was classified only as `failed` (the ack summary is now
classified too).

## Compared with Reference 1 and Reference 2 (2026-11-28)

What each one does, from the public documentation only. Reference 2 publishes little beyond its API reference.
"—" means it is not in public documentation.

| | OpenEDR | Reference 1 | Reference 2 | Gap and proposal |
|---|---|---|---|---|
| Result size | 128 KiB per device on the feed, cut at whole rows with the total (contract §6.7); engine 10 000 rows / 8 MiB (Windows 2 000 rows / 96 KiB) | 10 MB per device, 1 MB per row; 100 000 rows across the run, the excess is dropped without a warning | — (historical search: 1 000 000 results) | ~80× smaller than Reference 1. Send a result over 128 KiB as a staged file (the file collection path) up to the engine's 8 MiB; keep 128 KiB inline |
| Pagination | merged rows paged on the server (up to 1 000 per page), text filter by column; none on the agent | — | API `limit`/`offset`/`total` and an asynchronous results search | at parity in the console; nothing to page on the agent once large results go as files |
| Time limit | 30 s per query on the agent; the envelope lives 900 s; idle poll up to 300 s | no timeout; the watchdog stops a query above 30 % CPU for 12 s or 256 MB | `execution_timeout` per policy; a remote shell command waits 30 s by default, up to 5 min | a per-policy time limit (up to ~120 s) for hashing and file scans |
| Tables | Linux 78 (system, sockets, packages, containers, journaled events); Windows 13 (processes with token identity and image hashes, services, registry, tasks, WMI, startup, sessions, journal) | a standard query engine plus its own journal tables; Linux, Windows and macOS | a standard query engine on Windows, macOS and Linux | Windows is the real gap: registry, scheduled tasks, autoruns, users and sessions, connections, the event journal |
| Ready queries | 164 Linux (114 of the agent's pack and 50 curated) and 21 Windows; 29 data lake searches linked to them | a library by category, with each query's system impact | "150+" (2024) | parity on Linux; Windows needs about 60 |
| Typed variables | 11 types (`string`, `integer`, `path`, `sha256`, `md5`, `ip`, `ip_or_cidr`, `username`, `process_name`, `port`, `unix_time`), optional ones, exact/contains/prefix, checked in the console and the API | typed `$$Name$$` (the official list is not public) | parameters with input and validation types (the list is not public) | add a date/time picker over `unix_time`, URL and registry key (Windows) |
| Fleet | up to 500 devices per run, online only by default, confirmation above 10; an offline device waits only the 900 s of the envelope; no scheduled Live Discover (the agent's packs are scheduled by the data collection policy) | connected devices only; scheduled queries only on the data lake (100 per administrator); 4 at once | target by filter; offline queue (remote shell: 7 days); scheduled tasks that reach new and offline hosts, with concurrency limits | runs over 500 devices, queuing for offline devices (longer envelope, re-sent on return) and scheduled runs with results in the data lake |
| Export | CSV up to 100 000 rows, formula cells neutralised, audited; JSON API | API (CSV not documented) | API; CSV through its app platform | ahead; add JSON |
| Cost on the endpoint | SQL budget (VM operations, heap, rows per table 200 000) with its own outcome (`too_expensive`), 4 actions at once, a cost label per query, SQL compiled before signing | CPU/memory watchdog, system impact per query, 2 GB/day upload to the data lake | CPU throttle and memory pressure per policy | no CPU-time watchdog or denylist: kill a query above a CPU/RSS ceiling and refuse the same SQL for a day |

**Verdict.** On Linux, Live Discover is safer: SQL compiled before signing, a deterministic budget, a cut result that
says so, an audited export, linked to the data lake. It is not as robust as Reference 1 on result size: 128 KiB
against 10 MB. It is behind both on fleet reach (offline queue, schedules) and far behind on Windows. In order:
large results as files, the Windows tables, the offline queue and scheduled runs, a CPU watchdog.

## What is not done

- No push channel: a run waits for each agent's next command poll (up to 5 minutes when idle).
- A result is at most 128 KiB per device: above it only the first rows arrive (older agents: none). There is no
  chunked or file upload path for LiveQuery results and no paging on the agent, so wide inventories need filters (the
  library notes which queries list a whole inventory).
- No cancel button for a run (pending actions expire with the envelope); no scheduled Live Discover
  (the agent's scheduled pack is configured in the data-collection policy).
- No Data Lake source in Live Discover itself: historical telemetry stays in Investigação → Data
  Lake.
