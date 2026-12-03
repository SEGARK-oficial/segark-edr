# Console shell, health, facets and dashboard

The SEGARK EDR console puts the operational queue, case workspace and endpoint response in one
navigation. The global search and dashboard metrics open filtered lists. UI text is pt-BR.

## Navigation map

The sidebar groups the pages by what the analyst is doing. Entries the role cannot use are
hidden (the server still answers 403); an area with no visible entry has no heading.

| Area | Entry | Route | Minimum role |
|---|---|---|---|
| Operações | Visão geral | `/` | viewer |
| Operações | Detecções | `/alerts`, `/alerts/:id` | viewer (triage: analyst) |
| Operações | Casos | `/cases`, `/cases/:id` | analyst |
| Operações | Quarentena | `/quarantine` | analyst |
| Operações | Auditoria e histórico | `/audit`, `/response` | viewer (sessões: responder, trilha: admin) |
| Investigação | Consultas | `/investigation/queries`, `/investigation/queries/query/<ref>`, `/investigation/queries/new` (see "Consultas" below) | analyst |
| Investigação | Busca de eventos | `/investigation` (structured search, IOC, saved searches), `/investigation/events/:id/related` | analyst |
| Endpoints | Dispositivos | `/devices`, `/devices/:id?tab=` | viewer (bulk: responder / admin) |
| Endpoints | Contêineres | `/containers` | viewer |
| Endpoints | Atualizações | `/updates` | viewer |
| Endpoints | Implantação | `/install` | admin |
| Proteção | Políticas | `/policies`, `/policies/:id` | viewer |
| Proteção | Reputação | `/reputation` | analyst |
| Administração | Configurações | `/settings`, `/settings/security`, `/settings/intelligence` | analyst (changes: admin) |
| Administração | Usuários | `/users` | admin |
| Administração | Integrações | `/integrations` | admin |
| Administração | Excluídos | `/trash` (`?kind=alert\|case\|device`) | admin |
| Administração | Licença | `/license` | admin |
| Administração | Plataforma | `/platform` | platform admin |

- **Process tree**: the device's *Processos* tab (`/devices/:id?tab=processes&pid=&at=` or
  `&guid=&alert=` from a detection). Detections, the Data Lake and the device's recent processes link there.
- **Live Response**: started from the device header (responder; disabled with the reason when the device
  is not active, was superseded, its agent is not fetching commands, or a Windows agent does not announce
  `liveTerminal`). The console is `/devices/:id/live-response`.
- **Auditoria e histórico** (section Operações): **Trilha de auditoria** records console events
  (`/audit`, admin). **Ações remotas** tracks requests to endpoints
  (`/response?tab=actions`, viewer). **Sessões de Live Response** lists terminal sessions and
  transcripts (`/response?tab=sessions`, responder). The sidebar opens the audit trail for administrators
  and remote actions for other roles. One action is `/response/actions/:id`.
- **Excluídos** (`/trash`, section Administração, admin; English path on purpose, the console URLs are moving to
  English): deleted detections, cases and devices, restorable until the purge, and the deletions waiting for a
  second administrator. "Excluir" sits in the header of the detection, case and device pages (admin only). See
  [Exclusão lógica](exclusao.md).

Older screens redirect too: `/investigacao/processos` → `/devices`; `/investigacao/processos/:deviceId?…`
→ the device's Processos tab with the same query; `/resposta` → `/response?tab=sessions`;
`/resposta/:deviceId` → `/devices/:deviceId/live-response`; `/acoes?…` → `/response?tab=actions&…`;
`/acoes/:id` and `/logs/acoes/:id` → `/response/actions/:id`; `/logs?aba=acoes|sessoes` → the same
tab of `/response`; `/logs?aba=auditoria` → `/audit` (`/logs` alone: Auditoria for an admin,
Ações remotas for everyone else). In-app links are built by
`web/src/lib/routes.ts`.

### English URLs, Portuguese addresses redirect

The console's addresses are in English (`/alerts/:id?tab=investigation&node=…`, `/devices/:id?tab=processes`,
`/settings?section=access`); the screens stay in pt-BR. Only the URL changed: the API (`/api/…`) did not.

The Portuguese addresses of earlier versions keep working: a bookmark, a shared link or a link pasted in a ticket
(`/alertas/:id?aba=investigacao&no=…`, `/dispositivos/:id?aba=processos&pid=…`, `/configuracoes?secao=acesso`)
redirects, replacing the history entry, to the new address. The path is translated (`/alertas` → `/alerts`,
`/historia` → `/story`, `/operacoes/resposta` → `/response`, `/configuracoes` → `/settings`…), and so are the
query keys that were Portuguese words (`aba` → `tab`, `no` → `node`, `vista` → `view`, `modo` → `mode`,
`secao` → `section`, `salva` → `saved`, `catalogo` → `catalog`, `execucao` → `run`, `sistema` → `os`,
`dias` → `days`…) and the fixed vocabularies they carry (tab, section, view and filter names:
`investigacao` → `investigation`, `processos` → `processes`, `historico` → `history`, `grupos` → `groups`…).
Every other value (ids, search text, timestamps, graph node ids) and the `#hash` are kept verbatim. An old
address typed while logged out lands on the new page after the login. The whole table (paths, keys and values)
is `web/src/lib/legacyRoutes.ts`, tested in `legacyRoutes.test.ts`; the pages only know the new names.

The entries are in `NAV_SECTIONS` (`web/src/components/Layout.tsx`); a new page adds one item there.

**Shell** (`Layout.tsx`): the sidebar collapses to an icon rail (`Recolher menu`, remembered in
`localStorage` `openedr.sidebar`); below 1000 px it becomes an off-canvas menu. The top bar has
the global search, the tenant name, the light/dark switch and the user menu (account and MFA, table density, sign out).

**Global search** (`GlobalSearch.tsx`, `/` focuses it from anywhere): what was typed is
classified and offered as options (arrow keys, Enter):

| Input | Options |
|---|---|
| 64 hex characters | hunt the SHA-256 (IOC search, analyst+), detections containing it |
| IPv4 / IPv6 | hunt the IP, detections |
| a domain (`evil.example.com`) | hostname matches, hunt the domain, devices, detections |
| `/path` | hunt the path, detections |
| a UUID | open the device / the detection with that id |
| anything else (2+ characters) | hostname matches (live, debounced), devices, detections |
| prefixes `ip:`, `domain:`, `sha256:`, `path:`, `user:`, `host:` | force the type |

**Code splitting**: every page inside the shell is a `React.lazy` chunk (`App.tsx`); the shell
shows a loading state while a chunk loads and a "Recarregar" box if one fails (stale deploy).

## Health model (4 states)

Computed on every read by `backend/openedr/device_health.py` from presence and the last
`computerStatus` the agent sent. Every attribute arrives as a string (`gateway/status_xml.py`);
non-numeric counters count as 0. Nothing is stored: presence changes with the clock. The one
derived value is `sensorWindow` (below), computed by the gateway when the status arrives.

| Check | Source | ok | warning | bad | unknown / off |
|---|---|---|---|---|---|
| presence | `last_seen_at`, device state, `silenced_since`/`silenced_kind` | seen within the presence timeout (status interval × factor) and not silenced | offline up to 24 h (`offline`); a silenced workstation (`silenced`) | offline more than 24 h (`offline_long`); a silenced server, at once (`silenced`, docs/features/sensor-silenciado.md) | never seen (`never_seen`); device not `active` (`not_active`) |
| status | `last_status_at` | within 2 h | older than 2 h (`status_stale`) | — | no computerStatus yet (`status_missing`) |
| sensor | `<sensorHealth>` + `sensorWindow` (+ `<sensorMode>`: `sensor_degraded`, warning, replaces every other outcome) | `state=connected`, nothing dropped **since the previous status** (even with lifetime counters above 0) | element absent: eBPF integration off in agentd (`sensor_off`; on a `windows` device it is off/`sensor_not_applicable` instead, windows-agent.md §5b); `programsAttached=0`; events dropped in the window (`sensor_events_dropped`); `lostSamples` grew in the window, or an older agent's `exportDropped` grew (`sensor_data_lost`); `alertsPendingInJournal≥100` | `state=disconnected` or `never_connected`; **alerts dropped in the window** (`sensor_alerts_dropped`) | any other state |
| log_sources | `<logSources>` | no source failing | `sources − active − missing − disabled > 0` (`log_sources_inactive`: a file the distribution does not have, `missing`, or a source turned off, `disabled`, does not count); `dropped>0` | — | off: absent or `sources=0` |
| datafeed | `<datafeed>` | enabled, under quota | `enabled=false`; `dailyDataLimitExceeded=true` (only alerts flow until 00:00 UTC); `droppedRows>0`; `queueLostBatches>0` (`datafeed_queue_lost`: batches that left the agent's on-disk queue without an ack); `pendingBatches≥50` | — | off: absent |
| policy | `<policy>` | `revApplied` set, no error | — | `hasError=true` | off: absent or nothing applied yet; received but not imposed on this system (`enforcedKinds` of the Windows agent not covering `storedKinds`, `policy_not_enforced`, windows-agent.md §5c) |
| update | `<update>` (Onda 4, `docs/features/updates.md` §5.1) | checked, catalog read within 72 h, no failure streak; first check still pending within 2 h of the enrollment | `failStreak` 1–3 (`update_failures`) | never checked 2 h after the enrollment (`update_never_checked`); no catalog read for 72 h (`update_stale`, `update_never_succeeded`); `failStreak≥4` (`update_failing`); `installFailStreak≥3` (`update_install_failing`) | off: absent (`update_unreported`) |
| av_content | `<update content>` (Linux; the installed content slots) | every open-feeds slot the platform publishes (`signatures-feeds`, `hashes-feeds`, a pack not withdrawn) is installed, or the platform publishes none (`av_content_ok`) | a published feeds slot is not installed: the engine runs on the authored rules only (`av_feeds_missing`, metric `feedsMissing`) | — | off: Windows (no K3 feeds yet) or no `content` attribute (`av_content_unreported`) |
| responder | `<responder state mode>` (agent contract §13.3, `docs/features/live-response.md` "Privilege") | `mode=responder state=connected`: the response actions run as root in `sensor-responder` (`responder_connected`) | `mode=in_process`, any state: response actions without root, the responder is not enabled (`responder_in_process`) | `mode=responder state=unavailable`: Live Response, LiveQuery, file and command actions will fail (`responder_unavailable`); `mode=responder state=binding_mismatch`: the binding root pinned differs from the agent's identity, refused until `sensor-responder rebind` (`responder_binding_mismatch`) | unknown: a mode or state outside the contract (`responder_state_unknown`); off: absent, an older agent (`responder_unreported`) |
| integrity | `<integrity state checkedAt deviations manifestVersion error>` (agent contract §14.2: the hourly `sensor-installer verify --signed` against the signed manifest kept at install time) | `state=ok`, checked within 3 h of the status (`integrity_ok`) | `state=ok` checked more than 3 h before the status: `sensor-verify.timer` stopped (`integrity_stale`); `state=error` other than a manifest error, e.g. `not_installed` (`integrity_error`); `state=unknown` with the sensor up more than 3 h (`<sensorHealth uptimeSeconds>`; `integrity_unknown_too_long`, audit B4); the element absent after the device reported one (the gateway keeps `integritySeenAt`; `integrity_missing`, audit B4) | `state=deviated`: an installed file differs from the signed manifest (`integrity_deviated`); `state=error` with `manifest_missing`, `manifest_invalid`, `key_missing` or `state_unsafe` (`integrity_manifest_error`); `manifestSha256` of no release this platform published for the architecture (`integrity_unknown_manifest`, self-protection.md) | off: `state=unknown`, no result yet in the first 3 h of sensor uptime (`integrity_pending`), or absent and never reported, an older agent (`integrity_unreported`); unknown: any other state (`integrity_state_unknown`) |
| services | `<services sensorRestarts lastSensorDown lastDownReason>` (agent contract §14.2) | fewer than 3 sensor restarts in the last hour (`services_ok`) | `sensorRestarts≥3`: restart loop (`sensor_restart_loop`) | — | off: absent (`services_unreported`) |
| crashes | `<crashes count lastAt lastComponent lastVersion lastLocation>` (agent `docs/contratos/crash-reporting.md`) + `crashNew` | no panic record (`no_crashes`); old records only (`crashes_recorded`) | a panic the previous status did not show (`count` grew, or `lastAt` moved forward at the agent's cap of 20 records), for 24 h counted from the status (`crash_new`) | — | off: absent, an older agent (`crashes_unreported`) |
| clock | `<meta timestamp>` against the moment the status arrived (the gateway's `platformClock`, `docs/features/windows-agent.md` §5a) | within ±120 s (`clock_ok`) | host ahead by 121–1020 s: actions arriving with less than *N*−120 s of validity are refused (`clock_ahead`) | host behind by more than 120 s (`clock_behind`) or ahead by more than 1020 s (`clock_ahead_refused`): every signed action is refused | off: no readable timestamp or a status from before the check (`clock_unreported`). The agent's own `<clock skewSeconds>` is shown as `agentClockSkewSeconds`, never decides |

Overall state: a device that is not `active` is **unknown**; otherwise the worst check wins in
the order **bad > warning > unknown > good** (`off` never counts). The same rules exist twice,
as Python (`evaluate`: the per-check breakdown with the agent's numbers) and as a SQL
expression (`state_expr`: filtering, sorting and counting in PostgreSQL without loading
devices); `tests/test_device_health.py` and `tests/test_sensor_window.py` prove both agree on
58 cases (crashes and the degraded sensor included), `tests/test_update_health.py`, `tests/test_responder_health.py` and `tests/test_self_protection.py` on
those of their checks.
Labels for the reason codes are in `web/src/components/health.tsx`.

**Responder** (agent contract §13.3). The gateway keeps `<responder>` with the contract's tokens only
(`state`: `connected`, `unavailable`, `binding_mismatch`; `mode`: `responder`, `in_process`); any other
value is dropped and reads as unknown; an element with no attribute at all is ignored (absent). The check never
blocks an action: the console warns on the device's Resposta tab and on the Live Response page (see
`docs/features/live-response.md`), and the agent fails the action with `responder indisponível: …`.

**Agent crashes** (agent `docs/contratos/crash-reporting.md`, pacote I). The next agentd process reports the
panics of earlier runs: `count` records kept on the host (the 20 newest) and the newest one's instant, binary,
version and `file:line:column`. The gateway keeps those attributes only (`parse_crashes`: a `count` that is not a
number drops the content; an unknown attribute, such as a panic message, is never stored) and records a new panic
in `crashNew` (`at`, `from`, `to`; platform-owned, an element with that name from the agent is ignored): the
count grew, or `lastAt` moved forward; on the first `<crashes>` of a device only a panic of the last 24 h counts.
The check warns for 24 h and never blocks. The device page shows the record in the health card with the number
of hosts of the tenant whose newest panic has the same component, version and location (`crash_peers`);
`GET /api/devices/crash-groups` lists those groups (most hosts first, top 50).

**Prevention indicator** (agent `docs/contratos/prevencao-opt-in.md` §3 item 4 and §4,
`backend/openedr/prevention.py`). The device page (`prevention` in `GET /api/devices/{id}`, Linux devices only)
says whether prevention is in effect: `active` (a prevention flag on with `prevention.opt_in`, or forced by the
agent package), `detect_only` (no prevention flag asked, or no policy at all) or `requested_without_opt_in` (the
policy asks for blocking, kill, on-access termination or automatic isolation without the customer's acceptance, so
the agent only detects). `response.kill_enabled` alone is the audit mode (detection). Source, best first: the
agent's verdict in `<policy preventionOptIn="true|false" preventionRequestedWithoutOptIn="flag,…"
preventionForcedByPackage="flag,…">` (agent pacote 5; lists comma separated, empty = none; `source: agent`, with
`suppressed` and `forced_by_package`), then, for an agent that does not send them (absent is not empty), the
`feature_flags` chunk the platform compiled for the device (`source: policy`, with `applied`: the agent reported
the signed revision). A non-empty `preventionForcedByPackage` is flagged as a package outside the standard. An
agent from before the gate ignores `prevention.opt_in`, so for it "pedida sem aceite" still prevents.

**Sensor in degraded mode** (agent contract §14.2, `<sensorMode state="degraded" reasons since/>`, agent
`docs/COMPATIBILIDADE_KERNEL.md` §1). A host installed with `--allow-degraded` on a kernel without the eBPF
sensor's minimum runs without the sensor on purpose and raises no SENSOR-DOWN. The gateway keeps `state=degraded`
only (another state reads as the normal mode), the reasons as tokens (`kernel_ebpf`, `kernel_btf`, `lockdown`;
unknown tokens kept, at most 8) and `since`. The `sensor` check is then a warning `sensor_degraded` ("Sensor em
modo degradado: <motivos>") whatever `<sensorHealth>` says, in Python and in SQL; the device summary shows "Sensor
eBPF: Modo degradado". `<services sensorPlannedRestarts>` (agent pacote 5: announced restarts to attach content
sensors) is shown in the `services` check and never judged.

**Integrity and services** (agent contract §14, Onda 4 W4.1). The gateway keeps `<integrity>` and
`<services>` with the contract's tokens and numbers only (`state`: `ok`, `deviated`, `error`, `unknown`; `error`
only with `state=error`; `lastDownReason`: `stopped`, `killed`, `failed`, `start-limit-hit`, `unresponsive`,
`unknown`). The agent's self-protection alerts are HIGH alerts with their fields in the summary
(`backend/openedr/alerts.py`), one per device and window: `SENSOR-STOPPING` (the sensor got SIGTERM; who sent
it, `via_systemd` for `systemctl stop`) and `SENSOR-DOWN` (agentd saw the sensor silent for more than 30 s; the
reason systemd gives) per 10 min, `SENSOR-TAMPER-INTEGRITY` (the files that differ from the signed manifest) per
manifest version and day. Nothing is repaired: self-healing is off, like the reference (D14).

**Sensor drops per window** (agent contract §12.2, `backend/openedr/sensor_window.py`). The agent
reports lifetime counters (since the sensor started): `alertsDropped` (of which
`alertsDroppedHigh` HIGH/CRITICAL), `eventsDroppedRate`, `eventsDroppedQueue`,
`eventsDroppedDisconnected`, `exportDropped` (their sum, kept for older platforms) and
`lostSamples`. When a status arrives the gateway subtracts the previous status of the same device
and stores the difference as `sensorWindow` in the snapshot (`alertsDropped`,
`alertsDroppedHigh`, `eventsDropped`, `exportDropped`, `lostSamples`, `split`, `restarted`,
`first`, `since`). The rules (`sensor_window.py`):

* **first observation** (no previous `<sensorHealth>`: the first status, or the previous one came without
  the element): an empty window with `first=true`; lifetime drops alone never turn the device red;
* **restart** (base zero, `restarted=true`): only for a status that is not older than the previous one
  (`<meta timestamp>`; unknown = arrival order) **and** whose sensor ran again (`bootId` changed or
  `uptimeSeconds` went down);
* **out of order**: lower counters without that evidence, or a "restart" carried by an older status, is a
  status delivered late: the previous window is kept, never a restart;
* **retry**: the same counters again less than 60 s after the previous status (the agent re-sending a
  status whose answer it lost) keep the previous window, so the drop the first delivery found stays.

An older agent without the split counters (`split=false`) only has `exportDropped`, judged as a
warning (`sensor_data_lost`). An element named `sensorWindow` sent by an agent is ignored. The
breakdown shows the lifetime counters and the window side by side (`window*`,
`sensorRestarted`, `windowSince`). The lost alerts themselves arrive as one HIGH alert
`SENSOR-ALERTS-DROPPED` per device and hour (title "Sensor descartou alertas", the counts and the
most dropped rules in its summary; `backend/openedr/alerts.py`).

**Host identity** (contract §12.1): the status carries the installed release as
`softwareVersion` (stored as `agent_version`), `isServer`, and the IP and MAC addresses of the
host. The gateway keeps only valid IPv4/IPv6 addresses (an IPv6 address with a scope id, `fe80::1%eth0`,
is refused: the agent excludes link-local and the scope is free text) and `aa:bb:cc:dd:ee:ff` MACs (not all
zero), at most 32 of each; the device page shows them under "Identificação e estado"
(`ip_addresses`, `mac_addresses`, `is_server` in `GET /api/devices/{id}`).

What the agent never reports cannot be shown: on-access status, quarantine vault and isolation
state as seen by the host stay local to the host (agent_capabilities §6). Updater results arrive in
`<update>` (contract §8.6) and feed the `update` check; `tests/test_update_health.py` proves its two
implementations agree.

## Facets

Both lists use **disjunctive facets**: each facet counts within every other filter but not its
own, so the analyst sees how many items each alternative value would add. A constant number of
grouped queries per request (one per facet), tested against N+1 (`test_list_facets_and_dashboard_use_a_constant_number_of_queries`).

**Detections** (`GET /api/alerts/facets`, same query string as `GET /api/alerts`):

| Facet | Filter | Kind |
|---|---|---|
| Status | `status` (comma list; absent = open in the UI, empty = all) | multi |
| Severidade | `severity` | multi |
| Origem | `source` (`detection`, `av`) | multi |
| MITRE ATT&CK | `mitre` (technique id) | single, top 25 |
| Dispositivo | `device_id` | single, top 25 with hostname |
| Detector (regra) | `policy_id` (the agent's rule/policy id) | single, top 25 |

The response also has `histogram` (`{bucket: hour|day, from, to, items: [{ts, counts: {severity: n}}]}`):
hourly up to 48 h, daily beyond; without `from` it covers the last 7 days. Clicking a column
narrows the time range to that bucket.

**Devices** (`GET /api/devices/facets`, same query string as `GET /api/devices`): Saúde
(`health`, multi), Conexão (`online`), Isolamento (`isolation`, multi), Sistema operacional
(`os`), Grupo (`group`), Tags (`tag` = `key` or `key:value`), Versão do agente
(`agent_version`), Estado do registro (`state`, multi), plus `include_superseded`.

Filters live in the URL (shareable, survive reloads); every filter in force is a removable chip.
The detections queue keeps the previewed detection in `det=`.

## API added or changed

| Method | Path | Notes |
|---|---|---|
| GET | `/api/devices` | + `health`, `online`, `isolation`, `os`, `agent_version`, `tag`, `sort` (`hostname`, `-last_seen`, `health`), `state` as a list; items carry `health: {state, reasons[]}` and `open_alerts: {count, max_severity}` (one grouped query per page) |
| GET | `/api/devices/facets` | counts per filter (above) |
| GET | `/api/devices/{id}` | + `health` with `checks[] {key, state, codes[], metrics}` and `evaluated_at`; `open_alerts {count, by_severity, max_severity, top}` |
| POST | `/api/devices/bulk-update` | admin; `{device_ids (≤200), group?, add_tags?, remove_tags?}`; tags are merged; all or nothing (404 if any id is not the caller's); one audit event `device.bulk_update` |
| POST | `/api/devices/bulk-actions` | `{device_ids (≤200), app_id, kind, payload, reason}`; only `ISOLATION/Isolation`, `AV/ScanNow` and `CORE/UpdateNow` (Onda 4, `docs/features/updates.md` §8); same payload validation and role as a single action (responder); inactive devices are skipped and listed; one audit event `action.bulk_create` with every device/action pair |
| GET | `/api/alerts` | + `policy_id`, `unassigned`, `sort=priority`; `source` accepts a list |
| GET | `/api/alerts/facets` | counts and histogram (above) |
| GET / POST | `/api/cases` | tenant-scoped case list and creation, with optional detection link at creation |
| GET / POST / PUT | `/api/cases/{id}` and subroutes | evidence, notes, assignee, priority, classification, close/reopen and case-linked action transitions |
| GET | `/api/actions` | filters by `queue` and `case_id` |
| POST | `/api/policies/{id}/impact` | estimate devices affected by the proposed revision before publishing |
| GET | `/api/dashboard?days=1\|7\|30` | + `devices.health`, `alerts.open_total`, `alerts.trend` (histogram), `alerts.top_mitre`, `alerts.top_devices`, `alerts.recent`; **R4-07**: a data lake 503 no longer fails the page, only `ingest_24h` is empty with `ingest_error` |

All of them are tenant-scoped and tested for role, tenant isolation and validation
(`tests/test_device_health.py`, `tests/test_console_ux.py`).

## Pages

- **Visão geral**: operational KPIs (open detections, critical unassigned, open cases, pending actions),
  detections per day by severity, open by severity, device health, top MITRE techniques, devices
  with most open detections, ingest per feed, recent open detections. Every number is a link to
  the filtered list; period 24 h / 7 d / 30 d in `?days=`.
- **Detecções**: priority queue, unassigned and closed views, on-demand facets and volume chart,
  bulk status change (analyst+), and an inspector (`det=`) for triage, ownership and case linking.
  The inspector links to the full alert, device, process tree, related events and other investigation pivots.
- **Casos**: a shared investigation record with a responsible analyst, priority, linked detections,
  notes and a timeline of response state changes. Closing records a classification and justification.
  Closing a case leaves the linked detection states and response actions independent. Reopening records
  another event in the same timeline. A response can be requested by a responder on an endpoint linked
  through a detection, subject to the same approval, signing and agent confirmation as device actions.
- **Detecção** (`/alerts/:id`): with the agent's detection context (contract `deteccao-contexto`),
  "Ativos afetados" (host, container; user, effective user flagged when it differs, who logged in,
  session, terminal), "História do alerta" (the chain of processes from the root down to the one that
  fired, highlighted, with command line, user and guid; children loaded on demand from the process tree
  by guid) and "Alvo" (file, mount point or connection). The process, parent and user leave "O que
  aconteceu" for these cards; an agent without the context gets parent → process from the legacy
  columns, and an API without `context` keeps the previous page. The process tree page also opens by
  `?guid=` (with `&alert=` for the alert's lineage).
- **Dispositivos**: facet panel, hostname search, sort, health column with the main reason,
  open detections per host, bulk bar (isolate, release, AV scan for responders; group and tags
  for admins), offset paging.
- **Per operating system** (`web/src/lib/deviceOs.ts`): every device and detection screen asks one module
  what belongs to the device's system (`device.os`; an alert's `device_os`, or, from an older API, what its
  context gives away: a SID or a `win:` GUID is Windows, a loginuid, a tty or a container is Linux). Health
  checks of the other system (Linux: `sensor`, `log_sources`, `responder`, `services`, `integrity`,
  `self_heal`, `anti_tamper`; Windows: `windows_runtime`, `isolation`, `fim`) show only when that agent
  really reported them, never as an off / not reported / not applicable row. Names follow the mechanism
  (Sensor eBPF × ETW, Autoproteção BPF-LSM × driver/PPL, netfilter × Firewall do Windows/WFP, Kernel × Build
  do Windows, NTP × w32time). Windows hosts get no eBPF degraded mode, no CORE/UpdateNow, no scan paths or
  bootId, and the scan only when the agent announces it; Linux hosts get no FIM tab. Detections show uid,
  effective user, login, terminal, container and systemd fields on Linux, SID, integrity and token elevation
  on Windows. The device list has a **Plataforma** facet (`platform`).
- **Dispositivo**: header with health, state, connection, isolation; the worst open detection;
  tabs (in `?tab=`): Visão geral (health breakdown, identification, administration),
  Detecções, Eventos (telemetry timeline), Processos (last 24 h, link to the tree), Políticas
  (effective policies per type from the Policies feature, a calm empty state while
  `GET /api/devices/{id}/effective-policies` answers 404, then desired × applied), Resposta
  (actions and Live Response), Ações (history).

## Design system

Tokens are CSS custom properties in `web/src/styles.css` (`:root` light,
`:root[data-theme='dark']` dark): surfaces and text (`--bg`, `--surface`, `--surface-2/3`,
`--border*`, `--text`, `--text-muted`), action (`--primary*`), tones for badges and banners
(`--{neutral,info,success,warning,danger}-{bg,fg,border,soft}`), severity
(`--sev-*-bg/fg` for badges, `--fill-*` for charts and row spines), health (`--health-*`),
space (`--space-1…5`), type (`--fs-xs`, `--fs-sm`, `--fs-table`, 14 px base) and shadows.
Use tokens, never raw colours, so a page follows the theme. Text/background pairs keep at
least 4.5:1; focus is a 3 px amber outline in both themes.

The theme has one control, the light/dark button in the top bar (`localStorage` `openedr.theme`), applied
before the first render (`main.tsx`). Light is the default. A stored `system` value from an older version
still follows the operating system until the button is used.

Shared components: `FacetGroup`/`FacetPanel`/`FilterChips` (`components/facets.tsx`),
`SeverityHistogramChart`, `SegmentBar`, `BarList` (`components/charts.tsx`), `SidePanel`,
`Tabs` (WAI-ARIA, arrow keys), `HealthBadge`/`HealthBreakdown` (`components/health.tsx`),
`Icon` (inline SVG; the CSP allows no external assets). Layout styles are in
`web/src/styles/console.css`; table rows get a severity or health spine with
`table-spine` + `spine-<severity>` / `spine-health-<state>`.

## Limits and not done

- The four health thresholds (24 h offline, 2 h stale status, 100 pending alerts, 50 pending
  batches) are constants, not settings.
- The sensor window is the interval between two statuses (`intervals.status_secs`, 900 s by
  default): a burst of dropped alerts turns the device bad for one status interval; the
  `SENSOR-ALERTS-DROPPED` alert is what stays. A status stored before the window existed counts
  as "nothing dropped" until the next one.
- No saved views, column chooser, CSV export of the lists or cases/incidents yet; bulk triage changes status only (no bulk assignment endpoint).
- Facets for high-cardinality fields show the top 25 values.

## Revisão de Casos e endpoints

A página do caso mantém a aba na URL. **Linha do tempo** mostra atividade e transições de resposta.
**Notas** lista as notas com autoria e permite colar uma captura ou anexar PNG, JPEG, WebP, PDF ou texto
UTF-8 de até 8 MiB por nota e 64 MiB por caso. As imagens têm prévia, os arquivos são baixados por uma
rota autenticada e a trilha registra o SHA-256 e os acessos. **Detecções** mostra a fila vinculada ao
caso, com busca, prioridade e paginação. **Resposta** reúne as ações desse caso.

Na página do endpoint, **Ações do dispositivo** agrupa varredura, contenção, liberação, terminal e
ações específicas. A opção de liberar aparece após o estado de isolamento confirmado. Consultas SQL
ficam em **Consultas ao vivo**. O endereço antigo `/dispositivos/:id?aba=resposta` abre o histórico de ações (`?tab=actions`).

Para credenciais de leitura por feed e consumo externo, veja [Integração com SIEM](siem-integration.md).

## Navegação administrativa

**Configurações** organiza acesso ao console, agentes, dados e integrações por tarefa.
**Plataforma** abre o catálogo de atualizações e oferece destinos para versões, conteúdo, organizações,
chaves e pacotes manuais. **Licença** abre com capacidade, validade e recursos contratados, com admissão,
gestão e operações offline em seções próprias. Cada seção pode ser aberta por URL com `?section=`.
O link legado `/plataforma#chaves` continua abrindo as chaves e a confirmação de backup (`/platform?section=keys`).

## Consultas (`/investigation/queries`)

Uma tela só para caçar no **data lake** (histórico de todos os dispositivos, SQL ClickHouse sobre as views de hunting) e **no endpoint** (agora, nos online, pelo Live Discover). A API é `/api/hunt/*` (contrato "Hunting com SQL"); a execução ao vivo continua em `/api/live-discover/runs`. Código: `web/src/pages/queries/`.

- **Catálogo**: grade de categorias (ícone, nome, contagem, descrição) com `Todas | No endpoint (ao vivo) | Data lake`, busca e sistema; uma categoria (ou a busca) abre a lista com fonte, SO, MITRE e "executada por último" (quando o servidor informa `last_run_at`). Filtros na URL: `?source=&cat=&q=&os=`.
- **Página da consulta** (`query/<ref>`, `new`): parâmetros (uma variável por campo, tipada), período (15 min, 1 h, 24 h, 7 d, 30 d ou intervalo absoluto, máximo 31 dias) com fuso **UTC (padrão) ou Local** sempre visível, Executar/Cancelar, abas **Resultados** e **SQL**. "Criar/editar" (`?mode=design`) acrescenta o designer (nome, categoria, descrição, fonte, SOs, MITRE, visibilidade) e a **tabela de variáveis**, que acompanha os `$$…$$` do SQL (nome descritivo, tipo, nome na SQL, padrão, obrigatório).
- **Editor SQL**: CodeMirror 6 empacotado (chunk `SqlEditor`, carregado só nesta rota; sem CDN). Destaque, numeração, parênteses, autocomplete de views/colunas (`GET /api/hunt/schema`; no ao vivo, as tabelas do agente), funções do servidor e `$$variáveis$$`. O erro de `POST /api/hunt/validate` (`422 sql_invalid`, `detail.line/column/token`) é sublinhado na posição, sem alterar o texto. O botão **Esquema** abre o drawer com busca; clicar num nome insere no cursor.
- **Execução assíncrona** (data lake): `Executando… 1,4 M eventos lidos · 2,1 s`, Cancelar (`DELETE`), até 3 execuções por usuário (429 `too_many_runs`). O resultado (até 10.000 linhas) é buscado em páginas e fica 24 h no servidor, por isso o `run=<id>` na URL reabre a execução.
- **Resultados**: histograma pela `time_column` (clique numa barra, arraste ou Shift+clique refaz a consulta com o novo intervalo; o mesmo vale digitando De/Até) → filtro rápido, conjunto de colunas (Essenciais, Processo, Rede, Todas, ou escolha livre) e densidade compacta (32 px) ou confortável (44 px, preferência do usuário) → tabela virtualizada com colunas fixas (detalhes e tempo) → drawer da linha (Anterior/Próxima, "±5 min ao redor deste evento", copiar linha em JSON). Linhas de comando mostram o começo e os trechos suspeitos (`-enc`, `-nop`, `-w hidden`, `IEX`, `curl|sh`, `base64 -d`…) marcados com cor, contorno e texto; a linha inteira fica no drawer. **Pivô** em IP, SHA-256, caminho, usuário, host, domínio e guid: Filtrar `=`, Excluir `!=` (viram chips removíveis na URL), Copiar, Copiar defanged (IP/domínio), Prevalência na frota (consulta pronta `builtin:prevalence_*`, executada ao abrir), Buscar no data lake (`/investigation`) e, no guid, Abrir árvore do processo. Exportar CSV (`/export.csv`).
- **Estado na URL**: consulta (`<ref>`), variáveis (`v.<nome>`, só o que difere do padrão), período (`range`, `from`, `to`), fuso (`tz=local`), aba (`tab`), execução (`run`), linha (`row`), filtro rápido (`rq`), filtros de pivô (`pf`), colunas (`cp`, `cols`), painel do esquema (`panel=schema`). A densidade e o SQL editado não vão na URL.
- **Endereços antigos**: `/investigation/live-discover/query/*` e `/new` vão para `/investigation/queries/...` com os parâmetros; `/investigation/live-discover` vai para `?source=live` (o histórico de execuções, `?tab=history`, mantém a página); `/investigation/data-lake` sem parâmetros vai para `?source=datalake`, e com os parâmetros do catálogo/busca antigos (`catalog`, `feed`, `device_id`, `tab`, `saved`, `text`, `f`, `run`) vai para `/investigation` ("Busca de eventos"), que continua com a busca estruturada, IOC e buscas salvas.
- **Acessibilidade**: abas, segmentados e menus seguem o padrão WAI-ARIA do console; o menu de pivô fecha com Esc sem fechar o drawer; arrastar o histograma tem alternativa de ponto único (clique ou Enter na barra, campos De/Até); severidade com cor, forma e texto; sinais de linha de comando com cor, contorno e texto lido por leitor de tela.
- **Rascunho e saída**: o SQL e os metadados editados ficam na `sessionStorage` da aba (selo "rascunho restaurado", "Descartar rascunho"); sair da página com alterações pergunta antes e o `beforeunload` avisa. Ctrl/Cmd+Enter executa. Depois de salvar, a consulta e a biblioteca são lidas de novo antes de a página abrir sobre elas.
- **Limite e corte**: o limite (1.000, 5.000, 10.000, até `limits.max_rows` do esquema) é escolhido antes de executar; quando o resultado chega ao limite ou o servidor corta, a tela diz "Mostrando N linhas (limite L). Pode haver mais" (com `progress.total_rows_approx` quando vem) e o histograma passa a se chamar "Distribuição das N linhas carregadas". Clicar numa barra filtra as linhas carregadas (chip "Zoom"); "Refazer a consulta neste intervalo" e o arrasto perguntam ao servidor, com o SQL que está no editor. Se o servidor mandar `histogram: [{t, count}]`, ele vale no lugar do cálculo local; se mandar `sql` na execução, "Ver o SQL desta execução" o mostra quando difere do editor.
- **Custo**: período de 7 dias ou mais com todas as variáveis vazias ou `%` mostra um aviso com "Executar mesmo assim" e "Restringir a 24 h".
- **Erros**: `sql_invalid` marca a linha; `too_many_runs`, `invalid_window`, `sql_too_large`, `variable_*`, `live_query` e os erros de execução (`timeout`, `memory_limit`, `access_denied`, `datalake_unavailable`, `interrupted`) têm texto em português com o próximo passo e o texto do servidor em "Detalhes técnicos". Uma execução só é vista pelo autor e pelos administradores (o link de outro usuário dá "não encontrado"); o resultado expira em 24 h (`expired`).
- **Ao vivo**: a execução mantém o que a página antiga tinha: "Testar em 1 dispositivo", confirmação acima de 10 dispositivos (não dá para cancelar), comentário para a auditoria, aviso de `ip_in_cidr`, modos de comparação (`?m.<variável>=`) e a lista de dispositivos filtrada pelos sistemas da consulta. Os resultados continuam no componente do Live Discover (resumo por dispositivo, linhas mescladas, CSV); pivô, histograma e drawer unificados valem só para o data lake por enquanto.
