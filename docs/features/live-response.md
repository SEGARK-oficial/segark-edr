# Live Response

Console: **Live Response**, started from the device page (`/devices/<device>/live-response`; the
history of every session is in Auditoria e histórico › Sessões de Live Response, `/response?tab=sessions`). A remote
shell on a Linux host through the agent's own reverse terminal (agent crate 05 `reverse_terminal`),
plus the device's response actions and quarantine on the same page. The agent is the authority: this page offers only what
`sensor-agentd` 6d152ee really does (see "What the agent cannot do"). **The shell and the response
actions run as root on the host**, in the agent's root service `sensor-responder`, as in the reference
(see "Privilege: `sensor-responder`").

From **Ações do dispositivo → Live Response**, enter the session purpose and select **Iniciar sessão**.
The device stays open while a separate tab shows the terminal. The browser waits for that tab to load
before creating the session. The history and response actions remain available on the device's Live Response page.

## How a session works

```
console ──POST /api/devices/{id}/terminal-sessions {purpose}──▶ API
   API: session row (pending) + LiveTerminal action {relayUrl, token, operator, maxSessionSecs}
        + single-use operator ticket ──▶ signer signs the envelope (Ed25519, exact payload)
        + NOTIFY openedr_device_wake ──▶ gateway ──"wake commands" on the push stream──▶ agentd
agentd ──poll (agent port)──▶ gateway delivers the signed action ──▶ agentd verifies it and hands the
        ORIGINAL signed envelope to sensor-responder (root, unix socket), which verifies it again and starts
        reverse_terminal --relay wss://<gateway>/terminal/agent/<session> --token-file <0600 file>
reverse_terminal ──WSS (agent port, nginx)──▶ relay /terminal/agent/<session>
        {"type":"auth","token":<JWT>}  ◀── {"type":"auth_ack","ok":true}
browser ──WSS (console port, nginx)──▶ relay /terminal/ws/<session>
        {"type":"auth","ticket":<ticket>}  ◀── {"type":"status","state":"waiting_agent"|"connected"}
then:   browser 0x00 + keystrokes ─▶ relay ─▶ agent PTY ─▶ 0x01 + output ─▶ relay ─▶ browser
        browser 0x02 + rows + cols (u16 big-endian) ─▶ resize
end:    either side leaves, "end" (browser or API), idle, maximum duration ─▶ relay closes both
        sockets, records the end, and agentd gets a Cancel {actionId} (the responder kills the shell's group)
```

The host never opens a port: the agent dials out, to the same address, certificate and pins it
already uses for the gateway (nginx routes `/terminal/agent/` to the relay).

## Privilege: `sensor-responder` (agent contract §13)

The shell of a session is a **root shell** on the host, and so are the other response actions that
touch it: the unprivileged `sensor-agentd` (user `sensor-spl`) receives, verifies and transports the
signed action, and the root service `sensor-responder` executes it, like the reference's root plugins
(`liveresponse`, `responseactions`, osquery). Agent side: `docs/RESPONDER.md` and contract §13 of the
agent repository.

| Action | Runs as |
|---|---|
| `LiveTerminal` (this page's shell) and its `Cancel` | root, in `sensor-responder` |
| `LiveQuery` (also Live Discover) | root, in `sensor-responder` (the `*_events` tables come from agentd's memory) |
| `UploadFile`, `UploadFolder`, `UploadSafestoreFile`, `DownloadFile`, `RunCommands` | root, in `sensor-responder` (agentd does the HTTPS transfer) |
| `Isolation`, `AV` (`ScanNow`, `ThreatClear`, quarantine), `UpdateNow` | as before (isolation watchdog, on-access, updater); they do not depend on the responder |

Nothing changes for the platform in the actions: same `kind`, `app_id`, payloads and Ed25519
envelope. The responder verifies the **original** envelope again (signature, tenant/device binding,
validity window, its own anti-replay), so a compromised agentd cannot make root run anything the
signed action does not say. agentd never runs the action in the responder's place.

**The `responder` health check.** The agent reports `<responder state="…" mode="…"/>` at the end of
`computerStatus` (optional; `backend/openedr/gateway/status_xml.py` keeps only the contract's tokens,
anything else is unknown):

| `<responder>` | Check | Code | What happens to the actions |
|---|---|---|---|
| `mode="responder" state="connected"` | ok | `responder_connected` | run as root |
| `mode="responder" state="unavailable"` | **bad** | `responder_unavailable` | fail: `status: failed`, message `responder indisponível: …` (service stopped, socket missing or owned by another uid) |
| `mode="responder" state="binding_mismatch"` | **bad** | `responder_binding_mismatch` | refused: the tenant/device binding root pinned in the responder differs from the agent's current identity (e.g. after a re-enrollment); a root must run `sensor-responder rebind` (the installer does) |
| `mode="in_process"` (any state) | warning | `responder_in_process` | run inside agentd **without root** (the responder is not enabled: no `response` section in `agentd.json`, an explicit opt-in kept for older hosts; development, containers) |
| other values | unknown | `responder_state_unknown` | — |
| element absent (an agent before the responder) | off (never counts) | `responder_unreported` | as that agent always did (see "What the agent cannot do") |

The console does **not** block anything on this check: the action or session is still created and
the agent answers with a clear failure (`responder indisponível: …`), which the action page and the
session's close reason show. It warns instead: on the device page's Resposta tab (the Live Response
card, and the action form when LiveQuery is chosen), on the Live Response page of the
device ("As ações de resposta vão falhar neste host: responder indisponível."; for
`binding_mismatch`, the `sensor-responder rebind` hint; for `in_process`, a note that the actions run
without root) and as a badge on the Live Response device picker. The health breakdown shows the check
as "Serviço de resposta (root)". An action that fails this way spends its nonce: request a new one
once the service is back.

## Security model

| Control | What enforces it |
|---|---|
| Who may start | role **responder** or admin, **MFA active on the account** (`mfa_required` otherwise), a **purpose** (8–500 characters, audited and stored with the session), device **active and present** (see "Presence"), at most `terminal.max_concurrent` (2) open sessions per device |
| No second approver | An interactive session cannot wait for another administrator: its JWT lives at most 300 s. The signer no longer requires four eyes for `LiveTerminal` (it did, before any relay existed); the controls in this table replace it (role + MFA + purpose) |
| The action | `LiveTerminal` is created only by the sessions API (`INTERNAL_ONLY`): the generic `POST /api/devices/{id}/actions` refuses it (`use_terminal_sessions`). The signer signs it only with the agent's exact payload (`relayUrl` wss://, a compact JWT, operator `[A-Za-z0-9._@-]{1,64}`, `maxSessionSecs` 30–86400) and the agent binds it to the device through the signed envelope |
| Agent token (JWT) | ES256, `iss=openedr-platform`, `aud=openedr-terminal-agent`, `jti` = session id, `sub` = operator, `exp − iat` = 300 s. Verified twice: by `reverse_terminal` on the host (public key from the site files, `--jwt-alg ES256`) and by the relay (`jti` must be the session in the URL, the session must still be waiting for its agent: one agent connection per session) |
| Operator ticket | ES256, `aud=openedr-terminal-operator`, bound to the session (`sid`) and to the operator (`sub`), 60 s, single use (one operator connection per session; the jti is consumed). Sent in the first WebSocket frame, never in a URL. The relay re-checks the account: same tenant, not disabled, responder+, MFA active |
| Keys | `openedr gen-secrets` prints `OPENEDR_TERMINAL_JWT_KEY` (private, API only, in `.env`) and `OPENEDR_TERMINAL_JWT_PUBLIC_KEY` (relay). The relay cannot mint tokens. The site files carry only the public key (`etc/terminal-jwt.pub`). A malformed key stops the API at start without echoing it |
| Transport | Agent side: TLS anchored on the platform CA (`--ca`) plus the gateway's primary SPKI pin (`--spki-pin`) and, for agents that announce `tls_pins`, every site pin from the signed payload (`relaySpkiPins`, agent contract §17.3), hostname checked, ALPN http/1.1, no WebSocket extension or subprotocol accepted. Browser side: the console origin (Origin checked), `connect-src 'self'` |
| Endpoint separation | nginx publishes `/terminal/agent/` only on the agent port and `/terminal/ws/` only on the console port and sets `X-OpenEDR-Relay-Side`; the relay refuses an endpoint reached from the other side |
| Secrets never shown | the token is redacted (`[redacted]`) in every action view; tokens and tickets are never logged; the signer logs only the name of an invalid field |
| Tenant isolation | every session query is scoped to the caller's tenant (404 for another tenant's session or device) |

## Presence (agent contract §10.3)

A session is created, and the console offers the button, only for a device that is `active` **and
present**: its agent reached for its commands within `OPENEDR_COMMAND_PRESENCE_WINDOW_S` (300 s), by a
command poll or by an open push stream. Both are kept in the narrow table `device_presence` (migration
0020), never in the wide `device` row: `polled_at`, written by the gateway on each `GET …/commands/…`
(15 s granularity), and `stream_seen_at`, written when the push stream opens and refreshed by the gateway's
sweep while it stays open (one statement per worker and minute, only for the rows older than 150 s). The
agent polls every 120 s ±10 % even with the push channel connected, so a live agent is always present. The
API cannot see the gateway's streams: the table is how it knows. The API keeps answering
`last_command_poll_at` = the latest of the two. This replaces the old 2250 s "online" window
(`last_seen_at`, refreshed by status reports and feeds), which let the console open sessions for a record
whose agent no longer fetched anything: the session could only expire as `agent_did_not_connect`.

`GET /api/devices[/{id}]` returns `present`, `presence_reason` and `last_command_poll_at`. The reasons, also
in the `device_offline` error message and on the console:

| `presence_reason` | Meaning |
|---|---|
| `superseded` | the same host enrolled again (reinstall): this record answers 410 `device_superseded` to its old agent and never gets a command again; the console links to the new record |
| `removed` | deregistered (the agent was uninstalled) |
| `revoked` | an operator revoked the device |
| `blocked` | an operator blocked the device |
| `never_polled` | enrolled, but its agent never fetched commands |
| `offline` | no command poll nor push stream for more than 300 s |

### Reinstall vs clone (contract §10)

`machine_id` comes from the client: two VMs cloned from one image share it, and anyone holding an enrollment
token of the tenant can send the `machine_id` of a real host. So an enrollment never closes a record that is
still talking. "Talking" = heard from within `presence_timeout_s` (the console's online window,
`OPENEDR_AGENT_STATUS_INTERVAL_S` × `OPENEDR_AGENT_PRESENCE_FACTOR` = 2250 s by default) by any route
(`device.last_seen_at`: status, feeds, policy, polls) or by the command channel (`device_presence`: poll or
open push stream).

| When `POST /enroll` brings the `machine_id` of an `active` record of the same tenant | What happens |
|---|---|
| the old record is **quiet** (not heard from within the window): a reinstall | the old record becomes `superseded` at once (`superseded_by` = the new one, audit `device.superseded`) |
| the old record is **still talking**: a clone, a forged `machine_id`, or a reinstall seconds after the old agent stopped | both stay `active`; the new record gets `possible_clone_of` (the one heard from last), audit `device.possible_clone` and one MEDIUM platform alert "Possível clone" (`source=platform`, `policy_id=device.possible_clone`) per pair |
| later, a flagged record talks (status report or command poll) and the other one has been **quiet** for the window | **deferred replacement**: the quiet one becomes `superseded` by the talking one (audit `device.superseded` with `deferred: true`); once no other active record of the host is left the hint is cleared (it was a reinstall) |

Neither a clone that keeps running nor a live host whose `machine_id` was forged is ever told `410`. A clone
that is shut down for longer than the window is superseded by the other one at its next poll (as a
reinstall would be): give each clone its own machine-id (`systemd-machine-id-setup`) and a new enrollment.
Enrollments and the deferred replacement of one host are serialised by a PostgreSQL advisory lock on
(tenant, `machine_id`): two enrollments at the same time see each other (the second is flagged), and a poll
never waits on an enrollment (it tries the lock and retries on its next call). A record in a request at that
very moment (row locked) counts as talking.

When a record is superseded, its undelivered actions are cancelled (`device_superseded`, with the new
record's id) and its sessions still waiting for the agent end `failed` with the reason `device_superseded`,
instead of `agent_did_not_connect` five minutes later.

## Roles

| Operation | Role |
|---|---|
| Start a session, get a new ticket (own session, before the operator connected) | responder+, MFA active |
| List and view sessions (`/api/terminal-sessions`, per device) | responder+ |
| End a session | its operator, or an admin |
| Download a transcript | its operator, or an admin |
| Quarantine inventory | analyst+ |
| Isolation, scan, clear threats | responder+ |
| Quarantine restore/delete | responder+; a second, independent admin approves only when the tenant requires it (`policy_settings.require_second_approval`, off by default) |

## Audit and transcript

Audit events (hash-chained, per tenant): `terminal.session.create` (device, hostname, purpose, action),
`action.create` (the LiveTerminal action), `terminal.operator.connect` (ip), `terminal.agent.connect`
(device, ip), `terminal.ticket.issue`, `terminal.session.end` (state, reason, bytes each way,
duration, how the agent was stopped), `terminal.transcript.download` (format).

The transcript (`terminal_transcript`) is the session's evidence, because the agent keeps none (its
own audit ring goes to /dev/null, `terminal_launcher.rs`): every keystroke (`in`), every output byte
(`out`), every resize and the lifecycle events, in order, append-only (the application role has no
UPDATE/DELETE on the table, migration 0011). Rows are written in batches every second; consecutive
frames of one direction are merged up to 64 KiB. Up to 64 MiB per session
(`OPENEDR_TERMINAL_TRANSCRIPT_MAX_BYTES`); beyond it the data is no longer stored (an event says so),
the byte counters go on.

Downloads: `.txt` (what the operator saw, terminal control sequences removed, with a header: session,
device, operator, purpose, times, reason, bytes) and `.jsonl` (one record per row: `seq`, `at`,
`direction`, `text`, `data_b64`). **What is typed at a password prompt is recorded too** (the PTY does
not echo it, but it crosses the relay as input): operators must not type credentials.

## Limits

| Limit | Value | Where |
|---|---|---|
| Time for the agent to pick the session up | 300 s (JWT and action life) | the agent refuses longer tokens |
| Agent picks the session up | with the push channel: at once (the signer's wake, target p95 < 3 s from creation to the agent on the relay); without it: the next command poll | push stream (`docs/features/push.md`), `openedr_action_delivery_seconds{app="LiveTerminal"}` |
| Agent command poll | 120 s idle ceiling with Live Response on (`intervals.command_poll_max_secs` in the site overlay; the agent alone would back off to 300 s ±10 % and could miss the 300 s window); 15 s right after a command; it keeps running with the push stream connected | agentd adaptive poll |
| Operator idleness | 15 min without keystroke or resize; warning 60 s before (`OPENEDR_TERMINAL_IDLE_TIMEOUT_S`, at most 900: the agent ends at 15 min anyway) | relay and agent |
| Session length | 60 min (`OPENEDR_TERMINAL_MAX_SESSION_S`, also `maxSessionSecs` and agentd `terminal.max_duration_secs`); warning 60 s before | relay and agent |
| Operator who never joins | 120 s after the agent connected | relay |
| Sessions per device | 2 (`OPENEDR_TERMINAL_MAX_PER_DEVICE` = agentd `terminal.max_concurrent`) | API and agent |
| Keepalive | the relay pings every 15 s (timeout 30 s); the agent pings every 15 s and gives up after 45 s without a frame | both |
| Frame size | 1 MiB (the agent's own ceiling) | relay |
| Relay | ONE instance (sessions live in its memory); a restart fails every open session (`relay_restarted`) and stops the agents' shells | compose `relay` |

The `OPENEDR_TERMINAL_*` limits are settings with these defaults; to change one, set it in the
`environment` of both the `api` and the `relay` services (the agentd side follows from the site files).

Close reasons: `ended_by_operator`, `ended_by_admin`, `operator_disconnected`, `agent_disconnected`
(the shell exited or the connection dropped), `idle_timeout`, `max_duration`,
`operator_did_not_connect`, `agent_did_not_connect` (the agent never fetched the action in time),
`device_superseded` (the host enrolled again before the agent picked the session up),
`agent_client_did_not_connect` (agentd started the relay client but it never reached the relay:
TLS, pin or token refused on the host), `agent_rejected:<reason>` (agentd refused the action, e.g.
`unavailable` without a `terminal` section; a refusal by the root service comes back with the same typed
reason), `agent_rejected:responder_unavailable` (the action failed with `responder indisponível: …`:
`sensor-responder` stopped or unreachable, see "Privilege"), `action_cancelled`, `agent_protocol_error`,
`relay_restarted`, `relay_stopped`.

## What the agent cannot do (sensor-agentd 6d152ee)

* **The shell is an unrestricted root shell** with the responder (by design, as in the reference): its
  controls are the signed `LiveTerminal`, the relay JWT, the session and duration ceilings, and the
  `sensor-responder.service` unit, which the shell inherits. That unit keeps only what does not get in
  the way of a response shell (`NoNewPrivileges`, `SystemCallFilter=~@obsolete @cpu-emulation`,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET`, `MemoryMax=1G` and
  `TasksMax=512` for the service and all its shells); it does **not** set `ProtectSystem`, `ProtectHome`,
  `PrivateTmp` or a capability bounding set, so the shell can edit /etc, read /home and /root, use `ip`,
  `ss`, `nft`, `strace`. **Without the responder** (`mode="in_process"`, or an agent from before it) the
  shell runs as `sensor-spl` inside agentd's sandbox (`sensor-agentd.service`): `NoNewPrivileges`
  (sudo/su do not work), `ProtectSystem=strict` (read-only except /var/lib/sensor-spl and
  /run/sensor-spl), `ProtectHome`, `PrivateTmp`, no capability, `SystemCallFilter=~@privileged
  @resources`, no netlink (`ss` and `ip` fail), `TasksMax=128`, `MemoryMax=512M` shared with agentd; it
  reads what the groups `adm` and `systemd-journal` can read. The environment says `HOME=/root USER=root`
  in both cases (crate 05 hardcodes it); `id` tells which.
* **No per-session cgroup**: the site files pass `--no-cgroup`, which an agent running the shell inside
  agentd needs (`ProtectControlGroups=true`: the client's mandatory cgroup under /sys/fs/cgroup cannot
  be created there and every session would fail). The responder reads the same `terminal` section, so
  its sessions skip the cgroup too (its unit has `Delegate=yes`, so they could have one). On cancel or
  timeout the launcher kills the session's process group; a process that left it with `setsid` can
  survive (`KillMode=control-group` of the responder's unit ends it when the service stops).
* **No session outcome from the agent**: the action result is only `{sessionId}` at start; the relay's
  transcript and audit are the record.
* **No file transfer in the session** (no get/put): `UploadFile`/`DownloadFile`/`UploadFolder` exist in
  the agent but the platform has no safe upload path yet, so they are not offered.
* **RunCommands is not offered by the console.** The agent runs it only by **name**, from the
  administrator's local allowlist (`run_commands` in `agentd.json`: program, fixed arguments, timeout and
  output ceiling per name; off by default), never a command line; with the responder it runs as root.
  The platform has no catalog of the names each host allows, so `GET /api/response-actions` lists it as
  unavailable (`no_command_catalog`) and the action form does not let it be chosen. The API still
  accepts it (four eyes when the tenant requires a second administrator); an agent whose allowlist is off answers `disabled`, an unknown name
  `not_authorized`.
* **No kill-process, delete-file, update-now or remote-uninstall action** exists in the agent.
* **Present only**: no offline queue; the device must be fetching its commands (see "Presence").
* **Isolation**: the session uses the gateway address and port, so it keeps working on an isolated
  host exactly when the agent's own channel does (the platform must be in `management_cidrs`).

## Response actions on the page

`GET /api/response-actions` lists what the agent accepts, with `available` and a note (RunCommands:
`no_command_catalog`). The payloads follow the agent's own validation, so the platform does not queue what
the agent would refuse: isolation exclusions (IP or CIDR, IPv4 ≥ /16, IPv6 ≥ /48, host bits zero, no
wildcard/loopback/multicast/broadcast/IPv4-mapped), ScanNow (`name` `[A-Za-z0-9_.-]{1,64}`, 1–64
absolute paths, no `..`, ≤ 1024 bytes, no control characters), ThreatClear `correlationId` and
quarantine ids (1–128 printable ASCII), RunCommands ≤ 4 names.

Quarantine inventory (`GET /api/devices/{id}/quarantine?days=90`): the agent has no inventory feed, so
it is derived: `av_events` `clean` (succeeded, with a quarantine id) minus `restore` (succeeded) minus
the platform's succeeded `QuarantineRestore`/`QuarantineDelete` actions (a delete emits no event). A
file purged by the vault itself emits nothing: it stays listed, and a restore or delete of it fails on
the agent (object not found).

## API

| Method and path | Notes |
|---|---|
| `GET /api/live-response/status` | `{configured, mfa_required, user_mfa_enabled, can_start, unavailable_reason: null\|not_configured\|mfa_required\|role, max_session_s, idle_timeout_s, token_ttl_s}` |
| `POST /api/devices/{id}/terminal-sessions` `{purpose}` | 201 `{session, ticket, ws_url}`; 403 `mfa_required`/`forbidden`, 503 `not_configured`, 409 `device_offline` (not present; the message says why)/`invalid_state` (not `active`)/`too_many_sessions`, 400 |
| `POST /api/terminal-sessions/{id}/ticket` | the session's operator, before connecting: `{ticket, ws_url}` |
| `GET /api/terminal-sessions/{id}` | session view (`state`, times, `close_reason`, bytes, `action_id`/`action_state`, `can_end`, `can_download_transcript`) |
| `GET /api/terminal-sessions?device_id=&state=&limit=&offset=`, `GET /api/devices/{id}/terminal-sessions` | newest first |
| `POST /api/terminal-sessions/{id}/end` | operator or admin; idempotent |
| `GET /api/terminal-sessions/{id}/transcript?format=text\|jsonl` | operator or admin; streamed download |
| `GET /api/response-actions`, `GET /api/devices/{id}/quarantine` | see above |

Operator WebSocket (`wss://<console>/terminal/ws/<session>`): first text frame
`{"type":"auth","ticket":…}`; relay → browser text `status` (`waiting_agent`, `connected`),
`warning` (`idle`/`max_duration`, `seconds_left`), `closed` (`reason`), `error` (`code`: `auth_failed`,
`ticket_expired`, `operator_already_connected`, `session_closed`, `session_not_found`, `forbidden`,
`not_configured`); binary `0x01` + output. Browser → relay binary `0x00` + input, `0x02` + rows + cols;
text `{"type":"end"}`. Close codes 4401/4403/4404/4409/4410/4503.

## Operations

* **Enable**: `docker run --rm --network none openedr/backend:<v> python -m openedr.cli gen-secrets`
  and copy the two `OPENEDR_TERMINAL_JWT_*` lines into `.env`; `docker compose up -d api relay nginx`;
  then hosts need the new site files (download the site bundle or use the installer): they add
  `/etc/sensor-spl/terminal-jwt.pub`, the agentd `terminal` section and the 120 s poll ceiling, and
  the agent payload must contain `/opt/sensor-spl/bin/reverse_terminal` (built with the other agent
  binaries). Until a host has the section, its sessions end `agent_rejected:unavailable`.
* **Disable**: empty both variables; the API answers 503 `not_configured` and nothing can mint a
  token (hosts keep the section but no session can be opened).
* **Rotate the key**: new pair in `.env`, restart api and relay, redistribute the site files; hosts
  still holding the old public key end their sessions `agent_client_did_not_connect`.
* **Server certificate rotation**: agents that announce `tls_pins` receive the site pins (current and reserve)
  in each signed `LiveTerminal` payload (`relaySpkiPins`), so promoting the reserve key keeps Live Response
  working (docs/features/self-protection.md). Older agents pin the PRIMARY pin of the site files only (their
  `reverse_terminal` takes one `--spki-pin`): after promoting the reserve key, redistribute the site files.
* **Health and metrics**: relay `/health/ready` (PostgreSQL, `live_response: enabled|disabled`,
  open sessions) and `/metrics` (`openedr_relay_sessions`, `openedr_relay_bytes_total`,
  `openedr_relay_refused_total`, `openedr_relay_sessions_ended_total`), internal network only (the
  observability overlay does not scrape it yet).

## Evidence

* Backend: `backend/tests/test_live_response.py` (tokens, RBAC/MFA/tenant isolation, the exact
  LiveTerminal payload, redaction, relay framing and refusals, idle/API end, sweep, append-only
  transcript, site files, agent-aligned payload rules, quarantine inventory) and
  `backend/tests/test_device_lifecycle.py` (presence, `superseded`, the 410 codes, migration 0018);
  `backend/tests/test_responder_health.py` (the `<responder>` tokens the gateway keeps, the `responder`
  check and its SQL twin, an older agent without the element, the action still created and its
  `responder indisponível` failure shown, the session's `agent_rejected:responder_unavailable`).
* Signer: `signer/tests/actions.rs` (`live_terminal_needs_no_second_operator_but_the_agents_exact_payload`)
  and the database integration test.
* Console: `web/src/pages/response/liveResponse.test.tsx` (including the responder notices and the
  picker badge), `web/src/components/health.test.tsx` and `web/src/pages/devices/devices.test.tsx`.
* Not yet: the e2e scenario below runs agentd alone (the e2e image builds no `sensor-responder`), so a
  real root responder has not been exercised against the platform; built from an agent with the
  responder, that host runs `in_process` (without a `response` section) and shows the warning.
* Real agent: `e2e/scenario.py` (`live_response`): the unmodified agentd runs the signed action, its
  `reverse_terminal` connects through nginx to the relay, `id; echo openedr-lr-ok` runs in its shell,
  and the session, transcript, action, Cancel and audit are checked. The e2e agent image now carries
  `reverse_terminal` too; the older `openedr/sensor-agentd-e2e:6d152ee`
  image has only `sensor-agentd`.
