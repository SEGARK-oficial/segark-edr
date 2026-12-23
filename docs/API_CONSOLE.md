# Console API (`/api`)

Served by the management API behind nginx `:9443`. JSON everywhere; errors are
`{"error": {"code": "<machine code>", "message": "<text>"}}` with a meaningful HTTP status
(400 validation, 401 not authenticated, 403 not allowed, 404 not found **or another tenant's**,
409 state conflict, 429 rate limited, 503 dependency down). Times are ISO-8601 UTC strings
(`2026-10-21T20:33:00.725466Z`) unless a field says "unix seconds". Lists are
`{"items": [...], "next_cursor": "<opaque>" | null}` (cursor lists) or `{"items": [...], "total": n}`
(offset lists, `?limit=&offset=`).

The console API is internal and unversioned. Integrations use the public **API v1** (`/api/v1`, service
account tokens, scopes, idempotency and automation guardrails): see
[features/api-v1.md](features/api-v1.md) and `GET /api/v1/openapi.json`.

## Authentication (`routes_auth.py`)

| Method | Path | Body / query | Response |
|---|---|---|---|
| POST | `/api/auth/login` | `{username, password}` | `{access_token, token_type, expires_in, must_change_password, user}` + httpOnly refresh cookie (path `/api/auth`) |
| POST | `/api/auth/refresh` | header `x-openedr-csrf: 1`, cookie | same as login (rotated). 409 `refresh_superseded` when the presented token was rotated seconds ago (another tab): retry once. A rotated token presented later revokes the session (401) |
| POST | `/api/auth/logout` | header `x-openedr-csrf: 1` | 200 `{}` |
| GET | `/api/auth/me` | | `user` |
| POST | `/api/auth/change-password` | `{current_password, new_password}` | `{"status": "changed"}` (read `/api/auth/me` again) |
| POST | `/api/auth/login` (MFA on) | same | `{mfa_required: true, mfa_token}` — no session yet. The token lives 5 min and works once; a newer password step replaces it |
| POST | `/api/auth/mfa/verify` | `{mfa_token, code}` or `{mfa_token, recovery_code}` | same as login. 401 `invalid_credentials` for a wrong, replayed or out-of-window code, a used token, or while throttled (5 failures). nginx gives it the login budget |
| POST | `/api/auth/mfa/setup` | | `{secret, otpauth_uri}` (pending until activated; calling again replaces it) |
| POST | `/api/auth/mfa/activate` | `{code}` | `{enabled: true, recovery_codes: [10]}` — shown once |
| POST | `/api/auth/mfa/disable` | `{password, code}` | `{enabled: false}`; 400 `invalid_credentials` for a wrong password/code (the session stays valid); 403 when the tenant policy requires MFA for the role |

The access token goes in `Authorization: Bearer …` and lives only in memory (never
localStorage). While `must_change_password` is true every other call answers 403
`password_change_required`; while the tenant policy requires MFA for the user's role and the user has
not enrolled (`/api/auth/me` → `mfa_enrollment_required: true`), every call except `/api/auth/*`
answers 403 `mfa_enrollment_required`. nginx allows 10 logins/min per address (429, HTML page); a throttled
account gets 401 from the API like any failed login. Usernames are `<name>@<tenant slug>`: forms ask
for the name, the server adds the suffix.

`user`: `{id, tenant_id, username, full_name, email, role, is_platform_admin, disabled,
must_change_password, last_login_at, created_at}`. Roles: `viewer < analyst < responder < admin`.

## Administration (`routes_admin.py`)

| Method | Path | Who | Notes |
|---|---|---|---|
| GET/POST | `/api/tenants` | platform admin | POST `{slug, name, admin_username}` → `{tenant, admin, temporary_password}`. 409 `single_tenant` unless `OPENEDR_MULTI_TENANT=true` (experimental): the supported deployment is one stack per company |
| POST | `/api/tenants/{id}/disable` `{reason}` · `/enable` | platform admin | |
| GET/POST | `/api/users` | admin | POST `{username, role, full_name?, email?}` → `{user, temporary_password}` |
| PATCH | `/api/users/{id}` | admin | `{role?, disabled?, full_name?, email?}` |
| POST | `/api/users/{id}/reset-password` | admin | → `{temporary_password}`. Platform administrators only by a platform administrator; never a role above one's own |
| POST | `/api/users/{id}/reset-mfa` | admin | Removes the user's second factor (they enrol again); 409 `invalid_state` if there is none; not for one's own account. Counts as credential issuance for four eyes |
| POST | `/api/tenants/{id}/mfa-policy` `{min_role}` | platform admin | `viewer`…`admin` or `null` (optional); 409 for the platform administrators' tenant (always required). Recorded as an explicit choice (`tenant_setting`) |
| GET | `/api/settings` | analyst | `{settings: [{key, value, default, recommended, choices, explicit, weaker_than_recommended, updated_at, updated_by}], server: {…}}` — the tenant security settings and what the installation fixes (password policy, lockout, session ceiling, reputation, intel, pins, release/content automation, retention). docs/features/settings.md |
| PATCH | `/api/settings` | admin | `{changes?: {key: value}, reset?: [key], reason?}` → same as GET. 400 `reason_required` when a change goes below the recommended value without a reason (10+ characters), `invalid_value`, `unknown_setting`. Audited as `tenant.settings` with old/new values and the reason |
| GET/POST | `/api/enrollment-tokens` | admin | POST `{name, group?, tags?, max_uses?, expires_in_days?, allow_session_reauth?}` → token view + `token` (shown once). `expires_in_days` is capped at the tenant's `enrollment_token_max_days` (default 90) |
| POST | `/api/enrollment-tokens/{id}/revoke` | admin | |
| GET | `/api/site-bundle` | admin | `application/gzip` download |

## Devices and actions (`routes_devices.py`)

| Method | Path | Notes |
|---|---|---|
| GET | `/api/devices?state=&health=&online=&isolation=&os=&group=&agent_version=&tag=&update=&platform=&ring=&q=&user=&include_superseded=&sort=&limit=&offset=` | `device` list, each with `health {state, reasons}`, `open_alerts {count, max_severity}` (docs/features/console.md) and `last_user {display, seen_at, kind}` or null. `q` matches the hostname or the last user; `user` is an account seen logged in on the device (docs/features/device-users.md) |
| GET | `/api/devices/facets` | same filters → `{total, facets: {health, online, state, isolation, os, group, agent_version, tag: [{value, count}]}}` |
| GET | `/api/devices/{id}/users?limit=` | `limit` 1-200 (default 50). `{last_user, os, items: [{name, domain, display, account_id, kind, origin, terminal, session, session_state, source, first_seen_at, last_seen_at, last_logon_at, last_logoff_at}], total, kept, retention_days}`: the accounts seen logged in, most recent first. Never a live session list (docs/features/device-users.md) |
| GET | `/api/devices/{id}/activity?limit=&kind=&cursor=` | viewer. `limit` 1-200 (default 50), `kind` `install_window`\|`authorized_stop`. `{items: [{id, device_id, kind, policy_id, title, observed_at, created_at, source, external_id, event_id, alert_id, details, window?: {state, reason, installer_pid, operation, version, unit, until}, update_in_progress?, stop?: {component, authorized, authorized_by, authorization, authorization_check, device_signature, requested_by_*, sender_comm, via_systemd}}], next_cursor}`, newest first: the agent's lifecycle notices, which are not alerts (docs/features/atividade-do-agente.md) |
| GET | `/api/devices/{id}/containers?days=&limit=&state=isolated&running=` | viewer. `days` 1-30 (default 7), `limit` ≤ 500. `{items: [{container_id, short_id, name, image, runtime, pod, namespace, first_seen, last_seen, running, detections, state, isolation}], window_days, truncated, datalake_available, isolated_count, container_isolation}`: the containers of `container_events` with their network isolation (isolated ones also outside the window; docs/features/container-isolation.md) |
| GET | `/api/devices/{id}/containers/summary?days=` | viewer. `{window_days, seen, running, isolated, pending, detections, last_seen, runtimes, images, image_count, namespaces, pods, truncated, datalake_available, data_incomplete, container_isolation}`: the host's containers at a glance (the overview card; docs/features/container-inventory.md) |
| GET | `/api/containers?days=&q=&device_id=&image=&runtime=&namespace=&state=isolated\|pending\|not_isolated&running=&sort=last_seen\|name\|image\|host&limit=&offset=` | viewer. `days` 1-30 (default 7), `limit` ≤ 500 (default 100); `image=-` = unknown image. `{items: [container + device_id, hostname, device], total, limit, offset, window_days, truncated, datalake_available, data_incomplete, facets: {runtime, namespace, state, running}}`: the fleet's containers, one per (host, container), with their isolation (isolated ones also outside the window; docs/features/container-inventory.md) |
| GET | `/api/container-images?days=&q=&runtime=&sort=containers\|hosts\|detections\|isolated\|last_seen&limit=&offset=` | viewer. `{items: [{image, repository, tag, digest, containers, running, hosts, first_seen, last_seen, isolated, detections, runtimes}], total, limit, offset, unknown, window_days, truncated, datalake_available, data_incomplete}`: per image of the window; the unknown image apart in `unknown` |
| GET | `/api/devices/{id}` | `device` + `status` (last computerStatus), `health` with `checks[]`, `open_alerts`, `cloud_provider`, `instance_id`, `ip_addresses`, `mac_addresses`, `is_server` (agent contract §12.1) |

Every `device` (list and detail) carries `silenced` (bool), `silenced_since`, `silenced_kind` (server|workstation)
and `silence_alert_id` (docs/features/sensor-silenciado.md); a silenced device is not `online`, and its health
`presence` check is `silenced` (bad for a server, warning for a workstation).
| POST | `/api/devices/bulk-update` | admin: `{device_ids, group?, add_tags?, remove_tags?}` → `{updated, matched}` |
| POST | `/api/devices/bulk-actions` | `{device_ids, app_id, kind, payload, reason}` (Isolation, ScanNow, UpdateNow) → `{created: [action], skipped}` |
| PATCH | `/api/devices/{id}` | admin: `{group?, tags?}` |
| POST | `/api/devices/{id}/block` · `/unblock` · `/revoke` | admin |
| POST | `/api/devices/{id}/identity` | admin: `{action: rebaseline\|reset, reason}` → `device` (docs/features/device-identity.md); 409 `invalid_state` without an identity row |
| POST | `/api/devices/{id}/actions` | `{app_id, kind, payload, reason}` → `action` (state `queued`, or `requested` when it needs a second approver) |
| GET | `/api/actions?device_id=&state=&limit=&offset=` · `/api/actions/{id}` | `action` with `events[]`. The list and the detail add `requested_by_name` and `approved_by_name` (the person's name) next to the ids; null for someone who is not a user of the tenant |
| POST | `/api/actions/{id}/approve` · `/cancel` | approve: another admin, not created by the requester; 409 `author_unknown` when the requester's account was deleted (cancel it instead) |
| GET | `/api/actions/{id}/result` | **R3** — see below |

`device`: `{id, hostname, state (active|blocked|deregistered|revoked|superseded), online, present,
presence_reason (superseded|removed|revoked|blocked|never_polled|offline|null), last_command_poll_at, group,
tags, agent_version, arch, os_name, kernel_version, isolation_state (not_isolated|isolation_pending|
isolated|release_pending), isolation_changed_at, enrolled_at, last_seen_at, last_status_at,
possible_clone_of, superseded_by, container_isolation {capability, supported, reason, isolated_count}}`. `present`
gates Live Response (docs/features/live-response.md "Presence").
The detail adds `identity: {proof_of_possession, state (ok|fingerprint_changed|cloned), key_source (enroll|late|null),
key_registered_at, public_key_prefix, last_pop_at, baseline_set_at, baseline_seen_at, changed_seen_at,
state_changed_at, last_pop_failure, last_pop_failure_at, components {machine_id, product_uuid, macs}|null}`.

Action catalog (`app_id`/`kind` → payload): `ISOLATION/Isolation {enabled}`,
`ISOLATION/ContainerIsolation {containerId, enabled, exclusions?, expiresAt?}` (one container's network; Linux agents
that announce `containerIsolation`, 400/409 `container_isolation_unsupported` otherwise; docs/features/container-isolation.md),
`ISOLATION/NetworkBlock {op: block|unblock, ips[1..32], ttlSecs?: 60..2592000 (block only), reason?}` (responder;
only for a host whose `<networkBlock consoleActions>` announces the op with the policy on, 409
`network_block_unavailable` otherwise; the platform fills `reason` from the action reason;
docs/features/bloqueio-de-rede.md §3),
`LiveQuery/LiveQuery {sql, queryId?}`, `AV/ScanNow {…}`, `AV/ThreatClear {…}`,
`AV/QuarantineRestore|QuarantineDelete {quarantineId}` (four eyes when the tenant requires a second
administrator, `policy_settings.require_second_approval`, off by default), `CORE/RunCommands
{commands[]}` (same rule; names from the host's local allowlist only, off by default, as root with
`sensor-responder`; not offered by the console, `GET /api/response-actions` reports it unavailable as
`no_command_catalog`),
`CORE/Cancel {actionId}`; `LiveTerminal/LiveTerminal` only through the Live Response sessions
(docs/features/live-response.md). Payloads follow the agent's own validation (ScanNow name/paths,
isolation exclusion CIDRs, ids). Payload keys are the agent's own (camelCase,
e.g. `queryId`, `correlationId`): snake_case keys are refused with 400. States: `requested, queued, delivered,
accepted, succeeded, failed, rejected, expired, cancelled`. `result` holds the agent's
summary (`result_status`, `result_reason`, `result_message`, `result_data_bytes`, …).

## Policies (`routes_policies.py`) and updates (`routes_updates.py`)

Policy types, server and workstation policies, ordered first-match lists with a base policy, device groups
(`/api/device-groups`), targets, one-administrator publishing with the optional second approval
(`/api/policy-settings`): see
`docs/features/policies.md` (`GET /api/policy-types`, `GET /api/policy-types/scheduled-queries`,
`GET /api/policy-targets`, `GET/POST /api/policies`, `GET/PATCH /api/policies/{id}`,
`POST /api/policies/{id}/versions`, `GET …/versions/{n}/chunks`, `POST …/versions/{n}/publish|approve|reject`,
`PUT /api/policies/{id}/targets`, `POST /api/policies/order`, `POST /api/policies/{id}/archive`,
`GET /api/devices/{id}/effective-policies`). `GET /api/devices/{id}/policy` →
`{effective (per type), announced_kinds, desired: {status, rev, seq, signed_at, error, chunks} | null,
applied: {rev, has_error, rollbacks, last_check}, in_sync}`.
Fleet updates (any role): `GET /api/updates/fleet` → per release ring and platform, what the ring offers and where the
tenant's endpoints stand against it ([fleet-updates.md](features/fleet-updates.md)).

Host controls of the fleet ([politicas-de-controle.md §3.1](features/politicas-de-controle.md)):
`GET /api/disk-encryption/devices?state=&device_type=&os=&q=&limit=&cursor=` (any role) →
`{summary: {total, protected, pending, unprotected, not_supported, not_reported, attention, escrow_missing}, items,
next_cursor}`, the summary counted with the same predicates as `state`; 413 `fleet_too_large` above 20 000 active
devices. Each item's `volumes[]` carries `mount, kind, protection, conversion, percent, escrowed, reason, blocked,
boot_detail`; a system volume held by `boot_config_locate`/`boot_config_unknown` (agent criptografia-disco.md §3.3.1)
puts that token in the item's `reasons` (attention). `GET /api/device-control/devices?days=&q=&category=&device_id=&limit=` (analyst) → the peripherals seen
(`{items: [{key, vid, pid, serial, instance_id, name, category, platforms, hosts, events, blocked, read_only, audit, not_enforced,
allowed, requested, last_result, last_seen, last_device_id, last_hostname, last_user}], from, to, truncated}`) and
`GET /api/device-control/events?days=&device_id=&key=&result=&limit=&cursor=` (analyst), both feeds normalized (`result` empty for a Windows arrival; `layer`, `reason`);
`days` 1 to 31 (400 `range_too_wide`).

Updates (platform admin): `POST /api/updates/packages` (multipart), `GET /api/updates/packages`,
`POST /api/updates/catalog {package_ids}`, `GET /api/updates/catalog`.

## Audit (`routes_audit.py`)

`GET /api/audit?action=&actor_id=&target_id=&from=&to=&limit=&before_id=` (admin; pages by `before_id`; each item
carries `actor_name` when the actor is a user of the tenant, else null) and `GET /api/audit/verify`
(platform administrator) → `{ok, checked, first_bad_id}`. Tags (devices, enrollment tokens) are
`{key: value}` objects.

## Logical delete (`routes_deletion.py`)

Admin only, a `reason` (4–500 characters) on every delete and restore, everything audited
([docs/features/exclusao.md](features/exclusao.md)): `POST /api/{alerts|cases|devices}/{id}/delete {reason}` →
`{state: "deleted", purge_at, revoked, case_deleted}` at once (no second administrator);
`POST /api/{alerts|cases|devices}/bulk-delete {ids, reason}` (1 to 100) → `{deleted, ids, not_found, revoked,
cases_deleted, purge_at}`: the same delete for each, in one transaction (an unknown or already deleted id is reported
in `not_found`, the rest still goes);
`POST /api/{alerts|cases|devices}/{id}/restore {reason}` (within `deleted_retention_days`, else 404);
`GET /api/deleted?kind=alert|case|device&limit&offset`; `GET /api/deletion-settings` → `{retention_days}`. A deleted
detection leaves its case (the case goes with its last detection, and comes back with its restore); a deleted case
frees its detections. A deleted alert, case or device
answers 404 `not_found` everywhere, like an unknown id. Alert views carry `device_deleted` and `case_deleted`.

## Alerts — R3 (`routes_alerts.py`)

Alerts are created by the gateway from the agent's `detections` and `av_events` feeds
(one alert per agent alert id; redeliveries never duplicate).

| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/api/alerts` | `status` (multi, comma), `severity` (multi), `device_id`, `source` (multi: `detection`/`av`/`platform`: raised by the platform itself, e.g. `device.possible_clone`), `threat_source` (multi: `vdl`, `rules`, `hash`, `ml`, `reputation`, `blocklist`, `behavioral`), `category` (multi: `agent_tamper` = "Adulteração do agente", docs/features/sensor-silenciado.md), `q` (title/exe/policy text), `mitre` (ATT&CK v20.1; a revoked id such as `T1562.001` is read as its successor `T1685`: docs/AGENT_FEEDS.md §5.1), `policy_id`, `from`, `to`, `assignee_id`, `limit` (≤200), `cursor` | cursor list of `alert` |
| GET | `/api/alerts/facets` | the same filters | `{total, facets: {severity, status, source, mitre, device, policy, category, threat_source: [{value, count, label?}]}, histogram: {bucket, from, to, items: [{ts, counts}]}}` (docs/features/console.md) |
| GET | `/api/alerts/stats` | `from`, `to` | `{by_severity: {critical: n, …}, by_status: {new: n, …}, open_total}` |
| GET | `/api/alerts/{id}` | | `alert` + `notes[]` (`{id, author, body, created_at}`) + `history[]` (`{actor, change: {field: [from, to] or true}, at}`) + `raw` (the agent's row) + `reputation: {origin: {threat_source, threat_type, rule_id, reputation_score, reputation_origin, engine_generation, scan_type}, silent, sha256, current, entry}` (docs/features/reputation.md) |
| PATCH | `/api/alerts/{id}` | `{status?, assignee_id?, unassign?, resolution?}` (analyst+) | `alert` |
| POST | `/api/alerts/{id}/notes` | `{body}` (analyst+) | `note` |
| POST | `/api/alerts/bulk` | `{ids[] (≤500), status?, resolution?, assignee_id?, unassign?}` (analyst+): at least one of `status`, `assignee_id`, `unassign`; `assignee_id` and `unassign` exclude each other; `resolution` only with `status` (required when it closes); 404 when any id is not of the tenant | `{updated}` (the alerts that actually changed) |

`alert`: `{id, device_id, hostname, device_os (linux|windows), source, external_id, group_key, severity
(critical|high|medium|low|informational|unknown), title, policy_id, category (agent_tamper|null), mitre[], status
(new|in_progress|resolved|false_positive), assignee_id, resolution, first_seen, last_seen,
observed_at, summary: {pid, ppid, exe, parent_exe, cmdline, user, sha256, subject, details,
container_id, threat_name, threat_type, path, threat_source, rule_id, reputation_score,
reputation_origin, engine_generation, scan_type, process_guid, parent_guid, process_start, parent_cmdline,
euid, euser, gid, loginuid, login_user, session_id, tty, target_kind, target_path, target_address,
target_port, context_source}, event_id}`. Closing statuses (`resolved`, `false_positive`) need
`resolution`. Silent detections (reputation ≥ 70) never become alerts.

**Agent tampering** (docs/features/sensor-silenciado.md): `category` is `agent_tamper` for `SENSOR-SILENCED`
(raised by the platform, `source=platform`), `SENSOR-STOPPING`, `SENSOR-DOWN`, `SENSOR-SELF-HEALED`,
`SENSOR-SELF-HEAL-FAILED` and every `SENSOR-TAMPER-*`. The anti-tamper agent (agent contract §18.6) adds to
`summary`: `authorized` (`true`/`false`, `""` from older agents), `authorized_by` (token|installer|none),
`authorization`, `authorization_note`, `authorization_check` (platform_token|platform_update|unverified, authorized
stops only), `device_signature` (verified|invalid|key_mismatch|no_registered_key|absent), `component`,
`tamper_category`, `tamper_operation`, `tamper_target`, `tamper_via` and `requested_by_{uid,user,loginuid,session,
tty,pid,comm,exe,cmdline,source,age_ms}`.
`SENSOR-SILENCED` carries `hostname`, `device_kind` (server|workstation), `silence_state`
(silenced|returned|closed), `silenced_since`, `threshold_s`, `last_seen_at`, `last_command_poll_at`,
`push_stream_closed_at`, `returned_at`, `silence_duration_s`, `device_state` (when it left `active`), `outcome`
(returned_clean|tamper_reported|device_removed), `tamper_reported` and `reported[]` (`{id, policy_id, title,
severity, observed_at, authorized, component, requested_by_user, requested_by_uid, evidence}`: what the agent
reported on return). The conclusion adds a note (author `null`: the platform) and a history entry
(`actor: "system:sensor-silenced"`); an automatic resolution is audited `alert.auto_resolve`.

### Sensor silenced settings (`routes_silence.py`)

| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/api/settings/sensor-silence` | (any role) | `{enabled, server_after_s, workstation_after_s, server_severity: "high", workstation_severity, overrides: {server_after_s, workstation_after_s, workstation_severity}, defaults: {…}}` |
| PUT | `/api/settings/sensor-silence` | `{enabled, server_after_s?, workstation_after_s?, workstation_severity?}` (admin; 120 s to 7 days; severity critical/high/medium/low; `null` = platform default) | the same view; audited `tenant.sensor_silence` |

**Detection context** (agent contract `docs/contratos/deteccao-contexto.md` in the agent repository, data lake
0008): `GET /api/alerts/{id}` adds `context: {source, process: {guid, pid, ppid, exe, cmdline, start,
sha256}, parent: {guid, pid, exe, cmdline, user}, lineage: [{guid?, pid?, ppid?, exe?, cmdline?, uid?, user?,
euid?, start?, user_sid?, integrity?}] ([0] = the process, [1] = its parent, … up to 32), user: {uid, user,
euid, euser, gid, loginuid, login_user, session_id, tty, user_sid, integrity, elevated, elevation_type}, target: {kind (file|mount|network|process), path, address, port} |
null, container: {id, image, name, pod, namespace} | null}`. `source` is `engine` (snapshotted by the
agent's engine when the detection fired), `proc`, `partial`, or `legacy` (an agent without the context: the
block is built from `pid`, `exe`, `cmdline`, `parent_exe`, `user`, and `lineage` is empty). An invalid
`lineage` column is ignored, never an error. The list (`GET /api/alerts`) carries the flat columns only.
Windows agent: the guid is `win:<pid>:<CreateTime FILETIME>`; `user_sid`, `integrity`
(untrusted|low|medium|high|system|protected), `elevated` (`true`/`false`) and `elevation_type`
(default|full|limited) fill the user block. AV events (`av_events`: AMSI, on-demand scan) get the same
`context` when the agent sent one (`process_guid`, `lineage` or `target_kind`): AMSI names its caller; a scan
has no actor, only the scanned file as the target.
Antimalware detections name the file in `summary.path`: `target_path`, else `subject`, else `exe` (older
agents put the file in `exe`; newer ones put the process that opened it there).

## File reputation — W3.7 (`routes_reputation.py`)

Block and allow lists of file hashes and the verdict of the agents' cloud lookup; full description in
`docs/features/reputation.md`.

| Method | Path | Who | Body / query | Response |
|---|---|---|---|---|
| GET | `/api/reputation/hashes` | analyst+ | `list` (`block`/`allow`), `state` (csv of `active`, `pending_approval`, `rejected`, `removed`; default the first two; empty = all), `q` (name, comment or hash prefix), `limit` (≤200), `cursor` | `{items: [entry], next_cursor, counts: {block, allow, pending}}` |
| POST | `/api/reputation/hashes` | admin | `{sha256, list, score?, name?, comment, expires_at?}` | 201 `entry` + `devices_changed`, `approval_required`. Block (0–19, default 0): active at once. Allow (70–100, default 100): `pending_approval`. 409 `conflict` (already listed), 409 `allowed_by_policy` (an exclusions policy allows it) |
| PATCH | `/api/reputation/hashes/{id}` | admin | `{name?, comment?, score?, expires_at?}` | `entry` + `devices_changed`. 409 `invalid_state` (not live, or a pending entry edited by someone else), `expired`, `approval_required` (widening an approved allow) |
| DELETE | `/api/reputation/hashes/{id}` | admin | | `entry` (`removed`) + `devices_changed` |
| POST | `/api/reputation/hashes/{id}/approve` | admin, independent of the author | | `entry`; 403 `four_eyes`; 409 `invalid_state`, `expired`, `author_unknown` |
| POST | `/api/reputation/hashes/{id}/reject` | admin | `{reason?}` | `entry` (`rejected`) |
| GET | `/api/reputation/verdict` | analyst+ | `sha256` | `{sha256, enabled, verdict: {status, score, name, category, suppression, ttl, source (hash_list/fleet/none), band, first_seen, last_seen, prevalence}, band, entry, entries[], policy_allow: [{id, name}], alerts[] (≤ 50), alert_total, silenced: {available, silent, voided, items[] (≤ 20)}}`; audited `reputation.verdict_read` |
| GET | `/api/reputation/silenced` | analyst+ | `days` (1–90, default 7) | `{available, days, silent, voided, files, devices}`: engine detections the cloud silenced or voided on the tenant's agents |

`entry`: `{id, sha256, list, score, band, name, comment, state, effective, expired, expires_at,
created_by: {id, username}, created_at, updated_at, approved_by, approved_at, rejected_by, rejected_at,
reject_reason, removed_by, removed_at, scope, scope_target, scope_hostname, policy_allow, quarantine_id,
source_device_id}` (the last six since "Restaurar e permitir", `docs/features/quarentena.md`; `POST
/api/devices/{id}/quarantine/{quarantine_id}/allow`, responder, `{scope, expires_at?, reason}`, audited
`quarantine.allow`). Changes are audited `reputation.hash_add|hash_update|
hash_remove|hash_approve|hash_reject` (and `hash_expire`, actor system).

## Motor comportamental em modo sombra (`routes_behavior.py`)

Observações do motor comportamental do agente (`av_events` `behavior_observation`, nunca alerta); descrição completa
em `docs/features/motor-comportamental.md`. Com o Data Lake fora: `available: false`.

| Method | Path | Who | Body / query | Response |
|---|---|---|---|---|
| GET | `/api/devices/{id}/behavior` | analyst+ | `days` (1–90, padrão 7), `rule_id` (`OEDR-BHV-NNNN`), `limit` (≤ 200) | `{notice, days, since, until, engine (<behavior/> do status ou null), available, counts: [por regra], items: [observação com chain]}` |
| GET | `/api/behavior/observations/counts` | analyst+ | `days` ou `since`/`until` (≤ 90 dias), `device_id`, `rule_id`, `by` (`rule`/`device`) | `{notice, since, until, by, available, items: [{rule_id, rule_title, rule_version, severity, confidence, mitre_primary, observations, devices, first_seen, last_seen, device_id?, hostname?}], total}` |
| POST | `/api/policies/{id}/behavior/promotion/generate` | admin | `{platform?, days?, until?, pack?, laboratory?[], reviews?}` | o `sombra.json` calculado pela plataforma a partir das observações em sombra dos dispositivos da política (mesmo formato do `medir.py`); não grava (`policy/shadow_measure.py`) |
| POST | `/api/policies/{id}/behavior/promotion/preview` | admin | `{report (o sombra.json do medir.py ou o gerado), accepted?}` | evidência e conferências por regra e, com `accepted`, o diff da nova versão; não grava (`routes_behavior_policy.py`) |
| POST | `/api/policies/{id}/behavior/promotion` | admin | `{report, sha256, base_version, accepted, refusals, note, confirm: true}` | 201 versão em rascunho com as aceitas em alerta; auditado `policy.behavior_promotion` |
| GET | `/api/policies/{id}/behavior/response` | analyst+ | — | trava, dry-run, teto e permissões publicados, e o portão de resposta de cada dispositivo da política |

## Search and investigation — R3 (`routes_search.py`)

All reads are scoped to the caller's tenant **inside ClickHouse** as well as in SQL: the API reads
through the tenant's own ClickHouse user, whose tenant is pinned (no SQL text or setting can change
it). A slow or unreachable data lake answers 503 `datalake_busy`/`datalake_unavailable` with
`Retry-After: 5`. Every read below is audited (`search.*`, `alert.read`, `action.result_read`).
Time range: `from`/`to` (ISO), default last 24 h, at most 31 days.

| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/api/search/schema` | | `{feeds: {<feed>: {typed: bool, fields: [{name, type}]}}}` |
| POST | `/api/search/events` | `{feed?, device_id?, from?, to?, filters?: [{field, op, value}], text?, limit? (≤500), cursor?}` (analyst+; the first page of each query is audited) | `{items: [event], next_cursor, took_ms}` |
| POST | `/api/search/export` | same body as `/search/events` | NDJSON, all pages up to 10 000 rows, `X-OpenEDR-Truncated`; audited |
| GET | `/api/search/ioc` | `type` (`ip`, `domain`, `sha256`, `path`, `user`), `value`, `from`, `to` (≤ 366 days) (analyst+, audited) | `{hits: [{device_id, hostname, feed, hits, first_seen, last_seen}]}` |
| GET | `/api/events/{event_id}/related` | `window_s` (≤3600, default 600) | `{event, related: [event], scopes}` around the event on the same device: by `process_guid` where the row names its process, by pid otherwise (file, network and DNS rows carry the guid only from an agent that sends it there). Each item says which in `related_by` (`guid`, `pid`, `device`) |
| GET | `/api/devices/{id}/process-tree` | `guid` or `pid`, `at`, `alert_id` (analyst+) | `{key, process, ancestors: [event] (nearest parent first), children: [event], lineage}`; fields under `columns`. With `guid` (`<boot>:<pid>:<start_ticks>`, Windows `win:<pid>:<CreateTime>`) the tree is exact (Windows exit and image-load rows of the same guid are skipped): ancestors by `parent_guid`, children by `parent_guid = guid`; with `pid` it is the nearest earlier exec of that pid (older agents; a reused pid can mislead). `alert_id` (an alert of this device) returns its `context.lineage` as `lineage`, the primary ancestry (long-lived ancestors predate the telemetry) |
| POST | `/api/alerts/{id}/incident-story/snapshot` | `{case_id, note?}` + the same bounds as query parameters (analyst+) | Attaches the story, built on the server, to a case of the tenant as versioned evidence (`segark.incident-story/1`, command-line secrets masked): `{case_id, note_id, attachment: {id, filename, media_type, size, sha256}, schema, nodes, secrets_masked}`. 404 unknown alert or case, 409 `no_process_guid` / `case_closed` / `evidence_quota`, 413 `evidence_too_large` |
| GET | `/api/alerts/{id}/incident-story` | `ancestors` (0-32, default 16), `depth` (0-8, 4), `nodes` (1-500, 150), `window_h` (1-72, 6), `items` (1-100, 20), `prevalence_days` (1-90, 30) (analyst+, audited `search.incident_story`) | História do incidente from the detection's actor (`process_guid` of its context; 409 `no_process_guid` for older agents): `{device_id, hostname, alert: {id, title, severity, confidence, status, observed_at, event_id, chain}, root, found, window, prevalence_window, limits, truncated: {ancestors, nodes, depth, items, siblings}, siblings: {shown, omitted, per_parent, max}, tree: {has_more_than_path, off_path, reason}, nodes: [node]}`; `node.relation` is `root`, `ancestor`, `descendant` or `sibling` (another child of an ancestor, one level), `node.children_total` the children the story knows of (null: unknown); `tree.reason` (`no_other_processes`, `process_telemetry_off`, `guid_missing`, `root_from_lineage`, `limits`) only when nothing is off the chain. See [historia-do-incidente.md](features/historia-do-incidente.md) |
| GET | `/api/devices/{id}/incident-story` | `guid` (required), `at`, `alert_id` (an alert of this device: its lineage completes the ancestry), same bounds (analyst+, audited) | the same answer from any process of the device (`alert` is that alert or null) |
| GET | `/api/devices/{id}/timeline` | `from`, `to`, `bucket` (`5m`,`1h`,`1d`) | `{buckets: [{ts, feed, count}]}` |
| GET | `/api/actions/{id}/result` | (analyst+) | `{state, available: false}` until the agent's `action_result` row arrives; then `{state, available: true, status, reason, message, started_at, finished_at, data_truncated, live_query: {columns: [{name, type}], rows: [[…]], row_count} or null, data: <object> or null}` |
| GET | `/api/dashboard` | `days` (1, 7, 30; default 7) | `{devices: {total, online, isolated, by_state, health}, alerts: {open_by_severity, open_total, trend, top_mitre, top_devices, recent}, days, ingest_24h: [{feed, rows}], ingest_error: null or code, ai: {approvals, containments_to_authorize, agents_high_risk} or null (not an analyst, or not measured; `docs/features/visao-geral-ia.md`), generated_at}`; the data lake being down only empties `ingest_24h` (R4-07) |

`filters[].op`: `eq`, `neq`, `contains`, `prefix`, `in` (value is a list), `gt`, `lt`, `exists` (no value),
`cidr` (text fields: an IPv4 network of at least /8 or IPv6 of at least /16, e.g. `203.0.113.0/24`; host bits are
cleared, a bare address is a /32 or /128; rows whose value is not an address simply do not match).
Field names come from `/api/search/schema`; for feeds without a typed table any column key of
the agent's row is accepted (`[A-Za-z0-9_.-]{1,64}`).

`event`: `{event_id, feed, device_id, hostname, observed_at, received_at, time_flag,
columns: {<field>: <string>}}`.

### Saved searches and the data lake catalog (`routes_saved_searches.py`)

The data lake (history kept by the platform) is not Live Discover (asks the online agents now): see
[busca-no-data-lake.md](features/busca-no-data-lake.md). A saved search belongs to its owner; `visibility`
`private` (the owner only) or `tenant` (everyone in the organisation reads and runs it). Someone else's private
search, or another tenant's, is a 404. Changes are audited `saved_search.create|update|delete` (filter fields and
operators, never their values); a run is audited like any search (`search.events` / `search.ioc`, with
`saved_search_id`).

| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/api/saved-searches` | `scope` (`all` default, `mine`, `tenant`), `q` (name/description), `tag`, `kind` (`events`, `ioc`), `limit` (≤200, 50), `offset` (any role) | `{items: [saved], total}`, newest change first |
| POST | `/api/saved-searches` | `{name (3-120), description? (≤1000), visibility?, definition, tags? (≤10, 1-32 chars)}` (analyst+; at most 200 per person) | 201 `saved`; 400 `invalid_definition`, 404 a device of another tenant, 409 `name_taken` (one name per owner, any case) / `too_many` |
| GET | `/api/saved-searches/{id}` | (any role) | `saved` |
| PATCH | `/api/saved-searches/{id}` | any of the create fields (analyst+, the owner or an administrator) | `saved`; 403 for someone else's shared search |
| DELETE | `/api/saved-searches/{id}` | (analyst+, the owner or an administrator) | 204 |
| POST | `/api/saved-searches/{id}/run` | `{cursor?, limit?}` (analyst+) | `{kind: "events", items: [event], next_cursor, took_ms}` or `{kind: "ioc", hits}`; a relative window is resolved now; the first page sets `last_run_at` and `run_count` |
| GET | `/api/datalake/library` | (any role) | `{engine: "datalake", default_range: "7d", categories: [{id, label}], searches: [entry]}` |
| POST | `/api/datalake/library/{id}/resolve` | `{values: {<param>: <text>}, range?: "1h"…"30d"}` | `{definition, live_discover: {id, sistema, vars} or null}`; 400 `invalid_parameter`, 404 unknown entry |

`saved`: `{id, name, description, visibility, kind, definition, tags, owner_id, owner_name, created_at, updated_at,
last_run_at, run_count, can_edit}`.

`definition` (validated with the rules of `/search/events`, at most 16 KiB):
`{kind: "events", feed?, device_id?, filters?: [{field, op, value}] (≤20), text?, range?, limit? (≤500, 100),
columns? (≤12 fields of the feed)}` or `{kind: "ioc", ioc: {type, value}, range?}`. `range` is relative
`{preset: "1h"|"6h"|"24h"|"7d"|"30d"}` (default `24h`, `7d` for an indicator) or absolute `{preset: "custom", from,
to?}` (ISO with a zone, ≤31 days). Results are always newest first.

`entry` (catalog, `openedr/data/datalake_library.json`): `{id, engine: "datalake", category, title, description,
mitre, params: [{name, label, type, required, example}], definition (values may hold "{{param}}"), live_discover?:
{id, vars, sistema}}`. Parameter types: `ip`, `cidr`, `sha256`, `domain`, `user`, `process`, `path`, `text`, `guid`,
`port`, `image`, `container`.

### Hunting com SQL (`routes_hunt.py`)

Free ClickHouse SQL over the hunting views (`process`, `file`, `network`, `dns`, `auth`, `detection`, `av`, `fim`,
`events`), run as the tenant's pinned hunter (`<db>_h_<hex>`, a role that reads only those views) after ClickHouse's
own `EXPLAIN AST` of the query passed the checks, with the window as query settings; 503 `hunting_unavailable` when
the server has no per-tenant hunters (owner credentials) or a hunter fails its self-check. See
[hunting-sql.md](features/hunting-sql.md) for the security model, the views and the variables. Errors keep the
usual shape, with `detail: {line, column, token?}` (1-based, in the SQL as sent) on SQL errors.

| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/api/hunt/schema` | (any role) | `{dialect: "clickhouse", views: [{name, title, description, columns: [{name, type, description, example}]}], functions_hint, variable_types, limits: {max_rows: 10000, default_rows, max_window_days: 31, default_window_hours, timeout_s: 30, max_sql_bytes: 32768, max_active_runs: 3, result_ttl_hours: 24}}` |
| POST | `/api/hunt/validate` | `{sql, variables?: [{name, type}]}` (analyst+) | `{ok: true, variables_found: ["Device", …], views: ["process"]}`; 422 `sql_invalid` / `sql_too_large` / `variable_invalid` with `detail`. Runs the validator, then ClickHouse's `EXPLAIN AST`; an undeclared variable validates as text |
| POST | `/api/hunt/runs` | `{sql, variables?: [{name, type, value}], from?, to?, limit? (1-10000, 1000), query_ref?: "system:<id>" \| "saved:<uuid>", name?}` (analyst+) | 202 `{id, status: "running"}`; 422 `sql_invalid`, `variable_unknown`, `variable_required`, `variable_invalid`, `invalid_window` (ISO 8601, `from` < `to`, ≤ 31 days; default the last 24 h), `live_query` (a Live Discover reference: run it through `/api/live-discover/runs`); 429 `too_many_runs` (3 active per user), `too_many_runs_tenant` (6 per tenant), `rate_limited` (30 per minute per user, `Retry-After`), `result_quota` (512 MiB of stored rows per tenant in 24 h); 404 unknown reference; 503 `hunting_unavailable`. With `query_ref` the reference's variable types and defaults win; a SQL different from the reference's is recorded with `ref_matches: false` and named `<title> (modificada)` |
| GET | `/api/hunt/runs/{id}` | `offset` (0), `limit` (1-5000, 500) (analyst+; the author or an administrator) | `run` |
| DELETE | `/api/hunt/runs/{id}` | (analyst+; the author or an administrator) | `{id, status: "cancelled"}` (`KILL QUERY` by `query_id`; a finished run keeps its status) |
| GET | `/api/hunt/runs/{id}/export.csv` | (analyst+) | CSV of every stored row (formula cells neutralised as in Live Discover), `X-OpenEDR-Rows`, `X-OpenEDR-Truncated`; 409 `not_ready` while running or after the rows expired; audited `hunt.export` |
| GET | `/api/hunt/library` | `source` (`all`, `datalake`, `live`), `os` (`linux`, `windows`), `category`, `q` (any role) | `{categories: [{id, title, description, icon, count: {datalake, live}}], queries: [query]}`; `category=recent` lists what this user ran last (data lake runs of 30 days and Live Discover runs), `custom` every saved query |
| POST | `/api/hunt/queries` | `{title, description?, category?, source: "datalake" \| "live", os? (live: required), sql, variables?, default_range? ("15m","1h","24h","7d","30d"), visibility?: "private" \| "tenant", mitre?}` (analyst+; `tenant` needs admin) | 201 `query`; 422 as `/validate` (data lake) or as Live Discover's lint (live); 409 `name_taken` |
| GET | `/api/hunt/queries/{id}` | (any role; another user's private query is a 404) | `query` |
| PATCH | `/api/hunt/queries/{id}` | any create field (analyst+: the author; admin: any, also private ones) | `query`; 403 sharing without admin |
| DELETE | `/api/hunt/queries/{id}` | (the author or an administrator) | 204 |

`run`: `{id, name, query_ref, status: "running"|"done"|"error"|"cancelled", progress: {read_rows, read_bytes,
elapsed_ms, total_rows_approx?}, columns: [{name, type}], rows: [[…]], row_count, offset, limit, truncated, expired,
error: null or {code, message, detail?}, started_at, finished_at, sql, sql_sha256, variables, views, from, to,
time_column: "time" or null}`. While running, `progress` comes from ClickHouse's `system.processes`; rows are kept
24 h (`expired: true` afterwards). Error codes of a run: `sql_invalid`, `query_failed`, `timeout`, `memory_limit`,
`access_denied`, `too_much_data`, `quota_exceeded`, `busy`, `datalake_unavailable`, `hunting_unavailable`,
`interrupted`, `internal_error`; messages are Portuguese and never carry database names or the views' own SQL.
`run` also has `ref_matches` (null without `query_ref`).

`query`: `{ref, source, os, category, title, description, mitre, sql, variables, default_range, owner, visibility:
"system"|"private"|"tenant", editable, last_run_at}` (+ `id`, `created_at`, `updated_at` for saved ones,
`live_category` for Live Discover ones). Data lake variables: `{name, type (string|int|float|datetime|ip|sha256|
list_string), label, default, description, required}`; Live Discover variables keep their own shape. Audited:
`hunt.run.start` (at creation, with the SQL text), `hunt.run` (at the end of each run: sql sha256, name,
`ref_matches`, variables, window, rows, bytes, duration, status), `hunt.export`,
`hunt.query.create|update|delete`. The saved queries of Live Discover (`/api/live-discover/queries`) are the
`source: "live"` rows the user may see; one saved there by a non-admin is `private` (only an administrator shares),
and names are unique per owner. Saved Live Discover queries now also return `visibility`.
