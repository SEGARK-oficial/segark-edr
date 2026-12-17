# Architecture

## Deployment model: one stack per company

Each customer company gets its own stack: its own PostgreSQL and ClickHouse, its own signer keys
(the agents of one company cannot be commanded with another company's keys), its own TLS/PKI and
SPKI pins, its own secrets, backups and upgrade window. `openedr bootstrap` creates that company's
tenant and its first administrator; with `OPENEDR_MULTI_TENANT=false` (the default) the API refuses
to create other tenants.

The code keeps tenant isolation everywhere (every row has a `tenant_id`, every query filters it,
ClickHouse enforces it with a row policy) as defence in depth and as the base of an *experimental*
multi-tenant mode (`OPENEDR_MULTI_TENANT=true`), exercised by the test suite and the real-agent e2e
but not supported for production yet.

## Components and trust boundaries

```
 sensor-agentd ──TLS──► nginx :8443 ──► agent-gateway ──► PostgreSQL  (role openedr_app)
   (SPKI-pinned)        (agent routes,      │             (identity, sessions, actions, policy)
                         /sus, /pkg)        └───────────► ClickHouse  (user openedr_ingest: INSERT events)

 analyst browser ─TLS─► nginx :9443 ──► web (static SPA)
                                   └──► management API (/api) ──► PostgreSQL (role openedr_app)
                                                              └──► ClickHouse (user openedr_reader,
                                                                    tenant row policy)
 signer (no socket, only private keys) ◄── LISTEN/NOTIFY ── PostgreSQL (role openedr_signer:
     signs action envelopes, policy manifests,                 column-level UPDATE of signatures only)
     the SUS catalog; self-verifies with the agent's code
     ── NOTIFY openedr_device_wake ──► PostgreSQL ──► agent-gateway (one LISTEN per worker) ──► the
        device's push stream (SSE, "fetch now"; never a command: docs/features/push.md)

 release-sync (one instance, lease row) ──HTTPS──► GitHub Releases / HTTPS index  (read-only token,
     verifies release.json.sig + every payload,        only in this container; public keys only)
     writes the packages volume ──► PostgreSQL (role openedr_app: agent_release, audit)
```

* **Service routing.** nginx re-resolves the service names (Docker DNS, 2 s) instead of pinning the
  address it saw at startup, and marks every request with the intended service
  (`X-OpenEDR-Service`); a request that reaches the other service after a restart is refused with 503
  (retried by agents and the console), never served.
* **Two nginx servers, no shared routes.** The agent server publishes `/enroll`, `/devices/…`,
  `/policy/chunks/…`, `/sus/catalog.json`, `/sus/agent/<arch>/catalog.json`, `/pkg/…`, `/install/…` and
  `/terminal/agent/…`, and answers
  404 to everything else. The console server publishes the SPA and
  `/api/…`. nginx overwrites `X-Forwarded-For` with the peer address; the backend trusts that header
  only from the configured proxy network (`OPENEDR_TRUSTED_PROXIES`). There is no "internal
  gateway" header.
* **Networks.** PostgreSQL and ClickHouse sit on an `internal` Docker network with no published
  ports. Only nginx publishes ports; the console port binds to `127.0.0.1` unless the operator opts
  in.
* **Processes.** gateway and API are separate containers built from one image, run as UID 10001 on
  a read-only root filesystem with all capabilities dropped.
* **Push channel** (W4.4, `docs/features/push.md`). `GET /devices/{id}/push` is a long-lived SSE stream
  (nginx: its own location and `limit_req`, unbuffered, 120 s read timeout) that only tells the agent to
  poll now (`wake commands`) or sync its policy (`wake policy`). Each gateway worker holds its streams in
  memory (one per device, at most 2000) and one PostgreSQL `LISTEN openedr_device_wake` connection; the
  signer notifies after it commits a signed envelope or a manifest with new content. Commands still come
  only through the signed poll, which keeps running every 120 s.

### High availability

`deploy/ha/compose.ha.yml` (one Docker host) runs several gateway and api containers. They hold no
state outside the stores; the access tokens are HS256 and the sessions, login throttles and audit
locks live in PostgreSQL, so any replica serves any request. nginx balances over every address the
service name resolves to, re-resolving every 2 s. PostgreSQL gets a streaming hot standby. Every
client lists both nodes with `target_session_attrs=read-write`, so after a scripted promotion
(`ha/pg-failover.sh`) it reconnects to whichever node accepts writes. TCP timeouts in the URLs turn
a silent primary into an error within ~10 s. Feed batches stay exactly-once across these failovers:
the agent re-sends the same sealed batch, ClickHouse collapses it on the deterministic `event_id`,
and the ledger keeps one row per `(device, batchId, body)`. ClickHouse, nginx and the signer stay
single instances. Measured RTO/RPO and the procedures are in `docs/OPERATIONS.md`, "High
availability and failover".

## Agent identity (contract §1–§4)

| Step | Implementation |
|---|---|
| Enrollment token | Random `oet_…` value shown once; stored as SHA-256; tenant, group, tags, expiry, `max_uses`, revocation. |
| `POST /enroll` | Validates every optional field of the contract (tags ≤ 32, key regex, printable values), applies group (token > body > `default`) and tags (token wins), flags possible clones by `machine_id`, never reuses an identity from a non-secret identifier. Returns `device_id`, `tenant_id`, `session_bearer`, `expires_in`. |
| Session bearer | Opaque `oas_…` value, SHA-256 stored, generation counter. |
| `POST /devices/{id}/session` | Bearer of the newest generation (even expired, within `agent_session_refresh_grace_s`) **or** `registration_token` in the body without `Authorization` (§1.2). Rotates and revokes the previous bearer. If the response of a refresh was lost, the previous bearer is accepted **once** while the newest has never been used. Re-authentication by token is off by default and allowed only for the token that enrolled this device. For a device that is not `active` (superseded, deregistered, revoked) it answers the same **410** + `code` as every route to the device's own bearer (current or historical) and 401 to any other: this is where the agent sends its one confirmation of a 410, about 60 s after the first (contract §10.2). Nothing is renewed. A device with a registered key must also carry `pop`, the proof of possession of its Ed25519 key (401 `pop_*` otherwise; `410 cloned` to the copy of a cloned image): docs/features/device-identity.md. |
| Reinstall vs clone | Same `machine_id` in the same tenant (contract §10; the value comes from the client). An `active` record of the host that is **quiet** (not heard from within `presence_timeout_s`, 2250 s: no request, no poll, no open push stream) becomes `superseded` (`superseded_by` the new one, hidden from lists): its sessions are revoked, its undelivered actions cancelled and its waiting Live Response sessions failed. One that is **still talking** (a clone, a forged `machine_id`) is never closed at enrollment: both stay `active`, the new one gets `possible_clone_of`, an audit `device.possible_clone` and a platform alert. **Deferred replacement:** when a flagged record talks (status or command poll) and the other one has been quiet for the window, the other one is superseded then (a reinstall seconds after the old agent stopped), and the hint is cleared. A PostgreSQL advisory lock per (tenant, `machine_id`) serialises enrollments of one host (and is tried, never waited for, by the deferred replacement). Migration 0018: per host, the record heard from last is kept and the others are superseded only after a day without contact (live ones stay active, the keeper flagged). docs/features/live-response.md "Reinstall vs clone". |
| `POST /devices/{id}/deregister` | Marks the device `deregistered`, revokes sessions; a repeat (or a superseded/revoked device) answers 410 `{"code": …}`. |
| Status codes | 401 for unknown/expired/revoked credentials or a disabled tenant; 403 only for a device an operator blocked or a refused enrollment token; **410** `{"code":"device_superseded"\|"device_removed"\|"device_revoked"}` (+ `Retry-After: 86400`) on every agent route of a device that is gone, answered **only** to a bearer that is (or was) a credential of that very device (also on routes this platform does not have): the agent stops and exits 54. Any other bearer, or none, gets the same 401 whether the device id is live, gone or unknown, on every route and on the session refresh: the answer never tells a stranger whether a device exists. A device whose row was deleted (its sessions with it) gets the 401 too. |
| Presence | `device_presence` (migration 0020), a narrow table out of the wide `device` row: `polled_at` (command poll) and `stream_seen_at` (push stream, marked at open and refreshed by the gateway's sweep in one statement per worker and cycle, only for the rows that are due). "Present" = either within 300 s; Live Response needs it (docs/features/live-response.md, docs/features/push.md). The API's `last_command_poll_at` is the latest of the two. |
| `GET /devices/{id}/push` | Push channel (contract §9): SSE `ping`/`wake`, the same 401/403/410 as every route, 503 + `Retry-After: 120` when the worker is full (docs/features/push.md). |

## Telemetry path (contract §6–§7)

1. Body limit (4 MiB), bearer, `X-Device-Id` = path, `X-Tenant-Id` = credential tenant. The status
   XML is parsed only after the bearer is verified.
2. Inflate zlib/gzip with a hard limit; `X-Uncompressed-Length` must match; `X-Batch-Id` must match `batchId`.
3. Items are validated one by one. A malformed item is kept in the `_invalid` feed with the reason;
   the rest of the batch is never dropped.
4. Rows get a deterministic `event_id`: `sha256(device|batch|body|index)`, or the item's own id
   (`alert_id` for `detections`, `event_id` for `av_events`/`av_scans`) so a re-sent alert maps to
   the same row.
5. The agent's timestamp is kept in `observed_raw`; `observed_at` (partition and TTL key) is clamped
   to `[received − 15 d, received + 1 d]` and such rows carry `time_flag = 'clamped'`, so a wrong
   agent clock can neither expire acknowledged data nor scatter a batch over hundreds of partitions.
   `received` is the receive time of the batch's **first** attempt (`feed_batch_attempt`): a
   clamped `observed_at` is in the sort key, so a resend must produce the very same row (an
   `_invalid` item without a valid neighbour takes the same time). `action_result` rows also close
   the matching action of **this** device.
6. One synchronous ClickHouse insert (`async_insert=0`) with
   `insert_deduplication_token = device:batchId:body sha256`; `events` and every table its views
   fill keep the last 100 000 tokens (`non_replicated_deduplication_window`, datalake 0014), and each
   view's target deduplicates on its own (`deduplicate_blocks_in_dependent_materialized_views`). So a
   batch written twice — the agent's resend after a lost answer, a client timeout while the server
   kept writing, the internal retry — is stored once, counted **without** `FINAL`. Not
   `async_insert`: on 24.3 an asynchronous flush uses the first queued insert's token for the whole
   flush, other agents' rows included. The call returns after the data is fsynced
   (`fsync_after_insert`).
7. Only then the `(device, batchId, body sha256)` ledger row is written and 202 is returned. A batch
   already in the ledger answers 202 without writing anything.

**Failures** (`openedr/gateway/failures.py`). The contract leaves the gateway two answers: 2xx (the
agent drops the batch) or 429/5xx (it sends the same batch again). A storage outage (connection,
timeout, full or read-only disk, too many parts, login) is a 503 + `Retry-After`, never counted: the
agent keeps the batch, nothing is lost. A batch whose own content fails (a value a view cannot
convert, a row a constraint or the alert parser rejects) is quarantined at once: the ledger row and
`feed_quarantine` (reason, stage, error, the body as received) are written and 202 is returned. Any
other failure (a statement timeout, a deadlock, a schema mismatch) is a 503 counted per batch in
`feed_batch_attempt`; at `feed_poison_max_attempts` (5) the batch is quarantined too. No batch can
hold an agent's queue forever (before: one batch, 22 h, 240 answers 503, 2026-11-26). A brake keeps a
fleet-wide fault (a bad deploy, a broken view) from becoming silent 2xx: once batches of
`feed_quarantine_brake_devices` (5) devices were quarantined within `feed_quarantine_brake_window_s`
(10 min), the gateway answers 503 instead (`result="quarantine_braked"`) and the agents keep their
batches. An HTTP error without a ClickHouse code (a proxy's 502) counts as an outage.

**Time budget.** The agent gives up a blocking read after 30 s (`crates/core/11_tls_transport`),
nginx after 60 s (`proxy_read_timeout` on `/devices/`). One insert attempt is cut at
`feed_insert_timeout_s` (10 s; `wait_for_async_insert_timeout` is set below it, should a profile turn
asynchronous inserts back on), the internal retry runs only if a whole attempt still fits
`feed_time_budget_s` (25 s), and the PostgreSQL steps are milliseconds. Before: client 30 s against
a server wait of 120 s, so the client gave up, the server wrote anyway and the agent resent (the
ghost write). With the token, such a write is harmless: the resend is not stored again.

## Response actions

* Payloads are validated against mirrors of the agent's `deny_unknown_fields` structs; unknown
  kinds and legacy names (`isolate`, `kill-process`, …) are refused.
* States: `requested → queued → delivered → accepted → succeeded | failed | rejected`, plus
  `expired` and `cancelled`. Transitions come only from evidence: the agent's poll, its acks, and
  the `action_result` feed row (status, reason, message, timings, result size). The result `data`
  (LiveQuery rows, etc.) stays in the data lake.
* A host's isolation state is `isolated` only after an `Isolation{enabled:true}` action succeeded;
  in flight it is `isolation_pending`, and it returns to the last confirmed state on failure,
  rejection, expiry or cancellation.
* One container's network isolation (`ContainerIsolation`, Linux) follows the same states per container in
  `container_isolation`, and is reconciled from the agent's `<containerIsolation>` status element (the policies'
  automatic containment, an expiry or a container that ended): docs/features/container-isolation.md.
* Commands are delivered only with a signed envelope. The signer signs `queued` rows (allowlisted
  `(app_id, kind)`, device active and in the action's tenant, lifetime ≤ 900 s) and verifies each
  envelope with the agent's own `ActionAuthenticator` before writing it.
* Delivery latency: with the push channel the signer's `NOTIFY openedr_device_wake` makes the agent poll
  at once (target p95 < 2 s), otherwise the 120 s poll delivers it (≤ 130 s). Measured by
  `openedr_action_delivery_seconds{app}` (`delivered_at − coalesce(approved_at, created_at)`).
* Four eyes, only when the tenant turns on `policy_settings.require_second_approval` (off by default,
  `openedr/second_approval.py`: `RunCommands`, `QuarantineRestore`, `QuarantineDelete`,
  `RansomwareRelease`, reputation allow entries, risky policies; off, the role decides): the approver
  must be another user whose account predates the request and that the requester does not
  control: neither the account nor its current credential was issued by the requester, directly or
  through accounts the requester created or whose passwords the requester reset. A tainted approver
  is cleared only when someone else (another admin or a platform administrator) resets it.

## Data lake (ClickHouse)

* `events`: every row of every feed, as the agent sent it (`columns` map), deduplicated by a
  deterministic `event_id`. It is the canonical copy and the source of everything below.
* Typed tables filled by materialized views on insert (`SQL SECURITY DEFINER`: the ingest user keeps
  INSERT on `events` only): `ev_process` (`process_events`), `ev_network` (`network_connections`),
  `ev_dns`, `ev_file`, `ev_auth` (`user_events`, `account_events`), `ev_detection` (`detections`),
  `ev_av` (`av_events`, `av_scans`). Columns, encodings and units follow the agent's code (numbers
  parsed from the agent's strings, unknown uid kept as 4294967295). Skip indexes on the fields people
  search (paths, command lines, remote address, SNI, DNS query, hashes).
* `ioc`: one row per indicator seen (kind `ip`, `domain`, `sha256`, `path`, `user`; value; device;
  feed; time), ordered for point lookups across all devices of a tenant.
* Retention: 90 days for events and typed telemetry, 365 days for detections, AV and the IOC index
  (`TTL` on the clamped `observed_at`). A migration that adds a view back-fills it from `events`.
* Isolation: the API reads as `openedr_reader`, whose row policy (`ON openedr.*`) filters every table
  by the request's tenant, and every query also filters `tenant_id` itself.

## Alerts and investigation

* The gateway turns `detections` rows (one per agent `alert_id`) and `av_events` of kind `clean`
  or `process_anomaly` into alerts, in the transaction that acknowledges the batch: a redelivered
  batch never duplicates an alert. Severity, MITRE techniques, process context and the agent's
  incident grouping (`incident_id`/`alert_group_id` → `group_key`) come from the row.
* ATT&CK: the platform speaks Enterprise v20.1 (`openedr/attack.py`, table generated from MITRE's STIX bundle). The
  alert's techniques are normalized at ingestion (an id v19 revoked, from an agent still on v18.1, becomes its
  successor: `T1562.001` → `T1685`), so filters, facets and the dashboard count one technique across a mixed fleet;
  the id as received stays in the data lake, in the alert's `raw` and in `summary.mitre_received`. Deploy the
  platform before the agents that emit v20.1 (`docs/AGENT_FEEDS.md` §5.1).
* Triage: status `new → in_progress → resolved | false_positive` (closing needs a resolution,
  reopening clears it), assignee from the same tenant, notes, history, audit; bulk updates.
* Search (`/api/search/events`): per feed, typed fields with operators (`eq`, `neq`, `contains`,
  `prefix`, `in`, `gt`, `lt`, `exists`) or, for any other feed (scheduled packs), the agent's column
  keys; free text; keyset pagination; at most 31 days and 500 rows per page. Values are always bound
  parameters and identifiers come from a fixed registry.
* Pivots: IOC lookup, events related to an event (same device and pid around it), process tree
  (ancestors by `parent` pid, children), per-device timeline, LiveQuery results
  (`/api/actions/{id}/result` reads the agent's `action_result` row), dashboard counters. The agent
  exports no process GUID, so the tree follows the nearest earlier exec of each pid.

## Signer (prebuilt image `SIGNER_IMAGE`, Rust)

The only component with private keys (action, policy, update; current + offline reserve). No
listening socket: it wakes on `NOTIFY openedr_sign`, reads authorized work from PostgreSQL as
`openedr_signer` (which may update only signature columns), signs, and verifies its output with the
agent's own verifiers before storing it. It is distributed as a signed container image; its source and
tests are not part of the public repository (`docs/OPERATIONS.md`, "Signer image"). It exports the
public keyrings (`agentd-action-keys.json`, `policy-keys.json`, `trust/sus-keys.json`) for the site
bundle. In the transaction that stores a signed envelope (or a manifest with new content) it also sends
`NOTIFY openedr_device_wake, '<device_id>:commands'` (`:policy`), delivered at commit, for the push
channel (`docs/features/push.md`).

## Policy distribution (agent `POLICY_PROTOCOL.md`)

* Policies per kind with versions (`draft → published`, risky content → `pending_approval`),
  assignments at tenant, group or device scope (device > group > tenant, then priority).
* Content is validated against mirrors of the agent's parsers (`feature_flags`, `data_collection`,
  `antimalware`, `allowlists`, `isolation_exceptions`), including guardrails against allowlists that
  blind the sensor and isolation exceptions that are too broad. Chunks above the agentd default
  `max_chunk_bytes` (8 MiB) are refused.
* The compiler builds one manifest per device with only the kinds the agent announced in
  `chunkKinds`, stores chunks content-addressed, and notifies the signer. `GET /devices/{id}/policy`
  answers `{"res":"Same"}` without a manifest, ETag/304 otherwise; `GET /policy/chunks/{sha256}` serves
  only chunks of the caller's own manifest, with Range.
* The console shows desired vs applied (`revApplied` from the status XML): `in_sync` is true only
  when the agent reports the signed revision as applied. `feature_flags`/`sensor_rules` need the
  sensor's control channel; until it applies them the platform reports them as not applied.

## Updates and installation

* **Automatic updates** (`docs/features/updates.md`, agent contract §8): Ed25519 in two layers. The
  vendor signs every package (payload manifest, AV content pack); the platform signs, with its own update
  key, one catalog per architecture (`GET /sus/agent/<arch>/catalog.json`) built from the release
  selection and the newest imported AV content pack of each channel (that the selected payload's
  engine can load, when release.json says), rebuilt on every change and re-signed before it expires.
  `GET /pkg/{path}` serves the payloads the active catalogs list (never a withdrawn one), the stored
  packs and SDD3 packages, with Range. Platform administrators can withdraw a content pack. Devices
  report their update state (`<update>` in computerStatus).
* `GET /sus/catalog.json` (anonymous, like the agent expects) serves the administrators' SDD3 catalog
  with the signer's `X-Content-Signature` and `Date`. SDD3 packages are uploaded by platform
  administrators with a strictly increasing `sequence`.
* **Agent releases** (`docs/features/agent-releases.md`): the `release-sync` service imports the
  releases the agent's CI signs and publishes, after verifying `release.json.sig`, each payload's
  SHA-256 and `verify_payload`. Platform admins can also upload them. Per architecture, a selection
  (channel stable|beta; latest | N-1 | pinned; auto-promote) decides which one the installers use, by
  signed version. `install_links.active_releases()` is the single choke point.
* **Installers** (`docs/features/installer.md`): the thin script from `GET /install/<secret>.sh` (agent
  port) checks the platform (`/install/check/<grant>`) and downloads the payload with a single-use
  grant. The full installer (`GET /api/install-links/{id}/full-installer`, console) carries both
  payloads and the same site block, with its own single-use grant.
* `GET /api/site-bundle` gives the agent build pipeline the site overlays (`agentd`/`updater`),
  the CA, the three public keyrings and `install.sh` (hash-checked payload, token in a 0600 file,
  `sensor-installer install`). The overlays are merged onto the agent's own example configs by
  `apply-site.py`; the e2e test builds the agent's configuration exactly this way.

## Data stores and least privilege

| Store | Principal | Rights |
|---|---|---|
| PostgreSQL | `openedr` (owner) | migrations, `provision-roles`, `purge-tenant` only (migrate job) |
| PostgreSQL | `openedr_app` | DML on application tables; `audit_event` INSERT/SELECT only (plus a trigger that refuses UPDATE/DELETE/TRUNCATE even for the owner) |
| PostgreSQL | `openedr_signer` | SELECT on what it signs, UPDATE of signature/status columns only |
| ClickHouse | `openedr` (owner) | migrations and user provisioning only |
| ClickHouse | `openedr_ingest` | INSERT into `events` |
| ClickHouse | `openedr_reader` | SELECT, read-only profile with limits, row policy `tenant_id = getSetting('SQL_openedr_tenant')`: a query without the tenant setting fails |

## Console security

* Deny by default: every route not in `PUBLIC_PATHS` depends on an authenticated principal; a test
  walks the route table.
* Access token: HS256, 15 min, `aud`/`iss`/`typ`/`sid`, secret ≥ 48 random characters validated at
  startup. Each request re-checks the session row (logout and user disable are immediate).
* Refresh token: opaque, httpOnly/Secure/SameSite=Strict cookie scoped to `/api/auth`, rotated on
  use, reuse revokes the session, CSRF header required.
* Argon2id passwords; failed logins counted per (username, address) — 5 in 15 min block that pair —
  and per username from any address (50), so a third party cannot lock a user out from elsewhere;
  forced change after bootstrap/reset (enforced by the server); roles
  `viewer < analyst < responder < admin`, platform administrators separate. OpenAPI schema is not
  served in production.
* Tenant lifecycle: platform administrators disable/enable a tenant (logins, console sessions,
  agent sessions and enrollment stop at once); `openedr purge-tenant` erases a disabled tenant's
  data in PostgreSQL and ClickHouse and keeps a tombstone plus the audit trail.
* Tenant isolation: every query filters by the principal's tenant; foreign IDs answer 404.
* Audit: the application role can only INSERT/SELECT `audit_event`, and a trigger refuses
  UPDATE/DELETE/TRUNCATE; the database owner could still disable it, so the chain head is published
  every 5 minutes in the API log (`audit.anchor`, shipped off the host) and
  `openedr verify-audit --anchor <id>:<hash>` proves that nothing up to an anchor was removed or
  rewritten. Usernames are `<name>@<tenant slug>`.
