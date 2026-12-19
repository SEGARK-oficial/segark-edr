# File reputation (W3.7)

The platform's side of the agent's cloud reputation and hash blocking: administrator hash lists, the
lookup the agent calls, the `av_reputation` and `av_blocklist` policy chunks, and where a detection
came from. The agent contract is authoritative: `docs/CONTRATO_BACKEND_v1.md` §7.3–§7.7 in
o agente SEGARK.

Code: `backend/openedr/reputation.py` (verdicts), `backend/openedr/gateway/reputation.py` (lookup),
`backend/openedr/api/routes_reputation.py` (console API), `backend/openedr/policy/{types,schemas,compiler}.py`
(chunks), `backend/openedr/alerts.py` (origin, silent detections), migrations `0015_reputation.py` and
`datalake/migrations/0006_detection_origin.sql`, `deploy/nginx/nginx.conf` (zone `reputation`),
`signer/` (re-vendored `sensor_wire`), console `web/src/pages/reputation/*` and
`web/src/pages/alerts/AlertDetailPage.tsx`. The SEGARK global feed (Labs phase 2): `backend/openedr/intel/feed.py`,
migration `0064_intel_feed.py`, `web/src/pages/reputation/IntelFeedCard.tsx`.

## Score scale

The reference's scale (contract §7.3). The agent acts on the score; `category` is redundant.

| Score | Band (console) | Effect on the agent | Platform source |
|---|---|---|---|
| 100 | Permitido | allowed | allow entry (default) |
| 90–99 | Confiável | no detection at all, not even the engine's | allow entry |
| 70–89 | Conhecido: detecção silenciosa | the engine's detection becomes telemetry only (no block, quarantine or kill) | allow entry |
| 30–69 | Não classificado | none | SEGARK global verdict or feed entry as an alert only (40) |
| 20–29 | PUA | PUA detection (when PUA is on and the name is not approved) | fleet verdict of a PUA (25), SEGARK feed `pua` in prevention (25) |
| 0–19 | Malware | malware detection | block entry (0 by default), fleet verdict of malware (5), SEGARK feed `malware` in prevention (10) |
| −1 | Desconhecido | no opinion | nothing matched |

Precedence on the agent (contract §7.3): policy `allowlists.sha256_allow`/`path_allow` (never even
looked up) > policy `av_blocklist` > engine detection (silenced at ≥ 70 or by `suppression`, annulled
at ≥ 90) > cloud reputation.

## Hash lists

Table `hash_list_entry` (migration 0015), per tenant: `sha256`, `list` (`block`|`allow`), `score`
(block 0–19, default 0; allow 70–100, default 100), `name`, `comment` (required, audit), `state`
(`active`, `pending_approval`, `rejected`, `removed`), `expires_at`, who created, approved, rejected
and removed it and when.

* **Block** entries: one administrator, active at once (incident response cannot wait),
  audited. They reach agents twice: in the `av_blocklist` chunk (offline-capable; detections then say
  `threat_source=blocklist`) and in the lookup.
* **Allow** entries blind the engine on every host. By default (no second administrator required, the
  same rule as `sha256_allow` in an exclusions policy) one administrator adds them, active at once and
  audited. When the tenant turns on `policy_settings.require_second_approval` they use **four eyes**: created
  `pending_approval`, activated by another administrator with the same independence rule as a risky
  policy publication (`require_independent_approver`: not the author, no control either way through
  account creation or credential issuance, `OPENEDR_FOUR_EYES_INDEPENDENCE_S`, account older than the
  request). They reach agents only through the lookup. A pending entry whose author's account was
  deleted cannot be approved (409 `author_unknown`: independence cannot be checked against nobody);
  reject it and add it again.
* **Scope and signed delivery (migration 0077, "Restaurar e permitir" in the quarantine,
  `docs/features/quarentena.md`):** an allow entry has a `scope` (`tenant`, `group` with `scope_target` = the
  group's name, `device` with `scope_target` = the device id) and `policy_allow`. Entries added on this page are
  `tenant` without `policy_allow`, as before. A `policy_allow` entry also travels in the signed
  `allowlists.sha256_allow` of every device its scope covers (`compiler.with_hash_allows`, on top of whatever
  exclusions policy wins there) and leaves their `av_blocklist`; the lookup answers a device only with the allow
  entries that cover it, and the tenant's exception to the SEGARK feed counts only `tenant` entries (a scoped entry
  excepts the feed through the devices' allowlists). Removal, expiry and approval recompile the tenant as usual. The
  table shows "Da quarentena · na política assinada · <escopo>".
* A hash has **at most one live entry** (active or pending): partial unique index
  `uq_hash_list_entry_live`, so it is never in both lists. Rejected and removed entries are history and
  do not hold the hash (decision: DESIGN says "among non-removed rows"; a rejected allow must not
  prevent blocking the same hash).
* A block is refused with **409 `allowed_by_policy`** while a published, enabled exclusions policy
  allows the hash (`allowlists.sha256_allow`); the message names the policies. agentd refuses a policy
  that allows and blocks the same hash (§7.4).
* Only the author edits a pending entry (the approver approves what the author wrote). An approved
  allow entry cannot be widened in place (score change, longer or no expiry → 409
  `approval_required`): remove it and add a new one.
* **Expiry:** an entry past `expires_at` stops counting at once (lookups, compiler, counts) and the API
  maintenance loop (every 30 s, every worker, `SKIP LOCKED`) marks it `removed`, audits
  `reputation.hash_expire` as the system and recompiles the tenant when a block left. Adding an entry
  for a hash whose expired entry was not swept yet does the same first, in the same transaction (the
  tenant is recompiled when the expired entry was an active block, whatever the new entry is). A lookup
  never caches a verdict past its entry's expiry (`ttl` is cut).
* Audit: `reputation.hash_add`, `hash_update` (before/after), `hash_remove`, `hash_approve`,
  `hash_reject`, `hash_expire`, and `reputation.verdict_read` for console lookups. Lookups by agents are
  not audited (see below).

## Lookup: `POST /devices/{device_id}/reputation/lookup`

On the agent port, exactly §7.3. The agent calls it from agentd (the path comes from `agentd.json`
`backend.reputation_path`, never from policy).

* **Authentication:** the device's bearer (`authenticate`: 401, 403 `device_blocked`), then the feed
  route's checks of `X-Device-Id` (400) and `X-Tenant-Id` (403 `tenant_mismatch`).
* **Request:** `{"v":1,"requestId","scanType","files":[{"sha256","size","fileType","detections":[{"name","source"}]}]}`.
  `v` must be 1 (400 `unsupported_version`); 1–100 files (400 `invalid_request`); each `sha256` 64
  lowercase hex characters, at most once per request (400). `fileType` (the engine's own vocabulary),
  `scanType` and detection `source` are informative: unknown values never refuse the request, and
  unknown fields are ignored. Body ≤ `OPENEDR_REPUTATION_MAX_BODY_BYTES` (64 KiB; 413
  `payload_too_large`); invalid JSON is 400 `invalid_json`.
* **Response 200:** `{"v":1,"requestId":<echo>,"results":[{sha256, status, score, name?, category,
  suppression, ttl, firstSeen?, lastSeen?, prevalence?}]}`, one result per requested hash, in request
  order, `unknown`/−1 when nobody has an opinion.
* **Sources, in order** (contract C10 of `segark-labs` `docs/contratos/fase2.md`): (1) the tenant's effective hash
  list entry (allow > block: an allow entry always wins); (2) the **SEGARK global feed** (below: 10/25 in prevention,
  40 as an alert only); (3) **fleet verdicts**
  (`OPENEDR_REPUTATION_FLEET_VERDICTS`, default on): the hash appears in this tenant's alerts as an
  engine verdict (an AV `clean` event or an AV-forwarded detection with a threat name), not closed as
  false positive and not itself from the cloud, the block list or behaviour — score 5 (malware) or 25
  (`threat_type` `pua`), `name` the engine's, `firstSeen`/`lastSeen` of those alerts and `prevalence` =
  devices with that detection — **only when at least `OPENEDR_REPUTATION_FLEET_MIN_DEVICES` (default 2)
  distinct devices of the tenant reported it**; malware needs that many malware reports, otherwise the
  verdict is PUA with the PUA's name (see "Trust in fleet verdicts"); (4) the K7 cache of global verdicts, for a
  tenant that shares (below); (5) unknown. Prevalence of clean files is not computed (see Limits).
* **`suppression`:** `manual` when an approved allow entry (score ≥ 70) covers a file the request
  carries identity detections for (`vdl`, `rules`, `hash`; the wire's `signature` counts as `rules`);
  otherwise `none`. ML, reputation and block-list detections are never suppressed by identity.
* **TTL:** `OPENEDR_REPUTATION_TTL_S` (300) for list and fleet verdicts, `OPENEDR_REPUTATION_UNKNOWN_TTL_S`
  (300) for unknown, both 0–86 400; never past an entry's expiry. Removals reach agents within the TTL.
* **Off** (`OPENEDR_REPUTATION_ENABLED=false`): 404 — the agent suspends lookups for 15 minutes and
  decides locally. **Any database error** (PostgreSQL down or failing over, the connection pool
  exhausted, a refused statement: every `SQLAlchemyError`): 503 `database_unavailable` with
  `Retry-After: 30` (the agent pauses that long, at most 1 h); outages are logged as a warning, other
  database errors with their traceback. A bug outside the database stays a 500. Fail-open on the agent
  in every error case.
* **No audit per lookup:** `audit.record` takes a per-tenant chain lock that would serialise every
  lookup. Prometheus counters instead: `openedr_gateway_reputation_lookups_total{result=ok|invalid|
  unauthorized|too_large|disabled|unavailable}`, `openedr_gateway_reputation_verdicts_total{source=
  hash_list|intel_feed|fleet|intel|none, status}` and `openedr_gateway_reputation_intel_feed_total{mode=
  prevention|alert}`. Cost: about four indexed PostgreSQL reads per lookup (session,
  device, tenant, entries by hash; fleet by `ix_alert_tenant_sha256`).
* **nginx:** zone `reputation` (per device + address, 10 r/s, burst 40) in a regex location nested in
  `location ^~ /devices/` (the prefix stops server-level regex matching). It has its own `limit_req`,
  so lookups never spend the `per_device` budget of feeds, status and command polls. A throttled lookup
  gets 429 with `Retry-After: 30` and a JSON error.
* **Privacy:** only hashes, sizes, the engine's file type and local detection names arrive; never a
  path, file name, user or process (§7.3).

## Policy chunks

| Kind | Produced from | To whom |
|---|---|---|
| `av_reputation` | threat protection policy, section **Reputação na nuvem** (`reputation`: `{"v":1,"lookup":{enabled, timeout_ms 1000–10000, max_lookups_per_sec 1–1000, cache_entries 0–100000}}`) | agents announcing `av_reputation` |
| `av_blocklist` | compiled per device: the tenant's active block entries and, when the device's threat protection policy applies `intel_prevention`, the SEGARK feed's `malware` entries (migration 0073); minus that device's effective `allowlists.sha256_allow` and, for the feed, the tenant's active allow entries | agents announcing `av_blocklist` |

* Recommended (base policy): lookup **on**, 10 000 ms, 50 lookups/s, 10 000 cache entries, as in the
  reference; only hashes leave the host. "Consultar a reputação…" is a protection setting: advisory
  ("Não recomendado" when off) and risky (turning it on or off needs a second administrator, like the
  other protection flags); the three limits publish directly. "Aplicar a inteligência da SEGARK na prevenção"
  (`reputation.intel_prevention`, below) is stored in the same section but is the platform's: the `av_reputation`
  chunk never carries it. Migration 0015 adds the section to every
  stored threat protection version (frozen values); a version without it compiles to the recommended
  chunk anyway.
* `av_blocklist` is always produced (empty when nothing is blocked), so removing the last block reaches
  the agent. Entries carry `sha256` and `name` (omitted when it is the default "Blocked by
  Administrator"); `comment` is audit-only (§7.4) and stays on the platform, leaving the 1 MiB budget to
  hashes. Capped at **10 000 entries and 1 MiB** (agentd/on-access `MAX_EXCEPTIONS_BYTES`): above it the
  newest entries are kept (the tenant's own before the feed's) and a warning is logged;
  `GET /api/devices/{id}/effective-policies` reports `blocklist: {entries, excluded_by_allowlist, capped,
  from_intel_feed, intel_feed_excepted, intel_prevention}`.
* Changing the block list recompiles the tenant's devices in the same transaction (one blocklist load
  and one shared `ChunkCache` per batch); so do status reports that change the announced kinds, group
  and tag edits, and `openedr migrate`.
* Signing order `… < antimalware < av_reputation < av_blocklist`. The signer validates both with the
  agent's own parsers (`sensor_wire::reputation`, vendored from `37b99eb`); an agent that does not
  announce the kinds never gets them (it would refuse the whole manifest).

## Detection origin (contract §7.6)

* Feed columns `threat_source` (`vdl`, `rules`, `hash`, `ml`, `reputation`, `blocklist`,
  `behavioral`; the engine wire's `signature`/`heuristic` are stored as `rules`), `threat_type` (the
  engine's type set as text: `malware`, `pua`, `trojan`, `test`…), `rule_id`, `reputation_score` (−1..100
  as text, empty when no reputation took part), `reputation_origin` (`policy`, `cloud`, `none`),
  `engine_generation`, `scan_type`. All optional: older agents send none.
* Alerts copy them into `summary` (detections and AV events). `GET /api/alerts/{id}` adds
  `reputation: {origin, silent, detect_only, circuit_open, sha256, current (the verdict the lookup gives
  now), entry (the live list entry)}`. `GET /api/alerts` and `/facets` take and count `threat_source`.
* ClickHouse 0006 adds the columns to `ev_detection` and `ev_av` (views re-created); Data Lake search
  filters on them (text).
* **Silent detections** (score ≥ 70; DESIGN item 5) **never become alerts**. The agent (37b99eb) emits
  every engine detection the cloud blinded as an `av_events` row of kind `silent_detection` with the
  engine's `threat_source`/`rule_id`, the score and `reputation_origin=cloud`: `result=silent` (score
  ≥ 70 or a suppression) or `result=voided` (score ≥ 90 annulled it). A `detections` row with
  `action`/`actions` `silent`, or an identity detection carrying a score ≥ 70, is treated the same way.
  The row stays in the data lake (`ev_av`/`ev_detection`, Data Lake search) — no alert and no queue
  noise — and is **shown** where it matters: the verdict view lists that hash's blinded detections
  ("Anulada pela nuvem (escore 95)", "Silenciada (escore 75)", with counts), and the page counts them
  for the last 7 days (`GET /api/reputation/silenced`). Block-list and cloud verdicts are never silent.
* **Breaker open** (`av_events` kind `reputation_circuit_open`, `result=circuit_open`, trigger
  `on_access`/`scan`, origin `threat_source=reputation`, `reputation_origin=cloud`): in a 60 s window
  the on-access passed its cap of remediations backed only by the cloud
  (`--reputation-max-quarantines-per-min`, default 10); the rest of the window is detect-only. At most
  one per window from the agent. It becomes a **MEDIUM alert "Disjuntor de reputação aberto"** — a real
  outbreak, or a compromised agentd feeding bad scores — one per device and minute (`external_id`
  `reputation_circuit_open:<minute>`, `group_key` `reputation_circuit_open`). It never feeds the fleet
  verdicts (not an engine verdict).
* **Detect-only detections** (`OnAccessDetection.detect_only`): a cloud-only verdict on a system path
  (`/usr`, `/bin`, `/sbin`, `/lib*`, `/boot`, `/etc`) or with the breaker open. The sensor runs no
  killing policy, the on-access neither blocks nor quarantines, and the forwarded detection's
  `details` ends with `detectOnly=true` (01_ebpf_sensor `av_ingest.rs`; agentd copies `details` to the
  `detections` row as is). The alert says so: title "Malware: … (somente detecção)", `summary`
  `detect_only=true`, `blocked=false` and `detect_only_reason` (`system_path` when the file is under
  those roots, else `circuit_open`), and the detail shows "Somente detecção (caminho de sistema, veredito
  só da nuvem)" (or "… disjuntor de reputação aberto …") instead of any remediation.

## Console

* **Resposta › Reputação de arquivos** (`/reputation`, analyst+ reads, admin changes): counts, lists
  with filters (lista, estado, texto ou início do hash) and paging; "Bloquear hash" (review step, then
  "Confirmar bloqueio"); "Permitir hash" (sent as pending; "Aprovar" disabled on your own entries);
  approve, reject with a reason, edit, remove; "Consultar hash" shows the verdict the agents get, its
  source and band, the policies allowing it, the list history, the alerts with that hash and the
  detections the cloud blinded ("Detecções cegadas pela nuvem"). The header counts them too ("Cegadas
  pela nuvem em 7 dias"); a data lake outage only blanks those two.
  `?sha256=` runs the lookup; `?new=block&sha256=&name=&comment=` pre-fills the block form.
* **Alert detail:** card "Origem da detecção" (fonte, tipo, regra, nota e origem da reputação,
  varredura, geração do motor, veredito atual) and, for admins, "Bloquear este hash".
* **Detecções:** facet "Fonte da detecção". **Políticas:** the Reputação na nuvem section; the
  effective-policies panel shows the blocklist counts.

## Console API (`/api/reputation`)

| Method and path | Who | Body / query | Result |
|---|---|---|---|
| GET `/hashes` | analyst+ | `list`, `state` (csv; default `active,pending_approval`; empty = all), `q`, `limit` ≤ 200, `cursor` | `{items: [entry], next_cursor, counts: {block, allow, pending}}` |
| POST `/hashes` | admin | `{sha256, list, score?, name?, comment, expires_at?}` | 201 `entry` + `devices_changed`, `approval_required`; 409 `conflict`, `allowed_by_policy` |
| PATCH `/hashes/{id}` | admin | `{name?, comment?, score?, expires_at?}` | `entry` + `devices_changed`; 409 `invalid_state`, `expired`, `approval_required` |
| DELETE `/hashes/{id}` | admin | | `entry` (`removed`) + `devices_changed` |
| POST `/hashes/{id}/approve` | admin, independent | | `entry`; 403 `four_eyes`; 409 `invalid_state`, `expired`, `author_unknown` |
| POST `/hashes/{id}/reject` | admin | `{reason?}` | `entry` (`rejected`) |
| GET `/verdict?sha256=` | analyst+ | | `{sha256, enabled, verdict: {status, score, name, category, suppression, ttl, source, band, first_seen, last_seen, prevalence}, band, entry, entries, policy_allow: [{id, name}], alerts: [≤ 50], alert_total, silenced: {available, silent, voided, items: [≤ 20 {observed_at, device_id, hostname, result, reputation_score, threat_name, threat_source, rule_id, trigger, scan_type}]}}` |
| GET `/silenced?days=7` | analyst+ | `days` 1–90 | `{available, days, silent, voided, files, devices}` (ClickHouse `ev_av`; `available: false` and nulls while the data lake is down) |

`entry`: `{id, sha256, list, score, band, name, comment, state, effective, expired, expires_at,
created_by: {id, username}, created_at, updated_at, approved_by, approved_at, rejected_by, rejected_at,
reject_reason, removed_by, removed_at}`.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `OPENEDR_REPUTATION_ENABLED` | `true` | off → the lookup answers 404 |
| `OPENEDR_REPUTATION_TTL_S` | 300 | TTL of list and fleet verdicts (0–86 400) |
| `OPENEDR_REPUTATION_UNKNOWN_TTL_S` | 300 | TTL of unknown answers (0–86 400) |
| `OPENEDR_REPUTATION_FLEET_VERDICTS` | `true` | answer hashes the engine already detected in the tenant's alerts |
| `OPENEDR_REPUTATION_FLEET_MIN_DEVICES` | 2 | distinct devices that must have reported the detection before it is a fleet verdict (1–1000; malware needs that many malware reports) |
| `OPENEDR_REPUTATION_MAX_BODY_BYTES` | 65 536 | lookup body limit (4 KiB–1 MiB) |
| `OPENEDR_INTEL_FEED_ENABLED` | `true` | apply the SEGARK global feed (lookup, console, `intel-feed` service) |
| `OPENEDR_INTEL_FEED_URL` | empty | distribution server of the feed (empty: the server of a configured dist release track) |
| `OPENEDR_INTEL_FEED_RING` | `stable` | ring followed: `internal`, `pilot` or `stable` |
| `OPENEDR_INTEL_FEED_INTERVAL_S` | 300 | sync cycle (60–86 400) |
| `OPENEDR_INTEL_FEED_PUBKEYS` | empty | trusted feed keys (64 hex, comma-separated); empty = the built-in ones |

Gateway and API read the same values (`x-backend-env` in `deploy/docker-compose.yml`), so the console
shows what the agents get.

## Upgrade runbook

`docker compose run --rm migrate` (`openedr migrate`: PostgreSQL to head, then the ClickHouse files).

* **PostgreSQL 0015** builds `ix_alert_tenant_sha256` `CONCURRENTLY` first, outside the migration
  transaction: `alert` keeps taking writes while it builds (minutes on a large table). If the build is
  interrupted (deadlock, cancel, lost connection), nothing else of 0015 was committed: run `migrate`
  again. An INVALID index left by the interrupted build is detected (`pg_index.indisvalid`), dropped
  concurrently and built again.
* **ClickHouse 0006 drops and re-creates the materialized views** `mv_ev_detection` and `mv_ev_av`
  (new columns). Rows the gateway inserts into `events` between the `DROP` and the `CREATE` stay in
  `events` but never reach `ev_detection`/`ev_av`, so Data Lake searches on those feeds miss them (alerts
  are not affected: they come from PostgreSQL). Run it with **ingest paused**: `docker compose stop
  gateway` (agents keep their queues and resend), `docker compose run --rm migrate`, `docker compose
  up -d gateway`. Otherwise accept that gap of a few seconds, or re-insert it from `events` with the
  view's `SELECT` restricted to the gap's `received_at`.

## Trust in fleet verdicts

A fleet verdict is built from what devices report about themselves (`av_events`, `detections`). Each
device authenticates with its own credential, but the platform cannot tell a genuine engine detection
from a forged one: a rogue or compromised host (root on it is enough) can report any hash with any
threat name. Without a threshold, one such host would make a legitimate binary "malware" for every
host of the tenant, and agents would quarantine it on their next scan.

* The threshold `OPENEDR_REPUTATION_FLEET_MIN_DEVICES` (default **2**) requires that many **distinct
  devices** of the tenant; reports from one device never add up, however many there are. Malware
  needs that many malware reports: one host saying malware next to another saying PUA gives PUA (25).
* What it does not stop: an attacker who controls that many devices, or who holds a valid enrollment
  token and enrolls fake devices. Keep enrollment tokens short-lived and limited in uses, and raise the
  threshold on large fleets (a real outbreak reaches many hosts anyway).
* Overrides: an approved allow entry wins over any fleet verdict; closing the alerts as false positive
  removes them from the count; `OPENEDR_REPUTATION_FLEET_VERDICTS=false` turns the source off. `1`
  restores the old behaviour (any single device's detection counts) and should only be used where every
  host is trusted.

## Limits and accepted behaviour

* **The first execution of a file known only to the cloud is not blocked:** on-access never waits for
  the cloud; a malware verdict that arrives later causes a post-hoc detection and quarantine
  (`threat_source=reputation`). Scheduled scans, ScanNow and the quarantine rescan wait up to
  `timeout_ms`. Use a block entry (`av_blocklist`, offline) for instant blocking.
* Prevalence and first/last seen exist only for fleet verdicts (devices with the engine detection).
  Counting every looked-up hash per device would grow with hosts × binaries; it was left out.
* No threat-intelligence import beyond the SEGARK global verdicts and feed (next sections): the platform's own opinion
  is the administrators' lists and the fleet's engine verdicts.
* Agent support: the W3.7 agent (crate 17 at `37b99eb`) has the wire; until agents announce the kinds
  nothing is sent to them, and pre-W3.7 agents never call the lookup.

## Global verdicts and retrospective alerts (intel sharing)

For a tenant that shares intelligence with SEGARK (`docs/features/intel-sharing.md`), the lookup also reads the
cached global verdict after the lists, the SEGARK feed and the fleet (`source=intel`, an unclassified score: it never blocks nor
silences, security review A3). A `known` verdict raises the platform alert `intel.global_reputation` on the device
that looked the hash up.

SEGARK Labs phase 1 (contract C6, `segark-labs` `docs/contratos/fase1.md`): when a hash's cached verdict BECOMES
`known` (malware or PUA), the intel exporter looks, in every sharing tenant, for the devices that already saw the
hash (file alerts, and the data lake's indicator index: `av_events`, `detections` and `process_events` within its
retention) and opens the same alert on each of them, once per device and hash (an existing one is not repeated),
with `summary.retrospective = true`, `summary.first_observed_at` and `first_seen` at the first observation. At most
`OPENEDR_INTEL_RETRO_MAX_DEVICES` (500) devices per tenant and hash; the data lake down defers it to the next
exporter cycle (`intel_reputation_cache.retro_pending_at`, migration 0063). The hash of every sample sent to the intel
is re-fetched after its verdict expires for `OPENEDR_INTEL_REPUTATION_WATCH_DAYS` (30), so a late Labs verdict
reaches the platform without a new lookup. Code: `backend/openedr/intel/global_reputation.py` (`store`, `correlate`)
and `backend/openedr/alerts.py` (`intel_reputation_alert`).

## SEGARK global feed (SEGARK Labs phase 2)

Contract C10 of `segark-labs` `docs/contratos/fase2.md` (format C7, test vector `fase2-vetor.json`, copied in
`backend/tests/fixtures/intel_feed_vector.json`); the operator's view in pt-BR is `docs/features/intel-sharing.md` §6.
The SEGARK Labs publishes, per ring (`internal` ⊇ `pilot` ⊇ `stable`), signed manifests of the hashes a reviewer
condemned: a daily `snapshot` and `delta`s. The installation applies one ring, whether it shares or not.

* **Delivery.** Modes A and B: the `intel-feed` service (`python -m openedr.intel.feed`) runs a cycle every
  `OPENEDR_INTEL_FEED_INTERVAL_S` (300 s) under a PostgreSQL advisory lock: `GET {dist}/v1/intel-feed/<ring>/latest`,
  then `deltas?after=<applied seq>&limit=10`, and the `snapshot` (then the deltas after it) when there is no base, a
  link is missing or the deltas do not reach `latest`. The bearer is the stored EDR license (valid or in grace, this
  installation's), sent to the server's origin only (`release_sync.Http`). `{dist}` is `OPENEDR_INTEL_FEED_URL`, else
  the server of a configured distribution-server release track. Mode C: `openedr intel import FILE` (an envelope of a
  snapshot or delta, the same checks, no network).
* **Verification, always** (`feed.verify`, then `feed.apply` under the state row lock): Ed25519 signature of the exact
  manifest bytes with a pinned key (`feed.DEFAULT_PUBKEYS`, empty until the real key exists, or exactly
  `OPENEDR_INTEL_FEED_PUBKEYS` when set); canonical form (sorted keys, no spaces, UTF-8, no duplicate key, no exponent);
  `type` `segark-intel-feed/1`; the configured `ring`; every C7 field, size limit (200 000 / 20 000 entries, 64 MiB)
  and validity (snapshot ≤ 7 days, delta ≤ 2 days, entry ≤ 90 days, `expires_at` in the future); `seq` greater than
  the applied one (anti-rollback; the very same manifest again is a no-op) and a delta only on the applied `base_seq`.
  A refused package changes nothing (the last valid one keeps answering) and is audited once (`intel_feed.reject`).
* **State** (migration 0064): `intel_feed_state` (ring, `seq`, `snapshot_seq`, suspended, validity and source of the
  last manifest applied; last outcome and error) and `intel_feed_entry` (`sha256`, `verdict`, `name`, `score`,
  `expires_at`…). A snapshot replaces every entry, a delta upserts and removes. An entry past `expires_at` stops
  counting at once (every read filters it); the service deletes them.
* **Lookup.** After the tenant's list entry: with the device's effective threat protection policy applying it
  (`reputation.intel_prevention`, resolved only when a hash is in the feed) and the feed usable (applied, not
  suspended, its last manifest still valid), `malware` answers `known`/10 and `pua` `known`/25 with the entry's name
  and category; otherwise `known`/40, category `unknown` (unclassified, as the K7 global verdict, A3) and the platform
  alert `intel.global_reputation` (`summary.intel_origin = intel_feed`). `source=intel_feed` either way; the TTL
  never outlives the entry. The agent's guards are unchanged: a cloud-only verdict on a system path is detect-only,
  and the quarantine breaker still opens. `OPENEDR_INTEL_FEED_ENABLED=false` (gateway and API) skips the feed.
* **Suspension.** `suspended: true` (the Labs' emergency delta) keeps the entries as alerts only until a manifest
  with `suspended: false`; audited `intel_feed.suspended` both ways.
* **Policy option** "Aplicar a inteligência da SEGARK na prevenção" (`reputation.intel_prevention`): risky (audited
  with the diff; with the tenant's second administrator required, the publication waits for one), advisory, on in the
  recommended values (new policies and new tenants' base policies), off in every version stored before migration
  0064 (opt-in). Never in the agent chunk.
* **Prevention before execution (migration 0073).** The lookup is asynchronous: on a cache miss the agent lets the
  first exec run and the verdict arrives after (lab, 2026-12-09: a ransomware the feed could have named ran on its
  first exec). So, with the same conditions as the lookup's prevention (the device's policy applies
  `intel_prevention`, the feed is on, applied, not suspended and still valid), the feed's **`malware`** entries also go
  in the device's **`av_blocklist`** (with the entry's name), which the on-access checks before the exec, offline too.
  `pua` entries never do (PUA stays a lookup score). Order and cap: the tenant's own block entries first (a hash the
  tenant blocks keeps the tenant's name), then the feed's newest first, within the 10 000 entries / 1 MiB of the chunk
  (at most 15 000 feed entries are read per compilation). **The tenant's exceptions:** the exclusions policy's
  `sha256_allow` (as for any block) and the tenant's **active allow entries** (`hash_list_entry`, the reputation
  page): adding, approving, removing or expiring an allow entry recompiles the tenant. **Provenance** stays on the
  platform (the chunk carries hash and name only): `compiler.BlockEntry.source` (`tenant` | `intel_feed`), the
  effective policy's `blocklist.from_intel_feed` / `intel_feed_excepted`, shown in the device's effective policies;
  the feed entry itself (seq, `reason_id`, version, expiry) is in the verdict view. Detections still say
  `threat_source=blocklist`. **Recompilation:** the feed service, at the end of every cycle (and `openedr intel
  import` after an applied package), compares a digest of what the feed blocks with
  `intel_feed_state.block_digest` and, when it changed (a package added or removed a malware entry, an entry expired,
  the feed was suspended, outlived its validity or was turned off), recompiles every active tenant in one transaction
  (a device is re-signed only if its manifest changed); log event `intel_feed.blocklists`.

### Publishing a known threat (process)

1. A SEGARK reviewer condemns the hash as `malware` in the SEGARK Labs (with the reason, `reason_id`), in the ring
   `internal`, then `pilot`, then `stable` as the Labs' review allows.
2. The Labs publishes the next signed delta of the ring (and the next daily snapshot carries it).
3. Each installation's `intel-feed` service applies it within `OPENEDR_INTEL_FEED_INTERVAL_S` (an offline installation:
   `openedr intel import FILE`), opens the retrospective alerts (C6) and recompiles the tenants: every device whose
   policy applies `intel_prevention` receives the hash in its `av_blocklist` on its next policy check.
4. A tenant that must allow the file adds an allow entry (or `sha256_allow` in an exclusions policy): the hash leaves
   that tenant's block lists at once. A wrong condemnation is withdrawn by the Labs (a removal in the next delta) or,
   in an emergency, the feed is suspended (`suspended: true`): both take the entries out of every block list on the
   next cycle.

Nothing is hard-coded in the platform: no hash list ships with it, and the feed starts empty. Before the feed has the
hash (or in an installation without it), the immediate path is per tenant: a **block entry** on the reputation page
("Bloquear hash"), active at once, which reaches the tenant's `av_blocklist` in the same transaction.
* **Retrospective correlation (C6).** A hash new to the feed is correlated in every active tenant of the installation
  (alerts and the data lake's indicator index): the retrospective `intel.global_reputation` alert on each device that
  saw it, except in a tenant that allows the hash (allow entry or exclusions policy). The data lake down defers it.
* **Console and API:** the "Pacote global de reputação da SEGARK" card on the reputation page
  (`GET /api/reputation/intel-feed`: ring, seq, age, validity, suspension, entries, last check and error) and the
  `intel_feed` block of `GET /api/reputation/verdict` (the entry, the prevention and alert scores, the tenant's
  policies that apply it). Gauges `openedr_intel_feed{what=seq|age_seconds|suspended|expired|entries|error}`.

## Tests

* `backend/tests/test_reputation.py`: chunk mirrors, the form section and recommended values, roles,
  block/allow lifecycle, four eyes (author and a controlled account refused), conflicts and
  `allowed_by_policy`, per-device subtraction, caps (entries and bytes), patch rules, list filters and
  paging, tenant isolation, verdict view, expiry sweep.
* `backend/tests/test_reputation_gateway.py`: the §7.3 cases (authentication, validation, response
  shape and order, list and fleet verdicts, the fleet threshold (one device is not enough, two are;
  malware needs its own quorum), TTLs, suppression, 404 when off, 503 with Retry-After for
  every database error including pool exhaustion, 500 for other bugs, no audit, counters).
* `backend/tests/test_detection_origin.py`: §7.6 columns in summaries and ClickHouse, silent
  detections, facet and filter, Data Lake search, the alert's reputation block.
* `backend/tests/test_policy_migration.py`: 0015 backfill and downgrade, and the rebuild of an INVALID
  `ix_alert_tenant_sha256`; 0064 stores `intel_prevention` off in existing versions.
* `backend/tests/test_intel_feed.py`: the contract vector, signature and pinned keys, every C7 rule, canonical form,
  anti-rollback and the delta base, the last valid package kept, ring change, suspension and resumption, the offline
  import, the sync cycle against a fake `dist` (license bearer, deltas, missing link, refused delta, errors), the lookup
  with the option on and off, suspended and expired feed, expired entry, the tenant's allow entry winning, the policy
  option (risky, recommended on, never in the chunk), C6 in every tenant, console and gauges; the feed's malware in
  the `av_blocklist` only with `intel_prevention` (not PUA, not with the option off or absent, the feed suspended or
  turned off), the tenant's allow entry as the exception, the tenant's own entry winning, the order and cap, and
  `refresh_blocklists` recompiling only when what the feed blocks changes (synthetic hashes only).
* `signer/tests/policy.rs`, `signer/tests/db_integration.rs`: both kinds signed in order and checked
  with the agent's parsers.
* `web/src/pages/reputation/reputation.test.tsx`, `web/src/pages/alerts/alerts.test.tsx`,
  `web/src/pages/policies/editor.test.tsx`.
