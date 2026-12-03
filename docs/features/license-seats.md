# License seats: admission of new endpoints

The SEGARK license decides one thing: whether a NEW endpoint may enroll. It never revokes a session, never sends a
shutdown, never blocks refresh, policy, telemetry or signed actions, and a commercial refusal is never an answer an agent
can read as removal. This holds for every license state (absent, invalid, expired, revoked locally, clock skew,
downgrade). Code: `backend/openedr/seats.py`, `licensing.py`, `gateway/app.py::_enroll`. Tests: `backend/tests/test_seats.py`.

## What counts as a seat

Installation-wide (every tenant); PostgreSQL is the authority. A device holds a seat while it is enrolled and in service:

| Device state | Seat |
|---|---|
| `active` (online or offline), including deregister-pending (`deregister_requested_at` set) | held |
| `blocked` (temporary block) | held until an explicit retirement |
| `deregistered`, `revoked`, `superseded` (terminal) | freed; the row stays as history |

Console, audit, admission and any report use this one definition (`seats.used_seats` / `seats.occupancy`). The status API
also shows the pre-seat-admission count (`used_before_0046`, active only) next to the new one. No migration was needed to tell
retirement from blocking: they were already different states.

## Capacity (`seats.capacity`, `licensing.entitlement`)

| Stored license | Capacity for NEW endpoints |
|---|---|
| none, invalid signature/claims, expired past its signed grace | 0 (`absent` / `invalid` / `expired`) |
| valid or in signed grace, EDR license | its entitlement below (same capacity in grace) |
| token of another product, or an ambiguous one | 0 (`other_product` / `ambiguous`) |
| `iat`/`nbf` in the future, or installed "in the future" by this clock | unavailable (`clock`): recoverable pause |

How a verified token is recognised (the Pipeline JWT has the same signature and keyring, so a good signature proves nothing
about the product; criteria are the issuer's, `billing_plane/edr.py` + `issuer.py`):

1. `product` claim present: `edr` = EDR license, capacity = the signed `seats` EXACTLY (no floor; missing seats = 0, reissue);
   any other value = another product.
2. No `product` claim (every token issued so far; the issuer does not emit it yet):
   * plan `edr_free` (50 seats, features `linux_agent` + `av_content`, `grace_days` 30): capacity `max(50, seats)`;
   * other plan `edr_*`, or `openedr-*`/`openedr_*` (the manual issuance profile from before `edr_free`, e.g. `openedr-free`) ("legacy EDR", issued by hand): `max(50, seats)` if issued before `LEGACY_FLOOR_ISSUED_BEFORE`
     (2026-11-12, the explicit end of the old floor of 50), the exact signed seats afterwards;
   * other plan with `linux_agent`/`av_content` and no product: AMBIGUOUS. Capacity 0, `reissue_recommended`; enrolled devices
     are untouched;
   * anything else (starter, mssp, enterprise, community, business...): another product.

Fixtures for each shape are in `test_seats.py::test_token_fixtures_are_classified_by_the_issuers_criteria`.

## The decision (`POST /enroll`)

Taken inside the enroll transaction, under the installation lock, with the license, the occupancy and the impact read after
the lock:

* admit when `used < seats`, or when the enrollment REPLACES at least one quiet record of its own host (one for one: net change
  <= 0; works at 50/50 and at 53/50);
* `seat_limit` when `used >= seats`; `license_required` when no usable EDR license; `unavailable` on an inconsistent clock or a
  lock timeout.

Modes (`platform_license.seat_mode`, default `observe`):

* **observe**: computes the verdict, audits `seat.would_refuse`, counts it, refuses nothing. This is the default of the
  release that introduced it, so no installation changes behaviour on upgrade.
* **enforce**: refuses. The transaction rolls back (grant still usable until it expires; `token.uses`, sessions, inventory
  unchanged); only the audit `seat.refused` and the counters are committed. `seat_enforce_from` turns observe into enforce at a
  date (the observation window).

### HTTP answers and the agent evidence

| Verdict | Status / body | Agent reading |
|---|---|---|
| seat limit | `409` `{"error":{"code":"seat_limit_reached",...}}` | Linux/Windows `enroll_with_retry_using`: 409 is not 401/403 and not transient, so `RegisterErrorKind::Permanent` -> `EnrollError::RegistrationFailed` (Linux exit 51, no restart; Windows `state: failed`). No credential or identity is wiped (none exists yet). |
| no usable license | `409` `license_required` | same |
| clock / lock / cannot decide | `503` `enrollment_unavailable` + `Retry-After: 30` | `classify_status` 5xx = `Transient`: backoff honouring `Retry-After`, up to `total_deadline` |

Evidence (first read on `main` 7b48475 of the archived Linux-Agent repository; same code and paths re-checked on
`SEGARK-oficial/segark-edr-agent` `main` 3fda48b, 17/11/2026): `crates/linux/09_cloud_communication_protocol/https_transport.rs::classify_status`
(401->Unauthorized, 403->Forbidden, 408/425/429/5xx->Transient, other->Permanent) and `register_classified`;
`enrollment.rs::enroll_with_retry_using` (Unauthorized -> exit 52 "token recusado", Permanent -> 51, Transient retried with
`Retry-After`); the Windows service reuses the same client (`crates/windows/13_cloud_agent/enroll.rs`, `runtime.rs::enroll` writes
`state\enrollment.json` `failed`). 401/403 (refused token, exit 52) and 410 (device removal, exit 54) are never used for a
commercial refusal. Windows claim (`crates/windows/31_installer_bootstrap/claim.rs`): 401/403/404 = `TokenRefused` ("link
inválido"), 5xx and transport errors retried then `Network`, anything else (409) = `Network` "resposta inesperada" -- never
"token refused", which would tell the operator the link is bad.

## Lock order

One installation-wide transactional lock: the `platform_license` row (id 1) `FOR UPDATE`, the row `licensing.install`,
`remove` and `check_limit` already lock. Order, never reversed:

```
install grant -> install link -> enrollment token -> machine advisory lock (tenant, machine_id)
  -> device rows of that host -> INSTALLATION LOCK -> actions / terminal sessions of superseded devices
  -> new device, session, grant binding -> audit chain advisory lock
```

`audit.record` takes a per-chain advisory lock, so no audit may be written before the installation lock in the same
transaction (the refusal path rolls back first, then updates the counters, then audits). The lock is taken with a 5 s
`lock_timeout`; a timeout is the `unavailable` verdict (503 in enforce, ignored in observe). Retirement (revoke, deregister,
supersede) only frees seats and takes no installation lock; a race with it is conservative (a refusal may count a seat that is
being freed; it never admits above the cap). Unblock goes through `seats.check_transition` (device lock, then installation
lock): blocked devices already hold their seat, so unblock never changes occupancy and is never refused, even at 53/50. A
license swap (`PUT`/`DELETE /api/license`) takes the same lock, so an enrollment sees the old license or the new one, never a mix.

## Retry after commit, replacement, clones

* Grant (Linux installer, Windows): single use. The retry meets the spent grant (403, as before): no seat, and no earlier bearer
  is returned without proof.
* Lost-answer retry (Phase 2, `gateway/enroll_retry.py`): the SAME credential (the spent grant, whose `device_id` names the
  identity it created; or the direct token that enrolled it), the SAME `machine_id`, within `OPENEDR_ENROLL_RETRY_WINDOW_S`
  (600 s) of the earlier identity, and that identity NEVER authenticated: every session still generation 1 with
  `last_used_at` NULL (set by the first authenticated request of any kind, or a package fetch in `strict` mode), no
  `last_status_at`, no pending deregistration, no poll or stream in `device_presence`. Then the earlier identity is superseded
  one for one under the installation lock (same seat, no new seat, no second `token.uses`), also at 50/50 and 53/50. Its bearer
  is never handed back; the retry gets a new identity. Any identity that was ever used keeps the clone rules below. Residual
  race: a first request landing in the same instant as the retry is serialized on the session rows; either the retry wins
  (the agent learns `410 device_superseded`) or the identity was used first and the retry needs its own seat.
* Direct (multi-use) token retried by the same host while the first record is within the presence window and WAS used: it cannot
  be told from a clone, so it needs its own seat (at the cap: 409, nothing changes). Once the first went quiet the retry
  replaces it one for one. Merging on the strength of the request alone would let a clone cut off a running device. Recovery: an
  administrator retires the orphan (revoke) to free the seat at once.
* Reinstall of a quiet host replaces the old record one for one (existing contract section 10). A live twin (clone) is the
  newcomer: it is refused at the cap and the original keeps its protection and link.
* Loss of a credential: administrative recovery bound to the previous device (revoke the old record, enroll again), audited.

## Preflight (indicative)

`GET /install/check/{grant}` (Linux) and `POST /install/windows/claim` (before the link use is taken and the grant minted) answer
the same 409/503 in enforce mode when the installation would refuse, so the host does not download a payload for nothing. They
never refuse when the tenant has a quiet device (a reinstall is possible) and fail open if they cannot decide; `/enroll` is the
authority. The generated installer script prints a specific message and keeps the grant valid.

## Console and API

`GET /api/license` has a `seat` section: `used`, `seats`, `remaining`, `over_by`, `admission.state`
(`open` / `full` / `grace` / `paused` / `unavailable`), the `states` table with the current row marked, `enforcement`
(mode, effective, `enforce_from`, cohort, baseline, counters). `PUT /api/license/enforcement {mode, enforce_from?}` changes the
switch (platform administrator, or the company administrator in a one-company stack; audited `license.enforcement`).
Metrics `openedr_seat_decisions_total{path,mode,decision,reason}` have bounded labels only: no tenant, device, host or token.

## Keys and services

Each process verifies the stored license offline with its OWN keyring (`licensing.keyring`: the built-in key, then
`OPENEDR_LICENSE_PUBLIC_KEYS`, then `OPENEDR_LICENSE_KEYRING_DIR`); nothing is shared at run time. In
`deploy/docker-compose.yml` the license settings reach every service that reads them:

| Setting | api | gateway | release-sync | Why |
|---|---|---|---|---|
| `OPENEDR_LICENSE_PUBLIC_KEYS` | yes | yes | yes | console; seat admission at `/enroll` and the installer preflight; import authorization |
| `OPENEDR_MAINTENANCE_PUBLIC_KEYS` | yes | | yes | console; import authorization (maintenance credential) |
| `OPENEDR_LICENSE_SIGNUP_URL` | yes | | yes | console banner; the importer's message without a license |
| `OPENEDR_ENROLL_RETRY_WINDOW_S` | | yes | | lost-answer retry of `/enroll` |

Before this table was enforced the extra issuer keys reached only the api: with a rotated key in `.env` the console
showed the license as valid and `/enroll` answered `409 license_required` (found by the docs screenshots, PR #92).
`backend/tests/test_deploy_license_env.py` fails when a service that verifies the license (found by the module its
command runs) misses one of these settings, with and without `e2e/compose.e2e.yml`. The keyring DIRECTORIES
(`OPENEDR_LICENSE_KEYRING_DIR`, `OPENEDR_MAINTENANCE_KEYRING_DIR`) are not wired in the compose: they need the same
volume mounted in the api and release-sync (and the license one in the gateway) through an override; the JSON
variables are the supported path there.

## Rollout and rollback

1. Upgrade: migration 0046 (additive). Mode `observe`. Cohort `legacy` if the installation already had devices, `new` otherwise;
   `seat_baseline_devices` records the count at upgrade.
2. Watch `seat.would_refuse` (audit, console counter, metric) for the cohort's window (proposal: 30 days for legacy installations).
3. Schedule (`observe` + `enforce_from`) or switch (`enforce`) per installation.
4. Rollback of the rule: `PUT /api/license/enforcement {"mode":"observe"}`; all data stays. Rollback of the code: `alembic
   downgrade 0045` drops the columns and the index; the previous version ignores them (versions coexist).

Backfill check (equal before and after): `SELECT state, count(*) FROM device GROUP BY state;`; the baseline equals
`SELECT count(*) FROM device WHERE state IN ('active','blocked')` at upgrade time.

## Rollout defaults (migration 0047)

New installations (no legacy cohort) enforce from the start (`seat_mode` default `enforce`). The legacy cohort stays in observe
and gets `seat_enforce_from` = migration time + 30 days (kept if an administrator already scheduled a date). The console shows
the date and "Adiar a recusa em 30 dias" (`POST /api/license/enforcement/postpone {days}`, 1 to 60 per action, at most 120
days from now, audited `license.enforcement_postponed`). Observe remains the override (`PUT /api/license/enforcement`).

## Metrics

`/metrics` (API and gateway) adds PostgreSQL-backed series computed at scrape time: `openedr_seat_decisions_pg_total{decision=
"would_refuse"|"refused"}` (cumulative, survive restarts, same on every replica), `openedr_seat_used`, `openedr_seat_capacity`,
`openedr_seat_enforcing`. No identity, tenant, host or token in any label.

## Phase 2 (docs/licensing-contract-v2.md)

* Identity: `install_id` + Ed25519 key generated once (`install_identity.py`); the private half is AES-256-GCM sealed with a key
  derived from `OPENEDR_MFA_KEY` (label `openedr/install-key/v1`, AAD = install_id) in `platform_license.install_key_sealed`;
  never returned or logged. Needs `OPENEDR_MFA_KEY` (503 `identity_unavailable` otherwise, nothing written).
* License v2 (`licensing._check_v2`): exact `typ`/`ver`/`iss`/`aud`/`product`; `seats` exact (0 allowed); `inst`/`inst_key`
  mismatch = `bound_elsewhere` (0 new seats, fleet untouched; also while this installation has no identity); `rev` below the
  highest imported for (`sub`, `inst`) = `stale_revision` at import (table `license_revision`). Importing a bound-elsewhere
  license is refused so it cannot zero a working one. v1 keeps the Phase 1 rules.
* Offline request (`POST /api/license/request`, `cli license-request`), bundle import (`POST /api/license/bundle?dry_run`,
  `cli license-bundle FILE [--apply]`): verified, diff shown, confirmed, audited. A bundle only ADDS `segark-maint-*` keys; license
  keys never arrive in a bundle (they would let a bundle forge capacity) and are listed as ignored.
* Maintenance credential: stored like the license (`PUT/DELETE /api/license/maintenance`); `licensing.import_authorization`
  decides the release importer's bearer per index URL. A track of the SEGARK distribution server gets the database
  credential only: an EDR license (v1 EDR kinds or v2; valid or in grace; not bound elsewhere; an inconsistent clock pauses
  admission, not the import), then a maintenance credential for the stable tracks of its scope (never beta, never a generic
  index); `OPENEDR_AGENT_RELEASE_INDEX_TOKEN` is ignored there, with a warning (log and console), since the license lives in
  the database only. A third-party index gets that operator token, never the license (agent-releases.md §3.3). A Pipeline,
  foreign or ambiguous token imports nothing new; what is imported stays. Content age and failures:
  `agent_release_sync.content_updated_at` / `failures_since_ok`.
* Air-gap (`POST /api/agent-releases/bundle`, `release_sync --import-bundle`, `cli release-bundle`): the same `Importer` over a
  flat tar (release.json, .sig, assets, timestamp.json(.sig)); hostile archives refused; no license needed, no network.
* Usage report (`POST /api/license/usage-report[/preview]`, `cli usage-report`): counters only, derived from device history,
  monotonic `seq`, clock gaps detected, restore/missing declared by the operator. Never sent.
* Level 0: `tests/test_licensing_v2.py::test_the_offline_paths_perform_no_network_io` and the air-gap test fail on any socket or
  real HTTP transport use.

## Not in this phase

Checkout/Stripe and the portal side (billing-plane), agent changes (signer tickets).
