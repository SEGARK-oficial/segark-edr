# Implementation status

## Round 1 (security foundations, durable ingest) — implemented

* New backend (`backend/openedr`): agent-gateway and management API, Alembic and ClickHouse
  migrations, operator CLI.
* Agent contract: `/enroll` (all optional fields), `/devices/{id}/session` (bearer or registration
  token), `/devices/{id}/deregister`, `/devices/{id}/status` (full `computerStatus` incl.
  `sensorHealth`, `logSources`, `policy`, `datafeed`), `/devices/{id}/feeds/{feed}` (durable),
  `/devices/{id}/commands/applications/{apps}` with ETag, two-phase ack.
* Console API: auth, users, tenants, enrollment tokens, devices, actions (with approval), audit.
* Deploy: hardened Compose, split nginx, PKI with reserve key, backup/restore (tested), gated CI/CD.

## Round 2 (agent control plane) — implemented

* Signer (`signer/`, Rust): action envelopes, per-device policy manifests, SUS catalog; agent code
  vendored byte-for-byte and used to self-verify; key rotation re-signs; keyring export.
* Policy types (threat protection, data collection, exclusions, isolation) over the agent's chunk
  kinds, base policy per tenant and type, first-match targets (device, group, tag, all), versions,
  server and workstation policies with device groups (migration 0042), one-administrator publishing with an
  optional second approval independent of author and publisher (R4-02), secure defaults, custom `telemetry_pack`, compiler with
  `chunkKinds` gating, `GET /devices/{id}/policy` + `/policy/chunks/{sha256}`, desired vs applied
  (`docs/features/policies.md`).
* Updates: package upload (anti-rollback `sequence`), catalog publish, `/sus/catalog.json`, `/pkg/…`.
* Automatic updates, Ed25519 (`docs/features/updates.md`): per-arch catalogs from the release selection
  and the imported AV content packs, `<update>` status per device, platform keys page with an audited
  offline-backup confirmation.
* Site bundle (`GET /api/site-bundle`): overlays for the agent's own configs, CA, keyrings, `install.sh`.
* `action_result` feed closes actions (LiveQuery results stay in the data lake).
* Every finding of the round 1 blind audit (N-01…N-23) addressed; see the remediation report.
* End-to-end test with the real agent (`e2e/`), including disaster recovery; CI job when the agent
  repository token is configured.

## Round 3 (data lake, alerts, investigation) — implemented

* Typed ClickHouse tables per agent feed and an IOC index, filled by definer-security views and
  back-filled by migrations; tenant row policy on every table.
* Alerts from `detections`/`av_events`, triage (status, assignee, notes, history, bulk), stats.
* Search API (typed fields or agent column keys, operators, text, keyset pagination), IOC lookup,
  related events, process tree, device timeline, LiveQuery results, dashboard.
* Sensor emulator for the e2e test (the agent's own sensor wire into the real agentd): detection →
  alert → investigation → triage → tenant isolation, and the same after disaster recovery.
* New console on `/api` (`web/`, React + TypeScript), unit tests and a Playwright run against the stack.
* Round 2 audit findings: four-eyes approver independence (transitive control), platform admin
  protection, tenant-qualified usernames, nginx re-resolution + service marking, audit anchors,
  update metadata restricted, canonical device targets, view-aware backup/restore.

## Round 4 (hardening) — implemented

* Console MFA (TOTP + recovery codes, tenant policy, admin reset), console screens.
* Four eyes: requester and approver must not control each other (R3-01).
* Pinned per-tenant ClickHouse readers (R3-03), database-scoped user names (R3-09), 503 on a slow or
  unreachable data lake (R3-07), audited investigation reads (R3-08).
* Chunked alert inserts (R3-02), AV verdict classification and hash extraction (R3-04), typed
  container and security-policy tables (R3-12).
* Per-tenant audit chains (N-15), anchors in ClickHouse every 60 s (R2-04).
* Per-device rate limiting in nginx, nginx user configurable for the TLS key (R3-05), healthcheck
  start periods, signing key rotation exercised end to end, LICENSE/NOTICE/third-party inventory.
* Observability overlay (Prometheus, Alertmanager, Grafana, 33 alert rules with runbooks),
  multiprocess metrics for multi-worker containers.
* Encrypted backups with verified off-host copies, PostgreSQL WAL archiving and point-in-time
  recovery; the restore re-provisions the ClickHouse users.
* High availability overlay (`deploy/ha`): two gateway and two API replicas, PostgreSQL streaming
  replica with scripted failover/failback, fault-injection test (`deploy/ha/failover-test.sh`);
  nginx connect timeout and idempotent re-send for agent requests; 503 `database_unavailable`
  instead of 500 while PostgreSQL is down.
* Ingest load test with service-level checks (`e2e/run.sh load`).
* CI actions on their Node 24 releases, pinned by commit.

## Platform UX round — implemented

Owner request (2026-10-22): a complete EDR console, a one-line installer, policies by form,
Live Discover, Live Response, and as much of the agent as possible. One guide per feature in
`docs/features/`.

* **Thin installer** (`installer.md`): one command on the host; per-token secret link, pinned TLS
  (`--cacert` + `--pinnedpubkey`, measured on five clients), signed agent payload verified by its own
  `sensor-installer`, single-use install grant instead of the token, Live Response configured on the host.
* **Policies** (`policies.md`): four types (Proteção contra ameaças, Coleta de dados e investigação,
  Exclusões, Isolamento) mapped to the agent's chunks; a recommended base policy per type; ordered list,
  first match wins (device, group, tag, all); form editor with "Não recomendado"; the agent's 109
  scheduled queries and custom ones (`telemetry_pack`); hosts without an eBPF sensor still get every
  setting that does not depend on it.
* **Live Discover** (`live-discover.md`): 157 queries (the agent's 109 + 48 curated hunting/IR ones), all
  validated against the real agent; typed variables; saved queries; runs on up to 500 devices with
  per-host results and CSV export; table browser of the agent's 78 tables.
* **Live Response** (`live-response.md`): the agent's reverse terminal through a new relay (ES256 JWT per
  session, single-use operator ticket, append-only transcript, audit), response actions aligned with the
  agent (isolation with exclusions, scan, clear threats, quarantine inventory with four eyes).
* **Console** (`console.md`): area navigation, global search, light/dark themes, device health in four
  states from the agent's own status (agent crashes included: `<crashes>` warns for 24 h on a new panic and is
  grouped by component, version and location), detections queue with facets, device page with tabs
  and the effective prevention indicator (ativa / só detecção / pedida sem aceite), dashboard that filters on
  click, code splitting.
* **R4 audit findings** R4-01…R4-10 addressed (R4-01 within the limits stated in `SECURITY.md`); agent
  coverage map: `docs/features/agent-coverage.md`.

## Agent release pipeline round (W3.7, platform side) — implemented

Owner request (2026-10-22): the agent's CI publishes signed releases; the platform imports them,
offers them per channel and architecture, and adds a full/offline installer.
Guide: `docs/features/agent-releases.md`.

* **Importer** `release-sync` (`python -m openedr.release_sync`, one compose service with a lease row; the
  read-only GitHub token lives only there):
  - sources: GitHub Releases, or an HTTPS index;
  - verifies `release.json.sig`, then each payload's size and SHA-256 against it, then `verify_payload`, and
    requires the manifest's version and arch to match the asset name;
  - orders by signed semver; keeps `KEEP` per arch and channel;
  - refusals are audited and shown, never stored; the `Authorization` header never crosses a redirect.
* **Channels and selection** (migration `0014`): `agent_release` channel/source/promotion;
  `agent_release_selection` per arch (stable|beta; latest | N-1 | pinned; auto-promote); withdrawal stays
  the kill switch. Uploads are stable and promoted. API: promote, selection, sync status / run now.
* **Installers**:
  - the thin script checks the platform first (`/install/check/<grant>`) with a precise diagnosis, and has
    clear arch, glibc (exit 21) and kernel messages;
  - **full installer**: one `.sh` with both signed payloads appended after a marker and the same site block.
    A single-use grant counts one use of the link; the host installs without `/install/payload` and still
    enrolls.
* **Console**: channel and source badges, promotion state, a per-arch selection editor with in-page
  confirmation, the import status with "Sincronizar agora", and "Baixar instalador completo" per link.

## Onda 4 round 2, team TLS (W4.6 pins, W4.1c maintenance) — implemented

Agent contract §15 and §17. Guide: `docs/features/self-protection.md`.

* **Pins by policy**: the site pins become the `tls_pins` chunk (with `OPENEDR_TLS_PINS_NOT_BEFORE`), only for
  agents that announce it; `<tlsPins>` shown as an informational health check.
* **Live Response reserve pin**: `relaySpkiPins` in the signed `LiveTerminal` payload for agents that announce
  `tls_pins`; the site bundle keeps one `--spki-pin` (older relays refuse it repeated).
* **Uninstall token**: threat protection `self_protection.uninstall_requires_token` (default off, migration
  0024 writes it into existing versions); tokens issued by an admin with a fresh TOTP code (1–24 h, audited),
  signed by the signer with the action key and self-checked with the agent's offline verifier, downloaded only
  by the requester (audited). Migration 0024 (`down_revision` 0023, the release rings; chained at the round-2 integration).
* **Signer**: vendored `sensor_wire` at `5597b2d`; `tls_pins`/`self_protection` parsers; `relaySpkiPins`;
  maintenance token pass.

## Deployment model

One stack per company (decision of 2026-10-21). Multi-tenant hosting exists in the code
(`OPENEDR_MULTI_TENANT=true`) and is tested, but it is experimental and not supported for production.

## Pending

| Item | Why it is open |
|---|---|
| Live Response limits: the shell runs as root in the agent's `sensor-responder` (unprivileged as `sensor-spl` on agents without it or in `in_process`; `--no-cgroup` either way), the agent reports no session outcome, the relay is a single instance, no file get/put yet; the root responder is not in the e2e image yet | agent-side limits and no safe upload path yet (docs/features/live-response.md) |
| Detection logic of the real sensor (eBPF, on-access) exercised end to end; `feature_flags`/`sensor_rules` verified only up to the agent | needs a Linux lab host with eBPF (`--privileged` is not allowed on the shared Docker host); the e2e proves the agentd bridge with the sensor emulator |
| Real agent in CI (`e2e-agent` job, private CI only) | needs the private agent test kit |
| SSO (OIDC/SAML) and granular RBAC (four fixed roles today) | not built |
| Correlation into incidents/cases, vulnerability matching | not built |
| Signing keys in a KMS/HSM or Vault (`KeyProvider`) | decision: `.env` for now |
| ClickHouse replication | single node; PostgreSQL replica and gateway/API replicas are in `deploy/ha` |
| Automatic PostgreSQL failover (today `deploy/ha/pg-failover.sh` is run by the operator); exporter and alerts for the replica (no streaming standby, slot lost, lag) | not built |
| `deploy/backup/*.sh` and `e2e/run.sh counts` always use the `postgres` service: after a failover, fail back first | documented |
| Ingest beyond about 9 000 rows/s per stack keeps every row but exceeds the 1 s p95 accept target (OPERATIONS "Service levels and capacity") | scale gateway replicas; measure on target hardware |
| Grafana 13.2.4 and Prometheus 3.13.5 (security fixes, released 2026-10-13 and 2026-10-21) | adopt once two weeks old (from 2026-10-27 and 2026-11-04), per the image pinning rule |
| Release importer against the agent's real GitHub releases; the exact `release.json` of the agent CI | tested with fake GitHub/index servers only; the agent's release workflow is being built in the same round (agent-releases.md §9) |
| GitHub token for the importer reads the agent's source code too (`Contents: read`) | move releases to a releases-only repository (`RELEASES_REPO` in the agent CI), or serve an HTTPS index (agent-releases.md §3.1) |
| Full installer on a real systemd host with the real `sensor-installer` | run with a fake installer only (dash, busybox ash, tests) |
| Motor comportamental em sombra: regra de saúde sobre o `<behavior/>` e tela da frota da contagem por regra (hoje na API e por dispositivo) | aguardam a primeira medição em campo (docs/features/motor-comportamental.md §6) |
| External penetration test | owner |
| Branch protection on `main` and required reviewers on the `production` environment | owner (repository settings) |
