# Security model

Each control lists the test or check that demonstrates it. Test files are under `backend/tests/`.

| Area | Control | Evidence |
|---|---|---|
| Exposure | Console API denies by default; only login/refresh/logout/health are public | `test_api_authz.py::test_every_non_public_route_requires_authentication` walks the route table |
| Exposure | Agent server publishes only the contract routes; everything else 404 | nginx config; deployed check (`/api/devices`, `/agents/`, `/metrics` → 404 on the agent port) |
| Exposure | Databases have no published ports; console binds to 127.0.0.1 by default | `deploy/docker-compose.yml` |
| Secrets | Startup refuses missing, short, placeholder or publicly known secrets | `test_audit_and_secrets.py` (old `SECRET_KEY` defaults, FastAPI tutorial key, `xdrpassword`) |
| Secrets | Credentials stored only as SHA-256 (enrollment tokens, agent bearers, refresh tokens); Argon2id for passwords | `test_gateway_identity.py::test_enroll_returns_the_contract_fields_and_applies_metadata`, `test_api_authz.py::test_responses_never_carry_credentials` |
| Console auth | Forged token with the old placeholder secret, `alg=none` token → 401 | `test_token_signed_with_the_old_placeholder_secret_is_rejected` |
| Console auth | Lockout, uniform failure response, forced password change enforced by the server | `test_login_lockout_after_repeated_failures`, `test_unknown_user_and_wrong_password_look_the_same`, `test_must_change_password_is_enforced_server_side` |
| Console auth | Refresh rotation, reuse detection, immediate logout, disable kills sessions, CSRF header | `test_refresh_rotation_and_reuse_detection`, `test_logout_revokes_the_access_token_immediately`, `test_disabling_a_user_kills_their_sessions` |
| RBAC | `viewer < analyst < responder < admin`; no grant above one's own role; platform admin separate | `test_role_hierarchy_is_enforced`, `test_admin_cannot_escalate_beyond_tenant_or_own_role`, `test_role_requirements_per_action` |
| Tenancy | Every query is scoped to the principal's tenant; foreign IDs are 404; telemetry rows carry the credential's tenant | `test_tenants_cannot_see_or_touch_each_other`, `test_feed_rows_are_stamped_with_the_credential_tenant` |
| Agent auth | Opaque bearer bound to one device; 401/403 semantics of the contract | `test_gateway_identity.py` (14 tests) |
| Input | Hostile XML (XXE, entity expansion), non-UTF-8, oversize bodies, decompression bombs, header mismatches | `test_gateway_status.py`, `test_gateway_feeds.py` |
| Integrity | No false "isolated"/"executed" state; agent evidence drives every transition | `test_actions.py` (10 tests) |
| Integrity | Four-eyes approval for sensitive actions and risky policies: the approver is another account, older than the request, and neither account controls the other nor shares a controller with it (see "Four eyes"); for a policy version the approver is independent of both its author and its publisher, and a rejected version is never republished (R4-02) | `test_four_eyes_for_sensitive_actions`, `test_r1_findings.py::test_four_eyes_cannot_be_satisfied_by_an_account_the_requester_created`, `test_policies.py`, e2e "four-eyes" |
| Signing | Private keys only in the signer (no socket); every envelope/manifest/catalog verified with the agent's own vendored code before it is stored | `signer/tests` (99 tests incl. a real-database run), `vendor/check.sh`, e2e (the real agent verifies) |
| Signing | Envelopes only for allowlisted `(app_id, kind)`, active device of the same tenant, ≤ 900 s; policy chunks ≤ 8 MiB; SUS validity 7 days | `signer/tests/actions.rs`, `policy.rs`, `update.rs` |
| Agent auth | Session re-authentication by token: off by default, only the token that enrolled the device; a lost refresh response can be retried once | `test_registration_token_reauth_is_off_by_default_and_bound_to_the_enrolling_token`, `test_lost_refresh_response_can_be_retried_once` |
| Least privilege | App runs as `openedr_app` (not superuser; audit insert-only); signer as `openedr_signer` (signature columns only); ClickHouse ingest INSERT-only, reader SELECT-only with a tenant row policy that fails closed | `test_app_role_is_not_superuser_and_audit_is_append_only`, `test_clickhouse_users.py` |
| Data integrity | Agent clock cannot expire or scatter data (clamped `observed_at`, original kept); batches fsynced before 202 | `test_agent_clock_cannot_erase_or_scatter_data` |
| Console auth | Login throttling per (user, address) and per user; NUL/invalid usernames are 400; OpenAPI hidden in production | `test_third_party_cannot_lock_out_a_user_from_another_address`, `test_nul_in_username_is_a_client_error` |
| Tenancy | Disable a tenant (everything stops at once), purge its data — every PostgreSQL table and every ClickHouse table, including typed tables and the IOC index, and its data lake reader — with a tombstone and audit kept | `test_tenant_disable_enable_and_purge` |
| Recovery | Backup → empty stack → restore: identical counts (incl. typed tables, IOC index, alerts), audit chain verified, tampered backup refused, the real agent resumes, views keep ingesting | `e2e/run.sh dr` |
| Four eyes | Requester and approver must not control each other nor share a controller. Whoever creates an account or issues its credential controls it until the account has set its own password and second factor and `OPENEDR_FOUR_EYES_INDEPENDENCE_S` (24 h) has passed. A request whose requester's account was deleted (the reference becomes NULL) cannot be approved: 409 `author_unknown` for actions, policy versions (author or publication requester; the platform-written version 1 of a base policy checks the requester only) and allow entries; reject or cancel it and make it again. **Limit:** without an identity provider the platform cannot prove two accounts are two people; one administrator who provisions two accounts and waits out the window can pair them (use SSO when available; review `user.create`/`user.reset_password` in the audit) | `test_r2_findings.py::test_one_person_cannot_request_with_a_controlled_account_and_approve`, `test_grandchild_account_cannot_approve` |
| RBAC | Only a platform administrator manages a platform administrator; nobody manages a role above their own | `test_tenant_admin_cannot_take_over_a_platform_admin` |
| Tenancy | Usernames qualified with the tenant slug: no cross-tenant collision or probing | `test_usernames_are_scoped_to_the_tenant` |
| Data lake | Reader row policy on every ClickHouse table; ingest user cannot read; search values bound, identifiers from a registry; hostile filters rejected | `test_search.py` (`test_reader_row_policy_covers_typed_tables`, `test_ingest_user_fills_typed_tables_without_read_rights`, `test_search_rejects_bad_input_and_injection`, `test_another_tenant_sees_nothing`) |
| Alerts | One alert per agent alert even on redelivery; triage needs analyst; tenant-scoped | `test_alerts.py` |
| Audit | Anchors (`<max id>:<digest>`) detect a removed tail or rewritten history, even by the PostgreSQL owner, when checked against a copy the attacker cannot change: the API log shipped off the host. The ClickHouse copy is in the same stack. Rows written after the last anchor (≤ 60 s) are not covered | `test_audit_anchor_detects_tail_truncation_by_the_owner`, `test_audit_chains.py` |
| Routing | Cross-routed requests after a restart are refused (503), not served | `test_cross_routed_requests_are_refused_not_served`; e2e DR phase |
| Console auth | TOTP MFA (RFC 6238, ±1 step, no replay), single-use second-factor token, recovery codes (single use, hashed), secret sealed with AES-256-GCM; mandatory for every user by default (0044; tenant settings: idle 30 min, session 8 h, enrollment tokens ≤ 90 days, weakening needs a reason, `test_tenant_settings.py`); admin reset counts as credential issuance | `test_mfa.py` |
| Four eyes | Requester and approver must not control each other (creation or credential issuance, transitively) | `test_one_person_cannot_request_with_a_controlled_account_and_approve` |
| Data lake | One ClickHouse reader per tenant with the tenant pinned (CONST): SQL text, SETTINGS or HTTP parameters cannot switch it; no shared reader | `test_clickhouse_users.py`, `test_api_reads_through_the_pinned_tenant_reader` |
| Audit | One chain per tenant (no global lock); anchors = digest of every chain head, logged by the API and stored in ClickHouse by the gateway every 60 s; `verify-audit --from-datalake` | `test_audit_chains.py` |
| Abuse | nginx limits each agent by device id (5 r/s, burst 50) with a per-address ceiling; the second factor shares the login budget | `e2e/smoke.py` (per-device limit) |
| Alerts | Thousands of alerts in one batch never block a device's queue (chunked inserts); AV verdicts classified by the AV result, not the forwarding policy | `test_a_batch_with_thousands_of_alerts_is_accepted`, `test_av_detection_hash_and_more_typed_feeds` |
| Updates | Package and catalog metadata only for platform administrators | `test_update_packages_are_not_visible_to_tenant_users` |
| Agent releases | Uploads and CI imports verified with the vendor's Ed25519 public key only. For imports: `release.json.sig` first, then each payload's size and SHA-256 against it, `verify_payload`, and name = manifest version and arch. Order by signed version, never by source metadata. The read-only GitHub token lives only in `release-sync`, goes to the API origin only (never across a redirect), and appears in no response or log. A refusal is never stored. The full installer carries a single-use grant, like the thin script | `test_release_sync.py`, `test_release_channels.py`, `test_full_installer.py`; `docs/features/agent-releases.md` §2 |
| Audit | Append-only (DB trigger) hash-chained audit trail | `test_audit_chain_verifies_and_rows_are_immutable` |
| Containers | Non-root (UID 10001 / nginx 101), read-only root FS, `cap_drop: ALL`, `no-new-privileges`, resource limits, images pinned by digest | `deploy/docker-compose.yml`, `docker image inspect` |
| Supply chain | `uv.lock` and `package-lock.json`; Actions pinned by commit SHA; `pip-audit`, `npm audit`, gitleaks in CI | `.github/workflows/ci.yml` |
| ClickHouse | No `default` user; owner `openedr` only for migrations; services use `openedr_ingest`/`openedr_reader` | deployed check: `default` → "no user with such name"; `test_clickhouse_users.py` |
| CI/CD | CI on GitHub-hosted runners by default; fork pull requests never reach a self-hosted runner; workflow-level `contents: read`; gitleaks fails the build. Deploy: main only, `vars.OPENEDR_DEPLOYERS`, green CI, signer image by digest, dedicated runner on the production host in the `production` environment (required reviewers configured there) | `.github/workflows/deploy.yml`, `docs/OPERATIONS.md` |

Implementation status and known gaps are in `docs/STATUS.md`.

## Install and gateway hardening (11/2026)

The agent contract is never changed for these controls: where the agent cannot give a proof, the platform records it and raises an alert instead of refusing. Tests: `test_pkg_access.py`, `test_deregistration.py`, `test_enrollment_hardening.py`, `test_license.py`.

- **Install payload**: `/install/payload/<grant>/<sha256>.tar.gz` serves only before the grant is used and only the payloads its install plan selected (`install_grant.allowed_sha256`); every refusal is the 404 of an unknown path, audited and rate-limited.
- **Package routes**: `OPENEDR_PKG_ACCESS=strict` (default; `open` is the legacy rollback) serves `/pkg/` only to a device bearer, an unexpired install grant, or the source address of a device of an enabled tenant seen within `OPENEDR_PKG_KNOWN_HOST_DAYS` (30), because the agent's updater sends no credential. Behind NAT the address match is a soft control. Catalogs and the GPL offer stay public. The gateway must see the real client address (nginx already sends `X-Forwarded-For $remote_addr`; `OPENEDR_TRUSTED_PROXIES` must list nginx).
- **Deregistration**: completed only with the device-key proof of possession or an open signed `uninstall` maintenance token. Today's agent sends neither in its deregister call, so without a token the device stays `active`, a high alert is raised and an administrator confirms or dismisses (`/api/devices/{id}/deregister/confirm|dismiss`).
- **Enrollment**: new tokens default to 100 uses and 7 days; the agent's own `group` counts only on tokens with `allow_agent_group`; tenants can set `require_pop` to refuse keyless sessions. Install links default to single-use and 8 hours because the Windows MSI takes the secret only as a command-line property.
- **License**: every installation holds a SEGARK license (free = 50 endpoints, from the portal); without a valid EDR license there is no allowance for NEW endpoints, the console says so and the release importer pulls nothing new. The license only decides the enrollment of a new identity (`409 seat_limit_reached` / `license_required`, `503 enrollment_unavailable`; observe mode by default, enforce by switch); it never revokes a session or touches an enrolled agent (docs/features/license-seats.md).
- **Service principals (API v1, `openedr/service_principal.py`)**: a service account's `oedrsvc_` token is
  accepted only by `/api/v1` and the SIEM collector; every console route answers 401. It acts as a shadow user
  (`app_user.is_service`, same id, role = `max_role`, never above `responder`, no usable password, refused at
  login and hidden from user management), so roles, tenant isolation and the audit trail of the console
  apply unchanged; the audit records it as `actor_type=service_account`. Scopes gate each route. Response
  actions add guardrails: device groups, the `segark.protected=true` tag, an hourly cap of containment and
  remediation actions, the tenant's `automation_paused` switch and a mandatory `Idempotency-Key`. A service
  account never approves (no approval route in v1). Limits: the per-account rate limit is per API process
  (nginx limits per address in front); the token is a static bearer (rotation with an overlap of at most
  7 days, IP allowlist, expiry ≤ 365 days); device groups bound response actions, not reads.
- **Second approval is a tenant setting** (`policy_settings.require_second_approval`, off by default since
  30/11/2026, owner's decision: market practice, the roles decide). The signer reads it (column-level `SELECT`,
  migration 0065), so with it off a principal of the API who can queue a sensitive action gets it signed: the
  role check, the reason and the audit trail are the controls. A database writer who can flip the setting
  could also bypass the signer's four eyes; the setting change is audited (`policy.settings`).
- **Limit of the signer's four-eyes check**: with the setting on, the signer compares only `approved_by <> requested_by` at signing time. The independence rules (accounts that control each other, the 24 h window) are enforced by the API when the approval is made; the signer does not re-check them, so a database writer who can set `approved_by` directly could pair two accounts. The signer's database role and the audit trail are the compensating controls.

## Reporting a vulnerability (security advisory process)

Do not open a public issue for a security problem. Report it privately to **support@segark.com**
(subject `SECURITY`) or through GitHub's private vulnerability reporting on this repository. Include the
affected version, the steps to reproduce and the impact. We acknowledge reports, agree on a disclosure
date with the reporter, and publish a GitHub security advisory with the fix. Issues in the agent (Linux or
Windows sensor) follow the same process.
