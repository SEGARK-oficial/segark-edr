# Self-protection and backend pins (Onda 4 round 2, team TLS)

Agent contract (SEGARK agent, `CONTRATO_BACKEND_v1`): §15 (maintenance authorization)
and §17 (backend pins by policy, Live Response reserve pin). Since migration 0042 (secure defaults) the
recommended threat protection policy **requires a maintenance token to uninstall** and puts the kernel
anti-tamper in `enforce`; before it, no token was required (D16). Revocation stays off (D12).

## 1. Uninstall authorization (§15)

### Policy

Threat protection → section **Autoproteção** → "Exigir token para desinstalar"
(`self_protection.uninstall_requires_token`, default `true` since migration 0042 — tamper protection on;
`false` before). It becomes the `self_protection` chunk
`{"v":1,"uninstall_requires_token":<bool>}`, sent **only to agents that announce `self_protection`** in
`<policy chunkKinds>` (an older agent would refuse the whole manifest). Migration 0024 writes the section
(`false`) into every existing threat protection version, like 0019 did for `updating`: no host changes
behaviour.

On the host, with the requirement on, `sensor-installer uninstall` without a valid `--token <file>` exits
**68** before stopping any unit or removing any file. A token passed is always checked.

### Issuing a token

Device page → "Token de manutenção (desinstalar)" (admin only):

| Rule | Why |
|---|---|
| role `admin` | uninstalling removes the protection from a server |
| `purpose` `uninstall`, or `maintenance`: on Linux the window of `sensor-installer maintenance start --token` (agent contract §18.2, [sensor-silenciado.md](sensor-silenciado.md)); on Windows only with the announced `tamperPasswordReset` capability | a token only for what the host consumes |
| account with MFA **and a fresh TOTP code in the request** (`mfa_code`; replay of the last accepted step refused; failures throttled like the login's second factor; recovery codes not accepted) | the console session alone is not enough |
| reason (8–500 characters) and validity 1–24 h (`validity_hours`; a database CHECK keeps the window ≤ 24 h) | the agent refuses a longer window |
| device `active` and of the caller's tenant | the signer re-checks both |
| audit: `device.maintenance_token.issue` (reason, validity, `not_after`), `device.maintenance_token.mfa` (failure), `device.maintenance_token.download` | traceability |
| download only by the administrator who asked for it, while valid (`410` after `not_after`), `Cache-Control: no-store` | the file is a bearer authorization |
| download **once** (audit B2): the same request erases the envelope from the table (`envelope = NULL`, `downloaded_at`); a second download is `410 already_downloaded`, the console shows "Baixado (não fica guardado)" | a database leak or a stolen session after the download exposes nothing usable |
| list and detail never return the envelope | same |

API:

* `POST /api/devices/{id}/maintenance-tokens` `{"purpose":"uninstall","reason":"…","validity_hours":4,"mfa_code":"123456"}`
  → `201` with the token state (`queued`);
* `GET /api/devices/{id}/maintenance-tokens`, `GET /api/maintenance-tokens/{id}` (admin);
* `GET /api/maintenance-tokens/{id}/download` → the envelope (`application/json`, attachment), once.

**Why once rather than a second TOTP on the download (B2):** the token is already minted with a fresh TOTP
code, and the remaining risk is the signed envelope at rest: a database dump or backup, or a hijacked console
session, during the token's validity. Erasing it at the (single) download removes both, without a second code
prompt; losing the file costs a new token (another code, audited). A second TOTP on each download would still
leave the envelope in the database for up to 24 h.

### Signing

`maintenance_token` rows (migration 0024) are signed by `openedr-signer` with the **action key** as an
action envelope (`appId` `MAINTENANCE`, `kind` `MaintenanceAuthorization`, `issuedAt`/`expiresAt` =
`not_before`/`not_after`, random nonce, `payload` `{"purpose":"uninstall"}`), self-checked with the agent's
offline verifier (`sensor_wire::maintenance::verify_maintenance_token`), see `signer/SPEC.md`. A token is never
an `action` row and wakes no device; the agentd would refuse it anyway (`unknown_kind`). Refusals
(`device_not_active`, `device_tenant_mismatch`, `expired`, `invalid_window`, …) leave `state = failed`.
The signer also signs only a token whose `requested_by` is set and is an enabled administrator of the token's
tenant with MFA active (audit B3, `requester_invalid` otherwise): it asks the database through the
`maintenance_token_requester_ok(token)` `SECURITY DEFINER` function of migration 0025 and still reads nothing of
`app_user` itself.

The platform cannot know whether a token was used: `uninstall --token` always deregisters, so the device
moving to `deregistered` is the proof. The agent's stop/down alerts report a sensor that goes quiet
([sensor-silenciado.md](sensor-silenciado.md)). The tamper-protection capabilities of each agent build are
announced in its device status; security issues go through the advisory process in `docs/SECURITY.md`.

## 2. Backend pins by policy (§17.1, §17.2)

The site pins `OPENEDR_SPKI_PINS` (current and reserve, `deploy/pki/gen-server-cert.sh`) become the
`tls_pins` chunk `{"v":1,"pins":[…],"not_before":OPENEDR_TLS_PINS_NOT_BEFORE}` for every device that announces
`tls_pins`. The agent **adds** the pins at once and **drops** the ones no longer listed only after
`not_before` and a full handshake with a listed pin, so a wrong list never cuts a host off. Invalid site pins
(none, more than 8, not 64 lowercase hex, all zeros) produce no chunk: the agents keep what they have.

Rotation:

1. the reserve key is in the pins since the installation;
2. switch nginx to the reserve key/certificate;
3. generate a new reserve, set `OPENEDR_SPKI_PINS=<reserve>,<new reserve>` (optionally
   `OPENEDR_TLS_PINS_NOT_BEFORE` a few days ahead) and run `openedr migrate` (or the deploy does), which
   recompiles every tenant: the new manifest reaches each announcing agent on its next policy check;
4. the device's health shows `<tlsPins>` (check "Pinos TLS do backend": source, accepted pins, pins still
   retiring), informational only.

## 3. Live Response reserve pin (§17.3)

For agents that announce `tls_pins`, the `LiveTerminal` payload carries `relaySpkiPins` (the site pins); the
agent adds one `--spki-pin` per pin to `reverse_terminal`, so a relay certificate rotated to the reserve key
keeps Live Response working. Older agents get the payload of before (their `TerminalPayload` refuses unknown
fields). The site bundle keeps ONE `--spki-pin` in `terminal.fixed_args` on purpose: a `reverse_terminal`
before round 2 refuses the option repeated.

## 4. TLS resumption and CRL (§17.5)

Agent side only: with `tls.revocation_policy` other than `off` the agent disables TLS session resumption, and
can refresh a CRL from `tls.crl_url`. The platform publishes no CRL today (revocation off by default, D12); if
one is wanted, pre-sign it with the stack CA at rotation (`nextUpdate` 30 days) and serve it statically from
nginx, keeping the CA key offline.

## Evidence

### Windows: central authorization for password reset

Windows agents announcing `capabilities.schema=1` and `tamperPasswordReset=true` accept an offline,
single-use authorization to reset the local uninstall password. An administrator with MFA requests
purpose `maintenance`, supplies a fresh TOTP and a reason, and downloads the signed token once.
The console never asks for the new host password and the API never stores it.

On the host, use `openedr-setup reset-tamper-password --maintenance-token FILE` elevated or as SYSTEM,
and supply the new password as one stdin line. The helper verifies the existing action-key signature,
tenant/device binding, purpose and maximum 24-hour window. It loads the enrolled identity from the
protected credential store (DPAPI on Windows), not from command-line identifiers. Keys and revocations
are reloaded per operation. An OS file lock, durable nonce ledger and clock watermark prevent
concurrent reuse and clock rollback; the nonce is consumed before changing the Argon2id verifier.
Failure or interruption after consumption requires a new token.

This operation authorizes a password reset only. Token purposes are issued only for what a device
announces in its capabilities: the API rejects the others and the console does not offer them. The local
password and the signed upgrade authorization remain separate. Capability status per agent build is in
`docs/features/windows-agent.md`; security issues go through the advisory process in `docs/SECURITY.md`.

* Backend: `backend/tests/test_tls_maintenance.py` (chunk mirrors, gating by announced kinds, rotation changes
  the desired manifest, `relaySpkiPins` only to announcing agents, `<tlsPins>`, token issuance with role/MFA/
  window/tenant/replay refusals, download rules and audit, the 24 h CHECK), `test_policy_migration.py` (0024
  section up and down).
* Signer: `signer/tests/maintenance.rs` (envelope verified by the agent's offline verifier, wrong device,
  expiry, other key, hostile rows), `signer/tests/policy.rs` (`tls_pins`/`self_protection` parsers and signing
  order), `signer/tests/actions.rs` (`relaySpkiPins`), `signer/tests/db_integration.rs` (signed/failed tokens,
  least privilege on `maintenance_token`, no action row, nothing in the logs).
* Console: `web/src/pages/devices/devices.test.tsx` (token card: MFA code required, only the requester's token
  downloadable; analysts do not see it).

## Integrity: the reported manifest hash (round 2 contract with the agent)

`<integrity manifestSha256="<hex64>">` (the sha256 of the signed manifest the host verifies itself against) is
stored with the status. When the device's architecture has releases on this platform, the gateway compares it
with their `agent_release.manifest_sha256` (withdrawn ones included) and keeps the verdict in the snapshot
(`integrityManifest`: `known`/`unknown`). `unknown` with `state` `ok` or `error` makes the `integrity` check
**bad** (`integrity_unknown_manifest`): the host runs a payload this platform never published (installed from
elsewhere, or a manifest swapped together with the release key). No release of that architecture yet, or no
hash reported (an older agent): no verdict.


## Self-heal and kernel anti-tamper (agent K5)

Agent contract: SEGARK agent self-repair and self-protection contract (02/11/2026).

### Policy

Threat protection → section **Autoproteção**, three new fields in `self_protection`:

| Field | Values | Default | What it does on the host |
|---|---|---|---|
| `integrity_self_heal` ("Autorreparo") | bool | `true` (D12) | When the hourly verify finds a deviated binary, unit or our drop-in, the root `sensor-repair` reinstalls the agent from the **signed payload it kept at install/promote time** (never from the tampered disk) and restarts the services. Admin conffiles and site files are not touched. Never runs on hosts in `package` update mode |
| `integrity_self_heal_max_per_24h` ("Máximo de reparos em 24 horas") | 0..4 | `1` | Attempts per 24 h (each one restarts the agent); 0 turns self-heal off |
| `mode` ("Proteção dos arquivos e processos do agente") | `off` / `audit` / `enforce` | `audit` (schema); `enforce` in the recommended policy | Kernel anti-tamper: `audit` records and alerts, `enforce` denies writes, unlink, rename, attribute changes and fatal signals against the agent (BPF-LSM; without it, only writes through fanotify) |

**Compatibility.** The agent parses the chunk strictly: an agent before K5 would refuse the new keys (and then its
`uninstall` would treat the unreadable chunk as "token required"). So the compiler sends the §15.1 chunk
(`{"v":1,"uninstall_requires_token":…}`, byte for byte what those agents already received) to every device, and the
**whole section** only to devices whose last status carries `<selfHeal policySchema="2">`
(`compiler.self_protection_schema`). Migration 0034 writes the three defaults into every stored threat protection
version (stored values win): no host changes behaviour, and no older agent's desired manifest changes. The signer
validates the chunk with the re-vendored `sensor_wire::maintenance::SelfProtectionPolicy` (vendor update K5).

### Status

| Element | Stored (recognised tokens and numbers only) |
|---|---|
| `<selfHeal enabled last result count24h max24h policySchema/>` | `enabled` `true`/`false`; `result` one of `none`, `not_needed`, `healed`, `failed`, `payload_invalid`, `no_payload`, `interrupted`, `vetoed_package`, `vetoed_local`, `vetoed_policy`, `rate_limited`; `last` Unix seconds (0 = never, dropped); counts 0..9999; `policySchema` digits |
| `<antiTamper mode mechanism state denied24h audited24h/>` | `mode` `off`/`audit`/`enforce`; `mechanism` `bpf_lsm`/`fanotify`/`none`; `state` `active`/`unavailable`/`error`/`off`; counters |

Device health (both with SQL twins in `device_health.state_expr`):

* `self_heal`: **bad** (`self_heal_failed`) with `failed`/`payload_invalid`/`no_payload`/`interrupted` and the last
  attempt within 24 h of the status (or no attempt time); **warning** with a repair attempt in the last 24 h
  (`self_heal_recent`: the agent was tampered with, even if it healed) or with a vetoed/over-ceiling result while
  `<integrity state="deviated">` (`self_heal_blocked`); **unknown** with an unrecognised result; ok otherwise
  (`self_heal_ok`, `self_heal_disabled`). No element: off (an agent before K5).
* `anti_tamper`: **warning** with `state="error"` (`anti_tamper_error`) or `unavailable` while the mode is `enforce`
  (`anti_tamper_unavailable`); off with `off`; ok with `active` or `unavailable` in audit (`anti_tamper_detect_only`);
  unknown with an unrecognised state.

### Alerts (`detections` feed)

| `policy_id` | Severity | One alert per | Summary fields |
|---|---|---|---|
| `SENSOR-SELF-HEALED` | medium | device, manifest version, repair attempt (`tentativa`) and day | `self_heal_result`, `self_heal_attempt`, `manifest_version`, `repaired`, `count_24h`/`max_24h`, `deviated_paths` |
| `SENSOR-SELF-HEAL-FAILED` | high | same | the same plus `self_heal_reason` |
| `SENSOR-TAMPER-BLOCKED` | high when denied (`acao=negada`), medium when audited | device, (operation, target, process) and 10 min | `tamper_action`, `tamper_operation`, `tamper_target`, `tamper_signal`, `actor_comm`/`actor_pid`/`actor_uid`, `suppressed` |

MITRE `T1685` (ATT&CK v20.1 Disable or Modify Tools, formerly `T1562.001`: docs/AGENT_FEEDS.md §5.1) for all three.
Without `tentativa`, the self-heal alerts are keyed by the agent's `alert_id`.

The anti-tamper agent's `authorized`/`requestedBy`/`component` on `SENSOR-STOPPING`, the other `SENSOR-TAMPER-*`
rules, the platform's own `SENSOR-SILENCED` (a device that stopped talking: the agent's alerts cannot arrive with the
uplink down) and the console category "Adulteração do agente": [sensor-silenciado.md](sensor-silenciado.md).

Evidence: `backend/tests/test_self_heal.py` (parsers, checks and their SQL twins, alerts and their idempotence,
compiler gating by `policySchema`, schema), `test_policy_migration.py` (0034 up and down), `signer/tests/policy.rs`
(K5 chunk accepted, out-of-range refused), `web/src/components/health.test.tsx`.
