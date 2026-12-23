# Policies

Typed policies on top of the agent's signed policy chunks
(`09_cloud_communication_protocol/POLICY_PROTOCOL.md`, agent 6d152ee). Administrators configure
predefined policy **types** through forms; JSON is only an "Avançado" read-only view.

Code: `backend/openedr/policy/` (`types.py` catalog and metadata, `pack.py` scheduled queries,
`base.py` base policies, `compiler.py` resolution and manifests, `schemas.py` chunk mirrors),
`backend/openedr/api/routes_policies.py`, migration `0012_policy_types.py`, signer `signer/src/pack.rs`,
console `web/src/pages/policies/*` and `web/src/api/policies.ts`.

## Model

| Type (UI) | Content | Agent chunks |
|---|---|---|
| `threat_protection` — Proteção contra ameaças | `flags` (`onaccess.enabled`, `onaccess.block`, `onaccess.process_termination`, `response.kill_enabled`, `response.kill_enforce`, `isolation.auto_enabled`), `antimalware`, `reputation`, `updating` | `feature_flags` (merged), `antimalware`, `av_reputation`, `updating` |
| `data_collection` — Coleta de dados e investigação | `flags` (`telemetry.tables.file_events`, `…network_connections`, `…dns_events`), `collection`, `scheduled_queries` | `feature_flags` (merged), `data_collection`, `telemetry_pack` (custom mode only) |
| `exclusions` — Exclusões | `allowlists` | `allowlists` |
| `isolation` — Isolamento | `isolation_exceptions` | `isolation_exceptions` |
| `file_integrity` — Integridade de arquivos (FIM) | `fim` | `fim` (Windows servers that announce it only; [windows-fim.md](windows-fim.md)) |

* Content is stored **fully explicit**. A version body is overlaid on the recommended values (objects
  merge, lists and scalars replace, `null` removes an optional limit) and every part is validated by
  the chunk mirrors, which are stricter than the agent (blinding paths, reserved CIDRs, unknown flags).
* Every policy is for one **device type** (migration 0042):
  `server` (Servidores) or `workstation` (Estações de trabalho). A device's type is what its agent
  reports in `isServer` (`device.is_server`); a device that never reported it is a server on Linux (the
  Linux agent does not report it) and a workstation on Windows (`policy/groups.py:device_type_of`).
  File integrity (FIM) exists for servers only.
* Per tenant, type and device type there is an **ordered list** (`priority` 1 = top) and one **base
  policy**.
* A policy applies to a device of its device type when any of its **targets** matches: a **device
  group** (`group`, see below), the device itself (`device`, "atribuída diretamente"), `all` (every device
  of the type) or a `tag` (`key` or `key:value`, advanced).
* **First match wins**: the first policy of the type and the device's device type that is enabled,
  published, not archived and matches; otherwise the base policy of that type and device type. A server
  policy never applies to a workstation (nor the reverse), even when it names the device or its group. No
  merge inside a type: one policy decides, so the result is predictable.
* The effective-policy endpoint and the device page say **why**: `why_code` `group` ("Via grupo X"),
  `device` ("Atribuída diretamente a este dispositivo"), `all` ("Todos os servidores"), `tag`, `base`
  ("Política base dos servidores/das estações…").

### Device groups (migration 0042)

`device_group` (`openedr/policy/groups.py`, `api/routes_groups.py`), managed in Políticas › Grupos de
dispositivos:

* **Static** groups: the administrator adds and removes hosts; membership is `device.group_name` (one static
  group per device; the name release rings and Live Discover already use; the enrollment token's
  group is where a new host lands). Removing a host puts it back in `default`. Every name a device uses is
  materialised as a static group (migration and lazily), and `default` always exists.
* **Dynamic** groups: members come from a rule — `os` (`linux`/`windows`), `device_type`, `hostname`
  (glob, case-insensitive) and `tag`; every condition present must hold. A device can be in many.
* A group target must name an existing group (400 `unknown_group`). A group that policies target cannot be
  deleted (409 `group_in_use`), nor one mapped to a release ring; renaming carries policy targets, members
  and the ring mapping along. Membership and rule changes recompile the affected manifests. Audited as
  `device_group.create|update|members|delete`.
* `feature_flags` is the union of the effective threat protection and data collection flags (the key
  sets are disjoint). Only kinds the agent announces in `<policy chunkKinds>` are sent.
* `sensor_rules` stays in the agent package.
* `av_reputation` (threat protection, section Reputação na nuvem) and `av_blocklist` (not a policy
  type: compiled per device from the tenant's block list minus the device's effective
  `sha256_allow`, ≤ 10 000 entries and 1 MiB) are produced for W3.7 agents and sent **only to agents
  that announce them** (agent 6d152ee does not, and would refuse a manifest with them). See
  `docs/features/reputation.md`.
* `updating` (threat protection, section "Atualização do agente"; agent contract §11, Onda 4): when the
  agent checks its own payload — `auto` (every hourly run), `scheduled` (only on the chosen days, from
  the chosen local time; a missed slot runs on the next check) or `paused`. AV content is checked on
  every run in every mode. Sent **only to agents that announce `updating`**; an agent without it checks
  the product on every run. See `docs/features/updates.md` §5.2.
* `self_protection` (threat protection, section "Autoproteção"; agent contract §15, Onda 4 round 2):
  `uninstall_requires_token` (default `true` since migration 0042: tamper protection). Sent **only to agents that announce
  `self_protection`**. `tls_pins` is not a policy type: the site pins (`OPENEDR_SPKI_PINS`), sent only to agents
  that announce it (agent contract §17). See `docs/features/self-protection.md`.

### Base policies

One per tenant, type and device type, named "Política base — <tipo> (Servidores|Estações de trabalho)"
(FIM: servers only), content = recommended values, published (version 1, system author). It always
applies last, to every device of its device type. It can be edited and versioned (audited; a second
administrator only when the tenant requires one) but never archived, disabled, retargeted or reordered.

Created by `POST /api/tenants`, `openedr bootstrap`, migration 0012 (existing tenants) and lazily,
idempotently, when a tenant lists its policies or a device's effective policies (tenants created by
other paths). Creation is audited as `policy.base_create` (actor `system`), except inside migration
0012.

**Upgrade impact:** after `openedr migrate` (which recompiles every tenant), every active device gets
the base policies on its next policy check (agent default: every 6 h). With the recommended values
below that turns on blocking on access, process termination, rule kills and file/network/DNS
telemetry on hosts that had no policy (the agent's package defaults keep those off without a cloud
value). Review the base policies right after the upgrade if that is not wanted.

**Upgrade impact (W3.7, migration 0015):** every threat protection version gets the `reputation`
section with the cloud lookup **on**. Agents that announce `av_reputation` (W3.7) then start looking
up the hashes of the executables and scripts their engine examines (only hashes leave the host), and
agents that announce `av_blocklist` receive the tenant's block list (empty until an administrator
blocks a hash). Older agents are not affected.

**Upgrade impact (Onda 4, migration 0019):** every threat protection version gets the `updating`
section in `auto` mode, the reference's behaviour and what an agent without the chunk already does: no
host changes behaviour until an administrator picks `scheduled` or `paused`. This is a deliberate exception
to "a published version never changes": the migration rewrites `policy_version.content` of the versions
already published (archived ones included), like 0015 did for `reputation`. It is kept because `auto` is
exactly what those versions meant before the section existed, so the effective policy of every host is
the same before and after; the alternative (a new published version per policy) would bump every
policy's history and audit trail for a no-op. The downgrade removes the section again.

**Upgrade impact (migration 0042):** see "Migration 0042" below — base policies still at the platform's
version 1 are published again with the secure defaults (RansomGuard in block with rollback, tamper
protection enforced, Windows auto-quarantine, FIM on Windows servers).

### Padrões seguros (recommended values, migration 0042)

Every base policy and every new policy starts from these values (`types.RECOMMENDED`). Fields marked
`advisory` show "Recomendado" when at the value and "Não recomendado" (with "Restaurar recomendado") when
not; the list counts the deviations of the published version. A change that moves a setting away from
it is flagged in the form ("Esta mudança enfraquece a proteção") and recorded in the audit diff.

| Setting | Old default | New default | Why |
|---|---|---|---|
| Prevention acceptance (`prevention.opt_in`) | on | on | the prevention asked below is applied, not only detected |
| Real-time scan (`onaccess.enabled`) | on (locked) | on (locked) | package default `always` |
| Block malicious files on access (`onaccess.block`) | on | on | secure default; fail-open on timeout |
| End the process of a real-time detection (`onaccess.process_termination`) | on | on | stops a malicious process as soon as it is detected |
| Behavioural rule kills (`response.kill_enabled` / `kill_enforce`, eBPF) | on / on | on / on | Linux runtime response; audit mode only to validate rules |
| Windows auto-quarantine (`windows.quarantine.auto`) | off | **on** | detections are cleaned up automatically; the file is re-verified and moved to the encrypted, recoverable vault |
| AMSI scan / block (Windows) | on / on | on / on | secure default |
| PUA detection (`antimalware.pua.enabled`) | on | on | secure default |
| Scheduled scan (`antimalware.scheduled.enabled`) | off | off (kept) | **performance**: on-access + cloud reputation already examine every file in use; a full scan is heavy disk/CPU on servers. Turn on for workstations or servers with a maintenance window |
| PUAs in the scheduled scan (`scheduled.detect_puas`) | off | **on** | consistent with on-access PUA detection (no effect while the scan is off) |
| Scan inside archives (`scheduled.scan_archives`) | off | off (kept) | **performance** (slower, more I/O) |
| Cloud reputation (`reputation.lookup.enabled`) | on | on | only SHA-256 leaves the host |
| SEGARK global feed in prevention (`reputation.intel_prevention`, migration 0064) | — (not in versions stored before 0064: **off**, opt-in) | **on** in new policies | hashes a SEGARK reviewer condemned get a malware/PUA score in the lookup and, since 0073, the `malware` ones go in the device's `av_blocklist` (checked before the exec; `docs/features/reputation.md`, "SEGARK global feed"); risky, platform-only (never in the chunk) |
| Linux ELF ML (`antimalware.ml.elf.mode`, migration 0073) | off | **block** (advisory) | the Gunra lab run of 2026-12-09 went with the ML off. See "ELF ML in block" below: the agent receives `block` only with the prevention acceptance (`alert` without it) and denies the exec only in a measured block band of the model (the model published today has none: it alerts) |
| Windows PE ML (`antimalware.ml.pe.mode`) | off | off (kept) | the PE ML never acts on the host (`off`/`report`/`alert`); turning it on is the administrator's decision, group by group |
| Exec of a new ELF waits for the verdict (`antimalware.exec_gate`, agent PR D) | — (agent: `auto`) | `auto` (not sent) | with the prevention acceptance the agent denies a new ELF some source condemns; the strict mode (`block_unknown_new`) is an explicit choice for hardened servers, never a default (below) |
| Agent version updates (`updating.product.mode`) | auto | auto | agents patched as soon as a release is out; content is always updated |
| Uninstall needs a maintenance token (`self_protection.uninstall_requires_token`) | off | **on** | tamper protection on by default; the token is issued in the console by an admin with MFA |
| Self-heal (`integrity_self_heal`, ≤ 1 per 24 h) | on | on | |
| Kernel anti-tamper (`self_protection.mode`) | audit | **enforce** | blocks changes to the agent's files and processes (BPF-LSM; fanotify write-deny without it) |
| RansomGuard (`ransomguard.mode`) | off | **block** | secure default; contains the attack. Linux: block reaches only agents that announce the safe engine (`<policy ransomguardSafe="2">`); an older agent receives audit without rollback until it is updated (`docs/features/ransomguard.md` §1.1) |
| RansomGuard rollback (`ransomguard.rollback`) | on (no effect while off) | on | restores the files from the copies (agents that announce `ransomguard`); on Linux only user data, never system paths, and never what a package manager wrote |
| RansomGuard remote attribution / block IP / drop session | on | on | |
| RansomGuard preventive snapshot | off | off (kept) | **performance/disk**: a snapshot of the whole volume per suspect |
| Motor comportamental (`behavior.mode`) | off | **shadow** (since 2026-11-29) | modo sombra: só observação (nunca alerta nem resposta), para as regras rodarem e o falso positivo ser medido por regra; uma regra sobe a alerta só pela promoção. Política nova e base de tenant novo nascem em sombra; versões guardadas ficam como estão (o administrador publica uma versão nova; até lá, "Não recomendado"). Só agentes que anunciam `behavior` (`docs/features/motor-comportamental.md` §1) |
| Automatic isolation on a detection (`isolation.auto_enabled`) | off | off (kept) | **availability/false positives**: isolating a server on a false positive takes it off the network. With the prevention opt-in, the agentd isolates the host only for detection rules that declare the `isolate-host` action (none in the catalog yet), with a 10-minute cooldown and the same exceptions as the manual isolation; without the opt-in it only reports what it would isolate. Agents older than the version with this support ignore the flag (agent `docs/contratos/bloqueio-rede.md` §2.1) |
| Telemetry flags and tables (file, network, DNS, process…) | on | on | needed for investigation |
| Daily upload / journal limits | agent configuration | agent configuration | |
| Scheduled queries | agent default pack | agent default pack | the agent's 114 (Linux) / 12 (Windows) queries run |
| FIM on Windows Server (`fim.enabled`, default rules) | off | **on** | file and registry integrity on servers (server policies only), within the event rate limits |
| Exclusions, isolation exceptions | none | none | no blind spot by default |

### ELF ML in block (migration 0073)

Lab incident of 2026-12-09 (Gunra for Linux): the `antimalware` chunk the agent received had no `ml` member, because
the stored policy had the ELF ML `off` (the recommended value until then; the compiler sends `ml.elf` only when it is
on), so the agent ran with the ML off. Now:

* **Recommended `block`** for `antimalware.ml.elf.mode` (Linux only). `block` is offered only for ELF; the PE ML keeps
  `off`/`report`/`alert` (the Windows agent would refuse `block`).
* **What the agent receives** (`compiler._ml_members`): `block` when the same threat protection policy carries the
  prevention acceptance (`flags.prevention.opt_in` true, or absent in a version stored before the flag), `alert`
  without it (the agent would downgrade it the same way; sending the effective mode keeps the manifest and the
  console honest). Only agents that announce `<policy antimalwareMl="elf">` receive `ml` at all; the others keep the
  ML off.
* **What `block` does on the host** (agent contract `ml-elf.md` §2): the on-access denies the exec of an ELF whose
  score falls in the model's `block` band, only when the signed model declares `operating_points.block_measurable`;
  otherwise the score above the block threshold stays in the `alert` band. The published model
  `elf-gbdt-2026.11.09-2` declares `false`: **with it the ELF ML alerts and never blocks**. The console says so in the
  field help and in the device's effective policy (`ml_elf`: policy mode, the mode sent, `downgraded` when the
  acceptance is missing); it never promises a block.
* An absent `ml` in content sent to the API takes the recommended value, like any other key, so a client that sends
  only part of `antimalware` never turns the ML off by accident. A version stored before the field keeps compiling
  without `ml` (ML off on the agent); sent again from the console it takes the recommended ML, shown as a risky change
  in the publication diff.
* **Migration 0073 (decision):** a new version, published by the platform and audited, only for the **base** threat
  protection policies whose published version still has the ELF ML at the former default (no `ml`, or `ml.elf` =
  `{"mode": "off", "features": false}`); a version without `ml` also gets `ml.pe` = `off` (the stored form always has
  both; on Windows an explicit `off` replaces a local registry value, which the official package does not set).
  Each version has the note "ML de executáveis ELF em bloqueio (migração 0073); substitui a vN" and an audit event
  `policy.migrate` (actor `system`/`migration:0073`, the diff, in the tenant's hash chain). **Not touched:** every
  non-base (customized) policy and a base policy whose administrator chose `report`, `alert` or the features: their
  ELF ML field shows "Não recomendado" (it is advisory now) and the administrator decides. `openedr migrate`
  recompiles every tenant afterwards. Downgrade: the 0073 versions still published are deleted and the version they
  replaced is published again (audit rows stay: the trail is append-only).

### Exec of a new ELF waits for the verdict (agent PR D)

Agent contract `docs/contratos/exec-elf-novo.md` (segark-edr-agent #225). Before it, an exec whose hash had no cached
reputation ran while the lookup went on, and the ELF ML alone does not deny anything yet (the published model has no
measured block band): a new sample nobody knows ran with nothing in its way (lab, 2026-12-09). With the gate, the exec
of a NEW ELF (younger than `new_window_s`, not a system package file) waits for the ML and the cloud reputation, with a
deadline.

* content `antimalware.exec_gate` = `{"mode": "auto" | "off" | "alert" | "block_on_malicious" | "block_unknown_new",
  "new_window_s": 60..604800 (3600), "cloud_timeout_ms": 100..3000 (1500), "on_timeout": "allow" | "block" ("allow"),
  "ml": true}`, validated with the agent's ranges (`types.exec_gate_section`, mirror `schemas.ExecGate`); `on_timeout`
  `block` only with `block_unknown_new` (the agent refuses the chunk otherwise); `block_unknown_new` only with the cloud
  lookup on (`reputation.lookup.enabled`: without it every new ELF outside packages would be denied). A version stored
  before the field normalises to itself (absent = `auto` on the agent).
* **Recommended: `auto`**, which is not sent (the agent's default): with `prevention.opt_in` it is `block_on_malicious`
  (a new ELF some source condemns is denied; the unknown one runs and is observed), without it `off`. Blocking modes
  become `alert` on the agent without the acceptance (`compiler.exec_gate_effective`, shown per device in the
  effective policy, `exec_gate`).
* **Strict (hardened servers with a closed set of binaries)**: `block_unknown_new` with `on_timeout=allow` denies a new
  ELF nobody knows as good — what stops a new sample. Run `alert` for some days first (the agent's
  `Heuristic/ExecGate.NewUnknown` observations show what strict would deny) and add exceptions (`sha256_allow`,
  on-access path exclusions for deploy/CI directories). Both the mode and `on_timeout` are **risky** fields: choosing
  fail-closed (`on_timeout=block`: cloud down = no new ELF runs) is a second explicit acceptance in the publication
  dialog, audited with the diff. Never on by default.
* Sent only in the device's own `antimalware` chunk, only to a Linux agent that announces `<policy execGate="1">` (or
  more, `compiler.exec_gate_announced`), and only when it differs from the default; the gateway recompiles when the
  announcement changes. An older agent would refuse the whole chunk for the unknown key.
* Alerts: `ExecGate/NewUnknown-ELF` and `ExecGate/Unverified-ELF` (`rule_id` `exec_gate:*`) are prevention-policy
  signals, "Portão de execução: …", MEDIUM when the exec was denied and LOW when it ran without a verdict
  (`summary.detect_only_reason=exec_gate`); a malicious exec denied only by the gate (no quarantine nor kill) is
  "Malware: … (exec negado, sem remediação)".

Not policy settings (unchanged): Live Response access is a role permission (responder and up, MFA,
every session audited, `docs/features/live-response.md`); update rings are release rings
(`docs/features/release-rings.md`).

## Publishing: one administrator, optional second approval (migration 0042)

By default, **one administrator** creates, edits and publishes a policy
("Salvar e publicar" in the form, or "Publicar" in the history). Every publication is audited
(`policy.publish`) with who, when, the field diff (`diff`), the sensitive paths it changes
(`risky_changes`) and whether it is a rollback (`rollback`: a superseded version published again,
"Reverter para esta versão"). `policy.updated_by/updated_at` show the last change in the list.

A version is **risky** ("Alteração sensível") when, compared with the policy's published content (for a
never published policy: the base policy of its type and device type), it changes a protection setting
(on-access block, process termination, rule kills, auto-isolation, Windows quarantine, AMSI, cloud
lookup, tamper protection, RansomGuard mode/rollback, prevention acceptance), adds an exclusion (on-access
paths, allowed paths or hashes, telemetry exclusions, Windows scan exclusions, RansomGuard exclusions and
`never_block`) or adds/changes an isolation exception. Removing an exclusion is not risky. Outside the form, the
behavioural engine's automatic response (`behavior`, v3; `docs/features/motor-comportamental.md` §1.2) is risky
when it turns the latch on (`response.enabled` false → true), leaves the dry-run (`response.dry_run` true →
false) or permits an action to a rule in a version (`rules.<id>.response`; a rule moving to another version gains it
anew). Turning any of them off, and promoting a rule to alert, are not risky.

**Optional: "Exigir aprovação de um segundo administrador"** (`policy_settings.require_second_approval`,
Políticas › Configurações, `GET/PUT /api/policy-settings`, off by default, audited as `policy.settings`).
For regulated customers. The same switch also gates the sensitive response actions (quarantine
restore/delete, `RansomwareRelease`, `RunCommands`; the signer reads it too, migration 0065) and the
reputation allow list (`openedr/second_approval.py`). When on, the R4-02 rules apply to risky versions:

* publishing records the publisher (`publish_requested_by/at`) and moves the version to
  `pending_approval`; nothing reaches devices;
* the approver must be independent (`require_independent_approver`) of the **author** and of the
  **publisher**; any admin can reject; a **rejected version is never published again**; one version
  waits at a time.

Turning it off leaves waiting versions waiting; any administrator can then publish them directly. Migration
0042 moved the versions that were waiting to `draft` (the requester is kept).

Target, order and enable/disable changes are audited.

## Scheduled queries (`telemetry_pack`)

`backend/openedr/data/agent_default_pack.json` is the agent's `packs/default-pack.json` (114 Linux
queries, `openedr-pack/1`, ids `linux/*`; repository `SEGARK-oficial/segark-edr-agent`, the ATT&CK v20.1 migration at
44701b5: the queries cite v20.1 ids, `docs/AGENT_FEEDS.md` §5.1) vendored unchanged. The agent rewrote and renamed 14 of them (the former `schedule/*` ids and four other prefixes; agent
`docs/MIGRATION.md` §3): a policy override that names a former query applies to the current one, migration 0052
rewrote the stored versions, a version may not name both, and the former names stay reserved for custom queries
(`openedr/policy/pack.py`, `LEGACY_QUERY_NAMES`). In `agent_default` mode nothing is sent and the agent
runs its embedded pack. The chunk's `format` follows the agent: `openedr-pack/1` to an agent that announces
`<policy packFormat="openedr-pack/1">`, the format name from before the agent rename to every older agent
(the only one it reads); both names are accepted on input. In `custom` mode the platform sends a `telemetry_pack` chunk: the default pack
with per-query overrides (`enabled`, `interval`) plus the tenant's own queries
(`{name, sql, interval, snapshot, description, category}`). A pack **replaces** the agent's pack.

Agent limits enforced at save time (`pack.py`) and again by the signer (`signer/src/pack.rs`): at
most 256 scheduled queries, unique names `[A-Za-z0-9_.-]{1,64}` (custom names cannot reuse pack names),
SQL ≤ 4096 bytes, interval 5 s to 7 days. The agent compiles every SQL with its SQLite engine and
refuses the whole policy if one fails (the device then keeps the previous policy and reports the
error). The platform cannot run that engine, so it applies a conservative mirror: one SELECT/WITH
statement, no write/DDL/ATTACH/PRAGMA/`load_extension`/`sqlite_master`, and every table after
FROM/JOIN one of the agent's tables (`livequery_tables.json`), a CTE or `json_each`/`json_tree`. All 114 pack
queries pass it (test).

**Gated queries (AI governance, phases 2A and 3A).** Four pack queries read tables that only an agent with the AI
inventory or the AI governance has (`linux/inv_ai_asset_changes`, `linux/inv_ai_inventory_health`,
`linux/exec_ai_tool_calls` every 60 s, `linux/inv_ai_governance_coverage` every 3600 s); a custom query may read them
too. Since a pack replaces the agent's and the agent refuses the whole policy over one unknown table, the platform
sends those queries only to a device that announces the capability in `status_snapshot.policy`
(`aiInstanceContainment>=1`: the inventory tables; `aiGovernance>=1`: every AI table) and leaves them out for every
other agent, whose pack bytes stay exactly what they were (`openedr/policy/pack.py`, `pack_gates`/`query_gates`; test
`test_an_older_agent_keeps_the_same_pack_bytes`). The pack copy comes from the agent branch
`feat/governanca-ia-3a` (f8f8f0e, PR #270 of the agent): once that PR reaches the agent's main, vendor the pack again
from main and regenerate `livequery_tables.json` with the merged commit (`scripts/live_discover/gen_tables.py
--commit`).

## What the agent decides (not promised by the UI)

* No immediate push: agents fetch policies on their check interval (6 h by default, minimum 300 s).
* A manifest with `feature_flags` (every manifest, because of the base policies) is pushed to the eBPF
  sensor before activation; while the sensor's control channel is down the whole policy is
  **deferred** (verified, not applied; `revAvailable` ≠ `revApplied`) and applied when it is back.
* Flags whose package default is `true` turn on only when the cloud says `true`; `always` flags
  cannot be turned off; unknown flags are refused by the platform.
* `requires` on each setting tells which component consumes it: `sensor` (eBPF), `onaccess`, `av`.

## API

All under `/api`; reads for any authenticated role, changes for `admin`; everything tenant-scoped
(other tenants' ids give 404); every change audited (`policy.create`, `policy.update`,
`policy.version_create`, `policy.publish`, `policy.publish_requested`, `policy.publish_approved`,
`policy.publish_rejected`, `policy.targets`, `policy.order`, `policy.archive`, `policy.base_create`,
`policy.settings`, `device_group.*`).

| Method and path | Body / query | Result |
|---|---|---|
| GET `/policy-types` | | `{types: [{type, label, description, chunks, recommended, sections: [{id, label, help, fields: [{path, label, help, type, recommended, advisory, risky, risky_note, requires, options?, min?, max?, unit?, nullable?, max_items?, depends_on?, locked?, no_effect?, tables?}]}]}], requires}` |
| GET `/policy-types/scheduled-queries` | | the 114 pack queries (name, description, category, interval, snapshot, cost, privilege, MITRE, SQL) and the limits |
| GET `/policy-targets` | | device groups (`id`, `name`, `kind`, `devices`, `servers`, `workstations`) and tags of active devices |
| GET `/policy-settings` · PUT | `{require_second_approval}` (PUT, admin) | `{require_second_approval, updated_by, updated_at}` |
| GET `/policies` | `type?`, `device_type?`, `include_archived?` | ordered summaries (per type and device type, base last): `device_type`, targets (device targets with `os`/`device_type`, group targets with `group_id`/`group_kind`), `target_counts`, published/latest/pending version, `device_count` and `devices {total, linux, windows}` (devices for which it is effective), `deviations`, `updated_by`/`updated_at` |
| POST `/policies` | `{name, type, device_type?, description?, clone_from?}` | 201 detail; draft v1 with the recommended (or cloned) content, bottom of its list; `device_type` defaults to `server`; FIM only for servers |
| GET `/policies/{id}` | | summary + versions (ascending) with author, publisher, approver, rejecter and `risky_changes` for open versions |
| PATCH `/policies/{id}` | `{name?, description?, enabled?}` | 409 `base_policy` when disabling the base; 409 `archived` |
| POST `/policies/{id}/versions` | `{content, note}` | 201 version (draft); 400 `invalid_policy` with the reason |
| GET `/policies/{id}/versions/{n}/chunks` | | the agent chunks the version produces |
| POST `…/versions/{n}/publish` | | publishes (a superseded version: rollback); `approval_required` (only with the second approval on and a risky version) + `devices_changed`; 409 `rejected_version`, `pending_approval`, `invalid_state` |
| POST `…/versions/{n}/approve` | | 403 `four_eyes` for the author, the publisher or anyone controlling or controlled by them |
| POST `/policies/{id}/behavior/promotion/generate` | `{platform?, days?, until?, pack?, laboratory?[], reviews?}` (threat protection; admin) | the `sombra.json` the platform computes from its own shadow observations of the policy's devices (the `medir.py` format, with `origem`); writes nothing (`motor-comportamental.md` §1.2) |
| POST `/policies/{id}/behavior/promotion/preview` | `{report, accepted?}` (threat protection; admin) | the `sombra.json` checked, the evidence and platform checks per rule and, with `accepted`, the new content's diff; writes nothing (`motor-comportamental.md` §1.2) |
| POST `/policies/{id}/behavior/promotion` | `{report, sha256, base_version, accepted, refusals, note, confirm: true}` (admin) | 201 draft version with the accepted rules in alert; audited `policy.behavior_promotion`; 409 `proposal_changed`, `stale_base`, `not_acceptable` |
| GET `/policies/{id}/behavior/response` | (analyst) | the published latch and permissions, and each device's response gate (`<behavior/>` v3) |
| POST `…/versions/{n}/reject` | `{reason?}` | version `rejected` |
| PUT `/policies/{id}/targets` | `{targets: [{type: all\|device\|group\|tag, value}]}` (≤ 256) | detail + `devices_changed`; device ids canonicalised (R2-06), other tenants' devices 404; 400 `unknown_group`; 409 for the base |
| POST `/policies/order` | `{type, device_type?, policy_ids}` (every active non-base policy of the type and device type exactly once) | the ordered list + `devices_changed` |
| POST `/policies/{id}/archive` | | 409 for the base; priorities stay dense |
| GET `/device-groups` · POST | `{name, description?, kind: static\|dynamic, rule?}` | groups with `devices {total, linux, windows, servers, workstations}`, `policies` that target them |
| GET/PATCH/DELETE `/device-groups/{id}` | PATCH `{name?, description?, rule?}` | detail with `members`; 409 `default_group`, `group_in_use` |
| POST `/device-groups/{id}/members` | `{add?: [device ids], remove?: [device ids]}` (static groups) | detail + `devices_changed` |
| GET `/devices/{id}/effective-policies` | | `device_type`, `os`, `group`; per type: policy, version, `why`, `why_code`, matched target, skipped policies (`disabled`/`not_published`/`no_match`), chunks in the manifest, desired vs applied rev; manifest, applied state, `not_announced` kinds, `blocklist: {entries, excluded_by_allowlist, capped}` |
| GET `/devices/{id}/policy` | | desired vs applied manifest (device page); `effective` keyed by type |

`PATCH /api/devices/{id}` with `group` or `tags` recompiles the device (group and tag targets).

## Console

* **Políticas** (`/policies`), three tabs:
  * **Políticas**: a Servidores / Estações de trabalho switch, one tab per policy type, a note on how
    precedence works, and the ordered list (base fixed last): enabled switch, status, "Aplica-se
    a" (groups, hosts, tags or every device of the type), hosts using it (Linux / Windows), last change (who
    and when) and "Não recomendado" counts; "Editar ordem" (drag-and-drop or arrows); new policy (optionally
    copying another) for the selected device type.
  * **Grupos de dispositivos** (`web/src/pages/groups/`): groups with kind, rule, hosts per OS and device type
    and the policies that use them; create (static or dynamic with a rule), side panel to add/remove hosts,
    edit the name/rule, see the policies, delete.
  * **Configurações**: "Exigir aprovação de um segundo administrador" (off by default).
* **Policy page**: summary card "Esta política se aplica a: N grupos, M hosts (X Linux / Y Windows)" with
  device type, position, version in force and last change; tabs Configurações (forms per section with a
  Linux/Windows filter, Linux/Windows marks on the settings of one system only, "Recomendado" / "Não
  recomendado", "Alteração sensível" — "Requer aprovação" when the second approval is on —, a warning when a
  change weakens protection, "Salvar e publicar" or "Salvar como nova versão"), Aplica-se a (device groups
  as checkboxes, every device of the type, hosts assigned directly with a warning for hosts of the other
  type, tags under "Avançado"), Histórico de versões (diff, publish, "Reverter para esta versão", approve
  and reject only when the second approval is on), Avançado (read-only JSON and agent chunks).
* `EffectivePoliciesPanel` (`web/src/pages/policies/EffectivePolicies.tsx`) on the device page shows the
  device type and static group and, per type, why the policy applies (Grupo / Direta / Padrão / Todos / Tag).
* Shared marks in `web/src/components/policy/` (Linux/Windows, server/workstation, host counts).

## Migration 0042 (alembic revision `0042`, down_revision `0041`)

* `policy.device_type` (`server` default) and `policy.updated_by`; base policy unique per tenant, type and
  device type. Existing policies become server policies; base names still at the default get
  " (Servidores)".
* Every tenant gets the workstation base policies (all types but FIM) with the content its server twin
  publishes; a tenant with active workstations (Windows that never reported `isServer`, or `isServer=false`)
  also gets a workstation twin "<nome> (estações)" of each non-archived policy (targets, order and state
  copied), so **no device changes its effective policy because of the split**.
* `device_group` (static rows for `default` and every name in use) and `policy_settings` (no rows: second
  approval off).
* `pending_approval` versions go back to `draft`.
* **Secure defaults:** a base policy whose published version is still the platform's own version 1 gets a
  platform version 2 with the values above (frozen in the migration). Base policies an administrator
  already published are left as they are (their deviations show in the console). After `openedr migrate`
  (which recompiles every tenant), agents that announce the kinds receive RansomGuard in block with
  rollback, the kernel anti-tamper in enforce and the uninstall token requirement; Windows agents the
  auto-quarantine; Windows servers FIM. To keep a host in audit, publish a policy for its group with the
  previous values (or edit the base policy).
* Downgrade: workstation policies and the 0042 base versions are removed (version 1 published again), the
  names restored, `device_group` and `policy_settings` dropped; versions moved to draft stay drafts.

## Migration 0012

Converts `policy.kind` to `policy.type`, assignments to targets (`tenant` → `all`), moves the
priority to the policy (old precedence device > group > tenant, then priority, becomes the order),
adds `enabled`, `is_base`, `updated_at` and the R4-02 columns, converts every version's content (the
part the old policy defined is converted exactly, absent flags meaning "off"; the rest takes the
recommended values; an old flags policy with telemetry flags gets a twin data collection policy
"<name> (telemetria)") and creates the base policies. The recommended values are frozen in the
migration. Downgrade is lossy (base policies removed, one chunk kind per policy, tag targets dropped).
`openedr migrate` recompiles every tenant afterwards.

## Tests

* `backend/tests/test_policies.py`: chunk mirrors, recommended content valid for the agent, metadata,
  overlay, risk rules, the pack and SQL mirror, telemetry_pack limits, base policies, first-match order
  and reordering, every target kind, tag/group recompilation, flags merge, custom pack, announced kinds,
  validation, one-administrator publishing with the audit diff, the optional second approval with R4-02
  (author, publisher, rejected version), authz by role, tenant isolation, audit, delivery.
* `backend/tests/test_policy_migration.py`: 0012, 0042 and 0073 up and down on a scratch database with old rows
  (0073: only the bases at the former ELF ML default get a version, audited in a verifiable hash chain).
* `backend/tests/test_ml_policy.py`: the ML modes per system (`block` only for ELF), the recommended `block`, the
  effective mode sent with and without the prevention acceptance (end to end and in the device's effective policy),
  and the `exec_gate` of agent PR D (ranges, fail-closed only in strict, strict only with the cloud lookup, never in
  the shared chunk, sent only when announced and not default, the agent's effective mode).
* `backend/tests/test_policy_groups.py`: server vs workstation resolution and fallbacks, why codes, static
  groups (add/remove/rename/delete, recompilation), dynamic groups by rule, authz and tenant isolation.
* `signer/tests/policy.rs`: telemetry_pack accepted and refused like the agent loads it; a manifest with
  every supported kind verifies with the agent's code.
* `web/src/pages/policies/*.test.tsx`: list and reorder, editor, scheduled queries, targets, history and
  diff, approval rules, viewer read-only, Avançado, effective policies.
* e2e (`e2e/scenario.py`, real agentd): base policies applied, signed flags verified by the sensor
  control-channel stand-in (agent test kit), tag-targeted custom pack whose own query
  reaches the data lake, the second-approval setting (off by default) turned on and four eyes on an
  exclusion, deferral while the control channel is down, fallback
  to the base policy after archiving.
