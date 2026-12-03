# Release rings and controlled downgrade

Onda 4 round 2, team REL (agent W4.5; agent contract §8.2, §8.8 and §16; migration 0023). The platform decides
which agent version each device runs, ring by ring, and can bring a ring back to an older version with a
short, signed authorisation.

## 1. Rings

| Field | Meaning |
|---|---|
| `name` | `[a-z0-9][a-z0-9_-]{0,31}` (`canary`, `early`, `broad`…); it is part of the catalog URL |
| `position` | the order a release reaches the fleet in (0 first); up to 8 rings |
| `is_default` | exactly one: devices without a ring of their own or of their group; its catalog is also served at the ring-less URL |
| `soak_hours`, `min_healthy_pct`, `min_hosts` | the gate a release must pass **in this ring** before the next ring receives it (`min_hosts`, default 1: fewer hosts holds it; 0 = an empty ring passes on time alone) |
| `auto_progress` | move the release to the next ring by itself when the gate passes; off = a platform administrator clicks "Promover" |

Rings are platform-wide, like the agent releases: **the rings belong to the whole stack**, and the deployment
model is one stack per company (audit M2). Every tenant of the stack shares the same order, gates and catalogs;
a tenant administrator only assigns his own devices and groups, sees his own device counts and, in the gates,
only the verdict and its blockers: the host counts (which include every tenant's hosts) are shown to platform
administrators only. Migration 0023 creates a single ring, `broad`, default: its catalog lists what the release
selection resolves to, unless the ring is pinned (then the pin, for installs too: §4).

**Assignment.** A device belongs to its own ring (`device.release_ring`), else to its group's ring
(`release_ring_group`, per tenant), else to the default ring. Tenant administrators assign their devices
(the device's "Atualização" card) and groups (Instalação, "Anéis de atualização por grupo"); deleting a ring
moves its devices and groups back to the default.

## 2. Which release each ring lists

Per (ring, architecture), `release_ring_state` records the release and since when
(`openedr/release_rings.py`, `resolve`):

1. **First ring:** the per-arch release selection (`install_links.selections`: channel, latest / N-1 /
   pinned), the same resolution as before rings existed.
2. **Next rings:** the previous ring's release, once the previous ring passed its **gate**:
   - the release has been in it for `soak_hours`;
   - it has at least `min_hosts` active hosts of that architecture (`too_few_hosts` otherwise; audit M2);
   - at least `min_healthy_pct` % of its active hosts of that architecture report that version
     (`<update agentVersion>`) with a healthy `update` check (updates.md §5.1);
   - **no** host of it reports `promote_rolled_back` (last result, or last error since the release
     arrived): a rolled-back install freezes the progression with no one acting.

   **Which hosts count** (audit M3): only those that really read the ring's catalog. An agent that announces
   `updatingSchema="2"` follows its assigned ring (the signed `updating` chunk carries it); an older one follows
   the ring it reports reading (`<update ring>`, the URL its installer wrote), else the ring-less URL, i.e. the
   default ring. An old agent assigned to a ring is therefore not counted for that ring, and the console shows
   it as "segue o catálogo padrão" (device card; the ring's device count says how many have an old agent).

   **Cost** (audit M4): the counts are one SQL aggregate per (ring, arch, candidate) over the device table
   (`release_rings.gate_counts`, using the SQL twins of the `update` check), never the devices loaded one by
   one, and they are reused for 60 s (`GATE_CACHE_S`) by the 15-second reconcile, the console and the install
   scripts. A manual promotion always counts afresh. The device counts of the console are a SQL `GROUP BY` too.

   A ring with `min_hosts` 0 and no hosts passes on time alone (shown as "anel anterior sem hosts"). With `auto_progress` the move
   happens by itself; otherwise the console shows "pronto para promover" and a platform administrator promotes
   (`POST …/promote`), with the same gate; `{"force": true}` moves anyway and the audit keeps the gate.
3. Progression only moves **forward**. A ring whose release is **withdrawn** gets, at once, the newest
   promoted release below it (the kill switch of updates.md §3.1). For a **pinned** ring the replacement keeps
   the pin (progression must not move it forward on its own), but a downgrade authorisation given with the pin
   is **revoked**: it was for the withdrawn release, never for the one below. The move is audited with
   `pinned` and `downgrade_revoked`, and the capable agents' `updating` chunks are recompiled at once; an
   administrator pins again if a downgrade is still wanted.
4. **Pinned** rings (`PUT …/pin`) keep the chosen release; progression leaves them alone until unpinned.
5. **A new ring's first release.** A ring that has no release yet (just created) never starts from its
   predecessor's candidate while that one is still being judged:
   - it adopts at once the release the nearest **later** unpinned ring already serves (it went through every
     gate up to there, this ring's place included), as long as that is not newer than the predecessor's;
   - with no later ring to adopt from (a ring added at the end) it waits for the predecessor's gate like any
     progression: `notes` carry `awaiting_base` (plus `gate_blocked` or `awaiting_promotion`), its catalog
     lists no agent payload (its hosts stay on what they run) and its install plan says `awaiting_base`
     instead of installing something else. `auto_progress` on the predecessor fills it when the gate passes;
     otherwise a platform administrator promotes into it;
   - while **no active host** of that target exists on the platform (a platform being set up) there is nothing
     to stage a release against: the first release reaches every ring at once, as before.
   Give a new ring its base before assigning groups to it.

`resolve` runs inside every `agent_updates.refresh_catalogs` (API changes, each release-sync run and its
15-second reconcile), under the catalog lock: automatic progression needs no scheduler of its own. Every move
is audited `release_ring.advance` (reason `selection`, `initial`, `progression`, `withdrawn`, `manual` or
`manual_forced`).

## 3. Catalogs per (arch, ring)

- `GET /sus/agent/<arch>/<ring>/catalog.json` (agent port, anonymous, signed by the signer exactly like the
  per-arch catalogs; updates.md §3). `update_catalog.scope` = `agent:<arch>:<ring>` (migration 0023 renamed the
  existing ones to `…:broad`). An unknown ring is `404`.
- `GET /sus/agent/<arch>/catalog.json` serves the **default** ring's catalog: the URL every agent before §16
  reads.
- Each catalog lists the ring's payload and the AV content its `engine_abi` accepts (updates.md §3). AV content
  is the same for every ring.
- Each signed body names its `(arch, ring)`: `"scope": {"arch": "<arch>", "ring": "<ring>"}` (round 2 contract
  with the agent; the ring-less URL serves the default ring's, which names the default ring). The signer refuses
  a body whose `scope` is not its row's, and a new agent refuses one whose `scope` is not the URL it asked.
- `/pkg/<sha256>.tar.gz` serves a payload some ring's active catalog lists.
- nginx routes `^/sus/agent/(x86_64|aarch64|windows-x86_64)(/<ring>)?/catalog\.json$`.

## 4. What agents receive

- An agent that announces `<update updatingSchema="2">` (contract §16) gets the `updating` chunk as schema 2:
  the policy's product schedule plus `"ring": "<its ring>"`. Its updater then reads
  `…/sus/agent/<arch>/<ring>/catalog.json` (switching rings reinstalls nothing).
- Every other agent gets the schema-1 chunk exactly as before (`{"schema":1,"product":{…}}`): it would refuse
  unknown keys. The platform never sends `ring` or `allow_downgrade_*` to it; it keeps the URL its installer
  wrote.
- A policy's own content stays schema 1: the ring and the downgrade come from the rings, per device, never
  from a policy version (`types.normalise_content` refuses them).
- When an agent starts announcing schema 2 (it was updated), its manifest is recompiled on that status.
- **Installers: one plan** (`release_rings.install_plan`). What a host installs is resolved in a single place,
  from its ring: a known device's own ring, else its group's, else the default (device > group > default). The
  releases are **that ring's**, the ones its update catalog offers, with one ring as with many. The thin
  script (`/install/<secret>.sh`), the full installer, `onboarding.json`, the payload grant, the preview
  (`GET /api/install/preview?group=`), the readiness (`GET /api/install/status?group=`, field `plan`), the
  Windows MSI (`GET /api/agent-releases/windows-msi?group=`), the MSI name of a link and the ring of the
  Windows provisioning document all read it, so a host is never installed on a release its own updater
  would not be offered (the updater refuses downgrades: a host installed above its ring could not be brought
  back). Consequences:
  - a **pinned** ring installs its pin, also on a platform with a single ring (the selection is only what the
    first unpinned ring follows);
  - a ring that offers nothing for a target answers with the reason (`pinned_missing`, `awaiting_base`,
    `no_release`), in the `409 not_ready` message, in the status gaps (`ring_pinned_missing`,
    `ring_awaiting_base`) and in the audit of a refused script download (`install_link.download`, `denied`,
    `ring_offers_no_release`). There is **no** fallback to the selection;
  - a Linux plan carries Linux releases only (the Windows one is `plan.windows`);
  - the ring-less URL is written for the default ring, the ring URL otherwise;
  - every use is audited with the ring, how it was chosen, and per target the version and SHA-256
    (`plan` in `install_link.create`, `install_link.download`, `install.onboarding_download`).

## 5. Controlled downgrade

1. A platform administrator pins the ring (per architecture) to the older release and ticks "autorizar
   downgrade por N h" (1 to 72 h), with a **reason** and a **fresh TOTP code** (the step-up of the maintenance
   tokens; a wrong code is audited `release_ring.mfa`): `PUT /api/updates/rings/{ring}/{arch}/pin`
   `{"release_id": …, "downgrade_hours": 24, "reason": "…", "mfa_code": "123456"}` (audited `release_ring.pin`).
   This only **requests** the authorisation: the pin applies at once, the downgrade does not.
2. **Four eyes** (audit M1): another platform administrator, independent of the requester as for the actions
   (`require_independent_approver`: not the same account, neither created nor reset the other's credential),
   approves with his own fresh code: `POST /api/updates/rings/{ring}/{arch}/downgrade/approve`
   `{"mfa_code": "…"}` (audited `release_ring.downgrade_approve`). `downgrade_until` = approval + the requested
   hours. A request nobody approves lapses after 24 h; `DELETE …/downgrade` rejects a request or revokes an
   approved authorisation (`release_ring.downgrade_reject` / `_revoke`), keeping the pin.
3. The ring's catalog lists that release; the `updating` chunk of the ring's schema-2 agents carries
   `"allow_downgrade_to": "<version>", "allow_downgrade_until": <unix>`, signed with the policy key like any chunk.
4. On the host (contract §8.8): the updater downloads that exact version although it is lower; the root
   `promote` installs it **only** after verifying the signed `updating` chunk itself with the root's policy
   keyring. Without the authorisation the host refuses (`promote_downgrade`), as before. AV content never goes
   back (the content store's anti-rollback).
5. The authorisation expires by itself: the agent ignores it after `allow_downgrade_until`, and the platform
   drops it from the chunks at the next refresh. Unpinning removes it at once.

6. The signer refuses to sign an `updating` chunk whose `allow_downgrade_until` lies more than 72 h (+ 300 s
   of clock skew) after the signing time (`policy::check_at_signing`), whatever the database says; the agent
   itself ignores anything beyond 7 days.
7. `allow_downgrade_*` only ever travels in a manifest bound to one `device_id` (every policy manifest the
   signer signs carries the device's id; the agent requires it to match its root binding).

A platform compromise alone can therefore downgrade a ring only to a vendor-signed version, only for agents of
§16 on, for at most 72 h per authorisation, and the action is audited. Two platform administrators (each with
a fresh second factor) are needed for the authorisation itself.

**Forced promotion** (`{"force": true}` past a blocked gate) also needs `reason` and `mfa_code`; the audit
keeps both the gate and the reason (`operator_reason`).

## 6. Console

- **Plataforma → Anéis de atualização** (platform administrators): rings in order, per architecture the
  release, since when, pinned / downgrade authorised until, the gate (hours, healthy hosts / required, rolled
  back) with "Promover" or "Forçar promoção", "Fixar versão" (with the downgrade option), "Desafixar", the
  gate settings, "Tornar padrão", "Apagar anel" and a form for a new ring. The catalogs table shows one row
  per (arch, ring).
- **Instalação → Anéis de atualização por grupo** (tenant administrators).
- **Dispositivo → Atualização:** "Anel de atualização" (`ring`, where it comes from, and the ring whose catalog
  the agent still reads, `<update ring>`), "mudar anel" (administrators). "Versão selecionada" and the
  `outdated`/`current`/`ahead` state compare with the device's ring.

## 7. API

| Method and path | Who | Notes |
|---|---|---|
| `GET /sus/agent/{arch}/{ring}/catalog.json` (agent port) | anyone | §3 |
| `GET /api/updates/rings` | admin | rings, per arch release/pin/downgrade/gate/notes; device counts (`devices`, `devices_following`) and groups of the caller's tenant; gate host counts only for platform admins |
| `POST /api/updates/rings` `{name, position?, soak_hours?, min_healthy_pct?, min_hosts?, auto_progress?, description?}` | platform admin | 201; 409 duplicate or more than 8 |
| `PATCH /api/updates/rings/{ring}` | platform admin | the same fields, `position`, `is_default: true` |
| `DELETE /api/updates/rings/{ring}` | platform admin | 409 for the default ring |
| `POST /api/updates/rings/{ring}/{arch}/promote` `{force, reason?, mfa_code?}` | platform admin | 409 `gate_blocked` without `force`; `force` needs `reason` + `mfa_code` |
| `PUT /api/updates/rings/{ring}/{arch}/pin` `{release_id, downgrade_hours?, reason?, mfa_code?}` | platform admin | `downgrade_hours` 1–72 (with `reason` + `mfa_code`): requests the downgrade |
| `POST /api/updates/rings/{ring}/{arch}/downgrade/approve` `{mfa_code}` | another platform admin | 403 `four_eyes` for the requester or an account he controls |
| `DELETE /api/updates/rings/{ring}/{arch}/downgrade` | platform admin | rejects the request or revokes the authorisation; the pin stays |
| `DELETE /api/updates/rings/{ring}/{arch}/pin` | platform admin | |
| `PUT /api/updates/rings/groups` `{group, ring\|null}` | admin | the caller's tenant |
| `PUT /api/updates/rings/devices` `{device_ids, ring\|null}` | admin | up to 1 000 of the caller's tenant's devices |

## 8. Not proven yet

- No real host ran a downgrade against this platform; the agent side is tested with its own fakes (updater
  e2e, `promote` with a signed policy, agentd publishing the signed chunk).
- The gate reads the hosts' last status: a host that stopped reporting still counts with its last state.
