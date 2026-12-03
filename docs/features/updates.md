# Automatic updates: Ed25519 in two layers

Installed hosts update themselves: the agent payload the platform selects for their architecture and the
newest AV content. There is no X.509 PKI. Every package is signed by the **vendor** (the agent's CI); the
**platform** signs only the catalog that says which packages a host should run. The agent side of this is
its contract `docs/CONTRATO_BACKEND_v1.md` §8 (agent repository, commit
`4ddad93`); this page is the platform side and follows it.

```
agent CI (vendor keys)                         platform (this repository)                       host
──────────────────────                         ──────────────────────────                       ────
payload-<v>-<arch>.tar.gz  (release key) ─┐    release-sync: verify release.json.sig,
av-content-<ch>-<seq>.savc (content key) ─┼──► sizes, sha256, payload manifest, pack header
release.json + .sig        (release key) ─┘      │
                                                 ├► agent_release + selection per arch
                                                 └► av_content_pack (newest per channel)
                                                        │
                                   agent_updates.refresh_catalogs: one catalog per arch
                                                        │  (pending row, NOTIFY openedr_sign)
                                   openedr-signer: Ed25519 with the stack's UPDATE key,
                                   iat/exp, re-signed before exp
                                                        │
                                   gateway  GET /sus/agent/<arch>/catalog.json ──────────► sensor-updater
                                            GET /pkg/<sha256>.tar.gz | .savc ────────────►  checks sha256/size,
                                                                                            hands off:
                                                                          payload ► sensor-installer promote
                                                                                    (pinned release key,
                                                                                     no downgrade)
                                                                          .savc   ► sensor-av-content
                                                                                    (content keyring,
                                                                                     no lower sequence)
```

## 1. Trust model

| Layer | Who signs | What | What the host pins | Who verifies on the host |
|---|---|---|---|---|
| Vendor, code | agent CI (`AGENT_RELEASE_SIGNING_KEY`) | the payload's `manifest.json` (Ed25519) | `/etc/sensor-spl/release-key.pub`, written at the first install and never replaced | `sensor-installer promote` |
| Vendor, content | agent CI (`AGENT_CONTENT_SIGNING_KEY`) | each `.savc` (Ed25519 over its canonical text) | `/etc/sensor-spl-av/av-content-keys.json` | `sensor-av-content updater-hook` |
| Platform, catalog | this stack's signer (`OPENEDR_SIGNER_UPDATE_KEY`, created by `openedr-signer gen-keys` at setup) | the catalog (`X-Content-Signature`) | `sus_keys_file` = `/etc/sensor-spl/trust/sus-keys.json` (current + reserve key), written by the installer | `sensor-updater` |
| Transport | — | — | the site CA and the SPKI pins | `sensor-updater` (TLS) |

The catalog says **what** to install and **when** (selection, floor, freshness). It cannot make a host
accept bytes the vendor did not sign. What each compromise allows:

- **The platform** (or its update key): it can offer any vendor-signed payload or pack, old ones included,
  or stop offering updates. The host still refuses a payload signed with another key, a version lower
  than the installed one (`promote`, exit 72) and a content sequence lower than the installed one.
  Withdrawal, and what a replayed catalog can still do, are in §3.1.
- **The vendor content key**: content only, never code (a separate key and keyring).
- **TLS** is not a trust anchor for packages; the updater checks `sha256`/`size` against the signed
  catalog before any hand-off.

SDD3/X.509 is optional. `trust_anchors_pem` is needed only by a catalog that lists an SDD3 kind
(`product`, `supplement`); the per-arch catalogs never do.

## 2. What a host follows

The thin and full installers write `updater.json` for the host's architecture (`uname -m`):

```json
{
  "sus_url": "https://<gateway>/sus/agent/<arch>/catalog.json",
  "cdn_url": "https://<gateway>/pkg",
  "sus_keys_file": "/etc/sensor-spl/trust/sus-keys.json",
  "tls_ca_pem": ["/etc/sensor-spl/ca.pem"]
}
```

merged onto the agent's own template, as before. `trust_anchors_pem` is written (and the anchors file
installed) only when `OPENEDR_UPDATE_TRUST_ANCHORS_PATH` is configured.

- **No `window`, catalog cache ≤ 3 300 s** (agent F12 §1, Onda 4). The template used to carry
  `"window": {"start_hour_utc": 1, "end_hour_utc": 6}` while the agent's timer fired at 00/06/12/18 UTC
  (+ up to 50 min): the two never met, the updater left before reading the catalog, and **no host updated
  anything, content included** (`lastCheck` stayed `0`). The script now removes the template's `window`
  and caps the template's `sus_cache_ttl_secs` at 3 300 (the agent's timer is hourly; a cache older than
  the period would serve the catalog from disk without asking the gateway). The fix applies to the pinned
  template **before** the site overlay is merged, so a `window` or a cache the site overlay sets on purpose
  reaches the host as written (`install_script._fix_schedule`; the same for the journal default of
  `agentd.json`, `_journal_default`). The product schedule comes from the policy instead (§5.2), and the
  agent's own `window`, if an operator sets one, defers only the product.
- **Hosts installed before this fix do not repair themselves** (the defect blocks the very update that
  would bring the fix, and the script writes `updater.json` only when the host has none). Either run, on
  each host, `jq 'del(.window) | .sus_cache_ttl_secs = 3300' /etc/sensor-spl/updater.json` into the same
  file (root, keeping owner and mode) followed by `systemctl start sensor-updater.service`, or run the
  install script again with `--force --reconfigure` (installer.md §5). The device list shows them as
  "nunca verificou" (§5.1) until they check once.

- `updater.json` is an operator-tunable file: the script writes it only when the host has none. A host
  installed before this change keeps pointing at `/sus/catalog.json` until the script runs again with
  `--force --reconfigure` (installer.md §5 gives the command for a fleet and what else it overwrites).
- Agents older than §8 cannot read the per-arch catalog (unknown kinds and fields) and their updater
  requires SDD3 anchors. They are upgraded once by hand (a new install), and update themselves after that.
- The site bundle (`openedr.cli site-bundle`) still carries the architecture-neutral overlay with
  `/sus/catalog.json`: whoever builds custom payloads from it sets the per-arch `sus_url` themselves.

## 3. The catalogs

`GET /sus/agent/<arch>/catalog.json` (`<arch>` = `x86_64` or `aarch64`) on the agent port, anonymous like
`/sus/catalog.json`. Since Onda 4 round 2 there is one catalog per (arch, **release ring**),
`GET /sus/agent/<arch>/<ring>/catalog.json`, and the ring-less URL serves the default ring's
(release-rings.md); with the single ring a platform starts with, nothing below changes.

| Answer | When |
|---|---|
| `200` + `X-Content-Signature`, `Date`, `ETag` | the active catalog of the architecture is signed and not expired |
| `304` | `If-None-Match` names the ETag (weak comparison, so `W/"<etag>"` too, or `*`; RFC 9110 §13.1.2); the ETag covers the signature header, so a re-signature (same body, new iat/exp) is never answered with 304. An expired catalog is 503 whatever the header says |
| `503` + `Retry-After: 30` | the catalog is waiting for the signer (seconds after a change) |
| `503` + `Retry-After: 60` | expired: the signer stopped re-signing (never stale bytes) |
| `404` | no catalog for the architecture, or the signer refused it |

Body (`{"packages":[…],"scope":{"arch":"<arch>","ring":"<ring>"}}`, sorted by name, compact; contract §8.4):

- **`scope`** (round 2 contract with the agent): every per-arch catalog names, inside the signed bytes, the
  architecture and ring it is for; the default ring's says the default ring's name, also when served at the
  ring-less URL. A new agent refuses a catalog whose `scope` is not the one its URL asks for (a catalog of one
  ring replayed at another ring's URL); an older agent ignores the key (top-level keys besides `packages` are
  ignored, §8.4). The signer refuses an `agent:<arch>:<ring>` row whose body lacks the matching `scope`
  (`update::check_scope`). The SDD3 catalog (`/sus/catalog.json`) has no `scope`.

| Entry | Fields |
|---|---|
| Agent payload | `name: "agent"`, `kind: "agent_payload"`, `version` (the signed manifest's), `min_version` (= `version`: the platform admits nothing below the version it selects; a downgrade needs the signed authorisation of release-rings.md §5, not this field), `arch`, `channel`, `path: "<sha256>.tar.gz"`, `sha256`, `size` |
| AV content, one per channel | `name: "av-content-<channel>"`, `kind: "av_content"`, `version` and `sequence` (the pack manifest's), `arch: "any"`, `channel`, `path: "<sha256>.savc"`, `sha256`, `size` |

- **Payload:** the ring's release (release-rings.md §2): the first ring takes what the architecture's
  `agent_release_selection` resolves to, with the SAME function as the install scripts
  (`install_links.selections`: channel, latest / N-1 / pinned, a withdrawn pin rolls back); the next rings
  receive it through their gates. No release for the architecture: no payload entry.
- **Content:** per channel (`signatures`, `hashes`, `reputation`, `model`), the stored pack (not withdrawn)
  with the highest sequence whose `min_engine` the selected payload satisfies, when that is known (contract
  §8.5). It is known when the payload's asset in the signed `release.json` carries an optional
  `"engine_abi": <integer ≥ 0>` (the build's `av_content::ENGINE_ABI`), which the importer stores as
  `agent_release.engine_abi` (migration 0017). Then a channel with no pack that engine can load is left
  out of that architecture's catalog, and the two architectures may list different packs.
  **Without it** (the agent's CI does not publish it yet, uploads never have it, a malformed value), the
  newest pack is listed, as before: the host's `sensor-av-content` refuses a pack its engine cannot load
  (`content_rejected`) and keeps the previous one. Neither the payload's signed manifest nor its `share/`
  files expose the ABI today (checked against agent `p18-updates-ed25519`, `ae610b9`): `min_engine` is
  `ENGINE_ABI` = 1 for every pack the CI builds, so nothing is filtered in practice yet.
- **When it changes:** a release upload, promotion, withdrawal or selection change rebuilds the catalogs in
  the same transaction (`agent_updates.refresh_catalogs`); so does each importer run (imports,
  auto-promotions, prunes), the release-sync loop between runs (about every 15 s, idempotent) and
  `openedr.cli migrate`. A body that differs from the active one becomes a new pending row (the previous one
  is deactivated) and the signer is notified; an identical body changes nothing. Audited
  `update.agent_catalog` (architecture, reason, packages). A catalog the signer refused keeps its error
  while the content is unchanged and is submitted again after an hour (`reason` ends in `:retry_failed`)
  and at once by `migrate`, since an upgrade of the signer may accept it.
- **Signature and freshness:** the signer signs every active `update_catalog` row the same way as the SDD3
  one: `iat = now`, `exp = now + 7 d`, re-signed when less than 3 days are left or the key id changed. Before
  signing it validates the body with the agent's own `sus.rs` (vendored) as an `x86_64` AND as an
  `aarch64` host, and refuses entries no supported host would read (an unknown kind, another architecture).
- **One active catalog per (architecture, ring)**, enforced by a unique index (`update_catalog.scope`,
  `agent:<arch>:<ring>`).
- The administrators' SDD3 catalog (`/api/updates`, `/sus/catalog.json`, scope `sdd3`) is unchanged and
  independent: publishing it never touches the per-arch catalogs.

`GET /pkg/<path>` (Range supported):

| Path | Served when |
|---|---|
| `<sha256>.tar.gz` | the release with that SHA-256 is not withdrawn AND the active catalog of its architecture lists it (the selection as `refresh_catalogs` resolved it; every API change refreshes in its own transaction). Two indexed lookups per request, never the whole registry. A withdrawn payload answers 404 on the next request, even before its catalog changes (withdrawal is the kill switch, §3.1). |
| `<sha256>.savc` | the pack is stored and neither pruned nor withdrawn (§4) |
| anything else | an uploaded SDD3 package with that path |

The file is opened before the response starts, so a prune that deletes it cannot truncate a download.
Payloads are therefore downloadable without a credential by anyone who reaches the agent port and knows
the SHA-256 (it is in the anonymous catalog). They are vendor binaries with no site data: the enrollment
credential, the site files and the configuration never go through `/pkg`.

### 3.1 Withdrawal is a kill switch for the hosts that reach the platform

Withdrawing a release (Instalação › Versões do agente) or a content pack (§4) rebuilds the catalogs in the
same transaction, the signer signs the new ones within seconds, and `/pkg` refuses the withdrawn bytes on
the next request. A host that reaches the platform stops being offered them on its next updater run. It
does not reach:

- **Hosts that already installed it.** `promote` never installs a lower version (exit 72) and content never
  goes to a lower sequence, so withdrawing does not roll anyone back: select (or release) a higher fixed
  version, publish a pack with a higher sequence, or reinstall the host.
- **Hosts that cannot reach the platform.** They keep their cached catalog, and install nothing new
  meanwhile: the bytes come from this platform's `/pkg`, which refuses the withdrawn ones.
- **A replay of an older signed catalog** within its validity window. A signed catalog stays acceptable
  until its `exp`, at most 7 days after it was signed (`CATALOG_VALIDITY_S`), whatever replaced it since:
  the updater's anti-replay only refuses a `Date` older than the last response it accepted, and `Date`
  is not signed. Someone who can answer for this platform on the host's network path could serve such a
  catalog, one that still lists a withdrawn payload, with a `Date` inside its window. What bounds it:
  - they must first pass the updater's TLS checks (the site CA in `tls_ca_pem` and the SPKI pins);
  - they can only offer bytes the vendor signed and this platform listed in the last 7 days: the
    payload's manifest is verified with the release key the host pinned, a pack with the content
    keyring;
  - `promote`'s anti-downgrade: never a version below the installed one (equal is a no-op), so a replay
    can at most re-offer a withdrawn version that is newer than the host's, never take it back;
  - they must also serve the bytes themselves: `/pkg` here answers 404 for the withdrawn payload.

**Validity window: kept at 7 days, re-signed when fewer than 3 are left** (signer `CATALOG_VALIDITY_S`,
`RESIGN_WINDOW_S` and the `3 * 86400` of its `CATALOG_SELECT`, which must change together). A shorter
window (3 days, re-signed at 1) would shrink the replay above, which already needs the transport defeated
and vendor-signed bytes; but every catalog would then expire after a one-day signer outage (hosts get 503,
`catalog_expired`, and no update or withdrawal reaches them until the signer is back), against three days
today. For a compromised update key, waiting for `exp` is not the answer either: rotate it (§6).

> **Other `release.json` kinds (2026-11-01).** `release_key_chain` and `release_keyring` (release-key trust:
> rotation links and the keyring, [release-key-rotation.md](release-key-rotation.md)) and `gpl_source` (the GPL
> source tarball, served at `/pkg/gpl/<name>`, [agent-releases.md](agent-releases.md) §1) never enter the per-arch
> catalogs: the host gets its keyring and chain inside the signed payload, and the source is for people.

## 4. AV content packs

The agent's CI lists each pack in the signed `release.json` of a release (alone or with the payloads):

```json
{"name": "av-content-signatures-42.savc", "arch": "any", "kind": "av_content", "sha256": "<64 hex>",
 "size": 1843200, "sequence": 42, "channel": "signatures", "min_engine": 3}
```

The name is `av-content-<channel>-<sequence>.savc` (agent `release/make_release_index.sh`), but the
importer reads the fields, never the name. A content asset that breaks the contract is refused on its own:
the release's payloads still import.

`release-sync` (`openedr/av_content.py`) stores a pack only if, in this order:

1. `release.json` verified with a key of `OPENEDR_AGENT_RELEASE_PUBLIC_KEYS` (a refused or unsigned
   `release.json` stores nothing and downloads no pack);
2. the asset is well formed and its channel is one the agent knows: the four legacy ones or the K3 channels by
   origin (`signatures-feeds`, `hashes-feeds`, `*-authored`, `model-elf`; content-rings.md §1);
3. the download has exactly the size and SHA-256 of `release.json`;
4. the file is a `.savc` (magic `SAVC`, format 1), its header carries a signature block, and its manifest
   names the same channel, sequence and `min_engine` as `release.json`. The pack's own Ed25519 signature is
   the host's to verify (the platform does not hold the content keyring).

Until then the bytes are only in a temporary file of the content directory, deleted on any refusal. A
stored pack is `<package dir>/av-content/<sha256>.savc` plus an `av_content_pack` row (channel, sequence,
version, `min_engine`, the release version, source). The same channel and sequence with other bytes is
refused. Only the `OPENEDR_AV_CONTENT_KEEP` (default 5) highest sequences per slot (content-rings.md §1) are kept; older ones
are withdrawn and their files deleted after the withdrawal commits. Audited `av_content.import` (success or
denied, with the reason) and `av_content.prune`. Refusals follow the importer's rules (not downloaded
again while the keys stay the same; a SHA-256 mismatch is retried after a day).

**Sequence bounds** (`av_content.sequence_jump`, refused before any download): hosts never install a lower
sequence again, so a host that took a pack numbered too far ahead would ignore every later one, and no
withdrawal could help it. The agent numbers every pack, from the release workflow and from the open-feeds
workflow alike, `GITHUB_RUN_ID × 1000 + run attempt` (agent `docs/contratos/sequencia-conteudo-av.md`): one
counter for all producers, about 4.1 × 10¹³ in 2026-11. The importer refuses:

* a sequence at or above 10¹⁶ (`SCHEME_CEILING`), always;
* in the scheme (≥ 10¹², `SCHEME_FLOOR`): attempt 0 (`sequence % 1000 == 0`), and a run id GitHub could not
  have handed out yet: more than `RUN_ID_RATE_PER_DAY` (3 × 10⁸, five times the 2026 rate) per day since the
  highest scheme pack of the channel was imported (withdrawn packs included), plus `RUN_ID_GRACE_DAYS` (7);
  with no scheme pack stored yet the reference is run 41339752001 at 2026-11-01T19:03:26Z. A pack can be
  ahead of the real counter by days, never by years, and a channel's first pack is bounded too;
* below the scheme (the older numbers: release run number × 1000, the feeds' `AAAAMMDDhhmm`): more than 10⁹
  (`MAX_SEQUENCE_JUMP`) above the highest stored. Moving from them to the scheme is allowed (the scheme bound
  applies).

The refusal is remembered for a day (the bound grows with time and with the packs stored meanwhile), then
looked at again.

**Withdrawing a pack** (a bad pack, or one the vendor pulled): Plataforma › Atualização automática ›
Conteúdo AV importado › Retirar (confirmation in the page), or `POST /api/updates/content-packs/{id}/withdraw`
(platform administrators, audited `av_content.withdraw`, idempotent). In the same transaction the pack is
marked withdrawn and the catalogs are rebuilt: each architecture now lists the next-highest pack of the
channel that is not withdrawn (none left: the channel leaves the catalogs). `/pkg` stops serving it on the
next request, and its file is deleted only after that committed. The importer never brings it back (it is
known by its SHA-256). Hosts that already installed it keep it: the agent refuses a lower sequence, so a
withdrawal protects only the hosts that have not taken the pack yet; fixing the others takes a pack with a
higher sequence (or the host's own `sensor-av-content rollback`).

The console lists them in Plataforma › Atualização automática; the API in `GET /api/updates/content-packs`.

Channels by origin (slots), the content track index, content rings, the `av_suppress` kill-switch and the
automatic rollback: [content-rings.md](content-rings.md).

## 5. Device update status

agentd adds to every computerStatus (contract §8.6):

```xml
<update agentVersion="3.1.0" pendingVersion="3.2.0" contentSequence="42" content="signatures:42,hashes:7"
        lastCheck="1793030400" lastResult="ok" lastError="network" lastErrorAt="1793001600"/>
```

The gateway keeps the last one per device (`device_update_status`). Values must be tokens (versions
`[A-Za-z0-9._+-]{1,64}`, codes `[a-z0-9_]{1,48}`, `lastResult` = `ok`, `no_change` or `failed:<code>`);
anything else, `0` and empty text are stored as unknown, never as an error for the status itself. Unknown
error codes are kept and shown as they came.

### 5.1 Update health (Onda 4)

Agents of Onda 4 add four attributes, always present (`0` = never); older agents send none of them and
the platform reads that as unknown:

```xml
<update … lastSuccess="1793029800" failStreak="0" installFailStreak="0" productMode="auto"/>
```

| Attribute | Meaning (agent contract §8.6) |
|---|---|
| `lastSuccess` | end of the last check that read the catalog (200, `304` or a valid cache), Unix |
| `failStreak` | checks in a row that ended `failed:*`; a `failed:network` (no connection) neither counts nor resets it, and `promote_*` refusals count in `installFailStreak` instead |
| `installFailStreak` | `promote` decisions in a row that failed (`promote_*`); a successful one resets it |
| `productMode` | the policy schedule the updater applied (`auto`, `scheduled`, `paused`; §5.2) |
| `productDeferred` | (optional) why the last run left the product alone: `window` (the host's local `window`), `paused` or `scheduled` (the policy); empty = it did not. Stored as `product_deferred` (migration 0021) |
| `updateNow` | (optional) the last "Atualizar agora" (agent contract §11.2): `pending` (valid, held by the host's `window`), `done`, `coalesced`, `paused` (the policy pauses the product) or `expired`; empty = none. Stored as `update_now` |

Both optional attributes are read as tokens: any other value, and an agent that does not send them, is
unknown (null). With `lastCheck=0` the agent sends `lastResult` empty ("never checked", no result).

The device health model gets an `update` check (`device_health.update_check` and its SQL twin), with the
reference's thresholds (F12 §6: 4 ordinary failures, 72 h without connection, 3 failed installs). The
reference point is the last status received, so an offline host shows in "presence", not here:

| State | When |
|---|---|
| bad `update_never_checked` | `lastCheck` = 0 and the status arrived more than 2 h after the enrollment (the field defect of F12 §1; also for agents before Onda 4) |
| bad `update_stale` | `lastSuccess` more than 72 h before the status |
| bad `update_never_succeeded` | `lastSuccess` = 0 (but checked) and enrolled more than 72 h before the status |
| bad `update_failing` | `failStreak` ≥ 4 |
| bad `update_install_failing` | `installFailStreak` ≥ 3 |
| warning `update_failures` | `failStreak` 1–3 |
| ok `update_first_check_pending` | `lastCheck` = 0 within 2 h of the enrollment |
| off `update_unreported` | no `<update>` (agents before contract §8.6) |

- A bad `update` check makes the update `state` **`outdated`** whatever the versions say (the host is not
  getting updates): the "Desatualizado" filter and its facet count it, in Python and in SQL alike.
- `GET /api/devices/{id}` adds `update.health` (`state`, `codes`), `last_success_at`, `fail_streak`,
  `install_fail_streak`, `product_mode`, `product_deferred` and `update_now` (null from older agents); the
  list carries `update.health`.
- Console: "nunca verificou" in red in the list and on the card; the card lists the failing codes, the
  last catalog read, both streaks and the schedule, "Produto adiado: janela local do host / pausado pela
  política / fora da agenda da política" and "Atualizar agora: pendente / concluído / concluído (junto com a
  verificação recente) / adiado (janela) / pausado pela política / expirado" (`adiado (janela)` = `pending`
  while the host's `window` defers the product; `expired` in red); the health breakdown has an
  "Atualização" check.

- `GET /api/devices/{id}` returns `update`: installed, selected (`target_version`, what the selection
  resolves to for the device's architecture), pending, content sequences, last check and result, last
  error, when it was reported, and `state`.
- `state` compares the installed version with the selected one in the signed-version order
  (`agent_release.version_key`, the order `promote` applies; `+build` is ignored, a pre-release is below its
  release): `outdated` when lower, `current` when equal, `ahead` when higher (the selection went back to an
  older release: `promote` never downgrades on its own, so the host stays there until the selection
  catches up or it is reinstalled), `unknown` without a report or without a selection for the architecture.
- `GET /api/devices?update=outdated|current|ahead|unknown` filters, and the facets count them. The SQL
  filter uses the same classification: the tenant's distinct reported versions are classified in Python
  (`update_classes`) and the query matches them by value, so the list, the filter and the facets agree.
- Console: an "Atualização" card on the device page; an "Atualização" filter and a "desatualizado" (or
  "à frente") badge in the device list.

### 5.2 Product schedule (policy chunk `updating`)

Agent contract §11 (Onda 4). The agent checks its updates every hour (its timer, F12 §1). Content (`.savc`)
is checked and installed on **every** run; the policy decides only when the **product** (the agent's own
`agent_payload`) is checked, like the reference's `updating_delayUpdating`:

```json
{"schema":1,"product":{"mode":"auto","days":["sun","mon","tue","wed","thu","fri","sat"],"time":"03:00"}}
```

| `mode` | The product is checked |
|---|---|
| `auto` (recommended, base policy) | on every run, as the reference and as an agent without the chunk |
| `scheduled` | only on `days` (`sun`…`sat`), from `time` (`HH:MM`, the **host's local time**); a slot missed while the host was off runs on the next check after it |
| `paused` | never (the host stays on its version until the policy changes); content still updates |

- Console: Políticas › Proteção contra ameaças › "Atualização do agente" (mode, days, time; days and
  time only for `scheduled`). A deviation from `auto` shows "Não recomendado"; it is not a four-eyes
  setting.
- The platform validates the chunk with a mirror stricter than the agent (`schemas.Updating`: unknown
  keys, `schema` other than the integer 1, empty or repeated days, a time outside `00:00`–`23:59` are
  refused) and the signer with the agent's own `UpdatingPolicy::parse`. The chunk is sent only to agents
  that announce `updating` in `chunkKinds`; it signs last (`… < av_blocklist < updating`).
- Migration 0019 adds the section (`auto`) to every threat protection version; a version without it
  compiles to `auto` too.
- A host-local `window` in `updater.json` (none is written by the installer, §2) also defers only the
  product; both must allow it.

## 6. Platform keys ("Chaves da plataforma")

The signer's keys are generated when the stack is set up (`openedr-signer gen-keys`) and live only in
`deploy/.env`: the seeds of the current action, policy and update keys, the public halves of their reserves,
and the reserve seeds printed on `# KEEP OFFLINE` lines. Losing them means every installed host must be
reinstalled to trust new keys.

- `openedr-signer export-keyrings` writes, in the `keyrings` volume, the public keyrings hosts get and
  `signer-keys.json` (purpose, current or reserve, key id, public key). The API reads that volume (mounted
  read-only); the private keys never go through the API or the browser.
- Plataforma › Chaves da plataforma (`GET /api/platform/keys`, platform administrators) shows, per key:
  purpose, role, key id, the SHA-256 fingerprint of the public key, the creation date (from the key id
  `gen-keys` writes, `<purpose>-YYYYMMDD-<8 hex>`) and where it lives.
- `problems` lists what does not add up: no current key for a purpose, a keyring that is missing or
  unreadable, and `signer-keys.json` disagreeing with the keyrings the hosts get (`agentd-action-keys.json`,
  `policy-keys.json`, `sus-keys.json`: other key ids, another public key for the same id, or a key the
  keyring revokes). The files come from another container: an unreadable, oversized or malformed one (or
  an `exported_at` that is not a plausible Unix time) is reported or ignored, never a 500.
- A banner stays (on that page, and a short notice on the others) until an administrator confirms, ticking
  both statements, that the `.env` keys with the reserve seeds and the DR backup are stored offline
  (`POST /api/platform/keys/backup-ack`, audited `platform_keys.backup_ack` with the fingerprints). The
  confirmation covers one set of fingerprints: after a rotation the banner comes back.

**Rotating the update key** (the same for the policy and action keys; a guided flow is a follow-up):

1. The reserve is already trusted: every host installed by the script got `sus-keys.json` with the
   current AND the reserve public key. Hosts installed before the reserve existed get it by running the
   install script again with `--force --reconfigure` (the keyrings are always rewritten).
2. In `deploy/.env`, move the reserve to current: `OPENEDR_SIGNER_UPDATE_KEY` = the `# KEEP OFFLINE`
   reserve seed, `OPENEDR_SIGNER_UPDATE_KEY_ID` = the reserve id; set a NEW reserve
   (`*_NEXT_PUBLIC_KEY`/`*_NEXT_KEY_ID`) from a fresh `gen-keys` run, and keep its seed offline.
3. `docker compose up -d signer signer-keyrings`: the keyrings are exported again, and the signer re-signs
   every active catalog whose `kid` differs (in its next pass). Hosts verify with the key they already had.
4. Give the hosts the new reserve with step 1, then confirm the backup again in the console.

Revoking a key (`revoked_key_ids`) is not exported by the signer yet: until it is, a compromised key is
replaced by rotating and reinstalling hosts with `--reconfigure`.

## 7. API

| Method and path | Who | Notes |
|---|---|---|
| `GET /sus/agent/{arch}/catalog.json`, `/sus/agent/{arch}/{ring}/catalog.json` (agent port) | anyone | §3, release-rings.md |
| `GET /pkg/{path}` (agent port) | anyone | §3 |
| `GET /api/updates/agent-catalogs` | platform admin | per arch and ring (`ring`, `default`): the active catalog, status, iat/exp, kid, error, packages |
| `GET /api/updates/content-packs` | platform admin | every pack, `offered` = listed in the catalogs |
| `POST /api/updates/content-packs/{id}/withdraw` | platform admin | §4: the catalogs list the next pack of the channel; the file is deleted after the commit |
| `GET /api/platform/keys` | platform admin | public keys, `backup_confirmed`, the acknowledgement |
| `POST /api/platform/keys/backup-ack` `{env_offline: true, dr_backup: true}` | platform admin | 201; 400 unless both are true; 409 when the keys are not exported |
| `GET /api/devices`, `/api/devices/facets` `?update=` | tenant users | `update` per device; the `update` facet |
| `POST /api/devices/{id}/actions`, `POST /api/devices/bulk-actions` `{app_id:"CORE", kind:"UpdateNow", payload:{}, reason}` | responder | "Atualizar agora" (§8); audited as `action.create` / `action.bulk_create`; no second operator |
| `GET /api/install/status` | admin | `auto_update` (per-arch catalog status) and the gaps `ed25519_updates` (info), `agent_catalog_failed`, `sdd3_without_anchors` (warnings) |

## 8. Operations

- Upgrade: `migrate` applies the pending migrations (0016–0019 since the Ed25519 updates: catalogs, engine
  ABI, device lifecycle and the `updating` policy section) and builds the per-arch catalogs; the signer signs them within
  seconds.
- A catalog stuck in "Recusado pelo assinador": its `error` says which rule (the agent's validation, as an
  x86_64 or aarch64 host, or an entry no host would read). It is submitted again every hour and on
  `migrate`; hosts of that architecture get 404 (`catalog_unavailable`) meanwhile and keep what they run.
- Logs: `release_sync.content_imported` per pack, and `content_imported`/`content_pruned` in each run's counts.
- **"Atualizar agora"** (agent contract §11, Onda 4): the device's "Atualização" card and the list's bulk
  bar send the signed action `CORE/UpdateNow` with payload `{}` (responder, a reason, audited; the signer
  signs only `{}`). agentd writes the updater's trigger (`/var/lib/sensor-spl/updater/trigger`, watched by
  `sensor-updater-trigger.path`), at most once every 5 min (a second request inside that window is
  coalesced), and reports success once it is written; the check itself shows up in "Última verificação".
  It checks content and, in `auto` and `scheduled`, the agent's version; `paused` and a host-local
  `window` still hold the version back. Agents before Onda 4 reject the action (unknown kind).
- Backups: packs and payloads are in the `packages` volume, which `deploy/backup` does not save; after a
  disaster recovery the importer downloads them again (as far as the source still has them). The catalogs
  and the selection are in PostgreSQL.

## 9. Not proven yet

- No real host ran the whole loop (updater → promote → `<update>`) against this platform: the agent side
  was tested by the agent team with its own fake backend; here the envelope is checked with an independent
  Python implementation of the updater's rules and the signer validates with the agent's `sus.rs`.
- The exact `release.json` with `av_content` assets that the agent's CI will emit (part A) has not been
  seen; the importer follows the agreed format (§4).
- The min_engine filter (§3) waits for the agent's CI to publish `engine_abi` on the payload assets of
  `release.json`; until then the newest pack is offered.
