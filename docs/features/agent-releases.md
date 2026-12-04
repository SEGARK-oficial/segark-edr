# Agent releases: from the agent's CI to the installers

> Windows (2026-10-25): `windows-x86_64` payloads and the release's MSI are imported, uploaded and selected here too; Linux paths never use them. See [windows-agent.md](windows-agent.md).
>
> Release-key rotation and revocation (2026-11-01): see [release-key-rotation.md](release-key-rotation.md) (runbook for the owner).


The agent's CI builds and signs each release. The platform imports it on its own, verifies it as if an
administrator had uploaded it, and offers it to the installers according to a per-architecture
selection. Uploading by hand (`POST /api/agent-releases`) still works and is unchanged.

```
agent CI (self-hosted runners, agent repo)              platform (this repository)
──────────────────────────────────────────              ──────────────────────────────────────────────
build x86_64 + aarch64 (manylinux2014)
release/sign.sh  ─► payload-<ver>-<arch>.tar.gz
   (vendor key, signer host only)                        release-sync (one container, the token lives here)
release.json + release.json.sig (same key)  ─► GitHub ─►   1. verify release.json.sig  (public keys only)
SHA256SUMS, sbom-<arch>.cdx.json               Release    2. pick the newest by SIGNED version
tag vX.Y.Z         → channel stable                       3. download, size + sha256 = release.json
main X.Y.Z-dev.N.gSHA → prerelease, channel beta          4. verify_payload (same check as an upload)
                                                          5. store in the packages volume, audit
                                                        agent_release (channel, source, promoted)
                                                          └─► selection per arch (stable|beta;
                                                              latest | N-1 | pinned; auto-promote)
                                                                └─► thin installer  (downloads the payload)
                                                                └─► full installer  (payloads inside)
```

## 1. What the CI publishes

Per release, as GitHub Release assets of the agent repository (team B's `release.yml`, agent `docs/RELEASE.md`):

| Asset | Content |
|---|---|
| `payload-<version>-<arch>.tar.gz` | The `release/sign.sh` payload: `manifest.json` + `manifest.sig` (Ed25519) first, then the files. `arch` is `x86_64` or `aarch64`. The same format the platform verified before this round. |
| `release.json` | `{"v":1, "version", "channel": "stable"\|"beta", "commit", "published_at", "assets":[{"name","kind","arch","sha256","size", …}]}`. `kind` is `agent_payload` (the payloads) or `av_content` (the content packs below, with `arch: "any"`, `channel`, `sequence`, `min_engine`); it is additive, and assets of another kind are ignored. A release may carry only content packs. |
| `release.json.sig` | Raw 64-byte Ed25519 signature over the exact `release.json` bytes, by the same release key as the manifests (128 hex characters are also accepted). |
| `SHA256SUMS`, `sbom-<arch>.cdx.json` | For people and audits. The importer does not need them; assets in `release.json` whose name is not a payload are ignored. |
| `release-key-chain.json` (`kind: release_key_chain`) | Signed rotation links `{"v":1,"links":[{"from","to","sig"}]}`: the old release key vouches for the new one. Self-authenticating, so the importer reads it **by name** before verifying a `release.json` the new key signed (release-key-rotation.md). The same bytes go in the payload as `share/release-key-chain.json`. |
| `release-keyring.json` (`kind: release_keyring`) | The release keyring `{"v":1,"keys":[…],"revoked":[…]}` (the payload's `share/release-keyring.json`). Applied only once the verified `release.json` vouches for its bytes: keys are learned, revocations are permanent. A keyring that revokes the key that signed its release, or would leave no trusted key, refuses the whole release. |
| `ebpf-gpl-sources-<version>.tar.gz` (`kind: gpl_source`) | The GPL-2.0 source of the eBPF programs the sensor embeds. Imported with the release's payloads (signed size and SHA-256), kept for good (never pruned: the written offer outlives the payload window) and served publicly at `<gateway>/pkg/gpl/<name>`, the URL the offer inside every payload (`share/licenses/OFERTA-CODIGO-FONTE.txt`) gives. A malformed or mismatching GPL asset is refused alone (`agent_release.gpl_import`, denied). |
| `av-content-<channel>-<sequence>.savc` (agent W1.7) | The release's signed antimalware content packs, the same bytes every payload carries in `share/av-content/`. In `release.json` they are assets with `"arch": "any"`, `"kind": "av_content"`, `sequence`, `channel` and `min_engine`; the importer reads those fields, never the name. It downloads, checks and stores them and the per-arch update catalogs offer the newest per channel (that the payload's engine can load, when its asset gives `engine_abi`; docs/features/updates.md §3-§4). Each payload's import audit event also records them (`detail.av_content`: channel, sequence, min_engine, sha256, size; `av_content_refused`: how many content assets of that `release.json` were refused). A malformed content asset is refused on its own (audited `av_content.import`, denied) and never fails the release's payloads. |

Tags `vX.Y.Z` give version `X.Y.Z`, channel `stable`. Pushes to `main` give `X.Y.Z-dev.<run>.g<sha7>`, a
GitHub *prerelease*, channel `beta`. The channel the platform records is the **signed** one in
`release.json`, never GitHub's prerelease flag.

## 2. Keys: who holds what

| Key | Where | Used for |
|---|---|---|
| Vendor release key (Ed25519, private) | Only on the CI signer host: a 0600 file owned by the runner user, path in the runner's `RELEASE_SIGNING_KEY`. Never in GitHub secrets, never on the platform. | Signs every payload manifest and every `release.json`. |
| Its public half (64 hex) | `OPENEDR_AGENT_RELEASE_PUBLIC_KEYS` on the platform: the **root of trust** (a JSON list); the agent CI checks it against `AGENT_RELEASE_PUBLIC_KEY_HEX`. Keys learned through a signed rotation chain or a verified keyring, and permanent revocations, are kept in `agent_release_key` (release-key-rotation.md). | The platform verifies uploads and imports with roots + learned - revoked; the install script passes the key of the chosen release to `sensor-installer --manifest-key`. |
| GitHub token (read-only) | `OPENEDR_AGENT_RELEASE_GITHUB_TOKEN`, passed to the `release-sync` container only. The API and the gateway never receive it, and the console's status never contains it. | Listing releases and downloading assets. |
| SEGARK license (EdDSA JWT) | In the database only (`platform_license`, imported in Administração › Licença); never in `deploy/.env`. The console shows only its kid, jti and fingerprint. | The Bearer of the distribution server's tracks (§3.3). |

What each compromise allows:
- **The GitHub repository or the token.** An attacker can hide releases or present old ones again. Without
  the vendor key they cannot get anything installed: every byte is checked against `release.json`, and
  `release.json` against the key. Order comes from the signed version, so an old signed release cannot
  become "latest", and a release the platform already has is skipped by its SHA-256.
- **The platform.** An attacker can only choose among vendor-signed releases, old ones included (a pin).
  Refusing a downgrade on the host is the agent's job (`promote.rs`, open item L1 in the agent audit).

## 3. Configuring the import

In `deploy/.env` (all documented in `deploy/.env.example`), then `docker compose up -d release-sync`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENEDR_AGENT_RELEASE_PUBLIC_KEYS` | production: the SEGARK release keys (built in) | Release public keys (shared with the API). Production and staging trust the keys built into `openedr.settings` (`SEGARK_RELEASE_PUBLIC_KEYS`, the agent's `release/release-keyring.json`) when this is empty; a list replaces them (development and tests). Without any key, every run ends in `error`. |
| `OPENEDR_AGENT_RELEASE_GITHUB_REPO` | — | Development and tests only (refused in production and staging): `owner/repo` of the repository that publishes the agent releases. |
| `OPENEDR_AGENT_RELEASE_GITHUB_TOKEN` | — | See §3.1. |
| `OPENEDR_AGENT_RELEASE_GITHUB_API_URL` | `https://api.github.com` | GitHub Enterprise: `https://<host>/api/v3`. https only. |
| `OPENEDR_AGENT_RELEASE_INDEX_URL` | production: `https://dl.segark.com/v1/agent-stable/index.json` | Production and staging accept only unset (the stable track), the `agent-beta` track or `off` (isolated network, docs/OPERATIONS.md); development and tests accept any HTTPS index (§3.2) and have no default. One agent source, not both: the service refuses to start with this and the GitHub source. |
| `OPENEDR_AGENT_RELEASE_INDEX_TOKEN` | — | Bearer of a **third-party** index only (§3.2). Ignored for the SEGARK distribution server's tracks, which always use the license stored in the console (§3.3); set next to one of them, the service logs a `WARNING` and the console shows it. |
| `OPENEDR_AGENT_RELEASE_REQUIRE_TIMESTAMP` | — (auto) | Refuse an HTTPS index without a signed `timestamp.json` (§3.3). Unset: required for the distribution server's tracks (`.../v1/<agent\|content>-<stable\|beta>/index.json`), optional for other indexes; `true`/`false` force it. A timestamp the index serves is always checked. |
| `OPENEDR_AGENT_RELEASE_CONTENT_INDEX_URL` | production: `https://dl.segark.com/v1/content-stable/index.json` | Same rule as the agent index (`content-beta` or `off`).  Optional second HTTPS index read in the same run: the AV content track (§3.3, `docs/features/content-rings.md` §2). Only its `av_content` assets are imported and it never changes release-key trust. Same bearer rule as the agent index (a dist track: the stored license), sent to its own origin only. Works with either agent source, or alone. |
| `OPENEDR_AGENT_RELEASE_SYNC_INTERVAL_S` | `3600` | 300–86400. "Sincronizar agora" in the console does not wait for it. |
| `OPENEDR_AGENT_RELEASE_AUTO_PROMOTE` | `true` | Default of each architecture's "promote imports automatically" (§5), until an administrator saves that architecture's selection. On by default so a build CI publishes reaches new installs without a click; the channel keeps beta builds away from hosts that follow stable. Also passed to the API. |
| `OPENEDR_AGENT_RELEASE_KEEP` | `5` | Imported releases kept per architecture and channel (2–100). |
| `OPENEDR_AGENT_RELEASE_DOWNLOAD_TIMEOUT_S` | `1800` | Total time one payload download may take (60–86400). Past it the asset counts as *failed* and is retried on the next run. Raise it on slow links (600 MiB at 2 Mbit/s takes about 40 minutes). |

### 3.1 The GitHub token

Create a **fine-grained personal access token** (GitHub → Settings → Developer settings → Personal access
tokens → Fine-grained tokens → Generate new token):
1. **Resource owner:** the organization that owns the agent repository (`SEGARK-oficial`). The organization
   may have to allow fine-grained tokens or approve this one.
2. **Expiration:** a date you will act on (90 days to a year), with a reminder to rotate it.
3. **Repository access:** *Only select repositories* → the agent repository only.
4. **Permissions → Repository permissions → Contents: Read-only.** Nothing else (GitHub adds
   *Metadata: Read-only* by itself).
5. Put it in `deploy/.env` as `OPENEDR_AGENT_RELEASE_GITHUB_TOKEN`, then `docker compose up -d release-sync`.
   Rotate the same way; revoke the old token after the next successful run.

Asset downloads use the API (`GET /repos/{owner}/{repo}/releases/assets/{id}`, `Accept:
application/octet-stream`). GitHub answers with a redirect to another host (its object storage, with a
pre-signed URL). The importer follows redirects itself: the `Authorization` header goes to the API origin
only, never to the other host, and an `https` → `http` redirect is refused. Asset URLs are built from the
numeric asset id, never taken from the listing. The pre-signed URL (`release-assets.githubusercontent.com/…
?…&sig=…`) is a short-lived download credential, so it never reaches the logs or the status: the `httpx`
and `httpcore` loggers are kept at WARNING (they log every request URL at INFO), and the importer names a
URL as `scheme://host/path` only, without its query. Tested in `test_release_sync.py`.

**Risk: `Contents: read` on the source repository also reads the source code.** GitHub has no permission
that grants release assets without the code. A token leaked from a platform is therefore a source-code leak.
Recommendation, in this order:
1. Publish releases to a **releases-only repository** (e.g. `<org>/<agent>-releases`: a
   README and the releases, no code). The agent CI already supports it (`RELEASES_REPO`, which needs a PAT
   secret there), and the platform only needs `OPENEDR_AGENT_RELEASE_GITHUB_REPO` pointed at it.
2. Or serve an HTTPS index (§3.2) from storage that holds only the signed release files.
3. Until then, one token per platform, the shortest practical expiry, and revoke it at the first doubt.

### 3.2 HTTPS index (alternative)

`OPENEDR_AGENT_RELEASE_INDEX_URL` points to a JSON list of `release.json` URLs (`["3.2.0/release.json",
"https://dl.example.com/agent/3.1.0/release.json"]`, or `{"releases": [...]}`), at most 200, relative URLs
resolved against the index. The signature is `<release.json URL>.sig`; payloads sit next to `release.json`
under their asset names. **Every entry must be on the index's own origin** (same scheme, host and port)
and carry no credentials: an entry pointing anywhere else (another host, `http://`, another port, a
`//host/...` reference) is refused before anything is fetched, with the reason "index entry outside the
index origin …", audited and listed like any refusal (remembered, so not audited again every run). So
whoever can edit the index cannot send the importer to a host the platform operator did not choose.
Redirects answered by the index host itself are still followed (https only, the token never crosses to
another origin), so the files may live behind a CDN that the index host redirects to. The optional
`OPENEDR_AGENT_RELEASE_INDEX_TOKEN` is sent as a Bearer token **to the index's own host only**, and only for
an index that is **not** a track of the SEGARK distribution server (§3.3): there the license stored in the
console is used and this variable is ignored. Any static host works: a bucket, a CDN, an internal web server
for platforms without GitHub access.

### 3.3 SEGARK distribution server (`dl.segark.com`, recommended)

The vendor's distribution server (`dist`, contract K1, in the commercial repository) serves the signed
releases from storage that holds only release files, and authorizes each download with the **platform's
license** (the EdDSA license JWT the vendor issues). It replaces the GitHub token (`Contents: read`, which
also reads the agent's source code, §3.1). Only the URLs go in `deploy/.env`; **the license itself lives
in the database only**, imported in the console (Administração › Licença):

```
OPENEDR_AGENT_RELEASE_INDEX_URL=https://dl.segark.com/v1/agent-stable/index.json     # or agent-beta
OPENEDR_AGENT_RELEASE_CONTENT_INDEX_URL=https://dl.segark.com/v1/content-stable/index.json  # optional
OPENEDR_AGENT_RELEASE_INDEX_TOKEN=          # empty: never a copy of the license here
OPENEDR_AGENT_RELEASE_GITHUB_REPO=
OPENEDR_AGENT_RELEASE_GITHUB_TOKEN=
```

**Whose Bearer each index gets** (`licensing.import_authorization`, decided per URL). A track of the
distribution server is any index whose path ends in `/v1/<agent|content>-<stable|beta>/index.json`; its
`timestamp.json`, `release.json` files and assets sit on the same origin and get the same Bearer.

| Index | Bearer | `OPENEDR_AGENT_RELEASE_INDEX_TOKEN` |
|---|---|---|
| Distribution-server track | The credential stored in the console, in this order: (1) the EDR license, valid or in its signed grace; (2) else the maintenance credential, for the `stable` tracks in its scope only (a `beta` track is left out of the run). Nothing else: no license, a license of another product (Pipeline), an ambiguous one or one bound to another installation imports nothing new (`no_license`); what was imported stays. An inconsistent clock pauses seat admission, not the import. | **Ignored**, whatever it holds (not even validated). The service logs `release_sync.index_token_ignored` (`WARNING`) at start and at most once per run, and the console's "Importação automática de versões" card shows the warning; when the value looks like a license JWT the warning says so (never the value). |
| Third-party index | `OPENEDR_AGENT_RELEASE_INDEX_TOKEN`, as before (validated by that source). The license is never sent there. | Used. |

Why (incident of 15/11/2026): the license was reissued and imported in the console, but `deploy/.env` still
held a copy of the old one and the variable always won, so the server refused it (`401`, "licença substituída
por outra"). With the license in one place only, reissuing it in the console is enough: the next run uses it.

- The index is a JSON list of **absolute** `https://dl.segark.com/v1/r/<release-id>/release.json` URLs; the
  signature and the assets sit next to it (`.../release.json.sig`, `.../<asset name>`), on the same origin.
- The license goes as `Authorization: Bearer <license>` to `dl.segark.com` only. Large assets may be answered
  with a `302` to a short-lived pre-signed bucket URL (another origin): the importer follows it **without**
  the `Authorization` header, and the pre-signed query never reaches logs or the status.
- The server checks the license (signature, `exp`, revocation in the vendor's ledger) and the entitlement per
  track: `agent-*` needs the `linux_agent` feature; `content-*` needs `av_content` or the `enterprise` plan.
  `401` = license missing, expired or revoked (renew it in the customer portal); `403` = no entitlement for
  that track; `429` = rate limit (the importer retries on its next run).
- The server verifies every `release.json` against its own pinned release keyring before publishing it, but
  the platform still verifies everything itself (§2): the server is not trusted for integrity.

**Signed track timestamp (TUF "timestamp", anti-freeze).**
- **Where it comes from.** The agent's CI re-signs `timestamp.json` once a day for each track. The dist
  serves it next to the index (`/v1/<track>/timestamp.json` and `.sig`). It has `v`, `track`, `issued_at`,
  `expires_at` (at most 14 days after `issued_at`) and the SHA-256 of each `release.json` it vouches for.
- **What the importer checks** when an index serves one:
  - Ed25519 with a trusted release key;
  - the track in the index URL;
  - the window has not expired and was not issued in the future.
- **A broken or expired timestamp** stops the run with `error`: the index may be frozen.
- **A release the index lists but the timestamp does not** counts as *failed*, not *rejected*. It is
  imported after the next daily timestamp. The console shows it as "Aguardando assinatura".
- **An entry older than every release the timestamp vouches for** left the signed window for good: the agent's
  CI signs a bounded list of recent releases (its daily workflow reads the newest GitHub releases), while the
  track's index may keep older ones. It is counted (`outside_window`, "fora da janela assinada") and neither
  imported nor reported as a failure on every run: the retention would withdraw it anyway. The release.json's
  version is read before it is verified only to tell the two cases apart; a forged version can at most move a
  release between them, never get it imported.
- **Without a timestamp** (404): for a track of the distribution server (`/v1/<track>/index.json`) the run is
  an `error`, since its CI re-signs every track daily; any other index is read as before.
- **`OPENEDR_AGENT_RELEASE_REQUIRE_TIMESTAMP`** forces it: `true` for every index, `false` for none (only for
  a dist that does not publish timestamps yet). Unset is the default above.
- **Never older:** the newest `issued_at` accepted is stored per index (host + track directory, table
  `release_track_stamp`, migration 0039). An older timestamp, even if still inside its window, stops the run
  with `error` (the index was rolled back or frozen). Restoring the platform's database to an older backup
  forgets the newer ones; clearing that table is the reset.

**Switching from the GitHub token:**
1. Import the license in the console (Administração › Licença: paste it or load the offline bundle). It is
   the same license the platform's seats use; there is nothing to copy into `deploy/.env`.
2. Set the index URLs above in `deploy/.env`, leave `OPENEDR_AGENT_RELEASE_INDEX_TOKEN` empty and **clear**
   `OPENEDR_AGENT_RELEASE_GITHUB_REPO` and `_GITHUB_TOKEN` (one source only), then
   `docker compose up -d release-sync`.
3. "Sincronizar agora" in the console; the status shows source `index` and host `dl.segark.com`. Releases
   already imported from GitHub are skipped by their SHA-256 (nothing is downloaded twice).
4. Revoke the GitHub token (GitHub → Settings → Developer settings → Fine-grained tokens).

**Upgrading an installation that kept the license in `deploy/.env`** (`OPENEDR_AGENT_RELEASE_INDEX_TOKEN=<the
license JWT>`, the earlier instructions): after updating the platform, make sure the current license is imported
in the console, empty `OPENEDR_AGENT_RELEASE_INDEX_TOKEN` in `deploy/.env` and recreate the service
(`docker compose up -d --force-recreate release-sync`; compose recreates it anyway when the image or its
variables change). Until the variable is emptied it is only ignored, with the warning above.

Renewing or reissuing the license: import the new one in the console; the next run (or "Sincronizar agora")
uses it, no restart.

Rollback: put the GitHub variables back and clear the index ones. Tested in
`backend/tests/test_release_sync_dist.py` (the stored license as Bearer even with the variable set, the warning
in the log and the console, both tracks, redirect to the bucket without the license, 401/403),
`backend/tests/test_license.py` and `backend/tests/test_licensing_v2.py` (the Bearer per URL: dist track,
third-party index, maintenance scope) and, against a real `dist` process, by the opt-in end-to-end test of
`test_release_sync_dist.py`.

## 4. What one run does

`python -m openedr.release_sync` (the `release-sync` service) loops every 15 s. It writes a heartbeat and
runs when the interval has passed or the console asked for a run. `--once` runs one import and exits; it
prints the outcome and counts as JSON, and exits 0 for ok/partial, 1 for error, 75 when another instance
holds the lease (`"error": "lease held by another instance"`).

1. **Lease.** It takes the lease on the single `agent_release_sync` row (15 min), renews it about once a
   minute while a payload downloads and after each asset, and renews it again in the transaction that
   stores a release (the row lock holds off a takeover until that commit). A second instance, or a manual
   `--once` during a run, does nothing. If a run ever finds the lease held by another instance (its own
   expired), it stops at once with "lease held by another instance", stores nothing more and leaves the
   status to the holder. Each payload download also has a total deadline
   (`OPENEDR_AGENT_RELEASE_DOWNLOAD_TIMEOUT_S`, 30 min).
2. **List** the releases (GitHub: one page, drafts skipped; releases without `release.json` are counted as
   *ignored*) or read the index.
3. **Verify `release.json.sig` before reading `release.json`**, with the trusted release keys (roots +
   learned - revoked). When that fails and the release has a `release-key-chain.json`, the importer reads it,
   adds the keys its valid links vouch for and verifies again. A `release.json` signed by a revoked key is
   refused ("signed by the revoked release key …"). Then, in ascending signed version and before any payload,
   each release's chain and keyring are applied (`agent_release.key_trust` audit events); a release whose key
   a newer release of the same run revoked is refused too, and the stored releases a revoked key signed are
   withdrawn (`agent_release.withdraw`, `reason: release_key_revoked`). Then check the schema (`v` 1, version,
   channel, commit, `published_at` with a zone, payload assets whose names carry the document's version and
   their arch). A size above `max_agent_release_bytes` (600 MiB) is refused before any download.
4. **Choose by signed version.** Per architecture and channel, the `KEEP` newest by Semantic Versioning
   (pre-releases included: `3.2.0-dev.9` < `3.2.0-dev.10` < `3.2.0`). The source's order and dates are never used.
5. For each chosen payload: skip it if its SHA-256 is already registered (uploaded or imported); when the
   stored row is `beta` and this `release.json` (same version and architecture) says `stable`, the row
   becomes `stable` (`agent_release.channel_promote`; the agent's `promote_to_stable.sh` re-signs the same
   assets), and follows the architecture's auto-promotion. Never back from stable to beta. Refuse it if
   its version and architecture are registered with other bytes. Otherwise **download** it into the release
   directory, with the signed size as a ceiling, and require exactly that size and SHA-256. Then run
   `verify_payload` (signature, every file, one architecture, `bin/sensor-installer`, as for an upload) and
   require the manifest's version and architecture to equal the asset name's.
6. **Store** it as `agent-releases/<sha256>.tar.gz`, like an upload. The row gets `channel` and
   `published_at` from the signed `release.json`, `source` `github` or `index`, `source_ref` (`owner/repo@tag`
   or the URL), and `promoted_at` when the architecture's selection auto-promotes. Audited as
   `agent_release.import` (actor `system`/`release-sync`, with the commit).
7. **Retention.** Per architecture, channel and source, imported releases beyond `KEEP` (by signed version)
   are withdrawn and their file deleted (`agent_release.prune`), unless a selection uses or pins them. Uploads
   are never pruned. Files are deleted only after the withdrawal commits; if it fails, rows and files stay.
   The row of a withdrawn release stays as history (a host can still report that version). The console's
   "Versões do agente" folds the withdrawn versions no host runs ("Mostrar … versões retiradas sem hosts") and
   keeps showing the ones hosts still report; `GET /api/agent-releases` returns `keep`.
8. **Status.** Outcome (`ok`; `partial` when something was refused or failed; `error`; `not_configured`),
   counts (imported, already present, ignored, refused, failed, pruned), up to 50 refusals with their
   reasons, and the last error.

**Refused is never stored.** A refusal is audited (`agent_release.import`, `denied`, with the reason) and
listed in the status. Refusals are remembered, so the same bytes are neither downloaded nor audited again,
but are still reported as "já recusada antes". A refusal is remembered with the verification rules of the
platform build that made it (`release_sync.RULES`, a fingerprint of the modules that decide): after an upgrade
that changes a rule, what an older build refused is checked again, once. That is how the Windows payloads that
carry `bin/sensor-agentd.exe` (the agent's rename of 2026-11-19), refused by builds that only knew
`bin/myproj_cloud.exe`, are imported after the upgrade instead of staying refused. Each item of the status says
its `kind`: `rejected` (verification) or `failed` (transient, retried). Remembered:
- a bad signature, a payload that fails `verify_payload`, a name that does not match the manifest, or a
  version already registered with other bytes: until the release keys change;
- a download whose size or SHA-256 differs from `release.json`: for a day, in case the CI re-uploads the
  asset.

Network and HTTP errors count as *failed* and are retried on the next run.

## 5. Channels, promotion and selection

- **Channel.** `stable` or `beta`, from `release.json`. Uploads are `stable`.
- **Promotion.** Only promoted releases are candidates. An upload is promoted at once (it is an
  administrator's act). An import is promoted at once only if its architecture's selection has
  **auto-promote** on, which is the default (`OPENEDR_AGENT_RELEASE_AUTO_PROMOTE=true`) until an administrator
  saves that architecture's selection. Otherwise it waits, shown as *Aguardando promoção*, until a platform administrator
  clicks **Promover** (`POST /api/agent-releases/{id}/promote`). **Promover a estável** (`{"channel":
  "stable"}`) moves a beta build to the stable channel. A stable release is never moved back.
- **Selection** (`agent_release_selection`, one row per architecture; no row means stable + latest + auto-promote per the setting):

| Field | Values |
|---|---|
| Channel | `stable`: stable releases only. `beta`: the newest of beta **and** stable, so a beta host never stays behind a newer stable one. |
| Mode | `latest`: the newest candidate. `n_minus_1`: the one before it (the newest when there is only one; the console says so). `pinned`: exactly the chosen release (a pin is explicit approval and need not be promoted). |
| Auto-promote | Imports of this architecture become candidates without a click. |

- **Withdrawal is the kill switch.** A withdrawn release is never chosen in any mode. With `latest` or N-1,
  the next one down takes its place. A withdrawn pin rolls back to the newest candidate **below** it, never
  forward past it. The console flags this, and with nothing below it the architecture has no release.
- Every change is audited (`agent_release.promote`, `agent_release.select`, with the release that was
  active before and after).
- The selection is what the **first ring** follows (release-rings.md §2). What a host actually installs is
  its ring's release: `release_rings.install_plan()` is the single place that resolves it, and the gateway's
  script, the full installer, link creation, the MSI download, `GET /api/install/status` and the console all
  use it (release-rings.md §4, "one plan").
- **Selected, offered, installed are three facts.** `GET /api/agent-releases` answers each one per release and
  never a single "in use": `selected` (the selection of its target resolves to it), `rings` (the rings whose
  catalog offers it now) and `installed` (`hosts` that report running it, `of` the active hosts of that
  target, `reporting` the ones that report any version, `last_reported_at` the newest status among them; a
  tenant administrator's counts are his tenant's, a platform administrator's the platform's). A selected
  release that no ring offers (a pinned ring) is selected and nothing else. `active` stays for older
  consoles: some ring offers it.
- **Automatic updates follow the same selection** (docs/features/updates.md): every promotion, withdrawal,
  selection change, upload and import run rebuilds the per-arch Ed25519 catalogs
  (`/sus/agent/<arch>/catalog.json`), which list the payload the selection resolves to; the signer signs
  them. A withdrawn release leaves the catalogs and `/pkg` at once. With **release rings**
  (release-rings.md) the selection feeds the first ring and the release reaches the others through their
  health gates; an install link whose group has a ring installs that ring's release.
- The SDD3 channel (`/api/updates`, `/sus/catalog.json`) is separate and unchanged: it does not read this
  selection.

## 6. Thin and full installers

**Thin** (`installer.md`): unchanged trust. A secret link, TLS pinned to the gateway, a single-use grant, the
payload's SHA-256 embedded in the script, the manifest signature checked with OpenSSL when possible, and
`sensor-installer` verifying everything again. New in this round:
- the host first checks the platform with `GET /install/check/<grant id>`, over the same pinned TLS, and
  explains a failure: DNS, refused, timeout, TLS, pin, HTTP status, or a link that expired, was revoked or
  already registered a host;
- clear messages for an unsupported architecture and for a supported one this platform has no release for;
- glibc older than 2.17 stops (exit 21), and a kernel older than 5.8 warns.

**Full** ("Baixar instalador completo" on each active link; `GET /api/install-links/{id}/full-installer`):
- **Layout.** One `.sh` file: the same script, with the same site block (gateway, CA, pins, keyrings,
  configs). Then a line `__OPENEDR_PAYLOADS_BELOW__`, then the aarch64 and x86_64 payloads appended
  **intact**, at offsets the script embeds. A single self-extracting script, with the whole
  product inside instead of a bootstrap.
- **On the host.** `sudo sh openedr-install-full-<tenant>.sh [options]`. The script extracts its
  architecture's payload with `tail -c`/`head -c` and then does exactly what the thin script does: SHA-256,
  installer hash, Ed25519, site files, `sensor-installer install`. It never calls `/install/payload`. A
  truncated copy is refused (exit 13). Checked under dash and busybox ash.
- **Consistency.** The API opens both payload files (and checks their sizes) before it creates the grant
  and counts the use: a missing or unreadable file is a 409 `not_ready` that uses nothing. A prune or
  withdrawal that deletes a file while the download streams cannot truncate it (an unlinked open file
  keeps its bytes); the files are closed when the response ends, however it ends.
- **Auth model.** It is a script download done from the console instead of the gateway, under the same
  rules: a tenant admin, an active link of the tenant. The download counts one use of the link (its
  maximum applies) and is audited as `install_link.full_download` with the grant id. The file carries
  its **own single-use install grant**, valid until the link (or its token) expires and void once the link
  is revoked. One file installs one host. The link secret is not in it, and the enrollment token never
  leaves the database. Treat the file like the command: it enrolls a host into the tenant.
- **Enrollment.** It still enrolls with the platform. Before installing, it checks the platform when it can:
  - unreachable: a warning; the agent installs and registers when it reaches the gateway, provided that
    happens before the grant expires;
  - credential refused (expired, revoked, already used): exit 28, nothing installed;
  - `--offline`: skips the check.
- **Limits.**
  - The file is the size of both payloads (hundreds of MB). The console downloads it into browser memory
    before saving it; nginx streams it without buffering.
  - The grant lives at most as long as the link (720 h).
  - The platform check does not use a proxy unless curl/wget pick one from the environment.

## 7. API

| Method and path | Who | Notes |
|---|---|---|
| `GET /api/agent-releases` | admin | Adds `channel`, `source`, `source_ref`, `published_at`, `promoted`, `promoted_at`; sorted by arch, then signed version |
| `POST /api/agent-releases/{id}/promote` `{channel?: "stable"}` | platform admin | 409 for a withdrawn release, or stable → beta |
| `GET /api/agent-releases/selection` | admin | Per arch: settings, `configured`, `active_release`, `notes` (`pinned_withdrawn`, `pinned_missing`, `n_minus_1_unavailable`, `awaiting_promotion`) |
| `PUT /api/agent-releases/selection` `{arch, channel, mode, release_id?, auto_promote?}` | platform admin | `pinned` needs a non-withdrawn release of that arch (400/409). `auto_promote` omitted or `null`: the architecture's saved value, or `OPENEDR_AGENT_RELEASE_AUTO_PROMOTE` when it has no saved selection yet |
| `GET /api/agent-releases/sync` | admin | Source kind and name (never the token), service heartbeat, running, requested, last run, outcome, counts, refusals, next run, `warnings` (configuration warnings the service writes at each heartbeat, e.g. `OPENEDR_AGENT_RELEASE_INDEX_TOKEN` ignored for the distribution server; migration 0050; never a token) and `release_keys` (every root, learned and revoked release key with its origin) |
| `POST /api/agent-releases/sync` | platform admin | 202. Records the request; the service runs it within ~15 s under its lease (the API holds no token, so it never runs an import itself). Audited `agent_release.sync_request`. |
| `GET /api/install-links/{id}/full-installer` | admin (tenant) | The full installer; 409 `link_unusable` / `not_ready` (incl. a missing payload file) |
| `GET /install/check/{grant id}` (agent port) | holder of the grant | 200 `{"status":"ok"}` while the grant can still enroll; otherwise the gateway's uniform 404 |

## 8. Operations

- Run one import now from the host: `docker compose run --rm release-sync python -m openedr.release_sync --once`
  (the lease keeps it from overlapping the service).
- Logs: one JSON line per run (`release_sync.run`, with counts), and one per import or refusal. URLs in
  messages carry no query string (pre-signed storage URLs) and never a token.
- Health: the container is healthy while its loop keeps touching `/tmp/openedr-release-sync.alive`. The
  console shows "Serviço release-sync sem sinal" after 2 minutes without a heartbeat.
- Disaster recovery: the `packages` volume is not in the backups. Imported releases come back on the first
  run, as far as the source still has them (within `KEEP`). Uploaded ones must be uploaded again.
  Selection rows are in PostgreSQL. A pin whose file is gone makes the full installer answer 409 until the
  release is imported or uploaded again.
- Migration `0014_release_channels` (self-contained after `0013`). Existing releases become stable and
  promoted at their upload time, so active releases do not change on upgrade **except** that "latest" now
  means the highest version, not the last upload.

## 9. Not proven yet

- No real GitHub: the importer is tested against fake GitHub and index servers (`httpx.MockTransport`),
  including the cross-host redirect. It has not run against the SEGARK agent repository, whose release
  workflow (team B) did not exist yet.
- The exact `release.json` that team B emits has not been seen; this importer follows the agreed format (§1).
- The full installer was run with a fake `sensor-installer` (dash, busybox ash, the test suite), not on a
  real systemd host with the real installer.
- AV content assets in `release.json` follow the agreed format (team A); none from the real CI has been seen.
