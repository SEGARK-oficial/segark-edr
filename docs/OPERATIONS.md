# Operations

Technical reference for operators. The administrator guide (installation step by step, first access, ports,
agents, troubleshooting) is at [docs.segark.com/edr](https://docs.segark.com/en/edr), in English, Portuguese and
Spanish.

All commands run from `deploy/`. The Compose project name defaults to `openedr`
(`COMPOSE_PROJECT_NAME` overrides it).

PostgreSQL and ClickHouse on your own servers, outside the stack (separate backup and sizing):
`docs/BANCO-EXTERNO.md` (guide in Portuguese).

## Install

```bash
docker build -t openedr/backend:dev ../backend
cp .env.example .env && chmod 600 .env

# Signer image, secrets and signing keys
SIGNER_IMAGE=ghcr.io/segark-oficial/segark-edr-signer:1.7.0     # or pin by digest (see "Signer image")
docker pull "$SIGNER_IMAGE" && echo "SIGNER_IMAGE=$SIGNER_IMAGE" >> .env
docker run --rm --network none openedr/backend:dev python -m openedr.cli gen-secrets >> .env
(umask 077; docker run --rm --network none "$SIGNER_IMAGE" gen-keys > signer-keys.offline)
grep -E '^OPENEDR_SIGNER_' signer-keys.offline >> .env
#   signer-keys.offline also holds the "# KEEP OFFLINE" reserve seeds: move it to offline storage
#   (it is the only copy) and delete it from the server.

# Gateway certificate and pins: edit the existing lines of .env
./pki/gen-server-cert.sh pki/out edr.example.com > pins.txt
PRIMARY=$(sed -n 's/^spki_pin_primary=//p' pins.txt); RESERVE=$(sed -n 's/^spki_pin_reserve=//p' pins.txt)
sed -i "s|^OPENEDR_PUBLIC_GATEWAY_URL=.*|OPENEDR_PUBLIC_GATEWAY_URL=https://edr.example.com:9080|" .env
sed -i "s|^OPENEDR_SPKI_PINS=.*|OPENEDR_SPKI_PINS=[\"$PRIMARY\",\"$RESERVE\"]|" .env
sed -i "s|^OPENEDR_NGINX_USER=.*|OPENEDR_NGINX_USER=$(id -u):$(id -g)|" .env    # nginx reads server.key (0600)
#   back up pki/out with .env: agents pin server.key, losing it disconnects them all

docker compose up -d
docker compose run --rm migrate python -m openedr.cli bootstrap \
    --tenant-slug <slug> --tenant-name "<Company>" --admin-username <admin>
#   prints the login (<admin>@<slug>) and a one-time password, shown only once
```

The tenant administrator downloads the **site bundle** (`GET /api/site-bundle`, console "Install")
and hands it to the agent build pipeline: `apply-site.py` merges the overlays onto the agent's own
`agentd.example.json`/`updater.example.json`, `etc/` holds the CA and the public keyrings, and
`install.sh` installs a signed release with an enrollment token kept in a 0600 file.

Use the company's own slug and name for `bootstrap` (one stack per company, see
`docs/ARCHITECTURE.md`): that tenant holds every device, user and policy of the stack, and its first
administrator is the stack operator (platform administrator: updates, tenant settings).

### Another company

Deploy another stack: a separate directory (or host) with its own `.env` (`gen-secrets`, signer
`gen-keys`), its own PKI (`gen-server-cert.sh` with that company's gateway name), its own Compose
project name, ports and `OPENEDR_EDGE_SUBNET`, then `bootstrap` with that company's slug. Nothing is
shared between stacks. `OPENEDR_MULTI_TENANT=true` hosts several companies in one stack; it is
experimental and not supported for production.

`bootstrap` refuses to run when users exist. It prints a one-time password; the account must change
it at first login (the server refuses every other API call until then). There is no default account.

## Upgrade

Releases are tags of this repository (`vX.Y.Z`); [`CHANGELOG.md`](../CHANGELOG.md) says what changes and what to do
before upgrading. From `deploy/`:

```bash
./backup/backup.sh /var/backups/openedr/$(date -u +%Y%m%dT%H%M%SZ)     # see "Backup and restore" (encrypted form)
git fetch --tags && git checkout vX.Y.Z                                # .env and pki/out are not tracked: they stay
git diff vOLD vX.Y.Z -- .env.example                                   # new settings to copy into .env, if any
docker build -t openedr/backend:dev ../backend
docker compose build nginx                                             # the console image
sed -i "s|^SIGNER_IMAGE=.*|SIGNER_IMAGE=ghcr.io/segark-oficial/segark-edr-signer:X.Y.Z|" .env
docker pull "$(sed -n 's/^SIGNER_IMAGE=//p' .env | tail -n 1)"
docker compose stop signer                                             # an older signer refuses new manifests
docker compose up -d                                                   # migrate runs first, then every service
docker compose ps
curl -sk https://127.0.0.1:9443/api/health/ready
```

`SIGNER_IMAGE` must be replaced, not appended: the last line of `.env` wins, and an old signer next to a newer API
refuses the manifests it compiles. Instead of building, the backend and console images of each release are published
with their digests in the release notes (`ghcr.io/segark-oficial/segark-edr-backend`, `-console`); tag them as
`openedr/backend:dev` and `openedr/nginx:dev`, or set `OPENEDR_VERSION` and use `scripts/rollout.sh`.

Going back: images can be reverted, the database schema cannot always follow (see "Migration downgrades that hosts
notice"). The safe rollback is the previous tag plus the restore of the backup taken before the upgrade.

## Isolated network

A platform without internet access cannot reach the SEGARK distribution server. Turn the download off in `.env`:

```bash
OPENEDR_AGENT_RELEASE_INDEX_URL=off
OPENEDR_AGENT_RELEASE_CONTENT_INDEX_URL=off
```

Then import release bundles (`dl.segark.com/v1/bundle/<track>/<release-id>.tar`, downloaded on a connected machine)
in the console (**Administração › Licença**, offline operations) or with
`docker compose run --rm -v "$PWD/<file>.tar:/tmp/bundle.tar:ro" release-sync python -m openedr.cli release-bundle /tmp/bundle.tar`.
Every bundle is verified with the SEGARK release keys built into the platform, as online. The license is handled
offline too (`license-request` / `license-bundle`, docs/features/license-seats.md).

## Agent port

Agents reach the platform on `OPENEDR_AGENT_PORT` (default `9080`); the console and API listen on
`OPENEDR_CONSOLE_PORT` (default `9443`, bound to `127.0.0.1`). Two ports keep the agent-facing surface separate
from the console, so the firewall can open the first to the endpoints only.

The agent port can be `443`: set `OPENEDR_AGENT_PORT=443` and `OPENEDR_PUBLIC_GATEWAY_URL=https://<gateway-dns-name>`
(no port) **before** downloading the site bundle or installing agents. The agent takes whatever URL the site bundle
gives it; Live Response and updates use the same URL.

* Agents already installed keep the URL they were installed with, port included. Moving an existing
  installation to another port cuts them off until they get the new configuration: publish both ports during the
  change (a second `ports:` entry in a Compose override), reinstall or reapply the site bundle, then remove the old
  port.
* Agents pin the gateway certificate's public key (`OPENEDR_SPKI_PINS`). A load balancer or reverse proxy in front
  of the agent port must pass TLS through (TCP mode); terminating TLS there breaks the pin.
* Nothing else on the host may use the port.

## Secrets

| Secret | Used by | Rotation |
|---|---|---|
| `OPENEDR_CONSOLE_JWT_SECRET` | management API only | Replace the value and restart `api`. Every console session ends; users log in again. |
| `POSTGRES_PASSWORD` | postgres, gateway, api, migrate | `ALTER ROLE openedr PASSWORD '<new>'` in postgres, update `.env`, restart gateway/api. |
| `CLICKHOUSE_PASSWORD` | clickhouse, migrate (owner) | Update `.env`, recreate `clickhouse` (the entrypoint rewrites the user). |
| `OPENEDR_APP_DB_PASSWORD`, `OPENEDR_SIGNER_DB_PASSWORD` | gateway/api, signer | Update `.env`, `docker compose run --rm migrate` (runs `provision-roles`), restart the services. |
| `OPENEDR_CH_INGEST_PASSWORD`, `OPENEDR_CH_READER_PASSWORD` | gateway, api | Same as above (`provision-roles` also re-keys the ClickHouse users). |
| `OPENEDR_SIGNER_{ACTION,POLICY,UPDATE}_KEY` | signer only | Rotation: promote the reserve (`*_NEXT_*`) to current, generate a new reserve, export keyrings, ship them with the next agent release **before** switching. The signer re-signs every manifest and the catalog signed with an old key id. |

The backend refuses to start with a missing, short, low-entropy or placeholder secret (including
the values that shipped with the previous platform). `gen-secrets` prints compliant values.

### Credentials of the previous platform

The previous platform committed an ingest JWT to `integration_report.json` (commit `4514b7fa`) and
ran with `.env.example` placeholders. None of those credentials is accepted by this platform:
agent bearers are opaque values looked up by digest, console tokens are signed with the new secret,
and enrollment tokens are new. Shut down the old stack (and its `xdr-signing-keys` volume) once the
fleet has moved; until then treat its keys as compromised. Rewriting Git history is not required
for safety and is not done here (it would need a force-push).

## Audit anchors

Every `OPENEDR_AUDIT_ANCHOR_INTERVAL_S` seconds (default 60) the audit head — `<max id>:<digest of the
last row of every chain up to it>` — is published twice: in the API log
(`{"msg": "audit.anchor", "anchor": "…"}`, ship it off the host) and, by the gateway, in the ClickHouse
table `audit_anchor` (insert-only for the gateway's user; the PostgreSQL owner cannot touch it, but
the ClickHouse owner — whose password is in the same `.env` — can, so the copy that really proves
something is the one you ship off the host). Rows removed after the last anchor (at most one
interval) are the only ones an anchor cannot prove.

```bash
docker compose run --rm migrate python -m openedr.cli audit-anchor                 # print the current one
docker compose run --rm migrate python -m openedr.cli verify-audit --from-datalake  # every stored anchor
docker compose run --rm migrate python -m openedr.cli verify-audit --anchor <id>:<sha256> [--anchors-file f]
```

## Console MFA

TOTP is mandatory for every user by default (migration 0044; it used to be administrators only, and a tenant
whose administrators chose a policy keeps it). Tenant administrators change it in the console
(Configurações › Segurança da organização, `PATCH /api/settings`, never below administrators); platform
administrators can also make it optional with `POST /api/tenants/{id}/mfa-policy {"min_role": …}` (the platform
administrators' tenant always requires it). A user enrols at first login;
an administrator resets a lost authenticator with `POST /api/users/{id}/reset-mfa` (the user enrols
again; for four eyes that administrator now counts as the issuer of the account's credential).
`OPENEDR_MFA_KEY` encrypts the TOTP secrets: back it up with the other secrets; losing it means every
user enrols again.
`OPENEDR_RECOVERY_KEK` (32 bytes, base64; gateway and API) wraps each tenant's data key of the BitLocker
recovery-password escrow (docs/features/politicas-de-controle.md §5): back it up too. Losing it loses every escrowed
recovery password; unset, the escrow answers 503 and Windows agents encrypt nothing that needs a new escrow.

## Tenant security settings

Configurações › Segurança da organização (`GET/PATCH /api/settings`, docs/features/settings.md): MFA for every
user, console session ends after 30 min without use and 8 h after the login, enrollment tokens valid at most
90 days. Defaults are secure; a value an administrator chose is kept when a default changes. Weakening one below
the recommended value needs a reason, recorded in the audit chain (`tenant.settings`).
`OPENEDR_CONSOLE_REFRESH_TTL_S` (12 h) stays the ceiling of every tenant's session.

## Signing key rotation

1. Keep the reserve seeds that `gen-keys` printed as `# KEEP OFFLINE` (agents already trust the
   reserve public keys from the site bundle).
2. Generate a new pair (`docker run --rm --network none "$SIGNER_IMAGE" gen-keys`) for the next reserve.
3. In `.env`, for each purpose (`ACTION`, `POLICY`, `UPDATE`): `*_KEY` = the reserve seed, `*_KEY_ID` =
   the reserve id, `*_NEXT_PUBLIC_KEY`/`*_NEXT_KEY_ID` = the new pair's public key and id.
4. `docker compose up -d --force-recreate signer && docker compose run --rm signer-keyrings`: new
   envelopes use the promoted keys and the signer re-signs every manifest and the catalog carrying an
   old key id. Ship the new site bundle (new reserve) with the next agent release.
`e2e/run.sh` exercises exactly this with the real agent (scenario `after-dr`).

## License issuer key rotation

The built-in SEGARK key needs nothing. A new issuer key (rotation) or a maintenance key goes in `.env` as JSON
(`OPENEDR_LICENSE_PUBLIC_KEYS`, `OPENEDR_MAINTENANCE_PUBLIC_KEYS`, `{"<kid>": "<PEM with \n>"}`), then
`docker compose up -d api gateway release-sync`. All three verify the stored license with their own keyring: the
console (api), the seat admission at `POST /enroll` (gateway) and the release import (release-sync). A key that
reaches only the api shows the license as valid in the console while `/enroll` answers `409 license_required`.
`deploy/docker-compose.yml` passes the keys to the three; `backend/tests/test_deploy_license_env.py` keeps it so.
Details: docs/features/license-seats.md, "Keys and services".

## Data lake readers

The API reads ClickHouse through one user per tenant (`openedr_r_<tenant>`, password derived from
`OPENEDR_CH_READER_PASSWORD`) whose profile pins the tenant. `bootstrap` creates the company's reader;
in the experimental multi-tenant mode run `provision-roles` after creating a tenant.

## Usernames

Accounts are `<name>@<tenant slug>` (e.g. `ana@acme`); the suffix is added on creation. The
bootstrap administrator of the `platform` tenant is `<name>@platform`.

## Tenants

* Disable: `POST /api/tenants/{id}/disable {"reason": …}` (platform administrator). Logins, console
  sessions, agent sessions and enrollment stop immediately; data is kept. `…/enable` reverts it.
* Purge (irreversible, owner credentials):
  `docker compose run --rm migrate python -m openedr.cli purge-tenant --tenant-id <id> --confirm-slug <slug>`.
  Requires a disabled tenant; deletes its rows in PostgreSQL and its events in ClickHouse; the
  tenant row stays as a tombstone with the audit trail.

## TLS and SPKI pins

nginx reads `server.key` (mode 0600) from the bind mount: set `OPENEDR_NGINX_USER=<uid>:<gid>` of the
account that owns `pki/out` (on Linux, typically `$(id -u):$(id -g)`), or `chown 101:101` the key and
leave the default. `gen-server-cert.sh` keeps the server key across renewals (the agents' `tls.spki_pins` stays valid)
and pre-generates `reserve.key`. Ship both pins to agents. To rotate keys: move `reserve.key` to
`server.key`, generate a new reserve, renew, and ship the new reserve pin before the next rotation.
`ca.key` never leaves the operator's machine.

Renewal: the server certificate is valid for 397 days. Run the same command again (same DNS name and IP) with the
same `pki/out`, then `docker compose restart nginx`: the server key is kept, so the pins and the agents are not
affected. Renewal needs `ca.key`; never delete or regenerate `server.key` (the agents would refuse the new key).

## Backup and restore

```bash
./backup/backup.sh /var/backups/openedr/$(date -u +%Y%m%dT%H%M%SZ)
./backup/restore.sh /var/backups/openedr/<stamp>     # into an empty stack, after `migrate`
```

The backup holds a `pg_dump` (custom format), every ClickHouse table of the `openedr` database in
Native format with its DDL, and a SHA-256 manifest. `restore.sh` refuses a backup whose manifest
does not verify. After restoring, run `python -m openedr.cli verify-audit`.

`e2e/run.sh dr` exercises this end to end (on 2026-10-21 with the real agent): backup of a running
stack, `down -v`, empty stack, restore, identical row counts (tenants, devices, sessions, actions,
manifests, audit events, telemetry), audit chain verified, a tampered backup refused, and the same
agent resuming its session and executing a new signed action without re-enrolling.

## Backups: encryption and off-host copies

A backup holds every secret hash, the audit trail and the telemetry: it must not leave the host in
clear, and a copy on the same host is not a backup. `backup.sh` (and `pg-basebackup.sh`) encrypt
to a **recipient certificate** with `openssl cms`; the matching private key never touches the
platform host.

```bash
# 1. Offline, on the machine that will keep the key (not the platform host):
./backup/gen-backup-recipient.sh ~/openedr-backup-key     # backup-recipient.key (AES-256 passphrase)
                                                          # + backup-recipient.crt, prints its fingerprint
# 2. Copy ONLY backup-recipient.crt to the platform host (e.g. deploy/backup-recipient.crt).
# 3. On the platform host:
./backup/backup.sh --encrypt-to backup-recipient.crt \
    --copy-to backup@vault.example.net:/srv/openedr-backups \
    /var/backups/openedr/$(date -u +%Y%m%dT%H%M%SZ)
#    (or BACKUP_RECIPIENT_CERT / BACKUP_COPY_TO in .env; without either, the output is the plain
#    directory, exactly as before)
```

* Output: `<stamp>.tar.cms` (DER CMS) and `<stamp>.tar.cms.sha256`. The tar stream goes straight
  into `openssl`, and the clear `<stamp>/` directory is removed once the encrypted file is written
  (also when the run fails). The dump is staged in clear in `<stamp>/` (mode 0700) while it is
  taken: keep `/var/backups` on an encrypted filesystem; `rm` does not securely erase.
* Algorithms: RSA-4096 key, RSA-OAEP (SHA-256) key transport; content AES-256-**GCM** when
  `$OPENSSL` is OpenSSL 3 (authenticated), AES-256-**CBC** otherwise. macOS ships LibreSSL, whose
  AES-GCM CMS output cannot be decrypted by anything (seen with LibreSSL 3.3.6), so the scripts use
  CBC with it; use `OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl` for GCM. A GCM backup needs
  OpenSSL 3 to decrypt; `BACKUP_CMS_CIPHER=aes-256-cbc` forces CBC if the restore machine only has
  LibreSSL. With CBC, integrity rests on the SHA-256 manifest inside the archive and the SHA-256 of
  the encrypted file.
* `--copy-to`: a local directory (another disk, a mounted share) or `[user@]host:/path` over ssh
  (rsync; the remote needs `sha256sum` or `shasum`). The copy never overwrites an existing file
  and is verified by SHA-256 after the transfer (on the remote side for ssh). `--copy-to` refuses
  to run without `--encrypt-to`.
* `backup.sh` refuses a recipient file that contains a private key, and prints the certificate
  fingerprint and the SHA-256 of every encrypted backup: **record that digest off the host** (the
  same log pipeline as the audit anchors).

Restore (into an empty stack, as before):

```bash
./backup/restore.sh --decrypt-with /secure/backup-recipient.key \
    --expect-sha256 <digest recorded at backup time> /var/backups/openedr/<stamp>.tar.cms
#   passphrase: prompted, or BACKUP_KEY_PASSIN=env:VAR / file:path
```

`restore.sh` checks the file against `<file>.sha256` and `--expect-sha256`, decrypts into a 0700
staging directory next to the file (`BACKUP_WORK_DIR` overrides), refuses archive members that are
links, special files or `..` paths, verifies the manifest exactly as for a plain backup, restores
(including the final `provision-roles`, which recreates the ClickHouse ingest user and per-tenant
readers), and deletes the clear copy on exit. Bring the key to the host only for the restore (or decrypt on
the offline machine with `openssl cms -decrypt -binary -inform DER -in <f> -inkey <key> | tar -x`
and pass the directory).

What this does and does not protect: confidentiality of every copy, and refusal of a corrupted or
altered file. It does **not** authenticate who made a backup: anyone with the (public)
certificate can produce a validly encrypted file. The digest recorded off the host at backup time
(`--expect-sha256`) and `verify-audit --anchor` after the restore are the authenticity checks.

Tested on 2026-10-21 with a running stack: encrypted backup (OpenSSL 3, AES-256-GCM, passphrase-
protected key) with an off-host copy, `down -v`, empty stack, `restore.sh --decrypt-with
--expect-sha256` from the copy: identical row counts (8 PostgreSQL and 7 ClickHouse tables) and
`verify-audit --anchor` ok. Refused: a flipped byte (`.sha256` mismatch), a flipped byte with a
recomputed `.sha256` (GCM tag), a wrong `--expect-sha256`, an encrypted file without a key,
`--copy-to` without `--encrypt-to`, a recipient file holding a private key. A macOS-made backup
decrypts on Linux (Debian, OpenSSL 3.0.15, GNU tar) and the reverse; LibreSSL 3.3.6 handles CBC and
cannot read GCM. `e2e/run.sh dr` (plain backups) still passes.

## Point-in-time recovery

`backup.sh` is a consistent snapshot; between two snapshots PostgreSQL can be recovered to any
second through its write-ahead log (WAL). ClickHouse (telemetry) is not covered: restore it from
the last `backup.sh`; agents resend what is still in their 14-day queues.

* **Archiving** is on by default: `backup/pg-entrypoint.sh` (the `postgres` entrypoint) appends
  `archive_mode=on`, `archive_timeout=${OPENEDR_PG_ARCHIVE_TIMEOUT:-60}` and an `archive_command`
  that gzips each segment into the `pg-wal-archive` volume and never overwrites a file (identical
  content counts as archived, different content fails and is retried; alert
  `OpenEDRPostgresWalArchivingFailing`). The flags are appended to whatever `command:` an overlay
  sets, so the HA overlay keeps them; `OPENEDR_PG_ARCHIVE=off` disables archiving.
  Data-loss window: at most `archive_timeout` + how often you export the archive.
* **Base backups** (daily or weekly; each one bounds how much WAL a recovery replays):

  ```bash
  ./backup/pg-basebackup.sh [--encrypt-to backup-recipient.crt --copy-to <dest>] \
      /var/backups/openedr/base-$(date -u +%Y%m%dT%H%M%SZ)
  ```

  `pg_basebackup -Ft -X none` through the container's local socket; the WAL that makes it consistent
  comes from the archive (pg_basebackup waits until it is archived). It prints the first segment
  it needs: WAL older than that is needed only by older base backups; once those are deleted,
  `docker compose exec postgres pg_archivecleanup -x .gz /var/lib/postgresql/wal-archive <segment>`.
* **Ship the archive off the host** (cron, every few minutes):
  `./backup/pg-wal-export.sh /mnt/offsite/openedr-wal` copies new segments only, never overwrites,
  checks each file (gzip -t, SHA-256 against the volume) before moving it into place. Synchronise
  that directory off the host (or point it at a mounted share).
* **Recover** to a moment, into a NEW container and volume (the running stack is not touched):

  ```bash
  ./backup/pg-pitr-restore.sh [--decrypt-with key.pem] [--anchor <id>:<sha256>] \
      /var/backups/openedr/base-<stamp> /mnt/offsite/openedr-wal "2026-10-21 14:05:00+00"
  #   the archive may also be the volume itself: openedr_pg-wal-archive
  ```

  It verifies the base backup's manifest, unpacks it into volume `<project>-pitr-data`, replays the
  archive up to the target (`recovery_target_time`, stop before the first commit after it), promotes,
  prints the stop point, and runs `openedr verify-audit` (backend image `openedr/backend:$OPENEDR_VERSION`,
  through a throw-away read-only login that is dropped afterwards) against it. The server keeps
  running as `<project>-pitr`, alone on the internal network `<project>-pitr-net`. A target outside
  the archived WAL makes PostgreSQL stop with "recovery ended before configured recovery target was
  reached", and the script fails (removing what it created unless `PITR_KEEP_ON_FAILURE=1`).
* **Put the recovered data back** (maintenance window): stop `gateway api signer`, then
  `docker exec <project>-pitr pg_dump -h /var/run/postgresql -U openedr -d openedr -Fc --no-owner > pitr.dump`
  and `docker compose exec -T postgres pg_restore -U openedr -d openedr --clean --if-exists --no-owner < pitr.dump`,
  `verify-audit`, start the services, take a new base backup. Remove the recovery server with the
  command the script prints.
* With the HA overlay both nodes run the same wrapper on the shared `pg-wal-archive` volume: a
  standby does not archive, a promoted replica continues the archive on its new timeline
  (`recovery_target_timeline=latest` follows it). Take a new base backup after a failover.

Tested on 2026-10-21: encrypted base backup, rows A, target time T, rows B, WAL exported with
`pg-wal-export.sh`, `pg-pitr-restore.sh` to T: "recovery stopping before commit of transaction
1094" (the B transaction), A present and B absent, promoted on timeline 2, `verify-audit` ok, the
temporary login gone; the same straight from the archive volume. A target after the archived WAL
fails ("recovery ended before configured recovery target was reached") and leaves no container,
volume or network behind. A forced segment switch was measured 61 s after the previous one.

## Signer image

The signer is distributed as a prebuilt, signed container image, not built from this repository:
`SIGNER_IMAGE` (default `ghcr.io/segark-oficial/segark-edr-signer:1.7.0` in `docker-compose.yml`).
In production pin it **by digest** in `.env` (`SIGNER_IMAGE=ghcr.io/segark-oficial/segark-edr-signer@sha256:…`)
and upgrade it together with the backend of the same release: an older signer refuses manifests with
a chunk kind it does not know (`docs/COMPATIBILITY.md`). The `signer` and `signer-keyrings` services
both run that image; `scripts/rollout.sh` takes it by digest like the other images.

The signer reaches PostgreSQL with TLS following libpq's `sslmode` (`signer/README.md`): `prefer` by
default (TLS when the server offers it, so the bundled PostgreSQL without TLS keeps working),
`OPENEDR_SIGNER_PG_SSLMODE=require` to make it mandatory, and `compose.banco-externo-ca.yml` with
`OPENEDR_PG_CA_FILE` for `verify-full` (docs/BANCO-EXTERNO.md, Passo 1.3). Images up to `0.1.0` have no
TLS: publish a newer one before tightening `pg_hba.conf` to `hostssl` for `openedr_signer`.

## Deploy

* `ci.yml` runs on every push and pull request: lint, tests against real PostgreSQL and ClickHouse,
  coverage gate, migration round-trip, dependency audit, secret scan (fails the build on a finding),
  web build, image builds. It never deploys. Jobs run on GitHub-hosted runners by default;
  self-hosted runners are opt-in (repository variables) and never run pull requests from forks.
* The deploy workflow (`deploy.yml`; SEGARK's own environment, not shipped in the public source tree, where
  this describes the model to reproduce) is manual (`workflow_dispatch`), runs only from `main`, only for a user listed in the
  repository variable `OPENEDR_DEPLOYERS`, refuses a commit whose `ci` run did not pass, publishes
  the backend and nginx images by commit SHA, takes the signer image by digest from the repository
  variable `SIGNER_IMAGE`, backs up, and rolls out **by digest** with `scripts/rollout.sh` (migrate,
  replace, require readiness, restore the previous images on failure).
* The deploy job runs only on a dedicated self-hosted runner on the production host, in the
  `production` environment. **Configure required reviewers on the
  `production` environment** (Settings → Environments) and branch protection on `main`, so that every
  production deploy is approved by a second person.
* The deploy job works in the host's install, `vars.DEPLOY_DIR` (default `/opt/openedr`), not in the
  runner's checkout: it backs up from there (encrypted when `BACKUP_RECIPIENT_CERT` is set in
  `deploy/.env`), copies the commit's tracked files over it (`.env`, `pki/out` and other local files
  stay) and runs `scripts/rollout.sh` there. `rollout.sh` retags the tag Compose runs
  (`OPENEDR_VERSION` from the environment or `.env`, default `dev`), stops the old signer before
  `migrate` and replaces every service on the backend image. The runner's user needs the `docker`
  group (root-equivalent: keep that runner on the production host only), read on `deploy/.env`,
  write on the install's tracked files and on `/var/backups/openedr`, and nothing else.

### Migration downgrades that hosts notice

A schema downgrade (`alembic downgrade <revision>`, or `scripts/rollout.sh` restoring older images whose code
predates a migration) is not always invisible to the agents:

* **Below 0023 (release rings):** the downgrade **deletes the catalogs of every ring but the default one** and
  renames the default ring's back to the per-arch scope (`agent:<arch>`). Hosts whose `updater.json` has a
  ring URL (`…/sus/agent/<arch>/<ring>/catalog.json`: installed from a link of a group with a non-default ring)
  then get `404` (`catalog_unavailable` in `<update>`) and stop updating until they are reinstalled with
  `--force --reconfigure` (or their `sus_url` is edited to the ring-less URL). Hosts on the ring-less URL keep
  working. Agents with the schema-2 `updating` chunk also keep the last `ring` they received until a newer
  policy reaches them. Before such a downgrade, move every device and group back to the default ring and
  reinstall the hosts whose install link carried a ring.
* **Below 0024 (maintenance tokens):** issued tokens stay valid on the hosts until they expire; the platform
  forgets them. The `self_protection` section leaves the policies (hosts keep the last signed chunk).
* **Below 0025 (round-2 audit fixes):** a pending downgrade request is forgotten (an approved authorisation
  keeps its `downgrade_until`), `min_hosts` goes away (an empty ring passes on time alone again) and the
  signer loses `maintenance_token_requester_ok`: run the matching signer image too, or it fails its token pass.

## Health and metrics

* `GET /health/live`, `GET /health/ready` (gateway) and `GET /api/health/live|ready` (API). Gateway
  readiness checks PostgreSQL only (identity, status, commands and policy keep working during a data
  lake outage; feeds answer 503 with Retry-After and the agent keeps its queue);
  `GET /health/ready/datalake` checks ClickHouse.
* Prometheus metrics at `/metrics` on each container's port 8000 (not published by nginx):
  request counts and latency per route, enrollment and session refresh results, agent credential
  rejections by reason, feed batches by outcome, persisted rows per feed, durable insert latency,
  action state transitions, dependency status.
* Logs are JSON lines with a request id; bearer tokens and passwords are redacted.

## Observability

An overlay adds Prometheus, Alertmanager, Grafana, postgres_exporter and ClickHouse's built-in
Prometheus endpoint. Everything runs on the internal `backend` network; the only published port is
Grafana's, on `127.0.0.1`.

```bash
# .env: OPENEDR_GRAFANA_ADMIN_PASSWORD and OPENEDR_MONITOR_DB_PASSWORD (openssl rand -hex 32 each);
#       optional OPENEDR_GRAFANA_PORT (3000), OPENEDR_ALERT_WEBHOOK_URL, OPENEDR_PROMETHEUS_RETENTION(_SIZE)
docker compose -f docker-compose.yml -f observability/compose.observability.yml up -d
ssh -L 3000:127.0.0.1:3000 <platform host>      # then http://127.0.0.1:3000, user admin
./observability/check.sh                         # promtool/amtool validation + rule unit tests
```

| Service | What it does |
|---|---|
| `prometheus` | Scrapes every 15 s: `gateway:8000/metrics` and `api:8000/metrics` through Docker DNS (`dns_sd_configs`, one target per replica, so `--scale` and the HA overlay's replicas appear by themselves), `postgres-exporter:9187`, `clickhouse:9363`, Alertmanager and itself. Retention 30 days / 10 GB. Rules in `observability/prometheus/rules/`, unit tests in `observability/prometheus/tests/`. |
| `alertmanager` | Routes alerts (below). Single instance, no cluster port. |
| `grafana` | Dashboards **SEGARK EDR platform** (availability, ingest rate per feed, batch outcomes, insert latency, credential rejections, enrollments, sessions, logins, HTTP rate/5xx/latency, action transitions, signer backlog, audit anchor age, alerts by state) and **OpenEDR data stores** (PostgreSQL and ClickHouse), folder OpenEDR, read-only (edit the JSON in `observability/grafana/dashboards/`). No sign-up, no anonymous access, no basic auth on the API, no update checks or plugin downloads. |
| `postgres-exporter` | Connects as `openedr_monitor`: member of `pg_monitor` only (statistics, no table data), read-only transactions, 3 connections. The one-shot `postgres-monitor-role` creates or re-keys it on every `up`. |
| `clickhouse` | `observability/clickhouse/prometheus.xml` enables `:9363/metrics` (counters only, internal network). |

All images are pinned by multi-arch digest, run as non-root with a read-only root filesystem, no
capabilities and memory/CPU limits. The admin password is applied when the `grafana-data` volume is
created; to change it later: `docker compose exec -T grafana grafana cli admin reset-admin-password --password-from-stdin < <file>`.

**Several uvicorn workers per container.** gateway and api run `--workers 4/2`. Every worker writes
its metrics to `PROMETHEUS_MULTIPROC_DIR` (`/tmp/prometheus` on the container's tmpfs, empty at each
start) and `/metrics` adds them up, so one scrape is the whole container (before this, consecutive
scrapes of one counter read 11, 11, 2, 5, 11, 5). Gauges report the most recently written value. The
signer and audit-anchor gauges exist only in the API (`job="api"`); the gateway does not export them.

### Alert routing

Alerts carry `severity` (`critical` or `warning`), `service`, and a `runbook` link to this page.
Alertmanager groups by alert name and service; critical alerts go out after 10 s and repeat hourly,
warnings repeat every 12 h. Inhibitions: a critical alert mutes the warnings of the same service;
ClickHouse/PostgreSQL down mutes the feed, 5xx and ingest alerts it explains; no gateway at all mutes
the stalled-ingest and replica alerts; no API mutes its replica, signer-gauge and anchor alerts.

`OPENEDR_ALERT_WEBHOOK_URL` (https) receives the standard Alertmanager webhook JSON (firing and
resolved) — point it at your paging/chat bridge. The URL is written to a 0600 file on the
container's tmpfs and read through `url_file`, never logged; after changing it run
`docker compose up -d alertmanager`. Empty = null receiver: alerts are visible in Grafana,
Prometheus and Alertmanager only. Silences: `docker compose exec alertmanager amtool --alertmanager.url=http://127.0.0.1:9093 silence add ...`.

### Runbooks

#### Runbook: gateway or API down

`OpenEDRGatewayDown`/`OpenEDRApiDown` (critical, no healthy replica for 2 min), `…ReplicaDown`
(warning, one replica for 5 min). `docker compose ps`, `docker compose logs --tail 200 gateway`
(or `api`): a startup refusal names the missing or weak secret; a crash loop after an upgrade means
`scripts/rollout.sh` should have restored the previous images. Check `migrate` exited 0 and
PostgreSQL is healthy (readiness of both services depends on it). Agents and the console retry by
themselves once a replica is back.

#### Runbook: high 5xx rate

`OpenEDRHigh5xxRate` (> 5 % for 10 min) / `…Critical` (> 25 % for 5 min), health and metrics routes
excluded. Group `openedr_http_requests_total` by `route` and `status` in Grafana. 503 on the feed
route = data lake (see storage unavailable); 503 `wrong_service` right after a restart is transient;
500 = an unhandled error: the JSON log line `unhandled error` carries the request id.

#### Runbook: backend dependency down

`OpenEDRBackendDependencyDown`: every replica's readiness probe reports PostgreSQL or ClickHouse
unreachable. Check the store (alerts below), the `backend` network (`docker network inspect`), and
the role passwords (`openedr provision-roles` after rotating them, see Secrets).

#### Runbook: feed storage unavailable

`OpenEDRFeedStorageUnavailable` (ClickHouse insert failures) / `OpenEDRFeedDatabaseUnavailable`
(PostgreSQL): agents get 503 + Retry-After and keep their queues for 14 days, so data is delayed,
not lost. Fix the store (`docker compose logs clickhouse`, disk space, `system.errors`); ingest
catches up by itself. If the outage could exceed the agents' queue, restore capacity first.

#### Runbook: feed batches rejected

`OpenEDRFeedBatchesRejected` (> 10 % rejected for 15 min): look at `result` (`rejected_400`
malformed, `rejected_413` too large, `rejected_401`/`403` credentials). A new agent version with a
contract change shows up as a sudden 400 increase; the gateway log line has the device id.

#### Runbook: feed batch quarantined

`OpenEDRFeedBatchQuarantined`: the gateway answered 202 to a batch it could not complete, so that the
agent's queue moves on instead of resending it forever (the Windows honeypot stuck 22 h on one batch,
2026-11-26). A batch is quarantined at once when its own content fails (a value a materialized view
cannot convert, a row the alert parser or a constraint rejects), or after
`OPENEDR_FEED_POISON_MAX_ATTEMPTS` (5) failures that are not a storage outage (a statement timeout,
a deadlock, a schema mismatch after a deploy). A storage outage (ClickHouse or PostgreSQL down,
slow, full, read-only) is never counted: it stays a 503 and the agent keeps the batch. Look at the
batches and the error:

```sql
SELECT quarantined_at, device_id, batch_id, reason, stage, attempts, error, octet_length(body)
FROM feed_quarantine ORDER BY quarantined_at DESC LIMIT 50;
```

`stage` says what is missing: `postgres` (the rows are in the data lake; the batch's alerts,
logins, action results were not applied), `clickhouse` or `prepare` (the rows are not in the data
lake). The body is kept as received (`content_encoding`, usually zlib: `python3 -c 'import
sys, zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))'`) for
`OPENEDR_FEED_QUARANTINE_RETENTION_S` (30 days), for the diagnosis and a replay after the fix
(there is no replay command yet; a replayed batch is not stored twice in the data lake, its
deduplication token is the same). Many batches at once after a deploy point at the deploy (a bug, a
migration not applied): roll back first. The gateway itself stops quarantining once batches of
`OPENEDR_FEED_QUARANTINE_BRAKE_DEVICES` (5) devices were quarantined within
`OPENEDR_FEED_QUARANTINE_BRAKE_WINDOW_S` (10 min): the next failing batches get a 503
(`result="quarantine_braked"`, same alert) and stay in the agents' queues until the fault is fixed.
`feed_batch_attempt` lists the batches failing right now (`attempts`, `last_error`).

#### Runbook: agent credential rejections

`OpenEDRAgentCredentialRejectionsSpike` (> 100 per reason in 10 min). `revoked`/`blocked`/`expired`:
devices still calling after being revoked — uninstall the agent or ignore; `unknown`/`bad_device_id`
from few addresses: guessing — block the source at the network edge; `tenant_disabled`: expected
after disabling a tenant. nginx rate-limits per device and per address.

#### Runbook: console login failures

`OpenEDRConsoleLoginFailuresSpike` (> 30 in 10 min). The API locks an account after
`OPENEDR_LOGIN_MAX_FAILURES` per address and `OPENEDR_LOGIN_USER_MAX_FAILURES` per user; check the
audit trail (`auth.login` failures) for the usernames and addresses, block the source.

#### Runbook: insert latency

`OpenEDRFeedInsertLatencyHigh` (p99 of the durable ClickHouse insert > 2 s for 10 min): ClickHouse
is overloaded (merges, `ClickHouseAsyncMetrics_MaxPartCountForPartition`, disk, memory) or a heavy
investigation query competes with inserts. See the data-stores dashboard. Each batch is one
synchronous insert (one part per day it covers, in `events` and in each typed table it feeds;
datalake migration 0014), so the part count follows the batch rate: a fast disk (SSD/NVMe) is
required, a 5400 rpm disk is not enough (2026-11-26). An insert attempt is cut at
`OPENEDR_FEED_INSERT_TIMEOUT_S` (10 s) and the whole batch at `OPENEDR_FEED_TIME_BUDGET_S` (25 s),
inside the agent's 30 s read timeout (docs/ARCHITECTURE.md, "Time budget"): a slower store shows
as `storage_unavailable` 503s, and the resend after a timeout is not stored twice.

#### Runbook: ingest stalled

`OpenEDRIngestStalled` (no feed row for 15 min on a platform that ingested during the previous day):
nginx up and reachable from the agents (`agent port`), TLS certificate and SPKI pins unchanged,
gateway logs show feed requests? If requests arrive but fail, see the storage/rejection runbooks.

#### Runbook: actions rejected or expired

`OpenEDRActionsRejectedByAgents`: agents refused signed envelopes — after a key rotation they lack
the new keyring (ship it first, see Secrets); otherwise check the action's `result_reason`.
`OpenEDRActionsExpiring`: agents offline or polling too rarely, or the signer is slow (below).

#### Runbook: signer backlog

`OpenEDRSignerBacklog` (oldest item > 2 min for 5 min), `OpenEDRSignerStalled` (> 10 min: actions
expire unsigned, critical), `OpenEDRSignerManifestsNotDraining` (policy manifests not shrinking for
30 min), `OpenEDRSignerMetricsMissing` (the API exposes no signer gauges: these alerts are blind).
`docker compose ps signer` (healthy?), `docker compose logs --tail 200 signer` (database login,
key errors), `docker compose restart signer`. The signer is the only container with private keys:
never copy them elsewhere to work around it.

#### Runbook: AI connector unhealthy

`OpenEDRAiConnectorUnhealthy`: an enabled AI identity connector (phase 3B, `docs/features/identidade-agentes-ia.md`
§9.1) has been `degraded`, `no_permission` or `delayed` for 30 min (gauge `openedr_ai_connectors{status}`, computed by
the API's maintenance loop with the same derivation as the console; `openedr_ai_connector_oldest_success_seconds` is
the age of the oldest complete read). Open **Governança de IA > Conectores**: the health card names each resource that
was not read and why. `no_permission`: the provider refused the token or a core resource answered 401/403; rotate the
read credential or grant the read permission in the provider. `degraded`: a resource was throttled or failed (the
next sync retries). `delayed`: the scheduler is not running (`OPENEDR_AI_CONNECTOR_SYNC_ENABLED`) or the provider is
slow. Findings that depend on an unread source stay suspended, never inferred.

#### Runbook: AI response

`OpenEDRAiResponseEffectSlow`: p95 from the executed central order to the confirmed effect on one layer (gateway,
endpoint or identity, phase 3C, `docs/features/resposta-coordenada-ia.md`) is over 5 s for 6 h (histogram
`openedr_ai_response_effect_seconds{layer}`). Gateway and endpoint depend on the agent picking the signed action up:
check the agent check-in interval and the signer backlog. Identity depends on the provider's write and the re-read.
`OpenEDRAiResponseLayerFailed`: a layer ended `failed` or `expired` (`openedr_ai_response_layer_results_total`); the
order page shows the per-layer receipt. The order is not globally confirmed: decide with the second operator whether
to issue a new order.

#### Runbook: audit anchor stale

`OpenEDRAuditAnchorStale`: the API logged no `audit.anchor` line for 3 min (3 intervals of 60 s). Check
the API's maintenance loop (`periodic maintenance failed` in its log) and that the log pipeline
still ships the lines off the host; `verify-audit --anchor` needs them.

#### Runbook: postgres down

`OpenEDRPostgresDown` (critical), `OpenEDRPostgresExporterDown`, `OpenEDRPostgresConnectionsHigh`
(> 80 % of `max_connections`). `docker compose logs postgres` (disk full, crash recovery),
`df` on the Docker data root; for connections, `pg_stat_activity` grouped by `usename`. With the HA
overlay, follow "High availability and failover".

#### Runbook: WAL archiving

`OpenEDRPostgresWalArchivingFailing` (critical: `archive_command` failed) or
`OpenEDRPostgresWalArchiveStale`. `docker compose logs postgres | grep archive`: a full or
read-only archive volume, or a segment that already exists with different content (never
overwritten by design: compare it with `pg_wal/`, move the stale file aside after checking).
PostgreSQL keeps the unarchived segments in `pg_wal` (alert before its disk fills). Take a new base
backup once fixed: PITR cannot cross a hole in the archive.

#### Runbook: clickhouse down

`OpenEDRClickHouseDown` (critical), `OpenEDRClickHouseDiskLow` (< 10 % free),
`OpenEDRClickHouseTooManyParts` (> 800 parts in a partition; inserts are delayed at 1000 and
rejected at 3000), `OpenEDRClickHouseRejectedInserts`. Logs, disk, `system.merges` and
`system.parts`; agents keep their queues while inserts fail.

#### Runbook: monitoring pipeline

`OpenEDRPrometheusRuleFailures`, `OpenEDRPrometheusNoAlertmanager`,
`OpenEDRAlertmanagerNotificationsFailing`: `docker compose logs prometheus alertmanager`; run
`./observability/check.sh` after any rule change; a failing webhook usually means a rotated URL or
token in `OPENEDR_ALERT_WEBHOOK_URL`.

Tested on 2026-10-21: `observability/check.sh` (promtool `check config`, `check rules` on 33 rules,
7 rule unit tests, `amtool check-config` on both renderings), then a live stack with the overlay:
every target up, including two gateway replicas found through DNS after `--scale gateway=2`; all
rules healthy; all 56 dashboard queries valid; `docker compose stop gateway` made
OpenEDRGatewayDown pending after 20 s and firing 2 minutes later (the shipped `for:`), delivered to
the webhook, then resolved and delivered again after `docker compose start gateway`.

## Service levels and capacity

Ingest targets, checked by `e2e/run.sh load` (`e2e/load.py`: synthetic devices through nginx, every
device at 4 batches/s, 429/503 retried like the agent does):

| Objective | Target |
|---|---|
| Rows lost or duplicated | 0 (exact distinct count in the data lake) |
| Batch accept latency (202, durable ClickHouse insert) | p95 < 1 s |
| Row searchable after the batch was accepted | < 60 s |

Measured on 2026-10-21 on one stack (single node, default limits: gateway 2 CPUs / 4 workers,
ClickHouse 4 GiB), on a shared Docker Desktop VM (arm64, 7.7 GiB, host load average 15 to 20):

| Load | Rows | Throughput | Accept p50 / p95 / p99 | Searchable after | Result |
|---|---|---|---|---|---|
| 40 devices × 15 batches × 100 rows | 60 000 | 9 554 rows/s | 0.35 / 0.61 / 0.72 s | 1.2 s | all objectives met |
| 100 devices × 10 batches × 200 rows | 200 000 | 9 529 rows/s | 1.13 / 5.32 / 6.48 s | 1.4 s | no loss, but p95 above 1 s |

A single stack keeps every row under load, but its accept latency degrades beyond about 9 000
rows/s: the gateway answers only after the fsync'd ClickHouse insert. Agents retry and back off on
their own, so this delays telemetry instead of losing it. For more devices, add gateway replicas
(see "High availability and failover") and give ClickHouse dedicated disks and CPUs. These numbers
come from a laptop shared with other stacks: measure on the target hardware before sizing.

## High availability and failover

`ha/compose.ha.yml` adds redundancy **on one Docker host**. It survives the loss of a container,
a process or a PostgreSQL data volume, not the loss of the host (see "Not covered").

| Component | With the overlay | When it fails |
|---|---|---|
| gateway, api | `OPENEDR_GATEWAY_REPLICAS` / `OPENEDR_API_REPLICAS` containers (default 2). nginx re-resolves the service name every 2 s and balances over every replica. | Automatic. nginx drops a replica as soon as it leaves Docker DNS; until then (≤ 2 s) it gives up a connection after 2 s and re-sends agent requests (`/devices/`) to another replica. A console request already on the dead replica fails (502/504) and the console retries it. `docker kill` counts as a manual stop, so the container stays down until `docker compose up -d`. A crash inside it is restarted by the restart policy. |
| PostgreSQL | `postgres` primary + `postgres-replica` hot standby. Asynchronous streaming through slot `openedr_replica`, role `openedr_replicator` (REPLICATION only, password `OPENEDR_PG_REPLICATION_PASSWORD`). `pg_hba` admits it from `samenet` (the internal `backend` network) only. | Manual, scripted promotion: `ha/pg-failover.sh`. gateway, api, migrate and signer then find the new primary on their own. |
| ClickHouse, nginx, signer | one instance | Restart policy only. ClickHouse down: feeds answer 503 + `Retry-After` and agents keep their queue. Signer down: actions and policies wait to be signed. |

**Enable** (from `deploy/`; keep `COMPOSE_FILE` set for every later `docker compose` command and
script, or Compose scales gateway/api back to one container and orphans the replica):

`OPENEDR_PG_REPLICATION_PASSWORD` comes from `gen-secrets` (see "Secrets"); an `.env` made before
round 4 needs it added (`gen-secrets` prints a full set: copy only that line).

```bash
export COMPOSE_FILE=docker-compose.yml:ha/compose.ha.yml
docker compose up -d --wait   # postgres restarts with the HA settings; postgres-ha-init creates the
                              # role and the slot; postgres-replica clones the primary (pg_basebackup)
docker compose exec postgres psql -U openedr -d openedr -c \
  "select application_name, state, sync_state, pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) lag_bytes from pg_stat_replication"
```

Re-running `up` after changing `OPENEDR_PG_REPLICATION_PASSWORD` rotates it: `postgres-ha-init`
re-keys the role, and the replica reads the new value when it restarts. The password is written to a
tmpfs passfile in the replica, never into its data volume or its settings.

**How the services find the primary.** The overlay lists both nodes in the database URLs:
`…@/openedr?host=postgres:5432&host=postgres-replica:5432&target_session_attrs=read-write&tcp_user_timeout=10000&keepalives_idle=10&keepalives_interval=5&keepalives_count=3`.
libpq tries the hosts in order and keeps the first one that accepts writes. A stopped container
has no DNS name, and a fenced or standby node is read-only, so both are skipped. The hosts go in
repeated `host` query parameters because SQLAlchemy cannot parse `postgres:5432,postgres-replica:5432`
in the netloc (`ValueError`). The signer (rust-postgres) uses the netloc form. Its
`tcp_user_timeout` is in seconds and its keepalive count is `keepalives_retries`. The TCP settings
matter when the primary goes silent (host or network loss) instead of crashing. Without them, pooled
connections wait on TCP retransmissions: measured below, the signer stayed stuck for about 3 min.

**Failover** (the primary is lost):

1. Make sure the old primary is really down and stays down. For a planned switchover, use
   `ha/pg-failover.sh --stop-primary`: it stops `postgres` cleanly first, so every committed
   transaction reaches the standby.
2. `ha/pg-failover.sh`. It refuses to run while `postgres` is running, promotes the replica
   (`pg_promote()`), then fences the old primary by writing `standby.signal` into its volume. A
   later `docker compose up` then starts it read-only, and the services skip it.
3. Nothing to change in `.env`. gateway and api reconnect at the next request, the signer at its
   next retry (1–30 s back-off). Check `/health/ready` and `/api/health/ready`.
4. Restore redundancy with `ha/pg-rebuild.sh failback`. It wipes the old primary's volume, re-seeds
   it from `postgres-replica` (`pg_basebackup` through slot `openedr_failback`) as a standby, and
   waits until it streams with no lag. It then switches over: a clean stop of `postgres-replica`,
   `pg_promote()` on `postgres` (a few seconds of 503 + retry). Last, it re-clones `postgres-replica`
   from scratch. The result is the normal topology again.

**Rebuild the replica** (`postgres` healthy, replica lost or corrupt, or its slot shows
`wal_status = lost` because it fell more than `OPENEDR_PG_MAX_SLOT_WAL_KEEP_SIZE`, default 4GB,
behind): run `ha/pg-rebuild.sh replica`. It removes the replica container and volume, drops the
slot, and lets `postgres-ha-init` recreate it; the entrypoint then clones the primary again. The
time grows with the database size (`pg_basebackup` copies the whole cluster). An interrupted clone
restarts from zero (marker file `openedr-clone-complete` next to `PGDATA`).

**Measured** on 2026-10-22 with `ha/failover-test.sh` (e2e harness). Six synthetic agents sent a
status report every 5 s and a 10-item feed batch every 0.5 s, each retried with the same body on
5xx and network errors (connect timeout 10 s, I/O 30 s, like sensor-agentd), while a console client
read every 0.5 s and logged in every 30 s. The host was a shared, heavily loaded Docker Desktop VM.
Every phase ended with ClickHouse `events FINAL` rows equal to the acknowledged items, with no
duplicates, one PostgreSQL ledger row per acknowledged batch, and no console request given up:

Final run (2026-10-22, code of this tree, after the nginx connect timeout, the idempotent re-send
of agent requests and the 503 for an unavailable PostgreSQL), 67/67 checks:

| Fault | Feeds back after | Console back after | Data lost (RPO) | Client retries | Longest gap |
|---|---|---|---|---|---|
| `docker kill` one gateway replica (down 45 s, then `up -d`) | not interrupted | not affected | none (655 batches in the phase) | none | 0.9 s |
| `docker kill` one api replica (down 45 s) | not affected | next request | none | one console read: 504 after the 2-s connect timeout, retried | 2.2 s |
| PostgreSQL primary stopped, `pg-failover.sh` (promotion 1.7 s) | 2.4 s | 2.1 s | none (437 batches); pre-fault audit anchor verified | 2 × 503 feed, 4 × 503 status, 1 × 503 console | 3.0 s |
| PostgreSQL primary SIGKILL, `pg-failover.sh` | 2.1 s | 2.3 s | none (250); anchor verified | 6 × 503 feed, 1 × 503 console | 2.9 s |
| PostgreSQL primary silent (network cut 5 s, then killed and removed), `pg-failover.sh` | 10.8 s | 11.0 s | none (287); anchor verified | none (requests waited for the TCP timeout) | 11.2 s |
| `pg-rebuild.sh failback` under load (three times) | | | none | 6 × 503 feed, 1 × 503 console | 3.0–7.6 s |

Before those three settings (same day, same harness) a killed gateway replica cost 4 × 30-s client
timeouts (longest gap 30.9 s), a killed api replica one 30-s console timeout, and the console got
500 instead of 503 while PostgreSQL was down. Control run without the URL's TCP settings
(`tcp_user_timeout`, keepalives): the silent-primary case took 30.6 s and the signer stayed stuck
about 3 minutes.

WAL archiving went on across the six promotions of the run (`pg_stat_archiver`: failed_count 0,
timeline 7 at the end). `backup/pg-basebackup.sh`'s local `pg_basebackup` works with the overlay's
`pg_hba.conf`.

The replication lag before each fault was 0 bytes (replay lag 0.6–7.9 ms). The replication is
asynchronous, though: a transaction committed in the last milliseconds before a crash can be lost,
and nothing above proves it cannot be. If no acknowledged write may ever be lost, run
`ALTER SYSTEM SET synchronous_standby_names = 'openedr_replica'` on the primary (then
`select pg_reload_conf()`). The cost: with a single standby, every write blocks while it is down
or being rebuilt. Reset it before `pg-rebuild.sh`.

A request already on its way to a killed gateway/api replica is answered 502 ("upstream
prematurely closed connection"), or it waits on the vanished address: the address stays in nginx's
upstream for up to 2 s (re-resolution) after the container's network is gone. nginx gives up a
connection after 2 s (`proxy_connect_timeout`) and re-sends agent requests under `/devices/`
(idempotent: batch ledger, event ids, last-value status) once to another replica
(`proxy_next_upstream … non_idempotent`); `/enroll` and console requests are never re-sent, and the
client retries them. PostgreSQL unreachable or failing over answers 503 `database_unavailable` with
`Retry-After: 5` on both services.

**Monitor:** on the primary, `pg_stat_replication` should have one `streaming` row for
`openedr_replica` with a small `lag_bytes`. In `pg_replication_slots`, `wal_status` should be
`reserved` (`unreserved`/`lost` means rebuild the replica). On the replica, check
`pg_stat_wal_receiver.status`. Alert when the primary has no streaming standby. The
observability overlay's `postgres-exporter` reads `postgres` only.

**Caveats:**
* `backup/*.sh` and `e2e/run.sh counts` run in the `postgres` service. After a failover, fail back
  first (or run them against `postgres-replica`).
* WAL archiving (PITR) continues across a failover: both nodes mount the same archive volume, only
  the node that accepts writes archives (`archive_mode=on`), and the promoted node goes on with its
  new timeline. Segments the old primary had not archived yet are not archived by the new one.
* Never bring the old primary's data back as a primary. `pg-failover.sh` fences it on this host. On
  several hosts, fence it yourself (power off, or remove it from the network) before anything else.
* Do not scale the signer: it is a single LISTEN worker.

**Not covered:**
* *ClickHouse replication.* It needs ClickHouse Keeper (three nodes for a quorum), macros per
  replica, a cluster in `remote_servers`, and `Replicated*` engines (`ReplicatedReplacingMergeTree`
  for `events`, the typed tables and `ioc`), or a `Replicated` database engine. Existing tables
  must be converted (create replicated tables, `ATTACH PARTITION FROM` or `INSERT SELECT`, swap).
  Every migration must run `ON CLUSTER`. The materialized views exist on each replica. The users
  and row policies created by `provision-roles` need replicated access storage
  (`user_directories/replicated`) or provisioning on every node. Clients need several endpoints.
  For the gateway, a 202 needs `insert_quorum` (with `insert_quorum_parallel=0`) so an
  acknowledged batch is on two replicas. Backups and restores become per-replica.
* *nginx redundancy.* It is one container publishing the ports. Two hosts need a virtual IP
  (keepalived/VRRP), DNS with several addresses, or an external load balancer.
* *Several Docker hosts.* Here both PostgreSQL nodes share one host. Across hosts you also need a
  private network or TLS for replication (`hostssl` lines with explicit CIDRs instead of
  `samenet`, `sslmode=verify-full`), host names reachable from every service, a fencing mechanism,
  and, for automatic promotion, a consensus-based manager (Patroni or repmgr with etcd). Promotion
  is manual here on purpose: without a quorum, automatic promotion risks two primaries.

**Test it:**

```bash
E2E_PROJECT=openedr-ha E2E_WORK=/tmp/openedr-ha OPENEDR_VERSION=ha E2E_AGENT_PORT=19480 \
E2E_CONSOLE_PORT=19843 E2E_EDGE_SUBNET=172.31.246.0/24 deploy/ha/failover-test.sh all   # then: … down
```

It runs `e2e/ha_check.py` through every fault above and prints PASS/FAIL. Evidence:
`$E2E_WORK/e2e-result-ha.json`.
