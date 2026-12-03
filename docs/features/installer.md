# Thin installer: one command on the host

> Windows hosts install from the generic MSI with the same install link's secret (`msiexec … OPENEDR_TOKEN=<secret>`, shown once next to the Linux command) and claim their document on `POST /install/windows/claim`. See [windows-agent.md](windows-agent.md).


The owner asked why the new platform has no thin client, "a `.sh` like in the documentation". It has
one again: the console's **Instalação** page generates a one-line command. Run on a Linux host, it
downloads a short POSIX `sh` script from the gateway. The script installs the signed agent payload
with the payload's own `sensor-installer` and registers the host in the tenant, without the old platform's defects:

| Old platform defect | Now |
|---|---|
| `curl -k` | TLS is verified against the site CA **and** pinned to the gateway's SPKI. `-k` is never used (measurements below). |
| Token in the query string | The link secret is in the path; nginx logs `/install/[redacted]`. The enrollment token never leaves the database. Each script carries a **single-use** credential. |
| Unsigned fake agent | The payload is the agent's own `release/sign.sh` output. Its Ed25519 signature is checked at upload, by the script (with OpenSSL when it can) and by `sensor-installer`. |
| Public generator | Only tenant admins create links. A link is secret, expires, can be limited in uses and revoked, and every use is audited. |

The installer the owner meant is `MyprojSetup.sh` (`analysis/docs/01_INSTALADOR_E_BOOTSTRAP.md`), a 22 MB polyglot. That shape is not copied here. The script is about 30 KB of readable sh plus the site configuration, and the binaries come from the signed payload.

## 1. Operator guide

### 1.1 Platform administrator (once per agent release)

Releases reach the platform in one of two ways:
- **Automatically from the agent's CI** (recommended): the `release-sync` service imports every signed
  release the CI publishes on GitHub Releases (or an HTTPS index). It verifies each one exactly like an
  upload and offers it per the selection below. Setup, key custody and the read-only GitHub token:
  [agent-releases.md](agent-releases.md).
- **By upload**, as below. Uploads are channel `stable` and promoted at once.

Either way, which release the installers use is chosen **per architecture** in **Instalação → Versão
usada pelos instaladores**:
- the channel: `stable`, or `beta` = the newest of beta and stable;
- the mode: the newest (`latest`), the one before it (`n_minus_1`), or a pinned release;
- whether imports are promoted automatically.

The order is the **signed manifest version** (Semantic Versioning, pre-releases included), never the
upload or publication order. A withdrawn release is never used.

1. **Release key.** Set `OPENEDR_AGENT_RELEASE_PUBLIC_KEYS='["<64 hex>"]'` in `deploy/.env`, then restart `api`.
   - The value is the public half of the key the agent release pipeline signs with: `release-key.pub.hex` from the agent's `release/sign.sh`.
   - Several keys are accepted, so a key can be rotated without downtime.
   - Without a key, uploads answer 503.
2. **Build and sign the payload** with the agent's own tools (agent `docs/RELEASE.md`):
   ```sh
   RELEASE_SIGNING_KEY=/path/release.key release/sign.sh --bin-dir out/bin --systemd-dir systemd \
       --mode systemd --version 3.1.0 --arch x86_64 --out dist        # one payload per architecture
   release/verify.sh dist/payload-3.1.0-x86_64.tar.gz dist/release-key.pub.pem
   ```
   The thin installer needs `bin/sensor-installer` in the payload: the script runs the payload's own installer.
3. **Upload it.** Use the console (**Instalação → Versões do agente → Enviar e verificar**) or `POST /api/agent-releases` (multipart `file`).
   - The platform verifies the signature and every file exactly as `sensor-installer` would, plus one architecture and a `bin/sensor-installer`.
   - It records version, arch, size, SHA-256, the manifest and installer hashes, the key that verified it and the unit mode.
   - For each architecture, install scripts use the release the selection resolves to: by default the highest **version** among the promoted, non-withdrawn stable releases (not the last upload). **Retirar** (withdraw) rolls back to the previous one; a withdrawn pin rolls back below the pin, never past it.
4. Optional settings:
   - `OPENEDR_ISOLATION_MANAGEMENT_CIDRS='["203.0.113.10/32"]'`: what an isolated host can still reach. The default is the gateway's addresses, resolved on each host.
   - `OPENEDR_UPDATE_TRUST_ANCHORS_PATH`: the PEM with the X.509 anchors of the SDD3 update packages. Mount the file into `api` and `gateway` at that path. See §5 for what happens without it.

The gateway renders the scripts, so it now gets the same site settings as the API's site bundle: `OPENEDR_PUBLIC_GATEWAY_URL`, `OPENEDR_SPKI_PINS`, the site CA and the signer-exported keyrings (`deploy/docker-compose.yml`).

### 1.2 Tenant administrator (per roll-out)

**One click (the default).** In **Instalar o agente**, pick Linux or
Windows and press **Obter o comando de instalação**. The console keeps one default enrollment token per
tenant, `Instalação padrão (console)` (no group or tags, 365 days asked and capped by the company's
`enrollment_token_max_days`, explicitly `max_uses: null`; replaced by a new one when less than 30 days are
left), and asks a fresh install link from it with the longest validity the API allows (720 h, never past the
token's expiry) and ONE download (`max_uses: 1`, the API default). The command is shown once, like any link, and
the link appears in the list below, where it can be revoked; the token's own secret is never shown
(`web/src/pages/admin/QuickInstall.tsx`). Hosts installed this way land with no group or tags: set
them in Dispositivos, or use the custom flow below.

- **Exposure.** Each one-click command installs ONE host: one download, valid up to 720 h (the API
  maximum). Since the security review of 11/2026 an install link is single-use unless the administrator asks
  for more (the Windows line carries the secret on the msiexec command line); the card sends `max_uses: 1`
  explicitly and its text, the warning of the command and the footer (read from the link the API returned)
  all say one download. For another host, click again; for a GPO/Intune rollout or a script that installs
  many hosts with the same command, use the custom flow with a download limit and revoke the link afterwards.
- **The default token has no limit of its own** (`max_uses: null` on purpose: an omitted value is the API's
  bounded default of 100, and a token of that shape is not the default shape the card reuses or invalidates).
  Its secret is never shown; what reaches a host is the single-use link.
- **Invalidate all commands** (its own card, "Comandos de um clique já gerados", under the advanced options, with how
  many commands it reaches; never beside the install task): **Invalidar todos os comandos já gerados** revokes the default token after a
  confirmation. Every command made from it stops installing at once (links turn `token_revoked`), hosts
  already installed keep working, and the next click starts a new default token. Other tokens are never
  touched.
- **Only the default shape is reused**: a token named `Instalação padrão (console)` but created by hand
  with a group, tags, a use limit or session re-authentication is ignored, and a refused link (409/429/
  5xx) reuses the token the card just created instead of creating another.

**Custom (group and tags per batch, shorter validity, download limit):**

1. Create an **enrollment token** (Instalação → Novo token de registro). Its group, tags, expiry and maximum uses apply to every host installed from it.
2. In **Gerar comando de instalação**, pick the token and give the link a name, a validity of 1–720 h (default 72; never longer than the token's own expiry) and, optionally, a maximum number of downloads (empty = 1, the API default).
3. Copy the **curl** or **GNU wget** command. It is shown **once**: only the SHA-256 of the link secret is stored.
4. On each Linux host, paste the command into `sh`/`bash` as a user with sudo (as root, replace `sudo sh` with `sh`).
5. The link list shows downloads, the last use (time and address) and the status (Válido, Expirado, Revogado, Esgotado, Token revogado…). **Revogar** stops the link immediately, including scripts already downloaded but not yet used.
6. **Pré-visualizar o script** shows exactly what hosts receive, with a placeholder instead of the single-use credential.
7. **Baixar instalador completo** on an active link downloads a self-contained `.sh` with both architectures' signed payloads inside. It is for hosts that should not download the agent at install time. It counts one use of the link and carries its own single-use grant. See [agent-releases.md §6](agent-releases.md#6-thin-and-full-installers).

The **Pacote do site** download (`/api/site-bundle`) is still there for manual or pipeline installs.

### 1.3 The command

curl (the console fills the values; shown wrapped here):
```sh
C=$(mktemp) && F=$(mktemp) && printf '%s\n' '-----BEGIN CERTIFICATE-----' '<site CA, line by line>' \
  '-----END CERTIFICATE-----' > "$C" && curl --proto '=https' --tlsv1.2 -fsS --retry 5 --cacert "$C" \
  --pinnedpubkey 'sha256//<primary pin b64>;sha256//<reserve pin b64>' -o "$F" \
  'https://<gateway>:<agent port>/install/oil_<secret>.sh' && sudo sh "$F"; R=$?; rm -f "$C" "$F"; (exit $R)
```
GNU wget: the same, with `wget -q --https-only --ca-certificate="$C" --pinnedpubkey='<same pins>' -O "$F" '<url>'`.

| Part | Why |
|---|---|
| CA printed into a `mktemp` file | The gateway uses the platform's private CA (`deploy/pki`). The one-liner carries it, so nothing has to be placed on the host first. |
| `--cacert` + `--pinnedpubkey` | Chain, expiry and host name are verified by the CA. The pin binds the gateway key: the primary and the reserve, the same pins agentd uses. See §2. |
| `--proto '=https' --tlsv1.2`, `-f` | No downgrade to HTTP or old TLS. An HTTP error fails the command instead of running an error page. |
| `-o "$F"` then `sudo sh "$F"` | Never `| sh`: a truncated download is never executed, and `mktemp` gives a 0600 file with an unpredictable name. |
| `--retry 5` | A roll-out behind one NAT can hit the per-address rate limit (429); curl retries 429. |
| `R=$?; rm -f …; (exit $R)` | The temp files are always removed, and the shell still sees the real exit code. A plain `; rm -f` ended every run with 0, including failures; the live test caught it. |

Script options go after `"$F"`: `sudo sh "$F" --dry-run`.

| Option | Effect |
|---|---|
| `--dry-run` | Download and verify everything, then run `sensor-installer install --dry-run`. Nothing changes and no credential is written. |
| `--root DIR` | Install under `DIR`. For tests: no root, no systemd, no accounts. |
| `--force` | Reinstall. |
| `--reconfigure` | Overwrite the host's `agentd.json`, `updater.json` and `isolation.json`. |
| `--no-start` | Install without starting the agent. |
| `--no-wait` | Do not wait for the enrollment. |

Each download carries its own single-use credential: run the command on every host. A downloaded file installs one host.

### 1.4 What the script does (`backend/openedr/install_script.py`)

1. **Preflight.**
   - Linux, root, PID 1 is systemd.
   - The required tools: `curl` or GNU `wget`, plus `tar`, `gzip`, `sha256sum`, `mktemp`…
   - The architecture. Anything but `x86_64`/`aarch64` is "not supported (64-bit x86_64 or aarch64 only)". A supported one without a release on this platform gets its own message, with what is available.
   - glibc ≥ 2.17 via `getconf GNU_LIBC_VERSION`: older stops with 21; unreadable (musl, no getconf) only warns.
   - The kernel: older than 5.8 warns that the eBPF sensor may not work.
   - Free space in the temp directory.
   - `sensor-installer` adds its own checks (glibc, 2 GiB disk, RAM, noexec).
2. **Platform check, then download.**
   - `GET /install/check/<grant id>` over the same CA + pinned TLS (2 tries, 10 s connect timeout) proves DNS, route, TLS and the link before any large transfer.
   - A failure names the cause: DNS, refused, timeout, TLS, pin, the HTTP status, or "the link expired, was revoked or this script already registered a host".
   - Then the payload for that architecture is downloaded from `/install/payload/<grant>/<sha256>.tar.gz`.
3. **Check integrity before running anything from the payload:**
   - the payload's SHA-256 against the value embedded in the script;
   - `bin/sensor-installer`'s SHA-256 against the value taken from the signed manifest at upload;
   - with OpenSSL ≥ 1.1.1 on the host, the manifest's Ed25519 signature against the release key.
4. **Write the site configuration** to `/etc/sensor-spl`. Directories are created 0755 and files 0644; `sensor-installer` then makes `/etc/sensor-spl` 0750 root:sensor-spl.
   - Platform-owned files are always rewritten: `ca.pem`, `agentd-action-keys.json`, `policy-keys.json`, `trust/sus-keys.json` (from `sitebundle.site_files`) and `trust/anchors.pem` when configured.
   - Operator-tunable files are written only when absent, or with `--reconfigure`:
     - `agentd.json` and `updater.json`: the agent's own templates (`backend/openedr/data/agent/`, vendored from agent 6d152ee) merged with the site overlays. The template's placeholder LAN updater candidates (pin `1111…`, a CA file that does not exist) are dropped.
     - `updater.json` is the one of the host's architecture (`$ARCH`): `sus_url` = this platform's Ed25519 catalog `/sus/agent/<arch>/catalog.json`, `sus_keys_file` = `trust/sus-keys.json` (the platform's update keyring), and `trust_anchors_pem` only when SDD3 anchors are configured (docs/features/updates.md §2).
     - `supervisor.json` in supervisor mode.
     - `isolation.json` (§5).
     - An empty `reputation.txt`, which `on_access_engine` requires.
5. **Run the payload's installer:** `sensor-installer install --payload … --manifest-key <release key> --enroll-token-file <0600 file> --components <list> --start`.
   - `<list>` is decided before this step: `sensor` with a payload `rules.yaml` (or the host's), `isolation` with management addresses, `antimalware` when the payload ships `etc-av/av-engine.json` and `etc-av/av-content-keys.json` (`REL_HAS_AV`) or the host already has both in `/etc/sensor-spl-av` (§5).
   - The installer verifies the signature and every file again, creates the accounts and units, and writes the credential to `/var/lib/sensor-spl/enroll.token` (0600, sensor-spl).
   - The script deletes its own copy at once (`shred -u` when available). A trap removes the whole work directory on any exit.
6. **Finish.** Wait up to 90 s for agentd to consume the credential (registered), print a summary, and show how to verify and uninstall.

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | Installed (with `--dry-run`: verified) |
| 1 | Not Linux |
| 2 | Not root |
| 9 | Architecture not supported, or without a release on this platform |
| 13 | Integrity failure: payload SHA-256, installer SHA-256 or Ed25519 signature |
| 21 | glibc older than 2.17 |
| 23 | Invalid option |
| 29 | PID 1 is not systemd |
| 30 | A required command is missing |
| 31 | Not enough disk space for the download |
| 33 | Platform unreachable or script refused (network, TLS: CA, host name or pin; an expired, revoked or already used link; or no license seat for a new endpoint, HTTP 409 of the check, the script stays valid), or the download failed |
| 38 | Kernel without the eBPF sensor minimum (older than 4.18, or without `BPF_SYSCALL`/`BPF_EVENTS`, or lockdown `confidentiality`); nothing installed. `--allow-degraded` (or `OPENEDR_ALLOW_DEGRADED=1`) installs without the sensor |
| 39 | Kernel without BTF (`/sys/kernel/btf/vmlinux`) and no valid customer BTF; nothing installed. Options in the message: supply the BTF of the exact kernel with `SENSOR_BTF_PATH=FILE` (a root-owned file, not writable by group/others; agent `docs/COMPATIBILIDADE_KERNEL.md` §3), a kernel with BTF, or `--allow-degraded`. `sudo` drops the environment: `sudo SENSOR_BTF_PATH=FILE sh openedr-install.sh` or `sudo -E` (the flag does not depend on it). The script passes `SENSOR_BTF_PATH` through to `sensor-installer`, which pins it |
| Any other | `sensor-installer`'s own code (`sensor-installer --help` lists them) |

### 1.5 Uninstall

```sh
sudo /opt/sensor-spl/bin/sensor-installer uninstall          # stops units, releases isolation, deregisters
sudo /opt/sensor-spl/bin/sensor-installer uninstall --purge  # also deletes /etc, /var/lib and /var/log of the agent
```
- `--keep-isolation` keeps the network isolation in place.
- `--no-deregister` does not tell the platform; the device stays listed until it is revoked.
- `sudo /opt/sensor-spl/bin/sensor-installer verify` re-hashes an installation against its record.

## 2. TLS with a private CA: measured, not assumed

The test: a throwaway CA and server certificate from `deploy/pki/gen-server-cert.sh` (EC P-256, SAN `openedr-gateway` and `127.0.0.1`), served by nginx, with primary and reserve pins as base64 SPKI SHA-256. Every client below was run against it on 2026-10-22; the same behaviour was then seen live through the stack's nginx (§6).

| Client | No CA, no pin | Pin only | `-k` only | `-k` + right pin | `-k` + wrong pin | CA | CA + right pin | CA + wrong pin | CA, wrong host name | `-k` + pin, wrong host name |
|---|---|---|---|---|---|---|---|---|---|---|
| curl 8.7.1 (macOS, SecureTransport/LibreSSL) | 60 | 60 | 0 | 0 | **90** | 0 | 0 | **90** | 60 | **0** |
| curl 8.23.0 (OpenSSL 3.5.9, `curlimages/curl`) | 60 | 60 | 0 | 0 | **90** | 0 | 0 | **90** | 60 | **0** |
| curl 7.88.1 (OpenSSL 3.0, Debian 12) | 60 | 60 | 0 | 0 | **90** | 0 | 0 | **90** | 60 | **0** |
| GNU Wget 1.21.3 (GnuTLS, Debian 12)* | 5 | 5 | n/a | 0 | **5** "public key does not match" | 0 | 0 | **5** | 5 | n/a |
| BusyBox wget 1.36/1.37 (Alpine) | fails | no option | n/a | n/a | n/a | **no `--ca-certificate`** | n/a | n/a | n/a | n/a |

\* For wget, the `-k` column means `--no-check-certificate`.

Conclusions:
1. **`--pinnedpubkey` does not replace CA verification.** With a private CA and no `--cacert`, curl stops at 60 (unknown issuer) even with the right pin; the same holds for wget.
2. **`-k --pinnedpubkey` is pin-only authentication.** A wrong pin is refused (90), but the host name, expiry and chain are not checked: a right pin with a wrong host name passes. It is not "blind", yet it is weaker than needed, so **it is never shipped**.
3. **`--cacert` + `--pinnedpubkey` enforces all three:** chain, host name and pin. This is the shipped command; the primary and reserve pins are separated by `;`.
4. **BusyBox wget cannot verify a private CA at all**, so the script refuses it (exit 30) and asks for curl or GNU wget.
5. A curl that cannot pin (exit 2, 4 or 48: very old curl, before 7.39 for pinning or 7.44 for `sha256//`, or a TLS backend without pinning) is handled by the script. Its downloads fall back to CA and host-name verification with a warning; the payload is still checked against the SHA-256 embedded in the script. **The one-line command itself has no such fallback**: on such a host, drop `--pinnedpubkey` from it by hand (the CA is still verified). This was not measured on a real old curl (no EL7 image here); the error codes come from curl's documentation.

## 3. Security model

**Chain of trust.**
1. The operator copies the command from the authenticated console.
2. The command's TLS is anchored on the site CA and the gateway SPKI pins.
3. The script embeds the payload SHA-256, the installer SHA-256 and the release public key.
4. Those come from the platform's upload-time verification of the agent's Ed25519 signature, with a key configured by the platform operator.
5. `sensor-installer` verifies the signature and every file again before installing anything.

Three properties follow:
- A gateway impersonator would need the pinned key.
- Someone who replaces the stored payload and edits the release record still fails the script's own OpenSSL signature check, which is tested (§6), and the installer's check.
- A payload that was never signed with the configured key never reaches a host.

**Secrets.**

| Secret | Where it lives | Where it is stored | Lifetime |
|---|---|---|---|
| Link secret (`oil_…`, 256 bits) | The URL path | SHA-256 only (`install_link.secret_digest`) | Shown once. nginx's access log writes `/install/[redacted]`, and refused requests are logged below `error_log`'s level. |
| Install grant (`oeg_…`) | The downloaded script | SHA-256 only (`install_grant`) | Written to a 0600 file and passed with `--enroll-token-file`, never on argv; the file is removed right after the installer. Single use, expires with the link (or with the token, whichever is first), dies when the link is revoked. |
| Enrollment token | The database only | Digest only | Never leaves it. A grant stands for it in `POST /enroll` and inherits its tenant, group, tags, expiry, revocation and max uses. |

Enrollment tokens are stored only as digests, so the script cannot carry the token itself; that is why grants exist. The payload URL contains the grant's id, not the credential.

**Gateway behaviour.**
- Unknown, malformed, expired, revoked and exhausted links all get the same 404, byte for byte the answer of an unrouted path. So do links whose token is revoked, expired or exhausted, or whose tenant is disabled. Those refusals are audited as `install_link.download` `denied` with the reason. A misconfigured site answers 503 and does not consume a use.
- nginx `location ^~ /install/` takes GET only and has its own `install` zone: 60 requests/min per address, burst 120.
- `GET /install/check/<grant id>` answers 200 only while the grant can still enroll (unused, unexpired, link and token usable, tenant enabled), and the same uniform 404 otherwise. It is not audited (no credential is consumed).

**Authorization and audit.**
- Releases: upload and withdraw need a platform administrator; listing needs a tenant admin.
- Links, status and preview: tenant admin only, scoped to the tenant (another tenant's token or link answers 404).
- Audit events:

| Event | Detail recorded |
|---|---|
| `agent_release.upload` | Success or denied, with the reason |
| `agent_release.withdraw` | — |
| `install_link.create` | — |
| `install_link.revoke` | — |
| `install_link.download` | Success with the grant id, or denied with the reason |
| `install_link.full_download` | The full installer: grant id, releases, size |
| `agent_release.promote`, `agent_release.select` | Promotion (channel before/after); selection change with the release active before and after |
| `agent_release.import`, `agent_release.prune`, `agent_release.sync_request` | Importer (actor `system`): each import (commit, key) or refusal (reason); retention; a console "Sincronizar agora" |
| `device.enroll` | `detail.install_link` names the link used |

**What a leaked link allows.** Until it expires, reaches its maximum or is revoked, a leaked link lets someone download scripts and enroll hosts into the token's group. That is the same power as the enrollment token, bounded by the link. Revoke it from the console.

## 4. API

| Method and path | Who | Notes |
|---|---|---|
| `GET /api/agent-releases` | admin | All releases; `active` = used by install scripts; `channel`, `source`, `source_ref`, `published_at`, `promoted` |
| `POST /api/agent-releases` (multipart `file`) | platform admin | 201; 400 `invalid_release` (reason); 409 duplicate; 413; 503 when no release key is configured |
| `POST /api/agent-releases/{id}/withdraw` | platform admin | Idempotent |
| `POST /api/agent-releases/{id}/promote`, `GET`/`PUT /api/agent-releases/selection`, `GET`/`POST /api/agent-releases/sync` | admin reads, platform admin writes | Channels, selection and the importer: [agent-releases.md §7](agent-releases.md#7-api) |
| `GET /api/install-links/{id}/full-installer` | admin | The full installer of an active link (counts a use, mints a grant); 409 `link_unusable` / `not_ready` |
| `GET /api/install/status` | admin | `ready`, gateway, pins, releases, `gaps[]` (`code`, `severity`, `message`) |
| `GET /api/install/preview` | admin | `text/plain` script with a placeholder credential; 409 `not_ready` |
| `POST /api/install-links` `{enrollment_token_id, name, expires_in_hours 1–720 (8), max_uses? (1; `null` = unlimited)}` | admin | 201 with `url` and `commands` (curl, wget), shown once; 404 for another tenant's token; 409 `token_unusable` or `not_ready` |
| `GET /api/install-links` | admin | Status per link; no URL, no secret |
| `POST /api/install-links/{id}/revoke` | admin | Idempotent |
| `GET /install/<secret>.sh` (agent port) | anyone with the secret | The script; counts a use, mints a grant |
| `GET /install/payload/<grant id>/<sha256>.tar.gz` (agent port) | holder of a valid grant | The payload |
| `GET /install/check/<grant id>` (agent port) | holder of a valid grant | 200 while the grant can enroll, else the uniform 404 |

Storage: migration `0013` (down_revision `0011`) adds `agent_release` and `install_grant`; `install_link` is from `0011`. Migration `0014` adds the release channel/source/promotion columns and the `agent_release_selection` and `agent_release_sync` tables. Payload files are kept in the `packages` volume under `agent-releases/<sha256>.tar.gz`.

## 5. Gaps, precisely

The research found three files that no delivery path provides, plus related ones. This is what the installer does about each:

| File | Status |
|---|---|
| `isolation.json` (needs non-empty `management_cidrs`) | **Handled.** The script writes `management_cidrs` (from `OPENEDR_ISOLATION_MANAGEMENT_CIDRS`; the gateway IP when the URL holds an IP literal; otherwise the gateway host name resolved with `getent ahosts` on the host, loopback excluded), `management_ports` (the gateway port) and `dns_resolvers` (from `/etc/resolv.conf` and systemd-resolved's upstream file). The real `device_isolation --dry-run` accepted the result (§6). With no address found, the `isolation` component is installed disabled. Limit: if the gateway's address changes later, an isolated host keeps only the old one until `--reconfigure`. |
| `trust/anchors.pem` (updater SDD3 anchors) | **Not needed for automatic updates any more** (agent contract §8, docs/features/updates.md). Hosts follow the per-arch Ed25519 catalog, which never lists an SDD3 kind, and `updater.json` carries no `trust_anchors_pem` unless `OPENEDR_UPDATE_TRUST_ANCHORS_PATH` is configured (then the file is written and referenced, as before). The console shows the info "atualização automática: catálogo Ed25519 por arquitetura". A warning remains only if someone publishes SDD3 packages (`/sus/catalog.json`) while no anchors are configured, and when the signer refuses an architecture's catalog. Agents older than §8 still require anchors in their `updater.json` (exit 78 without them): they are upgraded once by hand. |
| `rules.yaml` (`sensor-ebpf --rules`) | **Reported, not produced.** `release/sign.sh` has no `etc/` option, and the platform cannot generate the agent's 1 MB detection catalog. The script installs the `sensor` component (eBPF) **disabled** unless the payload carries `etc/rules.yaml` (`payload.rs` supports `etc/`) or the host already has `/etc/sensor-spl/rules.yaml`. The fix belongs to the agent's release tooling (an `etc/` directory in `sign.sh`). |
| `/etc/sensor-spl-av/av-engine.json`, `av-content-keys.json` | **Handled by the payload** (agent W1.7). The agent's release now ships them as `etc-av/av-engine.json` and `etc-av/av-content-keys.json`, plus the initial signed content (`share/av-content/<channel>-<sequence>.savc`); `sensor-installer` writes `/etc/sensor-spl-av` and installs the content itself. The platform reads this from what the ACTIVE releases carry: the verified manifest file list stored at upload/import (`AgentRelease.contents["etc-av"]`, `agent_release.antimalware()`). The script decides `--components` **before** `sensor-installer` runs, so it uses `REL_HAS_AV` (per arch, from that list): a payload that ships both files enables `antimalware` on a fresh host; otherwise it stays disabled unless both files already exist on the host (today's behaviour, kept for older releases). Console: every active arch ships them → an **info** note "Antimalware ativado na instalação (conteúdo `<sequence>`)" (`antimalware_enabled`, `content` = the sequence, or one per arch/channel when they differ); otherwise a **warning per arch** whose payload does not (`no_antimalware_config` with `arch`). A release stored by a platform that did not classify `etc-av/` yet (its names under `other`) is still recognised. |
| `reputation.txt` (`on_access_engine --reputation`) | **Handled:** an empty reputation file (comments only) is written. |
| `supervisor.json` | **Handled** for payloads in supervisor mode (the agent's template). |

### Other limits

- **Not run on a real systemd host.** Validation ran in containers, with `--dry-run` and `--root`. The non-`--root` path (accounts, units, `systemctl start`, the 90-s enrollment wait) is the same `sensor-installer` code the agent's `tests_system` exercises under systemd, but this script has not driven it on one. Hosts: the Proxmox rig or a VM.
- **Only aarch64 was exercised** (Docker Desktop). The x86_64 path differs only in the release chosen by `uname -m`.
- **One host per downloaded script.** A lost `/enroll` response is retried by the agent with a grant the server already consumed, so the host is refused. Rare; run the command again.
- **The command needs `sh`/`bash`** (not fish), `mktemp`, and curl or GNU wget.
- **nginx `error_log`.** It can still contain a link secret in the request line of an upstream error (502/504) on `/install/`, server-side only.
- **Not in the backups.** Agent releases (`packages` volume) are not backed up by `deploy/backup` (neither are the update packages). After a disaster recovery, the `release-sync` importer downloads the imported ones again on its first run, as far as the source still has them (within `KEEP`). Uploaded ones must be uploaded again.
- **Full installer:** the size of both payloads, downloaded into the browser's memory before it is saved. One file installs one host, and its grant lives at most as long as the link (720 h).
- **The gateway now mounts** the site CA and the public keyrings (read-only) to render scripts.
- **`updater.json` on hosts installed before the per-arch catalogs** still points at `/sus/catalog.json`: it is operator-tunable and kept unless the script runs with `--force --reconfigure`. See below.

### Hosts installed before the per-arch catalogs

`updater.json` is written only when the host has none (§1.4 step 4), so a host installed before the per-arch Ed25519 catalogs keeps its old file: `sus_url` = `/sus/catalog.json` and the SDD3 `trust_anchors_pem`. Its agent also predates contract §8, so it could not read the per-arch catalog anyway (docs/features/updates.md §2). Nothing changes on such a host until the script runs again with `--reconfigure`. To move a fleet:

1. Platform administrator: the §8 release is the selected one for each architecture (Instalação › Versões do agente).
2. Tenant administrator: a link whose **maximum uses** covers the hosts (Gerar comando de instalação; the token of their group, so group and tags stay the same).
3. On every host, the link's command with three options after `"$F"`:

   ```sh
   C=$(mktemp) && F=$(mktemp) && printf '%s\n' '-----BEGIN CERTIFICATE-----' '<site CA, line by line>' \
     '-----END CERTIFICATE-----' > "$C" && curl --proto '=https' --tlsv1.2 -fsS --retry 5 --cacert "$C" \
     --pinnedpubkey 'sha256//<primary pin b64>;sha256//<reserve pin b64>' -o "$F" \
     'https://<gateway>:<agent port>/install/oil_<secret>.sh' && sudo sh "$F" --force --reconfigure --no-wait; R=$?; rm -f "$C" "$F"; (exit $R)
   ```

   Through SSH or a configuration tool, the same line per host (for example `ansible all -b -m shell -a '<the line without sudo>'`).
   - `--force` installs the selected (§8) payload over the old one; `sensor-installer` keeps the release key the host pinned at its first install.
   - `--reconfigure` rewrites `updater.json` for the host's architecture (`/sus/agent/<arch>/catalog.json`, no SDD3 anchors unless configured), and ALSO `agentd.json` and `isolation.json` from the platform's values: local edits to those three files are lost (keep a copy if a host has any).
   - `--no-wait`: an enrolled host keeps its credentials (agentd enrolls only without them), so it stays the same device and the 90-s wait for an enrollment would only end in a warning.
4. Check: on a host, `grep sus_url /etc/sensor-spl/updater.json` shows `/sus/agent/<arch>/catalog.json`; in the console, Dispositivos › Atualização moves the hosts from "Desconhecido" to "Na versão selecionada" as their `<update>` reports arrive.

From then on the hosts update themselves (docs/features/updates.md).

## 6. Validation (real results, 2026-10-22)

**Unit and integration tests.**
- `backend/tests/test_installer.py`, 43 tests, real PostgreSQL and ClickHouse:
  - payload verification against tampering, unsigned or other-key payloads, traversal, links, setuid, unlisted, duplicate and missing entries, and two architectures;
  - authorization for every role, tenant isolation, validation, audit, expiry, revocation, max uses, token clamping and 404 sameness;
  - grants: single use, follows link revocation and token max uses, not accepted for session re-authentication;
  - the payload endpoint;
  - **the generated script run with `sh`**, with a fake curl, uname and installer inside a real signed payload: arguments, the 0600 credential and its removal, the work directory always removed, exit codes 9, 13, 23, 33 and the installer's own, dry-run without a credential, configs kept unless `--reconfigure`, directory modes, shellcheck-clean, OpenSSL signature check including a forged payload with a matching record;
  - the command's exit code.
- Web: `web/src/pages/admin/install.test.tsx`, 8 tests.
- Release channels and full installer round (2026-10-22, [agent-releases.md](agent-releases.md)):
  - `test_installer.py` grew to 54 tests: the platform check with each failure cause, the arch, glibc and kernel messages, and the check endpoint;
  - `test_full_installer.py` (7): layout and offsets, the payloads byte for byte, the grant, running it for both arches without any download, unreachable platform, refused credential, truncation, access rules;
  - `test_release_channels.py` (5) and `test_release_sync.py` (16);
  - web `install.test.tsx` 14;
  - the generated scripts are clean with shellcheck 0.9.0 and 0.11, and the full installer ran under dash (Debian) and busybox ash (Alpine).

**End to end with real artifacts:** `e2e/installer.py`, **20/20 checks** on stack `openedr-uxinst`.
- **Artifacts:**
  - payload `payload-3.0.0-uxinst-aarch64.tar.gz` (6.9 MB, 20 files), signed by the agent's `release/sign.sh` with a throwaway key and accepted by `release/verify.sh`;
  - binaries: `sensor-agentd` from `openedr/sensor-agentd-e2e:6d152ee`; `sensor-installer`, `device_isolation` and `sensor-updater` built from agent 6d152ee with `cargo build --release --locked` in the `sensor-linux-dev` image.
- **Upload:** a tampered upload was refused ("sha256 mismatch: bin/sensor-agentd"); the signed payload was accepted; a duplicate got 409; readiness went from blocking to ready.
- **In a plain Debian 12 container (no systemd, no `--privileged`), through the console's exact command:**
  - preflight refused with exit 29;
  - GNU wget `--dry-run --root`: download, SHA-256, Ed25519 (openssl) and `sensor-installer --dry-run` ("20 arquivos verificados");
  - curl `--root` install: "20 arquivos instalados"; `sensor-installer verify` "20 arquivos íntegros"; credential 0600; no temp files left.
- **Generated configs, checked by the real binaries running as `sensor-spl`:**
  - `isolation.json`: `device_isolation --dry-run` produced the ruleset with `ip daddr <gateway> tcp dport 8443 accept`;
  - `agentd.json`: `sensor-agentd --dry-run` exit 0 (config, TLS, pins and keys OK);
  - `updater.json`: refused only for the missing anchors, then exit 0 with a test anchor.
- **TLS:** a wrong pin gave 90 and a missing CA gave 60, both before any script ran.
- **Real agent:** the real `sensor-agentd` enrolled with the script's single-use credential and appeared with the token's group `linux-servers` and tags. The link counted 3 downloads, the enrollment audit names the link, and the credential was refused on reuse (403).
- **nginx:** unknown, malformed, exhausted, revoked and unrouted paths all gave the same 404; 429 under a burst; no link secret or credential in the nginx, gateway or API logs.

**Defects the live run found, now fixed:**
- The one-liner swallowed exit codes.
- `trust/` was created 0700 under the script's umask, which the sensor-spl updater cannot read.
- The `packages` volume was root-owned, so the API (uid 10001) could not store releases. The existing update-package upload had the same failure.

How to run it:
```sh
E2E_PROJECT=openedr-uxinst E2E_AGENT_PORT=20380 E2E_CONSOLE_PORT=20743 E2E_EDGE_SUBNET=172.31.240.0/24 \
  OPENEDR_VERSION=uxinst E2E_WORK=$PWD/e2e/.work-installer e2e/run.sh up
echo 'OPENEDR_AGENT_RELEASE_PUBLIC_KEYS=["<release-key.pub.hex>"]' >> e2e/.work-installer/.env
COMPOSE_PROJECT_NAME=openedr-uxinst COMPOSE_ENV_FILES=e2e/.work-installer/.env \
  COMPOSE_FILE=deploy/docker-compose.yml:e2e/compose.e2e.yml OPENEDR_VERSION=uxinst docker compose up -d --no-build --wait api
docker build -t openedr/installer-host:uxinst e2e/installer-host
cd backend && uv run --frozen python ../e2e/installer.py --work ../e2e/.work-installer --project openedr-uxinst \
  --console https://127.0.0.1:20743 --agent https://127.0.0.1:20380 --payload <payload.tar.gz> \
  --release-key <release-key.pub.hex> --agent-image openedr/sensor-agentd-e2e:6d152ee --host-image openedr/installer-host:uxinst
```

## Onboarding file (deb/rpm packages, agent contract K4)

The agent's `openedr-agent` package (apt/dnf/zypper, from the signed SEGARK repositories) installs the agent
**inert** until `/etc/openedr-agent/onboarding.json` exists (root, mode 0600). With it, the package's maintainer
script runs `sensor-installer onboard --file`, which writes the same site files as the thin installer (CA, keyrings,
`agentd.json`, the host architecture's `updater.json`, `isolation.json`, `update-mode.json`) and installs with the
file's token, components and group. Contract: agent `docs/contratos/onboarding-arquivo.md`.

`POST /api/install/onboarding.json` (tenant admins; audited as `install.onboarding_download`, without the secret),
JSON body:

| Field | Default | Meaning |
|---|---|---|
| `group` | none | enrollment group of the new token (and the release ring of that group) |
| `update_mode` | `cloud` | `cloud`: the agent self-updates from this platform's catalog; `package`: self-update off, the version comes from apt/dnf (AV content still flows) |
| `expires_in_hours` | 72 | 1..168 (at most 7 days): lifetime of the token in the file |
| `max_uses` | **required** | 1..100000: maximum enrollments with the token (never unlimited) |

Every call mints a **new multi-use enrollment token** (`oet_…`, digest only in the database, named
`onboarding <date> UTC`), so it is a `POST`, its uses are bounded and it lives at most a week (security review
M4, 05/11/2026). The token is listed under Enrollment tokens (the response header `X-Enrollment-Token-Id` names
it) and is revoked there: hosts already enrolled stay, new ones are refused. The file is a secret: whoever has it enrolls hosts into
the tenant until the token expires or is revoked. It is built from the same site as the thin installer
(`install_script.build_site`) and the group's ring plan; `components` follows what the planned payloads ship
(`sensor` with `etc/rules.yaml`, `antimalware` with the engine config and keyring; `onaccess` and `isolation` always,
the host drops `isolation` when it cannot resolve the gateway). 409 `not_ready` when the site is not configured or
there is no active Linux release. Code: `openedr/onboarding.py`; tests: `tests/test_onboarding.py`.
