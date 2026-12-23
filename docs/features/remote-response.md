# Remote response: process termination and file transfer

Agent contract: `docs/contratos/resposta-remota.md` in the agent repository (branch `fix/resposta-remota`).
Console: device page, tab **Resposta** ("Executar ação" and "Arquivos coletados").

## Kinds

| kind (`CORE`) | console sends | the platform adds | role |
|---|---|---|---|
| `KillProcess` | `{pid, startTime, bootId?, tree?, dryRun?}` | `operator` | responder |
| `DeleteFile` | `{path, sha256?, dryRun?}` | `operator` | responder |
| `UploadFile` | `{sourcePath, maxSizeBytes?, purpose?, expectedSha256?}` | `url`, `maxSizeBytes` | responder |
| `UploadFolder` | `{folderPath, maxSizeBytes?}` | `url`, `maxSizeBytes` | responder |
| `UploadSafestoreFile` | `{guid, authorizeExport: true, justification, maxSizeBytes?, purpose?}` | `url`, `maxSizeBytes` | responder |
| `CollectDiagnostics` | `{reason?, maxSizeBytes?}` | `url`, `maxSizeBytes` | responder |
| `DownloadFile` | `{stagedFileId, destinationPath}` | `url`, `sha256`, `sizeBytes`, `executable: false` | responder |

- **No second approver** (owner's decision, 01/11/2026, market practice). The gates are the responder role, the
  mandatory reason, the `dryRun` preview (on by default in the console for kill and delete), the agent's fixed
  protections and the audit on both sides (`action.create` here, `response-audit.jsonl` write-ahead on the host).
- Payload models (`backend/openedr/actions.py`) and the signer (`signer/src/response_payloads.rs`) restate the
  agent's `deny_unknown_fields` schemas and path rules: paths are normalized (`//`, `/./`; `..` refused) and
  compared by component; the agent's own directories (including `/var/lib/sensor-spl-root`), `/proc`, `/sys`,
  `/dev`, `/boot`, `/etc/shadow*` and SSH host keys are refused; `DeleteFile` needs `sha256` outside `/tmp`,
  `/var/tmp` and `/home` (always inside `.ssh`) and never touches a system root.
- `KillProcess` with `scope: "ai_instance"` is only created by the containment of an AI instance
  (`/api/ai/containments`, `openedr/ai_containment.py`), with a second approver. A host takes it when its agent announces
  `aiInstanceContainment`, on Linux and on Windows (instance `win:<pid>:<creation time>`, where the creation time goes as
  text in the API: it passes 2^53). Without the announcement: `ai_containment_agent_too_old`. The gateway lock, the
  hooks and the MCP gateway are Linux only (`unsupported_os`).
- The receipt counts more processes than it lists (256): `processes_total` and `confirmed` come from the agent's `total`
  (Linux) or `processesOmitted` (Windows), `spared` is a protected service left alive inside the tree, and
  `complete: false` means the tree was over the limit or never stopped growing. An order is `confirmed` only with every
  process confirmed and a complete tree; anything else that killed something is `partial`.
- `startTime` is field 22 of `/proc/<pid>/stat`: column `start_ticks` of the Live Query `processes` table, or
  `pid_start_ticks` of a `process_anomaly` row. A PID typed alone is refused by the agent.

## Sample purpose (SEGARK Labs phase 1, contract C1)

`segark-labs` `docs/contratos/fase1.md` C1. `UploadFile` and `UploadSafestoreFile` take the optional
`"purpose": "sample"`; `UploadFile` with a purpose also carries `"expectedSha256"` (64 lowercase hex), and the two
always go together. No other purpose exists, and no other kind takes it.

- With the purpose the agent applies its compiled sample limits whatever the platform says: type by the bytes (ELF,
  `sh`/`py`/`php`; PE is phase 5), at most 32 MiB (and `maxSizeBytes`), forbidden paths (the agent's directories,
  `/proc`, `/sys`, `/dev`, `/boot`, `/etc/shadow*`, `/etc/gshadow*`, `/etc/ssh/`, any `.ssh/`, `.gnupg/`, `.aws/`,
  `.kube/`, `.docker/config.json`, `.env`/`*.env`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`), 20 per rolling hour,
  and for `UploadFile` no symlink, a regular file and the SHA-256 of the bytes read equal to `expectedSha256`.
  Refusals come back in the `action_result`: `sample_type_refused`, `sample_path_refused`, `sample_rate_limited`,
  `sample_hash_mismatch`, `sample_too_large`.
- The platform sends the purpose only to a device that announces `<capabilities schema="1" sample_collect="true">`
  (stored in `device.status_snapshot.capabilities`; `sampleCollect` is read too): otherwise the API answers 400
  `sample_collect_unsupported`, because an older agent refuses the unknown field (`deny_unknown_fields`). The signer
  (`signer/src/response_payloads.rs`) signs only the exact C1 shape.
- Without the purpose nothing changes: the responder's manual collection keeps the rules above.
- The platform itself uses it for the automatic sample collection of the intel sharing (contract C2, actor
  `system:intel-auto`, audit `intel.auto_collect`): `docs/features/intel-sharing.md` §5.

## File collection (no object store in the deploy)

1. Creating an upload kind mints a single-use token (256 bits, only its SHA-256 is stored in `file_transfer`)
   and puts `https://<OPENEDR_PUBLIC_GATEWAY_URL>/files/<token>?Expires=<epoch>` into the signed payload. Validity
   `OPENEDR_FILE_TRANSFER_TTL_S` (default and maximum 900 s); size ceiling `OPENEDR_COLLECTED_FILE_MAX_BYTES`
   (default 64 MiB, the agent's own default). The URL is a credential: the API shows it as `[redacted]`.
2. The agent `PUT`s the body there (nginx `location ~ ^/files/<token>$`, 64 MiB, unbuffered). The
   first request spends the token whatever happens next; `Content-Length` is required and checked against the
   action's ceiling; the body is hashed and written to the `collected-files` volume (`/data/collected/<tenant>/<id>.bin`,
   0700 directory) with an atomic rename.
3. The agent's `action_result` reports the SHA-256 it sent; the console shows "SHA-256 conferido" when it matches
   the stored one.
4. `GET /api/collected-files?device_id=` (any role) lists them; `GET /api/collected-files/{id}/content`
   (responder) downloads as an attachment (`nosniff`, `no-store`), audited as `collected_file.download`.

Agent configuration: `tls.file_transfer_ca_bundle` must trust the gateway's CA; if `files.storage_hosts` is set
it must list the gateway as `host:port` (the agent now compares the port; `host` alone means 443).

## File delivery

The console uploads raw bytes to `POST /api/devices/{id}/staged-files?filename=...` before requesting
`DownloadFile`. A responder role, active device and platform capability are checked before reserving space.
The upload requires Content-Length, accepts at most 64 MiB and has a 120 second deadline. The server
calculates SHA-256 and size. It stores private bytes under `/data/collected/staging/<tenant>/<uuid>.bin`;
the display filename is never a storage path. API and gateway share this volume with write access.

Staging is bound to its tenant, device and requesting operator. A transaction claims it for one action;
the signer receives only the resolved wire payload. Unknown/hybrid fields are rejected. The agent
confirms the signed hash/size, refuses existing destinations and never executes the attachment.
Windows requires `capabilities.schema=1` and `responseV1=true`; its process startTime is a decimal FILETIME
string, and DeleteFile always requires SHA-256. Linux retains its existing full-payload API for integrations.

Delivery uses `GET /files/<token>?Expires=...`, with a separate, direction-bound, single-use token. The
first GET spends the token even when integrity checks fail. Collection tokens cannot download staged bytes;
delivery tokens cannot upload. Range/resume is rejected. Responses use attachment, nosniff and no-store.

Reservations and files expire after 15 minutes. The API maintenance loop reclaims final and interrupted
files every 30 seconds, in bounded batches, also before reserving more space. A PostgreSQL advisory lock
serializes quota changes: `OPENEDR_STAGED_FILE_TENANT_QUOTA_BYTES` defaults to 1 GiB (128 live entries),
and `OPENEDR_STAGED_FILE_TOTAL_QUOTA_BYTES` to 4 GiB. The API audits upload and action creation without
recording URL credentials or contents. A failed or expired delivery requires staging a new attachment.

Not done yet: retention/purge of collected files (back the volume up and prune it like `pg-data`),
multipart upload for files above the ceiling, and HA across hosts (the volume is local: with
`deploy/ha` on several hosts, put it on shared storage).
