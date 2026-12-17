# SEGARK EDR agent — telemetry feed contract (platform view)

The feeds, columns and encodings the platform accepts from the SEGARK agent. The agent is the
authority for this contract; the platform follows it (`docs/COMPATIBILITY.md` lists the verified agent
versions). Every value inside `columns` is a string.

## 1. Transport envelope

- **Endpoint and headers.** `POST {origin}/devices/{device_id}/feeds/scheduled_query` (the path is
  configurable on the agent). Headers: `X-Device-Id`, `X-Tenant-Id`, `Content-Type: application/json`,
  `Content-Encoding`, `X-Uncompressed-Length`, `X-Batch-Id`, `Authorization: Bearer`.
- **Compression.** zlib/deflate by default; zstd only when the server advertised it.
- **Body.** `{"batchId":u64,"items":[{"columns":{..},"query":str,"timestamp":u64}]}`. Column keys come
  out sorted, so the bytes of a batch are deterministic.
- **Batching.**
  - A batch holds up to 2000 items (configurable 1..5000) and about 2.9 MB, and is flushed at least every
    15 s by default.
  - A redelivery sends the same `batchId`. The platform dedupes on `(device_id, batchId)` and
    acknowledges a batch only after it is durably written.
  - `batchId` is monotonic per device across agent restarts. If the agent's local state is wiped, ids
    restart at 1.
- **Priority.** `detections`, `av_events`, `av_scans` and `action_result` are high priority; alert
  batches carry only high-priority feeds. Other batches can mix feeds.
- **Retention on the agent.** Undelivered batches are kept for up to 14 days, measured from the
  timestamp of the batch's last item.

## 2. Feed inventory

| feed (`query`) | origin | priority | row dedup key |
|---|---|---|---|
| `process_events` | kernel exec events | normal | `eid` |
| `file_events`, `network_connections`, `dns_events`, `account_events`, `security_policy_events`, `container_events` | kernel telemetry | normal | `eid` |
| `user_events` | log sources (utmp, wtmp, auth lines) | normal | `eid` |
| `syslog_events` | log sources (files, journal) | normal | `eid` |
| `detections` | rule engine, antimalware policies, active-response reports | high | `alert_id` |
| `av_events` | on-access quarantine, restore, process anomaly | high | `event_id` |
| `av_scans` | scheduled or ScanNow scans | high | `event_id` |
| `action_result` | remote actions, including LiveQuery | high | `command_id` / `action_id` |
| `<pack query name>` | scheduled SQL packs | normal | none (batch-level only) |

**Feeds that do not exist:**
- No `_invalid`, `heartbeat`, `inventory`, `software` or `quarantine` feed. Inventory and software arrive
  as pack feeds (§8). Quarantine arrives as `av_events` with kind `clean` or `restore`.
- Heartbeat and health go out as computerStatus XML to `/devices/{id}/status`, not as a feed. That XML
  carries `<sensorHealth/>`, `<logSources/>` and `<datafeed/>`.
- `incidents` is not emitted.

## 3. Global value encoding

- **E1 — event tables.**
  - Int is written as decimal text, Text as-is. NULL columns are left out of `columns`.
  - An empty string is still sent as `""`; for example `container_id` outside a container.
- **E2 — pack and LiveQuery cells.**
  - Every selected column is present: NULL → `""`, INTEGER → decimal, BLOB → lowercase hex.
  - DOUBLE: an integral value under 1e15 is written as `"N.0"`; otherwise the shortest float form.
  - Pack rows also get `_op`.
- **E3 — `detections`, `av_*`, `action_result`.** Every documented key is always present as a string,
  `""` when absent, and booleans are `"true"`/`"false"`.
- **Truncation.** Fields from the sensor are cut in characters and end with `…` (U+2026); the marker
  counts toward the limit. Log-source fields may be pre-truncated without a marker.
- **Redaction.** Values that look like secrets are replaced with `***`; repeated whitespace is collapsed
  to one space. Exact `sha256=`/`sha1=`/`md5=` hex tokens are kept.

## 4. Event-table feeds

`eid` format:
- Sensor rows: `<sensor_boot_id>:<seq>:<i>`, where `i` is the position in the sensor batch and may skip.
- Log-source rows: `<source>:<nonce hex>:<seq>:<i>`; `<source>` is one of `utmp:utmp`, `wtmp:wtmp`,
  `file:auth.log`, `journal`, …; the nonce is the agent's start time in unix seconds.
- `sensor_boot_id` identifies one run of the sensor process (hex).

Types: B = BIGINT, I = INTEGER, T = TEXT. Every value is sent as a string.

### 4.1 `process_events`

| col | value |
|---|---|
| `pid` | B |
| `path` | exec filename, ≤512 chars |
| `mode` | always `execve` |
| `cmdline` | argv, redacted, ≤1024 chars; the filename when there are no args. **Agents before the full-argv export** (agent PR `fix/fp-atualizacao-e-argv`) send only `argv[1]` from `sys_enter_execve` (e.g. `--root` for runc) plus a second row per exec whose `cmdline` is the interpreter/filename: the console flags such rows as "linha de comando incompleta" (`web/src/lib/telemetry.ts`) |
| `process_guid`, `parent_guid` | `<kboot8>:<pid>:<start_ticks>` (contract deteccao-contexto); empty when the agent could not read the process start (pidns handshake failed, boot id unreadable, process already gone). Without them the process tree falls back to pid/ppid + time and says so |
| `cwd` | not sent (NULL) |
| `gid`, `euid`, `egid` | B. Real gid and effective ids of the exec (agents with detailed processes, docs/features/processos-detalhados.md); older agents omit them and ClickHouse stores `4294967295` ("não informado" in the console) |
| `username`, `groupname` | T. Local account and group names of `uid` / `gid` (`/etc/passwd`, `/etc/group`); omitted when there is no local entry |
| `sha256` | T. 64 lowercase hex: the executed file's SHA-256, **only when the agent already had it in its hash cache** (the hash never delays the event; the first exec of a new binary usually comes without it). The platform drops a value that is not 64 hex digits |
| `uid` | B. `4294967295` is possible |
| `parent` | ppid |
| `time` | unix seconds, sensor wall clock at export |
| `eid` | see above |
| `syscall` | always `execve` |

Only exec events are emitted; process exit never becomes a row.

Windows agents send the same feed from ETW (`action` = `start` / `exit` / `image_load`), with `user` (DOMAIN\name), `user_sid`, `integrity`, `elevated`, `session_id` and, on start rows, `sha256` under the same cache rule. ClickHouse 0015 stores `username` (Linux `username` or Windows `user`), `groupname`, `gid`, `egid`, `user_sid`, `integrity` and `sha256` in `ev_process`, and the exec's `sha256` in the IOC index.

### 4.2 `file_events`

| col | value |
|---|---|
| `time` | unix seconds of the first event in the window |
| `pid` | B |
| `uid` | omitted when unknown |
| `executable` | process path, may be `""` |
| `action` | `open`, `append`, `modify`, `create`, `delete`, `rename`, `link`, `setattr` |
| `target_path` | absolute path |
| `dest_path` | destination for rename / hard link, else `""` |
| `count` | events merged in the window |
| `container_id` | hex ≤64 chars or `""` |
| `eid` | see above |
| `process_guid` | optional; not sent by any released agent. Read when present: the process that did it, same value as `process_events` (docs/features/historia-do-incidente.md) |

The monitored paths are set by the `data_collection` policy. There are no hashes in this feed.

### 4.3 `network_connections`

| col | value |
|---|---|
| `time` | unix seconds of the first event in the window |
| `pid`, `uid`, `executable` | as above |
| `direction` | `out` or `in` |
| `protocol` | `tcp` |
| `remote_address` | IP text, ≤45 chars |
| `remote_port`, `local_port` | I |
| `sni` | TLS ClientHello server name on the same socket, or `""` |
| `count` | events merged |
| `bytes_sent`, `bytes_received` | summed byte counters |
| `container_id`, `eid` | as above |
| `process_guid` | optional; not sent by any released agent. Read when present: the process that did it, same value as `process_events` (docs/features/historia-do-incidente.md) |

Rows are emitted when the connection closes. There is no local IP column.

### 4.4 `dns_events`

| col | value |
|---|---|
| `time`, `pid`, `uid`, `executable` | as above |
| `query` | lowercased, trailing dot removed |
| `query_type` | `A`, `NS`, `CNAME`, `SOA`, `PTR`, `MX`, `TXT`, `AAAA`, `SRV`, `SVCB`, `HTTPS`, `ANY`, the numeric code, or `?` |
| `resolver` | IP of the queried server |
| `count`, `container_id`, `eid` | as above |
| `process_guid` | optional; not sent by any released agent. Read when present: the process that did it, same value as `process_events` (docs/features/historia-do-incidente.md) |

The feed carries queries; there is no answer column.

### 4.5 `account_events`

| col | value |
|---|---|
| `time`, `pid`, `uid`, `executable` | as above |
| `entity` | `user` or `group` |
| `action` | `create` or `delete` |
| `name` | ≤64 chars |
| `eid` | see above |

### 4.6 `security_policy_events`

| col | value |
|---|---|
| `time`, `pid`, `uid`, `executable` | as above |
| `module` | `selinux` or `apparmor` |
| `action` | `enforce_on`, `enforce_off`, `enforce_write`, `profile_replace`, `profile_remove` |
| `detail` | currently always `""` |
| `eid` | see above |

### 4.7 `container_events`

| col | value |
|---|---|
| `time` | unix seconds |
| `container_id` | hex |
| `action` | `start`, `seen` or `stop` |
| `pid` | `0` on stop |
| `executable` | `""` on stop |
| `image` | ≤256 chars |
| `name` | ≤128 chars |
| `eid` | see above |
| `runtime` | `docker`, `containerd`, `cri-o`, `podman`, `cri`, `lxc` or `systemd-nspawn`; `""` when unknown (agents from 22/11/2026; absent before) |
| `pod` | Kubernetes pod name; `""` outside Kubernetes or unknown (agents from 22/11/2026) |
| `namespace` | Kubernetes namespace; `""` outside Kubernetes or unknown (agents from 22/11/2026) |

The backend reads the columns by name: an older agent's rows simply lack the last three (the fleet inventory then takes
pod and namespace from the container's detections and the runtime from the isolation status; docs/features/container-inventory.md).

Backend: `security_policy_events` → `ev_secpolicy`, `container_events` → `ev_container` (typed,
searchable with field filters); container executables go to the IOC index (`path`).

### 4.8 `user_events`

| col | value |
|---|---|
| `uid` | from `/etc/passwd`; `4294967295` when unknown |
| `pid` | session pid, syslog pid, or `0` |
| `message` | see below |
| `type` | audit code, see below |
| `path` | `/dev/<tty>` or `""` |
| `address` | remote host or IP |
| `terminal` | tty |
| `time` | unix seconds |
| `eid` | see above |

- **`message` formats:**
  - Sessions: `login|logout|boot|dead user=… tty=… host=… pid=…`.
  - Auth lines: `<label> user=… target=… src=… port=… method=…`.
- **`type` codes:**
  - From utmp/wtmp: 1112 login, 1113 logout, 1127 boot, 1106 dead.
  - From auth lines: 1112 login_ok / login_failed / invalid_user, 1105 session_opened, 1106
    session_closed, 1100 auth_failure / su_ok / su_failed / sudo_failed, 1123 sudo, 1115 user_added, 1116
    user_deleted, 1102 user_modified / group_changed, 1108 password_changed.
  - PAM session lines go to `syslog_events` only.
- Usernames that look like injected content become `<redacted-user>`.

### 4.9 `syslog_events`

| col | value |
|---|---|
| `time` | unix seconds |
| `datetime` | `YYYY-MM-DD HH:MM:SS` in UTC |
| `host` | ≤128 chars |
| `severity` | 0..7; `6` when there is no PRI |
| `facility` | RFC 5424 name, or inferred: `authpriv` for auth.log/secure, else `auth`, `cron`, `kern` or `user` |
| `tag` | ≤64 chars |
| `message` | redacted, ≤1024 chars |
| `eid` | see above |

Log timestamps without a time zone are read as local time. If both rsyslog and the journal are enabled,
the same line can appear twice.

### 4.10 Aggregation and policy

- **Aggregated tables.** `file_events`, `network_connections` and `dns_events` merge repeated events in
  a time window (policy-configurable, 1..300 s). A merged row keeps the first event's fields and `time`,
  increments `count` and sums the byte counters. There is no first_seen/last_seen column and no
  window-end time.
- **Local-only tables.** `data_collection.tables.<t>.datafeed:false` keeps one of the 7 sensor tables
  on the host. `user_events` and `syslog_events` are turned off only with `telemetry.datafeed:false`.

## 5. `detections`

`schema="1"`.

| col | meaning / encoding |
|---|---|
| `alert_id` | `<sensor_boot_id>-<seq>`; dedupe key |
| `schema` | `1` |
| `policy_id` | rule engine: `PROD-<policy name>`. Active response: `RESPONSE:<policy_id>`. ≤128 chars |
| `name` | policy name; for response: `Resposta ativa (<mode>): <rule>` |
| `severity` | `informational`, `low`, `medium`, `high`, `critical` or `unknown` |
| `mitre` | comma-separated ATT&CK technique ids only (no tactics); up to 16, ≤32 chars each |
| `mitre_primary` | first technique |
| `pid`, `ppid` | decimal. `ppid` is `0` for AV and response alerts |
| `uid` | real UID; `""` if the process is gone |
| `user` | name from `/etc/passwd`, or the uid as text; ≤64 chars |
| `exe` | process path (≤512). For AV alerts this is the detected **file** path |
| `parent_exe` | parent **basename** only, `unknown` when not resolved, `""` for AV |
| `cmdline` | command line read at alert time, redacted, ≤1024 chars |
| `container_id` | hex or `""` |
| `event_ts` | unix seconds, sensor wall clock at export |
| `received_ts` | unix seconds when the agent received it |
| `details` | rule engine: `<alertMessage>` or `<alertMessage> \| <trigger> <subject>`. AV: `detectionName=… avFileType=… avScanEventType=… avSeverity=1..5 bloqueado=… sha256=<hex\|-> id=<on-access id>`. Response: `acao=… modo=… mortos=[..] auditados=[..] recusados=[pid:reason(errno)] truncado=… cap_kill=…`. ≤512 chars, redacted |
| `subject` | path, host:port or args, or `""` |
| `actions` | comma-separated responseActions as **declared** in the rule: `alert`, `audit`, `associateWithIncident`, `kill`, `kill-parent-tree`; response alerts use `response:<off\|audit\|enforce\|other>`. Up to 8 |
| `sensor_boot_id`, `sensor_seq` | identify the message's origin |
| `alert_group_id` | 32 lowercase hex |
| `incident_id` | set when the alert joined an existing group (32 lowercase hex), else `""` |
| `batch_id` | 32 lowercase hex, or `""` |
| `batched_before` | number of alerts summarized in the previous window, or `""` |
| `sha256` | lowercase hex of the program, when available. Not filled for AV alerts: the backend takes the file hash from `details` (`sha256=<hex>`) into `ev_detection.sha256`, the IOC index and the alert summary |
| `image_name`, `container_name`, `pod_name`, `namespace` | container runtime metadata, else `""` |

- **AV alerts.** Antimalware forwarding policies produce detections with severity `informational`;
  process termination produces a `RESPONSE:` alert instead. The backend does not keep that
  `informational`: a detection whose `details` carries `detectionName=` takes its severity from
  `avSeverity` (2 low, 3 medium, 4 high, 5 critical; `high` when missing), its title from
  `detectionName` (plus "(não bloqueado)" when `bloqueado=false`) and its file hash from `sha256=`.
- **Origin columns:** `threat_source`, `threat_type`, `rule_id`, `reputation_score`,
  `reputation_origin`, `engine_generation`, `scan_type`, sent only when set by agents that support
  cloud reputation. The platform accepts them on `detections` and `av_events`, stores them in
  `ev_detection`/`ev_av` (ClickHouse 0006; the engine's `signature`/`heuristic` become `rules`) and in
  the alert summary. Silent detections arrive as `av_events` kind `silent_detection` (result `silent`
  or `voided`) and never become alerts; neither do the behavioural engine's shadow-mode observations
  (`av_events` kind `behavior_observation`, `threat_source=behavioral`: regra, gravidade, confiança, ATT&CK,
  `detection_id` e a cadeia `behavior_chain`, ClickHouse 0012, `docs/features/motor-comportamental.md`);
  `reputation_circuit_open` (result `circuit_open`) becomes a
  medium alert; a detect-only detection carries `detectOnly=true` in `details`
  (`docs/features/reputation.md`).

### 5.1 ATT&CK ids: a fleet on two versions

The platform speaks **ATT&CK Enterprise v20.1**. v19 split Defense Evasion into Stealth (`TA0005`, same id) and
Defense Impairment (`TA0112`) and revoked techniques the agents cited until then: `T1562`, `T1562.001` and
`T1562.006` became `T1685` (Disable or Modify Tools), `T1562.002` `T1685.001`, `T1562.012` `T1685.004`, `T1070.001`
`T1685.005`, `T1070.002` `T1685.006`, `T1562.004` `T1686` (Disable or Modify System Firewall; `T1686.003` is the
Windows host firewall), `T1562.003` `T1690`, and so on. While the fleet moves, agents on v18.1 and on v20.1 send the
same attack under two ids. The contract does not change: `mitre`/`mitre_primary` carry whatever ATT&CK the agent
speaks.

* **Normalized where the platform aggregates** (`backend/openedr/attack.py`): the alert's `mitre` (the queue's
  `mitre` filter and facet, the dashboard's top techniques, the SIEM export, the alerts of a case) holds the v20.1 id
  of each technique: a revoked id becomes its successor, repeats fold (`T1562` and `T1562.001` are one `T1685`), any
  other value stays as it came (an active id, an id the table does not know). The `mitre` filter of `/api/alerts`
  accepts either id. Migration 0075 did the same to the alerts stored before.
* **Kept as received** (evidence): the data lake (`events`, `ev_detection.mitre`, `ev_av.mitre`/`mitre_primary`/
  `mitre_tactics`) is never rewritten; the alert keeps the agent's columns in `raw` and, when normalization changed
  anything, the list as sent in `summary.mitre_received`. A Data Lake search on `ev_detection.mitre` or
  `ev_av.mitre_primary` (`eq`, `neq`, `in`) matches every id of the technique, so `T1685` also finds an older agent's
  `T1562.001`. Hunting SQL reads the stored values (ask for both ids there). The console shows the v20.1 id with
  its name and, in the tooltip, the id received (`web/src/lib/mitre.ts`).
* **The platform's own alerts** about the agent stopped, silenced or tampered with (`SENSOR-SILENCED`,
  `SENSOR-STOPPING`/`DOWN`, `SENSOR-TAMPER-*`, self-heal, restart failures) cite `T1685`, formerly `T1562.001`.
* **The table** (`backend/openedr/data/attack_enterprise.json`) is generated from MITRE's official STIX bundles
  (`mitre-attack/attack-stix-data`, `enterprise-attack-20.1.json` and the base `18.1`) by
  `scripts/attack/build_attack_table.py`, never by hand: the tactics, the 706 active techniques with their official
  names, and the 17 techniques active in v18.1 and revoked in v20.1 with their successors (`revoked-by`).
* **Deploy order: the platform before the agents** that emit v20.1. This platform reads both versions; an older one
  would store a v20.1 agent's `T1685` next to the `T1562.001` of the others, as two techniques.

## 6. Antimalware feeds

### 6.1 `av_events` (schema `1`)

| col | value |
|---|---|
| `event_id` | `<sensor_boot_id>-<seq>` |
| `schema` | `1` |
| `kind` | `clean` (quarantine), `restore` or `process_anomaly` |
| `correlation_id` | on-access detection id (it also appears as `id=` in `detections.details`) |
| `quarantine_id` | vault GUID; `""` for process_anomaly |
| `threat_name` | ≤128 chars |
| `threat_type` | `virus`, `trojan`, `worm`, `hacktool`, `webshell`, `script`, `ransomware`, `miner`, `rootkit`, `exploit`, `pua`, `test`, `malware`, `heuristic`; for anomalies `fileless`, `packed` or `anomaly`; or `""` |
| `path` | ≤512 chars; `/memfd:<name> (deleted)` for anomalies |
| `sha256` | hex or `""` |
| `succeeded` | `true` / `false` |
| `result` | `quarantined`, `restored`, `already_present`, `reported`, or a vault error: `not_found`, `decryption_failed`, `integrity_failed`, `key_failed`, `io_failed`, `encryption_failed`, `wrong_key`, `unsupported_format`, `unsafe_path`, `target_exists`, `too_large`, `not_regular_file`, `insecure_key_file`, `file_changed`, `invalid_input` |
| `trigger` | `on_access`, `rescan_content`, `rescan_allowlist`, `action` or `process_inspection` |
| `event_ts`, `received_ts` | unix seconds |
| `sensor_boot_id`, `sensor_seq` | message origin |
| `pid`, `pid_start_ticks`, `findings`, `severity` | **only** for `process_anomaly`. `pid_start_ticks` is field 22 of `/proc/<pid>/stat` (clock ticks since boot). `findings` is comma-separated, most severe first. `severity` is `low`, `medium` or `high` |

### 6.2 `av_scans`

| col | value |
|---|---|
| `event_id`, `schema` | as above |
| `kind` | `scan_start` or `scan_complete` |
| `scan_id`, `scan_name` | `scan_id` is the same at start, resume and end |
| `trigger` | `scheduled` or `scan_now` |
| `correlation_id` | ScanNow action id, or `""` |
| `resumed` | `true` / `false` |
| `files_scanned`, `threats`, `errors`, `duration_s` | decimal counts; duration in seconds |
| `result` | `running` (start only), `completed`, `aborted` or `interrupted` |
| `event_ts`, `received_ts`, `sensor_boot_id`, `sensor_seq` | as above |

## 7. `action_result` and LiveQuery

`action_result` columns:

| col | value |
|---|---|
| `command_id` | backend command id |
| `action_id` | ≤128 chars; `""` if the envelope could not be parsed |
| `status` | `success`, `failed`, `timed_out`, `cancelled` or `rejected` |
| `reason` | for rejections: `unsupported_version`, `malformed`, `clock_unavailable`, `unknown_key`, `revoked_key`, `bad_signature`, `wrong_tenant`, `wrong_device`, `expired`, `not_yet_valid`, `ttl_too_long`, `timeout_too_long`, `replay`, `replay_store_full`, `replay_store_failure`, `state_reset`, `too_many_in_flight`, `already_in_flight`, `unknown_kind`, `app_id_mismatch`, `invalid_payload`, `unavailable`, `disabled`, `not_authorized` |
| `message` | redacted |
| `started_at`, `finished_at` | unix seconds |
| `from_cache` | `true` / `false` |
| `data` | the result serialized as a **JSON string**, or `""` when absent or larger than 128 KiB |
| `data_truncated` | `true` / `false` |

The item `timestamp` is `finished_at`.

**LiveQuery `data`:**

```json
{"type":"sensor.response.liveQuery","queryMeta":{"queryId":..,"rowCount":N},"columns":[{"name":..,"type":"INTEGER|DOUBLE|BLOB|TEXT"}],"rows":[["str",..]]}
```

- Cells are strings encoded as in E2.
- The query is capped at 10,000 rows, 8 MiB and 30 s. It fails rather than returning partial results.
- Results whose JSON exceeds 128 KiB arrive as `data=""` with `data_truncated="true"`.

**Other action `data` shapes:**
- UploadFile: `{sourcePath, sha256, bytes}`
- DownloadFile: `{destinationPath, sha256, bytes, mode}`
- Isolation: `{isolated}`
- LiveTerminal: `{sessionId}`
- UploadSafestoreFile: `{guid, sha256, bytes}`
- UploadFolder: folder report + `folderPath`
- RunCommands: `{results:[..]}`

AV actions:
- ScanNow: `{scanId}`
- ThreatClear: `{cleared}`
- QuarantineRestore: `{quarantineId, path, result, ownerRestored}`
- QuarantineDelete: `{quarantineId}`

## 8. Scheduled pack feeds

**Semantics:**
- **Feed name.** `query` is the bare query name, without the pack prefix.
- **Item timestamp.** The runner's wall clock after the query completes.
- **`_op` column:**
  - `snapshot` for snapshot packs, and on the first run of a differential pack.
  - `added` and `removed` on later differential runs. Packs with `removed:false` ("find" mode) emit
    `added` only.
- **Restart behaviour.** The first run after an agent restart re-emits a full snapshot.
- **Limits.** 20,000 rows per run. Hitting an engine limit is an error and nothing is emitted for that
  run.
- **Origin of the default pack.** The agent ships a default pack (110 queries; the platform's copy is
  `backend/openedr/data/agent_default_pack.json`). It can be replaced by a local pack configuration
  (≤32 packs, names `[A-Za-z0-9_.-]{1,64}`, SQL ≤4096 bytes) or by a signed TelemetryPack policy chunk
  (≤256 queries, names must be unique). **Feed names are therefore open-ended.**
- **Package feeds.** `inv_packages_with_install_time` and `inv_packages_without_install_time` have mutually
  exclusive discovery conditions (whether the catalog has `deb_package_install_times`): one of the two runs.
- **Renamed queries (agent repository `segark-edr-agent`).** The agent rewrote the 14 queries it had taken from a
  reference pack and renamed them (agent `docs/MIGRATION.md` §3), so their feed names changed. An agent built
  before that (old repository `Linux-Agent`, archived) running its own embedded pack still emits the former
  feeds, listed in "Former names" below. A policy that names a former query is read as the current one
  (`openedr/policy/pack.py`, migration 0052).

Below, "cols" lists the output columns of each default query. Every row also carries `_op`. Mode is
find, diff or snapshot (find unless noted).

### Renamed queries (former reference queries)

- `net_arp_neighbors`: interface, address, mac, permanent. Layer-2 neighbours (resolved entries only).
- `persist_browser_extensions` (every 4 h): browser_type, uid, username, profile, identifier, name, version, author, permissions, update_url, path.
- `inv_deb_packages`: name, version, revision, arch, source, status.
- `comp_disk_encryption_status`: device, uuid, encrypted, encryption_type, encryption_status.
- `net_tcp_listeners_non_loopback`: address, port, family, pid, name, path, uid. TCP only, loopback left out.
- `net_interface_addresses`: interface, mac, type, mtu, address, mask, broadcast. No traffic counters.
- `net_process_remote_connections` (every 30 s): pid, name, path, cmdline (first 512 chars), parent, protocol, local_address, remote_address, remote_port.
- `inv_rpm_packages`: name, version, release, epoch, arch, vendor, install_time.
- `priv_local_accounts`: username, uid, gid, type, shell, directory, description.
- `priv_authentication_events` (every 10 min): time, outcome (`succeeded`/`failed`/`other`), username, euid, euid_username, source_address, source_port, tag, message.
- `inv_packages_with_install_time` / `inv_packages_without_install_time`: name, version (rpm as version-release), arch, manager (`deb`/`rpm`), install_time.
- `exec_process_start_events` (every 5 min): time, pid, parent, process_guid, parent_guid, path, parent_path, cmdline (first 512 chars), cwd, uid, username, gid, groupname, euid, egid, sha256. Process feed over `process_events`, joined with `users`, `groups` and `hash` (the hash of the file at query time).
- `priv_login_session_events`: time, type, uid, pid, terminal, address, path, message (scheduler sessions left out).

Former names (feeds of an agent that still runs the old embedded pack; ids `schedule/*` and four other
prefixes): `arp_cache` → `net_arp_neighbors`, `chrome_extensions` → `persist_browser_extensions`, `deb_packages` →
`inv_deb_packages`, `disk_encryption_linux` → `comp_disk_encryption_status`, `listening_ports` →
`net_tcp_listeners_non_loopback`, `network_interfaces` → `net_interface_addresses`, `open_sockets` →
`net_process_remote_connections`, `rpm_packages` → `inv_rpm_packages`, `user_accounts` → `priv_local_accounts`,
`authentication_activity_linux` → `priv_authentication_events`, `linux_packages` (two queries) →
`inv_packages_with_install_time` / `inv_packages_without_install_time`, `running_processes_linux_events` →
`exec_process_start_events` (its `openedr_pid`, `parent_openedr_pid` and `parent_name` are gone; use `process_guid`,
`parent_guid` and `parent_path`), `user_events_linux` → `priv_login_session_events`.

### Persistence

- `persist_cron_jobs_inventory` (diff): source_type, path, schedule, command, username, file_uid, file_mtime.
- `persist_cron_suspicious_commands`: source_type, path, line_no, schedule, command, username, suspicious.
- `persist_cron_files_insecure_permissions`: source_type, path, file_mode, file_uid.
- `persist_at_jobs` (diff): path, file_uid, file_mode, file_mtime, suspicious.
- `persist_systemd_timers_inventory` (diff): id, unit, scope, username, on_calendar, on_boot_sec, on_startup_sec, on_unit_active_sec, unit_file_state, fragment_path.
- `persist_systemd_timers_unusual_exec`: id, scope, username, on_calendar, directive, command, suspicious.
- `persist_systemd_services_unusual_exec`: unit, scope, username, directive, command, service_user, dropin, fragment_path, suspicious.
- `persist_systemd_dropin_exec_overrides` (diff): unit, scope, username, directive, command, fragment_path, mtime.
- `persist_systemd_user_scope_units` (diff): unit, username, directive, command, wanted_by, fragment_path.
- `persist_boot_scripts` (diff), `persist_modprobe_config_files`, `persist_udev_rules_files`, `persist_pam_config_files`, `persist_boot_hooks`: subtype, path, size, mode, owner_uid, mtime, sha256, suspicious.
- `persist_shell_startup_files`, `persist_python_startup_hooks`: subtype, path, username, size, mtime, sha256, suspicious.
- `persist_startup_files_suspicious_content`: category, subtype, path, username, suspicious, mtime, sha256.
- `persist_ld_so_preload_entries`: line_no, path, present, kind, mode, uid, mtime, unusual_dir, sha256.
- `persist_ld_so_conf_unusual_dirs`: line_no, path, present, mode, uid, world_writable, unusual_dir.
- `persist_authorized_keys_inventory` (diff): uid, username, algorithm, key, comment, key_file, options.
- `persist_authorized_keys_forced_options`: uid, algorithm, comment, key_file, options.
- `persist_authorized_keys_privileged_accounts`: uid, username, shell, algorithm, comment, key_file.
- `persist_sudoers_d_dropins`: source, line_no, users, hosts, runas, tags, commands, nopasswd, file_mode, file_uid.
- `persist_kernel_modules_loaded`: name, size.
- `persist_pam_module_binaries`: path, directory, sha256.
- `persist_xdg_autostart_entries`: name, path, args, source, status, username.
- `persist_package_hooks_and_repos`: subtype, path, size, mtime, sha256, suspicious.

### Execution

- Process columns `pid`, `name`, `path`, `cmdline`, `uid`, `parent` (+ `start_time`): `exec_deleted_binary_processes`, `exec_memfd_executable_processes`, `exec_run_from_temp_dirs`, `exec_kernel_thread_masquerade`, `exec_interpreter_inline_code`, `exec_cryptominer_indicators`, `exec_root_process_unusual_path`.
- `exec_shell_spawned_by_network_service`: pid, name, cmdline, uid, parent_pid, parent_name, parent_path.
- `exec_interactive_shell_without_tty`: + session.
- `exec_reverse_shell_command_lines`, `exec_download_decode_execute`: pid, name, cmdline, uid, parent.

### Network

- `net_listening_ports_inventory` (diff): port, protocol, family, address, name, path, uid.
- `net_listening_nonstandard_ports`: port, address, name, path, uid.
- `net_exposed_sensitive_services`: port, protocol, address, name, path, exposure.
- `net_established_external_connections`, `net_established_unusual_remote_ports`, `net_tor_irc_proxy_ports`: name, path, uid, remote_address, remote_port.
- `net_sockets_from_shells_and_tools`: + cmdline, state.
- `net_sockets_from_temp_or_deleted_binaries`: + state, listen_port.
- `net_dns_resolver_changes`: type, address, options, unlisted_public.
- `net_hosts_file_entries`: address, hostnames, is_override.
- `net_arp_duplicate_mac`: mac, interface, address_count, addresses.
- `net_gateway_arp_binding`: gateway, interface, mac.
- `net_promiscuous_and_tunnel_interfaces`: interface, mac, mtu, reason.
- `net_default_and_host_routes`: destination, netmask, gateway, interface.

### Privilege

- `priv_uid0_extra_accounts`: uid, gid, username, directory, shell.
- `priv_unexpected_login_accounts`: uid, username, directory, shell, reason.
- `priv_empty_or_weak_password_hashes`: username, status, hash_algorithm, last_change, max_days.
- `priv_sudo_nopasswd_or_unrestricted`: source, line_no, users, hosts, runas, tags, commands, nopasswd, all_commands.
- `priv_privileged_group_members`: groupname, gid, member, source, risk.
- `priv_suid_sgid_binaries`: path, username, groupname, permissions.
- `priv_suid_sgid_risky_binaries`: + reason.
- `priv_file_capabilities`: path, permitted_names, effective_flag, dangerous.
- `priv_unprivileged_processes_with_capabilities`: pid, name, uid, euid, cap_effective_names, no_new_privs, seccomp, cmdline.
- `priv_ssh_key_exposure`: username, path, kind, key_type, encrypted, mode, reason.
- `priv_remote_login_history`: username, tty, host, time.
- `priv_remote_login_history_full`: the same, as a daily snapshot (the whole wtmp/wtmpdb history).

### Defense evasion

The default pack also has `evasion_*` queries. Their feeds follow the semantics above; the console's
Live Discover library (`docs/features/live-discover.md`) shows each query's columns.

### Inventory

- `inv_os_kernel_identity` (snapshot): name, version, major, minor, platform, codename, arch, kernel_version, kernel_cmdline.
- `inv_hardware_summary` (snapshot): hostname, uuid, cpu_brand, cpu_logical_cores, physical_memory, hardware_vendor, hardware_model, board_vendor, board_model, cpu_architecture, cpu_entries, memory_total, swap_total.
- `inv_block_devices`: name, parent, kind, size_bytes, removable, rotational, vendor, model.
- `inv_mount_changes`: device, path, type, flags.
- `inv_usb_and_pci_devices`: bus, slot, vendor_id, product_id, vendor_name, product_name.
- `inv_critical_binary_hashes`: path, sha256.
- `inv_recently_installed_packages`: name, version, arch, installed_at.

### Compliance

- `comp_sshd_auth_policy`, `comp_sshd_dangerous_options`: source, line_no, keyword, value, match_block.
- `comp_sshd_weak_crypto`: source, line_no, keyword, value.
- `comp_sshd_effective_config`: keyword, value, match_block.
- `comp_sensitive_file_permissions`: path, kind, mode, max_mode, uid, gid, too_permissive, owner_not_root, world_writable, is_symlink, link_target.
- `comp_mandatory_access_control`: mac, setting, value, source.
- `comp_password_aging_policy`: username, max_days, last_change.
- `comp_sysctl_hardening_gaps`: name, value.
- `comp_kernel_boot_and_handler_tampering`: check_name, detail.
- `comp_tmp_mounts_without_noexec`: device, path, type, flags.
- `comp_logging_and_audit_daemons`: finding (`no_logging_daemon` or `no_auditd`).
- `comp_shell_history_exposure`: username, history_file, path, mode, size.

### Containers

- `cont_runtime_sockets_exposure`: path, mode, uid, gid, world_writable, group_writable.
- `cont_runtime_api_ports_listening`: port, address, name, path.
- `cont_container_inventory`: container_runtime, container_id.
- `cont_namespace_divergent_processes` (snapshot): name, container_runtime, mnt_namespace, pid_namespace, process_count.
- `cont_weak_isolation_and_host_namespaces`: pid, name, container_runtime, container_id, host_pid_namespace, host_net_namespace, cap_full, seccomp, no_new_privs.

### Virtual tables

The agent's SQL engine exposes these tables to packs and LiveQuery (plus SQLite's `json_each` and
`json_tree`). Types: T = TEXT, I = INTEGER, B = BIGINT, D = DOUBLE.

- **Processes**
  - processes: pid B, name, path, cmdline, state, cwd, root, uid/gid/euid/egid/suid/sgid B, on_disk I, resident_size, total_size, user_time, system_time, disk_bytes_read, disk_bytes_written, start_time B (unix seconds), parent, pgroup, threads I, nice I, ppid, path_source, path_deleted I.
  - process_envs: pid, key, value.
  - process_memory_map: pid, start, end, permissions, offset, device, inode, path, pseudo.
  - process_open_sockets: pid, fd, socket, family I, protocol I (6/17), local_address, remote_address, local_port I, remote_port I, path, state, net_namespace.
  - open_sockets: the same + uid.
  - listening_ports: pid, port, protocol, family, address, fd, socket, path, net_namespace.
- **System**
  - os_version: name, version, major, minor, patch, build, platform, platform_like, codename, arch, kernel_version.
  - system_info: hostname, uuid, cpu_type, cpu_subtype, cpu_brand, cpu_physical_cores, cpu_logical_cores, cpu_microcode, physical_memory, hardware_vendor, hardware_model, hardware_version, hardware_serial, board_vendor, board_model, computer_name, local_hostname.
  - uptime: days, hours, minutes, seconds, total_seconds.
  - kernel_info: version, arguments, path, device.
  - kernel_modules: name, size, used_by, status, address.
  - mounts: device, device_alias, path, type, blocks_size, blocks, blocks_free, blocks_available, inodes, inodes_free, flags.
- **Disk**: disk_encryption: name, uuid, encrypted, type, encryption_status.
- **Users**
  - users: uid, gid, uid_signed, gid_signed, username, description, directory, shell, uuid, type.
  - groups: gid, gid_signed, groupname.
  - logged_in_users: type, user, tty, host, time, pid.
  - last: username, tty, pid, type, type_name, time, host.
  - authorized_keys: uid, algorithm, key, options, comment, key_file.
  - known_hosts: uid, key, key_file.
- **Network**
  - interface_details: interface, mac, type, mtu, metric, flags, ipackets, opackets, ibytes, obytes, ierrors, oerrors, idrops, odrops, collisions, last_change, link_speed, pci_slot.
  - interface_addresses: interface, address, mask, broadcast, point_to_point, type.
  - routes: destination, netmask, gateway, source, flags, interface, mtu, metric, type, hopcount.
  - arp_cache: address, mac, interface, permanent.
  - etc_hosts: address, hostnames.
  - dns_resolvers: id, type, address, netmask, options.
- **Packages**
  - deb_packages: name, version, source, size, arch, revision, status, maintainer, section, priority, admindir.
  - deb_package_install_times: package, arch, time.
  - rpm_packages: name, version, release, source, size, sha1, arch, epoch, install_time, vendor, package_group.
- **Persistence**
  - crontab: event, minute, hour, day_of_month, month, day_of_week, command, path, username.
  - systemd_units: id, description, load_state, active_state, sub_state, unit_file_state, fragment_path, source_path, user.
  - startup_items: name, path, args, type, source, status, username.
  - suid_bin: path, username, groupname, permissions.
  - suid_binaries: path, username, permissions, uid, gid.
- **Files** (need `path=` or `directory=` within allowed prefixes)
  - file: path, directory, filename, inode, uid, gid, mode, device, size, block_size, atime, mtime, ctime, btime, hard_links, symlink, type.
  - grep: path, filepath, pattern, line.
  - hash: path, directory, md5, sha1, sha256.
- **Applications**: chrome_extensions: browser_type, uid, name, profile, profile_path, identifier, version, description, default_locale, update_url, author, permissions, path.
- **Security**
  - sudoers: source, line_no, kind, users, hosts, runas, tags, commands, nopasswd, all_commands, file_mode, file_uid, file_world_writable.
  - sshd_config: source, line_no, keyword, value, match_block, effective.
  - shadow_status: username, status, hash_algorithm, last_change, min_days, max_days, warn_days, inactive_days, expire_days.
  - group_members: groupname, gid, member, source.
  - selinux_settings: key, value, source.
  - apparmor_profiles: name, mode, source.
  - ssh_key_files: username, uid, path, kind, key_type, encrypted, mode, owner_uid, size, mtime, too_permissive, is_symlink.
  - sensitive_files: path, kind, mode, max_mode, uid, gid, too_permissive, owner_not_root, world_writable, group_writable, size, mtime, is_symlink, link_target.
- **Host information**
  - sysctl: name, current_value, subsystem.
  - cpu_info: processor, architecture, vendor, model_name, cpu_family, model, stepping, mhz D, cache_size, physical_id, core_id, implementer, part, bogomips D, features.
  - memory_info: memory_total, memory_free, memory_available, buffers, cached, swap_cached, active, inactive, swap_total, swap_free, dirty, shmem, slab, hugepages_total.
  - block_devices: name, parent, kind, size_bytes, removable, read_only, rotational, vendor, model, major_minor.
  - usb_devices: bus_device, vendor_id, product_id, manufacturer, product, serial, device_class, usb_version, speed_mbps, busnum, devnum, removable, authorized.
  - pci_devices: pci_slot, vendor_id, device_id, class, subsystem_vendor_id, subsystem_device_id, revision, driver.
  - sysfs_modules: name, initstate, refcnt, taint, in_proc_modules.
- **Runtime**
  - process_namespaces: pid, name, mnt/pid/net/user/uts/ipc/cgroup_namespace, cgroup_path, container_runtime, container_id.
  - process_security: pid, name, uid, euid, session, tty_nr, has_tty, kernel_thread, no_new_privs, seccomp, cap_inheritable, cap_permitted, cap_effective, cap_bounding, cap_ambient, cap_effective_count, cap_full, cap_effective_names.
  - file_capabilities: path, permitted, inheritable, effective_flag, permitted_names, dangerous.
  - unix_listeners: inode, path, is_abstract, socket_type, mode, uid, gid, world_writable, group_writable, runtime_socket.
- **Host persistence**
  - cron_jobs: source_type, path, line_no, schedule, command, username, file_mode, file_uid, file_mtime, world_writable, suspicious.
  - systemd_timers: id, unit, scope, username, on_calendar, on_boot_sec, on_startup_sec, on_active_sec, on_unit_active_sec, persistent, unit_file_state, fragment_path, mtime.
  - systemd_service_exec: unit, scope, username, directive, command, exec_path, exec_unusual_path, service_user, wanted_by, dropin, fragment_path, mtime, suspicious.
  - shell_history: username, uid, history_file, path, size, mtime, mode, is_symlink, link_target, is_dev_null, is_empty, world_readable.
  - ld_so_preload: source, line_no, path, present, kind, size, mode, uid, mtime, world_writable, unusual_dir, sha256.
  - persistence_files: category, subtype, path, username, size, mtime, ctime, mode, owner_uid, world_writable, is_symlink, link_target, sha256, suspicious.
  - log_files: path, name, size, mtime, age_secs, mode, uid, is_symlink, link_target, is_dev_null, is_empty, world_writable, critical.
- **Meta**: pragma_table_info: cid, name, type, notnull, dflt_value, pk; hidden columns arg, schema.
- **Event tables**: the 9 tables of §4.

## 9. Timestamp semantics

| feed | item `timestamp` | time columns inside the row |
|---|---|---|
| process_events | sensor export time, equal to `time` | `time` |
| file / network / dns | first event of the window | `time` |
| account / security_policy / container | when the sensor processed the event | `time` |
| user_events / syslog_events | log or utmp record time | `time`; syslog also has `datetime` (UTC) |
| detections | `event_ts` | `event_ts`, `received_ts` |
| av_events / av_scans | the event's own timestamp | `event_ts`, `received_ts` |
| action_result | `finished_at` | `started_at`, `finished_at` |
| packs | when the run finished | columns chosen by the query (`time`, `mtime`, `start_time`, `installed_at`, …) |

The datafeed uses the event time, not the time the agent saw the row.

## 10. Identity and linkage cheat-sheet

- **Process instance.**
  - Event tables: `pid` + `time` (`eid` is unique per row).
  - Packs: `exec_process_start_events.process_guid` (and `parent_guid` for the parent). Agents that still run
    the former pack emit `running_processes_linux_events.openedr_pid = "pid:time"` (and, before the agent's
    rename to OpenEDR, the same value under that column's former name). Packs reading `processes` can use
    `pid` + `start_time`.
  - `av_events` `process_anomaly` has `pid` + `pid_start_ticks`.
  - detections: `pid` only.
  - No host boot id appears anywhere.
- **Parent.** `process_events.parent`, `detections.ppid` (+ basename in `parent_exe`), and
  `parent_openedr_pid` in the pack. The parent lookup is ambiguous when a pid is reused.
- **User.** Numeric `uid` everywhere; names only in `detections.user` and in packs that join `users`.
- **File.** `file_events.target_path` / `dest_path`; `av_events.path`; `detections.exe` (and `subject`
  for file rules).
- **Hashes.**
  - `detections.sha256`: the program, lowercase hex.
  - `av_events.sha256`: the file.
  - AV file hash inside `detections.details` as `sha256=`.
  - Pack `hash` table: md5, sha1, sha256.
  - No md5 anywhere else.
- **Network.** `network_connections`: `direction`, `protocol=tcp`, `remote_address`, `remote_port`,
  `local_port`, `sni`, byte counters. No local IP.
- **DNS.** `query`, `query_type`, `resolver`. No answers.

## 11. Size limits

- **Sensor fields:** cmdline 1024 characters; exe/path 512; details/subject 512; name/policy_id 128;
  user 64; message 1024; image 256; container_name 128; pod 253; namespace 63; sni 255; query 255;
  qtype 16; remote_ip / resolver 45. mitre ≤16 entries of ≤32 chars; actions ≤8 entries of ≤32 chars.
  Marker `…`, redaction `***`.
- **Response reports:** ≤128 pids per list.
- **Log sources:** lines ≤4096 bytes; journal message ≤2048 characters before redaction.
- **Queue:** item ≤2.9 MB estimated; batch ≤2000 items / 2.9 MB; compressed batch ≤64 MiB.
- **action_result data:** ≤128 KiB, otherwise dropped with `data_truncated=true`.
- **Packs:** 20,000 rows per run.
- **LiveQuery action:** 10,000 rows / 8 MiB / 30 s.
- **Feed name** from config or policy: `[A-Za-z0-9_.-]{1,64}`.
- **No limit on column count**, other than the item byte budget.
