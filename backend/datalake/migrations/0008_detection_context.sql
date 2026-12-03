-- Detection context (agent contract docs/contratos/deteccao-contexto.md): the process that fired (actor), its
-- whole ancestry, the real/effective/login user and the object it acted on, snapshotted by the sensor's engine
-- when the detection happened. Every column is optional text, '' when the agent did not send it (older agents).
-- `process_guid` = `<kboot8>:<pid>:<start_ticks>` names one process across `detections` and `process_events`:
-- the process tree joins on it (children: `parent_guid = <guid>`) instead of guessing by pid + time.
-- `lineage` is the agent's JSON array ([0] = the process, [1] = its parent, ...), kept verbatim (≤ 16 KiB).

ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS process_guid String AFTER scan_type;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS parent_guid String AFTER process_guid;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS process_start String AFTER parent_guid;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS parent_cmdline String AFTER process_start;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS euid String AFTER parent_cmdline;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS euser String AFTER euid;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS gid String AFTER euser;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS loginuid String AFTER gid;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS login_user String AFTER loginuid;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS session_id String AFTER login_user;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS tty String AFTER session_id;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS lineage String AFTER tty;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS target_kind LowCardinality(String) AFTER lineage;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS target_path String AFTER target_kind;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS target_address String AFTER target_path;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS target_port String AFTER target_address;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS context_source LowCardinality(String) AFTER target_port;
ALTER TABLE {db}.ev_detection ADD INDEX IF NOT EXISTS idx_process_guid process_guid TYPE bloom_filter(0.01) GRANULARITY 1;

-- The views change in place (MODIFY QUERY, ClickHouse 24.3 of deploy/ and CI): DROP + CREATE would lose every row
-- `events` received between the two statements, and migrate() only backfills views that did not exist. An insert
-- already running keeps the old SELECT (its row arrives, the new columns ''), the next one uses the new SELECT;
-- re-running the statement is a no-op. Rows from before 0008 keep '' in the new columns (no rewrite of history).
ALTER TABLE {db}.mv_ev_detection MODIFY QUERY
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       columns['alert_id'] AS alert_id, columns['severity'] AS severity, columns['policy_id'] AS policy_id,
       columns['name'] AS name, arrayFilter(x -> x != '', splitByChar(',', columns['mitre'])) AS mitre,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrZero(columns['ppid']) AS ppid, columns['uid'] AS uid,
       columns['user'] AS user, columns['exe'] AS exe, columns['parent_exe'] AS parent_exe,
       columns['cmdline'] AS cmdline, columns['container_id'] AS container_id,
       if(columns['sha256'] != '', lower(columns['sha256']),
          lower(extract(columns['details'], 'sha256=([0-9A-Fa-f]{64})'))) AS sha256,
       columns['details'] AS details, columns['subject'] AS subject,
       columns['actions'] AS actions, columns['alert_group_id'] AS alert_group_id,
       columns['incident_id'] AS incident_id, columns['image_name'] AS image_name,
       columns['container_name'] AS container_name, columns['pod_name'] AS pod_name,
       columns['namespace'] AS namespace,
       multiIf(lower(columns['threat_source']) IN ('signature', 'heuristic'), 'rules',
               lower(columns['threat_source'])) AS threat_source,
       lower(columns['threat_type']) AS threat_type, columns['rule_id'] AS rule_id,
       columns['reputation_score'] AS reputation_score, columns['reputation_origin'] AS reputation_origin,
       columns['engine_generation'] AS engine_generation, columns['scan_type'] AS scan_type,
       columns['process_guid'] AS process_guid, columns['parent_guid'] AS parent_guid,
       columns['process_start'] AS process_start, columns['parent_cmdline'] AS parent_cmdline,
       columns['euid'] AS euid, columns['euser'] AS euser, columns['gid'] AS gid,
       columns['loginuid'] AS loginuid, columns['login_user'] AS login_user,
       columns['session_id'] AS session_id, columns['tty'] AS tty, columns['lineage'] AS lineage,
       lower(columns['target_kind']) AS target_kind, columns['target_path'] AS target_path,
       columns['target_address'] AS target_address, columns['target_port'] AS target_port,
       lower(columns['context_source']) AS context_source
FROM {db}.events WHERE feed = 'detections';

-- process_events: the exec's own guid and its parent's (children of a process: parent_guid = its guid), and the
-- effective uid when the agent sends it (4294967295 = unknown, like uid).
ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS process_guid String AFTER eid;
ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS parent_guid String AFTER process_guid;
ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS euid UInt32 DEFAULT 4294967295 AFTER parent_guid;
-- Windows rows of one process (same guid) are its start, its exit and its image loads; Linux rows are execs ('').
ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS action LowCardinality(String) AFTER euid;
ALTER TABLE {db}.ev_process ADD INDEX IF NOT EXISTS idx_process_guid process_guid TYPE bloom_filter(0.01) GRANULARITY 4;
ALTER TABLE {db}.ev_process ADD INDEX IF NOT EXISTS idx_parent_guid parent_guid TYPE bloom_filter(0.01) GRANULARITY 4;

ALTER TABLE {db}.mv_ev_process MODIFY QUERY
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrZero(columns['parent']) AS ppid,
       toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['path'] AS path, columns['cmdline'] AS cmdline, columns['eid'] AS eid,
       columns['process_guid'] AS process_guid, columns['parent_guid'] AS parent_guid,
       toUInt32OrDefault(columns['euid'], toUInt32(4294967295)) AS euid,
       lower(columns['action']) AS action
FROM {db}.events WHERE feed = 'process_events';
