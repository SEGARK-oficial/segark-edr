-- RansomGuard (agent contract docs/contratos/ransomguard.md §2): the av_events rows of kind ransomware_* carry the
-- attack group (rg_* columns) and the detection context of its main process (process_guid, lineage, the user, the
-- first file as target_path), the same columns as detections (0008). The raw `events` map already keeps every
-- column; ev_av gets the ones an analyst searches by, so a ransomware_suspect (never an alert) or a response is
-- found by detection id, process guid or user. Every column is optional text, '' when the agent did not send it.
-- The rollback detail (steps, warnings) stays in `events` and on the alert.

ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS rg_detection_id String AFTER scan_type;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS rg_group String AFTER rg_detection_id;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS rg_mode LowCardinality(String) AFTER rg_group;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS rg_algorithms String AFTER rg_mode;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS rg_files_total String AFTER rg_algorithms;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS rg_remote_clients String AFTER rg_files_total;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS rg_reason String AFTER rg_remote_clients;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS process_guid String AFTER rg_reason;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS parent_guid String AFTER process_guid;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS euser String AFTER parent_guid;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS login_user String AFTER euser;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS target_kind LowCardinality(String) AFTER login_user;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS target_path String AFTER target_kind;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS context_source LowCardinality(String) AFTER target_path;
ALTER TABLE {db}.ev_av ADD INDEX IF NOT EXISTS idx_process_guid process_guid TYPE bloom_filter(0.01) GRANULARITY 1;

-- In place (MODIFY QUERY, as 0008): DROP + CREATE would lose the rows `events` receives between the two statements.
ALTER TABLE {db}.mv_ev_av MODIFY QUERY
SELECT tenant_id, device_id, observed_at, received_at, event_id, feed,
       columns['event_id'] AS agent_event_id, columns['kind'] AS kind, columns['threat_name'] AS threat_name,
       columns['threat_type'] AS threat_type, columns['path'] AS path, lower(columns['sha256']) AS sha256,
       columns['succeeded'] AS succeeded, columns['result'] AS result, columns['trigger'] AS trigger,
       columns['quarantine_id'] AS quarantine_id, columns['correlation_id'] AS correlation_id,
       toUInt32OrZero(columns['pid']) AS pid, columns['severity'] AS severity, columns['findings'] AS findings,
       columns['scan_id'] AS scan_id, columns['scan_name'] AS scan_name,
       toUInt64OrZero(columns['files_scanned']) AS files_scanned, toUInt64OrZero(columns['threats']) AS threats,
       toUInt64OrZero(columns['errors']) AS errors, toUInt64OrZero(columns['duration_s']) AS duration_s,
       multiIf(lower(columns['threat_source']) IN ('signature', 'heuristic'), 'rules',
               lower(columns['threat_source'])) AS threat_source,
       columns['rule_id'] AS rule_id, columns['reputation_score'] AS reputation_score,
       columns['reputation_origin'] AS reputation_origin, columns['engine_generation'] AS engine_generation,
       columns['scan_type'] AS scan_type,
       columns['rg_detection_id'] AS rg_detection_id, columns['rg_group'] AS rg_group,
       lower(columns['rg_mode']) AS rg_mode, columns['rg_algorithms'] AS rg_algorithms,
       columns['rg_files_total'] AS rg_files_total, columns['rg_remote_clients'] AS rg_remote_clients,
       columns['rg_reason'] AS rg_reason,
       columns['process_guid'] AS process_guid, columns['parent_guid'] AS parent_guid,
       columns['euser'] AS euser, columns['login_user'] AS login_user,
       lower(columns['target_kind']) AS target_kind, columns['target_path'] AS target_path,
       lower(columns['context_source']) AS context_source
FROM {db}.events WHERE feed IN ('av_events', 'av_scans');
