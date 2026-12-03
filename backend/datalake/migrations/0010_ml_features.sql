-- Contract K6 (agent ML ELF): the AV event's optional `ml` block (extractor, features_b64, score, model, mode),
-- kept OPAQUE as the JSON text the gateway normalized (<= 8 KiB; openedr/gateway/feeds.py normalize_ml). Agents
-- that do not send it leave ''. The intel exporter (contract K7) reads it; nothing in the console parses it.
-- Views change in place (MODIFY QUERY, like 0008): rows from before keep '' (no rewrite of history). The ev_av view
-- query is 0009's (RansomGuard columns) plus `ml`: MODIFY QUERY replaces the whole SELECT.

ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS ml String AFTER context_source;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS ml String AFTER context_source;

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
       lower(columns['context_source']) AS context_source,
       columns['ml'] AS ml
FROM {db}.events WHERE feed IN ('av_events', 'av_scans');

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
       lower(columns['context_source']) AS context_source,
       columns['ml'] AS ml
FROM {db}.events WHERE feed = 'detections';
