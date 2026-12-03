-- Motor comportamental em modo sombra (agent contract docs/contratos/comportamental.md §3): the av_events rows of kind
-- behavior_observation carry the rule (rule_id, which ev_av already has since 0006, rule_version, rule_title), the
-- severity (already in ev_av) and the confidence, the ATT&CK (mitre, mitre_primary, mitre_tactics), the stable
-- detection_id (`bhv-<16 hex>`, the observation's dedup key: the console counts uniqExact(detection_id)), the mode
-- (`shadow`), the key scope, the times of the first and last event of the chain, the rule pack and the chain itself
-- (JSON <= 8 KiB, validated by the gateway; an invalid one is dropped and behavior_chain_rejected says why). Every
-- column is optional text, '' on the other kinds and on agents that do not send it. The raw `events` map keeps all.
-- The view changes in place (MODIFY QUERY, like 0008-0011): the query is 0011's plus these columns.

ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS detection_id String AFTER region;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS rule_version String AFTER detection_id;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS rule_title String AFTER rule_version;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS confidence LowCardinality(String) AFTER rule_title;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS mitre String AFTER confidence;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS mitre_primary String AFTER mitre;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS mitre_tactics String AFTER mitre_primary;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS mode LowCardinality(String) AFTER mitre_tactics;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS behavior_scope LowCardinality(String) AFTER mode;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS behavior_first_ts String AFTER behavior_scope;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS behavior_last_ts String AFTER behavior_first_ts;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS behavior_pack String AFTER behavior_last_ts;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS behavior_chain String AFTER behavior_pack;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS behavior_chain_rejected String AFTER behavior_chain;
ALTER TABLE {db}.ev_av ADD INDEX IF NOT EXISTS idx_detection_id detection_id TYPE bloom_filter(0.01) GRANULARITY 1;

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
       columns['ml'] AS ml,
       columns['region'] AS region,
       columns['detection_id'] AS detection_id, columns['rule_version'] AS rule_version,
       columns['rule_title'] AS rule_title, lower(columns['confidence']) AS confidence,
       columns['mitre'] AS mitre, columns['mitre_primary'] AS mitre_primary,
       columns['mitre_tactics'] AS mitre_tactics, lower(columns['mode']) AS mode,
       lower(columns['behavior_scope']) AS behavior_scope, columns['behavior_first_ts'] AS behavior_first_ts,
       columns['behavior_last_ts'] AS behavior_last_ts, columns['behavior_pack'] AS behavior_pack,
       columns['behavior_chain'] AS behavior_chain, columns['behavior_chain_rejected'] AS behavior_chain_rejected
FROM {db}.events WHERE feed IN ('av_events', 'av_scans');
