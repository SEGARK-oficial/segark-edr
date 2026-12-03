-- W3.7 (agent contract §7.6): where a detection came from. Text columns like every feed column; empty
-- when the agent did not send them (pre-W3.7 agents, sensor rule detections). threat_source is one of
-- vdl, rules, hash, ml, reputation, blocklist, behavioral (the engine wire's `signature`/`heuristic` are
-- stored as `rules`); reputation_score is -1..100 as text ('' = no reputation took part).
-- av_events may carry the same columns (a post-hoc cloud verdict, a block-list hit, a silent detection),
-- so ev_av gets them too (it already has threat_type).

ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS threat_source LowCardinality(String) AFTER namespace;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS threat_type LowCardinality(String) AFTER threat_source;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS rule_id String AFTER threat_type;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS reputation_score String AFTER rule_id;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS reputation_origin LowCardinality(String) AFTER reputation_score;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS engine_generation String AFTER reputation_origin;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS scan_type LowCardinality(String) AFTER engine_generation;

DROP VIEW IF EXISTS {db}.mv_ev_detection;
CREATE MATERIALIZED VIEW {db}.mv_ev_detection TO {db}.ev_detection
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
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
       columns['engine_generation'] AS engine_generation, columns['scan_type'] AS scan_type
FROM {db}.events WHERE feed = 'detections';

ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS threat_source LowCardinality(String) AFTER duration_s;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS rule_id String AFTER threat_source;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS reputation_score String AFTER rule_id;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS reputation_origin LowCardinality(String) AFTER reputation_score;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS engine_generation String AFTER reputation_origin;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS scan_type LowCardinality(String) AFTER engine_generation;

DROP VIEW IF EXISTS {db}.mv_ev_av;
CREATE MATERIALIZED VIEW {db}.mv_ev_av TO {db}.ev_av
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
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
       columns['scan_type'] AS scan_type
FROM {db}.events WHERE feed IN ('av_events', 'av_scans');
