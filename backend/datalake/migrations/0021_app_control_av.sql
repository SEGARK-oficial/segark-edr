-- Controle de aplicativos (contrato do agente controle-aplicativos.md §5; agentd `sensor_alerts.rs`, branch
-- feat/governanca-ia-3a): o evento `av_events` de kind `app_control` traz o campo `app` achatado em 20 colunas `app_*`
-- (descoberta, bloqueio, auditoria, monitorado, permitido por regra; a decisão, a regra, a guarda e a revisão da
-- política). Até aqui elas ficavam só no mapa bruto de `events`; agora ficam tipadas em ev_av (texto, '' nos outros
-- kinds e nos agentes que não as mandam; enumerações em minúsculas). `app_uid` fica texto: '' (ausente) não se confunde
-- com 0 (root). A view muda no lugar (MODIFY QUERY, como 0008-0012 e 0019): a consulta é a da 0019 mais estas colunas.
-- Linhas anteriores à migração ficam com '' (a MV só tipa o que chega depois; o mapa bruto continua com tudo).

ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_event String AFTER behavior_ai_instance;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_id String AFTER app_event;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_name String AFTER app_id;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_vendor String AFTER app_name;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_category String AFTER app_vendor;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_group String AFTER app_category;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_risk String AFTER app_group;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_confidence String AFTER app_risk;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_source String AFTER app_confidence;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_evidence String AFTER app_source;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_action String AFTER app_evidence;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_decision_source String AFTER app_action;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_rule_id String AFTER app_decision_source;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_protected String AFTER app_rule_id;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_mode String AFTER app_protected;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_policy_rev String AFTER app_mode;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_uid String AFTER app_policy_rev;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_package String AFTER app_uid;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_publisher String AFTER app_package;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_trusted_base String AFTER app_publisher;

ALTER TABLE {db}.ev_av ADD INDEX IF NOT EXISTS idx_app_id app_id TYPE bloom_filter(0.01) GRANULARITY 1;
ALTER TABLE {db}.ev_av ADD INDEX IF NOT EXISTS idx_app_category app_category TYPE set(64) GRANULARITY 1;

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
       columns['behavior_chain'] AS behavior_chain, columns['behavior_chain_rejected'] AS behavior_chain_rejected,
       columns['behavior_ai_instance'] AS behavior_ai_instance,
       lower(columns['app_event']) AS app_event,
       columns['app_id'] AS app_id,
       columns['app_name'] AS app_name,
       columns['app_vendor'] AS app_vendor,
       lower(columns['app_category']) AS app_category,
       lower(columns['app_group']) AS app_group,
       lower(columns['app_risk']) AS app_risk,
       lower(columns['app_confidence']) AS app_confidence,
       lower(columns['app_source']) AS app_source,
       columns['app_evidence'] AS app_evidence,
       lower(columns['app_action']) AS app_action,
       lower(columns['app_decision_source']) AS app_decision_source,
       columns['app_rule_id'] AS app_rule_id,
       lower(columns['app_protected']) AS app_protected,
       lower(columns['app_mode']) AS app_mode,
       columns['app_policy_rev'] AS app_policy_rev,
       columns['app_uid'] AS app_uid,
       columns['app_package'] AS app_package,
       columns['app_publisher'] AS app_publisher,
       lower(columns['app_trusted_base']) AS app_trusted_base
FROM {db}.events WHERE feed IN ('av_events', 'av_scans');
