-- Governança de IA, fase 2B (contrato do agente comportamental.md §3.2 e resposta-remota.md §2.1.1): a observação de
-- escopo `mark_origin` traz `behavior_ai_instance`, o process_guid da raiz da instância do agente de IA
-- (`<kboot8>:<pid>:<start_ticks>` no Linux, `win:<pid>:<CreateTime>` no Windows). É o alvo da contenção da instância,
-- então fica tipado em ev_av (texto, '' nos outros escopos e nos agentes que não o mandam; o mapa bruto de `events`
-- guarda tudo). A view muda no lugar (MODIFY QUERY, como 0008-0012): a consulta é a da 0012 mais esta coluna.

ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS behavior_ai_instance String AFTER behavior_chain_rejected;
ALTER TABLE {db}.ev_av ADD INDEX IF NOT EXISTS idx_behavior_ai_instance behavior_ai_instance TYPE bloom_filter(0.01) GRANULARITY 1;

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
       columns['behavior_ai_instance'] AS behavior_ai_instance
FROM {db}.events WHERE feed IN ('av_events', 'av_scans');
