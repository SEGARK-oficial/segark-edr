-- Confiança no exec (contrato do agente confianca-exec.md §6 e §7.1, fase 4B): o evento `av_events` de kind
-- `app_control` ganha sete colunas `app_*` (perfil, procedência, sujeito, interpretador, classe de aplicação, a
-- classificação anterior de uma reclassificação e o estado do hash) e o evento `contained`. `app_enforcement` separa
-- prevenção (`blocked`, negado antes do código rodar), contenção (`contained`, o processo rodou e foi encerrado depois)
-- e observação; `contained` nunca conta como prevenção. Texto, '' nos outros kinds e nos agentes que não as mandam;
-- enumerações em minúsculas (`app_interpreter` e `app_previous` ficam como vieram). A view muda no lugar (MODIFY QUERY,
-- como 0021): a consulta é a da 0021 mais estas colunas. Linhas anteriores ficam com ''.

ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_profile String AFTER app_trusted_base;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_provenance String AFTER app_profile;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_subject String AFTER app_provenance;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_interpreter String AFTER app_subject;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_enforcement String AFTER app_interpreter;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_previous String AFTER app_enforcement;
ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS app_hash_state String AFTER app_previous;

ALTER TABLE {db}.ev_av ADD INDEX IF NOT EXISTS idx_app_enforcement app_enforcement TYPE set(8) GRANULARITY 1;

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
       lower(columns['app_trusted_base']) AS app_trusted_base,
       lower(columns['app_profile']) AS app_profile,
       lower(columns['app_provenance']) AS app_provenance,
       lower(columns['app_subject']) AS app_subject,
       columns['app_interpreter'] AS app_interpreter,
       lower(columns['app_enforcement']) AS app_enforcement,
       columns['app_previous'] AS app_previous,
       lower(columns['app_hash_state']) AS app_hash_state
FROM {db}.events WHERE feed IN ('av_events', 'av_scans');
