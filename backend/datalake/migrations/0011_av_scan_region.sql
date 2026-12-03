-- Varredura do Windows com memória e boot (agent PR #137, contratos/deteccao-contexto.md): a linha de av_events de
-- uma detecção na memória traz target_kind=process, pid (o processo varrido), scan_type=memory e `region` (endereço
-- da região); a de boot, target_kind=boot, scan_type=boot e `region` (mbr, vbr<N>@<lba>). pid, scan_type,
-- target_kind e target_path já têm coluna em ev_av (0003, 0006, 0009); falta `region`. Texto opcional, '' quando o
-- agente não manda (linhas de arquivo e agentes anteriores). O mapa `events` já guarda tudo.
-- A view muda no lugar (MODIFY QUERY, como 0008/0009/0010): a consulta é a da 0010 mais `region`.

ALTER TABLE {db}.ev_av ADD COLUMN IF NOT EXISTS region String AFTER ml;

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
       columns['region'] AS region
FROM {db}.events WHERE feed IN ('av_events', 'av_scans');
