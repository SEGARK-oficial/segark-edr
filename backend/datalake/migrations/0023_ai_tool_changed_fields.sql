-- Cadeia de suprimentos de IA, fase 5 (contrato do agente docs/contratos/cadeia-suprimentos-ia.md §5.2, segark-edr-agent
-- branch feat/governanca-ia-5): a linha `invalidated` (reason = tool_identity_changed) de ai_tool_calls passa a dizer
-- QUAIS campos da identidade da ferramenta mudaram (`changed_fields`, vetor JSON: title, description, inputSchema,
-- outputSchema, annotations). Vazio nos agentes anteriores e nas outras linhas. Nunca o conteúdo da descrição.
-- A view muda no lugar (MODIFY QUERY): a consulta é a da 0020 mais esta coluna. Linhas anteriores ficam com ''.

ALTER TABLE {db}.ev_ai_tool_calls ADD COLUMN IF NOT EXISTS changed_fields String AFTER latency_ms;

ALTER TABLE {db}.mv_ev_ai_tool_calls MODIFY QUERY
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       columns['consumer'] AS consumer, toUInt64OrZero(columns['seq']) AS seq, columns['call_id'] AS call_id,
       toUInt64OrZero(columns['at']) AS at, columns['channel'] AS channel, columns['client'] AS client,
       columns['client_version'] AS client_version, columns['session'] AS session, columns['instance'] AS instance,
       columns['uid'] AS uid, columns['server'] AS server, columns['server_version'] AS server_version,
       columns['tool'] AS tool, columns['tool_identity'] AS tool_identity, columns['action'] AS action,
       columns['params_hash'] AS params_hash, columns['resource_hash'] AS resource_hash,
       columns['decision'] AS decision, columns['effective'] AS effective, columns['reason'] AS reason,
       columns['rule_id'] AS rule_id, columns['policy_rev'] AS policy_rev, columns['pending_id'] AS pending_id,
       columns['approval_id'] AS approval_id, columns['binding_hash'] AS binding_hash,
       columns['forward_state'] AS forward_state, columns['result'] AS result,
       toUInt8(columns['contingency'] IN ('1', 'true')) AS contingency, columns['unknown_fields'] AS unknown_fields,
       columns['arg_keys'] AS arg_keys, toUInt64OrZero(columns['arg_bytes']) AS arg_bytes,
       toUInt64OrZero(columns['latency_ms']) AS latency_ms,
       columns['changed_fields'] AS changed_fields
FROM {db}.events WHERE feed = 'exec_ai_tool_calls';
