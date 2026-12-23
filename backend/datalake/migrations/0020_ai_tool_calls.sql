-- Governança ativa de IA, fase 3A (contrato do agente docs/contratos/governanca-ativa.md §11, segark-edr-agent branch
-- feat/governanca-ia-3a): o registro das chamadas de ferramenta decididas pelo broker local. O pacote do agente
-- `linux/exec_ai_tool_calls` (60 s, `ai_tool_calls WHERE consumer = 'pack'`, só o que é novo para o consumidor) chega
-- como o feed `exec_ai_tool_calls`; a tabela tipada guarda cada linha com a chave natural call_id + seq
-- (gateway/feeds.py NATURAL_KEYS): uma chamada encaminhada tem várias linhas (forwarded, depois completed, failed ou
-- unknown), e a última diz o estado.
-- Nunca há argumento aqui: arg_keys são só os NOMES das chaves de primeiro nível; params_hash, resource_hash,
-- binding_hash, session, call_id e pending_id são identificadores opacos. Dados de auditoria: 365 dias.

CREATE TABLE IF NOT EXISTS {db}.ev_ai_tool_calls
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    consumer LowCardinality(String), seq UInt64, call_id String, at UInt64,
    channel LowCardinality(String), client LowCardinality(String), client_version String, session String,
    instance String, uid String, server String, server_version String, tool String, tool_identity String,
    action LowCardinality(String), params_hash String, resource_hash String, decision LowCardinality(String),
    effective LowCardinality(String), reason LowCardinality(String), rule_id String, policy_rev String,
    pending_id String, approval_id String, binding_hash String, forward_state LowCardinality(String),
    result LowCardinality(String), contingency UInt8, unknown_fields String, arg_keys String, arg_bytes UInt64,
    latency_ms UInt64,
    INDEX idx_call_id call_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_pending_id pending_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_approval_id approval_id TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 365 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1,
         non_replicated_deduplication_window = 100000;

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_ai_tool_calls TO {db}.ev_ai_tool_calls
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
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
       toUInt64OrZero(columns['latency_ms']) AS latency_ms
FROM {db}.events WHERE feed = 'exec_ai_tool_calls';
