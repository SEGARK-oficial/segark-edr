-- Investigação de conversas com IA (docs/features/investigacao-conversas-ia.md §3). O conteúdo das conversas
-- (pergunta, resposta, chamadas e resultados de ferramenta, já mascarados pelo produtor e conferidos de novo na
-- ingestão) vive num banco PRÓPRIO, nunca em `events`, em visão materializada ou em `<db>_hunt`: a caça SQL e o
-- `search` genérico não o alcançam. Só o gateway grava (INSERT direto, sem passar por `events`); a API lê pelo leitor
-- do tenant (política de linha) e só devolve `content` a quem tem `ai_content:view` e justificou o acesso.
--
-- * Colunas: o evento v1 do agente (contrato do agente docs/contratos/conversas-ia.md §2: `decision` = a decisão e
--   `decision_state` = o estado do encaminhamento de `{decisão}:{estado}`; `user` = o nome e `user_id` = uid ou SID;
--   `agent_observed_at` = o `observed_at` do agente) mais o que a plataforma acrescenta (`detections`, `late_mask`,
--   `destructive`, `time_flag`) e o que só a extensão manda (`stream`, `app_id`, `account_kind`).
-- * Deduplicação: event_id = sha256(tenant|device|event_id do produtor); ReplacingMergeTree(received_at) com a chave
--   (tenant_id, session_key, event_id), sem o horário: um reenvio com outro ts ainda colapsa (a leitura ordena).
-- * Busca: ngrambf_v1(3) sobre lower(content), grânulo de 2 048 linhas (o filtro de Bloom não satura com ~2 KB por
--   linha); a consulta confirma com positionCaseInsensitiveUTF8.
-- * Retenção por organização: retention_days vem da configuração do tenant na ingestão; reduzir a retenção reescreve
--   a coluna (ALTER UPDATE) e apaga o que já venceu. ttl_only_drop_parts = 0: as linhas expiram nas mesclas.

CREATE DATABASE IF NOT EXISTS {db}_conversas;

CREATE TABLE IF NOT EXISTS {db}_conversas.ai_conversation_events
(
    tenant_id LowCardinality(String), device_id String, session_key String, event_id FixedString(64),
    producer_event_id String, schema_v UInt8, observed_at DateTime64(3, 'UTC'),
    agent_observed_at DateTime64(3, 'UTC'), received_at DateTime64(3, 'UTC'),
    time_flag LowCardinality(String), retention_days UInt16,
    source LowCardinality(String), client LowCardinality(String), client_version String,
    user String, user_id String, host String, instance String, process_guid String,
    correlation_confidence LowCardinality(String), correlation_reason LowCardinality(String),
    session_id String, turn_id String, seq UInt64, parent_id String, role LowCardinality(String),
    content_kind LowCardinality(String), native_id String, agent_id String,
    tool_name String, tool_call_id String, mcp_server String, tool_identity String,
    decision LowCardinality(String), decision_state LowCardinality(String), governance_call_id String,
    is_error UInt8, capture_mode LowCardinality(String),
    content String CODEC(ZSTD(3)), content_len_original UInt64, content_sha256 String, truncated UInt8,
    redactions Map(LowCardinality(String), UInt32), detections Map(LowCardinality(String), UInt32),
    late_mask UInt8, destructive UInt8, model LowCardinality(String), tokens_in UInt32, tokens_out UInt32,
    tokens_cache_read UInt32, tokens_cache_creation UInt32, tokens_reasoning UInt32,
    cwd String, capture_policy_rev String, dropped_before UInt32, stream LowCardinality(String),
    app_id LowCardinality(String), account_kind LowCardinality(String),
    INDEX idx_content lower(content) TYPE ngrambf_v1(3, 131072, 2, 0) GRANULARITY 1,
    INDEX idx_session session_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_guid process_guid TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_instance instance TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_user user TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_tool tool_name TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMM(observed_at)
ORDER BY (tenant_id, session_key, event_id)
TTL toDateTime(observed_at) + toIntervalDay(retention_days) DELETE
SETTINGS index_granularity = 2048, fsync_after_insert = 1, fsync_part_directory = 1,
         non_replicated_deduplication_window = 100000;
