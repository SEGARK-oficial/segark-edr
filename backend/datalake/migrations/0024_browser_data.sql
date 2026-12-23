-- Navegador, rede e dados, fase 4A (contrato do agente docs/contratos/navegador-rede-dados.md, segark-edr-agent
-- branch feat/governanca-ia-4a). A 4B usa 0022 e a 5 usa 0023: as três migrações nascem em paralelo e a ordem final
-- é a da integração (cada arquivo é independente: CREATE ... IF NOT EXISTS, sem depender das outras duas).
--
-- 1. ev_browser_data_events: as decisões da extensão gerenciada (§7). Só metadados: app, host, tipo da conta (e o
--    domínio só da conta corporativa), direção, ação, decisão, efeito, regra, motivo, contagem por classificador,
--    tamanho, classe do arquivo e o caso sem suporte. Nunca texto, trecho, hash do conteúdo, nome de arquivo, URL
--    com caminho ou título. A plataforma grava no feed `browser_data_events` (POST /api/ext/browser/events), com
--    device_id = o dispositivo do `deviceRef` ou `browser:<installId>`. Auditoria: 365 dias.
-- 2. ev_ai_network: a atribuição de rede do agente Linux (`ai_network_attribution`, §8.2), pacote
--    `linux/net_ai_attribution` (300 s, scope = 'ai'), feed `net_ai_attribution`. Bytes e nomes, nunca conteúdo. 90 dias.

CREATE TABLE IF NOT EXISTS {db}.ev_browser_data_events
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    install_id String, device_ref String, browser LowCardinality(String), browser_version String, managed UInt8,
    extension_version String, policy_rev String, mode LowCardinality(String), app_id LowCardinality(String),
    app_category LowCardinality(String), host String, account_kind LowCardinality(String), account_domain String,
    direction LowCardinality(String), action LowCardinality(String), decision LowCardinality(String),
    effective LowCardinality(String), rule_id String, reason LowCardinality(String), detections String,
    bytes UInt64, file_ext LowCardinality(String), file_mime LowCardinality(String), file_bytes UInt64,
    unsupported LowCardinality(String), event_uuid String,
    INDEX idx_install install_id TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 365 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1,
         non_replicated_deduplication_window = 100000;

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_browser_data_events TO {db}.ev_browser_data_events
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       columns['install_id'] AS install_id, columns['device_ref'] AS device_ref, columns['browser'] AS browser,
       columns['browser_version'] AS browser_version, toUInt8(columns['managed'] IN ('1', 'true')) AS managed,
       columns['extension_version'] AS extension_version, columns['policy_rev'] AS policy_rev,
       columns['mode'] AS mode, columns['app_id'] AS app_id, columns['app_category'] AS app_category,
       columns['host'] AS host, columns['account_kind'] AS account_kind, columns['account_domain'] AS account_domain,
       columns['direction'] AS direction, columns['action'] AS action, columns['decision'] AS decision,
       columns['effective'] AS effective, columns['rule_id'] AS rule_id, columns['reason'] AS reason,
       columns['detections'] AS detections, toUInt64OrZero(columns['bytes']) AS bytes,
       columns['file_ext'] AS file_ext, columns['file_mime'] AS file_mime,
       toUInt64OrZero(columns['file_bytes']) AS file_bytes, columns['unsupported'] AS unsupported,
       columns['event_uuid'] AS event_uuid
FROM {db}.events WHERE feed = 'browser_data_events';

CREATE TABLE IF NOT EXISTS {db}.ev_ai_network
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    window_start UInt64, window_s UInt32, instance String, instance_app LowCardinality(String),
    instance_category LowCardinality(String), instance_source LowCardinality(String), process_guid String,
    pid UInt64, executable String, uid String, direction LowCardinality(String), protocol LowCardinality(String),
    remote_address String, remote_port UInt32, remote_scope LowCardinality(String), domain String,
    domain_source LowCardinality(String), domain_confidence LowCardinality(String), domain_candidates String,
    destination_app LowCardinality(String), destination_category LowCardinality(String), connections UInt64,
    bytes_sent UInt64, bytes_received UInt64, attribution LowCardinality(String),
    attribution_confidence LowCardinality(String), limits String,
    INDEX idx_instance instance TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_domain domain TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 90 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, non_replicated_deduplication_window = 100000;

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_ai_network TO {db}.ev_ai_network
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt64OrZero(columns['window_start']) AS window_start, toUInt32OrZero(columns['window_s']) AS window_s,
       columns['instance'] AS instance, columns['instance_app'] AS instance_app,
       columns['instance_category'] AS instance_category, columns['instance_source'] AS instance_source,
       columns['process_guid'] AS process_guid, toUInt64OrZero(columns['pid']) AS pid,
       columns['executable'] AS executable, columns['uid'] AS uid, columns['direction'] AS direction,
       columns['protocol'] AS protocol, columns['remote_address'] AS remote_address,
       toUInt32OrZero(columns['remote_port']) AS remote_port, columns['remote_scope'] AS remote_scope,
       columns['domain'] AS domain, columns['domain_source'] AS domain_source,
       columns['domain_confidence'] AS domain_confidence, columns['domain_candidates'] AS domain_candidates,
       columns['destination_app'] AS destination_app, columns['destination_category'] AS destination_category,
       toUInt64OrZero(columns['connections']) AS connections, toUInt64OrZero(columns['bytes_sent']) AS bytes_sent,
       toUInt64OrZero(columns['bytes_received']) AS bytes_received, columns['attribution'] AS attribution,
       columns['attribution_confidence'] AS attribution_confidence, columns['limits'] AS limits
FROM {db}.events WHERE feed = 'net_ai_attribution';
