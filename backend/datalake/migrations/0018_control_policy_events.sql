-- Políticas de controle (docs/features/politicas-de-controle.md §4): os eventos de controle de dispositivos e de
-- criptografia de disco ficam pesquisáveis com colunas tipadas.
-- * Windows: o feed `security_policy_events` com `module` = device_control | disk_encryption traz as colunas
--   `device_*` e `disk_*` (agente crates 26 e 27); ev_secpolicy as ganha (texto, '' quando o agente não mandou).
-- * Linux: o feed `device_control` (agente sensor_wire::usb_control) vai para a tabela nova ev_device_control, com a
--   chave natural producer + seq (gateway/feeds.py NATURAL_KEYS).
-- Dados de auditoria: 365 dias, como ev_secpolicy.

ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS severity LowCardinality(String) AFTER detail;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_category LowCardinality(String) AFTER severity;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_vid String AFTER device_category;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_pid String AFTER device_vid;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_serial String AFTER device_pid;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_instance_id String AFTER device_serial;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_name String AFTER device_instance_id;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_exception String AFTER device_name;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_layer LowCardinality(String) AFTER device_exception;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_access LowCardinality(String) AFTER device_layer;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_mode LowCardinality(String) AFTER device_access;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_policy_rev String AFTER device_mode;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_user String AFTER device_policy_rev;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_process String AFTER device_user;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_file String AFTER device_process;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_volume String AFTER device_file;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS device_count UInt64 AFTER device_volume;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS disk_volume_id String AFTER device_count;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS disk_mount String AFTER disk_volume_id;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS disk_volume_kind LowCardinality(String) AFTER disk_mount;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS disk_protector_id String AFTER disk_volume_kind;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS disk_protector_type LowCardinality(String) AFTER disk_protector_id;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS disk_mode LowCardinality(String) AFTER disk_protector_type;
ALTER TABLE {db}.ev_secpolicy ADD COLUMN IF NOT EXISTS disk_policy_rev String AFTER disk_mode;

-- In place (MODIFY QUERY, as 0009): DROP + CREATE would lose the rows `events` receives between the two statements.
ALTER TABLE {db}.mv_ev_secpolicy MODIFY QUERY
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['executable'] AS exe, columns['module'] AS module, columns['action'] AS action,
       columns['detail'] AS detail, columns['severity'] AS severity,
       columns['device_category'] AS device_category, columns['device_vid'] AS device_vid,
       columns['device_pid'] AS device_pid, columns['device_serial'] AS device_serial,
       columns['device_instance_id'] AS device_instance_id, columns['device_name'] AS device_name,
       columns['device_exception'] AS device_exception, columns['device_layer'] AS device_layer,
       columns['device_access'] AS device_access, columns['device_mode'] AS device_mode,
       columns['device_policy_rev'] AS device_policy_rev, columns['device_user'] AS device_user,
       columns['device_process'] AS device_process, columns['device_file'] AS device_file,
       columns['device_volume'] AS device_volume, toUInt64OrZero(columns['device_count']) AS device_count,
       columns['disk_volume_id'] AS disk_volume_id, columns['disk_mount'] AS disk_mount,
       columns['disk_volume_kind'] AS disk_volume_kind, columns['disk_protector_id'] AS disk_protector_id,
       columns['disk_protector_type'] AS disk_protector_type, columns['disk_mode'] AS disk_mode,
       columns['disk_policy_rev'] AS disk_policy_rev
FROM {db}.events WHERE feed = 'security_policy_events';

CREATE TABLE IF NOT EXISTS {db}.ev_device_control
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    event_type LowCardinality(String), category LowCardinality(String), vendor_id String, product_id String,
    serial String, instance_id String, name String, exception_id String, layer LowCardinality(String),
    reason String, policy_rev String, event_ts UInt64, seq UInt64, producer LowCardinality(String),
    INDEX idx_instance_id instance_id TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 365 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1,
         non_replicated_deduplication_window = 100000;

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_device_control TO {db}.ev_device_control
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       columns['event_type'] AS event_type, columns['category'] AS category,
       columns['vendor_id'] AS vendor_id, columns['product_id'] AS product_id,
       columns['serial'] AS serial, columns['instance_id'] AS instance_id, columns['name'] AS name,
       columns['exception_id'] AS exception_id, columns['layer'] AS layer, columns['reason'] AS reason,
       columns['policy_rev'] AS policy_rev, toUInt64OrZero(columns['event_ts']) AS event_ts,
       toUInt64OrZero(columns['seq']) AS seq, columns['producer'] AS producer
FROM {db}.events WHERE feed = 'device_control';
