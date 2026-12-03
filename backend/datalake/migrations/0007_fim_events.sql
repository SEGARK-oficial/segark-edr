-- Windows Server File Integrity Monitoring (agent crate 24, feed `fim_events`): one row per recorded change
-- (file, directory, registry key/value) or control record (overflow summary, rescan). Every column arrives
-- as text; numbers that fail to parse become 0. Attribution (pid, process, user) is filled only when the
-- agent knew it (`attribution` = 'kernel'); the USN journal and registry notifications carry no process, so
-- `attribution` = 'none' with the reason in `attribution_note` — never inferred here.
-- Audit-class data: 365 days, like ev_secpolicy. No hash of registry value data is received (privacy: the
-- agent ships type, size and whether the value existed; `value_redacted` marks credential-like names).
-- The console query avoids FINAL (it would skip the data-skipping indexes): it dedupes with LIMIT 1 BY event_id
-- and filters paths through the lowerUTF8(path) ngram indexes.

CREATE TABLE IF NOT EXISTS {db}.ev_fim
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    record_id String, change LowCardinality(String), target_kind LowCardinality(String),
    path String, old_path String, value_name String, size UInt64, sha256 String,
    hash_state LowCardinality(String), hash_skip_reason LowCardinality(String), security_changed UInt8,
    attributes String, usn_reasons String,
    value_type LowCardinality(String), value_size UInt64, value_existed LowCardinality(String), value_redacted UInt8,
    source LowCardinality(String), attribution LowCardinality(String), attribution_note String,
    pid UInt32, process String, user String, user_sid String, rule String, rule_origin LowCardinality(String),
    alert UInt8, count UInt64, volume String, file_id String, usn String, observed_ns UInt64,
    INDEX idx_path lowerUTF8(path) TYPE ngrambf_v1(3, 65536, 2, 0) GRANULARITY 4,
    INDEX idx_old_path lowerUTF8(old_path) TYPE ngrambf_v1(3, 65536, 2, 0) GRANULARITY 4,
    INDEX idx_sha256 sha256 TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 365 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_fim TO {db}.ev_fim
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       columns['record_id'] AS record_id, columns['change'] AS change, columns['target_kind'] AS target_kind,
       columns['path'] AS path, columns['old_path'] AS old_path, columns['value_name'] AS value_name,
       toUInt64OrZero(columns['size']) AS size, lower(columns['sha256']) AS sha256,
       columns['hash_state'] AS hash_state, columns['hash_skip_reason'] AS hash_skip_reason,
       toUInt8(columns['security_changed'] = 'true') AS security_changed,
       columns['attributes'] AS attributes, columns['usn_reasons'] AS usn_reasons,
       columns['value_type'] AS value_type, toUInt64OrZero(columns['value_size']) AS value_size,
       columns['value_existed'] AS value_existed, toUInt8(columns['value_redacted'] = 'true') AS value_redacted,
       columns['source'] AS source, columns['attribution'] AS attribution,
       columns['attribution_note'] AS attribution_note, toUInt32OrZero(columns['pid']) AS pid,
       columns['process'] AS process, columns['user'] AS user, columns['user_sid'] AS user_sid,
       columns['rule'] AS rule, columns['rule_origin'] AS rule_origin,
       toUInt8(columns['alert'] = 'true') AS alert, toUInt64OrZero(columns['count']) AS count,
       columns['volume'] AS volume, columns['file_id'] AS file_id, columns['usn'] AS usn,
       toUInt64OrZero(columns['observed_ns']) AS observed_ns
FROM {db}.events WHERE feed = 'fim_events';

-- The changed file's hash and path (registry keys are not paths) and the changing process in the IOC index.
CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ioc_fim TO {db}.ioc
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, pair.1 AS kind, pair.2 AS value, device_id, feed, observed_at, received_at, event_id
FROM {db}.events
ARRAY JOIN [('sha256', lower(columns['sha256'])),
            ('path', if(columns['target_kind'] IN ('file', 'directory'), columns['path'], '')),
            ('path', columns['process'])] AS pair
WHERE feed = 'fim_events' AND pair.2 != '';
