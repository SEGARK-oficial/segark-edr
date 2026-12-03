-- Canonical telemetry store. One row per item of an agent feed batch (contract §6.1).
-- event_id is deterministic, so a re-delivered batch collapses onto the same rows.
CREATE TABLE IF NOT EXISTS {db}.events
(
    tenant_id    LowCardinality(String),
    device_id    String,
    feed         LowCardinality(String),
    event_id     FixedString(64),
    observed_at  DateTime('UTC'),
    received_at  DateTime64(3, 'UTC'),
    batch_id     UInt64,
    item_index   UInt32,
    columns      Map(String, String),
    INDEX idx_column_keys mapKeys(columns) TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_column_values mapValues(columns) TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, feed, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 90 DAY DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;
