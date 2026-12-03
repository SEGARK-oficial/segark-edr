-- R2-04: a second, independent copy of the audit anchors. The agent-gateway inserts the PostgreSQL
-- audit head here every minute with the INSERT-only ingest user; neither the PostgreSQL owner nor the
-- application role can change it. Tenant readers cannot read it (no tenant_id: the row policy refuses).
CREATE TABLE IF NOT EXISTS {db}.audit_anchor
(
    at DateTime64(3, 'UTC'),
    max_id UInt64,
    digest FixedString(64)
)
ENGINE = MergeTree
ORDER BY at
TTL toDateTime(at) + INTERVAL 400 DAY DELETE;
