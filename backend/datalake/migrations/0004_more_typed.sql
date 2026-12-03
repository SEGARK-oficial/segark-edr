-- R3-04 / R3-12: container and security-policy feeds get typed tables; detections keep pod and
-- namespace; the file hash of AV detections (only inside `details`: "... sha256=<hex> ...") is
-- extracted into ev_detection.sha256 and the IOC index.

ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS pod_name String AFTER container_name;
ALTER TABLE {db}.ev_detection ADD COLUMN IF NOT EXISTS namespace String AFTER pod_name;

DROP VIEW IF EXISTS {db}.mv_ev_detection;
CREATE MATERIALIZED VIEW {db}.mv_ev_detection TO {db}.ev_detection
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       columns['alert_id'] AS alert_id, columns['severity'] AS severity, columns['policy_id'] AS policy_id,
       columns['name'] AS name, arrayFilter(x -> x != '', splitByChar(',', columns['mitre'])) AS mitre,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrZero(columns['ppid']) AS ppid, columns['uid'] AS uid,
       columns['user'] AS user, columns['exe'] AS exe, columns['parent_exe'] AS parent_exe,
       columns['cmdline'] AS cmdline, columns['container_id'] AS container_id,
       if(columns['sha256'] != '', lower(columns['sha256']),
          lower(extract(columns['details'], 'sha256=([0-9A-Fa-f]{64})'))) AS sha256,
       columns['details'] AS details, columns['subject'] AS subject,
       columns['actions'] AS actions, columns['alert_group_id'] AS alert_group_id,
       columns['incident_id'] AS incident_id, columns['image_name'] AS image_name,
       columns['container_name'] AS container_name, columns['pod_name'] AS pod_name,
       columns['namespace'] AS namespace
FROM {db}.events WHERE feed = 'detections';

CREATE TABLE IF NOT EXISTS {db}.ev_container
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    container_id String, action LowCardinality(String), pid UInt32, exe String, image String, name String
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 90 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1;

CREATE TABLE IF NOT EXISTS {db}.ev_secpolicy
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    pid UInt32, uid UInt32, exe String, module LowCardinality(String), action LowCardinality(String), detail String
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 365 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_container TO {db}.ev_container
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       columns['container_id'] AS container_id, columns['action'] AS action, toUInt32OrZero(columns['pid']) AS pid,
       columns['executable'] AS exe, columns['image'] AS image, columns['name'] AS name
FROM {db}.events WHERE feed = 'container_events';

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_secpolicy TO {db}.ev_secpolicy
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['executable'] AS exe, columns['module'] AS module, columns['action'] AS action,
       columns['detail'] AS detail
FROM {db}.events WHERE feed = 'security_policy_events';

-- The AV file hash of a forwarded AV detection, and container executables, in the IOC index.
CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ioc_detail TO {db}.ioc
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, pair.1 AS kind, pair.2 AS value, device_id, feed, observed_at, received_at, event_id
FROM {db}.events
ARRAY JOIN multiIf(
    feed = 'detections' AND columns['sha256'] = '',
        [('sha256', lower(extract(columns['details'], 'sha256=([0-9A-Fa-f]{64})')))],
    feed = 'container_events', [('path', columns['executable'])],
    CAST([], 'Array(Tuple(String, String))')
) AS pair
WHERE pair.2 != '';
