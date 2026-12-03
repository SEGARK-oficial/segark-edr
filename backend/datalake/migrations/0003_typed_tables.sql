-- Typed tables per agent feed and an IOC index, filled by materialized views from `events`.
-- Column semantics follow the agent (14_agent_daemon/sensor_events.rs, sensor_alerts.rs,
-- 10_.../tables/events.rs, log_sources/pipeline.rs). Every value arrives as a string; numbers that
-- fail to parse become 0, an unknown uid stays 4294967295 like the agent encodes it.
-- `events` remains the canonical copy of every row (all feeds, including scheduled packs).
-- The views run with the owner's privileges (SQL SECURITY DEFINER): the ingest user keeps INSERT on
-- `events` only and cannot read anything back.

CREATE TABLE IF NOT EXISTS {db}.ev_process
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    pid UInt32, ppid UInt32, uid UInt32, path String, cmdline String, eid String,
    INDEX idx_path path TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_cmdline cmdline TYPE ngrambf_v1(3, 65536, 2, 0) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 90 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1;

CREATE TABLE IF NOT EXISTS {db}.ev_network
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    pid UInt32, uid UInt32, exe String, direction LowCardinality(String), protocol LowCardinality(String),
    remote_address String, remote_port UInt16, local_port UInt16, sni String, count UInt32,
    bytes_sent UInt64, bytes_received UInt64, container_id String,
    INDEX idx_remote remote_address TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_sni sni TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 90 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1;

CREATE TABLE IF NOT EXISTS {db}.ev_dns
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    pid UInt32, uid UInt32, exe String, query String, query_type LowCardinality(String), resolver String,
    count UInt32, container_id String,
    INDEX idx_query query TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 90 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1;

CREATE TABLE IF NOT EXISTS {db}.ev_file
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    pid UInt32, uid UInt32, exe String, action LowCardinality(String), target_path String, dest_path String,
    count UInt32, container_id String,
    INDEX idx_target target_path TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 90 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1;

CREATE TABLE IF NOT EXISTS {db}.ev_auth
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    feed LowCardinality(String), uid UInt32, pid UInt32, type UInt32, message String, path String,
    address String, terminal String, entity LowCardinality(String), action LowCardinality(String), name String,
    exe String
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 90 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1;

CREATE TABLE IF NOT EXISTS {db}.ev_detection
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    alert_id String, severity LowCardinality(String), policy_id String, name String, mitre Array(String),
    pid UInt32, ppid UInt32, uid String, user String, exe String, parent_exe String, cmdline String,
    container_id String, sha256 String, details String, subject String, actions String,
    alert_group_id String, incident_id String, image_name String, container_name String,
    INDEX idx_sha sha256 TYPE bloom_filter(0.01) GRANULARITY 1
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 365 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1;

CREATE TABLE IF NOT EXISTS {db}.ev_av
(
    tenant_id LowCardinality(String), device_id String, observed_at DateTime('UTC'),
    received_at DateTime64(3, 'UTC'), event_id FixedString(64),
    feed LowCardinality(String), agent_event_id String, kind LowCardinality(String), threat_name String,
    threat_type LowCardinality(String), path String, sha256 String, succeeded String, result LowCardinality(String),
    trigger LowCardinality(String), quarantine_id String, correlation_id String, pid UInt32, severity String,
    findings String, scan_id String, scan_name String, files_scanned UInt64, threats UInt64, errors UInt64,
    duration_s UInt64
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (tenant_id, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 365 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, fsync_after_insert = 1, fsync_part_directory = 1;

-- Indicator index: where (device, feed, time) a value was seen. Kinds: ip, domain, sha256, path, user.
CREATE TABLE IF NOT EXISTS {db}.ioc
(
    tenant_id LowCardinality(String), kind LowCardinality(String), value String, device_id String,
    feed LowCardinality(String), observed_at DateTime('UTC'), received_at DateTime64(3, 'UTC'),
    event_id FixedString(64)
)
ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMM(observed_at)
ORDER BY (tenant_id, kind, value, device_id, observed_at, event_id)
TTL observed_at + INTERVAL 365 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_process TO {db}.ev_process
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrZero(columns['parent']) AS ppid,
       toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['path'] AS path, columns['cmdline'] AS cmdline, columns['eid'] AS eid
FROM {db}.events WHERE feed = 'process_events';

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_network TO {db}.ev_network
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['executable'] AS exe, columns['direction'] AS direction, columns['protocol'] AS protocol,
       columns['remote_address'] AS remote_address, toUInt16OrZero(columns['remote_port']) AS remote_port,
       toUInt16OrZero(columns['local_port']) AS local_port, lower(columns['sni']) AS sni,
       toUInt32OrZero(columns['count']) AS count, toUInt64OrZero(columns['bytes_sent']) AS bytes_sent,
       toUInt64OrZero(columns['bytes_received']) AS bytes_received, columns['container_id'] AS container_id
FROM {db}.events WHERE feed = 'network_connections';

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_dns TO {db}.ev_dns
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['executable'] AS exe, lower(columns['query']) AS query, columns['query_type'] AS query_type,
       columns['resolver'] AS resolver, toUInt32OrZero(columns['count']) AS count,
       columns['container_id'] AS container_id
FROM {db}.events WHERE feed = 'dns_events';

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_file TO {db}.ev_file
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['executable'] AS exe, columns['action'] AS action, columns['target_path'] AS target_path,
       columns['dest_path'] AS dest_path, toUInt32OrZero(columns['count']) AS count,
       columns['container_id'] AS container_id
FROM {db}.events WHERE feed = 'file_events';

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_auth TO {db}.ev_auth
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id, feed,
       toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid, toUInt32OrZero(columns['pid']) AS pid,
       toUInt32OrZero(columns['type']) AS type, columns['message'] AS message, columns['path'] AS path,
       columns['address'] AS address, columns['terminal'] AS terminal, columns['entity'] AS entity,
       columns['action'] AS action, columns['name'] AS name, columns['executable'] AS exe
FROM {db}.events WHERE feed IN ('user_events', 'account_events');

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_detection TO {db}.ev_detection
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       columns['alert_id'] AS alert_id, columns['severity'] AS severity, columns['policy_id'] AS policy_id,
       columns['name'] AS name, arrayFilter(x -> x != '', splitByChar(',', columns['mitre'])) AS mitre,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrZero(columns['ppid']) AS ppid, columns['uid'] AS uid,
       columns['user'] AS user, columns['exe'] AS exe, columns['parent_exe'] AS parent_exe,
       columns['cmdline'] AS cmdline, columns['container_id'] AS container_id,
       lower(columns['sha256']) AS sha256, columns['details'] AS details, columns['subject'] AS subject,
       columns['actions'] AS actions, columns['alert_group_id'] AS alert_group_id,
       columns['incident_id'] AS incident_id, columns['image_name'] AS image_name,
       columns['container_name'] AS container_name
FROM {db}.events WHERE feed = 'detections';

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ev_av TO {db}.ev_av
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, device_id, observed_at, received_at, event_id, feed,
       columns['event_id'] AS agent_event_id, columns['kind'] AS kind, columns['threat_name'] AS threat_name,
       columns['threat_type'] AS threat_type, columns['path'] AS path, lower(columns['sha256']) AS sha256,
       columns['succeeded'] AS succeeded, columns['result'] AS result, columns['trigger'] AS trigger,
       columns['quarantine_id'] AS quarantine_id, columns['correlation_id'] AS correlation_id,
       toUInt32OrZero(columns['pid']) AS pid, columns['severity'] AS severity, columns['findings'] AS findings,
       columns['scan_id'] AS scan_id, columns['scan_name'] AS scan_name,
       toUInt64OrZero(columns['files_scanned']) AS files_scanned, toUInt64OrZero(columns['threats']) AS threats,
       toUInt64OrZero(columns['errors']) AS errors, toUInt64OrZero(columns['duration_s']) AS duration_s
FROM {db}.events WHERE feed IN ('av_events', 'av_scans');

CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_ioc TO {db}.ioc
DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT tenant_id, pair.1 AS kind, pair.2 AS value, device_id, feed, observed_at, received_at, event_id
FROM {db}.events
ARRAY JOIN multiIf(
    feed = 'network_connections',
        [('ip', columns['remote_address']), ('domain', lower(columns['sni'])), ('path', columns['executable'])],
    feed = 'dns_events', [('domain', lower(columns['query'])), ('path', columns['executable'])],
    feed = 'process_events', [('path', columns['path'])],
    feed = 'file_events',
        [('path', columns['target_path']), ('path', columns['dest_path']), ('path', columns['executable'])],
    feed = 'detections',
        [('sha256', lower(columns['sha256'])), ('path', columns['exe']), ('user', columns['user'])],
    feed = 'av_events', [('sha256', lower(columns['sha256'])), ('path', columns['path'])],
    feed = 'account_events', [('user', columns['name'])],
    feed = 'user_events',
        [(if(isIPv4String(columns['address']) OR isIPv6String(columns['address']), 'ip', 'domain'),
          lower(columns['address']))],
    CAST([], 'Array(Tuple(String, String))')
) AS pair
WHERE pair.2 != '';
-- Rows that arrived before this migration are back-filled by `openedr.clickhouse.migrate()`
-- (INSERT INTO <target> <view query> for every view a migration creates).
