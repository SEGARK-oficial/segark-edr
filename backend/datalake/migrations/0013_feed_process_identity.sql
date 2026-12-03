-- The process identity on the file, network and DNS feeds (docs/features/historia-do-incidente.md, "Identidade do
-- processo nos feeds"). `process_guid` is the same value `process_events` and `detections` carry
-- (`<kboot8>:<pid>:<start_ticks>` on Linux, `win:<pid>:<CreateTime>` on Windows): with it a file, a connection or a
-- query names the process that made it, instead of being tied to it by pid + the time the process was alive.
-- Optional text, '' when the agent did not send it: every agent released so far, so nothing changes for them. A row
-- that arrived before this migration keeps '' (the agents that wrote it sent no guid).

ALTER TABLE {db}.ev_file ADD COLUMN IF NOT EXISTS process_guid String AFTER container_id;
ALTER TABLE {db}.ev_file ADD INDEX IF NOT EXISTS idx_process_guid process_guid TYPE bloom_filter(0.01) GRANULARITY 4;

ALTER TABLE {db}.mv_ev_file MODIFY QUERY
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['executable'] AS exe, columns['action'] AS action, columns['target_path'] AS target_path,
       columns['dest_path'] AS dest_path, toUInt32OrZero(columns['count']) AS count,
       columns['container_id'] AS container_id, columns['process_guid'] AS process_guid
FROM {db}.events WHERE feed = 'file_events';

ALTER TABLE {db}.ev_network ADD COLUMN IF NOT EXISTS process_guid String AFTER container_id;
ALTER TABLE {db}.ev_network ADD INDEX IF NOT EXISTS idx_process_guid process_guid TYPE bloom_filter(0.01) GRANULARITY 4;

ALTER TABLE {db}.mv_ev_network MODIFY QUERY
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['executable'] AS exe, columns['direction'] AS direction, columns['protocol'] AS protocol,
       columns['remote_address'] AS remote_address, toUInt16OrZero(columns['remote_port']) AS remote_port,
       toUInt16OrZero(columns['local_port']) AS local_port, lower(columns['sni']) AS sni,
       toUInt32OrZero(columns['count']) AS count, toUInt64OrZero(columns['bytes_sent']) AS bytes_sent,
       toUInt64OrZero(columns['bytes_received']) AS bytes_received, columns['container_id'] AS container_id,
       columns['process_guid'] AS process_guid
FROM {db}.events WHERE feed = 'network_connections';

ALTER TABLE {db}.ev_dns ADD COLUMN IF NOT EXISTS process_guid String AFTER container_id;
ALTER TABLE {db}.ev_dns ADD INDEX IF NOT EXISTS idx_process_guid process_guid TYPE bloom_filter(0.01) GRANULARITY 4;

ALTER TABLE {db}.mv_ev_dns MODIFY QUERY
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['executable'] AS exe, lower(columns['query']) AS query, columns['query_type'] AS query_type,
       columns['resolver'] AS resolver, toUInt32OrZero(columns['count']) AS count,
       columns['container_id'] AS container_id, columns['process_guid'] AS process_guid
FROM {db}.events WHERE feed = 'dns_events';
