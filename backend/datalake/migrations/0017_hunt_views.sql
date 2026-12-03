-- Hunting with SQL (docs/features/hunting-sql.md): a stable vocabulary of views over the typed tables, in a database
-- of its own ({db}_hunt). The hunt engine (openedr/hunt.py) runs the analyst's SQL with {db}_hunt as the current
-- database, so a bare name (process, file, events...) always means a view, never a raw table of {db}; names qualified
-- with another database are refused before anything runs.
--
-- Every view:
-- * runs with its definer's privileges (SQL SECURITY DEFINER, the owner that applies the migrations) and filters
--   tenant_id = getSetting('SQL_openedr_tenant') itself. The query settings stay the caller's: for the tenant's
--   hunter (openedr/clickhouse.py, `<db>_h_<hex>`) that setting is CONST in its profile, so it cannot be changed, and
--   the hunter's role has SELECT on {db}_hunt.* only: it cannot read a raw table, a system table or a table function,
--   whatever SQL reaches the server. EVERY view (internal ones included) must keep the tenant filter: it is the
--   isolation (tests/test_hunt_security.py reads each view as two tenants);
-- * reads only the window the backend sends as the query settings SQL_openedr_from / SQL_openedr_to (ISO 8601 UTC);
--   SETTINGS is refused in the analyst's SQL, so the window cannot be widened. A query without them fails
--   ("Unknown setting"): the views are not usable outside the hunt engine;
-- * brings time (DateTime64(3) UTC), device_id, device_name, device_os and event_id.
--
-- The process of a file, network or DNS row is resolved by ASOF on the last exec/start/snapshot of the same pid on the
-- same device up to the row's time (one hash table per query, built from the window plus one day before it, so a
-- process started the day before is found; the daily process inventory covers older ones). When the row (or the
-- child, for a parent) carries a guid, a resolved process with another guid is discarded: a wrong process is worse
-- than none. The agents do not fill process_guid on these feeds yet (docs/AGENT_FEEDS.md).
--
-- Internal views start with '_' and are refused by the engine's validator (not part of the vocabulary).
-- CREATE OR REPLACE: re-running the migration (a fresh ledger in the tests) replaces the views in place.

CREATE TABLE IF NOT EXISTS {db}.device_dim
(
    tenant_id LowCardinality(String), device_id String, hostname String, os LowCardinality(String),
    os_name String, updated_at DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (tenant_id, device_id);

CREATE DATABASE IF NOT EXISTS {db}_hunt;

CREATE OR REPLACE VIEW {db}_hunt._device DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT device_id, argMax(hostname, updated_at) AS device_name, argMax(os, updated_at) AS device_os
FROM {db}.device_dim
-- A row dated in the future (a wrong clock) would win argMax and the merges: `openedr sync-device-dim` deletes it.
WHERE tenant_id = getSetting('SQL_openedr_tenant')
GROUP BY device_id;

CREATE OR REPLACE VIEW {db}_hunt._proc_image DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT device_id, pid, ppid, observed_at, process_guid, parent_guid, path, cmdline, sha256, username, uid
FROM {db}.ev_process
WHERE tenant_id = getSetting('SQL_openedr_tenant')
  AND observed_at >= parseDateTime64BestEffort(getSetting('SQL_openedr_from')) - INTERVAL 1 DAY
  AND observed_at < parseDateTime64BestEffort(getSetting('SQL_openedr_to'))
  AND action IN ('', 'exec', 'start', 'snapshot');

CREATE OR REPLACE VIEW {db}_hunt._proc_context DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT c.device_id AS device_id, c.pid AS pid, c.observed_at AS observed_at, c.process_guid AS process_guid,
       c.path AS path, c.cmdline AS cmdline, c.sha256 AS sha256, c.username AS username,
       if(c.parent_guid = '' OR par.process_guid = c.parent_guid, par.path, '') AS parent_path
FROM {db}_hunt._proc_image AS c
ASOF LEFT JOIN {db}_hunt._proc_image AS par
    ON par.device_id = c.device_id AND par.pid = c.ppid AND c.observed_at >= par.observed_at;

CREATE OR REPLACE VIEW {db}_hunt.process DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT toDateTime64(p.observed_at, 3, 'UTC') AS time, p.device_id AS device_id, d.device_name AS device_name,
       d.device_os AS device_os, toString(p.event_id) AS event_id,
       if(p.action = '', 'exec', p.action) AS action,
       p.pid AS process_pid, p.process_guid AS process_guid,
       replaceRegexpOne(p.path, '^.*[\\\\/]', '') AS process_name, p.path AS process_path,
       p.cmdline AS process_command_line, p.sha256 AS process_sha256,
       p.uid AS process_uid, p.euid AS process_euid, p.gid AS process_gid, p.egid AS process_egid,
       p.username AS user_name, p.groupname AS group_name, p.user_sid AS user_sid, p.integrity AS integrity,
       p.ppid AS parent_pid,
       if(p.parent_guid != '', p.parent_guid, par.process_guid) AS parent_guid,
       if(p.parent_guid = '' OR par.process_guid = p.parent_guid, par.path, '') AS parent_path,
       replaceRegexpOne(parent_path, '^.*[\\\\/]', '') AS parent_name,
       if(p.parent_guid = '' OR par.process_guid = p.parent_guid, par.cmdline, '') AS parent_command_line
FROM
(
    SELECT * FROM {db}.ev_process
    WHERE tenant_id = getSetting('SQL_openedr_tenant')
      AND observed_at >= parseDateTime64BestEffort(getSetting('SQL_openedr_from'))
      AND observed_at < parseDateTime64BestEffort(getSetting('SQL_openedr_to'))
) AS p
ASOF LEFT JOIN {db}_hunt._proc_image AS par
    ON par.device_id = p.device_id AND par.pid = p.ppid AND p.observed_at >= par.observed_at
LEFT JOIN {db}_hunt._device AS d ON d.device_id = p.device_id;

CREATE OR REPLACE VIEW {db}_hunt.file DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT toDateTime64(f.observed_at, 3, 'UTC') AS time, f.device_id AS device_id, d.device_name AS device_name,
       d.device_os AS device_os, toString(f.event_id) AS event_id,
       f.action AS action, f.target_path AS file_path, f.dest_path AS file_dest_path, f.count AS count,
       f.container_id AS container_id,
       f.pid AS process_pid,
       if(f.process_guid != '', f.process_guid, pr.process_guid) AS process_guid,
       if((f.process_guid = '' OR pr.process_guid = f.process_guid) AND pr.path != '', pr.path, if(match(f.exe, '^(/|[A-Za-z]:[\\\\/])'), f.exe, '')) AS process_path,
       replaceRegexpOne(if(process_path != '', process_path, f.exe), '^.*[\\\\/]', '') AS process_name,
       f.exe AS process_exe_raw,
       if((f.process_guid = '' OR pr.process_guid = f.process_guid), pr.cmdline, '') AS process_command_line, if((f.process_guid = '' OR pr.process_guid = f.process_guid), pr.sha256, '') AS process_sha256,
       if((f.process_guid = '' OR pr.process_guid = f.process_guid), pr.username, '') AS user_name, f.uid AS process_uid,
       if((f.process_guid = '' OR pr.process_guid = f.process_guid), pr.parent_path, '') AS parent_path, replaceRegexpOne(parent_path, '^.*[\\\\/]', '') AS parent_name
FROM
(
    SELECT * FROM {db}.ev_file
    WHERE tenant_id = getSetting('SQL_openedr_tenant')
      AND observed_at >= parseDateTime64BestEffort(getSetting('SQL_openedr_from'))
      AND observed_at < parseDateTime64BestEffort(getSetting('SQL_openedr_to'))
) AS f
ASOF LEFT JOIN {db}_hunt._proc_context AS pr
    ON pr.device_id = f.device_id AND pr.pid = f.pid AND f.observed_at >= pr.observed_at
LEFT JOIN {db}_hunt._device AS d ON d.device_id = f.device_id;

CREATE OR REPLACE VIEW {db}_hunt.network DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT toDateTime64(n.observed_at, 3, 'UTC') AS time, n.device_id AS device_id, d.device_name AS device_name,
       d.device_os AS device_os, toString(n.event_id) AS event_id,
       n.direction AS direction, n.protocol AS protocol, n.local_port AS src_port, n.remote_address AS dst_ip,
       n.remote_port AS dst_port, n.sni AS sni, n.bytes_received AS bytes_in, n.bytes_sent AS bytes_out,
       n.count AS count, n.container_id AS container_id,
       n.pid AS process_pid,
       if(n.process_guid != '', n.process_guid, pr.process_guid) AS process_guid,
       if((n.process_guid = '' OR pr.process_guid = n.process_guid) AND pr.path != '', pr.path, if(match(n.exe, '^(/|[A-Za-z]:[\\\\/])'), n.exe, '')) AS process_path,
       replaceRegexpOne(if(process_path != '', process_path, n.exe), '^.*[\\\\/]', '') AS process_name,
       n.exe AS process_exe_raw,
       if((n.process_guid = '' OR pr.process_guid = n.process_guid), pr.cmdline, '') AS process_command_line, if((n.process_guid = '' OR pr.process_guid = n.process_guid), pr.sha256, '') AS process_sha256,
       if((n.process_guid = '' OR pr.process_guid = n.process_guid), pr.username, '') AS user_name, n.uid AS process_uid,
       if((n.process_guid = '' OR pr.process_guid = n.process_guid), pr.parent_path, '') AS parent_path, replaceRegexpOne(parent_path, '^.*[\\\\/]', '') AS parent_name
FROM
(
    SELECT * FROM {db}.ev_network
    WHERE tenant_id = getSetting('SQL_openedr_tenant')
      AND observed_at >= parseDateTime64BestEffort(getSetting('SQL_openedr_from'))
      AND observed_at < parseDateTime64BestEffort(getSetting('SQL_openedr_to'))
) AS n
ASOF LEFT JOIN {db}_hunt._proc_context AS pr
    ON pr.device_id = n.device_id AND pr.pid = n.pid AND n.observed_at >= pr.observed_at
LEFT JOIN {db}_hunt._device AS d ON d.device_id = n.device_id;

CREATE OR REPLACE VIEW {db}_hunt.dns DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT toDateTime64(q.observed_at, 3, 'UTC') AS time, q.device_id AS device_id, d.device_name AS device_name,
       d.device_os AS device_os, toString(q.event_id) AS event_id,
       q.query AS query, q.query_type AS query_type, q.resolver AS resolver, q.count AS count,
       q.pid AS process_pid,
       if(q.process_guid != '', q.process_guid, pr.process_guid) AS process_guid,
       if((q.process_guid = '' OR pr.process_guid = q.process_guid) AND pr.path != '', pr.path, if(match(q.exe, '^(/|[A-Za-z]:[\\\\/])'), q.exe, '')) AS process_path,
       replaceRegexpOne(if(process_path != '', process_path, q.exe), '^.*[\\\\/]', '') AS process_name,
       q.exe AS process_exe_raw,
       if((q.process_guid = '' OR pr.process_guid = q.process_guid), pr.cmdline, '') AS process_command_line, if((q.process_guid = '' OR pr.process_guid = q.process_guid), pr.sha256, '') AS process_sha256,
       if((q.process_guid = '' OR pr.process_guid = q.process_guid), pr.username, '') AS user_name, q.uid AS process_uid,
       if((q.process_guid = '' OR pr.process_guid = q.process_guid), pr.parent_path, '') AS parent_path, replaceRegexpOne(parent_path, '^.*[\\\\/]', '') AS parent_name
FROM
(
    SELECT * FROM {db}.ev_dns
    WHERE tenant_id = getSetting('SQL_openedr_tenant')
      AND observed_at >= parseDateTime64BestEffort(getSetting('SQL_openedr_from'))
      AND observed_at < parseDateTime64BestEffort(getSetting('SQL_openedr_to'))
) AS q
ASOF LEFT JOIN {db}_hunt._proc_context AS pr
    ON pr.device_id = q.device_id AND pr.pid = q.pid AND q.observed_at >= pr.observed_at
LEFT JOIN {db}_hunt._device AS d ON d.device_id = q.device_id;

CREATE OR REPLACE VIEW {db}_hunt.auth DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT toDateTime64(a.observed_at, 3, 'UTC') AS time, a.device_id AS device_id, d.device_name AS device_name,
       d.device_os AS device_os, toString(a.event_id) AS event_id,
       a.feed AS feed, a.type AS type, a.action AS action,
       if(a.name != '', a.name, extract(a.message, 'user=([^ ]+)')) AS user_name, a.uid AS uid,
       a.address AS src_ip, a.terminal AS terminal, a.message AS message,
       a.pid AS process_pid, a.exe AS process_path
FROM
(
    SELECT * FROM {db}.ev_auth
    WHERE tenant_id = getSetting('SQL_openedr_tenant')
      AND observed_at >= parseDateTime64BestEffort(getSetting('SQL_openedr_from'))
      AND observed_at < parseDateTime64BestEffort(getSetting('SQL_openedr_to'))
) AS a
LEFT JOIN {db}_hunt._device AS d ON d.device_id = a.device_id;

CREATE OR REPLACE VIEW {db}_hunt.detection DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT toDateTime64(x.observed_at, 3, 'UTC') AS time, x.device_id AS device_id, d.device_name AS device_name,
       d.device_os AS device_os, toString(x.event_id) AS event_id,
       x.alert_id AS alert_id, x.rule_id AS rule_id, x.name AS rule_name, x.severity AS severity, x.mitre AS mitre,
       x.pid AS process_pid, x.process_guid AS process_guid,
       replaceRegexpOne(x.exe, '^.*[\\\\/]', '') AS process_name, x.exe AS process_path,
       x.cmdline AS process_command_line, x.sha256 AS process_sha256,
       toUInt32OrDefault(x.uid, toUInt32(4294967295)) AS process_uid,
       toUInt32OrDefault(x.euid, toUInt32(4294967295)) AS process_euid,
       x.user AS user_name,
       x.ppid AS parent_pid, x.parent_guid AS parent_guid,
       replaceRegexpOne(x.parent_exe, '^.*[\\\\/]', '') AS parent_name, x.parent_exe AS parent_path,
       x.parent_cmdline AS parent_command_line,
       x.target_path AS target_path, x.lineage AS lineage
FROM
(
    SELECT * FROM {db}.ev_detection
    WHERE tenant_id = getSetting('SQL_openedr_tenant')
      AND observed_at >= parseDateTime64BestEffort(getSetting('SQL_openedr_from'))
      AND observed_at < parseDateTime64BestEffort(getSetting('SQL_openedr_to'))
) AS x
LEFT JOIN {db}_hunt._device AS d ON d.device_id = x.device_id;

CREATE OR REPLACE VIEW {db}_hunt.av DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT toDateTime64(v.observed_at, 3, 'UTC') AS time, v.device_id AS device_id, d.device_name AS device_name,
       d.device_os AS device_os, toString(v.event_id) AS event_id,
       v.kind AS kind, v.threat_name AS threat_name, v.path AS file_path, v.sha256 AS file_sha256,
       v.result AS action,
       toUInt8(v.succeeded = 'true' AND v.result IN ('quarantined', 'blocked', 'deleted', 'killed')) AS blocked,
       if(v.process_guid != '', v.process_guid, pr.process_guid) AS process_guid,
       if(v.pid != 0 AND (v.process_guid = '' OR pr.process_guid = v.process_guid), pr.path, '') AS process_path
FROM
(
    SELECT * FROM {db}.ev_av
    WHERE tenant_id = getSetting('SQL_openedr_tenant')
      AND observed_at >= parseDateTime64BestEffort(getSetting('SQL_openedr_from'))
      AND observed_at < parseDateTime64BestEffort(getSetting('SQL_openedr_to'))
) AS v
ASOF LEFT JOIN {db}_hunt._proc_image AS pr
    ON pr.device_id = v.device_id AND pr.pid = v.pid AND v.observed_at >= pr.observed_at
LEFT JOIN {db}_hunt._device AS d ON d.device_id = v.device_id;

CREATE OR REPLACE VIEW {db}_hunt.fim DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT toDateTime64(m.observed_at, 3, 'UTC') AS time, m.device_id AS device_id, d.device_name AS device_name,
       d.device_os AS device_os, toString(m.event_id) AS event_id,
       m.change AS change, m.target_kind AS target_kind, m.path AS path, m.value_name AS value_name,
       m.value_type AS value_type, m.user AS user_name, m.process AS process_name
FROM
(
    SELECT * FROM {db}.ev_fim
    WHERE tenant_id = getSetting('SQL_openedr_tenant')
      AND observed_at >= parseDateTime64BestEffort(getSetting('SQL_openedr_from'))
      AND observed_at < parseDateTime64BestEffort(getSetting('SQL_openedr_to'))
) AS m
LEFT JOIN {db}_hunt._device AS d ON d.device_id = m.device_id;

CREATE OR REPLACE VIEW {db}_hunt.events DEFINER = CURRENT_USER SQL SECURITY DEFINER AS
SELECT toDateTime64(e.observed_at, 3, 'UTC') AS time, e.device_id AS device_id, d.device_name AS device_name,
       d.device_os AS device_os, toString(e.event_id) AS event_id, e.feed AS feed, e.columns AS columns
FROM
(
    SELECT * FROM {db}.events
    WHERE tenant_id = getSetting('SQL_openedr_tenant')
      AND observed_at >= parseDateTime64BestEffort(getSetting('SQL_openedr_from'))
      AND observed_at < parseDateTime64BestEffort(getSetting('SQL_openedr_to'))
) AS e
LEFT JOIN {db}_hunt._device AS d ON d.device_id = e.device_id
