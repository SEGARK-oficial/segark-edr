-- Process inventory (docs/features/inventario-de-processos.md): the agent sends one process_events row per process
-- already running when its sensor starts (and once a day), so the process tree reaches the root (init / System) and
-- the daemons started before the sensor. Windows agents mark the row `action = snapshot`; Linux agents send the row
-- of their live table, where the exec's `mode` (normally `execve`) says `snapshot`. Both land as
-- `action = 'snapshot'` here, so the tree, the story and the Busca tell an inventoried process from an exec.
--
-- MODIFY QUERY keeps the view and the table (no backfill: older rows have no inventory).

ALTER TABLE {db}.mv_ev_process MODIFY QUERY
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrZero(columns['parent']) AS ppid,
       toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['path'] AS path, columns['cmdline'] AS cmdline, columns['eid'] AS eid,
       columns['process_guid'] AS process_guid, columns['parent_guid'] AS parent_guid,
       toUInt32OrDefault(columns['euid'], toUInt32(4294967295)) AS euid,
       if(columns['action'] != '', lower(columns['action']),
          if(lower(columns['mode']) = 'snapshot', 'snapshot', '')) AS action,
       toUInt32OrDefault(columns['gid'], toUInt32(4294967295)) AS gid,
       toUInt32OrDefault(columns['egid'], toUInt32(4294967295)) AS egid,
       if(columns['username'] != '', columns['username'], columns['user']) AS username,
       columns['groupname'] AS groupname,
       columns['user_sid'] AS user_sid,
       lower(columns['integrity']) AS integrity,
       if(match(lower(columns['sha256']), '^[0-9a-f]{64}$'), lower(columns['sha256']), '') AS sha256
FROM {db}.events WHERE feed = 'process_events';
