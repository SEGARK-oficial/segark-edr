-- Detailed processes (docs/features/processos-detalhados.md): the account, group and binary hash of each exec, so a
-- process row in the data lake answers "who ran what, as whom, which file" the way a live process listing does.
--
-- Linux agents send gid / euid / egid (real ids from the exec commit), username / groupname (local account names)
-- and sha256 (only when the agent already had the file's digest cached: the hash never delays the event). Windows
-- agents already send user (DOMAIN\name), user_sid and integrity on start rows, and sha256 now. Every column is
-- optional: an agent that does not send it leaves '' (or 4294967295 for an id, "não informado" like uid / euid).
--
-- `username` is one column for both systems (Linux `username`, Windows `user`). A sha256 that is not 64 hex digits
-- is dropped (''), so the IOC hunt and the bloom index only ever see real digests.
--
-- No backfill: rows already in ev_process keep the defaults. The Windows identity columns of older rows stay in
-- `events.columns` (the canonical copy) and the Busca reads them there through the raw feed columns.

ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS gid UInt32 DEFAULT 4294967295 AFTER euid;
ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS egid UInt32 DEFAULT 4294967295 AFTER gid;
ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS username String AFTER egid;
ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS groupname String AFTER username;
ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS user_sid String AFTER groupname;
ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS integrity LowCardinality(String) AFTER user_sid;
ALTER TABLE {db}.ev_process ADD COLUMN IF NOT EXISTS sha256 String AFTER integrity;
ALTER TABLE {db}.ev_process ADD INDEX IF NOT EXISTS idx_sha256 sha256 TYPE bloom_filter(0.01) GRANULARITY 4;
ALTER TABLE {db}.ev_process ADD INDEX IF NOT EXISTS idx_username username TYPE bloom_filter(0.01) GRANULARITY 4;

ALTER TABLE {db}.mv_ev_process MODIFY QUERY
SELECT tenant_id, device_id, observed_at, received_at, event_id,
       toUInt32OrZero(columns['pid']) AS pid, toUInt32OrZero(columns['parent']) AS ppid,
       toUInt32OrDefault(columns['uid'], toUInt32(4294967295)) AS uid,
       columns['path'] AS path, columns['cmdline'] AS cmdline, columns['eid'] AS eid,
       columns['process_guid'] AS process_guid, columns['parent_guid'] AS parent_guid,
       toUInt32OrDefault(columns['euid'], toUInt32(4294967295)) AS euid,
       lower(columns['action']) AS action,
       toUInt32OrDefault(columns['gid'], toUInt32(4294967295)) AS gid,
       toUInt32OrDefault(columns['egid'], toUInt32(4294967295)) AS egid,
       if(columns['username'] != '', columns['username'], columns['user']) AS username,
       columns['groupname'] AS groupname,
       columns['user_sid'] AS user_sid,
       lower(columns['integrity']) AS integrity,
       if(match(lower(columns['sha256']), '^[0-9a-f]{64}$'), lower(columns['sha256']), '') AS sha256
FROM {db}.events WHERE feed = 'process_events';

-- The exec's hash in the indicator index: a sha256 hunt (and the story's hash prevalence) finds every host that ran
-- the file, not only the ones where it was detected. Same view, one more pair on process_events; MODIFY QUERY keeps
-- the view (no backfill over `events`: older rows carry no sha256 anyway).
ALTER TABLE {db}.mv_ioc MODIFY QUERY
SELECT tenant_id, pair.1 AS kind, pair.2 AS value, device_id, feed, observed_at, received_at, event_id
FROM {db}.events
ARRAY JOIN multiIf(
    feed = 'network_connections',
        [('ip', columns['remote_address']), ('domain', lower(columns['sni'])), ('path', columns['executable'])],
    feed = 'dns_events', [('domain', lower(columns['query'])), ('path', columns['executable'])],
    feed = 'process_events',
        [('path', columns['path']),
         ('sha256', if(match(lower(columns['sha256']), '^[0-9a-f]{64}$'), lower(columns['sha256']), ''))],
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
