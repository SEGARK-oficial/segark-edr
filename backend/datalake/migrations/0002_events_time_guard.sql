-- N-02/N-14: the agent-supplied time no longer controls retention, and a confirmed batch is fsynced.
-- observed_at is clamped by the gateway to [received - 15 days, received + 1 day]; the original value
-- is kept in observed_raw and time_flag = 'clamped' marks the row.
ALTER TABLE {db}.events ADD COLUMN IF NOT EXISTS observed_raw UInt32 DEFAULT 0 AFTER observed_at;
ALTER TABLE {db}.events ADD COLUMN IF NOT EXISTS time_flag LowCardinality(String) DEFAULT '' AFTER observed_raw;
ALTER TABLE {db}.events MODIFY SETTING fsync_after_insert = 1, fsync_part_directory = 1;
