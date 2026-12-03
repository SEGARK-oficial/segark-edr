-- Fase 0, F1 (2026-11-26): deduplication at write time, not only behind FINAL.
-- A non-replicated MergeTree keeps no insert tokens by default (non_replicated_deduplication_window = 0), so a
-- batch written twice (a resend after a lost answer, a client timeout while the server kept writing) was stored
-- twice and only FINAL hid it. The gateway now sends each batch as one synchronous INSERT with
-- insert_deduplication_token = device:batchId:body_sha256 (openedr/clickhouse.py); these tables keep the last
-- 100 000 tokens (blocks), hours of traffic, far more than the gap between a failed attempt and the agent's resend
-- (the feed_batch ledger in PostgreSQL answers older resends without writing anything). The tokens live in memory
-- (about 100 bytes each) and in the table's deduplication_logs directory.
-- Every table a materialized view over events fills gets the same window: on 24.3 a view still receives the block
-- its source dropped as a duplicate, and each target deduplicates on its own (token suffixed by the view's id).
-- A new view's target table must get it too (tests/test_feed_ingest_robustness.py checks every one).
ALTER TABLE {db}.events MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ev_process MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ev_network MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ev_dns MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ev_file MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ev_auth MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ev_detection MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ev_av MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ev_container MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ev_secpolicy MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ev_fim MODIFY SETTING non_replicated_deduplication_window = 100000;
ALTER TABLE {db}.ioc MODIFY SETTING non_replicated_deduplication_window = 100000;
