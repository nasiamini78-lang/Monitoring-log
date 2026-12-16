-- Removes ONLY what schema_pg.sql created (use only on a database that has no data you want to keep).
\set ON_ERROR_STOP on
BEGIN;
DROP FUNCTION IF EXISTS didban_ensure_event_partitions(double precision, integer);
DROP FUNCTION IF EXISTS didban_drop_old_event_partitions(double precision);
DROP TABLE IF EXISTS events CASCADE;
DROP TABLE IF EXISTS event_receipts, archive_queue, file_permissions, inventory_scans, inventory,
    logon_cache, seen_ids, rollup_days, daily_stats, integrity, state, settings, rules, custom_rules,
    case_assignments, cases, audit_log, sessions, sender_status, sender_access, devices, accounts CASCADE;
COMMIT;
