-- scripts/db/remediate_02_dangling_and_cross_job.sql
-- MANUAL, HUMAN-REVIEW-ONLY FORENSIC ARCHIVE & REPAIR TEMPLATE.
--
-- Purpose:
--   Capture dangling execution_id / audit_execution_id references and cross-job
--   mismatches across findings, audit_reports, scanner_executions, and
--   phase_ledger. NEVER blindly auto-reparent or auto-delete these rows: each
--   mismatch indicates historical corruption or potential cross-job isolation
--   anomalies requiring human ownership review.
--
-- Terminal trigger note:
--   - findings: blocked by findings_frozen_with_execution (UPDATE job_id or
--     UPDATE/DELETE on terminal execution).
--   - audit_reports: blocked by audit_reports_freeze_when_execution_terminal
--     on terminal execution DELETE or reparent to terminal execution.
--   - scanner_executions: blocked by scanner_executions_immutable_delete on
--     terminal row DELETE (audit_execution_id is NOT NULL).
--   - phase_ledger: has no triggers.
--
-- Any approved repair must run inside a single transaction with:
--   1. Verified pg_dump backup.
--   2. Forensic export into immutable archive table.
--   3. Narrowly scoped DISABLE TRIGGER <exact_name> -> UPDATE/DELETE with
--      exact row-count assertion -> ENABLE TRIGGER <exact_name>.
--   4. Followed by scripts/db/remediate_06_validate_and_create_missing.sql.

-- STEP 1 (READ-ONLY FORENSIC INSPECTION):
SELECT 'findings' AS tbl, f.id, f.job_id AS child_job_id, f.execution_id,
       e.job_id AS exec_job_id, e.status AS exec_status
FROM public.findings f
LEFT JOIN public.audit_executions e ON e.id = f.execution_id
WHERE f.execution_id IS NOT NULL AND (e.id IS NULL OR f.job_id <> e.job_id)
UNION ALL
SELECT 'audit_reports', r.id, r.job_id, r.execution_id, e.job_id, e.status
FROM public.audit_reports r
LEFT JOIN public.audit_executions e ON e.id = r.execution_id
WHERE r.execution_id IS NOT NULL AND (e.id IS NULL OR r.job_id <> e.job_id)
UNION ALL
SELECT 'scanner_executions', s.id, s.job_id, s.audit_execution_id, e.job_id, e.status
FROM public.scanner_executions s
LEFT JOIN public.audit_executions e ON e.id = s.audit_execution_id
WHERE e.id IS NULL OR s.job_id <> e.job_id
UNION ALL
SELECT 'phase_ledger', p.id, p.job_id, p.execution_id, e.job_id, e.status
FROM public.phase_ledger p
LEFT JOIN public.audit_executions e ON e.id = p.execution_id
WHERE p.execution_id IS NOT NULL AND (e.id IS NULL OR p.job_id <> e.job_id);

-- STEP 2 (TEMPLATE FOR APPROVED PHASE_LEDGER NULL-OUT OF DANGLING execution_id):
-- Uncomment only after human approval and set expected_count explicitly.
--
-- \set expected_count -1
-- \set ON_ERROR_STOP on
-- BEGIN;
-- SET LOCAL lock_timeout = '5s';
-- SET LOCAL statement_timeout = '60s';
-- CREATE TABLE IF NOT EXISTS public._repair_backup_phase_ledger_exec AS
--   SELECT p.*, NOW() AS archived_at FROM public.phase_ledger p WHERE false;
-- WITH bad AS (
--     SELECT p.id FROM public.phase_ledger p
--     WHERE p.execution_id IS NOT NULL
--       AND NOT EXISTS (SELECT 1 FROM public.audit_executions e WHERE e.id = p.execution_id)
-- ),
-- archived AS (
--     INSERT INTO public._repair_backup_phase_ledger_exec
--     SELECT p.*, NOW() FROM public.phase_ledger p JOIN bad ON bad.id = p.id
--     RETURNING id
-- ),
-- fixed AS (
--     UPDATE public.phase_ledger p SET execution_id = NULL
--     FROM archived a WHERE p.id = a.id
--     RETURNING p.id
-- )
-- SELECT set_config('firecrow.actual_count', COUNT(*)::text, true) FROM fixed;
-- SELECT set_config('firecrow.expected_count', :'expected_count', true);
-- DO $$
-- DECLARE
--     actual_cnt bigint := current_setting('firecrow.actual_count')::bigint;
--     expected_cnt bigint := current_setting('firecrow.expected_count')::bigint;
-- BEGIN
--     IF expected_cnt < 0 THEN
--         RAISE EXCEPTION 'Refusing to run: set expected_count to approved exact row count';
--     END IF;
--     IF actual_cnt <> expected_cnt THEN
--         RAISE EXCEPTION 'Row-count assertion failed: % <> %. Rolling back.', actual_cnt, expected_cnt;
--     END IF;
-- END $$;
-- COMMIT;
