-- scripts/db/remediate_03_orphan_phase_ledger.sql
-- MANUAL, APPROVAL-REQUIRED REMEDIATION TEMPLATE (DO NOT RUN BLINDLY).
--
-- Purpose:
--   Archive and remove phase_ledger rows whose job_id no longer exists in
--   public.audit_jobs so phase_ledger_job_fkey can be validated.
--   phase_ledger has no triggers; rows are preserved in
--   public._repair_backup_orphan_phase_ledger before removal.
--
-- Prerequisites:
--   1. Verified pg_dump backup.
--   2. Human confirmation that referenced jobs were intentionally purged.
--   3. Replace -1 with exact approved count.

-- STEP 1 (READ-ONLY PREVIEW):
-- SELECT p.id, p.job_id, p.execution_id, p.phase_name, p.status, p.created_at
-- FROM public.phase_ledger p
-- WHERE NOT EXISTS (SELECT 1 FROM public.audit_jobs j WHERE j.id = p.job_id)
-- ORDER BY p.created_at ASC;

\set expected_delete_count -1
\set ON_ERROR_STOP on

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE IF NOT EXISTS public._repair_backup_orphan_phase_ledger AS
SELECT p.*, NOW() AS archived_at
FROM public.phase_ledger p
WHERE false;
REVOKE ALL ON public._repair_backup_orphan_phase_ledger FROM PUBLIC;

WITH orphans AS (
    SELECT p.id
    FROM public.phase_ledger p
    WHERE NOT EXISTS (SELECT 1 FROM public.audit_jobs j WHERE j.id = p.job_id)
),
archived AS (
    INSERT INTO public._repair_backup_orphan_phase_ledger
    SELECT p.*, NOW()
    FROM public.phase_ledger p
    JOIN orphans o ON o.id = p.id
    RETURNING id
),
deleted AS (
    DELETE FROM public.phase_ledger p
    USING archived a
    WHERE p.id = a.id
    RETURNING p.id
)
SELECT set_config('firecrow.actual_count', COUNT(*)::text, true) FROM deleted;
SELECT set_config('firecrow.expected_count', :'expected_delete_count', true);

DO $$
DECLARE
    actual_cnt bigint := current_setting('firecrow.actual_count')::bigint;
    expected_cnt bigint := current_setting('firecrow.expected_count')::bigint;
BEGIN
    IF expected_cnt < 0 THEN
        RAISE EXCEPTION 'Refusing to run: set expected_delete_count to approved exact row count';
    END IF;
    IF actual_cnt <> expected_cnt THEN
        RAISE EXCEPTION 'Row-count assertion failed: deleted % row(s), expected %. Rolling back.', actual_cnt, expected_cnt;
    END IF;
END $$;

COMMIT;
