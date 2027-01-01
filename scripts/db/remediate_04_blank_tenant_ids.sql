-- scripts/db/remediate_04_blank_tenant_ids.sql
-- MANUAL, APPROVAL-REQUIRED REMEDIATION TEMPLATE.
--
-- Purpose:
--   Convert empty or ASCII-whitespace-only audit_jobs.tenant_id values to NULL
--   (explicitly permitted by audit_jobs_tenant_id_not_blank CHECK constraint).
--   Never invents tenant IDs and never modifies legitimate non-blank values.
--
-- Trigger note:
--   audit_jobs_lifecycle_trigger blocks updating tenant_id on rows with
--   status = 'completed'. If completed rows have blank tenant_id, the script
--   scoped-disables ONLY audit_jobs_lifecycle_trigger for the single UPDATE
--   statement inside the transaction and immediately re-enables it before COMMIT.

-- STEP 1 (READ-ONLY PREVIEW):
-- SELECT id, status, length(tenant_id) AS raw_len, created_at
-- FROM public.audit_jobs
-- WHERE tenant_id IS NOT NULL AND length(btrim(tenant_id)) = 0
-- ORDER BY created_at ASC;

\set expected_update_count -1
\set ON_ERROR_STOP on

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE IF NOT EXISTS public._repair_backup_blank_tenant_jobs AS
SELECT j.id, j.tenant_id AS old_tenant_id, j.status, NOW() AS archived_at
FROM public.audit_jobs j
WHERE false;
REVOKE ALL ON public._repair_backup_blank_tenant_jobs FROM PUBLIC;

INSERT INTO public._repair_backup_blank_tenant_jobs (id, old_tenant_id, status, archived_at)
SELECT id, tenant_id, status, NOW()
FROM public.audit_jobs
WHERE tenant_id IS NOT NULL AND length(btrim(tenant_id)) = 0;

-- Narrowly scoped toggle only for this approved maintenance transaction.
ALTER TABLE public.audit_jobs DISABLE TRIGGER audit_jobs_lifecycle_trigger;

WITH updated AS (
    UPDATE public.audit_jobs
       SET tenant_id = NULL
     WHERE tenant_id IS NOT NULL
       AND length(btrim(tenant_id)) = 0
    RETURNING id
)
SELECT set_config('firecrow.actual_count', COUNT(*)::text, true) FROM updated;
SELECT set_config('firecrow.expected_count', :'expected_update_count', true);

ALTER TABLE public.audit_jobs ENABLE TRIGGER audit_jobs_lifecycle_trigger;

DO $$
DECLARE
    actual_cnt bigint := current_setting('firecrow.actual_count')::bigint;
    expected_cnt bigint := current_setting('firecrow.expected_count')::bigint;
    trg_state "char";
BEGIN
    SELECT tgenabled INTO trg_state
    FROM pg_trigger
    WHERE tgrelid = 'public.audit_jobs'::regclass
      AND tgname = 'audit_jobs_lifecycle_trigger'
      AND NOT tgisinternal;
    IF trg_state <> 'O' THEN
        RAISE EXCEPTION 'Safety check failed: audit_jobs_lifecycle_trigger is not enabled (%)', trg_state;
    END IF;
    IF expected_cnt < 0 THEN
        RAISE EXCEPTION 'Refusing to run: set expected_update_count to approved exact row count';
    END IF;
    IF actual_cnt <> expected_cnt THEN
        RAISE EXCEPTION 'Row-count assertion failed: updated % row(s), expected %. Rolling back.', actual_cnt, expected_cnt;
    END IF;
END $$;

COMMIT;
