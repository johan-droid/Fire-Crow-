-- scripts/db/remediate_06_validate_and_create_missing.sql
-- Idempotent post-repair validator and missing-index creator.
--
-- Run AFTER repairing any dirty legacy rows surfaced by preflight_check.sql.
-- Validates all NOT VALID constraints and creates any unique indexes that were
-- safely skipped by guarded migrations 20261226000001 / 20261226000002.
--
-- Fails loudly (non-zero exit with ON_ERROR_STOP=1) if ANY invariant still
-- cannot be enforced. Always follow with scripts/db/postflight_gate.sql.

\set ON_ERROR_STOP on
SET lock_timeout = '5s';
SET statement_timeout = '120s';

-- 1. Create any previously skipped guarded unique indexes (no CONCURRENTLY
--    needed only on maintenance windows; for busy production tables consider
--    running these exact statements with CONCURRENTLY outside a transaction).
CREATE UNIQUE INDEX IF NOT EXISTS uq_account_deletion_requests_active
    ON public.account_deletion_requests (user_id)
    WHERE (status = 'requested');

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username_lower
    ON public.users (LOWER(username));

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower
    ON public.users (LOWER(email))
    WHERE email IS NOT NULL;

-- 2. Validate every potentially NOT VALID constraint strictly (no EXCEPTION
--    swallowing — any remaining bad row fails fast).
DO $$
DECLARE
    rec RECORD;
    is_valid boolean;
BEGIN
    FOR rec IN
        SELECT * FROM (VALUES
            ('public.findings', 'findings_exec_job_fkey'),
            ('public.audit_reports', 'audit_reports_exec_job_fkey'),
            ('public.scanner_executions', 'scanner_executions_exec_job_fkey'),
            ('public.phase_ledger', 'phase_ledger_exec_job_fkey'),
            ('public.phase_ledger', 'phase_ledger_job_fkey'),
            ('public.audit_jobs', 'audit_jobs_tenant_id_not_blank')
        ) AS t(tbl, cname)
    LOOP
        SELECT convalidated INTO is_valid
        FROM pg_constraint
        WHERE conrelid = rec.tbl::regclass
          AND conname = rec.cname;
        IF is_valid IS NULL THEN
            RAISE EXCEPTION 'Expected constraint % on % is missing', rec.cname, rec.tbl;
        END IF;
        IF NOT is_valid THEN
            EXECUTE format('ALTER TABLE %s VALIDATE CONSTRAINT %I', rec.tbl, rec.cname);
            RAISE NOTICE 'Validated constraint % on %', rec.cname, rec.tbl;
        END IF;
    END LOOP;
END $$;
