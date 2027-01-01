-- 20261226000003_composite_fks_and_mfa_assurance.sql
-- Security closure migration:
--   HIGH-10: Composite (execution_id, job_id) foreign keys guaranteeing at the
--            database constraint layer that findings, audit_reports,
--            scanner_executions, and phase_ledger rows can never reference an
--            execution belonging to a different job (even if triggers are bypassed).
--   LOW-03:  Durable TOTP replay-protection watermark (last_totp_step) on
--            mfa_configurations so accepted 30s steps cannot be replayed.
--
-- Forward-only migration; preserves all existing single-column FK names and data.

-- ============================================================================
-- HIGH-10: Composite UNIQUE target on audit_executions(id, job_id)
-- ============================================================================

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'uq_audit_executions_id_job'
          AND conrelid = 'public.audit_executions'::regclass
    ) THEN
        ALTER TABLE public.audit_executions
            ADD CONSTRAINT uq_audit_executions_id_job UNIQUE (id, job_id);
    END IF;
END
$$;

-- ============================================================================
-- HIGH-10: Composite foreign keys on child tables (NOT VALID, then guarded VALIDATE)
-- ============================================================================

ALTER TABLE public.findings
    ADD CONSTRAINT findings_exec_job_fkey
    FOREIGN KEY (execution_id, job_id)
    REFERENCES public.audit_executions(id, job_id)
    ON DELETE CASCADE NOT VALID;

ALTER TABLE public.audit_reports
    ADD CONSTRAINT audit_reports_exec_job_fkey
    FOREIGN KEY (execution_id, job_id)
    REFERENCES public.audit_executions(id, job_id)
    ON DELETE CASCADE NOT VALID;

ALTER TABLE public.scanner_executions
    ADD CONSTRAINT scanner_executions_exec_job_fkey
    FOREIGN KEY (audit_execution_id, job_id)
    REFERENCES public.audit_executions(id, job_id)
    ON DELETE CASCADE NOT VALID;

-- Preserve job_id NOT NULL on phase_ledger when an execution is deleted.
ALTER TABLE public.phase_ledger
    ADD CONSTRAINT phase_ledger_exec_job_fkey
    FOREIGN KEY (execution_id, job_id)
    REFERENCES public.audit_executions(id, job_id)
    ON DELETE SET NULL (execution_id) NOT VALID;

-- Validate all NOT VALID constraints (including those from 20261226000001) when
-- existing rows are clean; warn instead of aborting legacy deployments with
-- pre-existing inconsistent historical rows.
DO $$
DECLARE
    rec RECORD;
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
        BEGIN
            EXECUTE format('ALTER TABLE %s VALIDATE CONSTRAINT %I', rec.tbl, rec.cname);
        EXCEPTION WHEN check_violation OR foreign_key_violation THEN
            RAISE WARNING
                'Could not validate constraint % on % due to pre-existing invalid rows. Repair offending rows and run scripts/db/remediate_06_validate_and_create_missing.sql before production qualification.',
                rec.cname, rec.tbl;
        END;
    END LOOP;
END
$$;

-- ============================================================================
-- LOW-03: Durable TOTP replay watermark on mfa_configurations
-- ============================================================================

ALTER TABLE public.mfa_configurations
    ADD COLUMN IF NOT EXISTS last_totp_step bigint;
