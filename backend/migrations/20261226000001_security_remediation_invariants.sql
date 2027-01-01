-- 20261226000001_security_remediation_invariants.sql
-- Security remediation database invariants:
--   HIGH-08: forbid deleting terminal scanner_executions rows.
--   HIGH-09: findings re-parenting restricted to same job_id and immutable content
--            when moving off a terminal execution.
--   HIGH-10: foreign key from phase_ledger(job_id) -> audit_jobs(id) ON DELETE CASCADE (NOT VALID).
--   MED-03:  reject blank tenant_id on audit_jobs (NOT VALID).
--   HIGH-05: at most one active ('requested') account deletion request per user.
--   MED-23:  missing FK and housekeeping indexes.
--
-- Forward-only migration (sqlx); no existing rows are mutated or deleted.

-- ============================================================================
-- HIGH-08: Prevent deletion of terminal scanner_executions rows
-- ============================================================================

CREATE OR REPLACE FUNCTION public.scanner_executions_freeze_delete() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.status IN ('completed','failed','timed_out','cancelled','unavailable','skipped') THEN
        RAISE EXCEPTION
            'scanner execution % is already % and cannot be deleted',
            OLD.id, OLD.status
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER scanner_executions_immutable_delete
    BEFORE DELETE ON public.scanner_executions
    FOR EACH ROW EXECUTE FUNCTION public.scanner_executions_freeze_delete();

-- ============================================================================
-- HIGH-09: Restrict finding re-parenting to same job_id & freeze content
-- ============================================================================

CREATE OR REPLACE FUNCTION public.findings_freeze_when_execution_terminal() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    exec_status VARCHAR(64);
    new_exec_status VARCHAR(64);
    new_exec_job_id VARCHAR(128);
    job_status VARCHAR(64);
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.job_id IS DISTINCT FROM OLD.job_id THEN
        RAISE EXCEPTION
            'finding % belongs to job % and cannot be moved to job %',
            OLD.id, OLD.job_id, NEW.job_id
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF TG_OP <> 'DELETE' AND OLD.execution_id IS NULL AND NEW.execution_id IS NULL THEN
        SELECT status INTO job_status FROM public.audit_jobs WHERE id = OLD.job_id;
        IF job_status IN ('completed','partial','failed','cancelled','engine_unavailable') THEN
            RAISE EXCEPTION 'finding % belongs to job % which is already % and is immutable',
                OLD.id, OLD.job_id, job_status
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.execution_id IS NULL THEN
        IF TG_OP = 'DELETE' THEN
            SELECT status INTO job_status FROM public.audit_jobs WHERE id = OLD.job_id;
            IF job_status IN ('completed','partial','failed','cancelled','engine_unavailable') THEN
                RAISE EXCEPTION 'finding % belongs to job % which is already % and is immutable',
                    OLD.id, OLD.job_id, job_status
                    USING ERRCODE = 'restrict_violation';
            END IF;
            RETURN OLD;
        END IF;
        IF NEW.execution_id IS NOT NULL THEN
            SELECT status INTO job_status FROM public.audit_jobs WHERE id = OLD.job_id;
            IF job_status IN ('completed','partial','failed','cancelled','engine_unavailable') THEN
                RAISE EXCEPTION
                    'finding % belongs to terminal job % (%) and cannot be reparented',
                    OLD.id, OLD.job_id, job_status
                    USING ERRCODE = 'restrict_violation';
            END IF;
            SELECT status, job_id INTO new_exec_status, new_exec_job_id
              FROM public.audit_executions WHERE id = NEW.execution_id;
            IF new_exec_job_id IS DISTINCT FROM NEW.job_id THEN
                RAISE EXCEPTION
                    'finding % cannot be reparented to execution % belonging to job % (expected job %)',
                    OLD.id, NEW.execution_id, new_exec_job_id, NEW.job_id
                    USING ERRCODE = 'restrict_violation';
            END IF;
            IF new_exec_status IS NOT NULL AND new_exec_status <> 'running' THEN
                RAISE EXCEPTION
                    'finding % cannot be reparented to terminal execution % (%)',
                    OLD.id, NEW.execution_id, new_exec_status
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
        RETURN NEW;
    END IF;

    SELECT status INTO exec_status FROM public.audit_executions WHERE id = OLD.execution_id;

    IF TG_OP = 'DELETE' THEN
        IF exec_status IS NOT NULL AND exec_status <> 'running' THEN
            RAISE EXCEPTION 'finding % belongs to execution % which is already % and is immutable',
                OLD.id, OLD.execution_id, exec_status
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN OLD;
    END IF;

    IF exec_status IS NOT NULL AND exec_status <> 'running' THEN
        -- Terminal findings are strictly immutable: refuse any UPDATE including
        -- re-parenting to another execution (prevents two-step edit/delete bypass).
        RAISE EXCEPTION 'finding % belongs to execution % which is already % and is immutable',
            OLD.id, OLD.execution_id, exec_status
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.execution_id IS DISTINCT FROM OLD.execution_id THEN
        IF NEW.execution_id IS NULL THEN
            RETURN NEW;
        END IF;
        SELECT status, job_id INTO new_exec_status, new_exec_job_id
          FROM public.audit_executions WHERE id = NEW.execution_id;
        IF new_exec_job_id IS DISTINCT FROM NEW.job_id THEN
            RAISE EXCEPTION
                'finding % cannot be reparented to execution % belonging to job % (expected job %)',
                OLD.id, NEW.execution_id, new_exec_job_id, NEW.job_id
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF new_exec_status IS NOT NULL AND new_exec_status <> 'running' THEN
            RAISE EXCEPTION
                'finding % cannot be reparented to terminal execution % (%)',
                OLD.id, NEW.execution_id, new_exec_status
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- ============================================================================
-- HIGH-10: phase_ledger.job_id foreign key (NOT VALID for existing deployments)
-- ============================================================================

ALTER TABLE public.phase_ledger
    ADD CONSTRAINT phase_ledger_job_fkey
    FOREIGN KEY (job_id) REFERENCES public.audit_jobs(id)
    ON DELETE CASCADE NOT VALID;

-- ============================================================================
-- MED-03: Reject blank tenant_id on audit_jobs (NOT VALID for existing rows)
-- ============================================================================

ALTER TABLE public.audit_jobs
    ADD CONSTRAINT audit_jobs_tenant_id_not_blank
    CHECK (tenant_id IS NULL OR length(btrim(tenant_id)) > 0) NOT VALID;

-- ============================================================================
-- HIGH-05: At most one active account deletion request per user
-- ============================================================================
-- Precondition-guarded so legacy duplicates cannot unexpectedly abort the
-- migration mid-flight or silently delete audit records. When skipped, the
-- post-migration gate (scripts/db/postflight_gate.sql) and /api/v1/health/ready
-- report the missing index until repaired via
-- scripts/db/remediate_01_dup_deletion_requests.sql and
-- scripts/db/remediate_06_validate_and_create_missing.sql.

DO $$
DECLARE
    dup_users bigint;
BEGIN
    SELECT COUNT(*) INTO dup_users
    FROM (
        SELECT user_id
        FROM public.account_deletion_requests
        WHERE status = 'requested'
        GROUP BY user_id
        HAVING COUNT(*) > 1
    ) d;

    IF dup_users = 0 THEN
        CREATE UNIQUE INDEX IF NOT EXISTS uq_account_deletion_requests_active
            ON public.account_deletion_requests (user_id)
            WHERE (status = 'requested');
    ELSE
        RAISE WARNING
            'Skipping uq_account_deletion_requests_active: % user(s) have multiple active ''requested'' rows. Run scripts/db/remediate_01_dup_deletion_requests.sql (after retention review) and scripts/db/remediate_06_validate_and_create_missing.sql.',
            dup_users;
    END IF;
END $$;

-- ============================================================================
-- MED-23: Missing foreign-key & housekeeping indexes
-- ============================================================================

CREATE INDEX IF NOT EXISTS idx_auth_exchange_codes_user_id
    ON public.auth_exchange_codes USING btree (user_id);

CREATE INDEX IF NOT EXISTS idx_domain_verifications_user_id
    ON public.domain_verifications USING btree (user_id);

CREATE INDEX IF NOT EXISTS idx_security_logs_user_id
    ON public.security_logs USING btree (user_id);

CREATE INDEX IF NOT EXISTS idx_user_activity_events_user_id
    ON public.user_activity_events USING btree (user_id);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id
    ON public.user_sessions USING btree (user_id);

CREATE INDEX IF NOT EXISTS idx_audit_deliveries_status_created_at
    ON public.audit_deliveries USING btree (status, created_at);

CREATE INDEX IF NOT EXISTS idx_github_webhook_deliveries_received
    ON public.github_webhook_deliveries USING btree (received_at);
