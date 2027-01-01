-- 20261226000002_round3_invariants.sql
-- Round 3 database integrity and performance invariants:
--   1. Pin search_path = public, pg_temp and schema-qualify tables inside
--      SECURITY DEFINER AI narrative trigger functions.
--   2. Harden audit_jobs_lifecycle_guard() so immutable columns on completed
--      jobs cannot be modified even when NEW.status = OLD.status.
--   3. Harden findings_require_live_parent() and
--      audit_reports_require_live_execution() to verify exec.job_id = NEW.job_id.
--   4. Add missing housekeeping retention indexes.
--   5. Add case-insensitive unique indexes on users(username) and users(email)
--      when no legacy case-insensitive duplicates exist.
--
-- Forward-only migration (sqlx); no existing rows are mutated or deleted.

-- ============================================================================
-- 1. SECURITY DEFINER trigger search_path hardening (ai_narratives)
-- ============================================================================

CREATE OR REPLACE FUNCTION public.ai_narratives_freeze_when_terminal() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
-- SECURITY DEFINER so the immutability guard cannot be bypassed either; it
-- always raises, so it grants no data access beyond the status read.
DECLARE
    exec_status VARCHAR(64);
BEGIN
    IF TG_OP = 'DELETE' THEN
        SELECT status INTO exec_status FROM public.audit_executions WHERE id = OLD.execution_id;
        RAISE EXCEPTION
            'narrative for execution % is immutable and cannot be deleted (execution status: %)',
            OLD.execution_id, COALESCE(exec_status, 'unknown')
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT status INTO exec_status FROM public.audit_executions WHERE id = NEW.execution_id;
    RAISE EXCEPTION
        'narrative for execution % is immutable and cannot be updated (execution status: %)',
        NEW.execution_id, COALESCE(exec_status, 'unknown')
        USING ERRCODE = 'restrict_violation';
END;
$$;

CREATE OR REPLACE FUNCTION public.ai_narratives_require_finalized_report() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    exec_status VARCHAR(64);
BEGIN
    SELECT status INTO exec_status FROM public.audit_executions WHERE id = NEW.execution_id;
    IF exec_status IS NULL THEN
        RAISE EXCEPTION
            'execution % does not exist and cannot gain a narrative', NEW.execution_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF exec_status = 'running' THEN
        RAISE EXCEPTION
            'execution % is still running and cannot gain a final narrative', NEW.execution_id
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.audit_reports WHERE execution_id = NEW.execution_id
    ) THEN
        RAISE EXCEPTION
            'execution % is % and has no finalized deterministic report, so it cannot gain an AI narrative',
            NEW.execution_id, exec_status
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

-- ============================================================================
-- 2. Harden audit_jobs_lifecycle_guard() for same-status completed updates
-- ============================================================================

CREATE OR REPLACE FUNCTION public.audit_jobs_lifecycle_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    -- Same-status updates: completed jobs freeze all result & identity columns.
    IF NEW.status = OLD.status THEN
        IF OLD.status = 'completed' THEN
            IF NEW.security_score IS DISTINCT FROM OLD.security_score
               OR NEW.commit_sha IS DISTINCT FROM OLD.commit_sha
               OR NEW.requested_commit_sha IS DISTINCT FROM OLD.requested_commit_sha
               OR NEW.repo_url IS DISTINCT FROM OLD.repo_url
               OR NEW.repo_branch IS DISTINCT FROM OLD.repo_branch
               OR NEW.user_id IS DISTINCT FROM OLD.user_id
               OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
               OR NEW.finished_at IS DISTINCT FROM OLD.finished_at
               OR NEW.changed_files IS DISTINCT FROM OLD.changed_files
               OR NEW.pr_number IS DISTINCT FROM OLD.pr_number
               OR NEW.pr_base_sha IS DISTINCT FROM OLD.pr_base_sha THEN
                RAISE EXCEPTION
                    'audit job % is already completed and its result/identity fields are permanently immutable',
                    OLD.id
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
        RETURN NEW;
    END IF;

    -- 'completed' is permanently immutable: cannot transition to any other status
    IF OLD.status = 'completed' THEN
        RAISE EXCEPTION
            'audit job % is already completed and its status is permanently immutable',
            OLD.id
            USING ERRCODE = 'restrict_violation';
    END IF;

    -- Transitions from 'queued'
    IF OLD.status = 'queued' THEN
        IF NEW.status NOT IN ('running', 'failed', 'cancelled') THEN
            RAISE EXCEPTION
                'illegal audit job status transition % -> % for job % (cannot bypass running)',
                OLD.status, NEW.status, OLD.id
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    -- Transitions from 'running'
    IF OLD.status = 'running' THEN
        IF NEW.status NOT IN ('completed', 'partial', 'failed', 'cancelled', 'engine_unavailable', 'queued') THEN
            RAISE EXCEPTION
                'illegal audit job status transition % -> % for job %',
                OLD.status, NEW.status, OLD.id
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    -- Transitions from non-completed terminal states: only retry to 'queued' is legal
    IF OLD.status IN ('failed', 'cancelled', 'partial', 'engine_unavailable') THEN
        IF NEW.status <> 'queued' THEN
            RAISE EXCEPTION
                'illegal audit job status transition % -> % for job % (terminal jobs may only retry to queued)',
                OLD.status, NEW.status, OLD.id
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    RAISE EXCEPTION
        'unhandled audit job status transition % -> % for job %',
        OLD.status, NEW.status, OLD.id
        USING ERRCODE = 'restrict_violation';
END;
$$;

-- ============================================================================
-- 3. Verify exec.job_id = NEW.job_id on findings and audit_reports inserts
-- ============================================================================

CREATE OR REPLACE FUNCTION public.findings_require_live_parent() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    exec_status VARCHAR(64);
    exec_job_id VARCHAR(128);
    job_status VARCHAR(64);
BEGIN
    IF NEW.execution_id IS NOT NULL THEN
        SELECT status, job_id INTO exec_status, exec_job_id
          FROM public.audit_executions
         WHERE id = NEW.execution_id;
        IF exec_status IS NOT NULL THEN
            IF exec_job_id IS DISTINCT FROM NEW.job_id THEN
                RAISE EXCEPTION
                    'finding % references execution % belonging to job % (expected job %)',
                    NEW.id, NEW.execution_id, exec_job_id, NEW.job_id
                    USING ERRCODE = 'restrict_violation';
            END IF;
            IF exec_status <> 'running' THEN
                RAISE EXCEPTION
                    'execution % is already % and cannot gain findings',
                    NEW.execution_id, exec_status
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
        RETURN NEW;
    END IF;
    SELECT status INTO job_status FROM public.audit_jobs WHERE id = NEW.job_id;
    IF job_status IN ('completed','partial','failed','cancelled','engine_unavailable') THEN
        RAISE EXCEPTION
            'job % is already % and cannot gain findings outside an execution',
            NEW.job_id, job_status
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.audit_reports_require_live_execution() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    exec_status VARCHAR(64);
    exec_job_id VARCHAR(128);
BEGIN
    IF NEW.execution_id IS NOT NULL THEN
        SELECT status, job_id INTO exec_status, exec_job_id
          FROM public.audit_executions
         WHERE id = NEW.execution_id;
        IF exec_status IS NOT NULL THEN
            IF exec_job_id IS DISTINCT FROM NEW.job_id THEN
                RAISE EXCEPTION
                    'report % references execution % belonging to job % (expected job %)',
                    NEW.id, NEW.execution_id, exec_job_id, NEW.job_id
                    USING ERRCODE = 'restrict_violation';
            END IF;
            IF exec_status <> 'running' THEN
                RAISE EXCEPTION
                    'execution % is already % and cannot gain a report',
                    NEW.execution_id, exec_status
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- ============================================================================
-- 4. Missing housekeeping retention indexes
-- ============================================================================

CREATE INDEX IF NOT EXISTS idx_login_failures_attempted_at
    ON public.login_failures USING btree (attempted_at);

CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at
    ON public.user_sessions USING btree (expires_at);

CREATE INDEX IF NOT EXISTS idx_auth_exchange_codes_expires_at
    ON public.auth_exchange_codes USING btree (expires_at);

CREATE INDEX IF NOT EXISTS idx_token_revocations_expires_at
    ON public.token_revocations USING btree (expires_at);

CREATE INDEX IF NOT EXISTS idx_user_activity_events_created_at
    ON public.user_activity_events USING btree (created_at);

CREATE INDEX IF NOT EXISTS idx_github_installation_states_expires_at
    ON public.github_installation_states USING btree (expires_at);

-- ============================================================================
-- 5. Safe case-insensitive unique indexes on users(username) and users(email)
-- ============================================================================

DO $$
DECLARE
    dup_usernames bigint;
    dup_emails bigint;
BEGIN
    SELECT COUNT(*) INTO dup_usernames
    FROM (
        SELECT LOWER(username)
        FROM public.users
        GROUP BY LOWER(username)
        HAVING COUNT(*) > 1
    ) u;

    IF dup_usernames = 0 THEN
        CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username_lower
            ON public.users (LOWER(username));
    ELSE
        RAISE WARNING
            'Skipping uq_users_username_lower: % duplicate case-insensitive username group(s) detected. Resolve manually via scripts/db/remediate_05_dup_users_report.sql and run scripts/db/remediate_06_validate_and_create_missing.sql.',
            dup_usernames;
    END IF;

    SELECT COUNT(*) INTO dup_emails
    FROM (
        SELECT LOWER(email)
        FROM public.users
        WHERE email IS NOT NULL
        GROUP BY LOWER(email)
        HAVING COUNT(*) > 1
    ) e;

    IF dup_emails = 0 THEN
        CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower
            ON public.users (LOWER(email))
            WHERE email IS NOT NULL;
    ELSE
        RAISE WARNING
            'Skipping uq_users_email_lower: % duplicate case-insensitive email group(s) detected. Resolve manually via scripts/db/remediate_05_dup_users_report.sql and run scripts/db/remediate_06_validate_and_create_missing.sql.',
            dup_emails;
    END IF;
END $$;
