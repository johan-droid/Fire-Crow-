-- 20261225000002_strict_scanner_execution_immutability.sql
-- DEF-04 closure: strict terminal immutability on public.scanner_executions.
--
-- Migration 20261225000001_scanner_executions_github_app.sql prevented status
-- transitions out of terminal states and progress_stage changes on terminal
-- rows, but still allowed same-status UPDATEs to rewrite metrics/errors/
-- timestamps/identity fields on terminal rows.
--
-- Normal application workflows only update non-terminal rows
-- (`pending`, `queued`, `running`); retries create a new row with
-- `attempt_number + 1`. Therefore terminal rows (`completed`, `failed`,
-- `timed_out`, `cancelled`, `unavailable`, `skipped`) are now strictly
-- immutable across every column.
--
-- Reversible note (sqlx runs forward-only): restoring the previous permissive
-- guard function would recreate public.scanner_executions_guard() from
-- 20261225000001_scanner_executions_github_app.sql. No existing rows are
-- altered or deleted by this migration.

CREATE OR REPLACE FUNCTION public.scanner_executions_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    old_terminal BOOLEAN;
    old_rank INTEGER;
    new_rank INTEGER;
    allowed BOOLEAN := FALSE;
BEGIN
    old_terminal := OLD.status IN ('completed','failed','timed_out','cancelled','unavailable','skipped');

    -- Once a scanner execution reaches a terminal state, reject ANY update to
    -- its status, progress, metrics, errors, timestamps, identity, or metadata.
    -- Retries must insert a new attempt row (attempt_number + 1).
    IF old_terminal THEN
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.audit_execution_id IS DISTINCT FROM OLD.audit_execution_id
           OR NEW.job_id IS DISTINCT FROM OLD.job_id
           OR NEW.scanner_name IS DISTINCT FROM OLD.scanner_name
           OR NEW.scanner_version IS DISTINCT FROM OLD.scanner_version
           OR NEW.attempt_number IS DISTINCT FROM OLD.attempt_number
           OR NEW.execution_mode IS DISTINCT FROM OLD.execution_mode
           OR NEW.status IS DISTINCT FROM OLD.status
           OR NEW.progress_stage IS DISTINCT FROM OLD.progress_stage
           OR NEW.started_at IS DISTINCT FROM OLD.started_at
           OR NEW.completed_at IS DISTINCT FROM OLD.completed_at
           OR NEW.heartbeat_at IS DISTINCT FROM OLD.heartbeat_at
           OR NEW.duration_ms IS DISTINCT FROM OLD.duration_ms
           OR NEW.finding_count IS DISTINCT FROM OLD.finding_count
           OR NEW.coverage_status IS DISTINCT FROM OLD.coverage_status
           OR NEW.error_code IS DISTINCT FROM OLD.error_code
           OR NEW.sanitized_error_message IS DISTINCT FROM OLD.sanitized_error_message
           OR NEW.execution_metadata IS DISTINCT FROM OLD.execution_metadata
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
           OR NEW.updated_at IS DISTINCT FROM OLD.updated_at THEN
            RAISE EXCEPTION 'scanner execution % is already % and is strictly immutable', OLD.id, OLD.status
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    -- Non-terminal identity fields are immutable for the lifetime of the row.
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.audit_execution_id IS DISTINCT FROM OLD.audit_execution_id
       OR NEW.job_id IS DISTINCT FROM OLD.job_id
       OR NEW.scanner_name IS DISTINCT FROM OLD.scanner_name
       OR NEW.attempt_number IS DISTINCT FROM OLD.attempt_number
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'scanner execution % identity fields are immutable', OLD.id
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF OLD.status <> NEW.status THEN
        allowed := (OLD.status = 'pending' AND NEW.status IN ('queued','skipped','unavailable','cancelled','failed'))
                OR (OLD.status = 'queued' AND NEW.status IN ('running','skipped','unavailable','cancelled','failed','timed_out'))
                OR (OLD.status = 'running' AND NEW.status IN ('completed','failed','timed_out','cancelled','unavailable','skipped'));
        IF NOT allowed THEN
            RAISE EXCEPTION 'illegal scanner execution transition % -> % for %', OLD.status, NEW.status, OLD.id
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    old_rank := CASE OLD.progress_stage
        WHEN 'queued' THEN 0
        WHEN 'preparing_repository' THEN 1
        WHEN 'checking_availability' THEN 2
        WHEN 'discovering_files' THEN 3
        WHEN 'executing_scanner' THEN 4
        WHEN 'parsing_results' THEN 5
        WHEN 'validating_findings' THEN 6
        WHEN 'persisting_results' THEN 7
        WHEN 'completed' THEN 8
        ELSE 0 END;
    new_rank := CASE NEW.progress_stage
        WHEN 'queued' THEN 0
        WHEN 'preparing_repository' THEN 1
        WHEN 'checking_availability' THEN 2
        WHEN 'discovering_files' THEN 3
        WHEN 'executing_scanner' THEN 4
        WHEN 'parsing_results' THEN 5
        WHEN 'validating_findings' THEN 6
        WHEN 'persisting_results' THEN 7
        WHEN 'completed' THEN 8
        ELSE 0 END;
    IF new_rank < old_rank THEN
        RAISE EXCEPTION 'scanner execution % progress stage cannot move backwards (% -> %)',
            OLD.id, OLD.progress_stage, NEW.progress_stage
            USING ERRCODE = 'restrict_violation';
    END IF;

    RETURN NEW;
END;
$$;
