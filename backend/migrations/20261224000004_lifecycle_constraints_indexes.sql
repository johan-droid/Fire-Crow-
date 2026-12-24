-- 20261224000004_lifecycle_constraints_indexes.sql
-- Canonical foreign keys (C-1 duplicate/conflicting FKs eliminated),
-- 12 PL/pgSQL lifecycle/immutability triggers, and hot-path query indexes.

-- ============================================================================
-- Foreign Keys
-- ============================================================================

ALTER TABLE ONLY public.account_deletion_requests
    ADD CONSTRAINT account_deletion_requests_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.ai_narratives
    ADD CONSTRAINT ai_narratives_execution_id_fkey FOREIGN KEY (execution_id) REFERENCES public.audit_executions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.attack_graph_edges
    ADD CONSTRAINT attack_graph_edges_job_id_fkey FOREIGN KEY (job_id) REFERENCES public.audit_jobs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.attack_graph_nodes
    ADD CONSTRAINT attack_graph_nodes_job_id_fkey FOREIGN KEY (job_id) REFERENCES public.audit_jobs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.audit_artifacts
    ADD CONSTRAINT audit_artifacts_job_id_fkey FOREIGN KEY (job_id) REFERENCES public.audit_jobs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.audit_artifacts
    ADD CONSTRAINT fk_audit_artifacts_user_id FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.audit_deliveries
    ADD CONSTRAINT audit_deliveries_execution_id_fkey FOREIGN KEY (execution_id) REFERENCES public.audit_executions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.audit_executions
    ADD CONSTRAINT audit_executions_job_id_fkey FOREIGN KEY (job_id) REFERENCES public.audit_jobs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.audit_jobs
    ADD CONSTRAINT fk_audit_jobs_user_id FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.audit_reports
    ADD CONSTRAINT audit_reports_execution_fk FOREIGN KEY (execution_id) REFERENCES public.audit_executions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.audit_reports
    ADD CONSTRAINT audit_reports_job_id_fkey FOREIGN KEY (job_id) REFERENCES public.audit_jobs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.audit_scanner_runs
    ADD CONSTRAINT audit_scanner_runs_execution_id_fkey FOREIGN KEY (execution_id) REFERENCES public.audit_executions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.auth_exchange_codes
    ADD CONSTRAINT fk_auth_exchange_codes_user_id FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.domain_verifications
    ADD CONSTRAINT fk_domain_verifications_user_id FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.findings
    ADD CONSTRAINT findings_execution_fk FOREIGN KEY (execution_id) REFERENCES public.audit_executions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.findings
    ADD CONSTRAINT findings_job_id_fkey FOREIGN KEY (job_id) REFERENCES public.audit_jobs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.mfa_configurations
    ADD CONSTRAINT fk_mfa_configurations_user_id FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.mfa_recovery_codes
    ADD CONSTRAINT fk_mfa_recovery_codes_config FOREIGN KEY (mfa_config_id) REFERENCES public.mfa_configurations(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.phase_ledger
    ADD CONSTRAINT phase_ledger_execution_fk FOREIGN KEY (execution_id) REFERENCES public.audit_executions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.privacy_audit_logs
    ADD CONSTRAINT privacy_audit_logs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.privacy_audit_logs
    ADD CONSTRAINT privacy_audit_logs_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT fk_role_permissions_role_id FOREIGN KEY (role_id) REFERENCES public.roles(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.security_logs
    ADD CONSTRAINT fk_security_logs_user_id FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.service_accounts
    ADD CONSTRAINT fk_service_accounts_created_by FOREIGN KEY (created_by) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_activity_events
    ADD CONSTRAINT fk_user_activity_events_user_id FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_sessions
    ADD CONSTRAINT user_sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

-- ============================================================================
-- Lifecycle Guard & Immutability Functions
-- ============================================================================

CREATE FUNCTION public.ai_narratives_freeze_when_terminal() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    AS $$
-- SECURITY DEFINER so the immutability guard cannot be bypassed either; it
-- always raises, so it grants no data access beyond the status read.
DECLARE
    exec_status VARCHAR(64);
BEGIN
    IF TG_OP = 'DELETE' THEN
        SELECT status INTO exec_status FROM audit_executions WHERE id = OLD.execution_id;
        RAISE EXCEPTION
            'narrative for execution % is immutable and cannot be deleted (execution status: %)',
            OLD.execution_id, COALESCE(exec_status, 'unknown')
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT status INTO exec_status FROM audit_executions WHERE id = NEW.execution_id;
    RAISE EXCEPTION
        'narrative for execution % is immutable and cannot be updated (execution status: %)',
        NEW.execution_id, COALESCE(exec_status, 'unknown')
        USING ERRCODE = 'restrict_violation';
END;
$$;

CREATE FUNCTION public.ai_narratives_require_finalized_report() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    AS $$
DECLARE
    exec_status VARCHAR(64);
BEGIN
    SELECT status INTO exec_status FROM audit_executions WHERE id = NEW.execution_id;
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
        SELECT 1 FROM audit_reports WHERE execution_id = NEW.execution_id
    ) THEN
        RAISE EXCEPTION
            'execution % is % and has no finalized deterministic report, so it cannot gain an AI narrative',
            NEW.execution_id, exec_status
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.audit_deliveries_enforce_transition() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    allowed BOOLEAN := FALSE;
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.status = 'sent' THEN
            RAISE EXCEPTION
                'delivery % for execution % is already sent and cannot be deleted',
                OLD.channel, OLD.execution_id
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN OLD;
    END IF;

    IF OLD.status = NEW.status THEN
        RETURN NEW;
    END IF;

    allowed := (OLD.status = 'queued'  AND NEW.status IN ('sending', 'failed'))
            OR (OLD.status = 'sending' AND NEW.status IN ('sent', 'failed'));

    IF NOT allowed THEN
        RAISE EXCEPTION
            'illegal delivery transition % -> % for execution % on channel %',
            OLD.status, NEW.status, OLD.execution_id, OLD.channel
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.audit_deliveries_freeze_once_sent() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.status = 'sent' THEN
        RAISE EXCEPTION
            'delivery % for execution % is already sent and cannot be changed or removed',
            OLD.channel, OLD.execution_id
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.audit_executions_freeze() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.status <> 'running' THEN
        RAISE EXCEPTION
            'audit execution % is already % and its result is immutable',
            OLD.id, OLD.status
            USING ERRCODE = 'restrict_violation';
    END IF;
    -- NEW, not OLD: a BEFORE UPDATE trigger that returns OLD silently discards
    -- the write, which would make finalization a no-op that still reported
    -- success.
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.audit_executions_freeze_delete() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.status <> 'running' THEN
        RAISE EXCEPTION 'audit execution % is already % and cannot be deleted', OLD.id, OLD.status USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN OLD;
END;
$$;

CREATE FUNCTION public.audit_executions_freeze_snapshot() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.commit_sha IS NOT NULL
       AND NEW.commit_sha IS DISTINCT FROM OLD.commit_sha THEN
        RAISE EXCEPTION
            'audit execution % is bound to snapshot % and cannot be rebound',
            OLD.id, OLD.commit_sha
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.audit_jobs_lifecycle_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    -- Permit no-op updates where status is unchanged (e.g. updating commit_sha, cancel_requested, finished_at)
    IF NEW.status = OLD.status THEN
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

CREATE FUNCTION public.audit_reports_freeze_when_execution_terminal() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    exec_status VARCHAR(64);
BEGIN
    IF COALESCE(OLD.execution_id, NEW.execution_id) IS NULL THEN
        RETURN COALESCE(NEW, OLD);
    END IF;

    IF TG_OP = 'DELETE' THEN
        SELECT status INTO exec_status FROM audit_executions WHERE id = OLD.execution_id;
        IF exec_status IS NOT NULL AND exec_status <> 'running' THEN
            RAISE EXCEPTION
                'report % belongs to execution % which is already % and its report is immutable',
                OLD.id, OLD.execution_id, exec_status
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN OLD;
    END IF;

    SELECT status INTO exec_status FROM audit_executions WHERE id = NEW.execution_id;
    IF exec_status IS NOT NULL AND exec_status <> 'running' THEN
        RAISE EXCEPTION
            'report % belongs to execution % which is already % and its report is immutable',
            NEW.id, NEW.execution_id, exec_status
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.audit_reports_require_live_execution() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    exec_status VARCHAR(64);
BEGIN
    IF NEW.execution_id IS NOT NULL THEN
        SELECT status INTO exec_status FROM audit_executions WHERE id = NEW.execution_id;
        IF exec_status IS NOT NULL AND exec_status <> 'running' THEN
            RAISE EXCEPTION
                'execution % is already % and cannot gain a report', NEW.execution_id, exec_status
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.findings_freeze_when_execution_terminal() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    exec_status VARCHAR(64);
    job_status VARCHAR(64);
BEGIN
    IF TG_OP <> 'DELETE' AND OLD.execution_id IS NULL AND NEW.execution_id IS NULL THEN
        SELECT status INTO job_status FROM audit_jobs WHERE id = OLD.job_id;
        IF job_status IN ('completed','partial','failed','cancelled','engine_unavailable') THEN
            RAISE EXCEPTION 'finding % belongs to job % which is already % and is immutable', OLD.id, OLD.job_id, job_status USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.execution_id IS NULL THEN
        IF TG_OP = 'DELETE' THEN
            SELECT status INTO job_status FROM audit_jobs WHERE id = OLD.job_id;
            IF job_status IN ('completed','partial','failed','cancelled','engine_unavailable') THEN
                RAISE EXCEPTION 'finding % belongs to job % which is already % and is immutable', OLD.id, OLD.job_id, job_status USING ERRCODE = 'restrict_violation';
            END IF;
            RETURN OLD;
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        SELECT status INTO exec_status FROM audit_executions WHERE id = OLD.execution_id;
        IF exec_status IS NOT NULL AND exec_status <> 'running' THEN
            RAISE EXCEPTION 'finding % belongs to execution % which is already % and is immutable', OLD.id, OLD.execution_id, exec_status USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.execution_id IS DISTINCT FROM OLD.execution_id THEN
        -- Re-parenting is the one permitted move. Finding identity is
        -- content-stable (canonical fingerprint), so the same detection found
        -- by a retry is the same row adopted by the new execution; the
        -- previous attempt's own history (status, scanner runs, canonical
        -- document) is untouched and stays immutable.
        RETURN NEW;
    END IF;
    SELECT status INTO exec_status FROM audit_executions WHERE id = OLD.execution_id;
    IF exec_status IS NOT NULL AND exec_status <> 'running' THEN
        RAISE EXCEPTION 'finding % belongs to execution % which is already % and is immutable', OLD.id, OLD.execution_id, exec_status USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.findings_require_live_parent() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    exec_status VARCHAR(64);
    job_status VARCHAR(64);
BEGIN
    IF NEW.execution_id IS NOT NULL THEN
        SELECT status INTO exec_status FROM audit_executions WHERE id = NEW.execution_id;
        IF exec_status IS NOT NULL AND exec_status <> 'running' THEN
            RAISE EXCEPTION 'execution % is already % and cannot gain findings', NEW.execution_id, exec_status USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;
    SELECT status INTO job_status FROM audit_jobs WHERE id = NEW.job_id;
    IF job_status IN ('completed','partial','failed','cancelled','engine_unavailable') THEN
        RAISE EXCEPTION 'job % is already % and cannot gain findings outside an execution', NEW.job_id, job_status USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

-- ============================================================================
-- Lifecycle Guard & Immutability Triggers
-- ============================================================================

CREATE TRIGGER ai_narratives_frozen_once_written BEFORE DELETE OR UPDATE ON public.ai_narratives FOR EACH ROW EXECUTE FUNCTION public.ai_narratives_freeze_when_terminal();

CREATE TRIGGER ai_narratives_require_finalized_report BEFORE INSERT ON public.ai_narratives FOR EACH ROW EXECUTE FUNCTION public.ai_narratives_require_finalized_report();

CREATE TRIGGER audit_deliveries_frozen_once_sent BEFORE DELETE OR UPDATE ON public.audit_deliveries FOR EACH ROW EXECUTE FUNCTION public.audit_deliveries_freeze_once_sent();

CREATE TRIGGER audit_deliveries_legal_transition BEFORE UPDATE ON public.audit_deliveries FOR EACH ROW EXECUTE FUNCTION public.audit_deliveries_enforce_transition();

CREATE TRIGGER audit_executions_immutable BEFORE UPDATE ON public.audit_executions FOR EACH ROW EXECUTE FUNCTION public.audit_executions_freeze();

CREATE TRIGGER audit_executions_immutable_delete BEFORE DELETE ON public.audit_executions FOR EACH ROW EXECUTE FUNCTION public.audit_executions_freeze_delete();

CREATE TRIGGER audit_executions_snapshot_immutable BEFORE UPDATE ON public.audit_executions FOR EACH ROW EXECUTE FUNCTION public.audit_executions_freeze_snapshot();

CREATE TRIGGER audit_jobs_lifecycle_trigger BEFORE UPDATE ON public.audit_jobs FOR EACH ROW EXECUTE FUNCTION public.audit_jobs_lifecycle_guard();

CREATE TRIGGER audit_reports_frozen_with_execution BEFORE DELETE OR UPDATE ON public.audit_reports FOR EACH ROW EXECUTE FUNCTION public.audit_reports_freeze_when_execution_terminal();

CREATE TRIGGER audit_reports_require_live_execution BEFORE INSERT ON public.audit_reports FOR EACH ROW EXECUTE FUNCTION public.audit_reports_require_live_execution();

CREATE TRIGGER findings_frozen_with_execution BEFORE DELETE OR UPDATE ON public.findings FOR EACH ROW EXECUTE FUNCTION public.findings_freeze_when_execution_terminal();

CREATE TRIGGER findings_live_parent_only BEFORE INSERT ON public.findings FOR EACH ROW EXECUTE FUNCTION public.findings_require_live_parent();

-- ============================================================================
-- Indexes (existing + Phase 5 hot-path additions)
-- ============================================================================

CREATE INDEX idx_account_deletion_requests_deadline ON public.account_deletion_requests USING btree (deadline);

CREATE INDEX idx_account_deletion_requests_user_status ON public.account_deletion_requests USING btree (user_id, status);

CREATE UNIQUE INDEX uq_ai_narratives_execution ON public.ai_narratives USING btree (execution_id);

CREATE INDEX idx_attack_edges_job_id ON public.attack_graph_edges USING btree (job_id);

CREATE INDEX idx_attack_nodes_job_id ON public.attack_graph_nodes USING btree (job_id);

CREATE INDEX idx_audit_artifacts_job_id ON public.audit_artifacts USING btree (job_id);

CREATE INDEX idx_audit_artifacts_user_id ON public.audit_artifacts USING btree (user_id);

CREATE INDEX idx_audit_deliveries_execution ON public.audit_deliveries USING btree (execution_id);

CREATE INDEX idx_audit_deliveries_status ON public.audit_deliveries USING btree (status);

CREATE INDEX idx_audit_executions_job ON public.audit_executions USING btree (job_id, attempt_number DESC);

CREATE INDEX idx_audit_executions_recoverable ON public.audit_executions USING btree (status, heartbeat_at) WHERE ((status)::text = 'running'::text);

CREATE UNIQUE INDEX uq_audit_executions_one_running ON public.audit_executions USING btree (job_id) WHERE ((status)::text = 'running'::text);

CREATE INDEX idx_audit_jobs_commit_sha ON public.audit_jobs USING btree (commit_sha) WHERE (commit_sha IS NOT NULL);

CREATE INDEX idx_audit_jobs_running_started_at ON public.audit_jobs USING btree (started_at) WHERE ((status)::text = 'running'::text);

CREATE INDEX idx_audit_jobs_tenant_id ON public.audit_jobs USING btree (tenant_id);

CREATE INDEX idx_audit_reports_job ON public.audit_reports USING btree (job_id);

CREATE UNIQUE INDEX uq_audit_reports_execution ON public.audit_reports USING btree (execution_id) WHERE (execution_id IS NOT NULL);

CREATE INDEX idx_audit_scanner_runs_execution ON public.audit_scanner_runs USING btree (execution_id);

CREATE INDEX idx_findings_execution ON public.findings USING btree (execution_id) WHERE (execution_id IS NOT NULL);

CREATE INDEX idx_findings_job_id ON public.findings USING btree (job_id);

CREATE INDEX idx_github_installations_account ON public.github_installations USING btree (account_id);

CREATE INDEX idx_github_webhook_deliveries_received ON public.github_webhook_deliveries USING btree (received_at);

CREATE INDEX idx_login_failures_key ON public.login_failures USING btree (key_hash);

CREATE INDEX idx_mfa_audit_logs_user_id ON public.mfa_audit_logs USING btree (user_id);

CREATE INDEX idx_mfa_recovery_codes_config ON public.mfa_recovery_codes USING btree (mfa_config_id);

CREATE INDEX idx_phase_ledger_execution ON public.phase_ledger USING btree (execution_id) WHERE (execution_id IS NOT NULL);

CREATE INDEX idx_phase_ledger_job_id ON public.phase_ledger USING btree (job_id);

CREATE INDEX idx_phase_ledger_job_started ON public.phase_ledger USING btree (job_id, started_at);

CREATE INDEX idx_privacy_audit_logs_tenant_id ON public.privacy_audit_logs USING btree (tenant_id);

CREATE INDEX idx_privacy_audit_logs_user_id ON public.privacy_audit_logs USING btree (user_id);

CREATE INDEX idx_role_permissions_role_id ON public.role_permissions USING btree (role_id);

CREATE INDEX idx_service_accounts_created_by ON public.service_accounts USING btree (created_by);

CREATE INDEX idx_token_revocations_family ON public.token_revocations USING btree (token_family);

CREATE INDEX idx_users_email ON public.users USING btree (email) WHERE (email IS NOT NULL);

CREATE UNIQUE INDEX idx_users_github_id ON public.users USING btree (github_id) WHERE (github_id IS NOT NULL);

CREATE UNIQUE INDEX idx_users_google_id ON public.users USING btree (google_id) WHERE (google_id IS NOT NULL);

CREATE INDEX idx_users_role_id ON public.users USING btree (role_id);

-- Phase 5 hot-path indexes:

CREATE INDEX idx_audit_jobs_user_created ON public.audit_jobs USING btree (user_id, created_at DESC);

CREATE INDEX idx_audit_jobs_user_status ON public.audit_jobs USING btree (user_id, status);

CREATE INDEX idx_audit_jobs_status ON public.audit_jobs USING btree (status);

CREATE INDEX idx_findings_job_execution ON public.findings USING btree (job_id, execution_id);

CREATE INDEX idx_findings_severity ON public.findings USING btree (severity);

CREATE INDEX idx_findings_fingerprint ON public.findings USING btree ((metadata_json->>'fingerprint')) WHERE (metadata_json->>'fingerprint') IS NOT NULL;
