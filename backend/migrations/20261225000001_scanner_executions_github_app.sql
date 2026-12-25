-- 20261225000001_scanner_executions_github_app.sql
-- Durable per-scanner execution lifecycle for the four scanner agents, plus
-- GitHub App installation state, persisted authorized repositories, and the
-- repository authorization reference on audit jobs.
--
-- Reversible note (sqlx runs forward-only): the down migration is:
--   ALTER TABLE audit_jobs DROP COLUMN IF EXISTS github_repository_id;
--   DROP TABLE IF EXISTS github_installation_repositories;
--   DROP TABLE IF EXISTS github_installation_states;
--   DROP TABLE IF EXISTS scanner_executions;
--   DROP FUNCTION IF EXISTS scanner_executions_guard();
-- No existing rows are destroyed by this migration.

-- ============================================================================
-- Scanner agent executions
-- ============================================================================

CREATE TABLE public.scanner_executions (
    id character varying(128) NOT NULL,
    audit_execution_id character varying(128) NOT NULL,
    job_id character varying(128) NOT NULL,
    scanner_name character varying(64) NOT NULL,
    scanner_version character varying(64) DEFAULT ''::character varying NOT NULL,
    attempt_number integer NOT NULL,
    execution_mode character varying(32) NOT NULL,
    status character varying(32) DEFAULT 'queued'::character varying NOT NULL,
    progress_stage character varying(64) DEFAULT 'queued'::character varying NOT NULL,
    started_at timestamp without time zone,
    completed_at timestamp without time zone,
    heartbeat_at timestamp without time zone,
    duration_ms bigint,
    finding_count integer,
    coverage_status character varying(32) DEFAULT 'unknown'::character varying NOT NULL,
    error_code character varying(64),
    sanitized_error_message text,
    execution_metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT scanner_executions_pkey PRIMARY KEY (id),
    CONSTRAINT scanner_executions_attempt_positive CHECK (attempt_number >= 1),
    CONSTRAINT scanner_executions_status_known CHECK (
        (status)::text = ANY (ARRAY[
            'pending'::text, 'queued'::text, 'running'::text, 'completed'::text,
            'failed'::text, 'timed_out'::text, 'cancelled'::text,
            'unavailable'::text, 'skipped'::text
        ])
    ),
    CONSTRAINT scanner_executions_stage_known CHECK (
        (progress_stage)::text = ANY (ARRAY[
            'queued'::text, 'preparing_repository'::text, 'checking_availability'::text,
            'discovering_files'::text, 'executing_scanner'::text,
            'parsing_results'::text, 'validating_findings'::text,
            'persisting_results'::text, 'completed'::text
        ])
    ),
    CONSTRAINT scanner_executions_coverage_known CHECK (
        (coverage_status)::text = ANY (ARRAY[
            'known'::text, 'unknown'::text, 'not_applicable'::text
        ])
    ),
    CONSTRAINT scanner_executions_finding_count_nonnegative CHECK (
        finding_count IS NULL OR finding_count >= 0
    ),
    CONSTRAINT scanner_executions_execution_fkey FOREIGN KEY (audit_execution_id)
        REFERENCES public.audit_executions(id) ON DELETE CASCADE,
    CONSTRAINT scanner_executions_job_fkey FOREIGN KEY (job_id)
        REFERENCES public.audit_jobs(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX uq_scanner_executions_attempt
    ON public.scanner_executions (audit_execution_id, scanner_name, attempt_number);
CREATE INDEX idx_scanner_executions_job ON public.scanner_executions (job_id, created_at DESC);
CREATE INDEX idx_scanner_executions_execution ON public.scanner_executions (audit_execution_id);

-- State transition and progress monotonicity guard. A terminal scanner state is
-- immutable, an interrupted/failed scanner can never be flipped back to
-- completed by a later writer, and the progress stage can only move forward
-- while a scanner is running.
CREATE FUNCTION public.scanner_executions_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    old_terminal BOOLEAN;
    new_terminal BOOLEAN;
    old_rank INTEGER;
    new_rank INTEGER;
    allowed BOOLEAN := FALSE;
BEGIN
    old_terminal := OLD.status IN ('completed','failed','timed_out','cancelled','unavailable','skipped');
    new_terminal := NEW.status IN ('completed','failed','timed_out','cancelled','unavailable','skipped');

    IF OLD.status = NEW.status THEN
        IF old_terminal THEN
            -- Terminal rows are immutable except for the one-time sanitized
            -- metadata copy performed in the same transaction as terminal write.
            IF NEW.progress_stage IS DISTINCT FROM OLD.progress_stage THEN
                RAISE EXCEPTION 'terminal scanner execution % cannot change progress stage', OLD.id
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    ELSE
        IF old_terminal THEN
            RAISE EXCEPTION 'scanner execution % is already % and is immutable', OLD.id, OLD.status
                USING ERRCODE = 'restrict_violation';
        END IF;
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

CREATE TRIGGER scanner_executions_lifecycle
    BEFORE UPDATE ON public.scanner_executions
    FOR EACH ROW EXECUTE FUNCTION public.scanner_executions_guard();

-- ============================================================================
-- GitHub App installation authorization
-- ============================================================================

-- Short-lived, single-use state for the GitHub App installation flow. Bound to
-- the authenticated Fire Crow user who started the installation.
CREATE TABLE public.github_installation_states (
    state text NOT NULL,
    user_id character varying(128) NOT NULL,
    return_path text,
    expires_at timestamp without time zone NOT NULL,
    consumed_at timestamp without time zone,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT github_installation_states_pkey PRIMARY KEY (state),
    CONSTRAINT github_installation_states_user_fkey FOREIGN KEY (user_id)
        REFERENCES public.users(id) ON DELETE CASCADE
);

CREATE INDEX idx_github_installation_states_user ON public.github_installation_states (user_id);

-- Persisted minimum repository metadata for repositories authorized through an
-- installation. GitHub's immutable numeric repository id is the canonical key.
CREATE TABLE public.github_installation_repositories (
    installation_id bigint NOT NULL,
    repository_id bigint NOT NULL,
    owner text NOT NULL,
    name text NOT NULL,
    full_name text NOT NULL,
    visibility text DEFAULT 'private'::text NOT NULL,
    default_branch text DEFAULT 'main'::text NOT NULL,
    html_url text DEFAULT ''::text NOT NULL,
    authorized boolean DEFAULT true NOT NULL,
    last_verified_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT github_installation_repositories_pkey PRIMARY KEY (installation_id, repository_id),
    CONSTRAINT github_installation_repositories_installation_fkey FOREIGN KEY (installation_id)
        REFERENCES public.github_installations(installation_id) ON DELETE CASCADE,
    CONSTRAINT github_installation_repositories_ids_positive CHECK (installation_id > 0 AND repository_id > 0)
);

CREATE INDEX idx_github_installation_repositories_full_name
    ON public.github_installation_repositories (lower(full_name));

-- Repository authorization reference on the audit job. Nullable: public
-- repository scans and platform-token scans predate or do not need an
-- installation.
ALTER TABLE public.audit_jobs
    ADD COLUMN github_repository_id bigint;
