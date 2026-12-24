-- 20261224000005_github_pr_diff_context.sql
-- Phase 11: persist pull-request diff context on webhook-created audit jobs so
-- the pipeline can report only findings in changed files and attach accurate
-- annotations to the PR check run.

ALTER TABLE public.audit_jobs
    ADD COLUMN pr_number integer,
    ADD COLUMN pr_base_sha character varying(40),
    ADD COLUMN changed_files text[];

ALTER TABLE public.audit_jobs
    ADD CONSTRAINT audit_jobs_pr_number_positive
        CHECK (pr_number IS NULL OR pr_number > 0),
    ADD CONSTRAINT audit_jobs_pr_base_sha_shape
        CHECK (pr_base_sha IS NULL OR pr_base_sha::text ~ '^[0-9a-f]{40}$');

CREATE INDEX idx_audit_jobs_pr_number
    ON public.audit_jobs (pr_number)
    WHERE pr_number IS NOT NULL;
