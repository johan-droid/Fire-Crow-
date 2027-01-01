-- scripts/db/postflight_gate.sql
-- Exact-definition PostgreSQL 16 post-migration qualification gate.
--
-- Unlike existence-only checks, this gate verifies:
--   - Constraints: contype, convalidated, condeferrable, exact pg_get_constraintdef
--   - Indexes: schema, owner matches table owner, indisunique, indisvalid,
--              indisready, exact pg_get_indexdef (columns, order, expressions, predicates)
--   - Triggers: exact pg_get_triggerdef (table, timing, events, row-level, fn),
--               enabled state (tgenabled = 'O')
--   - Functions: schema, signature, language, prosecdef, proconfig search_path,
--                proowner matches schema/table security posture, semantic body checks,
--                and non-PUBLIC execute warning/check
--   - Column: mfa_configurations.last_totp_step (bigint)
--   - Obsolete/duplicate security objects: flags fk_audit_jobs_user /
--     fk_findings_execution if present
--
-- Run with: psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f scripts/db/postflight_gate.sql
-- Fails with RAISE EXCEPTION (non-zero exit) if ANY check is FAIL.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TEMP TABLE _fc_gate_results (
    kind text NOT NULL,
    object_name text NOT NULL,
    status text NOT NULL,
    detail text NOT NULL
) ON COMMIT DROP;

INSERT INTO _fc_gate_results (kind, object_name, status, detail)
-- 1. Constraints (8 exact checks)
WITH expected_constraints(tbl, cname, ctype, expect_def, expect_deferrable) AS (
    VALUES
        ('audit_executions', 'uq_audit_executions_id_job', 'u',
            'UNIQUE (id, job_id)', false),
        ('findings', 'findings_exec_job_fkey', 'f',
            'FOREIGN KEY (execution_id, job_id) REFERENCES audit_executions(id, job_id) ON DELETE CASCADE', false),
        ('findings', 'findings_execution_fk', 'f',
            'FOREIGN KEY (execution_id) REFERENCES audit_executions(id) ON DELETE CASCADE', false),
        ('audit_reports', 'audit_reports_exec_job_fkey', 'f',
            'FOREIGN KEY (execution_id, job_id) REFERENCES audit_executions(id, job_id) ON DELETE CASCADE', false),
        ('scanner_executions', 'scanner_executions_exec_job_fkey', 'f',
            'FOREIGN KEY (audit_execution_id, job_id) REFERENCES audit_executions(id, job_id) ON DELETE CASCADE', false),
        ('phase_ledger', 'phase_ledger_exec_job_fkey', 'f',
            'FOREIGN KEY (execution_id, job_id) REFERENCES audit_executions(id, job_id) ON DELETE SET NULL (execution_id)', false),
        ('phase_ledger', 'phase_ledger_job_fkey', 'f',
            'FOREIGN KEY (job_id) REFERENCES audit_jobs(id) ON DELETE CASCADE', false),
        ('audit_jobs', 'audit_jobs_tenant_id_not_blank', 'c',
            'CHECK (tenant_id IS NULL OR length(btrim(tenant_id::text)) > 0)', false)
)
SELECT
    'constraint',
    ec.tbl || '.' || ec.cname,
    CASE
        WHEN c.oid IS NULL THEN 'FAIL'
        WHEN c.contype <> ec.ctype THEN 'FAIL'
        WHEN NOT c.convalidated THEN 'FAIL'
        WHEN c.condeferrable <> ec.expect_deferrable THEN 'FAIL'
        WHEN pg_get_constraintdef(c.oid, true) <> ec.expect_def THEN 'FAIL'
        ELSE 'PASS'
    END,
    CASE
        WHEN c.oid IS NULL THEN 'MISSING'
        WHEN c.contype <> ec.ctype THEN format('contype=%s expected=%s', c.contype, ec.ctype)
        WHEN NOT c.convalidated THEN 'NOT_VALIDATED (convalidated=false)'
        WHEN c.condeferrable <> ec.expect_deferrable THEN format('condeferrable=%s', c.condeferrable)
        WHEN pg_get_constraintdef(c.oid, true) <> ec.expect_def THEN format('def mismatch: got=%s', pg_get_constraintdef(c.oid, true))
        ELSE 'exact match & validated'
    END
FROM expected_constraints ec
LEFT JOIN pg_class r ON r.relname = ec.tbl AND r.relnamespace = 'public'::regnamespace
LEFT JOIN pg_constraint c ON c.conrelid = r.oid AND c.conname = ec.cname;

-- 2. Indexes (16 exact checks)
INSERT INTO _fc_gate_results (kind, object_name, status, detail)
WITH expected_indexes(tbl, iname, expect_unique, expect_def) AS (
    VALUES
        ('account_deletion_requests', 'uq_account_deletion_requests_active', true,
            'CREATE UNIQUE INDEX uq_account_deletion_requests_active ON public.account_deletion_requests USING btree (user_id) WHERE ((status)::text = ''requested''::text)'),
        ('users', 'uq_users_username_lower', true,
            'CREATE UNIQUE INDEX uq_users_username_lower ON public.users USING btree (lower((username)::text))'),
        ('users', 'uq_users_email_lower', true,
            'CREATE UNIQUE INDEX uq_users_email_lower ON public.users USING btree (lower((email)::text)) WHERE (email IS NOT NULL)'),
        ('auth_exchange_codes', 'idx_auth_exchange_codes_user_id', false,
            'CREATE INDEX idx_auth_exchange_codes_user_id ON public.auth_exchange_codes USING btree (user_id)'),
        ('domain_verifications', 'idx_domain_verifications_user_id', false,
            'CREATE INDEX idx_domain_verifications_user_id ON public.domain_verifications USING btree (user_id)'),
        ('security_logs', 'idx_security_logs_user_id', false,
            'CREATE INDEX idx_security_logs_user_id ON public.security_logs USING btree (user_id)'),
        ('user_activity_events', 'idx_user_activity_events_user_id', false,
            'CREATE INDEX idx_user_activity_events_user_id ON public.user_activity_events USING btree (user_id)'),
        ('user_sessions', 'idx_user_sessions_user_id', false,
            'CREATE INDEX idx_user_sessions_user_id ON public.user_sessions USING btree (user_id)'),
        ('audit_deliveries', 'idx_audit_deliveries_status_created_at', false,
            'CREATE INDEX idx_audit_deliveries_status_created_at ON public.audit_deliveries USING btree (status, created_at)'),
        ('github_webhook_deliveries', 'idx_github_webhook_deliveries_received', false,
            'CREATE INDEX idx_github_webhook_deliveries_received ON public.github_webhook_deliveries USING btree (received_at)'),
        ('login_failures', 'idx_login_failures_attempted_at', false,
            'CREATE INDEX idx_login_failures_attempted_at ON public.login_failures USING btree (attempted_at)'),
        ('user_sessions', 'idx_user_sessions_expires_at', false,
            'CREATE INDEX idx_user_sessions_expires_at ON public.user_sessions USING btree (expires_at)'),
        ('auth_exchange_codes', 'idx_auth_exchange_codes_expires_at', false,
            'CREATE INDEX idx_auth_exchange_codes_expires_at ON public.auth_exchange_codes USING btree (expires_at)'),
        ('token_revocations', 'idx_token_revocations_expires_at', false,
            'CREATE INDEX idx_token_revocations_expires_at ON public.token_revocations USING btree (expires_at)'),
        ('user_activity_events', 'idx_user_activity_events_created_at', false,
            'CREATE INDEX idx_user_activity_events_created_at ON public.user_activity_events USING btree (created_at)'),
        ('github_installation_states', 'idx_github_installation_states_expires_at', false,
            'CREATE INDEX idx_github_installation_states_expires_at ON public.github_installation_states USING btree (expires_at)')
)
SELECT
    'index',
    ei.tbl || '.' || ei.iname,
    CASE
        WHEN ic.oid IS NULL THEN 'FAIL'
        WHEN ix.indrelid <> tc.oid THEN 'FAIL'
        WHEN ix.indisunique <> ei.expect_unique THEN 'FAIL'
        WHEN NOT (ix.indisvalid AND ix.indisready) THEN 'FAIL'
        WHEN ic.relowner <> tc.relowner THEN 'FAIL'
        WHEN pg_get_indexdef(ic.oid) <> ei.expect_def THEN 'FAIL'
        ELSE 'PASS'
    END,
    CASE
        WHEN ic.oid IS NULL THEN 'MISSING'
        WHEN ix.indrelid <> tc.oid THEN 'wrong target table'
        WHEN ix.indisunique <> ei.expect_unique THEN format('indisunique=%s expected=%s', ix.indisunique, ei.expect_unique)
        WHEN NOT (ix.indisvalid AND ix.indisready) THEN format('indisvalid=%s indisready=%s', ix.indisvalid, ix.indisready)
        WHEN ic.relowner <> tc.relowner THEN 'owner mismatch vs parent table'
        WHEN pg_get_indexdef(ic.oid) <> ei.expect_def THEN format('def mismatch: got=%s', pg_get_indexdef(ic.oid))
        ELSE 'exact match, valid, ready, owner matches'
    END
FROM expected_indexes ei
LEFT JOIN pg_class tc ON tc.relname = ei.tbl AND tc.relnamespace = 'public'::regnamespace
LEFT JOIN pg_class ic ON ic.relname = ei.iname AND ic.relnamespace = 'public'::regnamespace
LEFT JOIN pg_index ix ON ix.indexrelid = ic.oid;

-- 3. Triggers (7 exact checks)
INSERT INTO _fc_gate_results (kind, object_name, status, detail)
WITH expected_triggers(tbl, tgname, expect_def) AS (
    VALUES
        ('scanner_executions', 'scanner_executions_immutable_delete',
            'CREATE TRIGGER scanner_executions_immutable_delete BEFORE DELETE ON public.scanner_executions FOR EACH ROW EXECUTE FUNCTION scanner_executions_freeze_delete()'),
        ('findings', 'findings_frozen_with_execution',
            'CREATE TRIGGER findings_frozen_with_execution BEFORE DELETE OR UPDATE ON public.findings FOR EACH ROW EXECUTE FUNCTION findings_freeze_when_execution_terminal()'),
        ('findings', 'findings_live_parent_only',
            'CREATE TRIGGER findings_live_parent_only BEFORE INSERT ON public.findings FOR EACH ROW EXECUTE FUNCTION findings_require_live_parent()'),
        ('audit_reports', 'audit_reports_require_live_execution',
            'CREATE TRIGGER audit_reports_require_live_execution BEFORE INSERT ON public.audit_reports FOR EACH ROW EXECUTE FUNCTION audit_reports_require_live_execution()'),
        ('audit_jobs', 'audit_jobs_lifecycle_trigger',
            'CREATE TRIGGER audit_jobs_lifecycle_trigger BEFORE UPDATE ON public.audit_jobs FOR EACH ROW EXECUTE FUNCTION audit_jobs_lifecycle_guard()'),
        ('ai_narratives', 'ai_narratives_frozen_once_written',
            'CREATE TRIGGER ai_narratives_frozen_once_written BEFORE DELETE OR UPDATE ON public.ai_narratives FOR EACH ROW EXECUTE FUNCTION ai_narratives_freeze_when_terminal()'),
        ('ai_narratives', 'ai_narratives_require_finalized_report',
            'CREATE TRIGGER ai_narratives_require_finalized_report BEFORE INSERT ON public.ai_narratives FOR EACH ROW EXECUTE FUNCTION ai_narratives_require_finalized_report()')
)
SELECT
    'trigger',
    et.tbl || '.' || et.tgname,
    CASE
        WHEN t.oid IS NULL THEN 'FAIL'
        WHEN t.tgenabled <> 'O' THEN 'FAIL'
        WHEN pg_get_triggerdef(t.oid) <> et.expect_def THEN 'FAIL'
        ELSE 'PASS'
    END,
    CASE
        WHEN t.oid IS NULL THEN 'MISSING'
        WHEN t.tgenabled <> 'O' THEN format('tgenabled=%s (expected O)', t.tgenabled)
        WHEN pg_get_triggerdef(t.oid) <> et.expect_def THEN format('def mismatch: got=%s', pg_get_triggerdef(t.oid))
        ELSE 'exact match & enabled'
    END
FROM expected_triggers et
LEFT JOIN pg_class r ON r.relname = et.tbl AND r.relnamespace = 'public'::regnamespace
LEFT JOIN pg_trigger t ON t.tgrelid = r.oid AND t.tgname = et.tgname AND NOT t.tgisinternal;

-- 4. Functions (7 trigger functions: signature, owner, SECDEF, search_path, semantics, PUBLIC check)
INSERT INTO _fc_gate_results (kind, object_name, status, detail)
WITH expected_functions(fname, expect_secdef, expect_search_path, required_snippet) AS (
    VALUES
        ('scanner_executions_freeze_delete', false, false, 'restrict_violation'),
        ('findings_freeze_when_execution_terminal', false, false, 'NEW.job_id IS DISTINCT FROM OLD.job_id'),
        ('findings_require_live_parent', false, false, 'exec_job_id IS DISTINCT FROM NEW.job_id'),
        ('audit_reports_require_live_execution', false, false, 'exec_job_id IS DISTINCT FROM NEW.job_id'),
        ('audit_jobs_lifecycle_guard', false, false, 'NEW.tenant_id IS DISTINCT FROM OLD.tenant_id'),
        ('ai_narratives_freeze_when_terminal', true, true, 'public.audit_executions'),
        ('ai_narratives_require_finalized_report', true, true, 'public.audit_reports')
),
tbl_owner AS (
    SELECT relowner AS owner_oid
    FROM pg_class
    WHERE relname = 'audit_jobs' AND relnamespace = 'public'::regnamespace
)
SELECT
    'function',
    'public.' || ef.fname || '()',
    CASE
        WHEN p.oid IS NULL THEN 'FAIL'
        WHEN pg_get_function_arguments(p.oid) <> '' THEN 'FAIL'
        WHEN pg_get_function_result(p.oid) <> 'trigger' THEN 'FAIL'
        WHEN l.lanname <> 'plpgsql' THEN 'FAIL'
        WHEN p.prosecdef <> ef.expect_secdef THEN 'FAIL'
        WHEN ef.expect_search_path AND NOT (COALESCE(p.proconfig, ARRAY[]::text[]) @> ARRAY['search_path=public, pg_temp']) THEN 'FAIL'
        WHEN p.proowner <> (SELECT owner_oid FROM tbl_owner) THEN 'FAIL'
        WHEN position(ef.required_snippet IN pg_get_functiondef(p.oid)) = 0 THEN 'FAIL'
        ELSE 'PASS'
    END,
    CASE
        WHEN p.oid IS NULL THEN 'MISSING'
        WHEN pg_get_function_arguments(p.oid) <> '' THEN format('unexpected args: %s', pg_get_function_arguments(p.oid))
        WHEN pg_get_function_result(p.oid) <> 'trigger' THEN format('unexpected return: %s', pg_get_function_result(p.oid))
        WHEN l.lanname <> 'plpgsql' THEN format('unexpected lang: %s', l.lanname)
        WHEN p.prosecdef <> ef.expect_secdef THEN format('prosecdef=%s expected=%s', p.prosecdef, ef.expect_secdef)
        WHEN ef.expect_search_path AND NOT (COALESCE(p.proconfig, ARRAY[]::text[]) @> ARRAY['search_path=public, pg_temp']) THEN 'missing search_path=public, pg_temp'
        WHEN p.proowner <> (SELECT owner_oid FROM tbl_owner) THEN 'owner differs from audit_jobs owner'
        WHEN position(ef.required_snippet IN pg_get_functiondef(p.oid)) = 0 THEN format('missing semantic marker: %s', ef.required_snippet)
        ELSE format('exact trigger fn, owner ok, public_exec=%s', has_function_privilege('public', p.oid, 'EXECUTE'))
    END
FROM expected_functions ef
LEFT JOIN pg_proc p ON p.pronamespace = 'public'::regnamespace AND p.proname = ef.fname
LEFT JOIN pg_language l ON l.oid = p.prolang;

-- 5. Column check: mfa_configurations.last_totp_step
INSERT INTO _fc_gate_results (kind, object_name, status, detail)
SELECT
    'column',
    'mfa_configurations.last_totp_step',
    CASE WHEN EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'mfa_configurations'
          AND column_name = 'last_totp_step'
          AND data_type = 'bigint'
          AND is_nullable = 'YES'
    ) THEN 'PASS' ELSE 'FAIL' END,
    'bigint nullable replay watermark';

-- 6. Obsolete / duplicate security objects must NOT exist
INSERT INTO _fc_gate_results (kind, object_name, status, detail)
SELECT
    'obsolete_check',
    'legacy_duplicate_fks',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    CASE WHEN COUNT(*) = 0 THEN 'none present' ELSE 'found: ' || string_agg(conname, ',' ORDER BY conname) END
FROM pg_constraint
WHERE conname IN ('fk_audit_jobs_user', 'fk_findings_execution');

-- 7. Duplicate triggers check (exact expected count on protected tables)
INSERT INTO _fc_gate_results (kind, object_name, status, detail)
WITH dup_triggers AS (
    SELECT tgrelid::regclass::text AS tbl, tgname, COUNT(*) AS n
    FROM pg_trigger
    WHERE NOT tgisinternal
      AND tgrelid IN (
          'public.findings'::regclass,
          'public.audit_reports'::regclass,
          'public.scanner_executions'::regclass,
          'public.audit_jobs'::regclass,
          'public.ai_narratives'::regclass
      )
    GROUP BY tgrelid, tgname
    HAVING COUNT(*) > 1
)
SELECT
    'duplicate_check',
    'security_table_triggers',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    CASE WHEN COUNT(*) = 0 THEN 'no duplicate trigger names' ELSE string_agg(tbl || '.' || tgname, ',') END
FROM dup_triggers;

-- 8. Unpinned SECURITY DEFINER functions in public schema
INSERT INTO _fc_gate_results (kind, object_name, status, detail)
SELECT
    'secdef_audit',
    'public_unpinned_secdef',
    CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END,
    CASE WHEN COUNT(*) = 0 THEN 'all SECURITY DEFINER functions pin search_path=public, pg_temp'
         ELSE 'unpinned: ' || string_agg(proname, ',' ORDER BY proname) END
FROM pg_proc
WHERE pronamespace = 'public'::regnamespace
  AND prosecdef
  AND NOT (COALESCE(proconfig, ARRAY[]::text[]) @> ARRAY['search_path=public, pg_temp']);

-- Display full per-object report
SELECT kind, object_name, status, detail
FROM _fc_gate_results
ORDER BY CASE status WHEN 'FAIL' THEN 0 ELSE 1 END, kind, object_name;

-- Enforce hard failure if ANY check failed or row count drifted
DO $$
DECLARE
    total_cnt int;
    fail_cnt int;
BEGIN
    SELECT COUNT(*), COUNT(*) FILTER (WHERE status <> 'PASS')
      INTO total_cnt, fail_cnt
    FROM _fc_gate_results;

    IF total_cnt <> 42 THEN
        RAISE EXCEPTION 'Post-migration gate internal count mismatch: expected 42 checks, got %', total_cnt;
    END IF;

    IF fail_cnt > 0 THEN
        RAISE EXCEPTION 'POST-MIGRATION QUALIFICATION GATE FAILED: % of % check(s) did not pass', fail_cnt, total_cnt;
    END IF;

    RAISE NOTICE 'POST-MIGRATION QUALIFICATION GATE PASSED: %/% checks OK', total_cnt, total_cnt;
END $$;

COMMIT;
