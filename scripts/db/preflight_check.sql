-- scripts/db/preflight_check.sql
-- Read-only pre-flight diagnostic for Firecrow security migrations
-- (20261226000001 -> 20261226000003).
--
-- Safety guarantees:
--   - Strictly read-only (SELECT only; mutates zero rows and zero DDL).
--   - Safe to run repeatedly against live production or staging databases.
--   - Exact full counts (never truncated); only sample_ids is capped at 25.
--   - Logs NO personal information (no usernames, emails, tokens, or IPs;
--     only counts and opaque UUID/ID samples where needed for triage).
--
-- Severities:
--   HARD_BLOCKER : Must be resolved before migration or qualification can pass.
--   WARNING      : Migration skips/warns without aborting; must still be
--                  resolved before production qualification (postflight_gate).
--   INFO         : Informational hygiene finding for operator awareness.

SET lock_timeout = '5s';
SET statement_timeout = '60s';

WITH diagnostics AS (
    -- 1. Duplicate active account deletion requests (exact duplicate user count)
    SELECT
        'HARD_BLOCKER' AS severity,
        'dup_active_deletion_requests' AS check_name,
        'public.account_deletion_requests' AS target_table,
        COUNT(*) AS affected_count,
        COALESCE(array_to_string((array_agg(user_id ORDER BY user_id))[1:25], ','), '') AS sample_ids,
        'Count of USERS with >1 status=''requested'' row (remediate_01 expects count of superseded ROWS to cancel). Review retention policy & run remediate_01_dup_deletion_requests.sql.' AS remediation
    FROM (
        SELECT user_id
        FROM public.account_deletion_requests
        WHERE status = 'requested'
        GROUP BY user_id
        HAVING COUNT(*) > 1
    ) d

    UNION ALL
    -- 2. Missing execution_id references (dangling non-NULL FKs missed by INNER JOIN)
    SELECT
        'HARD_BLOCKER',
        'orphan_exec:findings',
        'public.findings',
        COUNT(*),
        COALESCE(array_to_string((array_agg(id ORDER BY id))[1:25], ','), ''),
        'Non-NULL findings.execution_id missing from audit_executions. Export & review via scripts/db/remediate_02_dangling_and_cross_job.sql.'
    FROM public.findings f
    WHERE f.execution_id IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM public.audit_executions e WHERE e.id = f.execution_id)

    UNION ALL
    SELECT
        'HARD_BLOCKER',
        'orphan_exec:audit_reports',
        'public.audit_reports',
        COUNT(*),
        COALESCE(array_to_string((array_agg(id ORDER BY id))[1:25], ','), ''),
        'Non-NULL audit_reports.execution_id missing from audit_executions. Export & review via scripts/db/remediate_02_dangling_and_cross_job.sql.'
    FROM public.audit_reports r
    WHERE r.execution_id IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM public.audit_executions e WHERE e.id = r.execution_id)

    UNION ALL
    -- 3. Missing audit_execution_id references (scanner_executions)
    SELECT
        'HARD_BLOCKER',
        'orphan_exec:scanner_executions',
        'public.scanner_executions',
        COUNT(*),
        COALESCE(array_to_string((array_agg(id ORDER BY id))[1:25], ','), ''),
        'scanner_executions.audit_execution_id missing from audit_executions. Export & review via scripts/db/remediate_02_dangling_and_cross_job.sql.'
    FROM public.scanner_executions s
    WHERE NOT EXISTS (SELECT 1 FROM public.audit_executions e WHERE e.id = s.audit_execution_id)

    UNION ALL
    SELECT
        'HARD_BLOCKER',
        'orphan_exec:phase_ledger',
        'public.phase_ledger',
        COUNT(*),
        COALESCE(array_to_string((array_agg(id ORDER BY id))[1:25], ','), ''),
        'Non-NULL phase_ledger.execution_id missing from audit_executions. Export & review via scripts/db/remediate_02_dangling_and_cross_job.sql.'
    FROM public.phase_ledger p
    WHERE p.execution_id IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM public.audit_executions e WHERE e.id = p.execution_id)

    UNION ALL
    -- 4. Cross-job execution mismatches (independent of missing parents)
    SELECT
        'HARD_BLOCKER',
        'cross_job:findings',
        'public.findings',
        COUNT(*),
        COALESCE(array_to_string((array_agg(f.id ORDER BY f.id))[1:25], ','), ''),
        'findings.job_id <> audit_executions.job_id. Human ownership review required; see scripts/db/remediate_02_dangling_and_cross_job.sql.'
    FROM public.findings f
    JOIN public.audit_executions e ON e.id = f.execution_id
    WHERE f.job_id <> e.job_id

    UNION ALL
    SELECT
        'HARD_BLOCKER',
        'cross_job:audit_reports',
        'public.audit_reports',
        COUNT(*),
        COALESCE(array_to_string((array_agg(r.id ORDER BY r.id))[1:25], ','), ''),
        'audit_reports.job_id <> audit_executions.job_id. Human ownership review required; see scripts/db/remediate_02_dangling_and_cross_job.sql.'
    FROM public.audit_reports r
    JOIN public.audit_executions e ON e.id = r.execution_id
    WHERE r.job_id <> e.job_id

    UNION ALL
    SELECT
        'HARD_BLOCKER',
        'cross_job:scanner_executions',
        'public.scanner_executions',
        COUNT(*),
        COALESCE(array_to_string((array_agg(s.id ORDER BY s.id))[1:25], ','), ''),
        'scanner_executions.job_id <> audit_executions.job_id. Human ownership review required; see scripts/db/remediate_02_dangling_and_cross_job.sql.'
    FROM public.scanner_executions s
    JOIN public.audit_executions e ON e.id = s.audit_execution_id
    WHERE s.job_id <> e.job_id

    UNION ALL
    SELECT
        'HARD_BLOCKER',
        'cross_job:phase_ledger',
        'public.phase_ledger',
        COUNT(*),
        COALESCE(array_to_string((array_agg(p.id ORDER BY p.id))[1:25], ','), ''),
        'phase_ledger.job_id <> audit_executions.job_id. Human ownership review required; see scripts/db/remediate_02_dangling_and_cross_job.sql.'
    FROM public.phase_ledger p
    JOIN public.audit_executions e ON e.id = p.execution_id
    WHERE p.job_id <> e.job_id

    UNION ALL
    -- 5. Orphan phase_ledger.job_id rows
    SELECT
        'HARD_BLOCKER',
        'orphan_job:phase_ledger',
        'public.phase_ledger',
        COUNT(*),
        COALESCE(array_to_string((array_agg(p.id ORDER BY p.id))[1:25], ','), ''),
        'phase_ledger.job_id missing from audit_jobs. Archive & review via scripts/db/remediate_03_orphan_phase_ledger.sql.'
    FROM public.phase_ledger p
    WHERE NOT EXISTS (SELECT 1 FROM public.audit_jobs j WHERE j.id = p.job_id)

    UNION ALL
    -- 6. Blank audit_jobs.tenant_id values (exact CHECK + broader whitespace)
    SELECT
        'WARNING',
        'blank_tenant:exact_btrim',
        'public.audit_jobs',
        COUNT(*),
        COALESCE(array_to_string((array_agg(id ORDER BY id))[1:25], ','), ''),
        'Empty/ASCII-space tenant_id violates audit_jobs_tenant_id_not_blank. Convert to NULL via scripts/db/remediate_04_blank_tenant_ids.sql.'
    FROM public.audit_jobs
    WHERE tenant_id IS NOT NULL AND length(btrim(tenant_id)) = 0

    UNION ALL
    SELECT
        'INFO',
        'blank_tenant:unicode_or_ctrl_whitespace',
        'public.audit_jobs',
        COUNT(*),
        COALESCE(array_to_string((array_agg(id ORDER BY id))[1:25], ','), ''),
        'Whitespace-only tenant_id (tabs/newlines/etc.) not caught by btrim(). Inspect and normalize if present.'
    FROM public.audit_jobs
    WHERE tenant_id IS NOT NULL
      AND length(btrim(tenant_id)) > 0
      AND tenant_id ~ '^[[:space:]]+$'

    UNION ALL
    -- 7. Duplicate case-insensitive usernames (no PII: counts + user IDs only)
    SELECT
        'HARD_BLOCKER',
        'dup_username_lower',
        'public.users',
        COUNT(*),
        COALESCE(array_to_string((array_agg(sample_id ORDER BY sample_id))[1:25], ','), ''),
        'Duplicate LOWER(username) groups block uq_users_username_lower. NEVER auto-merge; use scripts/db/remediate_05_dup_users_report.sql.'
    FROM (
        SELECT MIN(id) AS sample_id
        FROM public.users
        GROUP BY LOWER(username)
        HAVING COUNT(*) > 1
    ) u

    UNION ALL
    SELECT
        'INFO',
        'dup_username_trimmed_lower',
        'public.users',
        COUNT(*),
        COALESCE(array_to_string((array_agg(sample_id ORDER BY sample_id))[1:25], ','), ''),
        'Usernames collide after btrim()+LOWER(); review whitespace hygiene manually.'
    FROM (
        SELECT MIN(id) AS sample_id
        FROM public.users
        GROUP BY LOWER(btrim(username))
        HAVING COUNT(*) > 1
           AND COUNT(DISTINCT LOWER(username)) > 1
    ) u

    UNION ALL
    -- 8. Duplicate case-insensitive emails (NULL excluded per unique index predicate)
    SELECT
        'HARD_BLOCKER',
        'dup_email_lower',
        'public.users',
        COUNT(*),
        COALESCE(array_to_string((array_agg(sample_id ORDER BY sample_id))[1:25], ','), ''),
        'Duplicate LOWER(email) groups (non-NULL) block uq_users_email_lower. NEVER auto-merge; use scripts/db/remediate_05_dup_users_report.sql.'
    FROM (
        SELECT MIN(id) AS sample_id
        FROM public.users
        WHERE email IS NOT NULL
        GROUP BY LOWER(email)
        HAVING COUNT(*) > 1
    ) e

    UNION ALL
    SELECT
        'INFO',
        'dup_email_trimmed_lower',
        'public.users',
        COUNT(*),
        COALESCE(array_to_string((array_agg(sample_id ORDER BY sample_id))[1:25], ','), ''),
        'Non-NULL emails collide after btrim()+LOWER(); review whitespace hygiene manually.'
    FROM (
        SELECT MIN(id) AS sample_id
        FROM public.users
        WHERE email IS NOT NULL
        GROUP BY LOWER(btrim(email))
        HAVING COUNT(*) > 1
           AND COUNT(DISTINCT LOWER(email)) > 1
    ) e

    UNION ALL
    -- 9. Missing audit_executions primary key or conflicting pre-existing objects
    SELECT
        'HARD_BLOCKER',
        'missing_pk:audit_executions_pkey',
        'public.audit_executions',
        CASE WHEN EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE conname = 'audit_executions_pkey'
              AND conrelid = 'public.audit_executions'::regclass
              AND contype = 'p'
        ) THEN 0 ELSE 1 END,
        '',
        'audit_executions_pkey must exist before creating uq_audit_executions_id_job.'

    UNION ALL
    SELECT
        'WARNING',
        'existing_target_constraints',
        'pg_constraint',
        COUNT(*),
        COALESCE(array_to_string((array_agg(conname ORDER BY conname))[1:25], ','), ''),
        'Target constraints already exist (expected only on post-migration re-runs; verify exact definitions via postflight_gate.sql).'
    FROM pg_constraint
    WHERE conname IN (
        'phase_ledger_job_fkey',
        'audit_jobs_tenant_id_not_blank',
        'uq_audit_executions_id_job',
        'findings_exec_job_fkey',
        'audit_reports_exec_job_fkey',
        'scanner_executions_exec_job_fkey',
        'phase_ledger_exec_job_fkey'
    )

    UNION ALL
    SELECT
        'WARNING',
        'existing_obsolete_or_duplicate_fks',
        'pg_constraint',
        COUNT(*),
        COALESCE(array_to_string((array_agg(conname ORDER BY conname))[1:25], ','), ''),
        'Obsolete/duplicate pre-squash constraints detected (fk_audit_jobs_user, fk_findings_execution); inspect before migration.'
    FROM pg_constraint
    WHERE conname IN ('fk_audit_jobs_user', 'fk_findings_execution')

    UNION ALL
    -- 10. Existing conflicting or disabled triggers / unpinned SECURITY DEFINER functions
    SELECT
        'WARNING',
        'existing_target_triggers',
        'pg_trigger',
        COUNT(*),
        COALESCE(array_to_string((array_agg(tgname ORDER BY tgname))[1:25], ','), ''),
        'scanner_executions_immutable_delete already exists (expected only on post-migration re-runs).'
    FROM pg_trigger
    WHERE tgname = 'scanner_executions_immutable_delete'
      AND NOT tgisinternal

    UNION ALL
    SELECT
        'WARNING',
        'disabled_security_triggers',
        'pg_trigger',
        COUNT(*),
        COALESCE(array_to_string((array_agg(tgname ORDER BY tgname))[1:25], ','), ''),
        'Security/immutability trigger is disabled (tgenabled <> ''O''). Re-enable before production qualification.'
    FROM pg_trigger
    WHERE NOT tgisinternal
      AND tgenabled <> 'O'
      AND tgname IN (
          'scanner_executions_immutable_delete',
          'findings_frozen_with_execution',
          'findings_live_parent_only',
          'audit_reports_require_live_execution',
          'audit_jobs_lifecycle_trigger',
          'ai_narratives_frozen_once_written',
          'ai_narratives_require_finalized_report'
      )

    UNION ALL
    SELECT
        'WARNING',
        'unpinned_secdef_functions',
        'pg_proc',
        COUNT(*),
        COALESCE(array_to_string((array_agg(proname ORDER BY proname))[1:25], ','), ''),
        'SECURITY DEFINER function lacks search_path=public, pg_temp (remediated by 20261226000002).'
    FROM pg_proc
    WHERE pronamespace = 'public'::regnamespace
      AND prosecdef
      AND NOT (COALESCE(proconfig, ARRAY[]::text[]) @> ARRAY['search_path=public, pg_temp'])
)
SELECT
    severity,
    check_name,
    target_table,
    affected_count,
    sample_ids,
    remediation
FROM diagnostics
ORDER BY
    CASE severity WHEN 'HARD_BLOCKER' THEN 1 WHEN 'WARNING' THEN 2 ELSE 3 END,
    CASE WHEN affected_count > 0 THEN 0 ELSE 1 END,
    check_name;
