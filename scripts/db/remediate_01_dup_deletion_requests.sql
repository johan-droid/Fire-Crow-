-- scripts/db/remediate_01_dup_deletion_requests.sql
-- MANUAL, APPROVAL-REQUIRED REMEDIATION TEMPLATE (DO NOT RUN BLINDLY).
--
-- Purpose:
--   Resolve duplicate active ('requested') rows in account_deletion_requests
--   so uq_account_deletion_requests_active can be created safely.
--
-- Policy requirement:
--   Confirm with product/legal whether to KEEP the earliest-deadline request
--   (default below, safest against delaying requested deletion) or the newest
--   request. Original records and audit history are PRESERVED (no DELETE).
--
-- Prerequisites:
--   1. Verified pg_dump backup recorded (timestamp + SHA-256 + target DB name).
--   2. Set EXPECTED_CANCEL_COUNT to the exact count reviewed from the preview query.

-- STEP 1 (READ-ONLY PREVIEW — inspect before approving):
-- SELECT id, user_id, deadline, status, created_at
-- FROM public.account_deletion_requests
-- WHERE status = 'requested'
--   AND user_id IN (
--       SELECT user_id FROM public.account_deletion_requests
--       WHERE status = 'requested' GROUP BY user_id HAVING COUNT(*) > 1
--   )
-- ORDER BY user_id, deadline ASC, created_at ASC;

-- STEP 2 (APPROVED EXECUTION — replace -1 with exact approved count):
\set expected_cancel_count -1
\set ON_ERROR_STOP on

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE IF NOT EXISTS public._repair_backup_dup_deletion_requests AS
SELECT r.*, NOW() AS archived_at
FROM public.account_deletion_requests r
WHERE false;
REVOKE ALL ON public._repair_backup_dup_deletion_requests FROM PUBLIC;

WITH ranked AS (
    SELECT
        id,
        ROW_NUMBER() OVER (
            PARTITION BY user_id
            ORDER BY deadline ASC, created_at ASC, id ASC
        ) AS rn
    FROM public.account_deletion_requests
    WHERE status = 'requested'
),
to_cancel AS (
    SELECT id FROM ranked WHERE rn > 1
),
archived AS (
    INSERT INTO public._repair_backup_dup_deletion_requests
    SELECT r.*, NOW()
    FROM public.account_deletion_requests r
    JOIN to_cancel tc ON tc.id = r.id
    RETURNING id
),
updated AS (
    UPDATE public.account_deletion_requests r
       SET status = 'cancelled',
           cancelled_at = NOW()
      FROM archived a
     WHERE r.id = a.id
       AND r.status = 'requested'
    RETURNING r.id
)
SELECT set_config('firecrow.actual_count', COUNT(*)::text, true) FROM updated;
SELECT set_config('firecrow.expected_count', :'expected_cancel_count', true);

DO $$
DECLARE
    actual_cnt bigint := current_setting('firecrow.actual_count')::bigint;
    expected_cnt bigint := current_setting('firecrow.expected_count')::bigint;
BEGIN
    IF expected_cnt < 0 THEN
        RAISE EXCEPTION 'Refusing to run: set expected_cancel_count to approved exact row count';
    END IF;
    IF actual_cnt <> expected_cnt THEN
        RAISE EXCEPTION 'Row-count assertion failed: cancelled % row(s), expected %. Rolling back.', actual_cnt, expected_cnt;
    END IF;
END $$;

COMMIT;
