-- scripts/db/remediate_05_dup_users_report.sql
-- STRICTLY READ-ONLY IDENTITY CONFLICT REPORT.
--
-- NEVER automatically merge, rename, or delete user accounts to resolve
-- duplicate case-insensitive usernames or emails (risk of account takeover
-- and data loss).
--
-- Logs opaque user IDs, timestamps, and activity flags only (no raw emails or
-- usernames emitted into shared CI/terminal logs). Operators with authorized
-- access should inspect the flagged user IDs securely and contact owners.

SELECT
    'dup_username_lower' AS conflict_type,
    encode(sha256(convert_to(LOWER(username), 'UTF8')), 'hex') AS collision_hash,
    COUNT(*) AS account_count,
    string_agg(id, ',' ORDER BY created_at ASC, id ASC) AS user_ids,
    string_agg(is_active::text, ',' ORDER BY created_at ASC, id ASC) AS active_flags,
    string_agg(COALESCE(deleted_at::text, 'null'), ',' ORDER BY created_at ASC, id ASC) AS deleted_flags
FROM public.users
GROUP BY LOWER(username)
HAVING COUNT(*) > 1

UNION ALL

SELECT
    'dup_email_lower',
    encode(sha256(convert_to(LOWER(email), 'UTF8')), 'hex'),
    COUNT(*),
    string_agg(id, ',' ORDER BY created_at ASC, id ASC),
    string_agg(is_active::text, ',' ORDER BY created_at ASC, id ASC),
    string_agg(COALESCE(deleted_at::text, 'null'), ',' ORDER BY created_at ASC, id ASC)
FROM public.users
WHERE email IS NOT NULL
GROUP BY LOWER(email)
HAVING COUNT(*) > 1

ORDER BY conflict_type, account_count DESC;
