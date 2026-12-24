# Database Migrations (v1 Squashed Baseline)

Phase 5 squashed 32 pre-production patch migrations into 4 clean, well-ordered baseline files covering the 30 active tables, 26 canonical foreign keys, 12 PL/pgSQL lifecycle/immutability triggers, and 43 indexes.

## Baseline Files

| File | Scope |
|---|---|
| `20261224000001_core_auth_tenants.sql` | Tenants, users, RBAC roles/permissions, service accounts, sessions, revocations, exchange codes, login failures, MFA, account deletion, privacy/security logs, domain verification (17 tables) |
| `20261224000002_audits_findings_graph.sql` | Audit jobs, immutable executions, scanner runs, canonical findings, phase ledger, persisted reports, artifacts, optional AI narratives, attack graph nodes/edges (10 tables) |
| `20261224000003_github_webhooks_delivery.sql` | GitHub App installations, webhook delivery idempotency ledger, outbound email delivery state machine (3 tables) |
| `20261224000004_lifecycle_constraints_indexes.sql` | 26 canonical foreign keys, 12 PL/pgSQL lifecycle & immutability triggers, and 43 indexes (including Phase 5 hot-path indexes on `audit_jobs(user_id, created_at DESC)`, `audit_jobs(user_id, status)`, `audit_jobs(status)`, `findings(job_id, execution_id)`, `findings(severity)`, and `findings((metadata_json->>'fingerprint'))`) |

## Notable Fixes vs. Pre-Squash History

- **Eliminated Phase 0 `C-1` duplicate/conflicting foreign keys:** dropped duplicate `fk_audit_jobs_user` (keeping `fk_audit_jobs_user_id`) and dropped conflicting `fk_findings_execution` (keeping single `findings_execution_fk ... ON DELETE CASCADE`, consistent with `audit_executions_immutable_delete`).
- **Removed 10 dead tables from Phase 1 deletions:** `account_audit_logs`, `iam_policies`, `pam_audit`, `pam_grants`, `pam_requests`, `payment_records`, `push_subscriptions`, `security_events`, `sso_providers`, `tenant_memberships`.
- **Single-pass clean bootstrap:** zero `NOTICE: already exists` churn and zero conflicting trigger re-creations.

## Rollback Notes (Manual Down Procedures)

Because this is the pre-production v1 baseline, rolling back means tearing down in reverse migration order on a non-production database:

1. **Undo `0004` (triggers, functions, FKs, indexes):** drop triggers listed in `0004`, drop the 12 functions, drop the foreign keys and secondary indexes.
2. **Undo `0003`:** `DROP TABLE IF EXISTS audit_deliveries, github_webhook_deliveries, github_installations CASCADE;`
3. **Undo `0002`:** `DROP TABLE IF EXISTS attack_graph_edges, attack_graph_nodes, ai_narratives, audit_artifacts, audit_reports, phase_ledger, findings, audit_scanner_runs, audit_executions, audit_jobs CASCADE;`
4. **Undo `0001`:** `DROP TABLE IF EXISTS domain_verifications, security_logs, privacy_audit_logs, account_deletion_requests, mfa_audit_logs, mfa_recovery_codes, mfa_configurations, user_activity_events, user_sessions, token_revocations, login_failures, auth_exchange_codes, service_accounts, users, role_permissions, roles, tenants CASCADE;`

> **Never edit applied baseline files after production rollout.** Once deployed, add new forward-only timestamped migrations (`YYYYMMDDHHMMSS_description.sql`) because SQLx verifies SHA-384 checksums of all applied migrations at startup.
