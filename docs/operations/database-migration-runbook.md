# Database Migration & Production Qualification Runbook

**Applies to:** Firecrow PostgreSQL 16 forward-only migrations `20261226000001`–`20261226000003`.  
**Related scripts:** `scripts/db/`

---

## 1. Non-Negotiable Safeguards

1. **Take and verify a backup before touching production:**
   ```bash
   TS=$(date -u +%Y%m%dT%H%M%SZ)
   pg_dump --format=custom --no-owner --no-acl "$DATABASE_URL" -f "firecrow_prod_${TS}.dump"
   sha256sum "firecrow_prod_${TS}.dump" > "firecrow_prod_${TS}.dump.sha256"
   pg_restore --list "firecrow_prod_${TS}.dump" | head -n 40
   psql "$DATABASE_URL" -c "SELECT current_database(), inet_server_addr(), NOW();"
   ```
   Test restoring the archive into a throwaway non-production database before scheduling destructive or repair SQL.
2. **Never auto-merge, rename, or delete user accounts.**
3. **Never run repair scripts without explicit human approval and verified expected row counts.**
4. **Never treat a migration `RAISE WARNING` as a passing production qualification.** `/api/v1/health/ready` intentionally returns `503` until every required invariant is validated and present.

---

## 2. Step-by-Step Rollout Procedure

### Step 1 — Pre-Flight Diagnostics (Read-Only, Zero PII)
```bash
DATABASE_URL="$PROD_DATABASE_URL" ./scripts/db/verify_db_invariants.sh preflight
```
Checks all 10 categories: duplicate active deletion requests, dangling `execution_id` / `audit_execution_id`, cross-job mismatches, orphan `phase_ledger.job_id`, blank `audit_jobs.tenant_id`, duplicate case-insensitive usernames/emails, missing `audit_executions_pkey`, conflicting/obsolete FKs, disabled security triggers, and unpinned `SECURITY DEFINER` functions.

### Step 2 — Remediate Any Flagged Categories (Human-Approved)

| Finding | Script | Approval Required | Trigger Notes |
|---|---|---|---|
| Duplicate active `'requested'` deletion rows | `scripts/db/remediate_01_dup_deletion_requests.sql` | Legal / Product (earliest-deadline vs newest) | No triggers; preserves rows by setting `'cancelled'` |
| Dangling or cross-job `execution_id` / `audit_execution_id` | `scripts/db/remediate_02_dangling_and_cross_job.sql` | Security / Engineering lead | `findings`, `audit_reports`, `scanner_executions` have terminal triggers |
| Orphan `phase_ledger.job_id` | `scripts/db/remediate_03_orphan_phase_ledger.sql` | Engineering lead | No triggers; archives before removing |
| Blank `audit_jobs.tenant_id` | `scripts/db/remediate_04_blank_tenant_ids.sql` | Engineering lead | Scoped toggle of `audit_jobs_lifecycle_trigger` inside single tx |
| Duplicate case-insensitive `users` | `scripts/db/remediate_05_dup_users_report.sql` | **Manual user resolution only** | Read-only report; never auto-merge/rename |

Each mutation script requires replacing `-1` with the approved exact row count, archives affected rows into `public._repair_backup_*` with `REVOKE ALL ... FROM PUBLIC`, and rolls back automatically on count mismatch. Drop `_repair_backup_*` tables only after your approved retention window and backup verification expire.

### Step 3 — Apply Migrations & Post-Repair Validator
```bash
# Optional timeouts on manual psql sessions (does NOT eliminate locks;
# schedule index builds during a low-traffic window):
# SET lock_timeout = '5s'; SET statement_timeout = '120s';

# Deploy backend (runs sqlx::migrate!("./migrations") synchronously, fatal on error)
# Inspect startup logs for any WARNING or missing-invariant ERROR lines.

# If any constraint remained NOT VALID or any guarded index was skipped:
psql "$PROD_DATABASE_URL" -v ON_ERROR_STOP=1 -f scripts/db/remediate_06_validate_and_create_missing.sql
```

### Step 4 — Exact-Definition Post-Migration Gate
```bash
DATABASE_URL="$PROD_DATABASE_URL" ./scripts/db/verify_db_invariants.sh postflight
```
Must pass **42 / 42 exact-definition checks** (`pg_get_constraintdef`, `pg_get_indexdef`, `pg_get_triggerdef`, `pg_proc` ownership / `SECURITY DEFINER` / `search_path` / semantic body checks, `mfa_configurations.last_totp_step`, zero obsolete duplicate FKs, zero duplicate triggers, zero unpinned `SECURITY DEFINER` functions). Raises an exception (non-zero exit) if any single check fails.

### Step 5 — Verify Application Readiness
- `GET /health` → `200` (`database: connected`)
- `GET /api/v1/health/ready` → `200` (`status: ready`, `invariants: ok`) — returns `503` if any required DB invariant is missing, unvalidated, or disabled.

---

## 3. PostgreSQL 16 Lock Behavior

`sqlx` executes each migration file inside a transaction (`CONCURRENTLY` is not used):

| Operation | Lock Mode | Impact |
|---|---|---|
| `CREATE [UNIQUE] INDEX` (`0001`, `0002`, `0003`) | `SHARE` | Allows reads; blocks writes for index build duration |
| `ADD CONSTRAINT ... FOREIGN KEY ... NOT VALID` | `SHARE ROW EXCLUSIVE` | Metadata-only, brief lock on child **and** parent |
| `ADD CONSTRAINT ... CHECK ... NOT VALID` | `ACCESS EXCLUSIVE` | Metadata-only, brief lock on `audit_jobs` |
| `VALIDATE CONSTRAINT` | `SHARE UPDATE EXCLUSIVE` | Allows concurrent reads **and** writes |

`lock_timeout = '5s'` prevents indefinite pile-ups waiting for locks; it does **not** prevent lock acquisition itself. Run during a low-traffic window.

---

## 4. Rollback Notes

- Because `20261226000001`–`0003` are forward-only SQLx migrations, never edit applied files once executed in production (SQLx verifies SHA-384 checksums on startup).
- To revert pre-production or recover a failed rollout: restore the verified `pg_dump` custom archive (`pg_restore --clean --if-exists --no-owner --no-acl -d "$DATABASE_URL" firecrow_prod_<TS>.dump`) into the target database during maintenance, and re-run `scripts/db/preflight_check.sql`.
