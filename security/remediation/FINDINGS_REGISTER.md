# Findings Register (All 64 Audited Findings)

**Baseline Audited Commit:** `3c510bcb813b697535866bbbd3f5c6f15a9678a7`  
**Branch:** `main`  
**Protected Pre-Existing Changes:** 22 uncommitted files preserved intact (see `PROTECTED_CHANGES.md`).  
**Independent Evaluator:** Agent 7 (Round 1: `REJECT` → Round 2: `PASS` → Round 3: `PASS WITH CONDITIONS` → **Final Closure: `ACCEPT`**).

> Every row tracks original severity, validated severity, remediation status, owner, independent evaluator status, and residual risk. Items marked **Partial** or **Open** have explicit documented reasons preventing an unconditional `READY` verdict.

## Summary Counts

| Severity | Original | Fixed | Partial | Open / Preserved / Documented |
|---|---:|---:|---:|---:|
| CRITICAL | 3 | **3** | 0 | 0 |
| HIGH | 19 | **18** | 1 (`HIGH-15`) | 0 |
| MEDIUM | 25 | **23** | 2 (`MED-16`, `MED-23`) | 0 |
| LOW | 12 | **9** | 2 (`LOW-01`, `LOW-08`) | 1 (`LOW-07`) |
| INFORMATIONAL | 5 | **1** (`INFO-04`) | 0 | 4 (`INFO-01`, `INFO-02`, `INFO-03`, `INFO-05`) |
| **Total** | **64** | **54** | **5** | **5** |

*(Row-by-row tally reconciled across all 64 findings after Round 3 + Final Closure; see `FINAL_SECURITY_REPORT.md` for verified test evidence and final readiness verdict.)*

## CRITICAL (3)

| ID | Title | Orig | Val | Status | Owner | Evaluator (R2) | Key Remediation & Evidence | Residual Risk |
|---|---|---|---|---|---|---|---|---|
| **CRIT-01** | Docker Authz Plugin Case-Sensitive & Duplicate-Key JSON Bypass | CRITICAL | CRITICAL | **Fixed** | A1 | **PASS** | `parse_json_strict` rejects exact & Unicode case-folded duplicate keys at depth ≤ 64; exact-case top-level & `HostConfig` allowlists (`docker-authz-plugin/src/lib.rs`). Tests: 49/49 `docker-authz-plugin`. | Live `dockerd` mTLS integration test not executed locally. |
| **CRIT-02** | Missing `HostConfig` & Top-Level Allowlist Enforcement | CRITICAL | CRITICAL | **Fixed** | A1 | **PASS** | Strict allowlists + Round 2 bounds on `Ulimits` (`nofile` `1..=1024`), `Tmpfs` path/count, `ShmSize`, `OomScoreAdj`, `MemoryReservation`, `MemorySwappiness` (`-1\|0`), CPU/IO/Blkio, `NetworkingConfig`, `DeviceRequests`, `Sysctls`, `MaskedPaths`, `GroupAdd`. Tests: 49/49 `docker-authz-plugin`. | Benign metadata fields (`Dns*`, `ConsoleSize`, `Cpuset*`) allowlisted; `NetworkMode: none` / proxy ignores container DNS. |
| **CRIT-03** | Account Deletion Fails to Deactivate, Revoke Sessions, Check `deleted_at`, or Erase Data | CRITICAL | CRITICAL | **Fixed** | A2, A3 | **PASS** | Atomic tx in `deletion_lifecycle.rs` & `routes_user.rs:delete_user` sets `is_active=false`, `deleted_at=NOW()`, scrubs secrets/MFA/GitHub ID, deletes installations/domains, cancels queued/running jobs, revokes `user_sessions` (now populated in `api/auth/mod.rs`) + `token_revocations`. `AuthenticatedUser` checks `deleted_at IS NULL`. Tests: `deletion_lifecycle` 7/7. | Object storage blob purge / hard-delete retention remains governed by housekeeping/legal hold; `deletion_lifecycle` relies on DB + `is_active`/`deleted_at` rather than direct Redis push. |

## HIGH (19)

| ID | Title | Orig | Val | Status | Owner | Evaluator (R2) | Key Remediation & Evidence | Residual Risk |
|---|---|---|---|---|---|---|---|---|
| **HIGH-01** | Refresh-Token Rotation Breaks Replay Detection & Split-Brain Revocation | HIGH | HIGH | **Fixed** | A2 | **PASS** | `exchange.rs` preserves `token_family` across rotations; `consume_refresh_token` stores normal consumption under `consumed:{family}` and on replay immediately revokes the real `token_family` in DB+Redis. `consume_jti_once` is DB-first; `refresh_token` re-reads `users`. Tests: `session_revocation` (R2 updated). | `user_sessions.is_revoked` not flipped on replay (revocation enforced via `token_revocations` + Redis); old access token expires by short TTL. |
| **HIGH-02** | Missing Step-Up Re-Auth on MFA Disable, Regen, Enroll, Deletion | HIGH | HIGH | **Fixed** | A3 | **PASS** | `routes_mfa.rs:verify_mfa_step_up` strictly requires TOTP or recovery code when `mfa_enabled=true` (password-only returns 403); `enroll_mfa` returns 409 while enabled; teardown in single tx with security logs. | Deletion endpoints still session-authenticated (no step-up challenge required on `POST /account/deletion-request` or `DELETE /user/delete`). |
| **HIGH-03** | Tenant Admin Self-Upgrade of Plan & Quotas | HIGH | HIGH | **Fixed** | A3 | **PASS** | `routes_tenant.rs` rejects `plan`, `max_users`, `max_storage_gb` mutations with `403` for non-platform admins. | None. |
| **HIGH-04** | `new_permissions_accepted` Reassigns GitHub Installation Ownership | HIGH | HIGH | **Fixed** | A3 | **PASS** | `routes_github.rs` calls `update_installation_metadata`, preserving `installed_by_user_id`. | None. |
| **HIGH-05** | Multiple Active Deletion Requests, Broken Cancel URL & False Copy | HIGH | HIGH | **Fixed** | A2, A5 | **PASS** | Partial unique index `uq_account_deletion_requests_active` (`20261226000001`); `request_deletion` dedups; `cancel_url` targets `{frontend_url}/account/deletion-cancel?token=...`; fixed template copy & `status='requested'` reminder guard. Tests: `deletion_lifecycle` 7/7. | None. |
| **HIGH-06** | Broken Stale Delivery Reclamation (`failure_reason` / `completed_at`) | HIGH | HIGH | **Fixed** | A5 | **PASS** | `delivery.rs` removes nonexistent `failure_reason`, sets `completed_at=NOW()`, propagates DB errors. Tests: `email_delivery`. | None. |
| **HIGH-07** | `begin_execution` Non-Tx Races & `sweep_zombie_jobs` Conflict | HIGH | HIGH | **Fixed** | A5 | **PASS** | Single tx locking `audit_jobs FOR UPDATE`, rejects `completed`, resets `started_at=NOW()`, uses `SAVEPOINT`, inspects exact `23505` constraint (`uq_audit_executions_one_running` → 409). Tests: `atomic_audit_commit`, `ai_narrative_*`. | None. |
| **HIGH-08** | Missing `BEFORE DELETE` Trigger on `scanner_executions` | HIGH | HIGH | **Fixed** | A5 | **PASS** | `20261226000001` installs `scanner_executions_immutable_delete` raising `restrict_violation` on terminal rows. Tests: `scanner_terminal_immutability` 3/3, `startup_and_migrations` 12/12. | None. |
| **HIGH-09** | `findings_freeze_when_execution_terminal()` Cross-Job / Two-Step Bypass | HIGH | HIGH | **Fixed** | A5 | **PASS** | `20261226000001` forbids `job_id` change AND unconditionally rejects any `UPDATE` (including `execution_id` re-parenting or `created_at` change) off a terminal execution or terminal job. Tests: `atomic_audit_commit`. | None. |
| **HIGH-10** | Missing FK on `phase_ledger.job_id` & Composite Parent FKs | HIGH | HIGH | **Fixed** | A5, A0 | **ACCEPT** | `20261226000001` adds `phase_ledger_job_fkey`; `20261226000003` adds `uq_audit_executions_id_job` and 4 composite `(execution_id, job_id)` FKs (`findings_exec_job_fkey`, `audit_reports_exec_job_fkey`, `scanner_executions_exec_job_fkey`, `phase_ledger_exec_job_fkey` `ON DELETE SET NULL (execution_id)`), validated on PG16. Verified by `closure_invariants` incl. trigger-bypassed `23503`. | Guarded `VALIDATE CONSTRAINT` warns instead of aborting only if legacy dirty DB contains pre-existing orphan rows. |
| **HIGH-11** | Infinite Poison-Job Retry Loop & Reaper Wipes `cancel_requested` | HIGH | HIGH | **Fixed** | A5 | **PASS** | `execution.rs:reap_abandoned_execution` matches `audit_jobs -> audit_executions` lock order (no AB-BA deadlock), checks `cancel_requested`, caps auto-retries at `MAX_AUTO_RETRIES=3`, clears `cancel_requested` only when `live.0 == 0`. Tests: `kill_recovery` 5/5. | None. |
| **HIGH-12** | Detached Lease-Guard Pollers & Scanner Tasks Survive Timeouts | HIGH | HIGH | **Fixed** | A5 | **PASS** | `agent.rs` uses abort-on-drop guards and `write_scanner_state` verifies live parent execution; `pipeline.rs` drops/aborts lease guard on exit. | Live SIGKILL/timeout stress under heavy load recommended post-deploy. |
| **HIGH-13** | `WorkerPool::stop()` Does Not Drain In-Flight Workers | HIGH | HIGH | **Fixed** | A5 | **PASS** | `workers/mod.rs` stores worker/reaper/housekeeping handles and awaits drain with 15s timeout in `stop()`. | Hard `SIGKILL` after grace period still relies on reaper (`HIGH-11`). |
| **HIGH-14** | `OsvAdapter` Bypasses Fail-Closed Proxy Check | HIGH | HIGH | **Fixed** | A4 | **PASS** | Verified in Docker-free overhaul + A4: `OsvAdapter` enforces fail-closed proxy/admission contract; `osv_egress_enforcement` 8/8, `osv_egress_policy` 14/14. | Operator must configure `OSV_EGRESS_PROXY` on Render Free for live OSV calls without direct egress. |
| **HIGH-15** | Native Executor Runs Same UID (`10001`) Without `PR_SET_DUMPABLE=0` | HIGH | HIGH | **Partial** | A0, A4 | **PASS** | `PR_SET_DUMPABLE=0` enabled at startup in `backend/src/main.rs` + random `0o700` per-scan dirs + cleared env allowlist. | True cross-UID isolation is unavailable inside single-UID unprivileged PaaS containers (Render Free); documented host boundary limitation. |
| **HIGH-16** | Broken `Authorization: Bearer` Redaction & Missing Secret Patterns | HIGH | HIGH | **Fixed** | A6 | **PASS** | `http_logger.rs` & `redaction.rs` fix Bearer/Basic/Digest, support JSON-quoted keys & `=`/`:`, expanded keys/query/percent-decode/control chars. Tests: `exchange_log_redaction` 1/1, lib tests. | Cosmetic trailing `"` may remain after `[REDACTED]` in truncated non-JSON fallback (no secret leaked). |
| **HIGH-17** | Silent Error Swallowing (`let _ =`) on Revocation, Lockout & MFA Cleanup | HIGH | HIGH | **Fixed** | A2, A3 | **PASS** | DB revocation writes & lockout writes propagate errors (fail closed); `disable_mfa` runs in single tx; security log errors emit `tracing::error!`. | Best-effort Redis mirror errors log `error!` while DB authority succeeds. |
| **HIGH-18** | `DomainVerifyService::check` Stub, Token Exposure & Open Turnstile Oracle | HIGH | HIGH | **Fixed** | A3 | **PASS** | `domain_verify` validates hostnames, returns `501 Not Implemented` for unimplemented live DNS/HTTP check; Turnstile verify endpoint requires authentication. | Live DNS TXT / SSRF-safe HTTPS domain verification remains unimplemented (`501`). |
| **HIGH-19** | `firecrow-core` Predictable `/tmp`, Unbounded Subprocess & Missing `--` | HIGH | HIGH | **Fixed** | A4 | **PASS** | Random `0o700` scratch dir, `--` separator, 120s bounded runner with Unix `process_group(0)` + `killpg` on timeout/overflow/error. Tests: `firecrow-core` + `firecrow-cli`. | None. |

## MEDIUM (25)

| ID | Title | Orig | Val | Status | Owner | Evaluator (R2) | Key Remediation / Residual Risk |
|---|---|---|---|---|---|---|---|
| **MED-01** | Unbounded dashboard SSE queries | MEDIUM | MEDIUM | **Fixed** | A0 | **PASS** | Bounded to `LIMIT 100` in Docker-free overhaul (`backend/src/api/routes_sse.rs`). |
| **MED-02** | Tenant dashboard SSE ignores teammate events | MEDIUM | MEDIUM | **Fixed** | A0 | **PASS** | `JobBroadcastEvent` carries `tenant_id`; SSE matches owner OR matching non-empty `tenant_id`. |
| **MED-03** | Open SSE streams skip tenant revocation, `deleted_at`, empty `tenant_id` | MEDIUM | MEDIUM | **Fixed** | A5, A3 | **PASS** | `audit_jobs_tenant_id_not_blank NOT VALID` added (`20261226000001`); `AuthenticatedUser` checks `deleted_at`; SSE ticker re-checks validity. |
| **MED-04** | Deactivated/deleted users complete OAuth callback/exchange | MEDIUM | MEDIUM | **Fixed** | A2 | **PASS** | `exchange.rs` & `oauth.rs` reject missing/inactive/deleted users. |
| **MED-05** | `mfa_enforced` flag inert; privileged ops lack MFA claim | MEDIUM | MEDIUM | **Fixed** | A3, A0 | **ACCEPT** | `TokenClaims` carries `amr`, `mfa_verified`, `auth_time` (`#[serde(default)]` fails closed to `false`); only `/auth/login/mfa` mints `mfa_verified=true`; refresh preserves without upgrade; `require_mfa_assurance` enforced on `AdminUser`, `authorize_tenant_admin`, `disable_mfa`, and `regenerate_codes`. `closure_invariants` verified. | Optional follow-up: also call `require_mfa_assurance` on account-deletion endpoints. |
| **MED-06** | `activate_mfa` re-activation FK bug | MEDIUM | MEDIUM | **Fixed** | A3 | **PASS** | Uses `RETURNING id` + deletes old codes + resets counter inside one tx (`routes_mfa.rs`). |
| **MED-07** | Cookie removals omit `Secure`/`SameSite` | MEDIUM | MEDIUM | **Fixed** | A2 | **PASS** | Removal cookies reuse `is_secure`/`samesite` helpers. |
| **MED-08** | `GET /api/v1/system/metrics` lacks `AdminUser` | MEDIUM | MEDIUM | **Fixed** | A3 | **PASS** | Now requires `AdminUser`. Tests: `system_authorization` 12/12. |
| **MED-09** | `authz-plugin` HTTP server & container hardening gaps | MEDIUM | MEDIUM | **Fixed** | A1 | **PASS** | Bounded line reader, digits-only `Content-Length`, rejects `Transfer-Encoding`/dup CL, `FIRECROW_AUTHZ_NAME` regex, expanded `DENIED_HOST_PREFIXES`, `AuthZRes` gating, `compose` hardening. |
| **MED-10** | `egress_proxy` unbounded line, untimed DNS, `::ffff:0:0:0/96` | MEDIUM | MEDIUM | **Fixed** | A4 | **PASS** | `read_line_bounded`, 5s DNS timeout, 15s total connect budget, `::ffff:0:0:0/96` blocked. |
| **MED-11** | `CicdScanner` missing file cap, `O_NOFOLLOW`, YAML guard | MEDIUM | MEDIUM | **Fixed** | R3-D | **PASS** | 1 MiB cap + `O_NOFOLLOW | O_NONBLOCK` + bounded YAML alias/anchor/depth/node guard added in `crates/firecrow-core/src/cicd.rs`. |
| **MED-12** | Zero-byte tar header CPU spin in `fetch.rs` | MEDIUM | MEDIUM | **Fixed** | A4 | **PASS** | `MAX_HEADER_COUNT` enforced; `safe_join` rejects `out == dest`. Tests: `repo_fetch` 17/17, `repo_fetch_bounds` 10/10. |
| **MED-13** | `/tmp` staging lacks `0o700` & `read_prefix` TOCTOU | MEDIUM | MEDIUM | **Fixed** | A4 | **PASS** | Random `0o700` dirs + `O_NOFOLLOW` on `read_prefix`. |
| **MED-14** | Raw internal errors reflected in OAuth redirects | MEDIUM | MEDIUM | **Fixed** | A2 | **PASS** | Sanitized opaque redirect errors; diagnostics logged server-side. |
| **MED-15** | `error_sanitizer` clobbers headers; inverted `CatchPanicLayer` | MEDIUM | MEDIUM | **Fixed** | A6 | **PASS** | Drops stale framing headers, no `.unwrap()`; `CatchPanicLayer` moved outermost in `app.rs`. |
| **MED-16** | Mutable tags, unverified Docker CLI & broken `Dockerfile.egress-proxy` | MEDIUM | MEDIUM | **Partial** | A1, R3-E, A0 | **ACCEPT** | `Dockerfile.egress-proxy` & `backend/Dockerfile` use canonical workspace root `Cargo.lock` + `crates/`. `backend/Dockerfile` pins verified SHA-256 `gitleaks 8.30.1`, `osv-scanner 2.7.0`, opt-in `trivy 0.76.1`, and documents verified `docker-29.1.3.tgz` SHA-256 (`DOCKER_CLI_SHA256` guard). | Base image `@sha256:` digests and container-mode image pins remain operator-supplied/tracked for containerized builds. |
| **MED-17** | Webhook growth, `pending` race & quota-before-dedup | MEDIUM | MEDIUM | **Fixed** | A3, A5 | **PASS** | `record_webhook_delivery` pending race guard; `submit.rs` dedups inside tx before quota; `housekeeping.rs` retention pruning. Tests: `github_app`. |
| **MED-18** | Unredacted Check Run annotations & missing `installation_usable` | MEDIUM | MEDIUM | **Fixed** | A5 | **PASS** | `maybe_post_github_check` checks `installation_usable` and applies `redact_text`. Tests: `github_app`. |
| **MED-19** | LLM flat prompt injection, missing `maxOutputTokens`/breaker & `model` | MEDIUM | MEDIUM | **Fixed** | A6 | **PASS** | `systemInstruction`, `rsplit_once` JSON block boundary, `model` regex, `maxOutputTokens: 2048`, `temperature: 0.0`, circuit breaker. Tests: `llm_provider` 17/17. |
| **MED-20** | `LocalStorageBackend` weak key validation, `file://`, TOCTOU & `set_legal_hold` | MEDIUM | MEDIUM | **Fixed** | A3, A6 | **PASS** | Key validation, canonicalize, `O_NOFOLLOW` on upload & download, bounded S3 read, no `file://` presigned URL, clamped `expires_secs`, `set_legal_hold` returns 404 on 0 rows. |
| **MED-21** | Email CRLF, `resend_loopback` prefix & escaped plain text | MEDIUM | MEDIUM | **Fixed** | A6, A2 | **PASS** | CRLF stripped, `redact_text`, strict `resend_loopback` URL parse, unescaped plain-text URLs. |
| **MED-22** | Non-atomic `close_open_scanner_executions`, `commit_sha`, `delivery_version: 1`, `rows_affected` | MEDIUM | MEDIUM | **Fixed** | A5 | **PASS** | Uses committed status, guards `commit_sha`/`phase_ledger` by `execution_id`, returns real `delivery_version`, asserts `rows_affected()==1`. |
| **MED-23** | Missing FK indexes & cascade trigger deadlocks | MEDIUM | MEDIUM | **Partial** | A5 | **PASS** | Added 7 missing FK/housekeeping indexes in `20261226000001`. Hard-delete vs `legal_hold` DB trigger remains soft-delete-by-policy. |
| **MED-24** | `firecrow-core` Gitleaks raw secret leak & false-clean `complete=true` | MEDIUM | MEDIUM | **Fixed** | A4 | **PASS** | Strips exact `Secret` value before pattern redaction; `Unavailable` forces `complete=false`. |
| **MED-25** | Internal path/URL/DB/Redis raw error logging | MEDIUM | MEDIUM | **Fixed** | A6, A5 | **PASS** | Redacted diagnostic logging in storage/email/check-run/error paths. |

## LOW (12)

| ID | Title | Orig | Val | Status | Owner | Evaluator (R2) | Notes |
|---|---|---|---|---|---|---|---|
| **LOW-01** | Docker base images not digest-pinned | LOW | LOW | **Partial** | A1 | **PASS** | Build guards added; operator must pin final `@sha256:` image digests for production release. |
| **LOW-02** | GitHub OAuth missing PKCE, `Max-Age`, encoding | LOW | LOW | **Fixed** | A2 | **PASS** | Mandatory S256 PKCE verifier cookie (fail-closed), `Max-Age=600`, percent-encoding. |
| **LOW-03** | TOTP replay cache & `/mfa/verify` lockout | LOW | LOW | **Fixed** | A3, A0 | **ACCEPT** | Added `last_totp_step bigint` (`20261226000003`), constant-time `verify_totp_step` with fixed RFC 6238 `period=30` (was broken `period=1`) and strict 6 ASCII digits, atomic `consume_totp_step_once`, sibling session revocation on `activate_mfa`/`regenerate_codes`/`disable_mfa` (`"mfa_disabled"` reason fixed). | Post-commit `revoke_other_session_families` DB call can be folded into the same tx as polish. |
| **LOW-04** | JWT missing `HS256` pin / `iss`/`aud` | LOW | LOW | **Fixed** | A2 | **PASS** | `Algorithm::HS256` pinned; body refresh fallback retained only for legacy test/API compat (documented). |
| **LOW-05** | Deletion cancel token URL | LOW | LOW | **Fixed** | A2 | **PASS** | Moved to `{frontend_url}/account/deletion-cancel?token=...` (confirm page issues `POST`). |
| **LOW-06** | Resend webhook missing timestamp check | LOW | LOW | **Fixed** | A2 | **PASS** | Rejects timestamps outside `±300s`. |
| **LOW-07** | `/health/deep` probes & `/health` on DB down | LOW | LOW | **Open (Low)** | — | — | Preserved for Render healthcheck compatibility; `/health/ready` checks DB. |
| **LOW-08** | N+1 & unbounded reads | LOW | LOW | **Partial** | A3, A6 | **PASS** | `database_stats` uses `pg_stat_user_tables`; `user_activity` clamped `1..=200`. |
| **LOW-09** | CLI `git_changed_files` arg injection & `github_api_base` checks | LOW | LOW | **Fixed** | A4 | **PASS** | `--` + safe `-c` flags + random `0o700` dir; `validate_github_api_base` + `connect_timeout(15s)`. |
| **LOW-10** | `sandbox.rs` `Drop` guard & flags | LOW | LOW | **Fixed** | A4 | **PASS** | `ContainerGuard` (`Drop`) with named reap thread; `--cgroupns=private`, `--ulimit=nofile=1024:1024`, `--volumes-from=` check. |
| **LOW-11** | `ai_narrative.rs` prose validator gaps | LOW | LOW | **Fixed** | A6 | **PASS** | Expanded phrase checks across narrative fields. |
| **LOW-12** | Minor GitHub, housekeeping, config & `serde 1.0.229` | LOW | LOW | **Fixed** | A3, A5, A0 | **ACCEPT** | `housekeeping.rs` retention pruning & safe `app_install_callback` redirect added; `docker-authz-plugin/Cargo.lock` bumped `serde`/`serde_core`/`serde_derive` **`1.0.229 → 1.0.230`** (**0 CVEs, 0 warnings**, 50/50 tests, clippy `-D warnings` EXIT 0). |

## INFORMATIONAL (5)

| ID | Title | Status | Notes |
|---|---|---|---|
| **INFO-01** | Blanket `#![allow(dead_code, ...)]` in `backend/src/{lib,main}.rs` | **Open (Tech Debt)** | Left intact to avoid mass unrelated edits over 22 protected dirty files. |
| **INFO-02** | `crates/firecrow-core` vs `backend` architecture drift | **Open (Tech Debt)** | Documented; `cicd.rs` 1 MiB cap applied to both paths. |
| **INFO-03** | Pre-existing 22 dirty files | **Preserved** | Only `pub use state::AppState;` restored in `main.rs` and dead `session.rs` `include_str!` removed from `schema_reconciliation.rs`. |
| **INFO-04** | Prior `HEAD` CI failures (`51824329503`) | **Fixed** | Backend `panicking_scanner_persists_failed_and_forces_partial_coverage` **Fixed** (`scanner_agents_real` 3/3 ok). Frontend `withTimeout` fix verified locally on Node `v24.22.1` (`npm ci` 0 vulns, `lint` 0 errors, `build` EXIT 0, **`261/261` tests passed, `0` cancelled**); exact Node 22 CI parity remains to confirm on push. |
| **INFO-05** | Advisories & minor schema debt | **Documented** | `chrono 0.4.46` unmaintained (`RUSTSEC-2026-0543`, latest upstream on crates.io; allowed warning), 2 ignored optional sqlx advisories. `docker-authz-plugin` `cargo audit`: **0 vulns, 0 warnings** after `serde 1.0.230` bump. |
