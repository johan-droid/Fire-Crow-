# Firecrow Backend Security Remediation Plan

**Repository:** `johan-droid/Fire-Crow-`  
**Branch:** `main`  
**Reference HEAD SHA:** `3c510bcb813b697535866bbbd3f5c6f15a9678a7`  
**Execution Model:** Orchestrator (`Agent 0`) + 6 disjoint implementation specialists (`Agents 1–6`) + 1 independent read-only security evaluator (`Agent 7`).

---

## Priority Ordering & Workstreams

### P0 — Critical Exploit Paths & Host/Account Compromise
1. **Workstream A1 (`Agent 1`) — Docker Authz Plugin & Supply Chain**
   - **Findings:** `CRIT-01`, `CRIT-02`, `MED-09`, `MED-16`, `LOW-01`
   - **Entry criteria:** Protected-file manifest verified; baseline `docker-authz-plugin` 43/43 tests passing.
   - **Files owned:** `docker-authz-plugin/src/{lib,main}.rs`, `docker-authz-plugin/tests/engine.rs`, `Dockerfile.authz-plugin`, `Dockerfile.egress-proxy`, `backend/Dockerfile`, `docker-compose.yml`.
   - **Changes:** Strict RFC 8259 duplicate- and Unicode case-folded key rejecting JSON parser (`parse_json_strict`); exact-case top-level and `HostConfig` allowlists; Round 2 hardening of `Ulimits`, `Tmpfs` traversal/caps, `ShmSize`, `OomScoreAdj`, `MemoryReservation`, `MemorySwappiness`, CPU/IO/Blkio bounds, `observe()` hex ID & `AuthZRes` gating, digits-only `Content-Length`; HTTP framing & `FIRECROW_AUTHZ_NAME` validation; `Dockerfile.egress-proxy` missing `crates/firecrow-core` copy and `DOCKER_CLI_SHA256` guard.
   - **Exit criteria:** 49/49 `docker-authz-plugin` tests pass, `clippy -D warnings` exits 0, Agent 7 Round 2 `PASS`.
   - **Remaining operational condition:** Replace placeholder/operator-supplied `@sha256:` base image digests and `DOCKER_CLI_SHA256` before containerized production deploy (`LOW-01`, `MED-16`).

2. **Workstream A2 (`Agent 2`) — Authentication, Refresh Rotation, OAuth & Account Deletion**
   - **Findings:** `CRIT-03`, `HIGH-01`, `HIGH-05`, `HIGH-17` (auth subset), `MED-04`, `MED-07`, `MED-14`, `LOW-02`, `LOW-04`, `LOW-05`, `LOW-06`
   - **Files owned:** `backend/src/services/{auth,deletion_lifecycle,account_email_templates}.rs`, `backend/src/api/auth/{mod,exchange,oauth,session,mfa}.rs`.
   - **Changes:** Atomic account deletion tx (`is_active=false`, `deleted_at=NOW()`, secret scrub, installations/domains delete, active jobs cancel); `user_sessions` populated on login/MFA/exchange and revoked on logout/deletion; `HIGH-01` refresh-token family lineage preserved with replay revoking entire family in DB+Redis; DB-first `consume_jti_once`; `HS256` pinning; `request_deletion` dedup & frontend `cancel_url`; unescaped plain-text email URLs; mandatory PKCE `S256` verifier cookie on OAuth callback; `Max-Age=600` & sanitized error redirects; `Secure`/`SameSite` removal cookies; Resend `±300s` timestamp check; fail-closed revocation writes.
   - **Exit criteria:** `session_revocation`, `deletion_lifecycle`, `exchange_code_atomicity`, `csrf_origin_policy`, `mfa_enforcement`, `token_purpose` PG16 suites pass; Agent 7 Round 2 `PASS`.

### P1 — High-Risk Security Boundaries
3. **Workstream A3 (`Agent 3`) — Authorization, Tenant Boundaries, MFA & GitHub Ownership**
   - **Findings:** `HIGH-02`, `HIGH-03`, `HIGH-04`, `HIGH-18`, `MED-05`, `MED-06`, `MED-08`, `MED-17` (webhook race), `MED-20` (storage API), `LOW-03`, `LOW-08` (system stats), `LOW-12` (GitHub routes)
   - **Files owned:** `backend/src/middleware/auth.rs`, `backend/src/api/routes_{tenant,mfa,user,system,github,github_app,verify,storage}.rs`, `backend/src/services/{github_app,domain_verify}.rs`.
   - **Changes:** `AuthenticatedUser` rejects `deleted_at IS NOT NULL`; `delete_user` full atomic tx; MFA step-up strictly requires TOTP or recovery code when `mfa_enabled == true` (never password-only); `activate_mfa` `RETURNING id` tx; `enroll_mfa` 409 while enabled; tenant `plan`/`max_users`/`max_storage_gb` restricted to platform admins (403); `new_permissions_accepted` preserves `installed_by_user_id`; `domain_verify` validates hostnames, returns `501` for stubbed check, authenticates Turnstile; `/system/metrics` requires `AdminUser`; `database_stats` uses `pg_stat_user_tables`; `set_legal_hold` 404 on 0 rows; `record_webhook_delivery` pending race guard; safe redirect in `app_install_callback`.
   - **Exit criteria:** `iam_authorization`, `platform_authorization`, `system_authorization`, `mfa_enforcement`, `github_app`, `github_installation_flow`, `audit_authorization_idor` pass; Agent 7 Round 2 `PASS`.

4. **Workstream A4 (`Agent 4`) — SSRF, Egress Proxy, Sandbox & Core Scanners**
   - **Findings:** `HIGH-14`, `HIGH-15`, `HIGH-19`, `MED-10`, `MED-12`, `MED-13`, `MED-24`, `LOW-09`, `LOW-10`
   - **Files owned:** `backend/src/bin/egress_proxy.rs`, `backend/src/services/{egress_policy,sandbox}.rs`, `backend/src/agents/fetch.rs`, `crates/firecrow-cli/src/main.rs`, `crates/firecrow-core/src/{scanners,engine}.rs`.
   - **Changes:** `read_line_bounded`, 5s DNS timeout, 15s total connect budget, `::ffff:0:0:0/96` block; tar `MAX_HEADER_COUNT`, `safe_join` rejects `out == dest`, `read_prefix` `O_NOFOLLOW`, `validate_github_api_base` + `connect_timeout(15s)`; CLI git `--`, safe `-c` flags, random `0o700` dir; `ContainerGuard` (`Drop`) with named reap thread on non-Tokio fallback; `--cgroupns=private`, `--ulimit=nofile=1024:1024`, `--volumes-from=` check; `firecrow-core` random `0o700` scratch, `--`, 120s bounded runner with Unix `process_group(0)` + `killpg`, exact-secret Gitleaks redaction, `Unavailable` sets `coverage.complete=false`.
   - **Exit criteria:** `osv_egress_enforcement`, `osv_egress_policy`, `repo_fetch`, `repo_fetch_bounds`, `sandbox_hardening`, `docker_host_boundary`, `firecrow-core`/`firecrow-cli` tests + clippy pass; Agent 7 Round 2 `PASS`.

5. **Workstream A5 (`Agent 5`) — DB Integrity, State Machine & Worker Lifecycle**
   - **Findings:** `HIGH-06`, `HIGH-07`, `HIGH-08`, `HIGH-09`, `HIGH-10`, `HIGH-11`, `HIGH-12`, `HIGH-13`, `MED-03` (DB check), `MED-17` (submit/housekeeping), `MED-18`, `MED-22`, `MED-23`, `LOW-12` (housekeeping)
   - **Files owned:** `backend/migrations/20261226000001_security_remediation_invariants.sql`, `backend/src/orchestrator/{delivery,execution,pipeline,state_machine}.rs`, `backend/src/workers/mod.rs`, `backend/src/api/audit/{export,submit}.rs`, `backend/src/services/housekeeping.rs`, `backend/src/scanners/agent.rs`.
   - **Changes:** Forward-only migration adding `scanner_executions_immutable_delete` (`BEFORE DELETE`), hardened `findings_freeze_when_execution_terminal()` (blocks cross-job moves and any UPDATE/re-parenting off a terminal execution), `phase_ledger_job_fkey NOT VALID`, `audit_jobs_tenant_id_not_blank NOT VALID`, `uq_account_deletion_requests_active`, and 7 missing FK/housekeeping indexes. Fixed `delivery.rs` stale reclaim SQL; `export.rs` real `delivery_version`; `begin_execution` `FOR UPDATE` tx rejecting `completed` + `SAVEPOINT` + constraint check; `reap_abandoned_execution` matching `audit_jobs -> audit_executions` lock order + conditional `cancel_requested` clear only when `live.0 == 0` + `MAX_AUTO_RETRIES=3`; `finalize_*` `rows_affected()==1`; `pipeline.rs` committed status & `commit_sha` guard; `agent.rs` abort-on-drop + live-parent check; `WorkerPool::stop()` 15s drain; `submit.rs` webhook dedup inside tx before quota; `housekeeping.rs` retention pruning; `maybe_post_github_check` `installation_usable` + `redact_text`.
   - **Exit criteria:** `startup_and_migrations`, `schema_reconciliation`, `atomic_audit_commit`, `db_lifecycle_guard`, `audit_lifecycle`, `kill_recovery`, `scanner_terminal_immutability`, `email_delivery`, `github_app`, `ai_narrative_*` pass; Agent 7 Round 2 `PASS`.

### P2 — Security Reliability, Redaction & Integrations
6. **Workstream A6 (`Agent 6`) — Redaction, Error Sanitizer, Storage, Email & LLM**
   - **Findings:** `HIGH-16`, `MED-15`, `MED-19`, `MED-20` (storage backend), `MED-21`, `MED-25`, `LOW-08` (`user_activity`), `LOW-11`
   - **Files owned:** `backend/src/middleware/{http_logger,error_sanitizer}.rs`, `backend/src/app.rs`, `backend/src/services/{storage,email,email_artifact,llm,llm_provider,user_activity}.rs`, `backend/src/schemas/ai_narrative.rs`.
   - **Changes:** Fixed Bearer/Basic/Digest & JSON-quoted key redaction + expanded keys/query/percent-decode/control chars; `error_sanitizer` strips stale framing headers and removes `.unwrap()`; `CatchPanicLayer` moved outermost in `app.rs`; `storage.rs` key validation, canonicalize, `O_NOFOLLOW` on upload/download, bounded S3 read, no `file://` presigned URL, clamped `expires_secs`; `email_artifact`/`email` CRLF strip + `redact_text` + strict `resend_loopback` URL parse; `llm`/`llm_provider` `systemInstruction`, `rsplit_once` JSON block boundary, `model` regex, `maxOutputTokens: 2048`, `temperature: 0.0`, circuit breaker; `ai_narrative` expanded phrase checks; `user_activity` limit clamp `1..=200`.
   - **Exit criteria:** `firecrow-backend --lib --bins`, `llm_provider`, `ai_narrative`, `exchange_log_redaction`, `security_regressions` pass; Agent 7 Round 2 `PASS`.

### P3 — Build, CI & Operational Hardening
- **Orchestrator (`Agent 0`)**: Fixed `backend/tests/scanner_agents_real.rs` (`PanickingScannerAdapter` switched to `"native"`, count updated to `SCANNER_AGENT_NAMES.len()`). Fixed `backend/tests/schema_reconciliation.rs` (`pg_stat_user_tables` catalog view added to `ignorable`, removed deleted `session.rs` `include_str!`). Aligned test fixtures in `atomic_audit_commit.rs`, `ai_narrative_generation.rs`, `ai_narrative_persistence.rs`, `email_delivery.rs`, `github_app.rs`, `session_revocation.rs`, `system_authorization.rs`.
- **Final Closure Round (`Agent 0` + `Agent 7`):**
  - Closed `HIGH-10` via `20261226000003_composite_fks_and_mfa_assurance.sql` (4 validated composite `(execution_id, job_id)` FKs + `uq_audit_executions_id_job`), proven with `closure_invariants`.
  - Closed `MED-05` & `LOW-03` (plus real RFC 6238 `period=1 → 30` bug & strict 6 ASCII digit check) via JWT `amr`/`mfa_verified`/`auth_time`, `require_mfa_assurance`, durable `last_totp_step`, and sibling session revocation (`"mfa_disabled"` reason corrected).
  - Hardened `backend/Dockerfile` (`gitleaks 8.30.1`, `osv-scanner 2.7.0`, opt-in `trivy 0.76.1`, verified `docker-29.1.3.tgz` SHA-256) and `render.yaml`.
  - Upgraded `docker-authz-plugin/Cargo.lock` `serde`/`serde_core`/`serde_derive` `1.0.229 → 1.0.230` (0 CVEs, 0 warnings).
  - Verified live Redis 7 security suite (`backend/tests/redis_security.rs`, `4/4`) and frontend CI locally (`npm ci`, `lint`, `build`, `261/261` tests on Node `v24.22.1`; CI uses Node 22).
- **Remaining External / Deferred Items:**
  - Live Render Free deployment qualification, Node 22 exact CI parity, live `dockerd` mTLS plugin test, and live external provider API smoke tests (GitHub App, Gemini, Resend, R2, Turnstile).
  - Base image `@sha256:` digests & operator-supplied `DOCKER_CLI_SHA256` for containerized production builds (`LOW-01`, `MED-16`).
  - Monitoring `chrono 0.4.46` (`RUSTSEC-2026-0543`, latest upstream on crates.io).
  - Full `crates/firecrow-core` convergence (`INFO-02`), removing blanket `#![allow(...)]` (`INFO-01`), `/health` DB readiness (`LOW-07`), and `MED-23` legal-hold hard-delete policy.
