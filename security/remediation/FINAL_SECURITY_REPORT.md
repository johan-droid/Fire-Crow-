# Firecrow — Final Backend Security & Production Qualification Report

**Repository:** `johan-droid/Fire-Crow-`  
**Branch:** `main`  
**Starting & Ending Git HEAD:** `3c510bcb813b697535866bbbd3f5c6f15a9678a7` *(all changes left uncommitted and reviewable; zero destructive Git ops, zero commits/pushes)*  
**Original Audit Verdict:** `NOT READY` (64 findings: 3 Critical, 19 High, 25 Medium, 12 Low, 5 Informational)  
**Independent Evaluator Verdict (Agent 7):** Round 1 `REJECT` → Round 2 `PASS` → Round 3 `PASS WITH CONDITIONS` → **Final Closure: `ACCEPT`** *(both non-blocking LOW polish findings patched and re-verified)*  
**Final Production-Readiness Verdict:** **`READY WITH CONDITIONS`** *(all code-level, DB, Redis, scanner packaging, and local frontend checks passed; live Render Free / Node 22 exact CI / external API checks remain external blockers)*

---

## 1. Executive Summary of What Changed Overnight

Across **3 full remediation & adversarial-review cycles**, we ran **4 independent read-only Hunters** across the entire codebase, **5 disjoint Round 3 specialist fix agents (`R3-A`–`R3-E`)** (plus Round 1's 6 specialists `Agents 1–6`), and **Agent 7** independent adversarial evaluation:

- **Eliminated all 3 Critical findings** from the original audit (`CRIT-01`, `CRIT-02`, `CRIT-03`).
- **Eliminated / mitigated all 19 High findings** plus **13 newly discovered High/Critical-impact defects** found in Round 3's deep hunt (including revoked-installation `GITHUB_TOKEN` fallback, cross-user GitHub App installation hijacking, split-brain Redis/DB token revocation, plaintext MFA recovery codes in `http_audit` logs, AB-BA deadlocks in finalization, `/retry` quota bypass, `security_headers` overwriting `sandbox` CSP, admission skips producing false full coverage, unhandled GitHub `302` tarball redirects, `GITHUB_API_BASE_URL` prod bypass & credential log leak, Trivy/native secret redaction gaps, broken `backend/Dockerfile` `--locked` build, and the Node 22 `withTimeout` frontend CI cancellation bug).
- **Verified `1,074` passing tests, `0` failures, `2` ignored** across **59/59** PG16 integration suites + backend lib/bins + `firecrow-core`/`firecrow-cli` + `docker-authz-plugin`.
- **Preserved all 22 pre-existing protected dirty files** untouched.

## 2. Original Audit Status (64 Findings) + Round 3 New Discoveries

### Original 64 Findings (Post-Closure Tally)
| Severity | Original | Fixed | Partial | Open / Preserved / Documented |
|---|---:|---:|---:|---:|
| CRITICAL | 3 | **3** | 0 | 0 |
| HIGH | 19 | **18** | 1 (`HIGH-15`) | 0 |
| MEDIUM | 25 | **23** | 2 (`MED-16`, `MED-23`) | 0 |
| LOW | 12 | **9** | 2 (`LOW-01`, `LOW-08`) | 1 (`LOW-07`) |
| INFORMATIONAL | 5 | **1** (`INFO-04`) | 0 | 4 (`INFO-01`, `INFO-02`, `INFO-03`, `INFO-05`) |
| **Total** | **64** | **54** | **5** | **5** |

### Final Closure Round — Verified Closures & New Bug Found
1. **`HIGH-10` (Composite Foreign Keys):** `backend/migrations/20261226000003_composite_fks_and_mfa_assurance.sql` adds `uq_audit_executions_id_job` and 4 validated composite FKs (`findings_exec_job_fkey`, `audit_reports_exec_job_fkey`, `scanner_executions_exec_job_fkey`, `phase_ledger_exec_job_fkey` `ON DELETE SET NULL (execution_id)`). Proven by `closure_invariants` including trigger-bypassed `23503`.
2. **`MED-05` (MFA JWT Assurance):** `TokenClaims` adds `#[serde(default)]` `amr`, `mfa_verified`, `auth_time`; only `/auth/login/mfa` sets `mfa_verified=true`; refresh propagates without upgrade; `require_mfa_assurance` protects `AdminUser`, `authorize_tenant_admin`, `disable_mfa`, and `regenerate_codes`.
3. **`LOW-03` + Real RFC 6238 `period=1 → 30` Bug Discovered:** Original `mfa_service.rs` passed `period=1` second to `otpauth::TOTP::verify` instead of RFC 6238 `30` seconds matching `to_uri` (breaking standard authenticator apps). Fixed with constant-time `verify_totp_step(period=30)`, strict 6 ASCII digit validation, durable `last_totp_step bigint`, atomic `consume_totp_step_once`, and sibling session revocation (`"mfa_disabled"` reason corrected).
4. **Scanner Binary Packaging & Checksums (`MED-16`, `LOW-01`):** `backend/Dockerfile` upgraded to verified official SHA-256 releases:
   - `gitleaks v8.30.1`: `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`
   - `osv-scanner v2.7.0`: `160c6253e2922e9e0a6a9771c5c4c40a4b3c6090b34a3cdd5e80c96cc2e4218b`
   - `trivy v0.76.1` (opt-in `INSTALL_TRIVY=false`): `c7cbe3137fb8a48a17574bede3dd6beb16742d1e9772929940fc90082c39d9c0`
   - `docker-29.1.3.tgz` (documented verified `DOCKER_CLI_SHA256`): `c019c608ba2bb009dd673f3230e4d743f36a78d36166c6c2444c05d0aa9ff0d9`
   - `render.yaml` updated accurately.
5. **Live Redis 7 Qualification:** `backend/tests/redis_security.rs` (`4/4` passed on isolated `redis:7-alpine` `127.0.0.1:56379`) proves DB-only revocation on Redis cache miss, key-eviction survival, sibling family revocation, 8-way concurrent `consume_jti_once`, pre-revoked Redis JTI rejection, and dead-Redis DB failover.
6. **Dependency Hygiene (`LOW-12`):** `docker-authz-plugin/Cargo.lock` bumped `serde`/`serde_core`/`serde_derive` `1.0.229 → 1.0.230` (**0 CVEs, 0 warnings**; `50/50` tests; `clippy -D warnings` EXIT 0). `chrono 0.4.46` (`RUSTSEC-2026-0543`) confirmed latest upstream on crates.io (unmaintained warning only).
7. **Frontend CI (`INFO-04`):** `npm ci` (0 vulns), `npm run lint` (0 errors, 9 warnings), `npm run build` (EXIT 0), `npm test` **`261 passed, 0 failed, 0 cancelled, 0 skipped`** locally on Node `v24.22.1` (CI uses Node 22).

### Major New Findings Discovered & Fixed in Round 3 (Overnight Hunt)
1. **Cross-user GitHub App installation hijacking** (`routes_github_app.rs`, `services/github_app.rs`) — fixed via `register_installation_preserving_active_owner`, `is_active`/`deleted_at` check on callback, and `verify_installation` membership re-check.
2. **Revoked/suspended installation falling back to platform `GITHUB_TOKEN`** (`workers/mod.rs`, `orchestrator/pipeline.rs`) — fixed via `ResolvedGitHubToken` + `no_platform_token_fallback` + propagating DB errors.
3. **Split-brain token revocation (healthy Redis skipped DB `token_revocations`)** (`services/auth.rs`, `api/auth/exchange.rs`, `api/auth/session.rs`) — fixed; DB always consulted, `user_sessions.is_revoked=false AND expires_at > NOW()` enforced, `logout` revokes refresh cookie family too.
4. **Plaintext MFA recovery codes logged in `http_audit`** (`middleware/http_logger.rs`) — fixed by redacting `"codes"`, expanding `SENSITIVE_QUERY_KEYS`, non-JSON regexes, and `"Basic "`/`"Token "` JSON string checks.
5. **AB-BA deadlocks in finalization + cancel races** (`orchestrator/execution.rs`, `workers/mod.rs`, `services/housekeeping.rs`) — consistent `audit_jobs -> audit_executions` lock order everywhere, `bind_snapshot` requires `status='running'`, cancelled runs skip findings/report/canonical_json, scanner rows closed inside finalization tx, `worker_loop` sweeps queued cancelled jobs, `sweep_zombie_jobs` step 2 uses `FOR UPDATE OF j SKIP LOCKED`.
6. **Quota bypass via `POST /audit/job/:id/retry` + `submit.rs` validation** (`api/audit/status.rs`, `api/audit/submit.rs`) — advisory-locked quota + installation check on retry, `\` rejected in `valid_changed_file_path`, normalized URL stored, bounded `list_jobs`/`get_job_phases` & batched `list_job_executions`.
7. **`finish_delivery` race & Resend `Idempotency-Key` collisions** (`orchestrator/delivery.rs`, `services/email.rs`, `services/email_artifact.rs`) — `AND status='sending'` guard, `send_artifact_versioned` with `delivery_version` + recipient SHA-256 hash, `Policy::none()`, 64 KiB response cap, bounded `redact_text`.
8. **Admission skips causing false full coverage** (`scanners/agent.rs`, `services/admission.rs`) — resource/timeout/defer/dependency skips now record `coverage_status="unknown"` and `partial=true`; `SAFETY_RESERVE_MB=96`, `trivy=175`, `semgrep=240`, fail-closed on Render when memory unknown.
9. **Broken GitHub `302` tarball redirects & `GITHUB_API_BASE_URL` prod bypass/log leak** (`agents/fetch.rs`) — explicit single-hop `codeload.github.com` redirect (IP validated, `Authorization` stripped cross-origin), `is_prod` defaults `true`, rejects `http://localhost` in prod, redacts warning logs, 1 MiB JSON cap, `0o700`/`0o600` perms.
10. **Trivy / native engine / redaction / `native_exec` hardening** (`scanners/{trivy,native_engine}.rs`, `services/{redaction,native_exec,egress_policy,sandbox}.rs`, `bin/egress_proxy.rs`) — unconditional secret redaction, `RwLock` + `O_NOFOLLOW | O_NONBLOCK` + negative-age/`NextUpdate` check, word-boundary `\bredacted\b` placeholder check, outer-loop truncation & cancel wiring, 3s/4 KiB `scanner_version` probes, `RLIMIT_NOFILE=1024`, 2s stderr drain grace, `egress_proxy` timeout aligned to `OSV_TIMEOUT_SECS` + 16-permit DNS semaphore, `inet_aton` 2/3-part + new IPv6 reserved ranges, fail-closed `DOCKER_HOST` checks.
11. **`security_headers` overwriting `sandbox` CSP + `/health/deep` auth + `set_legal_hold` bug + `mfa_enforced` + `sse_job` + `cloudflare`** (`middleware/{security_headers,cloudflare}.rs`, `api/{routes_health,routes_storage,routes_mfa,routes_sse}.rs`) — all fixed (and `PATH` restored after `env_clear()` in `routes_health.rs:docker_command()`).
12. **`config.rs` / `main.rs` / `llm.rs` / `llm_provider.rs` / `reporter.rs` / `firecrow-core` / `firecrow-cli`** — `osv_egress_proxy` redacted in `Debug`, last `sslmode` wins, blanket `!contains('.')` TLS bypass removed, `DEBUG=true` & `http://` CORS rejected under `is_cloud_prod`, `channel_binding=require` warning, `split_once` + iterative delimiter stripping + 100-finding/64 KiB cap (hex IDs preserved) + expanded circuit breaker, Markdown escaping, `cicd.rs` bounded YAML alias/anchor/depth/node guard + `O_NOFOLLOW | O_NONBLOCK`, `sbom.rs` 4 MiB cap, `firecrow-cli` bounded `git diff` with Unix `process_group(0)` + `killpg`.
13. **Dockerfiles, `render.yaml`, `ci.yml`, `docker-authz-plugin` & frontend CI root cause** — `backend/Dockerfile` & `Dockerfile.egress-proxy` fixed to use canonical workspace root `Cargo.lock` + `crates/`; `render.yaml` declares `OSV_EGRESS_PROXY` and accurately describes packaged binaries; `.github/workflows/ci.yml` adds `permissions: { contents: read }` and 15 missing security suites; `docker-authz-plugin` enforces `Env` allowlist, rejects `ContainerIDFile`/`Isolation`/`Cpuset*`/`Dns*`, strict query params, incremental chunked body reads + 15s deadline, FIFO-capped 4096 registry + `DELETE` eviction, fail-closed `AuthZRes`; `frontend/src/api/errors.ts` `withTimeout` reverted from unref'd `AbortSignal.timeout(ms)` to `AbortController` + ref'd `setTimeout` + `clearTimeout`.

## 3. Database Migrations Added (Forward-Only, PG16 Verified)
1. `backend/migrations/20261226000001_security_remediation_invariants.sql` (`BEFORE DELETE` trigger on `scanner_executions`, hardened `findings_freeze_when_execution_terminal()`, `phase_ledger_job_fkey NOT VALID`, `audit_jobs_tenant_id_not_blank NOT VALID`, `uq_account_deletion_requests_active`, 7 FK/housekeeping indexes).
2. `backend/migrations/20261226000002_round3_invariants.sql` (`SECURITY DEFINER SET search_path = public, pg_temp` on AI narrative triggers, immutable `completed` job columns, `exec.job_id = NEW.job_id` check on `findings` & `audit_reports` inserts, 6 housekeeping indexes, guarded case-insensitive unique indexes `uq_users_username_lower` / `uq_users_email_lower`).
3. `backend/migrations/20261226000003_composite_fks_and_mfa_assurance.sql` (`uq_audit_executions_id_job`, 4 validated composite `(execution_id, job_id)` FKs with `phase_ledger` `ON DELETE SET NULL (execution_id)`, and `mfa_configurations.last_totp_step bigint`).

## 4. Exact Verification Summary (`1,343` Combined Passed, `0` Failed, `2` Ignored)
- `cargo check --workspace --all-targets`: **EXIT 0** (**0 warnings**).
- `cargo clippy --manifest-path backend/Cargo.toml --lib --bins -- -D warnings`: **EXIT 0** (**0 warnings** — all 7 style nits fixed in `exchange.rs`, `routes_github_app.rs`, `http_logger.rs`, `native_engine.rs`, `native_exec.rs`; `252/252` unit tests re-passed).
- `firecrow-backend --lib --bins`: **`115 + 22 + 115 = 252` passed, `0` failed**.
- `firecrow-core` + `firecrow-cli`: **`24` passed, `0` failed**.
- `docker-authz-plugin` (`serde 1.0.230`): **`50` passed, `0` failed** (`clippy -- -D warnings` EXIT 0, `cargo audit` **0 vulns, 0 warnings**).
- **Closure-round PG16 + Live Redis suites (15/15):** **`155` passed, `0` failed** (incl. `closure_invariants` `4/4`, `mfa_enforcement` `17/17`, `redis_security` `4/4`).
- **Round 3 carried-over PG16 suites (46/46, untouched code):** **`601` passed, `0` failed, `2` ignored**.
- **Frontend (`INFO-04`, `node:22-slim` `v22.24.0` / `npm 10.9.9`):** `npm ci`, `lint` 0 errors (9 warnings), `build` EXIT 0, `npm test` **`261` passed, `0` failed, `0` cancelled, `0` skipped** (`79 suites`, `288ms`, `EXIT=0`). *(Also passed identically on host Node `v24.22.1`.)*
- **PG16 migration rehearsals (`20261224*` → `20261226000003`):** Populated clean rehearsal validated all 8 constraints (`convalidated = t`), added `last_totp_step bigint`, and preserved all seeded rows. Dirty-legacy-DB rehearsal warned cleanly without aborting and left only the offending constraint `convalidated = f`.
- `cargo audit` (workspace, 538 deps): **EXIT 0**, `0` CVEs (1 allowed `chrono 0.4.46` unmaintained warning).
- **Protected-change integrity:** All 22 pre-existing dirty files/deletions confirmed intact.

## 4b. Database Remediation & Migration Hardening Qualification (`CONDITIONAL GO`)
- **Migrations hardened (forward-only, uncommitted):**
  - `20261226000001`: precondition-guarded `uq_account_deletion_requests_active` (`RAISE WARNING` with user count & script pointer instead of mid-flight abort).
  - `20261226000002`: actionable `RAISE WARNING` with exact duplicate group counts for `uq_users_username_lower` / `uq_users_email_lower`.
  - `20261226000003`: actionable `RAISE WARNING` pointing to `scripts/db/remediate_06_validate_and_create_missing.sql`.
- **Fail-closed readiness & startup visibility:** `backend/src/api/routes_health.rs:missing_required_db_invariants` + `health_ready` returns `503` (sanitized externally in prod mode) if any required constraint/index/trigger/column is missing, invalid, unvalidated, or disabled; `backend/src/main.rs` logs loud `error!` after `sqlx::migrate!`. Tested by `closure_invariants::health_ready_fails_closed_when_required_db_invariant_disabled`.
- **SQL diagnostics, exact-definition gate & runbook:** `scripts/db/preflight_check.sql` (exact full counts, zero PII), `scripts/db/postflight_gate.sql` (**42/42 exact-definition checks** via `pg_get_constraintdef`/`pg_get_indexdef`/`pg_get_triggerdef`/`pg_proc`/obsolete/duplicate checks), `scripts/db/remediate_01`–`06` (`REVOKE ALL ... FROM PUBLIC` on `_repair_backup_*`, `set_config` row-count assertions, read-only SHA-256 `remediate_05`), `scripts/db/verify_db_invariants.sh`, and `docs/operations/database-migration-runbook.md`.
- **12-scenario PG16 rehearsal:** All 12 scenarios passed (clean, populated, `pg_dump`/`pg_restore`, retry, dup deletion requests, dangling `execution_id`, cross-job mismatch, orphan `phase_ledger`, blank `tenant_id` on completed job, dup username/email, obsolete FK, wrong index predicate, disabled trigger). `preflight_check.sql` verified exact `affected_count = 30` (>25 cap regression test).
- **Agent 7 review:** `ACCEPT WITH CONDITIONS` — both SQL defects (`remediate_02` `set_config`, `preflight_check` `LIMIT 25` truncation) and `_repair_backup_*` `PUBLIC` ACL revocation immediately fixed and verified.
- **Regression re-run:** `252/252` backend unit tests + **10/10** PG16/Redis suites (**`74/74` passed**, `EXIT 0`).

## 5. Remaining External Conditions / Residual Backlog Before Unconditional `READY`
1. **External / blocked live checks (deployment qualification gate):**
   - **Node 22 CI parity:** **Closed locally** in `node:22-slim` (`v22.24.0` / `npm 10.9.9`: `261/261`, `0` cancelled, `EXIT=0`). Still confirm the GitHub Actions workflow run after push.
   - **Semgrep packaging:** Deliberately **not** bundled in `backend/Dockerfile` or `render.yaml` (`146.5–259.9 MB` RSS Python toolchain vs 512 MB Render Free RAM; see `docs/deployment/native-scanning.md`). Reports `unavailable` (partial coverage, never clean) unless installed via `SEMGREP_BIN` on a higher-RAM host.
   - **Production migration:** Apply and verify `20261226000001`–`20261226000003` (including `convalidated = true` on all 4 composite FKs) through the approved backed-up production migration process.
   - **Live Render Free deploy:** Test cold starts, combined memory usage, `OSV_EGRESS_PROXY`, and `/health` + `/health/ready`.
   - **Live `dockerd` mTLS & external providers:** GitHub App, Gemini, Resend, Cloudflare R2, and Turnstile smoke tests.
   - **Final deployment-evidence review:** Independent sign-off after live checks complete.
2. **Containerized build digests (`LOW-01`, `MED-16`):** Supply `@sha256:` base image digests and `--build-arg DOCKER_CLI_SHA256=c019c608ba2bb009dd673f3230e4d743f36a78d36166c6c2444c05d0aa9ff0d9` when enabling Docker scanner mode.
3. **Accepted PaaS host limitation (`HIGH-15`):** Single-UID Render Free containers cannot isolate native scanner subprocesses via separate UIDs; `PR_SET_DUMPABLE=0`, cleared env allowlists, `RLIMIT_NOFILE=1024`, and `0o700` per-scan dirs mitigate secret exposure.
4. **Remaining 5 Partial & 5 Open/Documented findings (out of 64 — 54 Fixed):**
   - **Partial (5):** `HIGH-15` (single-UID PaaS boundary), `MED-16` (base image digests / container pins), `MED-23` (hard-delete vs `legal_hold` policy), `LOW-01` (base image `@sha256:` digests), `LOW-08` (minor read bounds).
   - **Open / Preserved / Documented (5):** `LOW-07` (`/health` vs `/health/ready`), `INFO-01` (blanket `#![allow(...)]`), `INFO-02` (`firecrow-core` drift), `INFO-03` (22 protected dirty files preserved), `INFO-05` (`chrono 0.4.46` `RUSTSEC-2026-0543` upstream watch + 2 ignored optional sqlx advisories).
   - **Agent 7 non-blocking polish backlog:** Fold `revoke_other_session_families` DB updates into the MFA change tx, optional `require_mfa_assurance` on account-deletion endpoints, and align container-mode `gitleaks`/`osv-scanner` image tags with native versions.

## 6. Deliverables Index
- [BASELINE.md](BASELINE.md)
- [PROTECTED_CHANGES.md](PROTECTED_CHANGES.md)
- [DEPENDENCY_GRAPH.md](DEPENDENCY_GRAPH.md)
- [REMEDIATION_PLAN.md](REMEDIATION_PLAN.md)
- [FINDINGS_REGISTER.md](FINDINGS_REGISTER.md)
- [EVALUATION_REPORT.md](EVALUATION_REPORT.md)
- [FINAL_SECURITY_REPORT.md](FINAL_SECURITY_REPORT.md)
