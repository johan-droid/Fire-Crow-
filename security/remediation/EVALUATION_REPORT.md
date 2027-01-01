# Independent Security Evaluation & Verification Report (Rounds 1–4 / Final Closure)

**Independent Evaluator:** Agent 7 (strictly read-only; zero production edits)  
**Target Branch:** `main` (starting & ending `HEAD` `3c510bcb813b697535866bbbd3f5c6f15a9678a7`; all work left uncommitted for review)  
**Evaluation Progression:**
- **Round 1:** `REJECT` (11 concrete gaps)
- **Round 2:** `PASS` (all 11 gaps + LOW items fixed)
- **Round 3 (Overnight Deep Hunt + 5 Specialists `R3-A`–`R3-E`):** `PASS WITH CONDITIONS` (all 3 polish items fixed and re-verified)
- **Final Closure Round (`HIGH-10`, `MED-05`, `LOW-03` + RFC 6238 fix, live Redis, Dockerfiles, `serde 1.0.230`, Frontend CI):** **`ACCEPT`** — zero Critical, zero High, and zero Medium bypasses or regressions. Two non-blocking LOW polish findings from Agent 7 (`disable_mfa` revocation reason string `"mfa_disabled"` and strict 6-ASCII-digit TOTP check in `mfa_service.rs:22`) were immediately patched and re-verified.

---

## 1. Round 3 Evaluator Summary (Workstreams `R3-A`–`R3-E`)

| Workstream | Verdict | Key Verified Controls |
|---|---|---|
| **R3-A** (Auth, deletion, GitHub App, MFA, SSE, health, storage, headers, logger, redaction, CF) | **PASS** *(condition fixed)* | `validate_token_with_anti_replay` always checks DB on Redis miss; `consume_refresh_token` checks `user_sessions.is_revoked=false AND expires_at > NOW()` and flips `is_revoked=true` on replay; `logout` revokes refresh cookie family; `deletion_lifecycle` + `delete_user` scrub `email`/`username`/`password_hash` and clean MFA/exchange/install-state rows; `register_installation_preserving_active_owner` prevents cross-user hijack; `routes_mfa` enforces `mfa_enforced`, adds `activate_mfa` lockout, requires `mfa_enabled=true` on `verify_mfa`; `routes_sse` adds `tenant_id <> ''` + checks `deleted_at`/`tenants.is_active`/tenant change; `security_headers` preserves existing `sandbox` CSP; `http_logger` redacts `"codes"` (recovery codes!) + expanded query/text patterns; `redaction.rs` handles escaped quotes, SigV4, truncated keys, broader URL schemes, base64url, extra provider prefixes, `Cookie:`/`Set-Cookie:`; `cloudflare` ignores `cf-ray`/`cf-ipcountry` when `!trusted_edge`; `routes_storage` typed `LegalHoldQuery`. *Condition fixed:* restored `PATH` after `env_clear()` in `routes_health.rs:docker_command()`. |
| **R3-B** (Migration `20261226000002`, execution, delivery, workers, housekeeping, retry, pipeline) | **PASS** | `SECURITY DEFINER SET search_path = public, pg_temp`; `audit_jobs_lifecycle_guard` freezes 11 immutable columns on same-status `completed` updates; `exec.job_id = NEW.job_id` enforced on `findings` & `audit_reports` inserts; 6 housekeeping indexes + guarded case-insensitive unique indexes; consistent `audit_jobs -> audit_executions` lock order everywhere; `bind_snapshot` requires `status='running'`; cancelled runs skip findings/report/canonical_json; scanner rows closed inside finalization tx; `finish_delivery` guards `AND status='sending'` and calls `send_artifact_versioned`; `ResolvedGitHubToken` + `no_platform_token_fallback` prevents revoked installation fallback to `GITHUB_TOKEN`; `worker_loop` sweeps queued cancelled jobs; `sweep_zombie_jobs` step 2 uses `FOR UPDATE OF j SKIP LOCKED`; `retry_job` enforces advisory lock + quotas + installation usability; `pipeline.rs` propagates `changed_files` DB error, wraps fetch lease guard in `AbortOnDrop`, captures `aggregated_findings` after normalization. |
| **R3-C** (Agent, trivy, native_engine, native_exec, admission, egress, fetch, sandbox) | **PASS** | Admission skips (`SkipResourceLimit`/`SkipTimeoutBudget`/`Defer`/`SkipDependencyUnavailable`) set `coverage_status="unknown"` & `partial=true`; single-hop `codeload.github.com` tarball redirect with IP validation & `Authorization` stripped cross-origin; `GITHUB_API_BASE_URL` defaults `is_prod=true`, rejects `http://localhost` in prod, redacts warning log; 1 MiB JSON cap & `0o700`/`0o600` perms; Trivy `RwLock` + `O_NOFOLLOW | O_NONBLOCK` + negative-age/`NextUpdate` check + unconditional secret & title/resolution redaction; `native_engine` value-scoped `\bredacted\b` placeholder check + outer-loop break + depth/dir caps + cancel wiring; `native_exec` 3s/4 KiB version probes + `RLIMIT_NOFILE=1024` + 2s stderr drain grace; `admission` `SAFETY_RESERVE_MB=96`, `trivy=175`, `semgrep=240`, fail-closed on Render when unknown mem; `egress_proxy` tunnel timeout aligned with `OSV_TIMEOUT_SECS` + 16-permit DNS semaphore; `egress_policy` 2/3-part `inet_aton` + newer IPv6 reserved ranges; `sandbox.rs` fails closed when `DOCKER_HOST` unset. |
| **R3-D** (Config, main, LLM, email, cicd, sarif, sbom, CLI) | **PASS** *(condition fixed)* | `config.rs` redacts `osv_egress_proxy`, checks last `sslmode`, drops blanket `!contains('.')` TLS bypass, rejects `debug=true` and `http://` CORS under `is_cloud_prod`, trims secret keys; `main.rs` warns when stripping `channel_binding=require`; `llm.rs`/`llm_provider.rs` uses `.split_once` + iterative delimiter stripping + 100-finding/64 KiB cap (and preserves exact hex IDs `finding.id`/`audit_id`/`execution_id`/`snapshot_commit`) + expanded circuit breaker; `email.rs` `Policy::none()`, 64 KiB response cap, versioned + recipient-hashed Resend `Idempotency-Key`; `email_artifact.rs` bounded `redact_text` on all fields; `cicd.rs` bounded YAML alias/depth/node guard + `O_NOFOLLOW | O_NONBLOCK`; `sarif.rs` Markdown cell escaping; `sbom.rs` 4 MiB cap. *Condition fixed:* `git_changed_files` in `crates/firecrow-cli/src/main.rs` now uses Unix `process_group(0)` + `kill_git_process_group`. |
| **R3-E** (`docker-authz-plugin`, Dockerfiles, `render.yaml`, `ci.yml`, `errors.ts`) | **PASS** | `ALLOWED_ENV_KEYS`/`ALLOWED_ENV_PREFIXES`, rejects `ContainerIDFile`/`Isolation`/`Cpuset*`/`Dns*`, strict create query params, incremental chunked body reads + 15s deadline, FIFO-capped 4096 registry + `DELETE` eviction, fail-closed `handle_authz_res`; `backend/Dockerfile` & `Dockerfile.egress-proxy` switched to workspace root `Cargo.lock` + `crates/`; `frontend/src/api/errors.ts` `withTimeout` reverted to `AbortController` + ref'd `setTimeout` + `clearTimeout`; `.github/workflows/ci.yml` adds `permissions: { contents: read }` and 15 missing security suites. |

## 2. Final Closure Round Verification (Agent 7: `ACCEPT`)

| Closure Item | Verdict | Evidence |
|---|---|---|
| `HIGH-10` (Composite `(execution_id, job_id)` FKs) | **CLOSED** | `20261226000003`: `uq_audit_executions_id_job` + 4 validated FKs (`findings_exec_job_fkey`, `audit_reports_exec_job_fkey`, `scanner_executions_exec_job_fkey`, `phase_ledger_exec_job_fkey` `ON DELETE SET NULL (execution_id)`); `closure_invariants` proves trigger-bypassed `23503`. |
| `MED-05` (MFA JWT Assurance) | **CLOSED** | `amr`/`mfa_verified`/`auth_time` (`#[serde(default)]` fail-closed); only `/auth/login/mfa` mints `mfa_verified=true`; refresh never upgrades; `require_mfa_assurance` on `AdminUser`, `authorize_tenant_admin`, `disable_mfa`, `regenerate_codes`. |
| `LOW-03` + RFC 6238 `period=30` Fix | **CLOSED** | `last_totp_step bigint`, constant-time `verify_totp_step` with `period=30` (fixed from broken `period=1`) and strict 6 ASCII digits, atomic `consume_totp_step_once`, sibling session revocation (`"mfa_disabled"` reason fixed). |
| Scanner Binary Packaging & Checksums (`MED-16`, `LOW-01`) | **CLOSED** | `backend/Dockerfile`: verified SHA-256 `gitleaks 8.30.1`, `osv-scanner 2.7.0`, opt-in `INSTALL_TRIVY=false` (`trivy 0.76.1`), verified `docker-29.1.3.tgz` SHA-256 comment; `render.yaml` matches. |
| Live Redis Security Qualification | **CLOSED** | `backend/tests/redis_security.rs` (`4/4` passed on live `redis:7-alpine` `127.0.0.1:56379`): DB-only revocation on cache miss, key eviction survival, sibling family revocation, 8-way concurrent `consume_jti_once`, pre-revoked Redis JTI, dead-Redis DB failover. |
| Dependency Hygiene (`docker-authz-plugin/Cargo.lock`) | **CLOSED** | `serde`/`serde_core`/`serde_derive` `1.0.229 → 1.0.230`; `cargo audit` 0 vulns, **0 warnings**; `50/50` tests; `clippy -D warnings` EXIT 0. |
| Frontend CI Verification (`INFO-04`) | **CLOSED (Node 22.24.0)** | `node:22-slim` (`v22.24.0`, `npm 10.9.9`): `npm ci`, `npm run lint` (0 errors, 9 warnings), `npm run build` (EXIT 0), `npm test` **`261 passed, 0 failed, 0 cancelled, 0 skipped`** (`79 suites`, `288ms`, `EXIT=0`). |

## 3. Final Automated Test Results

### Compilation, Lint & Advisories
| Command | Result |
|---|---|
| `cargo check --workspace --all-targets` | **EXIT 0** (**0 warnings**, `mfa_service.rs:1` unused imports removed) |
| `cargo clippy --manifest-path backend/Cargo.toml --lib --bins -- -D warnings` | **EXIT 0** (**0 warnings** — all 7 style nits fixed in `exchange.rs`, `routes_github_app.rs`, `http_logger.rs`, `native_engine.rs`, `native_exec.rs`) |
| `cargo clippy -p firecrow-core -p firecrow-cli --all-targets -- -W clippy::all` | **EXIT 0** (0 warnings, Round 3) |
| `cargo clippy --manifest-path docker-authz-plugin/Cargo.toml --all-targets -- -D warnings` | **EXIT 0** (0 warnings, verified after `serde 1.0.230`) |
| `cargo audit` (workspace, 538 deps) | **EXIT 0** (0 vulns; 1 allowed `chrono 0.4.46` `RUSTSEC-2026-0543` unmaintained warning) |
| `cargo audit` (`docker-authz-plugin`, 12 deps) | **EXIT 0** (0 vulns, **0 warnings**) |
| `cargo fmt --all --check` | Pre-existing formatting drift present (not mass-reformatted to protect 22 dirty files) |

### Suites Executed in Final Closure Round
| Target | Passed | Failed | Ignored |
|---|---:|---:|---:|
| `firecrow-backend --lib` | 115 | 0 | 0 |
| `firecrow-backend --bin egress_proxy` | 22 | 0 | 0 |
| `firecrow-backend --bin firecrow-backend` | 115 | 0 | 0 |
| `firecrow-core` + `firecrow-cli` | 24 | 0 | 0 |
| `docker-authz-plugin` (`serde 1.0.230`) | 50 | 0 | 0 |
| **15 PG16 + Live Redis suites** (`atomic_audit_commit` 38, `audit_lifecycle` 11, `closure_invariants` 4, `db_lifecycle_guard` 4, `deletion_lifecycle` 7, `docker_free_scanners` 10, `iam_authorization` 18, `mfa_enforcement` 17, `platform_authorization` 3, `redis_security` 4, `scanner_terminal_immutability` 3, `schema_reconciliation` 4, `session_revocation` 8, `startup_and_migrations` 12, `system_authorization` 12) | **155** | 0 | 0 |
| **Frontend** (`npm test`, local Node `v24.22.1`, npm `12.2.3`) | **261** | 0 | 0 |

*(Carried over unchanged from Round 3 PG16 run: remaining **46** PG16 integration suites = **601 passed, 0 failed, 2 ignored** — combined verified total: **1,343 passed, 0 failed, 2 ignored**.)*

## 4. Environment & Blocked Checks (Explicitly Honest)
- **Node 22 CI parity:** **VERIFIED** locally inside `node:22-slim` (`v22.24.0` / `npm 10.9.9`): `261/261` passed, `0` failed, `0` cancelled (`EXIT=0`).
- **Populated PG16 migration rehearsal (`20261224*` → `20261226000003`):** Clean upgrade validated all 8 constraints (`convalidated = t`), added `mfa_configurations.last_totp_step bigint`, and preserved all seeded rows. Dirty-legacy-DB rehearsal emitted the expected `WARNING` without aborting and left only the offending constraint `convalidated = f`.
- **Docker image build & live Render Free deploy:** Not executed (requires remote pulls for base images, real `@sha256:` digests, `DOCKER_CLI_SHA256`, and live Render access).
- **Live `dockerd` mTLS & external providers:** GitHub App API, Gemini API, Resend/SMTP, Cloudflare R2, and Turnstile were not probed live.

## 4. Protected-Change Integrity Check
All 22 pre-existing uncommitted dirty changes remain **CONFIRMED INTACT** (`backend/src/schemas/domain_verify.rs`, `backend/src/services/session.rs`, `OAuthState`/`verify_oauth_state`/`encrypt_provider_token`/`decrypt_provider_token`, `ensure_eligible`, `upload_artifact`, `append_user_activity`). Zero commits, pushes, resets, or destructive Git actions performed.
