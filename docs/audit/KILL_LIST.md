# Firecrow Phase 0: Module Kill List & Triage Classification

Every source module, duplicate config, and doc tree classified into:
- **`KEEP & HARDEN`** — Core deterministic v1 security tool; fix defects listed in `AUDIT_REPORT.md`.
- **`REFACTOR`** — Real core logic, but oversized/coupled/duplicated and needs clean decomposition.
- **`DELETE NOW`** — Dead code, stubs, HTTP 200 mocks, uncompiled orphans, duplicate configs/docs.
- **`DEFER TO V2`** — Working/partial non-core integrations to pull off the v1 critical path.

---

## 1. `DELETE NOW` (Immediate Subtraction)

### Dead / Stub Backend Services
| File | Lines | Reason & Evidence |
|---|---|---|
| `backend/src/services/evidence_normalizer.rs` | 14 | Dead stub projecting 8 fields to JSON; zero callers anywhere in `backend/` (only `services/mod.rs:12`). |
| `backend/src/services/remediation_planner.rs` | 128 | Dead 7-CWE lookup table + dead Kahn topo sort; zero callers in `backend/src/` (only test `severity_persistence.rs:164,177`). |
| `backend/src/services/attack_graph.rs` | 71 | Nodes-only stub with hardcoded empty `edges: Vec::new()` (`:69`); `calculate_attack_path` (`:17-46`) is dead code. Remove together with `GET /job/:job_id/graph`. |
| `backend/src/graph/mod.rs` & `backend/src/graph/store.rs` | 135 | Plain SQL wrapper pretending to be a graph store; `store_attack_graph`/`fetch_attack_graph` are dead. Only `verify_connectivity` (`SELECT 1`) runs at `main.rs:129` — replace with direct pool ping. |
| `backend/src/services/push_notify.rs` | 33 | No Web Push sending exists; `unsubscribe` (`:20-32`) has zero callers. |

### Dead / Orphan / Shim Backend Models
| File | Lines | Reason & Evidence |
|---|---|---|
| `backend/src/models/agent_log.rs` | 1 | Unused 1-line re-export of `audit_job::AgentLog`. |
| `backend/src/models/artifact.rs` | 1 | Unused 1-line re-export of `audit_job::{AuditArtifact, AuditReport}`. |
| `backend/src/models/finding.rs` | 1 | Unused 1-line re-export of `audit_job::FindingModel`. |
| `backend/src/models/phase_ledger.rs` | 1 | Unused 1-line re-export of `audit_job::PhaseLedgerModel`. |
| `backend/src/models/auth_exchange_code.rs` | 14 | Uncompiled orphan duplicating `user.rs:266`. Update `tests/schema_reconciliation.rs:122-136`. |
| `backend/src/models/github_credential.rs` | 28 | Uncompiled orphan duplicating `user.rs:304`. |
| `backend/src/models/login_failure.rs` | 10 | Uncompiled orphan duplicating `user.rs:241`. |
| `backend/src/models/push_subscription.rs` | 13 | Uncompiled orphan duplicating `user.rs:281`. |
| `backend/src/models/user_activity.rs` | 12 | Uncompiled orphan duplicating `user.rs:295`. |
| `backend/src/models/user_session.rs` | 16 | Uncompiled orphan duplicating `user.rs:248`. |

### Stubbed / HTTP 200 Mock API Routes (+ unmounted route handlers)
| File / Handler | Lines | Reason & Evidence |
|---|---|---|
| `backend/src/api/routes_leaderboard.rs` | 13 | HTTP 200 stub returning `{"entries": []}` (`:8-13`). Zero UI callers. |
| `backend/src/api/routes_chat.rs` | 38 | HTTP 200 stub returning `"Chat assistant is not yet implemented..."` (`:33-37`). Zero UI callers. |
| `backend/src/api/routes_push.rs` | 47 | Fake HTTP 200 `{"public_key": ""}` (`:16-18`) and no-op `{"status": "unsubscribed"}` (`:42-47`). Zero UI callers. |
| `get_job_insight` in `backend/src/api/routes_audit.rs:920-935` | — | HTTP 200 stub returning `{"insights": []}`. |
| `policy_context` / `create_policy_event` in `backend/src/api/routes_auth.rs:1468-1496` | — | Hardcoded policy dates, zero UI callers (comment `:1475-1476`). |
| `escape_markdown_v2` in `backend/src/services/telegram_artifact.rs:218-247` | — | Dead function contradicting `telegram.rs:164` plain-text contract. |
| `create_checkout_session` in `backend/src/services/dodo_payment_service.rs:65` & `App.tsx:296` checkout call | — | `routes_dodo.rs:24-34` unconditionally returns HTTP 503; frontend call is dead/broken. |

### Duplicate Configs & Stale Docs
| Target | Reason & Evidence |
|---|---|
| Root `Dockerfile` (81L) *or* `backend/Dockerfile` (104L) | Consolidate to **one** Dockerfile (`backend/Dockerfile` has SHA-256-verified scanners + `CONTAINER=true` which root `Dockerfile` lacks). Update `docker-compose.yml:113-115` and `render.yaml:5-6`. |
| `documentation/` (5 files) | Legacy overlapping doc tree (`API_TOPOLOGY.md`, `DEVELOPER_GUIDE.md`, `FINAL_SECURITY_HARDENING_REPORT.md`, `INTERNAL_SECURITY_AUDIT.md`, `BOOTSTRAP_ADMIN.md`). Merge unique operational content (`BOOTSTRAP_ADMIN.md`) into `docs/` and remove `documentation/`; fix 67 broken relative links across `docs/` & `CONTRIBUTING.md`. |
| Legacy fan-out fallback in `frontend/src/App.tsx:349-361` | Remove once current backend route contract is verified. |

> **DO NOT DELETE** root `vercel.json` or `frontend/vercel.json` blindly — `frontend/tests/deploy-config.test.ts:29-32,75-91` explicitly asserts both exist and stay identical. First pick the single live Vercel project root, then delete the unused copy alongside updating that test.

---

## 2. `DEFER TO V2` (Remove from v1 Critical Path)

These are real or partially-implemented integrations with zero v1 UI callers or non-essential scope. Feature-gate out of default v1 router/build or move behind an optional crate/module so v1 stays focused on deterministic repository security auditing.

| Module | Lines | Reason |
|---|---|---|
| `backend/src/services/llm.rs` | 140 | Optional post-finalization briefing only; **not** needed for v1 deterministic tool. Also contains `build_prompt` contract bug (`:113-118`). |
| `backend/src/services/llm_provider.rs` | 385 | Gemini HTTP transport; clean failure boundary, defer from v1 core. |
| `backend/src/services/narrative.rs` | 164 | Optional narrative runner; defer from v1 core. |
| `backend/src/orchestrator/ai_narrative.rs` | 163 | Optional narrative orchestrator; defer from v1 core. |
| `backend/src/schemas/ai_narrative.rs` | 639 | Contains UTF-8 panic (`:273-288`) and partial-scan all-clear bypass (`:504-510`); defer & fix before re-enabling. |
| `backend/src/api/routes_dodo.rs` + `services/dodo_payment_service.rs` + `services/payment_service.rs` + `models/payment.rs` | 420 | Checkout disabled (503); billing is out of scope for v1 engine hardening. |
| `backend/src/api/routes_pam.rs` + `services/pam_service.rs` + `models/pam.rs` | 240 | DB CRUD only, zero UI callers, no enforcement evaluator. |
| `backend/src/api/routes_sso.rs` + `services/sso_service.rs` + `models/sso.rs` | 334 | Provider table CRUD only (no OIDC/SAML login/callback flow), zero UI callers. |
| `backend/src/api/routes_iam.rs` + `services/iam_service.rs` + `models/iam.rs` | 297 | Explicitly non-enforcing metadata CRUD (`routes_iam.rs:24-25`), zero UI callers. |
| `backend/src/api/routes_tenant.rs` + `services/tenant_service.rs` + `models/tenant.rs` | 309 | Multi-tenant SaaS surface; zero UI callers, known trailing-slash 404 (`app.rs:86-92`). |
| `backend/src/api/routes_verify.rs` + `services/domain_verify.rs` + `models/domain_verification.rs` + `services/turnstile.rs` | 315 | Zero UI callers; unauthenticated `cloudflare/status` leaks metadata. |
| `backend/src/services/telegram.rs` + `services/telegram_artifact.rs` | 623 | Well-built transport adapter, but optional notification channel outside core scan engine. |
| `backend/src/services/email.rs` + `services/email_artifact.rs` + `services/account_email_templates.rs` | 1,153 | Keep only minimal account lifecycle email if SaaS accounts stay in v1; defer report email delivery to v2. |
| `backend/src/api/routes_storage.rs` + `services/storage.rs` | 575 | R2/legal-hold surface has zero UI callers (keep local artifact read if needed by report export). |
| `backend/src/api/routes_system.rs` + `services/housekeeping.rs` | 242 | Admin stats/housekeeping, zero UI callers; fix `.unwrap()` (`:85`) before keeping. |
| `backend/src/services/privacy_audit_service.rs` + `models/privacy_audit.rs` + `models/compliance.rs` | 182 | Compliance metadata tables; outside v1 scan core. |
| `backend/src/api/routes_mfa.rs` + `services/mfa_service.rs` + `models/mfa.rs` | 475 | Useful for SaaS auth; keep if multi-user hosted auth ships in v1, otherwise defer behind API-key/single-tenant mode. |
| `backend/src/api/routes_github.rs` + `services/github_app.rs` + `models/github_installation.rs` | 1,184 | GitHub App webhook integration; defer from core local/URL CLI v1 if targeting lean deployment. |
| `backend/src/services/deletion_lifecycle.rs` + `frontend/src/AccountDeletion{Request,Cancel}.tsx` | 770 | Required only for hosted SaaS accounts. |

---

## 3. `REFACTOR` (Core Logic — Oversized, Coupled, or Duplicated)

| Module | Lines | Required Refactor |
|---|---|---|
| `backend/src/agents/scanner.rs` | 2,206 | Split into `scanner/{mod.rs, gitleaks.rs, semgrep.rs, osv.rs, provenance.rs}`; fix H-1 (`normalize_repo_path` `..` traversal + unbounded reads), H-7 (`classify_gitleaks` `failure != clean`), C-2 (`/tmp` vs `/work/tmp`), Semgrep `High` mapping, OSV ungrouped drops & CVSS severity. |
| `backend/src/agents/fetch.rs` | 1,250 | Split into `fetch/{mod.rs, github_api.rs, tar_extract.rs, inventory.rs}`; fix M-1 (redirect policy, percent-encode branch, double-counted 75 MiB cap, `parse_octal` base-256 overflow, PAX parser, `spawn_blocking`, streaming unpack). |
| `backend/src/api/routes_auth.rs` | 1,673 | Split into `auth/{session.rs, login.rs, oauth_github.rs, register.rs, webhook_resend.rs, cookies.rs}`; eliminate 27 `let _ =` swallowed errors (esp. revocations & lockout counters); delete `policy_*` stubs. |
| `backend/src/api/routes_audit.rs` | 1,109 | Split into `audit/{submit.rs, jobs.rs, reports.rs, executions.rs, delivery.rs}`; delete `get_job_insight` stub; replace `.unwrap()` (`:469`). |
| `backend/src/orchestrator/mod.rs` | 1,275 | Fix `claim_job_for_execution` discarded result (`:177`); replace flat `score_scan` (`:890-896`) with severity/confidence-weighted deterministic model; remove dead `custom_email` param (`:154`) and 10 `let _ =` swallows; extract `scoring.rs` and `phase_ledger.rs`. |
| `backend/src/orchestrator/canonical_audit.rs` | 998 | Deduplicate `normalize_findings` (`:257-316`) and `normalize_findings_for_persist` (`:888-940`); pass explicit `snapshot_commit`; make duplicate-merge winner deterministic instead of sorting on random `Uuid::new_v4()`. |
| `backend/src/services/sandbox.rs` | 1,343 | Split argv builder, host validation, and lifecycle runner; fix H-2 (fail closed on malformed `DOCKER_HOST`, validate in `terminate()`, `env_clear()` in `validate_docker_cli_version()`); pin `@sha256` digests; tighten `validate_tmpfs_path` & `assert_hardened_argv`. |
| `frontend/src/App.tsx` | 2,683 | Decompose single 46-`useState` god component into route pages (`OverviewPage`, `AuditsPage`, `RepositoriesPage`, `FindingsPage`, `SettingsPage`, `Modals/`); remove dead `/payments/dodo/checkout` call (`:296`), 4 empty `catch {}` blocks, and legacy fan-out fallback (`:349-361`). |
| `frontend/src/index.css` | 4,308 | Consolidate two `:root` blocks, eliminate 46 `!important` overrides and 3–4× duplicated selectors (`.shell`, `.page-body`, `.metrics-grid`, `.panel`, `.panel-body`, `.progress-card`); split by theme tokens vs layout vs views. |
| `frontend/src/dashboard.css` | 2,230 | Audit overlap with `index.css` and `console-theme.css` (87L); unify token layers. |
| `frontend/src/landing/components/BrandLogos.tsx` | 819 | Inspect/trim bloated inline SVGs or move static SVGs to `public/`. |
| `backend/migrations/` (32 SQL files) | — | Add reconciliation migration fixing C-1 conflicting duplicate FKs (`20260901001400` vs `000400`/`20260814000003`); squash dev churn migrations before v1.0 release with explicit rollback strategy; restore `TIMESTAMPTZ` where needed. |

---

## 4. `KEEP & HARDEN` (Core v1 Foundation)

### Backend Core, Security & Runtime
| Module | Lines | Action |
|---|---|---|
| `backend/src/main.rs` | 179 | Replace `GraphStore::verify_connectivity` call (`:129`) with direct pool `SELECT 1`. |
| `backend/src/lib.rs` | 22 | Keep. |
| `backend/src/app.rs` | 278 | Fix `CatchPanicLayer` ordering (`:204-213`), unmount deleted/deferred routes, fix `/tenant` trailing slash if kept. |
| `backend/src/config.rs` | 841 | Keep; pass `Settings` into `ExecutionMode::resolve()` rather than rereading raw env. |
| `backend/src/state.rs` | 98 | Keep. |
| `backend/src/error.rs` | 377 | Keep. |
| `backend/src/utils.rs` | 35 | Keep. |
| `backend/src/agents/mod.rs` | 35 | Keep. |
| `backend/src/workers/mod.rs` | 510 | Keep; audit claim/recovery interaction with `orchestrator/mod.rs:176-177`. |
| `backend/src/orchestrator/execution.rs` | 1,059 | Keep; core atomic persistence & DB-trigger contract. |
| `backend/src/orchestrator/delivery.rs` | 474 | Keep (delivery state machine); keep optional channels behind feature flag. |
| `backend/src/services/mod.rs` | 39 | Trim exports as deleted/deferred services move out. |
| `backend/src/services/native_exec.rs` | 546 | **Trusted/demo only** — fix H-5 (`prctl` check, `RLIMIT_CPU`, process-group kill, `O_NOFOLLOW` bounded report read). |
| `backend/src/services/egress_policy.rs` | 376 | Fix H-4 (exact domains, drop port `53`, add missing IPv4/IPv6 special-use CIDRs, `inet_aton` forms). |
| `backend/src/bin/egress_proxy.rs` | 885 | Fix M-3 (idle + total tunnel timeouts) and `:103` hardcoded `:443`. |
| `backend/src/services/redaction.rs` | 117 | Cache regexes with `OnceLock` (M-8); add PEM/Slack/Stripe/JWT/AWS secret key patterns. |
| `backend/src/services/reporter.rs` | 511 | Keep; deterministic multi-format JSON/HTML/PDF export. |
| `backend/src/services/auth.rs` | 565 | Keep; Argon2id + session logic. |
| `backend/src/services/session.rs` | 33 | Keep. |
| `backend/src/services/crypto.rs` | 71 | Keep. |
| `backend/src/services/csrf.rs` | 70 | Keep. |
| `backend/src/services/security_log.rs` | 40 | Keep. |
| `backend/src/services/user_activity.rs` | 28 | Keep. |
| `backend/src/services/limiter.rs` | 15 | Remove silent fallback defaults (`:3,9,13`) — return `Result` or fail startup. |
| `backend/src/middleware/{mod,auth,cloudflare,cors,csrf,error_sanitizer,http_logger,rate_limit,request_id,security_headers,telemetry}.rs` | 1,246 | Keep; verify `http_logger` ordering with `CatchPanicLayer`. |
| `backend/src/schemas/{mod,audit_api,audit_state,canonical_audit,report,scan_contract}.rs` | 1,890 | Keep; core deterministic contracts. |
| `backend/src/schemas/domain_verify.rs` | 40 | Defer with `routes_verify.rs`. |
| `backend/src/models/{mod,audit_job,role,user}.rs` | 494 | Keep; consolidate/remove orphaned duplicates above. |
| `backend/src/api/{mod,routes_dashboard,routes_health,routes_sse,routes_user}.rs` | 905 | Keep; core console/health/streaming APIs. |
| `backend/scanners/semgrep/firecrow-sast.yml` | 293 | **Major upgrade required (H-8):** fix broken Python rules (`os.path.join`, `requests.get`, `random.*`) and expand language coverage beyond Python-only (TS/JS, Rust, Go, Dockerfile, YAML). |

### Docker Authorization Plugin
| Module | Lines | Action |
|---|---|---|
| `docker-authz-plugin/src/lib.rs` | 919 | Fix C-2 (`/tmp` vs `/work/tmp`), H-3 (non-string `Tmpfs` bypass, `size` cap, missing `HostConfig` fields, image→network binding, `Binds` allowlist), M-2 (poisoned mutex, lifecycle segment check, `%2e`/`%5c`, duplicate query params, container eviction, bounded log strings). |
| `docker-authz-plugin/src/main.rs` | 194 | Fix M-2 (bounded worker pool, socket timeouts, header limits, `MAX_REQUEST_BODY` = `MAX_BODY_BYTES`, `chmod` race). |

### Frontend Core
| Module | Lines | Action |
|---|---|---|
| `frontend/src/main.tsx` | 14 | Keep. |
| `frontend/src/BrandMark.tsx` | 9 | Keep. |
| `frontend/src/dash.tsx` | 280 | Keep. |
| `frontend/src/console-theme.css` | 87 | Merge cleanly during `index.css`/`dashboard.css` refactor. |
| `frontend/src/api/{api-base,BackendStatusIndicator,client,deploy,errors,explorer,health,routes,sse,toast,types,validation}.ts(x)` | 1,648 | Keep; clean typed API layer. |
| `frontend/src/dashboard/{ActionSidebar,AuditTable,console,Dropdown,dropdown.css,index,MetricCard}.ts(x/css)` | 1,258 | Keep. |
| `frontend/src/LandingPage.tsx`, `frontend/src/LoginPage.tsx`, `frontend/src/scene.tsx`, `frontend/src/login-site.css` | 1,223 | Keep. |
| `frontend/src/landing/{data/landingData.ts,site/Ledger.tsx,site/landing-site.css}` | 735 | Keep. |
| `frontend/package.json` | 30 | Move `@types/*`, `@vitejs/plugin-react`, `typescript`, and `vite` from `dependencies` to `devDependencies` (L-1). |
| Root `package.json` | 16 | Keep as thin dev runner wrapper. |
| `docker-compose.yml` | 227 | Keep; point `backend` build to consolidated Dockerfile (M-6). |
| `render.yaml` | 83 | Keep; align Dockerfile path with Compose. |
| `Dockerfile.authz-plugin` & `Dockerfile.egress-proxy` | 107 | Keep. |
| `vercel.json` & `frontend/vercel.json` | 110 | Keep synchronized until single Vercel root is chosen (guarded by `frontend/tests/deploy-config.test.ts`). |
