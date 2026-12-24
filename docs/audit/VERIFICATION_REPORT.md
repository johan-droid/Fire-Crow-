# Phase 8 Adversarial Verification Report

Executed directly against the live working tree (no trust in prior summaries) using real binaries (`gitleaks`, `osv-scanner` v2.7.0, `firecrow_cli`), a fresh disposable `postgres:16-alpine` container (`fc-phase8-pg`), static source audits, and frontend builds/tests.

---

## Executive Summary

| Check | Verdict | Notes |
| :--- | :---: | :--- |
| 1a. Stub / TODO / `.skip(` / Hardcoded Finding Hunt | **PASS** | Zero `TODO`/`FIXME`/`unimplemented!`/`todo!` in `backend/src`, `docker-authz-plugin/src`, `frontend/src`. Zero `.skip(` in `frontend/`. Zero hardcoded findings in production console. 13 `#[ignore]` markers exist in `backend/tests/` exclusively for live network/Docker/LLM tests. |
| 1b. Real Logic Audit (`evidence_normalizer`, `attack_graph`, `remediation_planner`) | **PASS** | Confirmed real deterministic SHA-256 fingerprinting, Shannon entropy & prefix calibration, multi-node/edge graph + 4 chain builders, and scanner/provider/CWE remediation planning. Zero pass-through stubs or LLM calls. |
| 2. Zero-LLM Live Scan Test (Fresh PostgreSQL 16) | **PASS (Partial host coverage)** | Real `gitleaks` (1 finding, `github-pat`) + real `osv-scanner` v2.7.0 (5 findings on `lodash@4.17.15`) run with `GEMINI_API_KEY`/`OPENAI_API_KEY`/`ANTHROPIC_API_KEY` unset and `AI_ENRICHMENT_ENABLED=false`. Fingerprints 100% stable across 2 consecutive runs; 6 findings persisted to PostgreSQL with `0` leaked raw secrets and `0` `ai_narratives` rows; valid SARIF 2.1.0 exported. **Note:** `semgrep` CLI binary is not installed on this host, so the SQLi/command-injection fixture file could not be scanned live with Semgrep on this machine (recorded honestly as `coverage_status="partial"`). |
| 3. Security Boundary Verification | **PASS** | `env_clear()` verified in both `native_exec.rs:382` and `sandbox.rs:854,1100,1264` (even broke naive `Command::new("gitleaks").env_clear()` in our own test until resolving `PATH` first). Real TAR symlink pointing to `/etc/passwd` rejected by `extract_tarball()`. SSRF IPs (`169.254.169.254`, `127.0.0.1`, RFC1918, `::1`, `fe80::1`) and non-GitHub/HTTP URLs rejected. |
| 4. Frontend–Backend Contract Parity | **PASS (2 bugs caught & fixed)** | 24/24 frontend API route templates match Rust Axum routes (`0` mismatches, `0` dead Phase 1 routes). Caught **2 real schema mismatches** during adversarial inspection and fixed both immediately (see below). |

---

## Bugs Caught & Fixed During Phase 8

1. **`AttackGraph` / `AttackChain` wire-schema drift (`frontend/src/api/types.ts`, `frontend/src/features/findings/AttackGraphView.tsx`):**
   - Backend (`backend/src/services/attack_graph.rs:55-70`) emits `AttackGraph { nodes, edges, chains: Vec<AttackChain { id, kind, severity, node_ids, summary, evidence_refs }> }`.
   - Frontend previously typed optional fields (`chain_id`, `title`, `evidence`, `attack_chains`, `blast_radius_groups`, `reachable_packages`) that the backend never sends, causing chains to render with missing titles/evidence.
   - **Fix:** Updated `AttackChain` and `AttackGraph` in `frontend/src/api/types.ts` and `AttackGraphView.tsx` to match the exact backend struct 1:1.

2. **`CanonicalReference.type` vs `reference_type` wire-name drift (`frontend/src/api/types.ts`, `frontend/src/features/findings/FindingsInspector.tsx`):**
   - Backend (`backend/src/schemas/canonical_audit.rs:135-138`) renames `reference_type` to `"type"` on the wire (`#[serde(rename = "type")]`).
   - Frontend previously declared only `reference_type: string`, causing reference links to always fall back to `"reference"`.
   - **Fix:** Added `type?: string` to `CanonicalReference` and updated `FindingsInspector.tsx` to display `ref.type || ref.reference_type || 'reference'`.

3. **Minor legacy note (not changed in Phase 8):**
   - `backend/src/schemas/audit_api.rs:84-86` hardcodes `email_delivered: false`, `github_issues_raised: false`, `github_pr_created: false` in `From<AuditJob> for JobResponse`. Real delivery state is exposed separately via `GET /audit/job/:job_id/executions` (`audit_deliveries`).

---

## Exact Command Outputs

### Check 1 — Stub / Mock / Ignore Hunt
```text
=== STUB / TODO / MOCK / IGNORE HUNT (backend/src) ===
NONE
=== #[ignore] IN backend/tests & backend/src ===
backend/tests/llm_provider.rs:833:#[ignore = "requires a real provider; set FIRECROW_LLM_LIVE=1 and run with --ignored"]
backend/tests/semgrep_integration.rs:866,939,977:#[ignore]
backend/tests/scan_pipeline.rs:450:#[ignore]
backend/tests/docker_host_live.rs:42:#[ignore]
backend/tests/gitleaks_integration.rs:322:#[ignore]
backend/tests/osv_integration.rs:861,919,969,988,1001:#[ignore]
=== .skip( IN frontend/tests & frontend/src ===
NONE
```

- `evidence_normalizer.rs`: SHA-256 `stable_fingerprint()` (`fc-fp-v1:<hex>`), `normalized_context_hash()`, `is_test_or_fixture_path()`, `shannon_entropy()`, `has_known_secret_prefix()` covering 14 real provider prefixes.
- `attack_graph.rs`: Real graph builder producing 6 node kinds (`EntryPoint`, `File`, `Package`, `Secret`, `Finding`, `CweClass`), 6 edge kinds (`DependsOnDirect`, `DependsOnTransitive`, `CoLocatedInFile`, `ExposedSecretInConfig`, `ReachableImport`, `SharesCweClass`), bounded production import reachability (`MAX_SCAN_FILES = 500`, `MAX_SCAN_FILE_BYTES = 512 KiB`), and 4 deterministic chain builders.
- `remediation_planner.rs`: Deterministically prioritized actions for `osv` (exact `fixed_versions` upgrade steps), `gitleaks` (provider-specific revocation checklists for AWS, GitHub, GCP, Stripe, Slack, OpenAI, PKI/SSH), and CWE-specific SAST fixes.

### Check 2 & 3 — Live Zero-LLM Scan, Fresh DB, Symlink, SSRF & Env Isolation
Command:
```bash
DATABASE_URL="postgres://firecrow:firecrow@127.0.0.1:55442/firecrow" \
  cargo test --manifest-path backend/Cargo.toml --locked --test phase8_adversarial -- --test-threads=1 --nocapture
```
Output:
```text
running 3 tests
test adversarial_ssrf_targets_and_subprocess_env_isolation ... SSRF & ENV ISOLATION OK
ok
test adversarial_symlink_to_etc_passwd_is_rejected_by_extract_tarball ... SYMLINK REJECTION OK: Internal("repository archive contains a link entry; refusing to extract")
ok
test zero_llm_live_scan_persists_stable_fingerprints_and_valid_sarif ... LIVE ZERO-LLM SCAN OK: findings=6 (gitleaks=1, osv=5) fingerprints_stable=true unique_ids=6
ATTACK GRAPH OK: nodes=15 edges=19 chains=1
POSTGRES PERSIST OK: finding_count=6 leaked_raw_secrets=0 ai_narratives=0
ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.30s
```

Fresh PostgreSQL 16 migration bootstrap:
```text
Applied all 4 migrations cleanly.
30 tables, 12 triggers, 26 fks
```

Real `firecrow_cli` SARIF 2.1.0 export & `--fail-on high` exit-code policy:
```text
CLI_EXIT=1
SARIF version= 2.1.0 results= 4
STDERR:
policy failure: 3 finding(s) at or above severity 'high'
```

Real `osv-scanner` v2.7.0 live CVE detection check:
```text
OSV PyPI vulns=48 sample=['PYSEC-2020-96', 'PYSEC-2021-142', 'GHSA-6757-jp84-gxfx', 'GHSA-8q59-q68h-6hv4', 'PYSEC-2018-28']
OSV npm vulns=5 sample=['GHSA-29mw-wpgm-hmr9', 'GHSA-35jh-r3h4-6jhm', 'GHSA-p6mc-m468-83gw', 'GHSA-r5fr-rjxr-66jc', 'GHSA-xxjr-mmjv-4gpg']
```

Host `env_clear()` verification in source:
- `backend/src/services/native_exec.rs:382` — `.env_clear()`, re-adds only `native_env()` (`HOME`/`TMPDIR` for semgrep, `scanner.env` proxy vars for osv, empty for gitleaks).
- `backend/src/services/sandbox.rs:854,1100,1264` — `.env_clear()`, re-adds only minimal `PATH` / validated `DOCKER_HOST` TLS settings.

### Check 4 — Frontend–Backend Route Parity & Post-Fix Verification
```text
=== FRONTEND -> BACKEND PARITY CHECK ===
  PASS  24/24 routes in frontend/src/api/routes.ts + LoginContainer.tsx (/auth/github)
  Total mismatches: 0
=== DEAD PHASE 1 ROUTE HUNT (backend/src & frontend/src/api) ===
  0 matches for leaderboard, routes_chat, /chat, /push, routes_pam, /pam, routes_sso, /sso, routes_iam, /iam, dodo, telegram
```

Post-fix frontend build & unit tests:
```text
npm run build: ✓ built in 393ms (index.js 125.49 kB / gzip 35.54 kB; index.css 117.50 kB / gzip 21.70 kB)
npm test: ℹ tests 229, ℹ suites 72, ℹ pass 229, ℹ fail 0, ℹ skipped 0
```

Rust format check & cleanup:
- `cargo fmt --manifest-path backend/Cargo.toml --check`: **PASS**
- Disposable container `fc-phase8-pg`: **removed** (`docker rm -f fc-phase8-pg`)

---

## Remaining Limitations (Unchanged & Honestly Reported)
- `semgrep` CLI binary is not installed locally (and no Docker scanner images are pre-pulled on this host), so the live Phase 8 scan exercised real `gitleaks` + real `osv-scanner` v2.7.0 + real PostgreSQL 16. Full Semgrep container execution runs in CI/production Docker environments.
- Dependency advisories documented in `V1_READINESS_REPORT.md` (`cargo audit`: 29 backend / 3 authz; `npm audit`: 6 frontend including `vite`) remain for a dedicated lockfile-refresh PR.
- Legacy `JobResponse` boolean fields (`email_delivered`, `github_issues_raised`, `github_pr_created`) remain fixed `false` in `From<AuditJob>`.
- All edits across Phases 0–8 remain uncommitted locally on `main`.
