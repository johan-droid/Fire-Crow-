# FireCrow v1 Readiness Report

Generated at completion of **Phase 7 (End-to-End Verification, CI Hardening & V1 Release Gate)** on branch `main` (uncommitted working tree against base commit `a0998fa`).

---

## 1. Before / After Transformation Metrics

| Metric | Before (Phase 0 Audit) | After (Phase 7 v1) | Delta |
| :--- | ---: | ---: | ---: |
| Working-tree diff | — | `155 files changed` | **+3,891 / −21,545 LOC** (−17,654 net LOC) |
| `backend/src/agents/scanner.rs` | 85 KB (2,319 L monolith) | 3-line facade → `backend/src/scanners/{mod,gitleaks,osv,semgrep,runner}.rs` | Modular `ScannerAdapter` trait |
| Semgrep SAST rules (`firecrow-sast.yml`) | 10 rules (Python only) | **22 rules** across 7 languages (`rust`, `ts`, `js`, `python`, `go`, `dockerfile`, `yaml`) | **+12 rules / +6 languages** |
| `routes_auth.rs` | 63.6 KB monolith | 6 files under `api/auth/` (largest `oauth.rs`: **14,650 B**) | Every handler ≤ 15 KB |
| `routes_audit.rs` | 43.8 KB monolith | 5 files under `api/audit/` (largest `status.rs`: **11,629 B**) | Centralized `require_owned_job()` IDOR gate |
| `orchestrator/mod.rs` | 53.1 KB monolith | **269 B (13 L)** wiring + `{state_machine,scoring,pipeline}.rs` | Fixed `H-9` discarded claim |
| SQL migrations (`backend/migrations/`) | 32 churn patches, 40 tables, 37 FKs (duplicate/conflicting `C-1`) | **4 clean baselines**, 30 active tables, 26 canonical FKs, 12 triggers, 43 indexes | **−28 migration files, −10 dead tables, −11 dup/dead FKs** |
| `frontend/src/App.tsx` | **2,650 L (130.2 KB)** | **144 L (7.2 KB)** | **−94.6% LOC** |
| Frontend CSS total | **216,463 B** (6 fragmented files, 271 dead classes in `index.css`) | **168,590 B** (unified `styles/tokens.css` + `styles/security-views.css`; gzip **21.70 kB**) | **−47,873 B (−22.1%)** |
| Frontend logo (`fire-crow-logo.*`) | 719 KB PNG | 25.5 KB WebP | **−96.5%** |

---

## 2. Verified Test Matrix Results (Executed Locally)

All DB-backed tests executed against a live disposable `postgres:16-alpine` container (`--test-threads=1`).

| Component / Gate | Command / Scope | Result |
| :--- | :--- | :--- |
| Backend format | `cargo fmt --manifest-path backend/Cargo.toml --check` | **PASS** |
| Backend Clippy | `cargo clippy --manifest-path backend/Cargo.toml --locked --lib --bins -- -D warnings` | **PASS (0 warnings)** |
| Backend unit & bin tests | `cargo test --lib --bins --locked` (`lib`: 64, `main`: 64, `egress_proxy`: 19, `firecrow_cli`: 0) | **147 passed, 0 failed, 0 ignored** |
| Backend integration suites | 28 CI suites (see list below) | **448 passed, 0 failed, 2 ignored** |
| **Backend total** | | **595 passed, 0 failed, 2 ignored** |
| `docker-authz-plugin` format | `cargo fmt --manifest-path docker-authz-plugin/Cargo.toml --check` | **PASS** |
| `docker-authz-plugin` Clippy | `cargo clippy --manifest-path docker-authz-plugin/Cargo.toml --locked --all-targets -- -D warnings` | **PASS (0 warnings)** |
| `docker-authz-plugin` tests | `cargo test --manifest-path docker-authz-plugin/Cargo.toml --locked` | **43 passed, 0 failed** |
| Frontend lint | `cd frontend && npm run lint` (`oxlint`, 72 files) | **0 errors, 10 warnings** |
| Frontend build | `cd frontend && npm run build` (`tsc -b && vite build`) | **PASS (313ms; JS 126 kB / gzip 35.7 kB; CSS 117.5 kB / gzip 21.7 kB)** |
| Frontend unit tests | `cd frontend && npm test` (72 suites) | **229 passed, 0 failed, 0 skipped** |
| Compose validation | `docker compose config -q` | **PASS** (warn: obsolete `version` attribute) |
| Real `gitleaks` binary smoke | `gitleaks detect --no-git` on clean vs. planted PAT | **PASS (`clean=0`, `vuln=1`, `rules=['github-pat']`)** |
| **Grand Total Tests Passed** | | **867 passed, 0 failed, 2 ignored** |

### Backend Integration Suite Breakdown (28 Suites)
`ai_narrative` (52), `ai_narrative_generation` (18), `ai_narrative_persistence` (31), `atomic_audit_commit` (38), `audit_authorization_idor` (1), `audit_lifecycle` (11), `canonical_audit` (23), `config_security` (31), `db_lifecycle_guard` (4), `docker_host_boundary` (15), `kill_recovery` (4), `leftover_remedies` (4), `llm_provider` (17, 1 ignored), `osv_egress_enforcement` (8), `osv_egress_policy` (14), `phase3_engine` (6), `phase7_e2e_matrix` (4), `platform_authorization` (3), `repo_fetch` (17), `repo_fetch_bounds` (10), `report` (33), `sandbox_hardening` (15), `scan_contract` (19), `scan_pipeline` (19, 1 ignored), `schema_reconciliation` (4), `security_regressions` (27), `session_revocation` (8), `startup_and_migrations` (12).

### Phase 7 E2E Scenarios (`backend/tests/phase7_e2e_matrix.rs`)
1. **Clean repo (`clean.json`)**: 0 findings, `SuccessClean`, complete coverage, valid SARIF 2.1.0 with empty `results`, empty attack graph & remediation plan, zero LLM calls.
2. **Multi-vulnerability repo (`mixed-all-scanners.json`)**: `semgrep` + `gitleaks` + `osv` findings verified, deterministic IDs/provenance, 1:1 valid SARIF 2.1.0 results, real cross-scanner graph nodes & edges, actionable remediation plan, zero LLM calls.
3. **Partial timeout (`mixed-audit.json` + `Timeout { limit_secs: 120 }`)**: `CoverageState::Timeout`, `complete == false`, `security_score == None`, report explicitly discloses timeout/incomplete coverage (never reports clean).
4. **Adversarial SSRF & URL checks**: blocks RFC1918, loopback, link-local, metadata `169.254.169.254`, IPv6 loopback/ULA/link-local, and non-HTTPS / non-GitHub / traversal repository URLs.

---

## 3. Security Controls Verified
- **Execution boundary:** Container mode default; `SCANNER_EXECUTION_MODE=native` refused in `APP_ENV=production` or Render and gated behind explicit dev opt-in (`config.rs`).
- **Docker authz plugin:** Rejects non-string/oversized tmpfs, enforces `noexec,nosuid,nodev`, denies host sockets/privileged/extra mounts, binds `osv-scanner` → `scanners-internal` and others → `none`.
- **Egress policy:** Exact hostname allowlist (`api.osv.dev`, `osv.dev`), port `443` only (port `53` blocked), full IPv4/IPv6 special-use CIDR blocking.
- **Repository intake:** HTTPS tarball streaming (no `git` CLI), `redirect::Policy::none()`, strict byte/file/size caps, PAX framing fix, `O_NOFOLLOW` regular file guards.
- **Database integrity:** Single-FK resolution (`C-1`), 12 active PL/pgSQL lifecycle/immutability triggers, atomic audit commit, `require_owned_job()` IDOR gate.
- **Zero-LLM guarantee:** `AI_ENRICHMENT_ENABLED=false` default; outbound prompt redaction (`redaction.rs`); post-generation grounding validator (`schemas/ai_narrative.rs`); `POST .../narrative` returns `503` when disabled.
- **Frontend security:** HttpOnly cookie auth, explicit `401`-only sign-out (`useSession.ts`), `isSafeExternalUrl` link guard, CSP without `'unsafe-inline'` in `script-src`, zero mock findings in the console bundle.

---

## 4. Honest Open Findings & V2 Roadmap Items
1. **Dependency audit findings (not upgraded in v1 scope to preserve lockfile stability):**
   - `backend/Cargo.lock`: `cargo audit` reported **29 advisories** / 7 allowed warnings (including yanked `serde`/`serde_core`/`serde_derive` `1.0.229`, `RUSTSEC-2026-0486` in `xattr 1.1.5`, and `pin-project-lite 0.2.17`).
   - `docker-authz-plugin/Cargo.lock`: `cargo audit` reported **3 advisories** (yanked `serde`/`serde_core`/`serde_derive` `1.0.229`).
   - `frontend/package-lock.json`: `npm audit` reported **6 vulnerabilities** (1 moderate, 4 high, 1 critical — `vite 8.0.0–8.1.6` dev server & `source-map-js`).
   - *Action for v1.0.1 / v2:* bump `vite`, `source-map-js`, and refresh Rust lockfiles (`cargo update`) in a dedicated dependency-upgrade PR.
2. **Host tool availability:** `semgrep` CLI binary is not installed in this local dev environment (`gitleaks` and `osv-scanner` are installed). Full Semgrep container E2E runs in Docker/CI when pinned images are pulled.
3. **Test-file Clippy lints:** `cargo clippy --all-targets -- -D warnings` surfaced minor style lints in pre-existing integration tests (e.g., `single_element_loop` in `docker_host_boundary.rs`); `--lib --bins` passes cleanly and CI gates on `--lib --bins`.
4. **Legacy deleted-feature test files:** `backend/tests/iam_authorization.rs` and `backend/tests/schema_entities.rs` still reference tables deleted in the Phase 5 v1 squash (`iam_policies`, `sso_providers`, `pam_audit`); delete or archive them in a follow-up cleanup.
5. **Marketing landing-page specimen data:** `frontend/src/landing/data/landingData.ts` retains static `SAMPLE_FINDINGS` strictly for the public landing page specimen ledger (`Ledger.tsx`); the authenticated audit console contains zero mock findings.
6. **Frontend `oxlint` warnings:** 0 errors, 10 warnings (e.g., `exhaustive-deps` on `onNotify` in `AuditInspectorModal.tsx`).
7. **Uncommitted working tree:** All Phase 0–7 edits remain local on `main`; no commits, tags, pushes, or deployments have been performed.

### V2 Roadmap
- Dependency refresh PR clearing all `cargo audit` and `npm audit` advisories.
- Full live Docker-in-CI execution of pinned `gitleaks`, `semgrep`, and `osv-scanner` images against a synthetic multi-language test repo.
- GitHub PR check-run / SARIF upload Action wrapping `firecrow_cli`.
- Interactive visual graph canvas on top of the existing deterministic `AttackGraph` JSON endpoint.
- Clean up the obsolete `version` key in `docker-compose.yml` and remove dead legacy test files (`iam_authorization.rs`, `schema_entities.rs`).
