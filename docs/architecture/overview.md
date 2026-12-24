# System Architecture & Technical Overview (v1)

This document reflects the live v1 architecture of **FireCrow** after Phases 0–6 hardening and decomposition.

## 1. Module Boundaries

### Backend (`backend/src/`)
- **`api/auth/`**: thin HTTP handlers (`mod.rs`, `oauth.rs`, `session.rs`, `exchange.rs`, `mfa.rs`, `register.rs`), all ≤ 15 KB.
- **`api/audit/`**: thin HTTP handlers (`mod.rs`, `submit.rs`, `status.rs`, `report.rs`, `export.rs`) sharing a single `require_owned_job()` IDOR gate.
- **`orchestrator/`**: `mod.rs` wiring + `state_machine.rs`, `scoring.rs`, `pipeline.rs`, `execution.rs`, `canonical_audit.rs`, `delivery.rs`, `ai_narrative.rs`.
- **`scanners/`**: trait-based `ScannerAdapter` engine (`mod.rs`, `gitleaks.rs`, `osv.rs`, `semgrep.rs`, `runner.rs`) with bounded concurrency and fail-closed parsing.
- **`services/`**:
  - Isolation & intake: `sandbox.rs`, `native_exec.rs` (local dev only; refused in production/Render), `egress_policy.rs`, and `agents/fetch.rs`.
  - Deterministic intelligence: `evidence_normalizer.rs`, `attack_graph.rs`, `remediation_planner.rs`, `reporter.rs` (JSON, Markdown, HTML, SARIF 2.1.0).
  - Security & redaction: `redaction.rs`, `auth.rs`, `security_log.rs`, `turnstile.rs`.
  - Optional AI: `llm.rs`, `llm_provider.rs`, `narrative.rs` (gated by `AI_ENRICHMENT_ENABLED=false`).
- **`config.rs`**: typed accessor views (`ServerConfig`, `DatabaseConfig`, `AuthConfig`, `ScannerConfig`, `AiConfig`) backed by fail-closed env validation.
- **`bin/firecrow_cli.rs`**: deterministic CI export and baseline-diff CLI (`sarif`, `json`, `remediation`, `--fail-on`).
- **`bin/egress_proxy.rs`**: allowlist-only HTTPS proxy for OSV lookups (`api.osv.dev:443`, `osv.dev:443`).

### Docker Authorization Plugin (`docker-authz-plugin/`)
- Enforces non-root execution, read-only repo mounts, tmpfs size/option allowlists (`noexec,nosuid,nodev`), no privileged flags/host sockets, and image-bound `NetworkMode` (`osv-scanner` → `scanners-internal`, others → `none`).

### Frontend (`frontend/src/`)
- **`App.tsx`** (144 LOC): routing, providers, and layout shell.
- **`hooks/`**: `useSession.ts`, `useAuditStream.ts`, `useAuditReport.ts`.
- **`features/`**:
  - `auth/`: `LandingPage`, `LoginPage`, `LoginContainer`, account deletion flows.
  - `layout/`: `ConsoleShell`, `ToastStack`.
  - `overview/`, `repos/`, `audits/`, `findings/`, `settings/`.
  - High-signal engineering views: `ExecutionTimeline`, `FindingsInspector`, `AttackGraphView`, `ReportExportBar`, `AiSummaryPanel` (collapsed/optional).
- **`styles/`**: unified Obsidian Sentinel tokens (`tokens.css`) + scoped security view styles (`security-views.css`).

## 2. Deterministic Audit Lifecycle

```mermaid
flowchart LR
  Submit["POST /api/v1/audit/submit"] --> Intake["fetch.rs (HTTPS tarball, SSRF + bounds)"]
  Intake --> Scanners["scanners/runner.rs (gitleaks, semgrep, osv)"]
  Scanners --> Norm["evidence_normalizer.rs + canonical_audit.rs"]
  Norm --> DB["PostgreSQL 16 (atomic commit + 12 triggers)"]
  DB --> Graph["attack_graph.rs"]
  DB --> Export["reporter.rs (SARIF 2.1.0 / JSON / MD / HTML)"]
  DB -. "opt-in only (AI_ENRICHMENT_ENABLED=true)" .-> AI["Redacted + Grounded AI Narrative"]
```

State transitions on `audit_jobs` and immutability of finalized `audit_executions`, `findings`, `audit_reports`, `ai_narratives`, and sent `audit_deliveries` are enforced inside PostgreSQL 16 by 12 PL/pgSQL triggers (`backend/migrations/20261224000004_lifecycle_constraints_indexes.sql`).

## 3. Database Schema (Squashed v1 Baseline)
- `20261224000001_core_auth_tenants.sql` — 17 auth/tenant/MFA/lifecycle tables.
- `20261224000002_audits_findings_graph.sql` — 10 audit/execution/findings/report/narrative/graph tables.
- `20261224000003_github_webhooks_delivery.sql` — 3 GitHub App, webhook, and delivery tables.
- `20261224000004_lifecycle_constraints_indexes.sql` — 26 canonical FKs, 12 triggers, 43 indexes.
