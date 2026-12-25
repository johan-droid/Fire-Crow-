# FireCrow

Deterministic repository security auditing engine built in Rust (Axum 0.7), PostgreSQL 16, and React 19 + TypeScript.

FireCrow runs four independently managed scanner agents — **Gitleaks** (secrets), **OSV-Scanner** (dependencies), **Semgrep** (SAST), and a native **CI/CD configuration scanner** — against immutable, stream-bounded GitHub repository snapshots, normalizes findings into a versioned **Canonical Audit v1** contract, builds a deterministic cross-scanner **attack/correlation graph**, and exports **SARIF 2.1.0**, canonical **JSON**, **Markdown**, and **HTML** reports. Each scanner has a durable execution record and truthful progress; an unavailable or failed scanner produces partial coverage, never a clean result.

> **Core invariant:** Zero LLM calls are required for detection, severity, scoring, correlation, remediation planning, or SARIF export. `AI_ENRICHMENT_ENABLED` defaults to `false`. When a scanner fails or times out, coverage is recorded as incomplete — never reported as clean.

---

## Architecture

```text
GitHub tarball (HTTPS, stream-bounded, no git CLI)
  -> Ephemeral sandbox (container mode + docker-authz-plugin + egress proxy)
  -> Four scanner agents (backend/src/scanners/agent.rs): gitleaks, osv, semgrep, cicd
     (bounded concurrency, durable scanner_executions rows, real tool execution only)
  -> Canonical Audit v1 + deterministic fingerprinting (evidence_normalizer.rs)
  -> Cross-scanner attack graph (attack_graph.rs) + remediation planner
  -> Immutable PostgreSQL 16 ledger (5 baseline migrations, 12 triggers)
  -> Exports: SARIF 2.1.0 | JSON | Markdown | HTML | optional grounded AI narrative
  -> Standalone CLI (`firecrow scan|fix|init`), GitHub Action, and diff-aware PR check runs
```

### Key Components
- **Scanner Engine** (`backend/src/scanners/`): `ScannerAdapter` trait plus the agent lifecycle layer (`agent.rs`) with bounded concurrency (`SCANNER_MAX_CONCURRENCY`), durable per-scanner execution rows, per-scanner timeouts, truthful progress, and fail-closed parsing (`gitleaks.rs`, `osv.rs`, `semgrep.rs`, `cicd.rs`, `runner.rs`).
- **GitHub Repository Authorization** (`backend/src/api/routes_github_app.rs`, `backend/src/services/github_app.rs`): GitHub OAuth login only identifies the user (`read:user,user:email`); a separate GitHub App installation grants read-only access to explicitly selected repositories, with server-side verification immediately before every scan.
- **Semgrep Ruleset** (`backend/scanners/semgrep/firecrow-sast.yml`): 22 deterministic rules across 7 languages (`rust`, `typescript`, `javascript`, `python`, `go`, `dockerfile`, `yaml`).
- **Analysis & Intelligence** (`backend/src/services/`):
  - `evidence_normalizer.rs` — stable fingerprints, deterministic severity/confidence rubrics.
  - `attack_graph.rs` — nodes (`entry_point`, `file`, `package`, `secret`, `finding`, `cwe_class`) and verified edges (`depends_on_direct`, `depends_on_transitive`, `co_located_in_file`, `exposed_secret_in_config`, `reachable_import`, `shares_cwe_class`).
  - `remediation_planner.rs` — exact upgrade ranges, secret rotation steps, CWE fix guidance.
  - `reporter.rs` — canonical JSON, Markdown, sandboxed HTML, and **SARIF 2.1.0**.
- **CLI / CI Binary** (`backend/src/bin/firecrow_cli.rs`): deterministic JSON/SARIF/remediation export with `--baseline` diffing and `--fail-on` exit-code policy.
- **Execution Isolation** (`backend/src/services/sandbox.rs`, `docker-authz-plugin/src/lib.rs`, `backend/src/bin/egress_proxy.rs`, `backend/src/services/egress_policy.rs`): non-root containers, `--cap-drop=ALL`, read-only repo mount, tmpfs bounds, deny-by-default egress (`api.osv.dev:443` / `osv.dev:443` only for OSV). `SCANNER_EXECUTION_MODE=native` is strictly blocked in production/Render.
- **Database** (`backend/migrations/`): 5 single-pass baseline SQL migrations, 30 active tables, 26 canonical foreign keys, 12 PL/pgSQL lifecycle & immutability triggers, and hot-path indexes on `audit_jobs` and `findings`. GitHub App PR audits persist changed-file context and report only in-diff findings.
- **Optional AI Layer** (`AI_ENRICHMENT_ENABLED=false` by default): redacted outbound prompts (`redaction.rs`), post-generation grounding validator (`schemas/ai_narrative.rs`), and read-only execution-scoped route.
- **Frontend Console** (`frontend/src/`): React 19 + TypeScript + Vite 8.1 SPA decomposed into `features/{auth,overview,repos,audits,findings,settings,layout}` and hooks (`useSession`, `useAuditStream`, `useAuditReport`) with unified Obsidian Sentinel design tokens (`src/styles/tokens.css`). `App.tsx` is 144 LOC.

---

## Quick Start (Local Development)

### Prerequisites
- Rust 1.85+ (`cargo`, `rustfmt`, `clippy`)
- Node.js 22+ (`npm`)
- Docker Engine 24+ (for PostgreSQL 16 and container sandbox mode)

### Run with `./scripts/dev.sh`
```bash
./scripts/dev.sh check
./scripts/dev.sh setup
./scripts/dev.sh start
```
- Frontend: `http://localhost:3000`
- Backend API: `http://localhost:8000/api/v1`
- Health: `http://localhost:8000/health`

### Manual Verification
```bash
# Backend
cd backend
cp .env.example .env.local
# Populate SECRET_KEY, ENCRYPTION_KEY (distinct >=32 chars), and DATABASE_URL
cargo run

# Frontend
cd frontend
npm ci
npm run lint
npm run build
npm test
```

### Standalone CLI
```bash
cargo build --release -p firecrow-cli
target/release/firecrow scan . --format sarif --fail-on high > firecrow.sarif
target/release/firecrow scan . --format json --write-baseline baseline.json
target/release/firecrow fix . --dry-run                 # deterministic fix proposals
target/release/firecrow fix . --apply                   # apply, re-scan, roll back on regression
target/release/firecrow init                            # write starter .firecrow.toml
```
`fix` is dry-run by default; `--apply` writes deterministic transforms, re-scans to confirm the
target finding resolved with no new findings, and rolls back (exit 1) otherwise.

### GitHub Action, Release Artifacts & Container
Tagging `v*` runs `.github/workflows/release.yml`, which cross-compiles the CLI for
Linux/macOS/Windows, uploads `firecrow-<target>.tar.gz` (`.zip` on Windows) with
`firecrow-<target>.sha256` checksums to the GitHub Release, and publishes
`ghcr.io/johan-droid/fire-crow` to GHCR.

```yaml
- uses: johan-droid/Fire-Crow-/.github/actions/firecrow-scan@v1.0.0
  with:
    path: .
    fail-on: high
    diff-base: origin/main
    autofix: dry-run        # "" | dry-run | apply
    version: latest         # release tag, latest, or "source" to build from checkout
```

```bash
docker build -f Dockerfile.cli -t firecrow .
docker run --rm -v "$PWD:/scan:ro" firecrow scan /scan --format sarif
```

### Benchmark
Real-world results across five open-source repositories (wall clock, peak RSS, false-positive
rate, reachability noise reduction) and reproduction steps: [Phase 12 Benchmark](docs/benchmarks/phase12-benchmark.md).

---

## Core API Endpoints (`/api/v1`)

| Method | Path | Auth | Purpose |
| :--- | :--- | :---: | :--- |
| `GET` | `/health`, `/api/v1/health/{live,ready,deep}` | No | Liveness, DB readiness, and subsystem probes |
| `POST` | `/api/v1/auth/register` | No | Create account |
| `POST` | `/api/v1/auth/login` | No | Password login (sets HttpOnly cookies or returns `mfa_required`) |
| `POST` | `/api/v1/auth/login/mfa` | No | Redeem TOTP/recovery code challenge |
| `POST` | `/api/v1/auth/logout` | Yes | Revoke session token family |
| `GET` | `/api/v1/auth/me` | Yes | Current user profile |
| `POST` | `/api/v1/audit/submit` | Yes | Queue a GitHub repository audit (`repo_url`, `repo_branch`, `commit_sha`) |
| `GET` | `/api/v1/audit/jobs` | Yes | List owned audit jobs |
| `GET` | `/api/v1/audit/job/:job_id` | Yes | Job detail, latest execution summary, and findings |
| `DELETE` | `/api/v1/audit/job/:job_id` | Yes | Request cancellation |
| `POST` | `/api/v1/audit/job/:job_id/retry` | Yes | Retry as a new immutable execution attempt |
| `GET` | `/api/v1/audit/job/:job_id/phases` | Yes | Phase ledger rows |
| `GET` | `/api/v1/audit/job/:job_id/progress` | Yes | Backend-owned overall and per-scanner execution progress |
| `GET` | `/api/v1/audit/job/:job_id/executions` | Yes | Execution attempt history |
| `GET` | `/api/v1/audit/job/:job_id/report?format=sarif\|json\|markdown\|html` | Yes | Latest finalized report |
| `GET` | `/api/v1/audit/job/:job_id/execution/:execution_id/report?format=...` | Yes | Execution-scoped report (`sarif`, `json`, `markdown`, `html`) |
| `GET` | `/api/v1/audit/job/:job_id/execution/:execution_id/graph` | Yes | Deterministic cross-scanner attack/correlation graph |
| `GET` / `POST` | `/api/v1/audit/job/:job_id/execution/:execution_id/narrative` | Yes | Read or generate optional AI narrative (returns 503 when disabled) |
| `POST` | `/api/v1/audit/job/:job_id/execution/:execution_id/email` | Yes | Email finalized report to account email |
| `GET` | `/api/v1/sse/job/:job_id` | Yes | Live SSE stream (`update`, `scanner_*`, `done`, `audit_completed`) with persisted-state rehydration |
| `GET` | `/api/v1/github/app/install` | Yes | Start GitHub App installation (single-use state) |
| `GET` | `/api/v1/github/app/callback` | State-bound | Verify and persist installation + authorized repositories |
| `GET` | `/api/v1/github/installations` | Yes | List owned GitHub installations and status |
| `DELETE` | `/api/v1/github/installations/:id` | Yes (owner) | Disconnect an installation |
| `GET` | `/api/v1/github/installations/:id/repositories` | Yes (owner) | List authorized repositories for an installation |
| `POST` | `/api/v1/github/installations/:id/verify` | Yes (owner) | Re-verify installation access |
| `GET` | `/api/v1/github/repositories` | Yes | All backend-verified authorized repositories |

---

## Documentation Index
- [Architecture Overview](docs/architecture/overview.md)
- [API Reference](docs/api/README.md)
- [Scanner Agents, Progress & GitHub App Authorization](docs/architecture/scanner-agents.md)
- [Environment Configuration](docs/configuration/environment.md)
- [Native Scanning & Deployment Limits](docs/deployment/native-scanning.md)
- [Threat Model](docs/security/threat-model.md)
- [Database Migrations](backend/migrations/README.md)
- [V1 Readiness Report](V1_READINESS_REPORT.md)
- [Phase 12 Real-World Benchmark](docs/benchmarks/phase12-benchmark.md)
- [Phase 0 Audit Report](docs/audit/AUDIT_REPORT.md) & [Kill List](docs/audit/KILL_LIST.md)

## License
MIT License.
