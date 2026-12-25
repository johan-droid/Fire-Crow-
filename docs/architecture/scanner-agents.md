# Scanner Agents, Durable Execution, Progress, and Repository Authorization

This document describes the four scanner agents, their durable execution
records, the backend-owned progress model, the SSE event contract, and the
GitHub App repository-authorization flow.

## 1. Four scanner agents

All four agents implement the existing `ScannerAdapter` contract
(`backend/src/scanners/`) and are scheduled by the unified dispatcher in
`backend/src/scanners/agent.rs`. The old sequential calls in the pipeline are
replaced by `run_scan_agents`, which runs the agents concurrently with a bounded
semaphore (`SCANNER_MAX_CONCURRENCY`, default 2, clamped 1..=4).

| Agent | Implementation | Requirements | Notes |
|---|---|---|---|
| `gitleaks` | `scanners/gitleaks.rs` + real Gitleaks binary/container | Binary in native mode, or Docker + pinned image in container mode | Real report JSON parsed; raw secrets are redacted from persisted evidence |
| `osv` | `scanners/osv.rs` + real OSV-Scanner binary/container | Binary/container **and** validated `OSV_EGRESS_PROXY` | Not applicable when the snapshot has no supported manifests: recorded `skipped`, not clean |
| `semgrep` | `scanners/semgrep.rs` + binary/container and pinned ruleset | Binary/container | On hosts without Semgrep it is recorded `unavailable`; coverage stays partial |
| `cicd` | `scanners/cicd.rs` + deterministic in-process rules (`firecrow-core::cicd`) | None | Always available; no subprocess or network |

A scanner is `completed` only when its real tool ran and its output was parsed
and validated. A missing binary/runtime is recorded `unavailable`, a scanner
with no applicable inputs is `skipped`, and neither is ever reported as a clean
scan.

## 2. Durable scanner execution records

Migration `20261225000001_scanner_executions_github_app.sql` adds
`scanner_executions` with:

- `id` (scanner_execution_id), `audit_execution_id`, `job_id`
- `scanner_name`, `scanner_version`, `attempt_number`, `execution_mode`
- `status` (`pending`, `queued`, `running`, `completed`, `failed`, `timed_out`,
  `cancelled`, `unavailable`, `skipped`)
- `progress_stage` (`queued`, `preparing_repository`, `checking_availability`,
  `discovering_files`, `executing_scanner`, `parsing_results`,
  `validating_findings`, `persisting_results`, `completed`)
- `started_at`, `completed_at`, `heartbeat_at`, `duration_ms`, `finding_count`
- `coverage_status` (`known`, `unknown`, `not_applicable`)
- `error_code`, `sanitized_error_message`, `execution_metadata` (JSONB)

Constraints and trigger `scanner_executions_guard()` enforce:

- one row per `(audit_execution_id, scanner_name, attempt_number)`
- legal status transitions only (for example, a terminal row is immutable)
- monotonic progress stages within an attempt
- an interrupted/failed row can never be changed back to `completed`

The reaper (`orchestrator/execution.rs`) closes rows left open by a lost worker
to `failed` with `worker_lost`, and pipeline finalization closes any still-open
rows when an audit ends early.

## 3. Truthful progress

`load_progress` and `compute_audit_progress` in `backend/src/scanners/agent.rs`
derive the only progress values the UI displays. Nothing is generated in the
frontend.

Verified stage weights per scanner:

| Stage | Weight |
|---|---|
| `queued` | 0.00 |
| `preparing_repository` | 0.05 |
| `checking_availability` | 0.10 |
| `discovering_files` | 0.15 |
| `executing_scanner` | 0.20 |
| `parsing_results` | 0.85 |
| `validating_findings` | 0.92 |
| `persisting_results` | 0.97 |
| `completed` | 1.00 |

Rules:

- While a scanner is `running` at `executing_scanner`, its percent is `null`
  and `indeterminate=true` — the external process cannot report internal
  progress. The UI shows an indeterminate bar.
- Genuinely inapplicable scanners (`skipped`) are excluded from the applicable
  denominator.
- `unavailable` and `failed` scanners count as incomplete coverage.
- Overall progress is capped at 99% until the audit reaches a validated terminal
  state; `100` appears only when terminal.
- Overall status remains separate from each scanner's status.

`GET /api/v1/audit/job/:job_id/progress` returns `AuditProgress`
(`progress_percent`, `indeterminate`, `terminal`, `audit_status`, `scanners`,
`coverage`).

## 4. SSE contract

`GET /api/v1/sse/job/:job_id` rehydrates persisted state on connect, then sends:

- `update` — phase/job updates
- scanner lifecycle events: `scanner_queued`, `scanner_started`,
  `scanner_stage_changed`, `scanner_progress_changed`, `scanner_completed`,
  `scanner_failed`, `scanner_unavailable`, `scanner_cancelled`
- `done` and `audit_completed` on terminal state

Each frame contains `job`, `phases`, `scanners`, `progress`, and `event`.
State is persisted before the event is published. A lagging subscriber
rehydrates from the database. The frontend (`useAuditStream`) listens for all
event names, updates its state from frames, and falls back to polling
(detail + phases + progress) after bounded reconnect attempts.

## 5. GitHub identity vs. repository authorization

These are deliberately separate:

1. **GitHub OAuth identity** (`/api/v1/auth/github`) requests only
   `read:user,user:email`. It proves who the user is and links their GitHub
   account. It grants no repository access.
2. **GitHub App installation** grants read-only access to explicitly selected
   repositories. Required App permissions: repository metadata (read) and
   repository contents (read). No write permissions are requested.

### Installation flow

1. Signed-in user clicks **Connect GitHub**.
2. `GET /api/v1/github/app/install?return_to=/console/repositories` requires a
   linked GitHub account, creates a 32-byte random single-use state (10 minute
   expiry) in `github_installation_states`, and redirects to
   `https://github.com/apps/{GITHUB_APP_SLUG}/installations/new?state=...`.
3. GitHub redirects to `GET /api/v1/github/app/callback`.
4. The backend consumes the state exactly once, proves the linked GitHub account
   can see the installation through GitHub's `/user/installations`, verifies the
   installation with the App JWT, stores the installation and its repositories
   (`github_installation_repositories`, keyed by immutable numeric GitHub
   repository ID), and redirects to the dashboard with a short status flag.
5. Organization installations that need administrator approval redirect with
   `github=approval_pending`. Cancellation or denial redirects with
   `github_error=...`.

No installation token, App private key, or OAuth token is returned by these
routes or stored in browser storage.

### Repository authorization before every scan

- `POST /api/v1/audit/submit` resolves the repository against the user's owned,
  non-suspended installations.
- If a matching authorized repository exists, the backend re-verifies ownership
  and live membership through GitHub immediately before creating the job, then
  stores `github_installation_id` and `github_repository_id` on the job.
- If no installation authorizes the repository and the App is configured, the
  backend checks visibility through GitHub: public repositories may still be
  scanned; private/unverifiable repositories are refused.
- The worker resolves a fresh short-lived installation token for installation-
  scoped jobs. If the installation is suspended/removed or token exchange fails,
  the job gets no credential and fails honestly at fetch.

### Routes

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/github/app/install` | Yes | Start GitHub App installation |
| `GET` | `/api/v1/github/app/callback` | State-bound | Complete installation and persist repos |
| `GET` | `/api/v1/github/installations` | Yes | List owned installations and status |
| `DELETE` | `/api/v1/github/installations/:id` | Yes (owner) | Disconnect installation |
| `GET` | `/api/v1/github/installations/:id/repositories` | Yes (owner) | List authorized repositories |
| `POST` | `/api/v1/github/installations/:id/verify` | Yes (owner) | Re-verify access and refresh repositories |
| `GET` | `/api/v1/github/repositories` | Yes | All currently authorized repositories |
| `POST` | `/api/v1/github/webhook` | HMAC | GitHub App webhook boundary |

Webhooks handle `installation` (`created`, `deleted`, `suspend`, `unsuspend`)
and `installation_repositories` (`added`, `removed`). Removed repositories are
immediately marked unauthorized; deleted installations cascade away; suspended
installations stop new scans and disappear from authorized repository listings.

### Required GitHub App setup (manual, by the repository owner)

1. Create a GitHub App in GitHub **Settings → Developer settings → GitHub Apps**.
2. Set the App slug in `GITHUB_APP_SLUG` (the slug is the last path segment of
   `https://github.com/apps/<slug>`).
3. Set the installation callback/redirect URL to
   `https://<backend-host>/api/v1/github/app/callback`.
4. Set permissions: **Repository metadata: Read**, **Repository contents: Read**.
   Subscribe to events: **Installation**, **Installation repositories** (and the
   push/pull request events used by PR audits if desired).
5. Generate a private key, set `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, and
   `GITHUB_APP_WEBHOOK_SECRET` in backend deployment secrets. Never commit the
   key.
6. Keep the existing GitHub OAuth App (for identity login) separate from the
   GitHub App.

Live installation/token/repository verification against real GitHub requires
these credentials and a public callback URL; it cannot be verified without them.

## 6. Deployment limitations (free tier, honest)

- **Render Free** has no Docker daemon. The startup gate refuses native mode
  when `RENDER` or `APP_ENV=production` is set, because native mode is not a
  container-grade isolation boundary. Therefore, as configured today, Render
  Free starts the API/auth/dashboard but cannot execute scanners; the job ends
  as engine-unavailable/partial rather than clean. A Docker-capable host with
  the documented authz plugin/proxy is required for container mode.
- **Local development native mode** runs real Gitleaks, OSV-Scanner (when
  `OSV_EGRESS_PROXY` is set and network is available), Semgrep (only if the
  binary is installed), and native CI/CD. When Semgrep is absent the row is
  `unavailable` and coverage is partial.
- Native mode on this host has been executed with real Gitleaks and real CI/CD
  rules; OSV network queries and Semgrep require binaries/network not present
  here and are reported honestly as unavailable/failed/skipped.
- The frontend UI for scanner progress and GitHub connection was not visually
  inspected in a browser in this environment; it passes build, lint, and unit
  tests only.
