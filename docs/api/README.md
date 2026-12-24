# API Reference (`/api/v1`)

Matches the live Axum route table in `backend/src/app.rs`, `backend/src/api/auth/mod.rs`, and `backend/src/api/audit/mod.rs`.

## Conventions
- **Local base URL:** `http://localhost:8000/api/v1` (root liveness probe at `GET /health`).
- **Authentication:** `HttpOnly`, `Secure`, `SameSite` cookies (`fc_access_token`, `fc_access_token_refresh`). No tokens are returned in JSON bodies or stored in web storage.
- **CSRF:** Mutating cookie-authenticated requests (`POST`, `PUT`, `PATCH`, `DELETE`) require an allowlisted `Origin` header.
- **Authorization:** Every job- and execution-scoped endpoint gates on `require_owned_job()` (`404 Not Found` for both nonexistent and foreign jobs).

## Health Probes
| Method | Endpoint | Auth | Notes |
| :--- | :--- | :---: | :--- |
| `GET` | `/health` | No | Process health probe |
| `GET` | `/api/v1/health/live` | No | Liveness probe |
| `GET` | `/api/v1/health/ready` | No | Database readiness probe (`SELECT 1`) |
| `GET` | `/api/v1/health/deep` | No | Subsystem check (DB, storage, scanner availability) |

## Auth & Session (`/api/v1/auth`)
| Method | Endpoint | Auth | Notes |
| :--- | :--- | :---: | :--- |
| `POST` | `/auth/register` | No | Create account (rate limited 5/min) |
| `POST` | `/auth/login` | No | Returns identity metadata + sets cookies, or `{"status":"mfa_required","mfa_token":"..."}` |
| `POST` | `/auth/login/mfa` | No | Redeem single-use MFA challenge with TOTP or recovery code |
| `POST` | `/auth/exchange` | No | Exchange single-use GitHub OAuth code |
| `POST` | `/auth/refresh` | Cookie | Rotate refresh token family |
| `POST` | `/auth/logout` | Yes | Revoke session token family |
| `GET` | `/auth/me` | Yes | Authenticated profile (30/min bucket) |
| `GET` | `/auth/session` | Yes | Session validity check |
| `GET` | `/auth/activities` | Yes | Recent account activity events |
| `GET` | `/auth/github` / `/auth/github/callback` | No | GitHub OAuth flow |
| `POST` | `/auth/account/deletion-request` | Yes | Schedule grace-period account deletion |
| `POST` | `/auth/account/deletion-cancel` | Yes | Cancel pending deletion via token |

## Audits, Reports, Graph & Delivery (`/api/v1/audit`)
| Method | Endpoint | Auth | Notes |
| :--- | :--- | :---: | :--- |
| `POST` | `/audit/submit` | Yes | Queue audit (`repo_url`, optional `repo_branch`, `commit_sha`) |
| `GET` | `/audit/jobs` | Yes | List owned jobs ordered by `created_at DESC` |
| `GET` | `/audit/job/:job_id` | Yes | Job detail + latest execution findings + `canonical_json` |
| `DELETE` | `/audit/job/:job_id` | Yes | Request cancellation for `queued`/`running` job |
| `POST` | `/audit/job/:job_id/retry` | Yes | Re-queue terminal non-completed job as attempt N+1 |
| `GET` | `/audit/job/:job_id/phases` | Yes | Phase ledger rows |
| `GET` | `/audit/job/:job_id/executions` | Yes | Attempt history with finding count & report/narrative/delivery flags |
| `GET` | `/audit/job/:job_id/report?format=sarif\|json\|markdown\|html` | Yes | Latest finalized report (`markdown` default) |
| `GET` | `/audit/job/:job_id/execution/:execution_id/report?format=sarif\|json\|markdown\|html` | Yes | Execution-scoped report (`application/sarif+json` for `sarif`) |
| `GET` | `/audit/job/:job_id/execution/:execution_id/graph` | Yes | Deterministic cross-scanner `AttackGraph` JSON (`nodes`, `edges`, chains) |
| `GET` | `/audit/job/:job_id/execution/:execution_id/narrative` | Yes | Fetch stored grounded AI narrative (`404` if absent) |
| `POST` | `/audit/job/:job_id/execution/:execution_id/narrative` | Yes | Generate grounded AI narrative (`503` when `AI_ENRICHMENT_ENABLED=false`) |
| `POST` | `/audit/job/:job_id/execution/:execution_id/email` | Yes | Email finalized report to account email (`501` if mail unconfigured) |
| `GET` | `/sse/job/:job_id` | Yes | Live SSE stream (`update`, `done`, `error` events) |

## Quick Curl Examples
```bash
# Submit an audit (requires valid cookie jar + allowlisted Origin)
curl -X POST http://localhost:8000/api/v1/audit/submit \
  -b cookies.txt -H "Origin: http://localhost:3000" \
  -H "Content-Type: application/json" \
  -d '{"repo_url":"https://github.com/org/repo","repo_branch":"main"}'

# Download SARIF 2.1.0 for an execution
curl -b cookies.txt \
  "http://localhost:8000/api/v1/audit/job/<job_id>/execution/<exec_id>/report?format=sarif" \
  -o firecrow.sarif
```
