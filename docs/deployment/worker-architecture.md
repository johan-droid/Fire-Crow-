# Production Worker Architecture (Control Plane vs. Execution Plane)

This document defines the minimum viable, zero-paid-API, security-hardened
architecture for running FireCrow's scanner execution plane outside Render Free.

> **Qualification status:** Architecture and local security controls are verified
> in automated tests (`docker_host_boundary`, `sandbox_hardening`,
> `osv_egress_policy`, `scanner_terminal_immutability`). **No production worker
> host has been provisioned or verified live yet.** Do not claim live execution
> until a real job runs on the target worker host.

## 1. Why Render Free Cannot Run Scanners

- Render Free provides **512 MB RAM**, **0.1 CPU**, ephemeral disk, 15-minute
  idle sleep, and **no Docker daemon**.
- FireCrow's startup gate (`Settings::validate`) intentionally refuses
  `SCANNER_EXECUTION_MODE=native` when `RENDER` or `APP_ENV=production` is set
  because native subprocess execution lacks container filesystem/network
  namespaces.
- Do **not** weaken that gate to make Render Free scan untrusted repositories.

## 2. Separated Topology

```text
┌────────────────────────┐         HTTPS (CORS + HttpOnly cookies + CSRF)
│  Frontend (Vercel)     │─────────────────────────────────────────────────┐
│  fire-crow.vercel.app  │                                                 ▼
└────────────────────────┘                                    ┌────────────────────────┐
                                                              │  API Control Plane     │
                                                              │  (Render Free / host)  │
                                                              │  - Auth & GitHub App   │
                                                              │  - Job submission      │
                                                              │  - SSE & reports API   │
                                                              │  - No Docker socket    │
                                                              └───────────┬────────────┘
                                                                          │ TLS (`sslmode=require`)
                                                                          ▼
                                                              ┌────────────────────────┐
                                                              │  PostgreSQL (Neon /    │
                                                              │  existing DB)          │
                                                              │  - Durable job queue   │
                                                              │  - Lease & heartbeats  │
                                                              │  - scanner_executions  │
                                                              └───────────▲────────────┘
                                                                          │ TLS (`sslmode=require`)
                                                              ┌───────────┴────────────┐
                                                              │  Isolated Worker Host  │
                                                              │  (Docker-capable VM /  │
                                                              │   self-hosted Linux)   │
                                                              │  - dockerd +           │
                                                              │    docker-authz-plugin │
                                                              │  - egress_proxy (OSV)  │
                                                              │  - Pinned scanner imgs │
                                                              │  - Non-root UID 10001  │
                                                              └────────────────────────┘
```

- **Frontend:** Remains on Vercel Free (`https://fire-crow.vercel.app`).
- **API Control Plane:** Can remain on Render Free (`srv-dcmhkbei0phs738i73l0`)
  for auth, GitHub App webhooks/callbacks, job creation, SSE streaming, and
  report downloads. It never holds a Docker socket.
- **Database:** Shared PostgreSQL (`sslmode=require`) coordinates job claims,
  `audit_executions` leases/heartbeats, `scanner_executions` progress/terminal
  rows, and stale-lease recovery (`reap_abandoned_execution`).
- **Scanner Execution Plane:** A single dedicated Docker-capable Linux host
  (self-hosted machine, university/lab VM, or free-tier compute VM such as
  Oracle Cloud Always Free Ampere VM where available) running:
  1. Docker Engine with **`docker-authz-plugin`** enforcing the container
     policy (`--read-only`, `--cap-drop=ALL`, `--user=65534`, read-only repo
     mount, approved image digests, no host binds, no `--network=host`).
  2. **`egress_proxy`** allowing only OSV API destinations on HTTPS (`:443`)
     while blocking loopback, RFC1918, link-local/metadata, and IPv6 special
     ranges.
  3. The FireCrow worker process (same `firecrow-backend` binary) configured
     with `SCANNER_EXECUTION_MODE=container`, bounded concurrency, heartbeats,
     and cancellation polling.
  4. **Never** mount `/var/run/docker.sock` inside any scanner container or the
     API control plane. Only the hardened worker host's daemon boundary accepts
     requests vetted by `docker-authz-plugin`.

## 3. Security Controls Required on the Worker Host

| Control | How Enforced |
|---|---|
| No Docker socket in scanners | Scanners receive only the read-only snapshot mount |
| Daemon policy boundary | `docker-authz-plugin` registered in `/etc/docker/daemon.json` |
| Network isolation | `--network=none` for Gitleaks & Semgrep; filtered `OSV_EGRESS_PROXY` for OSV |
| Non-root execution | Worker runs as UID `10001`; scanner containers run as UID `65534` |
| Resource limits | Container memory/CPU/PID limits; `SCANNER_MAX_CONCURRENCY=1..2` |
| Durable coordination | PostgreSQL advisory locks, `audit_executions` lease tokens, heartbeats |
| Crash recovery | Reaper closes stale leases and marks open `scanner_executions` `failed`/`worker_lost` |
| Strict immutability | Migration `20261225000002_strict_scanner_execution_immutability.sql` blocks any update to terminal scanner rows |
| Cancellation | Cooperative DB `cancel_requested` check + container/process kill on cancel |
| Secret isolation | Host env vars (`DATABASE_URL`, keys, GitHub App key) never enter scanner containers |

## 4. Exact Environment Configuration (No Secret Values)

### API Control Plane (Render / web host)

```env
APP_ENV=production
FRONTEND_URL=https://fire-crow.vercel.app
CORS_ALLOWED_ORIGINS=https://fire-crow.vercel.app
BACKEND_BASE_URL=https://<your-api-host>
DATABASE_URL=postgres://<user>:<pass>@<host>/<db>?sslmode=require
SECRET_KEY=<32+ byte random secret>
JWT_SECRET=<32+ byte random secret>
GITHUB_CLIENT_ID=<oauth-app-client-id>
GITHUB_CLIENT_SECRET=<oauth-app-client-secret>
GITHUB_APP_ID=<numeric-app-id>
GITHUB_APP_SLUG=<app-slug>
GITHUB_APP_PRIVATE_KEY=<pem-private-key>
GITHUB_APP_WEBHOOK_SECRET=<random-webhook-secret>
AI_ENRICHMENT_ENABLED=false
MAX_CONCURRENT_SCANS=1
MAX_SCANS_PER_HOUR_PER_USER=5
SCANNER_TIMEOUT_SECS=60
```

### Isolated Worker Host (Docker-capable Linux host)

```env
APP_ENV=production
DATABASE_URL=postgres://<user>:<pass>@<host>/<db>?sslmode=require
SECRET_KEY=<same secret key for decrypting stored tokens>
SCANNER_EXECUTION_MODE=container
DOCKER_HOST=tcp://127.0.0.1:2375
OSV_EGRESS_PROXY=http://127.0.0.1:8088
SCANNER_MAX_CONCURRENCY=1
SCANNER_TIMEOUT_SECS=120
GITHUB_APP_ID=<numeric-app-id>
GITHUB_APP_PRIVATE_KEY=<pem-private-key>
# Optional durable object storage (set all 4 or none)
R2_ACCOUNT_ID=<account-id>
R2_ACCESS_KEY_ID=<access-key>
R2_SECRET_ACCESS_KEY=<secret-key>
R2_BUCKET=<bucket-name>
```

> **Note:** On the worker host, bind `dockerd` TCP strictly to `127.0.0.1` (or
> mutual TLS on a private host interface) **with `docker-authz-plugin` enabled**
> — never expose an unauthenticated Docker TCP socket to the public internet.

## 5. Worker Qualification Checklist (Required Before Production `GO`)

1. Provision the Docker-capable Linux host with `docker-authz-plugin` and
   `egress_proxy` running as non-root services.
2. Pull pinned scanner images (`gitleaks`, `osv-scanner`, `semgrep`) and verify
   digests match `backend/src/services/sandbox.rs`.
3. Verify `GET /api/v1/health/deep` reports `docker` reachable and all three
   external scanners `available` (plus built-in `cicd`).
4. Run a real audit against a controlled vulnerable repo containing:
   - a synthetic secret (Gitleaks),
   - a known vulnerable lockfile dependency (OSV-Scanner via `egress_proxy`),
   - a vulnerable code pattern (Semgrep),
   - an insecure workflow (CI/CD).
5. Confirm durable rows persist in `scanner_executions`, SSE streams updates,
   killing the worker triggers reaper recovery (`worker_lost`), and cancelling
   an active scan kills the running container cleanly.
6. Confirm zero host secrets appear inside scanner container environments or
   persisted findings.
