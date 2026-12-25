# Free Tier Showcase Deployment Guide (Vercel + Render + Docker Daemon)

This guide documents the end-to-end configuration for deploying **Fire Crow** completely on free-tier cloud platforms (Vercel + Render + Remote Docker Daemon) with all features operating properly for live demonstrations and portfolio showcasing.

---

## Architecture Topology (Free Tier)

```mermaid
flowchart TD
    subgraph Clients["Browser Client"]
        Browser["User Browser\n(credentials: include)"]
    end

    subgraph Vercel["Frontend Tier (Vercel Free Tier)"]
        SPA["Fire Crow React 19 SPA\n(Vite Bundle, Security Headers, Google Fonts)"]
    end

    subgraph Render["Backend Tier (Render Free Tier)"]
        API["Axum 0.7 REST + SSE API\n(firecrow-backend Container)"]
        DB[("PostgreSQL 16\n(firecrow-db)")]
    end

    subgraph DockerHost["Scanner Execution Tier (Docker Daemon)"]
        Proxy["docker-socket-proxy (private network only)\nLeast-Privilege Socket Filter"]
        Engine["Docker Engine Runtime\nEphemeral Scanners (Gitleaks, Semgrep, OSV)"]
    end

    Browser -->|HTTPS| SPA
    Browser -->|Cross-Origin HTTPS (SameSite=none)| API
    API -->|Internal SSL| DB
    API -->|"DOCKER_HOST (over authenticated private channel)"| Proxy
    Proxy --> Engine
```

---

## 1. Frontend Deployment (Vercel)

### Step 1: Import Repository
1. Log in to [Vercel](https://vercel.com) and click **Add New... ➔ Project**.
2. Select your `Fire-Crow-` repository.
3. Configure the build parameters:
   - **Framework Preset**: `Vite`
   - **Root Directory**: `./` (or `frontend`)
   - **Build Command**: `npm --prefix frontend run build` (or `npm run build` if Root is `frontend`)
   - **Install Command**: `npm --prefix frontend install`
   - **Output Directory**: `frontend/dist` (or `dist` if Root is `frontend`)

### Step 2: Environment Variables on Vercel
In the Vercel project settings under **Environment Variables**, configure:

| Variable | Value | Description |
| :--- | :--- | :--- |
| `VITE_API_URL` | `https://firecrow-backend.onrender.com` | Base URL of your deployed Render backend (the client appends `/api/v1` automatically; a value ending in `/api/v1` also works) |

---

## 2. Backend & Database Deployment (Render)

Deploying via Render Blueprint (`render.yaml`) automatically provisions both the PostgreSQL database and the web service.

### Step 1: Deploy with Blueprint
1. Log in to [Render](https://render.com) and select **New ➔ Blueprint**.
2. Connect your `Fire-Crow-` repository.
3. Render reads `render.yaml` and sets up:
   - **firecrow-db**: Managed PostgreSQL 16 on Render Free Tier.
   - **firecrow-backend**: Docker Web Service running on Render Free Tier.

### Step 2: Configure Environment Variables in Render Dashboard
During Blueprint creation, Render prompts for every `sync: false` variable below
and generates the two encryption secrets automatically. Everything in `render.yaml`
is already wired; the only values you must provide are the Vercel origin and the
GitHub OAuth credentials.

| Variable | Value | Purpose |
| :--- | :--- | :--- |
| `HOST` | `0.0.0.0` | Bind all interfaces so Render can reach the app |
| `DATABASE_URL` | *(Auto-wired from `firecrow-db`)* | PostgreSQL connection string |
| `DATABASE_POOL_SIZE` | `10` | Small SQLx pool suitable for Render Free Postgres |
| `SECRET_KEY` | *(Auto-generated 256-bit base64)* | HMAC signing key for JWTs and session cookies |
| `ENCRYPTION_KEY` | *(Auto-generated 256-bit base64)* | AES-256-GCM key for stored secrets; must differ from `SECRET_KEY` |
| `FRONTEND_URL` | `https://your-project.vercel.app` | Exact Vercel production origin for CORS and links |
| `CORS_ORIGINS` | `https://your-project.vercel.app` | Same origin; add comma-separated Vercel preview origins if needed |
| `AUTH_COOKIE_SAMESITE` | `none` | Required for cross-origin cookies between Vercel and Render |
| `AUTH_COOKIE_SECURE` | `true` | Required by browsers when `SameSite=none` |
| `GITHUB_CLIENT_ID` | `Ov23...` / `Iv1...` | GitHub OAuth App client ID for `/api/v1/auth/github` |
| `GITHUB_CLIENT_SECRET` | *(GitHub OAuth App secret)* | GitHub OAuth App client secret |
| `SCANNER_EXECUTION_MODE` | `container` | Fail-closed default; Render Free has no Docker daemon. Native mode is refused when `RENDER` is set. |
| `GITHUB_APP_ID` | *(GitHub App numeric ID)* | GitHub App for repository authorization (not login) |
| `GITHUB_APP_PRIVATE_KEY` | *(PEM private key)* | App JWT signing key; deployment secret only |
| `GITHUB_APP_WEBHOOK_SECRET` | *(random secret)* | Verifies `POST /api/v1/github/webhook` HMAC signatures |
| `GITHUB_APP_SLUG` | *(app slug)* | Builds the official installation URL; callback must be `https://<backend>/api/v1/github/app/callback` |

Do **not** set `PORT`: Render injects it and the backend reads it automatically.
`RENDER_EXTERNAL_URL` is also injected by Render and automatically used for the
OAuth callback base URL (`BACKEND_BASE_URL` is not required unless you attach a
custom domain).

### Step 3: Create the GitHub OAuth App
In GitHub **Settings → Developer settings → OAuth Apps**, create an OAuth App with:

- **Homepage URL**: `https://your-project.vercel.app`
- **Authorization callback URL**:
  `https://firecrow-backend.onrender.com/api/v1/auth/github/callback`

Use the service's actual `onrender.com` hostname shown in the Render Dashboard if
Render assigned a different one (the Blueprint service name is `firecrow-backend`).

Optional variables can be added later in the Render Dashboard without changing
the Blueprint: `REDIS_URL` (Render Key Value), `GEMINI_API_KEY` / `GEMINI_MODEL`
(AI narrative), `R2_*` (durable artifact storage), and GitHub App / email
credentials if you enable those features.

---

## 3. Scanner Execution on Render — Not Supported

> **Render Free Tier cannot run Fire Crow's scanner workload.** The G1
> egress-isolation control depends on Docker network primitives
> (`internal: true` networks + a proxy sidecar). Render provides no equivalent,
> and its free-tier web services cannot configure the host Docker daemon with
> Fire Crow's authorization plugin or run a privileged nested daemon.

**Real scanner execution is BLOCKED on Render.** This is a hard limitation, not
a configuration gap. Do not present Render free tier as a supported
real-scanning environment.

### What this means in practice

- The frontend health probe (`/api/v1/health/deep`) returns `"docker": "unavailable"`.
- The scan modal displays an error: "Scan engine unavailable in this deployment —
  the backend cannot reach a Docker daemon, so audits cannot run here."
- If a scan is somehow submitted, the pipeline runs, scanners fail at the
  `docker run` step, and the job finalizes as `failed` — never as a clean result.

### Supported deployment architecture

Real scanner execution requires a Docker-capable host where the operator controls
the daemon configuration. See **`docs/deployment/backend.md`** for the full
guide, including:

- mTLS authentication between backend and daemon
- Docker authorization plugin (content-level boundary)
- Scanner image pinning (gitleaks v8.18.4, OSV v2.2.4, Semgrep 1.96.0)
- Restricted networking (`scanners-internal` network + egress-proxy sidecar)
- Resource limits (CPU, memory, PID ceilings)
- Container cleanup (`--rm` + force-remove on timeout/cancel)

### Hard requirement: no public Docker endpoint

The Docker API has no meaningful authentication of its own. A plain `tcp://` port `2375` endpoint reachable from the public internet is a full host-compromise vector — **even behind TLS**, because TLS only encrypts the channel: it grants no authorization. Never publish the daemon or the socket proxy on a public IP.



---

## 4. Verifying Showcase Health

Once both services are deployed, verify capability readiness:

1. **Basic health**:
   ```bash
   curl -s https://firecrow-backend.onrender.com/health
   # Output: {"database":"connected","status":"up"}
   ```
2. **Readiness Probe**:
   ```bash
   curl -s https://firecrow-backend.onrender.com/api/v1/health/ready
   # Output: {"status":"ready","database":"connected"}
   ```
3. **GitHub OAuth entry point**:
   ```bash
   curl -sI https://firecrow-backend.onrender.com/api/v1/auth/github
   # Expect HTTP 307 redirect to github.com/login/oauth/authorize with a non-empty client_id
   ```
4. **Frontend Connection**:
   - Open your Vercel URL `https://your-project.vercel.app` in your browser.
   - Verify the top navigation bar displays the green **Online** status indicator.
   - Click **Sign in with GitHub** and complete the OAuth flow.

> **Free-tier behavior:** a Render Free web service spins down after 15 minutes
> without traffic and takes about a minute to wake on the next request. Render
> Free Postgres expires 30 days after creation (upgrade it before expiry to keep
> data). The container filesystem is ephemeral, so local artifacts are lost on
> redeploy/spin-down unless `R2_*` object storage is configured. Real scanner
> execution remains unavailable on Render Free as described above.
