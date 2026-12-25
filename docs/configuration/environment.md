# Environment Configuration Reference

Synced 1:1 with `backend/src/config.rs` and `backend/.env.example`.

## Backend Environment Variables

### Required Core (startup fails closed if missing or weak)
| Variable | Default | Validation / Purpose |
| :--- | :--- | :--- |
| `SECRET_KEY` | *(required)* | HMAC signing key for JWTs (`>= 32` chars; must differ from `ENCRYPTION_KEY`) |
| `ENCRYPTION_KEY` | *(required)* | At-rest encryption key (`>= 32` chars; must differ from `SECRET_KEY`) |
| `DATABASE_URL` | *(required)* | PostgreSQL 16 connection string |
| `DATABASE_POOL_SIZE` | `25` | SQLx connection pool size |

### Server & Networking (`Settings::server()`)
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `HOST` | `0.0.0.0` | Bind address (use `127.0.0.1` for local dev) |
| `PORT` | `8000` | HTTP listen port |
| `DEBUG` | `false` | Verbose errors/local dev defaults only; never disables security controls |
| `RATE_LIMIT_ENABLED` | `true` | Global request rate limiting |
| `FRONTEND_URL` | `""` | Primary frontend origin for CORS and email links |
| `BACKEND_BASE_URL` | `http://localhost:8000` | Canonical backend origin for OAuth callbacks |
| `CORS_ORIGINS` | `""` | Comma-separated extra allowed origins (`*` rejected) |
| `TRUSTED_PROXY_CIDRS` | `""` | Comma-separated proxy CIDRs/IPs trusted for forwarding headers |
| `TRUST_DIRECT_PEER` | *(unset)* | Truthy (`1`/`true`/`yes`) attests TCP peer is direct client for per-IP lockout |
| `MAX_REQUEST_BODY_BYTES` | `10485760` | Global HTTP body cap (10 MiB) |
| `MAX_JSON_BODY_BYTES` | `1048576` | JSON body cap (1 MiB) |
| `HOUSEKEEPING_INTERVAL_SECONDS` | `3600` | Background cleanup interval |

### Auth, Cookies & MFA (`Settings::auth()`)
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `LOGIN_FAILURE_WINDOW_MINUTES` | `10` | Lockout sliding window |
| `LOGIN_FAILURE_LIMIT` | `5` | Max failed attempts before lockout |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | Access token TTL |
| `AUTH_COOKIE_NAME` | `fc_access_token` | Primary auth cookie name |
| `AUTH_COOKIE_SECURE` | `true` | Force `Secure` attribute |
| `AUTH_COOKIE_SAMESITE` | `strict` | `strict`, `lax`, or `none` |
| `CSRF_ENABLED` | `true` | Origin-allowlist CSRF guard |
| `MFA_TOTP_ISSUER` | `Fire Crow` | TOTP issuer label |
| `MFA_RECOVERY_CODE_COUNT` | `8` | Recovery codes generated on enrollment |
| `PRIVACY_POLICY_VERSION` / `TERMS_VERSION` | `""` | Policy metadata |

### Scanner Execution & Isolation (`Settings::scanner()`)
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SCANNER_EXECUTION_MODE` | `container` | `container` (recommended) or `native` (local dev only; refused when `APP_ENV=production` or `RENDER` is set) |
| `FIRECROW_LOCAL_DEV_NATIVE` | `false` | Explicit opt-in required for `native` mode outside `DEBUG=true` |
| `DOCKER_HOST` | *(unset)* | Docker daemon / proxy endpoint (malformed values fail closed) |
| `OSV_EGRESS_PROXY` | *(unset)* | Filtering HTTP proxy URL required for OSV dependency lookups |
| `MAX_ACTIVE_JOBS_PER_USER` | `5` | Atomic per-user concurrent audit limit |
| `GITLEAKS_BIN` / `OSV_SCANNER_BIN` / `SEMGREP_BIN` | *(PATH)* | Optional binary overrides for native dev mode |
| `SCANNER_MAX_CONCURRENCY` | `2` | Bounded concurrent scanner agents per audit, clamped to `1..=4` |

### Optional AI Enrichment (`Settings::ai()`)
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AI_ENRICHMENT_ENABLED` | `false` | Must be `true` to enable `POST .../narrative`; core tool works 100% deterministically when `false` |
| `GEMINI_API_KEY` | `""` | Optional Gemini API key |
| `GEMINI_MODEL` | `""` | Explicit model name (no silent default substitution) |
| `GEMINI_MAX_ATTEMPTS` | `3` | Retry ceiling |
| `GEMINI_TIMEOUT_SECONDS` | `30` | Request timeout |
| `GEMINI_MAX_PROMPT_CHARS` | `60000` | Outbound prompt size cap |

### Optional Integrations
- **Redis:** `REDIS_URL` (optional cache & revocation acceleration)
- **GitHub OAuth:** `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_TOKEN`
- **GitHub App:** `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_APP_WEBHOOK_SECRET`, `GITHUB_APP_SLUG` (ID + PEM all-or-nothing). The App authorizes repository access separately from GitHub OAuth login (`read:user,user:email`). Set the GitHub App installation callback URL to `https://<backend-host>/api/v1/github/app/callback` and grant only repository metadata read + contents read.
- **Email:** `RESEND_API_KEY`, `RESEND_FROM_EMAIL`, `SENDER_EMAIL`, `RESEND_WEBHOOK_SECRET`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`
- **Turnstile (API-only):** `CF_TURNSTILE_ENABLED` (`false`), `CF_TURNSTILE_SITE_KEY`, `CF_TURNSTILE_SECRET_KEY`
- **Object Storage (R2/S3):** `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_ENDPOINT_URL`, `R2_BUCKET_NAME` (all 4 or none)

## Frontend Environment Variables
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `VITE_API_URL` | `/api/v1` | Backend API base URL including `/api/v1` prefix |
