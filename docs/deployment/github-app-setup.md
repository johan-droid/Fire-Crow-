# FireCrow GitHub App Production Configuration Guide

FireCrow separates **user identity** (GitHub OAuth App) from **repository
authorization** (GitHub App installation). This guide uses the exact
least-privilege configuration required by the current implementation.

> **Never commit or paste real secrets** (private keys, client secrets, webhook
> secrets, or tokens) into repository files or documentation.

## 1. Two Separate GitHub Registrations

| Registration | Purpose | Permissions / Scopes |
|---|---|---|
| **GitHub OAuth App** | "Sign in with GitHub" identity linking (`users.github_id`) | `read:user,user:email` **only** (never `repo` or `read:org`) |
| **GitHub App** | Authorized repository & private-repo scanning + webhooks | **Repository metadata: Read**, **Repository contents: Read** (optional: **Pull requests: Read** for diff-scoped PR scans, **Checks: Read & write** only if posting Check Runs) |

## 2. Create & Configure the GitHub App

Go to **GitHub → Settings → Developer settings → GitHub Apps → New GitHub App**:

1. **GitHub App name:** Choose a unique display name (e.g., `FireCrow Scanner`).
   - Note the resulting URL slug in `https://github.com/apps/<slug>` →
     set as `GITHUB_APP_SLUG` (letters, digits, hyphens only, max 64 chars).
2. **Homepage URL:** `https://fire-crow.vercel.app`
3. **Callback URL (User authorization / OAuth callback):**
   - Identity OAuth App callback: `https://<backend-host>/api/v1/auth/github/callback`
   - GitHub App Setup / Post-install URL (**Redirect on update** unchecked or set
     to same callback): `https://<backend-host>/api/v1/github/app/callback`
   - Mark **Request user authorization (OAuth) during installation** only if you
     use the GitHub App user-to-server token (`ghu_...`) flow for live org
     membership discovery (`GET /user/installations`).
4. **Webhook:**
   - Check **Active**.
   - **Webhook URL:** `https://<backend-host>/api/v1/github/webhook`
   - **Webhook secret:** Generate a 32+ byte random secret (`openssl rand -hex 32`)
     and store it in `GITHUB_APP_WEBHOOK_SECRET` (never empty — the route fails
     closed when unconfigured).
5. **Repository permissions (least privilege):**
   - **Contents:** `Read-only` (fetch repository snapshot tarball).
   - **Metadata:** `Read-only` (mandatory; list installation repositories).
   - **Pull requests:** `Read-only` *(optional)* — enables diff-scoped PR scans.
   - **Checks:** `Read and write` *(optional)* — enables posting Check Runs.
   - Leave all other permissions at **No access**.
6. **Subscribe to events:**
   - **Installation** (handles `created`, `deleted`, `suspend`, `unsuspend`,
     `new_permissions_accepted`).
   - **Installation repositories** (handles `added`, `removed` immediately).
   - **Push** and **Pull request** *(optional — only if webhook-triggered audits
     are desired)*.
7. **Where can this GitHub App be installed?**
   - Choose **Only on this account** for single-org private use, or **Any account**
     for external users and organizations.
8. **Generate a private key:**
   - Click **Generate a private key** (downloads a `.pem` file).
   - Store the PEM contents in `GITHUB_APP_PRIVATE_KEY` in the deployment secret
     manager (Render / worker host). Never commit the `.pem` file.
9. **Record identifiers:**
   - **App ID** (numeric) → `GITHUB_APP_ID`.
   - **App slug** → `GITHUB_APP_SLUG`.
   - **Client ID / Client Secret** → required only for the OAuth login app
     (`GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`) or if enabling GitHub App
     user-to-server OAuth.

## 3. Environment Variables Summary (Names Only)

| Variable | Where Needed | Secret? | Purpose |
|---|---|---|---|
| `GITHUB_CLIENT_ID` | API | No | GitHub OAuth login identity |
| `GITHUB_CLIENT_SECRET` | API | **Yes** | GitHub OAuth login identity |
| `GITHUB_APP_ID` | API + Worker | No | Numeric App ID for RS256 App JWT |
| `GITHUB_APP_SLUG` | API | No | Used in `/apps/{slug}/installations/new` |
| `GITHUB_APP_PRIVATE_KEY` | API + Worker | **Yes** | RSA PEM key for App JWT minting |
| `GITHUB_APP_WEBHOOK_SECRET` | API | **Yes** | HMAC-SHA256 webhook verification |

## 4. Personal vs. Organization Installation Behavior (DEF-13)

FireCrow never broadens user OAuth scopes beyond `read:user,user:email`:

- **GitHub App user-to-server token (`ghu_...`):** Verified live via
  `GET /user/installations`. Covers both personal and organization installations
  and automatically reflects org membership changes and SAML SSO revocation.
- **Classic OAuth App token (`gho_...`):** GitHub does **not** allow `gho_...`
  tokens to call `GET /user/installations`. FireCrow enforces strict fail-closed
  verification instead:
  - **Personal (`User`) installation:** Accepted **only** when the App-JWT-verified
    `account.id` matches the user's immutable `users.github_id`.
  - **Organization (`Organization`) installation:** Never trusts an org name or
    `installation_id` alone. Accepted **only** if a signed GitHub
    `installation.created` / `new_permissions_accepted` webhook already bound
    the `installation_id` to the calling user via `sender.id`.
- **Organization admin approval:** If a non-admin member requests installation
  on an organization, GitHub redirects back with `setup_action=request` →
  FireCrow redirects to the console with `github=approval_pending`. **An
  organization owner must approve the installation in GitHub manually.** Once
  approved, GitHub delivers the signed `installation.created` webhook.

## 5. Private Repository Selection, Token Lifecycle & Revocation

- Users choose exact repositories during installation (**Only select
  repositories** recommended over **All repositories**).
- FireCrow persists authorized repositories keyed by immutable numeric
  `repository_id` in `github_installation_repositories`.
- Installation tokens are minted **in memory only** (`POST
  /app/installations/{id}/access_tokens`, short-lived, never persisted, never
  returned to the browser, never logged, never passed as CLI arguments).
- **Revocation is immediate:**
  - Disconnecting in FireCrow (`DELETE /api/v1/github/installations/:id`)
    deletes the installation and cascades repository authorizations.
  - Uninstalling in GitHub fires the signed `installation.deleted` webhook and
    removes the row.
  - Removing a repo in GitHub fires `installation_repositories.removed` and
    flips `authorized = false` immediately.
  - Suspending blocks new scans and hides the installation's repos from
    authorized listings.

## 6. External Administrator Checklist (Cannot Be Automated)

- [ ] Register the GitHub App and OAuth App with exact production URLs.
- [ ] Configure least-privilege permissions (`Contents: Read`, `Metadata: Read`).
- [ ] Generate and store `GITHUB_APP_PRIVATE_KEY` and `GITHUB_APP_WEBHOOK_SECRET`
      in Render and the worker host secret stores.
- [ ] Set `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_CLIENT_ID`, and
      `GITHUB_CLIENT_SECRET` in Render.
- [ ] Approve the App installation on any target GitHub organization (org admin
      required).
- [ ] Execute the 13-step live E2E test:
      1. Sign in to FireCrow.
      2. Link GitHub identity (`read:user,user:email`).
      3. Click **Connect GitHub** and install on a test private repo.
      4. Verify webhook `ping` and `installation` deliveries show HTTP `200` in
         GitHub App **Advanced → Recent Deliveries**.
      5. Confirm only the selected private repo appears in FireCrow.
      6. Submit an audit against the private repo.
      7. Verify fresh installation token mints backend-only and fetches repo.
      8. Confirm real scanner rows + SSE progress + final report.
      9. Confirm removing the repo or disconnecting revokes access immediately.
      10. Confirm submitting a new scan after revocation is rejected.
      11. Verify no tokens appear in browser storage or backend logs.
      12. Verify a second FireCrow user cannot view/use the installation (`404`).
      13. Verify an unapproved org installation shows `approval_pending` and
          never exposes unauthorized repositories.
