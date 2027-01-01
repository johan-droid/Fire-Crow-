//! GitHub App identity — Phase 19B.1.
//!
//! ```text
//!   App ID + RSA private key (operator configuration)
//!       ↓
//!   App JWT (RS256, ≤10 min lifetime, in memory only)
//!       ↓
//!   installation token exchange (19B.3) / Check Runs (19B.7)
//! ```
//!
//! This module is identity only: it mints the short-lived JWT that
//! authenticates *as the App*. It performs no repository access and persists
//! nothing. The private key lives in this struct, which has no `Debug` impl,
//! and never enters an error message, a log line, or a database row.

use crate::error::{AppError, Result};

/// How far back `iat` is set, absorbing clock skew between Fire Crow and
/// GitHub. GitHub rejects an `iat` more than 60s in the future; backdating
/// keeps a slightly fast clock inside the window.
const IAT_SKEW_SECONDS: i64 = 60;

/// JWT lifetime. GitHub requires `exp - iat <= 600s`; 540s stays inside with
/// margin, so a token minted now is still valid when it reaches GitHub.
const JWT_LIFETIME_SECONDS: i64 = 540;

/// The App's identity: an ID plus the RSA private key that proves it.
///
/// Deliberately `Clone` (the worker and the webhook handler each hold one)
/// but never `Debug`/`Display`/`Serialize`: there is no legitimate rendering
/// of this value anywhere.
#[derive(Clone)]
pub struct AppIdentity {
    app_id: u64,
    private_key_pem: String,
}

impl AppIdentity {
    /// Build from operator configuration. `None` means the App integration is
    /// disabled (both values absent) — not an error. A half identity or an
    /// unparsable key is an explicit error with a fixed message; the key
    /// material itself never appears in it.
    pub fn from_parts(app_id: u64, private_key_pem: &str) -> Result<Option<Self>> {
        let key_set = !private_key_pem.trim().is_empty();
        match (app_id != 0, key_set) {
            (false, false) => Ok(None),
            (true, true) => {
                // Parse now so a bad key fails at startup, not at first mint.
                // `from_rsa_pem` accepts PKCS#1 and PKCS#8.
                jsonwebtoken::EncodingKey::from_rsa_pem(private_key_pem.as_bytes()).map_err(
                    |_| {
                        AppError::BadRequest("GitHub App private key is not a valid RSA key".into())
                    },
                )?;
                Ok(Some(Self {
                    app_id,
                    private_key_pem: private_key_pem.to_string(),
                }))
            }
            _ => Err(AppError::BadRequest(
                "GitHub App identity is incomplete: configure both the App ID and its private key"
                    .into(),
            )),
        }
    }

    /// Build from application settings.
    pub fn from_settings(settings: &crate::config::Settings) -> Result<Option<Self>> {
        Self::from_parts(settings.github_app_id, &settings.github_app_private_key)
    }

    /// The public App ID (appears in JWT claims and API URLs; not secret).
    pub fn app_id(&self) -> u64 {
        self.app_id
    }

    /// Mint a short-lived App JWT for `now`.
    ///
    /// Pure apart from the clock argument, so tests pin exact timestamps:
    /// `iat = now - skew`, `exp = iat + lifetime`. The signed token is the
    /// only output; the key never leaves this function except inside it.
    pub fn mint_jwt(&self, now: chrono::DateTime<chrono::Utc>) -> Result<String> {
        #[derive(serde::Serialize)]
        struct Claims {
            iat: i64,
            exp: i64,
            iss: String,
        }

        let iat = now.timestamp() - IAT_SKEW_SECONDS;
        let claims = Claims {
            iat,
            exp: iat + JWT_LIFETIME_SECONDS,
            iss: self.app_id.to_string(),
        };
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(self.private_key_pem.as_bytes())
            .map_err(|_| AppError::Internal("GitHub App signing key is unusable".into()))?;
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
            &claims,
            &key,
        )
        .map_err(|_| AppError::Internal("GitHub App token minting failed".into()))
    }
}

// ---------------------------------------------------------------------------
// Installation identity — Phase 19B.2.
// ---------------------------------------------------------------------------

use crate::models::github_installation::GithubInstallation;

/// Register (or re-register) an installation.
///
/// Validation is explicit because these values arrive from webhook payloads
/// and API calls: non-positive IDs, blank logins, and unknown account types
/// are refused before touching the database. Re-registration upserts — a
/// reinstall updates the stored identity instead of creating a second row,
/// so one installation ID always means one row.
pub async fn register_installation(
    pool: &sqlx::PgPool,
    installation_id: i64,
    account_id: i64,
    account_login: &str,
    account_type: &str,
    installed_by_user_id: &str,
) -> Result<GithubInstallation> {
    if installation_id <= 0 || account_id <= 0 {
        return Err(AppError::BadRequest(
            "GitHub installation identity has an invalid identifier".into(),
        ));
    }
    let login = account_login.trim();
    if login.is_empty() || login.len() > 255 {
        return Err(AppError::BadRequest(
            "GitHub installation identity has an invalid account login".into(),
        ));
    }
    if !matches!(account_type, "User" | "Organization") {
        return Err(AppError::BadRequest(
            "GitHub installation identity has an unknown account type".into(),
        ));
    }
    if installed_by_user_id.trim().is_empty() {
        return Err(AppError::BadRequest(
            "GitHub installation identity has no installer".into(),
        ));
    }

    sqlx::query_as::<_, GithubInstallation>(
        "INSERT INTO github_installations
             (installation_id, account_id, account_login, account_type, installed_by_user_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (installation_id) DO UPDATE SET
             account_id = EXCLUDED.account_id,
             account_login = EXCLUDED.account_login,
             account_type = EXCLUDED.account_type,
             installed_by_user_id = EXCLUDED.installed_by_user_id,
             updated_at = NOW()
         RETURNING *",
    )
    .bind(installation_id)
    .bind(account_id)
    .bind(login)
    .bind(account_type)
    .bind(installed_by_user_id.trim())
    .fetch_one(pool)
    .await
    .map_err(AppError::Database)
}

/// Register or update an installation without transferring ownership away from
/// a different active, non-deleted user. Intended for interactive OAuth/App
/// installation callbacks; verified `installation.created` webhooks use
/// [`register_installation`] when GitHub explicitly reports a new installation.
pub async fn register_installation_preserving_active_owner(
    pool: &sqlx::PgPool,
    installation_id: i64,
    account_id: i64,
    account_login: &str,
    account_type: &str,
    installed_by_user_id: &str,
) -> Result<GithubInstallation> {
    if installation_id <= 0 || account_id <= 0 {
        return Err(AppError::BadRequest(
            "GitHub installation identity has an invalid identifier".into(),
        ));
    }
    let login = account_login.trim();
    if login.is_empty() || login.len() > 255 {
        return Err(AppError::BadRequest(
            "GitHub installation identity has an invalid account login".into(),
        ));
    }
    if !matches!(account_type, "User" | "Organization") {
        return Err(AppError::BadRequest(
            "GitHub installation identity has an unknown account type".into(),
        ));
    }
    let installer = installed_by_user_id.trim();
    if installer.is_empty() {
        return Err(AppError::BadRequest(
            "GitHub installation identity has no installer".into(),
        ));
    }

    let updated = sqlx::query_as::<_, GithubInstallation>(
        "INSERT INTO github_installations
             (installation_id, account_id, account_login, account_type, installed_by_user_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (installation_id) DO UPDATE SET
             account_id = EXCLUDED.account_id,
             account_login = EXCLUDED.account_login,
             account_type = EXCLUDED.account_type,
             installed_by_user_id = EXCLUDED.installed_by_user_id,
             updated_at = NOW()
         WHERE github_installations.installed_by_user_id = EXCLUDED.installed_by_user_id
            OR NOT EXISTS (
                SELECT 1 FROM users u
                 WHERE u.id = github_installations.installed_by_user_id
                   AND u.is_active = true
                   AND u.deleted_at IS NULL
            )
         RETURNING *",
    )
    .bind(installation_id)
    .bind(account_id)
    .bind(login)
    .bind(account_type)
    .bind(installer)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Database)?;

    updated.ok_or_else(|| {
        AppError::Conflict(
            "This GitHub installation is already connected to another account.".into(),
        )
    })
}

/// Update metadata for an existing installation without modifying ownership.
///
/// Used for `new_permissions_accepted` webhook deliveries so a different org
/// member accepting updated permissions can never hijack `installed_by_user_id`.
pub async fn update_installation_metadata(
    pool: &sqlx::PgPool,
    installation_id: i64,
    account_id: i64,
    account_login: &str,
    account_type: &str,
) -> Result<Option<GithubInstallation>> {
    if installation_id <= 0 || account_id <= 0 {
        return Err(AppError::BadRequest(
            "GitHub installation identity has an invalid identifier".into(),
        ));
    }
    let login = account_login.trim();
    if login.is_empty() || login.len() > 255 {
        return Err(AppError::BadRequest(
            "GitHub installation identity has an invalid account login".into(),
        ));
    }
    if !matches!(account_type, "User" | "Organization") {
        return Err(AppError::BadRequest(
            "GitHub installation identity has an unknown account type".into(),
        ));
    }

    sqlx::query_as::<_, GithubInstallation>(
        "UPDATE github_installations
            SET account_id = $2,
                account_login = $3,
                account_type = $4,
                updated_at = NOW()
          WHERE installation_id = $1
          RETURNING *",
    )
    .bind(installation_id)
    .bind(account_id)
    .bind(login)
    .bind(account_type)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Database)
}

/// Look up an installation. A non-positive ID is malformed and resolves to
/// `None` — the same answer as "unknown", so callers cannot distinguish them
/// and neither answer leaks which installations exist to the wrong caller.
pub async fn get_installation(
    pool: &sqlx::PgPool,
    installation_id: i64,
) -> Result<Option<GithubInstallation>> {
    if installation_id <= 0 {
        return Ok(None);
    }
    sqlx::query_as::<_, GithubInstallation>(
        "SELECT * FROM github_installations WHERE installation_id = $1",
    )
    .bind(installation_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Database)
}

/// Whether an installation may be used: known and not suspended.
///
/// This is the gate 19B.3 checks before exchanging a token. Unknown covers
/// never-registered, revoked (deleted), and malformed alike.
pub async fn installation_usable(pool: &sqlx::PgPool, installation_id: i64) -> Result<bool> {
    Ok(get_installation(pool, installation_id)
        .await?
        .is_some_and(|row| !row.suspended))
}

/// Mark an installation suspended or clear the flag (suspend/unsuspend
/// webhook events, 19B.5). Returns `false` for an unknown installation.
pub async fn set_installation_suspended(
    pool: &sqlx::PgPool,
    installation_id: i64,
    suspended: bool,
) -> Result<bool> {
    if installation_id <= 0 {
        return Ok(false);
    }
    let updated = sqlx::query(
        "UPDATE github_installations SET suspended = $1, updated_at = NOW()
         WHERE installation_id = $2",
    )
    .bind(suspended)
    .bind(installation_id)
    .execute(pool)
    .await
    .map_err(AppError::Database)?;
    Ok(updated.rows_affected() > 0)
}

/// Forget an installation: revocation is deletion.
///
/// After this, the ID is unknown and every downstream gate refuses it. The
/// uninstall webhook (19B.5) and operator tooling both funnel through here.
pub async fn remove_installation(pool: &sqlx::PgPool, installation_id: i64) -> Result<bool> {
    if installation_id <= 0 {
        return Ok(false);
    }
    let deleted = sqlx::query("DELETE FROM github_installations WHERE installation_id = $1")
        .bind(installation_id)
        .execute(pool)
        .await
        .map_err(AppError::Database)?;
    Ok(deleted.rows_affected() > 0)
}

// ---------------------------------------------------------------------------
// Installation token acquisition — Phase 19B.3.
// ---------------------------------------------------------------------------

/// Wall-clock ceiling for the token exchange.
const TOKEN_EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Ceiling on the token response body. The response is one small JSON
/// object; anything larger is refused rather than buffered.
const TOKEN_RESPONSE_MAX_BYTES: usize = 64 * 1024;

/// Exchange attempts. Only transient failures (rate limits, 5xx) are
/// retried; a rejected credential or an unknown installation fails at once.
const TOKEN_EXCHANGE_ATTEMPTS: u32 = 2;

/// A short-lived installation access token.
///
/// Memory only: it is never persisted, never logged, and never enters
/// `AuditState`, `CanonicalAudit`, a report, a narrative, or an error. No
/// `Debug`/`Display`/`Serialize` exists for this type, so none of those
/// sinks can render it.
pub struct InstallationToken {
    token: String,
    expires_at: chrono::DateTime<chrono::Utc>,
}

impl InstallationToken {
    /// Borrow the token for one repository operation.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// When GitHub says the token stops working.
    pub fn expires_at(&self) -> chrono::DateTime<chrono::Utc> {
        self.expires_at
    }

    /// True when the token is expired or within the skew margin of it.
    /// Callers check this before use rather than discovering it mid-fetch.
    pub fn is_expired(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        now.timestamp() + IAT_SKEW_SECONDS >= self.expires_at.timestamp()
    }
}

/// Exchange the App JWT for an installation access token.
///
/// ```text
///   App JWT → POST /app/installations/{id}/access_tokens → token (memory)
/// ```
///
/// `base_url` is the GitHub API root (production or Enterprise Server). The
/// response body is capped before parsing and the provider's own error bodies
/// are never read into errors — only the status class is reported. The
/// returned token must be used and dropped, never stored.
pub async fn exchange_installation_token(
    base_url: &str,
    identity: &AppIdentity,
    installation_id: i64,
) -> Result<InstallationToken> {
    if installation_id <= 0 {
        return Err(AppError::NotFound(
            "GitHub installation is unknown, revoked, or suspended".into(),
        ));
    }
    let client = reqwest::Client::builder()
        .timeout(TOKEN_EXCHANGE_TIMEOUT)
        .user_agent("FireCrow-Scanner/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| AppError::Internal("GitHub token exchange is unavailable".into()))?;

    let url = format!(
        "{}/app/installations/{installation_id}/access_tokens",
        base_url.trim_end_matches('/')
    );
    let mut attempt = 0;
    loop {
        attempt += 1;
        let jwt = identity.mint_jwt(chrono::Utc::now())?;
        let response = client
            .post(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("Authorization", format!("Bearer {jwt}"))
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    AppError::Timeout("GitHub installation token exchange timed out".into())
                } else {
                    AppError::HttpClientError("GitHub installation token exchange failed".into())
                }
            })?;

        let status = response.status().as_u16();
        if status == 429 {
            if attempt < TOKEN_EXCHANGE_ATTEMPTS {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
            return Err(AppError::RateLimited);
        }
        if status >= 500 {
            if attempt < TOKEN_EXCHANGE_ATTEMPTS {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
            return Err(AppError::Unavailable(
                "GitHub installation token service is unavailable".into(),
            ));
        }
        // Permanent failures fail at once: retrying a rejected credential or
        // an unknown installation only burns rate budget.
        return match status {
            200 | 201 => read_token_response(response).await,
            401 => Err(AppError::Unauthorized(
                "GitHub rejected the App credential".into(),
            )),
            403 | 404 => Err(AppError::NotFound(
                "GitHub installation is unknown, revoked, or suspended".into(),
            )),
            _ => Err(AppError::HttpClientError(
                "GitHub installation token exchange failed".into(),
            )),
        };
    }
}

/// Read and validate a 2xx token response. The body is capped before parsing;
async fn read_token_response(response: reqwest::Response) -> Result<InstallationToken> {
    if let Some(len) = response.content_length() {
        if len > TOKEN_RESPONSE_MAX_BYTES as u64 {
            return Err(AppError::PayloadTooLarge);
        }
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| AppError::HttpClientError("GitHub token response unreadable".into()))?;
    if bytes.len() > TOKEN_RESPONSE_MAX_BYTES {
        return Err(AppError::PayloadTooLarge);
    }
    let body: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| AppError::Internal("GitHub token response was not valid JSON".into()))?;
    let token = body
        .get("token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| AppError::Internal("GitHub token response carried no token".into()))?;
    let expires_at = body
        .get("expires_at")
        .and_then(|v| v.as_str())
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .ok_or_else(|| AppError::Internal("GitHub token response carried no expiry".into()))?;
    Ok(InstallationToken {
        token: token.to_string(),
        expires_at,
    })
}

// ---------------------------------------------------------------------------
// Check Runs — Phase 19B.7.
// ---------------------------------------------------------------------------

/// Name of the check Fire Crow reports. One name, always: a second check
/// would split the audit's verdict across two widgets.
pub const FIRECROW_CHECK_NAME: &str = "firecrow-security-audit";

/// GitHub accepts at most 50 annotations per check-run output object.
pub const MAX_CHECK_RUN_ANNOTATIONS: usize = 50;

/// One inline annotation attached to a completed check run.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CheckRunAnnotation {
    pub path: String,
    pub start_line: i32,
    pub end_line: i32,
    pub annotation_level: String,
    pub message: String,
    pub title: Option<String>,
}

impl CheckRunAnnotation {
    fn into_github_json(self) -> Result<serde_json::Value> {
        let path = normalize_repo_relative_path(&self.path).ok_or_else(|| {
            AppError::BadRequest("check annotation path is not repo-relative".into())
        })?;
        if self.start_line < 1 || self.end_line < self.start_line {
            return Err(AppError::BadRequest(
                "check annotation line range is invalid".into(),
            ));
        }
        if !matches!(
            self.annotation_level.as_str(),
            "notice" | "warning" | "failure"
        ) {
            return Err(AppError::BadRequest(
                "check annotation level is unknown".into(),
            ));
        }
        let message: String = self.message.chars().take(4000).collect();
        if message.trim().is_empty() {
            return Err(AppError::BadRequest(
                "check annotation message must not be empty".into(),
            ));
        }
        let mut value = serde_json::json!({
            "path": path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "annotation_level": self.annotation_level,
            "message": message,
        });
        if let Some(title) = self.title {
            let title: String = title.trim().chars().take(255).collect();
            if !title.is_empty() {
                value["title"] = serde_json::json!(title);
            }
        }
        Ok(value)
    }
}

/// Normalize a repository-relative path from webhook/GitHub data. Absolute
/// paths, traversal segments, NUL bytes, and oversized values are refused.
fn normalize_repo_relative_path(raw: &str) -> Option<String> {
    let mut path = raw.trim().replace('\\', "/");
    while let Some(rest) = path.strip_prefix("./") {
        path = rest.to_string();
    }
    if path.is_empty()
        || path.len() > 1024
        || path.starts_with('/')
        || path.contains('\0')
        || path.split('/').any(|segment| segment == "..")
    {
        return None;
    }
    Some(path)
}

/// Post a completed Check Run for `head_sha`.
///
/// Eight parameters is the settled Check Run signature (endpoint + token +
/// repo triple + verdict triple); same frozen-gate rationale as the audit gate.
#[allow(clippy::too_many_arguments)]
pub async fn post_check_run(
    base_url: &str,
    token: &str,
    owner: &str,
    repo: &str,
    head_sha: &str,
    conclusion: &str,
    title: &str,
    summary: &str,
) -> Result<i64> {
    post_check_run_with_annotations(
        base_url,
        token,
        owner,
        repo,
        head_sha,
        conclusion,
        title,
        summary,
        &[],
    )
    .await
}

/// Post a completed Check Run with inline annotations (capped at GitHub's
/// 50-annotation limit). Secret evidence is never placed in annotations; only
/// title/description/remediation text supplied by the caller.
#[allow(clippy::too_many_arguments)]
pub async fn post_check_run_with_annotations(
    base_url: &str,
    token: &str,
    owner: &str,
    repo: &str,
    head_sha: &str,
    conclusion: &str,
    title: &str,
    summary: &str,
    annotations: &[CheckRunAnnotation],
) -> Result<i64> {
    let owner = validate_account_segment(owner)?;
    let repo = validate_account_segment(repo)?;
    if !crate::agents::fetch::is_valid_commit_sha(head_sha) {
        return Err(AppError::BadRequest(
            "check run head is not a commit SHA".into(),
        ));
    }
    if !matches!(
        conclusion,
        "success" | "failure" | "neutral" | "cancelled" | "timed_out" | "action_required"
    ) {
        return Err(AppError::BadRequest(
            "check run conclusion is unknown".into(),
        ));
    }
    let annotation_json = annotations
        .iter()
        .take(MAX_CHECK_RUN_ANNOTATIONS)
        .cloned()
        .map(CheckRunAnnotation::into_github_json)
        .collect::<Result<Vec<_>>>()?;
    let mut output = serde_json::json!({"title": title, "summary": summary});
    if !annotation_json.is_empty() {
        output["annotations"] = serde_json::Value::Array(annotation_json);
    }
    let client = reqwest::Client::builder()
        .timeout(TOKEN_EXCHANGE_TIMEOUT)
        .user_agent("FireCrow-Scanner/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| AppError::Internal("GitHub check run is unavailable".into()))?;
    let response = client
        .post(format!(
            "{}/repos/{owner}/{repo}/check-runs",
            base_url.trim_end_matches('/')
        ))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("Authorization", format!("Bearer {token}"))
        .json(&serde_json::json!({
            "name": FIRECROW_CHECK_NAME,
            "head_sha": head_sha,
            "status": "completed",
            "conclusion": conclusion,
            "output": output,
        }))
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                AppError::Timeout("GitHub check run timed out".into())
            } else {
                AppError::HttpClientError("GitHub check run failed".into())
            }
        })?;
    if response.status().as_u16() == 201 {
        let body: serde_json::Value = response
            .json()
            .await
            .map_err(|_| AppError::Internal("GitHub check response was not valid JSON".into()))?;
        return body
            .get("id")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| AppError::Internal("GitHub check response carried no ID".into()));
    }
    Err(crate::agents::fetch::map_repo_access_error(
        response.status().as_u16(),
        true,
        None,
        &owner,
        &repo,
    ))
}

// ---------------------------------------------------------------------------
// Pull request diff context — Phase 11.
// ---------------------------------------------------------------------------

const PR_FILES_PER_PAGE: usize = 100;
const PR_FILES_MAX_PAGES: usize = 50;
const PR_RESPONSE_MAX_BYTES: usize = 2 * 1024 * 1024;
const PR_FILES_MAX_COUNT: usize = PR_FILES_PER_PAGE * PR_FILES_MAX_PAGES;

/// Fetch the changed files of a pull request through the installation token.
///
/// The returned paths are repo-relative, normalized, deduplicated, and sorted.
/// Both current `filename` and rename origin `previous_filename` are included so
/// a finding on a renamed file is still in the PR's diff scope. Transient
/// provider failures propagate; callers decide whether a permanent refusal
/// should fall back to a full-repository scan.
pub async fn fetch_pull_request_files(
    base_url: &str,
    identity: &AppIdentity,
    installation_id: i64,
    owner: &str,
    repo: &str,
    pull_number: i32,
) -> Result<Vec<String>> {
    if pull_number <= 0 {
        return Err(AppError::BadRequest(
            "pull request number must be positive".into(),
        ));
    }
    let owner = validate_account_segment(owner)?;
    let repo = validate_account_segment(repo)?;
    let token = exchange_installation_token(base_url, identity, installation_id).await?;
    let client = reqwest::Client::builder()
        .timeout(TOKEN_EXCHANGE_TIMEOUT)
        .user_agent("FireCrow-Scanner/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| AppError::Internal("GitHub pull request lookup is unavailable".into()))?;

    let mut files = std::collections::BTreeSet::new();
    for page in 1..=PR_FILES_MAX_PAGES {
        let url = format!(
            "{}/repos/{owner}/{repo}/pulls/{pull_number}/files?per_page={PR_FILES_PER_PAGE}&page={page}",
            base_url.trim_end_matches('/')
        );
        let response = client
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("Authorization", format!("Bearer {}", token.token()))
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    AppError::Timeout("GitHub pull request file lookup timed out".into())
                } else {
                    AppError::HttpClientError("GitHub pull request file lookup failed".into())
                }
            })?;
        let status = response.status().as_u16();
        if status != 200 {
            let remaining = response
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            return Err(crate::agents::fetch::map_repo_access_error(
                status,
                true,
                remaining.as_deref(),
                &owner,
                &repo,
            ));
        }
        if response
            .content_length()
            .is_some_and(|len| len > PR_RESPONSE_MAX_BYTES as u64)
        {
            return Err(AppError::PayloadTooLarge);
        }
        let bytes = response.bytes().await.map_err(|_| {
            AppError::HttpClientError("GitHub pull request file list unreadable".into())
        })?;
        if bytes.len() > PR_RESPONSE_MAX_BYTES {
            return Err(AppError::PayloadTooLarge);
        }
        let page_items: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| {
            AppError::Internal("GitHub pull request file list was not valid JSON".into())
        })?;
        let items = page_items.as_array().ok_or_else(|| {
            AppError::Internal("GitHub pull request file list was not an array".into())
        })?;
        for item in items {
            for key in ["filename", "previous_filename"] {
                if let Some(path) = item
                    .get(key)
                    .and_then(|v| v.as_str())
                    .and_then(normalize_repo_relative_path)
                {
                    files.insert(path);
                    if files.len() > PR_FILES_MAX_COUNT {
                        return Err(AppError::BadRequest(
                            "pull request changes too many files for diff-scoped scanning".into(),
                        ));
                    }
                }
            }
        }
        if items.len() < PR_FILES_PER_PAGE {
            break;
        }
    }
    Ok(files.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Webhook cryptographic boundary — Phase 19B.5.
// ---------------------------------------------------------------------------

/// Ceiling on a webhook body. GitHub event payloads are small JSON objects;
/// anything larger is refused before HMAC verification, so a flooding sender
/// cannot make the backend hash megabytes per request.
pub const GITHUB_WEBHOOK_MAX_BYTES: usize = 1024 * 1024;

/// Verify `header_value` (`sha256=<hex>`) against the exact raw `body`.
///
/// Pure, so the whole authentication contract is unit-testable without a
/// server. The comparison is constant-time; failure carries no reason, only
/// a boolean, so callers cannot leak why a forgery failed.
pub fn verify_webhook_signature(secret: &str, body: &[u8], header_value: &str) -> bool {
    use hmac::{Hmac, Mac};
    use subtle::ConstantTimeEq;

    if secret.is_empty() || body.len() > GITHUB_WEBHOOK_MAX_BYTES {
        return false;
    }
    let hex_digest = match header_value.strip_prefix("sha256=") {
        Some(hex_digest) if !hex_digest.trim().is_empty() => hex_digest.trim(),
        _ => return false,
    };
    let mut mac = match Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()) {
        Ok(mac) => mac,
        Err(_) => return false,
    };
    mac.update(body);
    let expected = hex::encode(mac.finalize().into_bytes());
    expected.as_bytes().ct_eq(hex_digest.as_bytes()).unwrap_u8() == 1
}

/// SHA-256 of a delivery body, hex-encoded. Binds a delivery ID to the exact
/// bytes GitHub sent, so a replay with a modified body is detectable.
pub fn webhook_body_sha256(body: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(body))
}

/// What a redelivery means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryReplay {
    /// First sighting, or a retry after an unfinished attempt: process it.
    Process,
    /// Already handled: acknowledge without reprocessing.
    Duplicate,
}

/// Record a delivery ID, or detect a replay.
///
/// `Process` the first time an ID is seen, when the stored outcome is
/// `failed_transient`, or when a `pending` attempt is stale (>2 minutes old,
/// meaning the first attempt likely died before finishing). A fresh `pending`
/// delivery returns `Duplicate` so concurrent retries cannot race. A repeated
/// ID with a *different* body hash is a replay carrying different bytes →
/// `Conflict`, never processed. A repeated ID already `processed` or `ignored`
/// → `Duplicate`.
pub async fn record_webhook_delivery(
    pool: &sqlx::PgPool,
    delivery_id: &str,
    event: &str,
    body_sha256: &str,
    installation_id: Option<i64>,
) -> Result<DeliveryReplay> {
    if delivery_id.len() > 128 || event.len() > 64 {
        return Err(AppError::BadRequest(
            "GitHub webhook identity is invalid".into(),
        ));
    }
    let inserted = sqlx::query(
        "INSERT INTO github_webhook_deliveries
             (delivery_id, event, body_sha256, installation_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (delivery_id) DO NOTHING",
    )
    .bind(delivery_id)
    .bind(event)
    .bind(body_sha256)
    .bind(installation_id)
    .execute(pool)
    .await
    .map_err(AppError::Database)?;
    if inserted.rows_affected() > 0 {
        return Ok(DeliveryReplay::Process);
    }
    let stored: (String, String, bool) = sqlx::query_as(
        "SELECT body_sha256, outcome, (received_at < NOW() - INTERVAL '2 minutes')
           FROM github_webhook_deliveries
          WHERE delivery_id = $1",
    )
    .bind(delivery_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::Database)?;
    if stored.0 != body_sha256 {
        return Err(AppError::Conflict(
            "GitHub webhook delivery was replayed with a different body".into(),
        ));
    }
    // MED-17: prevent two concurrent 'pending' deliveries from racing.
    // Only 'failed_transient' deliveries are immediately replayable; a 'pending'
    // delivery is reclaimed only after it becomes stale (>2 minutes old).
    match stored.1.as_str() {
        "failed_transient" => {
            let claimed = sqlx::query(
                "UPDATE github_webhook_deliveries
                    SET outcome = 'pending', received_at = NOW()
                  WHERE delivery_id = $1 AND body_sha256 = $2 AND outcome = 'failed_transient'",
            )
            .bind(delivery_id)
            .bind(body_sha256)
            .execute(pool)
            .await
            .map_err(AppError::Database)?;
            if claimed.rows_affected() > 0 {
                Ok(DeliveryReplay::Process)
            } else {
                Ok(DeliveryReplay::Duplicate)
            }
        }
        "pending" if stored.2 => {
            let claimed = sqlx::query(
                "UPDATE github_webhook_deliveries
                    SET received_at = NOW()
                  WHERE delivery_id = $1
                    AND body_sha256 = $2
                    AND outcome = 'pending'
                    AND received_at < NOW() - INTERVAL '2 minutes'",
            )
            .bind(delivery_id)
            .bind(body_sha256)
            .execute(pool)
            .await
            .map_err(AppError::Database)?;
            if claimed.rows_affected() > 0 {
                Ok(DeliveryReplay::Process)
            } else {
                Ok(DeliveryReplay::Duplicate)
            }
        }
        _ => Ok(DeliveryReplay::Duplicate),
    }
}

/// Mark how a delivery ended. `processed`/`ignored` close it; anything else
/// leaves it retryable. Only moves forward: a closed delivery is never
/// reopened by a late writer.
pub async fn mark_webhook_outcome(
    pool: &sqlx::PgPool,
    delivery_id: &str,
    outcome: &str,
) -> Result<()> {
    if !matches!(outcome, "processed" | "ignored" | "failed_transient") {
        return Err(AppError::BadRequest("unknown webhook outcome".into()));
    }
    sqlx::query(
        "UPDATE github_webhook_deliveries SET outcome = $1
         WHERE delivery_id = $2 AND outcome IN ('pending', 'failed_transient')",
    )
    .bind(outcome)
    .bind(delivery_id)
    .execute(pool)
    .await
    .map_err(AppError::Database)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Installation → repository authorization — Phase 19B.4.
// ---------------------------------------------------------------------------

/// A repository proven reachable through an installation the caller owns.
///
/// Constructed only by [`authorize_installation_repo`]: holding one means
/// every link in the chain was resolved through GitHub, not trusted from a
/// browser-supplied `installation_id`/`owner`/`repo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedRepo {
    pub installation_id: i64,
    pub owner: String,
    pub repo: String,
}

/// Authorize one audit source through the full chain.
///
/// ```text
///   authenticated user → owned, usable installation (database)
///       ↓
///   installation token (memory only)
///       ↓
///   repository reachable under that token (GitHub is the authority)
///       ↓
///   AuthorizedRepo
/// ```
///
/// The claimed `owner`/`repo` are validated as path segments and then proven
/// against GitHub with the installation's own token: a 200 means the
/// installation genuinely has access, anything else is a classified refusal.
/// The token is used for this check and dropped — it never enters the
/// returned value, the job, or the execution.
pub async fn authorize_installation_repo(
    pool: &sqlx::PgPool,
    base_url: &str,
    identity: &AppIdentity,
    user_id: &str,
    installation_id: i64,
    owner: &str,
    repo: &str,
) -> Result<AuthorizedRepo> {
    let owner = validate_account_segment(owner)?;
    let repo = validate_account_segment(repo)?;

    // Link 1: the installation is known, unsuspended, and belongs to the
    // caller. All three are database facts checked before any network call.
    let installation = get_installation(pool, installation_id)
        .await?
        .ok_or_else(|| {
            AppError::NotFound("GitHub installation is unknown, revoked, or suspended".into())
        })?;
    if installation.suspended {
        return Err(AppError::NotFound(
            "GitHub installation is unknown, revoked, or suspended".into(),
        ));
    }
    if installation.installed_by_user_id != user_id {
        return Err(AppError::Forbidden(
            "GitHub installation does not belong to this account".into(),
        ));
    }

    // Link 2: a live token for that installation. Unknown/revoked between
    // the row read and now fails here, still memory-only.
    let token = exchange_installation_token(base_url, identity, installation_id).await?;

    // Link 3: GitHub itself decides whether the installation sees the
    // repository. The browser's claim is a question, not an answer.
    verify_installation_repo(base_url, token.token(), &owner, &repo).await?;

    Ok(AuthorizedRepo {
        installation_id,
        owner,
        repo,
    })
}

/// One account or repository path segment: GitHub's own charset, no slashes,
/// no traversal, no emptiness. Anything else never reaches a URL.
fn validate_account_segment(value: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
    {
        return Err(AppError::BadRequest(
            "repository owner and name must be plain GitHub path segments".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Prove `owner/repo` is reachable under an installation token.
///
/// Reuses the fetch phase's access-error mapping, so installation access
/// failures speak the same language as repository access failures: 404 never
/// distinguishes "missing" from "private" from "no access".
async fn verify_installation_repo(
    base_url: &str,
    token: &str,
    owner: &str,
    repo: &str,
) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(TOKEN_EXCHANGE_TIMEOUT)
        .user_agent("FireCrow-Scanner/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| AppError::Internal("GitHub repository check is unavailable".into()))?;
    let response = client
        .get(format!(
            "{}/repos/{owner}/{repo}",
            base_url.trim_end_matches('/')
        ))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                AppError::Timeout("GitHub repository check timed out".into())
            } else {
                AppError::HttpClientError("GitHub repository check failed".into())
            }
        })?;
    if response.status().is_success() {
        return Ok(());
    }
    Err(crate::agents::fetch::map_repo_access_error(
        response.status().as_u16(),
        true,
        None,
        owner,
        repo,
    ))
}

// ---------------------------------------------------------------------------
// GitHub App installation OAuth-style flow and repository persistence.
// ---------------------------------------------------------------------------

/// Public, non-secret metadata for a repository authorized through an
/// installation. The immutable numeric GitHub repository ID is canonical.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, sqlx::FromRow)]
pub struct GithubRepoInfo {
    pub repository_id: i64,
    pub owner: String,
    pub name: String,
    pub full_name: String,
    pub visibility: String,
    pub default_branch: String,
    pub html_url: String,
    pub installation_id: i64,
    pub authorized: bool,
}

/// What GitHub reports for one installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubInstallationInfo {
    pub installation_id: i64,
    pub account_id: i64,
    pub account_login: String,
    pub account_type: String,
    pub suspended: bool,
}

/// One installation owned by a Fire Crow user, with repository and status
/// metadata for the dashboard.
#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct GithubInstallationSummary {
    pub installation_id: i64,
    pub account_id: i64,
    pub account_login: String,
    pub account_type: String,
    pub suspended: bool,
    pub created_at: chrono::NaiveDateTime,
    pub updated_at: chrono::NaiveDateTime,
    pub authorized_repository_count: i64,
    pub last_verified_at: Option<chrono::NaiveDateTime>,
}

const INSTALL_STATE_TTL_MINUTES: i64 = 10;
const GITHUB_API_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const GITHUB_RESPONSE_MAX_BYTES: usize = 2 * 1024 * 1024;
const REPO_PAGES_MAX: usize = 10;
const REPO_PAGE_SIZE: usize = 100;

/// Create a short-lived, unpredictable, single-use state for the GitHub App
/// installation flow. Bound to the authenticated Fire Crow user.
pub async fn create_installation_state(
    pool: &sqlx::PgPool,
    user_id: &str,
    return_path: Option<&str>,
) -> Result<String> {
    use base64::Engine as _;
    use rand::RngCore;
    if user_id.trim().is_empty() {
        return Err(AppError::BadRequest(
            "installation state requires a user".into(),
        ));
    }
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let state = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let expires_at =
        (chrono::Utc::now() + chrono::Duration::minutes(INSTALL_STATE_TTL_MINUTES)).naive_utc();
    sqlx::query(
        "INSERT INTO github_installation_states (state, user_id, return_path, expires_at)
         VALUES ($1,$2,$3,$4)",
    )
    .bind(&state)
    .bind(user_id)
    .bind(return_path)
    .bind(expires_at)
    .execute(pool)
    .await
    .map_err(AppError::Database)?;
    // Opportunistic cleanup of expired, unused states.
    let _ = sqlx::query("DELETE FROM github_installation_states WHERE expires_at < NOW()")
        .execute(pool)
        .await;
    Ok(state)
}

/// Consume a state exactly once. Returns the bound user and return path.
pub async fn consume_installation_state(
    pool: &sqlx::PgPool,
    state: &str,
) -> Result<Option<(String, Option<String>)>> {
    if state.trim().is_empty() || state.len() > 256 {
        return Ok(None);
    }
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "UPDATE github_installation_states
            SET consumed_at = NOW()
          WHERE state = $1 AND consumed_at IS NULL AND expires_at > NOW()
          RETURNING user_id, return_path",
    )
    .bind(state)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Database)?;
    Ok(row)
}

async fn bounded_json_response(
    response: reqwest::Response,
    what: &str,
) -> Result<serde_json::Value> {
    if response
        .content_length()
        .is_some_and(|len| len > GITHUB_RESPONSE_MAX_BYTES as u64)
    {
        return Err(AppError::PayloadTooLarge);
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| AppError::HttpClientError(format!("{what} response unreadable")))?;
    if bytes.len() > GITHUB_RESPONSE_MAX_BYTES {
        return Err(AppError::PayloadTooLarge);
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| AppError::Internal(format!("{what} response was not valid JSON")))
}

/// Verify an installation exists and read its identity through the App JWT.
pub async fn fetch_installation_info(
    base_url: &str,
    identity: &AppIdentity,
    installation_id: i64,
) -> Result<GithubInstallationInfo> {
    if installation_id <= 0 {
        return Err(AppError::NotFound("GitHub installation is unknown".into()));
    }
    let jwt = identity.mint_jwt(chrono::Utc::now())?;
    let client = reqwest::Client::builder()
        .timeout(GITHUB_API_TIMEOUT)
        .user_agent("FireCrow-Scanner/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| AppError::Internal("GitHub App lookup is unavailable".into()))?;
    let response = client
        .get(format!(
            "{}/app/installations/{installation_id}",
            base_url.trim_end_matches('/')
        ))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("Authorization", format!("Bearer {jwt}"))
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                AppError::Timeout("GitHub installation lookup timed out".into())
            } else {
                AppError::HttpClientError("GitHub installation lookup failed".into())
            }
        })?;
    let status = response.status().as_u16();
    if status == 404 {
        return Err(AppError::NotFound("GitHub installation is unknown".into()));
    }
    if status == 401 {
        return Err(AppError::Unauthorized(
            "GitHub rejected the App credential".into(),
        ));
    }
    if status != 200 {
        return Err(AppError::HttpClientError(format!(
            "GitHub installation lookup returned HTTP {status}"
        )));
    }
    let body = bounded_json_response(response, "GitHub installation").await?;
    let account = body
        .get("account")
        .ok_or_else(|| AppError::Internal("GitHub installation has no account".into()))?;
    let account_id = account
        .get("id")
        .and_then(|value| value.as_i64())
        .filter(|id| *id > 0)
        .ok_or_else(|| AppError::Internal("GitHub installation has no account ID".into()))?;
    let account_login = account
        .get("login")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|login| !login.is_empty() && login.len() <= 255)
        .ok_or_else(|| AppError::Internal("GitHub installation has no account login".into()))?
        .to_string();
    let account_type = account
        .get("type")
        .and_then(|value| value.as_str())
        .filter(|kind| matches!(*kind, "User" | "Organization"))
        .ok_or_else(|| {
            AppError::Internal("GitHub installation has an unknown account type".into())
        })?
        .to_string();
    Ok(GithubInstallationInfo {
        installation_id,
        account_id,
        account_login,
        account_type,
        suspended: body
            .get("suspended_at")
            .map(|value| !value.is_null())
            .unwrap_or(false),
    })
}

/// How a user's right to link a GitHub App installation was proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallationAccessProof {
    /// Proven live via `GET /user/installations` with a GitHub App user token.
    /// Covers both personal and organization installations and reflects SAML/membership.
    UserInstallationsApi,
    /// Proven for a personal (`User`) installation because the App-JWT-verified
    /// `account.id` matches the user's immutable `users.github_id` from identity-only OAuth.
    PersonalAccountId,
    /// Proven for an organization installation because a signed GitHub webhook
    /// (`installation.created` / `new_permissions_accepted`) already bound this
    /// `installation_id` to `user_id` via `sender.id`.
    SignedWebhookOwnership,
}

/// Verify that a FireCrow user is authorized to claim `info` without broadening
/// user OAuth scopes beyond `read:user,user:email`.
///
/// GitHub's `GET /user/installations` only accepts GitHub App user-to-server
/// tokens (`ghu_...`); classic OAuth App tokens (`gho_...`) cannot call it.
/// When a classic OAuth token is in use, ownership falls back strictly to:
/// - `User` installations: exact match against immutable `users.github_id`.
/// - `Organization` installations: pre-existing row bound to `user_id` by a
///   cryptographically signed GitHub `installation` webhook (`sender.id`).
///
/// Never assumes organization ownership from an organization name or ID alone.
pub async fn verify_installation_access_for_user(
    pool: &sqlx::PgPool,
    base_url: &str,
    user_id: &str,
    user_github_id: Option<i64>,
    user_github_token: &str,
    info: &GithubInstallationInfo,
) -> Result<InstallationAccessProof> {
    if info.installation_id <= 0 {
        return Err(AppError::NotFound("GitHub installation is unknown".into()));
    }
    let token = user_github_token.trim();
    if token.is_empty() {
        return Err(AppError::Forbidden(
            "Sign in with GitHub to link your GitHub account before connecting repositories".into(),
        ));
    }

    // Classic OAuth App tokens (`gho_...`) are rejected by `GET /user/installations`.
    let try_user_installations_api = !token.starts_with("gho_");
    if try_user_installations_api {
        match verify_user_installation_membership(base_url, token, info.installation_id).await {
            Ok(()) => return Ok(InstallationAccessProof::UserInstallationsApi),
            // Explicit provider signal that this token is not a GitHub App user token:
            // fall through to the strict identity/webhook proof below.
            Err(AppError::HttpClientError(msg))
                if msg.contains("requires a GitHub App user access token") => {}
            Err(other) => return Err(other),
        }
    }

    match info.account_type.as_str() {
        "User" => {
            if user_github_id == Some(info.account_id) {
                Ok(InstallationAccessProof::PersonalAccountId)
            } else {
                Err(AppError::Forbidden(
                    "This personal GitHub installation does not belong to your linked GitHub account".into(),
                ))
            }
        }
        "Organization" => {
            let existing = get_installation(pool, info.installation_id).await?;
            match existing {
                Some(row) if row.installed_by_user_id == user_id => {
                    Ok(InstallationAccessProof::SignedWebhookOwnership)
                }
                _ => Err(AppError::Forbidden(
                    "Organization installation ownership could not be verified with an identity-only OAuth token. Complete organization admin approval so GitHub sends the signed installation webhook, or sign in through the GitHub App user authorization flow.".into(),
                )),
            }
        }
        _ => Err(AppError::Forbidden(
            "This GitHub installation has an unsupported account type".into(),
        )),
    }
}

/// Prove the linked GitHub user can see this installation. The user's OAuth
/// token (already linked to their Fire Crow account) is the authority; the
/// App JWT is never exposed and no repository permission is implied by login.
pub async fn verify_user_installation_membership(
    base_url: &str,
    user_github_token: &str,
    installation_id: i64,
) -> Result<()> {
    if installation_id <= 0 {
        return Err(AppError::NotFound("GitHub installation is unknown".into()));
    }
    if user_github_token.trim().is_empty() {
        return Err(AppError::Forbidden(
            "Sign in with GitHub to link your GitHub account before connecting repositories".into(),
        ));
    }
    let client = reqwest::Client::builder()
        .timeout(GITHUB_API_TIMEOUT)
        .user_agent("FireCrow-Scanner/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| AppError::Internal("GitHub membership check is unavailable".into()))?;
    for page in 1..=5 {
        let response = client
            .get(format!(
                "{}/user/installations?per_page={REPO_PAGE_SIZE}&page={page}",
                base_url.trim_end_matches('/')
            ))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header(
                "Authorization",
                format!("Bearer {}", user_github_token.trim()),
            )
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    AppError::Timeout("GitHub installation membership check timed out".into())
                } else {
                    AppError::HttpClientError("GitHub installation membership check failed".into())
                }
            })?;
        let status = response.status().as_u16();
        if status == 401 {
            return Err(AppError::Unauthorized(
                "Your GitHub session expired. Reconnect GitHub to continue.".into(),
            ));
        }
        if status == 403 {
            let body = bounded_json_response(response, "GitHub user installations error")
                .await
                .ok();
            let message = body
                .as_ref()
                .and_then(|v| v.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_lowercase();
            if message.contains("github app") || message.contains("user-to-server") {
                return Err(AppError::HttpClientError(
                    "GitHub installation membership check requires a GitHub App user access token"
                        .into(),
                ));
            }
            return Err(AppError::Forbidden(
                "This GitHub installation is not accessible from your linked GitHub account".into(),
            ));
        }
        if status != 200 {
            return Err(AppError::HttpClientError(format!(
                "GitHub installation membership check returned HTTP {status}"
            )));
        }
        let body = bounded_json_response(response, "GitHub user installations").await?;
        let items = body
            .get("installations")
            .and_then(|value| value.as_array())
            .cloned()
            .unwrap_or_default();
        if items
            .iter()
            .any(|item| item.get("id").and_then(|value| value.as_i64()) == Some(installation_id))
        {
            return Ok(());
        }
        if items.len() < REPO_PAGE_SIZE {
            break;
        }
    }
    Err(AppError::Forbidden(
        "This GitHub installation is not accessible from your linked GitHub account".into(),
    ))
}

fn parse_repo_entry(item: &serde_json::Value, installation_id: i64) -> Option<GithubRepoInfo> {
    let repository_id = item.get("id").and_then(|value| value.as_i64())?;
    if repository_id <= 0 {
        return None;
    }
    let full_name = item
        .get("full_name")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|name| !name.is_empty() && name.len() <= 512)?;
    let owner = item
        .get("owner")
        .and_then(|owner| owner.get("login"))
        .and_then(|value| value.as_str())
        .or_else(|| full_name.split_once('/').map(|(owner, _)| owner))
        .unwrap_or("")
        .trim()
        .to_string();
    let name = item
        .get("name")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| {
            full_name
                .split_once('/')
                .map(|(_, name)| name)
                .unwrap_or("")
        });
    if owner.is_empty() || name.is_empty() {
        return None;
    }
    let private = item
        .get("private")
        .and_then(|value| value.as_bool())
        .unwrap_or(item.get("visibility").and_then(|value| value.as_str()) != Some("public"));
    let default_branch = item
        .get("default_branch")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|branch| !branch.is_empty())
        .unwrap_or("main")
        .to_string();
    let html_url = item
        .get("html_url")
        .and_then(|value| value.as_str())
        .filter(|url| url.starts_with("https://github.com/"))
        .unwrap_or("")
        .to_string();
    Some(GithubRepoInfo {
        repository_id,
        owner,
        name: name.to_string(),
        full_name: full_name.to_string(),
        visibility: if private { "private" } else { "public" }.to_string(),
        default_branch,
        html_url,
        installation_id,
        authorized: true,
    })
}

/// List repositories the installation can currently access, through a
/// short-lived installation token (memory only).
pub async fn fetch_installation_repositories(
    base_url: &str,
    identity: &AppIdentity,
    installation_id: i64,
) -> Result<Vec<GithubRepoInfo>> {
    let token = exchange_installation_token(base_url, identity, installation_id).await?;
    let client = reqwest::Client::builder()
        .timeout(GITHUB_API_TIMEOUT)
        .user_agent("FireCrow-Scanner/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| AppError::Internal("GitHub repository lookup is unavailable".into()))?;
    let mut repos = Vec::new();
    for page in 1..=REPO_PAGES_MAX {
        let response = client
            .get(format!(
                "{}/installation/repositories?per_page={REPO_PAGE_SIZE}&page={page}",
                base_url.trim_end_matches('/')
            ))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("Authorization", format!("Bearer {}", token.token()))
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    AppError::Timeout("GitHub repository lookup timed out".into())
                } else {
                    AppError::HttpClientError("GitHub repository lookup failed".into())
                }
            })?;
        let status = response.status().as_u16();
        if status == 401 || status == 403 || status == 404 {
            return Err(AppError::NotFound(
                "GitHub installation is unknown, revoked, or suspended".into(),
            ));
        }
        if status != 200 {
            return Err(AppError::HttpClientError(format!(
                "GitHub repository lookup returned HTTP {status}"
            )));
        }
        let body = bounded_json_response(response, "GitHub installation repositories").await?;
        let items = body
            .get("repositories")
            .and_then(|value| value.as_array())
            .cloned()
            .unwrap_or_default();
        for item in &items {
            if let Some(repo) = parse_repo_entry(item, installation_id) {
                repos.push(repo);
            }
        }
        if items.len() < REPO_PAGE_SIZE {
            break;
        }
    }
    repos.sort_by_key(|a| a.full_name.to_lowercase());
    repos.dedup_by(|a, b| a.repository_id == b.repository_id);
    Ok(repos)
}

/// Persist the installation's currently authorized repositories. Any repository
/// previously stored but no longer returned by GitHub is marked unauthorized,
/// so it disappears from scans immediately after removal/revocation.
pub async fn sync_installation_repositories(
    pool: &sqlx::PgPool,
    installation_id: i64,
    repos: &[GithubRepoInfo],
) -> Result<usize> {
    let mut tx = pool.begin().await.map_err(AppError::Database)?;
    // Only de-authorize the rows GitHub says are gone. Old metadata stays for
    // historical report references, but `authorized=false` blocks new scans.
    sqlx::query(
        "UPDATE github_installation_repositories
            SET authorized = false, updated_at = NOW()
          WHERE installation_id = $1
            AND NOT (repository_id = ANY($2))",
    )
    .bind(installation_id)
    .bind(
        repos
            .iter()
            .map(|repo| repo.repository_id)
            .collect::<Vec<_>>(),
    )
    .execute(&mut *tx)
    .await
    .map_err(AppError::Database)?;

    for repo in repos {
        sqlx::query(
            "INSERT INTO github_installation_repositories
                (installation_id, repository_id, owner, name, full_name, visibility,
                 default_branch, html_url, authorized, last_verified_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,true,NOW(),NOW())
             ON CONFLICT (installation_id, repository_id) DO UPDATE SET
                owner = EXCLUDED.owner,
                name = EXCLUDED.name,
                full_name = EXCLUDED.full_name,
                visibility = EXCLUDED.visibility,
                default_branch = EXCLUDED.default_branch,
                html_url = EXCLUDED.html_url,
                authorized = true,
                last_verified_at = NOW(),
                updated_at = NOW()",
        )
        .bind(installation_id)
        .bind(repo.repository_id)
        .bind(&repo.owner)
        .bind(&repo.name)
        .bind(&repo.full_name)
        .bind(&repo.visibility)
        .bind(&repo.default_branch)
        .bind(&repo.html_url)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;
    }
    tx.commit().await.map_err(AppError::Database)?;
    Ok(repos.len())
}

/// Apply repository add/remove webhook actions without trusting names.
pub async fn apply_installation_repo_event(
    pool: &sqlx::PgPool,
    installation_id: i64,
    action: &str,
    repositories: &[serde_json::Value],
) -> Result<()> {
    if installation_id <= 0 {
        return Ok(());
    }
    let mut tx = pool.begin().await.map_err(AppError::Database)?;
    for item in repositories {
        let Some(repo) = parse_repo_entry(item, installation_id) else {
            continue;
        };
        if action == "removed" {
            sqlx::query(
                "UPDATE github_installation_repositories
                    SET authorized = false, updated_at = NOW()
                  WHERE installation_id = $1 AND repository_id = $2",
            )
            .bind(installation_id)
            .bind(repo.repository_id)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;
        } else if action == "added" {
            sqlx::query(
                "INSERT INTO github_installation_repositories
                    (installation_id, repository_id, owner, name, full_name, visibility,
                     default_branch, html_url, authorized, last_verified_at, updated_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,true,NOW(),NOW())
                 ON CONFLICT (installation_id, repository_id) DO UPDATE SET
                    owner = EXCLUDED.owner, name = EXCLUDED.name,
                    full_name = EXCLUDED.full_name, visibility = EXCLUDED.visibility,
                    default_branch = EXCLUDED.default_branch, html_url = EXCLUDED.html_url,
                    authorized = true, last_verified_at = NOW(), updated_at = NOW()",
            )
            .bind(installation_id)
            .bind(repo.repository_id)
            .bind(&repo.owner)
            .bind(&repo.name)
            .bind(&repo.full_name)
            .bind(&repo.visibility)
            .bind(&repo.default_branch)
            .bind(&repo.html_url)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;
        }
    }
    tx.commit().await.map_err(AppError::Database)?;
    Ok(())
}

/// Installations owned by a Fire Crow user, with status and counts.
pub async fn list_user_installations(
    pool: &sqlx::PgPool,
    user_id: &str,
) -> Result<Vec<GithubInstallationSummary>> {
    sqlx::query_as::<_, GithubInstallationSummary>(
        "SELECT gi.installation_id, gi.account_id, gi.account_login, gi.account_type,
                gi.suspended, gi.created_at, gi.updated_at,
                (SELECT COUNT(*) FROM github_installation_repositories r
                  WHERE r.installation_id = gi.installation_id AND r.authorized)::bigint
                    AS authorized_repository_count,
                (SELECT MAX(r.last_verified_at) FROM github_installation_repositories r
                  WHERE r.installation_id = gi.installation_id) AS last_verified_at
           FROM github_installations gi
          WHERE gi.installed_by_user_id = $1
          ORDER BY gi.created_at DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(AppError::Database)
}

/// Authorized repositories for one owned installation.
pub async fn list_installation_repositories_for_user(
    pool: &sqlx::PgPool,
    user_id: &str,
    installation_id: i64,
) -> Result<Vec<GithubRepoInfo>> {
    if installation_id <= 0 {
        return Err(AppError::NotFound("GitHub installation not found".into()));
    }
    let owner: Option<(String,)> = sqlx::query_as(
        "SELECT installed_by_user_id FROM github_installations WHERE installation_id = $1",
    )
    .bind(installation_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Database)?;
    match owner {
        Some((owner,)) if owner == user_id => {}
        _ => return Err(AppError::NotFound("GitHub installation not found".into())),
    }
    sqlx::query_as::<_, GithubRepoInfo>(
        "SELECT repository_id, owner, name, full_name, visibility, default_branch,
                html_url, installation_id, authorized
           FROM github_installation_repositories
          WHERE installation_id = $1 AND authorized = true
          ORDER BY lower(full_name)",
    )
    .bind(installation_id)
    .fetch_all(pool)
    .await
    .map_err(AppError::Database)
}

/// Every currently authorized repository across the user's usable
/// installations.
pub async fn list_user_authorized_repositories(
    pool: &sqlx::PgPool,
    user_id: &str,
) -> Result<Vec<GithubRepoInfo>> {
    sqlx::query_as::<_, GithubRepoInfo>(
        "SELECT r.repository_id, r.owner, r.name, r.full_name, r.visibility,
                r.default_branch, r.html_url, r.installation_id, r.authorized
           FROM github_installation_repositories r
           JOIN github_installations gi ON gi.installation_id = r.installation_id
          WHERE gi.installed_by_user_id = $1
            AND gi.suspended = false
            AND r.authorized = true
          ORDER BY lower(r.full_name)",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(AppError::Database)
}

/// Resolve an authorized repository record owned by `user_id` by full name.
pub async fn find_authorized_repository(
    pool: &sqlx::PgPool,
    user_id: &str,
    owner: &str,
    repo: &str,
) -> Result<Option<(i64, i64)>> {
    let full_name = format!("{}/{}", owner.trim(), repo.trim());
    sqlx::query_as::<_, (i64, i64)>(
        "SELECT r.installation_id, r.repository_id
           FROM github_installation_repositories r
           JOIN github_installations gi ON gi.installation_id = r.installation_id
          WHERE gi.installed_by_user_id = $1
            AND gi.suspended = false
            AND r.authorized = true
            AND lower(r.full_name) = lower($2)
          ORDER BY r.last_verified_at DESC
          LIMIT 1",
    )
    .bind(user_id)
    .bind(&full_name)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Database)
}
