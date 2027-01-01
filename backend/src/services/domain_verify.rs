use crate::error::{AppError, Result};
use crate::models::DomainVerification;
use crate::services::crypto::CryptoManager;
use chrono::Utc;
use rand::Rng;
use std::net::IpAddr;
use std::sync::Arc;

/// Validate a bare DNS hostname strictly (no schemes, paths, ports, wildcards,
/// IP literals, whitespace, leading/trailing/consecutive dots, or >253 chars).
fn validate_hostname(raw: &str) -> Result<String> {
    let domain = raw.trim().to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 {
        return Err(AppError::BadRequest("Invalid domain name".into()));
    }
    if domain.contains("://")
        || domain.contains('/')
        || domain.contains('\\')
        || domain.contains('?')
        || domain.contains('#')
        || domain.contains(':')
        || domain.contains('*')
        || domain.contains('[')
        || domain.contains(']')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || domain.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AppError::BadRequest(
            "Domain must be a plain hostname without scheme, path, port, or wildcard".into(),
        ));
    }
    if domain.parse::<IpAddr>().is_ok() {
        return Err(AppError::BadRequest(
            "IP addresses are not permitted for domain verification".into(),
        ));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(AppError::BadRequest(
            "Domain must include at least one dot (e.g. example.com)".into(),
        ));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(AppError::BadRequest("Invalid domain label".into()));
        }
    }
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(AppError::BadRequest(
            "Top-level domain must not be purely numeric".into(),
        ));
    }
    Ok(domain)
}

fn redact_encrypted_token(mut verification: DomainVerification) -> DomainVerification {
    verification.verification_token.clear();
    verification
}

pub struct DomainVerifyService;
impl DomainVerifyService {
    pub async fn initiate(
        pool: &sqlx::PgPool,
        crypto: &Arc<CryptoManager>,
        user_id: &str,
        domain: &str,
    ) -> Result<DomainVerification> {
        let domain = validate_hostname(domain)?;
        let id = uuid::Uuid::new_v4().to_string();
        let verification_token: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(32)
            .map(char::from)
            .collect();
        let encrypted_token = crypto.encrypt_secret(&verification_token)?;
        let row = sqlx::query_as::<_, DomainVerification>(
            r#"INSERT INTO domain_verifications (id, user_id, domain, verification_token, verified, created_at, dns_txt_name, dns_txt_value, html_meta_name, html_meta_content, well_known_path, well_known_content)
               VALUES ($1,$2,$3,$4,false,$5,$6,$7,$8,$9,$10,$11) RETURNING *"#
        )
        .bind(id.clone()).bind(user_id).bind(&domain).bind(encrypted_token).bind(Utc::now().naive_utc())
        .bind(format!("_firecrow-verify.{}", domain)).bind(format!("firecrow-verify={}", &verification_token[..16]))
        .bind(format!("firecrow-verify-{}", &id[..8])).bind(verification_token.clone())
        .bind(format!("/.well-known/firecrow/{}", &id[..8])).bind(verification_token)
        .fetch_one(pool).await.map_err(AppError::Database)?;
        Ok(redact_encrypted_token(row))
    }
    pub async fn list(pool: &sqlx::PgPool, user_id: &str) -> Result<Vec<DomainVerification>> {
        let rows = sqlx::query_as::<_, DomainVerification>(
            "SELECT * FROM domain_verifications WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?;
        Ok(rows.into_iter().map(redact_encrypted_token).collect())
    }
    pub async fn check(
        pool: &sqlx::PgPool,
        _crypto: &Arc<CryptoManager>,
        id: &str,
        user_id: &str,
        _method: &str,
    ) -> Result<DomainVerification> {
        let exists: Option<(String,)> =
            sqlx::query_as("SELECT id FROM domain_verifications WHERE id = $1 AND user_id = $2")
                .bind(id)
                .bind(user_id)
                .fetch_optional(pool)
                .await
                .map_err(AppError::Database)?;
        if exists.is_none() {
            return Err(AppError::NotFound("Domain verification not found".into()));
        }
        // HIGH-18: do not decrypt stored token or falsely report verification
        // when live DNS/HTTP ownership probing is not enabled.
        Err(AppError::NotImplemented(
            "Live domain ownership probing is not enabled in this build".into(),
        ))
    }
    pub async fn delete(pool: &sqlx::PgPool, id: &str, user_id: &str) -> Result<bool> {
        let r = sqlx::query("DELETE FROM domain_verifications WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(pool)
            .await
            .map_err(AppError::Database)?;
        Ok(r.rows_affected() > 0)
    }
}
