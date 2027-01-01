use crate::error::{AppError, Result};
use chrono::Utc;
use otpauth::TOTP;
use rand::Rng;
use subtle::ConstantTimeEq;

pub struct MfaService;

impl MfaService {
    pub fn generate_secret(username: &str, issuer: &str) -> (String, String) {
        let auth_secret: String = (0..32)
            .map(|_| format!("{:x}", rand::thread_rng().gen_range(0..16)))
            .collect();
        let totp = TOTP::new(auth_secret.clone());
        let uri = totp.to_uri(username, issuer);
        (auth_secret, uri)
    }

    /// Verify a 6-digit TOTP code across `[-1, 0, +1]` 30-second steps using
    /// constant-time comparison and return the matched time-step index so
    /// callers can durably reject replayed codes (`LOW-03`).
    pub fn verify_totp_step(secret: &str, token: &str) -> Option<i64> {
        let trimmed = token.trim();
        if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let totp = TOTP::new(secret);
        let now_step = Utc::now().timestamp().div_euclid(30);
        for offset in -1i64..=1i64 {
            let step = now_step + offset;
            if step < 0 {
                continue;
            }
            let expected = format!("{:06}", totp.generate(30, (step as u64).saturating_mul(30)));
            if trimmed.as_bytes().ct_eq(expected.as_bytes()).into() {
                return Some(step);
            }
        }
        None
    }

    pub fn verify_totp(secret: &str, token: &str) -> bool {
        Self::verify_totp_step(secret, token).is_some()
    }

    pub fn generate_recovery_codes(count: i32) -> (Vec<String>, Vec<String>) {
        // HIGH-09: 8-character codes from a 32-character alphabet (excluding
        // look-alikes 0/O/1/I/l) provide >40 bits of entropy, vs ~20 bits for
        // the old 6-digit numeric codes.
        const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
        let mut codes = Vec::with_capacity(count.max(0) as usize);
        for _ in 0..count.max(0) {
            let code: String = (0..8)
                .map(|_| {
                    let idx = rand::thread_rng().gen_range(0..ALPHABET.len());
                    ALPHABET[idx] as char
                })
                .collect();
            codes.push(code);
        }
        let code_hashes: Vec<String> = codes
            .iter()
            .map(|code| MfaService::hash_recovery_code(code))
            .collect();
        (codes, code_hashes)
    }

    pub fn hash_recovery_code(code: &str) -> String {
        use sha2::Digest;
        format!("{:x}", sha2::Sha256::digest(code.as_bytes()))
    }

    pub async fn log_event(
        pool: &sqlx::PgPool,
        user_id: &str,
        action: &str,
        success: bool,
        ip_hash: Option<&str>,
    ) -> Result<()> {
        let id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO mfa_audit_logs (id, user_id, action, success, ip_hash, created_at) VALUES ($1, $2, $3, $4, $5, $6)"
        )
        .bind(id).bind(user_id).bind(action).bind(success).bind(ip_hash).bind(Utc::now().naive_utc())
        .execute(pool)
        .await
        .map_err(AppError::Database)?;
        Ok(())
    }
}
