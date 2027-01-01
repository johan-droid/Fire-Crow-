//! Storage service with support for Local disk storage and Cloudflare R2 (S3-compatible).

use crate::error::{AppError, Result};
use axum::async_trait;
use mime_guess::MimeGuess;

use aws_credential_types::Credentials;
use aws_sdk_s3::config::{Builder as ConfigBuilder, Region};
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::Client as S3Client;

#[async_trait]
pub trait StorageBackend: Send + Sync {
    async fn upload(&self, data: Vec<u8>, key: &str, content_type: &str) -> Result<String>;
    async fn download(&self, key: &str) -> Result<Vec<u8>>;
    async fn delete(&self, key: &str) -> Result<()>;
    async fn presigned_url(&self, key: &str, expires_secs: i64) -> Result<String>;
}

pub struct S3StorageBackend {
    client: S3Client,
    bucket: String,
    endpoint: Option<String>,
}

impl S3StorageBackend {
    pub async fn new(
        endpoint: Option<String>,
        access_key: &str,
        secret_key: &str,
        bucket: &str,
        region: &str,
    ) -> Result<Self> {
        let reg_str = if region.is_empty() {
            "auto".to_string()
        } else {
            region.to_string()
        };
        let credentials = Credentials::new(access_key, secret_key, None, None, "r2_provider");
        let mut builder = ConfigBuilder::new()
            .credentials_provider(credentials)
            .region(Region::new(reg_str))
            // The AWS SDK requires an explicit behavior version; without it,
            // `build()` panics at startup whenever R2 is fully configured. Set
            // it here so a configured R2 initializes cleanly instead of
            // crashing the process.
            .behavior_version_latest()
            .force_path_style(true);

        if let Some(ep) = &endpoint {
            if !ep.is_empty() {
                builder = builder.endpoint_url(ep);
            }
        }

        let config = builder.build();
        let client = S3Client::from_conf(config);

        Ok(Self {
            client,
            bucket: bucket.into(),
            endpoint,
        })
    }
}

/// Validate a storage object key to prevent path traversal, null bytes,
/// backslashes, empty segments, and leading/trailing slashes.
fn validate_storage_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.starts_with('/')
        || key.ends_with('/')
        || key.contains('\\')
        || key.contains('\0')
    {
        return Err(AppError::Forbidden("Invalid key".into()));
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(AppError::Forbidden("Invalid key".into()));
        }
    }
    Ok(())
}

#[async_trait]
impl StorageBackend for S3StorageBackend {
    async fn upload(&self, data: Vec<u8>, key: &str, content_type: &str) -> Result<String> {
        validate_storage_key(key)?;
        tracing::info!(
            "Cloudflare R2 / S3 uploading object: bucket={}, key={}, size={}",
            self.bucket,
            key,
            data.len()
        );
        let body = ByteStream::from(data);
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .body(body)
            .content_type(content_type)
            .send()
            .await
            .map_err(|e| AppError::StorageError(format!("Cloudflare R2 upload error: {}", e)))?;

        Ok(key.to_string())
    }

    async fn download(&self, key: &str) -> Result<Vec<u8>> {
        validate_storage_key(key)?;
        tracing::info!(
            "Cloudflare R2 / S3 downloading object: bucket={}, key={}",
            self.bucket,
            key
        );
        let output = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| {
                use aws_sdk_s3::error::SdkError;
                match &e {
                    SdkError::ServiceError(ctx) => classify_get_object_error(ctx.err()),
                    _ => AppError::StorageError(format!("Cloudflare R2 download error: {e}")),
                }
            })?;

        // F-02-10 (ZT-06-10): reject oversized objects both from Content-Length
        // and while streaming chunk-by-chunk (so a missing/lying Content-Length
        // cannot exhaust memory).
        let max_bytes = crate::agents::fetch::MAX_DOWNLOAD_BYTES;
        if output
            .content_length()
            .is_some_and(|len| len > max_bytes as i64)
        {
            return Err(AppError::PayloadTooLarge);
        }

        let mut stream = output.body;
        let mut data = Vec::new();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|e| {
                AppError::StorageError(format!("Failed reading R2 response body: {}", e))
            })?;
            if (data.len().saturating_add(chunk.len())) as u64 > max_bytes {
                return Err(AppError::PayloadTooLarge);
            }
            data.extend_from_slice(&chunk);
        }

        Ok(data)
    }

    async fn delete(&self, key: &str) -> Result<()> {
        validate_storage_key(key)?;
        tracing::info!(
            "Cloudflare R2 / S3 deleting object: bucket={}, key={}",
            self.bucket,
            key
        );
        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| AppError::StorageError(format!("Cloudflare R2 delete error: {}", e)))?;
        Ok(())
    }

    async fn presigned_url(&self, key: &str, expires_secs: i64) -> Result<String> {
        validate_storage_key(key)?;
        // Clamp to 1s..=1h so negative values cannot wrap to a huge u64.
        let clamped_secs = expires_secs.clamp(1, 3600) as u64;
        let expires = aws_sdk_s3::presigning::PresigningConfig::expires_in(
            std::time::Duration::from_secs(clamped_secs),
        )
        .map_err(|e| AppError::StorageError(format!("Invalid expiration: {}", e)))?;
        let presigned = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .presigned(expires)
            .await
            .map_err(|e| AppError::StorageError(format!("Presigning failed: {}", e)))?;
        Ok(presigned.uri().to_string())
    }
}

pub struct LocalStorageBackend {
    base_dir: std::path::PathBuf,
}

impl LocalStorageBackend {
    pub fn new(base_dir: impl AsRef<std::path::Path>) -> Self {
        let base = base_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&base).ok();
        Self { base_dir: base }
    }

    fn resolve_safe_path(&self, key: &str, must_exist: bool) -> Result<std::path::PathBuf> {
        validate_storage_key(key)?;
        let canonical_base = std::fs::canonicalize(&self.base_dir)
            .map_err(|e| AppError::StorageError(format!("{e}")))?;

        let mut candidate = canonical_base.clone();
        for segment in key.split('/') {
            candidate.push(segment);
            match std::fs::symlink_metadata(&candidate) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(AppError::Forbidden("Symlinks are not allowed".into()));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(AppError::StorageError(format!("{e}"))),
            }
        }

        if must_exist {
            let canonical_target = std::fs::canonicalize(&candidate).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    AppError::NotFound("Stored object not found".into())
                } else {
                    AppError::StorageError(format!("{e}"))
                }
            })?;
            if !canonical_target.starts_with(&canonical_base) {
                return Err(AppError::Forbidden("Invalid key".into()));
            }
            Ok(canonical_target)
        } else {
            if !candidate.starts_with(&canonical_base) {
                return Err(AppError::Forbidden("Invalid key".into()));
            }
            Ok(candidate)
        }
    }
}

#[async_trait]
impl StorageBackend for LocalStorageBackend {
    async fn upload(&self, data: Vec<u8>, key: &str, _content_type: &str) -> Result<String> {
        let path = self.resolve_safe_path(key, false)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| AppError::StorageError(format!("{e}")))?;
        }
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts
            .open(&path)
            .map_err(|e| AppError::StorageError(format!("{e}")))?;
        file.write_all(&data)
            .map_err(|e| AppError::StorageError(format!("{e}")))?;
        Ok(key.to_string())
    }

    async fn download(&self, key: &str) -> Result<Vec<u8>> {
        use std::io::Read;
        let path = self.resolve_safe_path(key, true)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(&path).map_err(|e| {
            // A DB row whose backing object is gone (retention sweep, manual
            // deletion, half-completed upload) is a missing resource, not a
            // server fault: 404 lets the client distinguish "no such artifact"
            // from a storage outage.
            if e.kind() == std::io::ErrorKind::NotFound {
                AppError::NotFound("Stored object not found".into())
            } else {
                AppError::StorageError(format!("{e}"))
            }
        })?;
        // F-02-10 (ZT-06-10) & MED-20: check fstat on the open descriptor (no
        // TOCTOU) and enforce the ceiling with a bounded read in case the file
        // grows while being read.
        let max_bytes = crate::agents::fetch::MAX_DOWNLOAD_BYTES;
        if let Ok(meta) = file.metadata() {
            if meta.len() > max_bytes {
                return Err(AppError::PayloadTooLarge);
            }
        }
        let mut buf = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| AppError::StorageError(format!("{e}")))?;
        if buf.len() as u64 > max_bytes {
            return Err(AppError::PayloadTooLarge);
        }
        Ok(buf)
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let path = self.resolve_safe_path(key, true)?;
        std::fs::remove_file(path).map_err(|e| AppError::StorageError(format!("{e}")))
    }

    async fn presigned_url(&self, key: &str, _expires_secs: i64) -> Result<String> {
        validate_storage_key(key)?;
        Err(AppError::NotImplemented(
            "presigned URLs require S3/R2 storage".into(),
        ))
    }
}

pub struct StorageService {
    pub s3_backend: Option<S3StorageBackend>,
    pub local_backend: LocalStorageBackend,
    bucket: String,
}

impl StorageService {
    /// Build the storage service, selecting the backend **explicitly**.
    ///
    /// Durable (R2/S3) storage is used only when it is *fully* configured. The
    /// failure modes that used to silently fall back to local disk are now
    /// startup errors:
    ///
    /// * Partially configured R2 (some fields set, others empty) → error. A
    ///   half-configured deployment is a misconfiguration, not a license to
    ///   store artifacts somewhere the operator did not choose.
    /// * Fully configured but uninitialized R2 → the constructor error is
    ///   propagated, not swallowed into local disk.
    ///
    /// When *no* R2 field is set at all, local storage is selected deliberately
    /// (the development default) and logged as EPHEMERAL so an operator can
    /// never mistake it for durable storage. See the module docs: Render's
    /// local filesystem is not durable.
    pub async fn new(
        endpoint: Option<String>,
        access_key: &str,
        secret_key: &str,
        bucket: &str,
        local_dir: impl AsRef<std::path::Path>,
        region: &str,
    ) -> Result<Self> {
        let set = |s: &str| !s.trim().is_empty();
        let endpoint_set = endpoint.as_deref().is_some_and(set);
        let access_set = set(access_key);
        let secret_set = set(secret_key);
        let bucket_set = set(bucket);
        let any = endpoint_set || access_set || secret_set || bucket_set;
        let all = endpoint_set && access_set && secret_set && bucket_set;

        if any && !all {
            return Err(AppError::StorageError(
                "Durable R2 storage is partially configured: set R2_ENDPOINT_URL, \
                 R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, and R2_BUCKET_NAME together, or set \
                 none to use local (ephemeral) storage."
                    .into(),
            ));
        }

        let s3_backend = if all {
            Some(S3StorageBackend::new(endpoint, access_key, secret_key, bucket, region).await?)
        } else {
            // Explicit local-only mode (development). Artifacts here are
            // EPHEMERAL — lost on restart, redeploy, or instance replacement.
            tracing::warn!(
                "R2 storage is not configured; artifacts are stored on the LOCAL filesystem and \
                 are EPHEMERAL. Configure R2_* for durable storage in production."
            );
            None
        };

        Ok(Self {
            s3_backend,
            local_backend: LocalStorageBackend::new(local_dir),
            bucket: bucket.into(),
        })
    }

    pub async fn download_artifact(&self, key: &str) -> Result<Vec<u8>> {
        if let Some(s3) = &self.s3_backend {
            s3.download(key).await
        } else {
            self.local_backend.download(key).await
        }
    }

    pub async fn upload_artifact(
        &self,
        data: Vec<u8>,
        artifact_type: &str,
        file_name: &str,
        job_id: &str,
    ) -> Result<(String, String)> {
        use sha2::{Digest, Sha256};
        if job_id.trim().is_empty()
            || job_id.contains('/')
            || job_id.contains('\\')
            || job_id.contains("..")
            || artifact_type.trim().is_empty()
            || artifact_type.contains('/')
            || artifact_type.contains('\\')
            || artifact_type.contains("..")
            || file_name.trim().is_empty()
            || file_name.contains('/')
            || file_name.contains('\\')
            || file_name.contains("..")
        {
            return Err(AppError::BadRequest("Invalid artifact path segment".into()));
        }
        let key = format!(
            "artifacts/{}/{}/{}",
            job_id.trim(),
            artifact_type.trim(),
            file_name.trim()
        );
        let sha256 = format!("{:x}", Sha256::digest(&data));
        let content_type = MimeGuess::from_path(file_name)
            .first_or_octet_stream()
            .to_string();
        if let Some(s3) = &self.s3_backend {
            s3.upload(data, &key, &content_type).await?;
        } else {
            self.local_backend.upload(data, &key, &content_type).await?;
        }
        Ok((key, sha256))
    }
}

/// Classify a GetObject service error: only a confirmed missing key is a 404.
/// Access denials, missing buckets (unmodeled here), archived-object state,
/// throttling, and transport failures stay 5xx, so a permissions or
/// infrastructure problem is never misreported as "no such artifact".
/// Mirrors the local backend's `NotFound` mapping for the same condition.
fn classify_get_object_error(err: &aws_sdk_s3::operation::get_object::GetObjectError) -> AppError {
    if err.is_no_such_key() {
        AppError::NotFound("Stored object not found".into())
    } else {
        AppError::StorageError(format!("Cloudflare R2 download error: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-02-10 (ZT-06-10): artifact downloads are bounded by the documented
    /// 100 MiB cap — an oversized object is rejected BEFORE it is materialized
    /// in memory, and an under-cap object still round-trips. The over-cap file
    /// is sparse (`File::set_len`), so the test costs no disk.
    #[tokio::test]
    async fn local_download_enforces_the_artifact_size_bound() {
        let dir = std::env::temp_dir().join(format!("fc-artifact-cap-{}", uuid::Uuid::new_v4()));
        let backend = LocalStorageBackend::new(&dir);

        let big = dir.join("artifacts/job1/report.bin");
        std::fs::create_dir_all(big.parent().unwrap()).unwrap();
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(crate::agents::fetch::MAX_DOWNLOAD_BYTES + 1)
            .unwrap();
        drop(f);
        let err = backend
            .download("artifacts/job1/report.bin")
            .await
            .expect_err("over-cap artifact must be rejected");
        assert!(
            matches!(err, AppError::PayloadTooLarge),
            "expected PayloadTooLarge, got {err:?}"
        );

        std::fs::write(dir.join("artifacts/job1/small.bin"), b"ok").unwrap();
        let bytes = backend
            .download("artifacts/job1/small.bin")
            .await
            .expect("under-cap artifact downloads");
        assert_eq!(bytes, b"ok");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_s3_key_maps_to_not_found_without_masking_other_failures() {
        use aws_sdk_s3::operation::get_object::GetObjectError;
        use aws_sdk_s3::types::error::NoSuchKey;

        let missing = GetObjectError::NoSuchKey(
            NoSuchKey::builder()
                .message("The specified key does not exist.")
                .build(),
        );
        assert!(
            matches!(classify_get_object_error(&missing), AppError::NotFound(_)),
            "a confirmed missing key must be a 404 like the local backend"
        );

        // Anything else — archived state, unmodeled service errors — stays a
        // 5xx so outages and permission problems are never reported as
        // "no such artifact".
        let archived = GetObjectError::unhandled("InvalidObjectState");
        assert!(
            matches!(
                classify_get_object_error(&archived),
                AppError::StorageError(_)
            ),
            "non-key failures must stay server errors"
        );
    }

    /// Durable-storage selection is explicit and fail-closed: a *partially*
    /// configured R2 (some fields set, others empty) is a startup error, never
    /// a silent fall-back to ephemeral local disk.
    #[tokio::test]
    async fn partial_r2_configuration_fails_closed() {
        // Endpoint present, but the access key is missing.
        let err = StorageService::new(
            Some("https://account.r2.cloudflarestorage.com".into()),
            "", // missing access key
            "secret",
            "bucket",
            std::env::temp_dir(),
            "auto",
        )
        .await;
        assert!(
            err.is_err(),
            "partial R2 config must be rejected, not silently local"
        );

        // Access key present, but the endpoint is missing.
        let err = StorageService::new(
            None,
            "access",
            "secret",
            "bucket",
            std::env::temp_dir(),
            "auto",
        )
        .await;
        assert!(err.is_err(), "partial R2 config must be rejected");
    }

    /// With no R2 field set at all, local storage is selected deliberately (the
    /// development default) and no S3 backend is built.
    #[tokio::test]
    async fn no_r2_config_selects_local_explicitly() {
        let svc = StorageService::new(None, "", "", "", std::env::temp_dir(), "auto")
            .await
            .expect("local-only mode must build");
        assert!(
            svc.s3_backend.is_none(),
            "no R2 configured means no S3 backend"
        );
    }

    /// A fully configured R2 selects the S3 backend (no silent local fallback).
    #[tokio::test]
    async fn full_r2_config_selects_the_s3_backend() {
        let svc = StorageService::new(
            Some("https://account.r2.cloudflarestorage.com".into()),
            "access",
            "secret",
            "bucket",
            std::env::temp_dir(),
            "auto",
        )
        .await
        .expect("full R2 config must build");
        assert!(
            svc.s3_backend.is_some(),
            "full R2 config must select S3, not local"
        );
    }

    #[tokio::test]
    async fn local_storage_rejects_traversal_and_refuses_file_presigned_url() {
        let dir = std::env::temp_dir().join(format!("fc-storage-sec-{}", uuid::Uuid::new_v4()));
        let backend = LocalStorageBackend::new(&dir);

        for bad in [
            "",
            "/etc/passwd",
            "../secret",
            "a/../b",
            "a\\b",
            "a//b",
            "a/./b",
            "a\0b",
            "trailing/",
        ] {
            assert!(
                matches!(backend.download(bad).await, Err(AppError::Forbidden(_))),
                "download must reject {bad:?}"
            );
            assert!(
                matches!(
                    backend.upload(b"x".to_vec(), bad, "text/plain").await,
                    Err(AppError::Forbidden(_))
                ),
                "upload must reject {bad:?}"
            );
            assert!(
                matches!(backend.delete(bad).await, Err(AppError::Forbidden(_))),
                "delete must reject {bad:?}"
            );
        }

        let err = backend
            .presigned_url("artifacts/job1/report.bin", 60)
            .await
            .expect_err("local presigned_url must not return file://");
        assert!(
            matches!(err, AppError::NotImplemented(_)),
            "expected NotImplemented, got {err:?}"
        );

        #[cfg(unix)]
        {
            let target = std::env::temp_dir().join(format!("fc-outside-{}", uuid::Uuid::new_v4()));
            std::fs::write(&target, b"outside").unwrap();
            let link = dir.join("escape.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = backend
                .download("escape.txt")
                .await
                .expect_err("symlink escape must be rejected");
            assert!(
                matches!(err, AppError::Forbidden(_)),
                "expected Forbidden for symlink, got {err:?}"
            );
            let _ = std::fs::remove_file(&target);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
