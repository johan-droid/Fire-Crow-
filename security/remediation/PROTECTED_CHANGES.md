# Protected Pre-Existing Working-Tree Changes

Before remediation began, 22 pre-existing uncommitted modifications/deletions existed on `main` (`3c510bc`). All are **dead-code removals** and MUST be preserved intact — never reverted, reset, stashed, or overwritten.

| Protected File | Pre-Existing Diff Scope | Safe Edit Rule |
|---|---|---|
| `Cargo.lock` | Removed unused transitive deps | **DO NOT MODIFY** |
| `backend/Cargo.toml` | Removed 12 unused deps | **DO NOT MODIFY** |
| `backend/src/schemas/domain_verify.rs` | Deleted file | **DO NOT RECREATE** |
| `backend/src/services/session.rs` | Deleted file | **DO NOT RECREATE** |
| `backend/src/api/audit/sbom.rs` | Removed redundant match | **DO NOT MODIFY** |
| `backend/src/schemas/{audit_api,audit_state,canonical_audit,mod}.rs` | Dead helpers removed | **DO NOT MODIFY** |
| `backend/src/services/{attack_graph,csrf,mfa_service,privacy_audit_service,security_log,telemetry,user_activity}.rs` | Dead helpers removed | Only edit non-overlapping lines where required (e.g., `user_activity::list_user_activities` limit clamp) |
| `backend/src/services/auth.rs` | Removed unused `OAuthState`, `verify_oauth_state`, `encrypt/decrypt_provider_token` | Preserve those deletions; edit only `consume_jti_once`, `is_family_revoked`, `validate_access_token`, `consume_refresh_token` |
| `backend/src/services/storage.rs` | Removed unused `upload_artifact` and `mime_guess` import | Preserve that deletion; edit only `LocalStorageBackend`/`S3StorageBackend` hardening |
| `backend/src/orchestrator/delivery.rs` | Removed unused `ensure_eligible` (line 460+) | Preserve that deletion; edit only stale-reclaim SQL (lines 182–195 & 239–253) |
| `backend/src/main.rs` | Removed unused imports (note: `pub use state::AppState;` was restored to fix build + `PR_SET_DUMPABLE=0` added) | Preserve remaining removals |
| `backend/src/scanners/mod.rs` | Removed comments/dead code | Preserve removals |
| `backend/src/services/mod.rs` | Removed `pub mod session;` | Keep `session` removed |
