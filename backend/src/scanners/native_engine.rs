//! Native Rust repository discovery and static security inspection engine.
//!
//! Runs strictly in-process with zero Docker and zero repository code execution:
//! - Bounded file walking (`follow_links = false`, `O_NOFOLLOW | O_NONBLOCK`,
//!   2 MiB per-file ceiling, 20,000 files ceiling, binary skipping).
//! - Runs inside `tokio::task::spawn_blocking` so the HTTP server stays responsive.
//! - Discovers languages (10+), frameworks, package managers, manifests, lockfiles,
//!   Dockerfiles, Terraform, Kubernetes manifests, GitHub Actions, and env/config files.
//! - Complements Gitleaks with lightweight secret checks (all evidence redacted).
//! - Detects configuration misconfigurations and bounded source-code vulnerability
//!   patterns with explicit, honest confidence bands (`confirmed_pattern`,
//!   `high_confidence`, `potential`, `info`).

use super::*;
use crate::models::Severity;
use crate::schemas::audit_state::Finding;
use crate::services::redaction::redact_text;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

pub const NATIVE_SCANNER_NAME: &str = "native";
pub const NATIVE_SCANNER_MODE: &str = "native";
pub const NATIVE_PARSER: &str = "native-rust-v1";
pub const NATIVE_IMAGE: &str = "native://firecrow-backend/native";
pub const NATIVE_RULE_VERSION: &str = "1.0.0";
pub const NATIVE_SCANNER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Hard bounds for native filesystem inspection.
pub const MAX_NATIVE_FILES: usize = 20_000;
pub const MAX_NATIVE_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_NATIVE_TOTAL_BYTES: u64 = 200 * 1024 * 1024;
pub const MAX_NATIVE_FINDINGS: usize = 500;
pub const MAX_NATIVE_DEPTH: usize = 64;
pub const MAX_NATIVE_DIRS: usize = 10_000;

/// Confidence bands matching the native engine contract (never overclaiming exploitability).
pub const CONF_CONFIRMED_PATTERN: &str = "confirmed_pattern";
pub const CONF_HIGH_CANDIDATE: &str = "high_confidence";
pub const CONF_POTENTIAL: &str = "potential";
pub const CONF_INFO: &str = "info";

/// Descriptor recorded on every native engine finding's run provenance.
pub fn native_scanner() -> Scanner {
    Scanner {
        name: NATIVE_SCANNER_NAME,
        version: NATIVE_SCANNER_VERSION,
        mode: NATIVE_SCANNER_MODE,
        image: NATIVE_IMAGE,
        entrypoint: None,
        command: Vec::new(),
        parser: NATIVE_PARSER,
        network: NetworkMode::None,
        timeout_secs: effective_scanner_timeout(60),
        resource_limits: ResourceLimits {
            cpus: 1.0,
            memory: "128m".into(),
            pids_limit: 64,
        },
        extra_tmpfs: Vec::new(),
        env: Vec::new(),
        extra_mounts: Vec::new(),
    }
}

/// Structured repository discovery output produced during native classification.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct RepoClassification {
    /// Language -> file count (only verified source files, not binaries).
    pub languages: BTreeMap<String, usize>,
    /// Detected frameworks (inferred from manifests/imports/config files).
    pub frameworks: Vec<String>,
    /// Detected package managers (cargo, npm, pnpm, yarn, pip, poetry, go, maven, gradle, composer, bundler, nuget).
    pub package_managers: Vec<String>,
    /// Relative paths to dependency manifests and lockfiles.
    pub manifests: Vec<String>,
    pub lockfiles: Vec<String>,
    /// Relative paths to IaC/configuration assets.
    pub dockerfiles: Vec<String>,
    pub terraform_files: Vec<String>,
    pub kubernetes_manifests: Vec<String>,
    pub github_workflows: Vec<String>,
    pub env_files: Vec<String>,
    pub config_files: Vec<String>,
    pub files_inspected: usize,
    pub bytes_inspected: u64,
    pub files_skipped_size_or_binary: usize,
    pub truncated: bool,
}

/// One compiled native inspection rule.
struct NativeRule {
    id: &'static str,
    category: &'static str,
    title: &'static str,
    description: &'static str,
    severity: Severity,
    confidence: &'static str,
    cwe: Option<&'static str>,
    owasp: Option<&'static str>,
    remediation: &'static str,
    scope: RuleScope,
    pattern: &'static str,
    is_secret: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleScope {
    /// Runs against text/source/config files (excluding binary/lockfiles).
    AnyText,
    /// Runs against configuration/deploy/env files and Dockerfiles.
    Config,
    /// Runs against source code files only.
    SourceCode,
    /// Runs against Python/JS/TS/Go/Java/PHP/Ruby/Rust/C/C++/C# matching predicate.
    Lang(&'static [&'static str]),
}

struct CompiledRule {
    def: &'static NativeRule,
    regex: Regex,
}

const NATIVE_RULES: &[NativeRule] = &[
    // --- 4.2 Native secret inspection (complements Gitleaks) ----------------
    NativeRule {
        id: "native.secret.aws-access-key",
        category: "secret",
        title: "Potential AWS Access Key ID",
        description: "Detected a string matching the AWS IAM access key ID prefix format (AKIA/ASIA).",
        severity: Severity::High,
        confidence: CONF_CONFIRMED_PATTERN,
        cwe: Some("CWE-798"),
        owasp: Some("A07:2021"),
        remediation: "Revoke and rotate the AWS access key in IAM, remove it from the repository, and use IAM roles or a secret manager.",
        scope: RuleScope::AnyText,
        pattern: r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        is_secret: true,
    },
    NativeRule {
        id: "native.secret.private-key",
        category: "secret",
        title: "Embedded Private Key Material",
        description: "Detected a PEM-encoded private key header in repository content.",
        severity: Severity::Critical,
        confidence: CONF_CONFIRMED_PATTERN,
        cwe: Some("CWE-321"),
        owasp: Some("A02:2021"),
        remediation: "Remove the private key immediately, rotate the associated keypair/certificate, and load keys from a secret store.",
        scope: RuleScope::AnyText,
        pattern: r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
        is_secret: true,
    },
    NativeRule {
        id: "native.secret.github-token",
        category: "secret",
        title: "Potential GitHub Personal or App Token",
        description: "Detected a string matching GitHub token prefix formats (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_).",
        severity: Severity::High,
        confidence: CONF_CONFIRMED_PATTERN,
        cwe: Some("CWE-798"),
        owasp: Some("A07:2021"),
        remediation: "Revoke the GitHub token in developer settings, purge it from history, and inject tokens via runtime secrets.",
        scope: RuleScope::AnyText,
        pattern: r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b",
        is_secret: true,
    },
    NativeRule {
        id: "native.secret.provider-api-token",
        category: "secret",
        title: "Potential Third-Party API Token",
        description: "Detected a string matching known cloud/SaaS API token prefixes (Slack, Stripe, OpenAI/Anthropic, Google, Resend, GitLab, HuggingFace).",
        severity: Severity::High,
        confidence: CONF_HIGH_CANDIDATE,
        cwe: Some("CWE-798"),
        owasp: Some("A07:2021"),
        remediation: "Rotate the exposed API token at the provider and store it in environment variables or a secret manager.",
        scope: RuleScope::AnyText,
        pattern: r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|sk-(?:ant-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|re_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,})\b",
        is_secret: true,
    },
    NativeRule {
        id: "native.secret.database-uri-creds",
        category: "secret",
        title: "Database or Cache URI With Embedded Credentials",
        description: "Detected a connection URI containing an embedded username and password.",
        severity: Severity::High,
        confidence: CONF_HIGH_CANDIDATE,
        cwe: Some("CWE-798"),
        owasp: Some("A07:2021"),
        remediation: "Remove embedded credentials from connection strings and supply them via runtime environment variables.",
        scope: RuleScope::AnyText,
        pattern: r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp)://[^\s:@/'\x22]+:[^\s@/'\x22]{6,}@[^\s/'\x22]+",
        is_secret: true,
    },
    NativeRule {
        id: "native.secret.hardcoded-credential-assignment",
        category: "secret",
        title: "Hardcoded Password or Secret Assignment",
        description: "Detected a literal value assigned to a password, secret, or API key identifier.",
        severity: Severity::Medium,
        confidence: CONF_POTENTIAL,
        cwe: Some("CWE-798"),
        owasp: Some("A07:2021"),
        remediation: "Move secrets out of source code into environment variables or a dedicated secret manager.",
        scope: RuleScope::AnyText,
        pattern: r#"(?i)\b(?:password|passwd|db_password|api_key|api_secret|client_secret|jwt_secret|secret_key|signing_secret)\s*[:=]\s*["'][A-Za-z0-9!@#$%^&*._\-+/=]{10,}["']"#,
        is_secret: true,
    },
    // --- 4.3 Configuration / misconfiguration inspection --------------------
    NativeRule {
        id: "native.config.cors-wildcard-credentials",
        category: "config",
        title: "Permissive Wildcard CORS Configuration",
        description: "Wildcard CORS origin '*' was detected in configuration or HTTP handler code; combined with credentials this allows cross-origin data exposure.",
        severity: Severity::Medium,
        confidence: CONF_POTENTIAL,
        cwe: Some("CWE-942"),
        owasp: Some("A05:2021"),
        remediation: "Restrict CORS origins to an explicit allowlist of trusted https:// origins and never combine '*' with credentials.",
        scope: RuleScope::AnyText,
        pattern: r#"(?i)(?:Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']|allow_origins?\s*[:=]\s*\[\s*["']\*["']|origin\s*:\s*["']\*["'])"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.config.tls-verify-disabled",
        category: "config",
        title: "TLS Certificate Verification Disabled",
        description: "Detected code or configuration that disables TLS certificate validation, exposing traffic to MITM interception.",
        severity: Severity::High,
        confidence: CONF_HIGH_CANDIDATE,
        cwe: Some("CWE-295"),
        owasp: Some("A02:2021"),
        remediation: "Enable strict TLS certificate verification and configure proper CA trust bundles instead of disabling validation.",
        scope: RuleScope::AnyText,
        pattern: r#"(?i)(?:danger_accept_invalid_certs\s*\(\s*true\s*\)|verify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|curl\s+[^#\n]*\s-(?:k|-insecure)\b)"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.config.debug-mode-enabled",
        category: "config",
        title: "Debug Mode Enabled in Configuration",
        description: "Debug mode appears explicitly enabled; in production this can expose stack traces, interactive consoles, or weakened guards.",
        severity: Severity::Medium,
        confidence: CONF_POTENTIAL,
        cwe: Some("CWE-489"),
        owasp: Some("A05:2021"),
        remediation: "Ensure DEBUG is false in production configs, deployments, and container definitions.",
        scope: RuleScope::Config,
        pattern: r#"(?i)(?:^\s*DEBUG\s*[:=]\s*["']?(?:true|1|yes|on)["']?\s*$|app\.run\([^)]*debug\s*=\s*True)"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.config.insecure-cookie",
        category: "config",
        title: "Insecure Cookie Security Flag",
        description: "A cookie appears configured with HttpOnly disabled or Secure disabled, weakening protection against XSS or plaintext interception.",
        severity: Severity::Medium,
        confidence: CONF_POTENTIAL,
        cwe: Some("CWE-614"),
        owasp: Some("A05:2021"),
        remediation: "Set HttpOnly=true, Secure=true, and an explicit SameSite attribute on authentication and session cookies.",
        scope: RuleScope::AnyText,
        pattern: r#"(?i)(?:http_?only\s*[:=]\s*false|cookie_?secure\s*[:=]\s*false|\bsecure\s*:\s*false\b)"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.config.weak-auth-secret",
        category: "config",
        title: "Weak or Placeholder Authentication Secret",
        description: "Configuration assigns a well-known weak/default placeholder to a signing or encryption key.",
        severity: Severity::High,
        confidence: CONF_HIGH_CANDIDATE,
        cwe: Some("CWE-798"),
        owasp: Some("A07:2021"),
        remediation: "Generate high-entropy secrets (>= 256 bits) at deployment time and fail closed if missing.",
        scope: RuleScope::Config,
        pattern: r#"(?i)\b(?:SECRET_KEY|JWT_SECRET|ENCRYPTION_KEY|SESSION_SECRET)\s*[:=]\s*["']?(?:changeme|change_me|secret|development|dev_secret|password|123456|admin)["']?\b"#,
        is_secret: true,
    },
    NativeRule {
        id: "native.config.exposed-admin-interface",
        category: "config",
        title: "Potentially Exposed Administrative or Debug Interface",
        description: "Detected exposure of Spring Actuator, GraphiQL, Swagger/pprof, or Werkzeug debugger configuration.",
        severity: Severity::Low,
        confidence: CONF_INFO,
        cwe: Some("CWE-200"),
        owasp: Some("A05:2021"),
        remediation: "Restrict admin, profiling, and debug endpoints to authenticated administrators or private networks.",
        scope: RuleScope::AnyText,
        pattern: r#"(?i)(?:management\.endpoints\.web\.exposure\.include\s*=\s*\*|graphiql\s*:\s*true|net/http/pprof|use_debugger\s*=\s*True)"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.config.insecure-permissions",
        category: "config",
        title: "Overly Permissive File Permissions",
        description: "Detected world-writable/executable permission mode (777 / 0666 / a+rwx).",
        severity: Severity::Medium,
        confidence: CONF_HIGH_CANDIDATE,
        cwe: Some("CWE-732"),
        owasp: Some("A01:2021"),
        remediation: "Apply least-privilege permissions (e.g., 0600 for secrets, 0644 for configs, 0755 for executables).",
        scope: RuleScope::AnyText,
        pattern: r#"(?i)(?:chmod\s+(?:-[R]\s+)?(?:0?777|0?666|a\+rwx)|0o(?:777|666))"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.config.dangerous-http",
        category: "config",
        title: "Unencrypted HTTP Endpoint in Configuration",
        description: "Detected a non-loopback http:// URL in deployment/environment configuration.",
        severity: Severity::Low,
        confidence: CONF_INFO,
        cwe: Some("CWE-319"),
        owasp: Some("A02:2021"),
        remediation: "Use HTTPS for non-loopback service, API, and callback URLs.",
        scope: RuleScope::Config,
        pattern: r#"(?i)\b(?:API_URL|WEBHOOK_URL|AUTH_URL|BACKEND_URL|FRONTEND_URL|DATABASE_HOST|OAUTH_URL)\s*[:=]\s*["']?http://(?!(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0))[A-Za-z0-9.-]+"#,
        is_secret: false,
    },
    // --- 4.4 Bounded source-code static inspection --------------------------
    NativeRule {
        id: "native.sast.sql-injection",
        category: "sast",
        title: "Potential SQL Injection via Dynamic Query Construction",
        description: "Detected string interpolation or concatenation inside a SQL execution sink. Review whether all interpolated values are strictly parameterized.",
        severity: Severity::High,
        confidence: CONF_HIGH_CANDIDATE,
        cwe: Some("CWE-89"),
        owasp: Some("A03:2021"),
        remediation: "Use parameterized queries or prepared statements with bound parameters instead of string concatenation.",
        scope: RuleScope::SourceCode,
        pattern: r#"(?i)(?:\.(?:execute|query|raw|executemany)\s*\(\s*(?:f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(?:\+|%|\.format\()|sqlx::query\s*\(\s*&?format!))"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.sast.command-injection",
        category: "sast",
        title: "Potential OS Command Injection Sink",
        description: "Detected shell execution sink (shell=True, os.system, child_process.exec, sh -c, Runtime.exec, shell_exec). Verify no untrusted input reaches the command.",
        severity: Severity::High,
        confidence: CONF_HIGH_CANDIDATE,
        cwe: Some("CWE-78"),
        owasp: Some("A03:2021"),
        remediation: "Avoid invoking a shell; pass fixed executables and argument arrays directly and validate untrusted inputs.",
        scope: RuleScope::SourceCode,
        pattern: r#"(?:subprocess\.(?:run|call|Popen|check_call|check_output)\([^;\n]*shell\s*=\s*True|\bos\.(?:system|popen)\s*\(|child_process\.exec(?:Sync)?\s*\(|Runtime\.getRuntime\(\)\.exec\s*\(|exec\.Command\s*\(\s*["'](?:sh|bash)["']\s*,\s*["']-c["']|\bshell_exec\s*\()"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.sast.unsafe-deserialization",
        category: "sast",
        title: "Potential Unsafe Deserialization or Dynamic Code Evaluation",
        description: "Detected deserialization or eval primitive capable of executing arbitrary code on untrusted input.",
        severity: Severity::High,
        confidence: CONF_HIGH_CANDIDATE,
        cwe: Some("CWE-502"),
        owasp: Some("A08:2021"),
        remediation: "Use safe parsers (json, yaml.safe_load, serde) instead of pickle/Marshal/BinaryFormatter/unserialize/eval.",
        scope: RuleScope::SourceCode,
        pattern: r#"(?:\bpickle\.loads?\s*\(|\byaml\.load\s*\([^)]*\)|\beval\s*\(|\bnew\s+Function\s*\(|\bunserialize\s*\(|\bMarshal\.load\s*\(|\bBinaryFormatter\b|ObjectInputStream)"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.sast.path-traversal",
        category: "sast",
        title: "Potential Path Traversal in File Operation",
        description: "Detected dynamic path construction passed directly to a filesystem operation. Confirm canonical containment checks are applied.",
        severity: Severity::Medium,
        confidence: CONF_POTENTIAL,
        cwe: Some("CWE-22"),
        owasp: Some("A01:2021"),
        remediation: "Reject '..'/absolute paths, canonicalize paths, verify prefix containment under the base directory, and use O_NOFOLLOW.",
        scope: RuleScope::SourceCode,
        pattern: r#"(?:\b(?:sendFile|readFile|readFileSync|open)\s*\(\s*(?:path\.join|os\.path\.join|req\.(?:query|params|body)|f["'][^"']*\{))"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.sast.weak-crypto",
        category: "sast",
        title: "Weak Cryptographic Algorithm Usage",
        description: "Detected MD5, SHA-1, DES, RC4, or AES-ECB mode usage, which are unsuitable for security-sensitive hashing or encryption.",
        severity: Severity::Medium,
        confidence: CONF_POTENTIAL,
        cwe: Some("CWE-327"),
        owasp: Some("A02:2021"),
        remediation: "Use Argon2id/scrypt/bcrypt for passwords, SHA-256/SHA-3 for digests, and AES-GCM/ChaCha20-Poly1305 for encryption.",
        scope: RuleScope::SourceCode,
        pattern: r#"(?i)(?:hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*["'](?:md5|sha1)["']|crypto/(?:md5|sha1|des|rc4)|Cipher\.getInstance\s*\(\s*["'](?:DES|RC4|AES/ECB)|AES\.MODE_ECB)"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.sast.insecure-random",
        category: "sast",
        title: "Potential Non-Cryptographic PRNG in Security Context",
        description: "Detected Math.random() or Python random.* near a token/secret/password/nonce identifier.",
        severity: Severity::Medium,
        confidence: CONF_POTENTIAL,
        cwe: Some("CWE-338"),
        owasp: Some("A02:2021"),
        remediation: "Use a CSPRNG (crypto.randomBytes, secrets.token_urlsafe, OsRng/getrandom) for tokens, keys, and nonces.",
        scope: RuleScope::Lang(&["javascript", "typescript", "python", "java", "go", "php", "ruby", "csharp"]),
        pattern: r#"(?i)(?:token|secret|password|nonce|otp|key|session).*(?:Math\.random\(\)|random\.(?:random|randint|choice)\()"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.sast.unsafe-http-client",
        category: "sast",
        title: "HTTP Client Potential SSRF or Missing Security Controls",
        description: "Detected an outbound HTTP call constructed directly from request parameters without obvious allowlist validation.",
        severity: Severity::Medium,
        confidence: CONF_POTENTIAL,
        cwe: Some("CWE-918"),
        owasp: Some("A10:2021"),
        remediation: "Validate schemes, allowlist target hosts, resolve and block private/loopback/link-local IPs, disable blind redirects, and enforce timeouts.",
        scope: RuleScope::Lang(&["javascript", "typescript", "python"]),
        pattern: r#"(?i)(?:requests\.(?:get|post)|fetch|axios\.(?:get|post))\s*\(\s*(?:req\.(?:query|body|params)\.|request\.(?:args|form|json)\[)"#,
        is_secret: false,
    },
    NativeRule {
        id: "native.sast.missing-auth-indicator",
        category: "sast",
        title: "Administrative Route Indicator — Verify Authorization Guard",
        description: "Found an admin/delete route definition with an explicit unauthenticated/allow-any marker. Manually confirm authorization enforcement.",
        severity: Severity::Low,
        confidence: CONF_INFO,
        cwe: Some("CWE-862"),
        owasp: Some("A01:2021"),
        remediation: "Ensure administrative and destructive routes require authenticated identity, role checks, and ownership verification.",
        scope: RuleScope::SourceCode,
        pattern: r#"(?i)(?:@AllowAnonymous|permission_classes\s*=\s*\[\s*AllowAny\s*\]|permitAll\(\))"#,
        is_secret: false,
    },
];

fn compiled_rules() -> &'static [CompiledRule] {
    static COMPILED: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        NATIVE_RULES
            .iter()
            .filter_map(|def| {
                Regex::new(def.pattern)
                    .ok()
                    .map(|regex| CompiledRule { def, regex })
            })
            .collect()
    })
}

/// Classify a file path into a language name (None for non-source files).
pub fn detect_language(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "rs" => Some("rust"),
        "js" | "mjs" | "cjs" | "jsx" => Some("javascript"),
        "ts" | "mts" | "cts" | "tsx" => Some("typescript"),
        "py" | "pyi" => Some("python"),
        "java" => Some("java"),
        "go" => Some("go"),
        "php" => Some("php"),
        "rb" => Some("ruby"),
        "c" | "h" => Some("c"),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" => Some("cpp"),
        "cs" | "fs" | "vb" => Some("dotnet"),
        _ => None,
    }
}

fn is_config_file(rel: &str, file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    let rel_lower = rel.to_ascii_lowercase();
    lower.starts_with(".env")
        || lower.ends_with(".toml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".json")
        || lower.ends_with(".ini")
        || lower.ends_with(".conf")
        || lower.ends_with(".cfg")
        || lower.ends_with(".properties")
        || lower == "dockerfile"
        || lower.starts_with("dockerfile.")
        || rel_lower.ends_with(".tf")
        || rel_lower.ends_with(".tfvars")
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "node_modules" | "target" | ".venv" | "venv" | "__pycache__" | "dist" | "build"
    )
}

fn is_lockfile(file_name: &str) -> Option<&'static str> {
    match file_name {
        "Cargo.lock" => Some("cargo"),
        "package-lock.json" | "npm-shrinkwrap.json" => Some("npm"),
        "pnpm-lock.yaml" => Some("pnpm"),
        "yarn.lock" => Some("yarn"),
        "poetry.lock" => Some("poetry"),
        "Pipfile.lock" => Some("pipenv"),
        "go.sum" => Some("go"),
        "composer.lock" => Some("composer"),
        "Gemfile.lock" => Some("bundler"),
        "packages.lock.json" => Some("nuget"),
        _ => None,
    }
}

fn is_manifest(file_name: &str) -> Option<&'static str> {
    match file_name {
        "Cargo.toml" => Some("cargo"),
        "package.json" => Some("npm"),
        "requirements.txt" | "pyproject.toml" => Some("pip"),
        "Pipfile" => Some("pipenv"),
        "go.mod" => Some("go"),
        "pom.xml" => Some("maven"),
        "build.gradle" | "build.gradle.kts" => Some("gradle"),
        "composer.json" => Some("composer"),
        "Gemfile" => Some("bundler"),
        _ if file_name.ends_with(".csproj") || file_name.ends_with(".sln") => Some("nuget"),
        _ => None,
    }
}

fn is_obvious_placeholder(matched_value: &str) -> bool {
    static REDACTED_WORD_RE: OnceLock<Regex> = OnceLock::new();
    let redacted_re = REDACTED_WORD_RE.get_or_init(|| Regex::new(r"(?i)\bredacted\b").unwrap());

    let lower = matched_value.to_ascii_lowercase();
    // Skip only clear env-interpolation/template placeholders on the matched value
    // itself (never the whole line), and require word boundaries for `redacted`
    // so substrings like `unredacted` are never ignored.
    lower.contains("your_api_key_here")
        || lower.contains("your_secret_here")
        || lower.contains("<your-")
        || lower.contains("replace_with_")
        || lower.contains("placeholder_value")
        || lower.contains("${")
        || redacted_re.is_match(matched_value)
}

fn secret_match_value<'a>(rule_id: &str, matched: &'a str) -> &'a str {
    if matches!(
        rule_id,
        "native.secret.hardcoded-credential-assignment" | "native.config.weak-auth-secret"
    ) {
        if let Some(pos) = matched.find(['=', ':']) {
            return matched[pos + 1..].trim().trim_matches(['"', '\'']);
        }
    }
    matched
}

/// Safe non-following bounded read so symlinks/FIFOs/giant files cannot harm the host.
fn read_file_safe(path: &Path, max_bytes: u64) -> Option<String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    // Skip binary files (NUL byte in first 8 KiB).
    let check_len = buf.len().min(8192);
    if buf[..check_len].contains(&0) {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn detect_frameworks(content: &str, file_name: &str, out: &mut BTreeSet<String>) {
    let lower = content.to_ascii_lowercase();
    match file_name {
        "Cargo.toml" => {
            for (needle, name) in [
                ("axum", "Axum"),
                ("actix-web", "Actix Web"),
                ("rocket", "Rocket"),
                ("tokio", "Tokio"),
            ] {
                if lower.contains(needle) {
                    out.insert(name.to_string());
                }
            }
        }
        "package.json" => {
            for (needle, name) in [
                ("\"next\"", "Next.js"),
                ("\"react\"", "React"),
                ("\"vue\"", "Vue"),
                ("\"@angular/core\"", "Angular"),
                ("\"express\"", "Express"),
                ("\"fastify\"", "Fastify"),
            ] {
                if lower.contains(needle) {
                    out.insert(name.to_string());
                }
            }
        }
        "requirements.txt" | "pyproject.toml" => {
            for (needle, name) in [
                ("django", "Django"),
                ("flask", "Flask"),
                ("fastapi", "FastAPI"),
            ] {
                if lower.contains(needle) {
                    out.insert(name.to_string());
                }
            }
        }
        "go.mod" => {
            for (needle, name) in [
                ("gin-gonic/gin", "Gin"),
                ("labstack/echo", "Echo"),
                ("gofiber/fiber", "Fiber"),
            ] {
                if lower.contains(needle) {
                    out.insert(name.to_string());
                }
            }
        }
        "pom.xml" | "build.gradle" | "build.gradle.kts" => {
            if lower.contains("spring-boot") {
                out.insert("Spring Boot".to_string());
            }
        }
        "composer.json" => {
            if lower.contains("laravel/") {
                out.insert("Laravel".to_string());
            }
            if lower.contains("symfony/") {
                out.insert("Symfony".to_string());
            }
        }
        "Gemfile" => {
            if lower.contains("rails") {
                out.insert("Ruby on Rails".to_string());
            }
            if lower.contains("sinatra") {
                out.insert("Sinatra".to_string());
            }
        }
        _ if file_name.ends_with(".csproj")
            && (lower.contains("microsoft.net.sdk.web") || lower.contains("aspnetcore")) =>
        {
            out.insert("ASP.NET Core".to_string());
        }
        _ => {}
    }
}

/// Deterministic content fingerprint (stable across runs, no raw secret included).
fn compute_fingerprint(rule_id: &str, rel_path: &str, line_no: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(rel_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(line_no.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

/// Recursively walk `root` iteratively (bounded stack, no symlink following).
pub fn inspect_directory(
    root: &Path,
    cancel: &(dyn Fn() -> bool + Sync),
) -> (RepoClassification, Vec<Finding>, bool) {
    let mut classification = RepoClassification::default();
    let mut pkg_managers: BTreeSet<String> = BTreeSet::new();
    let mut frameworks: BTreeSet<String> = BTreeSet::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen_fp: BTreeSet<String> = BTreeSet::new();
    let mut cancelled = false;
    let rules = compiled_rules();

    let mut dirs_visited = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    'walk: while let Some((dir, depth)) = stack.pop() {
        if cancel() {
            cancelled = true;
            break;
        }
        if classification.truncated {
            break;
        }
        if dirs_visited >= MAX_NATIVE_DIRS {
            classification.truncated = true;
            break;
        }
        dirs_visited += 1;
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<std::path::PathBuf> = entries
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .collect();
        // Deterministic traversal order.
        children.sort();

        for path in children {
            if cancel() {
                cancelled = true;
                break 'walk;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();

            if meta.is_dir() {
                if !should_skip_dir(&file_name) {
                    if depth >= MAX_NATIVE_DEPTH || stack.len() + dirs_visited >= MAX_NATIVE_DIRS {
                        classification.truncated = true;
                    } else {
                        stack.push((path, depth + 1));
                    }
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }

            if classification.files_inspected >= MAX_NATIVE_FILES
                || classification.bytes_inspected >= MAX_NATIVE_TOTAL_BYTES
            {
                classification.truncated = true;
                break 'walk;
            }

            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if rel.is_empty() {
                continue;
            }

            // Classification metadata.
            let lang = detect_language(&path);
            if let Some(l) = lang {
                *classification.languages.entry(l.to_string()).or_insert(0) += 1;
            }
            if let Some(pm) = is_lockfile(&file_name) {
                classification.lockfiles.push(rel.clone());
                pkg_managers.insert(pm.to_string());
            }
            if let Some(pm) = is_manifest(&file_name) {
                classification.manifests.push(rel.clone());
                pkg_managers.insert(pm.to_string());
            }
            let lower_name = file_name.to_ascii_lowercase();
            let lower_rel = rel.to_ascii_lowercase();
            if lower_name == "dockerfile" || lower_name.starts_with("dockerfile.") {
                classification.dockerfiles.push(rel.clone());
            }
            if lower_name.ends_with(".tf") || lower_name.ends_with(".tfvars") {
                classification.terraform_files.push(rel.clone());
            }
            if lower_rel.starts_with(".github/workflows/")
                && (lower_name.ends_with(".yml") || lower_name.ends_with(".yaml"))
            {
                classification.github_workflows.push(rel.clone());
            }
            if lower_name == ".env" || lower_name.starts_with(".env.") {
                classification.env_files.push(rel.clone());
            }
            let is_cfg = is_config_file(&rel, &file_name);
            if is_cfg {
                classification.config_files.push(rel.clone());
            }

            classification.files_inspected += 1;
            classification.bytes_inspected =
                classification.bytes_inspected.saturating_add(meta.len());

            // Skip reading lockfiles for SAST/secret rule scanning to avoid huge noise.
            let is_lock = is_lockfile(&file_name).is_some();
            if is_lock {
                continue;
            }

            // Only read text/config/source/manifest files within the per-file ceiling.
            if lang.is_none()
                && !is_cfg
                && is_manifest(&file_name).is_none()
                && !lower_name.ends_with(".sh")
                && !lower_name.ends_with(".txt")
            {
                continue;
            }

            let Some(content) = read_file_safe(&path, MAX_NATIVE_FILE_BYTES) else {
                classification.files_skipped_size_or_binary += 1;
                continue;
            };

            if is_manifest(&file_name).is_some() {
                detect_frameworks(&content, &file_name, &mut frameworks);
            }
            if (lower_name.ends_with(".yml") || lower_name.ends_with(".yaml"))
                && content.contains("apiVersion:")
                && content.contains("kind:")
            {
                classification.kubernetes_manifests.push(rel.clone());
            }

            // Rule evaluation (line-by-line for bounded linear cost + accurate line numbers).
            if findings.len() >= MAX_NATIVE_FINDINGS {
                continue;
            }
            let is_yaml_safe_loader_ctx = lang == Some("python");
            for (idx, line) in content.lines().enumerate() {
                if findings.len() >= MAX_NATIVE_FINDINGS {
                    break;
                }
                // Skip pure huge minified lines (> 4 KiB) to keep regex latency predictable.
                if line.len() > 4096 {
                    continue;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let line_no = idx + 1;

                for compiled in rules {
                    let def = compiled.def;
                    let in_scope = match def.scope {
                        RuleScope::AnyText => true,
                        RuleScope::Config => is_cfg,
                        RuleScope::SourceCode => lang.is_some(),
                        RuleScope::Lang(langs) => lang.is_some_and(|l| langs.contains(&l)),
                    };
                    if !in_scope {
                        continue;
                    }
                    let Some(first_match) = compiled.regex.find(line) else {
                        continue;
                    };
                    // Context-specific false-positive controls:
                    if def.id == "native.sast.unsafe-deserialization"
                        && is_yaml_safe_loader_ctx
                        && trimmed.contains("yaml.load(")
                        && (trimmed.contains("SafeLoader") || trimmed.contains("CSafeLoader"))
                    {
                        continue;
                    }
                    if def.is_secret {
                        let any_real_secret = compiled.regex.find_iter(line).any(|m| {
                            !is_obvious_placeholder(secret_match_value(def.id, m.as_str()))
                        });
                        if !any_real_secret {
                            continue;
                        }
                    } else {
                        let _ = first_match;
                    }
                    if def.id == "native.secret.hardcoded-credential-assignment"
                        && (trimmed.starts_with('#') || trimmed.starts_with("//"))
                    {
                        continue;
                    }
                    if def.id == "native.config.cors-wildcard-credentials"
                        && (trimmed.starts_with('#') || trimmed.starts_with("//"))
                    {
                        continue;
                    }

                    let fp = compute_fingerprint(def.id, &rel, line_no);
                    if !seen_fp.insert(fp.clone()) {
                        continue;
                    }

                    let evidence = if def.is_secret {
                        // Unconditionally replace secret-rule evidence with a structural placeholder.
                        format!("{}: [REDACTED]", def.id)
                    } else {
                        redact_text(trimmed, SNIPPET_MAX_CHARS)
                    };

                    let mut meta_obj = serde_json::json!({
                        "rule_id": def.id,
                        "rule_version": NATIVE_RULE_VERSION,
                        "category": def.category,
                        "fingerprint": fp,
                        "confidence_band": def.confidence,
                        "start_line": line_no,
                        "end_line": line_no,
                    });
                    if let Some(l) = lang {
                        meta_obj["language"] = serde_json::json!(l);
                    }

                    findings.push(Finding {
                        id: uuid::Uuid::new_v4().to_string(),
                        agent_source: NATIVE_SCANNER_NAME.to_string(),
                        title: def.title.to_string(),
                        description: def.description.to_string(),
                        severity: def.severity,
                        cvss_vector: None,
                        cvss_score: None,
                        evidence: Some(evidence),
                        remediation: Some(def.remediation.to_string()),
                        cwe_id: def.cwe.map(str::to_string),
                        owasp_category: def.owasp.map(str::to_string),
                        confidence: Some(def.confidence.to_string()),
                        scanner_name: Some(NATIVE_SCANNER_NAME.to_string()),
                        scanner_mode: Some(NATIVE_SCANNER_MODE.to_string()),
                        file_path: Some(rel.clone()),
                        line_number: i32::try_from(line_no).ok(),
                        route: None,
                        metadata_json: Some(meta_obj.to_string()),
                    });
                    if findings.len() >= MAX_NATIVE_FINDINGS {
                        break;
                    }
                }
            }
        }
    }

    classification.package_managers = pkg_managers.into_iter().collect();
    classification.frameworks = frameworks.into_iter().collect();
    (classification, findings, cancelled)
}

/// Run the native Rust inspection engine over `input` inside `spawn_blocking`.
pub async fn run_native_scan(
    input: &ScanInput,
    cancel: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
) -> ScannerResult {
    let scanner = native_scanner();
    if cancel() {
        return cancelled_result(&scanner, input);
    }
    let dir = input.source_dir.clone();
    let cancel_inner = std::sync::Arc::clone(&cancel);
    let started = std::time::Instant::now();
    let res =
        tokio::task::spawn_blocking(move || inspect_directory(&dir, cancel_inner.as_ref())).await;
    let duration_ms = started.elapsed().as_millis() as u64;

    match res {
        Ok((classification, findings, cancelled)) => {
            if cancelled || cancel() {
                return cancelled_result(&scanner, input);
            }
            let count = findings.len();
            success_result(
                &scanner,
                input,
                findings,
                serde_json::json!({
                    "finding_count": count,
                    "duration_ms": duration_ms,
                    "rule_version": NATIVE_RULE_VERSION,
                    "rule_count": NATIVE_RULES.len(),
                    "classification": classification,
                    "coverage": if classification.truncated { "partial" } else { "known" },
                }),
            )
        }
        Err(join_err) => failed_result(
            &scanner,
            input,
            format!("native engine task failed: {join_err}"),
            serde_json::json!({ "detail": "task_panic" }),
        ),
    }
}

/// Trait adapter for the native Rust inspection engine.
pub struct NativeAdapter;

impl ScannerAdapter for NativeAdapter {
    fn id(&self) -> &'static str {
        NATIVE_SCANNER_NAME
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            mode: NATIVE_SCANNER_MODE,
            requires_network: false,
            languages: &[
                "rust",
                "javascript",
                "typescript",
                "python",
                "java",
                "go",
                "php",
                "ruby",
                "c",
                "cpp",
                "dotnet",
            ],
            manifests: &[
                "Cargo.toml",
                "package.json",
                "requirements.txt",
                "pyproject.toml",
                "go.mod",
                "pom.xml",
                "build.gradle",
                "composer.json",
                "Gemfile",
            ],
        }
    }

    fn scanner_spec(&self) -> Scanner {
        native_scanner()
    }

    fn run<'a>(
        &'a self,
        input: &'a ScanInput,
        _sandbox: &'a SandboxManager,
        cancel: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ScannerResult> + Send + 'a>> {
        Box::pin(async move {
            let scanner = native_scanner();
            if cancel() {
                return cancelled_result(&scanner, input);
            }
            let dir = input.source_dir.clone();
            let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cancel_for_blocking = std::sync::Arc::clone(&cancel_flag);
            let started = std::time::Instant::now();
            let mut join = tokio::task::spawn_blocking(move || {
                inspect_directory(&dir, &|| {
                    cancel_for_blocking.load(std::sync::atomic::Ordering::Relaxed)
                })
            });
            let mut poll = tokio::time::interval(std::time::Duration::from_millis(100));
            let res = loop {
                tokio::select! {
                    r = &mut join => break r,
                    _ = poll.tick() => {
                        if cancel() {
                            cancel_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
            };
            let duration_ms = started.elapsed().as_millis() as u64;
            match res {
                Ok((classification, findings, cancelled)) => {
                    if cancelled || cancel() {
                        return cancelled_result(&scanner, input);
                    }
                    let count = findings.len();
                    success_result(
                        &scanner,
                        input,
                        findings,
                        serde_json::json!({
                            "finding_count": count,
                            "duration_ms": duration_ms,
                            "rule_version": NATIVE_RULE_VERSION,
                            "rule_count": NATIVE_RULES.len(),
                            "classification": classification,
                            "coverage": if classification.truncated { "partial" } else { "known" },
                        }),
                    )
                }
                Err(join_err) => failed_result(
                    &scanner,
                    input,
                    format!("native engine task failed: {join_err}"),
                    serde_json::json!({ "detail": "task_panic" }),
                ),
            }
        })
    }
}
