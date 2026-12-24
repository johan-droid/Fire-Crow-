# Threat Model & Verified Execution Boundary

This document records Firecrow's actual implemented trust boundaries (Phase 2 hardened) with exact `file:line` references.

---

## 1. System Trust Boundaries

```mermaid
flowchart TD
    subgraph TB0["TB0: Public Clients"]
        Client["Web Browser / API Client"]
    end

    subgraph TB1["TB1: Edge"]
        Edge["Vercel CDN / Render LB"]
    end

    subgraph TB2["TB2: Backend Process (UID 10001)"]
        Axum["Rust Axum Backend"]
        Fetch["fetch.rs (HTTPS Tarball Intake)"]
        WorkDir["Ephemeral Staging (/tmp/firecrow-scan-*)"]
    end

    subgraph TB3["TB3: Daemon Boundary (mTLS + Policy)"]
        Authz["docker-authz-plugin (CN=firecrow-backend)"]
    end

    subgraph TB4["TB4: Ephemeral Scanner Containers (UID 65534)"]
        Gitleaks["Gitleaks (--network none)"]
        Semgrep["Semgrep (--network none, TMPDIR=/work/tmp)"]
        OSV["OSV-Scanner (--network scanners-internal)"]
        Egress["egress-proxy (L4 CONNECT, 443 only, DNS-pinned)"]
    end

    subgraph TB5["TB5: Persistence & External APIs"]
        PG[("PostgreSQL 16 (Immutable Triggers)")]
        GH["GitHub REST API (no redirects)"]
        OSVAPI["api.osv.dev / osv.dev (:443)"]
    end

    Client -->|HTTPS + HttpOnly Cookie + CSRF| Edge --> Axum
    Axum -->|TLS| PG
    Axum --> Fetch -->|HTTPS, Policy::none()| GH
    Fetch -->|Streaming tar/gz, no links| WorkDir
    Axum -->|DOCKER_HOST=tcp://...:2376 mTLS| Authz
    Authz --> Gitleaks & Semgrep & OSV
    WorkDir -.->|:ro bind| Gitleaks & Semgrep & OSV
    OSV -->|HTTPS_PROXY| Egress -->|Pinned public IP :443| OSVAPI
```

---

## 2. Dual-Execution Split Resolution (`sandbox.rs` vs `native_exec.rs`)

- **Container mode (`SCANNER_EXECUTION_MODE=container`, default)** is the **sole supported boundary for untrusted repositories**.
- **Native mode (`SCANNER_EXECUTION_MODE=native`)** executes scanner binaries directly as same-UID host subprocesses without mount/PID/network namespaces. Even with `env_clear()`, `setsid`, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CPU`/`AS`/`FSIZE`/`NPROC`, and `O_NOFOLLOW` report reads, a compromised native scanner can still inspect `/proc/<backend_pid>/environ`.
- **Policy:** `backend/src/config.rs:437-456` **refuses startup** in native mode whenever `APP_ENV=production` or `RENDER` is set, and outside production requires explicit `DEBUG=true` or `FIRECROW_LOCAL_DEV_NATIVE=true`.

---

## 3. Untrusted-Input Vector Verification Checklist

| Vector | Status | Exact Defense (`file:line`) |
|---|---|---|
| **Git hooks / smudge/clean filters / submodules / `protocol.file`** | Closed | Zero `git` CLI invocations anywhere in `backend/src/`; acquisition uses GitHub HTTPS tarballs and hand-rolled tar/gz parsing (`backend/src/agents/fetch.rs:179-260`). |
| **HTTP redirect SSRF / Bearer token leak in repo intake** | Closed | `redirect::Policy::none()` disables redirect following (`backend/src/agents/fetch.rs:197`); `github_api_base()` rejects private/loopback/link-local/metadata IP literals in production (`fetch.rs:92`). |
| **Branch URL path manipulation (`%` encoding)** | Closed | `is_valid_branch_name` rejects `%` (`fetch.rs:347`) and `fetch_branch_head_sha` percent-encodes each path segment (`fetch.rs:538-547`). |
| **Tar symlink / hardlink / parent traversal escape** | Closed | Rejects `b'1'\|b'2'` links (`fetch.rs:1129`), validates `safe_join`, checks every ancestor component via `ensure_no_symlink_components` (`fetch.rs:1095,1121,1295`), and opens files with `O_NOFOLLOW` (`fetch.rs:1102,1314`). |
| **Zip/tar bombs, base-256 overflow, PAX truncation** | Closed | Download capped at 100 MiB, extracted bytes at 150 MiB (`fetch.rs:21`, double-counting bug fixed at `fetch.rs:1085`), single file 20 MiB, count 20,000; base-256 negative/overflow rejected (`fetch.rs:1236`); PAX `<len> key=val\n` framing parses embedded newlines and clears stale `pending_name` (`fetch.rs:1067,1273`). |
| **Host path traversal via scanner OSV JSON output** | Closed | `normalize_repo_path` rejects `..`, `\`, `\0`, roots (`backend/src/agents/scanner.rs:2273`); `safe_manifest_path` enforces `canonicalize()` containment inside `source_dir` (`scanner.rs:1716`); `read_manifest_bounded` enforces `O_NOFOLLOW` + 2 MiB cap (`scanner.rs:1741`). |
| **Malformed `DOCKER_HOST` falling back to local socket** | Closed | `SandboxManager::run` returns `Err` immediately (`backend/src/services/sandbox.rs:1102-1106`); `terminate` validates `DOCKER_HOST` and bounds `docker rm -f` with timeout (`sandbox.rs:1264-1272`). |
| **Host secret env leakage to docker CLI / scanners** | Closed | `env_clear()` on `validate_docker_cli_version` (`sandbox.rs:854`), `SandboxManager::run` (`sandbox.rs:1100`), `terminate` (`sandbox.rs:1264`), and `native_exec` (`native_exec.rs:347`). Only validated `DOCKER_HOST` / proxy vars pass through. |
| **Docker container breakout / policy drift** | Closed | `Semgrep` now uses `/work/tmp` instead of `/tmp` (`scanner.rs:397`); `docker-authz-plugin/src/lib.rs` rejects non-string `Tmpfs` options, caps `size<=128m`, requires explicit read-only `Binds` option allowlist, rejects top-level `Volumes`, binds image → `NetworkMode` (`osv-scanner`→`scanners-internal`, others→`none`), and fails closed on lock poisoning. |
| **OSV egress SSRF / DNS rebinding / tunnel DoS** | Closed | Exact domain allowlist (`api.osv.dev`, `osv.dev`) on TCP `443` only (`backend/src/services/egress_policy.rs:169-245`); blocks RFC1918, loopback, link-local, `169.254.169.254`, CGNAT, `198.18/15`, `192.0.0/24`, `192.88.99/24`, IPv4-mapped & IPv4-compatible IPv6, NAT64, 6to4, Teredo, site-local, discard, benchmark (`egress_policy.rs:38-135`); resolve-once DNS pinning (`backend/src/bin/egress_proxy.rs:312-326`) with 60s tunnel timeout (`egress_proxy.rs:338-342`). |
| **Native mode (local dev only) hardening** | Mitigated | `setsid` + `killpg` on timeout/cancel (`native_exec.rs:232,456`), checked `PR_SET_NO_NEW_PRIVS` (`native_exec.rs:236`), `RLIMIT_CPU=300` (`native_exec.rs:240`), `O_NOFOLLOW \| O_NONBLOCK` streaming report read (`native_exec.rs:298`). Still **not** safe for untrusted multi-tenant repos. |

## 4. Known Residual Limits
- `egress_proxy.rs` is an L4 TCP CONNECT proxy: it does not terminate TLS or inspect HTTP Host/path/redirects inside the tunnel.
- `docker-authz-plugin/src/lib.rs` still allows `scanners-internal` traffic up to the 60s tunnel timeout and does not validate every optional Docker `HostConfig` field (e.g., `Sysctls`, `ExtraHosts`, `Runtime`, `Memory`/`PidsLimit`).
- Container image pins in `sandbox.rs` use version tags rather than immutable `@sha256:` digests.
- `fetch.rs` buffers up to `MAX_DOWNLOAD_BYTES` (100 MiB) compressed tarball in RAM before extraction.
