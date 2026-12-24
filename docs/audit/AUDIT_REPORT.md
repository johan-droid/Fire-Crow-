# Firecrow Phase 0: Deep Code-Level Truth Audit

**Audit scope:** Read-only code inspection of `johan-droid/Fire-Crow-` at commit `a0998fa` (`main`). Zero source files modified.
**Standard:** Every claim below cites exact `file:line` paths observed on disk. Inferences about exploitability or runtime preconditions are explicitly marked.

---

## Executive Verdict

Firecrow has **genuinely solid security engineering in its core persistence and contract layers** (database-enforced immutability triggers, fail-closed canonical audit normalization, zero-LLM deterministic scan execution, hand-rolled tar/gz extraction rejecting symlinks/hardlinks, strict `docker-authz-plugin` mTLS CN checks, and resolve-once DNS-pinning egress proxy).

However, **four factors make it read and behave like a hackathon prototype wrapped around three CLI tools today:**
1. **Detection depth is thin and noisy:** Zero native AST/taint/SBOM/reachability analyzers exist. All detection shells out to `gitleaks`, `osv-scanner`, and `semgrep`. Firecrow's entire custom SAST ruleset (`backend/scanners/semgrep/firecrow-sast.yml`) contains **10 Python-only syntactic rules**—zero rules for Rust, JS/TS, Go, Java, IaC, Dockerfile, or Shell—with severe false positives (`os.path.join(...)` flagged as `Critical`, every `random.choice()`/`randint()` flagged as `Medium`).
2. **Scoring is severity-blind and broken:** `score_scan` (`backend/src/orchestrator/mod.rs:890-896`) deducts a flat `1.5` per finding regardless of severity. Seven Python `random.choice()` hits yield `0.0` (`"critical"`).
3. **Isolation policy drift & concrete hardening bugs:** `scanner.rs` breaks container-mode Semgrep against `docker-authz-plugin` (`/tmp` tmpfs vs `/work`-only policy), malformed `DOCKER_HOST` falls back silently instead of aborting, OSV manifest lookup lacks `..` path traversal containment, and `docker-authz-plugin` leaves multiple `HostConfig` fields unchecked.
4. **Severe surface sprawl & monoliths:** 6 uncompiled orphan model files duplicate `user.rs`, 4 literal 1-line model re-export files have zero callers, 10 mounted API route groups have zero frontend callers (several returning HTTP 200 stubs), `frontend/src/App.tsx` still calls a permanently-503 checkout endpoint, and 32 unrolled-back migrations include duplicate conflicting FKs.

---

## Honest Scorecard: Wrapper vs. Real Engineering Tool

| Dimension | Score | Evidence-Backed Assessment |
|---|---|---|
| **Deterministic Detection Core** | **4 / 10** | Real CLI orchestration (`gitleaks:v8.18.4`, `osv-scanner:v2.2.4`, `semgrep:1.96.0`) with pinned tags (not digests). Zero custom AST/dataflow/taint/entropy engines. Only 10 Python-only Semgrep rules (`firecrow-sast.yml:1-293`), with broken `os.path.join` and `requests.get` patterns. |
| **Normalization & Provenance** | **8 / 10** | `backend/src/orchestrator/canonical_audit.rs` (998L) is real engineering: strict schema/provenance/location checks, deterministic `canonical-v1:<sha256>` IDs (`:640-711`), invalid-finding quarantine (`:332-368`, `:942-978`), explicit coverage states (`:225-254`). Weakened by random v4 UUID tie-breaking on duplicate merges and zero cross-scanner correlation (`:766-804`). |
| **Risk Scoring & "Intelligence"** | **2 / 10** | `score_scan` (`orchestrator/mod.rs:890-896`) is flat `10.0 - count * 1.5` clamped `[0.0, 9.0]`. `evidence_normalizer.rs` (14L) is a dead stub. `attack_graph.rs` (71L) emits hardcoded empty edges (`:69`). `graph/store.rs` (133L) is only used for `SELECT 1` (`main.rs:129`). `remediation_planner.rs` (128L) is a dead 7-CWE lookup table. |
| **AI / LLM Truth Isolation** | **8 / 10** | Strong architectural boundary: deterministic pipeline executes with zero LLM dependency; LLM is only invoked post-finalization via `POST /audit/job/:job_id/execution/:execution_id/narrative` (`routes_audit.rs:33-36, 630-683`). Missing API keys fail cleanly to HTTP 503 (`llm_provider.rs:57-59`, `error.rs:262`). Downgraded for UTF-8 panic bug, partial-scan all-clear bypass, prompt contract bug omitting `"limitations"`, and unescaped prompt fields. |
| **Execution Isolation (Container)** | **6 / 10** | Good baseline (`--read-only`, `--cap-drop=ALL`, `--no-new-privileges`, `--user=65534:65534`, `--network=none`, mTLS CN allowlist, resolve-once DNS proxy). Weakened by policy drift breaking Semgrep, silent malformed `DOCKER_HOST` fallback, missing `HostConfig` checks in authz plugin, non-string `Tmpfs` option bypass, wildcard OSV subdomains, and missing IP ranges in `egress_policy.rs`. |
| **Execution Isolation (Native)** | **3 / 10** | Cleans env vars (`native_exec.rs:347-350`), sets `RLIMIT_AS`/`FSIZE`/`NPROC`, but leaves `prctl(PR_SET_NO_NEW_PRIVS)` return unchecked (`:231-233`), omits `RLIMIT_CPU` despite comments (`:225-241`), reads report files via symlink-following `metadata()` + unbounded `read()` (`:285-301`), doesn't kill process groups on timeout (`:420`), and shares UID `10001` with backend (exposing `/proc/<backend_pid>/environ`). |
| **Persistence & Audit Integrity** | **7 / 10** | 12 distinct active PostgreSQL triggers enforce append-only/frozen execution, finding, report, narrative, delivery, and lifecycle state machines. Weakened by 32 unrolled-back churn migrations, conflicting duplicate FKs (`20260901001400` vs `000400`/`20260814000003`), and `TIMESTAMPTZ -> TIMESTAMP` downgrade (`20260810000002`). |
| **Surface Discipline & Maintainability** | **2.5 / 10** | 6 uncompiled orphan model files, 4 dead 1-line shims, 10 uncalled mounted API groups, HTTP 200 stubs (`leaderboard`, `chat`, `push`, `insight`), broken live checkout call (`App.tsx:296` → HTTP 503), monoliths (`index.css` 4,308L, `App.tsx` 2,683L, `routes_auth.rs` 1,673L, `orchestrator/mod.rs` 1,275L, `routes_audit.rs` 1,109L), drifted Dockerfiles, and 67 broken relative Markdown links. |

---

## Severity-Ranked Findings

### Critical

#### C-1. Conflicting & duplicate foreign keys on core audit tables
- **Location:** `backend/migrations/20260901001400_foreign_keys_and_execution_integrity.sql:5-18`, vs. `backend/migrations/20260901000400_atomic_audit_commit.sql:133-135`, `backend/migrations/20260814000003_add_missing_cascades.sql:3-4`, and `backend/migrations/20260901000500_phase121_execution_wiring.sql:20`
- **Evidence:** `20260901001400` runs `DROP CONSTRAINT IF EXISTS fk_findings_execution` (wrong name—the real FK from `000400:133-135` is `findings_execution_fk` with `ON DELETE SET NULL`), then adds a second FK `fk_findings_execution` with `ON DELETE CASCADE` (which also conflicts with `audit_executions_immutable_delete` trigger in `000500:20`). It similarly checks `conname = 'fk_audit_jobs_user'` (missing `fk_audit_jobs_user_id` from `20260814000003:3-4`), creating a duplicate FK on `audit_jobs.user_id`.
- **Scenario:** Deleting an `audit_executions` row (if trigger bypassed/altered) faces contradictory `SET NULL` and `CASCADE` semantics on `findings.execution_id`; Postgres enforces both constraints independently, producing non-obvious failure modes and schema drift.
- **Fix direction:** Add a single reconciliation migration dropping the duplicate constraints and keeping one authoritative FK (`ON DELETE RESTRICT` or consistent with `audit_executions_immutable_delete`), plus schema constraint tests checking `pg_constraint` uniqueness.

#### C-2. Policy drift between `scanner.rs` and `docker-authz-plugin` breaks Semgrep in container mode
- **Location:** `backend/src/agents/scanner.rs:393` vs. `docker-authz-plugin/src/lib.rs:798-803`
- **Evidence:** `Scanner::semgrep()` configures `extra_tmpfs: vec!["/tmp".into()]` (`scanner.rs:393`). `docker-authz-plugin/src/lib.rs:798` rejects every `Tmpfs` destination where `!(dest == "/work" || dest.starts_with("/work/"))`.
- **Scenario:** Every container-mode Semgrep scan is denied at container creation by the authorization plugin, permanently degrading coverage to partial.
- **Fix direction:** Either move Semgrep's scratch dir to `/work/tmp` (set `TMPDIR=/work/tmp`) and remove `/tmp` from `extra_tmpfs`, or explicitly allow `/tmp` with `noexec,nosuid,nodev,size<=32m` in `docker-authz-plugin/src/lib.rs` (prefer `/work/tmp` to minimize surface).

---

### High

#### H-1. Host-side path traversal & unbounded file read in OSV manifest enrichment
- **Location:** `backend/src/agents/scanner.rs:2200-2206`, `1708-1722`, `1748`, `1780-1788`
- **Evidence:** `normalize_repo_path` only strips `format!("{SOURCE_MOUNT}/")` (where `SOURCE_MOUNT = "/scan"` via `sandbox.rs:56`; comment on `:2198` erroneously says `/src/`) and leading `/`. It never rejects `..` components. `osv_directness` (`:1709`) and `osv_manifest_line` (`:1786`) execute `std::fs::read_to_string(source_dir.join(manifest))` in the host backend process with no containment check, no symlink check, and no file-size cap.
- **Scenario:** *(Inference: requires malicious/compromised OSV JSON output or binary/feed tampering.)* A `source.path` of `"/scan/../../../../etc/passwd"` or `"/scan/../../../../path/to/Cargo.toml"` escapes `source_dir` on the host backend, allowing unbounded file reads into memory, dependency-key probing (`osv_directness`), and line-number matching oracle (`osv_manifest_line`).
- **Fix direction:** Reject any `..`, root/prefix, or NUL segment in `normalize_repo_path`; resolve via `canonicalize()` (or `openat` + `O_NOFOLLOW`), verify `starts_with(canonical_source_dir)`, verify regular file, and cap bytes read (e.g., 2 MiB).

#### H-2. Malformed `DOCKER_HOST` silently falls back instead of failing closed
- **Location:** `backend/src/services/sandbox.rs:1098-1106` (contrast `backend/src/api/routes_health.rs:39-41`)
- **Evidence:** When `DOCKER_HOST` is set and `validated_docker_host(&raw)` returns `None`, `sandbox.rs:1104` logs `"ignoring malformed DOCKER_HOST; docker client will fail closed"` and continues spawning `docker` with `DOCKER_HOST` unset (falling back to default `/var/run/docker.sock` if present). Also `sandbox.rs:1259-1263` (`terminate`) passes raw unvalidated `DOCKER_HOST`, and `sandbox.rs:851-855` (`validate_docker_cli_version`) omits `env_clear()`.
- **Scenario:** Operator typo or env misconfiguration in `DOCKER_HOST` leaves the Docker CLI targeting the default local socket instead of aborting, violating T1 fail-closed intent.
- **Fix direction:** Return `Err(AppError::Internal("malformed DOCKER_HOST"))` immediately when `DOCKER_HOST` is present and fails validation; call `validated_docker_host` in `terminate()` with a timeout; add `env_clear()` to `validate_docker_cli_version()`.

#### H-3. `docker-authz-plugin` `Tmpfs` option bypass and incomplete `HostConfig` policy
- **Location:** `docker-authz-plugin/src/lib.rs:528-852` (specifically `:792-829`, `:647-654`, `:682-696`)
- **Evidence:**
  1. At `:804-827`, `if let Some(o) = opts.as_str()` silently skips all `Tmpfs` flag checks (`noexec,nosuid,nodev`) if `opts` is non-string (`null`, boolean, array, number). `size` values are unvalidated/uncapped.
  2. At `:647-654`, `Binds` accepts arbitrary mount options (including `rw`, `rshared`, `z`, `Z`) as long as any comma-separated option equals `"ro"`. `host_source_denied` uses a lexical denylist (no `canonicalize()`), allowing `/tmp`, `/var`, `/opt`, etc.
  3. Missing checks for `HostConfig.Memory`, `MemorySwap`, `NanoCpus`/`CpuQuota`, `PidsLimit`, `CgroupnsMode`, `CgroupParent`, `Runtime`, `GroupAdd`, `Sysctls`, `ExtraHosts`, `Links`, `Dns`, `OomKillDisable`, `DeviceRequests`, `DeviceCgroupRules`, `MaskedPaths`, `ReadonlyPaths`, top-level `Volumes` (writable anonymous volumes despite `ReadonlyRootfs: true`), and container `Env`.
  4. `NetworkMode` (`:682-696`) is not bound to the container image—`gitleaks` or `semgrep` can request `scanners-internal`.
- **Scenario:** A compromised backend holding the mTLS client cert can create a container with exec/suid tmpfs, unbounded memory/PIDs, writable anonymous volumes, alternate runtime, or network egress for secret-scanning/SAST containers.
- **Fix direction:** Deny non-string `Tmpfs` options; cap `size`; use an explicit `Binds` option allowlist and staging-dir allowlist; bind image→network mode; enforce allowlists/bounds for all security-relevant `HostConfig` fields and reject top-level `Volumes`.

#### H-4. Egress proxy policy allows wildcard subdomains, port 53, and omits blocked IPv4/IPv6 ranges
- **Location:** `backend/src/services/egress_policy.rs:38-108`, `:169-171`, `:213-215`
- **Evidence:**
  1. `:213-215` uses suffix matching (`host_trimmed == domain || host_trimmed.ends_with(&format!(".{domain}"))`), allowing arbitrary `*.api.osv.dev` and `*.osv.dev` subdomains instead of exact hosts.
  2. `:169-171` allows TCP CONNECT on port `53` in addition to `443`, even though DNS resolution happens inside the proxy itself.
  3. `evaluate_ip` (`:38-108`) omits IPv4-compatible IPv6 (`::a.b.c.d`; `to_ipv4_mapped()` returns `None`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), site-local (`fec0::/10`), discard (`100::/64`), benchmark (`2001:2::/48`), and IPv4 `198.18.0.0/15`, `192.0.0.0/24`, `192.88.99.0/24`.
- **Scenario:** A compromised OSV container can tunnel arbitrary DNS/TCP traffic over port `53` or connect to unintended subdomains/transition IP ranges.
- **Fix direction:** Switch to exact hostname allowlist (or strictly enumerated hosts); drop port `53` (allow only `443`); add all missing RFC special-use IPv4/IPv6 CIDRs to `evaluate_ip`.

#### H-5. `native_exec.rs` hardening gaps & same-UID secret exposure
- **Location:** `backend/src/services/native_exec.rs:225-241`, `:285-301`, `:420`
- **Evidence:**
  1. `:231-233` ignores the return value of `libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
  2. `:225-241` comments claim CPU-time `setrlimit`, but `RLIMIT_CPU` is never set (only `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NPROC`).
  3. `read_report_bounded` (`:285-301`) calls symlink-following `std::fs::metadata(path)` then unbounded `std::fs::read(path)` with no `O_NOFOLLOW` or streaming cap (TOCTOU / FIFO blocking / oversized read).
  4. `:420` invokes `child.kill()` without `setsid` / process-group kill, so forked grandchildren outlive timeout/cancellation.
  5. Subprocess runs as the same UID (`10001`) as the backend with no mount/PID/network namespace.
- **Scenario:** A compromised scanner binary or parser exploit in native mode can read `/proc/<backend_pid>/environ` (all host secrets: `DATABASE_URL`, `SECRET_KEY`, `ENCRYPTION_KEY`, `GITHUB_APP_PRIVATE_KEY`), survive timeout kills via background children, or swap the report path with a symlink/FIFO.
- **Fix direction:** Keep native mode disabled for untrusted repos (explicit demo/trusted-only gate). Check `prctl` return, add `RLIMIT_CPU`, spawn in a dedicated process group (`setsid`/`killpg`), and read reports with `O_NOFOLLOW` + `O_NONBLOCK` + streaming `take(cap + 1)`.

#### H-6. UTF-8 char-boundary panic & validation bypasses in AI narrative validator
- **Location:** `backend/src/schemas/ai_narrative.rs:253-290`, `:504-510`, `:537-543`, `:448-454`; `backend/src/services/llm.rs:113-118`
- **Evidence:**
  1. **Panic (`ai_narrative.rs:273-288`):** `before` is a `.chars().count()` count, but `index` is a byte offset. For multi-byte Unicode before `@` (e.g., `"é@1.23"`), `let start = index - before` lands mid-character and **panics** at `text[start..end]`.
  2. **False all-clear bypass (`ai_narrative.rs:504-510`):** `ALL_CLEAR_PHRASES` is gated on `audit_found_something` (`finding_count > 0 || invalid_finding_count > 0`). On an **incomplete scan with 0 findings**, `"no vulnerabilities"` / `"completely secure"` passes validation.
  3. **Prompt/schema contract mismatch (`llm.rs:113-118` vs `ai_narrative.rs:99`):** `ReportNarrative.limitations` is required (no `#[serde(default)]`), yet `build_prompt`'s JSON template omits `"limitations"`.
  4. **Bypassable location/identifier checks:** `invented_location` (`:255`, `:265-271`, `:273-288`) skips leading `/` (e.g., `"/etc/shadow"` at index 0), stops at `"line "` inside `"baseline "`, only checks the first `@`, yet falsely rejects `"CI/CD"` or `"and/or"`. `canonical_identifiers` stores `"A07:2021"` while `prose_identifiers` splits on `:` to `"A07"`, breaking valid citations. Security scores and prose finding IDs are unchecked. `VERIFIED_REMEDIATION_PHRASES` is omitted from `executive_summary` and `finding_explanations` (`:537-543`). `limitations` has no duplicate check (`:448-454`).
- **Scenario:** Malformed/adversarial LLM output (or prompt-injected repo `finding.title`/`repository_url`) triggers a worker panic (DoS) or publishes a false `"completely secure"` claim on an incomplete scan.
- **Fix direction:** Use byte-offset scanning (`char_indices()`) in `invented_location`; enforce `ALL_CLEAR_PHRASES` whenever `finding_count > 0 || invalid_finding_count > 0 || !report.coverage.complete`; add `"limitations": []` to `build_prompt`; check `VERIFIED_REMEDIATION_PHRASES` on all prose fields; consider dropping LLM narrative from v1 critical path entirely (see `KILL_LIST.md`).

#### H-7. `failure != clean` violations in Gitleaks classification/parsing
- **Location:** `backend/src/agents/scanner.rs:525-562`, `:2079-2101`
- **Evidence:** `classify_gitleaks` (`:528`) rejects empty stdout only when `!out.success`. If exit code is `0` and stdout is empty (e.g., `cat` suppressed by `2>/dev/null` or missing report), `parse_gitleaks_report` (`:2081-2083`) returns `Ok(Vec::new())` → `Success { finding_count: 0 }`. If stdout is literally `"null"` even when `!out.success`, `:528` is skipped and `:2081` returns `Ok(Vec::new())` → `Success { finding_count: 0 }`. Noise recovery (`:2090-2096`) slices `[`..`]` and accepts arbitrary arrays like `[{}]` because all `GitleaksFinding` fields use `#[serde(default)]` (`:2036-2073`).
- **Scenario:** A silent missing-report failure or non-zero exit emitting `"null"` is recorded as a clean 0-finding Gitleaks scan.
- **Fix direction:** Require non-empty valid JSON array AND `out.success` (or explicit Gitleaks exit code 1 with valid report) before returning `Success`; remove permissive `#[serde(default)]` and `[..]` slicing recovery; reject `"null"` on non-zero exit.

#### H-8. `firecrow-sast.yml` precision/coverage failure + severity-blind `score_scan`
- **Location:** `backend/scanners/semgrep/firecrow-sast.yml:1-293` (esp. `:110`, `:154-178`, `:234-255`), `backend/src/orchestrator/mod.rs:890-896`, `1094-1102`, `backend/src/agents/scanner.rs:1219-1226`
- **Evidence:**
  - Only **10 rules total**, all `languages: [python]`. Zero rules for JS/TS, Rust, Go, Java, Ruby, PHP, C/C++, IaC, Dockerfile, Shell, or SQL.
  - `:110` flags `os.path.join($BASE, $X, ...)` as `ERROR` → `Critical`.
  - `:154-178` comment claims "URL that is not a literal", but has no `pattern-not` for literal strings—flags every `requests.get`/`post`/`urlopen`/`HTTPConnection`.
  - `:234-255` flags every `random.random`/`randint`/`choice` regardless of security context.
  - `semgrep_severity` (`scanner.rs:1219-1226`) maps `ERROR->Critical`, `WARNING->Medium`, `INFO->Low`—no Semgrep rule can ever emit `High`.
  - `score_scan` (`orchestrator/mod.rs:890-896`) deducts flat `1.5` per finding regardless of severity, saturating at `0.0` (`"critical"`) at 7 findings.
- **Scenario:** Scanning any non-Python repo yields zero SAST coverage while potentially appearing "complete". Scanning a benign Python script with 7 `random.choice()` calls yields `score = 0.0` / `risk_level = "critical"`.
- **Fix direction:** Replace flat deduction with severity- + confidence-weighted scoring; fix broken Python rules immediately and add curated Semgrep/custom rules for TypeScript/JS, Rust, Go, Dockerfile, and YAML (or explicitly report per-language rule coverage in `AuditReport`).

#### H-9. Discarded claim result & silent error swallowing in auth and orchestrator
- **Location:** `backend/src/orchestrator/mod.rs:176-177` (plus 9 other `let _ =`); `backend/src/api/routes_auth.rs` (27 `let _ =`, e.g., token revocations `:151,153,862,864,866,993,994,997`, login-failure counters `:628,650,667,827`, security logs `:94,598,630,652,669,697,722,807,828,880,1004,1444`, Resend webhook DB update `:438`, welcome email `:303`)
- **Evidence:** `orchestrator/mod.rs:176-177` runs `if may_execute_job(pool, job_id).await.unwrap_or(false) { let _ = claim_job_for_execution(pool, job_id).await; }`, discarding the claim result even though its own comment (`:169-171`) criticizes discarding the check's UPDATE result.
- **Scenario:** Concurrent workers can double-execute a job if `claim_job_for_execution` returns `Ok(false)` or fails. Failed token revocations or login-failure counter writes appear to succeed silently, weakening logout/lockout guarantees.
- **Fix direction:** Propagate or branch on `claim_job_for_execution` returning `Ok(true)`; never silently discard revocation or lockout DB errors (fail closed or log at `error` + return 500 on revocation failure).

---

### Medium

#### M-1. `fetch.rs` missing redirect policy, unencoded `%` in branch name, `MAX_TOTAL_BYTES` double-counting, and tar parsing flaws
- **Location:** `backend/src/agents/fetch.rs:70-94`, `:179-183`, `:244-253`, `:331-374`, `:521-524`, `:952`, `:1041-1046`, `:1060-1063`, `:1223-1229`, `:1240-1250`
- **Evidence:**
  - `reqwest::Client::builder()` (`:179-183`) configures no `.redirect(...)` policy or redirect-target allowlist; `github_api_base()` (`:70-94`) lacks IP/RFC1918 blocklist.
  - `is_valid_branch_name` (`:331-374`) allows `%`, and `fetch_branch_head_sha` (`:521-524`) interpolates `branch` unencoded into the URL path. *(Inference: exploitability depends on GitHub/GHES server-side decoding.)*
  - Regular file bytes are charged to `total` both up front (`:1060-1063`) and again inside `stream_exact` (`:952`), halving the declared 150 MiB ceiling to **75 MiB**.
  - `parse_octal` (`:1223-1229`) shifts 11 base-256 bytes into `u64` with no overflow or negative-value rejection.
  - PAX `path=` parser (`:1240-1250`) splits on `\n` instead of `<len> <key>=<value>\n`; `b'x'` header without `path=` doesn't clear prior `pending_name` (`:1041-1046`); tar checksums (`header[148..156]`) aren't verified; duplicate archive entries silently overwrite.
  - `read_bounded` (`:244`) buffers up to 100 MiB compressed tarball in RAM; sync `extract_tarball_with_cancel` (`:250`) and `snapshot_repo` (`:253`) run directly on tokio worker threads without `spawn_blocking`.
- **Fix direction:** Add strict redirect policy + percent-encode branch segments; remove duplicate byte charge; fix base-256 overflow/sign checks and PAX record parsing; stream tarball directly to extractor inside `spawn_blocking`.

#### M-2. `docker-authz-plugin` server DoS & minor authz logic gaps
- **Location:** `docker-authz-plugin/src/main.rs:45-61`, `:98-122`; `docker-authz-plugin/src/lib.rs:211`, `:261-266`, `:274-280`, `:405-407`, `:513`, `:859-883`, `:878`, `:889-917`
- **Evidence:** Unbounded `std::thread::spawn` per connection with no socket timeouts (`main.rs:53-61`); unbounded header count/line length and upfront `vec![0u8; content_length]` up to 64 MiB (`main.rs:98-122`, vs 8 MiB `MAX_BODY_BYTES` in `lib.rs:64`); `self.registry.lock().unwrap()` panics on poisoned mutex (`lib.rs:513,878,917`); `is_lifecycle_op` uses `ends_with` without segment-count check (`lib.rs:274-280`); `normalize_path` misses `%2e`/`%2E`/`%5c` (`lib.rs:211`); `query_param` ignores duplicate `name=` (`lib.rs:261-266`); `observe` never evicts deleted containers (`lib.rs:859-883`); `log_decision` logs unbounded strings and ignores write errors (`lib.rs:889-913`).
- **Fix direction:** Bound worker pool + read/write timeouts + header count/size; match `MAX_REQUEST_BODY` to `MAX_BODY_BYTES`; evict container IDs on delete; handle poisoned mutex cleanly.

#### M-3. `egress_proxy.rs` lacks tunnel idle/total timeout
- **Location:** `backend/src/bin/egress_proxy.rs:57`, `:338`
- **Evidence:** `copy_bidirectional` (`:338`) has no idle or total duration timeout. With `MAX_CONCURRENT_CONNECTIONS = 128` (`:57`), a compromised scanner can open 128 idle CONNECT tunnels to starve all OSV egress.
- **Fix direction:** Wrap `copy_bidirectional` in a total timeout (e.g., 60s) and per-direction idle timeout.

#### M-4. Unchecked `unwrap()` panics & silent OSV/Semgrep quirks
- **Location:** `backend/src/api/routes_storage.rs:55`, `backend/src/api/routes_system.rs:85`, `backend/src/api/routes_audit.rs:469`, `backend/src/agents/scanner.rs:355,373,896,1106-1110,1404-1423,1575-1587`
- **Evidence:** Non-test `.unwrap()` calls on HTTP `Response::builder()` at `routes_storage.rs:55`, `routes_system.rs:85`, `routes_audit.rs:469`. In `scanner.rs`: `osv_package_findings` (`:1404-1423`) silently drops ungrouped vulnerabilities when `groups` is non-empty; `osv_advisory_severity` (`:1575-1587`) ignores CVSS vectors in `severity[]` (producing `Unknown` for non-GHSA advisories); `semgrep` comment (`:355`) claims absolute path while `:373` invokes relative `semgrep scan`; `end_line` (`:1106-1110`) is dead; `parse_semgrep_report` (`:896`) defaults omitted `"errors"` to `[]`; `classify_osv` (`:584-615`) ignores exit code when stdout is non-empty.
- **Fix direction:** Convert `Response::builder()` unwraps to `?` error propagation; fail closed on ungrouped OSV vulns and missing `"errors"` key; map CVSS v3 vectors for OSV severity.

#### M-5. Broken live frontend-backend seam & HTTP 200 stub routes
- **Location:** `frontend/src/App.tsx:296` vs `backend/src/api/routes_dodo.rs:24-34`; `backend/src/api/routes_leaderboard.rs:8-13`; `backend/src/api/routes_chat.rs:33-37`; `backend/src/api/routes_push.rs:16-18,42-47`; `backend/src/api/routes_audit.rs:920-935`; `backend/src/api/routes_iam.rs:24-25`
- **Evidence:**
  - `App.tsx:296` calls `POST /payments/dodo/checkout`, which unconditionally returns HTTP 503 (`routes_dodo.rs:31-33`).
  - `routes_leaderboard.rs:8-13` returns HTTP 200 `{"entries": []}`.
  - `routes_chat.rs:33-37` returns HTTP 200 `"Chat assistant is not yet implemented in the Rust backend."`.
  - `routes_push.rs:16-18` returns HTTP 200 `{"public_key": ""}`; `:42-47` returns HTTP 200 `{"status": "unsubscribed"}` without deleting anything (`PushService::unsubscribe` is dead).
  - `routes_audit.rs:920-935` (`get_job_insight`) returns HTTP 200 `{"insights": []}`.
  - `routes_iam.rs:24-25` explicitly documents that `iam_policies` are *"non-enforcing configuration metadata (no evaluator exists)"*.
- **Fix direction:** Delete stub routes and the dead frontend checkout call immediately (per Rule 3 & Rule 4).

#### M-6. Dockerfile divergence between local Compose and Render production
- **Location:** Root `Dockerfile` (81L, used by `docker-compose.yml:113-115`) vs `backend/Dockerfile` (104L, used by `render.yaml:5-6`)
- **Evidence:** `backend/Dockerfile` installs SHA-256-verified `gitleaks` 8.18.4 and `osv-scanner` 2.2.4 (`:47-60`) and sets `ENV CONTAINER=true` (`:90`). Root `Dockerfile` omits all three, and uses a different `HEALTHCHECK` form (`:74-75` vs `:97-98`).
- **Fix direction:** Consolidate onto a single canonical Dockerfile (or parameterized target/build arg) so Compose and production match.

#### M-7. Middleware order comment bug & tenant trailing-slash 404
- **Location:** `backend/src/app.rs:10-12` vs `:204-213`; `app.rs:86-92`
- **Evidence:** Comment `:10-12` states `CatchPanicLayer` must sit OUTSIDE `http_audit_logger`, yet Axum applies `.layer()` bottom-up so `http_audit_logger` (`:213`) sits OUTSIDE `error_sanitizer` (`:207`) and `CatchPanicLayer` (`:204`).
- **Fix direction:** Reorder layers so `CatchPanicLayer` actually wraps `http_audit_logger`, and add a regression test.

#### M-8. Prompt-injection exposure (bounded blast radius) & uncached regexes
- **Location:** `backend/src/services/llm.rs:59-109`; `backend/src/services/llm_provider.rs:173-183`; `backend/src/services/redaction.rs:19-25`
- **Evidence:** `build_prompt` interpolates `repository_url`, `snapshot_commit`, `unsuccessful_scanners`, `finding.title` (derived from scanner rule/pkg/description strings), `cwe_id`, `owasp_category`, and `limitations` directly into a single `user`-role message with no `systemInstruction` separation or escaping. `redaction.rs:19-25` recompiles 10 regexes via `Regex::new` on every call (no `OnceLock`) and misses PEM private keys, URL-safe base64, Slack/Stripe/JWT/AWS secret access keys.
- **Fix direction:** Cache regexes with `OnceLock`; expand secret patterns; separate `systemInstruction` and fence/escape untrusted strings if keeping optional narrative.

---

### Low

- **L-1. Misclassified frontend `dependencies`:** `frontend/package.json:14-26` puts `@types/*`, `@vitejs/plugin-react`, `typescript`, and `vite` under `dependencies` instead of `devDependencies`.
- **L-2. Dead code & uncompiled orphan models:** 6 uncompiled files in `backend/src/models/{auth_exchange_code,github_credential,login_failure,push_subscription,user_activity,user_session}.rs` duplicate `user.rs` (only read as raw text by `backend/tests/schema_reconciliation.rs:122-136`). 4 literal 1-line shims (`agent_log.rs`, `artifact.rs`, `finding.rs`, `phase_ledger.rs`) have zero importers. `telegram_artifact.rs:218-247` (`escape_markdown_v2`) is dead and contradicts `telegram.rs:164` ("Plain text, no parse_mode"). `routes_auth.rs:1468-1496` (`policy_context`/`create_policy_event`) has hardcoded dates and no UI callers. `orchestrator/mod.rs:154` ignores `custom_email`. `services/limiter.rs:3,9,13` silently defaults invalid rate-limit strings to `100/3600s`.
- **L-3. Documentation rot (67 broken relative links + missing files):** `CONTRIBUTING.md` (1), `docs/README.md` (21), `docs/architecture/repository-map.md` (35), `docs/deployment/README.md` (4), `docs/security/README.md` (3), `docs/security/incident-response.md` (2), `documentation/FINAL_SECURITY_HARDENING_REPORT.md` (1). `llm_provider.rs:6,15` cites nonexistent `documentation/LLM_PROVIDER.md`. `docs/architecture/repository-map.md:126` cites nonexistent `backend/src/routes/`. Multiple docs still claim `rust:1.85-bookworm` while Dockerfiles use `rust:1-bookworm`.
- **L-4. Minor hardening nits:**
  - `egress_policy.rs:117-164` (`parse_alt_ipv4`) misses 2/3-part `inet_aton` forms (`127.1`, `127.0.1`) and dotless octal (`017700000001`).
  - `egress_proxy.rs:103` hardcodes `:443` in `system_resolve`.
  - `docker-authz-plugin/src/main.rs:45-48` binds socket before `set_permissions(0o600)`.
  - `sandbox.rs:70-74` comment says `noexec` is not set on extra tmpfs, contradicting `sandbox.rs:921`; `validate_tmpfs_path` (`:481-502`) doesn't block `/config` or `/scan/...`.
  - `sandbox.rs:618-622` pins mutable image tags (`:v8.18.4`, `:v2.2.4`, `:1.96.0`) instead of `@sha256:...` digests.
  - `canonical_audit.rs:257-316,888-940` duplicates merge logic and sorts by random `Uuid::new_v4()`, making surviving row UUID non-deterministic across duplicate merges.
  - `frontend/src/App.tsx:523,530,553,593` has 4 empty `catch {}` blocks; `:349-361` keeps legacy fan-out fallback.
  - `frontend/src/index.css` (4,308L) has 46 `!important`, two `:root` blocks (`:3`, `:117`), and 3–4× duplicated top-level selectors (`.shell`, `.page-body`, `.metrics-grid`, `.panel`, `.panel-body`, `.progress-card`).
  - `routes_verify.rs` `cloudflare/status` is unauthenticated and exposes `client_ip`, `ray_id`, `country`, `turnstile_site_key`, and `r2_configured`.
  - `backend/migrations/20260810000002_fix_timestamp_types.sql` (18L) downgrades all `TIMESTAMPTZ` columns to `TIMESTAMP WITHOUT TIME ZONE`; zero `.down.sql` rollbacks exist for all 32 migrations.
  - `email_artifact.rs:282-321` omits `narrative.remediation_guidance`; `telegram_artifact.rs:191-199` emits only truncated `executive_summary`.

---

## Verified Positive Controls (Keep These)

- **Zero LLM dependency in scanning/scoring/persistence:** Findings, severities, and scores are 100% deterministic; missing LLM keys return HTTP 503 cleanly (`llm_provider.rs:57-59`, `error.rs:262`).
- **No `git` or `tar` shell-outs** anywhere in `backend/src/`.
- **Hand-rolled streaming tar/gz extractor** (`agents/fetch.rs:902-1250`) rejects symlinks/hardlinks (`b'1' | b'2'`) and caps file count, single-file size, path length, and meta headers.
- **No command injection in `scanner.rs` or `sandbox.rs`:** Shell wrappers use compile-time constants only.
- **Structural DNS-rebinding defense** in `egress_proxy.rs:202-239,312-326` (resolve-once, validate all candidates, connect to pinned IP).
- **Strong mTLS client identity check** in `docker-authz-plugin/src/lib.rs:372-388` (`UserAuthNMethod == "TLS"` + exact CN allowlist, fail-closed when empty).
- **No silent Container → Native fallback** (`sandbox.rs:1024-1029`, `config.rs:484-492`).
- **12 distinct active PostgreSQL immutability/lifecycle triggers** (13 `CREATE TRIGGER` statements across migrations `000400`, `000500`, `000600`, `000700`, `000800`, `001300`).
- **Secret redaction in LLM/HTTP logging paths:** `ModelConfig` manual `Debug` (`narrative.rs:68-80`), `Settings` manual `Debug` (`config.rs:290`), `x-goog-api-key` header (`llm_provider.rs:150`).
