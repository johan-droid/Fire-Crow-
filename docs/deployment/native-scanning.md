# Native scanning (docker-free execution)

Fire Crow has two scanner execution backends. This document defines what each
one actually guarantees, how to enable native mode, and what is **not** verified.

## The two modes

| | `container` (default) | `native` (opt-in) |
|---|---|---|
| How scanners run | Pinned images via the Docker daemon | Pinned binaries as hardened subprocesses |
| Needs a Docker daemon | **Yes** | **No** |
| Filesystem boundary | Container FS, `--read-only`, `--cap-drop=ALL`, `--user=65534` | None — subprocess inherits the backend's uid (`10001`) |
| Network boundary | `--network=none` / filtered proxy, kernel-enforced | **Not kernel-enforced** — flags/proxy only |
| Resource ceilings | Container cgroups | `setrlimit` (AS/CPU/FSIZE/NPROC) + `PR_SET_NO_NEW_PRIVS` |
| Suitable for Render free tier | No (no Docker-in-Docker) | **Yes** — active Render Free path (`render.yaml` sets `SCANNER_EXECUTION_MODE=native`, sequential admission-controlled execution; process-level isolation only) |

## Docker-Free 6-Engine Suite & Measured Local Benchmarks

Active audit execution uses `ExecutionMode::Native` (Docker disabled in the active `pipeline.rs` audit path) with sequential execution (`MAX_CONCURRENT_EXTERNAL_SCANNERS=1`) and resource-aware admission control (`backend/src/services/admission.rs`):

| Engine | Local Verified Version | Small (0.82 MiB) | Medium (8.44 MiB) | Large (25.94 MiB) |
|---|---|---|---|---|
| `native` (Rust in-process) | crate version | in-process (`spawn_blocking`) | in-process | in-process |
| `cicd` (Rust in-process) | crate version | in-process (`spawn_blocking`, 1 MiB file cap) | in-process | in-process |
| `gitleaks` | `8.30.1` (21 MiB ELF) | `63.7 MB` RSS / `508 ms` | `66.0 MB` RSS / `539 ms` | `83.9 MB` RSS / `700 ms` |
| `osv-scanner` | `2.7.0` (56 MiB ELF) | `54.0 MB` RSS / `2.55 s` | `53.1 MB` RSS / `1.87 s` | *(manifest-dependent)* |
| `semgrep` | `1.190.0` (uv Python) | `146.5 MB` RSS / `4.21 s` | `259.9 MB` RSS / `12.84 s` | *(gated by admission)* |
| `trivy` (`fs`, `misconfig,secret`) | `0.76.1` (168 MiB ELF) | `169.1 MB` RSS / `854 ms` | `167.2 MB` RSS / `816 ms` | `172.5 MB` RSS / `953 ms` |
| `trivy` (`fs`, CycloneDX SBOM) | `0.76.1` | `102.9 MB` RSS / `113 ms` | — | — |

### Scan Profiles & Admission Control

- `quick`: `native`, `cicd`, `gitleaks`
- `standard` (default): `quick` + `osv`, `trivy`, `semgrep` (admitted only when memory/deadline/repo budgets permit)
- `deep` / `full`: all 6 engines + Trivy SBOM generation within configured resource budgets

Admission outcomes persisted in `scanner_executions.execution_metadata`: `RUN`, `DEFER`, `SKIP_RESOURCE_LIMIT`, `SKIP_DEPENDENCY_UNAVAILABLE`, `SKIP_UNSUPPORTED_ECOSYSTEM`, `SKIP_TIMEOUT_BUDGET`, `SKIP_PROFILE_EXCLUDED`.

Trivy never scans container images and inspects `<TRIVY_CACHE_DIR>/db/metadata.json` before vulnerability scanning; a missing or stale DB downgrades `All` to `misconfig,secret` (explicitly marked `partial`) and refuses `Vuln`-only mode rather than reporting clean coverage.

Process hardening in native mode now includes `PR_SET_DUMPABLE=0` at startup, `0o700` scratch/staging directories, `ProcessGroupGuard` (`killpg` on drop/abort), `AbortOnDrop` heartbeat pollers, and Gitleaks `--redact=100`.

Select it with `SCANNER_EXECUTION_MODE` (`native` or `container`). Any other
value **fails startup**; unset defaults to `container`, the strongest boundary.

## Why native mode is not a container substitute

All three scanners — **gitleaks, osv-scanner, semgrep** — *parse* content
(files, lockfiles, ASTs). They never execute repository code, build steps,
package hooks, or Git hooks, in either mode. The container's job is to bound the
blast radius **around the scanner process itself** (a parser memory-safety bug, a
file crafted against the parser) and to enforce network isolation at the kernel.

Native mode keeps the *process-level* hardening but **is not equivalent to a
container or VM boundary**. What it still enforces:

- argument arrays only — never a shell, so untrusted bytes cannot become syntax;
- a cleared environment — no ambient secret/token/proxy reaches a scanner unless
  explicitly declared;
- wall-clock timeout with reliable child termination (cancellation kills the real
  process, not just a database flag);
- bounded stderr and a bounded report file;
- `setrlimit` address-space/CPU/file-size/process ceilings and `no-new-privs`;
- a per-run scratch directory removed on every exit path;
- the already-unprivileged backend uid (`10001`).

What it does **not** enforce (residual risk, stated not hidden):

- no per-process filesystem namespace — a scanner subprocess can read any file
  the backend uid can;
- no kernel-enforced network isolation — gitleaks and semgrep are invoked with
  flags that make no network calls, and osv-scanner's egress routes through the
  validated filtering proxy (`OSV_EGRESS_PROXY`), but the OS does not block a
  determined process the way `--network=none` does.

Because of that gap, native mode is **opt-in** and the console shows a
**reduced-isolation warning** at scan time. Prefer trusted repositories when
running native mode. Do not describe native mode as a container replacement.

## Scanner availability (fail-closed)

`GET /api/v1/health/deep` reports the execution model and per-scanner
availability in the `scanner` block:

```json
{
  "docker": "not_required",
  "scanner": {
    "mode": "native",
    "isolation": "process",
    "gitleaks": "available",
    "osv": "available",
    "semgrep": "unavailable"
  }
}
```

- **A missing scanner is reported `unavailable`, never silently substituted.**
  If `GITLEAKS_BIN` (etc.) points at a non-executable path, that scanner is
  unavailable — it is *not* PATH-searched for a different binary.
- A scan that runs with a scanner missing is marked **partial /
  `engine_unavailable`** in the Canonical Audit. **It is never clean.**
- The frontend gates submission on the `scanner` block (not the HTTP status) so
  a broken scanner never masquerades as a working scan.

### Which scanners native mode supports

| Scanner | Native mode | Why |
|---|---|---|
| gitleaks 8.18.4 | **Installed** in the backend image | Single Go binary; gitleaks 8.30+ needs >2 GiB virtual address space (wazero regex arena) — native limit is 6 GiB virtual, ~65 MiB RSS on a small fixture |
| osv-scanner 2.2.4 | **Installed** in the backend image | Single small Go binary; needs egress to OSV (via `OSV_EGRESS_PROXY`) |
| semgrep 1.96.0 | **Not installed** | Large Python toolchain; if absent, recorded `unavailable` (partial coverage, never clean) |
| cicd | **Always available** | In-process deterministic workflow/Dockerfile rules; no binary or network |

Container mode runs gitleaks, osv-scanner, and semgrep as pinned images when a
daemon is reachable; the native CI/CD agent runs in both modes.

## Scanner installation & version verification

`backend/Dockerfile` downloads gitleaks and osv-scanner at **build time**, pinned
to the same versions as the container images, and verifies each against its
published **SHA-256** before installing:

```
GITLEAKS_SHA256=ba6dbb656933921c775ee5a2d1c13a91046e7952e9d919f9bac4cec61d628e7d
OSV_SCANNER_SHA256=7702cd1e5d9f5059dd9570f4ad967f27d3c5f5391b371ec937b384c238177f55
```

A swapped or corrupted download fails the build (`sha256sum -c`) rather than
shipping a tampered scanner. Binaries land in `/usr/local/bin` (on `PATH`).

Override locations with `GITLEAKS_BIN` / `OSV_SCANNER_BIN` / `SEMGREP_BIN`; when
unset, each is looked up on `PATH`.

## Durable storage (fail-closed)

Storage selection is explicit; a half-configured backend never silently falls
back to local disk:

- **All four** `R2_*` values set → durable R2/S3 is used.
- **None** set → local disk, **ephemeral** (lost on restart/redeploy), logged
  loudly at startup. Acceptable for development only.
- **Some but not all** set → **startup error.**

Render's local filesystem is not durable. Do not route production artifacts to
local disk when durable storage is required.

## Free-tier reality (Render free)

- 512 MB RAM, ephemeral filesystem, spin-down/cold starts (~30–60 s wake).
- **No Docker daemon / Docker-in-Docker** → container mode is unavailable there.
- **Native mode is refused when `RENDER` or `APP_ENV=production` is set** by
  `Settings::validate` (it requires `DEBUG=true` or
  `FIRECROW_LOCAL_DEV_NATIVE=true`, and is forbidden under `APP_ENV=production`
  or `RENDER`). So Render Free currently starts the API/auth/dashboard but cannot
  execute scanners; jobs finish as engine-unavailable/partial, never clean.
- A long scan may not survive a spin-down or restart.
- **semgrep is not available in native mode** on this host unless installed.
  Expect partial coverage for SAST.
- Real scanner execution requires a Docker-capable host (container mode) or a
  local/development environment where native mode is explicitly permitted by
  the operator.

## Deployment checklist (no paid infra)

1. Leave `SCANNER_EXECUTION_MODE=container` with a reachable, plugin-secured
   `DOCKER_HOST` for untrusted repositories. Native mode is for local
   development only (requires `DEBUG=true` or `FIRECROW_LOCAL_DEV_NATIVE=true`;
   refused when `APP_ENV=production` or `RENDER` is set).
2. Confirm `GET /api/v1/health/deep` shows `scanner.mode` and each needed
   scanner `available`.
3. Set **all four** `R2_*` values for durable artifacts, or accept ephemeral
   local storage knowingly.
4. Set `OSV_EGRESS_PROXY` if dependency scanning should query OSV through the
   filtering proxy.
5. Verify `/health` (liveness) and `/health/ready` (DB readiness) are distinct.
6. Run a scan against a **locally controlled fixture repo** and confirm the
   report shows real scanner versions and statuses — never a fabricated clean
   result.

## What is and is not verified here

- **Verified:** native executor argv/env/timeout/limits logic, mode resolution,
  fail-closed binary resolution, storage selection, config validation, the
  account-deletion POST change, and the Canonical-Audit invariants — all by the
  executed backend test suites (see the implementation report).
- **Not verified:** the actual Render free-tier runtime (512 MB behavior, egress,
  spin-down survival) and a full `docker build` of the scanner-install stage in
  this environment. The download + SHA-256 commands were validated individually
  against the pinned release URLs, but the assembled image build was **not** run
  here. Treat the image build as **IMPLEMENTED, NOT VERIFIED** until it is built
  on Render or a Docker-capable host.
