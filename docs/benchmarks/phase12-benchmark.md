# Phase 12 Real-World Benchmark

Measured on 2026-12-24 with the release `firecrow` CLI (`cargo build --release -p firecrow-cli --locked`,
binary 9,811,344 bytes / 9.4 MiB) on Linux x86_64 (AMD Ryzen 5 5500U, 12 logical CPUs, 14 GiB RAM).
Reproduce with `scripts/benchmark.sh [output-dir]`; raw JSON reports, `/usr/bin/time -v` outputs, and
`summary.json` are written to the output directory.

Local optional scanner versions used for this run: `gitleaks 8.30.1`, `osv-scanner 2.7.0`. `semgrep`
was not installed, so `coverage.scanner_runs` reports it as `unavailable` on every scan and
`coverage.complete` remains `true` with an explicit limitation entry. CI, release binaries, and the
CLI container image remain usable without Semgrep because the built-in SAST, secret, dependency, and
CI/CD adapters are native to the CLI.

## Repositories

| Repository | Type | Pinned commit |
| :--- | :--- | :--- |
| Firecrow (this repo, tracked + working-tree files) | Rust / Axum / React | `3da088f` + Phase 11/12 working tree |
| `leerob/next-mdx-blog` | TypeScript / Next.js app | `157011b` |
| `fastapi/full-stack-fastapi-template` | Python / FastAPI app | `7578e89` |
| `GoogleCloudPlatform/microservices-demo` | Go microservices | `097f332` |
| `digininja/DVWA` | Deliberately vulnerable PHP app | `5c41a21` |

All clones are shallow (`--depth 1`), scanned with the default policy (built-in SAST, gitleaks,
semgrep, osv-scanner, CI/CD rules). Finding counts below are post-deduplication effective findings.
`coverage.scanner_runs` may report higher raw per-scanner counts because findings with the same
file, rule, and normalized evidence fingerprint collapse into one deterministic finding.

## Results (single-threaded wall clock, peak RSS via `/usr/bin/time -v`)

| Repository | Wall time | Peak RSS | Total findings | by scanner (builtin / gitleaks / osv / cicd) | Coverage |
| :--- | ---: | ---: | ---: | :--- | :--- |
| Firecrow | 6.41 s | 95.3 MiB | 218 | 54 / 12 / 138 / 14 | complete; semgrep unavailable |
| next-mdx-blog | 1.43 s | 71.2 MiB | 0 | 0 / 0 / 0 / 0 | complete; semgrep unavailable |
| fastapi-template | 4.60 s | 75.7 MiB | 86 | 0 / 0 / 42 / 44 | complete; semgrep unavailable |
| microservices-demo | 32.19 s | 79.8 MiB | 20 | 7 / 0 / 1 / 12 | complete; semgrep unavailable |
| DVWA | 1.75 s | 72.2 MiB | 23 | 3 / 1 / 0 / 19 | complete; semgrep unavailable |

`microservices-demo` is the slow outlier (32.2 s): the 24 MB checkout contains many language
manifests and lockfiles across 11 services, and osv-scanner performs network lookups against
`api.osv.dev`. Its own CPU/RSS stay low (79.8 MiB).

## False-positive audit

False positives (FP) were manually classified as findings that do not describe a real security defect
in the repository's production code: synthetic test/fixture secrets and vulnerable samples, regex
misfires, placeholders, and non-security use of a flagged API. Dependency advisories (OSV), CI/CD
supply-chain and container hardening findings, and vulnerable-code findings in DVWA were counted as
true positives.

| Repository | Findings audited | False positives | FP rate | Dominant FP causes |
| :--- | ---: | ---: | ---: | :--- |
| Firecrow | 218 | 66 | 30.3% | 54 built-in findings and 12 gitleaks findings in intentional test/fixture assets (`backend/tests/`, `backend/test-fixtures/`), repo inventory test markers, and `.env.example` empty placeholders; the remaining 14 CI/CD findings are true positives |
| next-mdx-blog | 0 | 0 | 0.0% (0/0) | clean repository, no findings |
| fastapi-template | 86 | 0 | 0.0% | 42 CI/CD findings and 42 OSV advisories; tightened built-in rules no longer flag SQLModel `session.exec(...)` or `{{ password }}` email template defaults |
| microservices-demo | 20 | 7 | 35.0% | 7 `firecrow.python.weak-random` findings in `src/loadgenerator/locustfile.py` (a Locust load-test fixture picking products, currencies, and fake card data, not security tokens) |
| DVWA | 23 | 1 | 4.3% | gitleaks generic-api-key on a sample `user-token:` header in `vulnerabilities/csrf/help/help.php` documentation text |
| **Total** | **347** | **74** | **21.3%** | |

The FP rate is dominated by intentional test/fixture material and load-generator paths rather than
production code; the dependency and CI/CD detectors produced no false positives in this sample.
Excluding test/fixture/load-generator paths via policy `exclude_paths` or running with Semgrep in
CI/container is the direct mitigation.

## Reachability noise reduction

OSV findings are annotated with a deterministic reachability class. We measure noise reduction as
the share of dependency findings that are **not** `REACHABLE_PROD`
(`TRANSITIVE_ONLY`, `IMPORTED_UNVERIFIED`, or `DEV_OR_TEST_ONLY`) — i.e. findings deprioritized below
the 1.0 production-reachable multiplier while preserving raw CVSS.

| Repository | OSV findings | `REACHABLE_PROD` | Other classes | Noise reduction |
| :--- | ---: | ---: | :--- | ---: |
| Firecrow | 138 | 9 | 95 transitive, 34 imported-unverified | 93.5% |
| fastapi-template | 42 | 2 | 40 transitive-only | 95.2% |
| microservices-demo | 1 | 0 | 1 transitive-only | 100.0% |
| DVWA | 0 | 0 | — | n/a (no dependency findings) |
| next-mdx-blog | 0 | 0 | — | n/a (no dependency findings) |
| **Aggregate (repos with OSV findings)** | **181** | **11** | **170 deprioritized** | **93.9%** |

## Notes / limitations

- `semgrep` was unavailable locally, so Semgrep-backed results were not measured. The slim CLI
  container image installs pinned `gitleaks` and `osv-scanner` and deliberately omits Semgrep.
- The benchmark used the locally installed scanner versions listed above; the container image pins
  `gitleaks` 8.18.4 and `osv-scanner` 2.2.4, so absolute dependency/advisory counts can vary by
  scanner version and live OSV database state.
- The working-tree Firecrow snapshot includes intentionally vulnerable fixtures and test secrets,
  which is why its raw finding count and FP rate are high; it is not a production deployment scan.
- Live GitHub Release publication, GHCR image push, and a live PR check run are verified separately
  through `.github/workflows/release.yml`, `Dockerfile.cli`, and
  `.github/actions/firecrow-scan/action.yml`.
