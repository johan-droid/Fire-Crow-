#!/usr/bin/env bash
# Phase 12 real-world benchmark: scans five real repositories with the release
# CLI and records wall-clock time, peak RSS (via /usr/bin/time -v), finding
# counts, scanner coverage, and OSV reachability noise reduction.
#
# Usage: scripts/benchmark.sh [output-dir]
# Requires: git, cargo, /usr/bin/time, python3, network access for shallow clones.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-${BENCH_OUT:-/tmp/opencode/firecrow-bench/out}}"
REPOS="${BENCH_REPOS:-/tmp/opencode/firecrow-bench/repos}"
BIN="${FIRECROW_BIN:-${ROOT}/target/release/firecrow}"
mkdir -p "$OUT" "$REPOS"

if [ ! -x "$BIN" ]; then
  echo "Building release CLI..." >&2
  (cd "$ROOT" && CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_INCREMENTAL=0 \
    cargo build --release -p firecrow-cli --locked >&2)
fi

clone() {
  local name="$1" url="$2"
  if [ ! -d "${REPOS}/${name}/.git" ]; then
    echo "Cloning ${name}..." >&2
    git clone --depth 1 "$url" "${REPOS}/${name}" >&2
  fi
}

# 1. Firecrow: tracked + uncommitted non-ignored files (no target/node_modules).
if [ ! -d "${REPOS}/firecrow" ]; then
  mkdir -p "${REPOS}/firecrow"
  (cd "$ROOT" && git ls-files -co --exclude-standard -z \
    | tar --null -T - -cf - | tar -xf - -C "${REPOS}/firecrow")
fi
# 2. TypeScript/Next.js app
clone next-mdx-blog https://github.com/leerob/next-mdx-blog.git
# 3. Python/FastAPI app
clone fastapi-template https://github.com/fastapi/full-stack-fastapi-template.git
# 4. Go microservices
clone microservices-demo https://github.com/GoogleCloudPlatform/microservices-demo.git
# 5. Deliberately vulnerable benchmark (DVWA)
clone dvwa https://github.com/digininja/DVWA.git

scan_one() {
  local name="$1" dir="$2"
  echo "Scanning ${name}..." >&2
  /usr/bin/time -v "$BIN" scan "$dir" --format json \
    > "${OUT}/${name}.json" 2> "${OUT}/${name}.time" || true
}

scan_one firecrow "${REPOS}/firecrow"
scan_one next-mdx-blog "${REPOS}/next-mdx-blog"
scan_one fastapi-template "${REPOS}/fastapi-template"
scan_one microservices-demo "${REPOS}/microservices-demo"
scan_one dvwa "${REPOS}/dvwa"

python3 - "$OUT" <<'PY'
import json
import os
import re
import sys
from collections import Counter

out = sys.argv[1]
names = ["firecrow", "next-mdx-blog", "fastapi-template", "microservices-demo", "dvwa"]
rows = []
for name in names:
    report = json.load(open(os.path.join(out, f"{name}.json")))
    timing = open(os.path.join(out, f"{name}.time")).read()
    wall = re.search(r"Elapsed \(wall clock\) time.*?: (\d+):([\d.]+)", timing)
    wall_s = round(int(wall.group(1)) * 60 + float(wall.group(2)), 2) if wall else None
    rss_kb = re.search(r"Maximum resident set size \(kbytes\): (\d+)", timing)
    rss_mb = round(int(rss_kb.group(1)) / 1024, 1) if rss_kb else None
    findings = report.get("findings", [])
    osv = [f for f in findings if f.get("scanner") == "osv"]
    reachable = sum(
        1 for f in osv if (f.get("metadata") or {}).get("reachability") == "REACHABLE_PROD"
    )
    noise_reduction = round((len(osv) - reachable) / len(osv) * 100, 1) if osv else None
    scanners = {
        run["scanner"]: {"status": run["status"], "findings": run["finding_count"]}
        for run in report.get("coverage", {}).get("scanner_runs", [])
    }
    rows.append({
        "repo": name,
        "wall_seconds": wall_s,
        "peak_rss_mb": rss_mb,
        "findings": len(findings),
        "by_scanner": dict(Counter(f["scanner"] for f in findings)),
        "osv_findings": len(osv),
        "osv_reachable_prod": reachable,
        "reachability_noise_reduction_pct": noise_reduction,
        "coverage_complete": report.get("coverage", {}).get("complete"),
        "scanners": scanners,
    })

with open(os.path.join(out, "summary.json"), "w") as fh:
    json.dump(rows, fh, indent=2)
print(json.dumps(rows, indent=2))
PY
