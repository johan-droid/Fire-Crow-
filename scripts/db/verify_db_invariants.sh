#!/usr/bin/env bash
# scripts/db/verify_db_invariants.sh
# Runs Firecrow's read-only pre-flight check or exact-definition post-flight
# qualification gate against DATABASE_URL (PostgreSQL 16).
#
# Usage:
#   DATABASE_URL=postgres://... ./scripts/db/verify_db_invariants.sh preflight
#   DATABASE_URL=postgres://... ./scripts/db/verify_db_invariants.sh postflight
#   DATABASE_URL=postgres://... ./scripts/db/verify_db_invariants.sh both
set -euo pipefail

MODE="${1:-both}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "ERROR: DATABASE_URL must be set" >&2
  exit 2
fi

run_sql() {
  local file="$1"
  echo "=== Running ${file} ==="
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "${SCRIPT_DIR}/${file}"
}

case "$MODE" in
  preflight)
    run_sql "preflight_check.sql"
    ;;
  postflight)
    run_sql "postflight_gate.sql"
    ;;
  both)
    run_sql "preflight_check.sql"
    run_sql "postflight_gate.sql"
    ;;
  *)
    echo "Usage: $0 [preflight|postflight|both]" >&2
    exit 2
    ;;
esac
