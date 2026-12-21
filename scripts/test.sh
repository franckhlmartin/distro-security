#!/usr/bin/env bash
# Run the distro-security test suite with a final pass/skip/fail summary.
# Usage (from repo root or anywhere):
#   ./scripts/test.sh            # quiet: FAIL/SKIP lines + summary
#   ./scripts/test.sh -v         # compact: tests  ..........
#   ./scripts/test.sh -vv        # full: go test -v (every RUN/PASS + logs)
#   ./scripts/test.sh ./tests -run TestParsers
#   ./scripts/test.sh -race
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi
exec go run ./scripts/gotest "$@"
