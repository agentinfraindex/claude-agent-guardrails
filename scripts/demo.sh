#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Capture JSON in memory: no output files or network access needed.
set +e
safe="$(conftest test --policy policy --data config --output json tests/fixtures/safe.plan.json)"
safe_status=$?
risky="$(conftest test --policy policy --data config --output json tests/fixtures/risky.plan.json)"
risky_status=$?
set -e
if [[ "$safe_status" != 0 || "$risky_status" != 1 ]]; then
  printf 'Unexpected conftest exits: safe=%s risky=%s (expected 0 and 1).\n' "$safe_status" "$risky_status" >&2
  exit 1
fi
printf '%s' "$safe" | jq -e 'all(.[]; ((.failures // []) | length) == 0) and ([.[].successes] | add) > 0' > /dev/null
ids="$(printf '%s' "$risky" | jq -r '[.[].failures[]?.msg | split(" ")[0]] | unique | join(" ")')"
if [[ "$ids" != 'CAG001 CAG002 CAG003 CAG004 CAG005' ]]; then
  printf 'Unexpected risky rule IDs: %s\n' "$ids" >&2
  exit 1
fi
printf 'SAFE: passed (exit 0)\nRISKY: blocked (exit 1)\n'
printf '%s' "$risky" | jq -r '[.[].failures[]?.msg] | sort[]'
printf 'DEMO: passed; all five rule IDs found.\n'
