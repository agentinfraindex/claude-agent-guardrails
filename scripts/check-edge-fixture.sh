#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
set +e
result="$(conftest test --policy policy --data config --output json tests/fixtures/module-defaults.plan.json)"
status=$?
set -e
[[ "$status" == 1 ]]
printf '%s' "$result" | jq -e '
  [.[].failures[]?.msg] as $messages |
  ($messages | length) == 6 and
  ([$messages[] | split(" ")[0]] | unique) == ["CAG002", "CAG004", "CAG005"] and
  ([$messages[] | select(contains("module.outer.module.inner."))] | length) == 6 and
  ([$messages[] | select(contains("could not be verified"))] | length) == 1
' > /dev/null
printf 'EDGE: nested workspace cap passes; default tools and unknown prompt blocked.\n'
