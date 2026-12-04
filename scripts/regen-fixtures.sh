#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export TF_IN_AUTOMATION=1
# This fake key plus the examples' organization opt-out makes planning offline.
export ANTHROPIC_API_KEY=sk-ant-fake-for-offline-demo
for example in safe risky module-defaults; do
  # init downloads the pinned provider if it is not already installed.
  terraform -chdir="examples/$example" init -backend=false -input=false -lockfile=readonly > /dev/null
  terraform -chdir="examples/$example" plan -input=false -refresh=false -out=tfplan > /dev/null
  terraform -chdir="examples/$example" show -json tfplan |
    scripts/normalize-plan.sh > "tests/fixtures/$example.plan.json"
  rm -f "examples/$example/tfplan"
done
printf 'Regenerated safe, risky, and module-defaults fixtures.\n'
