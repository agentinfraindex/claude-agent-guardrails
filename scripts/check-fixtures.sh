#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Keep comparison files inside the repository; fixture JSON can contain secrets.
mkdir -p .work
scratch="$(mktemp -d .work/fixtures.XXXXXX)"
trap 'rm -rf "$scratch"' EXIT
for fixture in tests/fixtures/*.plan.json; do
  name="$(basename "$fixture")"
  scripts/normalize-plan.sh < "$fixture" > "$scratch/$name"
done
scripts/regen-fixtures.sh
for fixture in tests/fixtures/*.plan.json; do
  scripts/normalize-plan.sh < "$fixture" > "$scratch/current.json"
  diff -u "$scratch/$(basename "$fixture")" "$scratch/current.json"
done
printf 'Fixtures reproduce exactly after normalization.\n'
