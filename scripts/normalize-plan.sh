#!/usr/bin/env bash
set -euo pipefail
# Preserve policy-relevant data, including after_unknown and configuration.
jq -S 'del(.timestamp, .terraform_version)'
