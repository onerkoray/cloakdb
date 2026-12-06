#!/usr/bin/env bash
set -euo pipefail

if [[ -z ${CLOAK_BASELINE:-} || -z ${CLOAK_TARGET:-} || -z ${CONFIG_REPLAY:-} ]]; then
  echo 'Set CLOAK_BASELINE, CLOAK_TARGET and CONFIG_REPLAY to executable paths.' >&2
  exit 2
fi

example_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
report_dir=${1:-.}
scratch=$(mktemp -d)
trap 'rm -f -- "$scratch/baseline.json" "$scratch/target.json"; rmdir -- "$scratch"' EXIT
umask 077

if ! "$CLOAK_BASELINE" effective-policy --policy "$example_dir/policy.yaml" > "$scratch/baseline.json"; then
  echo 'Baseline policy export failed.' >&2
  exit 2
fi
if ! "$CLOAK_TARGET" effective-policy --policy "$example_dir/policy.yaml" > "$scratch/target.json"; then
  echo 'Target policy export failed.' >&2
  exit 2
fi
"$CONFIG_REPLAY" --baseline "$scratch/baseline.json" --target "$scratch/target.json" \
  --out-json "$report_dir/report.json" --out-html "$report_dir/report.html" --fail-on any
