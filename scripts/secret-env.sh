#!/bin/bash
# Masks each named variable in the log and passes it to the later steps of a GitHub Actions job. Unset and empty ones are skipped.
# Usage: secret-env.sh NAME...
set -euo pipefail
for name in "$@"; do
  value=${!name:-}
  [ -n "$value" ] || continue
  # A mask covers one line. The runner decodes %XX in a command, so a literal % is encoded.
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}
    [ -z "$line" ] || printf '::add-mask::%s\n' "${line//%/%25}"
  done <<< "$value"
  # Random, so that no value can end its own block and set other variables.
  end=END_$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  printf '%s<<%s\n%s\n%s\n' "$name" "$end" "$value" "$end" >> "$GITHUB_ENV"
done
