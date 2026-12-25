#!/bin/sh
# Exit 0 when desktop/ has changes in the working tree or in commits since develop.
set -eu
base=$(git merge-base HEAD develop 2>/dev/null || git rev-parse HEAD)
[ -n "$(git diff --name-only "$base" -- desktop)$(git ls-files --others --exclude-standard -- desktop)" ]
