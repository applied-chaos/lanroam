#!/bin/sh
# Usage: scripts/go-latest.sh GO_MOD DOCKERFILE. Fails unless both use the latest stable Go. GO_LATEST overrides the lookup.
set -eu
latest=${GO_LATEST:-$(curl -fsSL --retry 3 'https://go.dev/VERSION?m=text' | head -1)}
latest=${latest#go}
case $latest in
[0-9]*.[0-9]*) ;;
*) echo "go-latest: cannot read the latest Go version: '$latest'" >&2; exit 1 ;;
esac
mod=$(awk '$1 == "go" { print $2 }' "$1")
image=$(sed -nE 's/^FROM .*golang:([0-9.]+).*/\1/p' "$2")
fail=0
[ "$mod" = "$latest" ] || { echo "go-latest: $1 has Go $mod, the latest is $latest" >&2; fail=1; }
[ "$image" = "$latest" ] || { echo "go-latest: $2 builds with golang:$image, the latest is $latest" >&2; fail=1; }
[ $fail = 0 ] && echo "go-latest: $latest"
exit $fail
