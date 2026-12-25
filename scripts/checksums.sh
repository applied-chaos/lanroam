#!/bin/sh
# Writes DIR/SHA256SUMS for the release files in DIR. Usage: checksums.sh VERSION DIR
# The first line names the version. It is signed with the checksums, and installers refuse a release without it.
set -eu
ver=${1#v}
printf '%s\n' "$ver" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?' || { echo "bad version: $1" >&2; exit 1; }
cd "$2"
set -- lanroam*
for f in os-lanroam*; do [ ! -e "$f" ] || set -- "$@" "$f"; done
echo "# version $ver" > SHA256SUMS
if command -v sha256sum >/dev/null; then sha256sum -- "$@"; else shasum -a 256 -- "$@"; fi >> SHA256SUMS
