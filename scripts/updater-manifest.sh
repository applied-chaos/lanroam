#!/bin/bash
# Writes the Tauri updater manifest dist/latest.json from the signed app tarballs in dist/.
# Usage: updater-manifest.sh TAG REPO. Writes nothing when no tarball has a .sig (updater signing key not set).
set -euo pipefail
tag=$1 repo=$2
ver=${tag#v}
cd "$(dirname "$0")/.."
platforms='{}'
for sig in dist/lanroam-desktop_"${ver}"_darwin_*.app.tar.gz.sig; do
  [ -e "$sig" ] || continue
  file=$(basename "${sig%.sig}")
  arch=${file#lanroam-desktop_"${ver}"_darwin_}
  arch=${arch%.app.tar.gz}
  key=darwin-aarch64
  [ "$arch" = amd64 ] && key=darwin-x86_64
  platforms=$(jq -c --arg k "$key" --arg s "$(cat "$sig")" --arg u "https://github.com/$repo/releases/download/$tag/$file" \
    '. + {($k): {signature: $s, url: $u}}' <<< "$platforms")
done
[ "$platforms" = '{}' ] && exit 0
jq -n --arg v "$ver" --arg d "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson p "$platforms" '{version: $v, pub_date: $d, platforms: $p}' > dist/latest.json
