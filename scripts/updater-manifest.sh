#!/bin/bash
# Writes the Tauri updater manifest dist/latest.json from the signed macOS app tarball and Windows installer in dist/.
# Usage: updater-manifest.sh TAG REPO. Writes nothing when neither has a .sig (updater signing key not set).
set -euo pipefail
tag=$1 repo=$2
ver=${tag#v}
cd "$(dirname "$0")/.."
platforms='{}'
for sig in dist/lanroam-desktop_"${ver}"_{darwin_universal.app.tar.gz,windows_amd64.exe}.sig; do
  [ -e "$sig" ] || continue
  file=$(basename "${sig%.sig}")
  keys=(darwin-aarch64 darwin-x86_64)
  case $file in *.exe) keys=(windows-x86_64) ;; esac
  for key in "${keys[@]}"; do
    platforms=$(jq -c --arg k "$key" --arg s "$(cat "$sig")" --arg u "https://github.com/$repo/releases/download/$tag/$file" \
      '. + {($k): {signature: $s, url: $u}}' <<< "$platforms")
  done
done
[ "$platforms" = '{}' ] && exit 0
jq -n --arg v "$ver" --arg d "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson p "$platforms" '{version: $v, pub_date: $d, platforms: $p}' > dist/latest.json
