#!/bin/bash
# Developer ID signing and notarisation for the macOS builds. Does nothing without APPLE_SIGNING_IDENTITY.
# Usage: macos-sign.sh sign BINARY...     signs with the hardened runtime and a secure timestamp
#        macos-sign.sh notarise FILE|DIR  submits to Apple and waits; a .dmg is stapled too.
# notarise needs APPLE_ID, APPLE_PASSWORD (app-specific) and APPLE_TEAM_ID, and is skipped when none is set.
set -euo pipefail
[ -n "${APPLE_SIGNING_IDENTITY:-}" ] || { echo "APPLE_SIGNING_IDENTITY is not set; $1 skipped" >&2; exit 0; }
cmd=$1
shift
case $cmd in
  sign)
    for f in "$@"; do
      codesign --force --options runtime --timestamp --identifier "com.lanroam.$(basename "$f")" --sign "$APPLE_SIGNING_IDENTITY" "$f"
      codesign --verify --strict "$f"
    done
    ;;
  notarise)
    [ -n "${APPLE_ID:-}${APPLE_PASSWORD:-}${APPLE_TEAM_ID:-}" ] || { echo "APPLE_ID is not set; notarisation skipped" >&2; exit 0; }
    auth=(--apple-id "${APPLE_ID:?}" --password "${APPLE_PASSWORD:?}" --team-id "${APPLE_TEAM_ID:?}")
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    file=$1
    if [ -d "$file" ]; then
      ditto -c -k "$file" "$tmp/upload.zip"
      file=$tmp/upload.zip
    fi
    # notarytool can exit 0 for a rejected upload, so the status decides.
    xcrun notarytool submit "$file" "${auth[@]}" --wait --timeout 30m --output-format json > "$tmp/result.json" || { cat "$tmp/result.json" >&2; exit 1; }
    if [ "$(jq -r .status "$tmp/result.json")" != Accepted ]; then
      cat "$tmp/result.json" >&2
      xcrun notarytool log "$(jq -r .id "$tmp/result.json")" "${auth[@]}" >&2 || true
      exit 1
    fi
    if [[ $file == *.dmg ]]; then xcrun stapler staple "$file"; fi
    ;;
  *) echo "unknown command: $cmd" >&2; exit 2 ;;
esac
