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
    : "${APPLE_ID:?}" "${APPLE_PASSWORD:?}" "${APPLE_TEAM_ID:?}"
    tmp=$(mktemp -d)
    export KEYCHAIN=$tmp/notary.keychain-db
    trap 'security delete-keychain "$KEYCHAIN" 2> /dev/null || true; rm -rf "$tmp"' EXIT
    pw=$(uuidgen)
    security create-keychain -p "$pw" "$KEYCHAIN"
    security set-keychain-settings "$KEYCHAIN" # never locks by itself
    security unlock-keychain -p "$pw" "$KEYCHAIN"
    # Any process can read arguments, so the password is typed at notarytool's prompt, which needs a terminal.
    # shellcheck disable=SC2016 # expect expands the variables
    expect -c '
      log_user 0
      set timeout 60
      proc failed {why} {
        puts stderr "saving the notarisation credentials: $why"
        exit 1
      }
      spawn xcrun notarytool store-credentials lanroam --apple-id $env(APPLE_ID) --team-id $env(APPLE_TEAM_ID) --keychain $env(KEYCHAIN) --no-validate
      expect {
        -re {[Pp]assword[^\n]*: *$} {}
        timeout { failed "no password prompt" }
        eof { failed $expect_out(buffer) }
      }
      after 500
      send -- "$env(APPLE_PASSWORD)\r"
      expect {
        timeout { failed "no answer" }
        eof {}
      }
      if {[lindex [wait] 3] != 0} { failed [string map [list $env(APPLE_PASSWORD) ***] $expect_out(buffer)] }
    '
    auth=(--keychain-profile lanroam --keychain "$KEYCHAIN")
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
