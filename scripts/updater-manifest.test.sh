#!/bin/bash
# Checks the manifest updater-manifest.sh writes for signed macOS and Windows files.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/scripts" "$work/dist"
cp "$(dirname "$0")/updater-manifest.sh" "$work/scripts/"
run() { rm -f "$work/dist/latest.json"; "$work/scripts/updater-manifest.sh" v1.2.3 acme/app; }
fail() { echo "updater-manifest: $*" >&2; exit 1; }

run
[ ! -e "$work/dist/latest.json" ] || fail "wrote a manifest with nothing signed"

echo mac > "$work/dist/lanroam-desktop_1.2.3_darwin_universal.app.tar.gz.sig"
echo win > "$work/dist/lanroam-desktop_1.2.3_windows_amd64.exe.sig"
run
base=https://github.com/acme/app/releases/download/v1.2.3/lanroam-desktop_1.2.3
got=$(jq -r '.version, (.platforms | to_entries[] | "\(.key) \(.value.signature) \(.value.url)")' "$work/dist/latest.json")
want="1.2.3
darwin-aarch64 mac ${base}_darwin_universal.app.tar.gz
darwin-x86_64 mac ${base}_darwin_universal.app.tar.gz
windows-x86_64 win ${base}_windows_amd64.exe"
[ "$got" = "$want" ] || fail "manifest is:
$got"
echo "updater-manifest: ok"
