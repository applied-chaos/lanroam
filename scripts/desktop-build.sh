#!/bin/bash
# Builds the desktop app on this host into dist/. Usage: desktop-build.sh OS ARCH VERSION
# linux: lanroam-desktop_VER_ARCH.deb and lanroam-desktop-VER-1.RPMARCH.rpm.
# darwin: lanroam-desktop_VER_darwin_universal.app.tar.gz, one universal (arm64 + x86_64) bundle (unsigned unless the APPLE_* variables are set),
#   plus a .sig next to it when TAURI_SIGNING_PRIVATE_KEY is set, which the updater needs.
set -euo pipefail
os=$1 arch=$2 tag=$3
ver=${tag#v}
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root/desktop"
cfg=$(jq -nc --arg v "$ver" --argjson u "$([ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ] && echo true || echo false)" \
  '{version: $v, bundle: {createUpdaterArtifacts: $u}}')
mkdir -p "$root/dist"
npm ci
if [ "$os" = linux ]; then
  npx tauri build --ci --bundles deb,rpm --config "$cfg"
  rpmarch=x86_64
  [ "$arch" = arm64 ] && rpmarch=aarch64
  b=target/release/bundle
  cp "$b"/deb/*.deb "$root/dist/lanroam-desktop_${ver}_${arch}.deb"
  cp "$b"/rpm/*.rpm "$root/dist/lanroam-desktop-${ver}-1.${rpmarch}.rpm"
else
  target=universal-apple-darwin
  arch=universal
  npx tauri build --ci --bundles app --target "$target" --config "$cfg"
  b=target/$target/release/bundle/macos
  out=$root/dist/lanroam-desktop_${ver}_darwin_${arch}.app.tar.gz
  if [ -f "$b/LANRoam.app.tar.gz.sig" ]; then
    cp "$b/LANRoam.app.tar.gz" "$out"
    cp "$b/LANRoam.app.tar.gz.sig" "$out.sig"
  else
    tar -C "$b" -czf "$out" LANRoam.app
  fi
fi
