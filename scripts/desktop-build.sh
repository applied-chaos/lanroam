#!/bin/bash
# Builds the desktop app on this host into dist/. Usage: desktop-build.sh OS ARCH VERSION
# The lanroam and lanroamd binaries are built first into dist/desktop-bin and bundled: the deb and rpm install them with the systemd unit
# (and conflict with the lanroam package); the macOS app carries them in Contents/Resources/install for its Install button.
# linux: lanroam-desktop_VER_ARCH.deb and lanroam-desktop-VER-1.RPMARCH.rpm.
# darwin: lanroam-desktop_VER_darwin_universal.app.tar.gz, one universal (arm64 + x86_64) bundle (unsigned unless the APPLE_* variables are set),
#   plus a .sig next to it when TAURI_SIGNING_PRIVATE_KEY is set, which the updater needs.
set -euo pipefail
os=$1 arch=$2 tag=$3
ver=${tag#v}
root=$(cd "$(dirname "$0")/.." && pwd)
bin=$root/dist/desktop-bin
ld="-s -w -X github.com/applied-chaos/lanroam/internal/version.Version=$ver"
rm -rf "$bin"
mkdir -p "$bin" "$root/dist"
cd "$root"
if [ "$os" = linux ]; then
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o "$bin/lanroam" ./cmd/lanroam
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o "$bin/lanroamd" ./cmd/lanroamd
else
  # The daemon links boringtun through cgo, so each arch is built natively and the two are joined with lipo.
  for a in arm64 amd64; do
    t=aarch64-apple-darwin
    [ "$a" = amd64 ] && t=x86_64-apple-darwin
    make -B boringtun CARGO_TARGET="$t"
    for b in lanroam lanroamd; do
      GOOS=darwin GOARCH=$a CGO_ENABLED=1 go build -trimpath -ldflags "$ld" -o "$bin/$b-$a" "./cmd/$b"
    done
  done
  for b in lanroam lanroamd; do
    lipo -create -output "$bin/$b" "$bin/$b-arm64" "$bin/$b-amd64"
    rm "$bin/$b-arm64" "$bin/$b-amd64"
  done
  cp packaging/macos/com.lanroam.lanroamd.plist "$bin/"
fi
cd "$root/desktop"
cfg=$(jq -nc --arg v "$ver" --arg bin "$bin" --arg os "$os" --argjson u "$([ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ] && echo true || echo false)" \
  '{version: $v, bundle: ({createUpdaterArtifacts: $u} + (if $os == "darwin" then {resources: ([("lanroam", "lanroamd", "com.lanroam.lanroamd.plist")] | map({key: ($bin + "/" + .), value: ("install/" + .)}) | from_entries)} else {} end))}')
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
