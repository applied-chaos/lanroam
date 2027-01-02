#!/bin/bash
# Builds the desktop app on this host into dist/. Usage: desktop-build.sh OS ARCH VERSION
# The lanroam and lanroamd binaries are built first into dist/desktop-bin and bundled: the deb and rpm install them with the systemd unit
# (and conflict with the lanroam package); the macOS app carries them in Contents/Resources/install for its Install button.
# linux: lanroam-desktop_VER_ARCH.deb and lanroam-desktop-VER-1.RPMARCH.rpm.
# darwin: one universal (arm64 + x86_64) app as lanroam-desktop_VER_darwin_universal.dmg to install from and .app.tar.gz for the updater,
#   plus the tarball's .sig when TAURI_SIGNING_PRIVATE_KEY is set. Unsigned unless the APPLE_* variables are set, see docs/desktop-release.md.
#   LANROAM_UNSIGNED_SERVICE=1 builds an app that installs its service without checking signatures, for development only.
# windows: lanroam-desktop_VER_windows_amd64.exe, an NSIS installer with the TAP driver, plus the driver's source archive. Runs in Git Bash.
#   Unsigned unless WINDOWS_CERTIFICATE is set.
set -euo pipefail
os=$1 arch=$2 tag=$3
ver=${tag#v}
case $os-$arch in
  linux-amd64) target=x86_64-unknown-linux-gnu rpmarch=x86_64 ;;
  linux-arm64) target=aarch64-unknown-linux-gnu rpmarch=aarch64 ;;
  darwin-*) target=universal-apple-darwin ;;
  windows-amd64) ;;
  *) echo "the desktop app is not built for $os $arch" >&2; exit 2 ;;
esac
root=$(cd "$(dirname "$0")/.." && pwd)
bin=$root/dist/desktop-bin
# The version releases are built with, even where a newer Go is installed, so that what is tested is what ships.
GOTOOLCHAIN=go$(awk '$1 == "go" { print $2 }' "$root/go.mod")
export GOTOOLCHAIN
ld="-s -w -X github.com/applied-chaos/lanroam/internal/version.Version=$ver"
rm -rf "$bin"
mkdir -p "$bin" "$root/dist"
cd "$root"
if [ "$os" = linux ]; then
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o "$bin/lanroam" ./cmd/lanroam
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o "$bin/lanroamd" ./cmd/lanroamd
elif [ "$os" = windows ]; then
  for b in lanroam lanroamd; do
    GOOS=windows GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o "$bin/$b.exe" "./cmd/$b"
  done
  scripts/fetch-tap.sh "$bin/driver" "$bin/licences" "$root/dist/lanroam-tap-windows6_9.27.0_source.tar.gz"
else
  # The daemon links boringtun through cgo, so each arch is built natively and the two are joined with lipo.
  # arm64 goes last: later go builds on this host link the library it leaves behind.
  for a in amd64 arm64; do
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
  # Tauri does not sign executables in Resources, and Apple rejects an app that holds unsigned ones.
  scripts/macos-sign.sh sign "$bin/lanroam" "$bin/lanroamd"
  # Built into the app, which installs only these exact files as its service.
  service_sha256() { shasum -a 256 "$1/lanroam" "$1/lanroamd" | cut -d' ' -f1 | paste -sd' ' -; }
  LANROAM_SERVICE_SHA256=$(service_sha256 "$bin")
  export LANROAM_SERVICE_SHA256
fi
cd "$root/desktop"
if [ "$os" = windows ]; then
  # Node is needed anyway, and jq is not on every PC.
  cfg=$(VER=$ver ROOT=$(cygpath -m "$root") node -e '
    const { VER, ROOT, WINDOWS_CERTIFICATE, TAURI_SIGNING_PRIVATE_KEY } = process.env, bin = ROOT + "/dist/desktop-bin/";
    const resources = { [bin + "lanroamd.exe"]: "install/lanroamd.exe", [bin + "lanroam.exe"]: "cli/lanroam.exe", [ROOT + "/LICENSE"]: "licences/LANRoam.txt" };
    for (const f of ["OemVista.inf", "tap0901.sys", "tap0901.cat"]) resources[bin + "driver/" + f] = "install/driver/" + f;
    for (const f of ["COPYING", "COPYRIGHT.GPL", "COPYRIGHT.MIT", "SOURCE.txt"]) resources[bin + "licences/" + f] = "licences/tap-windows6/" + f;
    const args = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ROOT + "/scripts/windows-sign.ps1", "%1"];
    const windows = WINDOWS_CERTIFICATE ? { signCommand: { cmd: "powershell", args } } : {};
    console.log(JSON.stringify({ version: VER, bundle: { createUpdaterArtifacts: !!TAURI_SIGNING_PRIVATE_KEY, resources, windows } }));')
else
  cfg=$(jq -nc --arg v "$ver" --arg bin "$bin" --arg os "$os" --argjson u "$([ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ] && echo true || echo false)" \
    '{version: $v, bundle: ({createUpdaterArtifacts: $u} + (if $os == "darwin" then {resources: ([("lanroam", "lanroamd")] | map({key: ($bin + "/" + .), value: ("install/" + .)}) | from_entries)} else {} end))}')
fi
npm ci
if [ "$os" = windows ]; then
  npx tauri build --ci --bundles nsis --config "$cfg"
  setup=target/release/bundle/nsis/LANRoam_${ver}_x64-setup.exe
  out=$root/dist/lanroam-desktop_${ver}_windows_${arch}.exe
  cp "$setup" "$out"
  if [ -f "$setup.sig" ]; then cp "$setup.sig" "$out.sig"; fi
elif [ "$os" = linux ]; then
  b=target/$target/release/bundle
  rm -f "$b"/deb/*.deb "$b"/rpm/*.rpm # Tauri names them by version, so an older build's would stay
  npx tauri build --ci --bundles deb,rpm --target "$target" --config "$cfg"
  cp "$b"/deb/*.deb "$root/dist/lanroam-desktop_${ver}_${arch}.deb"
  cp "$b"/rpm/*.rpm "$root/dist/lanroam-desktop-${ver}-1.${rpmarch}.rpm"
else
  arch=universal
  npx tauri build --ci --bundles app,dmg --target "$target" --config "$cfg"
  b=target/$target/release/bundle/macos
  [ "$(service_sha256 "$b/LANRoam.app/Contents/Resources/install")" = "$LANROAM_SERVICE_SHA256" ] ||
    { echo "the bundled service files differ from the ones built into the app" >&2; exit 1; }
  dmg=$root/dist/lanroam-desktop_${ver}_darwin_${arch}.dmg
  cp "$b/../dmg/LANRoam_${ver}_${arch}.dmg" "$dmg"
  "$root/scripts/macos-sign.sh" notarise "$dmg"
  out=$root/dist/lanroam-desktop_${ver}_darwin_${arch}.app.tar.gz
  if [ -f "$b/LANRoam.app.tar.gz.sig" ]; then
    cp "$b/LANRoam.app.tar.gz" "$out"
    cp "$b/LANRoam.app.tar.gz.sig" "$out.sig"
  else
    tar -C "$b" -czf "$out" LANRoam.app
  fi
fi
