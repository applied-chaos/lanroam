#!/bin/bash
# Builds one OS and arch of a release into dist/: lanroam_VER_OS_ARCH.tar.gz, plus on linux the raw
# lanroam-bridge_linux_ARCH, lanroam_VER_ARCH.deb, lanroam-VER-1.RPMARCH.rpm and the OpenWRT lanroam-bridge_linux_ARCH.ipk and .apk. Usage: release-build.sh OS ARCH VERSION
# VERSION is a tag (v1.2.3) or any string such as 0.0.0-dev. darwin needs cgo and `make boringtun`.
set -euo pipefail
os=$1 arch=$2 tag=$3
ver=${tag#v}
ld="-s -w -X github.com/applied-chaos/lanroam/internal/version.Version=$ver"
cd "$(dirname "$0")/.."
name=lanroam_${ver}_${os}_${arch}
out=dist/$name
rm -rf "$out"
mkdir -p "$out"
export GOOS=$os GOARCH=$arch
if [ "$os" = linux ]; then export CGO_ENABLED=0; else export CGO_ENABLED=1; fi
go build -trimpath -ldflags "$ld" -o "$out/lanroam" ./cmd/lanroam
go build -trimpath -ldflags "$ld" -o "$out/lanroamd" ./cmd/lanroamd
cp LICENSE README.md "$out/"
if [ "$os" = darwin ]; then cp packaging/macos/com.lanroam.lanroamd.plist "$out/"; fi
if [ "$os" = linux ]; then
  go build -trimpath -ldflags "$ld" -o "dist/lanroam-bridge_linux_$arch" ./cmd/lanroam-bridge
  mkdir -p dist/stage
  cp "$out/lanroam" "$out/lanroamd" dist/stage/
  cp "dist/lanroam-bridge_linux_$arch" dist/stage/lanroam-bridge
  if [ "${SKIP_PACKAGES:-}" != 1 ]; then
    rpmarch=x86_64
    [ "$arch" = arm64 ] && rpmarch=aarch64
    for target in "lanroam_${ver}_${arch}.deb" "lanroam-${ver}-1.${rpmarch}.rpm"; do
      env -u GOOS -u GOARCH -u CGO_ENABLED PKG_ARCH="$arch" VERSION="$ver" go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.46.0 package \
        --config packaging/linux/nfpm.yaml --packager "${target##*.}" --target "dist/$target"
    done
    env -u GOOS -u GOARCH -u CGO_ENABLED PKG_ARCH="$arch" VERSION="$ver" go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.46.0 package \
      --config packaging/openwrt/nfpm.yaml --packager ipk --target "dist/lanroam-bridge_linux_${arch}.ipk"
    env -u GOOS -u GOARCH -u CGO_ENABLED PKG_ARCH="$arch" VERSION="$ver" go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.46.0 package \
      --config packaging/openwrt/nfpm.yaml --packager apk --target "dist/lanroam-bridge_linux_${arch}.apk"
    rm -rf dist/stage
  fi
fi
tar -C dist -czf "$out.tar.gz" "$name"
rm -rf "$out"
