#!/bin/bash
# Builds one OS and arch of a release into dist/: lanroam_VER_OS_ARCH.tar.gz, plus on linux the raw
# lanroam-bridge_linux_ARCH, lanroam_VER_ARCH.deb, lanroam-VER-1.RPMARCH.rpm and the OpenWRT lanroam-bridge_linux_ARCH.ipk and .apk.
# freebsd builds only lanroam-bridge_freebsd_ARCH, which scripts/opnsense-package.sh packages. Usage: release-build.sh OS ARCH VERSION
# VERSION is a tag (v1.2.3) or any string such as 0.0.0-dev. darwin needs cgo and `make boringtun`.
set -euo pipefail
nfpm=github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.46.0
os=$1 arch=$2 tag=$3
ver=${tag#v}
ld="-s -w -X github.com/applied-chaos/lanroam/internal/version.Version=$ver"
cd "$(dirname "$0")/.."
if [ "$os" = freebsd ]; then
  mkdir -p dist
  GOOS=freebsd GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o "dist/lanroam-bridge_freebsd_$arch" ./cmd/lanroam-bridge
  exit 0
fi
name=lanroam_${ver}_${os}_${arch}
out=dist/$name
rm -rf "$out"
mkdir -p "$out"
export GOOS=$os GOARCH=$arch
if [ "$os" = linux ]; then export CGO_ENABLED=0; else export CGO_ENABLED=1; fi
go build -trimpath -ldflags "$ld" -o "$out/lanroam" ./cmd/lanroam
go build -trimpath -ldflags "$ld" -o "$out/lanroamd" ./cmd/lanroamd
cp LICENSE README.md "$out/"
if [ "$os" = linux ]; then cp packaging/linux/lanroamd.service "$out/"; fi # the SteamOS installer uses it
if [ "$os" = darwin ]; then
  cp packaging/macos/com.lanroam.lanroamd.plist "$out/"
  scripts/macos-sign.sh sign "$out/lanroam" "$out/lanroamd"
  scripts/macos-sign.sh notarise "$out"
fi
if [ "$os" = linux ]; then
  go build -trimpath -ldflags "$ld" -o "dist/lanroam-bridge_linux_$arch" ./cmd/lanroam-bridge
  mkdir -p dist/stage
  cp "$out/lanroam" "$out/lanroamd" dist/stage/
  cp "dist/lanroam-bridge_linux_$arch" dist/stage/lanroam-bridge
  if [ "${SKIP_PACKAGES:-}" != 1 ]; then
    machine=x86_64
    [ "$arch" = arm64 ] && machine=aarch64
    sed "s/@MACHINE@/$machine/g" packaging/openwrt/preinst.sh > dist/stage/openwrt-preinst.sh
    for target in "lanroam_${ver}_${arch}.deb:linux" "lanroam-${ver}-1.${machine}.rpm:linux" \
      "lanroam-bridge_linux_${arch}.ipk:openwrt" "lanroam-bridge_linux_${arch}.apk:openwrt"; do
      file=${target%:*}
      env -u GOOS -u GOARCH -u CGO_ENABLED PKG_ARCH="$arch" VERSION="$ver" go run "$nfpm" package \
        --config "packaging/${target##*:}/nfpm.yaml" --packager "${file##*.}" --target "dist/$file"
    done
    rm -rf dist/stage
  fi
fi
tar -C dist -czf "$out.tar.gz" "$name"
rm -rf "$out"
