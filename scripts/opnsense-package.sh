#!/bin/sh
# Packages the OPNsense plugin with dist/lanroam-bridge_freebsd_ARCH into dist/os-lanroam_freebsd_ARCH.pkg.
# Usage: opnsense-package.sh ARCH VERSION   Runs on FreeBSD: it needs pkg(8).
set -eu
arch=$1 ver=${2#v}
cd "$(dirname "$0")/.."
case $arch in
amd64) abi_arch=amd64 ;;
arm64) abi_arch=aarch64 ;;
*) echo "unknown arch $arch" >&2; exit 1 ;;
esac
meta() { sed -n "s/^PLUGIN_$1=[[:space:]]*//p" packaging/opnsense/Makefile; }
name=os-$(meta NAME) dep=$(meta DEPENDS)
stage=dist/opnsense-$arch
rm -rf "$stage"
mkdir -p "$stage/root/usr/local/bin"
cp -R packaging/opnsense/src/. "$stage/root/usr/local/"
install -m 755 "dist/lanroam-bridge_freebsd_$arch" "$stage/root/usr/local/bin/lanroam-bridge"
(cd "$stage/root" && find . -type f | sed 's|^\.||' | sort) > "$stage/plist"
secrets_dir=/usr/local/etc/lanroam
mkdir -p "$stage/root$secrets_dir"
echo "@dir(root,wheel,700) $secrets_dir" >> "$stage/plist"
# pkg versions allow no hyphen: 1.2.3-rc.1 becomes 1.2.3.rc.1
pkgver=$(printf '%s' "$ver" | tr - .)
cat > "$stage/+MANIFEST" <<MANIFEST
name: $name
version: "$pkgver"
origin: opnsense/$name
comment: "$(meta COMMENT)"
desc: <<EOD
$(cat packaging/opnsense/pkg-descr)
EOD
maintainer: "$(meta MAINTAINER)"
www: "$(meta WWW)"
prefix: "/usr/local"
abi: "FreeBSD:*:$abi_arch"
arch: "freebsd:*:$abi_arch"
licenselogic: "single"
licenses: [ "$(meta LICENSE)" ]
categories: [ "net" ]
deps: { $dep: { origin: "net/$dep", version: "1.0" } }
scripts: {
  post-install: <<EOD
if [ -f /usr/local/etc/rc.d/configd ]; then /usr/local/etc/rc.d/configd restart; fi
if [ -f /usr/local/opnsense/mvc/script/run_migrations.php ]; then /usr/local/opnsense/mvc/script/run_migrations.php OPNsense/LANRoam; fi
if [ -f /usr/local/etc/rc.configure_plugins ]; then /usr/local/etc/rc.configure_plugins POST_INSTALL; fi
if [ -f /usr/local/sbin/configctl ]; then /usr/local/sbin/configctl template reload OPNsense/LANRoam; fi
EOD
  pre-deinstall: <<EOD
/usr/local/etc/rc.d/lanroam onestop || true
EOD
  post-deinstall: <<EOD
if [ -f /usr/local/etc/rc.configure_plugins ]; then /usr/local/etc/rc.configure_plugins POST_DEINSTALL; fi
EOD
}
MANIFEST
pkg create -M "$stage/+MANIFEST" -r "$stage/root" -p "$stage/plist" -o "$stage"
mv "$stage/$name"-*.pkg "dist/${name}_freebsd_$arch.pkg"
rm -rf "$stage"
