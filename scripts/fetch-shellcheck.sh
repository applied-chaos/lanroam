#!/bin/sh
# Downloads the ShellCheck release VERSION (v1.2.3) for this system to DEST. Usage: fetch-shellcheck.sh VERSION DEST
set -eu
version=$1 dest=$2
case $(uname -m) in
arm64 | aarch64) arch=aarch64 ;;
*) arch=x86_64 ;;
esac
platform=$(uname -s | tr '[:upper:]' '[:lower:]').$arch
case $version.$platform in
v0.12.0.linux.x86_64) sha=11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e ;;
v0.12.0.linux.aarch64) sha=67c620344c90f87fe229844d537bc45499c9e6bb93efeb136d0ccf05b6f51aed ;;
v0.12.0.darwin.x86_64) sha=5d7d970bb3b1f4bbc085bb832931732628969873df9e13678cd0204ab540fc65 ;;
v0.12.0.darwin.aarch64) sha=c014f7e5f766d68c9ce6f2cd322f8c2b7e531dc7ad7f008b30ec76b6d606a307 ;;
*) echo "fetch-shellcheck: no checksum for ShellCheck $version on $platform" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/shellcheck.tar.gz" \
	"https://github.com/koalaman/shellcheck/releases/download/$version/shellcheck-$version.$platform.tar.gz"
echo "$sha  $tmp/shellcheck.tar.gz" | shasum -a 256 -c - >/dev/null
tar -xzf "$tmp/shellcheck.tar.gz" -C "$tmp"
mkdir -p "$(dirname "$dest")"
mv "$tmp/shellcheck-$version/shellcheck" "$dest"
