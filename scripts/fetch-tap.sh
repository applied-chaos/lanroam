#!/bin/bash
# Downloads OpenVPN's signed tap-windows6 driver and its matching source. Runs in Git Bash. Usage: fetch-tap.sh DRIVER_DIR LICENCE_DIR SOURCE_ARCHIVE
# The driver is GPLv2: ship its licence with it, and the source archive beside every release that carries it.
set -euo pipefail
driver=$1 licences=$2 source=$3
ver=9.27.0
base=https://github.com/OpenVPN/tap-windows6
driver_sha=36e2609b7ceefedcb978ce5c48caf9e0e5af83423717c4e2e3c1d7ebca8f62a5
source_sha=5e807ab86740b654a2a63866b8749f582f16258d8e4dbcb6813be488ec59dde3
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/driver.zip" "$base/releases/download/$ver/dist.win10.zip"
curl -fsSL --retry 3 -o "$tmp/source.tar.gz" "$base/archive/refs/tags/$ver.tar.gz"
printf '%s  %s\n' "$driver_sha" "$tmp/driver.zip" "$source_sha" "$tmp/source.tar.gz" | sha256sum -c -
mkdir -p "$driver" "$licences" "$(dirname "$source")"
# Windows' own tar reads zip files; the one in Git Bash does not, and unzip is not on every PC.
"$(cygpath -S)/tar.exe" -xf "$(cygpath -w "$tmp/driver.zip")" -C "$(cygpath -w "$tmp")"
cp "$tmp"/dist.win10/amd64/{OemVista.inf,tap0901.sys,tap0901.cat} "$driver/"
tar -xzf "$tmp/source.tar.gz" -C "$tmp"
cp "$tmp/tap-windows6-$ver"/{COPYING,COPYRIGHT.GPL,COPYRIGHT.MIT} "$licences/"
printf 'LANRoam includes the unmodified tap-windows6 %s driver by OpenVPN.\nIts source code is in %s, next to this version of LANRoam at\nhttps://github.com/applied-chaos/lanroam/releases\n' \
  "$ver" "$(basename "$source")" > "$licences/SOURCE.txt"
cp "$tmp/source.tar.gz" "$source"
for f in tap0901.sys tap0901.cat; do
  # shellcheck disable=SC2016
  F=$(cygpath -w "$driver/$f") powershell -NoProfile -Command '
    $s = Get-AuthenticodeSignature $env:F
    if ($s.Status -ne "Valid" -or $s.SignerCertificate.Subject -notlike "CN=Microsoft Windows Hardware Compatibility Publisher,*") { throw "$env:F is not signed by Microsoft: $($s.Status)" }'
done
