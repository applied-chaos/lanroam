#!/bin/sh
# Usage: scripts/checksums.test.sh
cd "$(dirname "$0")" || exit 1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
echo a > "$tmp/lanroam_1.2.3-rc.4_amd64.deb"
echo b > "$tmp/os-lanroam_freebsd_amd64.pkg"
echo c > "$tmp/other"
sh ./checksums.sh v1.2.3-rc.4 "$tmp" || fail "exit $?"
sum() { openssl dgst -sha256 -r "$tmp/$1" | cut -d' ' -f1; }
want="# version 1.2.3-rc.4
$(sum lanroam_1.2.3-rc.4_amd64.deb)  lanroam_1.2.3-rc.4_amd64.deb
$(sum os-lanroam_freebsd_amd64.pkg)  os-lanroam_freebsd_amd64.pkg"
[ "$(cat "$tmp/SHA256SUMS")" = "$want" ] || fail "$(cat "$tmp/SHA256SUMS")"
(cd "$tmp" && if command -v sha256sum >/dev/null; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi) >/dev/null 2>&1 || fail "the version line breaks sha256sum -c"
rm "$tmp/os-lanroam_freebsd_amd64.pkg"
sh ./checksums.sh 1.2.3 "$tmp" || fail "no OPNsense plugin"
! grep -q os-lanroam "$tmp/SHA256SUMS" || fail "listed a missing plugin"
for v in '' develop 1.2 '1.2.3 x'; do
	! sh ./checksums.sh "$v" "$tmp" 2>/dev/null || fail "accepted version '$v'"
done
echo "ok   checksums"
