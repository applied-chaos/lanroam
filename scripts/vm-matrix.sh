#!/bin/bash
# Local VM test matrix (Lima). Builds the Linux release for the host arch, then in each VM runs the
# Client install (client.sh if given, else the native package), upgrade/idempotency, uninstall and the
# Bridge preflight. See docs/vm-matrix.md.
# Usage: vm-matrix.sh [--os a,b] [--installers DIR] [--docker] [--keep] [--list]
#   --installers DIR  directory holding client.sh and bridge.sh (Admin serves them at /install/)
#   --docker          also run the Bridge docker-mode package install (slow, needs network)
#   --keep            leave the VMs running afterwards
set -euo pipefail
cd "$(dirname "$0")/.."

OSES=(ubuntu-22.04 ubuntu-24.04 debian-12 debian-13 fedora-42 almalinux-9)
sel='' inst='' docker=0 keep=0
while [ $# -gt 0 ]; do
  case $1 in
    --os) sel=$2; shift 2 ;;
    --installers) inst=$2; shift 2 ;;
    --docker) docker=1; shift ;;
    --keep) keep=1; shift ;;
    --list) printf '%s\n' "${OSES[@]}"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -z "$sel" ] || IFS=, read -r -a OSES <<<"$sel"
command -v limactl >/dev/null || { echo "limactl not found (brew install lima)" >&2; exit 2; }
[ -z "$inst" ] || { [ -f "$inst/client.sh" ] && [ -f "$inst/bridge.sh" ]; } || { echo "$inst needs client.sh and bridge.sh" >&2; exit 2; }

case $(uname -m) in arm64 | aarch64) arch=arm64 ;; *) arch=amd64 ;; esac
# No hyphen: client.sh's rpm filename pattern cannot match an rc version.
ver=0.0.1
stage=$(mktemp -d)
srv=
trap '[ -z "$srv" ] || { kill "$srv" && wait "$srv"; } 2>/dev/null; rm -rf "$stage"' EXIT

echo "== building linux/$arch $ver"
rm -rf dist
scripts/release-build.sh linux "$arch" "$ver" >/dev/null
cp dist/lanroam* "$stage/"
rpmarch=x86_64; [ "$arch" = arm64 ] && rpmarch=aarch64
(cd "$stage" && shasum -a 256 -- lanroam* > SHA256SUMS)
cp scripts/vm-matrix-guest.sh "$stage/"
if [ -n "$inst" ]; then cp "$inst/client.sh" "$inst/bridge.sh" "$stage/"; fi

# Lima maps host.lima.internal to the host loopback, so the server needs no LAN exposure.
port=$((20000 + RANDOM % 20000))
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$stage" >/dev/null 2>&1 &
srv=$!

summary=''
fail=0
have_inst=0
[ -z "$inst" ] || have_inst=1
record() { summary="$summary$(printf '%-16s %s' "$1" "$2")"$'\n'; }
for os in "${OSES[@]}"; do
  vm=lanroam-matrix-$os
  echo "== $os"
  if ! limactl list -q 2>/dev/null | grep -qx "$vm"; then
    limactl create --name "$vm" --tty=false --mount-none --cpus 2 --memory 2 "template:$os" >/dev/null 2>&1 || { record "$os" "FAIL create"; fail=1; continue; }
  fi
  limactl start --tty=false "$vm" >/dev/null 2>&1 || { record "$os" "FAIL start"; fail=1; continue; }
  if limactl shell "$vm" -- sudo env \
      REL="http://host.lima.internal:$port" VER="$ver" ARCH="$arch" RPMARCH="$rpmarch" HAVE_INSTALLERS="$have_inst" DOCKER=$docker \
      sh -c "curl -fsS \"\$REL/vm-matrix-guest.sh\" -o /tmp/vm-matrix-guest.sh && sh /tmp/vm-matrix-guest.sh" 2>&1 | sed "s/^/   /"; then
    record "$os" PASS
  else
    record "$os" "FAIL (see log above)"; fail=1
  fi
  if [ "$keep" = 0 ]; then limactl delete --force "$vm" >/dev/null 2>&1 || true; fi
done

echo; echo "== matrix (linux/$arch)"
printf %s "$summary"
exit "$fail"
