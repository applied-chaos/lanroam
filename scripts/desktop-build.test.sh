#!/bin/bash
# Runs desktop-build.sh for Linux in a copy of the tree, with the compilers stubbed.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/tree/scripts" "$tmp/tree/desktop"
cp "$root/go.mod" "$tmp/tree/"
cp "$root/scripts/desktop-build.sh" "$tmp/tree/scripts/"
printf '#!/bin/sh\n' | tee "$tmp/bin/go" > "$tmp/bin/npm"
cat > "$tmp/bin/npx" <<'STUB'
#!/bin/sh
echo "$*" >> "$CALLS"
while [ $# -gt 0 ]; do case $1 in --target) target=$2; shift ;; esac; shift; done
b=target/${target:+$target/}release/bundle
mkdir -p "$b/deb" "$b/rpm"
echo "new $target" > "$b/deb/LANRoam_new.deb"
echo "new $target" > "$b/rpm/LANRoam-new.rpm"
STUB
chmod +x "$tmp"/bin/*
export PATH="$tmp/bin:$PATH" CALLS="$tmp/calls"
fail() { echo "desktop-build: $1" >&2; cat "$CALLS" "$tmp/out" >&2; exit 1; }
build() { : > "$CALLS"; "$tmp/tree/scripts/desktop-build.sh" "$@" > "$tmp/out" 2>&1; }
dist=$tmp/tree/dist

check() { # ARCH TRIPLE RPMARCH
  bundle=$tmp/tree/desktop/target/$2/release/bundle
  mkdir -p "$bundle/deb" "$bundle/rpm"
  echo old > "$bundle/deb/LANRoam_old.deb"
  echo old > "$bundle/rpm/LANRoam-old.rpm"
  build linux "$1" v1.2.3 || fail "$1 failed with an older package in the way"
  [ "$(cat "$dist/lanroam-desktop_1.2.3_$1.deb")" = "new $2" ] || fail "wrong deb for $1"
  [ "$(cat "$dist/lanroam-desktop-1.2.3-1.$3.rpm")" = "new $2" ] || fail "wrong rpm for $1"
}
check amd64 x86_64-unknown-linux-gnu x86_64
check arm64 aarch64-unknown-linux-gnu aarch64

for bad in "linux riscv64" "windows arm64"; do
  # shellcheck disable=SC2086
  if build $bad v1.2.3; then fail "built for $bad"; fi
  [ ! -s "$CALLS" ] || fail "started building for $bad"
done
echo "ok   desktop build"
