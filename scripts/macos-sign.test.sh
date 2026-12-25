#!/bin/sh
# Runs macos-sign.sh against stubbed Apple tools.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/dir"
touch "$tmp/a.dmg"
cat > "$tmp/bin/xcrun" <<'STUB'
#!/bin/sh
echo "$1 $2 $3" >> "$CALLS"
[ "$2" != submit ] || printf '{"id":"1","status":"%s"}\n' "$STATUS"
STUB
printf '#!/bin/sh\necho "ditto" >> "$CALLS"\n' > "$tmp/bin/ditto"
printf '#!/bin/sh\necho "codesign $*" >> "$CALLS"\n' > "$tmp/bin/codesign"
chmod +x "$tmp"/bin/*
export PATH="$tmp/bin:$PATH" CALLS="$tmp/calls"
unset APPLE_SIGNING_IDENTITY APPLE_ID APPLE_PASSWORD APPLE_TEAM_ID

fail() { echo "macos-sign: $1" >&2; cat "$CALLS" "$tmp/out" >&2; exit 1; }
run() { : > "$CALLS"; ./macos-sign.sh "$@" > "$tmp/out" 2>&1; }

run sign "$tmp/a" || fail "sign without an identity failed"
[ ! -s "$CALLS" ] || fail "signed without an identity"

export APPLE_SIGNING_IDENTITY=me
run sign "$tmp/lanroamd" || fail "sign failed"
grep -q -- '--options runtime --timestamp --identifier com.lanroam.lanroamd --sign me' "$CALLS" || fail "wrong codesign options"
run notarise "$tmp/a.dmg" || fail "notarise without credentials failed"
[ ! -s "$CALLS" ] || fail "submitted without credentials"

export APPLE_ID=a
if run notarise "$tmp/a.dmg"; then fail "partial credentials accepted"; fi

export APPLE_PASSWORD=b APPLE_TEAM_ID=c STATUS=Accepted
run notarise "$tmp/a.dmg" || fail "accepted disk image failed"
grep -q "stapler staple $tmp/a.dmg" "$CALLS" || fail "disk image not stapled"
run notarise "$tmp/dir" || fail "accepted directory failed"
grep -q ditto "$CALLS" || fail "directory not zipped"
if grep -q stapler "$CALLS"; then fail "stapled a zip"; fi

export STATUS=Invalid
if run notarise "$tmp/a.dmg"; then fail "rejected upload passed"; fi
grep -q 'notarytool log 1' "$CALLS" || fail "rejection log not fetched"
if grep -q stapler "$CALLS"; then fail "stapled a rejected upload"; fi
echo "macos-sign tests passed"
