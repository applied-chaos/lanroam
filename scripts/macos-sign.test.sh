#!/bin/sh
# Runs macos-sign.sh against stubbed Apple tools.
# shellcheck disable=SC2016 # the stubs expand their own variables, and the password is literal
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/dir"
touch "$tmp/a.dmg"
cat > "$tmp/bin/xcrun" <<'STUB'
#!/bin/sh
echo "$*" >> "$CALLS"
case $2 in
  submit) printf '{"id":"1","status":"%s"}\n' "$STATUS" ;;
  store-credentials)
    [ "${PROMPT:-1}" = 1 ] || { echo "no such team"; exit 1; }
    stty -echo < /dev/tty
    printf 'App-specific password for %s: ' "$5" > /dev/tty
    read -r typed < /dev/tty
    printf '%s' "$typed" > "$TYPED"
    ;;
esac
STUB
printf '#!/bin/sh\necho "security $1" >> "$CALLS"\n' > "$tmp/bin/security"
printf '#!/bin/sh\necho random\n' > "$tmp/bin/uuidgen"
printf '#!/bin/sh\necho "ditto" >> "$CALLS"\n' > "$tmp/bin/ditto"
printf '#!/bin/sh\necho "codesign $*" >> "$CALLS"\n' > "$tmp/bin/codesign"
chmod +x "$tmp"/bin/*
export PATH="$tmp/bin:$PATH" CALLS="$tmp/calls" TYPED="$tmp/typed" TMPDIR="$tmp/work"
mkdir "$TMPDIR"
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

if ! command -v expect > /dev/null; then
  [ -z "${CI:-}" ] || fail "expect is not installed"
  echo "macos-sign tests passed, except notarisation: expect is not installed"
  exit 0
fi

export APPLE_PASSWORD='app-$pecific [pw]' APPLE_TEAM_ID=c STATUS=Accepted
run notarise "$tmp/a.dmg" || fail "accepted disk image failed"
grep -q "stapler staple $tmp/a.dmg" "$CALLS" || fail "disk image not stapled"
[ "$(cat "$TYPED")" = "$APPLE_PASSWORD" ] || fail "typed the wrong password: $(cat "$TYPED")"
grep -q 'notarytool submit .*--keychain-profile' "$CALLS" || fail "submitted without the saved credentials"
if grep -qF "$APPLE_PASSWORD" "$CALLS" "$tmp/out"; then fail "the password is in an argument or the output"; fi
grep -q 'security delete-keychain' "$CALLS" || fail "left its keychain"
[ -z "$(ls -A "$TMPDIR")" ] || fail "left files behind"
run notarise "$tmp/dir" || fail "accepted directory failed"
grep -q ditto "$CALLS" || fail "directory not zipped"
if grep -q stapler "$CALLS"; then fail "stapled a zip"; fi

export STATUS=Invalid
if run notarise "$tmp/a.dmg"; then fail "rejected upload passed"; fi
grep -q 'notarytool log 1' "$CALLS" || fail "rejection log not fetched"
if grep -q stapler "$CALLS"; then fail "stapled a rejected upload"; fi

if PROMPT=0 run notarise "$tmp/a.dmg"; then fail "went on without saved credentials"; fi
grep -q 'no such team' "$tmp/out" || fail "notarytool's own error is hidden"
if grep -q submit "$CALLS"; then fail "submitted without saved credentials"; fi
echo "macos-sign tests passed"
