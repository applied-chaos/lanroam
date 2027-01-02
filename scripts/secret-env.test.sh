#!/bin/bash
# Runs secret-env.sh as a workflow step would and reads back what it wrote, as the runner does.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "secret-env: $1" >&2; exit 1; }

export GITHUB_ENV=$tmp/env
: > "$GITHUB_ENV"
export ONE=single EMPTY='' MULTI=$'first line\nEOF\nINJECTED=1\n\n100%0A\r\nlast' TAIL=$'ends\n'
./secret-env.sh ONE EMPTY UNSET MULTI TAIL > "$tmp/out"

# GitHub's rule: NAME<<DELIMITER, the value, then a line that is only DELIMITER.
value() {
  awk -v name="$1" '
    d == "" && /^[A-Z_]+<</ { i = index($0, "<<"); n = substr($0, 1, i - 1); d = substr($0, i + 2); sep = ""; next }
    d != "" && $0 == d { d = ""; next }
    d == "" { print "stray: " $0; next }
    n == name { printf "%s%s", sep, $0; sep = "\n" }
  ' "$GITHUB_ENV"
}
[ "$(value ONE)" = "$ONE" ] || fail "ONE: $(value ONE)"
[ "$(value MULTI)" = "$MULTI" ] || fail "MULTI: $(value MULTI)"
[ "$(value TAIL)" = ends ] || fail "TAIL: $(value TAIL)"
if grep -qE '^(EMPTY|UNSET)' "$GITHUB_ENV"; then fail "wrote a variable that is not set"; fi
[ "$(grep -oE '<<.+' "$GITHUB_ENV" | sort -u | wc -l)" -eq 3 ] || fail "delimiters repeat"
if grep -qx '[A-Z]*<<EOF' "$GITHUB_ENV"; then fail "fixed delimiter"; fi

want=$'::add-mask::single\n::add-mask::first line\n::add-mask::EOF\n::add-mask::INJECTED=1\n::add-mask::100%250A\n::add-mask::last\n::add-mask::ends'
[ "$(cat "$tmp/out")" = "$want" ] || fail "masks: $(cat "$tmp/out")"
echo "ok   secret env"
