#!/bin/sh
# Usage: scripts/private-refs.test.sh. Fixtures are assembled at run time so this file never trips the scan itself.
cd "$(dirname "$0")" || exit 1
fail=0
hostfile=$(mktemp)
trap 'rm -f "$hostfile"' EXIT
printf '# comment\n\nsecret%s.example\n' "host" >"$hostfile"

check() { # want(flagged|clean) text [hostfile]
	out=$(printf 'x\t%s\n' "$2" | LANROAM_PRIVATE_HOSTS="${3:-/nonexistent}" ./private-refs.sh -f)
	got=clean
	[ -n "$out" ] && got=flagged
	[ "$got" = "$1" ] || { echo "FAIL: '$2' want $1"; fail=1; }
}

n=999
check flagged "see #$n"
check flagged "(#$n)"
check flagged "Fixes #$n"
check flagged "closes: #$n"
check flagged "ticket $n"
check flagged "ticket-$n"
check flagged "issue #$n"
check flagged "branch ticket/$n"
check flagged "see ADR-00$n"
check flagged "see adr $n"
check flagged "ADR$n"
check flagged "/Users/someone/src"
check flagged "docs/decisions/x.md"
check flagged "Forgejo $n"
check clean "a quadr $n"
check flagged "fix colour bug (#$n)"
check flagged "background job, see #$n"
check clean "colour: #$n;"
check clean "x { color: #abc }"
check clean "background: #123456;"
check clean "fill=\"#fff\""
check clean "let x = 5 // #[derive(Debug)]"
check clean "# Heading"
check clean "plain text"
check clean "[\"tray.png\", \"#000\", 1]"
check clean "open(\"/Users/me/Downloads/x.json\")"
check flagged "open(\"/Users/jo/Downloads/x.json\")"
check clean "see #$n private-refs:allow"
check flagged "host secrethost.example" "$hostfile"
check clean "host secrethost.example"
check clean "host other.example" "$hostfile"

repo=$(mktemp -d)
trap 'rm -f "$hostfile"; rm -rf "$repo"' EXIT
script=$(pwd)/private-refs.sh
g() { git -C "$repo" "$@" >/dev/null; }
g init -q -b develop
g config user.email t@example.com
g config user.name t
g commit -q --allow-empty -m base
merge_scan() { # want(flagged|clean) merge message
	g checkout -q -B work develop
	g commit -q --allow-empty -m "plain change"
	g checkout -q -B side develop
	g commit -q --allow-empty -m "side change"
	g checkout -q work
	g merge -q --no-ff side -m "$2"
	got=clean
	(cd "$repo" && "$script" -g develop work >/dev/null 2>&1) || got=flagged
	[ "$got" = "$1" ] || { echo "FAIL: merge '$2' want $1"; fail=1; }
}
merge_scan clean "Merge pull request #12 from someone/topic"
merge_scan clean "Merge branch 'side'"
merge_scan clean "Merge branch 'side' into develop"
merge_scan flagged "Merge ticket/$n: thing"
merge_scan flagged "Merge branch 'ticket/$n'"
merge_scan flagged "Merge pull request #12 from someone/topic for ADR-00$n"
exit $fail
