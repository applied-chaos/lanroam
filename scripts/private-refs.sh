#!/bin/sh
# Fails on private references in added lines or commit messages (merges included). Allow marker skips a line.
# Usage: private-refs.sh [-g] BASE HEAD (-g skips the host list at $LANROAM_PRIVATE_HOSTS), or -f to filter stdin.
set -eu

MARKER='private-refs:allow'
SELF='scripts/private-refs'

# ERE, case-insensitive. The number patterns are kept free of literal digit runs so this file never matches itself.
GENERIC='(^|[^[:alnum:]])(adr|ticket|issue|forgejo)[ _#/-]*[0-9]+|(^|[^[:alnum:]])(fix|fixes|fixed|close|closes|closed|resolve|resolves|resolved|ref|refs)[: ]+#[0-9]+|ticket/[0-9]|docs/decisions|/Users/'
# Bare #N reads as an issue ref, but colours and CSS custom properties share the shape.
HASHREF='(^|[^[:alnum:]&%#])#[0-9]+([^[:alnum:]]|$)'
COLOUR='["'"'"']#[0-9]+["'"'"']|:[[:space:]]*#[0-9]+;|#[0-9a-f]*[a-f][0-9a-f]*([^[:alnum:]]|$)'

hosts_file() {
	echo "${LANROAM_PRIVATE_HOSTS:-${XDG_CONFIG_HOME:-$HOME/.config}/lanroam/private-hosts}"
}

# stdin: "origin<TAB>text" lines. stdout: the offending ones.
filter() {
	generic=$(cat)
	# Placeholder home paths in fixtures are fine; a real username is not.
	allowed=$(printf '%s\n' "$generic" | grep -vF "$MARKER" | sed -E 's#/Users/(me|user|test|example)/#/placeholder/#g' || true)
	{
		printf '%s\n' "$allowed" | grep -iE "$GENERIC" || true
		printf '%s\n' "$allowed" | grep -iE "$HASHREF" | grep -viE "$COLOUR" || true
		if [ -n "${HOSTS:-}" ]; then
			printf '%s\n' "$allowed" | grep -iF -f "$HOSTS" || true
		fi
	} | sort -u | sed '/^$/d'
}

added_lines() { # BASE HEAD: "file:line<TAB>text" for each added line
	git diff --unified=0 --no-color --no-ext-diff "$1" "$2" |
		awk '
			/^\+\+\+ / { file = substr($0, 7); next }
			/^@@ / { match($0, /\+[0-9]+/); n = substr($0, RSTART + 1, RLENGTH - 1) + 0; next }
			/^\+/ { printf "%s:%d\t%s\n", file, n, substr($0, 2); n++ }
		' | grep -vE "^[^	]*$SELF" || true
}

# GitHub's merge header numbers the PR; blank that number only, so a reference elsewhere in the line still counts.
MERGE_PR='s/^(Merge pull request )#[0-9]+( from [^ ]+)$/\1\2/'

commit_lines() { # BASE HEAD: "sha<TAB>line" for each message line
	for sha in $(git rev-list "$1..$2"); do
		short=$(git rev-parse --short "$sha")
		if [ "$(git rev-list --parents -1 "$sha" | wc -w)" -gt 2 ]; then
			git log -1 --format=%B "$sha" | sed -E "$MERGE_PR" | sed "s/^/$short	/"
		else
			git log -1 --format=%B "$sha" | sed "s/^/$short	/"
		fi
	done
}

HOSTS=""
load_hosts() { # FILE: strip comments and blanks (a blank pattern would match every line)
	HOSTS=$(mktemp)
	trap 'rm -f "$HOSTS"' EXIT
	grep -vE '^[[:space:]]*(#|$)' "$1" >"$HOSTS" || true
	[ -s "$HOSTS" ] || HOSTS=""
}

if [ "${1:-}" = "-f" ]; then
	[ -r "$(hosts_file)" ] && load_hosts "$(hosts_file)"
	filter
	exit 0
fi

generic_only=0
if [ "${1:-}" = "-g" ]; then generic_only=1; shift; fi
[ $# -eq 2 ] || { echo "usage: $0 [-g] BASE HEAD | $0 -f" >&2; exit 2; }
base=$(git merge-base "$1" "$2")
head=$(git rev-parse "$2")

if [ "$generic_only" -eq 0 ]; then
	if [ -r "$(hosts_file)" ]; then
		load_hosts "$(hosts_file)"
	else
		echo "private-refs: no host list at $(hosts_file), skipping the private host check" >&2
	fi
fi

hits=$( { added_lines "$base" "$head"; commit_lines "$base" "$head"; } | filter)
if [ -n "$hits" ]; then
	echo "private-refs: private references found (add $MARKER to a line to allow it):" >&2
	printf '%s\n' "$hits" | sed 's/^/  /' >&2
	exit 1
fi
