#!/bin/sh
# Usage: scripts/image-tags.test.sh
cd "$(dirname "$0")" || exit 1
fail=0
# check WANT REF ON_MAIN EVENT NAME; want is the tags joined by spaces, or FAIL
check() {
	if out=$(REF=$2 ON_MAIN=$3 sh ./image-tags.sh "$4" "$5" 2>/dev/null); then
		got=$(echo "$out" | tr '\n' ' ' | sed 's/ $//')
	else
		got=FAIL
		[ -z "$out" ] || got="FAIL with output"
	fi
	[ "$got" = "$1" ] || { echo "FAIL: $4 '$5' on $2 got '$got' want '$1'"; fail=1; }
}
check "1.2.3-rc.4 develop" refs/heads/develop 0 workflow_dispatch 1.2.3-rc.4
for ref in refs/heads/main refs/heads/topic refs/heads/feature/develop refs/tags/develop ""; do
	check FAIL "$ref" 0 workflow_dispatch 1.2.3-rc.4
done
check FAIL refs/heads/develop 1 workflow_dispatch 1.2.3
check FAIL refs/heads/develop 1 workflow_dispatch v1.2.3-rc.4
check "10.20.30 latest" refs/tags/v10.20.30 1 push v10.20.30
check FAIL refs/tags/v1.2.3 0 push v1.2.3
for bad in nightly v1.2 v1.2.3-beta v1.2.3-rc.1; do
	check FAIL "refs/tags/$bad" 1 push "$bad"
done
nl='
'
for bad in "1.2.3-rc.1${nl}latest" "${nl}1.2.3-rc.1" "1.2.3-rc.1,latest"; do
	check FAIL refs/heads/develop 0 workflow_dispatch "$bad"
done
check FAIL refs/tags/v1.2.3 1 push "v1.2.3${nl}latest"
exit $fail
