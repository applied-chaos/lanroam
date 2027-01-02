#!/bin/sh
# Usage: scripts/go-latest.test.sh
cd "$(dirname "$0")" || exit 1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
# check "ok|FAIL" LATEST GO_MOD_VERSION IMAGE_TAG
check() {
	printf 'module x\n\ngo %s\n' "$3" > "$tmp/go.mod"
	# shellcheck disable=SC2016 # Docker expands BUILDPLATFORM
	printf 'FROM node:24 AS web\nFROM --platform=$BUILDPLATFORM golang:%s AS build\n' "$4" > "$tmp/Dockerfile"
	if GO_LATEST=$2 ./go-latest.sh "$tmp/go.mod" "$tmp/Dockerfile" >/dev/null 2>&1; then got=ok; else got=FAIL; fi
	[ "$got" = "$1" ] || { echo "FAIL: latest=$2 go.mod=$3 image=$4: got $got, want $1"; fail=1; }
}
check ok go1.27.5 1.27.5 1.27.5
check ok go1.27.5 1.27.5 1.27.5@sha256:00
check FAIL go1.27.5 1.26.12 1.27.5
check FAIL go1.27.5 1.27.5 1.27
check FAIL go1.28.0 1.27.5 1.27.5
check FAIL "<html>" 1.27.5 1.27.5
[ $fail = 0 ] && echo ok
exit $fail
