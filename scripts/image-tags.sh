#!/bin/sh
# Usage: REF=refs/heads/... ON_MAIN=0|1 image-tags.sh EVENT NAME
# Prints the Bridge image tags to push, one per line. Exit 1 if the build must push nothing.
set -eu
event=$1 name=$2

die() { echo "image-tags: $*" >&2; exit 1; }

# grep is line-oriented: reject newlines and commas before matching
case $name in
*[!0-9A-Za-z.-]*) die "version has characters outside 0-9A-Za-z.-" ;;
esac

num='[0-9]+\.[0-9]+\.[0-9]+'
if [ "$event" = workflow_dispatch ]; then
	printf '%s' "$name" | grep -Eq "^$num-rc\.[0-9]+$" || die "bad rc version: $name"
	# deployments name images by version or :develop, so only develop may move them
	[ "${REF:-}" = refs/heads/develop ] || die "rc images are built from develop only, not ${REF:-an unknown ref}"
	echo "$name"
	echo develop
else
	printf '%s' "$name" | grep -Eq "^v$num$" || die "bad tag name: $name"
	[ "${ON_MAIN:-0}" = 1 ] || die "$name is not on main"
	echo "${name#v}"
	echo latest
fi
