#!/bin/sh
# Usage: scripts/workflow-pins.test.sh
cd "$(dirname "$0")/.." || exit 1
fail=0

# Secrets are named only in the release environment, or in a tag-only step of a job that enters it on tags.
awk -v q="'" '
FNR == 1 { job = env = cond = "" }
/^  [A-Za-z0-9_-]+:$/ { job = $1; env = cond = "" }
/^    environment:/ { env = $0; sub(/^ *environment: */, "", env) }
/^      - / { cond = "" }
/^      (- |  )if:/ { cond = $0; sub(/^[ -]*if: */, "", cond) }
/secrets[.:[]/ && !/secrets\.GITHUB_TOKEN/ {
	tag = "github.ref_type == " q "tag" q
	if (env != "release" && !(env == "${{ " tag " && " q "release" q " || " q q " }}" && cond == tag)) {
		print "FAIL: " FILENAME ":" FNR ": " job " names a secret without release approval"; bad = 1
	}
}
END { exit bad }
' .github/workflows/*.yml || fail=1

# Third-party images are pinned by digest.
images='(^|[ ="/])(fedora|python|alpine|debian|ubuntu|golang|openwrt/rootfs|moby/buildkit|docker/dockerfile|distroless/[a-z-]+)[:@]'
if grep -nE "$images" .github/workflows/*.yml scripts/openwrt-check.sh Dockerfile |
	grep -vE '^[^:]+:[0-9]+: *# [^s]|@sha256:[0-9a-f]{64}'; then
	echo "FAIL: images above are not pinned by digest"
	fail=1
fi
grep -q 'driver-opts: image=moby/buildkit:' .github/workflows/bridge-image.yml ||
	{ echo "FAIL: bridge-image.yml uses the default BuildKit image tag"; fail=1; }

[ $fail = 0 ] && echo ok
exit $fail
