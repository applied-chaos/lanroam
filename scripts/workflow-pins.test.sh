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

# Every job that runs on a runner has a time limit; one that calls another workflow cannot have its own.
# No checkout leaves the job's token in .git/config for later steps.
awk '
function job_done() { if (runs && !limit) { print "FAIL: " file ": " job " has no timeout-minutes"; bad = 1 }; runs = limit = 0 }
function checkout_done() { if (checkout && !dropped) { print "FAIL: " file ":" checkout ": checkout keeps its credentials"; bad = 1 }; checkout = dropped = 0 }
FNR == 1 { checkout_done(); job_done(); file = FILENAME }
/^  [A-Za-z0-9_-]+:$/ { checkout_done(); job_done(); job = $1 }
/^      - / { checkout_done() }
/^    runs-on:/ { runs = 1 }
/^    timeout-minutes: [0-9]+$/ { limit = 1 }
/uses: actions\/checkout@/ { checkout = FNR }
/^          persist-credentials: false$/ { dropped = 1 }
END { checkout_done(); job_done(); exit bad }
' .github/workflows/*.yml || fail=1

# Third-party actions are pinned by commit.
if grep -nE '^ *(- )?uses: ' .github/workflows/*.yml .github/actions/*/action.yml | grep -vE 'uses: \./|@[0-9a-f]{40} # v'; then
	echo "FAIL: actions above are not pinned by commit"
	fail=1
fi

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
