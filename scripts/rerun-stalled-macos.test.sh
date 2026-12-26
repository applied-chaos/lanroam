#!/bin/bash
# Usage: scripts/rerun-stalled-macos.test.sh
cd "$(dirname "$0")" || exit 1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

# A stand-in for gh: serves $tmp/N.run and $tmp/N.jobs for step N. Cancel and rerun each move to the next step.
cat > "$tmp/gh" <<'E'
#!/bin/bash
n=$(cat "$T/step")
case "$*" in
*/cancel) echo cancel >> "$T/log"; echo $((n + 1)) > "$T/step" ;;
*/rerun-failed-jobs) echo rerun >> "$T/log"; echo $((n + 1)) > "$T/step" ;;
*/workflows/*) cat "$T/newest" ;;
*/jobs*) cat "$T/$n.jobs" ;;
*) cat "$T/$n.run" ;;
esac
E
chmod +x "$tmp/gh"

# job NAME LABEL STATUS CONCLUSION RUNNER_ID STARTED COMPLETED
job() {
	jq -nc --arg n "$1" --arg l "$2" --arg s "$3" --arg c "$4" --argjson r "$5" --arg a "$6" --arg z "${7:-}" \
		'{name: $n, labels: [$l], status: $s, conclusion: (if $c == "" then null else $c end), runner_id: $r, created_at: $a, started_at: $a,
		  completed_at: (if $z == "" then null else $z end)}'
}
# step N STATUS ATTEMPT JOB...
step() {
	jq -nc --arg s "$2" --argjson a "$3" '{status: $s, run_attempt: $a, workflow_id: 7, head_branch: "b", event: "pull_request"}' > "$tmp/$1.run"
	n=$1; shift 3
	printf '%s\n' "$@" | jq -sc '{jobs: .}' > "$tmp/$n.jobs"
}
# check NAME WANT_CALLS [NEWEST_RUN]
check() {
	echo 1 > "$tmp/step"; : > "$tmp/log"; echo "${3:-42}" > "$tmp/newest"
	T=$tmp NOW=$(jq -n '"2026-12-26T00:10:00Z" | fromdate') POLL_SECONDS=0 PATH="$tmp:$PATH" GITHUB_REPOSITORY=o/r \
		timeout 20 ./rerun-stalled-macos.sh 42 > "$tmp/out" 2>&1 || { echo "FAIL: $1: exited $?"; cat "$tmp/out"; fail=1; }
	got=$(paste -sd' ' "$tmp/log")
	[ "$got" = "$2" ] || { echo "FAIL: $1: got '$got', want '$2'"; fail=1; }
}

old=2026-12-26T00:01:05Z new=2026-12-26T00:09:00Z
linux_ok=$(job lint ubuntu-latest completed success 5 $old $new)
linux_busy=$(job e2e ubuntu-latest in_progress "" 5 $old)
mac_waits=$(job mac macos-latest queued "" 0 $old)
mac_runs=$(job mac macos-latest in_progress "" 9 $old)
mac_ok=$(job mac macos-latest completed success 9 $old $new)
mac_gone=$(job mac macos-latest completed cancelled 0 $old 2026-12-26T00:16:05Z)

step 1 queued 1 "$linux_ok" "$mac_waits"
step 2 completed 1 "$linux_ok" "$(job mac macos-latest completed cancelled 0 $old $new)"
step 3 in_progress 2 "$linux_ok" "$mac_runs"
check "stalled job is cancelled and rerun" "cancel rerun"
check "a newer run is left to run" "" 43

step 1 completed 1 "$linux_ok" "$mac_gone"
step 2 completed 2 "$linux_ok" "$mac_ok"
check "a job GitHub gave up on is rerun" "rerun"

step 1 queued 5 "$linux_ok" "$mac_waits"
check "gives up after five attempts" ""

step 1 completed 1 "$linux_ok" "$(job mac macos-latest completed cancelled 0 $old $new)"
check "a run someone cancelled stays cancelled" ""

step 1 completed 1 "$(job lint ubuntu-latest completed failure 5 $old $new)" "$mac_gone"
check "a real failure is not rerun" ""

step 1 in_progress 1 "$linux_busy" "$mac_runs"
check "nothing to do once macOS has a runner" ""

# While another job runs, or the wait is short, it keeps waiting: the timeout ends it.
for w in "$linux_busy|$mac_waits" "$linux_ok|$(job mac macos-latest queued "" 0 $new)"; do
	step 1 in_progress 1 "${w%%|*}" "${w#*|}"
	echo 1 > "$tmp/step"; : > "$tmp/log"
	T=$tmp NOW=$(jq -n '"2026-12-26T00:10:00Z" | fromdate') POLL_SECONDS=1 PATH="$tmp:$PATH" GITHUB_REPOSITORY=o/r \
		timeout 2 ./rerun-stalled-macos.sh 42 >/dev/null 2>&1
	[ $? = 124 ] && [ ! -s "$tmp/log" ] || { echo "FAIL: did not keep waiting"; fail=1; }
done
[ $fail = 0 ] && echo ok
exit $fail
