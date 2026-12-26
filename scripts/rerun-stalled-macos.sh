#!/bin/bash
# Usage: rerun-stalled-macos.sh RUN_ID. GitHub sometimes never gives a macOS job a runner; a rerun usually gets one.
# Cancels the run once only such jobs are left, then reruns them. Needs GH_TOKEN and GITHUB_REPOSITORY.
set -euo pipefail
id=$1
api=repos/$GITHUB_REPOSITORY/actions
poll=${POLL_SECONDS:-30}
max_attempts=5

# Prints wait, cancel, rerun or done. A job without a runner that GitHub gave up on ran for 15 minutes.
decide() {
	jq -rs --argjson now "${NOW:-$(date +%s)}" '
		.[0] as $run | .[1].jobs as $jobs
		| def mac: any(.labels[]; startswith("macos"));
		  def norunner: (.runner_id // 0) == 0;
		  [$jobs[] | select(.status != "completed")] as $open
		| [$jobs[] | select(.conclusion == "cancelled")] as $cancelled
		| if any($jobs[]; .conclusion == "failure" or .conclusion == "timed_out") then "done"
		  elif $run.status == "completed" then
		    if ($cancelled | length) > 0 and all($cancelled[]; mac and norunner
		      and (.completed_at | fromdate) - (.started_at | fromdate) >= 840) then "rerun" else "done" end
		  elif any($jobs[]; mac) and all($jobs[] | select(mac); norunner | not) then "done"
		  elif ($open | length) > 0 and all($open[]; mac and .status == "queued" and $now - (.created_at | fromdate) >= 300)
		    then "cancel"
		  else "wait" end' <(printf %s "$1") <(printf %s "$2")
}

run() { gh api "$api/runs/$id"; }

# Rerunning an older run would cancel the newer one: they share a concurrency group.
superseded() {
	local newest
	newest=$(gh api --method GET "$api/workflows/$(jq -r .workflow_id <<<"$1")/runs" \
		-f branch="$(jq -r .head_branch <<<"$1")" -f event="$(jq -r .event <<<"$1")" -f per_page=1 --jq '.workflow_runs[0].id')
	[ "$newest" != "$id" ]
}

while :; do
	if ! r=$(run) || ! jobs=$(gh api "$api/runs/$id/jobs?per_page=100"); then sleep "$poll"; continue; fi
	action=$(decide "$r" "$jobs")
	attempt=$(jq .run_attempt <<<"$r")
	case $action in
	wait) sleep "$poll"; continue ;;
	done) echo "nothing to do"; exit 0 ;;
	esac
	if superseded "$r"; then echo "a newer run replaced this one"; exit 0; fi
	if [ "$attempt" -ge "$max_attempts" ]; then
		echo "::warning::macOS still has no runner after $attempt attempts of run $id"
		exit 0
	fi
	if [ "$action" = cancel ]; then
		echo "attempt $attempt: macOS has no runner after 5 minutes, cancelling"
		gh api --method POST "$api/runs/$id/cancel" >/dev/null
		until [ "$(run | jq -r .status)" = completed ]; do sleep "$poll"; done
		if superseded "$r"; then echo "a newer run replaced this one"; exit 0; fi
	fi
	echo "attempt $attempt: rerunning"
	gh api --method POST "$api/runs/$id/rerun-failed-jobs" >/dev/null
	until [ "$(run | jq .run_attempt)" -gt "$attempt" ]; do sleep "$poll"; done
done
