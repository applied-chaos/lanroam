#!/bin/sh
# Claude Code PostToolUse hook: goimports -w on the edited .go file.
command -v jq >/dev/null 2>&1 || { echo "claude-goimports: jq not installed, skipping goimports" >&2; exit 0; }
f=$(jq -r '.tool_input.file_path // empty')
case "$f" in
*.go) [ -f "$f" ] || exit 0
	go run golang.org/x/tools/cmd/goimports@v0.53.0 -w "$f" ;;
esac
