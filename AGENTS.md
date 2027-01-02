# lanroam client

Open-source Client (`lanroamd`, `lanroam` CLI, Tauri desktop app in `desktop/`) and Bridge (`lanroam-bridge`). One Go module; see `docs/client.md` and `docs/bridge.md` for behaviour.

## Rules

- `api/openapi.yaml` is a pinned copy of the Admin API contract. Do not edit it here.
- This repo is public. Keep private infrastructure, hostnames and internal references out of code, commits, PRs and issues.
- `develop` is the default branch; `main` is for releases. PRs need a signed CLA.

## Commands

- `make hooks`: once per clone; the pre-commit hook then runs `make check-fast` (tidy, vet, lint, comment-lint, shellcheck; no desktop checks) and the pre-push hook the private-reference scan. The pre-push hook scans against `develop`, else `origin/develop`, and fails if neither exists.
- `make check`: the local gate. On macOS it builds the WireGuard library if missing, then runs `go mod tidy -diff`, `go vet`, golangci-lint at the CI-pinned version (as Linux, Windows, macOS without cgo and, for the Bridge, FreeBSD), the comment lint, ShellCheck at a pinned version, the script tests (`make test-scripts`, including the diagnostics redaction tests), `go test -race ./...`, the private-reference scan and the desktop checks when `desktop/` changed. CI does not call `make check`; its jobs call the same targets individually (`tidy-check lint comment-lint shellcheck test-scripts`, `vet test` (the FreeBSD vet on the Linux leg only), `private-refs`, `desktop-check`), so a new check belongs in `CHECKS` and in the matching CI job. Add a check by appending its target to `CHECKS` in the `Makefile`.
- `make desktop-check`: `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked` in `desktop/`, regardless of changes.
- `make private-refs`: scans added lines and commit messages since `develop` for private references (ticket and ADR numbers, bare `#N` refs, internal doc paths, home paths) and runs the scanner tests. CI runs it on PRs with `-g` (generic patterns only). Allow a false positive by putting `private-refs:allow` on the same line. `make hooks` also installs a pre-push hook that adds a private host list from `$LANROAM_PRIVATE_HOSTS`, default `~/.config/lanroam/private-hosts` (one host fragment per line, `#` comments). That file stays outside the repo; without it the hook prints a notice and skips the host check.
- Root-only: `LANROAM_NETLINK_TESTS=1 go test -run Netlink ./internal/bridge ./internal/linux ./internal/dhcp`; `LANROAM_E2E=1 go test ./internal/e2e` (needs `iproute2`, `dnsmasq`, `ping`, `tcpdump`, `nft`).
- Desktop UI (`desktop/`): `npm ci && npx playwright test`.
- Windows: work in Git Bash. There is no `make`; run `go vet ./...`, `go test ./...` and the `desktop-check` commands directly. Tests must pass both elevated and not, and never need a real adapter: `internal/windows` has live tests that skip unless `LANROAM_TAP_INF` is set. `scripts/desktop-build.sh windows amd64 v0.0.0-dev` builds the installer, and `scripts/windows-installer-check.ps1` tests it from an elevated prompt.
- Claude Code runs `goimports -w` on each edited `.go` file (`.claude/settings.json`).
