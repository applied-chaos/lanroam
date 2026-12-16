# lanroam client

Open-source Client (`lanroamd`, `lanroam` CLI, Tauri desktop app in `desktop/`) and Bridge (`lanroam-bridge`). One Go module; see `README.md` for behaviour.

## Rules

- `api/openapi.yaml` is a pinned copy of the Admin API contract. Do not edit it here.
- This repo is public. Keep private infrastructure, hostnames and internal references out of code, commits, PRs and issues.
- `develop` is the default branch; `main` is for releases. PRs need a signed CLA.

## Commands

- `make boringtun`: build the WireGuard library (needed on macOS before Go tests).
- `go vet ./...`, `golangci-lint run`, `go test -race ./...`.
- Root-only: `LANROAM_NETLINK_TESTS=1 go test -run Netlink ./internal/bridge ./internal/linux`; `LANROAM_E2E=1 go test ./internal/e2e` (needs `iproute2`, `dnsmasq`).
- Desktop (`desktop/`): `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, `npm ci && npx playwright test`.
