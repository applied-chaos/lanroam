# lanroam

Open-source Client and Bridge for lanroam. Licensed under [MPL-2.0](LICENSE).

Planned layout: `cmd/lanroam`, `cmd/lanroamd`, `cmd/lanroam-bridge` in one Go module.

- Bridge: `cmd/lanroam-bridge`, configured by `LANROAM_` environment variables (`LANROAM_HOST_BRIDGE`, `LANROAM_ADMIN_URL`, `LANROAM_JOIN_TOKEN`, `LANROAM_DATA_DIR`, `LANROAM_WG_LISTEN_PORT`, `LANROAM_DESIRED_STATE_FILE`). Image: `ghcr.io/applied-chaos/lanroam-bridge` (linux/amd64, linux/arm64). Try it locally with `docker compose -f compose.dev-bridge.yaml up --build`.

- API contract: pinned copy in [`api/`](api/README.md).
- Contributing: pull requests need a signed [CLA](CLA.md). The CLA Assistant bot will prompt you on your first PR.
- Branches: `develop` is the default; `main` is for releases only.
- Releases: semver tags, `vX.Y.Z` on `main` or `vX.Y.Z-rc.N` on `develop`. Each release has `SHA256SUMS` and GitHub artifact attestations. Verify with `gh attestation verify <file> --repo applied-chaos/lanroam`.

The macOS data plane is documented in [`docs/macos-data-plane.md`](docs/macos-data-plane.md), including how to build it and the manual release checklist.
