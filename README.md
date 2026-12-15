# lanroam

Open-source Client and Bridge for lanroam. Licensed under [MPL-2.0](LICENSE).

Planned layout: `cmd/lanroam`, `cmd/lanroamd`, `cmd/lanroam-bridge` in one Go module.

- API contract: pinned copy in [`api/`](api/README.md).
- Contributing: pull requests need a signed [CLA](CLA.md). The CLA Assistant bot will prompt you on your first PR.
- Branches: `develop` is the default; `main` is for releases only.
- Releases: semver tags, `vX.Y.Z` on `main` or `vX.Y.Z-rc.N` on `develop`. Each release has `SHA256SUMS` and GitHub artifact attestations. Verify with `gh attestation verify <file> --repo applied-chaos/lanroam`.

The macOS data plane is documented in [`docs/macos-data-plane.md`](docs/macos-data-plane.md), including how to build it and the manual release checklist.
