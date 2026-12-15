# lanroam

Open-source Client and Bridge for lanroam. Licensed under [MPL-2.0](LICENSE).

Planned layout: `cmd/lanroam`, `cmd/lanroamd`, `cmd/lanroam-bridge` in one Go module.

- API contract: pinned copy in [`api/`](api/README.md).
- Contributing: pull requests need a signed [CLA](CLA.md). The CLA Assistant bot will prompt you on your first PR.
- Releases: tags `vX.Y.Z` or `vX.Y.Z-rc.N`. Each release has `SHA256SUMS` and GitHub artifact attestations. Verify with `gh attestation verify <file> --repo applied-chaos/lanroam`.
