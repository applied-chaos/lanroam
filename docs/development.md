# Development and releases

The client, `cmd/lanroamd` and `cmd/lanroam`, and the bridge, `cmd/lanroam-bridge`, are one Go module. The desktop app is in [`desktop/`](../desktop/README.md). The Admin API contract is a pinned copy in [`api/`](../api/README.md).

## Build and test

Run `make hooks` once per clone. `make check` runs every check that does not need root.

| Command | What it does |
| --- | --- |
| `go build ./cmd/...` | Builds the client and the bridge |
| `make test` | Go tests with the race detector |
| `sudo LANROAM_E2E=1 go test ./internal/e2e` | End-to-end test in Linux network namespaces. Needs `iproute2`, `dnsmasq`, `ping`, `tcpdump` and `nft`. |
| `scripts/release-build.sh OS ARCH VERSION` | Builds the release files for one system |
| `scripts/vm-matrix.sh` | Tests the installers in Lima virtual machines. See [VM matrix](vm-matrix.md). |
| `scripts/openwrt-check.sh PACKAGE IMAGE` | Tests a built package in the official OpenWRT rootfs container |
| `sh scripts/diagnose-test.sh` | Tests the diagnostics script |

## Branches and versions

`develop` is the default branch and `main` is for releases only. Pull requests run the tests. Branch pushes run nothing.

Tags are `vX.Y.Z` on `main` and `vX.Y.Z-rc.N` on `develop`. Release candidates are GitHub pre-releases and are never marked latest, so the installers and `lanroam update` see only stable releases.

To build a bridge release candidate image, run the `Bridge image` workflow by hand on `develop` with a version `X.Y.Z-rc.N`. It runs the tests, then pushes `:X.Y.Z-rc.N` and `:develop`. Run from any other branch, it pushes nothing.

[Desktop release](desktop-release.md) covers signing the desktop app.

## Release files

Each tag publishes these files with `SHA256SUMS` and build attestations.

| File | Contents |
| --- | --- |
| `lanroam_VERSION_{linux,darwin}_{amd64,arm64}.tar.gz` | `lanroam`, `lanroamd` and the systemd unit or, for macOS, the LaunchDaemon plist |
| `lanroam_VERSION_{amd64,arm64}.deb`, `lanroam-VERSION-1.{x86_64,aarch64}.rpm` | The binaries and the `lanroamd` systemd unit. They create the `lanroam` group. |
| `lanroam-desktop_VERSION_{amd64,arm64}.deb`, `lanroam-desktop-VERSION-1.{x86_64,aarch64}.rpm` | The Linux desktop app |
| `lanroam-desktop_VERSION_darwin_universal.dmg` | The macOS desktop app for Apple silicon and Intel, signed and notarised |
| `lanroam-desktop_VERSION_windows_amd64.exe` | The Windows installer: desktop app, service, `lanroam` command and network driver. Not code signed. |
| `lanroam-tap-windows6_VERSION_source.tar.gz` | Source of the GPLv2 network driver in the Windows installer |
| `lanroam-bridge_linux_{amd64,arm64}` | The bridge for Linux |
| `lanroam-bridge_linux_{amd64,arm64}.{ipk,apk}` | The bridge for OpenWRT |
| `lanroam-bridge_freebsd_{amd64,arm64}` | The bridge for FreeBSD |
| `os-lanroam_freebsd_{amd64,arm64}.pkg` | The bridge as an OPNsense plugin |
