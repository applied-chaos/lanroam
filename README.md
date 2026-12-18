# lanroam

Open-source Client and Bridge for lanroam. Licensed under [MPL-2.0](LICENSE).

Layout: `cmd/lanroam`, `cmd/lanroamd`, `cmd/lanroam-bridge` in one Go module.

- Bridge: `cmd/lanroam-bridge`, configured by `LANROAM_` environment variables (`LANROAM_HOST_BRIDGE`, `LANROAM_ADMIN_URL`, `LANROAM_JOIN_TOKEN`, `LANROAM_DATA_DIR`, `LANROAM_WG_LISTEN_PORT`, `LANROAM_DESIRED_STATE_FILE`). Image: `ghcr.io/applied-chaos/lanroam-bridge` (linux/amd64, linux/arm64). Try it locally with `docker compose -f compose.dev-bridge.yaml up --build`.

- Access: members of the `lanroam` group (and root) may use `lanroam`. Group membership is read from `/etc/group` (the pure-Go user database), so groups that exist only in NSS or LDAP are not seen. Group members are trusted to choose the Admin server, so only add users you trust; the Admin server cannot change while a Device is enrolled or a sign-in is in progress. Package upgrades restart `lanroamd` only if it is running. The daemon reconnects the last connected Network when it starts, unless you ran `lanroam down` or logged out.
- Enrolment tokens: prefer `LANROAM_TOKEN` or `--token -` (read from stdin) over `--token TOKEN`, which is visible in `ps` and shell history.
- Post-quantum preshared key: every tunnel has a WireGuard preshared key from an ML-KEM-768 exchange. The Client keeps its ML-KEM private key in its state directory and the Bridge keeps its own as `kem.key` in its data directory (the Bridge also saves its current and previous keys in `psk-state.json`). The Client encapsulates to the Bridge's public key, Admin relays the ciphertext, and both sides derive the key with HKDF-SHA256. The Client makes a new one every 30 days, and each side keeps one previous key to fall back to if a handshake with the new one fails. With `LANROAM_DESIRED_STATE_FILE`, each peer needs a `psk` ciphertext made for the Bridge's key.
- API contract: pinned copy in [`api/`](api/README.md).
- Contributing: pull requests need a signed [CLA](CLA.md). The CLA Assistant bot will prompt you on your first PR.
- Branches: `develop` is the default; `main` is for releases only. PRs run the tests; branch pushes run nothing. Bridge release candidate images are built by manually dispatching the `Bridge image` workflow from any branch with a version `X.Y.Z-rc.N`: it runs the tests, then pushes `:X.Y.Z-rc.N` and `:develop`.
- Releases: semver tags, `vX.Y.Z` on `main` or `vX.Y.Z-rc.N` on `develop`. Each release has `SHA256SUMS` and GitHub artifact attestations. Verify with `gh attestation verify <file> --repo applied-chaos/lanroam`.
- Client (Linux): `lanroamd` drives kernel WireGuard and vxlan over netlink, runs its own DHCP client, and sets routes and DNS; `lanroam up [NETWORK]`, `down` and `set mode NETWORK full|subnet` control it, one Network at a time. `LANROAM_DNS=resolved|resolvconf` and `LANROAM_RESOLV_CONF` override DNS detection (systemd-resolved when running, else `/etc/resolv.conf`, restored on `down`). `subnet` mode with `resolvconf` leaves DNS alone, since resolv.conf cannot route by domain. The namespace end-to-end test runs with `LANROAM_E2E=1 go test ./internal/e2e` as root (needs `iproute2`, `dnsmasq` and `ping`).
- Routes: `lanroam set mode NETWORK subnet --routes CIDR,...` takes IPv4 and IPv6 CIDRs. IPv4 routes go via the lease's router. IPv6 routes go via the home LAN's IPv6 router, learned from its Router Advertisements; Subnet mode never adds an IPv6 default route. Until a router advertises, or once its router lifetime runs out with no replacement, IPv6 routes are withdrawn and `lanroam status` lists them as pending. `::/0` is refused; use `full` mode.
- IDs: when the Profile names the Network or Device by a new ID, `lanroamd` moves the stored Device, journal and last-connected Network to it, and finishes an interrupted move on restart. The bridged interface's MAC (`lanroam-vx` on Linux, `feth100` on macOS) derives from the Device ID first stored, so the home LAN's DHCP server hands back the same lease, a reservation works, and a renamed Device keeps its lease. `lanroam status` shows it as the MAC address while connected. Commands match a Network ID case-insensitively.

## Troubleshooting

Run `sudo scripts/diagnose.sh` (macOS and Linux) and attach `/tmp/lanroam-diagnostics.txt`. It collects routes, DNS configuration, network interfaces, the `lanroamd` service status and the last 500 daemon log lines, then prints the file path. Keys and tokens are redacted; IP addresses and host names are not, so check the file before sharing it. Without `sudo` it still runs but skips the sections that need root. `LANROAM_DIAG_OUT` changes the output path. `sh scripts/diagnose-test.sh` tests the redaction.

## Releases

Each tag publishes, with `SHA256SUMS` and build attestations (`gh attestation verify FILE --repo applied-chaos/lanroam`):

- `lanroam_VERSION_{linux,darwin}_{amd64,arm64}.tar.gz`: `lanroam`, `lanroamd` and, on macOS, the LaunchDaemon plist.
- `lanroam_VERSION_{amd64,arm64}.deb` and `lanroam-VERSION-1.{x86_64,aarch64}.rpm`: install the binaries and the `lanroamd` systemd unit, and create the `lanroam` group.
- `lanroam-bridge_linux_{amd64,arm64}`: the Bridge binary.

Tags are `vX.Y.Z` on `main` and `vX.Y.Z-rc.N` on `develop`. `scripts/release-build.sh OS ARCH VERSION` builds one OS and arch locally; `scripts/vm-matrix.sh` tests the installers per OS in Lima VMs (see `docs/vm-matrix.md`). rc tags publish as GitHub pre-releases and are never marked latest, so installers and `lanroam update` only see stable releases; `lanroam update --rc` opts into the newest release candidate. `lanroam update` installs the latest stable release: it uses `dpkg` or `rpm` when the CLI came from a package, otherwise it replaces the binaries and restarts the daemon (run it with `sudo`).
