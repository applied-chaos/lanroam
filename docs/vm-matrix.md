# VM test matrix

`scripts/vm-matrix.sh` builds the Linux release for the host arch, then in a fresh [Lima](https://lima-vm.io) VM per OS runs the Client install, reinstall, uninstall and the Bridge preflight, and prints a PASS/FAIL table (non-zero exit on any failure).

```sh
brew install lima
scripts/vm-matrix.sh --list
scripts/vm-matrix.sh --installers DIR            # all OSes
scripts/vm-matrix.sh --os debian-12,fedora-42 --installers DIR --keep
```

`DIR` holds `client.sh` and `bridge.sh` (the Admin serves both under `/install/`). Without `--installers` the Client steps install the native package directly and the Bridge steps are skipped. `--docker` adds the Bridge docker-mode package install (slow, needs network). The VMs use the host arch, so Apple silicon tests arm64 and an Intel host tests amd64.

## Intended OSes

| OS | Package | Covered by |
| --- | --- | --- |
| Ubuntu 22.04, 24.04 | deb | matrix |
| Debian 12, 13 | deb | matrix |
| Fedora 42 | rpm | matrix |
| AlmaLinux 9 (RHEL family) | rpm | matrix |
| SteamOS 3.8 | tarball | by hand, in a Debian 13 VM set up like SteamOS: `ID=steamos`, read-only `/usr`, `/opt` bound from `/home`, and Valve's `/etc` keep list applied before a reboot |
| macOS (Intel, Apple silicon) | tarball | CI `darwin` job (tarball, arch and boringtun symbols); the daemon needs root and a feth pair, so install by hand per `docs/macos-data-plane.md` |
| Windows (amd64) | NSIS installer (`.exe`) | CI `windows-installer` job (`scripts/windows-installer-check.ps1`) and `windows-latest` Go and desktop checks |

Arch Linux is not packaged; the Bridge installer handles `pacman` but it is not in the matrix.

## Steps per OS

1. Client install (`client.sh` against a local release server at `host.lima.internal`, serving the freshly built `SHA256SUMS`, deb, rpm and tarball).
2. Files, `lanroam` group, `lanroam version`, `lanroamd` enabled and active.
3. Reinstall (idempotency), then the same checks.
4. Uninstall removes the daemon.
5. Bridge `--mode native --check` after creating `br0` in the VM.

Not covered: a full Bridge install and joining a Network (needs an Admin and token), `lanroam update` (needs a real GitHub release), and the Client data plane.

## Last run (2026-12-15, Apple silicon, linux/arm64)

| OS | Result |
| --- | --- |
| ubuntu-22.04 | PASS |
| ubuntu-24.04 | PASS |
| debian-12 | PASS |
| debian-13 | PASS |
| fedora-42 | FAIL: reinstall, `rpm -U` says already installed |
| almalinux-9 | FAIL: same |

A fresh-install failure (service left stopped) was found and fixed in `packaging/linux/postinst.sh`.
