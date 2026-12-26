# LANRoam

LANRoam puts your laptop on your home LAN from anywhere. Your device joins at layer 2 through an encrypted WireGuard tunnel, so broadcast and multicast work too: LAN games find each other, and your printer and NAS show up by name.

This repository holds the software you run yourself: the client for your devices and the bridge for your home network. Both are open source under [MPL-2.0](LICENSE).

**[lanroam.com](https://lanroam.com)** has the [features](https://lanroam.com/features), [pricing](https://lanroam.com/pricing) and [help](https://lanroam.com/help). One network and five devices are free.

## How it works

```text
your laptop                                your home
┌─────────┐    WireGuard, direct    ┌────────┐
│ client  │ ◄─────────────────────► │ bridge │ ── home LAN
└─────────┘                         └────────┘
      ▲                                 ▲
      └──────── settings only ──────────┘
                      Admin
```

- The **bridge** runs on a machine wired to your home network.
- The **client** runs on each device you take with you. It gets an address from your home router, like any other machine there.
- **Admin** is the hosted service at [admin.lanroam.com](https://admin.lanroam.com). It holds accounts and settings. Your traffic goes straight between the client and the bridge.

You need a LANRoam account to use either one. Admin itself is not in this repository.

## Get started

1. [Sign up](https://admin.lanroam.com) and add a network.
2. [Set up a bridge](https://lanroam.com/help/set-up-a-bridge) at home. Admin gives you the command to run. Your router must forward one UDP port to the bridge, 51820 by default.
3. [Install the client](https://lanroam.com/help/install-the-client) on your device:

   | System | How to install |
   | --- | --- |
   | macOS 13 or later | The `.dmg` from the [latest release](https://github.com/applied-chaos/lanroam/releases/latest) |
   | Windows 11, Intel or AMD | The `.exe` from the [latest release](https://github.com/applied-chaos/lanroam/releases/latest). It is not code signed, so Windows warns that the publisher is unknown. |
   | Linux | `curl -fsSL https://admin.lanroam.com/install/client.sh \| sudo sh` |
   | Steam Deck | The Linux command, in desktop mode. See [Steam Deck](docs/client.md#steam-deck). |

4. Sign in and connect, in the desktop app or from a terminal:

   ```sh
   lanroam login
   lanroam up
   lanroam status
   ```

The bridge also runs on OpenWRT, OPNsense and Docker. See [the bridge reference](docs/bridge.md).

## Everyday commands

| Command | What it does |
| --- | --- |
| `lanroam up [NETWORK]` | Connects to a network, one at a time |
| `lanroam down` | Disconnects |
| `lanroam status` | Shows the connection and any warnings |
| `lanroam set mode NETWORK full` | Sends all traffic through your home |
| `lanroam set mode NETWORK subnet` | Sends only home LAN traffic through the tunnel |
| `sudo lanroam update` | Installs the latest stable release. On Windows, update from the app's settings instead. |

Run `lanroam` on its own for the full list.

## Verify a download

The client and the bridge run with root or administrator rights, so check what you install. Every release has a `SHA256SUMS` file and a GitHub build attestation for each file:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify FILE --repo applied-chaos/lanroam
```

## Get help

- Try [Troubleshooting a connection](https://lanroam.com/help/troubleshooting-a-connection) first.
- If you are offline after a crash, follow the steps [below](#offline-after-a-crash).
- If full mode fails on a Mac, see [client troubleshooting](docs/client.md#troubleshooting).
- [Open an issue](https://github.com/applied-chaos/lanroam/issues) for a bug in the client or the bridge. Attach the file that [`scripts/diagnose.sh`](docs/client.md#collect-diagnostics) writes, after checking it for anything private.
- [Contact us](https://lanroam.com/contact) about your account, billing or a security problem.

### Offline after a crash

If `lanroamd` crashed and cannot start again, traffic can stay blocked. Restart the computer. To go back online without a restart:

- On Linux, run `sudo lanroamd unblock`.
- On macOS, run `sudo "/Library/Application Support/LANRoam/bin/lanroamd" unblock`.

This removes LANRoam's firewall rules and undoes its route and DNS changes. On Linux, systemd already runs it whenever the service stops.

## Documentation

- [Client reference](docs/client.md): sign-in, route modes, DNS, firewall rules and limits on each system.
- [Bridge reference](docs/bridge.md): settings, OpenWRT, OPNsense and joining a second LAN.
- [Development and releases](docs/development.md): building, testing, release files and versions.
- [macOS data plane](docs/macos-data-plane.md): how the client works on a Mac.

## Contribute

Branch from `develop` and open your pull request against it. Run `make hooks` once and `make check` before you push. Your first pull request needs a signed [contributor licence agreement](CLA.md), and a bot will ask you for it.
