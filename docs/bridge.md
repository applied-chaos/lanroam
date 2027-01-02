# Bridge reference

The bridge, `lanroam-bridge`, runs on a machine wired to your home network and lets your devices reach it. To install one, see [Set up a bridge](https://lanroam.com/help/set-up-a-bridge).

The same binary can run as a remote bridge, which joins a second LAN to the network. See [Join another LAN with a remote bridge](https://lanroam.com/help/join-another-lan-with-a-remote-bridge).

## Settings

| Variable | Meaning |
| --- | --- |
| `LANROAM_ADMIN_URL` | Address of the Admin server |
| `LANROAM_JOIN_TOKEN` | Single-use token that enrols the bridge |
| `LANROAM_HOST_BRIDGE` | Linux bridge interface that holds the LAN network card |
| `LANROAM_WG_LISTEN_PORT` | WireGuard UDP port |
| `LANROAM_DATA_DIR` | Where keys and state are kept |
| `LANROAM_BLOCK_DHCP` | `1` blocks DHCP on a remote bridge, whatever Admin says |
| `LANROAM_DESIRED_STATE_FILE` | Reads settings from a file instead of Admin, for development |

## Commands

| Command | Meaning |
| --- | --- |
| none | Runs the bridge |
| `status` | Shows the role, whether the kernel matches the desired state, and each peer's last handshake |
| `health` | Checks that the kernel matches the desired state, and prints the role |
| `version` | Shows the version |
| `help` | Lists the commands |

`status` and `health` change nothing. They exit with 1 if the kernel does not match, and need root and the same settings as the bridge:

```
$ lanroam-bridge status
Role:    bridge
Kernel:  matches the desired state
Peers:
  TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=  100.96.0.2       last handshake: 42s ago
```

Any other command prints the usage and exits with 2.

In Docker, run `docker exec CONTAINER /app status`. On OpenWRT, both commands read `/etc/config/lanroam`.

## Keys

The bridge keeps its ML-KEM private key in `kem.key` in the data directory, and its current and previous preshared keys in `psk-state.json`. [Encryption](client.md#encryption) explains how they are used.

## Linux and Docker

The image is `ghcr.io/applied-chaos/lanroam-bridge`, for linux/amd64 and linux/arm64.

The kernel needs `nf_tables` with bridge and inet support. Without it no tunnel starts.

The nftables inet table `lanroam` drops UDP port 4789 to the computer unless it arrives on `wg0` from a known peer using that peer's own VXLAN number. Other VXLAN tunnels on that port do not work on the same computer.

## OpenWRT

Use the `.ipk` for opkg (21.02 to 24.10) or the `.apk` for apk (25.12 and later). Both can run as a bridge or a remote bridge.

OpenWRT names package architectures per CPU core, so the packages are marked `all` and refuse to install on the wrong CPU. Pick the one for `uname -m`: `x86_64` is amd64 and `aarch64` is arm64. The package depends on `kmod-wireguard`, `kmod-vxlan`, `kmod-nft-bridge`, `kmod-nft-core` and `ca-bundle`, and runs under procd.

OpenWRT 21.02 has no tool that can check the release signature, so the install script stops. To install anyway, add `--insecure-skip-signature` to the command from Admin. The script still checks the download's checksum and version, but nothing proves that the release is genuine.

Settings are in `/etc/config/lanroam`, readable by root only:

| Option | Meaning |
| --- | --- |
| `join_token` | Single-use token. The init script clears it once enrolled. |
| `admin_url` | Address of the Admin server |
| `host_bridge` | Default `br-lan` |
| `listen_port` | WireGuard UDP port |
| `data_dir` | Default `/etc/lanroam` |
| `block_dhcp` | Sets `LANROAM_BLOCK_DHCP` on a remote bridge |
| `enabled` | Whether the service runs |

Set `join_token`, then run:

```sh
uci commit lanroam
/etc/init.d/lanroam restart
```

`lanroam-bridge status` shows how the bridge is doing, and `lanroam-bridge health` runs the health check. `/etc/init.d/lanroam status` only says whether the service runs.

## OPNsense

`os-lanroam_freebsd_{amd64,arm64}.pkg` is a plugin that runs a bridge or a remote bridge. Install it with `pkg add`. It depends on `wireguard-tools`.

1. Open **Services: LANRoam**.
2. Pick the host bridge that holds the LAN interface.
3. Paste the join token, enable the plugin and apply. The plugin clears the token from its settings once enrolled.
4. For a bridge, allow the WireGuard port in on WAN yourself.

The plugin needs `net.link.bridge.pfil_member=1` and `net.link.bridge.pfil_onlyip=0`. These are OPNsense's defaults, and the plugin pins both as tunables.

`pf` must be on, for a remote bridge too. With **Disable all packet filtering** set in the OPNsense firewall settings, no tunnel carries traffic, and `status`, `health` and the log say that `pf` is disabled. The plugin does not turn it on for you. Keep packet reassembly (OPNsense's default interface scrub) on as well: full-size frames arrive as fragments, which the anchor cannot redirect or block by port until `pf` has put them together.

The `pf` anchor `lanroam` sends each peer's VXLAN traffic to a UDP port of its own, from 40000 to 44095. It blocks all other traffic to those ports and to port 4789 on the bridge's tunnel address.

`configctl lanroam health` runs the health check. Data is in `/usr/local/etc/lanroam`.

On FreeBSD, **Block DHCP** drops untagged DHCP server traffic only. `pf` cannot see inside a VLAN tag, so single-tagged and double-tagged DHCP passes. If you run VLANs over a remote bridge into an OPNsense bridge, block DHCP on your own VLAN interfaces.

## Remote bridges

### Loops

A remote bridge keeps its tunnel port closed until it hears the bridge through the tunnel. It opens about a second later if none of its own loop guard beacons has come back on its LAN.

- It checks again when a LAN port comes up, or when the tunnel has been down for 10 seconds.
- If the tunnel carries traffic but the bridge sends no beacons, the port opens after 10 seconds without a check.
- A loop made while connected closes the port once it is heard. This can take several seconds on a machine with one or two cores.
- FreeBSD opens the port at once.

Beacons are signed for each tunnel from the two nodes' WireGuard keys and expire after 5 seconds. A remote bridge pauses its tunnel only when its own beacon comes back through its LAN, so a LAN host replaying the bridge's beacons cannot hold it paused. The nftables bridge table `lanroam` drops beacons (EtherType 0x88b5) heard on a LAN port, so they never go round a loop.

### DHCP

A remote bridge reports the DHCP servers it has heard on its LAN in the last day. It looks at offers and acknowledgements for IPv4 and IPv6.

`block_dhcp`, on by default, stops DHCP servers on one LAN from answering on the other. Rules in the nftables bridge table `lanroam` drop UDP source port 67 (IPv4) and 547 (IPv6):

- on the bridge, for frames arriving from that remote bridge, including those addressed to the bridge computer itself
- on the remote bridge, for frames leaving its LAN through the tunnel, including those the remote bridge computer sends

`LANROAM_BLOCK_DHCP=1` on a remote bridge turns its own blocking on whatever Admin says, and is reported to Admin. It can never turn blocking off.

Tagged offers are dropped too: single 802.1Q and 802.1ad tags, and any two of them together. Inside double tags, any IPv4 UDP frame with IP options and any IPv6 frame with an extension header is also dropped, so options cannot hide a server. Deeper tag stacks are not matched.

### Frame size

The link carries 1500-byte frames. The route to the far end is capped at 625 bytes, so the kernel fragments the VXLAN packets inside WireGuard instead of answering full frames with Fragmentation Needed. A full frame costs three WireGuard packets.

## Desired-state file

`LANROAM_DESIRED_STATE_FILE` runs the bridge without Admin. To try it with the example in `testdata/desired-state.json`:

```sh
docker compose -f compose.dev-bridge.yaml up --build
```

- Each peer needs a `psk` ciphertext made for the bridge's ML-KEM key.
- A peer with `"kind": "remote_bridge"` and its own `vni` (not 10) gets its own VXLAN port `lrb<vni>` on the host bridge. Hairpin is off, so its frames are never sent back into its own LAN. Devices stay behind `vxlan10`.
- A file with `"role": "remote_bridge"`, `address`, `vni` and `bridge` (`public_key`, `endpoint`, `kem_public_key`) makes the binary a remote bridge. It dials the bridge and adds `lrb<vni>` to its own host bridge, which holds its LAN network card. It encapsulates a preshared key to the bridge's ML-KEM key once, keeps it in `remote-psk.json` and logs the ciphertext for the bridge's file.
