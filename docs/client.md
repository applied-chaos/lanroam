# Client reference

The client is a background service, `lanroamd`, controlled by the `lanroam` command or the desktop app. To install it, see [Install the client](https://lanroam.com/help/install-the-client).

## Access

Root and members of the `lanroam` group may use `lanroam`.

- Group membership is read from `/etc/group`. Groups that exist only in NSS or LDAP are not seen.
- Group members can choose the Admin server, so only add people you trust. The Admin server cannot change while a device is enrolled or a sign-in is in progress. A sign-in cut short by a crash counts as in progress for up to an hour.

On Windows, elevated administrators and members of the local `lanroam` group have access.

## Sign-in

`lanroam login` shows who approved the device code and which network it is for, then asks before adding it. The default is no. Declining removes the new device from Admin. A script can confirm with `echo y | lanroam login`.

An enrolment token does not ask. Pass it in `LANROAM_TOKEN` or through stdin with `--token -`. A token given as `--token TOKEN` is visible in `ps` and shell history.

## Starting and updating

The service reconnects the last connected network when it starts, unless you ran `lanroam down` or logged out. Package upgrades restart `lanroamd` only if it is running.

An account can require a minimum version. `lanroam status` shows the version needed and the date. After that date the network is disconnected. If blocking while reconnecting is on and you were connected in full mode, traffic stays blocked: run `lanroam down` before you download the update (the desktop app offers **Disconnect and update…**). Otherwise traffic is not blocked, and a network that was connected connects again by itself once you update. After `lanroam down`, connect it again yourself. Nothing installs by itself.

`lanroam update` installs the latest stable release. It uses `dpkg` or `rpm` when the command came from a package. Otherwise it replaces the binaries and restarts the service. Run it with `sudo`.

- `--rc` installs the newest release candidate.
- `--version X.Y.Z` installs exactly that release, even an older one. Without it, `lanroam update` never installs an older release.

## Signing in again

An organisation that requires single sign-on can ask each user to sign in again every few days. Devices owned by the account, the account owner and accounts without the requirement are not asked.

From a day before the deadline, `lanroam up` and `lanroam status` say so, and lanroamd logs it once. Run `lanroam login NETWORK`: it prints the sign-in address and opens it in your browser. It does not add the network again. Signing in while you are connected needs nothing else.

After the deadline the network is disconnected, and `lanroam status` shows `sign-in required`. The device stays enrolled. After you sign in, a network that was connected, and that you have not disconnected since, connects again by itself, usually within seconds; if the event stream is down, lanroamd asks every 30 seconds. If it was not connected, run `lanroam up NETWORK`. The desktop app warns from a day before, and its **Sign in** button opens the same page.

If blocking while reconnecting is on and you were connected in full mode, traffic stays blocked after the deadline, so this computer cannot load the sign-in page. Run `lanroam down`, then `lanroam login NETWORK`, then `lanroam up NETWORK`. The address also works on another device.

Only an https address on the server this computer signed in to is opened. No browser is opened when the CLI runs as root or as an elevated administrator, or on Linux without a desktop session: open the printed address yourself.

`lanroam status --json` carries `sign_in` for each network that has a deadline: `due_at`, `due_soon`, `blocked`, `every_days` and `url`.

## Route modes

`lanroam set mode NETWORK full` sends all traffic through the home network. `subnet` sends only traffic for the home LAN.

The route mode is stored in Admin, so changing it needs Admin to be reachable. A change made in Admin reaches the client within a few seconds, connected or not. A mode set by an older client is uploaded once on the next sync.

### Extra routes in subnet mode

`lanroam set mode NETWORK subnet --routes CIDR,...` takes IPv4 and IPv6 CIDRs.

- IPv4 routes go through the router named in the DHCP lease.
- IPv6 routes go through the home LAN's IPv6 router, learned from its Router Advertisements. They are withdrawn until a router advertises, or once its lifetime runs out with no replacement. `lanroam status` lists them as pending.
- Subnet mode never adds an IPv6 default route, and `::/0` is refused. Use full mode for that.

### Home names in subnet mode

Names under the domain that the home LAN's DHCP server gives go to the home DNS server. Use a domain you own, `home.arpa` or a name such as `home.lan`.

A public suffix such as `com` or `co.uk` is refused, because it would send every name under it to your home. `lanroam status` and the app say so. The list of suffixes is the one in `golang.org/x/net` when the client was built.

### Full mode while reconnecting

When a connection is lost, traffic uses the local network until it is back, name lookups included. To block it instead, turn on **Block traffic while reconnecting** in the app, or run `lanroam set block-reconnecting NETWORK on`. It is off unless you turn it on or the network's default in Admin has it on. It is sometimes called a kill switch, but it does not block anything before the first connection.

An organisation can fix the route mode (with its extra routes), the local IPv6 setting and blocking while reconnecting. `lanroam set` then refuses a change with "Managed by your organisation" and the current value, `lanroam status` names the fixed settings (`managed_settings` in `--json`), and you can still disconnect at any time. The desktop app shows the fixed settings locked. A local administrator of the computer can bypass these settings.

### Local LAN access

An organisation can also turn off local LAN access. While connected in full mode, nothing on the network you are visiting can be reached by address, printers and its router included, and devices there cannot connect to your computer. `lanroam status` shows it as off and managed (`local_lan_blocked` in `--json`). It has no effect in subnet mode.

- Your home LAN still works through the tunnel, even when the visited network uses the same addresses.
- The bridge, DHCP and neighbour discovery stay open. So does port 53 on the local network's own DNS servers when the home LAN offers none, as names would not resolve otherwise.
- Other VPNs, and containers and virtual machines on this computer, are not the visited network and stay reachable.
- If local IPv6 is allowed and the home LAN has none, the IPv6 internet still works. The visited network's own IPv6 addresses do not.
- A change reaches a connected computer at once and reconnects it.
- It applies only while connected. If the connection is lost, the local network is reachable until it is back, unless blocking while reconnecting is on. Disconnecting ends it, and after a crash it ends the same way as the block while reconnecting.

Like the route mode, the setting is stored in Admin, so changing it needs Admin to be reachable. Turning it off while traffic is blocked removes the block at once.

With it on, all other IPv4, IPv6 and DNS traffic stays blocked until the connection is back or you run `lanroam down`. `lanroam status` and the app say so.

- A connection counts as lost after at most five minutes without an answer from the bridge. A shorter pause, such as a bridge restart, keeps it.
- Only what reconnecting needs gets through: Admin, the bridge, their names, DHCP and neighbour discovery.
- To sign in to a public Wi-Fi network, disconnect first.
- The block ends when `lanroamd` stops. Each start removes one left by a crash.

The log gives the reason for each lost connection as `session lost; rebuilding`, with the default route's interface when the connection last worked (`default_before`) and now (`default_after`).

The block uses the nftables table `inet lanroam_hold` on Linux, the `pf` anchor `com.apple/lanroam.hold` on macOS and the Windows Filtering Platform on Windows.

## Addresses

Connecting fails, and says why, if the home LAN's DHCP server gives a range that is public, larger than a /16 or outside the subnets the bridge reports.

If the local network uses the same addresses as home, for example both are `192.168.1.0/24`, home wins while connected. A local device with a home address cannot be reached until you disconnect.

The MAC address of the bridged interface (`lanroam-vx` on Linux, `feth100` on macOS) comes from the device ID first stored. The home DHCP server therefore gives the device the same lease each time, a reservation works, and a renamed device keeps its lease. `lanroam status` shows the MAC address while connected.

If Admin gives the network or device a new ID, `lanroamd` moves the stored device, journal and last connected network to it. It finishes an interrupted move on restart. Commands match a network ID in upper or lower case.

## Encryption

Every tunnel has a WireGuard preshared key from an ML-KEM-768 exchange, which protects recorded traffic against a future quantum computer.

- The client keeps its ML-KEM private key in its state directory. The bridge keeps its own in its data directory.
- The client encapsulates to the bridge's public key, Admin relays the ciphertext, and both sides derive the key with HKDF-SHA256.
- The client makes a new key every 30 days. Each side keeps one previous key and falls back to it if a handshake with the new one fails.

## Linux

`lanroamd` drives kernel WireGuard and VXLAN over netlink, runs its own DHCP client, and sets routes and DNS.

It uses systemd-resolved when that is running. Otherwise it writes `/etc/resolv.conf` and restores it on `lanroam down`. Set `LANROAM_DNS=resolved|resolvconf` and `LANROAM_RESOLV_CONF` to override this. Subnet mode with `resolvconf` leaves DNS alone, because `resolv.conf` cannot route by domain.

### Full mode on Linux

Full mode needs `nf_tables` in the kernel. Subnet mode does not.

The nftables table `inet lanroam_session` drops anything that would leave outside the tunnel, name lookups included, whatever routes and DNS settings the local network sends.

- **DNS.** If the home LAN offers no DNS server, name lookups use the local network's instead. `lanroam status` and the app say so. Port 53 is then open only to the servers in `/etc/resolv.conf` and those systemd-resolved or NetworkManager has from the local network.
- **Local subnet.** It stays reachable by address if it is private or link-local, unless your organisation turned off local LAN access.
- **Changes by other software.** Extra routes from the local network are removed. `/etc/resolv.conf`, or the DNS servers systemd-resolved has for the local network, are replaced again when other software changes them. If it keeps doing so, `lanroam status` and the app warn you. `lanroam down` restores the latest ones.
- **Containers and virtual machines.** Those on a bridge of their own work and use the tunnel. A container started before connecting may keep the local network's DNS server, which is blocked, until you restart it. Set-ups that route to each container without a bridge, or over an overlay between hosts, need subnet mode.
- **Other VPNs.** They keep their routes but not their DNS servers. Their own connection must be able to go through the tunnel.
- **IPv6.** A second table, `ip6 lanroam_client`, drops global, NAT64 and unique-local destinations on every interface except the tunnel and loopback, containers and other VPNs included. If the home LAN has no IPv6, `lanroam set local-ipv6 NETWORK allow` lets IPv6 use the local network.
- **Repairs.** The client checks both tables every few seconds and loads them again if anything changed them. If it cannot, it treats the session as lost and reconnects.

## Steam Deck

The Linux install command works on SteamOS 3.8 or later. There is no desktop app for SteamOS. See [Install the client](https://lanroam.com/help/install-the-client) for the steps.

SteamOS has a read-only `/usr` that each system update replaces, so the installer uses places that updates keep:

- `/opt/lanroam/bin` holds `lanroam` and `lanroamd`.
- `/etc/systemd/system/lanroamd.service` runs the service.
- `/etc/profile.d/lanroam.sh` adds the command to your `PATH`, and `/etc/atomic-update.conf.d/lanroam.conf` keeps that file.
- `/var/lib/lanroam` holds sign-ins and keys.

`sudo` does not use your `PATH`, so update with `sudo /opt/lanroam/bin/lanroam update`. To remove LANRoam, run `lanroam logout NETWORK` for each network, then:

```sh
sudo systemctl disable --now lanroamd
sudo rm -r /opt/lanroam /var/lib/lanroam /etc/systemd/system/lanroamd.service /etc/systemd/system/lanroamd.service.d
sudo rm /etc/profile.d/lanroam.sh /etc/atomic-update.conf.d/lanroam.conf
```

## macOS

In full mode, `pf` rules keep traffic in the tunnel. `.local` discovery on the local network, such as AirPlay, does not work while connected. AirDrop does. See [macOS data plane](macos-data-plane.md).

macOS can drop the tunnel's DHCP lease when something else on the Mac's network changes. While the default route is unchanged and the bridge answers, the client gets the lease back without reconnecting. In full mode the `pf` rules stay in place meanwhile, so nothing starts using the local network. If the lease does not come back, or the home LAN gives a different address, the client reconnects.

## Windows

The client runs on 64-bit Intel and AMD, and is tested on Windows 11.

- `lanroamd` runs as the `lanroamd` service under LocalSystem. It uses its own network adapter, "LANRoam", with OpenVPN's signed tap-windows6 driver.
- The local API is the named pipe `\\.\pipe\lanroam`.
- State and logs are in `%ProgramData%\LANRoam`, readable only by administrators.
- From an elevated prompt, `lanroamd install` repairs the service and adapter. `lanroamd uninstall` removes them, and `--purge` also deletes the state.
- `lanroam update` is not available. Choose **Install update** in the app's settings, or install the newer version over the old one.

The installer adds whoever is signed in to the `lanroam` group. `/S` installs silently, `/LANROAMUSER=NAME` names the person to add, and exit code 3010 asks for a restart. `uninstall.exe /S` keeps this PC's sign-ins on disk unless you add `/DELETEAPPDATA`.

### Full mode on Windows

- **DNS.** Name lookups outside the tunnel are blocked. If the home LAN offers no DNS server, port 53 stays open to the local network's own DNS servers only. Lookups by multicast DNS, LLMNR and NetBIOS stay blocked.
- **IPv6.** Global, NAT64 and unique-local destinations outside the tunnel are blocked, virtual machines and other VPNs included. If the home LAN has no IPv6, `lanroam set local-ipv6 NETWORK allow` lets IPv6 use the local network. If the block cannot be put in place, the client treats the session as lost and reconnects.

### Known limits on Windows

In full mode:

- Devices on the network the PC is physically on cannot be discovered by name.
- With local LAN access off, a VPN whose adapter looks like an Ethernet card, such as OpenVPN's TAP adapter, counts as the local network and is blocked too.
- `.local` names do not resolve while another program, such as Docker Desktop or Internet Connection Sharing, holds the DNS port on every address.
- Extra routes that the local network's DHCP server sends are still followed, so traffic to those addresses leaves outside the tunnel.

Windows may ask the local network's DNS server about the home network's own domain name, for example `home.lan`. This can happen when connecting in subnet mode and when disconnecting in either mode. The names people look up are not affected.

## Troubleshooting

### Offline after a crash

See [Offline after a crash](../README.md#offline-after-a-crash) in the README.

### Full mode fails on macOS with an error about `/etc/pf.conf`

The Mac's packet filter no longer runs the rules that keep traffic in the tunnel. Put the stock line `anchor "com.apple/*"` back in `/etc/pf.conf`, before any `quick` rule that is not for `lo0` alone. Then run `sudo pfctl -f /etc/pf.conf` or restart. Subnet mode works without it.

### Collect diagnostics

On macOS and Linux, run `sudo scripts/diagnose.sh` from a copy of this repository and attach the file whose path it prints. It writes `lanroam-diagnostics.txt` to a new folder under `/tmp` that only you can read.

The file holds routes, DNS configuration, network interfaces, the `lanroamd` service status and the last 500 log lines. Keys and tokens are redacted. IP addresses and host names are not, so check the file before you share it. Without `sudo` the script skips the sections that need root.
