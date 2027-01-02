# macOS data plane

`lanroamd` on macOS runs the Network as userspace VXLAN over a feth pair, carried inside an embedded WireGuard session (boringtun, linked through cgo).

- `feth100` is the host NIC. It takes a DHCP lease from the LAN with `ipconfig` and carries the routes. `feth101` is its peer.
- The daemon reads and writes raw Ethernet frames on `feth101` through BPF, wraps them in IPv4/UDP/VXLAN (VNI 10, port 4789), encrypts them with WireGuard and sends them to the Bridge endpoint over its own UDP socket. There is no utun.
- The Bridge endpoint may be an IPv4 or IPv6 address. An IPv6 endpoint is pinned to the physical IPv6 router before the IPv6 default routes go in; the VXLAN tunnel addresses stay IPv4.
- The feth MTU is the Profile's WireGuard MTU (default 1420) minus 50 bytes of VXLAN overhead.
- Full mode routes `0.0.0.0/1` and `128.0.0.0/1` through the LAN router and pins the Bridge endpoint to the physical gateway. Subnet mode pins it too, and routes only the LAN subnet and any `--routes`: macOS also installs routes the home LAN announces (DHCP option 121, IPv6 route information), so the Client removes those. Add the ones you want with `--routes`.
- DNS goes in as an `scutil` service: the primary resolver in Full mode, a supplemental one for the lease's domain in Subnet mode.
- In Full mode the Client also publishes an `scutil` service that makes `feth100` the primary network for IPv4 and, when the home LAN has it, IPv6. Without it macOS looks up no AAAA records and apps use only IPv4. macOS then marks the physical default route as interface-scoped (`I` in `netstat -rn`). The two halves of the internet stay routed as well: macOS can move its own default route, but not those.
- `feth100` does not become primary, and AAAA lookups depend on the local network, when the home LAN offers no DNS server, when local IPv6 is allowed and the home LAN has none, or while another VPN holds the default route.
- In Full mode, `pf` rules in the anchor `com.apple/lanroam.session` drop everything that would leave outside the tunnel, whatever the routing table says, except to the Bridge, DHCP, neighbour discovery, link-local addresses and the private subnets of the Mac's own interfaces. When the organisation turned off local LAN access, link-local addresses and those subnets are blocked too, except on bridges that only virtual machines are on (`vmenet` members); connections from the visited network fail because the answers are dropped. Other VPNs' `utun` interfaces are open, but not what they send over the physical network. IPv6 stays open while the local IPv6 setting is `allow` and the home LAN has none. If the rules cannot be loaded again during a session, the old ones stay until the session has been torn down.
- Full mode also removes routes the local network added by DHCP, so their traffic uses the tunnel. Disconnecting restores those its lease still offers. Subnet mode removes only routes inside the home LAN's subnet.
- In Full mode, ports 53, 5353, 5355 and 137 are blocked even to the local subnet, so `.local` discovery on the local network, such as AirPlay, does not work while connected. AirDrop's peer-to-peer interfaces, `awdl0` and `llw0`, stay open to link-local addresses. If the home LAN offers no DNS server, port 53 stays open to the local network's own DNS servers, as `scutil --dns` lists them. Bridges that only virtual machines are on are not the local network: their private subnets stay open on every port, these included. Connecting fails, and changes nothing in `pf`, if `/etc/pf.conf` no longer has the stock `anchor "com.apple/*"` line; the README's Troubleshooting section has the fix. `sudo pfctl -a com.apple/lanroam.session -s rules` shows the rules.
- macOS can drop the lease, and with it the address and routes on `feth100`, when another interface or VPN changes. If the physical default route is the same as at the last healthy check and the Bridge answers a ping, the Client asks for the lease again and puts back the routes, DNS and IPv6, with the WireGuard session still running. It rebuilds the session instead if there is no lease within about 10 seconds, the address, subnet or router differs, or this is the fifth drop in a minute.
- During that repair in Full mode, the `pf` rules are what keep traffic off the local network: they name interfaces and destinations, so they need neither an address nor a route on `feth100`. The Client loads them again and checks that `pf` evaluates them before it asks for the lease, and rebuilds the session if it cannot. The exceptions are the ones above, no more. In Subnet mode nothing blocks home addresses while the routes are missing.
- Every change is journalled before it is made. After a crash the daemon undoes the journal on start; `lanroam down` and a clean shutdown undo it too.

## When the local network uses the home LAN's addresses

Many networks use `192.168.1.0/24`, so the one the Mac is on may overlap the home LAN, wholly or in part. While connected, home addresses take priority in both Route modes, and a device on the local network with an address in the home subnet cannot be reached.

- The Client routes the two halves of the overlapping local subnet through the tunnel. They are more specific than the local network's own route, which stays in place.
- If the local router's address is in the home subnet, the WireGuard socket is bound to the local interface, so the Bridge is still reached by way of the local router.
- **The local router's own address** depends on the Route mode:
  - **Full:** it belongs to the home LAN, so `192.168.1.1` is the home router. The Client removes the Mac's route to the local router and adds routes that only sockets bound to the local interface use, for the Bridge and DHCP.
  - **Subnet:** it stays with the local router, which the Mac needs for the internet. A home device with that address, often the home router, cannot be reached by address. If it is also the home DNS server, home names are asked of the local network's DNS server instead, which usually does not know them, and the log says so. `--routes` still go through the home router: the Client gives it the stand-in address `169.254.77.1` on the tunnel interface.
- A home device with the same address as the Mac's own local one is reached like any other.
- If the Mac moves to a network that overlaps differently, the session is rebuilt.
- This covers IPv4. On IPv6, two networks share addresses only when they are the same network.

On the home LAN itself, connecting works like any other shared subnet: traffic goes to the Bridge and back, which is slower than using the LAN directly. The Client does not detect this. Disconnect while at home if you do not need the tunnel.

## Building

```
make boringtun   # Rust toolchain; builds wg/target/release/libboringtun.a
go build ./cmd/lanroamd ./cmd/lanroam
```

macOS builds need cgo and the static library. Without cgo, `lanroamd` builds but cannot connect.

## Installing the LaunchDaemon

```
dscl . -read /Groups/lanroam >/dev/null 2>&1 || sudo dseditgroup -o create lanroam
sudo dseditgroup -o edit -a "$USER" -t user lanroam   # lets you run lanroam without sudo
sudo install -d -m 0755 -o root -g wheel "/Library/Application Support/LANRoam" "/Library/Application Support/LANRoam/bin"
sudo install -m 0755 -o root -g wheel lanroamd "/Library/Application Support/LANRoam/bin/lanroamd"
sudo install -m 0644 packaging/macos/com.lanroam.lanroamd.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.lanroam.lanroamd.plist
```

The service logs to `/var/log/lanroamd.log`. `lanroamd` keeps it under 5 MB by dropping the oldest lines.

The socket is `/var/run/lanroam.sock` (mode `0666`). Any local process can connect, and `lanroamd` checks peer credentials on each connection against root and current `lanroam` group membership. If the `lanroam` group does not exist yet, only root is allowed; creating the group or adding a user takes effect on the next connection without restarting the daemon or logging in again.

## Tests

Everything except the real feth and BPF path runs in `go test ./...` against fake system tools and a fake data plane. `TestPlaneEncapsulatesFrames` needs root:

```
go test -c -o /tmp/macos.test ./internal/macos
sudo LANROAM_E2E=1 /tmp/macos.test -test.run TestPlaneEncapsulatesFrames -test.v
```

## Manual release checklist

Run on a Mac against a real Network, from a clean install, and record the result against the release.

- [ ] **Connect and DHCP.** `lanroam login`, then `lanroam up`. `lanroam status` shows `connected` and a LAN address. `ifconfig feth100` has that address; a LAN host answers ping; `netstat -rn -f inet` shows the planned routes.
- [ ] **Full mode.** `lanroam set mode NETWORK full`. `curl ifconfig.me` shows the home public address. The Bridge endpoint is routed via the physical gateway. `scutil --dns` lists the LAN resolver first. With home IPv6, its flags include `Request AAAA records` and `curl -6 https://www.google.com` works.
- [ ] **Full mode without home DNS.** Stop the home DHCP server offering a DNS server and reconnect. Names still resolve. `sudo pfctl -a com.apple/lanroam.session -s rules` shows port 53 open only to the local network's DNS servers, and `dig @9.9.9.9 -b LOCAL_ADDRESS example.com` gets no answer.
- [ ] **Virtual machines.** In Full mode with a shared-network virtual machine running, `dig @GUEST_ADDRESS` reaches a DNS server in the guest.
- [ ] **Packet filter.** With `anchor "com.apple/*"` commented out of `/etc/pf.conf` and the file reloaded, Full mode fails to connect and `sudo pfctl -s References` lists no new token.
- [ ] **Subnet mode.** `lanroam set mode NETWORK subnet --routes CIDR`. Only the LAN subnet and the extra route go through the Network; `curl ifconfig.me` shows the local address. `scutil --dns` shows a supplemental resolver for the lease domain only. With an IPv6 CIDR on an IPv6 LAN, `netstat -rn -f inet6` shows it via the LAN router on `feth100`, while `route -n get -inet6 2000::1` still uses the physical interface.
- [ ] **Down.** `lanroam down`. `netstat -rn`, `scutil --dns` and `ifconfig -l` match their state before `up`.
- [ ] **Underlay drop and recovery.** Switch Wi-Fi off for 60 seconds. Status moves to `underlay down` and back to `connected` once Wi-Fi returns, without a manual `up`. Repeat by moving to another Wi-Fi network (new gateway and source address): the endpoint pin follows. With an IPv6 Bridge endpoint, check `netstat -rn -f inet6` shows its /128 via the physical router.
- [ ] **Unrelated network changes.** In Full mode, with the Network up, plug in and unplug a USB network adapter or phone, and start and stop another VPN that does not take the default route. The log has no `session lost`. Any `macOS dropped the tunnel's address` is followed by `restored the tunnel's address without reconnecting`, and `curl ifconfig.me` still shows the home public address.
- [ ] **Sleep and wake.** Close the lid for five minutes with the Network up. On wake the Network is `connected` within a minute, or rebuilt by the daemon.
- [ ] **Crash replay.** `sudo kill -9 $(pgrep lanroamd)` while connected. launchd restarts the daemon; `netstat -rn`, `scutil --dns` and `ifconfig -l` show the changes undone and `lanroam status` reports `disconnected`.
- [ ] **Switching.** With two Networks, `lanroam up B` while A is up leaves only B connected and A's routes gone.
- [ ] **Update gate.** With the minimum version raised above the build, `lanroam up` reports "update required" and does not connect.
- [ ] **Throughput and CPU.** On the same Mac and Network, run `iperf3` through the Network (both directions, 60 seconds) and record daemon CPU from `top -pid $(pgrep lanroamd)`. Compare with the Swift client's numbers from the same hardware. Target: no worse than the baseline.
