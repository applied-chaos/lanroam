package bridge_test

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/syncproto"
)

type dhcpRig struct {
	home, rlan netns.NsHandle
	bridgeK    bridge.Kernel
	bridgeCfg  bridge.Config
	bridgeD    bridge.Desired
	ledger     *bridge.DHCPLedger
	rlanMAC    net.HardwareAddr
}

func newDHCPRig(t *testing.T, bridgeBlocks, remoteBlocks, remoteLocal bool) dhcpRig {
	t.Helper()
	k, ns := newNetns(t, "br0")
	hostBridgeUp(t, ns)
	home := lanHost(t, ns, "lrt-home", "192.168.77.10")
	rns := namedNetns(t, "lrt-rb")
	underlay(t, ns, rns, 3).Close()
	hostBridgeUp(t, rns)
	rlan := lanHost(t, rns, "lrt-rlan", "192.168.77.20")
	var rk *bridge.Netlink
	ledger := &bridge.DHCPLedger{}
	within(t, rns, func() {
		var err error
		rk, err = bridge.NewNetlink("br0")
		must(t, err)
		w, err := bridge.NewDHCPWatcher("br0", ledger)
		must(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { w.Run(ctx); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
	})
	t.Cleanup(func() { _ = rk.Close() })

	priv, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	rpriv, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	subnet, rbAddr := netip.MustParsePrefix("10.200.0.0/24"), netip.MustParseAddr("10.200.0.9")
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51899, HostBridge: "br0"}
	d := bridge.Desired{Subnet: subnet, MTU: 1420, Keepalive: 1, Peers: []bridge.Peer{
		{Key: rpriv.PublicKey(), Address: rbAddr, Link: bridge.RemoteBridgeLink{VNI: 1001, BlockDHCP: bridgeBlocks}},
	}}
	_, err = bridge.Reconcile(k, cfg, d)
	must(t, err)
	rcfg := bridge.Config{PrivateKey: rpriv, ListenPort: 51898, HostBridge: "br0", BlockDHCP: remoteLocal}
	ep := netip.AddrPortFrom(netip.AddrFrom4([4]byte(under(3, 1).IP.To4())), 51899)
	rd := bridge.Desired{Subnet: subnet, MTU: 1420, Keepalive: 1, Remote: &bridge.RemoteBridge{Self: rbAddr}, Peers: []bridge.Peer{
		{Key: priv.PublicKey(), Address: d.Address().Addr(), Link: bridge.BridgeLink{VNI: 1001, Endpoint: bridge.DialAddr(ep), BlockDHCP: remoteBlocks}},
	}}
	_, err = bridge.Reconcile(rk, rcfg, rd)
	must(t, err)
	for _, kc := range []struct {
		k   bridge.Kernel
		cfg bridge.Config
		d   bridge.Desired
	}{{k, cfg, d}, {rk, rcfg, rd}} {
		if acts, err := bridge.Reconcile(kc.k, kc.cfg, kc.d); err != nil || len(acts) != 0 {
			t.Fatalf("not converged: %#v %v", acts, err)
		}
		must(t, bridge.Health(kc.k, kc.cfg, kc.d))
	}
	ping(t, "lrt-rlan", "192.168.77.10")
	must(t, exec.Command("ip", "-n", "lrt-home", "addr", "add", "fd77::10/64", "dev", "eth0", "nodad").Run())
	must(t, exec.Command("ip", "-n", "lrt-rlan", "addr", "add", "fd77::20/64", "dev", "eth0", "nodad").Run())
	ping(t, "lrt-rlan", "-6", "fd77::10")

	rh, err := netlink.NewHandleAt(rlan)
	must(t, err)
	defer rh.Close()
	eth, err := rh.LinkByName("eth0")
	must(t, err)
	return dhcpRig{home: home, rlan: rlan, bridgeK: k, bridgeCfg: cfg, bridgeD: d, ledger: ledger, rlanMAC: eth.Attrs().HardwareAddr}
}

func serverReachesV4(t *testing.T, from, to netns.NsHandle) bool {
	t.Helper()
	return udpArrives(t, from, to, "udp4", 67, "192.168.77.255:68", 68, bootp(2, 2))
}

func serverReachesV6(t *testing.T, from, to netns.NsHandle, dst string) bool {
	t.Helper()
	return udpArrives(t, from, to, "udp6", 547, "["+dst+"]:546", 546, []byte{2, 0, 0, 1})
}

func udpArrives(t *testing.T, from, to netns.NsHandle, network string, srcPort int, dst string, listen int, payload []byte) bool {
	t.Helper()
	return udpArrivesWith(t, from, to, network, srcPort, dst, listen, payload, nil)
}

// udpArrivesWith lets prep set options on the sending socket's descriptor before it sends.
func udpArrivesWith(t *testing.T, from, to netns.NsHandle, network string, srcPort int, dst string, listen int, payload []byte, prep func(fd int) error) bool {
	t.Helper()
	var rx, tx *net.UDPConn
	within(t, to, func() {
		var err error
		rx, err = net.ListenUDP(network, &net.UDPAddr{Port: listen})
		must(t, err)
	})
	defer func() { _ = rx.Close() }()
	within(t, from, func() {
		var err error
		tx, err = net.ListenUDP(network, &net.UDPAddr{Port: srcPort})
		must(t, err)
	})
	defer func() { _ = tx.Close() }()
	if prep != nil {
		rc, err := tx.SyscallConn()
		must(t, err)
		var perr error
		must(t, rc.Control(func(fd uintptr) { perr = prep(int(fd)) }))
		must(t, perr)
	}
	addr, err := net.ResolveUDPAddr(network, dst)
	must(t, err)
	_, err = tx.WriteTo(payload, addr)
	must(t, err)
	must(t, rx.SetReadDeadline(time.Now().Add(1500*time.Millisecond)))
	_, _, err = rx.ReadFrom(make([]byte, 2048))
	return err == nil
}

func TestNetlinkDHCPFromTheRemoteLANHonoursBlocking(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		bridgeBlocks, remoteAdmin bool
		remoteLocal               bool
		arrives                   bool
	}{
		{"blocking off lets the offer through", false, false, false, true},
		{"blocked on the Bridge's port", true, false, false, false},
		{"blocked on the Remote bridge", false, true, false, false},
		{"local config tightens the Remote bridge", false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newDHCPRig(t, tc.bridgeBlocks, tc.remoteAdmin, tc.remoteLocal)
			if r.ledger.Servers(time.Now()) != nil {
				t.Fatalf("servers before any offer: %+v", r.ledger.Servers(time.Now()))
			}
			if !serverReachesV4(t, r.home, r.rlan) || !serverReachesV6(t, r.home, r.rlan, "fd77::20") {
				t.Fatal("blocking is one way: the home LAN's DHCP must reach the remote LAN")
			}
			time.Sleep(200 * time.Millisecond)
			if got := r.ledger.Servers(time.Now()); got != nil {
				t.Fatalf("the home LAN's server reported as on the remote LAN: %+v", got)
			}
			if !udpArrives(t, r.rlan, r.home, "udp4", 9999, "192.168.77.255:68", 68, []byte("x")) {
				t.Fatal("other UDP from the remote LAN must pass")
			}
			if got := serverReachesV4(t, r.rlan, r.home); got != tc.arrives {
				t.Fatalf("IPv4 offer reached the home LAN: %v, want %v", got, tc.arrives)
			}
			if got := serverReachesV6(t, r.rlan, r.home, "fd77::10"); got != tc.arrives {
				t.Fatalf("IPv6 advertise reached the home LAN: %v, want %v", got, tc.arrives)
			}
			var got []syncproto.DHCPServer
			for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && len(got) < 2; time.Sleep(50 * time.Millisecond) {
				got = r.ledger.Servers(time.Now())
			}
			if len(got) != 2 || got[0].MAC != r.rlanMAC.String() || got[1].MAC != r.rlanMAC.String() {
				t.Fatalf("watcher saw %+v, want the remote LAN's server over IPv4 and IPv6 from %s", got, r.rlanMAC)
			}
			if tc.name == "blocked on the Bridge's port" {
				d := r.bridgeD
				d.Peers = []bridge.Peer{{Key: d.Peers[0].Key, Address: d.Peers[0].Address, Link: bridge.RemoteBridgeLink{VNI: 1001}}}
				if _, err := bridge.Reconcile(r.bridgeK, r.bridgeCfg, d); err != nil {
					t.Fatal(err)
				}
				if !serverReachesV4(t, r.rlan, r.home) {
					t.Fatal("offer still blocked after the setting was turned off")
				}
			}
		})
	}
}

func TestNetlinkDHCPBlockingCoversVLANTaggedOffers(t *testing.T) {
	r := newDHCPRig(t, true, false, false)
	for _, host := range []struct{ ns, addr string }{{"lrt-home", "192.168.78.10"}, {"lrt-rlan", "192.168.78.20"}} {
		ip := func(args ...string) { must(t, exec.Command("ip", append([]string{"-n", host.ns}, args...)...).Run()) }
		ip("link", "add", "link", "eth0", "name", "vl", "type", "vlan", "id", "100")
		ip("link", "set", "vl", "up")
		ip("addr", "add", host.addr+"/24", "dev", "vl")
	}
	ping(t, "lrt-rlan", "192.168.78.10")
	if !udpArrives(t, r.rlan, r.home, "udp4", 9999, "192.168.78.255:68", 68, []byte("x")) {
		t.Fatal("other tagged UDP from the remote LAN must pass")
	}
	if udpArrives(t, r.rlan, r.home, "udp4", 67, "192.168.78.255:68", 68, bootp(2, 2)) {
		t.Fatal("an 802.1Q-tagged DHCP offer reached the home LAN")
	}
}

func TestNetlinkDHCPBlockingCoversStackedVLANTags(t *testing.T) {
	r := newDHCPRig(t, true, false, false)
	for i, tc := range []struct {
		name   string
		protos []string
	}{
		{"802.1ad alone", []string{"802.1ad"}},
		{"802.1ad over 802.1Q", []string{"802.1ad", "802.1q"}},
		{"802.1Q over 802.1Q", []string{"802.1q", "802.1q"}},
		{"802.1ad over 802.1ad", []string{"802.1ad", "802.1ad"}},
		{"802.1Q over 802.1ad", []string{"802.1q", "802.1ad"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			net4, net6 := "192.168."+strconv.Itoa(80+i)+".", "fd"+strconv.Itoa(80+i)+"::"
			for n, host := range []string{"lrt-home", "lrt-rlan"} {
				ip := func(args ...string) { must(t, exec.Command("ip", append([]string{"-n", host}, args...)...).Run()) }
				parent := "eth0"
				for j, proto := range tc.protos {
					name := "v" + strconv.Itoa(i) + strconv.Itoa(j)
					ip("link", "add", "link", parent, "name", name, "type", "vlan", "proto", proto, "id", strconv.Itoa(100+10*i+j))
					ip("link", "set", name, "up")
					parent = name
				}
				ip("addr", "add", net4+strconv.Itoa(10+10*n)+"/24", "dev", parent)
				ip("addr", "add", net6+strconv.Itoa(10+10*n)+"/64", "dev", parent, "nodad")
			}
			ping(t, "lrt-rlan", net4+"10")
			if !udpArrives(t, r.rlan, r.home, "udp4", 9999, net4+"255:68", 68, []byte("x")) {
				t.Fatal("other tagged UDP from the remote LAN must pass")
			}
			if udpArrives(t, r.rlan, r.home, "udp4", 67, net4+"255:68", 68, bootp(2, 2)) {
				t.Fatal("a tagged DHCP offer reached the home LAN")
			}
			if udpArrives(t, r.rlan, r.home, "udp6", 547, "["+net6+"10]:546", 546, []byte{2, 0, 0, 1}) {
				t.Fatal("a tagged DHCPv6 advertise reached the home LAN")
			}
			if udpArrivesWith(t, r.rlan, r.home, "udp4", 67, net4+"255:68", 68, bootp(2, 2), ipv4Options) {
				t.Fatal("a tagged DHCP offer with IP options reached the home LAN")
			}
			if udpArrivesWith(t, r.rlan, r.home, "udp6", 547, "["+net6+"10]:546", 546, []byte{2, 0, 0, 1}, ipv6DestOpts) {
				t.Fatal("a tagged DHCPv6 advertise with an extension header reached the home LAN")
			}
			if !rawV6Arrives(t, r.rlan, r.home, 253, net6+"20", net6+"10") {
				t.Fatal("an IPv6 frame with no extension header must pass")
			}
			for _, h := range []int{51, 135, 139, 140} {
				if len(tc.protos) < 2 {
					break // the kernel parses a lone tag's headers, so the untagged rule sees these as real
				}
				if rawV6Arrives(t, r.rlan, r.home, h, net6+"20", net6+"10") {
					t.Fatalf("a tagged IPv6 frame with next header %d reached the home LAN", h)
				}
			}
		})
	}
}

func ipv4Options(fd int) error {
	return unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, "\x01\x01\x01\x00")
}

// ipv6DestOpts is a destination options header of PadN padding; the kernel fills in the next header.
func ipv6DestOpts(fd int) error {
	return unix.SetsockoptString(fd, unix.IPPROTO_IPV6, unix.IPV6_DSTOPTS, "\x00\x00\x01\x04\x00\x00\x00\x00")
}

func TestNetlinkDHCPBlockingCoversIPOptionsWithoutTags(t *testing.T) {
	r := newDHCPRig(t, true, false, false)
	if udpArrivesWith(t, r.rlan, r.home, "udp4", 67, "192.168.77.255:68", 68, bootp(2, 2), ipv4Options) {
		t.Fatal("an untagged DHCP offer with IP options reached the home LAN")
	}
	if udpArrivesWith(t, r.rlan, r.home, "udp6", 547, "[fd77::10]:546", 546, []byte{2, 0, 0, 1}, ipv6DestOpts) {
		t.Fatal("an untagged DHCPv6 advertise with an extension header reached the home LAN")
	}
}

// rawV6Arrives sends a packet whose IPv6 next header is proto, which a rule on the UDP port cannot see.
func rawV6Arrives(t *testing.T, from, to netns.NsHandle, proto int, src, dst string) bool {
	t.Helper()
	sock := func(ns netns.NsHandle) (fd int) {
		within(t, ns, func() {
			var err error
			fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
			must(t, err)
		})
		return fd
	}
	rx, tx := sock(to), sock(from)
	defer func() { _ = unix.Close(rx); _ = unix.Close(tx) }()
	tv := unix.NsecToTimeval((1500 * time.Millisecond).Nanoseconds())
	must(t, unix.SetsockoptTimeval(rx, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv))
	must(t, unix.Bind(tx, &unix.SockaddrInet6{Addr: netip.MustParseAddr(src).As16()}))
	must(t, unix.Sendto(tx, make([]byte, 16), 0, &unix.SockaddrInet6{Addr: netip.MustParseAddr(dst).As16()}))
	_, _, err := unix.Recvfrom(rx, make([]byte, 2048), 0)
	return err == nil
}
