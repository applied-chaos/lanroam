package bridge_test

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"slices"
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
	// bridge and remote are the Bridge computers themselves.
	bridge, remote netns.NsHandle
	bridgeK        bridge.Kernel
	bridgeCfg      bridge.Config
	bridgeD        bridge.Desired
	ledger         *bridge.DHCPLedger
	rlanMAC        net.HardwareAddr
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
		{Key: rpriv.PublicKey(), Address: rbAddr, Link: bridge.RemoteBridgeLink{VNI: 1001, BlockDHCP: bridgeBlocks}, PSK: testPSK},
	}}
	_, err = bridge.Reconcile(k, cfg, d)
	must(t, err)
	rcfg := bridge.Config{PrivateKey: rpriv, ListenPort: 51898, HostBridge: "br0", BlockDHCP: remoteLocal}
	ep := netip.AddrPortFrom(netip.AddrFrom4([4]byte(under(3, 1).IP.To4())), 51899)
	rd := bridge.Desired{Subnet: subnet, MTU: 1420, Keepalive: 1, Remote: &bridge.RemoteBridge{Self: rbAddr}, Peers: []bridge.Peer{
		{Key: priv.PublicKey(), Address: d.Address().Addr(), Link: bridge.BridgeLink{VNI: 1001, Endpoint: bridge.DialAddr(ep), BlockDHCP: remoteBlocks}, PSK: testPSK},
	}}
	_, err = bridge.Reconcile(rk, rcfg, rd)
	must(t, err)
	within(t, rns, func() { must(t, bridge.SetPortForwarding(bridge.PortName(1001), true)) })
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
	return dhcpRig{home: home, rlan: rlan, bridge: ns, remote: rns, bridgeK: k, bridgeCfg: cfg, bridgeD: d, ledger: ledger, rlanMAC: eth.Attrs().HardwareAddr}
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

func udpArrivesWith(t *testing.T, from, to netns.NsHandle, network string, srcPort int, dst string, listen int, payload []byte, beforeSend func(fd int) error) bool {
	t.Helper()
	rx := udpListen(t, to, network, listen)
	defer func() { _ = rx.Close() }()
	udpSend(t, from, network, srcPort, dst, payload, beforeSend)
	must(t, rx.SetReadDeadline(time.Now().Add(arrivalWindow)))
	_, _, err := rx.ReadFrom(make([]byte, 2048))
	return err == nil
}

const arrivalWindow = 1500 * time.Millisecond

func udpListen(t *testing.T, ns netns.NsHandle, network string, port int) (c *net.UDPConn) {
	t.Helper()
	within(t, ns, func() {
		var err error
		c, err = net.ListenUDP(network, &net.UDPAddr{Port: port})
		must(t, err)
	})
	return c
}

func udpSend(t *testing.T, from netns.NsHandle, network string, srcPort int, dst string, payload []byte, beforeSend func(fd int) error) {
	t.Helper()
	tx := udpListen(t, from, network, srcPort)
	defer func() { _ = tx.Close() }()
	if beforeSend != nil {
		rc, err := tx.SyscallConn()
		must(t, err)
		var perr error
		must(t, rc.Control(func(fd uintptr) { perr = beforeSend(int(fd)) }))
		must(t, perr)
	}
	addr, err := net.ResolveUDPAddr(network, dst)
	must(t, err)
	_, err = tx.WriteTo(payload, addr)
	must(t, err)
}

// blockedProbes sends everything the blocking must drop before waiting, so one window covers them all.
// Each payload ends in the probe's index, to name whichever got through.
type blockedProbes struct {
	t        *testing.T
	from, to netns.NsHandle
	sent     []string
	udpRx    map[string]*net.UDPConn
	rawRx    []int
}

func newBlockedProbes(t *testing.T, from, to netns.NsHandle) *blockedProbes {
	return &blockedProbes{t: t, from: from, to: to, udpRx: map[string]*net.UDPConn{}}
}

func (b *blockedProbes) tag(what string, payload []byte) []byte {
	b.sent = append(b.sent, what)
	return append(slices.Clip(payload), byte(len(b.sent)-1))
}

func (b *blockedProbes) udp(what, network string, srcPort int, dst string, listen int, payload []byte, beforeSend func(fd int) error) {
	b.t.Helper()
	key := network + ":" + strconv.Itoa(listen)
	if b.udpRx[key] == nil {
		rx := udpListen(b.t, b.to, network, listen)
		b.t.Cleanup(func() { _ = rx.Close() })
		b.udpRx[key] = rx
	}
	udpSend(b.t, b.from, network, srcPort, dst, b.tag(what, payload), beforeSend)
}

func (b *blockedProbes) rawV6(what string, proto int, src, dst string) {
	b.t.Helper()
	rx := rawSocket(b.t, b.to, proto)
	b.t.Cleanup(func() { _ = unix.Close(rx) })
	b.rawRx = append(b.rawRx, rx)
	payload := make([]byte, 15)
	payload[0] = unix.IPPROTO_NONE // without it the kernel drops a mobility header before any raw socket
	rawV6Send(b.t, b.from, proto, src, dst, b.tag(what, payload))
}

func (b *blockedProbes) assertNoneArrived() {
	b.t.Helper()
	time.Sleep(arrivalWindow)
	arrived := func(fd int) {
		buf := make([]byte, 2048)
		for {
			n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
			if err == unix.EAGAIN {
				return
			}
			must(b.t, err)
			if n > 0 && int(buf[n-1]) < len(b.sent) {
				b.t.Errorf("%s got through the blocking", b.sent[buf[n-1]])
			} else {
				b.t.Errorf("unexpected packet got through the blocking: %x", buf[:n])
			}
		}
	}
	for _, rx := range b.udpRx {
		rc, err := rx.SyscallConn()
		must(b.t, err)
		must(b.t, rc.Control(func(fd uintptr) { arrived(int(fd)) }))
		must(b.t, rx.Close())
	}
	for _, fd := range b.rawRx {
		arrived(fd)
	}
	if b.t.Failed() {
		b.t.FailNow()
	}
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
			if tc.arrives {
				if !serverReachesV4(t, r.rlan, r.home) {
					t.Fatal("IPv4 offer did not reach the home LAN")
				}
				if !serverReachesV6(t, r.rlan, r.home, "fd77::10") {
					t.Fatal("IPv6 advertise did not reach the home LAN")
				}
			} else {
				b := newBlockedProbes(t, r.rlan, r.home)
				b.udp("IPv4 offer", "udp4", 67, "192.168.77.255:68", 68, bootp(2, 2), nil)
				b.udp("IPv6 advertise", "udp6", 547, "[fd77::10]:546", 546, []byte{2, 0, 0, 1}, nil)
				b.assertNoneArrived()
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
				d.Peers = []bridge.Peer{{Key: d.Peers[0].Key, Address: d.Peers[0].Address, Link: bridge.RemoteBridgeLink{VNI: 1001}, PSK: testPSK}}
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

func addBridgeAddrs(t *testing.T, ns netns.NsHandle, cidrs ...string) {
	t.Helper()
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	br, err := h.LinkByName("br0")
	must(t, err)
	for _, c := range cidrs {
		a, err := netlink.ParseAddr(c)
		must(t, err)
		if a.IP.To4() == nil {
			a.Flags = unix.IFA_F_NODAD
		}
		must(t, h.AddrAdd(br, a))
	}
}

// addTaggedAddr puts cidr on VLAN 100 of the namespace's br0, or of eth0 on a LAN host.
func addTaggedAddr(t *testing.T, ns netns.NsHandle, cidr string) {
	t.Helper()
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	parent, err := h.LinkByName("br0")
	if err != nil {
		parent, err = h.LinkByName("eth0")
	}
	must(t, err)
	vl := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "vl", ParentIndex: parent.Attrs().Index}, VlanId: 100, VlanProtocol: netlink.VLAN_PROTOCOL_8021Q}
	must(t, h.LinkAdd(vl))
	must(t, h.LinkSetUp(vl))
	a, err := netlink.ParseAddr(cidr)
	must(t, err)
	must(t, h.AddrAdd(vl, a))
}

func TestNetlinkDHCPBlockingCoversTheBridgeComputers(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		bridgeBlocks, remoteBlocks bool
		ends                       func(dhcpRig) (from, to netns.NsHandle)
	}{
		{"to the Bridge computer", true, false, func(r dhcpRig) (_, _ netns.NsHandle) { return r.rlan, r.bridge }},
		{"from the Remote bridge computer", false, true, func(r dhcpRig) (_, _ netns.NsHandle) { return r.remote, r.home }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newDHCPRig(t, tc.bridgeBlocks, tc.remoteBlocks, false)
			addBridgeAddrs(t, r.bridge, "192.168.77.1/24", "fd77::1/64")
			addBridgeAddrs(t, r.remote, "192.168.77.2/24", "fd77::2/64")
			from, to := tc.ends(r)
			dst6 := "fd77::1"
			if to == r.home {
				dst6 = "fd77::10"
			}
			if !udpArrives(t, from, to, "udp4", 9999, "192.168.77.255:68", 68, []byte("x")) ||
				!udpArrives(t, from, to, "udp6", 9999, "["+dst6+"]:546", 546, []byte("x")) {
				t.Fatal("other UDP must pass")
			}
			for i, ns := range []netns.NsHandle{r.bridge, r.remote, r.home, r.rlan} {
				addTaggedAddr(t, ns, "192.168.78."+strconv.Itoa(i+1)+"/24")
			}
			if !udpArrives(t, from, to, "udp4", 9999, "192.168.78.255:68", 68, []byte("x")) {
				t.Fatal("other tagged UDP must pass")
			}
			if !serverReachesV4(t, r.bridge, r.rlan) || !serverReachesV4(t, r.home, r.remote) {
				t.Fatal("blocking is one way: the home LAN's DHCP must reach the remote LAN")
			}
			b := newBlockedProbes(t, from, to)
			b.udp("IPv4 offer", "udp4", 67, "192.168.77.255:68", 68, bootp(2, 2), nil)
			b.udp("tagged IPv4 offer", "udp4", 67, "192.168.78.255:68", 68, bootp(2, 2), nil)
			b.udp("IPv6 advertise", "udp6", 547, "["+dst6+"]:546", 546, []byte{2, 0, 0, 1}, nil)
			b.assertNoneArrived()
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
			if !rawV6Arrives(t, r.rlan, r.home, 253, net6+"20", net6+"10") {
				t.Fatal("an IPv6 frame with no extension header must pass")
			}
			b := newBlockedProbes(t, r.rlan, r.home)
			b.udp("a tagged DHCP offer", "udp4", 67, net4+"255:68", 68, bootp(2, 2), nil)
			b.udp("a tagged DHCPv6 advertise", "udp6", 547, "["+net6+"10]:546", 546, []byte{2, 0, 0, 1}, nil)
			b.udp("a tagged DHCP offer with IP options", "udp4", 67, net4+"255:68", 68, bootp(2, 2), ipv4Options)
			b.udp("a tagged DHCPv6 advertise with an extension header", "udp6", 547, "["+net6+"10]:546", 546, []byte{2, 0, 0, 1}, ipv6DestOpts)
			for _, h := range []int{51, 135, 139, 140} {
				if len(tc.protos) < 2 {
					break // the kernel parses a lone tag's headers, so the untagged rule sees these as real
				}
				b.rawV6("a tagged IPv6 frame with next header "+strconv.Itoa(h), h, net6+"20", net6+"10")
			}
			b.assertNoneArrived()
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
	b := newBlockedProbes(t, r.rlan, r.home)
	b.udp("an untagged DHCP offer with IP options", "udp4", 67, "192.168.77.255:68", 68, bootp(2, 2), ipv4Options)
	b.udp("an untagged DHCPv6 advertise with an extension header", "udp6", 547, "[fd77::10]:546", 546, []byte{2, 0, 0, 1}, ipv6DestOpts)
	b.assertNoneArrived()
}

// rawV6Arrives sends a packet whose IPv6 next header is proto, which a rule on the UDP port cannot see.
func rawV6Arrives(t *testing.T, from, to netns.NsHandle, proto int, src, dst string) bool {
	t.Helper()
	rx := rawSocket(t, to, proto)
	defer func() { _ = unix.Close(rx) }()
	tv := unix.NsecToTimeval(arrivalWindow.Nanoseconds())
	must(t, unix.SetsockoptTimeval(rx, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv))
	rawV6Send(t, from, proto, src, dst, make([]byte, 16))
	_, _, err := unix.Recvfrom(rx, make([]byte, 2048), 0)
	return err == nil
}

func rawSocket(t *testing.T, ns netns.NsHandle, proto int) (fd int) {
	t.Helper()
	within(t, ns, func() {
		var err error
		fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
		must(t, err)
	})
	return fd
}

func rawV6Send(t *testing.T, from netns.NsHandle, proto int, src, dst string, payload []byte) {
	t.Helper()
	tx := rawSocket(t, from, proto)
	defer func() { _ = unix.Close(tx) }()
	must(t, unix.Bind(tx, &unix.SockaddrInet6{Addr: netip.MustParseAddr(src).As16()}))
	must(t, unix.Sendto(tx, payload, 0, &unix.SockaddrInet6{Addr: netip.MustParseAddr(dst).As16()}))
}
