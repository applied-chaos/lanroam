package bridge_test

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

func within(t *testing.T, ns netns.NsHandle, f func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = orig.Close() }()
	if err := netns.Set(ns); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = netns.Set(orig) }()
	f()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type device struct {
	ns   string
	key  wgtypes.Key
	vtep netip.Addr
	lan  string
}

func newDevice(t *testing.T, i int) device {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	return device{ns: fmt.Sprintf("lrt-dev%d", i), key: key, vtep: netip.AddrFrom4([4]byte{10, 200, 0, byte(i + 1)}), lan: fmt.Sprintf("192.168.77.%d", i+1)}
}

func namedNetns(t *testing.T, name string) netns.NsHandle {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	must(t, err)
	defer func() { _ = orig.Close() }()
	_ = netns.DeleteNamed(name)
	ns, err := netns.NewNamed(name)
	must(t, netns.Set(orig))
	must(t, err)
	t.Cleanup(func() { _ = ns.Close(); _ = netns.DeleteNamed(name) })
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	lo, err := h.LinkByName("lo")
	must(t, err)
	must(t, h.LinkSetUp(lo))
	return ns
}

func under(i int, host byte) *net.IPNet {
	return &net.IPNet{IP: net.IPv4(10, 99, byte(i), host), Mask: net.CIDRMask(24, 32)}
}

func underlay(t *testing.T, bridgeNS, ns netns.NsHandle, i int) *netlink.Handle {
	t.Helper()
	bh, err := netlink.NewHandleAt(bridgeNS)
	must(t, err)
	defer bh.Close()
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	peer := fmt.Sprintf("u%d", i)
	must(t, bh.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: peer}, PeerName: "u0", PeerNamespace: netlink.NsFd(ns)}))
	bl, err := bh.LinkByName(peer)
	must(t, err)
	must(t, bh.AddrAdd(bl, &netlink.Addr{IPNet: under(i, 1)}))
	must(t, bh.LinkSetUp(bl))
	u0, err := h.LinkByName("u0")
	must(t, err)
	must(t, h.LinkSetUp(u0))
	must(t, h.AddrAdd(u0, &netlink.Addr{IPNet: under(i, 2)}))
	// as on a real host: loose reverse-path filtering drops the Bridge's packets without any route back
	must(t, h.RouteAdd(&netlink.Route{Gw: under(i, 1).IP}))
	return h
}

func lanHost(t *testing.T, bridgeNS netns.NsHandle, name, addr string) netns.NsHandle {
	t.Helper()
	ns := namedNetns(t, name)
	bh, err := netlink.NewHandleAt(bridgeNS)
	must(t, err)
	defer bh.Close()
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	must(t, bh.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: "eth0", PeerNamespace: netlink.NsFd(ns)}))
	l, err := bh.LinkByName(name)
	must(t, err)
	br, err := bh.LinkByName("br0")
	must(t, err)
	must(t, bh.LinkSetMaster(l, br))
	must(t, bh.LinkSetUp(l))
	eth, err := h.LinkByName("eth0")
	must(t, err)
	a, err := netlink.ParseAddr(addr + "/24")
	must(t, err)
	must(t, h.AddrAdd(eth, a))
	must(t, h.LinkSetUp(eth))
	return ns
}

func hostBridgeUp(t *testing.T, ns netns.NsHandle) {
	t.Helper()
	addHostBridge(t, ns, "br0")
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	br, err := h.LinkByName("br0")
	must(t, err)
	must(t, h.LinkSetUp(br))
}

func addDevice(t *testing.T, bridgeNS netns.NsHandle, bridgeKey wgtypes.Key, i int, d device) {
	t.Helper()

	ns := namedNetns(t, d.ns)
	h := underlay(t, bridgeNS, ns, i)
	defer h.Close()

	within(t, ns, func() {
		must(t, h.LinkAdd(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: "wg0", MTU: 1420}, LinkType: "wireguard"}))
		wg, err := wgctrl.New()
		must(t, err)
		defer func() { _ = wg.Close() }()
		must(t, wg.ConfigureDevice("wg0", wgtypes.Config{PrivateKey: &d.key, Peers: []wgtypes.PeerConfig{{
			PublicKey:  bridgeKey.PublicKey(),
			Endpoint:   &net.UDPAddr{IP: under(i, 1).IP, Port: 51899},
			AllowedIPs: []net.IPNet{{IP: net.IPv4(10, 200, 0, 1), Mask: net.CIDRMask(32, 32)}},
		}}}))
	})
	wgl, err := h.LinkByName("wg0")
	must(t, err)
	must(t, h.AddrAdd(wgl, &netlink.Addr{IPNet: &net.IPNet{IP: d.vtep.AsSlice(), Mask: net.CIDRMask(32, 32)}}))
	must(t, h.LinkSetUp(wgl))
	must(t, h.LinkAdd(&netlink.Vxlan{
		LinkAttrs: netlink.LinkAttrs{Name: "vxlan10", MTU: 1370, HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, byte(i)}},
		VxlanId:   vxlan.VNI, Port: vxlan.Port,
		SrcAddr: d.vtep.AsSlice(), Group: net.IPv4(10, 200, 0, 1), VtepDevIndex: wgl.Attrs().Index,
	}))
	vx, err := h.LinkByName("vxlan10")
	must(t, err)
	lan, err := netlink.ParseAddr(d.lan + "/24")
	must(t, err)
	must(t, h.AddrAdd(vx, lan))
	must(t, h.LinkSetUp(vx))
}

func ping(t *testing.T, ns string, args ...string) string {
	t.Helper()
	out, err := exec.Command("ip", append([]string{"netns", "exec", ns, "ping", "-n", "-c", "3", "-i", "0.2", "-W", "2"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("ping %v from %s: %v\n%s", args, ns, err, out)
	}
	return string(out)
}

func TestNetlinkForwardsBetweenDevicesOnce(t *testing.T) {
	k, ns := newNetns(t, "br0")
	addHostBridge(t, ns, "br0")
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	br, err := h.LinkByName("br0")
	must(t, err)
	must(t, h.LinkSetUp(br))

	priv, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	a, b := newDevice(t, 1), newDevice(t, 2)
	d := bridge.Desired{Subnet: netip.MustParsePrefix("10.200.0.0/24"), MTU: 1420, Keepalive: 1, Peers: []bridge.Peer{
		{Key: a.key.PublicKey(), Address: a.vtep}, {Key: b.key.PublicKey(), Address: b.vtep},
	}}
	_, err = bridge.Reconcile(k, bridge.Config{PrivateKey: priv, ListenPort: 51899, HostBridge: "br0"}, d)
	must(t, err)
	// after the Bridge, or the first handshake goes unanswered and WireGuard waits 5s to retry
	addDevice(t, ns, priv, 1, a)
	addDevice(t, ns, priv, 2, b)
	// only a answers broadcast pings: b answering its own would read as a duplicate
	must(t, exec.Command("ip", "netns", "exec", a.ns, "sysctl", "-qw", "net.ipv4.icmp_echo_ignore_broadcasts=0").Run())

	if out := ping(t, a.ns, b.lan); strings.Contains(out, "DUP!") {
		t.Fatalf("duplicate unicast replies:\n%s", out)
	}
	out := ping(t, b.ns, "-b", "192.168.77.255")
	if strings.Contains(out, "DUP!") || !strings.Contains(out, "from "+a.lan) {
		t.Fatalf("broadcast not answered once by %s:\n%s", a.lan, out)
	}

	// hairpin floods each DAD probe back to its sender: with enhanced DAD off, a probe that came back would fail it
	for i, dev := range []device{a, b} {
		must(t, exec.Command("ip", "netns", "exec", dev.ns, "sysctl", "-qw", fmt.Sprintf("net.ipv6.conf.vxlan10.enhanced_dad=%d", i)).Run())
		must(t, exec.Command("ip", "-n", dev.ns, "addr", "add", fmt.Sprintf("fd77::%d/64", i+1), "dev", "vxlan10").Run())
	}
	for _, dev := range []device{a, b} {
		var addrs string
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			o, err := exec.Command("ip", "-n", dev.ns, "-6", "addr", "show", "dev", "vxlan10", "scope", "global").CombinedOutput()
			must(t, err)
			if addrs = string(o); !strings.Contains(addrs, "tentative") {
				break
			}
		}
		if strings.Contains(addrs, "dadfailed") || strings.Contains(addrs, "tentative") || !strings.Contains(addrs, "fd77::") {
			t.Fatalf("%s IPv6 DAD did not pass:\n%s", dev.ns, addrs)
		}
	}
	if out := ping(t, a.ns, "-6", "fd77::2"); strings.Contains(out, "DUP!") {
		t.Fatalf("duplicate IPv6 replies:\n%s", out)
	}
}

func TestNetlinkJoinsRemoteLAN(t *testing.T) {
	k, ns := newNetns(t, "br0")
	hostBridgeUp(t, ns)
	home := lanHost(t, ns, "lrt-home", "192.168.77.10")

	rns := namedNetns(t, "lrt-rb")
	underlay(t, ns, rns, 3).Close()
	hostBridgeUp(t, rns)
	rlan := lanHost(t, rns, "lrt-rlan", "192.168.77.20")
	var rk *bridge.Netlink
	within(t, rns, func() {
		var err error
		rk, err = bridge.NewNetlink("br0")
		must(t, err)
	})
	t.Cleanup(func() { _ = rk.Close() })

	priv, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	rpriv, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	a := newDevice(t, 1)
	subnet, rbAddr := netip.MustParsePrefix("10.200.0.0/24"), netip.MustParseAddr("10.200.0.9")
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51899, HostBridge: "br0"}
	d := bridge.Desired{Subnet: subnet, MTU: 1420, Keepalive: 1, Peers: []bridge.Peer{
		{Key: a.key.PublicKey(), Address: a.vtep},
		{Key: rpriv.PublicKey(), Address: rbAddr, Link: bridge.RemoteBridgeLink{VNI: 1001}, PSK: testPSK},
	}}
	_, err = bridge.Reconcile(k, cfg, d)
	must(t, err)
	addDevice(t, ns, priv, 1, a)
	rcfg := bridge.Config{PrivateKey: rpriv, ListenPort: 51898, HostBridge: "br0"}
	ep := netip.AddrPortFrom(netip.AddrFrom4([4]byte(under(3, 1).IP.To4())), 51899)
	rd := bridge.Desired{Subnet: subnet, MTU: 1420, Keepalive: 1, Remote: &bridge.RemoteBridge{Self: rbAddr}, Peers: []bridge.Peer{
		{Key: priv.PublicKey(), Address: d.Address().Addr(), Link: bridge.BridgeLink{VNI: 1001, Endpoint: bridge.DialAddr(ep)}, PSK: testPSK},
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
	}
	_, stopHome := runGuard(t, ns, bridge.RoleBridge, priv, d)
	remoteGuard, stopRemote := runGuard(t, rns, bridge.RoleRemoteBridge, rpriv, rd)
	took := waitFor(t, "open tunnel", 3*time.Second, func() bool { return portState(t, rns, 1001) == "forwarding" })
	t.Logf("the tunnel opened %s after the guards started", took)
	if remoteGuard.Detected() {
		t.Fatal("a loop was reported where there is none")
	}
	// Beacons would be counted with the packets below.
	stopHome()
	stopRemote()

	ping(t, "lrt-home", "192.168.77.20")
	ping(t, "lrt-rlan", a.lan)
	ping(t, a.ns, "192.168.77.20")
	ping(t, "lrt-home", "-M", "do", "-s", "1472", "192.168.77.20")
	ping(t, "lrt-rlan", "-M", "do", "-s", "1472", "192.168.77.10")
	assertUDPArrivesWhole(t, home, rlan, "192.168.77.20:9000", 1472)
	assertUDPArrivesWhole(t, rlan, home, "192.168.77.10:9000", 1472)
	rh, err := netlink.NewHandleAt(rns)
	must(t, err)
	defer rh.Close()
	tx := func(name string) uint64 {
		l, err := rh.LinkByName(name)
		must(t, err)
		return l.Attrs().Statistics.TxPackets
	}
	wg0, u0 := tx("wg0"), tx("u0")
	assertUDPArrivesWhole(t, rlan, home, "192.168.77.10:9001", 1472)
	if w, u := tx("wg0")-wg0, tx("u0")-u0; w != 3 || u != 3 {
		t.Fatalf("a full frame took %d WireGuard and %d underlay packets, want 3 and 3: fragmented inside WireGuard only", w, u)
	}

	// no echo into the remote LAN: with enhanced DAD off, its own probe coming back would fail DAD
	must(t, exec.Command("ip", "netns", "exec", "lrt-rlan", "sysctl", "-qw", "net.ipv6.conf.eth0.enhanced_dad=0").Run())
	must(t, exec.Command("ip", "-n", "lrt-home", "addr", "add", "fd77::10/64", "dev", "eth0").Run())
	must(t, exec.Command("ip", "-n", "lrt-rlan", "addr", "add", "fd77::20/64", "dev", "eth0").Run())
	var addrs string
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		o, err := exec.Command("ip", "-n", "lrt-rlan", "-6", "addr", "show", "dev", "eth0", "scope", "global").CombinedOutput()
		must(t, err)
		if addrs = string(o); !strings.Contains(addrs, "tentative") {
			break
		}
	}
	if strings.Contains(addrs, "dadfailed") || strings.Contains(addrs, "tentative") || !strings.Contains(addrs, "fd77::20") {
		t.Fatalf("remote LAN IPv6 DAD did not pass:\n%s", addrs)
	}
	ping(t, "lrt-home", "-6", "-M", "do", "-s", "1452", "fd77::20")
	ping(t, "lrt-rlan", "-6", "-M", "do", "-s", "1452", "fd77::10")

	must(t, exec.Command("ip", "netns", "exec", "lrt-home", "sysctl", "-qw", "net.ipv4.icmp_echo_ignore_broadcasts=0").Run())
	if out := ping(t, "lrt-rlan", "-b", "192.168.77.255"); strings.Contains(out, "DUP!") || !strings.Contains(out, "from 192.168.77.10") {
		t.Fatalf("broadcast not answered once by the home LAN:\n%s", out)
	}
}

func assertUDPArrivesWhole(t *testing.T, from, to netns.NsHandle, dst string, size int) {
	t.Helper()
	var rx, tx *net.UDPConn
	within(t, to, func() {
		var err error
		rx, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.IPv4Unspecified(), netip.MustParseAddrPort(dst).Port())))
		must(t, err)
	})
	defer func() { _ = rx.Close() }()
	within(t, from, func() {
		var err error
		tx, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(dst)))
		must(t, err)
	})
	defer func() { _ = tx.Close() }()
	raw, err := tx.SyscallConn()
	must(t, err)
	must(t, raw.Control(func(fd uintptr) {
		must(t, syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_DO))
	}))
	_, err = tx.Write(make([]byte, size))
	must(t, err)
	must(t, rx.SetReadDeadline(time.Now().Add(3*time.Second)))
	buf := make([]byte, 65535)
	n, err := rx.Read(buf)
	if err != nil || n != size {
		t.Fatalf("udp to %s: got %d bytes, want %d: %v", dst, n, size, err)
	}
}

var testPSK = wgtypes.Key{1}
