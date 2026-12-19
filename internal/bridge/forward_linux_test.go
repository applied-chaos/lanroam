package bridge_test

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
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

func addDevice(t *testing.T, bridgeNS netns.NsHandle, bridgeKey wgtypes.Key, i int, d device) {
	t.Helper()
	under := func(host byte) *net.IPNet {
		return &net.IPNet{IP: net.IPv4(10, 99, byte(i), host), Mask: net.CIDRMask(24, 32)}
	}

	runtime.LockOSThread()
	orig, err := netns.Get()
	must(t, err)
	_ = netns.DeleteNamed(d.ns)
	ns, err := netns.NewNamed(d.ns)
	must(t, netns.Set(orig))
	_ = orig.Close()
	runtime.UnlockOSThread()
	must(t, err)
	t.Cleanup(func() { _ = ns.Close(); _ = netns.DeleteNamed(d.ns) })

	bh, err := netlink.NewHandleAt(bridgeNS)
	must(t, err)
	defer bh.Close()
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()

	peer := fmt.Sprintf("u%d", i)
	must(t, bh.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: peer}, PeerName: "u0", PeerNamespace: netlink.NsFd(ns)}))
	bl, err := bh.LinkByName(peer)
	must(t, err)
	must(t, bh.AddrAdd(bl, &netlink.Addr{IPNet: under(1)}))
	must(t, bh.LinkSetUp(bl))
	for _, name := range []string{"lo", "u0"} {
		l, err := h.LinkByName(name)
		must(t, err)
		must(t, h.LinkSetUp(l))
	}
	u0, _ := h.LinkByName("u0")
	must(t, h.AddrAdd(u0, &netlink.Addr{IPNet: under(2)}))
	// as on a real host: loose reverse-path filtering drops the Bridge's packets without any route back
	must(t, h.RouteAdd(&netlink.Route{Gw: under(1).IP}))

	within(t, ns, func() {
		must(t, h.LinkAdd(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: "wg0", MTU: 1420}, LinkType: "wireguard"}))
		wg, err := wgctrl.New()
		must(t, err)
		defer func() { _ = wg.Close() }()
		must(t, wg.ConfigureDevice("wg0", wgtypes.Config{PrivateKey: &d.key, Peers: []wgtypes.PeerConfig{{
			PublicKey:  bridgeKey.PublicKey(),
			Endpoint:   &net.UDPAddr{IP: under(1).IP, Port: 51899},
			AllowedIPs: []net.IPNet{{IP: net.IPv4(10, 200, 0, 1), Mask: net.CIDRMask(32, 32)}},
		}}}))
	})
	wgl, err := h.LinkByName("wg0")
	must(t, err)
	must(t, h.AddrAdd(wgl, &netlink.Addr{IPNet: &net.IPNet{IP: d.vtep.AsSlice(), Mask: net.CIDRMask(32, 32)}}))
	must(t, h.LinkSetUp(wgl))
	must(t, h.LinkAdd(&netlink.Vxlan{
		LinkAttrs: netlink.LinkAttrs{Name: "vxlan10", MTU: 1370, HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, byte(i)}},
		VxlanId:   bridge.VNI, Port: bridge.VXLANPort,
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
