package bridge_test

import (
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// newNetns returns a Netlink bound to a throwaway network namespace.
func newNetns(t *testing.T, hostBridge string) (*bridge.Netlink, netns.NsHandle) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = orig.Close() }()
	ns, err := netns.New()
	if err != nil {
		if os.Getenv("LANROAM_NETLINK_TESTS") == "" {
			t.Skipf("needs CAP_SYS_ADMIN (set LANROAM_NETLINK_TESTS=1 to require): %v", err)
		}
		t.Fatal(err)
	}
	defer func() { _ = netns.Set(orig) }()
	t.Cleanup(func() { _ = ns.Close() })
	k, err := bridge.NewNetlink(hostBridge)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.Close() })
	return k, ns
}

// OpenWRT leaves XFRM out of its kernel, where opening that socket fails.
func TestNetlinkOpensNoXFRMSocket(t *testing.T) {
	_, ns := newNetns(t, "br0")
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
	w, err := bridge.NewDHCPWatcher("br0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	b, err := os.ReadFile("/proc/thread-self/net/netlink")
	if err != nil {
		t.Fatal(err)
	}
	route := 0
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) < 3 || f[2] == "0" || f[2] == "Portid" { // port 0 is the kernel's own socket
			continue
		}
		switch f[1] {
		case strconv.Itoa(unix.NETLINK_ROUTE):
			route++
		case strconv.Itoa(unix.NETLINK_XFRM):
			t.Errorf("opened an XFRM socket: %s", line)
		}
	}
	if route == 0 {
		t.Errorf("no route socket listed, so the check proves nothing:\n%s", b)
	}
}

func TestReconcileNetlink(t *testing.T) {
	k, ns := newNetns(t, "br0")
	addHostBridge(t, ns, "br0")
	reconcileSuite(t, k, "br0")
}

func addHostBridge(t *testing.T, ns netns.NsHandle, name string) {
	t.Helper()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := h.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Fatal(err)
	}
}

func TestNetlinkReportsMissingHostBridge(t *testing.T) {
	k, _ := newNetns(t, "br0")
	if c, err := k.Current(); err != nil || c.HostBridge {
		t.Fatalf("host bridge reported present: %+v %v", c, err)
	}
}

func TestNetlinkRefusesForeignDevice(t *testing.T) {
	k, ns := newNetns(t, "br0")
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: bridge.Interface}}); err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.Reconcile(k, bridge.Config{ListenPort: 51899}, loadFixture(t)); err == nil {
		t.Fatal("reconciled over a non-WireGuard wg0")
	}
	if l, _ := h.LinkByName(bridge.Interface); l == nil || l.Type() != "dummy" || l.Attrs().Flags&1 != 0 {
		t.Fatal("foreign device was modified")
	}
}

func TestNetlinkReadsPeerStats(t *testing.T) {
	k, ns := newNetns(t, "br0")
	addHostBridge(t, ns, "br0")
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.Reconcile(k, bridge.Config{PrivateKey: priv, ListenPort: 51899, HostBridge: "br0"}, loadFixture(t)); err != nil {
		t.Fatal(err)
	}
	c, err := k.Current()
	if err != nil || len(c.Peers) == 0 {
		t.Fatalf("no peers read: %+v %v", c, err)
	}
	for key, p := range c.Peers {
		if !p.LastHandshake.IsZero() || p.Rx != 0 || p.Tx != 0 {
			t.Fatalf("peer %v has traffic before any handshake: %+v", key, p)
		}
	}
}

// The Pinger measures an RTT through a namespace's own stack, where 127.0.0.2 answers echo.
func TestNetlinkICMPPingerMeasuresRTTToAnsweringPeer(t *testing.T) {
	_, ns := newNetns(t, "br0")
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	lo, err := h.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}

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

	rtt, err := (&bridge.ICMPPinger{}).Ping(t.Context(), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if rtt <= 0 || rtt > time.Second {
		t.Fatalf("rtt %s", rtt)
	}
}

func TestRemoteBridgeNetlink(t *testing.T) {
	k, ns := newNetns(t, "br0")
	addHostBridge(t, ns, "br0")
	var remoteNS netns.NsHandle
	remoteSuite(t, k, func() bridge.Kernel {
		r, rns := newNetns(t, "br0")
		addHostBridge(t, rns, "br0")
		remoteNS = rns
		return r
	})
	// The loop guard opens a Remote bridge's port once it has listened for a loop.
	if s := portState(t, remoteNS, 1001); s != "disabled" {
		t.Fatalf("a Remote bridge's new port is %q, want disabled", s)
	}
}

func portState(t *testing.T, ns netns.NsHandle, vni int) string {
	t.Helper()
	var state string
	within(t, ns, func() { state = linkPortState(t, bridge.PortName(vni)) })
	return state
}

func TestRevocationNetlink(t *testing.T) {
	k, ns := newNetns(t, "br0")
	addHostBridge(t, ns, "br0")
	revocationSuite(t, k)
}
