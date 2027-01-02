//go:build linux

package linux

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

func netnsHandle(t *testing.T) *netlink.Handle {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		runtime.UnlockOSThread()
		if os.Getenv("LANROAM_NETLINK_TESTS") == "" {
			t.Skipf("needs CAP_SYS_ADMIN (set LANROAM_NETLINK_TESTS=1 to require): %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netns.Set(orig); _ = ns.Close(); _ = orig.Close(); runtime.UnlockOSThread() })
	h, err := netlink.NewHandle()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return h
}

func subnetSession(t *testing.T, h *netlink.Handle, routes ...netip.Prefix) *session {
	t.Helper()
	j, err := journal.Open(filepath.Join(t.TempDir(), "journal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return &session{b: &Backend{}, nl: h, spec: daemon.Spec{Network: "n1", MACSeed: "dev-1", Mode: plan.Subnet, Routes: routes, Journal: j},
		p: state.Connection{MTU: 1420, Device: netip.MustParseAddr("100.96.0.2"), Bridge: netip.MustParseAddr("100.96.0.1")}}
}

func TestNetlinkVXLANTakesTheDeviceMAC(t *testing.T) {
	h := netnsHandle(t)
	if err := h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: WGInterface}}); err != nil {
		t.Fatal(err)
	}
	wg, _ := h.LinkByName(WGInterface)
	s := subnetSession(t, h)
	vx, err := s.createVXLAN(wg)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := h.LinkByName(VXLANInterface); !bytes.Equal(got.Attrs().HardwareAddr, vxlan.MAC("dev-1")) || vx.Attrs().HardwareAddr.String() != vxlan.MAC("dev-1").String() {
		t.Fatalf("mac %s, want %s", got.Attrs().HardwareAddr, vxlan.MAC("dev-1"))
	}
}

// The LAN side is a veth named like our vxlan interface, so the session's sysctls and routes apply to it.
func TestNetlinkSubnetIPv6RoutesFollowTheAdvertisedRouterWithoutADefault(t *testing.T) {
	h := netnsHandle(t)
	if err := h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: VXLANInterface}, PeerName: "lan"}); err != nil {
		t.Fatal(err)
	}
	vx, _ := h.LinkByName(VXLANInterface)
	lan, _ := h.LinkByName("lan")
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/lan/accept_dad", []byte("0"), 0o644)
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+VXLANInterface+"/accept_dad", []byte("0"), 0o644)
	prefix := netip.MustParsePrefix("2001:db8:5::/48")
	s := subnetSession(t, h, prefix)
	s.v6Prefixes = []netip.Prefix{prefix}
	s.followRouterAdverts(vx)
	defer func() { _ = s.ra.Close() }()
	for _, l := range []netlink.Link{vx, lan} {
		if err := h.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	router := linkLocal(t, h, lan)
	sendRA(t, lan, 1800)

	deadline := time.Now().Add(3 * time.Second)
	for s.ra.Router() != router && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	s.routeSubnet6()
	if s.subnetGW != router {
		t.Fatalf("router %s, want %s", s.subnetGW, router)
	}
	rs, _ := h.RouteList(vx, netlink.FAMILY_V6)
	var routed bool
	for _, r := range rs {
		if isDefault(r.Dst) {
			t.Errorf("default route installed: %+v", r)
		}
		routed = routed || (r.Dst.String() == prefix.String() && netipAddr(r.Gw) == router)
	}
	if !routed {
		t.Fatalf("no route to %s via %s: %+v", prefix, router, rs)
	}
	ops := s.spec.Journal.Pending()
	if len(ops) == 0 || ops[len(ops)-1].Args["dst"] != prefix.String() {
		t.Fatalf("route not journalled: %+v", ops)
	}
	if err := (&Backend{}).Undo(context.Background(), ops[len(ops)-1]); err != nil {
		t.Fatal(err)
	}
	if hasRoute(h, vx, prefix) {
		t.Fatal("route survived undo")
	}
}

func hasRoute(h *netlink.Handle, l netlink.Link, p netip.Prefix) bool {
	rs, _ := h.RouteList(l, netlink.FAMILY_V6)
	for _, r := range rs {
		if r.Dst != nil && r.Dst.String() == p.String() {
			return true
		}
	}
	return false
}

func TestNetlinkSubnetIPv6RoutesGoPendingWhenTheRouterExpires(t *testing.T) {
	h := netnsHandle(t)
	if err := h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: VXLANInterface}, PeerName: "lan"}); err != nil {
		t.Fatal(err)
	}
	vx, _ := h.LinkByName(VXLANInterface)
	lan, _ := h.LinkByName("lan")
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/lan/accept_dad", []byte("0"), 0o644)
	prefix := netip.MustParsePrefix("2001:db8:5::/48")
	s := subnetSession(t, h, prefix)
	s.v6Prefixes = []netip.Prefix{prefix}
	s.followRouterAdverts(vx)
	defer func() { _ = s.ra.Close() }()
	for _, l := range []netlink.Link{vx, lan} {
		if err := h.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	router := linkLocal(t, h, lan)
	learn := func() {
		t.Helper()
		sendRA(t, lan, 1)
		for end := time.Now().Add(3 * time.Second); s.ra.Router() != router && time.Now().Before(end); {
			time.Sleep(20 * time.Millisecond)
		}
		s.routeSubnet6()
		if s.subnetGW != router || !hasRoute(h, vx, prefix) {
			t.Fatalf("router %s not routed", router)
		}
		if n := len(journalledRoutes(s, prefix)); n != 1 {
			t.Fatalf("%d journal entries for the route, want 1", n)
		}
	}
	learn()
	time.Sleep(1200 * time.Millisecond)
	s.routeSubnet6()
	if s.subnetGW.IsValid() || hasRoute(h, vx, prefix) {
		t.Fatalf("routes kept past the router's lifetime: gw %s", s.subnetGW)
	}
	if left := journalledRoutes(s, prefix); len(left) != 0 {
		t.Errorf("journal entries for a withdrawn route: %+v", left)
	}
	if got := s.pendingRoutes(); len(got) != 1 || got[0] != prefix {
		t.Fatalf("pending %v", got)
	}
	learn()
	if len(s.pendingRoutes()) != 0 {
		t.Fatal("still pending after the router came back")
	}
}

func journalledRoutes(s *session, dst netip.Prefix) []journal.Op {
	return slices.DeleteFunc(s.spec.Journal.Pending(), func(op journal.Op) bool {
		return opKind(op.Kind) != opRoute || op.Args["dst"] != dst.String()
	})
}

// linkLocal waits for l's link-local address; even with duplicate address detection off it starts out tentative,
// and nothing can be sent from it until that ends.
func linkLocal(t *testing.T, h *netlink.Handle, l netlink.Link) netip.Addr {
	t.Helper()
	for range 100 {
		as, _ := h.AddrList(l, netlink.FAMILY_V6)
		for _, a := range as {
			if ip := netipAddr(a.IP); ip.IsLinkLocalUnicast() && a.Flags&unix.IFA_F_TENTATIVE == 0 {
				return ip
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no usable link-local address")
	return netip.Addr{}
}

// sendRA advertises from as a router for lifetime seconds, with onLink as on-link prefixes that give no address.
func sendRA(t *testing.T, from netlink.Link, lifetime uint16, onLink ...netip.Prefix) {
	t.Helper()
	c, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ra := []byte{134, 0, 0, 0, 64, 0, byte(lifetime >> 8), byte(lifetime), 0, 0, 0, 0, 0, 0, 0, 0}
	for _, p := range onLink {
		ra = append(ra, 3, 4, byte(p.Bits()), 0x80, 0, 0, 7, 8, 0, 0, 7, 8, 0, 0, 0, 0)
		ra = append(ra, p.Addr().AsSlice()...)
	}
	cm := &ipv6.ControlMessage{HopLimit: 255, IfIndex: from.Attrs().Index}
	if _, err := c.IPv6PacketConn().WriteTo(ra, cm, &net.IPAddr{IP: net.ParseIP("ff02::1"), Zone: from.Attrs().Name}); err != nil {
		t.Fatal(err)
	}
}
