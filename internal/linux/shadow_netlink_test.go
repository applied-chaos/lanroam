//go:build linux

package linux

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/journal"
)

// physical is a host on 203.0.113.0/24 whose session holds a lease in 192.168.160.0/22.
type physical struct {
	t   *testing.T
	h   *netlink.Handle
	s   *session
	eth netlink.Link
}

func newPhysical(t *testing.T) *physical {
	t.Helper()
	p := &physical{t: t, h: netnsHandle(t)}
	p.eth = p.link("eth0", "203.0.113.2/24")
	p.link(VXLANInterface, "192.168.160.50/22")
	p.add(netlink.Route{Gw: net.ParseIP("203.0.113.1")})
	wg, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wg.Close() })
	p.s = subnetSession(t, p.h)
	p.s.wg, p.s.endpoint, p.s.physGW = wg, netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("203.0.113.1")
	p.s.p.Endpoint = netip.AddrPortFrom(p.s.endpoint, 51820)
	p.s.setLease(dhcp.Lease{Address: netip.MustParseAddr("192.168.160.50"), Subnet: netip.MustParsePrefix("192.168.160.0/22"), Duration: time.Hour})
	return p
}

func (p *physical) must(err error) {
	p.t.Helper()
	if err != nil {
		p.t.Fatal(err)
	}
}

func (p *physical) link(name, addr string) netlink.Link {
	p.t.Helper()
	p.must(p.h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}))
	l, err := p.h.LinkByName(name)
	p.must(err)
	p.must(p.h.LinkSetUp(l))
	p.addr(l, addr, p.h.AddrAdd)
	return l
}

func (p *physical) addr(l netlink.Link, addr string, change func(netlink.Link, *netlink.Addr) error) {
	p.t.Helper()
	a, err := netlink.ParseAddr(addr)
	p.must(err)
	p.must(change(l, a))
}

func (p *physical) add(r netlink.Route) {
	p.t.Helper()
	r.LinkIndex = p.eth.Attrs().Index
	p.must(p.h.RouteAdd(&r))
}

func (p *physical) onLink(dst string) netlink.Route {
	return netlink.Route{Dst: prefixNet(netip.MustParsePrefix(dst)), Scope: netlink.SCOPE_LINK}
}

func (p *physical) via(dst, gw string) netlink.Route {
	return netlink.Route{Dst: prefixNet(netip.MustParsePrefix(dst)), Gw: net.ParseIP(gw)}
}

// routes are the physical link's routes to dst.
func (p *physical) routes(dst string) []netlink.Route {
	p.t.Helper()
	all, err := p.h.RouteList(p.eth, netlink.FAMILY_V4)
	p.must(err)
	var out []netlink.Route
	for _, r := range all {
		if r.Dst != nil && r.Dst.String() == dst {
			out = append(out, r)
		}
	}
	return out
}

func (p *physical) device(ip string) string {
	p.t.Helper()
	rs, err := p.h.RouteGet(net.ParseIP(ip))
	p.must(err)
	l, err := p.h.LinkByIndex(rs[0].LinkIndex)
	p.must(err)
	return l.Attrs().Name
}

func (p *physical) undoAll() {
	p.t.Helper()
	p.must(p.s.spec.Journal.Replay(func(op journal.Op) error { return p.s.b.Undo(context.Background(), op) }))
}

func TestNetlinkHealthRemovesARouteAddedWhileConnected(t *testing.T) {
	p := newPhysical(t)
	p.add(p.onLink("192.168.161.0/24"))
	if got := p.device("192.168.161.9"); got != "eth0" {
		t.Fatalf("setup: home traffic uses %s", got)
	}
	if h := p.s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Fatalf("health %+v", h)
	}
	if got := p.device("192.168.161.9"); got != VXLANInterface {
		t.Fatalf("home traffic still uses %s", got)
	}
	p.undoAll()
	if len(p.routes("192.168.161.0/24")) != 1 {
		t.Fatal("the removed route did not come back")
	}
}

func TestNetlinkHealthStopsFightingOverARoute(t *testing.T) {
	p := newPhysical(t)
	var h daemon.Health
	checks := 0
	for h.State != daemon.SessionLost {
		if checks++; checks > 10 {
			t.Fatal("still removing the route after 10 checks")
		}
		_ = p.h.RouteAdd(&netlink.Route{Dst: prefixNet(netip.MustParsePrefix("192.168.161.0/24")), Scope: netlink.SCOPE_LINK, LinkIndex: p.eth.Attrs().Index})
		h = p.s.Health(context.Background())
	}
	if checks < 3 || !strings.Contains(h.Reason, "192.168.161.0/24") {
		t.Fatalf("lost after %d checks: %q", checks, h.Reason)
	}
	if len(p.routes("192.168.161.0/24")) != 1 {
		t.Fatal("removed the route again after giving up")
	}
	if n := len(p.s.spec.Journal.Pending()); n != 1 {
		t.Fatalf("%d journal entries for one route", n)
	}
	p.undoAll()
}

func TestNetlinkUndoRestoresAGatewayAndTheRouteToIt(t *testing.T) {
	p := newPhysical(t)
	add := func() {
		p.add(p.onLink("192.168.161.0/24"))
		p.add(p.via("192.168.162.0/24", "192.168.161.1"))
	}
	add()
	p.s.Health(context.Background())
	add()
	p.s.Health(context.Background())
	if len(p.routes("192.168.161.0/24"))+len(p.routes("192.168.162.0/24")) != 0 {
		t.Fatal("competing routes left")
	}
	p.undoAll()
	if len(p.routes("192.168.161.0/24")) != 1 || len(p.routes("192.168.162.0/24")) != 1 {
		t.Fatal("a route that still fits did not come back")
	}
}

func TestNetlinkHealthLeavesRoutesAloneWithoutAPhysicalPath(t *testing.T) {
	p := newPhysical(t)
	p.must(p.h.RouteDel(&netlink.Route{Gw: net.ParseIP("203.0.113.1"), LinkIndex: p.eth.Attrs().Index}))
	p.add(p.onLink("192.168.161.0/24"))
	if h := p.s.Health(context.Background()); h.State != daemon.SessionLost {
		t.Fatalf("health %+v", h)
	}
	if len(p.routes("192.168.161.0/24")) != 1 {
		t.Fatal("removed what may be the new network's own route")
	}
}

func TestNetlinkHealthKeepsTheRouteToANewGateway(t *testing.T) {
	p := newPhysical(t)
	p.addr(p.eth, "203.0.113.2/24", p.h.AddrDel)
	p.addr(p.eth, "192.168.161.7/24", p.h.AddrAdd)
	p.add(netlink.Route{Gw: net.ParseIP("192.168.161.1")})
	if h := p.s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Fatalf("health %+v", h)
	}
	if len(p.routes("192.168.161.0/24")) != 1 {
		t.Fatal("cut the new network off from its gateway")
	}
}

func TestNetlinkUndoFinishesOnAnotherNetwork(t *testing.T) {
	p := newPhysical(t)
	p.addr(p.eth, "192.168.162.9/24", p.h.AddrAdd) // brings a route with this address as its source
	p.add(p.via("192.168.161.0/24", "203.0.113.7"))
	onlink := p.via("192.168.163.0/24", "10.9.9.9")
	onlink.Flags = int(netlink.FLAG_ONLINK)
	p.add(onlink)
	if h := p.s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Fatalf("health %+v", h)
	}
	p.addr(p.eth, "192.168.162.9/24", p.h.AddrDel)
	p.addr(p.eth, "203.0.113.2/24", p.h.AddrDel)
	p.addr(p.eth, "10.1.1.5/24", p.h.AddrAdd)
	p.undoAll()
	if len(p.routes("192.168.161.0/24"))+len(p.routes("192.168.162.0/24")) != 0 {
		t.Fatal("a route of the old network came back on the new one")
	}
	if rs := p.routes("192.168.163.0/24"); len(rs) != 1 || rs[0].Flags&unix.RTNH_F_ONLINK == 0 {
		t.Fatalf("the route that needs no address did not come back: %+v", rs)
	}
}

func TestNetlinkUndoFinishesWithTheLinkDown(t *testing.T) {
	p := newPhysical(t)
	p.add(p.via("192.168.161.0/24", "203.0.113.7"))
	p.s.Health(context.Background())
	p.must(p.h.LinkSetDown(p.eth))
	p.undoAll()
}

func TestNetlinkUndoKeepsTheNewNetworksRoute(t *testing.T) {
	p := newPhysical(t)
	p.add(p.via("192.168.161.0/24", "203.0.113.7"))
	p.s.Health(context.Background())
	p.add(p.via("192.168.161.0/24", "203.0.113.8"))
	p.undoAll()
	if rs := p.routes("192.168.161.0/24"); len(rs) != 1 || rs[0].Gw.String() != "203.0.113.8" {
		t.Fatalf("routes %+v", rs)
	}
}
