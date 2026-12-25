//go:build linux

package linux

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// overlapping is a host whose local network shares addresses with the home LAN, 192.168.160.0/24.
type overlapping struct {
	*physical
	metric int
	before []string
	lease  dhcp.Lease
}

func newOverlapping(t *testing.T, mode plan.Mode, own, router string, metric int) *overlapping {
	t.Helper()
	o := &overlapping{physical: &physical{t: t, h: netnsHandle(t)}, metric: metric}
	o.must(o.h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}}))
	var err error
	o.eth, err = o.h.LinkByName("eth0")
	o.must(err)
	o.must(o.h.LinkSetUp(o.eth))
	a, err := netlink.ParseAddr(own)
	o.must(err)
	if metric != 0 {
		a.Flags = unix.IFA_F_NOPREFIXROUTE // NetworkManager adds the subnet's route itself, to give it a metric
	}
	o.must(o.h.AddrAdd(o.eth, a))
	if metric != 0 {
		o.add(netlink.Route{Dst: prefixNet(netip.MustParsePrefix(own).Masked()), Scope: netlink.SCOPE_LINK, Priority: metric, Protocol: unix.RTPROT_KERNEL, Src: a.IP})
	}
	if metric != 0 { // as systemd-networkd does
		o.add(netlink.Route{Dst: prefixNet(netip.MustParsePrefix(router + "/32")), Scope: netlink.SCOPE_LINK, Priority: metric, Protocol: unix.RTPROT_DHCP, Src: a.IP})
	}
	o.add(netlink.Route{Gw: net.ParseIP(router), Priority: metric})

	o.s = subnetSession(t, o.h)
	o.s.spec.Mode = mode
	if o.s.wg, err = wgctrl.New(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.s.wg.Close() })
	o.s.p.Endpoint = netip.MustParseAddrPort("203.0.113.9:51820")
	o.lease = dhcp.Lease{Address: netip.MustParseAddr("192.168.160.50"), Subnet: netip.MustParsePrefix("192.168.160.0/24"),
		Router: netip.MustParseAddr("192.168.160.1"), Duration: time.Hour}
	return o
}

func (o *overlapping) connect() {
	o.t.Helper()
	o.before = o.table()
	o.must(o.s.pinEndpoint())
	o.must(o.s.record(opLink, map[string]string{"name": VXLANInterface, "type": "dummy"}))
	o.must(o.h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: VXLANInterface}}))
	vx, err := o.h.LinkByName(VXLANInterface)
	o.must(err)
	o.must(o.h.LinkSetUp(vx))
	o.s.setLease(o.lease)
	o.must(o.s.applyLease(o.t.Context(), vx, o.lease))
}

func (o *overlapping) table() []string {
	o.t.Helper()
	rs, err := o.h.RouteList(nil, netlink.FAMILY_V4)
	o.must(err)
	var out []string
	for _, r := range rs {
		out = append(out, fmt.Sprintf("%v via %v dev %d metric %d proto %d scope %d src %v", r.Dst, r.Gw, r.LinkIndex, r.Priority, r.Protocol, r.Scope, r.Src))
	}
	slices.Sort(out)
	return out
}

func (o *overlapping) want(devices map[string]string) {
	o.t.Helper()
	for ip, dev := range devices {
		if got := o.device(ip); got != dev {
			o.t.Errorf("%s goes by %s, want %s", ip, got, dev)
		}
	}
}

func (o *overlapping) wantRestored() {
	o.t.Helper()
	o.undoAll()
	if got := o.table(); !slices.Equal(got, o.before) {
		o.t.Errorf("routes after disconnecting\n%v\nwant\n%v", got, o.before)
	}
}

func TestNetlinkHomeAddressesWinOverALocalNetworkThatSharesThem(t *testing.T) {
	const home, local = VXLANInterface, "eth0"
	for name, c := range map[string]struct {
		own, router    string
		full, inSubnet map[string]string
	}{
		"same subnet and router": {"192.168.160.9/24", "192.168.160.1",
			map[string]string{"192.168.160.1": home}, map[string]string{"192.168.160.1": local}},
		"same subnet, another router": {"192.168.160.9/24", "192.168.160.254",
			map[string]string{"192.168.160.1": home, "192.168.160.254": home}, map[string]string{"192.168.160.1": home, "192.168.160.254": local}},
		"local inside home": {"192.168.160.9/26", "192.168.160.2",
			map[string]string{"192.168.160.2": home, "192.168.160.200": home}, map[string]string{"192.168.160.2": local, "192.168.160.200": home}},
		"home inside local": {"192.168.170.9/16", "192.168.0.1",
			map[string]string{"192.168.0.1": local}, map[string]string{"192.168.0.1": local}},
	} {
		for _, metric := range []int{0, 100} {
			for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
				t.Run(fmt.Sprintf("%s, metric %d, %s", name, metric, mode), func(t *testing.T) {
					o := newOverlapping(t, mode, c.own, c.router, metric)
					o.connect()
					routers, internet := c.inSubnet, local
					if mode == plan.Full {
						routers, internet = c.full, home
					}
					for range 2 {
						o.want(map[string]string{"192.168.160.20": home, "192.168.160.40": home, "203.0.113.9": local, "198.51.100.7": internet})
						o.want(routers)
						// DHCP clients bind to the interface to renew their lease with the router.
						rs, err := o.h.RouteGetWithOptions(net.ParseIP(c.router), &netlink.RouteGetOptions{Oif: "eth0"})
						if err != nil || len(rs) == 0 || rs[0].LinkIndex != o.eth.Attrs().Index {
							t.Errorf("the local router is out of reach on eth0: %v %v", rs, err)
						}
						if h := o.s.Health(t.Context()); h.State != daemon.SessionConnected {
							t.Fatalf("health %+v", h)
						}
					}
					o.wantRestored()
				})
			}
		}
	}
}

func TestNetlinkDisconnectingRestoresRoutesThatOursReplaced(t *testing.T) {
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		t.Run(string(mode), func(t *testing.T) {
			o := newOverlapping(t, mode, "10.9.0.5/24", "10.9.0.1", 0)
			// A second network with the home subnet, one the user routes home, and a route to the Bridge.
			second := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth1"}}
			o.must(o.h.LinkAdd(second))
			l, err := o.h.LinkByName("eth1")
			o.must(err)
			o.must(o.h.LinkSetUp(l))
			for _, own := range []string{"192.168.160.9/24", "10.50.0.9/24"} {
				o.addr(l, own, o.h.AddrAdd)
			}
			for _, dst := range []string{"0.0.0.0/1", "203.0.113.9/32"} {
				o.add(o.via(dst, "10.9.0.1"))
			}
			o.s.spec.Routes = []netip.Prefix{netip.MustParsePrefix("10.50.0.0/24")}
			if mode == plan.Full {
				o.s.spec.Routes = nil
			}
			o.connect()
			o.want(map[string]string{"192.168.160.20": VXLANInterface, "203.0.113.9": "eth0"})
			if mode == plan.Subnet {
				o.want(map[string]string{"10.50.0.20": VXLANInterface})
			}
			o.wantRestored()
		})
	}
}

func TestNetlinkTheLocalRoutersRouteFollowsTheNetwork(t *testing.T) {
	o := newOverlapping(t, plan.Subnet, "192.168.160.9/24", "192.168.160.1", 0)
	o.connect()
	o.want(map[string]string{"192.168.160.1": "eth0"})
	o.addr(o.eth, "192.168.160.9/24", o.h.AddrDel)
	o.addr(o.eth, "10.9.0.5/24", o.h.AddrAdd)
	o.add(netlink.Route{Gw: net.ParseIP("10.9.0.1")})
	if h := o.s.Health(t.Context()); h.State != daemon.SessionConnected {
		t.Fatalf("health %+v", h)
	}
	o.want(map[string]string{"192.168.160.1": VXLANInterface, "192.168.160.20": VXLANInterface})
	o.undoAll()
	if rs := o.routes("192.168.160.1/32"); len(rs) != 0 {
		t.Errorf("left behind: %v", rs)
	}
}
