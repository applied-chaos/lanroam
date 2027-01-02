//go:build linux

package linux

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

var (
	visitedRouter = netip.MustParseAddr("10.20.0.1")
	publicHost    = netip.MustParseAddr("198.51.100.7")
	homeHost      = netip.MustParseAddr("192.168.160.20")
	multicastDNS  = netip.MustParseAddr("224.0.0.251")
)

// newVisitor is a host in Full mode on the visited network 10.20.0.0/24, with a lease in 192.168.160.0/24.
func newVisitor(t *testing.T, local plan.LocalIPv6) *fullIPv6Host {
	t.Helper()
	f := newFullIPv6Host(t, local)
	f.ipv4(t, "10.20.0.5/24", visitedRouter, homeHost)
	homeRouter := netip.MustParseAddr("192.168.160.1")
	f.neighbour(t, f.vx, homeRouter, f.homeLAN)
	a, _ := netlink.ParseAddr("192.168.160.50/24")
	if err := f.h.AddrAdd(f.vx, a); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		f.addRoute(t, f.vx, netlink.Route{Dst: prefixNet(netip.MustParsePrefix(d)), Gw: homeRouter.AsSlice()})
	}
	f.addRoute(t, f.phys, netlink.Route{Gw: visitedRouter.AsSlice(), Priority: 100})
	f.addRoute(t, f.phys, netlink.Route{Dst: prefixNet(netip.MustParsePrefix("224.0.0.0/4")), Scope: netlink.SCOPE_LINK})
	wg, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wg.Close() })
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(conf, []byte("nameserver 10.20.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.s.b = &Backend{DNS: DNSResolvConf, ResolvConf: conf, StateDir: t.TempDir()}
	f.s.wg = wg
	f.s.p.Endpoint = netip.MustParseAddrPort("203.0.113.9:51820")
	f.s.endpoint = f.s.p.Endpoint.Addr()
	if err := f.s.installPin(netlink.Route{LinkIndex: f.phys.Attrs().Index, Gw: visitedRouter.AsSlice()}); err != nil {
		t.Fatal(err)
	}
	f.s.setLease(dhcp.Lease{Address: netipAddr(a.IP), Subnet: netip.MustParsePrefix("192.168.160.0/24"), Router: netip.MustParseAddr("192.168.160.1"),
		DNS: []netip.Addr{homeRouter}, Domain: "home.lan", Duration: time.Hour})
	return f
}

func (f *fullIPv6Host) addRoute(t *testing.T, l netlink.Link, r netlink.Route) {
	t.Helper()
	r.LinkIndex = l.Attrs().Index
	if err := f.h.RouteAdd(&r); err != nil {
		t.Fatal(err)
	}
}

func (f *fullIPv6Host) healthy(t *testing.T) {
	t.Helper()
	if h := f.s.Health(t.Context()); h.State != daemon.SessionConnected {
		t.Fatalf("health %+v", h)
	}
}

func (f *fullIPv6Host) leavesAt(t *testing.T, at netlink.Link, network string, src int, dst netip.AddrPort) bool {
	t.Helper()
	proto := byte(unix.IPPROTO_UDP)
	if network == "tcp" {
		proto = unix.IPPROTO_TCP
	}
	return captures(t, at, dst.Addr().WithZone(""), proto, func() { as(t, 0, network, src, dst) })
}

type flow struct {
	network string
	src     int
	dst     netip.AddrPort
}

func (f *fullIPv6Host) wantFlows(t *testing.T, leave bool, flows ...flow) {
	t.Helper()
	for _, p := range flows {
		if got := f.leavesAt(t, f.attacker, p.network, p.src, p.dst); got != leave {
			t.Errorf("%v left by the visited network: %v, want %v", p, got, leave)
		}
	}
}

func (f *fullIPv6Host) undoAll(t *testing.T) {
	t.Helper()
	if err := f.s.spec.Journal.Replay(func(op journal.Op) error { return f.s.b.Undo(t.Context(), op) }); err != nil {
		t.Fatal(err)
	}
}

func TestNetlinkFullModeKeepsTrafficOffTheVisitedNetwork(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	at := netip.AddrPortFrom
	blocked := []flow{
		{"udp", 0, at(visitedRouter, 53)}, {"tcp", 0, at(visitedRouter, 53)}, {"udp", 0, at(multicastDNS, 5353)},
		{"udp", 0, at(visitedRouter, 5355)}, {"udp", 0, at(visitedRouter, 137)},
		{"udp", 0, at(neighbourLL.WithZone("phys0"), 53)}, {"udp", 0, at(neighbourLL.WithZone("phys0"), 5353)},
		{"udp", 0, at(multicastDNS, 4000)},
	}
	open := []flow{
		{"udp", 0, at(visitedRouter, 4000)}, {"tcp", 0, at(visitedRouter, 80)}, {"udp", 68, at(visitedRouter, 67)},
		{"udp", 0, f.s.p.Endpoint}, {"udp", 0, at(neighbourLL.WithZone("phys0"), 4000)},
	}
	f.wantFlows(t, true, blocked...)
	f.healthy(t)
	f.wantFlows(t, false, blocked...)
	f.wantFlows(t, true, open...)

	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	c.FlushRuleset()
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	f.wantFlows(t, true, blocked[0])
	f.healthy(t)
	f.wantFlows(t, false, blocked[0])

	f.undoAll(t)
	f.wantFlows(t, true, blocked...)
}

func TestNetlinkFullModeRepairsAnAlteredFilter(t *testing.T) {
	for id, probe := range map[table]flow{
		sessionTable: {"udp", 0, netip.AddrPortFrom(visitedRouter, 53)},
		ipv6Table:    {"udp", 0, netip.AddrPortFrom(outside, 4000)},
	} {
		family, name, chain := map[table]string{sessionTable: "inet", ipv6Table: "ip6"}[id], tables[id].name, tables[id].chain
		for what, script := range map[string]string{
			"first rule swapped": "insert rule %[1]s accept\ndelete rule %[1]s handle %[2]d\n",
			"emptied":            "flush chain %[1]s\n",
			"never reached":      "flush chain %[1]s\ndelete chain %[1]s\nadd chain %[1]s { type filter hook prerouting priority 0; policy accept; }\n",
			"not a base chain":   "flush chain %[1]s\ndelete chain %[1]s\nadd chain %[1]s\n",
			"policy changed":     "add chain %[1]s { policy drop; }\n",
			"dormant":            "add table %[3]s { flags dormant; }\n",
		} {
			t.Run(name+" "+what, func(t *testing.T) {
				f := newVisitor(t, plan.BlockIPv6)
				f.addRoute(t, f.phys, netlink.Route{Dst: hostNet(outside.AsSlice())})
				f.healthy(t)
				f.wantFlows(t, false, probe)
				before, err := readTable(id)
				if err != nil {
					t.Fatal(err)
				}
				nft(t, fmt.Sprintf(script, family+" "+name+" "+chain, firstHandle(t, id), family+" "+name))
				if what == "never reached" || what == "not a base chain" {
					addRules(t, id, before)
				}
				if tableIntact(id, before) {
					t.Error("the change went unnoticed")
				}
				f.healthy(t)
				f.wantFlows(t, false, probe)
				if !tableIntact(id, before) {
					t.Error("not repaired")
				}
			})
		}
	}
}

func nft(t *testing.T, script string) {
	t.Helper()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s\n%s", err, out, script)
	}
}

func ourRules(t *testing.T, id table) (*nftables.Conn, []*nftables.Rule) {
	t.Helper()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := c.GetRules(&nftables.Table{Family: tables[id].family, Name: tables[id].name}, &nftables.Chain{Name: tables[id].chain})
	if err != nil {
		t.Fatal(err)
	}
	return c, rules
}

func firstHandle(t *testing.T, id table) uint64 {
	t.Helper()
	_, rules := ourRules(t, id)
	return rules[0].Handle
}

func addRules(t *testing.T, id table, rules [][]expr.Any) {
	t.Helper()
	c, _ := ourRules(t, id)
	tb := &nftables.Table{Family: tables[id].family, Name: tables[id].name}
	for _, r := range rules {
		c.AddRule(&nftables.Rule{Table: tb, Chain: &nftables.Chain{Name: tables[id].chain}, Exprs: r})
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
}

func TestNetlinkAnUntouchedFilterIsLeftInPlace(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	f.healthy(t)
	marker := map[table]*nftables.Table{}
	for _, id := range []table{sessionTable, ipv6Table} {
		marker[id] = &nftables.Table{Family: tables[id].family, Name: tables[id].name}
		nft(t, fmt.Sprintf("add chain %s %s marker\n", map[table]string{sessionTable: "inet", ipv6Table: "ip6"}[id], tables[id].name))
	}
	f.healthy(t)
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range marker {
		if _, err := c.ListChain(tb, "marker"); err != nil {
			t.Errorf("%s was written again: %v", tb.Name, err)
		}
	}
}

func TestNetlinkASessionWithoutItsIPv6FilterIsLost(t *testing.T) {
	f := newVisitor(t, plan.AllowIPv6)
	f.healthy(t)
	sendRA(t, f.homeLAN, 1800)
	waitFor(t, "the home LAN router", func() bool { router, err := f.s.lanRouter6(f.vx); return err == nil && router == f.homeRouter })
	if err := f.s.spec.Journal.Close(); err != nil {
		t.Fatal(err)
	}
	if h := f.s.Health(t.Context()); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "IPv6") {
		t.Fatalf("%s %q with local IPv6 open beside the home LAN's", h.State, h.Reason)
	}
}

func TestNetlinkFullModeDropsWhatAVisitedRouteDivertsUntilItIsRemoved(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	f.healthy(t)
	probe := flow{"udp", 0, netip.AddrPortFrom(publicHost, 4000)}
	add := func(r netlink.Route) { t.Helper(); f.addRoute(t, f.phys, r) }
	visited := []string{"198.51.100.0/24", "64.0.0.0/2", "198.51.100.7/32"}
	for _, d := range visited {
		add(netlink.Route{Dst: prefixNet(netip.MustParsePrefix(d)), Gw: visitedRouter.AsSlice()})
	}
	if rs, err := f.h.RouteGet(publicHost.AsSlice()); err != nil || rs[0].LinkIndex != f.phys.Attrs().Index {
		t.Fatalf("setup: %v %v", rs, err)
	}
	f.wantFlows(t, false, probe)
	f.healthy(t)
	if !f.leavesAt(t, f.homeLAN, "udp", 0, probe.dst) {
		t.Error("the diverted traffic does not use the tunnel")
	}
	f.wantFlows(t, true, flow{"udp", 0, f.s.p.Endpoint}, flow{"udp", 0, netip.AddrPortFrom(visitedRouter, 4000)})

	again := netlink.Route{Dst: prefixNet(netip.MustParsePrefix(visited[0])), Gw: visitedRouter.AsSlice()}
	for range 6 {
		_ = f.h.RouteAdd(&netlink.Route{Dst: again.Dst, Gw: again.Gw, LinkIndex: f.phys.Attrs().Index})
		f.healthy(t)
	}
	if !f.hasRoute(t, visited[0]) {
		t.Error("still removing a route that keeps coming back")
	}
	f.wantFlows(t, false, flow{"udp", 0, netip.MustParseAddrPort("198.51.100.8:4000")})

	f.undoAll(t)
	for _, d := range visited {
		if !f.hasRoute(t, d) {
			t.Errorf("%s was not restored", d)
		}
	}
}

func (f *fullIPv6Host) hasRoute(t *testing.T, dst string) bool {
	t.Helper()
	p := netip.MustParsePrefix(dst)
	rs, err := f.h.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Dst: prefixNet(p), LinkIndex: f.phys.Attrs().Index}, netlink.RT_FILTER_DST|netlink.RT_FILTER_OIF)
	if err != nil {
		t.Fatal(err)
	}
	return len(rs) > 0
}

func TestNetlinkFullModeKeepsTheOnlyRouteToTheBridge(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	if err := f.h.RouteDel(&netlink.Route{Gw: visitedRouter.AsSlice(), Priority: 100, LinkIndex: f.phys.Attrs().Index}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"203.0.0.0/8", "64.0.0.0/2"} {
		f.addRoute(t, f.phys, netlink.Route{Dst: prefixNet(netip.MustParsePrefix(d).Masked()), Gw: visitedRouter.AsSlice()})
	}
	f.healthy(t)
	if !f.hasRoute(t, "203.0.0.0/8") || f.hasRoute(t, "64.0.0.0/2") {
		t.Error("want only the route to the Bridge kept")
	}
	f.wantFlows(t, true, flow{"udp", 0, f.s.p.Endpoint})
	f.wantFlows(t, false, flow{"udp", 0, netip.MustParseAddrPort("203.0.113.10:4000")})
}

func TestNetlinkFullModeRemovesAWideRouteOverTheRouterAndTheBridge(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	wide := []string{"0.0.0.0/2", "192.0.0.0/2"}
	for _, d := range wide {
		f.addRoute(t, f.phys, netlink.Route{Dst: prefixNet(netip.MustParsePrefix(d)), Scope: netlink.SCOPE_LINK})
	}
	f.healthy(t)
	for _, d := range wide {
		if f.hasRoute(t, d) {
			t.Errorf("%s kept", d)
		}
	}
	f.wantFlows(t, true, flow{"udp", 0, f.s.p.Endpoint}, flow{"udp", 0, netip.AddrPortFrom(visitedRouter, 4000)})
	if !f.leavesAt(t, f.homeLAN, "udp", 0, netip.MustParseAddrPort("198.51.100.8:4000")) {
		t.Error("the diverted traffic does not use the tunnel")
	}
}

func TestNetlinkFullModeOpensLocalSubnetsOnlyWhenPrivateAndNotHome(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	for _, a := range []string{"203.0.113.2/24", "192.168.160.77/25"} {
		addr, _ := netlink.ParseAddr(a)
		if err := f.h.AddrAdd(f.phys, addr); err != nil {
			t.Fatal(err)
		}
	}
	public := netip.MustParseAddr("203.0.113.1")
	f.neighbour(t, f.phys, public, f.attacker)
	f.healthy(t)
	f.wantFlows(t, false, flow{"udp", 0, netip.AddrPortFrom(public, 4000)}, flow{"udp", 0, netip.AddrPortFrom(homeHost, 4000)})
}

func TestNetlinkFullModeLeavesNamesOpenWithoutAHomeDNSServer(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	f.s.localDNS = true
	f.s.lease.DNS = nil
	other := netip.MustParseAddr("10.20.0.9")
	f.neighbour(t, f.phys, other, f.attacker)
	f.healthy(t)
	at := netip.AddrPortFrom
	f.wantFlows(t, true, flow{"udp", 0, at(visitedRouter, 53)}, flow{"tcp", 0, at(visitedRouter, 53)})
	f.wantFlows(t, false, flow{"udp", 0, at(visitedRouter, 5355)}, flow{"udp", 0, at(other, 53)}, flow{"tcp", 0, at(other, 53)})

	if err := os.WriteFile(f.s.b.ResolvConf, []byte("nameserver "+other.String()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.healthy(t)
	f.wantFlows(t, true, flow{"udp", 0, at(other, 53)})
	f.wantFlows(t, false, flow{"udp", 0, at(visitedRouter, 53)})

	f.s.lease.DNS = []netip.Addr{netip.MustParseAddr("192.168.160.1")}
	f.healthy(t)
	f.wantFlows(t, false, flow{"udp", 0, netip.AddrPortFrom(visitedRouter, 53)})
}

func TestNetlinkFullModeAllowsLocalIPv6ButNotItsNames(t *testing.T) {
	f := newVisitor(t, plan.AllowIPv6)
	f.addRoute(t, f.phys, netlink.Route{Dst: hostNet(outside.AsSlice())})
	f.healthy(t)
	f.wantFlows(t, true, flow{"udp", 0, netip.AddrPortFrom(outside, 4000)})
	f.wantFlows(t, false, flow{"udp", 0, netip.AddrPortFrom(outside, 53)})
}

// Containers and virtual machines sit behind bridges of the host's own; a bridge with a physical member is not one.
func TestNetlinkFullModeLeavesOtherVPNsAndContainerBridgesOpen(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	host := netip.MustParseAddr("172.17.0.2")
	peer := netip.MustParseAddr("172.18.0.2")
	add := func(l netlink.Link, addr string) netlink.Link {
		t.Helper()
		if err := f.h.LinkAdd(l); err != nil {
			t.Fatal(err)
		}
		got, err := f.h.LinkByName(l.Attrs().Name)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := netlink.ParseAddr(addr)
		if err := f.h.AddrAdd(got, a); err != nil {
			t.Fatal(err)
		}
		if err := f.h.LinkSetUp(got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	docker := add(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "docker0"}}, "172.17.0.1/16")
	bridged := add(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}, "172.18.0.1/16")
	vpn := add(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: "wg0"}, LinkType: "wireguard"}, "10.99.0.2/24")
	inside, container := f.veth(t, "veth0", "ceth0")
	if err := f.h.LinkSetMaster(inside, docker); err != nil {
		t.Fatal(err)
	}
	uplink := add(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth1"}}, "10.77.0.2/24")
	if err := f.h.LinkSetMaster(uplink, bridged); err != nil {
		t.Fatal(err)
	}
	f.neighbour(t, docker, host, container)
	f.neighbour(t, bridged, peer, uplink)
	corporate := "10.200.0.0/16"
	f.addRoute(t, vpn, netlink.Route{Dst: prefixNet(netip.MustParsePrefix(corporate)), Scope: netlink.SCOPE_LINK})
	f.healthy(t)
	if !f.leavesAt(t, container, "udp", 0, netip.AddrPortFrom(host, 53)) {
		t.Error("a container's DNS server is blocked")
	}
	if f.leavesAt(t, bridged, "udp", 0, netip.AddrPortFrom(peer, 53)) {
		t.Error("a lookup left by a bridge to the physical network")
	}
	rs, err := f.h.RouteGet(net.ParseIP("10.200.1.1"))
	if err != nil || rs[0].LinkIndex != vpn.Attrs().Index {
		t.Errorf("another VPN lost its route: %v %v", rs, err)
	}
	c, err := net.Dial("udp", "10.200.1.1:4000")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// WireGuard itself refuses a packet for no peer; one the filter drops never gets there.
	if _, err := c.Write([]byte("x")); !errors.Is(err, unix.ENOKEY) {
		t.Errorf("traffic into another VPN: %v", err)
	}
}

func TestNetlinkReleaseRemovesASessionFilterACrashLeft(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	f.healthy(t)
	lookup := flow{"udp", 0, netip.AddrPortFrom(visitedRouter, 53)}
	if err := f.s.b.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.wantFlows(t, false, lookup)
	if err := (&Backend{}).Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.wantFlows(t, true, lookup)
}

func TestNetlinkReleaseLeavesNoTableOfOurs(t *testing.T) {
	netnsHandle(t)
	for id := range tables {
		if err := replaceTable(table(id), nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := (&Backend{}).Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	left, err := c.ListTables()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range left {
		t.Errorf("left %s", l.Name)
	}
}

func TestNetlinkSubnetModeFiltersNothing(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	f.s.spec.Mode = plan.Subnet
	f.addRoute(t, f.phys, netlink.Route{Dst: prefixNet(netip.MustParsePrefix("198.51.100.0/24")), Gw: visitedRouter.AsSlice()})
	f.healthy(t)
	f.wantFlows(t, true, flow{"udp", 0, netip.AddrPortFrom(visitedRouter, 53)}, flow{"udp", 0, netip.AddrPortFrom(publicHost, 4000)})
}

func TestNetlinkFullModeWithLocalLANAccessOffReachesNothingOnTheVisitedNetwork(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	at := netip.AddrPortFrom
	linkLocal4 := netip.MustParseAddr("169.254.7.7")
	f.addRoute(t, f.phys, netlink.Route{Dst: prefixNet(netip.MustParsePrefix("169.254.0.0/16")), Scope: netlink.SCOPE_LINK})
	f.neighbour(t, f.phys, linkLocal4, f.attacker)
	replyToVisited := flow{"udp", 22, at(visitedRouter, 50000)}
	local := []flow{
		{"udp", 0, at(visitedRouter, 4000)}, {"tcp", 0, at(visitedRouter, 80)}, {"tcp", 0, at(visitedRouter, 9100)},
		{"udp", 0, at(linkLocal4, 4000)}, {"udp", 0, at(neighbourLL.WithZone("phys0"), 4000)}, {"udp", 0, at(multicastDNS, 4000)},
		replyToVisited,
	}
	f.neighbour(t, f.vx, homeHost, f.homeLAN)
	needed := []flow{{"udp", 68, at(visitedRouter, 67)}, {"udp", 0, f.s.p.Endpoint}}
	f.healthy(t)
	f.wantFlows(t, true, local[0], local[3], local[4])

	f.s.spec.BlockLocalLAN = true
	f.healthy(t)
	f.wantFlows(t, false, local...)
	f.wantFlows(t, true, needed...)
	if !f.leavesAt(t, f.homeLAN, "udp", 0, at(homeHost, 4000)) {
		t.Error("the home LAN is unreachable through the tunnel")
	}

	moved := netip.MustParseAddr("10.44.0.1")
	a, _ := netlink.ParseAddr("10.44.0.5/24")
	if err := f.h.AddrAdd(f.phys, a); err != nil {
		t.Fatal(err)
	}
	f.neighbour(t, f.phys, moved, f.attacker)
	f.wantFlows(t, false, flow{"udp", 0, at(moved, 4000)})
	f.healthy(t)
	f.wantFlows(t, false, flow{"udp", 0, at(moved, 4000)})

	f.undoAll(t)
	f.wantFlows(t, true, local[0], local[4], flow{"udp", 0, at(moved, 4000)})
}

func TestNetlinkLocalLANAccessOffKeepsAllowedIPv6InternetOnly(t *testing.T) {
	f := newVisitor(t, plan.AllowIPv6)
	at := netip.AddrPortFrom
	onLink := netip.MustParseAddr("2001:db8:1::9")
	f.neighbour(t, f.phys, onLink, f.attacker)
	f.addRoute(t, f.phys, netlink.Route{Dst: hostNet(outside.AsSlice())})
	f.s.spec.BlockLocalLAN = true
	f.healthy(t)
	f.wantFlows(t, true, flow{"udp", 0, at(outside, 4000)})
	f.wantFlows(t, false, flow{"udp", 0, at(onLink, 4000)}, flow{"udp", 0, at(neighbourLL.WithZone("phys0"), 4000)})
}

func TestNetlinkABridgePinKeepsOneJournalEntry(t *testing.T) {
	f := newVisitor(t, plan.BlockIPv6)
	pin := func(gw string) error {
		return f.s.installPin(netlink.Route{LinkIndex: f.phys.Attrs().Index, Gw: netip.MustParseAddr(gw).AsSlice()})
	}
	want := func(gw string) {
		t.Helper()
		ops := journalledRoutes(f.s, netip.PrefixFrom(f.s.endpoint, 32))
		if len(ops) != 1 || ops[0].Args["gw"] != gw {
			t.Fatalf("journalled %+v, want only the pin by %s", ops, gw)
		}
	}
	for _, gw := range []string{"10.20.0.77", "10.20.0.78"} {
		if err := pin(gw); err != nil {
			t.Fatal(err)
		}
		want(gw)
	}
	if err := pin("198.18.0.1"); err == nil {
		t.Fatal("pinned by a gateway that cannot be reached")
	}
	want("10.20.0.78")
}
