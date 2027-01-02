package macos

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// sharedSubnet is how the local network overlaps the home LAN.
type sharedSubnet struct {
	lan []netip.Prefix // routes that win every home address from the local network
	// The rest is set only when the local router has a home address: then a route by that address could mean either router.
	iface  string
	router netip.Addr
	local  netip.Prefix
}

// routerStandIn is the home router's address on the tunnel interface alone, for when its own could mean the local router.
var (
	routerStandIn  = netip.MustParseAddr("169.254.77.1")
	standInNetwork = netip.MustParsePrefix("169.254.77.0/30")
)

func (a sharedSubnet) equal(b sharedSubnet) bool {
	return a.iface == b.iface && a.router == b.router && a.local == b.local && slices.Equal(a.lan, b.lan)
}

// findShared reports false when it cannot tell, as while the Mac is offline.
func (s *session) findShared(ctx context.Context, table []plan.SystemRoute) (sharedSubnet, bool) {
	lan := s.lease.Subnet
	i := slices.IndexFunc(table, isPhysicalDefault)
	out, err := s.tool(ctx, cmdIfconfig, "-a")
	if err != nil || i < 0 {
		return sharedSubnet{lan: []netip.Prefix{lan}}, false
	}
	var sh sharedSubnet
	taken := false
	for _, ifc := range parseInterfaces(out) {
		if strings.HasPrefix(ifc.name, "feth") || ifc.name == "lo0" || isVPN(ifc.name) {
			continue
		}
		for _, p := range ifc.subnets {
			if !p.Overlaps(lan) || p.Bits() > 30 {
				continue
			}
			taken = taken || p == lan
			if p.Bits() >= lan.Bits() {
				sh.lan = append(sh.lan, plan.Halves(p)...)
			}
			if ifc.name == table[i].Interface && p.Contains(table[i].Gateway) && lan.Contains(table[i].Gateway) {
				sh.iface, sh.router, sh.local = ifc.name, table[i].Gateway, p
			}
		}
	}
	if !taken {
		sh.lan = append(sh.lan, lan)
	}
	slices.SortFunc(sh.lan, func(a, b netip.Prefix) int {
		if a.Bits() != b.Bits() {
			return a.Bits() - b.Bits()
		}
		return a.Addr().Compare(b.Addr())
	})
	sh.lan = slices.Compact(sh.lan)
	return sh, true
}

// sameRouter: the home router and the local one have the same address.
func (s *session) sameRouter() bool { return s.shared.iface != "" && s.shared.router == s.lease.Router }

// planShared fits the plan to the local network. In Subnet mode the local router keeps its address, as the internet needs it.
func (s *session) planShared(ctx context.Context, p *plan.Plan) error {
	var lan []plan.Route
	for _, d := range s.shared.lan {
		lan = append(lan, plan.Route{Dest: d, Via: plan.NextHop{Interface: hostIface}})
	}
	p.Routes = append(lan, p.Routes[1:]...)
	if s.spec.Mode == plan.Full || !s.sameRouter() {
		return nil
	}
	if len(p.Routes) > len(lan) {
		if err := s.waitFor(ctx, 5, func() bool { s.routerMAC = s.homeRouterMAC(ctx); return s.routerMAC != "" }); err != nil {
			return errors.New("the home router has the same address as the local one, and does not answer")
		}
		if err := s.addRoute(ctx, plan.Route{Dest: standInNetwork, Via: plan.NextHop{Interface: hostIface}}); err != nil {
			return err
		}
		if _, err := s.tool(ctx, cmdArp, "-s", routerStandIn.String(), s.routerMAC); err != nil {
			return err
		}
	}
	offered := p.DNS != nil
	if p.DNS = s.reachableDNS(p.DNS); offered && p.DNS == nil {
		s.b.log().Warn("home names go to the local DNS server: the home one has the same address as the local router", "address", s.shared.router)
	}
	return nil
}

// reachableDNS is d without the home server whose address means the local router, or nil if that leaves none.
func (s *session) reachableDNS(d *plan.DNS) *plan.DNS {
	if d == nil || s.spec.Mode == plan.Full || !s.sameRouter() {
		return d
	}
	dns := *d
	dns.Servers = slices.DeleteFunc(slices.Clone(dns.Servers), func(a netip.Addr) bool { return a == s.shared.router })
	if len(dns.Servers) == 0 {
		return nil
	}
	return &dns
}

func (s *session) homeRouterMAC(ctx context.Context) string {
	_, _ = s.tool(ctx, cmdPing, "-c", "1", "-t", "1", "-b", hostIface, s.lease.Router.String())
	out, _ := s.tool(ctx, cmdArp, "-an", "-i", hostIface)
	for _, line := range strings.Split(out, "\n") {
		if c := strings.Fields(line); len(c) > 3 && c[1] == "("+s.lease.Router.String()+")" && strings.Contains(c[3], ":") {
			return c[3]
		}
	}
	return ""
}

// holdLocalRouter keeps the Bridge and DHCP on the local router once its address belongs to the home LAN.
func (s *session) holdLocalRouter(ctx context.Context) error {
	sh := s.shared
	if sh.iface == "" {
		return nil
	}
	if s.spec.Mode == plan.Full {
		for _, r := range []plan.Route{
			{Dest: sh.local, Via: plan.NextHop{Interface: sh.iface}},
			{Dest: netip.MustParsePrefix("0.0.0.0/0"), Via: plan.NextHop{Gateway: sh.router}},
		} {
			if err := s.addScopedRoute(ctx, r, sh.iface); err != nil {
				return err
			}
		}
	}
	if s.cfg.Endpoint.Addr().Is6() {
		return nil
	}
	return s.plane.Bind(sh.iface)
}

// takeRouterAddress gives the local router's address to the home LAN. macOS puts its own route back, for example when it
// renews its lease, and then moves every route by that address to the local network.
func (s *session) takeRouterAddress(ctx context.Context, table []plan.SystemRoute) (changed bool) {
	if s.spec.Mode != plan.Full || s.shared.iface == "" {
		return false
	}
	for _, r := range table {
		if !r.Dest.IsSingleIP() || r.Dest.Addr() != s.shared.router || r.Interface == hostIface || r.Gateway.IsValid() {
			continue
		}
		if !s.visited.contest.Removable(r, time.Now()) {
			return changed // our routes are now off the tunnel, which loses the session
		}
		if err := s.shadowRoute(ctx, r); err != nil {
			s.b.log().Warn("cannot take the local router's address for the home LAN", "address", s.shared.router, "err", err)
			return changed
		}
		changed = true
	}
	for _, ours := range s.routes {
		if !ours.Via.Gateway.IsValid() || !slices.ContainsFunc(table, func(t plan.SystemRoute) bool {
			return t.Dest == ours.Dest && t.Gateway == ours.Via.Gateway && t.Interface != hostIface
		}) {
			continue
		}
		_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-net", ours.Dest.String(), ours.Via.Gateway.String())
		if err := s.addRoute(ctx, ours); err != nil {
			s.b.log().Warn("cannot put a route back in the tunnel", "dest", ours.Dest, "err", err)
		}
		changed = true
	}
	return changed
}

// sharedChanged: the set-up for the last local network no longer fits this one.
func (s *session) sharedChanged(ctx context.Context, table []plan.SystemRoute) bool {
	if now, ok := s.findShared(ctx, table); ok && !now.equal(s.shared) {
		return true
	}
	if s.routerMAC == "" {
		return false
	}
	mac := s.homeRouterMAC(ctx)
	return mac != "" && mac != s.routerMAC
}
