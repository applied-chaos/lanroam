package macos

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// dropHomeRoutes removes routes the home LAN asked for but the user did not. macOS configures the tunnel interface
// itself and cannot be told to ignore them. They go with the interface, so there is nothing to journal.
func (s *session) dropHomeRoutes(ctx context.Context, table []plan.SystemRoute) {
	out, _ := s.tool(ctx, cmdNetstat, "-rn", "-f", "inet6")
	for _, r := range slices.Concat(table, ParseRoutes6(out)) {
		if !s.unrequested(r) {
			continue
		}
		if !s.contest.Removable(r, time.Now()) {
			if !s.contested {
				s.b.log().Warn("the home LAN's route keeps coming back; leaving it", "dest", r.Dest)
			}
			s.contested = true
			continue
		}
		h := hop{gateway: r.Gateway, iface: r.Interface}
		dest := target(r.Dest, r.Host)
		if r.Dest.Addr().Is6() {
			dest = []string{"-inet6", r.Dest.String()}
		}
		if out, err := s.tool(ctx, cmdRoute, slices.Concat([]string{"-n", "delete"}, dest, h.args())...); err != nil && !strings.Contains(out, "not in table") {
			s.b.log().Warn("cannot remove the home LAN's route", "dest", r.Dest, "err", err)
			continue
		}
		s.b.log().Info("removed a route the home LAN added", "dest", r.Dest)
	}
}

func (s *session) unrequested(r plan.SystemRoute) bool {
	// macOS moves the default itself: it only reaches the tunnel while no other network has one.
	if r.Interface != hostIface || r.Dest.Bits() == 0 {
		return false
	}
	if r.Dest.IsSingleIP() && r.Dest.Addr() == s.cfg.Endpoint.Addr() {
		return true
	}
	if s.spec.Mode == plan.Full {
		return false
	}
	a, lan := r.Dest.Addr(), s.lease.Subnet
	switch {
	case a.IsMulticast(), a.IsLinkLocalUnicast(), a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return false
	case lan.Contains(a) && r.Dest.Bits() >= lan.Bits():
		return false
	case a.Is6():
		onLink := !r.Gateway.IsValid() && r.Dest.Bits() >= 64
		return !onLink && !slices.Contains(s.v6.prefixes, r.Dest)
	}
	return !slices.ContainsFunc(s.routes, func(ours plan.Route) bool { return ours.Dest == r.Dest && ours.Via.Gateway == r.Gateway })
}

// pinInSubnetMode keeps the Bridge on the physical network whatever the home LAN announces. On the local network it
// already has a closer route than any of those.
func (s *session) pinInSubnetMode(p *plan.Plan, table []plan.SystemRoute, gateway netip.Addr) {
	ep := s.cfg.Endpoint.Addr()
	if s.spec.Mode == plan.Full || len(p.Pins) > 0 || !ep.Is4() || !gateway.IsValid() || onLink(table, ep) {
		return
	}
	p.Pins = []plan.Route{{Dest: netip.PrefixFrom(ep, 32), Via: plan.NextHop{Gateway: gateway}}}
}

func onLink(table []plan.SystemRoute, a netip.Addr) bool {
	return slices.ContainsFunc(table, func(r plan.SystemRoute) bool {
		return !strings.HasPrefix(r.Interface, "feth") && !r.Gateway.IsValid() && r.Dest.Contains(a)
	})
}
