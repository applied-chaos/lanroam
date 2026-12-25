package macos

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
)

var limitedBroadcast = netip.MustParseAddr("255.255.255.255")

// dropVisitedRoutes removes routes the visited network or another program added, so that their traffic uses the tunnel.
// The packet filter drops it until then.
func (s *session) dropVisitedRoutes(ctx context.Context, table []plan.SystemRoute) (changed bool) {
	if s.spec.Mode != plan.Full {
		return false
	}
	out, err := s.tool(ctx, cmdIfconfig, "-a")
	if err != nil {
		return false
	}
	ifs, gateway := parseInterfaces(out), PhysicalGateway(table)
	var found []plan.SystemRoute
	for _, r := range table {
		if !s.diverts(r, ifs, gateway) {
			continue
		}
		// Undo runs newest first, and a gateway may need an on-link route restored before its own.
		if r.Gateway.IsValid() {
			found = slices.Insert(found, 0, r)
		} else {
			found = append(found, r)
		}
	}
	for _, r := range found {
		if !s.visited.contest.Removable(r, time.Now()) {
			if !s.visited.warned {
				s.b.log().Warn("a local route keeps coming back; its traffic stays blocked", "dest", r.Dest, "iface", r.Interface)
			}
			s.visited.warned = true
			continue
		}
		if err := s.shadowRoute(ctx, r); err != nil {
			s.b.log().Warn("cannot remove a local route; its traffic stays blocked", "dest", r.Dest, "iface", r.Interface, "err", err)
			continue
		}
		s.b.log().Info("removed a local route that bypassed the tunnel", "dest", r.Dest, "iface", r.Interface)
		changed = true
	}
	return changed
}

func (s *session) diverts(r plan.SystemRoute, ifs []localInterface, gateway netip.Addr) bool {
	a := r.Dest.Addr()
	switch {
	case strings.HasPrefix(r.Interface, "feth"), r.Interface == "lo0", isVPN(r.Interface):
		return false
	case r.Dest.Bits() == 0, a.IsMulticast(), a.IsLinkLocalUnicast(), a == limitedBroadcast:
		return false
	case r.Dest.IsSingleIP() && a == s.cfg.Endpoint.Addr():
		return false
	case r.Gateway.IsValid():
		return true
	case r.Dest.Contains(gateway), r.Dest.Contains(s.cfg.Endpoint.Addr()):
		return false
	}
	onLink := func(p netip.Prefix) bool { return p.Bits() <= r.Dest.Bits() && p.Contains(a) }
	return !slices.ContainsFunc(ifs, func(i localInterface) bool { return i.name == r.Interface && slices.ContainsFunc(i.subnets, onLink) })
}
