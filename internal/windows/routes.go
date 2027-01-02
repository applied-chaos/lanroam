package windows

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// addRoute journals and adds r. A route that was there before us is used but never journalled, so never deleted.
func (s *session) addRoute(r Route) error {
	_, err := s.addRouteID(r)
	return err
}

func (s *session) addRouteID(r Route) (journalID uint64, err error) {
	table, err := s.b.System.Routes()
	if err != nil {
		return 0, err
	}
	if slices.ContainsFunc(table, r.same) {
		return 0, nil
	}
	id, err := s.spec.Journal.Record(journal.Op{Kind: string(opRoute), Network: s.spec.Network, Args: routeArgs(r)})
	if err != nil {
		return 0, err
	}
	if err := s.b.System.AddRoute(r); err != nil {
		return id, fmt.Errorf("route %s: %w", r.Dest, err)
	}
	return id, nil
}

// shadow removes routes that would pull home LAN traffic onto the physical network. Without a known physical path it
// only fails if there are any, as one may be how a new network reaches its gateway.
func (s *session) shadow(pathKnown bool) error {
	table, err := s.b.System.Routes()
	if err != nil {
		return fmt.Errorf("read the routing table: %w", err)
	}
	keep := []netip.Addr{s.endpoint}
	if s.path.Gateway.IsValid() {
		keep = append(keep, s.path.Gateway)
	}
	left := systemRoutes(table)
	for _, r := range plan.Shadow(s.lease.Subnet, s.adapter.GUID, keep, left) {
		if !pathKnown {
			return fmt.Errorf("%s competes with the home LAN, and the physical network has no route to the bridge", r.Dest)
		}
		if !s.contest.Removable(r, s.b.Now()) {
			return fmt.Errorf("another program keeps adding the route %s", r.Dest)
		}
		i := slices.IndexFunc(table, Route{Dest: r.Dest, Iface: r.Interface, Gateway: r.Gateway}.same)
		if err := s.shadowRoute(table[i]); err != nil {
			return fmt.Errorf("shadow %s: %w", r.Dest, err)
		}
		left = slices.DeleteFunc(left, func(l plan.SystemRoute) bool { return l == r })
	}
	for _, d := range plan.HomeHalves(s.lease.Subnet, s.adapter.GUID, left) {
		if err := s.addRoute(Route{Dest: d, Iface: s.adapter.GUID}); err != nil {
			return err
		}
	}
	return nil
}

// shadowRoute removes r, keeping one journal entry for it however often it comes back. The newest entry is the one
// kept, so undo still restores the routes r needs before r.
func (s *session) shadowRoute(r Route) error {
	j := s.spec.Journal
	id, err := j.Record(journal.Op{Kind: string(opShadow), Network: s.spec.Network, Args: routeArgs(r)})
	if err != nil {
		return err
	}
	if existed, err := s.b.System.DeleteRoute(r); err != nil {
		return err
	} else if !existed {
		return j.Complete(id)
	}
	old, again := s.shadowed[r]
	if s.shadowed == nil {
		s.shadowed = map[Route]uint64{}
	}
	s.shadowed[r] = id
	if again {
		return j.Complete(old)
	}
	return nil
}

func systemRoutes(table []Route) []plan.SystemRoute {
	out := make([]plan.SystemRoute, len(table))
	for i, r := range table {
		out[i] = plan.SystemRoute{Dest: r.Dest, Interface: r.Iface, Gateway: r.Gateway, Metric: r.Metric + r.IfaceMetric}
	}
	return out
}

func (s *session) physicalPath(table []Route) (Route, bool) {
	r, ok := plan.PhysicalPath(systemRoutes(table), s.endpoint, func(iface string) bool { return iface == s.adapter.GUID })
	return Route{Dest: netip.PrefixFrom(s.endpoint, s.endpoint.BitLen()), Iface: r.Interface, Gateway: r.Gateway}, ok
}

func (s *session) covered(ps []netip.Prefix) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(s.endpoint) })
}

// pin gives the endpoint its own route along the physical path, which the routes through the LAN would otherwise swallow.
func (s *session) pin() error {
	if s.pinned || s.endpoint.IsLoopback() {
		return nil
	}
	if err := s.addRoute(s.path); err != nil {
		return err
	}
	s.pinned = true
	return nil
}

// bind holds the WireGuard socket to the physical interface, so it cannot loop into the tunnel even with the pin gone.
func (s *session) bind() error {
	if s.endpoint.IsLoopback() {
		return nil
	}
	i, err := s.b.System.Index(s.path.Iface)
	if err != nil {
		return err
	}
	return s.plane.Rebind(i)
}

// repin follows the physical path when the underlay changes, and restores the pin when something removed it.
// It reports whether that path is known.
func (s *session) repin(table []Route) bool {
	path, ok := s.physicalPath(table)
	if !ok {
		return false
	}
	moved := !path.same(s.path)
	if moved {
		s.b.log().Info("route to bridge moved", "from", s.path.Gateway, "to", path.Gateway)
	}
	if s.pinned && (moved || !slices.ContainsFunc(table, path.same)) {
		if moved {
			if _, err := s.b.System.DeleteRoute(s.path); err != nil {
				s.b.log().Warn("cannot remove old route to bridge", "err", err)
			}
		}
		if err := s.addRoute(path); err != nil {
			s.b.log().Warn("cannot add route to bridge", "err", err)
			return false
		}
	}
	s.path = path
	if moved {
		if err := s.bind(); err != nil {
			s.b.log().Warn("cannot rebind WireGuard socket", "err", err)
		}
	}
	return true
}
