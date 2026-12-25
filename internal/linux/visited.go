//go:build linux

package linux

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/plan"
)

var limitedBroadcast = netip.MustParseAddr("255.255.255.255")

// dump retries a kernel listing that changed while it was read.
func dump[T any](list func() ([]T, error)) ([]T, error) {
	out, err := list()
	for i := 0; i < 2 && errors.Is(err, netlink.ErrDumpInterrupted); i++ {
		out, err = list()
	}
	return out, err
}

func (s *session) ipv4Routes() ([]netlink.Route, error) {
	rs, err := dump(func() ([]netlink.Route, error) { return s.nl.RouteList(nil, netlink.FAMILY_V4) })
	if err != nil {
		return nil, fmt.Errorf("read the routing table: %w", err)
	}
	return rs, nil
}

// stayInTunnel blocks what would leave outside the tunnel in Full mode, then removes the routes that sent it there.
func (s *session) stayInTunnel(home netip.Prefix) error {
	if s.spec.Mode != plan.Full {
		return nil
	}
	links, err := s.localLinks()
	if err != nil {
		return err
	}
	if err := s.keepFilter(links, home); err != nil {
		return err
	}
	if err := s.dropVisitedRoutes(links); err != nil {
		slog.Warn("cannot remove local routes; their traffic stays blocked", "err", err)
	}
	return nil
}

type visitedRoute struct {
	r  netlink.Route
	op routeOp
}

func (s *session) dropVisitedRoutes(links map[int]localLink) error {
	rs, err := s.ipv4Routes()
	if err != nil {
		return err
	}
	var found []visitedRoute
	bridgeReachable := false
	for _, r := range rs {
		l, ok := links[r.LinkIndex]
		if !ok || l.role != linkOutside || r.Table != unix.RT_TABLE_MAIN || (r.Type != 0 && r.Type != unix.RTN_UNICAST) {
			continue
		}
		if isDefault(r.Dst) {
			bridgeReachable = true
			continue
		}
		op, err := routeOpOf(r, l.name)
		if err != nil {
			continue
		}
		if s.diverts(op, l) {
			found = append(found, visitedRoute{r, op})
		} else if op.dst.Contains(s.endpoint) && !op.dst.IsSingleIP() {
			bridgeReachable = true
		}
	}
	// Undo runs newest first, and a gateway may need an on-link route restored before its own.
	slices.SortStableFunc(found, func(a, b visitedRoute) int {
		switch {
		case a.op.gw.IsValid() == b.op.gw.IsValid():
			return 0
		case a.op.gw.IsValid():
			return -1
		}
		return 1
	})
	if !bridgeReachable {
		found = s.keepRouteToBridge(found)
	}
	var errs []error
	for _, v := range found {
		sr := plan.SystemRoute{Dest: v.op.dst, Interface: v.op.dev, Gateway: v.op.gw, Metric: v.op.metric}
		if !s.visited.contest.Removable(sr, time.Now()) {
			if !s.visited.warned {
				slog.Warn("a local route keeps coming back; its traffic stays blocked", "dest", v.op.dst, "iface", v.op.dev)
			}
			s.visited.warned = true
			continue
		}
		if err := s.shadowRoute(v.r, v.op); err != nil {
			errs = append(errs, fmt.Errorf("%s on %s: %w", v.op.dst, v.op.dev, err))
			continue
		}
		slog.Info("removed a local route that bypassed the tunnel", "dest", v.op.dst, "iface", v.op.dev)
	}
	return errors.Join(errs...)
}

func (s *session) diverts(r routeOp, l localLink) bool {
	a := r.dst.Addr()
	switch {
	case r.protocol == unix.RTPROT_KERNEL, a.IsMulticast(), a.IsLinkLocalUnicast(), a == limitedBroadcast:
		return false
	case r.dst.IsSingleIP() && a == s.endpoint:
		return false
	case r.gw.IsValid():
		return true
	case r.dst.Contains(s.physGW), r.dst.Contains(s.endpoint):
		return false
	}
	return !slices.ContainsFunc(l.subnets, func(p netip.Prefix) bool { return p.Bits() <= r.dst.Bits() && p.Contains(a) })
}

// keepRouteToBridge leaves out of found the route the Bridge is reached by, for a network that gives no default route.
func (s *session) keepRouteToBridge(found []visitedRoute) []visitedRoute {
	best := -1
	for i, v := range found {
		if !v.op.dst.Contains(s.endpoint) {
			continue
		}
		if best < 0 || v.op.dst.Bits() > found[best].op.dst.Bits() ||
			(v.op.dst.Bits() == found[best].op.dst.Bits() && v.op.metric < found[best].op.metric) {
			best = i
		}
	}
	if best < 0 {
		return found
	}
	return slices.Delete(found, best, best+1)
}
