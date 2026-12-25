//go:build linux

package linux

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// defaultMetric6 is what Linux gives an IPv6 route added without a metric.
const defaultMetric6 = 1024

// hop is where a route goes.
type hop struct {
	dev string
	gw  netip.Addr
}

func isOurs(dev string) bool { return dev == WGInterface || dev == VXLANInterface }

// localRouter is the IPv4 router of the physical network, or invalid.
func localRouter(table []plan.SystemRoute) (router netip.Addr, dev string) {
	best := -1
	for _, r := range table {
		if r.Dest.Bits() == 0 && r.Gateway.Is4() && !isOurs(r.Interface) && (best < 0 || r.Metric < best) {
			router, dev, best = r.Gateway, r.Interface, r.Metric
		}
	}
	return router, dev
}

// claimHome sends home the home LAN addresses that the local network uses too. The local network's own route stays, for
// DHCP clients and the Bridge's route, which name the interface. Undo needs nothing: ours go with the tunnel interface.
func (s *session) claimHome(lease dhcp.Lease) error {
	rs, err := s.ipv4Routes()
	if err != nil {
		return err
	}
	table, _ := s.systemRoutes(rs)
	vx, err := s.nl.LinkByName(VXLANInterface)
	if err != nil {
		return err
	}
	router, dev := localRouter(table)
	claims := plan.HomeHalves(lease.Subnet, VXLANInterface, table)
	if s.spec.Mode == plan.Full && lease.Subnet.Contains(router) && router != s.endpoint {
		claims = append(claims, netip.PrefixFrom(router, 32))
	}
	s.claimed = nil
	for _, p := range claims {
		// Appending never replaces a route of the local network's.
		err := s.nl.RouteAppend(&netlink.Route{Dst: prefixNet(p), LinkIndex: vx.Attrs().Index, Scope: netlink.SCOPE_LINK, Src: lease.Address.AsSlice()})
		if err != nil && !errors.Is(err, syscall.EEXIST) {
			return fmt.Errorf("route %s home: %w", p, err)
		}
		s.claimed = append(s.claimed, plan.Route{Dest: p, Via: plan.NextHop{Interface: VXLANInterface}})
	}
	return s.keepLocalRouter(lease.Subnet, table, router, dev)
}

// keepLocalRouter leaves the local router's address with it in Subnet mode, though it is a home LAN address.
func (s *session) keepLocalRouter(home netip.Prefix, table []plan.SystemRoute, router netip.Addr, dev string) error {
	var want routeOp
	if s.spec.Mode != plan.Full && home.Contains(router) && router != s.endpoint {
		want = routeOp{dst: netip.PrefixFrom(router, 32), dev: dev, scope: int(netlink.SCOPE_LINK)}
	}
	if s.router.id != 0 && s.router.op != want {
		if err := undoRoute(s.router.op, false); err != nil {
			return fmt.Errorf("remove the route to the last local router: %w", err)
		}
		if err := s.spec.Journal.Complete(s.router.id); err != nil {
			return err
		}
		s.router.op, s.router.id = routeOp{}, 0
	}
	if want.dev == "" || slices.ContainsFunc(table, func(r plan.SystemRoute) bool { return r.Dest == want.dst && r.Interface == want.dev }) {
		return nil
	}
	l, err := s.nl.LinkByName(want.dev)
	if err != nil {
		return err
	}
	if s.router.id == 0 {
		id, err := s.spec.Journal.Record(journal.Op{Kind: string(opRoute), Network: s.spec.Network, Args: want.args()})
		if err != nil {
			return err
		}
		s.router.op, s.router.id = want, id
	}
	err = s.nl.RouteAppend(&netlink.Route{Dst: prefixNet(want.dst), LinkIndex: l.Attrs().Index, Scope: netlink.SCOPE_LINK})
	if err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("route to the local router: %w", err)
	}
	return nil
}

// makeWay removes the route to dst that one of ours is about to replace, so that undo can restore it.
func (s *session) makeWay(dst netip.Prefix) error {
	family, metric := netlink.FAMILY_V4, 0
	if dst.Addr().Is6() {
		family, metric = netlink.FAMILY_V6, defaultMetric6
	}
	rs, err := dump(func() ([]netlink.Route, error) {
		return s.nl.RouteListFiltered(family, &netlink.Route{Dst: prefixNet(dst)}, netlink.RT_FILTER_DST)
	})
	if err != nil {
		return fmt.Errorf("read the routes to %s: %w", dst, err)
	}
	for _, r := range rs {
		if r.Table != unix.RT_TABLE_MAIN || r.Priority != metric || (r.Type != 0 && r.Type != unix.RTN_UNICAST) {
			continue
		}
		l, err := s.nl.LinkByIndex(r.LinkIndex)
		if err != nil {
			continue
		}
		op, err := routeOpOf(r, l.Attrs().Name)
		if err != nil || isOurs(op.dev) || s.pins[hop{op.dev, op.gw}] {
			continue
		}
		if err := s.shadowRoute(r, op); err != nil {
			return fmt.Errorf("replace the local route to %s: %w", dst, err)
		}
	}
	return nil
}
