//go:build linux

package linux

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/dhcp"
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
func localRouter(table []plan.SystemRoute) (router netip.Addr) {
	best := -1
	for _, r := range table {
		if r.Dest.Bits() == 0 && r.Gateway.Is4() && !isOurs(r.Interface) && (best < 0 || r.Metric < best) {
			router, best = r.Gateway, r.Metric
		}
	}
	return router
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
	router := localRouter(table)
	claims := plan.HomeHalves(lease.Subnet, VXLANInterface, table)
	if lease.Subnet.Contains(router) && router != s.endpoint {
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
