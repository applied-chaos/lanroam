//go:build linux

package linux

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// followRouterAdverts leaves addresses to raWatcher, as the kernel would route any range a home host advertises. The
// kernel still solicits routers and, in Full mode only, takes one as a default gateway.
func (s *session) followRouterAdverts(vx netlink.Link) {
	if !kernelHasIPv6() {
		return
	}
	defrtr := "0"
	if s.spec.Mode == plan.Full {
		defrtr = "1"
	}
	for _, c := range []struct{ name, value string }{
		{"accept_ra_pinfo", "0"}, {"accept_ra_rt_info_max_plen", "0"}, {"accept_ra_defrtr", defrtr}, {"accept_ra", "2"},
	} {
		err := os.WriteFile("/proc/sys/net/ipv6/conf/"+VXLANInterface+"/"+c.name, []byte(c.value), 0o644)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("cannot limit IPv6 router advertisements", "setting", c.name, "err", err)
		}
	}
	ra, err := watchRouterAdverts(s.nl, vx)
	if err != nil {
		slog.Warn("cannot read IPv6 router advertisements; the home LAN's IPv6 is unavailable", "err", err)
		return
	}
	s.ra = ra
}

// routeIPv6 fails only when a filter that is needed is not in place.
func (s *session) routeIPv6() error {
	if s.spec.Mode != plan.Full {
		return nil
	}
	vx, err := s.nl.LinkByName(VXLANInterface)
	if err != nil {
		return fmt.Errorf("find %s: %w", VXLANInterface, err)
	}
	ops := &netlinkIPv6Ops{s: s, vx: vx}
	var filter, rest error
	if router, err := s.lanRouter6(vx); err != nil {
		slog.Warn("cannot tell whether the home LAN has IPv6; leaving IPv6 as it is", "err", err)
		filter, rest = s.v6.Hold(ops)
	} else {
		filter, rest = s.v6.Follow(ops, router)
	}
	if rest != nil {
		slog.Warn("cannot update IPv6 routes", "err", rest)
	}
	return filter
}

func (s *session) lanRouter6(vx netlink.Link) (netip.Addr, error) {
	rs, err := dump(func() ([]netlink.Route, error) { return s.nl.RouteList(vx, netlink.FAMILY_V6) })
	if err != nil {
		return netip.Addr{}, err
	}
	for _, r := range rs {
		if r.Gw != nil && isDefault(r.Dst) {
			if gw := netipAddr(r.Gw); gw.IsValid() {
				return gw, nil
			}
		}
	}
	return netip.Addr{}, nil
}

type netlinkIPv6Ops struct {
	s  *session
	vx netlink.Link
}

func (o *netlinkIPv6Ops) Complete(id uint64) error { return o.s.spec.Journal.Complete(id) }

func (o *netlinkIPv6Ops) ReplaceDefault(dst netip.Prefix, _, router netip.Addr) (uint64, error) {
	r := netlink.Route{Dst: prefixNet(dst), Gw: router.AsSlice(), LinkIndex: o.vx.Attrs().Index}
	ro, err := routeOpOf(r, VXLANInterface)
	if err != nil {
		return 0, err
	}
	id, err := o.s.spec.Journal.Record(journal.Op{Kind: string(opRoute), Network: o.s.spec.Network, Args: ro.args()})
	if err != nil {
		return 0, err
	}
	return id, o.s.nl.RouteReplace(&r)
}

func (o *netlinkIPv6Ops) DeleteDefault(dst netip.Prefix, router netip.Addr) error {
	r := netlink.Route{Dst: prefixNet(dst), Gw: router.AsSlice(), LinkIndex: o.vx.Attrs().Index}
	if err := o.s.nl.RouteDel(&r); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

func (o *netlinkIPv6Ops) AddBlock(dst netip.Prefix) (uint64, error) {
	id, err := o.s.spec.Journal.Record(journal.Op{Kind: string(opBlock6), Network: o.s.spec.Network, Args: map[string]string{"dst": dst.String()}})
	if err != nil {
		return 0, err
	}
	return id, o.s.nl.RouteReplace(&netlink.Route{Family: netlink.FAMILY_V6, Dst: prefixNet(dst), Type: unix.RTN_UNREACHABLE})
}

func (o *netlinkIPv6Ops) RemoveBlock(dst netip.Prefix) error {
	r := netlink.Route{Family: netlink.FAMILY_V6, Dst: prefixNet(dst), Type: unix.RTN_UNREACHABLE}
	if err := o.s.nl.RouteDel(&r); err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.EAFNOSUPPORT) && !errors.Is(err, syscall.EOPNOTSUPP) {
		return err
	}
	return nil
}

func (o *netlinkIPv6Ops) KeepFilter(id uint64) (uint64, error) {
	if !kernelHasIPv6() || (id != 0 && tableIntact(ipv6Table, o.s.filter6)) {
		return id, nil
	}
	if id == 0 {
		var err error
		if id, err = o.s.spec.Journal.Record(journal.Op{Kind: string(opFilter6), Network: o.s.spec.Network, Blocks: true}); err != nil {
			return 0, fmt.Errorf("block IPv6 outside the tunnel: %w", err)
		}
	}
	loaded, err := loadTable(ipv6Table, ipv6FilterRules(o.s.endpoint))
	if err != nil {
		return id, fmt.Errorf("block IPv6 outside the tunnel with nftables: %w", err)
	}
	o.s.filter6 = loaded
	return id, nil
}

func (o *netlinkIPv6Ops) RemoveFilter() error {
	if !kernelHasIPv6() {
		return nil
	}
	return removeIPv6Filter()
}

// routeSubnet6 sends the Subnet-mode IPv6 prefixes through the router the RAs name, following it when it changes
// and withdrawing them when its lifetime runs out, so they never point at a router that has gone.
func (s *session) routeSubnet6() {
	if s.ra == nil || len(s.v6Prefixes) == 0 {
		return
	}
	gw := s.ra.Router()
	if gw == s.subnetGW {
		return
	}
	vx, err := s.nl.LinkByName(VXLANInterface)
	if err != nil {
		return
	}
	for _, p := range s.v6Prefixes {
		if !gw.IsValid() {
			r := netlink.Route{Dst: prefixNet(p), Gw: s.subnetGW.AsSlice(), LinkIndex: vx.Attrs().Index}
			if err := s.nl.RouteDel(&r); err != nil && !errors.Is(err, syscall.ESRCH) {
				return
			}
			continue
		}
		r := netlink.Route{Dst: prefixNet(p), Gw: gw.AsSlice(), LinkIndex: vx.Attrs().Index}
		if s.recordRoute(opRoute, r, VXLANInterface) != nil || s.nl.RouteReplace(&r) != nil {
			return
		}
	}
	if !gw.IsValid() {
		slog.Info("IPv6 router expired; IPv6 routes pending", "router", s.subnetGW)
	}
	s.subnetGW = gw
}

// pendingRoutes are the Subnet-mode IPv6 prefixes waiting for a router.
func (s *session) pendingRoutes() []netip.Prefix {
	if s.subnetGW.IsValid() {
		return nil
	}
	return s.v6Prefixes
}

// globalIPv6 is the LAN-assigned IPv6 address, or "".
func (s *session) globalIPv6() string {
	vx, err := s.nl.LinkByName(VXLANInterface)
	if err != nil {
		return ""
	}
	as, err := s.nl.AddrList(vx, netlink.FAMILY_V6)
	if err != nil {
		return ""
	}
	for _, a := range as {
		if a.Scope == int(netlink.SCOPE_UNIVERSE) && a.Flags&0x01 == 0 { // not IFA_F_TEMPORARY
			return a.IP.String()
		}
	}
	return ""
}

func isDefault(dst *net.IPNet) bool {
	if dst == nil {
		return true
	}
	ones, _ := dst.Mask.Size()
	return ones == 0
}
