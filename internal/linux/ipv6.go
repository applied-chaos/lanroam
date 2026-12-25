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

// followRouterAdverts takes home IPv6 from the LAN's router advertisements. The kernel solicits them and, in Full mode
// only, takes the router as a default gateway. raWatcher adds the addresses, as the kernel would route any advertised range.
// A host without IPv6 has none of these files; the Network then simply has no IPv6.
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

func (s *session) routeIPv6() error {
	if s.spec.Mode != plan.Full {
		return nil
	}
	if s.v6 == nil {
		s.v6 = newFullIPv6(s.spec.Mode, s.spec.LocalIPv6)
	}
	vx, err := s.nl.LinkByName(VXLANInterface)
	if err != nil {
		return nil
	}
	return s.v6.sync(&netlinkIPv6Ops{s: s, vx: vx})
}

type netlinkIPv6Ops struct {
	s  *session
	vx netlink.Link
}

func (o *netlinkIPv6Ops) LANRouter() netip.Addr {
	rs, err := o.s.nl.RouteList(o.vx, netlink.FAMILY_V6)
	if err != nil {
		return netip.Addr{}
	}
	for _, r := range rs {
		if r.Gw != nil && isDefault(r.Dst) {
			if gw := netipAddr(r.Gw); gw.IsValid() {
				return gw
			}
		}
	}
	return netip.Addr{}
}

func (o *netlinkIPv6Ops) ReplaceDefault(dst netip.Prefix, router netip.Addr) (uint64, error) {
	r := netlink.Route{Dst: prefixNet(dst), Gw: router.AsSlice(), LinkIndex: o.vx.Attrs().Index}
	ro, err := routeOpOf(r, VXLANInterface)
	if err != nil {
		return 0, err
	}
	id, err := o.s.spec.Journal.Record(journal.Op{Kind: string(opRoute), Network: o.s.spec.Network, Args: ro.args()})
	if err != nil {
		return 0, err
	}
	if err := o.s.nl.RouteReplace(&r); err != nil {
		return 0, err
	}
	return id, nil
}

func (o *netlinkIPv6Ops) DeleteDefault(dst netip.Prefix, router netip.Addr, id uint64) error {
	r := netlink.Route{Dst: prefixNet(dst), Gw: router.AsSlice(), LinkIndex: o.vx.Attrs().Index}
	if err := o.s.nl.RouteDel(&r); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	if id != 0 {
		_ = o.s.spec.Journal.Complete(id)
	}
	return nil
}

func (o *netlinkIPv6Ops) AddBlock(dst netip.Prefix) (uint64, error) {
	id, err := o.s.spec.Journal.Record(journal.Op{Kind: string(opBlock6), Network: o.s.spec.Network, Args: map[string]string{"dst": dst.String()}})
	if err != nil {
		return 0, err
	}
	r := netlink.Route{Family: netlink.FAMILY_V6, Dst: prefixNet(dst), Type: unix.RTN_UNREACHABLE}
	if err := o.s.nl.RouteReplace(&r); err != nil {
		if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EOPNOTSUPP) {
			_ = o.s.spec.Journal.Complete(id)
		}
		slog.Warn("cannot block local IPv6 prefix", "dst", dst, "err", err)
		return 0, err
	}
	return id, nil
}

func (o *netlinkIPv6Ops) RemoveBlock(dst netip.Prefix, id uint64) error {
	r := netlink.Route{Family: netlink.FAMILY_V6, Dst: prefixNet(dst), Type: unix.RTN_UNREACHABLE}
	if err := o.s.nl.RouteDel(&r); err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.EAFNOSUPPORT) && !errors.Is(err, syscall.EOPNOTSUPP) {
		return err
	}
	if id != 0 {
		_ = o.s.spec.Journal.Complete(id)
	}
	return nil
}

func (o *netlinkIPv6Ops) KeepFilter(id filterJournalID) (filterJournalID, error) {
	if !kernelHasIPv6() || (id != filterNotRecorded && ipv6FilterHasAllRules(o.s.endpoint)) {
		return id, nil
	}
	if id == filterNotRecorded {
		recorded, err := o.s.spec.Journal.Record(journal.Op{Kind: string(opFilter6), Network: o.s.spec.Network})
		if err != nil {
			return filterNotRecorded, err
		}
		id = filterJournalID(recorded)
	}
	if err := applyIPv6Filter(o.s.endpoint); err != nil {
		return id, fmt.Errorf("block IPv6 outside the tunnel with nftables: %w", err)
	}
	return id, nil
}

func (o *netlinkIPv6Ops) RemoveFilter(id filterJournalID) error {
	if err := removeIPv6Filter(); err != nil {
		return err
	}
	return o.s.spec.Journal.Complete(uint64(id))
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
