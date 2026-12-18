//go:build linux

package linux

import (
	"net"
	"os"

	"github.com/vishvananda/netlink"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// acceptRouterAdverts lets the LAN's router advertisements configure lanroam-vx (SLAAC and the on-link prefix).
// Only Full mode takes the router as a default gateway, so Subnet mode leaves the host's IPv6 default alone.
// A host without IPv6 has no such file; the Network then simply has no IPv6.
func (s *session) acceptRouterAdverts() {
	conf := "/proc/sys/net/ipv6/conf/" + VXLANInterface + "/"
	defrtr := "0"
	if s.spec.Mode == plan.Full {
		defrtr = "1"
	}
	_ = os.WriteFile(conf+"accept_ra", []byte("2"), 0o644)
	_ = os.WriteFile(conf+"accept_ra_defrtr", []byte(defrtr), 0o644)
}

// routeIPv6 sends IPv6 through the LAN router in Full mode as two /1 routes, which beat any physical default
// without replacing it. The router is learned from its RA, so this repeats until one arrives and when it changes.
func (s *session) routeIPv6() {
	if s.spec.Mode != plan.Full {
		return
	}
	vx, err := s.nl.LinkByName(VXLANInterface)
	if err != nil {
		return
	}
	rs, err := s.nl.RouteList(vx, netlink.FAMILY_V6)
	if err != nil {
		return
	}
	var router net.IP
	for _, r := range rs {
		if r.Gw != nil && isDefault(r.Dst) {
			router = r.Gw
			break
		}
	}
	if gw := netipAddr(router); !gw.IsValid() || gw == s.v6Router {
		return
	}
	for _, d := range plan.IPv6Default {
		_, dst, _ := net.ParseCIDR(d.Dest)
		r := netlink.Route{Dst: dst, Gw: router, LinkIndex: vx.Attrs().Index}
		if s.recordRoute(opRoute, r, VXLANInterface) != nil || s.nl.RouteReplace(&r) != nil {
			return
		}
	}
	s.v6Router = netipAddr(router)
}

// routeSubnet6 sends the Subnet-mode IPv6 prefixes through the router the RAs name, following it when it changes.
func (s *session) routeSubnet6() {
	if s.ra == nil {
		return
	}
	gw := s.ra.Router()
	if !gw.IsValid() || gw == s.subnetGW {
		return
	}
	vx, err := s.nl.LinkByName(VXLANInterface)
	if err != nil {
		return
	}
	for _, p := range s.v6Prefixes {
		r := netlink.Route{Dst: prefixNet(p), Gw: gw.AsSlice(), LinkIndex: vx.Attrs().Index}
		if s.recordRoute(opRoute, r, VXLANInterface) != nil || s.nl.RouteReplace(&r) != nil {
			return
		}
	}
	s.subnetGW = gw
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
