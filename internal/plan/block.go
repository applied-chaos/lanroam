package plan

import (
	"net/netip"
	"slices"
)

// NamePorts carry names in the clear: DNS, multicast DNS, LLMNR and NetBIOS. No network but the home LAN may see them.
var NamePorts = []uint16{DNSPort, 5353, 5355, 137}

// DNSPort is the one name port left open when the home LAN has no DNS server.
const DNSPort = 53

// NeighbourDiscovery are the ICMPv6 types every block lets through. Multicast listener reports (131, 143) let switches
// deliver neighbour solicitations to this computer.
var NeighbourDiscovery = []uint8{131, 133, 135, 136, 143}

var privateRanges = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

// IsPrivate wants the whole of p private: a visited network chooses its own mask, and could claim public addresses to
// receive their traffic.
func IsPrivate(p netip.Prefix) bool {
	return slices.ContainsFunc(privateRanges, func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) })
}

var (
	linkLocal4 = netip.MustParsePrefix("169.254.0.0/16")
	linkLocal6 = netip.MustParsePrefix("fe80::/10")
)

// OpenLocal are the visited network's own addresses that Full mode leaves reachable, from the subnets of the interfaces
// on it: none when the organisation blocks the local LAN.
func OpenLocal(blocked bool, subnets []netip.Prefix) []netip.Prefix {
	if blocked {
		return nil
	}
	private := slices.DeleteFunc(slices.Clone(subnets), func(p netip.Prefix) bool { return !IsPrivate(p) })
	slices.SortFunc(private, netip.Prefix.Compare)
	return append([]netip.Prefix{linkLocal4, linkLocal6}, slices.Compact(private)...)
}

// VisitedIPv6 are the IPv6 addresses to block with the local LAN while the rest of IPv6 may use the visited network.
// An address given alone (DHCPv6) stands for its /64, as its neighbours share it.
func VisitedIPv6(subnets []netip.Prefix) []netip.Prefix {
	out := []netip.Prefix{linkLocal6, netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("ff00::/8")}
	var global []netip.Prefix
	for _, p := range subnets {
		if p.Addr().Is6() && !slices.ContainsFunc(out, func(o netip.Prefix) bool { return o.Contains(p.Addr()) }) {
			global = append(global, netip.PrefixFrom(p.Addr(), min(p.Bits(), 64)).Masked())
		}
	}
	slices.SortFunc(global, netip.Prefix.Compare)
	return append(out, slices.Compact(global)...)
}

// LimitedBroadcast reaches only the local link, whatever the routes say.
var LimitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// GatewayFirst sorts routes for removal. Undo runs newest first, and a gateway may need an on-link route restored before
// its own.
func GatewayFirst[T any](rs []T, gateway func(T) netip.Addr) {
	slices.SortStableFunc(rs, func(a, b T) int {
		switch av, bv := gateway(a).IsValid(), gateway(b).IsValid(); {
		case av == bv:
			return 0
		case av:
			return -1
		}
		return 1
	})
}

// NeededOnLink reports whether an on-link route outside own, the interface's subnets, must stay in Full mode: it is the
// way to the physical gateway, or to the Bridge on a route no wider than a real network.
func NeededOnLink(r netip.Prefix, own []netip.Prefix, gateway, bridge netip.Addr) bool {
	has := func(a netip.Addr) bool {
		return slices.ContainsFunc(own, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	return r.Contains(gateway) && !has(gateway) ||
		r.Contains(bridge) && !has(bridge) && r.Bits() >= MinLeasePrefix
}
