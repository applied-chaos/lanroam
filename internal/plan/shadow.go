package plan

import "net/netip"

// SystemRoute is one row of the IPv4 routing table.
type SystemRoute struct {
	Dest      netip.Prefix
	Interface string
	Gateway   netip.Addr // zero for link routes
	Metric    int
	Host      bool // macOS keeps routes to a single address apart from /32 networks
}

// Shadow returns the existing routes that would take traffic meant for the home LAN: those at or inside lan,
// except on the tunnel's own interface and any that cover a keep address (the Bridge endpoint or the physical gateway),
// which the host needs to stay reachable. Callers remove them while connected and restore them after.
func Shadow(lan netip.Prefix, ownInterface string, keep []netip.Addr, existing []SystemRoute) []SystemRoute {
	if lan.Bits() < MinLeasePrefix {
		return nil
	}
	var out []SystemRoute
	for _, r := range existing {
		if r.Interface == ownInterface || r.Dest.Bits() == 0 || r.Dest.Bits() < lan.Bits() || !lan.Contains(r.Dest.Addr()) {
			continue
		}
		covers := false
		for _, k := range keep {
			covers = covers || r.Dest.Contains(k)
		}
		if !covers {
			out = append(out, r)
		}
	}
	return out
}

// PhysicalPath is the route ep would take if the tunnel were down: the longest match among routes that are not ours,
// lowest metric first. A host route to ep itself is our own pin, so it is skipped.
func PhysicalPath(rs []SystemRoute, ep netip.Addr, ours func(iface string) bool) (SystemRoute, bool) {
	var best SystemRoute
	found := false
	for _, r := range rs {
		if ours(r.Interface) || !r.Dest.Contains(ep) || r.Dest.Bits() == ep.BitLen() {
			continue
		}
		if !found || r.Dest.Bits() > best.Dest.Bits() || (r.Dest.Bits() == best.Dest.Bits() && r.Metric < best.Metric) {
			best, found = r, true
		}
	}
	return best, found
}
