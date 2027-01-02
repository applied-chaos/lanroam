package plan

import (
	"maps"
	"net/netip"
	"slices"
	"time"
)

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
// which the host needs to stay reachable. Callers remove them in this
// order while connected, and restore them after.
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
	GatewayFirst(out, func(r SystemRoute) netip.Addr { return r.Gateway })
	return out
}

// HomeHalves are tunnel routes that win home LAN addresses from the local routes still inside lan, which stay: both halves
// of a subnet are more specific than it.
func HomeHalves(lan netip.Prefix, ownInterface string, existing []SystemRoute) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range existing {
		if r.Interface != ownInterface && r.Dest.Bits() >= lan.Bits() && r.Dest.Bits() <= MaxLeasePrefix && lan.Contains(r.Dest.Addr()) {
			out = append(out, Halves(r.Dest)...)
		}
	}
	slices.SortFunc(out, netip.Prefix.Compare)
	return slices.Compact(out)
}

// Halves splits an IPv4 subnet in two. A single address has no halves, and neither does anything but IPv4.
func Halves(p netip.Prefix) []netip.Prefix {
	if !p.IsValid() || !p.Addr().Is4() || p.IsSingleIP() {
		return nil
	}
	b := p.Masked().Addr().As4()
	low := netip.PrefixFrom(netip.AddrFrom4(b), p.Bits()+1)
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	return []netip.Prefix{low, netip.PrefixFrom(netip.AddrFrom4(b), p.Bits()+1)}
}

const (
	contestLimit  = 4
	contestWindow = time.Minute
)

// Contest counts recent removals of each route, to notice another program that keeps putting one back. The zero value is
// ready.
type Contest struct{ removals map[SystemRoute]*Repairs }

// Removable counts a removal of r at now, or reports false when r has come back too often lately to fight over.
func (c *Contest) Removable(r SystemRoute, now time.Time) bool {
	if c.removals == nil {
		c.removals = map[SystemRoute]*Repairs{}
	}
	maps.DeleteFunc(c.removals, func(_ SystemRoute, rs *Repairs) bool { return rs.forget(now) == 0 })
	if c.removals[r] == nil {
		c.removals[r] = &Repairs{}
	}
	return c.removals[r].Allow(now)
}

// Repairs counts how often one setting was put back, to stop before a fight with another program. The zero value is ready.
type Repairs struct{ recent []time.Time }

// Allow counts a repair at now, or reports false when there were too many lately.
func (r *Repairs) Allow(now time.Time) bool {
	if r.forget(now) >= contestLimit {
		return false
	}
	r.recent = append(r.recent, now)
	return true
}

// forget drops repairs too old to count, and returns how many are left.
func (r *Repairs) forget(now time.Time) int {
	r.recent = slices.DeleteFunc(r.recent, func(t time.Time) bool { return now.Sub(t) >= contestWindow })
	return len(r.recent)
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
