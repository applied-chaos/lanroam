package plan

import "net/netip"

// Shadow returns the existing routes that would take traffic meant for the home LAN: those at or inside lan,
// except on the tunnel's own interface and any that cover a keep address (the Bridge endpoint or the physical gateway),
// which the host needs to stay reachable. Callers remove them while connected and restore them after.
func Shadow(lan netip.Prefix, ownInterface string, keep []netip.Addr, existing []SystemRoute) []SystemRoute {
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
