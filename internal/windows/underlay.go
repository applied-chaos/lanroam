package windows

import (
	"net/netip"

	"github.com/applied-chaos/lanroam/internal/daemon"
)

// CurrentUnderlay is the physical network with the preferred default route, IPv4 before IPv6, or zero while offline.
func CurrentUnderlay(sys System) daemon.Underlay {
	ours := ""
	if a, err := sys.Adapter(); err == nil {
		ours = a.GUID
	}
	table, err := sys.Routes()
	if err != nil {
		return daemon.Underlay{}
	}
	for _, v4 := range []bool{true, false} {
		var best daemon.Underlay
		metric := 0
		for _, r := range table {
			if r.Dest.Bits() != 0 || r.Dest.Addr().Is4() != v4 || r.Iface == ours || (best.Interface != "" && r.Metric+r.IfaceMetric >= metric) {
				continue
			}
			if src := source(sys, r.Iface, v4); src.IsValid() {
				best, metric = daemon.Underlay{Interface: r.Iface, Gateway: r.Gateway, Source: src}, r.Metric+r.IfaceMetric
			}
		}
		if best.Interface != "" {
			return best
		}
	}
	return daemon.Underlay{}
}

func source(sys System, guid string, v4 bool) netip.Addr {
	as, _ := sys.Addresses(guid)
	for _, a := range as {
		if ip := a.Prefix.Addr(); a.Preferred && !a.Temporary && ip.Is4() == v4 && ip.IsGlobalUnicast() {
			return ip
		}
	}
	return netip.Addr{}
}
