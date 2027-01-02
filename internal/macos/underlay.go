package macos

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/applied-chaos/lanroam/internal/daemon"
)

func currentUnderlay(ctx context.Context, r Runner, addrs func(iface string) []netip.Addr) daemon.Underlay {
	for _, family := range []string{"inet", "inet6"} {
		routes, _ := readRoutes(ctx, r, family)
		for _, ro := range routes {
			// macOS keeps an IPv6 default on every utun, online or not.
			if ro.Dest.Bits() != 0 || strings.HasPrefix(ro.Interface, "feth") || (family == "inet6" && strings.HasPrefix(ro.Interface, "utun")) {
				continue
			}
			as := addrs(ro.Interface)
			i := slices.IndexFunc(as, func(a netip.Addr) bool { return a.IsGlobalUnicast() && a.Is4() == (family == "inet") })
			if i >= 0 {
				return daemon.Underlay{Interface: ro.Interface, Gateway: ro.Gateway, Source: as[i]}
			}
		}
	}
	return daemon.Underlay{}
}
