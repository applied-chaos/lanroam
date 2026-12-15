package bridge

import (
	"github.com/applied-chaos/lanroam/internal/syncproto"
	"net/netip"
	"slices"
)

// LANPrefixes turns the host bridge's addresses into the networks it bridges: masked, deduplicated, link-local dropped.
func LANPrefixes(addrs []netip.Prefix) []string {
	out := []string{}
	for _, a := range addrs {
		if a.Addr().IsLinkLocalUnicast() {
			continue
		}
		if s := a.Masked().String(); !slices.Contains(out, s) && len(out) < syncproto.MaxLANPrefixes {
			out = append(out, s)
		}
	}
	return out
}
