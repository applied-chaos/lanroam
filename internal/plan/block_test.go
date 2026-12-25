package plan_test

import (
	"net/netip"
	"testing"

	"github.com/applied-chaos/lanroam/internal/plan"
)

func TestOnlyRoutesTheTunnelStandsOnAreNeededOnLink(t *testing.T) {
	own := pfxs("192.168.1.0/24")
	for name, tc := range map[string]struct {
		route, gateway, bridge string
		want                   bool
	}{
		"wide, over a router and Bridge we reach anyway": {"192.0.0.0/2", "192.168.1.1", "192.168.1.9", false},
		"wide, over a public Bridge":                     {"192.0.0.0/2", "192.168.1.1", "203.0.113.9", false},
		"a network with the Bridge on it":                {"203.0.113.0/24", "192.168.1.1", "203.0.113.9", true},
		"the only way to a router outside our subnet":    {"100.64.0.0/10", "100.64.0.1", "203.0.113.9", true},
		"neither":                                        {"10.0.0.0/8", "192.168.1.1", "203.0.113.9", false},
	} {
		if got := plan.NeededOnLink(pfx(tc.route), own, ip(tc.gateway), ip(tc.bridge)); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if plan.NeededOnLink(pfx("10.0.0.0/8"), own, netip.Addr{}, ip("203.0.113.9")) {
		t.Error("needed without a gateway")
	}
}
