package plan_test

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/applied-chaos/lanroam/internal/plan"
)

func TestShadowTakesRoutesThatWouldStealHomeLANTraffic(t *testing.T) {
	existing := []plan.SystemRoute{
		{Dest: pfx("192.168.160.128/25"), Interface: "eth0"},                    // inside the home LAN: shadowed
		{Dest: pfx("192.168.160.0/24"), Interface: "eth0"},                      // same prefix but holds the gateway: kept
		{Dest: pfx("192.168.162.0/23"), Interface: "br0"},                       // inside the home LAN: shadowed
		{Dest: pfx("192.168.0.0/16"), Interface: "eth1"},                        // wider: loses on prefix length anyway
		{Dest: pfx("10.0.0.0/8"), Interface: "eth0"},                            // unrelated
		{Dest: pfx("0.0.0.0/0"), Interface: "eth0", Gateway: ip("192.168.1.1")}, // default
		{Dest: pfx("192.168.161.0/24"), Interface: "lanroam-vx"},                // ours
	}
	got := plan.Shadow(pfx("192.168.160.0/22"), "lanroam-vx", []netip.Addr{ip("192.168.160.1")}, existing)
	want := []plan.SystemRoute{existing[0], existing[2]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}
