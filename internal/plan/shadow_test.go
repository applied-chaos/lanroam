package plan_test

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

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

func TestHomeHalvesBeatLocalRoutesInsideTheHomeLAN(t *testing.T) {
	got := plan.HomeHalves(pfx("192.168.160.0/22"), "lanroam-vx", []plan.SystemRoute{
		{Dest: pfx("192.168.160.0/22"), Interface: "eth0"},
		{Dest: pfx("192.168.161.4/30"), Interface: "eth0"},
		{Dest: pfx("192.168.161.4/30"), Interface: "eth1"},
		{Dest: pfx("192.168.160.1/32"), Interface: "eth0"},
		{Dest: pfx("192.168.0.0/16"), Interface: "eth0"},
		{Dest: pfx("0.0.0.0/0"), Interface: "eth0", Gateway: ip("192.168.160.1")},
		{Dest: pfx("192.168.162.0/24"), Interface: "lanroam-vx"},
	})
	want := pfxs("192.168.160.0/23", "192.168.161.4/31", "192.168.161.6/31", "192.168.162.0/23")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestPhysicalPathIgnoresOurRoutesAndThePin(t *testing.T) {
	ep := netip.MustParseAddr("203.0.113.1")
	own := func(i string) bool { return i == "lanroam-vx" || i == "lanroam0" }
	rt := func(dest, dev, gw string, metric int) plan.SystemRoute {
		r := plan.SystemRoute{Dest: netip.MustParsePrefix(dest), Interface: dev, Metric: metric}
		if gw != "" {
			r.Gateway = netip.MustParseAddr(gw)
		}
		return r
	}
	tunnel := rt("0.0.0.0/1", "lanroam-vx", "192.168.160.1", 0)
	pin := rt("203.0.113.1/32", "eth0", "10.0.0.1", 0)

	cases := map[string]struct {
		routes []plan.SystemRoute
		want   plan.SystemRoute
		ok     bool
	}{
		"default":                {[]plan.SystemRoute{tunnel, pin, rt("0.0.0.0/0", "eth0", "10.0.0.1", 100)}, rt("0.0.0.0/0", "eth0", "10.0.0.1", 100), true},
		"after the link changes": {[]plan.SystemRoute{tunnel, pin, rt("0.0.0.0/0", "wlan0", "10.1.0.1", 600)}, rt("0.0.0.0/0", "wlan0", "10.1.0.1", 600), true},
		"lowest metric wins":     {[]plan.SystemRoute{rt("0.0.0.0/0", "wlan0", "10.1.0.1", 600), rt("0.0.0.0/0", "eth0", "10.0.0.1", 100)}, rt("0.0.0.0/0", "eth0", "10.0.0.1", 100), true},
		"on-link beats default":  {[]plan.SystemRoute{rt("0.0.0.0/0", "eth0", "10.0.0.1", 100), rt("203.0.113.0/24", "eth1", "", 0)}, rt("203.0.113.0/24", "eth1", "", 0), true},
		"only the tunnel":        {[]plan.SystemRoute{tunnel, pin}, plan.SystemRoute{}, false},
		"other family ignored":   {[]plan.SystemRoute{rt("::/0", "eth0", "fe80::1", 100)}, plan.SystemRoute{}, false},
	}
	for name, c := range cases {
		got, ok := plan.PhysicalPath(c.routes, ep, own)
		if ok != c.ok || got != c.want {
			t.Errorf("%s: got %+v %v, want %+v %v", name, got, ok, c.want, c.ok)
		}
	}
}

func TestShadowRefusesShortPrefixes(t *testing.T) {
	existing := []plan.SystemRoute{
		{Dest: pfx("128.0.0.0/1"), Interface: "eth0"},
		{Dest: pfx("10.0.0.0/8"), Interface: "eth0"},
		{Dest: pfx("172.16.0.0/12"), Interface: "eth0"},
	}
	for _, lan := range []string{"128.0.0.0/1", "0.0.0.0/0", "192.0.0.0/7"} {
		if got := plan.Shadow(pfx(lan), "lanroam-vx", nil, existing); len(got) != 0 {
			t.Errorf("lan %s shadowed %+v", lan, got)
		}
	}
}

func TestShadowListsGatewayRoutesBeforeTheRoutesTheyNeed(t *testing.T) {
	onLink := plan.SystemRoute{Dest: pfx("192.168.161.0/24"), Interface: "eth0"}
	via := plan.SystemRoute{Dest: pfx("192.168.162.0/24"), Interface: "eth0", Gateway: ip("192.168.161.1")}
	got := plan.Shadow(pfx("192.168.160.0/22"), "lanroam-vx", nil, []plan.SystemRoute{onLink, via})
	if !reflect.DeepEqual(got, []plan.SystemRoute{via, onLink}) {
		t.Fatalf("got %+v", got)
	}
}

func TestContestGivesUpOnlyOnARouteThatKeepsComingBack(t *testing.T) {
	var c plan.Contest
	start := time.Unix(1000, 0)
	r := plan.SystemRoute{Dest: pfx("192.168.161.0/24"), Interface: "eth0"}
	for i := range 4 {
		if !c.Removable(r, start.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("gave up at removal %d", i+1)
		}
	}
	if c.Removable(r, start.Add(5*time.Second)) {
		t.Fatal("a fifth removal within a minute")
	}
	other := r
	other.Interface = "wlan0"
	if !c.Removable(other, start.Add(5*time.Second)) {
		t.Fatal("another route counted against this one")
	}
	if !c.Removable(r, start.Add(2*time.Minute)) {
		t.Fatal("still counting old removals")
	}
}

func TestHalvesSplitsOnlyIPv4SubnetsThatHaveHalves(t *testing.T) {
	for in, want := range map[string][]netip.Prefix{
		"192.168.160.9/22": pfxs("192.168.160.0/23", "192.168.162.0/23"),
		"10.0.0.0/8":       pfxs("10.0.0.0/9", "10.128.0.0/9"),
		"0.0.0.0/0":        pfxs("0.0.0.0/1", "128.0.0.0/1"),
		"192.168.1.4/31":   pfxs("192.168.1.4/32", "192.168.1.5/32"),
		"192.168.1.4/32":   nil,
		"fd00::/64":        nil,
		"::ffff:0:0/96":    nil,
	} {
		if got := plan.Halves(netip.MustParsePrefix(in)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", in, got, want)
		}
	}
	if got := plan.Halves(netip.Prefix{}); got != nil {
		t.Errorf("no prefix: got %v", got)
	}
}

func TestContestForgetsRoutesThatStayedAway(t *testing.T) {
	var c plan.Contest
	start := time.Unix(1000, 0)
	route := func(i byte) plan.SystemRoute {
		return plan.SystemRoute{Dest: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, i, 0}), 24), Interface: "eth0"}
	}
	for i := range byte(50) {
		c.Removable(route(i), start)
	}
	c.Removable(route(100), start.Add(30*time.Second))
	if !c.Removable(route(101), start.Add(61*time.Second)) || c.Tracked() != 2 {
		t.Fatalf("%d routes remembered, want only the two from the last minute", c.Tracked())
	}
}
