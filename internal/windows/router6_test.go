package windows

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/plan"
)

func TestRouters6PicksTheRouterThatAdvertisedTheAddress(t *testing.T) {
	var (
		thread, home, second = netip.MustParseAddr("fe80::7"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fe80::2")
		ours                 = netip.MustParseAddr("2001:db8:5:1::20")
		start                = time.Unix(1000, 0)
		rs                   routers6
	)
	prefix := func(p string, valid uint32) []plan.HomePrefix {
		return []plan.HomePrefix{{Prefix: netip.MustParsePrefix(p), Valid: valid}}
	}
	is := func(what string, after time.Duration, want netip.Addr) {
		t.Helper()
		if got, ok := rs.routerFor(ours, start.Add(after)); got != want || ok != want.IsValid() {
			t.Fatalf("%s: got %v %v, want %v", what, got, ok, want)
		}
	}
	rs.saw(thread, time.Hour, prefix("fd00:7::/64", 7200), start)
	is("a router for another prefix", 0, netip.Addr{})
	rs.saw(home, time.Hour, prefix("2001:db8:5:1::/64", 7200), start)
	is("the router for ours", 0, home)
	rs.saw(second, 3*time.Hour, prefix("2001:db8:5:1::/64", 86400), start)
	is("a second router for ours", 0, home)
	is("the first expired", time.Hour+time.Second, second)
	rs.saw(home, 0, nil, start)
	is("the first withdrew", 0, second)
	rs.saw(second, 3*time.Hour, nil, start.Add(time.Minute))
	is("an advertisement without its prefixes", time.Minute, second)
	rs.saw(second, 3*time.Hour, prefix("2001:db8:5:1::/64", 0), start.Add(2*time.Minute))
	is("the prefix withdrawn", 2*time.Minute, netip.Addr{})
	rs.saw(second, 3*time.Hour, prefix("2001:db8:5:1::/64", 60), start)
	is("the prefix ran out", 61*time.Second, netip.Addr{})
}

func TestRouters6RemembersABoundedNumber(t *testing.T) {
	var rs routers6
	now := time.Unix(1000, 0)
	for i := range 1000 {
		var ps []plan.HomePrefix
		for k := range 100 {
			ps = append(ps, plan.HomePrefix{Prefix: netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x:%x::/64", i, k)), Valid: 60})
		}
		rs.saw(netip.MustParseAddr(fmt.Sprintf("fe80::%x", i+1)), time.Minute, ps, now)
	}
	if n := len(rs.seen); n != maxRouters6 {
		t.Fatalf("%d routers remembered", n)
	}
	for _, r := range rs.seen {
		if len(r.prefixes) != maxPrefixes6 {
			t.Fatalf("%d prefixes remembered", len(r.prefixes))
		}
	}
	later := now.Add(2 * time.Minute)
	home := netip.MustParseAddr("fe80::ffff")
	rs.saw(home, time.Minute, []plan.HomePrefix{{Prefix: netip.MustParsePrefix("2001:db8:5:1::/64"), Valid: 60}}, later)
	if got, _ := rs.routerFor(netip.MustParseAddr("2001:db8:5:1::20"), later); got != home || len(rs.seen) != 1 {
		t.Fatalf("got %v with %d remembered: expired routers still take up room", got, len(rs.seen))
	}
}

func TestTheFirstOfTwoRoutersInOneClockTickIsKept(t *testing.T) {
	one, two := netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fe80::2")
	home := []plan.HomePrefix{{Prefix: netip.MustParsePrefix("2001:db8:5:1::/64"), Valid: 1800}}
	now := time.Now()
	var rs routers6
	rs.saw(two, time.Hour, nil, now)
	rs.saw(one, time.Hour, home, now)
	rs.saw(two, time.Hour, home, now)
	if r, ok := rs.routerFor(netip.MustParseAddr("2001:db8:5:1::20"), now); !ok || r != one {
		t.Errorf("router %v, want %v, which advertised the prefix first", r, one)
	}
}
