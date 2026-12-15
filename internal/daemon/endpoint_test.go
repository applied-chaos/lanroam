package daemon

import (
	"net/netip"
	"testing"
)

func TestPickEndpointPrefersIPv4(t *testing.T) {
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	for name, c := range map[string]struct {
		in   []netip.Addr
		want string
	}{
		"dual stack": {[]netip.Addr{a("2001:db8::1"), a("203.0.113.9")}, "203.0.113.9"},
		"v6 only":    {[]netip.Addr{a("2001:db8::1")}, "2001:db8::1"},
		"mapped v4":  {[]netip.Addr{a("::ffff:203.0.113.9")}, "203.0.113.9"},
	} {
		if got := pickEndpoint(c.in); got.String() != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
	}
}
