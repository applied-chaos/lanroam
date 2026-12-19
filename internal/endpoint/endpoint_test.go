package endpoint

import (
	"net/netip"
	"testing"
)

func TestPickPrefersIPv4(t *testing.T) {
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	for name, c := range map[string]struct {
		in   []netip.Addr
		want string
	}{
		"dual stack": {[]netip.Addr{a("2001:db8::1"), a("203.0.113.9")}, "203.0.113.9"},
		"v6 only":    {[]netip.Addr{a("2001:db8::1")}, "2001:db8::1"},
		"mapped v4":  {[]netip.Addr{a("::ffff:203.0.113.9")}, "203.0.113.9"},
	} {
		if got := pick(c.in); got.String() != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
	}
}

func TestParseTakesAnIPOrAName(t *testing.T) {
	for _, in := range []string{"203.0.113.1:51820", "[2001:db8::1]:51820", "home.example.net:51820", "localhost:1"} {
		h, err := Parse(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if h.String() != in {
			t.Errorf("%s: round trip %s", in, h)
		}
	}
	for _, bad := range []string{"", "203.0.113.1", "host:0", "host:65536", "host:x", ":51820", "bad host:1", "-x.net:1", "a..b:1", "host:051820"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestResolveKeepsALiteralAndLooksUpAName(t *testing.T) {
	ip, _ := Parse("203.0.113.1:51820")
	if got, err := ip.Resolve(t.Context()); err != nil || got.String() != "203.0.113.1:51820" {
		t.Fatalf("literal: %v %v", got, err)
	}
	name, _ := Parse("localhost:51820")
	got, err := name.Resolve(t.Context())
	if err != nil || !got.Addr().IsLoopback() || got.Port() != 51820 {
		t.Fatalf("localhost: %v %v", got, err)
	}
}
