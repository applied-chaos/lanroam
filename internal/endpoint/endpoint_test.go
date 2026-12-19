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
	for in, literal := range map[string]bool{"203.0.113.1:51820": true, "[2001:db8::1]:51820": true, "home.example.net:51820": false, "localhost:1": false} {
		h, err := Parse(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if h.String() != in {
			t.Errorf("%s: round trip %s", in, h)
		}
		if ap, ok := h.AddrPort(); ok != literal || ok && ap.String() != in {
			t.Errorf("%s: AddrPort %v %v", in, ap, ok)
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
	if got, err := ip.Resolve(t.Context()); err != nil || got != ip {
		t.Fatalf("literal: %v %v", got, err)
	}
	name, _ := Parse("localhost:51820")
	got, err := name.Resolve(t.Context())
	if ap, ok := got.AddrPort(); err != nil || !ok || !ap.Addr().IsLoopback() || ap.Port() != 51820 {
		t.Fatalf("localhost: %v %v", got, err)
	}
}
