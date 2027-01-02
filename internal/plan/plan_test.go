package plan_test

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/plan"
)

func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }
func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func pfxs(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, pfx(x))
	}
	return out
}

func testLease() plan.Lease {
	return plan.Lease{
		Address: ip("192.168.161.50"), Subnet: pfx("192.168.160.0/22"), Router: ip("192.168.160.1"),
		DNS: []netip.Addr{ip("192.168.160.1"), ip("1.1.1.1")}, Domain: "home.lan",
	}
}

func TestSubnetMode(t *testing.T) {
	p, err := plan.Make(plan.Input{
		Mode: plan.Subnet, Routes: pfxs("10.20.0.0/16"),
		Lease: testLease(), HostInterface: "feth100",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []plan.Route{
		{Dest: pfx("192.168.160.0/22"), Via: plan.NextHop{Interface: "feth100"}},
		{Dest: pfx("10.20.0.0/16"), Via: plan.NextHop{Gateway: ip("192.168.160.1")}},
	}
	if !reflect.DeepEqual(p.Routes, want) {
		t.Fatalf("%+v", p)
	}
	if p.DNS == nil || p.DNS.Primary || !reflect.DeepEqual(p.DNS.Domains, []string{"home.lan"}) {
		t.Fatalf("dns %+v", p.DNS)
	}
}

func TestFullModeRoutesEverything(t *testing.T) {
	p, err := plan.Make(plan.Input{
		Mode: plan.Full, Lease: testLease(), HostInterface: "feth100",
	})
	if err != nil {
		t.Fatal(err)
	}
	var dests []netip.Prefix
	for _, r := range p.Routes {
		dests = append(dests, r.Dest)
	}
	if !reflect.DeepEqual(dests, pfxs("192.168.160.0/22", "0.0.0.0/1", "128.0.0.0/1")) {
		t.Fatalf("routes %v", dests)
	}
	if p.DNS == nil || !p.DNS.Primary || !reflect.DeepEqual(p.DNS.Search, []string{"home.lan"}) {
		t.Fatalf("dns %+v", p.DNS)
	}
}

func TestThePlanSaysWhichAddressesItTakes(t *testing.T) {
	for name, tc := range map[string]struct {
		in   plan.Input
		want string
	}{
		"Full mode":               {plan.Input{Mode: plan.Full}, "192.168.161.9 203.0.113.9 8.8.8.8"},
		"Subnet mode":             {plan.Input{Mode: plan.Subnet}, "192.168.161.9"},
		"Subnet mode and a route": {plan.Input{Mode: plan.Subnet, Routes: pfxs("203.0.113.0/24")}, "192.168.161.9 203.0.113.9"},
	} {
		tc.in.Lease, tc.in.HostInterface = testLease(), "feth100"
		p, err := plan.Make(tc.in)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, a := range []string{"192.168.161.9", "203.0.113.9", "8.8.8.8", "2001:db8::1"} {
			if p.Covers(ip(a)) {
				got = append(got, a)
			}
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s takes %v, want %s", name, got, tc.want)
		}
	}
}

func TestNoDNSWithoutServers(t *testing.T) {
	l := testLease()
	l.DNS = nil
	p, _ := plan.Make(plan.Input{Mode: plan.Subnet, Lease: l, HostInterface: "feth100"})
	if p.DNS != nil {
		t.Fatalf("dns %+v", p.DNS)
	}
}

func TestSubnetModeRefusesPublicSuffixesAsTheHomeDomain(t *testing.T) {
	dns := func(mode plan.Mode, domain string) (*plan.DNS, string) {
		l := testLease()
		l.Domain = domain
		return plan.DNSFor(mode, l), plan.RefusedDomain(mode, l)
	}
	for _, d := range []string{"com", "co.uk", "org", "dev", "arpa", "in-addr.arpa", "github.io", "example.ck"} {
		if got, refused := dns(plan.Subnet, d); got != nil || refused != d {
			t.Errorf("%s: dns %+v, refused %q", d, got, refused)
		}
		if got, refused := dns(plan.Full, d); got == nil || !got.Primary || refused != "" {
			t.Errorf("%s in full mode: dns %+v, refused %q", d, got, refused)
		}
	}
	for _, d := range []string{"home.lan", "lan", "home", "local", "internal", "localdomain", "home.arpa", "fritz.box", "example.com", "smith.co.uk", "me.github.io"} {
		if got, refused := dns(plan.Subnet, d); got == nil || !reflect.DeepEqual(got.Domains, []string{d}) || refused != "" {
			t.Errorf("%s: dns %+v, refused %q", d, got, refused)
		}
	}
	if got, refused := dns(plan.Subnet, ""); got != nil || refused != "" {
		t.Errorf("no domain: dns %+v, refused %q", got, refused)
	}
}

func TestMakeRefusesPublicAndOversizedLeases(t *testing.T) {
	for _, c := range []struct{ addr, subnet, refusal string }{
		{"192.168.1.20", "192.168.1.0/24", ""},
		{"192.168.161.50", "192.168.160.0/22", ""},
		{"10.20.1.5", "10.20.1.0/24", ""},
		{"10.20.1.5", "10.20.0.0/16", ""},
		{"172.31.4.5", "172.31.0.0/16", ""},
		{"100.96.0.20", "100.96.0.0/16", ""},
		{"10.20.1.5", "10.0.0.0/8", "larger than /16"},
		{"10.20.1.5", "10.20.0.0/15", "larger than /16"},
		{"192.168.1.20", "128.0.0.0/1", "larger than /16"},
		{"8.8.8.20", "8.8.8.0/24", "not a private"},
		{"172.32.0.5", "172.32.0.0/24", "not a private"},
		{"100.128.0.5", "100.128.0.0/24", "not a private"},
	} {
		for _, mode := range []plan.Mode{plan.Subnet, plan.Full} {
			l := testLease()
			l.Address, l.Subnet = ip(c.addr), pfx(c.subnet)
			_, err := plan.Make(plan.Input{Mode: mode, Lease: l, HostInterface: "feth100"})
			switch {
			case c.refusal == "" && err != nil:
				t.Errorf("%s in %s refused: %v", c.subnet, mode, err)
			case c.refusal != "" && (err == nil || !strings.Contains(err.Error(), c.refusal) || !strings.Contains(err.Error(), c.subnet)):
				t.Errorf("%s in %s: error %v, want %q", c.subnet, mode, err, c.refusal)
			}
		}
	}
}

func TestSubnetIPv6PrefixesWaitForTheLANRouterAndNeverAddADefault(t *testing.T) {
	l := testLease()
	p, err := plan.Make(plan.Input{Mode: plan.Subnet, Lease: l, HostInterface: "feth100",
		Routes: pfxs("10.30.0.0/16", "2001:db8:5::1/48", "fd00:1::/64")})
	if err != nil {
		t.Fatal(err)
	}
	want := []plan.Route{
		{Dest: pfx("192.168.160.0/22"), Via: plan.NextHop{Interface: "feth100"}},
		{Dest: pfx("10.30.0.0/16"), Via: plan.NextHop{Gateway: ip("192.168.160.1")}},
	}
	if !reflect.DeepEqual(p.Routes, want) {
		t.Errorf("routes %v", p.Routes)
	}
	if !reflect.DeepEqual(p.IPv6, pfxs("2001:db8:5::/48", "fd00:1::/64")) {
		t.Errorf("ipv6 %v", p.IPv6)
	}
	full, _ := plan.Make(plan.Input{Mode: plan.Full, Lease: l, Routes: pfxs("2001:db8::/32")})
	if full.IPv6 != nil {
		t.Errorf("full mode planned ipv6 prefixes %v", full.IPv6)
	}
}

func TestCheckLeaseHoldsALeaseToTheReportedSubnets(t *testing.T) {
	lans := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/22"), netip.MustParsePrefix("10.5.0.0/24")}
	for _, c := range []struct {
		subnet string
		lans   []netip.Prefix
		ok     bool
	}{
		{"192.168.0.0/22", lans, true},
		{"10.5.0.0/24", lans, true},
		{"192.168.2.0/24", lans, true},
		{"10.5.0.0/16", lans, false},
		{"10.6.0.0/24", lans, false},
		{"10.6.0.0/24", nil, true},
		{"10.6.0.0/24", []netip.Prefix{}, true},
		{"10.0.0.0/8", []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, false},
	} {
		err := plan.CheckLease(netip.MustParsePrefix(c.subnet), c.lans)
		if (err == nil) != c.ok {
			t.Errorf("%s in %v: %v", c.subnet, c.lans, err)
		}
	}
	err := plan.CheckLease(netip.MustParsePrefix("10.6.0.0/24"), lans)
	var outside *plan.OutsideLANsError
	if !errors.As(err, &outside) || outside.Subnet != netip.MustParsePrefix("10.6.0.0/24") {
		t.Fatalf("%v", err)
	}
	for _, want := range []string{"10.6.0.0/24", "192.168.0.0/22, 10.5.0.0/24", "remote bridge"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message lacks %q: %v", want, err)
		}
	}
}

func TestCheckLeaseTakesOnlyIPv4(t *testing.T) {
	for _, p := range []netip.Prefix{netip.MustParsePrefix("fd00::/64"), netip.MustParsePrefix("fd00::/24"), netip.MustParsePrefix("::ffff:10.0.0.0/120"), {}} {
		if err := plan.CheckLease(p, nil); err == nil {
			t.Errorf("accepted %v", p)
		}
	}
}

func TestMakeNeedsAnIPv4Router(t *testing.T) {
	for _, router := range []netip.Addr{{}, ip("0.0.0.0"), ip("fe80::1")} {
		for _, mode := range []plan.Mode{plan.Subnet, plan.Full} {
			l := testLease()
			l.Router = router
			if p, err := plan.Make(plan.Input{Mode: mode, Lease: l, HostInterface: "feth100"}); err == nil {
				t.Errorf("router %v in %s: planned %+v", router, mode, p.Routes)
			}
		}
	}
}
